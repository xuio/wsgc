use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::error::{Result, WsgcError};
use crate::fs::{is_hard_denied_path, is_hard_denied_root};
use crate::planner::explain::format_bytes;
use chrono::Utc;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Built-in non-overridable temp entry excludes (system sockets, nix builds,
/// ssh/gpg/tmux agents, Apple locks/clones, fastspice port files, and wsgc staging dirs).
const BUILTIN_INODE_EXCLUDES: &[&str] = &[
    "ssh-*",
    "tmux-*",
    "gpg-*",
    "nix-build-*",
    "com.apple.*",
    "*.code_sign_clone*",
    ".X11-unix",
    ".ICE-unix",
    ".font-unix",
    "systemd-private-*",
    "fastspice-port*",
    ".wsgc-*",
    "wsgc.*",
    ".AddressBookLocks",
    ".LINKS",
];

/// Top-level system container directories that must never be passed as a temp prune root.
const DENIED_PRUNE_DIRS: &[&str] = &["/", "/var", "/private", "/private/var", "/home", "/Users"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InodePruneReport {
    pub dir: PathBuf,
    pub dry_run: bool,
    pub scanned_entries: usize,
    pub eligible_entries: usize,
    pub pruned_entries: usize,
    pub eligible_bytes: u64,
    pub pruned_bytes: u64,
    pub skipped_reasons: BTreeMap<String, usize>,
}

/// Safely scan (and optionally prune up to `max_delete`) stale, small, user-owned
/// entries in a temporary directory such as `/tmp`, `/var/tmp`, or macOS `$TMPDIR`.
///
/// SAFETY INVARIANTS:
/// - `dir` must be an existing absolute directory and never `/` or a hard-denied root.
/// - Refuses destructive runs as root (UID 0).
/// - Every candidate entry must be owned by `geteuid()`, never a symlink, strictly
///   on the same `st_dev`, never hard-denied or matching built-in excludes, idle for
///   at least `idle_hours`, total size `<= max_entry_bytes`, and idle in `proc_snap`.
/// - Performs an anti-TOCTOU `symlink_metadata` recheck (UID, dev, ino, mtime, type)
///   immediately prior to every deletion, and uses atomic `remove_dir` for empty dirs.
pub fn prune_stale_tmp_entries(
    dir: &Path,
    idle_hours: u64,
    max_entry_bytes: u64,
    max_delete: usize,
    dry_run: bool,
    proc_snap: &ProcessSnapshot,
) -> Result<InodePruneReport> {
    if !dir.is_absolute() {
        return Err(WsgcError::Config(format!(
            "inode prune directory must be absolute: {}",
            dir.display()
        )));
    }
    if is_forbidden_prune_dir(dir) {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to prune forbidden or hard-denied directory: {}",
            dir.display()
        )));
    }

    // Resolve top-level symlink (e.g. macOS `/tmp` -> `/private/tmp`), then validate target too.
    let resolved_dir = std::fs::canonicalize(dir).map_err(|source| WsgcError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if is_forbidden_prune_dir(&resolved_dir) {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to prune resolved forbidden or hard-denied directory: {}",
            resolved_dir.display()
        )));
    }

    let dir_meta = std::fs::symlink_metadata(&resolved_dir).map_err(|source| WsgcError::Io {
        path: resolved_dir.clone(),
        source,
    })?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        return Err(WsgcError::Config(format!(
            "inode prune target is not a directory: {}",
            resolved_dir.display()
        )));
    }

    let my_uid = unsafe { libc::geteuid() };
    if !dry_run && my_uid == 0 {
        return Err(WsgcError::SafetyViolation(
            "wsgc refuses to delete stale temp entries as root (UID 0)".into(),
        ));
    }

    let expected_dev = dir_meta.dev();
    let excludes = build_builtin_excludes();
    let now_ts = Utc::now().timestamp();
    let required_idle_secs = (idle_hours as i64).saturating_mul(3600);

    let read_dir = std::fs::read_dir(&resolved_dir).map_err(|source| WsgcError::Io {
        path: resolved_dir.clone(),
        source,
    })?;

    let mut scanned_entries = 0usize;
    let mut eligible_entries = 0usize;
    let mut pruned_entries = 0usize;
    let mut eligible_bytes = 0u64;
    let mut pruned_bytes = 0u64;
    let mut skipped_reasons: BTreeMap<String, usize> = BTreeMap::new();

    for entry in read_dir.flatten() {
        scanned_entries += 1;
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();

        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            inc_skip(&mut skipped_reasons, "stat_failed");
            continue;
        };
        if meta.file_type().is_symlink() {
            inc_skip(&mut skipped_reasons, "symlink");
            continue;
        }
        if !meta.is_dir() && !meta.is_file() {
            inc_skip(&mut skipped_reasons, "special_file");
            continue;
        }
        if meta.dev() != expected_dev {
            inc_skip(&mut skipped_reasons, "cross_device");
            continue;
        }
        if meta.uid() != my_uid {
            inc_skip(&mut skipped_reasons, "not_owned_by_uid");
            continue;
        }
        if excludes.is_match(&name) {
            inc_skip(&mut skipped_reasons, "excluded_name");
            continue;
        }
        if is_hard_denied_path(&p) {
            inc_skip(&mut skipped_reasons, "hard_denied_path");
            continue;
        }

        let (size_bytes, newest_mtime, is_empty_fast) = if meta.is_dir() {
            // APFS (macOS) fast-path: empty directories always have st_nlink == 2 and st_size <= 64.
            if cfg!(target_os = "macos") && meta.nlink() == 2 && meta.len() <= 64 {
                (0u64, meta.mtime(), true)
            } else {
                match measure_small_dir_checked(
                    &p,
                    &meta,
                    expected_dev,
                    my_uid,
                    max_entry_bytes,
                ) {
                    SmallDirMeasure::Ok {
                        bytes,
                        newest_mtime,
                        is_empty,
                    } => (bytes, newest_mtime, is_empty),
                    SmallDirMeasure::Skip(reason) => {
                        inc_skip(&mut skipped_reasons, reason);
                        continue;
                    }
                }
            }
        } else {
            let bytes = effective_file_bytes(&meta);
            (bytes, meta.mtime(), false)
        };

        if size_bytes > max_entry_bytes {
            inc_skip(&mut skipped_reasons, "exceeds_max_bytes");
            continue;
        }

        let age_secs = now_ts.saturating_sub(newest_mtime).max(0);
        if age_secs < required_idle_secs {
            inc_skip(&mut skipped_reasons, "too_recent");
            continue;
        }

        let pv = proc_snap.check_path(&p);
        if pv.state != ActivityState::Idle {
            inc_skip(&mut skipped_reasons, "process_active_or_unknown");
            continue;
        }

        eligible_entries += 1;
        eligible_bytes = eligible_bytes.saturating_add(size_bytes);

        if dry_run {
            continue;
        }

        if pruned_entries >= max_delete {
            inc_skip(&mut skipped_reasons, "max_delete_limit");
            continue;
        }

        // Anti-TOCTOU re-check immediately before unlinking.
        let Ok(re_meta) = std::fs::symlink_metadata(&p) else {
            inc_skip(&mut skipped_reasons, "toctou_changed");
            continue;
        };
        if re_meta.file_type().is_symlink()
            || re_meta.uid() != my_uid
            || re_meta.dev() != expected_dev
            || re_meta.ino() != meta.ino()
            || re_meta.mtime() != meta.mtime()
            || re_meta.is_dir() != meta.is_dir()
        {
            inc_skip(&mut skipped_reasons, "toctou_changed");
            continue;
        }

        let rm_res = if re_meta.is_dir() {
            if is_empty_fast {
                // Atomic rmdir(2): fails with ENOTEMPTY if any concurrent writer created a child.
                if cfg!(target_os = "macos") && (re_meta.nlink() != 2 || re_meta.len() > 64) {
                    inc_skip(&mut skipped_reasons, "toctou_changed");
                    continue;
                }
                std::fs::remove_dir(&p)
            } else {
                // Re-verify child mtime/size/ownership immediately before recursive removal.
                match measure_small_dir_checked(
                    &p,
                    &re_meta,
                    expected_dev,
                    my_uid,
                    max_entry_bytes,
                ) {
                    SmallDirMeasure::Ok {
                        newest_mtime: re_newest,
                        ..
                    } if re_newest == newest_mtime => std::fs::remove_dir_all(&p),
                    _ => {
                        inc_skip(&mut skipped_reasons, "toctou_changed");
                        continue;
                    }
                }
            }
        } else {
            std::fs::remove_file(&p)
        };

        match rm_res {
            Ok(()) => {
                pruned_entries += 1;
                pruned_bytes = pruned_bytes.saturating_add(size_bytes);
            }
            Err(_) => {
                inc_skip(&mut skipped_reasons, "remove_failed");
            }
        }
    }

    Ok(InodePruneReport {
        dir: resolved_dir,
        dry_run,
        scanned_entries,
        eligible_entries,
        pruned_entries,
        eligible_bytes,
        pruned_bytes,
        skipped_reasons,
    })
}

pub fn render_inode_prune(rep: &InodePruneReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Stale Temp Inode Prune ({}, mode={}):\n",
        rep.dir.display(),
        if rep.dry_run { "dry-run" } else { "applied" }
    ));
    out.push_str(&format!("  scanned_entries:  {}\n", rep.scanned_entries));
    out.push_str(&format!(
        "  eligible_entries: {} ({})\n",
        rep.eligible_entries,
        format_bytes(rep.eligible_bytes)
    ));
    out.push_str(&format!(
        "  pruned_entries:   {} ({})\n",
        rep.pruned_entries,
        format_bytes(rep.pruned_bytes)
    ));
    if !rep.skipped_reasons.is_empty() {
        out.push_str("  skipped_reasons:\n");
        for (reason, count) in &rep.skipped_reasons {
            out.push_str(&format!("    {:28} {}\n", reason, count));
        }
    }
    out
}

enum SmallDirMeasure {
    Ok {
        bytes: u64,
        newest_mtime: i64,
        is_empty: bool,
    },
    Skip(&'static str),
}

/// Bounded serial walk for a candidate temp directory:
/// short-circuits as soon as total size exceeds `max_entry_bytes` or any child
/// violates UID ownership, device boundary, or hard-denied path checks.
fn measure_small_dir_checked(
    root: &Path,
    root_meta: &std::fs::Metadata,
    expected_dev: u64,
    my_uid: u32,
    max_entry_bytes: u64,
) -> SmallDirMeasure {
    let mut total_bytes = 0u64;
    let mut newest_mtime = root_meta.mtime();
    let mut child_count = 0u64;
    let mut stack = vec![root.to_path_buf()];

    while let Some(cur) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            return SmallDirMeasure::Skip("read_dir_failed");
        };
        for entry in rd.flatten() {
            child_count += 1;
            let ep = entry.path();
            if is_hard_denied_path(&ep) {
                return SmallDirMeasure::Skip("hard_denied_path");
            }
            let Ok(meta) = std::fs::symlink_metadata(&ep) else {
                return SmallDirMeasure::Skip("stat_failed");
            };
            if meta.dev() != expected_dev {
                return SmallDirMeasure::Skip("cross_device");
            }
            if meta.uid() != my_uid {
                return SmallDirMeasure::Skip("not_owned_by_uid");
            }
            if meta.mtime() > newest_mtime {
                newest_mtime = meta.mtime();
            }
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(ep);
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(effective_file_bytes(&meta));
                if total_bytes > max_entry_bytes {
                    return SmallDirMeasure::Skip("exceeds_max_bytes");
                }
            }
        }
    }

    SmallDirMeasure::Ok {
        bytes: total_bytes,
        newest_mtime,
        is_empty: child_count == 0,
    }
}

fn effective_file_bytes(meta: &std::fs::Metadata) -> u64 {
    let alloc = meta.blocks().saturating_mul(512);
    if alloc > 0 && alloc < meta.len() {
        alloc
    } else {
        meta.len()
    }
}

fn is_forbidden_prune_dir(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let trimmed = if s.len() > 1 {
        s.trim_end_matches('/')
    } else {
        s.as_ref()
    };
    if DENIED_PRUNE_DIRS.contains(&trimmed) {
        return true;
    }
    is_hard_denied_root(path) || is_hard_denied_path(path)
}

fn build_builtin_excludes() -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for pat in BUILTIN_INODE_EXCLUDES {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    b.build().unwrap_or_else(|_| GlobSet::empty())
}

fn inc_skip(map: &mut BTreeMap<String, usize>, reason: &str) {
    *map.entry(reason.to_string()).or_insert(0) += 1;
}

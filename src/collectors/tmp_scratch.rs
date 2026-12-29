use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::TmpScratchCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::fs::{is_hard_denied_path, measure_directory_serial, sanitize_basename};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Built-in non-overridable temp entry excludes (system sockets, nix builds,
/// ssh/gpg/tmux agents, and APFS code_sign_clone directories whose logical size
/// reflects shared clonefile blocks rather than physical disk usage).
const BUILTIN_TMP_EXCLUDES: &[&str] = &[
    ".X11-unix",
    ".ICE-unix",
    ".font-unix",
    "systemd-private-*",
    "ssh-*",
    "tmux-*",
    "gpg-*",
    "nix-build-*",
    "com.apple.*",
    "*.code_sign_clone*",
    "com.google.Chrome.code_sign_clone*",
    ".wsgc-*",
    "wsgc.*",
];

pub fn collect(
    cfg: &TmpScratchCollectorConfig,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    let my_uid = unsafe { libc::geteuid() };
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let excludes = match build_exclude_globs(&cfg.exclude) {
        Ok(g) => g,
        Err(err) => {
            return CollectorReport {
                name: "tmp_scratch".into(),
                enabled: true,
                ok: false,
                detail: format!("invalid exclude glob: {}", err),
                total_bytes: 0,
                reclaimable_bytes: 0,
                items: Vec::new(),
            };
        }
    };

    let mut dirs_to_scan: Vec<PathBuf> = cfg.dirs.clone();
    if cfg.include_user_tmpdir
        && let Some(user_tmp) = detect_macos_user_tmpdir()
    {
        dirs_to_scan.push(user_tmp);
    }

    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
    let mut items = Vec::new();
    let mut scanned_dirs = 0usize;

    for dir in &dirs_to_scan {
        let Ok(base_meta) = std::fs::symlink_metadata(dir) else {
            continue;
        };
        // /tmp on macOS is a symlink to /private/tmp; resolve top-level dir cleanly.
        let resolved_dir = if base_meta.file_type().is_symlink() {
            match std::fs::canonicalize(dir) {
                Ok(c) => c,
                Err(_) => continue,
            }
        } else {
            match std::fs::canonicalize(dir) {
                Ok(c) => c,
                Err(_) => dir.clone(),
            }
        };
        if !seen_canonical.insert(resolved_dir.clone()) {
            continue;
        }
        let Ok(dir_meta) = std::fs::symlink_metadata(&resolved_dir) else {
            continue;
        };
        if !dir_meta.is_dir() {
            continue;
        }
        let expected_dev = dir_meta.dev();

        let mut tiny_idle_count = 0usize;
        let mut tiny_idle_bytes = 0u64;

        let mut record_entry = |p: PathBuf,
                                name: String,
                                is_dir: bool,
                                size_bytes: u64,
                                newest_mtime: i64| {
            if size_bytes < min_bytes {
                let age_h = ((now.timestamp() - newest_mtime).max(0) as f64) / 3600.0;
                if age_h >= cfg.idle_hours as f64 {
                    tiny_idle_count += 1;
                    tiny_idle_bytes = tiny_idle_bytes.saturating_add(size_bytes.max(4096));
                }
                return;
            }

            let idle_hours = ((now.timestamp() - newest_mtime).max(0) as f64) / 3600.0;
            let mut blocks = Vec::new();
            if idle_hours < cfg.idle_hours as f64 {
                blocks.push(format!(
                    "idle {:.1}h < required {}h",
                    idle_hours, cfg.idle_hours
                ));
            }
            let pv = proc_snap.check_path(&p);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {}", pv.reason));
            }
            let tv = t3_snap.check_path(&p, false);
            if tv.state != ActivityState::Idle {
                blocks.push(format!("t3_code: {}", tv.reason));
            }

            let eligible = blocks.is_empty();
            items.push(CollectorItem {
                id: String::new(),
                collector: "tmp_scratch".into(),
                kind: if is_dir {
                    "tmp_dir".into()
                } else {
                    "tmp_file".into()
                },
                label: format!(
                    "{}/{}",
                    short_tmp_prefix(dir),
                    sanitize_basename(Path::new(&name))
                ),
                path: Some(p.clone()),
                size_bytes,
                reclaimable_bytes: size_bytes,
                idle_hours: Some(idle_hours),
                eligible,
                action: cfg.action,
                prune_op: CollectorPruneOp::RemoveDirChecked {
                    path: p,
                    expected_dev,
                },
                block_reasons: blocks,
            });
        };

        // On macOS, prefer `getattrlistbulk(2)` to enumerate thousands of `$TMPDIR` entries
        // in bulk with zero per-entry `lstat()` and zero `open()`/`readdir()` on empty dirs.
        // Automatically falls back to `std::fs::read_dir` on any error or non-macOS OS.
        #[allow(unused_mut)]
        let mut used_fast_bulk = false;
        #[cfg(target_os = "macos")]
        {
            if let Ok(fast_entries) = crate::fs::fast_list_dir_entries(&resolved_dir) {
                used_fast_bulk = true;
                scanned_dirs += 1;
                for entry in fast_entries {
                    let is_dir = match entry.file_type {
                        crate::fs::FastFileType::Dir => true,
                        crate::fs::FastFileType::File => false,
                        _ => continue,
                    };
                    if excludes.is_match(&entry.name) {
                        continue;
                    }
                    let p = resolved_dir.join(&entry.name);
                    if is_hard_denied_path(&p) || entry.is_mountpoint {
                        continue;
                    }
                    // Verify filesystem boundary without extra syscall when ATTR_CMN_DEVID was returned.
                    if let Some(dev) = entry.dev {
                        if dev != expected_dev {
                            continue;
                        }
                    } else {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                            continue;
                        }
                    }
                    // HARD INVARIANT: strictly inspect ONLY entries owned by the unprivileged wsgc user.
                    if entry.uid != my_uid {
                        continue;
                    }

                    let (size_bytes, newest_mtime) = if is_dir {
                        // APFS `ATTR_DIR_ENTRYCOUNT == 0` identifies empty dirs directly from
                        // the bulk syscall: zero open(), zero lstat(), zero readdir()!
                        if entry.dir_entry_count == Some(0) {
                            (0, entry.mtime_secs)
                        } else {
                            let Ok(stats) = measure_directory_serial(&p, expected_dev) else {
                                continue;
                            };
                            (stats.total_bytes, stats.newest_mtime_secs)
                        }
                    } else if let Some(len) = entry.data_length {
                        let alloc = entry.alloc_size.unwrap_or(0);
                        let b = if alloc > 0 && alloc < len { alloc } else { len };
                        (b, entry.mtime_secs)
                    } else {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        let alloc = meta.blocks().saturating_mul(512);
                        let b = if alloc > 0 && alloc < meta.len() {
                            alloc
                        } else {
                            meta.len()
                        };
                        (b, meta.mtime())
                    };

                    record_entry(p, entry.name, is_dir, size_bytes, newest_mtime);
                }
            }
        }

        if !used_fast_bulk {
            let Ok(entries) = std::fs::read_dir(&resolved_dir) else {
                continue;
            };
            scanned_dirs += 1;

            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if excludes.is_match(&name) || is_hard_denied_path(&p) {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                    continue;
                }
                // HARD INVARIANT: strictly inspect ONLY entries owned by the unprivileged wsgc user.
                if meta.uid() != my_uid {
                    continue;
                }

                let (size_bytes, newest_mtime) = if ft.is_dir() {
                    if cfg!(target_os = "macos") && meta.nlink() == 2 && meta.len() <= 64 {
                        (0, meta.mtime())
                    } else {
                        let Ok(stats) = measure_directory_serial(&p, expected_dev) else {
                            continue;
                        };
                        (stats.total_bytes, stats.newest_mtime_secs)
                    }
                } else {
                    let alloc = meta.blocks().saturating_mul(512);
                    let b = if alloc > 0 && alloc < meta.len() {
                        alloc
                    } else {
                        meta.len()
                    };
                    (b, meta.mtime())
                };

                record_entry(p, name, ft.is_dir(), size_bytes, newest_mtime);
            }
        }

        // Surface inode-bomb temp directories (e.g. >10k stale `.tmp*` dirs in macOS $TMPDIR).
        if tiny_idle_count >= 10_000 {
            items.push(CollectorItem {
                id: String::new(),
                collector: "tmp_scratch".into(),
                kind: "tmp_inode_bloat".into(),
                label: format!(
                    "{}: {} stale small entries (>{}h idle, inode bloat)",
                    short_tmp_prefix(dir),
                    tiny_idle_count,
                    cfg.idle_hours
                ),
                path: Some(resolved_dir.clone()),
                size_bytes: tiny_idle_bytes,
                reclaimable_bytes: tiny_idle_bytes,
                idle_hours: Some(cfg.idle_hours as f64),
                eligible: false,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: bulk inode bloat; prune aged temp entries carefully".into(),
                ],
            });
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.label.cmp(&b.label))
    });
    for item in &mut items {
        item.id = next_collector_id(next_id);
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    CollectorReport {
        name: "tmp_scratch".into(),
        enabled: true,
        ok: true,
        detail: format!(
            "scanned {} tmp dir(s), {} user-owned item(s) >={} MiB",
            scanned_dirs,
            items.len(),
            cfg.min_size_mib
        ),
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

fn detect_macos_user_tmpdir() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    if let Ok(env_tmp) = std::env::var("TMPDIR") {
        let p = PathBuf::from(env_tmp.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(out) = run_cmd_with_timeout(
        "/usr/bin/getconf",
        &["DARWIN_USER_TEMP_DIR"],
        Duration::from_secs(5),
    ) && out.success
    {
        let p = PathBuf::from(out.stdout.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn short_tmp_prefix(dir: &Path) -> String {
    let s = dir.to_string_lossy();
    if s.contains("/var/folders/") {
        "$TMPDIR".to_string()
    } else {
        s.trim_end_matches('/').to_string()
    }
}

fn build_exclude_globs(extra: &[String]) -> std::result::Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for pat in BUILTIN_TMP_EXCLUDES {
        b.add(Glob::new(pat).map_err(|e| e.to_string())?);
    }
    for pat in extra {
        b.add(Glob::new(pat).map_err(|e| e.to_string())?);
    }
    b.build().map_err(|e| e.to_string())
}

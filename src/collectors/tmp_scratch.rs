use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::TmpScratchCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::fs::{is_hard_denied_path, measure_directory, sanitize_basename};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Built-in non-overridable temp entry excludes (system sockets, nix builds, ssh/gpg/tmux agents).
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

    let mut items = Vec::new();
    let mut scanned_dirs = 0usize;

    for dir in &cfg.dirs {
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
            dir.clone()
        };
        let Ok(dir_meta) = std::fs::symlink_metadata(&resolved_dir) else {
            continue;
        };
        if !dir_meta.is_dir() {
            continue;
        }
        let expected_dev = dir_meta.dev();
        let Ok(entries) = std::fs::read_dir(&resolved_dir) else {
            continue;
        };
        scanned_dirs += 1;

        for entry in entries.flatten() {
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
            if !meta.is_dir() && !meta.is_file() {
                continue;
            }

            let (size_bytes, newest_mtime) = if meta.is_dir() {
                let Ok(stats) = measure_directory(&p, expected_dev) else {
                    continue;
                };
                (stats.total_bytes, stats.newest_mtime_secs)
            } else {
                let alloc = meta.blocks().saturating_mul(512);
                let b = if alloc > 0 && alloc < meta.len() {
                    alloc
                } else {
                    meta.len()
                };
                (b, meta.mtime())
            };

            if size_bytes < min_bytes {
                continue;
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
                id: next_collector_id(next_id),
                collector: "tmp_scratch".into(),
                kind: if meta.is_dir() {
                    "tmp_dir".into()
                } else {
                    "tmp_file".into()
                },
                label: format!(
                    "{}/{}",
                    dir.display(),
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
        }
    }

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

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

use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::NixStoreCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ACTIVE_NIX_PROCS: &[&str] = &[
    "nix",
    "nix-build",
    "nix-store",
    "nixos-rebuild",
    "darwin-rebuild",
];

pub fn collect(
    cfg: &NixStoreCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut ok = true;

    let nix_busy = proc_snap.any_process_named(ACTIVE_NIX_PROCS) || has_active_nix_build_tmp();

    // 1. Inspect dead Nix store paths via `nix-store --gc --print-dead` + batched `--query --size`.
    if cfg.scan_dead_paths {
        match inspect_dead_nix_store(Duration::from_secs(cfg.timeout_seconds)) {
            Ok((dead_count, dead_bytes)) => {
                details.push(format!("dead_paths={}", dead_count));
                let mut blocks = Vec::new();
                if nix_busy {
                    blocks.push("active nix build/rebuild detected".into());
                }
                let eligible = dead_bytes > 0 && blocks.is_empty();
                if dead_count > 0 {
                    items.push(CollectorItem {
                        id: next_collector_id(next_id),
                        collector: "nix_store".into(),
                        kind: "nix_dead_store".into(),
                        label: format!("Nix dead store paths ({} paths)", dead_count),
                        path: Some(PathBuf::from("/nix/store")),
                        size_bytes: dead_bytes,
                        reclaimable_bytes: dead_bytes,
                        idle_hours: None,
                        eligible,
                        action: cfg.action,
                        prune_op: CollectorPruneOp::NixStoreGc,
                        block_reasons: blocks,
                    });
                }
            }
            Err(err) => {
                // Missing nix-store binary is informational; timeout/error marks collector not ok.
                if err.contains("No such file") || err.contains("NotFound") {
                    details.push("nix-store not installed".into());
                } else {
                    ok = false;
                    details.push(format!("dead_scan_err={}", err));
                }
            }
        }
    }

    // 2. Count system/user profile generations (informational visibility).
    let gen_count = count_nix_generations();
    if gen_count > 0 {
        details.push(format!("generations={}", gen_count));
    }

    // 3. Measure user Nix eval/tarball cache (`~/.cache/nix`).
    if cfg.scan_user_nix_cache {
        let cache_dir = crate::config::expand_tilde(&PathBuf::from("~/.cache/nix"));
        if cache_dir.is_dir()
            && let Ok(meta) = std::fs::symlink_metadata(&cache_dir)
            && !meta.file_type().is_symlink()
            && let Ok(stats) = measure_directory(&cache_dir, meta.dev())
            && stats.total_bytes >= 32 * 1024 * 1024
        {
            let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
            let req_idle = cfg.cache_idle_hours as f64;
            let mut blocks = Vec::new();
            if nix_busy {
                blocks.push("active nix process detected".into());
            }
            if idle_hours < req_idle {
                blocks.push(format!(
                    "idle {:.1}h < required {}h",
                    idle_hours, cfg.cache_idle_hours
                ));
            }
            let eligible = blocks.is_empty();
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "nix_store".into(),
                kind: "nix_user_cache".into(),
                label: "User Nix eval/tarball cache (~/.cache/nix)".into(),
                path: Some(cache_dir.clone()),
                size_bytes: stats.total_bytes,
                reclaimable_bytes: stats.total_bytes,
                idle_hours: Some(idle_hours),
                eligible,
                action: cfg.action,
                prune_op: CollectorPruneOp::RemoveDirChecked {
                    path: cache_dir,
                    expected_dev: meta.dev(),
                },
                block_reasons: blocks,
            });
        }
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    CollectorReport {
        name: "nix_store".into(),
        enabled: true,
        ok,
        detail: if details.is_empty() {
            "ok".into()
        } else {
            details.join(", ")
        },
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

fn inspect_dead_nix_store(timeout: Duration) -> std::result::Result<(usize, u64), String> {
    let nix_store_bin = resolve_nix_store_bin();
    let out = run_cmd_with_timeout(&nix_store_bin, &["--gc", "--print-dead"], timeout)?;
    if !out.success {
        return Err(format!(
            "nix-store --gc --print-dead failed: {}",
            out.stderr.trim()
        ));
    }

    let paths: Vec<&str> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("/nix/store/"))
        .collect();
    if paths.is_empty() {
        return Ok((0, 0));
    }

    let mut total_bytes = 0u64;
    for chunk in paths.chunks(500) {
        let mut args = Vec::with_capacity(chunk.len() + 2);
        args.push("--query");
        args.push("--size");
        args.extend_from_slice(chunk);
        if let Ok(q) = run_cmd_with_timeout(&nix_store_bin, &args, timeout)
            && q.success
        {
            for line in q.stdout.lines() {
                if let Ok(sz) = line.trim().parse::<u64>() {
                    total_bytes = total_bytes.saturating_add(sz);
                }
            }
        }
    }

    Ok((paths.len(), total_bytes))
}

fn resolve_nix_store_bin() -> String {
    for cand in [
        "/run/current-system/sw/bin/nix-store",
        "/nix/var/nix/profiles/default/bin/nix-store",
    ] {
        if Path::new(cand).is_file() {
            return cand.to_string();
        }
    }
    "nix-store".to_string()
}

fn has_active_nix_build_tmp() -> bool {
    let Ok(entries) = std::fs::read_dir("/tmp") else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("nix-build-")
    })
}

fn count_nix_generations() -> usize {
    let Ok(entries) = std::fs::read_dir("/nix/var/nix/profiles") else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let s = e.file_name().to_string_lossy().into_owned();
            s.starts_with("system-") && s.ends_with("-link")
        })
        .count()
}

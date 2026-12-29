use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::NixStoreCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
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
    let timeout = Duration::from_secs(cfg.timeout_seconds);

    // 1. Inspect dead Nix store paths via `nix-store --gc --print-dead` + batched `--query --size`.
    if cfg.scan_dead_paths {
        match inspect_dead_nix_store(timeout) {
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
                if err.contains("No such file") || err.contains("NotFound") {
                    details.push("nix-store not installed".into());
                } else {
                    ok = false;
                    details.push(format!("dead_scan_err={}", err));
                }
            }
        }
    }

    // 2. Generation-aware exclusive closure accounting: how many bytes are exclusively pinned
    // by system/user generations older than `keep_generations` and `generation_min_age_days`?
    let gen_families = collect_profile_generation_families();
    let total_gens: usize = gen_families.iter().map(|(_, v)| v.len()).sum();
    if total_gens > 0 {
        details.push(format!("generations={}", total_gens));
    }
    if cfg.scan_old_generations && total_gens > 0 {
        match inspect_old_generations_exclusive_bytes(
            &gen_families,
            now,
            cfg.keep_generations,
            cfg.generation_min_age_days,
            timeout,
        ) {
            Ok((old_gen_count, exclusive_paths, exclusive_bytes)) => {
                if old_gen_count > 0 {
                    details.push(format!("old_gens={}", old_gen_count));
                }
                if exclusive_bytes > 0 {
                    items.push(CollectorItem {
                        id: next_collector_id(next_id),
                        collector: "nix_store".into(),
                        kind: "nix_old_generations".into(),
                        label: format!(
                            "Exclusive bytes pinned by {} old generation(s) (>{} kept / >{}d; {} store paths)",
                            old_gen_count, cfg.keep_generations, cfg.generation_min_age_days, exclusive_paths
                        ),
                        path: Some(PathBuf::from("/nix/var/nix/profiles")),
                        size_bytes: exclusive_bytes,
                        reclaimable_bytes: exclusive_bytes,
                        idle_hours: None,
                        // Deleting system generations requires root/sudo, so keep report-only!
                        eligible: false,
                        action: crate::config::CollectorAction::Report,
                        prune_op: CollectorPruneOp::None,
                        block_reasons: vec![
                            "report-only: prune old system generations explicitly (sudo nix-env --delete-generations + nix-store --gc)".into(),
                        ],
                    });
                }
            }
            Err(err) => {
                details.push(format!("old_gen_scan={}", err));
            }
        }
    }

    // 3. Stale / broken auto GC roots in /nix/var/nix/gcroots/auto.
    if cfg.scan_stale_gcroots {
        let (total_auto, broken_auto, stale_workspace_auto) =
            inspect_auto_gcroots(now, cfg.generation_min_age_days);
        if total_auto > 0 {
            details.push(format!(
                "auto_gcroots={} (broken={}, stale_result={})",
                total_auto, broken_auto, stale_workspace_auto
            ));
        }
    }

    // 4. Measure user Nix eval/tarball cache (`~/.cache/nix`).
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

    let paths: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("/nix/store/"))
        .map(ToOwned::to_owned)
        .collect();
    if paths.is_empty() {
        return Ok((0, 0));
    }
    let total_bytes = query_store_paths_size(&nix_store_bin, &paths, timeout);
    Ok((paths.len(), total_bytes))
}

#[derive(Debug, Clone)]
struct GenLink {
    num: u64,
    mtime_secs: i64,
    store_target: PathBuf,
}

fn collect_profile_generation_families() -> Vec<(String, Vec<GenLink>)> {
    let mut families = Vec::new();

    // System profile links (/nix/var/nix/profiles/system-N-link)
    let sys_links = collect_links_in_dir(Path::new("/nix/var/nix/profiles"), "system-");
    if !sys_links.is_empty() {
        families.push(("system".into(), sys_links));
    }

    // Per-user legacy profiles (/nix/var/nix/profiles/per-user/*/profile-N-link)
    if let Ok(users) = std::fs::read_dir("/nix/var/nix/profiles/per-user") {
        for u in users.flatten() {
            let links = collect_links_in_dir(&u.path(), "profile-");
            if !links.is_empty() {
                families.push((
                    format!("per-user:{}", u.file_name().to_string_lossy()),
                    links,
                ));
            }
        }
    }

    // XDG user profile (~/.local/state/nix/profiles/profile-N-link)
    let xdg_dir = crate::config::expand_tilde(&PathBuf::from("~/.local/state/nix/profiles"));
    let xdg_links = collect_links_in_dir(&xdg_dir, "profile-");
    if !xdg_links.is_empty() {
        families.push(("user-xdg".into(), xdg_links));
    }

    families
}

fn collect_links_in_dir(dir: &Path, prefix: &str) -> Vec<GenLink> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix(prefix).and_then(|s| s.strip_suffix("-link")) else {
            continue;
        };
        let Ok(num) = rest.parse::<u64>() else {
            continue;
        };
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let Ok(target) = std::fs::canonicalize(&p) else {
            continue;
        };
        if target.starts_with("/nix/store/") {
            out.push(GenLink {
                num,
                mtime_secs: meta.mtime(),
                store_target: target,
            });
        }
    }
    // Sort newest generation first.
    out.sort_by(|a, b| b.num.cmp(&a.num));
    out
}

fn inspect_old_generations_exclusive_bytes(
    families: &[(String, Vec<GenLink>)],
    now: DateTime<Utc>,
    keep_generations: usize,
    min_age_days: u64,
    timeout: Duration,
) -> std::result::Result<(usize, usize, u64), String> {
    let min_age_secs = (min_age_days * 86400) as i64;
    let mut keep_targets: Vec<String> = Vec::new();
    let mut old_targets: Vec<String> = Vec::new();
    let mut old_gen_count = 0usize;

    for (_family, links) in families {
        for (idx, link) in links.iter().enumerate() {
            let age_secs = now.timestamp().saturating_sub(link.mtime_secs);
            if idx < keep_generations || age_secs < min_age_secs {
                keep_targets.push(link.store_target.to_string_lossy().into_owned());
            } else {
                old_gen_count += 1;
                old_targets.push(link.store_target.to_string_lossy().into_owned());
            }
        }
    }

    if old_targets.is_empty() {
        return Ok((0, 0, 0));
    }

    keep_targets.sort();
    keep_targets.dedup();
    old_targets.sort();
    old_targets.dedup();

    let nix_store_bin = resolve_nix_store_bin();
    let keep_closure = query_requisites(&nix_store_bin, &keep_targets, timeout)?;
    let old_closure = query_requisites(&nix_store_bin, &old_targets, timeout)?;

    let exclusive: Vec<String> = old_closure
        .into_iter()
        .filter(|p| !keep_closure.contains(p))
        .collect();
    if exclusive.is_empty() {
        return Ok((old_gen_count, 0, 0));
    }

    let bytes = query_store_paths_size(&nix_store_bin, &exclusive, timeout);
    Ok((old_gen_count, exclusive.len(), bytes))
}

fn query_requisites(
    nix_store_bin: &str,
    roots: &[String],
    timeout: Duration,
) -> std::result::Result<HashSet<String>, String> {
    let mut set = HashSet::new();
    for chunk in roots.chunks(64) {
        let mut args = Vec::with_capacity(chunk.len() + 2);
        args.push("--query");
        args.push("--requisites");
        for r in chunk {
            args.push(r.as_str());
        }
        let out = run_cmd_with_timeout(nix_store_bin, &args, timeout)?;
        if !out.success {
            return Err(format!("nix-store --query --requisites failed: {}", out.stderr.trim()));
        }
        for line in out.stdout.lines() {
            let t = line.trim();
            if t.starts_with("/nix/store/") {
                set.insert(t.to_string());
            }
        }
    }
    Ok(set)
}

fn query_store_paths_size(nix_store_bin: &str, paths: &[String], timeout: Duration) -> u64 {
    let mut total_bytes = 0u64;
    for chunk in paths.chunks(500) {
        let mut args = Vec::with_capacity(chunk.len() + 2);
        args.push("--query");
        args.push("--size");
        for p in chunk {
            args.push(p.as_str());
        }
        if let Ok(q) = run_cmd_with_timeout(nix_store_bin, &args, timeout)
            && q.success
        {
            for line in q.stdout.lines() {
                if let Ok(sz) = line.trim().parse::<u64>() {
                    total_bytes = total_bytes.saturating_add(sz);
                }
            }
        }
    }
    total_bytes
}

fn inspect_auto_gcroots(now: DateTime<Utc>, min_age_days: u64) -> (usize, usize, usize) {
    let Ok(entries) = std::fs::read_dir("/nix/var/nix/gcroots/auto") else {
        return (0, 0, 0);
    };
    let min_age_secs = (min_age_days * 86400) as i64;
    let mut total = 0usize;
    let mut broken = 0usize;
    let mut stale_workspace = 0usize;

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        total += 1;
        let Ok(target) = std::fs::read_link(&p) else {
            broken += 1;
            continue;
        };
        if !target.exists() {
            broken += 1;
            continue;
        }
        let s = target.to_string_lossy();
        if !s.starts_with("/nix/var/nix/profiles/") {
            let age = now.timestamp().saturating_sub(meta.mtime());
            if age >= min_age_secs {
                stale_workspace += 1;
            }
        }
    }

    (total, broken, stale_workspace)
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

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

const MAX_STALE_GCROOTS_ATTRIBUTION: usize = 40;
const STALE_GCROOT_MIN_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleAutoGcroot {
    pub symlink_target_path: PathBuf,
    pub resolved_store_path: String,
    pub age_days: u64,
}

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

    // 3. Stale / broken auto GC roots in /nix/var/nix/gcroots/auto + exclusive-closure attribution.
    if cfg.scan_stale_gcroots {
        let auto = inspect_auto_gcroots_in_dir(
            Path::new("/nix/var/nix/gcroots/auto"),
            now,
            cfg.generation_min_age_days,
        );
        if auto.total > 0 {
            details.push(format!(
                "auto_gcroots={} (broken={}, stale_result={})",
                auto.total,
                auto.broken,
                auto.stale.len()
            ));
        }
        if !auto.stale.is_empty() {
            match attribute_stale_auto_gcroots(
                &gen_families,
                &auto.fresh_store_paths,
                &auto.stale,
                timeout,
                next_id,
            ) {
                Ok(mut stale_items) => {
                    items.append(&mut stale_items);
                }
                Err(err) => {
                    details.push(format!("stale_gcroot_scan={}", err));
                }
            }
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

#[derive(Debug, Clone, Default)]
struct AutoGcrootsSummary {
    total: usize,
    broken: usize,
    fresh_store_paths: Vec<String>,
    stale: Vec<StaleAutoGcroot>,
}

/// Pure helper: compute sorted store paths in `candidate_closure` that are NOT in `keep_closure`.
pub fn compute_exclusive_closure_paths(
    candidate_closure: &HashSet<String>,
    keep_closure: &HashSet<String>,
) -> Vec<String> {
    let mut exclusive: Vec<String> = candidate_closure
        .iter()
        .filter(|p| !keep_closure.contains(*p))
        .cloned()
        .collect();
    exclusive.sort();
    exclusive
}

/// Pure helper: select up to `max_targets` oldest stale auto-gcroots with unique resolved store paths.
pub fn select_stale_gcroot_targets(
    stale_gcroots: &[StaleAutoGcroot],
    max_targets: usize,
) -> Vec<StaleAutoGcroot> {
    let mut sorted = stale_gcroots.to_vec();
    sorted.sort_by(|a, b| {
        b.age_days
            .cmp(&a.age_days)
            .then_with(|| a.symlink_target_path.cmp(&b.symlink_target_path))
            .then_with(|| a.resolved_store_path.cmp(&b.resolved_store_path))
    });

    let mut seen_store_paths: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(max_targets.min(sorted.len()));
    for item in sorted {
        if out.len() >= max_targets {
            break;
        }
        if seen_store_paths.insert(item.resolved_store_path.clone()) {
            out.push(item);
        }
    }
    out
}

/// Normalize any path inside `/nix/store/<entry>/...` to its top-level `/nix/store/<entry>` root.
pub fn extract_store_root_path(path: &Path) -> Option<String> {
    let rest = path.strip_prefix("/nix/store").ok()?;
    let first = rest.components().next()?;
    match first {
        std::path::Component::Normal(name) => {
            let s = name.to_str()?;
            if s.is_empty() {
                None
            } else {
                Some(format!("/nix/store/{}", s))
            }
        }
        _ => None,
    }
}

fn attribute_stale_auto_gcroots(
    gen_families: &[(String, Vec<GenLink>)],
    fresh_store_paths: &[String],
    stale_gcroots: &[StaleAutoGcroot],
    timeout: Duration,
    next_id: &mut usize,
) -> std::result::Result<Vec<CollectorItem>, String> {
    let selected = select_stale_gcroot_targets(stale_gcroots, MAX_STALE_GCROOTS_ATTRIBUTION);
    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let mut keep_roots: Vec<String> = Vec::new();
    for (_family, links) in gen_families {
        for link in links {
            let store_root = extract_store_root_path(&link.store_target)
                .unwrap_or_else(|| link.store_target.to_string_lossy().into_owned());
            keep_roots.push(store_root);
        }
    }
    keep_roots.extend(fresh_store_paths.iter().cloned());
    keep_roots.sort();
    keep_roots.dedup();

    let nix_store_bin = resolve_nix_store_bin();
    let keep_closure = if keep_roots.is_empty() {
        HashSet::new()
    } else {
        query_requisites(&nix_store_bin, &keep_roots, timeout)?
    };

    let mut attributed: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
    for stale in selected {
        let stale_closure = match query_requisites(
            &nix_store_bin,
            std::slice::from_ref(&stale.resolved_store_path),
            timeout,
        ) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let exclusive = compute_exclusive_closure_paths(&stale_closure, &keep_closure);
        if exclusive.is_empty() {
            continue;
        }
        let exclusive_bytes = query_store_paths_size(&nix_store_bin, &exclusive, timeout);
        if exclusive_bytes >= STALE_GCROOT_MIN_BYTES {
            attributed.push((stale, exclusive.len(), exclusive_bytes));
        }
    }

    attributed.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.symlink_target_path.cmp(&b.0.symlink_target_path))
    });

    let mut items = Vec::with_capacity(attributed.len());
    for (stale, exclusive_paths_count, exclusive_bytes) in attributed {
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "nix_store".into(),
            kind: "nix_stale_gcroot".into(),
            label: format!(
                "Stale Nix result gcroot (age {}d; remove symlink + nix-store --gc)",
                stale.age_days
            ),
            path: Some(stale.symlink_target_path.clone()),
            size_bytes: exclusive_bytes,
            reclaimable_bytes: exclusive_bytes,
            idle_hours: Some((stale.age_days as f64) * 24.0),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: pins {} exclusive store path(s); remove '{}' and run nix-store --gc",
                exclusive_paths_count,
                stale.symlink_target_path.display()
            )],
        });
    }

    Ok(items)
}

fn inspect_auto_gcroots_in_dir(
    auto_dir: &Path,
    now: DateTime<Utc>,
    min_age_days: u64,
) -> AutoGcrootsSummary {
    let Ok(entries) = std::fs::read_dir(auto_dir) else {
        return AutoGcrootsSummary::default();
    };
    let min_age_secs = (min_age_days * 86400) as i64;
    let mut summary = AutoGcrootsSummary::default();

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        summary.total += 1;
        let Ok(target) = std::fs::read_link(&p) else {
            summary.broken += 1;
            continue;
        };
        if !target.exists() {
            summary.broken += 1;
            continue;
        }
        let s = target.to_string_lossy();
        if s.starts_with("/nix/var/nix/profiles/") {
            continue;
        }
        let resolved_store_path = std::fs::canonicalize(&target)
            .ok()
            .and_then(|c| extract_store_root_path(&c));

        let newest_mtime = std::fs::symlink_metadata(&target)
            .map(|tm| meta.mtime().max(tm.mtime()))
            .unwrap_or(meta.mtime());
        let age = now.timestamp().saturating_sub(newest_mtime);
        if age >= min_age_secs {
            if let Some(store_path) = resolved_store_path {
                summary.stale.push(StaleAutoGcroot {
                    symlink_target_path: target,
                    resolved_store_path: store_path,
                    age_days: (age / 86_400) as u64,
                });
            }
        } else if let Some(store_path) = resolved_store_path {
            summary.fresh_store_paths.push(store_path);
        }
    }

    summary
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_exclusive_closure_paths_subtracts_keep_closure() {
        let keep: HashSet<String> = [
            "/nix/store/aaaa-glibc",
            "/nix/store/bbbb-gcc-lib",
            "/nix/store/cccc-bash",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let stale: HashSet<String> = [
            "/nix/store/aaaa-glibc",
            "/nix/store/dddd-old-sdk",
            "/nix/store/eeee-old-app",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let exclusive = compute_exclusive_closure_paths(&stale, &keep);
        assert_eq!(
            exclusive,
            vec![
                "/nix/store/dddd-old-sdk".to_string(),
                "/nix/store/eeee-old-app".to_string(),
            ]
        );

        // Fully covered by keep_closure -> empty exclusive set.
        let covered: HashSet<String> = ["/nix/store/aaaa-glibc", "/nix/store/cccc-bash"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(compute_exclusive_closure_paths(&covered, &keep).is_empty());
    }

    #[test]
    fn select_stale_gcroot_targets_dedups_store_paths_sorts_oldest_first_and_caps() {
        let mut gcroots = Vec::new();
        // Two symlinks pointing to the same store path: should keep the older one (90d).
        gcroots.push(StaleAutoGcroot {
            symlink_target_path: PathBuf::from("/home/u/proj-b/result"),
            resolved_store_path: "/nix/store/shared-target".into(),
            age_days: 30,
        });
        gcroots.push(StaleAutoGcroot {
            symlink_target_path: PathBuf::from("/home/u/proj-a/result"),
            resolved_store_path: "/nix/store/shared-target".into(),
            age_days: 90,
        });
        for i in 0..50u64 {
            gcroots.push(StaleAutoGcroot {
                symlink_target_path: PathBuf::from(format!("/home/u/p{}/result", i)),
                resolved_store_path: format!("/nix/store/{:04}-pkg", i),
                age_days: 15 + i,
            });
        }

        let selected = select_stale_gcroot_targets(&gcroots, MAX_STALE_GCROOTS_ATTRIBUTION);
        assert_eq!(selected.len(), MAX_STALE_GCROOTS_ATTRIBUTION);
        assert_eq!(selected[0].age_days, 90);
        assert_eq!(
            selected[0].symlink_target_path,
            PathBuf::from("/home/u/proj-a/result")
        );
        assert_eq!(
            selected
                .iter()
                .filter(|s| s.resolved_store_path == "/nix/store/shared-target")
                .count(),
            1
        );
        assert!(selected.windows(2).all(|w| w[0].age_days >= w[1].age_days));
    }

    #[test]
    fn extract_store_root_path_handles_store_roots_subpaths_and_non_store() {
        assert_eq!(
            extract_store_root_path(Path::new("/nix/store/abc123-my-pkg")),
            Some("/nix/store/abc123-my-pkg".to_string())
        );
        assert_eq!(
            extract_store_root_path(Path::new("/nix/store/abc123-my-pkg/bin/tool")),
            Some("/nix/store/abc123-my-pkg".to_string())
        );
        assert_eq!(extract_store_root_path(Path::new("/nix/store")), None);
        assert_eq!(extract_store_root_path(Path::new("/home/user/result")), None);
    }
}

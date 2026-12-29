pub mod explain;

use crate::config::project::ProjectConfig;
use crate::config::{ArtifactClass, ClassAction, Policy, RootConfig, RootKind};
use crate::detectors::external_queue::ExternalQueuesSnapshot;
use crate::detectors::git;
use crate::detectors::lease::LeaseStore;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::detectors::{ActivityState, DetectorHealth, DetectorVerdict, aggregate_verdicts};
use crate::error::Result;
use crate::fs::volume::{VolumeStatus, inspect_volume};
use crate::fs::{
    DEFAULT_DIR_CACHE_COLD_IDLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache, DirStats,
    FileIdentity, git_worktree_mtimes, is_hard_denied_path, measure_directory_cached,
    sanitize_basename,
};
use chrono::{DateTime, Utc};
use jwalk::rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub root: String,
    pub volume: String,
    pub path: PathBuf,
    pub sanitized_name: String,
    pub class: ArtifactClass,
    pub identity: FileIdentity,
    pub stats: DirStats,
    pub idle_hours: f64,
    pub required_idle_hours: u64,
    pub intended_action: ClassAction,
    pub eligible: bool,
    pub verdicts: Vec<DetectorVerdict>,
    pub block_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootSummary {
    pub name: String,
    pub volume: String,
    pub path: PathBuf,
    pub skipped_reason: Option<String>,
    pub total_candidate_bytes: u64,
    pub reclaimable_bytes: u64,
    pub unknown_large_bytes: u64,
    pub budget_bytes: Option<u64>,
    pub over_budget: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub schema: u32,
    pub plan_id: String,
    pub created_at: DateTime<Utc>,
    pub mode: crate::config::Mode,
    pub ups_blocked: bool,
    pub timing_lease_veto: Option<String>,
    pub detectors: Vec<DetectorHealth>,
    pub volumes: BTreeMap<String, VolumeStatus>,
    pub roots: Vec<RootSummary>,
    pub candidates: Vec<Candidate>,
    #[serde(default)]
    pub collectors: Vec<crate::collectors::CollectorReport>,
    #[serde(default)]
    pub radar: crate::radar::RadarReport,
    #[serde(default)]
    pub provenance: crate::provenance::ProvenanceSummary,
}

pub fn build_plan(policy: &Policy) -> Result<Plan> {
    build_plan_with_profile(policy, crate::collectors::ScanProfile::Full)
}

pub fn build_plan_with_profile(
    policy: &Policy,
    profile: crate::collectors::ScanProfile,
) -> Result<Plan> {
    let now = Utc::now();
    let plan_id = format!("plan-{}", now.format("%Y%m%dT%H%M%SZ"));

    let ups_blocked = policy.ups_sentinels.iter().any(|p| p.exists());

    // Capture all detector snapshots up front.
    let t3_snap = T3Snapshot::load(&policy.t3);
    let proc_snap = ProcessSnapshot::capture();
    let lease_store = LeaseStore::load(&policy.state_dir);
    let ext_queues = ExternalQueuesSnapshot::load_all(&policy.external_queues);
    let dir_cache = crate::fs::DirSizeCache::open_optional(&policy.state_dir);

    let timing_lease_veto = ext_queues.timing_lease_veto();

    let mut detectors = vec![t3_snap.health(), proc_snap.health(), lease_store.health()];
    detectors.extend(ext_queues.health());

    let mut volumes = BTreeMap::new();
    for (vname, vcfg) in &policy.volumes {
        volumes.insert(vname.clone(), inspect_volume(vname, vcfg)?);
    }

    let mut roots_summary = Vec::new();
    let mut candidates = Vec::new();

    for (rname, rcfg) in &policy.roots {
        let vol = &volumes[&rcfg.volume];
        if !vol.mounted || !vol.uuid_matched {
            roots_summary.push(RootSummary {
                name: rname.clone(),
                volume: rcfg.volume.clone(),
                path: rcfg.path.clone(),
                skipped_reason: vol
                    .reason
                    .clone()
                    .or_else(|| Some("volume unavailable or UUID mismatch".into())),
                total_candidate_bytes: 0,
                reclaimable_bytes: 0,
                unknown_large_bytes: 0,
                budget_bytes: rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024),
                over_budget: false,
            });
            continue;
        }
        if !rcfg.path.is_dir() {
            roots_summary.push(RootSummary {
                name: rname.clone(),
                volume: rcfg.volume.clone(),
                path: rcfg.path.clone(),
                skipped_reason: Some(format!(
                    "root directory {} does not exist",
                    rcfg.path.display()
                )),
                total_candidate_bytes: 0,
                reclaimable_bytes: 0,
                unknown_large_bytes: 0,
                budget_bytes: rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024),
                over_budget: false,
            });
            continue;
        }

        let expected_dev = match std::fs::symlink_metadata(&rcfg.path) {
            Ok(m) if !m.file_type().is_symlink() => m.dev(),
            _ => {
                roots_summary.push(RootSummary {
                    name: rname.clone(),
                    volume: rcfg.volume.clone(),
                    path: rcfg.path.clone(),
                    skipped_reason: Some("root path is a symlink or unreadable".into()),
                    total_candidate_bytes: 0,
                    reclaimable_bytes: 0,
                    unknown_large_bytes: 0,
                    budget_bytes: rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024),
                    over_budget: false,
                });
                continue;
            }
        };

        let root_cands = scan_root(
            policy,
            rname,
            rcfg,
            expected_dev,
            now,
            &t3_snap,
            &proc_snap,
            &lease_store,
            &ext_queues,
            dir_cache.as_ref(),
        )?;

        let total_candidate_bytes: u64 = root_cands.iter().map(|c| c.stats.total_bytes).sum();
        let reclaimable_bytes: u64 = root_cands
            .iter()
            .filter(|c| c.eligible && c.intended_action != ClassAction::Report)
            .map(|c| c.stats.total_bytes)
            .sum();
        let unknown_large_bytes: u64 = root_cands
            .iter()
            .filter(|c| c.class == ArtifactClass::UnknownLarge)
            .map(|c| c.stats.total_bytes)
            .sum();
        let budget_bytes = rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024);
        let over_budget = budget_bytes
            .map(|b| total_candidate_bytes > b)
            .unwrap_or(false);

        roots_summary.push(RootSummary {
            name: rname.clone(),
            volume: rcfg.volume.clone(),
            path: rcfg.path.clone(),
            skipped_reason: None,
            total_candidate_bytes,
            reclaimable_bytes,
            unknown_large_bytes,
            budget_bytes,
            over_budget,
        });

        candidates.extend(root_cands);
    }

    // Sort deterministically: largest first, then path asc, then class asc, and assign
    // deterministic sequential candidate IDs (`cand_0001..`) AFTER parallel scanning.
    candidates.sort_by(|a, b| {
        b.stats
            .total_bytes
            .cmp(&a.stats.total_bytes)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.class.cmp(&b.class))
    });
    for (idx, cand) in candidates.iter_mut().enumerate() {
        cand.id = format!("cand_{:04}", idx + 1);
    }

    // Run opt-in tool-native system collectors in parallel (100% read-only during planning).
    let collectors =
        crate::collectors::collect_all_with_profile(policy, now, &t3_snap, &proc_snap, profile);

    // Collect paths already covered by collectors so `radar` never double-counts them.
    let mut covered_paths: Vec<PathBuf> = Vec::new();
    for col in &collectors {
        if col.name == "dedup" {
            continue;
        }
        for item in &col.items {
            if let Some(ref p) = item.path {
                covered_paths.push(p.clone());
            }
        }
    }
    let radar = match profile {
        crate::collectors::ScanProfile::Full => {
            crate::radar::scan_radar_cached(policy, now, &t3_snap, &covered_paths, true)
        }
        crate::collectors::ScanProfile::Fast => crate::radar::RadarReport {
            enabled: false,
            min_size_gib: policy.radar.min_size_gib,
            zones: Vec::new(),
            entries: Vec::new(),
        },
    };
    if let Some(ref dc) = dir_cache {
        dc.prune_stale(now.timestamp());
    }

    let mut plan = Plan {
        schema: 1,
        plan_id,
        created_at: now,
        mode: policy.mode,
        ups_blocked,
        timing_lease_veto,
        detectors,
        volumes,
        roots: roots_summary,
        candidates,
        collectors,
        radar,
        provenance: crate::provenance::ProvenanceSummary::default(),
    };

    if policy.provenance.enabled {
        plan.provenance = crate::provenance::record_and_analyze(
            policy,
            &plan,
            now,
            &t3_snap,
            &proc_snap,
            &lease_store,
        )?;
    }

    Ok(plan)
}

#[allow(clippy::too_many_arguments)]
fn scan_root(
    policy: &Policy,
    root_name: &str,
    rcfg: &RootConfig,
    expected_dev: u64,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
    ext_queues: &ExternalQueuesSnapshot,
    dir_cache: Option<&DirSizeCache>,
) -> Result<Vec<Candidate>> {
    let entries = match std::fs::read_dir(&rcfg.path) {
        Ok(e) => e,
        Err(_) => return Ok(Vec::new()),
    };

    let queue_min_idle = ext_queues.min_idle_hours_for_root(root_name);
    let unknown_threshold_bytes = policy.unknown_large_mib * 1024 * 1024;

    // Collect top-level project/worktree directories. For `RootKind::Worktrees`,
    // support both flat `<root>/<wt>` and T3's nested `<root>/<project>/<wt>` layout.
    let mut scan_dirs: Vec<(PathBuf, String)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if rcfg.kind == RootKind::Worktrees && !p.join(".git").exists() {
            if let Ok(sub_entries) = std::fs::read_dir(&p) {
                for sub in sub_entries.flatten() {
                    let sp = sub.path();
                    if let Ok(sm) = std::fs::symlink_metadata(&sp)
                        && sm.is_dir()
                        && !sm.file_type().is_symlink()
                        && sm.dev() == expected_dev
                    {
                        let sname = format!("{}/{}", name, sub.file_name().to_string_lossy());
                        scan_dirs.push((sp, sname));
                    }
                }
            }
        } else {
            scan_dirs.push((p, name));
        }
    }

    let scan_one = |(proj_dir, dir_name): &(PathBuf, String)| -> Result<Vec<Candidate>> {
        let mut out = Vec::new();
        if dir_name == &policy.quarantine.dir_name || is_hard_denied_path(proj_dir) {
            return Ok(out);
        }
        if !rcfg.opt_in_subdirs.is_empty() && !rcfg.opt_in_subdirs.iter().any(|o| o == dir_name) {
            return Ok(out);
        }

        let proj_cfg = if rcfg.allow_project_config {
            ProjectConfig::load_optional(proj_dir).ok().flatten()
        } else {
            None
        };
        let eff = ProjectConfig::tighten(proj_cfg.as_ref(), &rcfg.protect, &rcfg.classes)?;

        // If the entire project dir is protected by host/project glob, skip it.
        if eff.protect_globs.is_match(dir_name) {
            return Ok(out);
        }

        let is_linked_wt = rcfg.kind == RootKind::Worktrees || proj_dir.join(".git").is_file();

        // 1. Discover marker-verified regenerable build caches inside this project/worktree.
        let cache_class = if is_linked_wt {
            ArtifactClass::WorktreeDehydrate
        } else {
            ArtifactClass::BuildCache
        };

        let mut discovered_any = false;
        let cache_dirs = find_verified_build_caches(proj_dir, expected_dev);
        for cache_path in cache_dirs {
            let rel = cache_path
                .strip_prefix(proj_dir)
                .unwrap_or(&cache_path)
                .to_string_lossy();
            if eff.protect_globs.is_match(rel.as_ref()) || is_hard_denied_path(&cache_path) {
                continue;
            }
            discovered_any = true;
            let cp = rcfg.classes.get(&cache_class);
            let enabled = cp.map(|c| c.enabled).unwrap_or(false) && !eff.build_cache_disabled;
            let req_idle = cp
                .map(|c| c.idle_hours)
                .unwrap_or(48)
                .max(eff.build_cache_idle_hours)
                .max(queue_min_idle);
            let action = if enabled {
                cp.map(|c| c.action).unwrap_or(ClassAction::Report)
            } else {
                ClassAction::Report
            };

            if let Ok(cand) = evaluate_candidate(
                root_name,
                &rcfg.volume,
                &cache_path,
                proj_dir,
                cache_class,
                expected_dev,
                now,
                req_idle,
                action,
                enabled,
                false,
                rcfg.require_lease,
                false,
                t3_snap,
                proc_snap,
                lease_store,
                ext_queues,
                dir_cache,
                None,
            ) {
                out.push(cand);
            }
        }

        // 1b. Universal repo-local AI worktree pool discovery (.codex-worktrees, .worktrees,
        // .claude/worktrees, *-worktrees, *_worktrees) inside normal project roots!
        let mut discovered_pools: Vec<PathBuf> = Vec::new();
        if !is_linked_wt {
            for pool_dir in find_repo_worktree_pools(proj_dir, expected_dev) {
                let rel_pool = pool_dir
                    .strip_prefix(proj_dir)
                    .unwrap_or(&pool_dir)
                    .to_string_lossy();
                if eff.protect_globs.is_match(rel_pool.as_ref()) || is_hard_denied_path(&pool_dir) {
                    continue;
                }
                discovered_pools.push(pool_dir.clone());
                let wt_prune_cp = rcfg.classes.get(&ArtifactClass::WorktreePrune);
                let wt_prune_enabled = wt_prune_cp.map(|c| c.enabled).unwrap_or(false);
                let wt_prune_idle = wt_prune_cp
                    .map(|c| c.idle_hours)
                    .unwrap_or(336)
                    .max(queue_min_idle);
                let wt_prune_action = if wt_prune_enabled {
                    wt_prune_cp.map(|c| c.action).unwrap_or(ClassAction::Report)
                } else {
                    ClassAction::Report
                };

                let mut wt_dirs: Vec<PathBuf> = Vec::new();
                if let Ok(wt_entries) = std::fs::read_dir(&pool_dir) {
                    for wte in wt_entries.flatten() {
                        let wt_dir = wte.path();
                        if is_same_dev_dir(&wt_dir, expected_dev) && !is_hard_denied_path(&wt_dir) {
                            wt_dirs.push(wt_dir);
                        }
                    }
                }

                let eval_wt = |wt_dir: &PathBuf| -> (Vec<Candidate>, u64, bool) {
                    let mut local_cands = Vec::new();
                    let mut wt_cache_bytes = 0u64;
                    let mut local_captured = 0u64;
                    let mut local_discovered = false;

                    for wt_cache in find_verified_build_caches(wt_dir, expected_dev) {
                        local_discovered = true;
                        let cp = rcfg.classes.get(&ArtifactClass::WorktreeDehydrate);
                        let enabled =
                            cp.map(|c| c.enabled).unwrap_or(false) && !eff.build_cache_disabled;
                        let req_idle = cp
                            .map(|c| c.idle_hours)
                            .unwrap_or(24)
                            .max(queue_min_idle);
                        let action = if enabled {
                            cp.map(|c| c.action).unwrap_or(ClassAction::Report)
                        } else {
                            ClassAction::Report
                        };
                        if let Ok(cand) = evaluate_candidate(
                            root_name,
                            &rcfg.volume,
                            &wt_cache,
                            wt_dir,
                            ArtifactClass::WorktreeDehydrate,
                            expected_dev,
                            now,
                            req_idle,
                            action,
                            enabled,
                            false,
                            rcfg.require_lease,
                            false,
                            t3_snap,
                            proc_snap,
                            lease_store,
                            ext_queues,
                            dir_cache,
                            None,
                        ) {
                            wt_cache_bytes =
                                wt_cache_bytes.saturating_add(cand.stats.total_bytes);
                            local_captured =
                                local_captured.saturating_add(cand.stats.total_bytes);
                            local_cands.push(cand);
                        }
                    }

                    // Always inspect each individual worktree directory in the pool:
                    // even if an inner cache matched, a stale 14-15 GiB `.codex-worktrees/<wt>`
                    // checkout must never hide behind a tiny `.pytest_cache`!
                    if let Ok(wt_stats) = measure_directory_cached(
                        dir_cache,
                        wt_dir,
                        expected_dev,
                        now.timestamp(),
                        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
                        DEFAULT_DIR_CACHE_TTL_SECS,
                    ) {
                        let residual = wt_stats.total_bytes.saturating_sub(wt_cache_bytes);
                        if residual >= unknown_threshold_bytes {
                            local_discovered = true;
                            local_captured = local_captured.saturating_add(residual);
                            if wt_dir.join(".git").is_file() {
                                // Pass `Some(wt_stats)` so `evaluate_candidate` NEVER re-walks
                                // this worktree directory a second time!
                                if let Ok(mut cand) = evaluate_candidate(
                                    root_name,
                                    &rcfg.volume,
                                    wt_dir,
                                    wt_dir,
                                    ArtifactClass::WorktreePrune,
                                    expected_dev,
                                    now,
                                    wt_prune_idle,
                                    wt_prune_action,
                                    wt_prune_enabled,
                                    true,
                                    rcfg.require_lease,
                                    false,
                                    t3_snap,
                                    proc_snap,
                                    lease_store,
                                    ext_queues,
                                    dir_cache,
                                    Some(wt_stats),
                                ) {
                                    // Subtract already-emitted inner caches so totals are strictly additive.
                                    cand.stats.total_bytes = residual;
                                    local_cands.push(cand);
                                }
                            } else if let Ok(identity) = FileIdentity::capture(wt_dir) {
                                let idle_hours =
                                    ((now.timestamp() - wt_stats.newest_mtime_secs).max(0) as f64)
                                        / 3600.0;
                                let mut adj_stats = wt_stats;
                                adj_stats.total_bytes = residual;
                                local_cands.push(Candidate {
                                    id: String::new(),
                                    root: root_name.to_string(),
                                    volume: rcfg.volume.clone(),
                                    path: wt_dir.clone(),
                                    sanitized_name: sanitize_basename(wt_dir),
                                    class: ArtifactClass::UnknownLarge,
                                    identity,
                                    stats: adj_stats,
                                    idle_hours,
                                    required_idle_hours: u64::MAX,
                                    intended_action: ClassAction::Report,
                                    eligible: false,
                                    verdicts: Vec::new(),
                                    block_reasons: vec![
                                        "repo-local agent worktree dir (report/review-only; verify before removing)".into(),
                                    ],
                                });
                            }
                        }
                    }

                    (local_cands, local_captured, local_discovered)
                };

                let wt_results: Vec<(Vec<Candidate>, u64, bool)> = if wt_dirs.len() > 1 {
                    wt_dirs.par_iter().map(eval_wt).collect()
                } else {
                    wt_dirs.iter().map(eval_wt).collect()
                };

                let mut pool_captured_bytes = 0u64;
                for (cands, captured, disc) in wt_results {
                    out.extend(cands);
                    pool_captured_bytes = pool_captured_bytes.saturating_add(captured);
                    discovered_any |= disc;
                }

                // If the pool as a whole still holds >= unknown_large_mib of unaccounted smaller
                // worktrees (e.g. many 200 MiB worktrees adding up to >1 GiB), surface the pool.
                if pool_captured_bytes == 0
                    && let Ok(stats) = measure_directory_cached(
                        dir_cache,
                        &pool_dir,
                        expected_dev,
                        now.timestamp(),
                        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
                        DEFAULT_DIR_CACHE_TTL_SECS,
                    )
                    && stats.total_bytes >= unknown_threshold_bytes
                    && let Ok(identity) = FileIdentity::capture(&pool_dir)
                {
                    discovered_any = true;
                    let idle_hours =
                        ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                    out.push(Candidate {
                        id: String::new(),
                        root: root_name.to_string(),
                        volume: rcfg.volume.clone(),
                        path: pool_dir.clone(),
                        sanitized_name: sanitize_basename(&pool_dir),
                        class: ArtifactClass::UnknownLarge,
                        identity,
                        stats,
                        idle_hours,
                        required_idle_hours: u64::MAX,
                        intended_action: ClassAction::Report,
                        eligible: false,
                        verdicts: Vec::new(),
                        block_reasons: vec![
                            "repo-local agent worktree pool (report/review-only; prune with git worktree remove)".into(),
                        ],
                    });
                }
            }
        }

        // 2. Declared simulation outputs (ONLY when explicitly enabled by host AND matched by globs).
        if let Some(sim_cp) = rcfg.classes.get(&ArtifactClass::SimOutput)
            && sim_cp.enabled
        {
            let mut sim_matches = find_declared_sim_outputs(
                proj_dir,
                expected_dev,
                &sim_cp.patterns,
                &eff.sim_rules,
            );
            // Sort newest first so we preserve `keep_last` newest runs unconditionally.
            sim_matches.sort_by(|a, b| b.1.cmp(&a.1));
            let keep_n = sim_cp
                .keep_last
                .max(eff.sim_rules.iter().map(|r| r.keep_last).max().unwrap_or(0));

            for (idx, (sim_path, _mtime)) in sim_matches.into_iter().enumerate() {
                if idx < keep_n {
                    continue; // Newest keep_last runs are strictly preserved.
                }
                let rel = sim_path
                    .strip_prefix(proj_dir)
                    .unwrap_or(&sim_path)
                    .to_string_lossy();
                if eff.protect_globs.is_match(rel.as_ref()) || is_hard_denied_path(&sim_path) {
                    continue;
                }
                if has_pin_marker(&sim_path, &sim_cp.pin_markers) {
                    continue;
                }
                discovered_any = true;
                let req_idle = sim_cp.idle_hours.max(queue_min_idle);
                if let Ok(cand) = evaluate_candidate(
                    root_name,
                    &rcfg.volume,
                    &sim_path,
                    proj_dir,
                    ArtifactClass::SimOutput,
                    expected_dev,
                    now,
                    req_idle,
                    sim_cp.action,
                    true,
                    false,
                    rcfg.require_lease || sim_cp.require_lease_done,
                    sim_cp.require_collected,
                    t3_snap,
                    proc_snap,
                    lease_store,
                    ext_queues,
                    dir_cache,
                    None,
                ) {
                    out.push(cand);
                }
            }
        }

        // 3. Worktree pruning (Phase 2 — only on linked worktrees, off by default).
        if is_linked_wt
            && let Some(wt_cp) = rcfg.classes.get(&ArtifactClass::WorktreePrune)
            && wt_cp.enabled
        {
            discovered_any = true;
            let req_idle = wt_cp.idle_hours.max(queue_min_idle);
            if let Ok(cand) = evaluate_candidate(
                root_name,
                &rcfg.volume,
                proj_dir,
                proj_dir,
                ArtifactClass::WorktreePrune,
                expected_dev,
                now,
                req_idle,
                wt_cp.action,
                true,
                true,
                rcfg.require_lease,
                false,
                t3_snap,
                proc_snap,
                lease_store,
                ext_queues,
                dir_cache,
                None,
            ) {
                out.push(cand);
            }
        }

        // 4. Unknown large directories (strictly report-only for AI triage — NEVER eligible for deletion).
        if !discovered_any {
            if let Ok(stats) = measure_directory_cached(
                dir_cache,
                proj_dir,
                expected_dev,
                now.timestamp(),
                DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
                DEFAULT_DIR_CACHE_TTL_SECS,
            )
                && stats.total_bytes >= unknown_threshold_bytes
                && let Ok(identity) = FileIdentity::capture(proj_dir)
            {
                let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                out.push(Candidate {
                    id: String::new(),
                    root: root_name.to_string(),
                    volume: rcfg.volume.clone(),
                    path: proj_dir.clone(),
                    sanitized_name: sanitize_basename(proj_dir),
                    class: ArtifactClass::UnknownLarge,
                    identity,
                    stats,
                    idle_hours,
                    required_idle_hours: u64::MAX,
                    intended_action: ClassAction::Report,
                    eligible: false,
                    verdicts: Vec::new(),
                    block_reasons: vec![
                        "unclassified large directory (report/advise-only; never auto-cleaned)".into(),
                    ],
                });
            }
        } else if !is_linked_wt
            && let Ok(sub_rd) = std::fs::read_dir(proj_dir)
        {
            // Even when a project had a tiny `.pytest_cache` or `node_modules` discovered,
            // never hide multi-GB non-cache subdirectories (e.g. `hardware/`, `artifacts/`,
            // `graphify-out/`, `out/`). Check immediate non-cache, non-pool, non-`.git` children
            // with zero double-counting!
            let already_emitted: Vec<PathBuf> = out
                .iter()
                .filter(|c| c.path.starts_with(proj_dir))
                .map(|c| c.path.clone())
                .collect();
            let mut sub_candidates: Vec<PathBuf> = Vec::new();
            for entry in sub_rd.flatten() {
                let child = entry.path();
                if !is_same_dev_dir(&child, expected_dev) || is_hard_denied_path(&child) {
                    continue;
                }
                let cname = entry.file_name().to_string_lossy().into_owned();
                if cname == ".git" || cname == policy.quarantine.dir_name {
                    continue;
                }
                if eff.protect_globs.is_match(&cname) {
                    continue;
                }
                if discovered_pools.iter().any(|p| p == &child || child.starts_with(p)) {
                    continue;
                }
                // Skip if this child IS or CONTAINS an already-emitted cache/sim candidate (no double-counting).
                if already_emitted
                    .iter()
                    .any(|p| p == &child || p.starts_with(&child) || child.starts_with(p))
                {
                    continue;
                }
                sub_candidates.push(child);
            }

            let inspect_sub = |child: &PathBuf| -> Option<Candidate> {
                let stats = measure_directory_cached(
                    dir_cache,
                    child,
                    expected_dev,
                    now.timestamp(),
                    DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
                    DEFAULT_DIR_CACHE_TTL_SECS,
                )
                .ok()?;
                if stats.total_bytes < unknown_threshold_bytes {
                    return None;
                }
                let identity = FileIdentity::capture(child).ok()?;
                let idle_hours =
                    ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                Some(Candidate {
                    id: String::new(),
                    root: root_name.to_string(),
                    volume: rcfg.volume.clone(),
                    path: child.clone(),
                    sanitized_name: sanitize_basename(child),
                    class: ArtifactClass::UnknownLarge,
                    identity,
                    stats,
                    idle_hours,
                    required_idle_hours: u64::MAX,
                    intended_action: ClassAction::Report,
                    eligible: false,
                    verdicts: Vec::new(),
                    block_reasons: vec![
                        "unclassified large project subdir (report/advise-only; never auto-cleaned)"
                            .into(),
                    ],
                })
            };

            let sub_out: Vec<Candidate> = if sub_candidates.len() > 1 {
                sub_candidates.par_iter().filter_map(inspect_sub).collect()
            } else {
                sub_candidates.iter().filter_map(inspect_sub).collect()
            };
            out.extend(sub_out);
        }

        Ok(out)
    };

    let per_dir: Vec<Vec<Candidate>> = if scan_dirs.len() > 1 {
        scan_dirs
            .par_iter()
            .map(scan_one)
            .collect::<Result<Vec<_>>>()?
    } else {
        scan_dirs
            .iter()
            .map(scan_one)
            .collect::<Result<Vec<_>>>()?
    };

    Ok(per_dir.into_iter().flatten().collect())
}

#[allow(clippy::too_many_arguments)]
fn evaluate_candidate(
    root_name: &str,
    volume_name: &str,
    target_path: &Path,
    parent_project: &Path,
    class: ArtifactClass,
    expected_dev: u64,
    now: DateTime<Utc>,
    required_idle_hours: u64,
    intended_action: ClassAction,
    class_enabled: bool,
    is_worktree_removal: bool,
    require_lease_done: bool,
    require_collected: bool,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
    ext_queues: &ExternalQueuesSnapshot,
    dir_cache: Option<&DirSizeCache>,
    precomputed_stats: Option<DirStats>,
) -> Result<Candidate> {
    let identity = FileIdentity::capture(target_path)?;
    let stats = match precomputed_stats {
        Some(s) => s,
        None => measure_directory_cached(
            dir_cache,
            target_path,
            expected_dev,
            now.timestamp(),
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
        )?,
    };
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;

    // SAFETY INVARIANT: Live process, T3, lease, and external-queue detectors are NEVER cached.
    let mut verdicts = vec![
        t3_snap.check_path(target_path, is_worktree_removal),
        proc_snap.check_path(target_path),
        lease_store.check_path(target_path, require_collected, require_lease_done),
        ext_queues.check_path(root_name, target_path),
    ];

    if is_worktree_removal {
        let is_cold = idle_hours >= (DEFAULT_DIR_CACHE_COLD_IDLE_SECS as f64 / 3600.0);
        let cached_git = if is_cold {
            dir_cache.and_then(|dc| {
                let (top_m, idx_m, head_m, packed_m) = git_worktree_mtimes(parent_project)?;
                dc.get_git_verdict(
                    parent_project,
                    top_m,
                    idx_m,
                    head_m,
                    packed_m,
                    now.timestamp(),
                    DEFAULT_DIR_CACHE_TTL_SECS,
                    true,
                )
            })
        } else {
            None
        };
        let git_verdict = match cached_git {
            Some(v) => v,
            None => {
                let v = git::verdict_for_worktree_prune(parent_project);
                if is_cold
                    && let Some(dc) = dir_cache
                    && let Some((top_m, idx_m, head_m, packed_m)) =
                        git_worktree_mtimes(parent_project)
                {
                    dc.put_git_verdict(
                        parent_project,
                        top_m,
                        idx_m,
                        head_m,
                        packed_m,
                        now.timestamp(),
                        &v,
                    );
                }
                v
            }
        };
        verdicts.push(git_verdict);
    } else {
        verdicts.push(git::verdict_for_cache_dehydration(parent_project));
    }

    let mut block_reasons = Vec::new();
    if !class_enabled {
        block_reasons.push(format!("class '{}' is disabled by policy", class.as_str()));
    }
    if idle_hours < required_idle_hours as f64 {
        block_reasons.push(format!(
            "idle {:.1}h is below required {}h",
            idle_hours, required_idle_hours
        ));
    }
    if stats.file_count == 0 && stats.total_bytes == 0 {
        block_reasons.push("empty directory (skipped to avoid racing job setup)".into());
    }
    for v in &verdicts {
        if v.state != ActivityState::Idle {
            block_reasons.push(format!(
                "{}: [{}] {}",
                v.detector,
                match v.state {
                    ActivityState::Active => "active",
                    ActivityState::Unknown => "unknown",
                    ActivityState::Idle => "idle",
                },
                v.reason
            ));
        }
    }

    let agg = aggregate_verdicts(&verdicts);
    let eligible = class_enabled
        && agg == ActivityState::Idle
        && idle_hours >= required_idle_hours as f64
        && (stats.file_count > 0 || stats.total_bytes > 0);

    Ok(Candidate {
        id: String::new(),
        root: root_name.to_string(),
        volume: volume_name.to_string(),
        path: target_path.to_path_buf(),
        sanitized_name: sanitize_basename(target_path),
        class,
        identity,
        stats,
        idle_hours,
        required_idle_hours,
        intended_action,
        eligible,
        verdicts,
        block_reasons,
    })
}

/// Discover ONLY marker-verified regenerable build caches inside a project directory
/// (up to depth 3 to support monorepos and nested sub-crates/packages).
/// Never follows symlinks, never crosses devices, never descends inside an already-matched
/// cache directory (preventing nested `node_modules` double-counting), and never matches
/// arbitrary folders lacking sibling project manifests + cache markers.
fn find_verified_build_caches(proj_dir: &Path, expected_dev: u64) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let has_root_node_lock = has_node_lockfile(proj_dir);
    let mut pending: Vec<(PathBuf, usize)> = vec![(proj_dir.to_path_buf(), 0)];

    while let Some((dir, depth)) = pending.pop() {
        // 0. Standard freedesktop.org `CACHEDIR.TAG` content-based discovery!
        // Catches custom `CARGO_TARGET_DIR` (e.g. `target-shared/main`), custom sccache,
        // pytest/ruff/mypy/uv caches regardless of directory name.
        if depth > 0 && has_valid_cachedir_tag(&dir) {
            found.push(dir);
            continue;
        }

        let mut matched_here: Vec<PathBuf> = Vec::new();

        // 1. Rust Cargo `target/` — requires sibling Cargo.toml AND cache evidence inside target/.
        let target = dir.join("target");
        if dir.join("Cargo.toml").is_file()
            && is_same_dev_dir(&target, expected_dev)
            && (target.join("CACHEDIR.TAG").is_file()
                || target.join(".rustc_info.json").is_file()
                || target.join("debug").is_dir()
                || target.join("release").is_dir())
        {
            matched_here.push(target);
        }

        // 2. Node `node_modules/` — requires sibling package.json AND a lockfile in this dir or monorepo root.
        let node_modules = dir.join("node_modules");
        if dir.join("package.json").is_file()
            && (has_root_node_lock || has_node_lockfile(&dir))
            && is_same_dev_dir(&node_modules, expected_dev)
        {
            matched_here.push(node_modules);
        }

        // 3. Python `.venv/` & `venv/` — requires sibling pyproject.toml, requirements.txt, or setup.py + pyvenv.cfg inside.
        let is_py_proj = dir.join("pyproject.toml").is_file()
            || dir.join("requirements.txt").is_file()
            || dir.join("setup.py").is_file();
        if is_py_proj {
            for vname in [".venv", "venv"] {
                let venv = dir.join(vname);
                if is_same_dev_dir(&venv, expected_dev) && venv.join("pyvenv.cfg").is_file() {
                    matched_here.push(venv);
                }
            }
            for py_cache in ["__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"] {
                let p = dir.join(py_cache);
                if is_same_dev_dir(&p, expected_dev) {
                    matched_here.push(p);
                }
            }
        }

        // 4. Web build caches when sibling package.json exists.
        if dir.join("package.json").is_file() {
            for sub in [
                ".next",
                ".turbo",
                ".nuxt",
                ".svelte-kit",
                ".parcel-cache",
                ".vite",
            ] {
                let p = dir.join(sub);
                if is_same_dev_dir(&p, expected_dev) {
                    matched_here.push(p);
                }
            }
        }

        // 5. SwiftPM `.build/` — requires sibling Package.swift + SwiftPM build markers inside.
        if dir.join("Package.swift").is_file() {
            let swift_build = dir.join(".build");
            if is_same_dev_dir(&swift_build, expected_dev)
                && (swift_build.join("workspace-state.json").is_file()
                    || swift_build.join("debug").is_dir()
                    || swift_build.join("release").is_dir()
                    || swift_build.join("checkouts").is_dir()
                    || swift_build.join("repositories").is_dir())
            {
                matched_here.push(swift_build);
            }
        }

        // 6. Zig `.zig-cache/` and `zig-out/` — requires sibling build.zig.
        if dir.join("build.zig").is_file() {
            for sub in [".zig-cache", "zig-out"] {
                let p = dir.join(sub);
                if is_same_dev_dir(&p, expected_dev) {
                    matched_here.push(p);
                }
            }
        }

        // 7. CMake `cmake-build-*` — requires sibling CMakeLists.txt + CMakeCache.txt inside.
        if dir.join("CMakeLists.txt").is_file()
            && let Ok(entries) = std::fs::read_dir(&dir)
        {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("cmake-build-") {
                    let p = entry.path();
                    if is_same_dev_dir(&p, expected_dev) && p.join("CMakeCache.txt").is_file() {
                        matched_here.push(p);
                    }
                }
            }
        }

        // 8. Gradle `.gradle/` and `build/` — requires sibling build.gradle / settings.gradle.
        if dir.join("build.gradle").is_file()
            || dir.join("build.gradle.kts").is_file()
            || dir.join("settings.gradle").is_file()
            || dir.join("settings.gradle.kts").is_file()
        {
            for sub in [".gradle", "build"] {
                let p = dir.join(sub);
                if is_same_dev_dir(&p, expected_dev) {
                    matched_here.push(p);
                }
            }
        }

        // 9. Direnv `.direnv/` — requires sibling `.envrc`.
        if dir.join(".envrc").is_file() {
            let p = dir.join(".direnv");
            if is_same_dev_dir(&p, expected_dev) {
                matched_here.push(p);
            }
        }

        for m in &matched_here {
            found.push(m.clone());
        }

        // Recurse into non-cache, non-denied child directories up to depth 2 (so caches at depth 3 are found).
        if depth < 2 {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let child = entry.path();
                if matched_here.iter().any(|m| m == &child) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if matches!(
                    name.as_str(),
                    ".git"
                        | ".codex-worktrees"
                        | ".worktrees"
                        | "node_modules"
                        | "target"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".pytest_cache"
                        | ".mypy_cache"
                        | ".ruff_cache"
                        | ".next"
                        | ".turbo"
                        | ".nuxt"
                        | ".svelte-kit"
                        | ".parcel-cache"
                        | ".vite"
                        | ".build"
                        | ".zig-cache"
                        | "zig-out"
                        | ".gradle"
                        | ".direnv"
                        | ".wsgc-quarantine"
                ) || is_hard_denied_path(&child)
                {
                    continue;
                }
                if is_same_dev_dir(&child, expected_dev) {
                    pending.push((child, depth + 1));
                }
            }
        }
    }

    found.sort();
    found.dedup();
    found
}

fn has_node_lockfile(dir: &Path) -> bool {
    [
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    ]
    .iter()
    .any(|f| dir.join(f).is_file())
}

fn find_declared_sim_outputs(
    proj_dir: &Path,
    expected_dev: u64,
    host_patterns: &[String],
    project_rules: &[crate::config::project::ProjectSimOutputRule],
) -> Vec<(PathBuf, i64)> {
    let mut patterns: Vec<String> = Vec::new();
    if !project_rules.is_empty() {
        for r in project_rules {
            patterns.extend(r.r#match.iter().cloned());
        }
    } else {
        patterns.extend(host_patterns.iter().cloned());
    }
    if patterns.is_empty() {
        return Vec::new();
    }

    let mut builder = globset::GlobSetBuilder::new();
    for p in &patterns {
        if let Ok(g) = globset::Glob::new(p) {
            builder.add(g);
        }
    }
    let Ok(globs) = builder.build() else {
        return Vec::new();
    };

    // Match depth 1..=2 subdirectories inside proj_dir without following symlinks.
    // Run serially because `scan_root` already parallelizes across projects via Rayon.
    let mut matches = Vec::new();
    for entry in jwalk::WalkDir::new(proj_dir)
        .parallelism(jwalk::Parallelism::Serial)
        .max_depth(2)
        .min_depth(1)
        .follow_links(false)
    {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type.is_dir() || entry.file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if !is_same_dev_dir(&path, expected_dev) {
            continue;
        }
        let Ok(rel) = path.strip_prefix(proj_dir) else {
            continue;
        };
        if globs.is_match(rel)
            && let Ok(m) = std::fs::symlink_metadata(&path)
        {
            matches.push((path, m.mtime()));
        }
    }
    matches
}

fn has_pin_marker(dir: &Path, markers: &[String]) -> bool {
    if dir.join(".keep").exists() {
        return true;
    }
    markers.iter().any(|m| dir.join(m).exists())
}

fn is_same_dev_dir(path: &Path, expected_dev: u64) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink() && m.dev() == expected_dev)
        .unwrap_or(false)
}

/// Verify freedesktop.org standard `CACHEDIR.TAG` magic header (first 43 bytes).
fn has_valid_cachedir_tag(dir: &Path) -> bool {
    const MAGIC: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
    let tag = dir.join("CACHEDIR.TAG");
    let Ok(meta) = std::fs::symlink_metadata(&tag) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(&tag) else {
        return false;
    };
    let mut buf = [0u8; 43];
    use std::io::Read;
    f.read_exact(&mut buf).map(|_| buf == MAGIC).unwrap_or(false)
}

fn find_repo_worktree_pools(proj_dir: &Path, expected_dev: u64) -> Vec<PathBuf> {
    let mut pools = Vec::new();
    for fixed in [".codex-worktrees", ".worktrees", ".claude/worktrees"] {
        let p = proj_dir.join(fixed);
        if is_same_dev_dir(&p, expected_dev) {
            pools.push(p);
        }
    }
    if let Ok(entries) = std::fs::read_dir(proj_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.ends_with("-worktrees") || name.ends_with("_worktrees"))
                && name != ".codex-worktrees"
            {
                let p = entry.path();
                if is_same_dev_dir(&p, expected_dev) {
                    pools.push(p);
                }
            }
        }
    }
    pools.sort();
    pools.dedup();
    pools
}

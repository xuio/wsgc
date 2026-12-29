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
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::volume::{VolumeStatus, inspect_volume};
use crate::fs::{
    CACHE_DIR_STABLE_SECS, DEFAULT_DIR_CACHE_COLD_IDLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS,
    DirSizeCache, DirStats, FileIdentity, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS,
    git_worktree_mtimes, is_hard_denied_path, measure_directory_cached_with_delta,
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

/// Minimum `.git` directory size (512 MiB) before emitting a strictly report-only bloat advisory.
const BLOATED_GIT_MIN_BYTES: u64 = 512 * 1024 * 1024;

/// Build the complete list of non-root watched directories passed to `capture_fs_delta`
/// (covering every root, radar zone, dedup/tmp dir, and enabled collector cache directory
/// WITHOUT ever including `"/"` or broad `policy.volumes` mount points).
fn build_watch_roots(policy: &Policy) -> Vec<PathBuf> {
    let mut watch_roots: Vec<PathBuf> = Vec::new();

    let push_root = |out: &mut Vec<PathBuf>, p: PathBuf| {
        let s = p.to_string_lossy();
        if s.trim_end_matches('/').is_empty() {
            return;
        }
        out.push(p);
    };
    let push_if_exists = |out: &mut Vec<PathBuf>, raw: &str| {
        let p = crate::config::expand_tilde(Path::new(raw));
        if p.exists() {
            push_root(out, p);
        }
    };

    for r in policy.roots.values() {
        push_root(&mut watch_roots, r.path.clone());
    }
    for z in &policy.radar.zones {
        push_root(&mut watch_roots, z.path.clone());
    }
    for d in &policy.collectors.dedup.dirs {
        push_root(&mut watch_roots, d.clone());
    }
    for d in &policy.collectors.tmp_scratch.dirs {
        push_root(&mut watch_roots, d.clone());
    }
    if policy.collectors.tmp_scratch.include_user_tmpdir
        && let Some(raw_tmpdir) = std::env::var_os("TMPDIR")
    {
        let p = PathBuf::from(raw_tmpdir);
        if p.is_dir() {
            let resolved = std::fs::canonicalize(&p).unwrap_or(p);
            push_root(&mut watch_roots, resolved);
        }
    }

    if policy.collectors.package_caches.enabled {
        for raw in [
            "~/.cache",
            "~/Library/Caches",
            "~/Library/Application Support/Claude",
            "~/.cargo/registry/cache",
            "~/.cargo/git/checkouts",
            "~/.pnpm-store",
            "~/Library/pnpm/store",
            "~/.npm/_cacache",
            "~/.platformio",
            "~/.rustup",
            "~/.gradle/caches",
            "~/.m2/repository",
            "~/.conda/pkgs",
            "~/.bun/install/cache",
            "~/Library/Containers/com.apple.CoreDevice.CoreDeviceService/Data/Library/Caches",
            "/Volumes/Dev/caches",
            "/opt/homebrew/Cellar",
        ] {
            push_if_exists(&mut watch_roots, raw);
        }
    }

    if policy.collectors.system_junk.enabled {
        for raw in [
            "~/.Trash",
            "~/.local/share/Trash/files",
            "~/Library/Logs/DiagnosticReports",
            "/Library/Logs/DiagnosticReports",
        ] {
            push_if_exists(&mut watch_roots, raw);
        }
    }

    if policy.collectors.vm_storage.enabled {
        for raw in [
            "~/.lima",
            "~/Parallels",
            "~/Library/Containers/com.utmapp.UTM/Data/Documents",
            "~/Library/Application Support/Claude/vm_bundles",
        ] {
            push_if_exists(&mut watch_roots, raw);
        }
        for d in policy
            .collectors
            .vm_storage
            .extra_vm_dirs
            .iter()
            .chain(policy.collectors.vm_storage.snapshot_dirs.iter())
            .chain(policy.collectors.vm_storage.readonly_dirs.iter())
        {
            if d.exists() {
                push_root(&mut watch_roots, d.clone());
            }
        }
    }

    if policy.collectors.xcode_simulators.enabled {
        for raw in [
            "~/Library/Developer/CoreSimulator/Caches",
            "~/Library/Developer/Xcode/DerivedData",
            "~/Library/Developer/Xcode/iOS DeviceSupport",
        ] {
            push_if_exists(&mut watch_roots, raw);
        }
    }

    for raw in [
        "~/.claude",
        "~/.claude-3p",
        "~/.codex",
        "~/.t3/userdata",
        "~/.t3/runtime",
        "~/.antigravity",
        "~/.gemini/antigravity/brain",
        "~/Library/Application Support/Cursor/User/workspaceStorage",
    ] {
        push_if_exists(&mut watch_roots, raw);
    }

    watch_roots.sort();
    watch_roots.dedup();
    watch_roots
}

pub fn build_plan_with_profile(
    policy: &Policy,
    profile: crate::collectors::ScanProfile,
) -> Result<Plan> {
    let now = Utc::now();
    let plan_id = format!("plan-{}", now.format("%Y%m%dT%H%M%SZ"));

    let ups_blocked = policy.ups_sentinels.iter().any(|p| p.exists());

    let dir_cache = crate::fs::DirSizeCache::open_optional(&policy.state_dir);

    let watch_roots = build_watch_roots(policy);
    let live_journal = cfg!(target_os = "macos").then(|| policy.state_dir.join("dirty-dirs.json"));

    // Capture all detector snapshots, volume statuses, and kernel filesystem delta in parallel!
    let (t3_snap, proc_snap, lease_store, ext_queues, volumes_res, fs_delta) =
        std::thread::scope(|s| {
            let h_t3 = s.spawn(|| T3Snapshot::load_cached(&policy.t3, Some(&policy.state_dir)));
            let h_proc = s.spawn(ProcessSnapshot::capture);
            let h_ext = s.spawn(|| ExternalQueuesSnapshot::load_all(&policy.external_queues));
            let h_vols = s.spawn(|| -> Result<BTreeMap<String, VolumeStatus>> {
                let mut vols = BTreeMap::new();
                for (vname, vcfg) in &policy.volumes {
                    vols.insert(vname.clone(), inspect_volume(vname, vcfg)?);
                }
                Ok(vols)
            });
            let h_delta = s.spawn(|| {
                crate::fs::fsevents::capture_fs_delta(
                    dir_cache.as_ref(),
                    &watch_roots,
                    live_journal.as_deref(),
                    now.timestamp(),
                )
            });

            let lease_store = LeaseStore::load(&policy.state_dir);

            let t3_snap = h_t3
                .join()
                .unwrap_or_else(|_| T3Snapshot::load_cached(&policy.t3, Some(&policy.state_dir)));
            let proc_snap = h_proc.join().unwrap_or_else(|_| ProcessSnapshot::capture());
            let ext_queues = h_ext
                .join()
                .unwrap_or_else(|_| ExternalQueuesSnapshot::load_all(&policy.external_queues));
            let volumes_res = match h_vols.join() {
                Ok(r) => r,
                Err(_) => Ok(BTreeMap::new()),
            };
            let fs_delta = h_delta.join().unwrap_or_default();

            (t3_snap, proc_snap, lease_store, ext_queues, volumes_res, fs_delta)
        });
    let volumes = volumes_res?;

    let timing_lease_veto = ext_queues.timing_lease_veto();

    let mut detectors = vec![t3_snap.health(), proc_snap.health(), lease_store.health()];
    detectors.extend(ext_queues.health());
    detectors.push(DetectorHealth {
        name: "fs_journal".into(),
        ok: true,
        detail: format!(
            "source={}, available={}, dirty_dirs={}, events={}",
            fs_delta.source,
            fs_delta.available,
            fs_delta.dirty_dirs.len(),
            fs_delta.event_count
        ),
    });

    let delta_ref = fs_delta.available.then_some(&fs_delta);

    // Run ALL THREE major phases concurrently inside `std::thread::scope`:
    //   - Caller thread (Thread A): scan all configured `policy.roots` + sort/renumber `cand_0001..`
    //   - Thread B: `collectors::collect_all_with_profile_and_delta`
    //   - Thread C (Full profile only): `radar::scan_radar_with_delta` sharing `&dir_cache` + `delta_ref`
    // After joining, strip any radar entries overlapping non-dedup collector paths and recompute
    // zone totals/counts + deterministic `rad_0001..` IDs.
    let (roots_result, collectors, mut radar) = std::thread::scope(|s| {
        let h_collectors = s.spawn(|| {
            crate::collectors::collect_all_with_profile_and_delta(
                policy,
                now,
                &t3_snap,
                &proc_snap,
                profile,
                dir_cache.as_ref(),
                delta_ref,
            )
        });
        let h_radar = (profile == crate::collectors::ScanProfile::Full).then(|| {
            s.spawn(|| {
                crate::radar::scan_radar_with_delta(
                    policy,
                    now,
                    &t3_snap,
                    &[],
                    dir_cache.as_ref(),
                    delta_ref,
                )
            })
        });

        let roots_result = scan_all_roots(
            policy,
            &volumes,
            now,
            &t3_snap,
            &proc_snap,
            &lease_store,
            &ext_queues,
            dir_cache.as_ref(),
            delta_ref,
        );

        let collectors: Vec<crate::collectors::CollectorReport> =
            h_collectors.join().unwrap_or_default();
        let radar = match h_radar {
            Some(h) => match h.join() {
                Ok(r) => r,
                Err(_) => crate::radar::RadarReport {
                    enabled: policy.radar.enabled,
                    min_size_gib: policy.radar.min_size_gib,
                    zones: Vec::new(),
                    entries: Vec::new(),
                },
            },
            None => crate::radar::RadarReport {
                enabled: false,
                min_size_gib: policy.radar.min_size_gib,
                zones: Vec::new(),
                entries: Vec::new(),
            },
        };

        (roots_result, collectors, radar)
    });

    let (roots_summary, candidates) = roots_result?;

    // Strip radar entries already covered by non-dedup/non-fs_health collectors so radar
    // never double-counts (and fs_health's `/` mountpoint never masks radar zones).
    if profile == crate::collectors::ScanProfile::Full {
        let mut covered_paths: Vec<PathBuf> = Vec::new();
        for col in &collectors {
            if col.name == "dedup" || col.name == "fs_health" {
                continue;
            }
            for item in &col.items {
                if let Some(ref p) = item.path
                    && p != Path::new("/")
                {
                    covered_paths.push(p.clone());
                }
            }
        }
        crate::radar::filter_radar_covered_paths(&mut radar, &covered_paths);
    }

    // CRITICAL BOOKMARK INVARIANT: commit the shared kernel filesystem cursor ONLY after
    // a complete `ScanProfile::Full` scan finishes, so `ScanProfile::Fast` (which skips
    // radar/dedup/xcode/etc.) never swallows events needed by the next full scan!
    if profile == crate::collectors::ScanProfile::Full {
        crate::fs::fsevents::commit_fs_bookmark(dir_cache.as_ref(), &fs_delta);
    }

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
fn scan_all_roots(
    policy: &Policy,
    volumes: &BTreeMap<String, VolumeStatus>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
    ext_queues: &ExternalQueuesSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Result<(Vec<RootSummary>, Vec<Candidate>)> {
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
            t3_snap,
            proc_snap,
            lease_store,
            ext_queues,
            dir_cache,
            delta,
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

    Ok((roots_summary, candidates))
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
    delta: Option<&FsChangeDelta>,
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
                delta,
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
                            delta,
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
                    if let Ok(wt_stats) = measure_directory_cached_with_delta(
                        dir_cache,
                        wt_dir,
                        expected_dev,
                        now.timestamp(),
                        CACHE_DIR_STABLE_SECS,
                        DEFAULT_DIR_CACHE_TTL_SECS,
                        delta,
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
                                    delta,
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
                    && let Ok(stats) = measure_directory_cached_with_delta(
                        dir_cache,
                        &pool_dir,
                        expected_dev,
                        now.timestamp(),
                        RADAR_DIR_CACHE_STABLE_SECS,
                        RADAR_DIR_CACHE_TTL_SECS,
                        delta,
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
                    delta,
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
                delta,
                None,
            ) {
                out.push(cand);
            }
        }

        // 3b. Surface bloated `.git` directories (>= 512 MiB) strictly report-only
        // (NEVER eligible for deletion/quarantine; `.git` is also hard-denied in executor).
        if let Some(git_cand) = inspect_bloated_git_dir(
            root_name,
            &rcfg.volume,
            proj_dir,
            expected_dev,
            now,
            BLOATED_GIT_MIN_BYTES,
            dir_cache,
            delta,
        ) {
            discovered_any = true;
            out.push(git_cand);
        }

        // 4. Unknown large directories (strictly report-only for AI triage — NEVER eligible for deletion).
        if !discovered_any {
            if let Ok(stats) = measure_directory_cached_with_delta(
                dir_cache,
                proj_dir,
                expected_dev,
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
                delta,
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
                let stats = measure_directory_cached_with_delta(
                    dir_cache,
                    child,
                    expected_dev,
                    now.timestamp(),
                    RADAR_DIR_CACHE_STABLE_SECS,
                    RADAR_DIR_CACHE_TTL_SECS,
                    delta,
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
    delta: Option<&FsChangeDelta>,
    precomputed_stats: Option<DirStats>,
) -> Result<Candidate> {
    let identity = FileIdentity::capture(target_path)?;
    let stats = match precomputed_stats {
        Some(s) => s,
        None => measure_directory_cached_with_delta(
            dir_cache,
            target_path,
            expected_dev,
            now.timestamp(),
            CACHE_DIR_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            delta,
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

#[allow(clippy::too_many_arguments)]
fn inspect_bloated_git_dir(
    root_name: &str,
    volume_name: &str,
    proj_dir: &Path,
    expected_dev: u64,
    now: DateTime<Utc>,
    min_bytes: u64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<Candidate> {
    let dot_git = proj_dir.join(".git");
    if !is_same_dev_dir(&dot_git, expected_dev) {
        return None;
    }
    let stats = measure_directory_cached_with_delta(
        dir_cache,
        &dot_git,
        expected_dev,
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    )
    .ok()?;
    if stats.total_bytes < min_bytes {
        return None;
    }
    let identity = FileIdentity::capture(&dot_git).ok()?;
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    Some(Candidate {
        id: String::new(),
        root: root_name.to_string(),
        volume: volume_name.to_string(),
        path: dot_git.clone(),
        sanitized_name: sanitize_basename(&dot_git),
        class: ArtifactClass::UnknownLarge,
        identity,
        stats,
        idle_hours,
        required_idle_hours: u64::MAX,
        intended_action: ClassAction::Report,
        eligible: false,
        verdicts: Vec::new(),
        block_reasons: vec![
            "bloated .git directory (>=512 MiB, report-only; inspect or run `git gc --prune=now` manually)"
                .into(),
        ],
    })
}

#[derive(Default)]
struct CacheDirScan {
    has_cachedir_tag_file: bool,
    has_cargo_toml: bool,
    has_package_json: bool,
    has_node_lock: bool,
    has_py_manifest: bool,
    has_package_swift: bool,
    has_build_zig: bool,
    has_cmake_lists: bool,
    has_gradle: bool,
    has_podfile: bool,
    has_podfile_lock: bool,
    has_envrc: bool,
    /// Immediate same-device, non-symlink subdirectories as `(name, dir_entry_count)`.
    subdirs: Vec<(String, Option<u32>)>,
}

impl CacheDirScan {
    fn record_manifest(&mut self, name: &str) {
        match name {
            "Cargo.toml" => self.has_cargo_toml = true,
            "package.json" => self.has_package_json = true,
            "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb" => self.has_node_lock = true,
            "pyproject.toml" | "requirements.txt" | "setup.py" => self.has_py_manifest = true,
            "Package.swift" => self.has_package_swift = true,
            "build.zig" => self.has_build_zig = true,
            "CMakeLists.txt" => self.has_cmake_lists = true,
            "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts" => self.has_gradle = true,
            "Podfile" => self.has_podfile = true,
            "Podfile.lock" => self.has_podfile_lock = true,
            ".envrc" => self.has_envrc = true,
            _ => {}
        }
    }

    fn is_known_manifest_name(name: &str) -> bool {
        matches!(
            name,
            "Cargo.toml"
                | "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "bun.lock"
                | "bun.lockb"
                | "pyproject.toml"
                | "requirements.txt"
                | "setup.py"
                | "Package.swift"
                | "build.zig"
                | "CMakeLists.txt"
                | "build.gradle"
                | "build.gradle.kts"
                | "settings.gradle"
                | "settings.gradle.kts"
                | "Podfile"
                | "Podfile.lock"
                | ".envrc"
        )
    }

    fn subdir_entry_count(&self, name: &str) -> Option<Option<u32>> {
        self.subdirs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, cnt)| *cnt)
    }
}

fn scan_dir_for_caches(dir: &Path, expected_dev: u64) -> Option<CacheDirScan> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(entries) = crate::fs::fast_list_dir_entries(dir) {
            let mut info = CacheDirScan::default();
            for entry in entries {
                match entry.file_type {
                    crate::fs::FastFileType::File => {
                        if entry.name == "CACHEDIR.TAG" {
                            info.has_cachedir_tag_file = true;
                        } else {
                            info.record_manifest(&entry.name);
                        }
                    }
                    crate::fs::FastFileType::Symlink => {
                        // Preserve symlinked manifest detection (e.g. Nix-managed `.envrc`),
                        // while never treating symlinked `CACHEDIR.TAG` or symlinked dirs as valid.
                        if CacheDirScan::is_known_manifest_name(&entry.name)
                            && dir.join(&entry.name).is_file()
                        {
                            info.record_manifest(&entry.name);
                        }
                    }
                    crate::fs::FastFileType::Dir => {
                        if entry.is_mountpoint {
                            continue;
                        }
                        let same_dev = match entry.dev {
                            Some(dev) => dev == expected_dev,
                            None => is_same_dev_dir(&dir.join(&entry.name), expected_dev),
                        };
                        if same_dev {
                            info.subdirs.push((entry.name, entry.dir_entry_count));
                        }
                    }
                    crate::fs::FastFileType::Other => {}
                }
            }
            return Some(info);
        }
    }

    let entries = std::fs::read_dir(dir).ok()?;
    let mut info = CacheDirScan::default();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_file() {
            if name == "CACHEDIR.TAG" {
                info.has_cachedir_tag_file = true;
            } else {
                info.record_manifest(&name);
            }
        } else if ft.is_symlink() {
            if CacheDirScan::is_known_manifest_name(&name) && entry.path().is_file() {
                info.record_manifest(&name);
            }
        } else if ft.is_dir() && is_same_dev_dir(&entry.path(), expected_dev) {
            info.subdirs.push((name, None));
        }
    }
    Some(info)
}

/// Discover ONLY marker-verified regenerable build caches inside a project directory
/// (up to depth 3 to support monorepos and nested sub-crates/packages).
/// Never follows symlinks, never crosses devices, never descends inside an already-matched
/// cache directory (preventing nested `node_modules` double-counting), and never matches
/// arbitrary folders lacking sibling project manifests + cache markers.
fn find_verified_build_caches(proj_dir: &Path, expected_dev: u64) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut has_root_node_lock = false;
    let mut pending: Vec<(PathBuf, usize)> = vec![(proj_dir.to_path_buf(), 0)];

    while let Some((dir, depth)) = pending.pop() {
        let Some(info) = scan_dir_for_caches(&dir, expected_dev) else {
            continue;
        };

        if depth == 0 {
            has_root_node_lock = info.has_node_lock;
        }

        // 0. Standard freedesktop.org `CACHEDIR.TAG` content-based discovery!
        // Catches custom `CARGO_TARGET_DIR` (e.g. `target-shared/main`), custom sccache,
        // pytest/ruff/mypy/uv caches regardless of directory name.
        if depth > 0 && info.has_cachedir_tag_file && has_valid_cachedir_tag(&dir) {
            found.push(dir);
            continue;
        }

        let mut matched_here: Vec<PathBuf> = Vec::new();

        // 1. Rust Cargo `target/` — requires sibling Cargo.toml AND cache evidence inside target/.
        if info.has_cargo_toml
            && let Some(cnt) = info.subdir_entry_count("target")
            && cnt != Some(0)
        {
            let target = dir.join("target");
            if target.join("CACHEDIR.TAG").is_file()
                || target.join(".rustc_info.json").is_file()
                || target.join("debug").is_dir()
                || target.join("release").is_dir()
            {
                matched_here.push(target);
            }
        }

        // 2. Node `node_modules/` — requires sibling package.json AND a lockfile in this dir or monorepo root.
        if info.has_package_json
            && (has_root_node_lock || info.has_node_lock)
            && info.subdir_entry_count("node_modules").is_some()
        {
            matched_here.push(dir.join("node_modules"));
        }

        // 3. Python `.venv/` & `venv/` — requires sibling pyproject.toml, requirements.txt, or setup.py + pyvenv.cfg inside.
        if info.has_py_manifest {
            for vname in [".venv", "venv"] {
                if let Some(cnt) = info.subdir_entry_count(vname)
                    && cnt != Some(0)
                {
                    let venv = dir.join(vname);
                    if venv.join("pyvenv.cfg").is_file() {
                        matched_here.push(venv);
                    }
                }
            }
            for py_cache in ["__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"] {
                if info.subdir_entry_count(py_cache).is_some() {
                    matched_here.push(dir.join(py_cache));
                }
            }
        }

        // 4. Web build caches when sibling package.json exists.
        if info.has_package_json {
            for sub in [
                ".next",
                ".turbo",
                ".nuxt",
                ".svelte-kit",
                ".parcel-cache",
                ".vite",
            ] {
                if info.subdir_entry_count(sub).is_some() {
                    matched_here.push(dir.join(sub));
                }
            }
            if let Some(cnt) = info.subdir_entry_count(".angular")
                && cnt != Some(0)
            {
                let ang_cache = dir.join(".angular").join("cache");
                if is_same_dev_dir(&ang_cache, expected_dev) {
                    matched_here.push(ang_cache);
                }
            }
        }

        // 5. SwiftPM `.build/` — requires sibling Package.swift + SwiftPM build markers inside.
        if info.has_package_swift
            && let Some(cnt) = info.subdir_entry_count(".build")
            && cnt != Some(0)
        {
            let swift_build = dir.join(".build");
            if swift_build.join("workspace-state.json").is_file()
                || swift_build.join("debug").is_dir()
                || swift_build.join("release").is_dir()
                || swift_build.join("checkouts").is_dir()
                || swift_build.join("repositories").is_dir()
            {
                matched_here.push(swift_build);
            }
        }

        // 6. Zig `.zig-cache/` and `zig-out/` — requires sibling build.zig.
        if info.has_build_zig {
            for sub in [".zig-cache", "zig-out"] {
                if info.subdir_entry_count(sub).is_some() {
                    matched_here.push(dir.join(sub));
                }
            }
        }

        // 7. CMake `cmake-build-*` — requires sibling CMakeLists.txt + CMakeCache.txt inside.
        if info.has_cmake_lists {
            for (name, cnt) in &info.subdirs {
                if name.starts_with("cmake-build-") && *cnt != Some(0) {
                    let p = dir.join(name);
                    if p.join("CMakeCache.txt").is_file() {
                        matched_here.push(p);
                    }
                }
            }
        }

        // 8. Gradle `.gradle/` and verified `build/` — requires sibling build.gradle / settings.gradle.
        // Only match `build/` when Gradle build output subdirs exist so we never touch a source `build/` folder!
        if info.has_gradle {
            if info.subdir_entry_count(".gradle").is_some() {
                matched_here.push(dir.join(".gradle"));
            }
            if let Some(cnt) = info.subdir_entry_count("build")
                && cnt != Some(0)
            {
                let gbuild = dir.join("build");
                if gbuild.join("classes").is_dir()
                    || gbuild.join("intermediates").is_dir()
                    || gbuild.join("outputs").is_dir()
                    || gbuild.join("libs").is_dir()
                {
                    matched_here.push(gbuild);
                }
            }
        }

        // 9. CocoaPods `Pods/` — requires BOTH sibling `Podfile` AND `Podfile.lock`.
        if info.has_podfile
            && info.has_podfile_lock
            && info.subdir_entry_count("Pods").is_some()
        {
            matched_here.push(dir.join("Pods"));
        }

        // 10. Direnv `.direnv/` — requires sibling `.envrc`.
        if info.has_envrc && info.subdir_entry_count(".direnv").is_some() {
            matched_here.push(dir.join(".direnv"));
        }

        for m in &matched_here {
            found.push(m.clone());
        }

        // Recurse into non-empty, non-cache, non-denied child directories up to depth 3
        // (supporting deep nested monorepos) while skipping `.git`, caches, and worktree pools.
        if depth < 3 {
            let in_dot_claude = dir
                .file_name()
                .is_some_and(|n| n == ".claude");
            for (name, cnt) in info.subdirs {
                if cnt == Some(0) {
                    continue;
                }
                if name.ends_with("-worktrees")
                    || name.ends_with("_worktrees")
                    || (in_dot_claude && name == "worktrees")
                    || matches!(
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
                            | ".angular"
                            | ".vite"
                            | ".build"
                            | ".zig-cache"
                            | "zig-out"
                            | ".gradle"
                            | ".direnv"
                            | ".wsgc-quarantine"
                    )
                    || (info.has_podfile && name == "Pods")
                {
                    continue;
                }
                let child = dir.join(&name);
                if matched_here.iter().any(|m| m == &child) || is_hard_denied_path(&child) {
                    continue;
                }
                pending.push((child, depth + 1));
            }
        }
    }

    found.sort();
    found.dedup();
    found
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn find_verified_build_caches_discovers_all_types_and_skips_empty_unverified_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("mono");
        std::fs::create_dir_all(&proj).unwrap();

        // Root lockfile for nested monorepo package
        std::fs::write(proj.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

        // 1. Rust target (depth 1) with .rustc_info.json
        let target = proj.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"m\"\n").unwrap();
        std::fs::write(target.join(".rustc_info.json"), "{}").unwrap();

        // 2. Nested monorepo node_modules (depth 3: mono/apps/web/node_modules) using root lockfile
        let web = proj.join("apps/web");
        let web_nm = web.join("node_modules");
        std::fs::create_dir_all(&web_nm).unwrap();
        std::fs::write(web.join("package.json"), "{}").unwrap();
        std::fs::write(web_nm.join("pkg.js"), "module.exports = 1;").unwrap();

        // 3. Custom CACHEDIR.TAG dir (depth 2)
        let custom_cache = proj.join("shared/custom-target");
        std::fs::create_dir_all(&custom_cache).unwrap();
        std::fs::write(
            custom_cache.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();

        // 4. Python .venv + .pytest_cache (depth 2)
        let py = proj.join("pyservice");
        let py_venv = py.join(".venv");
        let py_pytest = py.join(".pytest_cache");
        std::fs::create_dir_all(&py_venv).unwrap();
        std::fs::create_dir_all(&py_pytest).unwrap();
        std::fs::write(py.join("pyproject.toml"), "[project]\nname = 'p'\n").unwrap();
        std::fs::write(py_venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();

        // 5. CMake cmake-build-release (depth 2)
        let cpp = proj.join("cpp");
        let cmake_b = cpp.join("cmake-build-release");
        std::fs::create_dir_all(&cmake_b).unwrap();
        std::fs::write(cpp.join("CMakeLists.txt"), "project(x)\n").unwrap();
        std::fs::write(cmake_b.join("CMakeCache.txt"), "CMAKE_BUILD_TYPE:STRING=Release\n")
            .unwrap();

        // 6. Direnv .direnv with symlinked .envrc
        let real_envrc = tmp.path().join("nix-store-envrc");
        std::fs::write(&real_envrc, "use flake\n").unwrap();
        let nix_pkg = proj.join("nixpkg");
        let direnv = nix_pkg.join(".direnv");
        std::fs::create_dir_all(&direnv).unwrap();
        symlink(&real_envrc, nix_pkg.join(".envrc")).unwrap();

        // Noise that MUST NOT match: empty dir, unverified build/, symlinked cache dir
        std::fs::create_dir_all(proj.join("empty_dir")).unwrap();
        std::fs::create_dir_all(proj.join("unverified/build")).unwrap();
        let outside = tmp.path().join("outside_cache");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        symlink(&outside, proj.join("linked_cache")).unwrap();

        let dev = std::fs::symlink_metadata(&proj).unwrap().dev();
        let found = find_verified_build_caches(&proj, dev);

        let mut expected = vec![target, web_nm, custom_cache, py_venv, py_pytest, cmake_b, direnv];
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn find_verified_build_caches_covers_zig_pods_gradle_web_and_depth3_monorepo() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("workspace");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

        // 1. Zig `.zig-cache` and `zig-out` (with `build.zig`)
        let zig_pkg = proj.join("zigtool");
        let zig_cache = zig_pkg.join(".zig-cache");
        let zig_out = zig_pkg.join("zig-out");
        std::fs::create_dir_all(&zig_cache).unwrap();
        std::fs::create_dir_all(&zig_out).unwrap();
        std::fs::write(zig_pkg.join("build.zig"), "pub fn build() void {}\n").unwrap();

        // 2. CMake `cmake-build-debug` (with `CMakeLists.txt` + `CMakeCache.txt`)
        let cmake_pkg = proj.join("native");
        let cmake_dbg = cmake_pkg.join("cmake-build-debug");
        std::fs::create_dir_all(&cmake_dbg).unwrap();
        std::fs::write(cmake_pkg.join("CMakeLists.txt"), "project(native)\n").unwrap();
        std::fs::write(cmake_dbg.join("CMakeCache.txt"), "CMAKE_BUILD_TYPE=Debug\n").unwrap();

        // 3. CocoaPods `Pods` — matches ONLY when BOTH `Podfile` AND `Podfile.lock` exist.
        let ios_valid = proj.join("ios");
        let ios_pods = ios_valid.join("Pods");
        std::fs::create_dir_all(&ios_pods).unwrap();
        std::fs::write(ios_valid.join("Podfile"), "platform :ios, '17.0'\n").unwrap();
        std::fs::write(ios_valid.join("Podfile.lock"), "PODS:\n").unwrap();

        let ios_no_lock = proj.join("ios_nolock");
        std::fs::create_dir_all(ios_no_lock.join("Pods")).unwrap();
        std::fs::write(ios_no_lock.join("Podfile"), "platform :ios, '17.0'\n").unwrap();

        // 4. Gradle `.gradle` + verified `build/outputs` vs unverified source `build/`
        let gradle_ok = proj.join("android");
        let gradle_dot = gradle_ok.join(".gradle");
        let gradle_build = gradle_ok.join("build");
        std::fs::create_dir_all(&gradle_dot).unwrap();
        std::fs::create_dir_all(gradle_build.join("outputs")).unwrap();
        std::fs::write(gradle_ok.join("build.gradle.kts"), "plugins {}\n").unwrap();

        let gradle_src_build = proj.join("gradle_src");
        std::fs::create_dir_all(gradle_src_build.join("build/scripts")).unwrap();
        std::fs::write(gradle_src_build.join("settings.gradle"), "rootProject.name='x'\n")
            .unwrap();
        std::fs::write(gradle_src_build.join("build/scripts/deploy.sh"), "#!/bin/sh\n").unwrap();

        // 5. Web frameworks: `.nuxt`, `.svelte-kit`, `.parcel-cache`, `.angular/cache`
        let web = proj.join("frontend");
        let nuxt = web.join(".nuxt");
        let svelte = web.join(".svelte-kit");
        let parcel = web.join(".parcel-cache");
        let angular_cache = web.join(".angular/cache");
        for d in [&nuxt, &svelte, &parcel, &angular_cache] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(web.join("package.json"), "{}").unwrap();

        // 6. Depth-3 nested monorepo package: `workspace/packages/services/api/{node_modules,target}`
        let deep_api = proj.join("packages/services/api");
        let deep_nm = deep_api.join("node_modules");
        let deep_target = deep_api.join("target");
        std::fs::create_dir_all(&deep_nm).unwrap();
        std::fs::create_dir_all(deep_target.join("debug")).unwrap();
        std::fs::write(deep_api.join("package.json"), "{}").unwrap();
        std::fs::write(deep_api.join("Cargo.toml"), "[package]\nname = \"api\"\n").unwrap();

        // 7. Worktree pools MUST NOT be recursed into by `find_verified_build_caches`.
        let wt_pool = proj.join("agent-worktrees/wt1");
        std::fs::create_dir_all(wt_pool.join("target/debug")).unwrap();
        std::fs::write(wt_pool.join("Cargo.toml"), "[package]\nname = \"wt\"\n").unwrap();
        let claude_wt = proj.join(".claude/worktrees/wt2");
        std::fs::create_dir_all(claude_wt.join("target/debug")).unwrap();
        std::fs::write(claude_wt.join("Cargo.toml"), "[package]\nname = \"cwt\"\n").unwrap();

        let dev = std::fs::symlink_metadata(&proj).unwrap().dev();
        let found = find_verified_build_caches(&proj, dev);

        let mut expected = vec![
            zig_cache,
            zig_out,
            cmake_dbg,
            ios_pods,
            gradle_dot,
            gradle_build,
            nuxt,
            svelte,
            parcel,
            angular_cache,
            deep_nm,
            deep_target,
        ];
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn build_watch_roots_excludes_root_volume_and_includes_configured_dirs() {
        use crate::config::{
            CollectorsConfig, Mode, Policy, QuarantineConfig, RadarConfig, RadarZoneConfig,
            RootConfig, T3Config, VolumeConfig,
        };

        let tmp = TempDir::new().unwrap();
        let proj_root = tmp.path().join("projects");
        let radar_zone = tmp.path().join("share");
        let dedup_dir = tmp.path().join("dedup");
        let tmp_dir = tmp.path().join("scratch");
        let vm_extra = tmp.path().join("vms");
        for d in [&proj_root, &radar_zone, &dedup_dir, &tmp_dir, &vm_extra] {
            std::fs::create_dir_all(d).unwrap();
        }

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "root".into(),
            VolumeConfig {
                mount_point: PathBuf::from("/"),
                uuid: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 50,
                pressure_free_percent: 10.0,
                pressure_free_gib: 25,
                critical_free_percent: 5.0,
                critical_free_gib: 10,
            },
        );
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "root".into(),
                path: proj_root.clone(),
                kind: RootKind::Projects,
                allow_project_config: true,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        let mut collectors = CollectorsConfig::default();
        collectors.dedup.dirs = vec![dedup_dir.clone()];
        collectors.tmp_scratch.dirs = vec![tmp_dir.clone()];
        collectors.tmp_scratch.include_user_tmpdir = false;
        collectors.vm_storage.enabled = true;
        collectors.vm_storage.extra_vm_dirs = vec![vm_extra.clone()];

        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config::default(),
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors,
            radar: RadarConfig {
                enabled: true,
                min_size_gib: 1,
                zones: vec![RadarZoneConfig {
                    name: "share".into(),
                    path: radar_zone.clone(),
                    max_depth: 3,
                    exclude: Vec::new(),
                }],
            },
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let watch_roots = build_watch_roots(&policy);
        assert!(
            !watch_roots.iter().any(|p| p == Path::new("/")),
            "watch_roots MUST NEVER include '/': {:?}",
            watch_roots
        );
        for expected in [&proj_root, &radar_zone, &dedup_dir, &tmp_dir, &vm_extra] {
            assert!(
                watch_roots.contains(expected),
                "watch_roots missing {}: {:?}",
                expected.display(),
                watch_roots
            );
        }
    }

    #[test]
    fn inspect_bloated_git_dir_emits_strictly_report_only_candidate_above_threshold() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("huge_repo");
        let dot_git = repo.join(".git/objects/pack");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::write(dot_git.join("pack-001.pack"), vec![9u8; 128 * 1024]).unwrap();

        let dev = std::fs::symlink_metadata(&repo).unwrap().dev();
        let now = Utc::now();

        // Below 512 MiB default threshold -> None.
        assert!(
            inspect_bloated_git_dir(
                "projects",
                "root",
                &repo,
                dev,
                now,
                BLOATED_GIT_MIN_BYTES,
                None,
                None,
            )
            .is_none()
        );

        // Above threshold -> emits strictly report-only, ineligible UnknownLarge candidate!
        let cand = inspect_bloated_git_dir(
            "projects",
            "root",
            &repo,
            dev,
            now,
            64 * 1024,
            None,
            None,
        )
        .expect("bloated .git directory above threshold must emit advisory candidate");
        assert_eq!(cand.path, repo.join(".git"));
        assert_eq!(cand.class, ArtifactClass::UnknownLarge);
        assert_eq!(cand.intended_action, ClassAction::Report);
        assert!(!cand.eligible);
        assert!(
            cand.block_reasons
                .iter()
                .any(|r| r.contains("bloated .git directory"))
        );
    }
}

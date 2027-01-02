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
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Instant;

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanTimings {
    pub phases_ms: BTreeMap<String, f64>,
}

impl PlanTimings {
    pub fn record(&mut self, phase: impl Into<String>, ms: f64) {
        self.phases_ms.insert(phase.into(), ms);
    }

    pub fn render_stderr(&self) -> String {
        let mut out = String::from("wsgc timings (ms):\n");
        let ordered = [
            "detectors.t3",
            "detectors.proc",
            "detectors.ext_queues",
            "detectors.volumes",
            "detectors.fs_delta",
            "detectors.total",
            "roots.total",
        ];
        for key in ordered {
            if let Some(ms) = self.phases_ms.get(key) {
                out.push_str(&format!("  {:<28} {:>8.2} ms\n", key, ms));
            }
        }
        for (key, ms) in &self.phases_ms {
            if key.starts_with("roots.") && key != "roots.total" {
                out.push_str(&format!("  {:<28} {:>8.2} ms\n", key, ms));
            }
        }
        if let Some(ms) = self.phases_ms.get("collectors.total") {
            out.push_str(&format!("  {:<28} {:>8.2} ms\n", "collectors.total", ms));
        }
        for (key, ms) in &self.phases_ms {
            if key.starts_with("collectors.") && key != "collectors.total" {
                out.push_str(&format!("  {:<28} {:>8.2} ms\n", key, ms));
            }
        }
        for key in ["radar.total", "provenance", "dir_cache_flush", "total_ms"] {
            if let Some(ms) = self.phases_ms.get(key) {
                out.push_str(&format!("  {:<28} {:>8.2} ms\n", key, ms));
            }
        }
        out
    }
}

pub fn build_plan(policy: &Policy) -> Result<Plan> {
    build_plan_with_profile(policy, crate::collectors::ScanProfile::Full)
}

/// Minimum `.git` (non-LFS) directory size (512 MiB) before emitting a strictly report-only bloat advisory.
const BLOATED_GIT_MIN_BYTES: u64 = 512 * 1024 * 1024;
/// Minimum `.git/lfs` cache size (256 MiB) before emitting a strictly report-only LFS bloat advisory.
const BLOATED_GIT_LFS_MIN_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum `target/{debug,release}/incremental` size (256 MiB) before emitting a zero-double-counting granular hint.
const GRANULAR_INCREMENTAL_HINT_MIN_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum size (16 MiB) for a surgical Cargo intermediate subdir (`deps/`, `incremental/`,
/// `build/`, `.fingerprint/`, `examples/`, `doc/`, `tmp/`, `flycheck*`, `criterion/`, etc.)
/// emitted when `preserve_release_binaries = true`.
const MIN_CARGO_INTERMEDIATE_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum size (256 MiB) for dated/named backup project dirs inside managed roots.
const DATED_BACKUP_MIN_BYTES: u64 = 256 * 1024 * 1024;
/// Schema version for `CachedProjectDiscovery` stored in `dir_cache`'s `kv_cache`.
const PROJ_DISC_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedProjectDiscovery {
    schema: u32,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    cache_dirs: Vec<PathBuf>,
    repo_worktrees: Vec<PathBuf>,
    #[serde(default)]
    repo_worktree_pools: Vec<PathBuf>,
    #[serde(default)]
    worktree_caches: BTreeMap<PathBuf, Vec<PathBuf>>,
    git_dir_bloated: bool,
    git_lfs_bloated: bool,
    #[serde(default)]
    unknown_threshold_bytes: u64,
    #[serde(default)]
    large_other_subdirs: Vec<PathBuf>,
}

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
        if crate::fs::is_network_share_path_deep(&p) {
            return;
        }
        out.push(p);
    };
    let push_if_exists = |out: &mut Vec<PathBuf>, raw: &str| {
        let p = crate::config::expand_tilde(Path::new(raw));
        if !crate::fs::is_network_share_path_deep(&p) && p.exists() {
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
        if !crate::fs::is_network_share_path_deep(&p) && p.is_dir() {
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
            if !crate::fs::is_network_share_path_deep(d) && d.exists() {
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
    build_plan_with_profile_and_timings(policy, profile).map(|(plan, _)| plan)
}

fn is_root_queue_protected(policy: &Policy, root_name: &str) -> bool {
    policy.external_queues.values().any(|eq| {
        eq.protected_roots.is_empty() || eq.protected_roots.iter().any(|r| r == root_name)
    })
}

pub fn build_plan_with_profile_and_timings(
    policy: &Policy,
    profile: crate::collectors::ScanProfile,
) -> Result<(Plan, PlanTimings)> {
    let t_total = Instant::now();
    let mut timings = PlanTimings::default();
    let now = Utc::now();
    let plan_id = format!("plan-{}", now.format("%Y%m%dT%H%M%SZ"));

    let ups_blocked = policy.ups_sentinels.iter().any(|p| p.exists());

    let dir_cache = crate::fs::DirSizeCache::open_optional(&policy.state_dir);

    let watch_roots = build_watch_roots(policy);
    let live_journal = cfg!(target_os = "macos").then(|| policy.state_dir.join("dirty-dirs.json"));

    let (non_queue_roots, queue_protected_roots): (Vec<_>, Vec<_>) = policy
        .roots
        .iter()
        .partition(|(rname, _)| !is_root_queue_protected(policy, rname));

    // Pipeline remote/external queue inspection (`h_ext`, which may incur 41-160ms SSH latency)
    // concurrently with local detectors, collectors, radar, and all non-queue roots!
    let t_det = Instant::now();
    let (
        t3_snap,
        t3_ms,
        proc_snap,
        proc_ms,
        lease_store,
        ext_queues,
        ext_ms,
        volumes,
        vols_ms,
        fs_delta,
        delta_ms,
        det_total_ms,
        summary_map,
        mut candidates,
        root_timings,
        roots_total_ms,
        collectors,
        collector_timings,
        collectors_total_ms,
        mut radar,
        radar_ms,
    ) = std::thread::scope(|s| -> Result<_> {
        let h_ext = s.spawn(|| {
            let t = Instant::now();
            let snap = ExternalQueuesSnapshot::load_all(&policy.external_queues);
            (snap, t.elapsed().as_secs_f64() * 1000.0)
        });

        // Fast local detectors join first (~3ms) while `h_ext` continues running in outer scope.
        let (
            (t3_snap, t3_ms),
            (proc_snap, proc_ms),
            lease_store,
            (volumes_res, vols_ms),
            (fs_delta, delta_ms),
        ) = std::thread::scope(|s_local| {
            let h_t3 = s_local.spawn(|| {
                let t = Instant::now();
                let snap = T3Snapshot::load_cached(&policy.t3, Some(&policy.state_dir));
                (snap, t.elapsed().as_secs_f64() * 1000.0)
            });
            let h_proc = s_local.spawn(|| {
                let t = Instant::now();
                let snap = ProcessSnapshot::capture();
                (snap, t.elapsed().as_secs_f64() * 1000.0)
            });
            let h_vols = s_local.spawn(|| -> (Result<BTreeMap<String, VolumeStatus>>, f64) {
                let t = Instant::now();
                let mut vols = BTreeMap::new();
                for (vname, vcfg) in &policy.volumes {
                    match inspect_volume(vname, vcfg) {
                        Ok(v) => {
                            vols.insert(vname.clone(), v);
                        }
                        Err(e) => return (Err(e), t.elapsed().as_secs_f64() * 1000.0),
                    }
                }
                (Ok(vols), t.elapsed().as_secs_f64() * 1000.0)
            });
            let h_delta = s_local.spawn(|| {
                let t = Instant::now();
                let d = crate::fs::fsevents::capture_fs_delta(
                    dir_cache.as_ref(),
                    &watch_roots,
                    live_journal.as_deref(),
                    now.timestamp(),
                );
                (d, t.elapsed().as_secs_f64() * 1000.0)
            });

            let lease_store = LeaseStore::load(&policy.state_dir);

            let t3_res = h_t3.join().unwrap_or_else(|_| {
                (
                    T3Snapshot::load_cached(&policy.t3, Some(&policy.state_dir)),
                    0.0,
                )
            });
            let proc_res = h_proc
                .join()
                .unwrap_or_else(|_| (ProcessSnapshot::capture(), 0.0));
            let vols_res = match h_vols.join() {
                Ok(r) => r,
                Err(_) => (Ok(BTreeMap::new()), 0.0),
            };
            let delta_res = h_delta
                .join()
                .unwrap_or_else(|_| (FsChangeDelta::default(), 0.0));

            (t3_res, proc_res, lease_store, vols_res, delta_res)
        });
        let det_local_ms = t_det.elapsed().as_secs_f64() * 1000.0;

        let volumes = volumes_res?;
        let delta_ref = fs_delta.available.then_some(&fs_delta);

        // Immediately launch collectors + radar AND scan non-queue roots concurrently
        // while `h_ext` is still running in the background!
        let (
            (ext_queues, ext_ms),
            roots_res,
            (collectors, collector_timings, collectors_total_ms),
            (radar, radar_ms),
        ) = std::thread::scope(|s_work| {
            let h_collectors = s_work.spawn(|| {
                let t = Instant::now();
                let (reps, per_col) =
                    crate::collectors::collect_all_with_profile_delta_and_timings(
                        policy,
                        now,
                        &t3_snap,
                        &proc_snap,
                        profile,
                        dir_cache.as_ref(),
                        delta_ref,
                    );
                (reps, per_col, t.elapsed().as_secs_f64() * 1000.0)
            });
            let h_radar = (profile == crate::collectors::ScanProfile::Full).then(|| {
                s_work.spawn(|| {
                    let t = Instant::now();
                    let r = crate::radar::scan_radar_with_delta(
                        policy,
                        now,
                        &t3_snap,
                        &[],
                        dir_cache.as_ref(),
                        delta_ref,
                    );
                    (r, t.elapsed().as_secs_f64() * 1000.0)
                })
            });

            // Phase 2a: scan all non-queue roots immediately using an empty queue snapshot.
            let empty_ext = ExternalQueuesSnapshot { queues: Vec::new() };
            let non_queue_res = scan_roots_subset_timed(
                policy,
                &non_queue_roots,
                &volumes,
                now,
                &t3_snap,
                &proc_snap,
                &lease_store,
                &empty_ext,
                dir_cache.as_ref(),
                delta_ref,
            );

            // Phase 2b: join `h_ext` now (SSH latency hidden behind collectors, radar & non-queue roots).
            let ext_res = h_ext.join().unwrap_or_else(|_| {
                (
                    ExternalQueuesSnapshot::load_all(&policy.external_queues),
                    0.0,
                )
            });

            let roots_res = non_queue_res.and_then(
                |(mut summary_map, mut candidates, mut root_timings, mut roots_total_ms)| {
                    // Exactness fallback: if any external queue holds an active host-wide timing
                    // lease veto, re-evaluate non-queue roots (already warm in `dir_cache`) with
                    // `&ext_res.0` so every candidate verdict & eligibility matches 100%.
                    if ext_res.0.timing_lease_veto().is_some() && !non_queue_roots.is_empty() {
                        let (re_sum, re_cands, re_timings, re_ms) = scan_roots_subset_timed(
                            policy,
                            &non_queue_roots,
                            &volumes,
                            now,
                            &t3_snap,
                            &proc_snap,
                            &lease_store,
                            &ext_res.0,
                            dir_cache.as_ref(),
                            delta_ref,
                        )?;
                        summary_map = re_sum;
                        candidates = re_cands;
                        root_timings = re_timings;
                        roots_total_ms = re_ms;
                    }

                    // Phase 2c: scan queue-protected roots (e.g. `roots.spice`) with `&ext_res.0`.
                    if !queue_protected_roots.is_empty() {
                        let (q_sum, q_cands, q_timings, q_ms) = scan_roots_subset_timed(
                            policy,
                            &queue_protected_roots,
                            &volumes,
                            now,
                            &t3_snap,
                            &proc_snap,
                            &lease_store,
                            &ext_res.0,
                            dir_cache.as_ref(),
                            delta_ref,
                        )?;
                        summary_map.extend(q_sum);
                        candidates.extend(q_cands);
                        root_timings.extend(q_timings);
                        roots_total_ms += q_ms;
                    }

                    Ok((summary_map, candidates, root_timings, roots_total_ms))
                },
            );

            let col_res = h_collectors
                .join()
                .unwrap_or_else(|_| (Vec::new(), BTreeMap::new(), 0.0));
            let radar_res = match h_radar {
                Some(h) => match h.join() {
                    Ok(r) => r,
                    Err(_) => (
                        crate::radar::RadarReport {
                            enabled: policy.radar.enabled,
                            min_size_gib: policy.radar.min_size_gib,
                            zones: Vec::new(),
                            entries: Vec::new(),
                            clusters: Vec::new(),
                        },
                        0.0,
                    ),
                },
                None => (
                    crate::radar::RadarReport {
                        enabled: false,
                        min_size_gib: policy.radar.min_size_gib,
                        zones: Vec::new(),
                        entries: Vec::new(),
                        clusters: Vec::new(),
                    },
                    0.0,
                ),
            };

            (ext_res, roots_res, col_res, radar_res)
        });

        let (summary_map, candidates, root_timings, roots_total_ms) = roots_res?;
        let det_total_ms = det_local_ms.max(ext_ms);

        Ok((
            t3_snap,
            t3_ms,
            proc_snap,
            proc_ms,
            lease_store,
            ext_queues,
            ext_ms,
            volumes,
            vols_ms,
            fs_delta,
            delta_ms,
            det_total_ms,
            summary_map,
            candidates,
            root_timings,
            roots_total_ms,
            collectors,
            collector_timings,
            collectors_total_ms,
            radar,
            radar_ms,
        ))
    })?;

    timings.record("detectors.t3", t3_ms);
    timings.record("detectors.proc", proc_ms);
    timings.record("detectors.ext_queues", ext_ms);
    timings.record("detectors.volumes", vols_ms);
    timings.record("detectors.fs_delta", delta_ms);
    timings.record("detectors.total", det_total_ms);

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
    #[cfg(target_os = "macos")]
    {
        let has_fda = crate::fs::macos_has_full_disk_access();
        let guard_active = crate::fs::macos_tcc_guard_active();
        detectors.push(DetectorHealth {
            name: "macos_tcc".into(),
            ok: !guard_active,
            detail: if has_fda {
                "full_disk_access=true (all TCC-protected paths & external volumes scannable)".into()
            } else if guard_active {
                "full_disk_access=false, daemon_guard=active (skipping TCC-protected dirs & /Volumes/*; grant Full Disk Access to /Applications/WSGC.app)".into()
            } else {
                "full_disk_access=false (interactive mode)".into()
            },
        });
    }

    // Reassemble `roots_summary` in exact canonical `policy.roots` order.
    let mut summary_map = summary_map;
    let roots_summary: Vec<RootSummary> = policy
        .roots
        .keys()
        .filter_map(|rname| summary_map.remove(rname))
        .collect();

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

    timings.record("roots.total", roots_total_ms);
    for (rname, rms) in root_timings {
        timings.record(format!("roots.{}", rname), rms);
    }
    timings.record("collectors.total", collectors_total_ms);
    for (cname, cms) in collector_timings {
        timings.record(format!("collectors.{}", cname), cms);
    }
    timings.record("radar.total", radar_ms);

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

    let t_flush = Instant::now();
    if let Some(ref dc) = dir_cache {
        dc.flush();
    }
    timings.record("dir_cache_flush", t_flush.elapsed().as_secs_f64() * 1000.0);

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

    let t_prov = Instant::now();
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
    timings.record("provenance", t_prov.elapsed().as_secs_f64() * 1000.0);
    timings.record("total_ms", t_total.elapsed().as_secs_f64() * 1000.0);

    Ok((plan, timings))
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn scan_roots_subset_timed(
    policy: &Policy,
    roots: &[(&String, &RootConfig)],
    volumes: &BTreeMap<String, VolumeStatus>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
    ext_queues: &ExternalQueuesSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Result<(
    BTreeMap<String, RootSummary>,
    Vec<Candidate>,
    BTreeMap<String, f64>,
    f64,
)> {
    let t_all = Instant::now();
    let mut roots_summary = BTreeMap::new();
    let mut candidates = Vec::new();
    let mut root_timings = BTreeMap::new();

    for &(rname, rcfg) in roots {
        let t_root = Instant::now();
        if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(&rcfg.path) {
            roots_summary.insert(
                rname.clone(),
                RootSummary {
                    name: rname.clone(),
                    volume: rcfg.volume.clone(),
                    path: rcfg.path.clone(),
                    skipped_reason: Some(format!("skipped network/non-local root: {}", reason)),
                    total_candidate_bytes: 0,
                    reclaimable_bytes: 0,
                    unknown_large_bytes: 0,
                    budget_bytes: rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024),
                    over_budget: false,
                },
            );
            root_timings.insert(rname.clone(), t_root.elapsed().as_secs_f64() * 1000.0);
            continue;
        }
        if crate::fs::macos_tcc_skip_path(&rcfg.path) {
            roots_summary.insert(
                rname.clone(),
                RootSummary {
                    name: rname.clone(),
                    volume: rcfg.volume.clone(),
                    path: rcfg.path.clone(),
                    skipped_reason: Some(
                        "skipped macOS TCC-protected root (grant Full Disk Access to /Applications/WSGC.app)"
                            .into(),
                    ),
                    total_candidate_bytes: 0,
                    reclaimable_bytes: 0,
                    unknown_large_bytes: 0,
                    budget_bytes: rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024),
                    over_budget: false,
                },
            );
            root_timings.insert(rname.clone(), t_root.elapsed().as_secs_f64() * 1000.0);
            continue;
        }
        let vol = &volumes[&rcfg.volume];
        if !vol.mounted || !vol.uuid_matched {
            roots_summary.insert(
                rname.clone(),
                RootSummary {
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
                },
            );
            root_timings.insert(rname.clone(), t_root.elapsed().as_secs_f64() * 1000.0);
            continue;
        }
        if !rcfg.path.is_dir() {
            roots_summary.insert(
                rname.clone(),
                RootSummary {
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
                },
            );
            root_timings.insert(rname.clone(), t_root.elapsed().as_secs_f64() * 1000.0);
            continue;
        }

        let expected_dev = match std::fs::symlink_metadata(&rcfg.path) {
            Ok(m) if !m.file_type().is_symlink() => m.dev(),
            _ => {
                roots_summary.insert(
                    rname.clone(),
                    RootSummary {
                        name: rname.clone(),
                        volume: rcfg.volume.clone(),
                        path: rcfg.path.clone(),
                        skipped_reason: Some("root path is a symlink or unreadable".into()),
                        total_candidate_bytes: 0,
                        reclaimable_bytes: 0,
                        unknown_large_bytes: 0,
                        budget_bytes: rcfg.budget_gib.map(|g| g * 1024 * 1024 * 1024),
                        over_budget: false,
                    },
                );
                root_timings.insert(rname.clone(), t_root.elapsed().as_secs_f64() * 1000.0);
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
        root_timings.insert(rname.clone(), t_root.elapsed().as_secs_f64() * 1000.0);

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

        roots_summary.insert(
            rname.clone(),
            RootSummary {
                name: rname.clone(),
                volume: rcfg.volume.clone(),
                path: rcfg.path.clone(),
                skipped_reason: None,
                total_candidate_bytes,
                reclaimable_bytes,
                unknown_large_bytes,
                budget_bytes,
                over_budget,
            },
        );

        candidates.extend(root_cands);
    }

    Ok((
        roots_summary,
        candidates,
        root_timings,
        t_all.elapsed().as_secs_f64() * 1000.0,
    ))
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
    if crate::fs::is_network_share_path_deep(&rcfg.path)
        || (crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(&rcfg.path))
    {
        return Ok(Vec::new());
    }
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

    // 0. Declarative `ArtifactClass::ExperimentRuns` (root-level retention of direct child runs).
    // Preserves the newest `keep_last` runs completely untouched (allowing normal inner build_cache
    // scanning inside kept runs), while emitting `ExperimentRuns` candidates for older runs and
    // suppressing duplicate `UnknownLarge` / overlapping inner `BuildCache` candidates for them.
    let mut captured_experiment_dirs: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();
    let mut experiment_candidates: Vec<Candidate> = Vec::new();
    if let Some(exp_cp) = rcfg.classes.get(&ArtifactClass::ExperimentRuns)
        && exp_cp.enabled
    {
        let host_protect_globs = {
            let mut builder = globset::GlobSetBuilder::new();
            for pat in &rcfg.protect {
                if let Ok(g) = globset::Glob::new(pat) {
                    builder.add(g);
                }
            }
            builder.build().ok()
        };
        let pattern_globs = if exp_cp.patterns.is_empty() {
            None
        } else {
            let mut builder = globset::GlobSetBuilder::new();
            for pat in &exp_cp.patterns {
                if let Ok(g) = globset::Glob::new(pat) {
                    builder.add(g);
                }
            }
            builder.build().ok()
        };

        let mut matched_dirs: Vec<(PathBuf, String)> = Vec::new();
        if let Ok(exp_entries) = std::fs::read_dir(&rcfg.path) {
            for entry in exp_entries.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_dir() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == policy.quarantine.dir_name || is_hard_denied_path(&p) {
                    continue;
                }
                if !rcfg.opt_in_subdirs.is_empty()
                    && !rcfg.opt_in_subdirs.iter().any(|o| o == &name)
                {
                    continue;
                }
                if host_protect_globs
                    .as_ref()
                    .is_some_and(|g| g.is_match(&name))
                {
                    continue;
                }
                if !exp_cp.patterns.is_empty() {
                    let Some(ref pg) = pattern_globs else {
                        continue;
                    };
                    if !pg.is_match(&name) {
                        continue;
                    }
                }
                if rcfg.allow_project_config
                    && let Ok(Some(proj_cfg)) = ProjectConfig::load_optional(&p)
                    && let Ok(eff) =
                        ProjectConfig::tighten(Some(&proj_cfg), &rcfg.protect, &rcfg.classes)
                    && eff.protect_globs.is_match(&name)
                {
                    continue;
                }
                matched_dirs.push((p, name));
            }
        }

        let measure_one = |(p, name): (PathBuf, String)| -> Option<(PathBuf, String, DirStats)> {
            let stats = measure_directory_cached_with_delta(
                dir_cache,
                &p,
                expected_dev,
                now.timestamp(),
                CACHE_DIR_STABLE_SECS,
                DEFAULT_DIR_CACHE_TTL_SECS,
                delta,
            )
            .ok()?;
            Some((p, name, stats))
        };
        let mut measured_runs: Vec<(PathBuf, String, DirStats)> = if matched_dirs.len() > 1 {
            matched_dirs.into_par_iter().filter_map(measure_one).collect()
        } else {
            matched_dirs.into_iter().filter_map(measure_one).collect()
        };

        // Sort newest first (`newest_mtime_secs` DESC), tie-breaking deterministically by path ASC.
        measured_runs.sort_by(|a, b| {
            b.2.newest_mtime_secs
                .cmp(&a.2.newest_mtime_secs)
                .then_with(|| a.0.cmp(&b.0))
        });

        let older_runs: Vec<(PathBuf, String, DirStats)> =
            measured_runs.into_iter().skip(exp_cp.keep_last).collect();

        let req_idle = exp_cp.idle_hours.max(queue_min_idle);
        // Defense-in-depth clamp: ExperimentRuns can NEVER use direct Delete.
        let clamped_action = match exp_cp.action {
            ClassAction::Delete => ClassAction::Quarantine,
            other => other,
        };

        let eval_run =
            |(run_path, _dir_name, stats): (PathBuf, String, DirStats)| -> Option<Candidate> {
                let mut extra_verdicts = Vec::new();
                if let Some(marker) = find_pin_marker_name(&run_path, &exp_cp.pin_markers) {
                    extra_verdicts.push(DetectorVerdict {
                        detector: "pin_marker".into(),
                        state: ActivityState::Active,
                        reason: format!("pinned by {} marker in {}", marker, run_path.display()),
                    });
                }
                extra_verdicts.extend(experiment_run_git_verdicts(&run_path, expected_dev));

                evaluate_candidate(
                    root_name,
                    &rcfg.volume,
                    &rcfg.path,
                    &run_path,
                    &run_path,
                    ArtifactClass::ExperimentRuns,
                    expected_dev,
                    now,
                    req_idle,
                    clamped_action,
                    true,
                    false,
                    rcfg.require_lease || exp_cp.require_lease_done,
                    exp_cp.require_collected,
                    t3_snap,
                    proc_snap,
                    lease_store,
                    ext_queues,
                    dir_cache,
                    delta,
                    Some(stats),
                    None,
                    &extra_verdicts,
                )
                .ok()
                .flatten()
            };

        let evaluated: Vec<Candidate> = if older_runs.len() > 1 {
            older_runs.into_par_iter().filter_map(eval_run).collect()
        } else {
            older_runs.into_iter().filter_map(eval_run).collect()
        };

        for cand in evaluated {
            captured_experiment_dirs.insert(cand.path.clone());
            experiment_candidates.push(cand);
        }
    }

    let scan_one = |(proj_dir, dir_name): &(PathBuf, String)| -> Result<Vec<Candidate>> {
        let mut out = Vec::new();
        if !captured_experiment_dirs.is_empty()
            && (captured_experiment_dirs.contains(proj_dir)
                || captured_experiment_dirs
                    .iter()
                    .any(|exp| proj_dir.starts_with(exp)))
        {
            return Ok(out);
        }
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

        let proj_meta = match std::fs::symlink_metadata(proj_dir) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() && m.dev() == expected_dev => m,
            _ => return Ok(out),
        };
        let proj_dev = proj_meta.dev();
        let proj_top_mtime = proj_meta.mtime();
        let proj_top_ctime = proj_meta.ctime();
        let proj_disc_key = format!("proj_disc:{}", proj_dir.display());
        let proj_delta_clean = delta
            .map(|d| d.is_subtree_clean(proj_dir) && !d.requires_meta_check_for(proj_dir))
            .unwrap_or(false);

        let proj_disc_ttl = if proj_delta_clean {
            RADAR_DIR_CACHE_TTL_SECS
        } else if now.timestamp().saturating_sub(proj_top_mtime) >= RADAR_DIR_CACHE_STABLE_SECS {
            // Safe short-TTL (15 min) project-structure cache when top-level dir is cold
            // even without kernel FSEvents: every discovered cache path is STILL checked live
            // against process/T3/queue detectors and measured individually.
            900
        } else {
            0
        };

        let cached_disc: Option<CachedProjectDiscovery> = if proj_disc_ttl > 0 {
            dir_cache
                .and_then(|dc| dc.get_kv(&proj_disc_key, proj_disc_ttl, now.timestamp()))
                .and_then(|raw| serde_json::from_str::<CachedProjectDiscovery>(&raw).ok())
                .filter(|c| {
                    c.schema == PROJ_DISC_SCHEMA_VERSION
                        && c.dev == proj_dev
                        && c.top_mtime == proj_top_mtime
                        && c.top_ctime == proj_top_ctime
                })
        } else {
            None
        };

        let is_linked_wt = rcfg.kind == RootKind::Worktrees || proj_dir.join(".git").is_file();

        // 1. Discover marker-verified regenerable build caches inside this project/worktree.
        let cache_class = if is_linked_wt {
            ArtifactClass::WorktreeDehydrate
        } else {
            ArtifactClass::BuildCache
        };

        let mut discovered_any = false;
        let mut covered_cache_roots: Vec<PathBuf> = Vec::new();
        let raw_cache_dirs = match cached_disc.as_ref() {
            Some(c) => c.cache_dirs.clone(),
            None => find_verified_build_caches(proj_dir, expected_dev),
        };
        for cache_path in &raw_cache_dirs {
            let rel = cache_path
                .strip_prefix(proj_dir)
                .unwrap_or(cache_path)
                .to_string_lossy();
            if eff.protect_globs.is_match(rel.as_ref()) || is_hard_denied_path(cache_path) {
                continue;
            }
            discovered_any = true;
            covered_cache_roots.push(cache_path.clone());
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
            let preserve_release_binaries = cp
                .map(|c| c.preserve_release_binaries)
                .unwrap_or(false)
                || eff.preserve_release_binaries;

            if preserve_release_binaries && is_verified_cargo_target_dir(cache_path, proj_dir) {
                // Surgical mode: target ONLY intermediate Cargo subdirs (`deps/`, `incremental/`,
                // `build/`, `.fingerprint/`, `examples/`, `doc/`, `tmp/`, `flycheck*`, etc.)
                // >= 16 MiB so compiled binaries in `target/<profile>/<bin>` stay 100% intact,
                // AND always pair `.fingerprint/` of any profile whose `deps/` or `build/` is
                // pruned (even if `.fingerprint/` is < 16 MiB) so `cargo build` rebuilds cleanly.
                // Never fall back to deleting the whole `target/` if 0 intermediate subdirs qualify.
                let surgical_cands = evaluate_cargo_intermediates_surgical(
                    root_name,
                    &rcfg.volume,
                    &rcfg.path,
                    cache_path,
                    proj_dir,
                    proj_dir,
                    cache_class,
                    expected_dev,
                    now,
                    req_idle,
                    action,
                    enabled,
                    rcfg.require_lease,
                    &eff.protect_globs,
                    t3_snap,
                    proc_snap,
                    lease_store,
                    ext_queues,
                    dir_cache,
                    delta,
                );
                out.extend(surgical_cands);
            } else if let Ok(Some(cand)) = evaluate_candidate(
                root_name,
                &rcfg.volume,
                &rcfg.path,
                cache_path,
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
                None,
                &[],
            ) {
                out.push(cand);
            }
        }

        // 1b. Universal repo-local AI worktree pool discovery (.codex-worktrees, .claude/worktrees,
        // .claude-worktrees, .codex/worktrees, .worktrees, .agent-worktrees, *-worktrees, *_worktrees)
        // inside normal project roots!
        let mut discovered_pools: Vec<PathBuf> = Vec::new();
        let mut raw_repo_pools: Vec<PathBuf> = Vec::new();
        let mut raw_repo_worktrees: Vec<PathBuf> = Vec::new();
        let mut raw_wt_caches: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
        if !is_linked_wt {
            raw_repo_pools = match cached_disc.as_ref() {
                Some(c) => c.repo_worktree_pools.clone(),
                None => find_repo_worktree_pools(proj_dir, expected_dev),
            };
            for pool_dir in &raw_repo_pools {
                let rel_pool = pool_dir
                    .strip_prefix(proj_dir)
                    .unwrap_or(pool_dir)
                    .to_string_lossy();
                if eff.protect_globs.is_match(rel_pool.as_ref()) || is_hard_denied_path(pool_dir) {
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

                let wt_dirs: Vec<PathBuf> = match cached_disc.as_ref() {
                    Some(c) => c
                        .repo_worktrees
                        .iter()
                        .filter(|wt| wt.parent() == Some(pool_dir.as_path()))
                        .cloned()
                        .collect(),
                    None => {
                        let mut found_wts = Vec::new();
                        if let Ok(wt_entries) = std::fs::read_dir(pool_dir) {
                            for wte in wt_entries.flatten() {
                                let wt_dir = wte.path();
                                if is_same_dev_dir(&wt_dir, expected_dev)
                                    && !is_hard_denied_path(&wt_dir)
                                {
                                    found_wts.push(wt_dir);
                                }
                            }
                        }
                        found_wts.sort();
                        found_wts
                    }
                };
                raw_repo_worktrees.extend(wt_dirs.iter().cloned());

                struct WorktreeEvalResult {
                    wt_path: PathBuf,
                    wt_caches: Vec<PathBuf>,
                    cands: Vec<Candidate>,
                    captured: u64,
                    discovered: bool,
                }

                let cached_wt_caches_ref = cached_disc.as_ref().map(|c| &c.worktree_caches);
                let eval_wt = |wt_dir: &PathBuf| -> WorktreeEvalResult {
                    let mut local_cands = Vec::new();
                    let mut wt_cache_bytes = 0u64;
                    let mut local_captured = 0u64;
                    let mut local_discovered = false;

                    let wt_caches: Vec<PathBuf> = match cached_wt_caches_ref
                        .and_then(|m| m.get(wt_dir))
                    {
                        Some(v) => v.clone(),
                        None => find_verified_build_caches(wt_dir, expected_dev),
                    };

                    for wt_cache in &wt_caches {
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
                        let preserve_release_binaries = cp
                            .map(|c| c.preserve_release_binaries)
                            .unwrap_or(false)
                            || eff.preserve_release_binaries;

                        if preserve_release_binaries
                            && is_verified_cargo_target_dir(wt_cache, wt_dir)
                        {
                            for cand in evaluate_cargo_intermediates_surgical(
                                root_name,
                                &rcfg.volume,
                                &rcfg.path,
                                wt_cache,
                                wt_dir,
                                proj_dir,
                                ArtifactClass::WorktreeDehydrate,
                                expected_dev,
                                now,
                                req_idle,
                                action,
                                enabled,
                                rcfg.require_lease,
                                &eff.protect_globs,
                                t3_snap,
                                proc_snap,
                                lease_store,
                                ext_queues,
                                dir_cache,
                                delta,
                            ) {
                                wt_cache_bytes =
                                    wt_cache_bytes.saturating_add(cand.stats.total_bytes);
                                local_captured =
                                    local_captured.saturating_add(cand.stats.total_bytes);
                                local_cands.push(cand);
                            }
                        } else if let Ok(Some(cand)) = evaluate_candidate(
                            root_name,
                            &rcfg.volume,
                            &rcfg.path,
                            wt_cache,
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
                            None,
                            &[],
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
                        let orphaned_gitdir = crate::reclaim::worktrees::detect_orphaned_gitdir(wt_dir);
                        if let Some(missing_gitdir) = orphaned_gitdir {
                            if residual > 0 && let Ok(identity) = FileIdentity::capture(wt_dir) {
                                local_discovered = true;
                                local_captured = local_captured.saturating_add(residual);
                                let idle_hours = ((now.timestamp() - wt_stats.newest_mtime_secs)
                                    .max(0) as f64)
                                    / 3600.0;
                                let mut adj_stats = wt_stats;
                                adj_stats.total_bytes = residual;
                                let mut block_reasons = vec![format!(
                                    "report-only: cross-host orphaned/prunable AI worktree (missing gitdir: {})",
                                    missing_gitdir.display()
                                )];
                                append_keep_pin_reason_if_present(
                                    &mut block_reasons,
                                    wt_dir,
                                    &rcfg.path,
                                    now,
                                );
                                local_cands.push(Candidate {
                                    id: String::new(),
                                    root: root_name.to_string(),
                                    volume: rcfg.volume.clone(),
                                    path: wt_dir.clone(),
                                    sanitized_name: sanitize_basename(wt_dir),
                                    class: ArtifactClass::WorktreePrune,
                                    identity,
                                    stats: adj_stats,
                                    idle_hours,
                                    required_idle_hours: u64::MAX,
                                    intended_action: ClassAction::Report,
                                    eligible: false,
                                    verdicts: Vec::new(),
                                    block_reasons,
                                });
                            }
                        } else if residual >= unknown_threshold_bytes {
                            local_discovered = true;
                            local_captured = local_captured.saturating_add(residual);
                            if wt_dir.join(".git").is_file() {
                                // Pass `Some(wt_stats)` so `evaluate_candidate` NEVER re-walks
                                // this worktree directory a second time!
                                if let Ok(Some(mut cand)) = evaluate_candidate(
                                    root_name,
                                    &rcfg.volume,
                                    &rcfg.path,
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
                                    None,
                                    &[],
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
                                let mut block_reasons = vec![
                                    "report-only: repo-local AI worktree dir (verify before removing)".into(),
                                ];
                                append_keep_pin_reason_if_present(
                                    &mut block_reasons,
                                    wt_dir,
                                    &rcfg.path,
                                    now,
                                );
                                local_cands.push(Candidate {
                                    id: String::new(),
                                    root: root_name.to_string(),
                                    volume: rcfg.volume.clone(),
                                    path: wt_dir.clone(),
                                    sanitized_name: sanitize_basename(wt_dir),
                                    class: ArtifactClass::WorktreePrune,
                                    identity,
                                    stats: adj_stats,
                                    idle_hours,
                                    required_idle_hours: u64::MAX,
                                    intended_action: ClassAction::Report,
                                    eligible: false,
                                    verdicts: Vec::new(),
                                    block_reasons,
                                });
                            }
                        }
                    }

                    WorktreeEvalResult {
                        wt_path: wt_dir.clone(),
                        wt_caches,
                        cands: local_cands,
                        captured: local_captured,
                        discovered: local_discovered,
                    }
                };

                let wt_results: Vec<WorktreeEvalResult> = if wt_dirs.len() > 1 {
                    wt_dirs.par_iter().map(eval_wt).collect()
                } else {
                    wt_dirs.iter().map(eval_wt).collect()
                };

                let mut pool_captured_bytes = 0u64;
                for res in wt_results {
                    raw_wt_caches.insert(res.wt_path, res.wt_caches);
                    out.extend(res.cands);
                    pool_captured_bytes = pool_captured_bytes.saturating_add(res.captured);
                    discovered_any |= res.discovered;
                }

                // If the pool as a whole still holds >= unknown_large_mib of unaccounted smaller
                // worktrees (e.g. many 200 MiB worktrees adding up to >1 GiB), surface the pool.
                if pool_captured_bytes == 0
                    && let Ok(stats) = measure_directory_cached_with_delta(
                        dir_cache,
                        pool_dir,
                        expected_dev,
                        now.timestamp(),
                        RADAR_DIR_CACHE_STABLE_SECS,
                        RADAR_DIR_CACHE_TTL_SECS,
                        delta,
                    )
                    && stats.total_bytes >= unknown_threshold_bytes
                    && let Ok(identity) = FileIdentity::capture(pool_dir)
                {
                    discovered_any = true;
                    let idle_hours =
                        ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                    let mut block_reasons = vec![
                        "repo-local agent worktree pool (report/review-only; prune with git worktree remove)".into(),
                    ];
                    append_keep_pin_reason_if_present(&mut block_reasons, pool_dir, &rcfg.path, now);
                    out.push(Candidate {
                        id: String::new(),
                        root: root_name.to_string(),
                        volume: rcfg.volume.clone(),
                        path: pool_dir.clone(),
                        sanitized_name: sanitize_basename(pool_dir),
                        class: ArtifactClass::UnknownLarge,
                        identity,
                        stats,
                        idle_hours,
                        required_idle_hours: u64::MAX,
                        intended_action: ClassAction::Report,
                        eligible: false,
                        verdicts: Vec::new(),
                        block_reasons,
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
                if let Ok(Some(cand)) = evaluate_candidate(
                    root_name,
                    &rcfg.volume,
                    &rcfg.path,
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
                    None,
                    &[],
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
            if let Ok(Some(cand)) = evaluate_candidate(
                root_name,
                &rcfg.volume,
                &rcfg.path,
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
                None,
                &[],
            ) {
                out.push(cand);
            }
        }

        // 3b. Surface bloated `.git/lfs` (>= 256 MiB) and bloated `.git` (non-LFS >= 512 MiB)
        // strictly report-only (NEVER eligible for deletion/quarantine; `.git` is hard-denied).
        let check_lfs = cached_disc.as_ref().map(|c| c.git_lfs_bloated).unwrap_or(true);
        let mut emitted_lfs_bytes = 0u64;
        let mut git_lfs_bloated = false;
        if check_lfs
            && let Some(mut lfs_cand) = inspect_bloated_git_lfs(
                root_name,
                &rcfg.volume,
                proj_dir,
                expected_dev,
                now,
                BLOATED_GIT_LFS_MIN_BYTES,
                dir_cache,
                delta,
            )
        {
            discovered_any = true;
            git_lfs_bloated = true;
            emitted_lfs_bytes = lfs_cand.stats.total_bytes;
            append_keep_pin_reason_if_present(
                &mut lfs_cand.block_reasons,
                &lfs_cand.path,
                &rcfg.path,
                now,
            );
            out.push(lfs_cand);
        }

        let check_git = cached_disc.as_ref().map(|c| c.git_dir_bloated).unwrap_or(true);
        let mut git_dir_bloated = false;
        if check_git
            && let Some(mut git_cand) = inspect_bloated_git_dir_excluding_lfs(
                root_name,
                &rcfg.volume,
                proj_dir,
                expected_dev,
                now,
                BLOATED_GIT_MIN_BYTES,
                emitted_lfs_bytes,
                dir_cache,
                delta,
            )
        {
            discovered_any = true;
            git_dir_bloated = true;
            append_keep_pin_reason_if_present(
                &mut git_cand.block_reasons,
                &git_cand.path,
                &rcfg.path,
                now,
            );
            out.push(git_cand);
        }

        // 4. Unknown large directories & dated backup directories (strictly report-only — NEVER auto-cleaned).
        let is_dated_backup_proj = is_dated_backup_dir_name(dir_name);
        let backup_threshold_bytes = unknown_threshold_bytes.min(DATED_BACKUP_MIN_BYTES);
        let mut discovered_large_other_subdirs: Vec<PathBuf> = Vec::new();

        if !discovered_any {
            let proj_thresh = if is_dated_backup_proj {
                backup_threshold_bytes
            } else {
                unknown_threshold_bytes
            };
            if let Ok(stats) = measure_directory_cached_with_delta(
                dir_cache,
                proj_dir,
                expected_dev,
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
                delta,
            )
                && stats.total_bytes >= proj_thresh
                && let Ok(identity) = FileIdentity::capture(proj_dir)
            {
                let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                let reason = if is_dated_backup_proj {
                    "report-only: dated backup directory (review before removing)"
                } else {
                    "unclassified large directory (report/advise-only; never auto-cleaned)"
                };
                let mut block_reasons = vec![reason.into()];
                append_keep_pin_reason_if_present(&mut block_reasons, proj_dir, &rcfg.path, now);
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
                    block_reasons,
                });
            }
        } else if is_dated_backup_proj && !is_linked_wt {
            // Dated backup dir with an inner cache/git already emitted: still surface the residual
            // backup project bytes so a multi-GB `*.backup-2026-*` folder never hides behind a tiny cache!
            let already_bytes: u64 = out
                .iter()
                .filter(|c| c.path.starts_with(proj_dir))
                .map(|c| c.stats.total_bytes)
                .sum();
            if let Ok(mut stats) = measure_directory_cached_with_delta(
                dir_cache,
                proj_dir,
                expected_dev,
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
                delta,
            ) {
                let residual = stats.total_bytes.saturating_sub(already_bytes);
                if residual >= backup_threshold_bytes
                    && let Ok(identity) = FileIdentity::capture(proj_dir)
                {
                    let idle_hours =
                        ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                    stats.total_bytes = residual;
                    let mut block_reasons = vec![
                        "report-only: dated backup directory (review before removing)".into(),
                    ];
                    append_keep_pin_reason_if_present(
                        &mut block_reasons,
                        proj_dir,
                        &rcfg.path,
                        now,
                    );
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
                        block_reasons,
                    });
                }
            }
        } else if !is_linked_wt {
            // Even when a project had a tiny `.pytest_cache` or `node_modules` discovered,
            // never hide multi-GB non-cache subdirectories (e.g. `hardware/`, `artifacts/`,
            // `graphify-out/`, `out/`, or nested `*.backup-*`).
            // On a delta-clean CachedProjectDiscovery hit with matching threshold, reuse only
            // the previously-discovered large subdirs with ZERO `read_dir` / small-subdir stats!
            let already_emitted: Vec<PathBuf> = out
                .iter()
                .filter(|c| c.path.starts_with(proj_dir))
                .map(|c| c.path.clone())
                .chain(covered_cache_roots.iter().cloned())
                .collect();

            let sub_candidates: Vec<(PathBuf, bool)> = if let Some(ref c) = cached_disc
                && c.unknown_threshold_bytes == unknown_threshold_bytes
            {
                c.large_other_subdirs
                    .iter()
                    .filter_map(|child| {
                        let cname = child.file_name()?.to_string_lossy().into_owned();
                        if eff.protect_globs.is_match(&cname) || is_hard_denied_path(child) {
                            return None;
                        }
                        if already_emitted
                            .iter()
                            .any(|p| p == child || p.starts_with(child) || child.starts_with(p))
                        {
                            return None;
                        }
                        Some((child.clone(), is_dated_backup_dir_name(&cname)))
                    })
                    .collect()
            } else if let Ok(sub_rd) = std::fs::read_dir(proj_dir) {
                let mut found = Vec::new();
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
                    found.push((child, is_dated_backup_dir_name(&cname)));
                }
                found
            } else {
                Vec::new()
            };

            let inspect_sub = |(child, is_backup): &(PathBuf, bool)| -> Option<Candidate> {
                let thresh = if *is_backup {
                    backup_threshold_bytes
                } else {
                    unknown_threshold_bytes
                };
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
                if stats.total_bytes < thresh {
                    return None;
                }
                let identity = FileIdentity::capture(child).ok()?;
                let idle_hours =
                    ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
                let reason = if *is_backup {
                    "report-only: dated backup directory (review before removing)"
                } else {
                    "unclassified large project subdir (report/advise-only; never auto-cleaned)"
                };
                let mut block_reasons = vec![reason.into()];
                append_keep_pin_reason_if_present(&mut block_reasons, child, &rcfg.path, now);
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
                    block_reasons,
                })
            };

            let sub_out: Vec<Candidate> = if sub_candidates.len() > 1 {
                sub_candidates.par_iter().filter_map(inspect_sub).collect()
            } else {
                sub_candidates.iter().filter_map(inspect_sub).collect()
            };
            for c in &sub_out {
                discovered_large_other_subdirs.push(c.path.clone());
            }
            out.extend(sub_out);
        }

        // Persist project discovery snapshot into `dir_cache` KV store so future clean scans
        // skip thousands of `readdir`/`lstat` syscalls per project!
        if cached_disc.is_none()
            && let Some(dc) = dir_cache
        {
            let disc = CachedProjectDiscovery {
                schema: PROJ_DISC_SCHEMA_VERSION,
                dev: proj_dev,
                top_mtime: proj_top_mtime,
                top_ctime: proj_top_ctime,
                cache_dirs: raw_cache_dirs,
                repo_worktrees: raw_repo_worktrees,
                repo_worktree_pools: raw_repo_pools,
                worktree_caches: raw_wt_caches,
                git_dir_bloated,
                git_lfs_bloated,
                unknown_threshold_bytes,
                large_other_subdirs: discovered_large_other_subdirs,
            };
            if let Ok(json) = serde_json::to_string(&disc) {
                dc.put_kv(&proj_disc_key, json, now.timestamp());
            }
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

    let mut all_cands = experiment_candidates;
    all_cands.extend(per_dir.into_iter().flatten());
    Ok(all_cands)
}

fn append_keep_pin_reason_if_present(
    block_reasons: &mut Vec<String>,
    path: &Path,
    root_path: &Path,
    now: DateTime<Utc>,
) {
    if let Some(pin) =
        crate::detectors::keep_marker::find_active_keep_pin(path, Some(root_path), now)
    {
        block_reasons.push(crate::detectors::keep_marker::format_keep_pin_reason(&pin));
    }
}

fn is_file_flocked(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| std::fs::OpenOptions::new().read(true).open(path))
    else {
        return false;
    };
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
        }
        false
    } else {
        std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    }
}

/// Check `target_path` and every enclosing ancestor directory up to and including `parent_project`
/// for a currently held Cargo `.cargo-lock` via non-blocking `flock(2)`.
/// Ensures surgical pruning of nested Cargo intermediate subdirs (e.g. `target/release/deps` or
/// `target/proto-target/release/deps`) can NEVER race an active `cargo build`.
fn find_held_enclosing_cargo_lock(target_path: &Path, parent_project: &Path) -> Option<PathBuf> {
    let canon_target = crate::detectors::canonical_or_raw(target_path);
    let canon_parent = crate::detectors::canonical_or_raw(parent_project);

    let mut cur: Option<&Path> = Some(canon_target.as_path());
    while let Some(dir) = cur {
        for lock_name in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
            let lock_path = dir.join(lock_name);
            if lock_path.is_file() && is_file_flocked(&lock_path) {
                return Some(lock_path);
            }
        }
        if dir == canon_parent || !dir.starts_with(&canon_parent) {
            break;
        }
        cur = dir.parent();
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn evaluate_cargo_intermediates_surgical(
    root_name: &str,
    volume_name: &str,
    root_path: &Path,
    target_dir: &Path,
    parent_project: &Path,
    protect_base: &Path,
    cache_class: ArtifactClass,
    expected_dev: u64,
    now: DateTime<Utc>,
    req_idle: u64,
    action: ClassAction,
    enabled: bool,
    require_lease: bool,
    protect_globs: &globset::GlobSet,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
    ext_queues: &ExternalQueuesSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Vec<Candidate> {
    let subdirs = find_cargo_intermediate_subdirs(target_dir, expected_dev);
    let mut non_fp: Vec<PathBuf> = Vec::new();
    let mut fingerprints: Vec<PathBuf> = Vec::new();

    for sub_path in subdirs {
        let sub_rel = sub_path
            .strip_prefix(protect_base)
            .unwrap_or(&sub_path)
            .to_string_lossy();
        if protect_globs.is_match(sub_rel.as_ref()) || is_hard_denied_path(&sub_path) {
            continue;
        }
        if sub_path.file_name().and_then(|s| s.to_str()) == Some(".fingerprint") {
            fingerprints.push(sub_path);
        } else {
            non_fp.push(sub_path);
        }
    }

    let mut out = Vec::new();
    let mut profiles_with_deps_or_build: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();

    for sub_path in non_fp {
        if let Ok(Some(cand)) = evaluate_candidate(
            root_name,
            volume_name,
            root_path,
            &sub_path,
            parent_project,
            cache_class,
            expected_dev,
            now,
            req_idle,
            action,
            enabled,
            false,
            require_lease,
            false,
            t3_snap,
            proc_snap,
            lease_store,
            ext_queues,
            dir_cache,
            delta,
            None,
            Some(MIN_CARGO_INTERMEDIATE_BYTES),
            &[],
        ) {
            let name = sub_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(name, "deps" | "build")
                && let Some(profile_dir) = sub_path.parent()
            {
                profiles_with_deps_or_build.insert(profile_dir.to_path_buf());
            }
            out.push(cand);
        }
    }

    // Always pair `.fingerprint/` with sibling `deps/` or `build/` in the SAME profile
    // (even when `.fingerprint/` is below 16 MiB) so Cargo never sees stale fingerprints
    // pointing to deleted `.rlib`s on the next `cargo build`.
    for fp_path in fingerprints {
        let paired_with_deps = fp_path
            .parent()
            .is_some_and(|p| profiles_with_deps_or_build.contains(p));
        let min_bytes = if paired_with_deps {
            None
        } else {
            Some(MIN_CARGO_INTERMEDIATE_BYTES)
        };
        if let Ok(Some(cand)) = evaluate_candidate(
            root_name,
            volume_name,
            root_path,
            &fp_path,
            parent_project,
            cache_class,
            expected_dev,
            now,
            req_idle,
            action,
            enabled,
            false,
            require_lease,
            false,
            t3_snap,
            proc_snap,
            lease_store,
            ext_queues,
            dir_cache,
            delta,
            None,
            min_bytes,
            &[],
        ) {
            out.push(cand);
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn evaluate_candidate(
    root_name: &str,
    volume_name: &str,
    root_path: &Path,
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
    min_bytes: Option<u64>,
    extra_verdicts: &[DetectorVerdict],
) -> Result<Option<Candidate>> {
    let identity = FileIdentity::capture(target_path)?;

    // SAFETY INVARIANT: Live process, Cargo lock, T3, lease, external-queue, and `.wsgc-keep`
    // detectors are NEVER cached and run BEFORE walking disk so actively-building directories
    // skip expensive 100k-file walks!
    let mut proc_verdict = proc_snap.check_path(target_path);
    if proc_verdict.state == ActivityState::Idle
        && let Some(lock_path) = find_held_enclosing_cargo_lock(target_path, parent_project)
    {
        proc_verdict = DetectorVerdict {
            detector: "os_process".into(),
            state: ActivityState::Active,
            reason: format!("held Cargo flock at {}", lock_path.display()),
        };
    }
    let ext_verdict = ext_queues.check_path(root_name, target_path);
    let keep_verdict =
        crate::detectors::keep_marker::verdict_for_keep_pin(target_path, Some(root_path), now);
    let live_build_active = class.is_regenerable_cache()
        && (proc_verdict.state == ActivityState::Active
            || ext_verdict.state == ActivityState::Active);

    let mut verdicts = vec![
        t3_snap.check_path(target_path, is_worktree_removal),
        proc_verdict,
        lease_store.check_path(target_path, require_collected, require_lease_done),
        ext_verdict,
        keep_verdict,
    ];

    let stats = match precomputed_stats {
        Some(s) => s,
        None => {
            if live_build_active
                && let Some(mut cached_active) =
                    dir_cache.and_then(|dc| dc.get_recent_any(target_path, expected_dev, now.timestamp(), 900))
                && cached_active.file_count >= 5_000
            {
                // Active-build skip-walk: a live OS process or remote build queue is actively
                // compiling inside this huge (>=5k files) regenerable build cache, so reuse
                // its recent cached size (~50ns) instead of walking churning compiler temp files,
                // and clamp newest_mtime to `now` so idle_hours stays 0.0.
                cached_active.newest_mtime_secs = now.timestamp();
                cached_active
            } else {
                measure_directory_cached_with_delta(
                    dir_cache,
                    target_path,
                    expected_dev,
                    now.timestamp(),
                    CACHE_DIR_STABLE_SECS,
                    DEFAULT_DIR_CACHE_TTL_SECS,
                    delta,
                )?
            }
        }
    };
    if let Some(min) = min_bytes
        && stats.total_bytes < min
    {
        return Ok(None);
    }
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;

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
    } else if class != ArtifactClass::ExperimentRuns {
        verdicts.push(git::verdict_for_cache_dehydration(parent_project));
    }
    verdicts.extend_from_slice(extra_verdicts);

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

    // Granular compiler-scratch advisory for non-eligible verified Cargo `target/` directories:
    // inspect `target/{debug,release}/incremental` via `dir_cache` and append a zero-double-counting
    // hint to `block_reasons` instead of emitting an overlapping second `Candidate`.
    if !eligible
        && class.is_regenerable_cache()
        && is_verified_cargo_target_dir(target_path, parent_project)
    {
        append_cargo_incremental_hints(
            target_path,
            expected_dev,
            now,
            &stats,
            live_build_active,
            GRANULAR_INCREMENTAL_HINT_MIN_BYTES,
            dir_cache,
            delta,
            &mut block_reasons,
        );
    }

    Ok(Some(Candidate {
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
    }))
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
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
    inspect_bloated_git_dir_excluding_lfs(
        root_name,
        volume_name,
        proj_dir,
        expected_dev,
        now,
        min_bytes,
        0,
        dir_cache,
        delta,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_bloated_git_dir_excluding_lfs(
    root_name: &str,
    volume_name: &str,
    proj_dir: &Path,
    expected_dev: u64,
    now: DateTime<Utc>,
    min_bytes: u64,
    emitted_lfs_bytes: u64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<Candidate> {
    let dot_git = proj_dir.join(".git");
    if !is_same_dev_dir(&dot_git, expected_dev) {
        return None;
    }
    let mut stats = measure_directory_cached_with_delta(
        dir_cache,
        &dot_git,
        expected_dev,
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    )
    .ok()?;
    let residual = stats.total_bytes.saturating_sub(emitted_lfs_bytes);
    if residual < min_bytes {
        return None;
    }
    stats.total_bytes = residual;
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

#[allow(clippy::too_many_arguments)]
fn inspect_bloated_git_lfs(
    root_name: &str,
    volume_name: &str,
    proj_dir: &Path,
    expected_dev: u64,
    now: DateTime<Utc>,
    min_bytes: u64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<Candidate> {
    let dot_git_lfs = proj_dir.join(".git/lfs");
    if !is_same_dev_dir(&dot_git_lfs, expected_dev) {
        return None;
    }
    let stats = measure_directory_cached_with_delta(
        dir_cache,
        &dot_git_lfs,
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
    let identity = FileIdentity::capture(&dot_git_lfs).ok()?;
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    let reason = match crate::reclaim::worktrees::estimate_prunable_git_lfs(
        proj_dir,
        dir_cache,
        now.timestamp(),
    ) {
        Some(est) if est.prunable_objects > 0 => format!(
            "report-only: bloated .git/lfs ({} total; ~{} across {} unreferenced object(s) prunable via `git lfs prune --dry-run` [{}])",
            explain::format_bytes(stats.total_bytes),
            explain::format_bytes(est.prunable_bytes),
            est.prunable_objects,
            est.method,
        ),
        Some(est) => format!(
            "report-only: bloated .git/lfs ({} total across {} object(s); 0 prunable right now via `git lfs prune --dry-run` [{}])",
            explain::format_bytes(stats.total_bytes),
            est.total_objects,
            est.method,
        ),
        None => {
            "bloated .git/lfs cache (>=256 MiB, report-only; inspect with `git lfs prune --dry-run`)"
                .into()
        }
    };
    Some(Candidate {
        id: String::new(),
        root: root_name.to_string(),
        volume: volume_name.to_string(),
        path: dot_git_lfs.clone(),
        sanitized_name: sanitize_basename(&dot_git_lfs),
        class: ArtifactClass::UnknownLarge,
        identity,
        stats,
        idle_hours,
        required_idle_hours: u64::MAX,
        intended_action: ClassAction::Report,
        eligible: false,
        verdicts: Vec::new(),
        block_reasons: vec![reason],
    })
}

fn is_verified_cargo_target_dir(target_path: &Path, parent_project: &Path) -> bool {
    if target_path.join(".rustc_info.json").is_file()
        || target_path.join(".cargo-lock").is_file()
    {
        return true;
    }
    target_path.file_name().and_then(|s| s.to_str()) == Some("target")
        && (target_path
            .parent()
            .is_some_and(|p| p.join("Cargo.toml").is_file())
            || parent_project.join("Cargo.toml").is_file())
}

fn is_cargo_standalone_intermediate_name(name: &str) -> bool {
    matches!(
        name,
        "doc" | "tmp" | "criterion" | "llvm-cov-target" | "rls"
    ) || name.starts_with("flycheck")
}

fn is_cargo_profile_intermediate_name(name: &str) -> bool {
    matches!(
        name,
        "deps" | "incremental" | "build" | ".fingerprint" | "examples"
    )
}

fn is_known_cargo_profile_name(name: &str) -> bool {
    matches!(
        name,
        "debug" | "release" | "lto" | "bench" | "test" | "profiling" | "dev"
    ) || name.starts_with("release-")
}

/// Discover surgical Cargo intermediate cache subdirectories inside a verified Cargo `target/`
/// directory (including standard profiles `debug`/`release`, cross-compile triples like
/// `wasm32-unknown-unknown/release`, custom profiles like `lto`/`release-*`, and nested
/// custom target directories like `target/proto-target/release`, `target/outside-target/debug`,
/// `target/pubtree/target/release`).
///
/// CRITICAL INVARIANTS:
/// - NEVER emits `target_dir` itself or any profile directory (`debug/`, `release/`, `lto/`, ...)
///   so top-level compiled binaries (`target/<profile>/<bin>`, `target/<custom>/<profile>/<bin>`,
///   `target/<triple>/<profile>/<bin>`, `*.wasm`, `*.dylib`, `*.so`) are 100% preserved.
/// - Never follows symlinks, never crosses devices (`expected_dev`), skips `.git` and hard-denied paths.
/// - Does NOT skip `.wsgc-keep` during discovery so `evaluate_candidate` marks pinned dirs as
///   `BLOCKED: keep_marker` transparently.
/// - Never descends into an already-matched intermediate subdir (zero double-counting).
/// - Returns deterministically sorted, deduplicated paths.
pub(crate) fn find_cargo_intermediate_subdirs(target_dir: &Path, expected_dev: u64) -> Vec<PathBuf> {
    if !is_same_dev_dir(target_dir, expected_dev) {
        return Vec::new();
    }

    let mut found: Vec<PathBuf> = Vec::new();
    let mut pending: Vec<(PathBuf, usize)> = vec![(target_dir.to_path_buf(), 0)];

    while let Some((dir, depth)) = pending.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };

        let mut has_target_root_file = false;
        let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();

        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if ft.is_file() {
                // NOTE: Cargo places `.cargo-lock` inside profile dirs (`target/debug/.cargo-lock`,
                // `target/release/.cargo-lock`), so NEVER treat `.cargo-lock` as a target-root marker!
                if name == ".rustc_info.json"
                    || (name == "CACHEDIR.TAG" && has_valid_cachedir_tag(&dir))
                {
                    has_target_root_file = true;
                }
            } else if ft.is_dir() {
                if name == ".git" {
                    continue;
                }
                let child = entry.path();
                if is_same_dev_dir(&child, expected_dev) && !is_hard_denied_path(&child) {
                    child_dirs.push((name, child));
                }
            }
        }

        let has_profile_child = child_dirs.iter().any(|(n, _)| {
            matches!(n.as_str(), "debug" | "release" | "lto") || n.starts_with("release-")
        });
        let has_profile_marker_child = child_dirs
            .iter()
            .any(|(n, _)| matches!(n.as_str(), "deps" | ".fingerprint" | "incremental"));

        let is_target_root = depth == 0 || has_target_root_file || has_profile_child;
        let dir_name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_profile_dir = depth > 0
            && !is_target_root
            && (is_known_cargo_profile_name(dir_name) || has_profile_marker_child);

        if is_profile_dir {
            // Inside a Cargo profile directory, match ONLY intermediate subdirs and never
            // emit the profile directory itself or descend into remaining children (e.g. `.dSYM`).
            for (name, child) in child_dirs {
                if is_cargo_profile_intermediate_name(&name) {
                    found.push(child);
                }
            }
            continue;
        }

        for (name, child) in child_dirs {
            if is_target_root && is_cargo_standalone_intermediate_name(&name) {
                found.push(child);
                continue;
            }
            if depth < 3 {
                pending.push((child, depth + 1));
            }
        }
    }

    found.sort();
    found.dedup();
    found
}

#[allow(clippy::too_many_arguments)]
fn append_cargo_incremental_hints(
    target_path: &Path,
    expected_dev: u64,
    now: DateTime<Utc>,
    target_stats: &DirStats,
    live_build_active: bool,
    min_bytes: u64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    block_reasons: &mut Vec<String>,
) {
    let target_label = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("target");

    for profile_dir in ["debug", "release"] {
        let inc_path = target_path.join(profile_dir).join("incremental");
        if !is_same_dev_dir(&inc_path, expected_dev) || is_hard_denied_path(&inc_path) {
            continue;
        }
        let inc_stats = if live_build_active && target_stats.file_count >= 5_000 {
            dir_cache.and_then(|dc| {
                dc.get_recent_any(&inc_path, expected_dev, now.timestamp(), 900)
            })
        } else {
            measure_directory_cached_with_delta(
                dir_cache,
                &inc_path,
                expected_dev,
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
                delta,
            )
            .ok()
        };

        if let Some(istats) = inc_stats
            && istats.total_bytes >= min_bytes
        {
            let pct = if target_stats.total_bytes > 0 {
                ((istats.total_bytes as f64 / target_stats.total_bytes as f64) * 100.0)
                    .round()
                    .clamp(0.0, 100.0) as u64
            } else {
                0
            };
            block_reasons.push(format!(
                "granular scratch hint: {}/{}/incremental is {} ({}% of {}/) — safe partial prune with minimal rebuild cost",
                target_label,
                profile_dir,
                explain::format_bytes(istats.total_bytes),
                pct,
                target_label,
            ));
        }
    }
}

fn matches_backup_token(lower: &str, marker: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = lower[start..].find(marker) {
        let after = start + rel + marker.len();
        if after == lower.len() || !lower.as_bytes()[after].is_ascii_alphabetic() {
            return true;
        }
        start += rel + 1;
    }
    false
}

/// Returns true if a directory name matches dated/named backup conventions inside managed roots
/// (e.g. `*.bak`, `*.old`, `SMIP-1P-Debug.backup-2026-12-23`, `app-backup-2026-01`),
/// while avoiding false positives such as `my-bakery` or `my-older-repo`.
fn is_dated_backup_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        ".backup", "-backup", "_backup", ".bak", "_bak", "-bak", ".old", "-old", "_old",
    ];
    MARKERS.iter().any(|m| matches_backup_token(&lower, m))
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
    has_xcode_project: bool,
    has_mix_or_dune: bool,
    has_cabal: bool,
    has_stack_yaml: bool,
    has_pubspec_yaml: bool,
    has_dotnet_proj: bool,
    has_fpga_project: bool,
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
            "pyproject.toml"
            | "requirements.txt"
            | "setup.py"
            | "setup.cfg"
            | "Pipfile"
            | "uv.lock"
            | "tox.ini"
            | "pytest.ini" => self.has_py_manifest = true,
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
            "mix.exs" | "dune-project" => self.has_mix_or_dune = true,
            "cabal.project" => self.has_cabal = true,
            "stack.yaml" => self.has_stack_yaml = true,
            "pubspec.yaml" => self.has_pubspec_yaml = true,
            other => {
                let lower = other.to_ascii_lowercase();
                if lower.ends_with(".cabal") {
                    self.has_cabal = true;
                } else if lower.ends_with(".csproj")
                    || lower.ends_with(".fsproj")
                    || lower.ends_with(".vbproj")
                {
                    self.has_dotnet_proj = true;
                } else if lower.ends_with(".xpr")
                    || lower.ends_with(".prjx")
                    || lower.ends_with(".gprj")
                {
                    self.has_fpga_project = true;
                } else if lower.ends_with(".xcodeproj") || lower.ends_with(".xcworkspace") {
                    self.has_xcode_project = true;
                }
            }
        }
    }

    fn record_subdir_marker(&mut self, name: &str) {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".xcodeproj") || lower.ends_with(".xcworkspace") {
            self.has_xcode_project = true;
        }
    }

    fn is_known_manifest_name(name: &str) -> bool {
        if matches!(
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
                | "setup.cfg"
                | "Pipfile"
                | "uv.lock"
                | "tox.ini"
                | "pytest.ini"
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
                | "mix.exs"
                | "dune-project"
                | "cabal.project"
                | "stack.yaml"
                | "pubspec.yaml"
        ) {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        lower.ends_with(".cabal")
            || lower.ends_with(".csproj")
            || lower.ends_with(".fsproj")
            || lower.ends_with(".vbproj")
            || lower.ends_with(".xpr")
            || lower.ends_with(".prjx")
            || lower.ends_with(".gprj")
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
                            info.record_subdir_marker(&entry.name);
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
            info.record_subdir_marker(&name);
            info.subdirs.push((name, None));
        }
    }
    Some(info)
}

/// Discover ONLY marker-verified regenerable build caches inside a project directory
/// (up to depth 4 to support deep nested monorepos and CI trees like
/// `cutter-ci/nightly/repo/app/Editor/.build`).
/// Never follows symlinks, never crosses devices, never descends inside an already-matched
/// cache directory (preventing nested `node_modules` double-counting), and never matches
/// arbitrary folders lacking sibling project manifests + cache markers.
fn find_verified_build_caches(proj_dir: &Path, expected_dev: u64) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut has_root_node_lock = false;
    let mut has_root_py_manifest = false;
    let mut pending: Vec<(PathBuf, usize)> = vec![(proj_dir.to_path_buf(), 0)];

    while let Some((dir, depth)) = pending.pop() {
        let Some(info) = scan_dir_for_caches(&dir, expected_dev) else {
            continue;
        };

        if depth == 0 {
            has_root_node_lock = info.has_node_lock;
            has_root_py_manifest = info.has_py_manifest;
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

        // 3. Python `.venv/` & `venv/` + test/lint/coverage caches.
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
            for py_cache in [
                "__pycache__",
                ".pytest_cache",
                ".mypy_cache",
                ".ruff_cache",
                ".tox",
                ".nox",
                "htmlcov",
            ] {
                if info.subdir_entry_count(py_cache).is_some() {
                    matched_here.push(dir.join(py_cache));
                }
            }
        } else if has_root_py_manifest {
            for py_cache in [".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox"] {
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

        // 5. SwiftPM `.build/` — verified by sibling `Package.swift` OR SwiftPM build markers inside `.build/`.
        if let Some(cnt) = info.subdir_entry_count(".build")
            && cnt != Some(0)
        {
            let swift_build = dir.join(".build");
            if info.has_package_swift
                || swift_build.join("build.db").is_file()
                || swift_build.join("workspace-state.json").is_file()
                || swift_build.join("checkouts").is_dir()
                || swift_build.join("repositories").is_dir()
                || swift_build.join("arm64-apple-macosx").is_dir()
                || swift_build.join("x86_64-apple-macosx").is_dir()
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

        // 7. CMake `cmake-build-*` — verified by `CMakeCache.txt` inside.
        for (name, cnt) in &info.subdirs {
            if name.starts_with("cmake-build-") && *cnt != Some(0) {
                let p = dir.join(name);
                if p.join("CMakeCache.txt").is_file() {
                    matched_here.push(p);
                }
            }
        }

        // 8. Android / Gradle `.gradle/` and verified `build/` — requires sibling build.gradle / settings.gradle.
        // Only match `build/` when Gradle build output subdirs (`intermediates`, `outputs`, `classes`, `libs`)
        // exist so we never touch an unverified generic `build/` folder!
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

        // 9. Xcode `DerivedData/` — requires sibling `*.xcodeproj` or `*.xcworkspace`.
        if info.has_xcode_project && info.subdir_entry_count("DerivedData").is_some() {
            matched_here.push(dir.join("DerivedData"));
        }

        // 10. CocoaPods `Pods/` — requires BOTH sibling `Podfile` AND `Podfile.lock`.
        if info.has_podfile
            && info.has_podfile_lock
            && info.subdir_entry_count("Pods").is_some()
        {
            matched_here.push(dir.join("Pods"));
        }

        // 11. Direnv `.direnv/` — requires sibling `.envrc`.
        if info.has_envrc && info.subdir_entry_count(".direnv").is_some() {
            matched_here.push(dir.join(".direnv"));
        }

        // 12. Elixir / OCaml Dune `_build/` — requires sibling `mix.exs` or `dune-project`.
        if info.has_mix_or_dune && info.subdir_entry_count("_build").is_some() {
            matched_here.push(dir.join("_build"));
        }

        // 13. Haskell Cabal `dist-newstyle/` (`*.cabal` / `cabal.project`) & Stack `.stack-work/` (`stack.yaml`).
        if info.has_cabal && info.subdir_entry_count("dist-newstyle").is_some() {
            matched_here.push(dir.join("dist-newstyle"));
        }
        if info.has_stack_yaml && info.subdir_entry_count(".stack-work").is_some() {
            matched_here.push(dir.join(".stack-work"));
        }

        // 14. Dart / Flutter `.dart_tool/` — requires sibling `pubspec.yaml`.
        if info.has_pubspec_yaml && info.subdir_entry_count(".dart_tool").is_some() {
            matched_here.push(dir.join(".dart_tool"));
        }

        // 15. .NET `obj/` & `bin/` — requires sibling `*.csproj`/`*.fsproj`/`*.vbproj` + build evidence inside.
        if info.has_dotnet_proj {
            if let Some(cnt) = info.subdir_entry_count("obj")
                && cnt != Some(0)
            {
                let obj = dir.join("obj");
                if obj.join("project.assets.json").is_file()
                    || obj.join("Debug").is_dir()
                    || obj.join("Release").is_dir()
                {
                    matched_here.push(obj);
                }
            }
            if let Some(cnt) = info.subdir_entry_count("bin")
                && cnt != Some(0)
            {
                let bin = dir.join("bin");
                if bin.join("Debug").is_dir() || bin.join("Release").is_dir() {
                    matched_here.push(bin);
                }
            }
        }

        // 16. FPGA scratch (`.Xil/`, `*.cache/`, `*.runs/`, `*.sim/`) beside `*.xpr` / `*.prjx` / `*.gprj`.
        if info.has_fpga_project {
            if info.subdir_entry_count(".Xil").is_some() {
                matched_here.push(dir.join(".Xil"));
            }
            for (name, _) in &info.subdirs {
                if name.ends_with(".cache") || name.ends_with(".runs") || name.ends_with(".sim") {
                    matched_here.push(dir.join(name));
                }
            }
        }

        // 17. Verified Clang / Swift / Xcode module & index caches (`ModuleCache.noindex`,
        // `ModuleCache`, `clang-module-cache`, `Index.noindex`) verified by containing
        // `CACHEDIR.TAG`, `modules.idx`, or at least one `.pcm` regular file within 32 entries.
        for mod_name in [
            "ModuleCache.noindex",
            "ModuleCache",
            "clang-module-cache",
            "Index.noindex",
        ] {
            if let Some(cnt) = info.subdir_entry_count(mod_name)
                && cnt != Some(0)
            {
                let mod_dir = dir.join(mod_name);
                if is_verified_clang_module_cache(&mod_dir, expected_dev) {
                    matched_here.push(mod_dir);
                }
            }
        }

        for m in &matched_here {
            found.push(m.clone());
        }

        // Recurse into non-empty, non-cache, non-denied child directories up to depth 4
        // (supporting deep nested monorepos/CI trees) while skipping `.git`, caches, and worktree pools.
        if depth < 4 {
            let in_agent_hidden_dir = dir
                .file_name()
                .is_some_and(|n| n == ".claude" || n == ".codex");
            for (name, cnt) in info.subdirs {
                if cnt == Some(0) {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                if name.ends_with("-worktrees")
                    || name.ends_with("_worktrees")
                    || (in_agent_hidden_dir && name == "worktrees")
                    || lower.ends_with(".xcodeproj")
                    || lower.ends_with(".xcworkspace")
                    || matches!(
                        name.as_str(),
                        ".git"
                            | ".codex-worktrees"
                            | ".claude-worktrees"
                            | ".agent-worktrees"
                            | ".worktrees"
                            | "node_modules"
                            | "target"
                            | ".venv"
                            | "venv"
                            | "__pycache__"
                            | ".pytest_cache"
                            | ".mypy_cache"
                            | ".ruff_cache"
                            | ".tox"
                            | ".nox"
                            | "htmlcov"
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
                            | "_build"
                            | "dist-newstyle"
                            | ".stack-work"
                            | ".dart_tool"
                            | "DerivedData"
                            | ".Xil"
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
    find_pin_marker_name(dir, markers).is_some()
}

fn find_pin_marker_name<'a>(dir: &Path, markers: &'a [String]) -> Option<&'a str> {
    if dir.join(".keep").exists() {
        return Some(".keep");
    }
    markers
        .iter()
        .map(|s| s.as_str())
        .find(|m| dir.join(m).exists())
}

/// Extra git safety gate for `ArtifactClass::ExperimentRuns`: if the run directory itself
/// OR an immediate non-symlink child named `repo/` contains `.git`, inspect via
/// `git::inspect_git_worktree` and emit an `ActivityState::Active` veto whenever uncommitted
/// changes, unrecognized ignored files, stashes, locks/in-progress ops, or unpushed commits exist.
fn experiment_run_git_verdicts(run_dir: &Path, expected_dev: u64) -> Vec<DetectorVerdict> {
    let mut out = Vec::new();
    let mut check_dirs: Vec<(&str, PathBuf)> = Vec::new();

    let root_dot_git = run_dir.join(".git");
    if root_dot_git.exists() || std::fs::symlink_metadata(&root_dot_git).is_ok() {
        check_dirs.push(("run dir", run_dir.to_path_buf()));
    }

    let nested_repo = run_dir.join("repo");
    if is_same_dev_dir(&nested_repo, expected_dev) {
        let nested_dot_git = nested_repo.join(".git");
        if nested_dot_git.exists() || std::fs::symlink_metadata(&nested_dot_git).is_ok() {
            check_dirs.push(("repo/", nested_repo));
        }
    }

    for (label, repo_dir) in check_dirs {
        let info = git::inspect_git_worktree(&repo_dir);
        if info.blockers.is_empty() {
            out.push(DetectorVerdict {
                detector: "git_safety".into(),
                state: ActivityState::Idle,
                reason: format!(
                    "clean git repo in {} ({}) with HEAD pushed to remote",
                    label,
                    info.branch.as_deref().unwrap_or("detached")
                ),
            });
        } else {
            out.push(DetectorVerdict {
                detector: "git_safety".into(),
                state: ActivityState::Active,
                reason: format!("{}: {}", label, info.blockers.join("; ")),
            });
        }
    }

    out
}

fn is_same_dev_dir(path: &Path, expected_dev: u64) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink() && m.dev() == expected_dev)
        .unwrap_or(false)
}

/// Bounded (`<= 32` entries across depth 1..=2, `<0.1ms`) verification for Clang / Swift / Xcode
/// module caches (`ModuleCache.noindex`, `ModuleCache`, `clang-module-cache`, `Index.noindex`).
/// Requires a valid `CACHEDIR.TAG`, a `modules.idx` regular file, or at least one `.pcm` regular
/// file without ever following symlinks or crossing devices.
fn is_verified_clang_module_cache(dir: &Path, expected_dev: u64) -> bool {
    if !is_same_dev_dir(dir, expected_dev) {
        return false;
    }
    if has_valid_cachedir_tag(dir) {
        return true;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };

    let mut budget: usize = 32;
    for entry in rd.flatten() {
        if budget == 0 {
            break;
        }
        budget -= 1;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_file() {
            if name == "modules.idx" || name.to_ascii_lowercase().ends_with(".pcm") {
                return true;
            }
        } else if ft.is_dir() && budget > 0 {
            let sub_path = entry.path();
            if !is_same_dev_dir(&sub_path, expected_dev) {
                continue;
            }
            let Ok(sub_rd) = std::fs::read_dir(&sub_path) else {
                continue;
            };
            let mut sub_limit = budget.min(8);
            for sub_entry in sub_rd.flatten() {
                if sub_limit == 0 || budget == 0 {
                    break;
                }
                sub_limit -= 1;
                budget -= 1;
                let Ok(sft) = sub_entry.file_type() else {
                    continue;
                };
                if !sft.is_file() {
                    continue;
                }
                let sname = sub_entry.file_name().to_string_lossy().into_owned();
                if sname == "modules.idx"
                    || sname.to_ascii_lowercase().ends_with(".pcm")
                    || (sname == "CACHEDIR.TAG" && has_valid_cachedir_tag(&sub_path))
                {
                    return true;
                }
            }
        }
    }
    false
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
    for fixed in [
        ".codex-worktrees",
        ".claude/worktrees",
        ".claude-worktrees",
        ".codex/worktrees",
        ".worktrees",
        ".agent-worktrees",
    ] {
        let p = proj_dir.join(fixed);
        if is_same_dev_dir(&p, expected_dev) {
            pools.push(p);
        }
    }
    if let Ok(entries) = std::fs::read_dir(proj_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with("-worktrees") || name.ends_with("_worktrees") {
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
                quarantine_dir: None,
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
                quarantine_dir: None,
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

    #[test]
    fn find_verified_build_caches_supports_depth4_swift_xcode_elixir_haskell_dart_dotnet_fpga() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("cutter-ci");
        std::fs::create_dir_all(&proj).unwrap();

        // 1. Depth-4 SwiftPM `.build` (`cutter-ci/nightly/repo/app/Editor/.build`)
        let editor = proj.join("nightly/repo/app/Editor");
        let swift_build = editor.join(".build");
        std::fs::create_dir_all(swift_build.join("arm64-apple-macosx")).unwrap();
        std::fs::write(editor.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();

        // 2. SwiftPM `.build` verified by `build.db` even without sibling Package.swift
        let swift_scratch = proj.join("scratch_swift/.build");
        std::fs::create_dir_all(&swift_scratch).unwrap();
        std::fs::write(swift_scratch.join("build.db"), b"sqlite").unwrap();

        // 3. Xcode `DerivedData/` beside `*.xcodeproj`
        let ios = proj.join("ios");
        let xcode_dd = ios.join("DerivedData");
        std::fs::create_dir_all(ios.join("App.xcodeproj")).unwrap();
        std::fs::create_dir_all(&xcode_dd).unwrap();

        // 4. Python `.tox`, `.nox`, `htmlcov`
        let py = proj.join("pylib");
        let py_tox = py.join(".tox");
        let py_nox = py.join(".nox");
        let py_cov = py.join("htmlcov");
        for d in [&py_tox, &py_nox, &py_cov] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(py.join("pyproject.toml"), "[project]\nname='x'\n").unwrap();

        // 5. Elixir `_build` (mix.exs) & OCaml `_build` (dune-project)
        let ex = proj.join("elixir_app");
        let ex_build = ex.join("_build");
        std::fs::create_dir_all(&ex_build).unwrap();
        std::fs::write(ex.join("mix.exs"), "defmodule App do end\n").unwrap();

        let ml = proj.join("ocaml_app");
        let ml_build = ml.join("_build");
        std::fs::create_dir_all(&ml_build).unwrap();
        std::fs::write(ml.join("dune-project"), "(lang dune 3.0)\n").unwrap();

        // 6. Haskell `dist-newstyle` (*.cabal) & `.stack-work` (stack.yaml)
        let hs = proj.join("hs_app");
        let hs_dist = hs.join("dist-newstyle");
        let hs_stack = hs.join(".stack-work");
        std::fs::create_dir_all(&hs_dist).unwrap();
        std::fs::create_dir_all(&hs_stack).unwrap();
        std::fs::write(hs.join("demo.cabal"), "name: demo\n").unwrap();
        std::fs::write(hs.join("stack.yaml"), "resolver: lts-22.0\n").unwrap();

        // 7. Dart `.dart_tool` (pubspec.yaml)
        let dart = proj.join("flutter_app");
        let dart_tool = dart.join(".dart_tool");
        std::fs::create_dir_all(&dart_tool).unwrap();
        std::fs::write(dart.join("pubspec.yaml"), "name: app\n").unwrap();

        // 8. .NET `obj` + `bin` beside `*.csproj`
        let dotnet = proj.join("dotnet_app");
        let dotnet_obj = dotnet.join("obj");
        let dotnet_bin = dotnet.join("bin");
        std::fs::create_dir_all(dotnet_obj.join("Debug")).unwrap();
        std::fs::create_dir_all(dotnet_bin.join("Release")).unwrap();
        std::fs::write(dotnet.join("App.csproj"), "<Project />\n").unwrap();

        // 9. FPGA `.Xil`, `*.cache`, `*.runs`, `*.sim` beside `*.xpr`
        let fpga = proj.join("fpga_top");
        let fpga_xil = fpga.join(".Xil");
        let fpga_cache = fpga.join("top.cache");
        let fpga_runs = fpga.join("top.runs");
        let fpga_sim = fpga.join("top.sim");
        for d in [&fpga_xil, &fpga_cache, &fpga_runs, &fpga_sim] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(fpga.join("top.xpr"), "<Project />\n").unwrap();

        // Unverified generic `build/` and `dist/` MUST NEVER match!
        std::fs::create_dir_all(proj.join("plain/build")).unwrap();
        std::fs::create_dir_all(proj.join("plain/dist")).unwrap();
        std::fs::write(proj.join("plain/build/artifact.txt"), "keep").unwrap();
        std::fs::write(proj.join("plain/dist/release.txt"), "keep").unwrap();

        let dev = std::fs::symlink_metadata(&proj).unwrap().dev();
        let found = find_verified_build_caches(&proj, dev);

        let mut expected = vec![
            swift_build,
            swift_scratch,
            xcode_dd,
            py_tox,
            py_nox,
            py_cov,
            ex_build,
            ml_build,
            hs_dist,
            hs_stack,
            dart_tool,
            dotnet_obj,
            dotnet_bin,
            fpga_xil,
            fpga_cache,
            fpga_runs,
            fpga_sim,
        ];
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn planner_detects_git_lfs_bloat_dated_backups_and_cross_host_orphaned_worktrees() {
        use crate::config::{Mode, Policy, QuarantineConfig, RootConfig, T3Config, VolumeConfig};

        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("projects");

        // 1. Repo with bloated `.git/lfs` AND orphaned cross-host AI worktrees in multiple pools.
        let repo = projects.join("hw-repo");
        let lfs_objs = repo.join(".git/lfs/objects/00");
        std::fs::create_dir_all(&lfs_objs).unwrap();
        std::fs::write(lfs_objs.join("blob.bin"), vec![4u8; 128 * 1024]).unwrap();

        let orphan_wt = repo.join(".claude/worktrees/mac-lane");
        std::fs::create_dir_all(&orphan_wt).unwrap();
        std::fs::write(
            orphan_wt.join(".git"),
            "gitdir: /Users/moritz/nonexistent-mac-host/hw-repo/.git/worktrees/mac-lane\n",
        )
        .unwrap();
        std::fs::write(orphan_wt.join("sim.bin"), vec![5u8; 64 * 1024]).unwrap();

        let codex_nested_wt = repo.join(".codex/worktrees/lane-2");
        std::fs::create_dir_all(&codex_nested_wt).unwrap();
        std::fs::write(
            codex_nested_wt.join(".git"),
            "gitdir: /Users/moritz/nonexistent-mac-host/hw-repo/.git/worktrees/lane-2\n",
        )
        .unwrap();
        std::fs::write(codex_nested_wt.join("sim2.bin"), vec![6u8; 64 * 1024]).unwrap();

        // 2. Dated backup project dir (`SMIP-1P-Debug.backup-2026-12-23`).
        let backup_dir = projects.join("SMIP-1P-Debug.backup-2026-12-23");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::write(backup_dir.join("dump.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();

        assert!(is_dated_backup_dir_name("SMIP-1P-Debug.backup-2026-12-23"));
        assert!(is_dated_backup_dir_name("repo.bak"));
        assert!(is_dated_backup_dir_name("repo.old"));
        assert!(is_dated_backup_dir_name("proj-backup-2026-01"));
        assert!(!is_dated_backup_dir_name("my-bakery"));
        assert!(!is_dated_backup_dir_name("my-older-repo"));

        // Direct unit check on `inspect_bloated_git_lfs` (below 256 MiB -> None; above test threshold -> Some).
        let dev = std::fs::symlink_metadata(&repo).unwrap().dev();
        let now = Utc::now();
        assert!(
            inspect_bloated_git_lfs(
                "projects",
                "v",
                &repo,
                dev,
                now,
                BLOATED_GIT_LFS_MIN_BYTES,
                None,
                None,
            )
            .is_none()
        );
        let lfs_cand = inspect_bloated_git_lfs(
            "projects",
            "v",
            &repo,
            dev,
            now,
            64 * 1024,
            None,
            None,
        )
        .expect("bloated .git/lfs above threshold must emit advisory");
        assert_eq!(lfs_cand.path, repo.join(".git/lfs"));
        assert!(!lfs_cand.eligible);
        assert_eq!(lfs_cand.intended_action, ClassAction::Report);
        assert!(
            lfs_cand
                .block_reasons
                .iter()
                .any(|r| r.contains("git lfs prune --dry-run"))
        );

        // Full plan check: orphaned worktrees + dated backup + PlanTimings + CachedProjectDiscovery!
        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
            VolumeConfig {
                mount_point: tmp.path().to_path_buf(),
                uuid: None,
                quarantine_dir: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "v".into(),
                path: projects.clone(),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 1,
        };

        let (plan, timings) =
            build_plan_with_profile_and_timings(&policy, crate::collectors::ScanProfile::Full)
                .unwrap();

        for expected_orphan in [&orphan_wt, &codex_nested_wt] {
            let cand = plan
                .candidates
                .iter()
                .find(|c| &c.path == expected_orphan)
                .unwrap_or_else(|| {
                    panic!(
                        "missing orphaned worktree candidate {}: {:?}",
                        expected_orphan.display(),
                        plan.candidates.iter().map(|c| &c.path).collect::<Vec<_>>()
                    )
                });
            assert_eq!(cand.class, ArtifactClass::WorktreePrune);
            assert_eq!(cand.intended_action, ClassAction::Report);
            assert!(!cand.eligible);
            assert!(
                cand.block_reasons
                    .iter()
                    .any(|r| r.contains("cross-host orphaned/prunable AI worktree (missing gitdir"))
            );
        }

        let b_cand = plan
            .candidates
            .iter()
            .find(|c| c.path == backup_dir)
            .expect("missing dated backup candidate");
        assert_eq!(b_cand.class, ArtifactClass::UnknownLarge);
        assert_eq!(b_cand.intended_action, ClassAction::Report);
        assert!(!b_cand.eligible);
        assert!(
            b_cand
                .block_reasons
                .iter()
                .any(|r| r.contains("report-only: dated backup directory"))
        );

        // Verify PlanTimings recorded all major phases and rendered cleanly.
        for key in [
            "detectors.t3",
            "detectors.proc",
            "detectors.ext_queues",
            "detectors.volumes",
            "detectors.fs_delta",
            "detectors.total",
            "roots.total",
            "roots.projects",
            "radar.total",
            "provenance",
            "dir_cache_flush",
            "total_ms",
        ] {
            assert!(
                timings.phases_ms.contains_key(key),
                "missing timing key '{}' in {:?}",
                key,
                timings.phases_ms
            );
        }
        assert!(timings.render_stderr().contains("wsgc timings (ms):"));

        // Verify `CachedProjectDiscovery` was persisted into `dir_cache.sqlite` via `dc.flush()`!
        let dc = DirSizeCache::open(&policy.state_dir).unwrap();
        let cached_raw = dc
            .get_kv(
                &format!("proj_disc:{}", repo.display()),
                RADAR_DIR_CACHE_TTL_SECS,
                Utc::now().timestamp(),
            )
            .expect("CachedProjectDiscovery must be flushed to kv_cache");
        let cached: CachedProjectDiscovery = serde_json::from_str(&cached_raw).unwrap();
        assert_eq!(cached.repo_worktrees.len(), 2);
    }

    #[test]
    fn detector4_verified_clang_module_caches_and_cargo_incremental_zero_double_count() {
        use crate::config::{
            ClassPolicy, Mode, Policy, QuarantineConfig, RootConfig, T3Config, VolumeConfig,
        };

        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("projects");
        let proj = projects.join("mixed-app");
        std::fs::create_dir_all(&proj).unwrap();

        // 1. Verified Clang/Swift/Xcode module caches (depth 1 & depth 2 `.pcm`, `modules.idx`, `CACHEDIR.TAG`).
        let mod_pcm = proj.join("ci/ModuleCache.noindex");
        std::fs::create_dir_all(mod_pcm.join("HASH1234")).unwrap();
        std::fs::write(mod_pcm.join("HASH1234/Darwin-ABCD.pcm"), vec![1u8; 4096]).unwrap();

        let clang_idx = proj.join("clang-module-cache");
        std::fs::create_dir_all(&clang_idx).unwrap();
        std::fs::write(clang_idx.join("modules.idx"), b"idx").unwrap();

        let index_tag = proj.join("swift/Index.noindex");
        std::fs::create_dir_all(&index_tag).unwrap();
        std::fs::write(
            index_tag.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();

        // Unverified `ModuleCache` (no `.pcm`, no `modules.idx`, no valid `CACHEDIR.TAG`) MUST NOT match!
        let fake_mod = proj.join("docs/ModuleCache");
        std::fs::create_dir_all(&fake_mod).unwrap();
        std::fs::write(fake_mod.join("README.md"), "not a clang module cache").unwrap();

        // Symlinked `ModuleCache.noindex` MUST NOT match!
        let outside_mod = tmp.path().join("outside_mod");
        std::fs::create_dir_all(&outside_mod).unwrap();
        std::fs::write(outside_mod.join("modules.idx"), b"idx").unwrap();
        symlink(&outside_mod, proj.join("ModuleCache.noindex")).unwrap();

        // 2. Verified Rust Cargo `target/` with heavy `target/debug/incremental` and small `target/release/incremental`.
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"mixed\"\n").unwrap();
        let target = proj.join("target");
        let dbg_inc = target.join("debug/incremental");
        let dbg_deps = target.join("debug/deps");
        let rel_inc = target.join("release/incremental");
        std::fs::create_dir_all(&dbg_inc).unwrap();
        std::fs::create_dir_all(&dbg_deps).unwrap();
        std::fs::create_dir_all(&rel_inc).unwrap();
        std::fs::write(target.join(".rustc_info.json"), "{}").unwrap();
        std::fs::write(dbg_inc.join("crate.bin"), vec![7u8; 300 * 1024]).unwrap();
        std::fs::write(dbg_deps.join("libfoo.rlib"), vec![8u8; 100 * 1024]).unwrap();
        std::fs::write(rel_inc.join("rel.bin"), vec![9u8; 40 * 1024]).unwrap();

        let dev = std::fs::symlink_metadata(&proj).unwrap().dev();
        let found = find_verified_build_caches(&proj, dev);
        let mut expected = vec![mod_pcm.clone(), clang_idx.clone(), index_tag.clone(), target.clone()];
        expected.sort();
        assert_eq!(found, expected);

        // 3. Direct unit check on `append_cargo_incremental_hints` (200 KiB threshold):
        let now = Utc::now();
        let dc = DirSizeCache::open(&tmp.path().join("state_hint")).unwrap();
        let target_stats = measure_directory_cached_with_delta(
            Some(&dc),
            &target,
            dev,
            now.timestamp(),
            CACHE_DIR_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            None,
        )
        .unwrap();
        let mut reasons = Vec::new();
        append_cargo_incremental_hints(
            &target,
            dev,
            now,
            &target_stats,
            false,
            200 * 1024,
            Some(&dc),
            None,
            &mut reasons,
        );
        assert_eq!(
            reasons.len(),
            1,
            "only debug/incremental (>=200 KiB) should trigger hint: {:?}",
            reasons
        );
        assert!(reasons[0].contains("granular scratch hint: target/debug/incremental is"));
        assert!(reasons[0].contains("% of target/)"));

        // 4. Full plan verification: `target/` is emitted ONCE (zero double-counting for incremental subdirs!).
        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
            VolumeConfig {
                mount_point: tmp.path().to_path_buf(),
                uuid: None,
                quarantine_dir: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        let mut classes = BTreeMap::new();
        classes.insert(
            ArtifactClass::BuildCache,
            ClassPolicy {
                enabled: true,
                idle_hours: 48, // target is fresh (0h idle) -> blocked!
                action: ClassAction::Quarantine,
                keep_last: 0,
                require_collected: false,
                require_lease_done: false,
                patterns: Vec::new(),
                pin_markers: Vec::new(),
                preserve_release_binaries: false,
            },
        );
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "v".into(),
                path: projects.clone(),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes,
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state_plan"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let plan = build_plan_with_profile(&policy, crate::collectors::ScanProfile::Fast).unwrap();
        let target_cands: Vec<&Candidate> = plan
            .candidates
            .iter()
            .filter(|c| c.path.starts_with(&target))
            .collect();
        assert_eq!(
            target_cands.len(),
            1,
            "target/debug/incremental MUST NEVER be emitted as a second overlapping Candidate: {:?}",
            target_cands.iter().map(|c| &c.path).collect::<Vec<_>>()
        );
        assert_eq!(target_cands[0].path, target);
        assert!(!target_cands[0].eligible);

        // Verified module caches must all appear as BuildCache candidates, with exact additive root sum.
        for expected_mod in [&mod_pcm, &clang_idx, &index_tag] {
            assert!(
                plan.candidates.iter().any(|c| &c.path == expected_mod),
                "missing verified module cache candidate {}",
                expected_mod.display()
            );
        }
        assert!(!plan.candidates.iter().any(|c| c.path == fake_mod));
        let sum_cands: u64 = plan.candidates.iter().map(|c| c.stats.total_bytes).sum();
        assert_eq!(plan.roots[0].total_candidate_bytes, sum_cands);
    }

    #[test]
    fn inspect_bloated_git_lfs_surfaces_exact_prunable_estimate_in_block_reasons() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Command;

        let set_mtime = |p: &Path, ts: i64| {
            let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
            let tv = [
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
            ];
            assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
        };

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("lfs-proj");
        std::fs::create_dir_all(&repo).unwrap();

        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{:?} failed", args);
        };
        run_git(&["init"]);
        run_git(&["config", "user.email", "t@example.com"]);
        run_git(&["config", "user.name", "Test"]);

        let oid_kept = "1111111111111111111111111111111111111111111111111111111111111111";
        let oid_stale = "2222222222222222222222222222222222222222222222222222222222222222";
        std::fs::write(
            repo.join("weights.bin"),
            format!(
                "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 32768\n",
                oid_kept
            ),
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init lfs"]);

        let now = Utc::now();
        let ten_days_ago = now.timestamp() - 10 * 86_400;
        for (oid, sz) in [(oid_kept, 32 * 1024), (oid_stale, 96 * 1024)] {
            let p = repo
                .join(".git/lfs/objects")
                .join(&oid[0..2])
                .join(&oid[2..4])
                .join(oid);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, vec![5u8; sz]).unwrap();
            set_mtime(&p, ten_days_ago);
        }

        let dev = std::fs::symlink_metadata(&repo).unwrap().dev();
        let dc = DirSizeCache::open(&tmp.path().join("state")).unwrap();
        let cand = inspect_bloated_git_lfs(
            "projects",
            "v",
            &repo,
            dev,
            now,
            64 * 1024,
            Some(&dc),
            None,
        )
        .expect("bloated .git/lfs must emit advisory candidate");
        assert!(!cand.eligible);
        assert_eq!(cand.intended_action, ClassAction::Report);
        assert!(
            cand.block_reasons.iter().any(|r| {
                r.contains("report-only: bloated .git/lfs")
                    && r.contains("96.0 KiB")
                    && r.contains("across 1 unreferenced object(s)")
                    && r.contains("git lfs prune --dry-run")
            }),
            "unexpected block_reasons: {:?}",
            cand.block_reasons
        );
    }

    #[test]
    fn pipelined_ext_queues_preserves_exact_roots_candidates_detectors_and_timing_lease_veto() {
        use crate::config::{
            ClassPolicy, ExternalQueueConfig, Mode, Policy, QuarantineConfig, RootConfig,
            T3Config, VolumeConfig,
        };
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let set_mtime = |p: &Path, ts: i64| {
            let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
            let tv = [
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
            ];
            assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
        };

        let tmp = TempDir::new().unwrap();
        let projects_root = tmp.path().join("projects");
        let spice_root = tmp.path().join("spice");
        let fsq_root = tmp.path().join("fsq");
        let fsq_jobs = fsq_root.join("jobs");
        let fsq_state = fsq_root.join("state");
        std::fs::create_dir_all(&fsq_jobs).unwrap();
        std::fs::create_dir_all(&fsq_state).unwrap();

        // Non-queue root `projects`: old verified Cargo target (500 KiB -> should be cand_0002).
        let proj = projects_root.join("alpha");
        let proj_target = proj.join("target");
        std::fs::create_dir_all(&proj_target).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"alpha\"\n").unwrap();
        std::fs::write(proj_target.join(".rustc_info.json"), "{}").unwrap();
        std::fs::write(proj_target.join("a.rlib"), vec![1u8; 200 * 1024]).unwrap();

        // Queue-protected root `spice`: two old sim output dirs under `worker/` (`out-active`
        // 400 KiB blocked by fsq, `out-idle` 300 KiB eligible after min_idle_hours_between_jobs).
        let spice_worker = spice_root.join("worker");
        let spice_active = spice_worker.join("out-active");
        let spice_idle = spice_worker.join("out-idle");
        std::fs::create_dir_all(&spice_active).unwrap();
        std::fs::create_dir_all(&spice_idle).unwrap();
        std::fs::write(spice_active.join("wave.raw"), vec![2u8; 400 * 1024]).unwrap();
        std::fs::write(spice_idle.join("wave.raw"), vec![3u8; 300 * 1024]).unwrap();

        let old_ts = Utc::now().timestamp() - 10 * 86_400;
        for p in [
            proj_target.join(".rustc_info.json"),
            proj_target.join("a.rlib"),
            proj_target.clone(),
            proj.join("Cargo.toml"),
            proj.clone(),
            spice_active.join("wave.raw"),
            spice_active.clone(),
            spice_idle.join("wave.raw"),
            spice_idle.clone(),
            spice_worker.clone(),
        ] {
            set_mtime(&p, old_ts);
        }

        // Write an active fsq job targeting `spice_active`.
        let canon_active = std::fs::canonicalize(&spice_active).unwrap();
        std::fs::write(
            fsq_jobs.join("job-001.json"),
            format!(
                r#"{{"id":"job-001","status":"running","host":"test-host","work_dir":"{}"}}"#,
                canon_active.display()
            ),
        )
        .unwrap();

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
            VolumeConfig {
                mount_point: tmp.path().to_path_buf(),
                uuid: None,
                quarantine_dir: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        let mut proj_classes = BTreeMap::new();
        proj_classes.insert(
            ArtifactClass::BuildCache,
            ClassPolicy {
                enabled: true,
                idle_hours: 24,
                action: ClassAction::Quarantine,
                keep_last: 0,
                require_collected: false,
                require_lease_done: false,
                patterns: Vec::new(),
                pin_markers: Vec::new(),
                preserve_release_binaries: false,
            },
        );
        let mut spice_classes = BTreeMap::new();
        spice_classes.insert(
            ArtifactClass::SimOutput,
            ClassPolicy {
                enabled: true,
                idle_hours: 24,
                action: ClassAction::Quarantine,
                keep_last: 0,
                require_collected: false,
                require_lease_done: false,
                patterns: vec!["out-*".into()],
                pin_markers: Vec::new(),
                preserve_release_binaries: false,
            },
        );
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "v".into(),
                path: projects_root.clone(),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: proj_classes,
            },
        );
        roots.insert(
            "spice".into(),
            RootConfig {
                volume: "v".into(),
                path: spice_root.clone(),
                kind: RootKind::WorkerPool,
                quarantine_dir: None,
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: spice_classes,
            },
        );

        let mut external_queues = BTreeMap::new();
        external_queues.insert(
            "local_fsq".into(),
            ExternalQueueConfig {
                kind: "fsq".into(),
                host_alias: "test-host".into(),
                jobs_dir: Some(fsq_jobs.clone()),
                done_dir: None,
                ssh_host: None,
                remote_jobs_dir: None,
                remote_done_dir: None,
                timing_status_cmd: vec!["true".into()],
                protected_roots: vec!["spice".into()],
                min_idle_hours_between_jobs: 72,
                no_sync_idle_hours: 168,
                protect_lane_siblings: true,
                notify_thread_id: None,
            },
        );

        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues,
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        assert!(!is_root_queue_protected(&policy, "projects"));
        assert!(is_root_queue_protected(&policy, "spice"));

        // 1. Normal scan (no timing lease): non-queue `projects` runs concurrently with `h_ext`,
        //    queue-protected `spice` uses `&ext_queues`, canonical ordering & IDs preserved!
        let (plan, timings) =
            build_plan_with_profile_and_timings(&policy, crate::collectors::ScanProfile::Fast)
                .unwrap();

        assert!(plan.timing_lease_veto.is_none());
        let root_names: Vec<&str> = plan.roots.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(root_names, vec!["projects", "spice"]);

        let det_names: Vec<&str> = plan.detectors.iter().map(|d| d.name.as_str()).collect();
        let mut expected_dets = vec![
            "t3_code",
            "os_process",
            "cooperative_leases",
            "external_queue:local_fsq",
            "fs_journal",
        ];
        #[cfg(target_os = "macos")]
        expected_dets.push("macos_tcc");
        assert_eq!(det_names, expected_dets);

        assert_eq!(plan.candidates.len(), 3);
        assert_eq!(plan.candidates[0].id, "cand_0001");
        assert_eq!(plan.candidates[0].path, spice_active);
        assert!(!plan.candidates[0].eligible);
        assert_eq!(plan.candidates[0].required_idle_hours, 72);
        assert!(
            plan.candidates[0]
                .block_reasons
                .iter()
                .any(|r| r.contains("external_queue:local_fsq") && r.contains("job-001")),
            "expected active job block on spice_active: {:?}",
            plan.candidates[0].block_reasons
        );

        assert_eq!(plan.candidates[1].id, "cand_0002");
        assert_eq!(plan.candidates[1].path, spice_idle);
        assert!(plan.candidates[1].eligible);
        assert_eq!(plan.candidates[1].required_idle_hours, 72);

        assert_eq!(plan.candidates[2].id, "cand_0003");
        assert_eq!(plan.candidates[2].path, proj_target);
        assert!(plan.candidates[2].eligible);
        assert_eq!(plan.candidates[2].required_idle_hours, 24);

        assert!(timings.phases_ms.contains_key("detectors.ext_queues"));
        assert!(timings.phases_ms.contains_key("roots.projects"));
        assert!(timings.phases_ms.contains_key("roots.spice"));

        // 2. Active timing lease in `leases.jsonl`: MUST veto BOTH queue-protected AND
        //    non-queue roots identically!
        let future_ts = (Utc::now() + chrono::Duration::hours(1)).timestamp() as f64;
        std::fs::write(
            fsq_state.join("leases.jsonl"),
            format!(r#"{{"ev":"open","expires_at":{}}}"#, future_ts),
        )
        .unwrap();

        let plan_vetoed =
            build_plan_with_profile(&policy, crate::collectors::ScanProfile::Fast).unwrap();
        assert!(
            plan_vetoed
                .timing_lease_veto
                .as_deref()
                .is_some_and(|s| s.contains("local_fsq"))
        );
        for cand in &plan_vetoed.candidates {
            assert!(
                !cand.eligible,
                "timing lease must veto candidate {} in root {}",
                cand.path.display(),
                cand.root
            );
            assert!(
                cand.block_reasons
                    .iter()
                    .any(|r| r.contains("timing lease active in queue 'local_fsq'")),
                "missing timing lease block reason on {}: {:?}",
                cand.path.display(),
                cand.block_reasons
            );
        }
    }

    #[test]
    fn find_cargo_intermediate_subdirs_covers_standard_cross_compile_and_fastspice_layouts() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();

        let mut expected = Vec::new();

        // 1. Standard target/{debug,release} + standalone target-root intermediate dirs
        for standalone in ["doc", "tmp", "criterion", "llvm-cov-target", "rls", "flycheck0"] {
            let p = target.join(standalone);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        for profile in ["debug", "release"] {
            for sub in ["deps", "incremental", "build", ".fingerprint", "examples"] {
                let p = target.join(profile).join(sub);
                std::fs::create_dir_all(&p).unwrap();
                expected.push(p);
            }
        }
        // Top-level binaries and macOS `.dSYM` bundle MUST NEVER be matched!
        let release_bin = target.join("release/fastspice");
        std::fs::write(&release_bin, b"ELF-fastspice").unwrap();
        let debug_bin = target.join("debug/fastspice");
        std::fs::write(&debug_bin, b"ELF-debug").unwrap();
        let dsym = target.join("release/fastspice.dSYM/Contents/Resources");
        std::fs::create_dir_all(&dsym).unwrap();

        // 2. Cross-compile triple: target/wasm32-unknown-unknown/release/{deps,incremental,.fingerprint}
        for sub in ["deps", "incremental", ".fingerprint"] {
            let p = target.join("wasm32-unknown-unknown/release").join(sub);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        let wasm_bin = target.join("wasm32-unknown-unknown/release/app.wasm");
        std::fs::write(&wasm_bin, b"\0asm").unwrap();

        // 3. FastSPICE-style nested custom target dirs:
        //    - target/proto-target/{release,lto,doc,flycheck1}
        //    - target/outside-target/debug
        //    - target/pubtree/target/release
        let proto = target.join("proto-target");
        std::fs::create_dir_all(&proto).unwrap();
        std::fs::write(proto.join(".rustc_info.json"), "{}").unwrap();
        for standalone in ["doc", "flycheck1"] {
            let p = proto.join(standalone);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        for sub in ["deps", "incremental", "build", ".fingerprint", "examples"] {
            let p = proto.join("release").join(sub);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        let compare_bin = proto.join("release/compare-bin");
        std::fs::write(&compare_bin, b"ELF-compare").unwrap();
        for sub in ["deps", "build", ".fingerprint"] {
            let p = proto.join("lto").join(sub);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        let lto_bin = proto.join("lto/fastspice-lto");
        std::fs::write(&lto_bin, b"ELF-lto").unwrap();

        let outside = target.join("outside-target");
        for sub in ["deps", "incremental", ".fingerprint"] {
            let p = outside.join("debug").join(sub);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        let outside_bin = outside.join("debug/outside-tool");
        std::fs::write(&outside_bin, b"ELF-outside").unwrap();

        let pubtree_target = target.join("pubtree/target");
        for sub in ["deps", "build"] {
            let p = pubtree_target.join("release").join(sub);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        let pub_bin = pubtree_target.join("release/pub-bin");
        std::fs::write(&pub_bin, b"ELF-pub").unwrap();

        // 4. Custom profile detected via `deps`/`.fingerprint` sibling marker
        for sub in ["deps", ".fingerprint", "build"] {
            let p = target.join("custom-opt").join(sub);
            std::fs::create_dir_all(&p).unwrap();
            expected.push(p);
        }
        let custom_bin = target.join("custom-opt/custom-bin");
        std::fs::write(&custom_bin, b"ELF-custom").unwrap();
        // Cargo places `.cargo-lock` inside profile dirs (`target/debug/.cargo-lock`,
        // `target/release/.cargo-lock`): this MUST NOT cause profile dirs to be misclassified as target roots!
        std::fs::write(target.join("debug/.cargo-lock"), b"").unwrap();
        std::fs::write(target.join("release/.cargo-lock"), b"").unwrap();

        // 5. Symlinked intermediate dir MUST NEVER be followed or matched!
        let outside_real = tmp.path().join("outside-real-deps");
        std::fs::create_dir_all(&outside_real).unwrap();
        symlink(&outside_real, target.join("release-thin")).unwrap();
        let link_profile = target.join("profiling");
        std::fs::create_dir_all(&link_profile).unwrap();
        symlink(&outside_real, link_profile.join("deps")).unwrap();

        let dev = std::fs::symlink_metadata(&target).unwrap().dev();
        let found = find_cargo_intermediate_subdirs(&target, dev);
        expected.sort();

        assert_eq!(found, expected);

        // Critical safety invariants: target_dir, profile dirs, and all binaries NEVER appear!
        for forbidden in [
            target.clone(),
            target.join("debug"),
            target.join("release"),
            target.join("wasm32-unknown-unknown/release"),
            proto.join("release"),
            proto.join("lto"),
            outside.join("debug"),
            pubtree_target.join("release"),
            target.join("custom-opt"),
            release_bin,
            debug_bin,
            wasm_bin,
            compare_bin,
            lto_bin,
            outside_bin,
            pub_bin,
            custom_bin,
            target.join("release/fastspice.dSYM"),
            link_profile.join("deps"),
        ] {
            assert!(
                !found.contains(&forbidden),
                "forbidden path matched by find_cargo_intermediate_subdirs: {}",
                forbidden.display()
            );
        }
    }

    #[test]
    fn find_held_enclosing_cargo_lock_catches_ancestor_target_flock() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        let target_deps = proj.join("target/release/deps");
        let proto_deps = proj.join("target/proto-target/release/deps");
        std::fs::create_dir_all(&target_deps).unwrap();
        std::fs::create_dir_all(&proto_deps).unwrap();

        let root_lock = proj.join("target/.cargo-lock");
        let proto_lock = proj.join("target/proto-target/.cargo-lock");
        std::fs::write(&root_lock, b"").unwrap();
        std::fs::write(&proto_lock, b"").unwrap();

        // Unlocked -> None
        assert!(find_held_enclosing_cargo_lock(&target_deps, &proj).is_none());
        assert!(find_held_enclosing_cargo_lock(&proto_deps, &proj).is_none());

        // Hold exclusive flock on enclosing `target/.cargo-lock` -> blocks BOTH nested deps!
        let f_root = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&root_lock)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(f_root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let hit_root = find_held_enclosing_cargo_lock(&target_deps, &proj)
            .expect("expected held enclosing target/.cargo-lock");
        assert_eq!(hit_root, crate::detectors::canonical_or_raw(&root_lock));
        let hit_nested = find_held_enclosing_cargo_lock(&proto_deps, &proj)
            .expect("expected held enclosing target/.cargo-lock from proto-target/release/deps");
        assert_eq!(hit_nested, crate::detectors::canonical_or_raw(&root_lock));
        unsafe { libc::flock(f_root.as_raw_fd(), libc::LOCK_UN) };
        drop(f_root);

        // Hold exclusive flock ONLY on `target/proto-target/.cargo-lock`:
        // blocks `proto-target/release/deps`, does NOT block `target/release/deps`!
        let f_proto = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&proto_lock)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(f_proto.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(find_held_enclosing_cargo_lock(&target_deps, &proj).is_none());
        let hit_proto = find_held_enclosing_cargo_lock(&proto_deps, &proj)
            .expect("expected held proto-target/.cargo-lock");
        assert_eq!(hit_proto, crate::detectors::canonical_or_raw(&proto_lock));
        unsafe { libc::flock(f_proto.as_raw_fd(), libc::LOCK_UN) };
        drop(f_proto);

        assert!(find_held_enclosing_cargo_lock(&proto_deps, &proj).is_none());
    }

    #[test]
    fn experiment_runs_enforces_keep_last_idle_keep_pins_git_safety_and_no_double_counting() {
        use crate::config::{
            ClassPolicy, Mode, Policy, QuarantineConfig, RootConfig, T3Config, VolumeConfig,
        };
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Command;

        let set_mtime = |p: &Path, ts: i64| {
            let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
            let tv = [
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
            ];
            assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
        };
        let set_tree_mtime = |root: &Path, ts: i64| {
            let mut dirs = Vec::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(cur) = stack.pop() {
                let Ok(m) = std::fs::symlink_metadata(&cur) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                if m.is_dir() {
                    dirs.push(cur.clone());
                    if let Ok(rd) = std::fs::read_dir(&cur) {
                        for e in rd.flatten() {
                            stack.push(e.path());
                        }
                    }
                } else {
                    set_mtime(&cur, ts);
                }
            }
            for d in dirs.into_iter().rev() {
                set_mtime(&d, ts);
            }
        };
        let run_git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .arg("-C")
                .arg(dir)
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "gc.auto=0",
                    "-c",
                    "maintenance.auto=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} in {} failed: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let tmp = TempDir::new().unwrap();
        let exp_root = tmp.path().join("cutter-ci");
        let bare_remote = tmp.path().join("origin.git");
        std::fs::create_dir_all(&exp_root).unwrap();
        std::fs::create_dir_all(&bare_remote).unwrap();
        run_git(&bare_remote, &["init", "--bare"]);

        let now = Utc::now().timestamp();

        // 1. Newest run (keep_last #1, 1h old) with inner SwiftPM `.build` cache:
        //    MUST be preserved untouched by ExperimentRuns, while inner `.build` is scanned normally!
        let run_keep_1 = exp_root.join("run-01-newest");
        let run_keep_1_build = run_keep_1.join(".build");
        std::fs::create_dir_all(&run_keep_1_build).unwrap();
        std::fs::write(run_keep_1_build.join("build.db"), vec![1u8; 64 * 1024]).unwrap();
        std::fs::write(run_keep_1.join("log.txt"), vec![2u8; 16 * 1024]).unwrap();
        set_tree_mtime(&run_keep_1, now - 3_600);

        // 2. 2nd newest run (keep_last #2, 2h old): preserved completely!
        let run_keep_2 = exp_root.join("run-02-second");
        std::fs::create_dir_all(&run_keep_2).unwrap();
        std::fs::write(run_keep_2.join("out.bin"), vec![3u8; 2 * 1024 * 1024]).unwrap();
        set_tree_mtime(&run_keep_2, now - 2 * 3_600);

        // 3. 3rd newest run (10h old < 48h idle_hours): emitted as ExperimentRuns, blocked by idle!
        let run_fresh_blocked = exp_root.join("run-03-fresh");
        std::fs::create_dir_all(&run_fresh_blocked).unwrap();
        std::fs::write(run_fresh_blocked.join("data.bin"), vec![4u8; 2 * 1024 * 1024]).unwrap();
        set_tree_mtime(&run_fresh_blocked, now - 10 * 3_600);

        // 4. Older run pinned by `.wsgc-keep`: vetoed!
        let run_wsgc_keep = exp_root.join("run-04-wsgc-keep");
        std::fs::create_dir_all(&run_wsgc_keep).unwrap();
        std::fs::write(run_wsgc_keep.join("results.bin"), vec![5u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(
            run_wsgc_keep.join(crate::detectors::keep_marker::KEEP_MARKER_FILENAME),
            "reason = \"paper benchmark baseline\"\n",
        )
        .unwrap();
        set_tree_mtime(&run_wsgc_keep, now - 10 * 86_400);

        // 5. Older run pinned by `.keep`: vetoed!
        let run_dot_keep = exp_root.join("run-05-dot-keep");
        std::fs::create_dir_all(&run_dot_keep).unwrap();
        std::fs::write(run_dot_keep.join("results.bin"), vec![5u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(run_dot_keep.join(".keep"), b"").unwrap();
        set_tree_mtime(&run_dot_keep, now - 11 * 86_400);

        // 6. Older run with dirty nested `repo/.git`: vetoed by git_safety!
        let run_dirty_repo = exp_root.join("run-06-dirty-repo");
        let nested_repo = run_dirty_repo.join("repo");
        std::fs::create_dir_all(&nested_repo).unwrap();
        run_git(&nested_repo, &["init", "-b", "main"]);
        run_git(&nested_repo, &["config", "user.email", "t@example.com"]);
        run_git(&nested_repo, &["config", "user.name", "Test"]);
        run_git(
            &nested_repo,
            &["remote", "add", "origin", bare_remote.to_str().unwrap()],
        );
        std::fs::write(nested_repo.join("README.md"), "hello\n").unwrap();
        run_git(&nested_repo, &["add", "."]);
        run_git(&nested_repo, &["commit", "-m", "init"]);
        run_git(&nested_repo, &["push", "-u", "origin", "main"]);
        // Leave an uncommitted untracked file inside `repo/`!
        std::fs::write(nested_repo.join("uncommitted.txt"), "wip").unwrap();
        set_tree_mtime(&run_dirty_repo, now - 12 * 86_400);

        // 7. Older run with unpushed commit directly in run dir `.git`: vetoed by git_safety!
        let run_unpushed_git = exp_root.join("run-07-unpushed-git");
        std::fs::create_dir_all(&run_unpushed_git).unwrap();
        run_git(&run_unpushed_git, &["init", "-b", "main"]);
        run_git(&run_unpushed_git, &["config", "user.email", "t@example.com"]);
        run_git(&run_unpushed_git, &["config", "user.name", "Test"]);
        std::fs::write(run_unpushed_git.join("main.rs"), "fn main() {}\n").unwrap();
        run_git(&run_unpushed_git, &["add", "."]);
        run_git(&run_unpushed_git, &["commit", "-m", "local only"]);
        set_tree_mtime(&run_unpushed_git, now - 13 * 86_400);

        // 8. Older idle non-git run containing a >1 MiB payload AND an inner SwiftPM `.build`:
        //    MUST be ELIGIBLE with Quarantine, and MUST NOT emit duplicate UnknownLarge or BuildCache!
        let run_eligible = exp_root.join("run-08-old-eligible");
        let run_eligible_build = run_eligible.join(".build");
        std::fs::create_dir_all(&run_eligible_build).unwrap();
        std::fs::write(run_eligible_build.join("build.db"), vec![6u8; 512 * 1024]).unwrap();
        std::fs::write(run_eligible.join("artifact.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();
        set_tree_mtime(&run_eligible, now - 14 * 86_400);

        // 9. Older idle run with a clean, pushed nested `repo/.git`: ELIGIBLE with Quarantine!
        let run_clean_git = exp_root.join("run-09-clean-git");
        let clean_repo = run_clean_git.join("repo");
        std::fs::create_dir_all(&clean_repo).unwrap();
        run_git(&clean_repo, &["init", "-b", "main"]);
        run_git(&clean_repo, &["config", "user.email", "t@example.com"]);
        run_git(&clean_repo, &["config", "user.name", "Test"]);
        run_git(
            &clean_repo,
            &["remote", "add", "origin", bare_remote.to_str().unwrap()],
        );
        run_git(&clean_repo, &["fetch", "origin"]);
        run_git(&clean_repo, &["reset", "--hard", "origin/main"]);
        set_tree_mtime(&run_clean_git, now - 15 * 86_400);

        // 10. Protected run via `rcfg.protect`: completely skipped!
        let run_protected = exp_root.join("run-10-golden");
        std::fs::create_dir_all(&run_protected).unwrap();
        std::fs::write(run_protected.join("golden.bin"), vec![8u8; 2 * 1024 * 1024]).unwrap();
        set_tree_mtime(&run_protected, now - 20 * 86_400);

        // 11. Non-matching subdir (doesn't match `patterns = ["run-*"]`): NOT ExperimentRuns!
        let other_dir = exp_root.join("misc-notes");
        std::fs::create_dir_all(&other_dir).unwrap();
        std::fs::write(other_dir.join("notes.bin"), vec![9u8; 2 * 1024 * 1024]).unwrap();
        set_tree_mtime(&other_dir, now - 20 * 86_400);

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
            VolumeConfig {
                mount_point: tmp.path().to_path_buf(),
                uuid: None,
                quarantine_dir: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        let mut classes = BTreeMap::new();
        classes.insert(
            ArtifactClass::ExperimentRuns,
            ClassPolicy {
                enabled: true,
                idle_hours: 48,
                action: ClassAction::Quarantine,
                keep_last: 2,
                require_collected: false,
                require_lease_done: false,
                patterns: vec!["run-*".into()],
                pin_markers: Vec::new(),
                preserve_release_binaries: false,
            },
        );
        classes.insert(
            ArtifactClass::BuildCache,
            ClassPolicy {
                enabled: true,
                idle_hours: 48,
                action: ClassAction::Quarantine,
                keep_last: 0,
                require_collected: false,
                require_lease_done: false,
                patterns: Vec::new(),
                pin_markers: Vec::new(),
                preserve_release_binaries: false,
            },
        );
        let mut roots = BTreeMap::new();
        roots.insert(
            "ci".into(),
            RootConfig {
                volume: "v".into(),
                path: exp_root.clone(),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: vec!["run-10-*".into()],
                opt_in_subdirs: Vec::new(),
                classes,
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 1,
        };

        let plan = build_plan_with_profile(&policy, crate::collectors::ScanProfile::Fast).unwrap();

        let exp_cands: Vec<&Candidate> = plan
            .candidates
            .iter()
            .filter(|c| c.class == ArtifactClass::ExperimentRuns)
            .collect();
        let find_exp = |p: &Path| -> &Candidate {
            exp_cands
                .iter()
                .copied()
                .find(|c| c.path == p)
                .unwrap_or_else(|| {
                    panic!(
                        "missing ExperimentRuns candidate {}: {:?}",
                        p.display(),
                        exp_cands.iter().map(|c| &c.path).collect::<Vec<_>>()
                    )
                })
        };

        // 1 & 2. `keep_last = 2` preserves newest 2 runs untouched as ExperimentRuns,
        //        while inner `.build` inside `run_keep_1` is STILL scanned as BuildCache!
        assert!(!exp_cands.iter().any(|c| c.path == run_keep_1));
        assert!(!exp_cands.iter().any(|c| c.path == run_keep_2));
        assert!(
            plan.candidates
                .iter()
                .any(|c| c.path == run_keep_1_build && c.class == ArtifactClass::BuildCache),
            "inner .build inside preserved keep_last run must still be scanned as BuildCache"
        );

        // 3. Fresh run beyond keep_last -> blocked by idle_hours.
        let c_fresh = find_exp(&run_fresh_blocked);
        assert!(!c_fresh.eligible);
        assert!(c_fresh.block_reasons.iter().any(|r| r.contains("below required 48h")));

        // 4. `.wsgc-keep` vetoes.
        let c_wsgc_keep = find_exp(&run_wsgc_keep);
        assert!(!c_wsgc_keep.eligible);
        assert!(
            c_wsgc_keep
                .block_reasons
                .iter()
                .any(|r| r.contains(".wsgc-keep") && r.contains("paper benchmark baseline")),
            "expected .wsgc-keep veto: {:?}",
            c_wsgc_keep.block_reasons
        );

        // 5. `.keep` vetoes.
        let c_dot_keep = find_exp(&run_dot_keep);
        assert!(!c_dot_keep.eligible);
        assert!(c_dot_keep.block_reasons.iter().any(|r| r.contains(".keep")));

        // 6. Dirty `repo/.git` vetoes via git_safety.
        let c_dirty = find_exp(&run_dirty_repo);
        assert!(!c_dirty.eligible);
        assert!(
            c_dirty
                .block_reasons
                .iter()
                .any(|r| r.contains("git_safety") && r.contains("uncommitted")),
            "expected dirty git veto: {:?}",
            c_dirty.block_reasons
        );

        // 7. Unpushed commit in `.git` vetoes via git_safety.
        let c_unpushed = find_exp(&run_unpushed_git);
        assert!(!c_unpushed.eligible);
        assert!(
            c_unpushed
                .block_reasons
                .iter()
                .any(|r| r.contains("git_safety") && r.contains("unpushed")),
            "expected unpushed git veto: {:?}",
            c_unpushed.block_reasons
        );

        // 8. Older idle non-git run -> ELIGIBLE with Quarantine, ZERO duplicate UnknownLarge or BuildCache!
        let c_eligible = find_exp(&run_eligible);
        assert!(
            c_eligible.eligible,
            "expected run_eligible to be ELIGIBLE, got blockers: {:?}",
            c_eligible.block_reasons
        );
        assert_eq!(c_eligible.intended_action, ClassAction::Quarantine);
        let overlapping_for_eligible: Vec<&Candidate> = plan
            .candidates
            .iter()
            .filter(|c| c.path == run_eligible || c.path.starts_with(&run_eligible))
            .collect();
        assert_eq!(
            overlapping_for_eligible.len(),
            1,
            "older ExperimentRuns candidate MUST NOT emit duplicate UnknownLarge or inner BuildCache: {:?}",
            overlapping_for_eligible
                .iter()
                .map(|c| (&c.path, c.class))
                .collect::<Vec<_>>()
        );

        // 9. Clean, pushed git repo inside older idle run -> ELIGIBLE with Quarantine!
        let c_clean = find_exp(&run_clean_git);
        assert!(
            c_clean.eligible,
            "expected clean pushed git run to be ELIGIBLE, got blockers: {:?}",
            c_clean.block_reasons
        );
        assert_eq!(c_clean.intended_action, ClassAction::Quarantine);

        // 10. Protected run is completely skipped (no ExperimentRuns and no UnknownLarge).
        assert!(!plan.candidates.iter().any(|c| c.path == run_protected));

        // 11. Non-matching dir is NOT ExperimentRuns (handled normally as UnknownLarge).
        assert!(!exp_cands.iter().any(|c| c.path == other_dir));
        assert!(
            plan.candidates
                .iter()
                .any(|c| c.path == other_dir && c.class == ArtifactClass::UnknownLarge)
        );

        // Strict additive root sum invariant.
        let sum_bytes: u64 = plan.candidates.iter().map(|c| c.stats.total_bytes).sum();
        assert_eq!(plan.roots[0].total_candidate_bytes, sum_bytes);

        // Defense-in-depth: even if `ClassAction::Delete` is forced in-memory bypassing Policy::validate(),
        // ExperimentRuns MUST clamp `intended_action` to `Quarantine`.
        let mut clamped_policy = policy.clone();
        clamped_policy
            .roots
            .get_mut("ci")
            .unwrap()
            .classes
            .get_mut(&ArtifactClass::ExperimentRuns)
            .unwrap()
            .action = ClassAction::Delete;
        let clamped_plan =
            build_plan_with_profile(&clamped_policy, crate::collectors::ScanProfile::Fast).unwrap();
        for c in clamped_plan
            .candidates
            .iter()
            .filter(|c| c.class == ArtifactClass::ExperimentRuns)
        {
            assert_eq!(c.intended_action, ClassAction::Quarantine);
        }
    }
}

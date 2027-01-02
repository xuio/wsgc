pub mod ai_sessions;
pub mod containers;
pub mod dedup;
pub mod file_index;
pub mod fs_health;
pub mod git_lfs;
pub mod ml_models;
pub mod nix_store;
pub mod package_caches;
pub mod redundant_archives;
pub mod sqlite_bloat;
pub mod system_junk;
pub mod tmp_scratch;
pub mod vm_storage;
pub mod xcode;

use crate::config::{CollectorAction, Mode, Policy};
use crate::detectors::process::{ProcessSnapshot, has_open_files_now};
use crate::detectors::t3::T3Snapshot;
use crate::error::{Result, WsgcError};
use crate::executor::JournalEntry;
use crate::fs::is_hard_denied_path;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Strongly typed, fixed-argv prune operation for a system collector item.
/// SECURITY INVARIANT: Never executes shell strings (`sh -c`). Every variant maps
/// to an explicit, vetted native maintenance command or race-checked directory removal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CollectorPruneOp {
    None,
    NixStoreGc,
    NixDeleteUserGenerations { keep_generations: usize },
    NixRemoveUserGcrootsAndGc { symlinks: Vec<PathBuf> },
    GitLfsPrune { repo_path: PathBuf, verify_remote: bool },
    PodmanImagePrune { idle_hours: u64 },
    PodmanContainerPrune { idle_hours: u64 },
    PodmanVolumePrune,
    DockerImagePrune { idle_hours: u64 },
    DockerBuildCachePrune { idle_hours: u64 },
    DockerContainerPrune { idle_hours: u64 },
    DockerVolumePrune,
    SimctlDeleteUnavailable,
    SimctlDeleteRuntime { identifier: String },
    SimctlEraseDevice { udid: String },
    UvCachePrune,
    BrewCleanup { prune_days: u64 },
    PnpmStorePrune,
    GoCleanCache,
    RemoveDirChecked { path: PathBuf, expected_dev: u64 },
    CowDeduplicate {
        canonical: PathBuf,
        duplicates: Vec<PathBuf>,
        expected_dev: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorItem {
    pub id: String,
    pub collector: String,
    pub kind: String,
    pub label: String,
    pub path: Option<PathBuf>,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub idle_hours: Option<f64>,
    pub eligible: bool,
    pub action: CollectorAction,
    pub prune_op: CollectorPruneOp,
    pub block_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorReport {
    pub name: String,
    pub enabled: bool,
    pub ok: bool,
    pub detail: String,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub items: Vec<CollectorItem>,
}

/// Scan profile controlling whether heavy cold collectors run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfile {
    #[default]
    Full,
    Fast,
}

/// Run all enabled system-level collectors strictly read-only (`ScanProfile::Full`).
pub fn collect_all(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
) -> Vec<CollectorReport> {
    collect_all_with_profile(policy, now, t3_snap, proc_snap, ScanProfile::Full)
}

/// Run enabled system-level collectors strictly read-only, in parallel using `std::thread::scope`.
///
/// - `ScanProfile::Fast` runs ONLY fast/hot collectors (`nix_store`, `containers`,
///   `package_caches`, `tmp_scratch`), skipping heavy cold scans (`dedup`, `vm_storage`,
///   `xcode_simulators`, `system_junk`).
/// - `ScanProfile::Full` runs all enabled collectors in parallel.
///
/// Reports are joined in deterministic canonical order and `item.id` values are
/// renumbered deterministically (`col_0001`, `col_0002`, ...) after joining.
pub fn collect_all_with_profile(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    profile: ScanProfile,
) -> Vec<CollectorReport> {
    collect_all_with_profile_and_delta(policy, now, t3_snap, proc_snap, profile, None, None)
}

/// Same as `collect_all_with_profile`, sharing an already-open `DirSizeCache` and an
/// optional kernel `FsChangeDelta` (`FSEvents` / `fanotify`) across all delta-aware collectors.
pub fn collect_all_with_profile_and_delta(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    profile: ScanProfile,
    dir_cache: Option<&crate::fs::DirSizeCache>,
    delta: Option<&crate::fs::fsevents::FsChangeDelta>,
) -> Vec<CollectorReport> {
    collect_all_with_profile_delta_and_timings(
        policy, now, t3_snap, proc_snap, profile, dir_cache, delta,
    )
    .0
}

/// Same as `collect_all_with_profile_and_delta`, additionally measuring wall-clock
/// duration in milliseconds inside each spawned collector thread and returning
/// `(reports, BTreeMap<collector_name, elapsed_ms>)`.
pub fn collect_all_with_profile_delta_and_timings(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    profile: ScanProfile,
    dir_cache: Option<&crate::fs::DirSizeCache>,
    delta: Option<&crate::fs::fsevents::FsChangeDelta>,
) -> (Vec<CollectorReport>, std::collections::BTreeMap<String, f64>) {
    let run_cold = profile == ScanProfile::Full;
    let active_delta = delta.filter(|d| d.available);
    let clean_fn = |p: &Path| {
        active_delta
            .map(|d| d.is_subtree_clean(p) && !d.requires_meta_check_for(p))
            .unwrap_or(false)
    };
    let clean_opt: Option<&(dyn Fn(&Path) -> bool + Sync)> =
        active_delta.map(|_| &clean_fn as &(dyn Fn(&Path) -> bool + Sync));

    let fallback_cache = if dir_cache.is_none() {
        crate::fs::DirSizeCache::open_optional(&policy.state_dir)
    } else {
        None
    };
    let effective_dir_cache = dir_cache.or(fallback_cache.as_ref());

    let any_indexed = run_cold
        && (policy.collectors.dedup.enabled
            || policy.collectors.ml_models.enabled
            || policy.collectors.sqlite_bloat.enabled
            || policy.collectors.redundant_archives.enabled);

    let (mut reports, timings): (Vec<CollectorReport>, std::collections::BTreeMap<String, f64>) =
        std::thread::scope(|s| {
            let h_nix = policy.collectors.nix_store.enabled.then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = nix_store::collect_with_state_dir(
                        &policy.collectors.nix_store,
                        Some(&policy.state_dir),
                        now,
                        proc_snap,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_containers = policy.collectors.containers.enabled.then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = containers::collect_with_state_dir(
                        &policy.collectors.containers,
                        Some(&policy.state_dir),
                        proc_snap,
                        effective_dir_cache,
                        now,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_xcode = (run_cold && policy.collectors.xcode_simulators.enabled).then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = xcode::collect_with_delta(
                        &policy.collectors.xcode_simulators,
                        Some(&policy.state_dir),
                        now,
                        proc_snap,
                        effective_dir_cache,
                        active_delta,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_pkg = policy.collectors.package_caches.enabled.then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = package_caches::collect_with_state_dir(
                        &policy.collectors.package_caches,
                        Some(&policy.state_dir),
                        now,
                        proc_snap,
                        effective_dir_cache,
                        active_delta,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_tmp = policy.collectors.tmp_scratch.enabled.then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = tmp_scratch::collect_with_fs_delta(
                        &policy.collectors.tmp_scratch,
                        Some(&policy.state_dir),
                        now,
                        t3_snap,
                        proc_snap,
                        active_delta,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_vm = (run_cold && policy.collectors.vm_storage.enabled).then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = vm_storage::collect_with_delta(
                        &policy.collectors.vm_storage,
                        now,
                        proc_snap,
                        effective_dir_cache,
                        active_delta,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_junk = (run_cold && policy.collectors.system_junk.enabled).then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = system_junk::collect_with_delta_and_procs(
                        &policy.collectors.system_junk,
                        Some(&policy.state_dir),
                        now,
                        Some(proc_snap),
                        effective_dir_cache,
                        active_delta,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_fs_health = policy.collectors.fs_health.enabled.then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = fs_health::collect_with_state_dir(
                        &policy.collectors.fs_health,
                        Some(&policy.state_dir),
                        now,
                        proc_snap,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_ai = (run_cold && policy.collectors.ai_sessions.enabled).then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = ai_sessions::collect_with_delta(
                        &policy.collectors.ai_sessions,
                        now,
                        proc_snap,
                        effective_dir_cache,
                        active_delta,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let h_git_lfs = (run_cold && policy.collectors.git_lfs.enabled).then(|| {
                s.spawn(|| {
                    let started = Instant::now();
                    let mut local_id = 1usize;
                    let rep = git_lfs::collect_with_cache(
                        policy,
                        now,
                        proc_snap,
                        effective_dir_cache,
                        &mut local_id,
                    );
                    (rep, started.elapsed().as_secs_f64() * 1000.0)
                })
            });

            // Build `SharedFileIndex` ONCE concurrently with the other collectors, then immediately
            // fan out `dedup`, `ml_models`, `sqlite_bloat`, and `redundant_archives` in parallel!
            let h_indexed = any_indexed.then(|| {
                s.spawn(|| {
                    let t_idx = Instant::now();
                    let shared_index = file_index::SharedFileIndex::build(
                        policy,
                        now,
                        effective_dir_cache,
                        active_delta,
                    );
                    let idx_ms = t_idx.elapsed().as_secs_f64() * 1000.0;

                    let (res_dedup, res_ml, res_sql, res_arch) = std::thread::scope(|inner| {
                        let h_dedup = policy.collectors.dedup.enabled.then(|| {
                            inner.spawn(|| {
                                let started = Instant::now();
                                let mut local_id = 1usize;
                                let rep = dedup::collect_with_index(
                                    &policy.collectors.dedup,
                                    &policy.state_dir,
                                    proc_snap,
                                    &[],
                                    clean_opt,
                                    Some(&shared_index),
                                    &mut local_id,
                                );
                                (rep, started.elapsed().as_secs_f64() * 1000.0)
                            })
                        });
                        let h_ml = policy.collectors.ml_models.enabled.then(|| {
                            inner.spawn(|| {
                                let started = Instant::now();
                                let mut local_id = 1usize;
                                let rep = ml_models::collect_with_index(
                                    policy,
                                    now,
                                    effective_dir_cache,
                                    active_delta,
                                    Some(&shared_index),
                                    &mut local_id,
                                );
                                (rep, started.elapsed().as_secs_f64() * 1000.0)
                            })
                        });
                        let h_sql = policy.collectors.sqlite_bloat.enabled.then(|| {
                            inner.spawn(|| {
                                let started = Instant::now();
                                let mut local_id = 1usize;
                                let rep = sqlite_bloat::collect_with_index(
                                    policy,
                                    now,
                                    effective_dir_cache,
                                    active_delta,
                                    Some(&shared_index),
                                    &mut local_id,
                                );
                                (rep, started.elapsed().as_secs_f64() * 1000.0)
                            })
                        });
                        let h_arch = policy.collectors.redundant_archives.enabled.then(|| {
                            inner.spawn(|| {
                                let started = Instant::now();
                                let mut local_id = 1usize;
                                let rep = redundant_archives::collect_with_index(
                                    policy,
                                    now,
                                    effective_dir_cache,
                                    active_delta,
                                    Some(&shared_index),
                                    &mut local_id,
                                );
                                (rep, started.elapsed().as_secs_f64() * 1000.0)
                            })
                        });

                        let join_inner = |name: &str,
                                          handle: Option<
                            std::thread::ScopedJoinHandle<'_, (CollectorReport, f64)>,
                        >|
                         -> Option<(CollectorReport, f64)> {
                            handle.map(|h| match h.join() {
                                Ok(res) => res,
                                Err(_) => (
                                    CollectorReport {
                                        name: name.into(),
                                        enabled: true,
                                        ok: false,
                                        detail: "collector thread panicked".into(),
                                        total_bytes: 0,
                                        reclaimable_bytes: 0,
                                        items: Vec::new(),
                                    },
                                    0.0,
                                ),
                            })
                        };

                        (
                            join_inner("dedup", h_dedup),
                            join_inner("ml_models", h_ml),
                            join_inner("sqlite_bloat", h_sql),
                            join_inner("redundant_archives", h_arch),
                        )
                    });

                    (idx_ms, res_dedup, res_ml, res_sql, res_arch)
                })
            });

            type TimedCollectorHandle<'scope> =
                std::thread::ScopedJoinHandle<'scope, (CollectorReport, f64)>;
            let mut out = Vec::with_capacity(14);
            let mut timing_map = std::collections::BTreeMap::new();

            let push_handle = |name: &str,
                               handle: Option<TimedCollectorHandle<'_>>,
                               out: &mut Vec<CollectorReport>,
                               timing_map: &mut std::collections::BTreeMap<String, f64>| {
                if let Some(h) = handle {
                    match h.join() {
                        Ok((rep, ms)) => {
                            timing_map.insert(name.to_string(), ms);
                            out.push(rep);
                        }
                        Err(_) => {
                            timing_map.insert(name.to_string(), 0.0);
                            out.push(CollectorReport {
                                name: name.into(),
                                enabled: true,
                                ok: false,
                                detail: "collector thread panicked".into(),
                                total_bytes: 0,
                                reclaimable_bytes: 0,
                                items: Vec::new(),
                            });
                        }
                    }
                }
            };

            let (indexed_ms, mut res_dedup, mut res_ml, mut res_sql, mut res_arch) =
                if let Some(h) = h_indexed {
                    match h.join() {
                        Ok((ms, d, m, sq, a)) => (Some(ms), d, m, sq, a),
                        Err(_) => (
                            Some(0.0),
                            policy.collectors.dedup.enabled.then(|| {
                                (
                                    CollectorReport {
                                        name: "dedup".into(),
                                        enabled: true,
                                        ok: false,
                                        detail: "file_index thread panicked".into(),
                                        total_bytes: 0,
                                        reclaimable_bytes: 0,
                                        items: Vec::new(),
                                    },
                                    0.0,
                                )
                            }),
                            policy.collectors.ml_models.enabled.then(|| {
                                (
                                    CollectorReport {
                                        name: "ml_models".into(),
                                        enabled: true,
                                        ok: false,
                                        detail: "file_index thread panicked".into(),
                                        total_bytes: 0,
                                        reclaimable_bytes: 0,
                                        items: Vec::new(),
                                    },
                                    0.0,
                                )
                            }),
                            policy.collectors.sqlite_bloat.enabled.then(|| {
                                (
                                    CollectorReport {
                                        name: "sqlite_bloat".into(),
                                        enabled: true,
                                        ok: false,
                                        detail: "file_index thread panicked".into(),
                                        total_bytes: 0,
                                        reclaimable_bytes: 0,
                                        items: Vec::new(),
                                    },
                                    0.0,
                                )
                            }),
                            policy.collectors.redundant_archives.enabled.then(|| {
                                (
                                    CollectorReport {
                                        name: "redundant_archives".into(),
                                        enabled: true,
                                        ok: false,
                                        detail: "file_index thread panicked".into(),
                                        total_bytes: 0,
                                        reclaimable_bytes: 0,
                                        items: Vec::new(),
                                    },
                                    0.0,
                                )
                            }),
                        ),
                    }
                } else {
                    (None, None, None, None, None)
                };

            if let Some(ms) = indexed_ms {
                timing_map.insert("file_index".to_string(), ms);
            }

            // Preserve exact canonical report order across all collectors.
            push_handle("nix_store", h_nix, &mut out, &mut timing_map);
            push_handle("containers", h_containers, &mut out, &mut timing_map);
            push_handle("xcode_simulators", h_xcode, &mut out, &mut timing_map);
            push_handle("package_caches", h_pkg, &mut out, &mut timing_map);
            push_handle("tmp_scratch", h_tmp, &mut out, &mut timing_map);
            push_handle("vm_storage", h_vm, &mut out, &mut timing_map);
            if let Some((rep, ms)) = res_dedup.take() {
                timing_map.insert("dedup".to_string(), ms);
                out.push(rep);
            }
            push_handle("system_junk", h_junk, &mut out, &mut timing_map);
            push_handle("fs_health", h_fs_health, &mut out, &mut timing_map);
            push_handle("ai_sessions", h_ai, &mut out, &mut timing_map);
            if let Some((rep, ms)) = res_ml.take() {
                timing_map.insert("ml_models".to_string(), ms);
                out.push(rep);
            }
            if let Some((rep, ms)) = res_sql.take() {
                timing_map.insert("sqlite_bloat".to_string(), ms);
                out.push(rep);
            }
            if let Some((rep, ms)) = res_arch.take() {
                timing_map.insert("redundant_archives".to_string(), ms);
                out.push(rep);
            }
            push_handle("git_lfs", h_git_lfs, &mut out, &mut timing_map);

            (out, timing_map)
        });

    // Deterministically renumber item IDs across all joined collector reports.
    let mut next_id = 1usize;
    for report in &mut reports {
        for item in &mut report.items {
            item.id = next_collector_id(&mut next_id);
        }
    }

    (reports, timings)
}

/// Execute eligible system-collector prune operations.
///
/// SECURITY INVARIANT:
/// - Performs ZERO mutations in `Mode::Report` and `Mode::Quarantine` (system-managed
///   stores like Nix, Podman, and CoreSimulator cannot be atomically quarantined).
/// - Requires `policy.mode == Mode::Enforce`, `item.eligible == true`,
///   `item.action == CollectorAction::Prune`, non-root UID, no UPS sentinel,
///   and no benchmark timing-lease veto.
pub fn execute_collectors(
    policy: &Policy,
    plan: &crate::planner::Plan,
) -> Result<(usize, u64, usize, usize, Vec<JournalEntry>)> {
    if policy.mode != Mode::Enforce {
        return Ok((0, 0, 0, 0, Vec::new()));
    }
    if unsafe { libc::geteuid() } == 0 {
        return Err(WsgcError::SafetyViolation(
            "wsgc refuses to run system collector mutations as root (UID 0)".into(),
        ));
    }
    if plan.ups_blocked || policy.ups_sentinels.iter().any(|p| p.exists()) {
        return Err(WsgcError::SafetyViolation(
            "UPS workload-block sentinel is active; aborting system collector prune".into(),
        ));
    }
    if let Some(ref veto) = plan.timing_lease_veto {
        return Err(WsgcError::SafetyViolation(veto.clone()));
    }

    let mut applied = 0usize;
    let mut deleted_bytes = 0u64;
    let mut skipped = 0usize;
    let mut race_aborted = 0usize;
    let mut entries = Vec::new();
    let mut bytes_this_run = 0u64;

    for col in &plan.collectors {
        if !col.enabled || !col.ok {
            continue;
        }
        for item in &col.items {
            if !item.eligible || item.action != CollectorAction::Prune {
                continue;
            }
            if matches!(item.prune_op, CollectorPruneOp::None) {
                continue;
            }
            // Lossless CoW reflink dedup deletes zero data so it is never capped by the
            // destructive per-run byte ceiling. For destructive collector ops, still allow
            // a single oversized eligible item when `bytes_this_run == 0` so items larger
            // than `max_bytes_per_run` (e.g. 49 GiB unavailable Xcode sims) do not starve.
            let is_lossless_cow = matches!(item.prune_op, CollectorPruneOp::CowDeduplicate { .. });
            if !is_lossless_cow
                && bytes_this_run > 0
                && bytes_this_run.saturating_add(item.reclaimable_bytes)
                    > policy.quarantine.max_bytes_per_run
            {
                skipped += 1;
                continue;
            }

            let path_for_journal = item
                .path
                .clone()
                .unwrap_or_else(|| PathBuf::from(format!("collector://{}/{}", item.collector, item.kind)));

            let is_native_cache = package_caches::is_native_cache_prune_op(&item.prune_op);
            let native_before_bytes = if is_native_cache {
                item.path
                    .as_deref()
                    .and_then(measure_dir_bytes_live)
                    .unwrap_or(item.size_bytes)
            } else {
                0
            };

            match run_prune_op(&item.prune_op) {
                Ok(PruneResult::Ok(detail)) => {
                    if is_native_cache && let Some(ref cache_path) = item.path {
                        let after_bytes = if !cache_path.exists() {
                            0
                        } else {
                            measure_dir_bytes_live(cache_path).unwrap_or(native_before_bytes)
                        };
                        let outcome = finalize_native_cache_prune(
                            &policy.state_dir,
                            cache_path,
                            native_before_bytes,
                            after_bytes,
                            &detail,
                            Utc::now().timestamp(),
                        );
                        deleted_bytes = deleted_bytes.saturating_add(outcome.reclaimed_bytes);
                        bytes_this_run = bytes_this_run.saturating_add(outcome.reclaimed_bytes);
                        if outcome.is_noop {
                            skipped += 1;
                        } else {
                            applied += 1;
                        }
                        entries.push(JournalEntry {
                            timestamp: Utc::now(),
                            plan_id: plan.plan_id.clone(),
                            candidate_id: item.id.clone(),
                            path: path_for_journal,
                            action: format!("collector_prune:{}", item.collector),
                            outcome: if outcome.is_noop { "noop" } else { "ok" }.into(),
                            bytes: outcome.reclaimed_bytes,
                            detail: outcome.detail,
                        });
                    } else {
                        applied += 1;
                        deleted_bytes = deleted_bytes.saturating_add(item.reclaimable_bytes);
                        if !is_lossless_cow {
                            bytes_this_run = bytes_this_run.saturating_add(item.reclaimable_bytes);
                        }
                        entries.push(JournalEntry {
                            timestamp: Utc::now(),
                            plan_id: plan.plan_id.clone(),
                            candidate_id: item.id.clone(),
                            path: path_for_journal,
                            action: format!("collector_prune:{}", item.collector),
                            outcome: "ok".into(),
                            bytes: item.reclaimable_bytes,
                            detail,
                        });
                    }
                }
                Ok(PruneResult::RaceRestored(detail)) => {
                    race_aborted += 1;
                    entries.push(JournalEntry {
                        timestamp: Utc::now(),
                        plan_id: plan.plan_id.clone(),
                        candidate_id: item.id.clone(),
                        path: path_for_journal,
                        action: format!("collector_prune:{}", item.collector),
                        outcome: "race_restored".into(),
                        bytes: 0,
                        detail,
                    });
                }
                Err(detail) => {
                    skipped += 1;
                    entries.push(JournalEntry {
                        timestamp: Utc::now(),
                        plan_id: plan.plan_id.clone(),
                        candidate_id: item.id.clone(),
                        path: path_for_journal,
                        action: format!("collector_prune:{}", item.collector),
                        outcome: "error".into(),
                        bytes: 0,
                        detail,
                    });
                }
            }
        }
    }

    Ok((applied, deleted_bytes, skipped, race_aborted, entries))
}

enum PruneResult {
    Ok(String),
    RaceRestored(String),
}

struct NativePruneOutcome {
    reclaimed_bytes: u64,
    is_noop: bool,
    detail: String,
}

fn measure_dir_bytes_live(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.is_file() {
        return Some(meta.len());
    }
    if !meta.is_dir() {
        return None;
    }
    crate::fs::measure_directory(path, meta.dev())
        .ok()
        .map(|s| s.total_bytes)
}

fn finalize_native_cache_prune(
    state_dir: &Path,
    cache_path: &Path,
    before_bytes: u64,
    after_bytes: u64,
    cmd_detail: &str,
    now_unix: i64,
) -> NativePruneOutcome {
    let reclaimed_bytes = before_bytes.saturating_sub(after_bytes);
    let fmt_reclaimed = crate::planner::explain::format_bytes(reclaimed_bytes);
    let fmt_before = crate::planner::explain::format_bytes(before_bytes);
    if reclaimed_bytes < package_caches::NATIVE_PRUNE_NOOP_MIN_BYTES {
        package_caches::record_prune_noop(
            state_dir,
            cache_path,
            now_unix,
            after_bytes,
            reclaimed_bytes,
        );
        NativePruneOutcome {
            reclaimed_bytes,
            is_noop: true,
            detail: format!(
                "{} (reclaimed {} of {}; 24h cooldown armed)",
                cmd_detail, fmt_reclaimed, fmt_before
            ),
        }
    } else {
        package_caches::clear_prune_cooldown(state_dir, cache_path);
        NativePruneOutcome {
            reclaimed_bytes,
            is_noop: false,
            detail: format!(
                "{} (reclaimed {} of {})",
                cmd_detail, fmt_reclaimed, fmt_before
            ),
        }
    }
}

fn resolve_nix_bin(name: &str) -> String {
    for dir in [
        "/run/current-system/sw/bin",
        "/nix/var/nix/profiles/default/bin",
    ] {
        let cand = Path::new(dir).join(name);
        if cand.is_file() {
            return cand.to_string_lossy().into_owned();
        }
    }
    name.to_string()
}

fn remove_user_nix_gcroots_and_gc(symlinks: &[PathBuf]) -> std::result::Result<PruneResult, String> {
    if symlinks.is_empty() {
        return Err("refusing NixRemoveUserGcrootsAndGc with empty symlinks list".into());
    }
    let now = Utc::now();
    // Validate every symlink up front before mutating anything.
    for path in symlinks {
        nix_store::validate_user_nix_gcroot_symlink(path, now)?;
    }
    for path in symlinks {
        std::fs::remove_file(path)
            .map_err(|e| format!("failed to unlink user gcroot {}: {}", path.display(), e))?;
    }
    let nix_store_bin = resolve_nix_bin("nix-store");
    exec_simple(&nix_store_bin, &["--gc"], Duration::from_secs(600))?;
    Ok(PruneResult::Ok(format!(
        "unlinked {} user gcroot symlink(s) + nix-store --gc",
        symlinks.len()
    )))
}

fn run_prune_op(op: &CollectorPruneOp) -> std::result::Result<PruneResult, String> {
    match op {
        CollectorPruneOp::None => Ok(PruneResult::Ok("no-op".into())),
        CollectorPruneOp::NixStoreGc => {
            let nix_store_bin = resolve_nix_bin("nix-store");
            exec_simple(&nix_store_bin, &["--gc"], Duration::from_secs(600))
        }
        CollectorPruneOp::NixDeleteUserGenerations { keep_generations } => {
            if *keep_generations == 0 {
                return Err(
                    "refusing NixDeleteUserGenerations with keep_generations == 0".into(),
                );
            }
            let keep_arg = format!("+{}", keep_generations);
            let nix_env_bin = resolve_nix_bin("nix-env");
            exec_simple(
                &nix_env_bin,
                &["--delete-generations", &keep_arg],
                Duration::from_secs(120),
            )?;
            let nix_store_bin = resolve_nix_bin("nix-store");
            exec_simple(&nix_store_bin, &["--gc"], Duration::from_secs(600))?;
            Ok(PruneResult::Ok(format!(
                "nix-env --delete-generations {} + nix-store --gc",
                keep_arg
            )))
        }
        CollectorPruneOp::NixRemoveUserGcrootsAndGc { symlinks } => {
            remove_user_nix_gcroots_and_gc(symlinks)
        }
        CollectorPruneOp::GitLfsPrune {
            repo_path,
            verify_remote,
        } => git_lfs::execute_git_lfs_prune(repo_path, *verify_remote).map(PruneResult::Ok),
        CollectorPruneOp::PodmanImagePrune { idle_hours } => {
            let filter = format!("until={}h", idle_hours);
            exec_simple(
                "podman",
                &["image", "prune", "-a", "-f", "--filter", &filter],
                Duration::from_secs(180),
            )
        }
        CollectorPruneOp::PodmanContainerPrune { idle_hours } => {
            let filter = format!("until={}h", idle_hours);
            exec_simple(
                "podman",
                &["container", "prune", "-f", "--filter", &filter],
                Duration::from_secs(120),
            )
        }
        CollectorPruneOp::PodmanVolumePrune => {
            exec_simple("podman", &["volume", "prune", "-f"], Duration::from_secs(120))
        }
        CollectorPruneOp::DockerImagePrune { idle_hours } => {
            let filter = format!("until={}h", idle_hours);
            exec_simple(
                "docker",
                &["image", "prune", "-a", "-f", "--filter", &filter],
                Duration::from_secs(180),
            )
        }
        CollectorPruneOp::DockerBuildCachePrune { idle_hours } => {
            let filter = format!("until={}h", idle_hours);
            exec_simple(
                "docker",
                &["builder", "prune", "-f", "--filter", &filter],
                Duration::from_secs(180),
            )
        }
        CollectorPruneOp::DockerContainerPrune { idle_hours } => {
            let filter = format!("until={}h", idle_hours);
            exec_simple(
                "docker",
                &["container", "prune", "-f", "--filter", &filter],
                Duration::from_secs(120),
            )
        }
        CollectorPruneOp::DockerVolumePrune => {
            exec_simple("docker", &["volume", "prune", "-f"], Duration::from_secs(120))
        }
        CollectorPruneOp::SimctlDeleteUnavailable => exec_simple(
            "/usr/bin/xcrun",
            &["simctl", "delete", "unavailable"],
            Duration::from_secs(120),
        ),
        CollectorPruneOp::SimctlDeleteRuntime { identifier } => {
            // Strictly validate identifier looks like a UUID/safe token.
            if !identifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return Err(format!("refusing unsafe runtime identifier '{}'", identifier));
            }
            exec_simple(
                "/usr/bin/xcrun",
                &["simctl", "runtime", "delete", identifier],
                Duration::from_secs(300),
            )
        }
        CollectorPruneOp::SimctlEraseDevice { udid } => {
            if !udid
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return Err(format!("refusing unsafe simulator UDID '{}'", udid));
            }
            exec_simple(
                "/usr/bin/xcrun",
                &["simctl", "erase", udid],
                Duration::from_secs(120),
            )
        }
        CollectorPruneOp::UvCachePrune => {
            exec_simple("uv", &["cache", "prune", "--ci"], Duration::from_secs(180))
        }
        CollectorPruneOp::BrewCleanup { prune_days } => {
            let arg = format!("--prune={}", prune_days);
            exec_simple("brew", &["cleanup", &arg], Duration::from_secs(180))
        }
        CollectorPruneOp::PnpmStorePrune => {
            exec_simple("pnpm", &["store", "prune"], Duration::from_secs(180))
        }
        CollectorPruneOp::GoCleanCache => {
            exec_simple("go", &["clean", "-cache"], Duration::from_secs(120))
        }
        CollectorPruneOp::RemoveDirChecked { path, expected_dev } => {
            remove_dir_race_checked(path, *expected_dev)
        }
        CollectorPruneOp::CowDeduplicate {
            canonical,
            duplicates,
            expected_dev,
        } => dedup::cow_deduplicate_group(canonical, duplicates, *expected_dev)
            .map(PruneResult::Ok),
    }
}

fn exec_simple(
    bin: &str,
    args: &[&str],
    timeout: Duration,
) -> std::result::Result<PruneResult, String> {
    let out = run_cmd_with_timeout(bin, args, timeout)?;
    if out.success {
        Ok(PruneResult::Ok(format!("{} {}", bin, args.join(" "))))
    } else {
        Err(format!(
            "{} {} failed (code {:?}): {}",
            bin,
            args.join(" "),
            out.code,
            out.stderr.trim()
        ))
    }
}

/// Race-checked atomic rename + open-FD recheck + unlink for collector-managed cache/scratch paths.
fn remove_dir_race_checked(
    path: &Path,
    expected_dev: u64,
) -> std::result::Result<PruneResult, String> {
    if is_hard_denied_path(path) {
        return Err(format!("refusing hard-denied path {}", path.display()));
    }
    if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(path) {
        return Err(format!(
            "refusing network/non-local path {}: {}",
            path.display(),
            reason
        ));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink {}", path.display()));
    }
    if meta.dev() != expected_dev {
        return Err(format!(
            "device mismatch on {}: expected {}, got {}",
            path.display(),
            expected_dev,
            meta.dev()
        ));
    }
    match has_open_files_now(path) {
        Ok(true) => return Err("open file detected before removal".into()),
        Err(e) => return Err(format!("open-FD check failed: {}", e)),
        Ok(false) => {}
    }

    let parent = path
        .parent()
        .ok_or_else(|| "cannot remove path without parent".to_string())?;
    let base = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let staging = parent.join(format!(
        ".wsgc-rm-{}-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0),
        base
    ));

    std::fs::rename(path, &staging).map_err(|e| format!("atomic rename failed: {}", e))?;

    match has_open_files_now(&staging) {
        Ok(true) => {
            let _ = std::fs::rename(&staging, path);
            return Ok(PruneResult::RaceRestored(
                "open file detected immediately after rename; restored".into(),
            ));
        }
        Err(e) => {
            let _ = std::fs::rename(&staging, path);
            return Ok(PruneResult::RaceRestored(format!(
                "post-rename open-FD check failed ({}); restored defensively",
                e
            )));
        }
        Ok(false) => {}
    }

    if meta.is_dir() {
        std::fs::remove_dir_all(&staging).map_err(|e| e.to_string())?;
    } else {
        std::fs::remove_file(&staging).map_err(|e| e.to_string())?;
    }

    Ok(PruneResult::Ok(
        "atomic rename + open-fd recheck + unlink".into(),
    ))
}

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Spawn a subprocess with bounded wall-clock timeout and non-blocking stdout/stderr drain.
pub fn run_cmd_with_timeout(
    bin: &str,
    args: &[&str],
    timeout: Duration,
) -> std::result::Result<CmdOutput, String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {} failed: {}", bin, e))?;

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let _out_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_string(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let _err_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_string(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{} timed out after {}s",
                        bin,
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("wait {} failed: {}", bin, e));
            }
        }
    };

    // Bounded pipe drain so leaked grandchild FDs can never hang collectors after child exit.
    let drain_timeout = Duration::from_millis(500);
    let stdout = out_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stderr = err_rx.recv_timeout(drain_timeout).unwrap_or_default();

    Ok(CmdOutput {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
    })
}

pub fn next_collector_id(next_id: &mut usize) -> String {
    let id = format!("col_{:04}", *next_id);
    *next_id += 1;
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn collect_all_with_profile_delta_and_timings_records_per_collector_ms() {
        let tmp = tempfile::TempDir::new().unwrap();
        let scratch = tmp.path().join("scratch");
        let dedup_dir = tmp.path().join("dedup");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&dedup_dir).unwrap();
        std::fs::write(scratch.join("dump.bin"), vec![1u8; 1_200 * 1024]).unwrap();

        let payload: Vec<u8> = (0..(1_100 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(dedup_dir.join("a.bin"), &payload).unwrap();
        std::fs::write(dedup_dir.join("b.bin"), &payload).unwrap();

        let mut policy = Policy::parse_str("version = 1\nmode = \"report\"\n").unwrap();
        // Existing policy.toml files enable ml_models, sqlite_bloat, redundant_archives & git_lfs by default (strictly report-only).
        assert!(policy.collectors.ml_models.enabled);
        assert!(policy.collectors.sqlite_bloat.enabled);
        assert!(policy.collectors.redundant_archives.enabled);
        assert!(policy.collectors.git_lfs.enabled);
        // Point them at hermetic temp dirs so this test validates all 6 collectors deterministically.
        let ml_dir = tmp.path().join("ml_empty");
        let sql_dir = tmp.path().join("sql_empty");
        let arch_dir = tmp.path().join("arch_empty");
        std::fs::create_dir_all(&ml_dir).unwrap();
        std::fs::create_dir_all(&sql_dir).unwrap();
        std::fs::create_dir_all(&arch_dir).unwrap();
        policy.state_dir = state_dir;
        policy.collectors.tmp_scratch.enabled = true;
        policy.collectors.tmp_scratch.dirs = vec![scratch];
        policy.collectors.tmp_scratch.include_user_tmpdir = false;
        policy.collectors.tmp_scratch.idle_hours = 0;
        policy.collectors.tmp_scratch.min_size_mib = 1;
        policy.collectors.dedup.enabled = true;
        policy.collectors.dedup.dirs = vec![dedup_dir];
        policy.collectors.dedup.min_file_mib = 1;
        policy.collectors.ml_models.dirs = vec![ml_dir];
        policy.collectors.sqlite_bloat.dirs = vec![sql_dir];
        policy.collectors.redundant_archives.dirs = vec![arch_dir];

        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let t3 = T3Snapshot::disabled();
        let now = Utc::now();

        let (reports, timings) = collect_all_with_profile_delta_and_timings(
            &policy,
            now,
            &t3,
            &proc_snap,
            ScanProfile::Full,
            None,
            None,
        );
        assert_eq!(reports.len(), 6);
        assert_eq!(reports[0].name, "tmp_scratch");
        assert_eq!(reports[1].name, "dedup");
        assert_eq!(reports[2].name, "ml_models");
        assert_eq!(reports[3].name, "sqlite_bloat");
        assert_eq!(reports[4].name, "redundant_archives");
        assert_eq!(reports[5].name, "git_lfs");
        assert_eq!(timings.len(), 7);
        for key in [
            "tmp_scratch",
            "file_index",
            "dedup",
            "ml_models",
            "sqlite_bloat",
            "redundant_archives",
            "git_lfs",
        ] {
            assert!(
                timings[key] >= 0.0 && timings[key].is_finite(),
                "missing/invalid timing for {}",
                key
            );
        }

        // Fast profile records only fast collectors in timings map (skips file_index, dedup, ml_models, sqlite_bloat, redundant_archives, git_lfs).
        let (fast_reports, fast_timings) = collect_all_with_profile_delta_and_timings(
            &policy,
            now,
            &t3,
            &proc_snap,
            ScanProfile::Fast,
            None,
            None,
        );
        assert_eq!(fast_reports.len(), 1);
        assert_eq!(fast_timings.len(), 1);
        assert!(fast_timings.contains_key("tmp_scratch"));
        assert!(!fast_timings.contains_key("file_index"));
        assert!(!fast_timings.contains_key("dedup"));
        assert!(!fast_timings.contains_key("ml_models"));
        assert!(!fast_timings.contains_key("sqlite_bloat"));
        assert!(!fast_timings.contains_key("redundant_archives"));
        assert!(!fast_timings.contains_key("git_lfs"));
    }

    #[test]
    fn toml_policy_backwards_compat_enables_ml_models_and_sqlite_bloat_by_default() {
        // 1. Minimal legacy TOML without [collectors]
        let p1 = Policy::parse_str("version = 1\nmode = \"report\"\n").unwrap();
        assert!(p1.collectors.ml_models.enabled);
        assert_eq!(p1.collectors.ml_models.action, CollectorAction::Report);
        assert_eq!(p1.collectors.ml_models.min_file_mib, 100);
        assert_eq!(p1.collectors.ml_models.scattered_min_mib, 1024);
        assert_eq!(p1.collectors.ml_models.scattered_idle_days, 30);
        assert_eq!(p1.collectors.ml_models.max_depth, 8);
        assert!(p1.collectors.sqlite_bloat.enabled);
        assert_eq!(p1.collectors.sqlite_bloat.action, CollectorAction::Report);
        assert_eq!(p1.collectors.sqlite_bloat.min_db_mib, 256);
        assert_eq!(p1.collectors.sqlite_bloat.min_reclaim_mib, 64);
        assert_eq!(p1.collectors.sqlite_bloat.max_depth, 4);
        assert!(p1.collectors.redundant_archives.enabled);
        assert_eq!(
            p1.collectors.redundant_archives.action,
            CollectorAction::Report
        );
        assert_eq!(p1.collectors.redundant_archives.min_archive_mib, 256);
        assert_eq!(p1.collectors.redundant_archives.stale_shard_min_mib, 1024);
        assert_eq!(p1.collectors.redundant_archives.stale_shard_idle_days, 30);
        assert!(p1.collectors.git_lfs.enabled);
        assert_eq!(p1.collectors.git_lfs.action, CollectorAction::Report);
        assert_eq!(p1.collectors.git_lfs.min_reclaim_mib, 256);
        assert_eq!(p1.collectors.git_lfs.idle_hours, 48);
        assert!(!p1.collectors.git_lfs.verify_remote);

        // 2. Existing TOML with [collectors.vm_storage] but no ml_models/sqlite_bloat/redundant_archives/git_lfs sections
        let p2 = Policy::parse_str(
            "version = 1\nmode = \"report\"\n\n[collectors.vm_storage]\nenabled = true\n",
        )
        .unwrap();
        assert!(p2.collectors.vm_storage.enabled);
        assert!(p2.collectors.ml_models.enabled);
        assert!(p2.collectors.sqlite_bloat.enabled);
        assert!(p2.collectors.redundant_archives.enabled);
        assert!(p2.collectors.git_lfs.enabled);

        // 3. Explicit opt-out works
        let p3 = Policy::parse_str(
            "version = 1\nmode = \"report\"\n\n[collectors.ml_models]\nenabled = false\n\n[collectors.sqlite_bloat]\nenabled = false\n\n[collectors.redundant_archives]\nenabled = false\n\n[collectors.git_lfs]\nenabled = false\n",
        )
        .unwrap();
        assert!(!p3.collectors.ml_models.enabled);
        assert!(!p3.collectors.sqlite_bloat.enabled);
        assert!(!p3.collectors.redundant_archives.enabled);
        assert!(!p3.collectors.git_lfs.enabled);
    }

    #[test]
    fn prune_op_safety_gates_reject_zero_keep_invalid_gcroots_and_locked_git_lfs() {
        let tmp = tempfile::TempDir::new().unwrap();

        // 1. NixDeleteUserGenerations MUST refuse keep_generations == 0.
        let zero_err = run_prune_op(&CollectorPruneOp::NixDeleteUserGenerations {
            keep_generations: 0,
        })
        .err()
        .expect("keep_generations == 0 must be refused");
        assert!(zero_err.contains("keep_generations == 0"));

        // 2. NixRemoveUserGcrootsAndGc MUST refuse empty list, regular file, and non-store symlink without unlinking!
        assert!(
            run_prune_op(&CollectorPruneOp::NixRemoveUserGcrootsAndGc {
                symlinks: Vec::new(),
            })
            .is_err()
        );
        let regular_file = tmp.path().join("important.txt");
        std::fs::write(&regular_file, b"keep me").unwrap();
        assert!(
            run_prune_op(&CollectorPruneOp::NixRemoveUserGcrootsAndGc {
                symlinks: vec![regular_file.clone()],
            })
            .is_err()
        );
        assert!(regular_file.exists(), "regular file must never be unlinked");

        let bad_link = tmp.path().join("bad-result");
        std::os::unix::fs::symlink("/etc/hosts", &bad_link).unwrap();
        assert!(
            run_prune_op(&CollectorPruneOp::NixRemoveUserGcrootsAndGc {
                symlinks: vec![bad_link.clone()],
            })
            .is_err()
        );
        assert!(
            std::fs::symlink_metadata(&bad_link).is_ok(),
            "non-store symlink must never be unlinked"
        );

        // 3. GitLfsPrune MUST refuse non-git dir and locked git repo.
        let locked_repo = tmp.path().join("locked-repo");
        std::fs::create_dir_all(locked_repo.join(".git")).unwrap();
        std::fs::write(locked_repo.join(".git/index.lock"), b"").unwrap();
        assert!(
            run_prune_op(&CollectorPruneOp::GitLfsPrune {
                repo_path: locked_repo,
                verify_remote: false,
            })
            .is_err()
        );
    }

    #[test]
    fn finalize_native_cache_prune_measures_delta_and_arms_or_clears_cooldown() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let cache_dir = tmp.path().join("brew-cache");
        std::fs::create_dir_all(&cache_dir).unwrap();

        let now_unix = Utc::now().timestamp();
        let before = 460 * 1024 * 1024;

        // 1. No-op prune (0 bytes freed) reports 0 reclaimed, is_noop=true, and arms 24h cooldown.
        let noop = finalize_native_cache_prune(
            &state_dir,
            &cache_dir,
            before,
            before,
            "brew cleanup --prune=7",
            now_unix,
        );
        assert!(noop.is_noop);
        assert_eq!(noop.reclaimed_bytes, 0);
        assert!(noop.detail.contains("24h cooldown armed"));
        let cd = package_caches::load_prune_cooldowns(&state_dir);
        assert!(cd.active_block(&cache_dir, before, now_unix + 60).is_some());

        // 2. Real prune freeing 120 MiB reports exact delta, is_noop=false, and clears cooldown.
        let after = before - 120 * 1024 * 1024;
        let real = finalize_native_cache_prune(
            &state_dir,
            &cache_dir,
            before,
            after,
            "brew cleanup --prune=7",
            now_unix + 120,
        );
        assert!(!real.is_noop);
        assert_eq!(real.reclaimed_bytes, 120 * 1024 * 1024);
        assert!(real.detail.contains("reclaimed 120.0 MiB"));
        let cd_after = package_caches::load_prune_cooldowns(&state_dir);
        assert!(
            cd_after
                .active_block(&cache_dir, after, now_unix + 180)
                .is_none()
        );
    }
}

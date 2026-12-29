pub mod ai_sessions;
pub mod containers;
pub mod dedup;
pub mod fs_health;
pub mod nix_store;
pub mod package_caches;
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
    let run_cold = profile == ScanProfile::Full;
    let active_delta = delta.filter(|d| d.available);
    let clean_fn = |p: &Path| {
        active_delta
            .map(|d| d.is_subtree_clean(p) && !d.requires_meta_check_for(p))
            .unwrap_or(false)
    };
    let clean_opt: Option<&(dyn Fn(&Path) -> bool + Sync)> =
        active_delta.map(|_| &clean_fn as &(dyn Fn(&Path) -> bool + Sync));

    let mut reports: Vec<CollectorReport> = std::thread::scope(|s| {
        let h_nix = policy.collectors.nix_store.enabled.then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                nix_store::collect_with_state_dir(
                    &policy.collectors.nix_store,
                    Some(&policy.state_dir),
                    now,
                    proc_snap,
                    &mut local_id,
                )
            })
        });
        let h_containers = policy.collectors.containers.enabled.then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                containers::collect_with_state_dir(
                    &policy.collectors.containers,
                    Some(&policy.state_dir),
                    proc_snap,
                    dir_cache,
                    now,
                    &mut local_id,
                )
            })
        });
        let h_xcode = (run_cold && policy.collectors.xcode_simulators.enabled).then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                xcode::collect_with_delta(
                    &policy.collectors.xcode_simulators,
                    Some(&policy.state_dir),
                    now,
                    proc_snap,
                    dir_cache,
                    active_delta,
                    &mut local_id,
                )
            })
        });
        let h_pkg = policy.collectors.package_caches.enabled.then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                let fallback_cache = if dir_cache.is_none() {
                    crate::fs::DirSizeCache::open_optional(&policy.state_dir)
                } else {
                    None
                };
                package_caches::collect_with_delta(
                    &policy.collectors.package_caches,
                    now,
                    proc_snap,
                    dir_cache.or(fallback_cache.as_ref()),
                    active_delta,
                    &mut local_id,
                )
            })
        });
        let h_tmp = policy.collectors.tmp_scratch.enabled.then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                tmp_scratch::collect_with_fs_delta(
                    &policy.collectors.tmp_scratch,
                    Some(&policy.state_dir),
                    now,
                    t3_snap,
                    proc_snap,
                    active_delta,
                    &mut local_id,
                )
            })
        });
        let h_vm = (run_cold && policy.collectors.vm_storage.enabled).then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                vm_storage::collect_with_delta(
                    &policy.collectors.vm_storage,
                    now,
                    proc_snap,
                    dir_cache,
                    active_delta,
                    &mut local_id,
                )
            })
        });
        let h_dedup = (run_cold && policy.collectors.dedup.enabled).then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                dedup::collect_with_delta(
                    &policy.collectors.dedup,
                    &policy.state_dir,
                    proc_snap,
                    &[],
                    clean_opt,
                    &mut local_id,
                )
            })
        });
        let h_junk = (run_cold && policy.collectors.system_junk.enabled).then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                system_junk::collect_with_delta(
                    &policy.collectors.system_junk,
                    Some(&policy.state_dir),
                    now,
                    dir_cache,
                    active_delta,
                    &mut local_id,
                )
            })
        });
        let h_fs_health = policy.collectors.fs_health.enabled.then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                fs_health::collect_with_state_dir(
                    &policy.collectors.fs_health,
                    Some(&policy.state_dir),
                    now,
                    proc_snap,
                    &mut local_id,
                )
            })
        });
        let h_ai = (run_cold && policy.collectors.ai_sessions.enabled).then(|| {
            s.spawn(|| {
                let mut local_id = 1usize;
                ai_sessions::collect_with_delta(
                    &policy.collectors.ai_sessions,
                    now,
                    proc_snap,
                    dir_cache,
                    active_delta,
                    &mut local_id,
                )
            })
        });

        let mut out = Vec::with_capacity(10);
        let handles: [(&str, Option<std::thread::ScopedJoinHandle<'_, CollectorReport>>); 10] = [
            ("nix_store", h_nix),
            ("containers", h_containers),
            ("xcode_simulators", h_xcode),
            ("package_caches", h_pkg),
            ("tmp_scratch", h_tmp),
            ("vm_storage", h_vm),
            ("dedup", h_dedup),
            ("system_junk", h_junk),
            ("fs_health", h_fs_health),
            ("ai_sessions", h_ai),
        ];

        for (name, handle) in handles {
            if let Some(h) = handle {
                match h.join() {
                    Ok(rep) => out.push(rep),
                    Err(_) => out.push(CollectorReport {
                        name: name.into(),
                        enabled: true,
                        ok: false,
                        detail: "collector thread panicked".into(),
                        total_bytes: 0,
                        reclaimable_bytes: 0,
                        items: Vec::new(),
                    }),
                }
            }
        }
        out
    });

    // Deterministically renumber item IDs across all joined collector reports.
    let mut next_id = 1usize;
    for report in &mut reports {
        for item in &mut report.items {
            item.id = next_collector_id(&mut next_id);
        }
    }

    reports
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
            if bytes_this_run.saturating_add(item.reclaimable_bytes)
                > policy.quarantine.max_bytes_per_run
            {
                skipped += 1;
                continue;
            }

            let path_for_journal = item
                .path
                .clone()
                .unwrap_or_else(|| PathBuf::from(format!("collector://{}/{}", item.collector, item.kind)));

            match run_prune_op(&item.prune_op) {
                Ok(PruneResult::Ok(detail)) => {
                    applied += 1;
                    deleted_bytes = deleted_bytes.saturating_add(item.reclaimable_bytes);
                    bytes_this_run = bytes_this_run.saturating_add(item.reclaimable_bytes);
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

fn run_prune_op(op: &CollectorPruneOp) -> std::result::Result<PruneResult, String> {
    match op {
        CollectorPruneOp::None => Ok(PruneResult::Ok("no-op".into())),
        CollectorPruneOp::NixStoreGc => {
            exec_simple("nix-store", &["--gc"], Duration::from_secs(600))
        }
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

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_string(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_string(&mut buf);
        }
        buf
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

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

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

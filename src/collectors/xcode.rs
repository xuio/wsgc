use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::XcodeSimulatorsCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    CACHE_DIR_STABLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS,
    RADAR_DIR_CACHE_TTL_SECS, measure_directory_cached_with_delta,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ACTIVE_XCODE_PROCS: &[&str] = &[
    "Xcode",
    "xcodebuild",
    "Simulator",
    "simctl",
    "swift-frontend",
    "com.apple.CoreSimulator.CoreSimulatorService",
];

const XCODE_CACHE_BYPASS_PROCS: &[&str] = &[
    "Xcode",
    "xcodebuild",
    "Simulator",
    "simctl",
    "CoreSimulatorService",
    "com.apple.CoreSimulator.CoreSimulatorService",
];

/// Cache TTL (30 minutes) for parsed `xcrun simctl` runtime & device JSON output.
const XCODE_SIMCTL_CACHE_TTL_SECS: i64 = 30 * 60;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct XcodeCacheMtimes {
    devices_mtime: Option<i64>,
    volumes_mtime: Option<i64>,
    images_mtime: Option<i64>,
    #[serde(default)]
    xcode_app_mtime: Option<i64>,
    #[serde(default)]
    xcode_select_mtime: Option<i64>,
    #[serde(default)]
    dev_dir_mtime: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct XcodeSimctlCache {
    cached_at: i64,
    mtimes: XcodeCacheMtimes,
    #[serde(default = "default_true")]
    simctl_available: bool,
    #[serde(default)]
    unavailable_reason: Option<String>,
    #[serde(default)]
    runtimes: Vec<SimRuntimeEntry>,
    #[serde(default)]
    devices: SimDevicesResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimRuntimeEntry {
    pub identifier: String,
    #[serde(default)]
    pub platform_identifier: String,
    #[serde(default)]
    pub runtime_identifier: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub build: String,
    #[serde(default)]
    pub deletable: bool,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub state: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SimDevicesResponse {
    #[serde(default)]
    devices: BTreeMap<String, Vec<SimDeviceEntry>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimDeviceEntry {
    udid: String,
    name: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    is_available: bool,
    #[serde(default)]
    data_path: Option<PathBuf>,
    #[serde(default)]
    data_path_size: u64,
    #[serde(default)]
    last_used_at: Option<String>,
}

fn path_mtime(path: &Path) -> Option<i64> {
    std::fs::symlink_metadata(path).ok().map(|m| m.mtime())
}

fn capture_xcode_cache_mtimes() -> XcodeCacheMtimes {
    XcodeCacheMtimes {
        devices_mtime: path_mtime(&crate::config::expand_tilde(&PathBuf::from(
            "~/Library/Developer/CoreSimulator/Devices",
        ))),
        volumes_mtime: path_mtime(Path::new("/Library/Developer/CoreSimulator/Volumes")),
        images_mtime: path_mtime(Path::new("/Library/Developer/CoreSimulator/Images")),
        xcode_app_mtime: path_mtime(Path::new("/Applications/Xcode.app")),
        xcode_select_mtime: path_mtime(Path::new("/var/db/xcode_select_link")),
        dev_dir_mtime: path_mtime(Path::new("/Library/Developer")),
    }
}

fn load_valid_simctl_cache(
    state_dir: &Path,
    expected_mtimes: &XcodeCacheMtimes,
    now_ts: i64,
    bypass_active: bool,
) -> Option<XcodeSimctlCache> {
    if bypass_active {
        return None;
    }
    let cache_path = state_dir.join("xcode_simctl_cache.json");
    let raw = std::fs::read_to_string(cache_path).ok()?;
    let parsed: XcodeSimctlCache = serde_json::from_str(&raw).ok()?;
    if parsed.mtimes != *expected_mtimes {
        return None;
    }
    let cache_age = now_ts.checked_sub(parsed.cached_at)?;
    if !(0..=XCODE_SIMCTL_CACHE_TTL_SECS).contains(&cache_age) {
        return None;
    }
    Some(parsed)
}

fn write_simctl_cache(state_dir: &Path, payload: &XcodeSimctlCache) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let Ok(json) = serde_json::to_string(payload) else {
        return;
    };
    let target = state_dir.join("xcode_simctl_cache.json");
    let tmp = state_dir.join(format!(
        ".xcode_simctl_cache.json.tmp.{}",
        std::process::id()
    ));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn save_simctl_cache(
    state_dir: &Path,
    mtimes: &XcodeCacheMtimes,
    now_ts: i64,
    runtimes: &[SimRuntimeEntry],
    devices: &SimDevicesResponse,
) {
    write_simctl_cache(
        state_dir,
        &XcodeSimctlCache {
            cached_at: now_ts,
            mtimes: mtimes.clone(),
            simctl_available: true,
            unavailable_reason: None,
            runtimes: runtimes.to_vec(),
            devices: devices.clone(),
        },
    );
}

fn save_simctl_unavailable_cache(
    state_dir: &Path,
    mtimes: &XcodeCacheMtimes,
    now_ts: i64,
    reason: &str,
) {
    write_simctl_cache(
        state_dir,
        &XcodeSimctlCache {
            cached_at: now_ts,
            mtimes: mtimes.clone(),
            simctl_available: false,
            unavailable_reason: Some(reason.to_string()),
            runtimes: Vec::new(),
            devices: SimDevicesResponse::default(),
        },
    );
}

fn is_simctl_missing_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unable to find utility")
        || lower.contains("not a developer tool")
        || lower.contains("invalid active developer path")
        || lower.contains("requires xcode")
        || lower.contains("no developer tools")
}

pub fn collect(
    cfg: &XcodeSimulatorsCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_state_dir(cfg, None, now, proc_snap, next_id)
}

/// Same as `collect`, with optional `state_dir` caching of parsed `xcrun simctl` runtime
/// and device JSON (`<state_dir>/xcode_simctl_cache.json`, 30m TTL, mtime-invalidated,
/// bypassed whenever Xcode/simctl/CoreSimulatorService is running).
pub fn collect_with_state_dir(
    cfg: &XcodeSimulatorsCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, state_dir, now, proc_snap, None, None, next_id)
}

/// Same as `collect_with_state_dir`, sharing an existing `DirSizeCache` and optional
/// kernel `FsChangeDelta` for O(1) measurement of untouched DerivedData/CoreSimulator dirs.
pub fn collect_with_delta(
    cfg: &XcodeSimulatorsCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    shared_dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    if !cfg!(target_os = "macos") {
        return CollectorReport {
            name: "xcode_simulators".into(),
            enabled: true,
            ok: true,
            detail: "macOS-only collector skipped on non-macOS host".into(),
            total_bytes: 0,
            reclaimable_bytes: 0,
            items: Vec::new(),
        };
    }

    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut ok = true;
    let now_ts = now.timestamp();

    let xcode_busy = proc_snap.any_process_named(&ACTIVE_XCODE_PROCS[..5]);
    let cache_bypass_active = proc_snap.any_process_named(XCODE_CACHE_BYPASS_PROCS);

    // 1 & 2. Outdated/unused Simulator runtimes + Simulator devices (cached in `<state_dir>/xcode_simctl_cache.json`).
    let mut superseded_runtime_ids: HashSet<String> = HashSet::new();
    if Path::new("/usr/bin/xcrun").is_file() {
        let current_mtimes = state_dir.map(|_| capture_xcode_cache_mtimes());
        let cached = state_dir.and_then(|sd| {
            let mtimes = current_mtimes.as_ref()?;
            load_valid_simctl_cache(sd, mtimes, now_ts, cache_bypass_active)
        });

        let (runtimes_opt, devices_opt) = if let Some(hit) = cached {
            details.push("simctl_cache=hit".into());
            if hit.simctl_available {
                (Some(hit.runtimes), Some(hit.devices))
            } else {
                let reason = hit
                    .unavailable_reason
                    .as_deref()
                    .unwrap_or("not installed");
                details.push(format!("simctl runtimes unavailable ({})", reason));
                (None, None)
            }
        } else {
            let mut simctl_missing_reason: Option<String> = None;
            let mut runtime_exit_err_reason: Option<String> = None;

            let rts = match run_cmd_with_timeout(
                "/usr/bin/xcrun",
                &["simctl", "runtime", "list", "-j"],
                Duration::from_secs(20),
            ) {
                Ok(out) if out.success => match parse_sim_runtimes_json(&out.stdout) {
                    Ok(runtimes) => Some(runtimes),
                    Err(e) => {
                        ok = false;
                        details.push(format!("runtime_parse_err={}", e));
                        None
                    }
                },
                Ok(out) => {
                    // On hosts without Xcode / CoreSimulator installed, xcrun exits non-zero cleanly.
                    let reason = out
                        .stderr
                        .lines()
                        .next()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("not installed")
                        .to_string();
                    details.push(format!("simctl runtimes unavailable ({})", reason));
                    if is_simctl_missing_stderr(&out.stderr) {
                        simctl_missing_reason = Some(reason);
                    } else {
                        runtime_exit_err_reason = Some(reason);
                    }
                    None
                }
                Err(e) => {
                    details.push(format!("simctl skipped ({})", e));
                    None
                }
            };

            let (devs, devices_exited_nonzero) = if simctl_missing_reason.is_some() {
                (None, true)
            } else {
                match run_cmd_with_timeout(
                    "/usr/bin/xcrun",
                    &["simctl", "list", "devices", "-j"],
                    Duration::from_secs(20),
                ) {
                    Ok(out) if out.success => (
                        serde_json::from_str::<SimDevicesResponse>(&out.stdout).ok(),
                        false,
                    ),
                    Ok(_) => (None, true),
                    Err(_) => (None, false),
                }
            };

            if let (Some(sd), Some(mtimes)) = (state_dir, current_mtimes.as_ref()) {
                if let (Some(r), Some(d)) = (rts.as_ref(), devs.as_ref()) {
                    save_simctl_cache(sd, mtimes, now_ts, r, d);
                } else if let Some(reason) = simctl_missing_reason.as_deref() {
                    save_simctl_unavailable_cache(sd, mtimes, now_ts, reason);
                } else if devices_exited_nonzero
                    && let Some(reason) = runtime_exit_err_reason.as_deref()
                {
                    save_simctl_unavailable_cache(sd, mtimes, now_ts, reason);
                }
            }

            (rts, devs)
        };

        if let Some(runtimes) = runtimes_opt {
            details.push(format!("runtimes={}", runtimes.len()));
            let decisions = evaluate_runtimes(
                &runtimes,
                now,
                cfg.keep_latest_runtimes,
                cfg.runtime_idle_days,
            );
            for eval in decisions {
                let rt = eval.runtime;
                let outdated = eval.outdated;
                let idle_hours = eval.idle_hours;
                let eligible = eval.eligible;
                let mut blocks = eval.block_reasons;
                if outdated && !rt.runtime_identifier.is_empty() {
                    superseded_runtime_ids.insert(rt.runtime_identifier.clone());
                }
                if xcode_busy {
                    blocks.push("Xcode/Simulator process active".into());
                }
                let final_eligible = eligible && blocks.is_empty();
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "xcode_simulators".into(),
                    kind: if outdated {
                        "simulator_runtime_outdated".into()
                    } else {
                        "simulator_runtime".into()
                    },
                    label: format!(
                        "Simulator runtime {} ({}, {})",
                        rt.version,
                        short_platform(&rt.platform_identifier),
                        rt.build
                    ),
                    path: None,
                    size_bytes: rt.size_bytes,
                    reclaimable_bytes: if final_eligible || outdated {
                        rt.size_bytes
                    } else {
                        0
                    },
                    idle_hours,
                    eligible: final_eligible,
                    action: cfg.action,
                    prune_op: CollectorPruneOp::SimctlDeleteRuntime {
                        identifier: rt.identifier,
                    },
                    block_reasons: blocks,
                });
            }
        }

        if let Some(parsed) = devices_opt {
            let mut unavail_count = 0usize;
            let mut unavail_bytes = 0u64;
            let mut total_dev_count = 0usize;

            for (rt_id, devs) in parsed.devices {
                let on_outdated_rt = superseded_runtime_ids.contains(&rt_id);
                for dev in devs {
                    total_dev_count += 1;
                    if !dev.is_available {
                        unavail_count += 1;
                        unavail_bytes = unavail_bytes.saturating_add(dev.data_path_size);
                        continue;
                    }
                    // Track large (>256 MiB) Shutdown simulator devices so bloated devices show up clearly.
                    if dev.data_path_size >= 256 * 1024 * 1024 {
                        let idle_hours = dev
                            .last_used_at
                            .as_deref()
                            .and_then(parse_iso_ts)
                            .map(|ts| ((now.timestamp() - ts.timestamp()).max(0) as f64) / 3600.0);
                        let req_hours = (cfg.device_idle_days * 24) as f64;
                        let mut blocks = Vec::new();
                        if !cfg.erase_stale_devices {
                            blocks.push("erase_stale_devices disabled (report-only)".into());
                        }
                        if dev.state != "Shutdown" {
                            blocks.push(format!("device state is '{}'", dev.state));
                        }
                        if xcode_busy {
                            blocks.push("Xcode/Simulator process active".into());
                        }
                        if !on_outdated_rt {
                            match idle_hours {
                                Some(h) if h < req_hours => blocks.push(format!(
                                    "last used {:.1}h ago (< {}d)",
                                    h, cfg.device_idle_days
                                )),
                                _ => {}
                            }
                        }
                        let eligible = blocks.is_empty();
                        items.push(CollectorItem {
                            id: next_collector_id(next_id),
                            collector: "xcode_simulators".into(),
                            kind: "simulator_device_data".into(),
                            label: format!(
                                "Simulator '{}' ({}{})",
                                dev.name,
                                dev.state,
                                if on_outdated_rt { ", outdated runtime" } else { "" }
                            ),
                            path: dev.data_path,
                            size_bytes: dev.data_path_size,
                            reclaimable_bytes: dev.data_path_size,
                            idle_hours,
                            eligible,
                            action: cfg.action,
                            prune_op: CollectorPruneOp::SimctlEraseDevice { udid: dev.udid },
                            block_reasons: blocks,
                        });
                    }
                }
            }

            details.push(format!(
                "devices={} (unavailable={})",
                total_dev_count, unavail_count
            ));

            if unavail_count > 0 {
                let mut blocks = Vec::new();
                if !cfg.prune_unavailable_devices {
                    blocks.push("prune_unavailable_devices disabled".into());
                }
                if xcode_busy {
                    blocks.push("Xcode/Simulator process active".into());
                }
                let eligible = blocks.is_empty();
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "xcode_simulators".into(),
                    kind: "simulator_devices_unavailable".into(),
                    label: format!("Unavailable simulator devices ({})", unavail_count),
                    path: Some(crate::config::expand_tilde(&PathBuf::from(
                        "~/Library/Developer/CoreSimulator/Devices",
                    ))),
                    size_bytes: unavail_bytes,
                    reclaimable_bytes: unavail_bytes,
                    idle_hours: None,
                    eligible,
                    action: cfg.action,
                    prune_op: CollectorPruneOp::SimctlDeleteUnavailable,
                    block_reasons: blocks,
                });
            }
        }
    }

    let mut lazy_dir_cache: Option<Option<DirSizeCache>> = None;

    // 3. ~/Library/Developer/CoreSimulator/Caches (dyld shared caches for simulators — 100% regenerable).
    collect_xcode_dir_entries(
        &crate::config::expand_tilde(&PathBuf::from("~/Library/Developer/CoreSimulator/Caches")),
        "simulator_caches",
        "CoreSimulator cache",
        cfg.derived_data_idle_hours,
        xcode_busy,
        cfg.action,
        now,
        proc_snap,
        state_dir,
        shared_dir_cache,
        delta,
        &mut lazy_dir_cache,
        next_id,
        &mut items,
    );

    // 4. ~/Library/Developer/Xcode/DerivedData/*
    collect_xcode_dir_entries(
        &crate::config::expand_tilde(&PathBuf::from("~/Library/Developer/Xcode/DerivedData")),
        "xcode_derived_data",
        "Xcode DerivedData",
        cfg.derived_data_idle_hours,
        xcode_busy,
        cfg.action,
        now,
        proc_snap,
        state_dir,
        shared_dir_cache,
        delta,
        &mut lazy_dir_cache,
        next_id,
        &mut items,
    );

    // 5. ~/Library/Developer/Xcode/iOS DeviceSupport/* (debug symbols for physical iPhones — regenerable).
    collect_xcode_dir_entries(
        &crate::config::expand_tilde(&PathBuf::from(
            "~/Library/Developer/Xcode/iOS DeviceSupport",
        )),
        "xcode_device_support",
        "Xcode iOS DeviceSupport",
        cfg.device_support_idle_days * 24,
        xcode_busy,
        cfg.action,
        now,
        proc_snap,
        state_dir,
        shared_dir_cache,
        delta,
        &mut lazy_dir_cache,
        next_id,
        &mut items,
    );

    // 6. ~/Library/Developer/Xcode/Archives (signed app archives & dSYMs — strictly report-only).
    collect_xcode_report_only_dir(
        &crate::config::expand_tilde(&PathBuf::from("~/Library/Developer/Xcode/Archives")),
        "xcode_archives",
        "Xcode Archives (report-only)",
        "report-only: signed app archives & dSYMs; review and delete via Xcode Organizer",
        64 * 1024 * 1024,
        now,
        state_dir,
        shared_dir_cache,
        delta,
        &mut lazy_dir_cache,
        next_id,
        &mut items,
    );

    // 7. ~/Library/Developer/Xcode/UserData/Previews (SwiftUI Previews simulators — strictly report-only).
    collect_xcode_report_only_dir(
        &crate::config::expand_tilde(&PathBuf::from(
            "~/Library/Developer/Xcode/UserData/Previews",
        )),
        "xcode_previews",
        "Xcode SwiftUI Previews cache (report-only)",
        "report-only: Xcode SwiftUI Previews simulator data; clean via `xcrun simctl --set previews delete all`",
        64 * 1024 * 1024,
        now,
        state_dir,
        shared_dir_cache,
        delta,
        &mut lazy_dir_cache,
        next_id,
        &mut items,
    );

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    CollectorReport {
        name: "xcode_simulators".into(),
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

#[allow(clippy::too_many_arguments)]
fn collect_xcode_report_only_dir(
    dir: &Path,
    kind: &str,
    label: &str,
    block_reason: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    state_dir: Option<&Path>,
    shared_dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    lazy_dir_cache: &mut Option<Option<DirSizeCache>>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return;
    }
    let dir_cache = shared_dir_cache.or_else(|| {
        lazy_dir_cache
            .get_or_insert_with(|| state_dir.and_then(DirSizeCache::open_optional))
            .as_ref()
    });
    let Ok(stats) = measure_directory_cached_with_delta(
        dir_cache,
        dir,
        meta.dev(),
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    ) else {
        return;
    };
    if stats.total_bytes < min_bytes {
        return;
    }
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    out.push(CollectorItem {
        id: next_collector_id(next_id),
        collector: "xcode_simulators".into(),
        kind: kind.into(),
        label: label.into(),
        path: Some(dir.to_path_buf()),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![block_reason.into()],
    });
}

#[allow(clippy::too_many_arguments)]
fn collect_xcode_dir_entries(
    base_dir: &Path,
    kind: &str,
    label_prefix: &str,
    required_idle_hours: u64,
    xcode_busy: bool,
    action: crate::config::CollectorAction,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    state_dir: Option<&Path>,
    shared_dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    lazy_dir_cache: &mut Option<Option<DirSizeCache>>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) {
    let Ok(base_meta) = std::fs::symlink_metadata(base_dir) else {
        return;
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return;
    }
    let expected_dev = base_meta.dev();
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
            continue;
        }
        let dir_cache = shared_dir_cache.or_else(|| {
            lazy_dir_cache
                .get_or_insert_with(|| state_dir.and_then(DirSizeCache::open_optional))
                .as_ref()
        });
        let Ok(stats) = measure_directory_cached_with_delta(
            dir_cache,
            &p,
            expected_dev,
            now.timestamp(),
            CACHE_DIR_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            delta,
        ) else {
            continue;
        };
        if stats.total_bytes < 64 * 1024 * 1024 {
            continue;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        let mut blocks = Vec::new();
        if xcode_busy {
            blocks.push("Xcode/Simulator process active".into());
        }
        if idle_hours < required_idle_hours as f64 {
            blocks.push(format!(
                "idle {:.1}h < required {}h",
                idle_hours, required_idle_hours
            ));
        }
        let pv = proc_snap.check_path(&p);
        if pv.state != crate::detectors::ActivityState::Idle {
            blocks.push(format!("os_process: {}", pv.reason));
        }
        let eligible = blocks.is_empty();
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "xcode_simulators".into(),
            kind: kind.into(),
            label: format!("{}: {}", label_prefix, name),
            path: Some(p.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: stats.total_bytes,
            idle_hours: Some(idle_hours),
            eligible,
            action,
            prune_op: CollectorPruneOp::RemoveDirChecked {
                path: p,
                expected_dev,
            },
            block_reasons: blocks,
        });
    }
}

pub fn parse_sim_runtimes_json(raw: &str) -> std::result::Result<Vec<SimRuntimeEntry>, String> {
    let map: BTreeMap<String, SimRuntimeEntry> =
        serde_json::from_str(raw.trim()).map_err(|e| format!("simctl runtime json error: {}", e))?;
    Ok(map.into_values().collect())
}

#[derive(Debug, Clone)]
pub struct RuntimeEval {
    pub runtime: SimRuntimeEntry,
    pub outdated: bool,
    pub idle_hours: Option<f64>,
    pub eligible: bool,
    pub block_reasons: Vec<String>,
}

/// Classify each simulator runtime as outdated (superseded beyond `keep_latest_runtimes`
/// for its platform) or stale (`lastUsedAt` older than `runtime_idle_days`).
pub fn evaluate_runtimes(
    runtimes: &[SimRuntimeEntry],
    now: DateTime<Utc>,
    keep_latest_runtimes: usize,
    runtime_idle_days: u64,
) -> Vec<RuntimeEval> {
    let mut by_platform: BTreeMap<String, Vec<SimRuntimeEntry>> = BTreeMap::new();
    for rt in runtimes {
        by_platform
            .entry(rt.platform_identifier.clone())
            .or_default()
            .push(rt.clone());
    }

    let mut results = Vec::new();
    for (_plat, mut list) in by_platform {
        // Sort newest semantic version first.
        list.sort_by(|a, b| {
            parse_semver_tuple(&b.version)
                .cmp(&parse_semver_tuple(&a.version))
                .then_with(|| b.build.cmp(&a.build))
        });

        for (idx, rt) in list.into_iter().enumerate() {
            let outdated = idx >= keep_latest_runtimes;
            let idle_hours = rt
                .last_used_at
                .as_deref()
                .and_then(parse_iso_ts)
                .map(|ts| ((now.timestamp() - ts.timestamp()).max(0) as f64) / 3600.0);
            let req_hours = (runtime_idle_days * 24) as f64;

            let mut blocks = Vec::new();
            if !rt.deletable {
                blocks.push("marked non-deletable by CoreSimulator".into());
            }
            if !outdated {
                // Keep newest `keep_latest_runtimes` unless unused past runtime_idle_days.
                match idle_hours {
                    Some(h) if h < req_hours => blocks.push(format!(
                        "latest runtime (last used {:.1}h ago < {}d)",
                        h, runtime_idle_days
                    )),
                    None => blocks.push(format!(
                        "latest runtime kept (keep_latest_runtimes={})",
                        keep_latest_runtimes
                    )),
                    Some(_) => {}
                }
            } else if let Some(h) = idle_hours
                && h < 48.0
            {
                blocks.push(format!(
                    "outdated runtime was used recently ({:.1}h ago < 48h)",
                    h
                ));
            }

            let eligible = blocks.is_empty();
            results.push(RuntimeEval {
                runtime: rt,
                outdated,
                idle_hours,
                eligible,
                block_reasons: blocks,
            });
        }
    }

    results
}

fn parse_semver_tuple(v: &str) -> Vec<u32> {
    v.split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0))
        .collect()
}

fn parse_iso_ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn short_platform(p: &str) -> &str {
    p.rsplit('.').next().unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_outdated_ios_runtimes_preserving_latest() {
        let raw = r#"{
          "AAA": {"identifier":"AAA","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"iOS-26-5","version":"26.5","build":"23F77","deletable":true,"sizeBytes":7900000000,"lastUsedAt":"2026-12-24T01:46:29Z","state":"Ready"},
          "BBB": {"identifier":"BBB","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"iOS-27-0","version":"27.0","build":"24A434","deletable":true,"sizeBytes":8067000161,"lastUsedAt":"2026-12-17T20:11:54Z","state":"Ready"},
          "CCC": {"identifier":"CCC","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"iOS-27-1","version":"27.1","build":"24A94425","deletable":true,"sizeBytes":7874743137,"state":"Ready"}
        }"#;
        let rts = parse_sim_runtimes_json(raw).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-29T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let eval = evaluate_runtimes(&rts, now, 1, 30);
        // 27.1 is latest (kept), 27.0 and 26.5 are outdated & >48h idle -> eligible!
        let by_ver: BTreeMap<String, (bool, bool)> = eval
            .into_iter()
            .map(|e| (e.runtime.version, (e.outdated, e.eligible)))
            .collect();
        assert_eq!(by_ver["27.1"], (false, false));
        assert_eq!(by_ver["27.0"], (true, true));
        assert_eq!(by_ver["26.5"], (true, true));
    }

    #[test]
    fn simctl_cache_honors_mtimes_ttl_and_active_process_bypass() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let mtimes = XcodeCacheMtimes {
            devices_mtime: Some(1_000),
            volumes_mtime: Some(2_000),
            images_mtime: None,
            xcode_app_mtime: Some(3_000),
            xcode_select_mtime: Some(3_100),
            dev_dir_mtime: Some(3_200),
        };
        let runtimes = vec![SimRuntimeEntry {
            identifier: "RT-1".into(),
            platform_identifier: "com.apple.platform.iphonesimulator".into(),
            runtime_identifier: "iOS-27-0".into(),
            version: "27.0".into(),
            build: "24A1".into(),
            deletable: true,
            size_bytes: 1_000_000_000,
            last_used_at: None,
            state: "Ready".into(),
        }];
        let devices = SimDevicesResponse {
            devices: BTreeMap::new(),
        };

        let now_ts = 1_700_000_000;
        save_simctl_cache(&state_dir, &mtimes, now_ts, &runtimes, &devices);

        // Fresh + matching mtimes + idle -> HIT! (DerivedData is NOT in XcodeCacheMtimes,
        // so DerivedData mutations never bust simctl cache!)
        let hit = load_valid_simctl_cache(&state_dir, &mtimes, now_ts + 600, false)
            .expect("expected simctl cache hit");
        assert!(hit.simctl_available);
        assert!(hit.unavailable_reason.is_none());
        assert_eq!(hit.runtimes.len(), 1);
        assert_eq!(hit.runtimes[0].identifier, "RT-1");
        let raw_json = std::fs::read_to_string(state_dir.join("xcode_simctl_cache.json")).unwrap();
        assert!(!raw_json.contains("derived_data_mtime"));

        // Active Xcode / simctl / CoreSimulatorService process -> BYPASS (miss)!
        assert!(load_valid_simctl_cache(&state_dir, &mtimes, now_ts + 600, true).is_none());

        // Any tracked mtime change -> INVALIDATE (miss)!
        let mut changed = mtimes.clone();
        changed.devices_mtime = Some(1_001);
        assert!(load_valid_simctl_cache(&state_dir, &changed, now_ts + 600, false).is_none());

        let mut images_created = mtimes.clone();
        images_created.images_mtime = Some(4_000);
        assert!(
            load_valid_simctl_cache(&state_dir, &images_created, now_ts + 600, false).is_none()
        );

        let mut xcode_updated = mtimes.clone();
        xcode_updated.xcode_app_mtime = Some(5_000);
        assert!(
            load_valid_simctl_cache(&state_dir, &xcode_updated, now_ts + 600, false).is_none()
        );

        let mut select_changed = mtimes.clone();
        select_changed.xcode_select_mtime = Some(5_100);
        assert!(
            load_valid_simctl_cache(&state_dir, &select_changed, now_ts + 600, false).is_none()
        );

        let mut dev_dir_changed = mtimes.clone();
        dev_dir_changed.dev_dir_mtime = Some(5_200);
        assert!(
            load_valid_simctl_cache(&state_dir, &dev_dir_changed, now_ts + 600, false).is_none()
        );

        // Expired TTL (>30 min) -> MISS!
        assert!(
            load_valid_simctl_cache(
                &state_dir,
                &mtimes,
                now_ts + XCODE_SIMCTL_CACHE_TTL_SECS + 1,
                false
            )
            .is_none()
        );

        // Backward-compat: legacy JSON lacking `simctl_available` defaults to `true`.
        let legacy_json = r#"{"cached_at":1700000000,"mtimes":{"devices_mtime":1000,"volumes_mtime":2000,"images_mtime":null,"derived_data_mtime":9999},"runtimes":[],"devices":{"devices":{}}}"#;
        let parsed_legacy: XcodeSimctlCache = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed_legacy.simctl_available);
        assert!(parsed_legacy.unavailable_reason.is_none());
    }

    #[test]
    fn simctl_cache_persists_negative_availability_and_invalidates_on_xcode_install() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let mtimes_no_xcode = XcodeCacheMtimes {
            devices_mtime: None,
            volumes_mtime: None,
            images_mtime: None,
            xcode_app_mtime: None,
            xcode_select_mtime: None,
            dev_dir_mtime: Some(1_500),
        };
        let now_ts = 1_700_000_000;
        let reason = "xcrun: error: unable to find utility \"simctl\", not a developer tool or in PATH";

        save_simctl_unavailable_cache(&state_dir, &mtimes_no_xcode, now_ts, reason);

        // Negative cache hit within 30m TTL!
        let hit = load_valid_simctl_cache(&state_dir, &mtimes_no_xcode, now_ts + 900, false)
            .expect("expected negative simctl cache hit");
        assert!(!hit.simctl_available);
        assert_eq!(hit.unavailable_reason.as_deref(), Some(reason));
        assert!(hit.runtimes.is_empty());
        assert!(hit.devices.devices.is_empty());

        // Immediately invalidated if Xcode.app is installed!
        let mut installed_xcode = mtimes_no_xcode.clone();
        installed_xcode.xcode_app_mtime = Some(now_ts + 100);
        assert!(
            load_valid_simctl_cache(&state_dir, &installed_xcode, now_ts + 900, false).is_none()
        );

        // Immediately invalidated if `xcode-select` switches!
        let mut switched_select = mtimes_no_xcode.clone();
        switched_select.xcode_select_mtime = Some(now_ts + 200);
        assert!(
            load_valid_simctl_cache(&state_dir, &switched_select, now_ts + 900, false).is_none()
        );

        // Immediately invalidated if `/Library/Developer` changes!
        let mut changed_dev = mtimes_no_xcode.clone();
        changed_dev.dev_dir_mtime = Some(now_ts + 300);
        assert!(load_valid_simctl_cache(&state_dir, &changed_dev, now_ts + 900, false).is_none());

        // Expired after 30m TTL!
        assert!(
            load_valid_simctl_cache(
                &state_dir,
                &mtimes_no_xcode,
                now_ts + XCODE_SIMCTL_CACHE_TTL_SECS + 1,
                false
            )
            .is_none()
        );

        // End-to-end check on macOS: pre-seeded negative cache returns `simctl_cache=hit`
        // and `simctl runtimes unavailable` without spawning `xcrun`.
        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/xcrun").is_file() {
            let live_state = tmp.path().join("live_state");
            let live_now = Utc::now();
            let live_mtimes = capture_xcode_cache_mtimes();
            save_simctl_unavailable_cache(
                &live_state,
                &live_mtimes,
                live_now.timestamp(),
                "mock not installed",
            );
            let proc_snap = ProcessSnapshot {
                healthy: true,
                detail: "test".into(),
                tmux_paths: Vec::new(),
                docker_mounts: Vec::new(),
                proc_active_paths: Vec::new(),
                proc_path_comms: Vec::new(),
                running_comms: HashSet::new(),
            };
            let cfg = XcodeSimulatorsCollectorConfig::default();
            let mut next_id = 1usize;
            let rep = collect_with_delta(
                &cfg,
                Some(&live_state),
                live_now,
                &proc_snap,
                None,
                None,
                &mut next_id,
            );
            assert!(rep.ok);
            assert!(
                rep.detail.contains("simctl_cache=hit"),
                "expected simctl_cache=hit in detail, got: {}",
                rep.detail
            );
            assert!(
                rep.detail.contains("simctl runtimes unavailable (mock not installed)"),
                "expected cached unavailable reason in detail, got: {}",
                rep.detail
            );
        }
    }

    #[test]
    fn xcode_archives_and_previews_report_only_and_hit_dir_cache_with_delta() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let archives = tmp.path().join("Archives");
        let previews = tmp.path().join("UserData/Previews");
        std::fs::create_dir_all(archives.join("2026-12-28/App.xcarchive")).unwrap();
        std::fs::create_dir_all(previews.join("Simulator Devices/dev1")).unwrap();
        std::fs::write(
            archives.join("2026-12-28/App.xcarchive/app.bin"),
            vec![1u8; 2 * 1024 * 1024],
        )
        .unwrap();
        std::fs::write(
            previews.join("Simulator Devices/dev1/cache.bin"),
            vec![2u8; 2 * 1024 * 1024],
        )
        .unwrap();

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();
        let mut lazy = None;
        let mut next_id = 1usize;
        let mut items = Vec::new();
        collect_xcode_report_only_dir(
            &archives,
            "xcode_archives",
            "Xcode Archives (report-only)",
            "report-only: signed app archives",
            1024 * 1024,
            now,
            Some(&state_dir),
            Some(&cache),
            None,
            &mut lazy,
            &mut next_id,
            &mut items,
        );
        collect_xcode_report_only_dir(
            &previews,
            "xcode_previews",
            "Xcode SwiftUI Previews cache (report-only)",
            "report-only: previews",
            1024 * 1024,
            now,
            Some(&state_dir),
            Some(&cache),
            None,
            &mut lazy,
            &mut next_id,
            &mut items,
        );
        assert_eq!(items.len(), 2);
        for item in &items {
            assert!(!item.eligible);
            assert_eq!(item.action, crate::config::CollectorAction::Report);
            assert_eq!(item.reclaimable_bytes, 0);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }
        assert_eq!(cache.stats(), (0, 2));

        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut items2 = Vec::new();
        let mut next_id2 = 1usize;
        collect_xcode_report_only_dir(
            &archives,
            "xcode_archives",
            "Xcode Archives (report-only)",
            "report-only: signed app archives",
            1024 * 1024,
            now,
            Some(&state_dir),
            Some(&cache),
            Some(&clean_delta),
            &mut lazy,
            &mut next_id2,
            &mut items2,
        );
        collect_xcode_report_only_dir(
            &previews,
            "xcode_previews",
            "Xcode SwiftUI Previews cache (report-only)",
            "report-only: previews",
            1024 * 1024,
            now,
            Some(&state_dir),
            Some(&cache),
            Some(&clean_delta),
            &mut lazy,
            &mut next_id2,
            &mut items2,
        );
        assert_eq!(items2.len(), 2);
        assert_eq!(items2[0].size_bytes, items[0].size_bytes);
        assert_eq!(items2[1].size_bytes, items[1].size_bytes);
        assert_eq!(cache.stats(), (2, 2));
    }
}

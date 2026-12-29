use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::XcodeSimulatorsCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use serde::Deserialize;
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

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
struct SimDevicesResponse {
    #[serde(default)]
    devices: BTreeMap<String, Vec<SimDeviceEntry>>,
}

#[derive(Debug, Clone, Deserialize)]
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

pub fn collect(
    cfg: &XcodeSimulatorsCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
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

    let xcode_busy = proc_snap.any_process_named(&ACTIVE_XCODE_PROCS[..5]);

    // 1. Outdated / unused iOS / watchOS / tvOS / visionOS Simulator runtimes.
    let mut superseded_runtime_ids: HashSet<String> = HashSet::new();
    if Path::new("/usr/bin/xcrun").is_file() {
        match run_cmd_with_timeout(
            "/usr/bin/xcrun",
            &["simctl", "runtime", "list", "-j"],
            Duration::from_secs(20),
        ) {
            Ok(out) if out.success => match parse_sim_runtimes_json(&out.stdout) {
                Ok(runtimes) => {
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
                Err(e) => {
                    ok = false;
                    details.push(format!("runtime_parse_err={}", e));
                }
            },
            Ok(out) => {
                // On hosts without Xcode / CoreSimulator installed, xcrun exits non-zero cleanly.
                details.push(format!(
                    "simctl runtimes unavailable ({})",
                    out.stderr.lines().next().unwrap_or("not installed")
                ));
            }
            Err(e) => {
                details.push(format!("simctl skipped ({})", e));
            }
        }

        // 2. Simulator devices: unavailable devices + bloated Shutdown devices idle > device_idle_days.
        if let Ok(out) = run_cmd_with_timeout(
            "/usr/bin/xcrun",
            &["simctl", "list", "devices", "-j"],
            Duration::from_secs(20),
        ) && out.success
            && let Ok(parsed) = serde_json::from_str::<SimDevicesResponse>(&out.stdout)
        {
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
fn collect_xcode_dir_entries(
    base_dir: &Path,
    kind: &str,
    label_prefix: &str,
    required_idle_hours: u64,
    xcode_busy: bool,
    action: crate::config::CollectorAction,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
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
        let Ok(stats) = measure_directory(&p, expected_dev) else {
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
}

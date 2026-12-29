use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::{CollectorAction, VmStorageCollectorConfig};
use crate::detectors::process::ProcessSnapshot;
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct RootTelemetryEntry {
    kind: String,
    label: String,
    path: Option<PathBuf>,
    size_bytes: u64,
    #[serde(default)]
    idle_hours: Option<f64>,
}

/// Strictly read-only collector for VM disks, Lima VMs, Linux Nix builders,
/// Parallels/UTM/libvirt images, and btrfs VM snapshots.
///
/// SECURITY INVARIANT: VM images and snapshots can hold irreplaceable state;
/// this collector ALWAYS emits `CollectorPruneOp::None` (`eligible = false`)
/// so it surfaces multi-hundred-GB storage consumers for human review without
/// ever automatically deleting them.
pub fn collect(
    cfg: &VmStorageCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let mut items = Vec::new();
    let mut details = Vec::new();

    // 1. Lima VMs (~/.lima/*)
    if cfg.scan_lima {
        let lima_root = crate::config::expand_tilde(&PathBuf::from("~/.lima"));
        let count = scan_vm_children(
            &lima_root,
            "lima_vm",
            "Lima VM",
            min_bytes,
            now,
            proc_snap,
            next_id,
            &mut items,
            true,
        );
        if count > 0 {
            details.push(format!("lima={}", count));
        }
    }

    // 2. Parallels VMs (~/Parallels/*)
    if cfg.scan_parallels {
        let p_root = crate::config::expand_tilde(&PathBuf::from("~/Parallels"));
        let count = scan_vm_children(
            &p_root,
            "parallels_vm",
            "Parallels VM",
            min_bytes,
            now,
            proc_snap,
            next_id,
            &mut items,
            false,
        );
        if count > 0 {
            details.push(format!("parallels={}", count));
        }
    }

    // 3. UTM VMs (~/Library/Containers/com.utmapp.UTM/Data/Documents/*)
    if cfg.scan_utm {
        let utm_root = crate::config::expand_tilde(&PathBuf::from(
            "~/Library/Containers/com.utmapp.UTM/Data/Documents",
        ));
        let count = scan_vm_children(
            &utm_root,
            "utm_vm",
            "UTM VM",
            min_bytes,
            now,
            proc_snap,
            next_id,
            &mut items,
            false,
        );
        if count > 0 {
            details.push(format!("utm={}", count));
        }
    }

    // 3b. Claude Desktop local VM bundles (~/Library/Application Support/Claude/vm_bundles)
    if cfg.scan_claude_vm {
        let claude_vm = crate::config::expand_tilde(&PathBuf::from(
            "~/Library/Application Support/Claude/vm_bundles",
        ));
        if let Ok(meta) = std::fs::symlink_metadata(&claude_vm)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
            && let Ok(stats) = measure_directory(&claude_vm, meta.dev())
            && stats.total_bytes >= min_bytes
        {
            let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "vm_storage".into(),
                kind: "claude_vm_bundles".into(),
                label: "Claude Desktop local VM bundles (report-only)".into(),
                path: Some(claude_vm),
                size_bytes: stats.total_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "Claude Desktop VM bundle is report-only; inspect or remove via Claude Desktop"
                        .into(),
                ],
            });
            details.push("claude_vm=1".into());
        }
    }

    // 4. Extra VM image directories (e.g. /var/lib/libvirt/images)
    for dir in &cfg.extra_vm_dirs {
        let count = scan_vm_entries_or_files(
            dir,
            "vm_image",
            "VM disk",
            min_bytes,
            now,
            next_id,
            &mut items,
        );
        if count > 0 {
            details.push(format!("{}={}", dir.display(), count));
        }
    }

    // 5. VM snapshot directories (e.g. /var/lib/basement/snapshots -> depth 2 e.g. windows11/<snap>)
    for sdir in &cfg.snapshot_dirs {
        let count = scan_snapshot_dir(sdir, min_bytes, now, next_id, &mut items);
        if count > 0 {
            details.push(format!("snapshots={}", count));
        }
    }

    // 6. Optional read-only root/service-owned VM dirs (e.g. /private/var/lib/rosetta-builder)
    for rdir in &cfg.readonly_dirs {
        if let Some((size_bytes, idle_hours)) = measure_maybe_sudo_readonly(rdir, now, cfg.allow_sudo_readonly)
            && size_bytes >= min_bytes
        {
            let name = rdir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| rdir.display().to_string());
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "vm_storage".into(),
                kind: "vm_builder_store".into(),
                label: format!("VM/builder storage: {} (report-only)", name),
                path: Some(rdir.clone()),
                size_bytes,
                reclaimable_bytes: 0,
                idle_hours,
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "VM/builder storage is review-only; inspect or run internal VM GC manually"
                        .into(),
                ],
            });
            details.push(format!("readonly_vm={}", name));
        }
    }

    // 7. Optional pre-captured read-only manifest from host root-telemetry service
    // (exposes root-owned libvirt/snapshots/fpga-build dirs without granting wsgc sudo).
    if let Some(ref mpath) = cfg.root_manifest_path
        && let Ok(meta) = std::fs::symlink_metadata(mpath)
        && meta.is_file()
        && !meta.file_type().is_symlink()
        && (now.timestamp() - meta.mtime()).abs() <= 6 * 3600
        && let Ok(raw) = std::fs::read_to_string(mpath)
        && let Ok(entries) = serde_json::from_str::<Vec<RootTelemetryEntry>>(&raw)
    {
        let mut added = 0usize;
        for e in entries {
            if e.size_bytes < min_bytes {
                continue;
            }
            // Avoid duplicating an entry already scanned directly via extra_vm_dirs/snapshot_dirs.
            if let Some(ref ep) = e.path
                && items.iter().any(|existing| existing.path.as_ref() == Some(ep))
            {
                continue;
            }
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "vm_storage".into(),
                kind: e.kind,
                label: e.label,
                path: e.path,
                size_bytes: e.size_bytes,
                reclaimable_bytes: 0,
                idle_hours: e.idle_hours,
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "root-owned VM/storage telemetry (strictly report-only; wsgc never mutates as root)"
                        .into(),
                ],
            });
            added += 1;
        }
        if added > 0 {
            details.push(format!("root_manifest={}", added));
        }
    }

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();

    CollectorReport {
        name: "vm_storage".into(),
        enabled: true,
        ok: true,
        detail: if details.is_empty() {
            "no large VM images/snapshots found".into()
        } else {
            details.join(", ")
        },
        total_bytes,
        reclaimable_bytes: 0,
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_vm_children(
    base: &Path,
    kind: &str,
    prefix: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
    check_lima_pid: bool,
) -> usize {
    let Ok(base_meta) = std::fs::symlink_metadata(base) else {
        return 0;
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return 0;
    }
    let expected_dev = base_meta.dev();
    let Ok(entries) = std::fs::read_dir(base) else {
        return 0;
    };
    let mut count = 0usize;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('_') || name.starts_with('.') {
            continue;
        }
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
        if stats.total_bytes < min_bytes {
            continue;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        let running = if check_lima_pid {
            p.join("ha.pid").is_file() || proc_snap.check_path(&p).state != crate::detectors::ActivityState::Idle
        } else {
            proc_snap.check_path(&p).state != crate::detectors::ActivityState::Idle
        };
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "vm_storage".into(),
            kind: kind.into(),
            label: format!(
                "{}: {} ({})",
                prefix,
                name,
                if running { "running" } else { "stopped" }
            ),
            path: Some(p),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "VM disks are report-only; delete/compact explicitly with limactl/Parallels/UTM"
                    .into(),
            ],
        });
        count += 1;
    }

    count
}

fn scan_vm_entries_or_files(
    base: &Path,
    kind: &str,
    prefix: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Ok(base_meta) = std::fs::symlink_metadata(base) else {
        return 0;
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return 0;
    }
    let expected_dev = base_meta.dev();
    let Ok(entries) = std::fs::read_dir(base) else {
        return 0;
    };
    let mut count = 0usize;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || meta.dev() != expected_dev {
            continue;
        }
        let (size_bytes, mtime) = if meta.is_file() {
            let alloc = meta.blocks().saturating_mul(512);
            let b = if alloc > 0 && alloc < meta.len() {
                alloc
            } else {
                meta.len()
            };
            (b, meta.mtime())
        } else if meta.is_dir() {
            let Ok(stats) = measure_directory(&p, expected_dev) else {
                continue;
            };
            (stats.total_bytes, stats.newest_mtime_secs)
        } else {
            continue;
        };
        if size_bytes < min_bytes {
            continue;
        }
        let idle_hours = ((now.timestamp() - mtime).max(0) as f64) / 3600.0;
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "vm_storage".into(),
            kind: kind.into(),
            label: format!("{}: {}", prefix, name),
            path: Some(p),
            size_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec!["VM disk images are report-only".into()],
        });
        count += 1;
    }
    count
}

fn scan_snapshot_dir(
    base: &Path,
    min_bytes: u64,
    now: DateTime<Utc>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Ok(groups) = std::fs::read_dir(base) else {
        return 0;
    };
    let mut count = 0usize;

    for grp in groups.flatten() {
        let gp = grp.path();
        let Ok(gm) = std::fs::symlink_metadata(&gp) else {
            continue;
        };
        if !gm.is_dir() || gm.file_type().is_symlink() {
            continue;
        }
        let gname = grp.file_name().to_string_lossy().into_owned();
        let Ok(snaps) = std::fs::read_dir(&gp) else {
            continue;
        };
        for snap in snaps.flatten() {
            let sp = snap.path();
            let Ok(sm) = std::fs::symlink_metadata(&sp) else {
                continue;
            };
            if !sm.is_dir() || sm.file_type().is_symlink() {
                continue;
            }
            // Each btrfs snapshot is its own subvolume (st_dev may differ from parent!), so use sm.dev().
            let Ok(stats) = measure_directory(&sp, sm.dev()) else {
                continue;
            };
            if stats.total_bytes < min_bytes {
                continue;
            }
            let sname = snap.file_name().to_string_lossy().into_owned();
            let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
            out.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "vm_storage".into(),
                kind: "vm_snapshot".into(),
                label: format!("VM snapshot {}/{} (CoW logical size)", gname, sname),
                path: Some(sp),
                size_bytes: stats.total_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "VM snapshots are report-only; verify CoW shared extents before deleting with btrfs subvolume delete"
                        .into(),
                ],
            });
            count += 1;
        }
    }

    count
}

fn measure_maybe_sudo_readonly(
    path: &Path,
    now: DateTime<Utc>,
    allow_sudo_readonly: bool,
) -> Option<(u64, Option<f64>)> {
    if !path.exists() {
        return None;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && let Ok(stats) = measure_directory(path, meta.dev())
        && stats.total_bytes > 0
    {
        let idle = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        return Some((stats.total_bytes, Some(idle)));
    }
    if !allow_sudo_readonly {
        return None;
    }
    let path_str = path.to_string_lossy();
    let out = run_cmd_with_timeout(
        "sudo",
        &["-n", "du", "-sk", &path_str],
        Duration::from_secs(20),
    )
    .ok()?;
    if !out.success {
        return None;
    }
    let kib: u64 = out.stdout.split_whitespace().next()?.parse().ok()?;
    let mtime = std::fs::symlink_metadata(path)
        .ok()
        .map(|m| ((now.timestamp() - m.mtime()).max(0) as f64) / 3600.0);
    Some((kib.saturating_mul(1024), mtime))
}

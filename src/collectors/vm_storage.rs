use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::{CollectorAction, VmStorageCollectorConfig};
use crate::detectors::process::ProcessSnapshot;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS,
    measure_directory_cached_with_delta,
};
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
    collect_with_delta(cfg, now, proc_snap, None, None, next_id)
}

/// Same as `collect`, leveraging `dir_cache` + kernel `FsChangeDelta` (`FSEvents` / `fanotify`)
/// for O(1) measurement of untouched VM bundles, extra VM directories, and snapshot subvolumes.
pub fn collect_with_delta(
    cfg: &VmStorageCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta_in_home(cfg, None, now, proc_snap, dir_cache, delta, next_id)
}

/// Hermetic variant of `collect_with_delta` resolving `~/` paths relative to `home_override`
/// when provided (for deterministic unit testing).
pub fn collect_with_delta_in_home(
    cfg: &VmStorageCollectorConfig,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let mut items = Vec::new();
    let mut details = Vec::new();
    let default_home_scans =
        cfg.scan_lima || cfg.scan_parallels || cfg.scan_utm || cfg.scan_claude_vm;

    // 1. Lima VMs (~/.lima/*)
    if cfg.scan_lima {
        let lima_root = resolve_home_path("~/.lima", home_override);
        let count = scan_vm_children(
            &lima_root,
            "lima_vm",
            "Lima VM",
            min_bytes,
            now,
            proc_snap,
            dir_cache,
            delta,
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
        let p_root = resolve_home_path("~/Parallels", home_override);
        let count = scan_vm_children(
            &p_root,
            "parallels_vm",
            "Parallels VM",
            min_bytes,
            now,
            proc_snap,
            dir_cache,
            delta,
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
        let utm_root = resolve_home_path(
            "~/Library/Containers/com.utmapp.UTM/Data/Documents",
            home_override,
        );
        let count = scan_vm_children(
            &utm_root,
            "utm_vm",
            "UTM VM",
            min_bytes,
            now,
            proc_snap,
            dir_cache,
            delta,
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
        let claude_vm = resolve_home_path(
            "~/Library/Application Support/Claude/vm_bundles",
            home_override,
        );
        if scan_single_vm_dir(
            &claude_vm,
            "claude_vm_bundles",
            "Claude Desktop local VM bundles (report-only)",
            "Claude Desktop VM bundle is report-only; inspect or remove via Claude Desktop",
            min_bytes,
            now,
            dir_cache,
            delta,
            next_id,
            &mut items,
        ) {
            details.push("claude_vm=1".into());
        }
    }

    // 3c. Docker Desktop VM disk storage (~/Library/Containers/com.docker.docker/Data/vms)
    if cfg.scan_docker_vms.unwrap_or(default_home_scans) {
        let docker_vms = resolve_home_path(
            "~/Library/Containers/com.docker.docker/Data/vms",
            home_override,
        );
        if scan_single_vm_dir(
            &docker_vms,
            "docker_desktop_vms",
            "Docker Desktop VM disk storage (report-only)",
            "Docker Desktop VM disk is report-only; reclaim space via `docker system prune` or Docker Desktop disk settings",
            min_bytes,
            now,
            dir_cache,
            delta,
            next_id,
            &mut items,
        ) {
            details.push("docker_vms=1".into());
        }
    }

    // 3d. OrbStack VM & container storage (~/OrbStack)
    if cfg.scan_orbstack.unwrap_or(default_home_scans) {
        let orbstack = resolve_home_path("~/OrbStack", home_override);
        if scan_single_vm_dir(
            &orbstack,
            "orbstack_vms",
            "OrbStack VM & container storage (report-only)",
            "OrbStack storage is report-only; prune unused machines/images via `orb` or OrbStack UI",
            min_bytes,
            now,
            dir_cache,
            delta,
            next_id,
            &mut items,
        ) {
            details.push("orbstack=1".into());
        }
    }

    // 3e. Colima VM storage (~/.colima)
    if cfg.scan_colima.unwrap_or(default_home_scans) {
        let colima = resolve_home_path("~/.colima", home_override);
        if scan_single_vm_dir(
            &colima,
            "colima_vms",
            "Colima VM storage (~/.colima) (report-only)",
            "Colima VM storage is report-only; delete unused profiles explicitly via `colima delete`",
            min_bytes,
            now,
            dir_cache,
            delta,
            next_id,
            &mut items,
        ) {
            details.push("colima=1".into());
        }
    }

    // 3f. User-owned libvirt disk images (~/.local/share/libvirt/images)
    if cfg.scan_user_libvirt.unwrap_or(default_home_scans) {
        let user_libvirt = resolve_home_path("~/.local/share/libvirt/images", home_override);
        let already_in_extra = cfg.extra_vm_dirs.iter().any(|d| d == &user_libvirt);
        if !already_in_extra {
            let count = scan_vm_entries_or_files(
                &user_libvirt,
                "user_libvirt_vm",
                "User libvirt VM disk",
                min_bytes,
                now,
                dir_cache,
                delta,
                next_id,
                &mut items,
            );
            if count > 0 {
                details.push(format!("user_libvirt={}", count));
            }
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
            dir_cache,
            delta,
            next_id,
            &mut items,
        );
        if count > 0 {
            details.push(format!("{}={}", dir.display(), count));
        }
    }

    // 5. VM snapshot directories (e.g. /var/lib/basement/snapshots -> depth 2 e.g. windows11/<snap>)
    for sdir in &cfg.snapshot_dirs {
        let count = scan_snapshot_dir(sdir, min_bytes, now, dir_cache, delta, next_id, &mut items);
        if count > 0 {
            details.push(format!("snapshots={}", count));
        }
    }

    // 6. Optional read-only root/service-owned VM dirs (e.g. /private/var/lib/rosetta-builder)
    for rdir in &cfg.readonly_dirs {
        if let Some((size_bytes, idle_hours)) =
            measure_maybe_sudo_readonly(rdir, now, cfg.allow_sudo_readonly, dir_cache, delta)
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

fn resolve_home_path(raw: &str, home_override: Option<&Path>) -> PathBuf {
    if let Some(home) = home_override {
        if let Some(rest) = raw.strip_prefix("~/") {
            home.join(rest)
        } else if raw == "~" {
            home.to_path_buf()
        } else {
            PathBuf::from(raw)
        }
    } else {
        crate::config::expand_tilde(&PathBuf::from(raw))
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_single_vm_dir(
    dir: &Path,
    kind: &str,
    label: &str,
    block_reason: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(stats) = measure_directory_cached_with_delta(
        dir_cache,
        dir,
        meta.dev(),
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    ) else {
        return false;
    };
    if stats.total_bytes < min_bytes {
        return false;
    }
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    out.push(CollectorItem {
        id: next_collector_id(next_id),
        collector: "vm_storage".into(),
        kind: kind.into(),
        label: label.into(),
        path: Some(dir.to_path_buf()),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![block_reason.into()],
    });
    true
}

#[allow(clippy::too_many_arguments)]
fn scan_vm_children(
    base: &Path,
    kind: &str,
    prefix: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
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
        let Ok(stats) = measure_directory_cached_with_delta(
            dir_cache,
            &p,
            expected_dev,
            now.timestamp(),
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            delta,
        ) else {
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

#[allow(clippy::too_many_arguments)]
fn scan_vm_entries_or_files(
    base: &Path,
    kind: &str,
    prefix: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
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
            let Ok(stats) = measure_directory_cached_with_delta(
                dir_cache,
                &p,
                expected_dev,
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
                delta,
            ) else {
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

#[allow(clippy::too_many_arguments)]
fn scan_snapshot_dir(
    base: &Path,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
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
            let Ok(stats) = measure_directory_cached_with_delta(
                dir_cache,
                &sp,
                sm.dev(),
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
                delta,
            ) else {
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
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<(u64, Option<f64>)> {
    if !path.exists() {
        return None;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && let Ok(stats) = measure_directory_cached_with_delta(
            dir_cache,
            path,
            meta.dev(),
            now.timestamp(),
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            delta,
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn collect_with_delta_caches_extra_vm_dirs_and_snapshots() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let extra_vm_root = tmp.path().join("vms");
        let vm_bundle = extra_vm_root.join("ubuntu.utm");
        let snap_root = tmp.path().join("snapshots");
        let snap_dir = snap_root.join("win11/2026-12-28");
        std::fs::create_dir_all(&vm_bundle).unwrap();
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::write(vm_bundle.join("disk.img"), vec![1u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(snap_dir.join("disk.img"), vec![2u8; 2 * 1024 * 1024]).unwrap();

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let cfg = VmStorageCollectorConfig {
            enabled: true,
            scan_lima: false,
            scan_parallels: false,
            scan_utm: false,
            scan_claude_vm: false,
            scan_docker_vms: Some(false),
            scan_orbstack: Some(false),
            scan_colima: Some(false),
            scan_user_libvirt: Some(false),
            extra_vm_dirs: vec![extra_vm_root],
            snapshot_dirs: vec![snap_root],
            readonly_dirs: Vec::new(),
            allow_sudo_readonly: false,
            root_manifest_path: None,
            min_size_mib: 1,
        };

        let now = Utc::now();
        let mut next_id = 1usize;
        let rep1 = collect_with_delta(&cfg, now, &proc_snap, Some(&cache), None, &mut next_id);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 2);
        assert_eq!(cache.stats(), (0, 2));

        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut next_id2 = 1usize;
        let rep2 = collect_with_delta(
            &cfg,
            now,
            &proc_snap,
            Some(&cache),
            Some(&clean_delta),
            &mut next_id2,
        );
        assert!(rep2.ok);
        assert_eq!(rep2.items.len(), 2);
        assert_eq!(rep2.total_bytes, rep1.total_bytes);
        assert_eq!(cache.stats(), (2, 2));
    }

    #[test]
    fn default_vm_storage_discovers_docker_orbstack_colima_and_user_libvirt_report_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");

        for rel in [
            "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
            "OrbStack/data/disk.img",
            ".colima/_lima/colima/diffdisk",
            ".local/share/libvirt/images/ubuntu.qcow2",
        ] {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, vec![3u8; 2 * 1024 * 1024]).unwrap();
        }

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let cfg = VmStorageCollectorConfig {
            enabled: true,
            min_size_mib: 1,
            ..Default::default()
        };

        let now = Utc::now();
        let mut id1 = 1usize;
        let rep1 = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            None,
            &mut id1,
        );
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 4);
        for kind in [
            "docker_desktop_vms",
            "orbstack_vms",
            "colima_vms",
            "user_libvirt_vm",
        ] {
            let item = rep1
                .items
                .iter()
                .find(|i| i.kind == kind)
                .unwrap_or_else(|| panic!("missing expected VM kind {}", kind));
            assert!(!item.eligible);
            assert_eq!(item.action, CollectorAction::Report);
            assert_eq!(item.reclaimable_bytes, 0);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }

        // Warm scan with clean kernel delta hits DirSizeCache for all 3 directory items!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id2 = 1usize;
        let rep2 = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            Some(&clean_delta),
            &mut id2,
        );
        assert_eq!(rep2.items.len(), 4);
        assert_eq!(rep2.total_bytes, rep1.total_bytes);
        assert_eq!(cache.stats(), (3, 3));
    }
}

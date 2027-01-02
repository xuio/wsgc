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
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Minimum size (512 MiB) for emitting a dedicated `vm_suspended_ram` item for suspended VM memory dumps.
const SUSPENDED_RAM_MIN_BYTES: u64 = 512 * 1024 * 1024;

/// Minimum size (1 GiB) for inspecting VM disk files for physical vs logical/virtual bloat.
const VM_DISK_INSPECT_MIN_BYTES: u64 = 1024 * 1024 * 1024;

/// Minimum allocated size (10 GiB) before annotating a VM item with disk compaction hints.
const VM_DISK_COMPACT_HINT_MIN_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Maximum directory depth scanned inside each discovered VM bundle/directory.
/// Depth 3 covers `Windows 11.pvm/*.mem` (1), `Windows 11.pvm/*.hdd/*.hds` (2),
/// `*.utm/Data/*.qcow2` (2), `Docker/Data/vms/0/data/Docker.raw` (3), and `~/.colima/_lima/<vm>/diffdisk` (3).
const VM_INSPECT_MAX_DEPTH: usize = 3;

/// Upper bound on entries visited during per-VM-bundle inspection so anomalous directories never stall scans.
const VM_INSPECT_MAX_ENTRIES: usize = 512;

/// Cold TTL (15 minutes) for per-VM inspection KV cache when validated by `(dev, top_mtime, top_ctime)`.
const VM_INSPECT_COLD_TTL_SECS: i64 = 900;

/// QCOW2 image magic bytes (`"QFI\xfb"`).
const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";

/// File extensions treated as suspended VM RAM dumps (case-insensitive, without leading dot).
const SUSPENDED_RAM_EXTENSIONS: &[&str] = &["mem", "vmem", "sav", "vmss"];

/// File extensions treated as VM disk images (case-insensitive, without leading dot).
const VM_DISK_EXTENSIONS: &[&str] = &["qcow2", "raw", "img", "hds", "vmdk", "vhdx"];

#[derive(Debug, Clone, Copy)]
struct VmInspectThresholds {
    ram_min_bytes: u64,
    disk_min_bytes: u64,
    compact_hint_min_bytes: u64,
}

impl Default for VmInspectThresholds {
    fn default() -> Self {
        Self {
            ram_min_bytes: SUSPENDED_RAM_MIN_BYTES,
            disk_min_bytes: VM_DISK_INSPECT_MIN_BYTES,
            compact_hint_min_bytes: VM_DISK_COMPACT_HINT_MIN_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Qcow2HeaderInfo {
    version: u32,
    virtual_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SuspendedRamFile {
    path: PathBuf,
    name: String,
    size_bytes: u64,
    mtime: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VmDiskInfo {
    path: PathBuf,
    name: String,
    logical_bytes: u64,
    allocated_bytes: u64,
    qcow2: Option<Qcow2HeaderInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedVmDirInspection {
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    ram_min_bytes: u64,
    disk_min_bytes: u64,
    ram_dumps: Vec<SuspendedRamFile>,
    disks: Vec<VmDiskInfo>,
}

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
    collect_with_delta_in_home_with_thresholds(
        cfg,
        home_override,
        now,
        proc_snap,
        dir_cache,
        delta,
        VmInspectThresholds::default(),
        next_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_with_delta_in_home_with_thresholds(
    cfg: &VmStorageCollectorConfig,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    thresholds: VmInspectThresholds,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let default_home_scans =
        cfg.scan_lima || cfg.scan_parallels || cfg.scan_utm || cfg.scan_claude_vm;
    let extra_vm_canon: HashSet<PathBuf> = cfg
        .extra_vm_dirs
        .iter()
        .filter(|d| !crate::fs::is_network_share_path_deep(d))
        .map(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.clone()))
        .filter(|d| !crate::fs::is_network_share_path_deep(d))
        .collect();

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
            thresholds,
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
            thresholds,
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
            thresholds,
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
            thresholds,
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
            thresholds,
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
            thresholds,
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
            thresholds,
            next_id,
            &mut items,
        ) {
            details.push("colima=1".into());
        }
    }

    // 3f. User-owned libvirt disk images (~/.local/share/libvirt/images)
    if cfg.scan_user_libvirt.unwrap_or(default_home_scans) {
        let user_libvirt = resolve_home_path("~/.local/share/libvirt/images", home_override);
        let canon_libvirt =
            std::fs::canonicalize(&user_libvirt).unwrap_or_else(|_| user_libvirt.clone());
        if !extra_vm_canon.contains(&canon_libvirt) && seen_paths.insert(canon_libvirt) {
            let count = scan_vm_entries_or_files(
                &user_libvirt,
                "user_libvirt_vm",
                "User libvirt VM disk",
                min_bytes,
                now,
                dir_cache,
                delta,
                thresholds,
                next_id,
                &mut items,
            );
            if count > 0 {
                details.push(format!("user_libvirt={}", count));
            }
        }
    }

    // 3g. Generic home VM directories (~/Virtual Machines, ~/Virtual Machines.localized)
    if default_home_scans {
        let mut vm_home_count = 0usize;
        for raw in ["~/Virtual Machines", "~/Virtual Machines.localized"] {
            let vm_dir = resolve_home_path(raw, home_override);
            let Ok(meta) = std::fs::symlink_metadata(&vm_dir) else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let canon = std::fs::canonicalize(&vm_dir).unwrap_or_else(|_| vm_dir.clone());
            if extra_vm_canon.contains(&canon) || !seen_paths.insert(canon) {
                continue;
            }
            let child_count = scan_vm_entries_or_files(
                &vm_dir,
                "virtual_machines_vm",
                "Virtual Machine",
                min_bytes,
                now,
                dir_cache,
                delta,
                thresholds,
                next_id,
                &mut items,
            );
            if child_count > 0 {
                vm_home_count += child_count;
            } else if scan_single_vm_dir(
                &vm_dir,
                "virtual_machines_vm",
                &format!("Virtual Machines directory ({}) (report-only)", raw),
                "Virtual Machines directory is report-only; inspect or remove unused VMs manually",
                min_bytes,
                now,
                dir_cache,
                delta,
                thresholds,
                next_id,
                &mut items,
            ) {
                vm_home_count += 1;
            }
        }
        if vm_home_count > 0 {
            details.push(format!("virtual_machines={}", vm_home_count));
        }
    }

    // 4. Extra VM image directories (e.g. /var/lib/libvirt/images)
    for dir in &cfg.extra_vm_dirs {
        if crate::fs::is_network_share_path_deep(dir) {
            continue;
        }
        let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        if crate::fs::is_network_share_path_deep(&canon) {
            continue;
        }
        if !seen_paths.insert(canon) {
            continue;
        }
        let count = scan_vm_entries_or_files(
            dir,
            "vm_image",
            "VM disk",
            min_bytes,
            now,
            dir_cache,
            delta,
            thresholds,
            next_id,
            &mut items,
        );
        if count > 0 {
            details.push(format!("{}={}", dir.display(), count));
        }
    }

    // 5. VM snapshot directories (e.g. /var/lib/basement/snapshots -> depth 2 e.g. windows11/<snap>)
    for sdir in &cfg.snapshot_dirs {
        if crate::fs::is_network_share_path_deep(sdir) {
            continue;
        }
        let count = scan_snapshot_dir(sdir, min_bytes, now, dir_cache, delta, next_id, &mut items);
        if count > 0 {
            details.push(format!("snapshots={}", count));
        }
    }

    // 6. Optional read-only root/service-owned VM dirs (e.g. /private/var/lib/rosetta-builder)
    for rdir in &cfg.readonly_dirs {
        if crate::fs::is_network_share_path_deep(rdir) {
            continue;
        }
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

    let suspended_ram_count = items
        .iter()
        .filter(|i| i.kind == "vm_suspended_ram")
        .count();
    if suspended_ram_count > 0 {
        details.push(format!("suspended_ram={}", suspended_ram_count));
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.path.cmp(&b.path))
    });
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

fn is_suspended_ram_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    SUSPENDED_RAM_EXTENSIONS
        .iter()
        .any(|target| ext.eq_ignore_ascii_case(target))
}

fn is_vm_disk_name(name: &str) -> bool {
    if name.eq_ignore_ascii_case("diffdisk") || name.eq_ignore_ascii_case("Docker.raw") {
        return true;
    }
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    VM_DISK_EXTENSIONS
        .iter()
        .any(|target| ext.eq_ignore_ascii_case(target))
}

fn should_peek_qcow2(name: &str) -> bool {
    if name.eq_ignore_ascii_case("diffdisk") {
        return true;
    }
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("qcow2"))
}

/// Strictly read-only (`O_NOFOLLOW | O_CLOEXEC`) 32-byte QCOW2 header inspection.
fn peek_qcow2_header(path: &Path) -> Option<Qcow2HeaderInfo> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let mut hdr = [0u8; 32];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != QCOW2_MAGIC {
        return None;
    }
    let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let virtual_size = u64::from_be_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]);
    Some(Qcow2HeaderInfo {
        version,
        virtual_size,
    })
}

fn file_dir_accounting_bytes(meta: &std::fs::Metadata) -> u64 {
    let alloc = meta.blocks().saturating_mul(512);
    if alloc > 0 && alloc < meta.len() {
        alloc
    } else {
        meta.len()
    }
}

fn inspect_vm_disk_file(
    path: &Path,
    name: &str,
    meta: &std::fs::Metadata,
    thresholds: VmInspectThresholds,
) -> Option<VmDiskInfo> {
    let logical_bytes = meta.len();
    let allocated_bytes = meta.blocks().saturating_mul(512);
    if logical_bytes < thresholds.disk_min_bytes && allocated_bytes < thresholds.disk_min_bytes {
        return None;
    }
    let qcow2 = if should_peek_qcow2(name) {
        peek_qcow2_header(path)
    } else {
        None
    };
    Some(VmDiskInfo {
        path: path.to_path_buf(),
        name: name.to_string(),
        logical_bytes,
        allocated_bytes,
        qcow2,
    })
}

fn format_disk_size_summary(disk: &VmDiskInfo) -> String {
    if let Some(q) = disk.qcow2 {
        format!(
            "{} (alloc {}, logical {}, qcow2 v{} virtual {})",
            disk.name,
            format_bytes(disk.allocated_bytes),
            format_bytes(disk.logical_bytes),
            q.version,
            format_bytes(q.virtual_size)
        )
    } else {
        format!(
            "{} (alloc {}, logical {})",
            disk.name,
            format_bytes(disk.allocated_bytes),
            format_bytes(disk.logical_bytes)
        )
    }
}

fn disk_compaction_hint(disk: &VmDiskInfo, vm_kind: &str) -> String {
    let lower_name = disk.name.to_ascii_lowercase();
    if lower_name.ends_with(".hds") || vm_kind == "parallels_vm" {
        let hdd_target = disk
            .path
            .parent()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().ends_with(".hdd"))
            })
            .unwrap_or(disk.path.as_path());
        return format!(
            "compaction hint (uncompacted {}): shut down Parallels VM and run `prl_disk_tool compact --hdd '{}'`",
            format_disk_size_summary(disk),
            hdd_target.display()
        );
    }
    if lower_name == "docker.raw" || vm_kind == "docker_desktop_vms" {
        return format!(
            "compaction hint (uncompacted {}): run `docker system prune` and compact Docker.raw in Docker Desktop Settings -> Resources -> Disk image size",
            format_disk_size_summary(disk)
        );
    }
    if lower_name == "diffdisk" || vm_kind == "lima_vm" || vm_kind == "colima_vms" {
        return format!(
            "compaction hint (uncompacted {}): run guest `fstrim` (`limactl shell <vm> sudo fstrim -av`), stop VM, then compact with `qemu-img convert -O qcow2 '{}' '{}.compact'`",
            format_disk_size_summary(disk),
            disk.path.display(),
            disk.path.display()
        );
    }
    if lower_name.ends_with(".qcow2") || disk.qcow2.is_some() {
        return format!(
            "compaction hint (uncompacted {}): run guest `fstrim -av`, stop VM, then compact with `qemu-img convert -O qcow2 '{}' '{}.compact'`",
            format_disk_size_summary(disk),
            disk.path.display(),
            disk.path.display()
        );
    }
    format!(
        "compaction hint (uncompacted {}): stop VM and run guest `fstrim -av` or host-native disk compaction",
        format_disk_size_summary(disk)
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_vm_dir_cached(
    dir: &Path,
    expected_dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    thresholds: VmInspectThresholds,
) -> (Vec<SuspendedRamFile>, Vec<VmDiskInfo>) {
    let cache_key = format!("vm_inspect_v2:{}", dir.to_string_lossy());
    let subtree_clean =
        delta.is_some_and(|d| d.is_subtree_clean(dir) && !d.requires_meta_check_for(dir));
    let delta_known_dirty = delta.is_some_and(|d| {
        d.available && !d.is_untracked_subtree(dir) && !d.is_subtree_clean(dir)
    });

    if subtree_clean
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, RADAR_DIR_CACHE_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedVmDirInspection>(&raw)
        && cached.ram_min_bytes == thresholds.ram_min_bytes
        && cached.disk_min_bytes == thresholds.disk_min_bytes
    {
        return (cached.ram_dumps, cached.disks);
    }

    if !delta_known_dirty
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, VM_INSPECT_COLD_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedVmDirInspection>(&raw)
        && cached.dev == expected_dev
        && cached.top_mtime == top_mtime
        && cached.top_ctime == top_ctime
        && cached.ram_min_bytes == thresholds.ram_min_bytes
        && cached.disk_min_bytes == thresholds.disk_min_bytes
    {
        return (cached.ram_dumps, cached.disks);
    }

    let mut ram_dumps = Vec::new();
    let mut disks = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    let mut visited = 0usize;

    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        let mut normal_subdirs: Vec<PathBuf> = Vec::new();
        let mut priority_subdirs: Vec<PathBuf> = Vec::new();
        for entry in rd.flatten() {
            visited += 1;
            if visited > VM_INSPECT_MAX_ENTRIES {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let p = entry.path();
            if ft.is_file() {
                let is_ram = is_suspended_ram_name(&name);
                let is_disk = !is_ram && is_vm_disk_name(&name);
                if !is_ram && !is_disk {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_file() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
                    continue;
                }
                if is_ram {
                    let ram_bytes = file_dir_accounting_bytes(&meta);
                    if ram_bytes >= thresholds.ram_min_bytes {
                        ram_dumps.push(SuspendedRamFile {
                            path: p,
                            name,
                            size_bytes: ram_bytes,
                            mtime: meta.mtime(),
                        });
                    }
                } else if is_disk
                    && let Some(disk_info) = inspect_vm_disk_file(&p, &name, &meta, thresholds)
                {
                    disks.push(disk_info);
                }
            } else if ft.is_dir() && depth < VM_INSPECT_MAX_DEPTH {
                // Skip Parallels proxy `.app` stub trees and `.git` so they never starve
                // `Snapshots/` or `*.hdd/` under `VM_INSPECT_MAX_ENTRIES`.
                if name == ".git"
                    || name == "Windows Applications"
                    || name.ends_with(".app")
                {
                    continue;
                }
                let Ok(dm) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                if lower == "snapshots"
                    || lower.ends_with(".hdd")
                    || lower == "data"
                    || lower == "vms"
                    || lower == "_lima"
                {
                    priority_subdirs.push(p);
                } else {
                    normal_subdirs.push(p);
                }
            }
        }
        // Push normal subdirs first and priority subdirs last onto the LIFO stack so
        // `Snapshots/` and `*.hdd/` are ALWAYS inspected first!
        for sub in normal_subdirs {
            stack.push((sub, depth + 1));
        }
        for sub in priority_subdirs {
            stack.push((sub, depth + 1));
        }
        if visited > VM_INSPECT_MAX_ENTRIES {
            break;
        }
    }

    ram_dumps.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    disks.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    if let Some(dc) = dir_cache {
        let payload = CachedVmDirInspection {
            dev: expected_dev,
            top_mtime,
            top_ctime,
            ram_min_bytes: thresholds.ram_min_bytes,
            disk_min_bytes: thresholds.disk_min_bytes,
            ram_dumps: ram_dumps.clone(),
            disks: disks.clone(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            dc.put_kv(&cache_key, json, now_ts);
        }
    }

    (ram_dumps, disks)
}

#[allow(clippy::too_many_arguments)]
fn emit_suspended_ram_and_annotate_disks(
    parent_name: &str,
    vm_kind: &str,
    ram_dumps: &[SuspendedRamFile],
    disks: &[VmDiskInfo],
    thresholds: VmInspectThresholds,
    now_ts: i64,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
    label: &mut String,
    block_reasons: &mut Vec<String>,
) -> u64 {
    let mut emitted_ram_bytes = 0u64;
    for ram in ram_dumps {
        let ram_idle = ((now_ts - ram.mtime).max(0) as f64) / 3600.0;
        let in_snapshots = ram.path.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("snapshots"))
        });
        let (ram_label, ram_reason) = if in_snapshots {
            (
                format!(
                    "VM snapshot RAM dump ({}): {} ({}) (report-only)",
                    parent_name,
                    ram.name,
                    format_bytes(ram.size_bytes)
                ),
                "report-only: snapshot suspended VM RAM dump; delete unneeded VM snapshots via Parallels/VMware to reclaim",
            )
        } else {
            (
                format!(
                    "Suspended VM RAM dump ({}): {} ({}) (report-only)",
                    parent_name,
                    ram.name,
                    format_bytes(ram.size_bytes)
                ),
                "report-only: suspended VM RAM dump; shut down VM cleanly instead of suspending to reclaim",
            )
        };
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "vm_storage".into(),
            kind: "vm_suspended_ram".into(),
            label: ram_label,
            path: Some(ram.path.clone()),
            size_bytes: ram.size_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(ram_idle),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![ram_reason.into()],
        });
        emitted_ram_bytes = emitted_ram_bytes.saturating_add(ram.size_bytes);
    }

    if emitted_ram_bytes > 0 {
        label.push_str(&format!(
            " (excl. {} suspended RAM)",
            format_bytes(emitted_ram_bytes)
        ));
    }

    let uncompacted: Vec<&VmDiskInfo> = disks
        .iter()
        .filter(|d| d.allocated_bytes >= thresholds.compact_hint_min_bytes)
        .collect();
    if let Some(largest) = uncompacted.first() {
        label.push_str(&format!(
            " [uncompacted disk: {}]",
            format_disk_size_summary(largest)
        ));
    }
    for disk in uncompacted.iter().take(3) {
        block_reasons.push(disk_compaction_hint(disk, vm_kind));
    }

    emitted_ram_bytes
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
    thresholds: VmInspectThresholds,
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
    let parent_name = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| kind.to_string());
    let (ram_dumps, disks) = inspect_vm_dir_cached(
        dir,
        meta.dev(),
        meta.mtime(),
        meta.ctime(),
        now.timestamp(),
        dir_cache,
        delta,
        thresholds,
    );
    let mut final_label = label.to_string();
    let mut block_reasons = vec![block_reason.to_string()];
    let emitted_ram_bytes = emit_suspended_ram_and_annotate_disks(
        &parent_name,
        kind,
        &ram_dumps,
        &disks,
        thresholds,
        now.timestamp(),
        next_id,
        out,
        &mut final_label,
        &mut block_reasons,
    );
    let adjusted_bytes = stats.total_bytes.saturating_sub(emitted_ram_bytes);
    if adjusted_bytes > 0 {
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "vm_storage".into(),
            kind: kind.into(),
            label: final_label,
            path: Some(dir.to_path_buf()),
            size_bytes: adjusted_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons,
        });
    }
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
    thresholds: VmInspectThresholds,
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
            p.join("ha.pid").is_file()
                || proc_snap.check_path(&p).state != crate::detectors::ActivityState::Idle
        } else {
            proc_snap.check_path(&p).state != crate::detectors::ActivityState::Idle
        };
        let (ram_dumps, disks) = inspect_vm_dir_cached(
            &p,
            expected_dev,
            meta.mtime(),
            meta.ctime(),
            now.timestamp(),
            dir_cache,
            delta,
            thresholds,
        );
        let mut label = format!(
            "{}: {} ({})",
            prefix,
            name,
            if running { "running" } else { "stopped" }
        );
        let mut block_reasons = vec![
            "VM disks are report-only; delete/compact explicitly with limactl/Parallels/UTM".into(),
        ];
        let emitted_ram_bytes = emit_suspended_ram_and_annotate_disks(
            &name,
            kind,
            &ram_dumps,
            &disks,
            thresholds,
            now.timestamp(),
            next_id,
            out,
            &mut label,
            &mut block_reasons,
        );
        let adjusted_bytes = stats.total_bytes.saturating_sub(emitted_ram_bytes);
        if adjusted_bytes > 0 {
            out.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "vm_storage".into(),
                kind: kind.into(),
                label,
                path: Some(p),
                size_bytes: adjusted_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons,
            });
        }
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
    thresholds: VmInspectThresholds,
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
        if meta.is_file() {
            let size_bytes = file_dir_accounting_bytes(&meta);
            let idle_hours = ((now.timestamp() - meta.mtime()).max(0) as f64) / 3600.0;
            if is_suspended_ram_name(&name) && size_bytes >= thresholds.ram_min_bytes {
                let parent_name = base
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| prefix.to_string());
                out.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "vm_storage".into(),
                    kind: "vm_suspended_ram".into(),
                    label: format!(
                        "Suspended VM RAM dump ({}): {} ({}) (report-only)",
                        parent_name,
                        name,
                        format_bytes(size_bytes)
                    ),
                    path: Some(p),
                    size_bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_hours),
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![
                        "report-only: suspended VM RAM dump; shut down VM cleanly instead of suspending to reclaim"
                            .into(),
                    ],
                });
                count += 1;
                continue;
            }
            if size_bytes < min_bytes {
                continue;
            }
            let mut label = format!("{}: {}", prefix, name);
            let mut block_reasons = vec!["VM disk images are report-only".into()];
            if is_vm_disk_name(&name)
                && let Some(disk_info) = inspect_vm_disk_file(&p, &name, &meta, thresholds)
                && disk_info.allocated_bytes >= thresholds.compact_hint_min_bytes
            {
                label.push_str(&format!(
                    " [uncompacted disk: {}]",
                    format_disk_size_summary(&disk_info)
                ));
                block_reasons.push(disk_compaction_hint(&disk_info, kind));
            }
            out.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "vm_storage".into(),
                kind: kind.into(),
                label,
                path: Some(p),
                size_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons,
            });
            count += 1;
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
            if stats.total_bytes < min_bytes {
                continue;
            }
            let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
            let (ram_dumps, disks) = inspect_vm_dir_cached(
                &p,
                expected_dev,
                meta.mtime(),
                meta.ctime(),
                now.timestamp(),
                dir_cache,
                delta,
                thresholds,
            );
            let mut label = format!("{}: {}", prefix, name);
            let mut block_reasons = vec!["VM disk images are report-only".into()];
            let emitted_ram_bytes = emit_suspended_ram_and_annotate_disks(
                &name,
                kind,
                &ram_dumps,
                &disks,
                thresholds,
                now.timestamp(),
                next_id,
                out,
                &mut label,
                &mut block_reasons,
            );
            let adjusted_bytes = stats.total_bytes.saturating_sub(emitted_ram_bytes);
            if adjusted_bytes > 0 {
                out.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "vm_storage".into(),
                    kind: kind.into(),
                    label,
                    path: Some(p),
                    size_bytes: adjusted_bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_hours),
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons,
                });
            }
            count += 1;
        }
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

    #[test]
    fn vm_storage_detects_suspended_ram_without_double_counting_and_parses_qcow2_compaction_hints() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");

        // 1. Parallels bundle with suspended `.mem` RAM dump + `.hdd/*.hds` disk
        let pvm_dir = home.join("Parallels/Windows 11.pvm");
        let hdd_dir = pvm_dir.join("Windows 11-0.hdd");
        std::fs::create_dir_all(&hdd_dir).unwrap();
        let ram_bytes = 2 * 1024 * 1024usize;
        let hds_bytes = 3 * 1024 * 1024usize;
        let mem_file = pvm_dir.join("{abc-123}.mem");
        let hds_file = hdd_dir.join("Windows 11-0.hdd.0.{def-456}.hds");
        std::fs::write(&mem_file, vec![0x11u8; ram_bytes]).unwrap();
        std::fs::write(&hds_file, vec![0x22u8; hds_bytes]).unwrap();

        // 2. Lima VM with valid QCOW2 v3 header claiming 64 GiB virtual size inside `diffdisk`
        let lima_dir = home.join(".lima/nix-builder");
        std::fs::create_dir_all(&lima_dir).unwrap();
        let diffdisk_bytes = 2_500 * 1024usize;
        let mut qcow2_buf = vec![0x33u8; diffdisk_bytes];
        qcow2_buf[0..4].copy_from_slice(b"QFI\xfb");
        qcow2_buf[4..8].copy_from_slice(&3u32.to_be_bytes());
        let virtual_size_64g: u64 = 64 * 1024 * 1024 * 1024;
        qcow2_buf[24..32].copy_from_slice(&virtual_size_64g.to_be_bytes());
        let diffdisk_path = lima_dir.join("diffdisk");
        std::fs::write(&diffdisk_path, &qcow2_buf).unwrap();

        // Verify direct QCOW2 header parsing first
        let hdr = peek_qcow2_header(&diffdisk_path).expect("valid QCOW2 header expected");
        assert_eq!(hdr.version, 3);
        assert_eq!(hdr.virtual_size, virtual_size_64g);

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
            scan_lima: true,
            scan_parallels: true,
            scan_utm: false,
            scan_claude_vm: false,
            scan_docker_vms: Some(false),
            scan_orbstack: Some(false),
            scan_colima: Some(false),
            scan_user_libvirt: Some(false),
            ..Default::default()
        };
        let thresholds = VmInspectThresholds {
            ram_min_bytes: 1024 * 1024,
            disk_min_bytes: 1024 * 1024,
            compact_hint_min_bytes: 2 * 1024 * 1024,
        };

        let now = Utc::now();
        let mut id1 = 1usize;
        let rep1 = collect_with_delta_in_home_with_thresholds(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            None,
            thresholds,
            &mut id1,
        );
        assert!(rep1.ok);
        assert_eq!(rep1.reclaimable_bytes, 0);

        let ram_item = rep1
            .items
            .iter()
            .find(|i| i.kind == "vm_suspended_ram")
            .expect("missing vm_suspended_ram item");
        let pvm_item = rep1
            .items
            .iter()
            .find(|i| i.kind == "parallels_vm")
            .expect("missing parallels_vm item");
        let lima_item = rep1
            .items
            .iter()
            .find(|i| i.kind == "lima_vm")
            .expect("missing lima_vm item");

        // Strictly report-only invariants
        for item in [ram_item, pvm_item, lima_item] {
            assert!(!item.eligible);
            assert_eq!(item.action, CollectorAction::Report);
            assert_eq!(item.reclaimable_bytes, 0);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }

        // ZERO double-counting: ram_item + pvm_item == exact Parallels bundle bytes (ram + hds)!
        assert_eq!(ram_item.path.as_deref(), Some(mem_file.as_path()));
        assert_eq!(ram_item.size_bytes, ram_bytes as u64);
        assert_eq!(pvm_item.size_bytes, hds_bytes as u64);
        assert_eq!(
            ram_item.size_bytes + pvm_item.size_bytes,
            (ram_bytes + hds_bytes) as u64
        );
        assert!(
            ram_item
                .block_reasons
                .iter()
                .any(|r| r.contains("suspended VM RAM dump")),
            "unexpected RAM block_reasons: {:?}",
            ram_item.block_reasons
        );

        // Compaction hints for Parallels `.hds` and Lima `diffdisk` (with QCOW2 virtual size!)
        assert!(
            pvm_item
                .block_reasons
                .iter()
                .any(|r| r.contains("prl_disk_tool compact --hdd")),
            "missing Parallels compaction hint: {:?}",
            pvm_item.block_reasons
        );
        assert!(
            lima_item.label.contains("qcow2 v3 virtual 64.00 GiB"),
            "missing QCOW2 virtual size in Lima label: {}",
            lima_item.label
        );
        assert!(
            lima_item
                .block_reasons
                .iter()
                .any(|r| r.contains("limactl") && r.contains("qemu-img convert -O qcow2")),
            "missing Lima compaction hint: {:?}",
            lima_item.block_reasons
        );

        // Warm scan with clean kernel delta hits both DirSizeCache and KV vm_inspect cache!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id2 = 1usize;
        let rep2 = collect_with_delta_in_home_with_thresholds(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            Some(&clean_delta),
            thresholds,
            &mut id2,
        );
        assert_eq!(rep2.items.len(), rep1.items.len());
        assert_eq!(rep2.total_bytes, rep1.total_bytes);
        assert_eq!(cache.stats(), (2, 2));
    }

    #[test]
    fn vm_storage_discovers_virtual_machines_home_dirs_and_parallels_snapshots_without_double_counting()
    {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");

        // 1. ~/Virtual Machines & ~/Virtual Machines.localized (report-only, deduped if symlinked/in extra)
        let vm1 = home.join("Virtual Machines/Ubuntu.vmwarevm/disk.vmdk");
        let vm2 = home.join("Virtual Machines.localized/Debian.vmwarevm/disk.vmdk");
        for p in [&vm1, &vm2] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, vec![1u8; 2 * 1024 * 1024]).unwrap();
        }

        // 2. ~/Parallels/Windows 11.pvm/Snapshots/*.mem + nested depth-3 .sav, PLUS 600 decoy
        //    Windows Applications stubs (must NOT starve Snapshots/ under VM_INSPECT_MAX_ENTRIES!)
        let pvm = home.join("Parallels/Windows 11.pvm");
        let snaps = pvm.join("Snapshots");
        let nested_snap = snaps.join("{snap-nested}");
        let hdd = pvm.join("Windows 11-0.hdd");
        let win_apps = pvm.join("Windows Applications");
        for d in [&nested_snap, &hdd, &win_apps] {
            std::fs::create_dir_all(d).unwrap();
        }
        for i in 0..600usize {
            let app = win_apps.join(format!("ProxyApp{:03}.app", i));
            std::fs::create_dir_all(&app).unwrap();
            std::fs::write(app.join("stub"), b"x").unwrap();
        }
        let snap_mem_bytes = 2 * 1024 * 1024usize;
        let snap_sav_bytes = 1_500 * 1024usize;
        let hds_bytes = 3 * 1024 * 1024usize;
        let snap_mem = snaps.join("{1111-2222}.mem");
        let snap_sav = nested_snap.join("state.sav");
        let hds_file = hdd.join("Windows 11-0.hdd.0.{3333}.hds");
        std::fs::write(&snap_mem, vec![0xAAu8; snap_mem_bytes]).unwrap();
        std::fs::write(&snap_sav, vec![0xBBu8; snap_sav_bytes]).unwrap();
        std::fs::write(&hds_file, vec![0xCCu8; hds_bytes]).unwrap();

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
            scan_lima: false,
            scan_parallels: true,
            scan_utm: false,
            scan_claude_vm: false,
            scan_docker_vms: Some(false),
            scan_orbstack: Some(false),
            scan_colima: Some(false),
            scan_user_libvirt: Some(false),
            ..Default::default()
        };
        let thresholds = VmInspectThresholds {
            ram_min_bytes: 1024 * 1024,
            disk_min_bytes: 1024 * 1024,
            compact_hint_min_bytes: 10 * 1024 * 1024,
        };

        let now = Utc::now();
        let mut next_id = 1usize;
        let rep = collect_with_delta_in_home_with_thresholds(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            None,
            thresholds,
            &mut next_id,
        );
        assert!(rep.ok);
        assert_eq!(rep.reclaimable_bytes, 0);

        // Both ~/Virtual Machines/Ubuntu.vmwarevm and ~/Virtual Machines.localized/Debian.vmwarevm found!
        let vm_home_items: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "virtual_machines_vm")
            .collect();
        assert_eq!(
            vm_home_items.len(),
            2,
            "expected 2 virtual_machines_vm items, got: {:?}",
            rep.items
        );
        for it in &vm_home_items {
            assert!(!it.eligible);
            assert_eq!(it.action, CollectorAction::Report);
            assert!(matches!(it.prune_op, CollectorPruneOp::None));
        }

        // BOTH Parallels snapshot `.mem` and nested `.sav` surfaced as `vm_suspended_ram`!
        let ram_items: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "vm_suspended_ram")
            .collect();
        assert_eq!(
            ram_items.len(),
            2,
            "expected 2 snapshot RAM items (.mem + nested .sav), got: {:?}",
            rep.items
        );
        let ram_sum: u64 = ram_items.iter().map(|i| i.size_bytes).sum();
        assert_eq!(ram_sum, (snap_mem_bytes + snap_sav_bytes) as u64);
        assert!(ram_items.iter().all(|i| i.label.contains("snapshot")));

        // ZERO double-counting against parent `.pvm`!
        let pvm_item = rep
            .items
            .iter()
            .find(|i| i.kind == "parallels_vm")
            .expect("missing parallels_vm item");
        let raw_pvm_bytes = crate::fs::measure_directory(
            &pvm,
            std::fs::symlink_metadata(&pvm).unwrap().dev(),
        )
        .unwrap()
        .total_bytes;
        assert_eq!(
            pvm_item.size_bytes + ram_sum,
            raw_pvm_bytes,
            "parent .pvm + snapshot RAM items must equal exact total .pvm bytes (zero double-counting)"
        );
    }
}

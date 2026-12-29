use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::CollectorAction;
use crate::detectors::process::ProcessSnapshot;
use crate::planner::explain::format_bytes;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const GIB: u64 = 1024 * 1024 * 1024;
const MAX_BTRFS_JSON_AGE_SECS: i64 = 6 * 3600;
const TMUTIL_CACHE_FILENAME: &str = "fs_health_tmutil_cache.json";
const TMUTIL_CACHE_TTL_SECS: i64 = 120;
const TMUTIL_CACHE_BYPASS_PROCS: &[&str] = &["tmutil"];
#[cfg(target_os = "macos")]
const MACOS_CRYPTEX_MNT_DIR: &str = "/private/var/run/com.apple.security.cryptexd/mnt";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TmutilSnapshotCache {
    cached_at: i64,
    #[serde(default)]
    root_free_bytes: Option<u64>,
    snapshots: Vec<String>,
}

/// Returns `true` if `/` free space changed by strictly more than 1% relative to the
/// cached free-space reading, triggering immediate cache invalidation via `statvfs(2)`.
fn free_space_changed_over_1pct(cached_free: Option<u64>, current_free: Option<u64>) -> bool {
    let (Some(prev), Some(curr)) = (cached_free, current_free) else {
        return false;
    };
    if prev == 0 {
        return curr > 0;
    }
    curr.abs_diff(prev).saturating_mul(100) > prev
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn load_cached_tmutil_snapshots(
    state_dir: &Path,
    now_ts: i64,
    bypass_active: bool,
    current_root_free: Option<u64>,
) -> Option<Vec<String>> {
    if bypass_active {
        return None;
    }
    let cache_path = state_dir.join(TMUTIL_CACHE_FILENAME);
    let raw = std::fs::read_to_string(cache_path).ok()?;
    let parsed: TmutilSnapshotCache = serde_json::from_str(&raw).ok()?;
    let age = now_ts.checked_sub(parsed.cached_at)?;
    if !(0..=TMUTIL_CACHE_TTL_SECS).contains(&age) {
        return None;
    }
    if free_space_changed_over_1pct(parsed.root_free_bytes, current_root_free) {
        return None;
    }
    Some(parsed.snapshots)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn save_cached_tmutil_snapshots(
    state_dir: &Path,
    now_ts: i64,
    snapshots: &[String],
    root_free_bytes: Option<u64>,
) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let payload = TmutilSnapshotCache {
        cached_at: now_ts,
        root_free_bytes,
        snapshots: snapshots.to_vec(),
    };
    let Ok(json) = serde_json::to_string(&payload) else {
        return;
    };
    let target = state_dir.join(TMUTIL_CACHE_FILENAME);
    let tmp = state_dir.join(format!(
        ".{}.tmp.{}",
        TMUTIL_CACHE_FILENAME,
        std::process::id()
    ));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsHealthCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub btrfs_health_json_path: Option<PathBuf>,
    #[serde(default = "default_btrfs_min_unallocated_gib")]
    pub btrfs_min_unallocated_gib: u64,
    #[serde(default = "default_snapshot_min_age_days")]
    pub snapshot_min_age_days: u64,
    #[serde(default = "default_true")]
    pub check_apfs_snapshots: bool,
}

impl Default for FsHealthCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            btrfs_health_json_path: None,
            btrfs_min_unallocated_gib: default_btrfs_min_unallocated_gib(),
            snapshot_min_age_days: default_snapshot_min_age_days(),
            check_apfs_snapshots: default_true(),
        }
    }
}

fn default_btrfs_min_unallocated_gib() -> u64 {
    5
}

fn default_snapshot_min_age_days() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtrfsHealthSnapshotRow {
    pub id: u64,
    pub otime: String, // e.g. "2026-08-27 00:24:21"
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtrfsHealthJson {
    #[serde(default)]
    pub captured_at: Option<String>,
    pub mount_point: String,
    pub device_size_bytes: u64,
    pub device_allocated_bytes: u64,
    pub device_unallocated_bytes: u64,
    pub free_estimated_bytes: u64,
    pub data_allocated_bytes: u64,
    pub data_used_bytes: u64,
    pub metadata_allocated_bytes: u64,
    pub metadata_used_bytes: u64,
    #[serde(default)]
    pub snapshots: Vec<BtrfsHealthSnapshotRow>,
}

/// Strictly read-only collector for filesystem-level health hazards:
/// - Linux btrfs chunk-allocation pressure and aged snapshots (from pre-captured root-telemetry JSON)
/// - macOS APFS local snapshots (`tmutil listlocalsnapshots /`) that can pin freed space
///
/// SECURITY INVARIANT: Always emits `eligible = false`, `action = CollectorAction::Report`,
/// and `prune_op = CollectorPruneOp::None`. Never balances, deletes snapshots, or invokes sudo.
pub fn collect(
    cfg: &FsHealthCollectorConfig,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_impl(cfg, None, now, None, next_id)
}

/// Same as `collect`, additionally caching macOS `tmutil listlocalsnapshots /` output in
/// `<state_dir>/fs_health_tmutil_cache.json` (120s TTL, invalidated immediately if `/` free
/// space changes by >1% via `statvfs(2)` or whenever `tmutil` is running).
pub fn collect_with_state_dir(
    cfg: &FsHealthCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_impl(cfg, state_dir, now, Some(proc_snap), next_id)
}

fn collect_impl(
    cfg: &FsHealthCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: Option<&ProcessSnapshot>,
    next_id: &mut usize,
) -> CollectorReport {
    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut ok = true;

    // 1. Optional pre-captured btrfs health JSON (produced by root telemetry timer).
    if let Some(ref raw_path) = cfg.btrfs_health_json_path {
        let json_path = crate::config::expand_tilde(raw_path);
        match std::fs::symlink_metadata(&json_path) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
                let age_secs = (now.timestamp() - meta.mtime()).abs();
                if age_secs <= MAX_BTRFS_JSON_AGE_SECS {
                    match std::fs::read_to_string(&json_path) {
                        Ok(raw) if !raw.trim().is_empty() => {
                            match evaluate_btrfs_health_json(&raw, cfg, now, next_id) {
                                Ok((mut found, summary)) => {
                                    items.append(&mut found);
                                    details.push(summary);
                                }
                                Err(err) => {
                                    ok = false;
                                    details.push(format!("btrfs_health_parse_err={}", err));
                                }
                            }
                        }
                        Ok(_) => {
                            details.push("btrfs_health_json empty".into());
                        }
                        Err(e) => {
                            ok = false;
                            details.push(format!("btrfs_health_read_err={}", e));
                        }
                    }
                } else {
                    details.push(format!(
                        "btrfs_health_json stale ({}h old)",
                        age_secs / 3600
                    ));
                }
            }
            Ok(_) => {
                details.push("btrfs_health_json refused (symlink or non-regular file)".into());
            }
            Err(_) => {
                details.push("btrfs_health_json unavailable".into());
            }
        }
    }

    // 2. macOS APFS local snapshots (`tmutil listlocalsnapshots /`).
    if cfg!(target_os = "macos") && cfg.check_apfs_snapshots {
        let bypass_active = proc_snap
            .map(|ps| ps.any_process_named(TMUTIL_CACHE_BYPASS_PROCS))
            .unwrap_or(false);
        let current_root_free = crate::fs::volume::statvfs_bytes(Path::new("/"))
            .ok()
            .map(|(_, avail)| avail);
        let cached_snaps = state_dir.and_then(|sd| {
            load_cached_tmutil_snapshots(sd, now.timestamp(), bypass_active, current_root_free)
        });

        let snaps_res: Option<(Vec<String>, bool)> = if let Some(snaps) = cached_snaps {
            Some((snaps, true))
        } else {
            let tmutil_bin = if Path::new("/usr/bin/tmutil").is_file() {
                "/usr/bin/tmutil"
            } else {
                "tmutil"
            };
            match run_cmd_with_timeout(
                tmutil_bin,
                &["listlocalsnapshots", "/"],
                Duration::from_secs(10),
            ) {
                Ok(out) if out.success => {
                    let snaps = parse_tmutil_local_snapshots(&out.stdout);
                    if let Some(sd) = state_dir
                        && !bypass_active
                    {
                        save_cached_tmutil_snapshots(
                            sd,
                            now.timestamp(),
                            &snaps,
                            current_root_free,
                        );
                    }
                    Some((snaps, false))
                }
                Ok(out) => {
                    details.push(format!("tmutil_err={}", out.stderr.trim()));
                    None
                }
                Err(err) => {
                    details.push(format!("tmutil_err={}", err));
                    None
                }
            }
        };

        if let Some((snaps, from_cache)) = snaps_res {
            if from_cache {
                details.push(format!("apfs_local_snapshots={} (cache=hit)", snaps.len()));
            } else {
                details.push(format!("apfs_local_snapshots={}", snaps.len()));
            }
            for snap in snaps {
                let date_arg = extract_tm_snapshot_date(&snap).unwrap_or(snap.as_str());
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "fs_health".into(),
                    kind: "apfs_local_snapshot".into(),
                    label: format!(
                        "APFS local snapshot {} (run `tmutil deletelocalsnapshots {}` if freed disk space is not showing up)",
                        snap, date_arg
                    ),
                    path: Some(PathBuf::from("/")),
                    size_bytes: 0,
                    reclaimable_bytes: 0,
                    idle_hours: None,
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![format!(
                        "report-only: APFS local snapshot may pin freed space; run `tmutil deletelocalsnapshots {}` explicitly if needed",
                        date_arg
                    )],
                });
            }
        }
    }

    // 3. Duplicate macOS Cryptex / MobileAsset Toolchains (zero subprocesses, <0.05 ms).
    #[cfg(target_os = "macos")]
    {
        let cryptex_items = inspect_cryptex_mounts_in(Path::new(MACOS_CRYPTEX_MNT_DIR), next_id);
        if !cryptex_items.is_empty() {
            details.push(format!("duplicate_cryptexes={}", cryptex_items.len()));
            items.extend(cryptex_items);
        }
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();

    CollectorReport {
        name: "fs_health".into(),
        enabled: true,
        ok,
        detail: if details.is_empty() {
            "ok".into()
        } else {
            details.join("; ")
        },
        total_bytes,
        reclaimable_bytes: 0,
        items,
    }
}

/// Pure helper: evaluate pre-captured btrfs health telemetry JSON for chunk-allocation pressure
/// and snapshots older than `cfg.snapshot_min_age_days`.
pub fn evaluate_btrfs_health_json(
    raw: &str,
    cfg: &FsHealthCollectorConfig,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> std::result::Result<(Vec<CollectorItem>, String), String> {
    let health: BtrfsHealthJson = serde_json::from_str(raw.trim())
        .map_err(|e| format!("failed to parse btrfs health json: {}", e))?;

    let mut items = Vec::new();
    let min_unalloc_bytes = cfg.btrfs_min_unallocated_gib.saturating_mul(GIB);

    if health.device_unallocated_bytes < min_unalloc_bytes {
        let slack_bytes = health
            .data_allocated_bytes
            .saturating_sub(health.data_used_bytes);
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "fs_health".into(),
            kind: "btrfs_chunk_pressure".into(),
            label: format!(
                "Btrfs low unallocated space on {} ({} unallocated < {} GiB; {} data chunk slack — run: sudo btrfs balance start -dusage=20 {})",
                health.mount_point,
                format_bytes(health.device_unallocated_bytes),
                cfg.btrfs_min_unallocated_gib,
                format_bytes(slack_bytes),
                health.mount_point
            ),
            path: Some(PathBuf::from(&health.mount_point)),
            size_bytes: slack_bytes,
            reclaimable_bytes: 0,
            idle_hours: None,
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: rebalance btrfs chunks explicitly with `sudo btrfs balance start -dusage=20 {}`",
                health.mount_point
            )],
        });
    }

    let min_age_secs = (cfg.snapshot_min_age_days as i64).saturating_mul(86_400);
    let mut old_snapshot_count = 0usize;

    for snap in &health.snapshots {
        let Some(created_at) = parse_btrfs_otime(&snap.otime) else {
            continue;
        };
        let age_secs = now.timestamp().saturating_sub(created_at.timestamp());
        if age_secs > min_age_secs {
            old_snapshot_count += 1;
            let age_days = (age_secs / 86_400) as u64;
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "fs_health".into(),
                kind: "btrfs_old_snapshot".into(),
                label: format!(
                    "Old btrfs snapshot {} (id={}, age {}d > {}d)",
                    snap.path, snap.id, age_days, cfg.snapshot_min_age_days
                ),
                path: Some(PathBuf::from(&snap.path)),
                size_bytes: 0,
                reclaimable_bytes: 0,
                idle_hours: Some((age_secs as f64) / 3600.0),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: review CoW shared extents before removing old btrfs snapshot with `sudo btrfs subvolume delete`"
                        .into(),
                ],
            });
        }
    }

    let summary = format!(
        "btrfs({}: unalloc={}, free_est={}, snapshots={}, old_snapshots={})",
        health.mount_point,
        format_bytes(health.device_unallocated_bytes),
        format_bytes(health.free_estimated_bytes),
        health.snapshots.len(),
        old_snapshot_count
    );
    Ok((items, summary))
}

/// Pure helper: parse non-OS local snapshot names from `tmutil listlocalsnapshots /` output,
/// skipping headers and Apple's sealed OS root snapshots (`com.apple.os.update-*`).
pub fn parse_tmutil_local_snapshots(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Snapshots for ")
            || trimmed.ends_with(':')
            || trimmed.contains(char::is_whitespace)
        {
            continue;
        }
        if trimmed.starts_with("com.apple.os.update-") {
            continue;
        }
        if trimmed.contains('.') {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn extract_tm_snapshot_date(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("com.apple.TimeMachine.")?;
    let date = rest.strip_suffix(".local").unwrap_or(rest);
    if date.is_empty() { None } else { Some(date) }
}

/// Parse a cryptex mountpoint entry name of the form `<family>-v<version>.<suffix>`
/// (e.g. `com.apple.MobileAsset.MetalToolchain-v27.2.47.0.mb6JXe`), returning
/// `(family, version_str, numeric_version_segments)`.
fn parse_cryptex_mount_name(name: &str) -> Option<(&str, &str, Vec<u64>)> {
    let (family, rest) = name.rsplit_once("-v")?;
    if family.is_empty() || rest.is_empty() {
        return None;
    }
    let (ver_str, suffix) = rest.rsplit_once('.')?;
    if ver_str.is_empty() || suffix.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    for seg in ver_str.split('.') {
        let num = seg.parse::<u64>().ok()?;
        segments.push(num);
    }
    if segments.is_empty() {
        return None;
    }
    Some((family, ver_str, segments))
}

/// Compute `statvfs(2)` used bytes (`total - free`) for a mounted filesystem path.
fn statvfs_used_bytes(path: &Path) -> Option<u64> {
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let free = (stat.f_bfree as u64).saturating_mul(frsize);
    Some(total.saturating_sub(free))
}

#[derive(Debug, Clone)]
struct CryptexMountEntry {
    path: PathBuf,
    version_str: String,
    version_nums: Vec<u64>,
    used_bytes: u64,
}

/// Inspect a macOS Cryptex / MobileAsset mount directory (typically
/// `/private/var/run/com.apple.security.cryptexd/mnt`) for duplicate mounted versions sharing
/// the same `<family>-v<version>.<suffix>` prefix.
///
/// Strictly read-only (`eligible = false`, `CollectorAction::Report`, `CollectorPruneOp::None`):
/// preserves the highest version per family and sums older duplicate version(s) using `statvfs(2)`
/// used bytes (`total - free`) on genuine mountpoints (zero subprocesses, `<0.05 ms`).
pub fn inspect_cryptex_mounts_in(mnt_dir: &Path, next_id: &mut usize) -> Vec<CollectorItem> {
    let Ok(mnt_meta) = std::fs::symlink_metadata(mnt_dir) else {
        return Vec::new();
    };
    if !mnt_meta.is_dir() || mnt_meta.file_type().is_symlink() {
        return Vec::new();
    }
    let parent_dev = mnt_meta.dev();
    let Ok(entries) = std::fs::read_dir(mnt_dir) else {
        return Vec::new();
    };

    let mut families: BTreeMap<String, Vec<CryptexMountEntry>> = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let Some((family, ver_str, ver_nums)) = parse_cryptex_mount_name(&name) else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let used_bytes = if meta.dev() != parent_dev {
            statvfs_used_bytes(&path).unwrap_or(0)
        } else {
            // Non-mountpoint directory (e.g. unmounted leftover or hermetic TempDir test):
            // avoid attributing the host root filesystem's used bytes.
            crate::fs::measure_directory(&path, meta.dev())
                .map(|s| s.total_bytes)
                .unwrap_or(0)
        };
        families
            .entry(family.to_string())
            .or_default()
            .push(CryptexMountEntry {
                path,
                version_str: ver_str.to_string(),
                version_nums: ver_nums,
                used_bytes,
            });
    }

    let mut items = Vec::new();
    for (family, mut mounts) in families {
        if mounts.len() < 2 {
            continue;
        }
        // Highest version first; preserve index 0 and report older duplicates.
        mounts.sort_by(|a, b| {
            b.version_nums
                .cmp(&a.version_nums)
                .then_with(|| b.version_str.cmp(&a.version_str))
                .then_with(|| a.path.cmp(&b.path))
        });
        let latest = &mounts[0];
        let older = &mounts[1..];
        let older_bytes: u64 = older
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.used_bytes));
        let older_vers: Vec<&str> = older.iter().map(|m| m.version_str.as_str()).collect();
        let short_family = family
            .strip_prefix("com.apple.MobileAsset.")
            .unwrap_or(&family);
        let guidance = "inspect/remove older toolchains via `xcodebuild -showComponent MetalToolchain` or `xcrun simctl runtime list`";

        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "fs_health".into(),
            kind: "macos_duplicate_cryptex".into(),
            label: format!(
                "Duplicate macOS Cryptex {} ({} older version(s) [{}], keeping v{}; {}) (report-only)",
                short_family,
                older.len(),
                older_vers.join(", "),
                latest.version_str,
                guidance
            ),
            path: Some(older[0].path.clone()),
            size_bytes: older_bytes,
            reclaimable_bytes: 0,
            idle_hours: None,
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: {} duplicate mounted Cryptex version(s) of {} [{}] alongside v{}; {}",
                older.len(),
                family,
                older_vers.join(", "),
                latest.version_str,
                guidance
            )],
        });
    }

    items
}

fn parse_btrfs_otime(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
        return Some(naive.and_utc());
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S") {
        return Some(naive.and_utc());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn evaluate_btrfs_health_json_flags_chunk_pressure_and_old_snapshots() {
        let raw = r#"{
            "captured_at": "2026-12-29T12:00:00Z",
            "mount_point": "/",
            "device_size_bytes": 1099511627776,
            "device_allocated_bytes": 1097364144128,
            "device_unallocated_bytes": 2147483648,
            "free_estimated_bytes": 214748364800,
            "data_allocated_bytes": 1073741824000,
            "data_used_bytes": 858993459200,
            "metadata_allocated_bytes": 23622320128,
            "metadata_used_bytes": 10737418240,
            "snapshots": [
                {"id": 301, "otime": "2026-08-27 00:24:21", "path": "snapshots/old-win11"},
                {"id": 405, "otime": "2026-12-20 10:00:00", "path": "snapshots/recent-win11"}
            ]
        }"#;

        let cfg = FsHealthCollectorConfig {
            enabled: true,
            btrfs_min_unallocated_gib: 5,
            snapshot_min_age_days: 30,
            ..Default::default()
        };
        let now = DateTime::parse_from_rfc3339("2026-12-29T15:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut next_id = 1usize;

        let (items, summary) = evaluate_btrfs_health_json(raw, &cfg, now, &mut next_id).unwrap();
        assert!(summary.contains("old_snapshots=1"));
        assert_eq!(items.len(), 2);

        let chunk = items
            .iter()
            .find(|i| i.kind == "btrfs_chunk_pressure")
            .expect("missing btrfs_chunk_pressure item");
        assert!(!chunk.eligible);
        assert_eq!(chunk.action, CollectorAction::Report);
        assert!(matches!(chunk.prune_op, CollectorPruneOp::None));
        assert_eq!(chunk.reclaimable_bytes, 0);
        assert_eq!(chunk.size_bytes, 1_073_741_824_000 - 858_993_459_200);
        assert!(
            chunk
                .label
                .contains("sudo btrfs balance start -dusage=20 /")
        );

        let snap = items
            .iter()
            .find(|i| i.kind == "btrfs_old_snapshot")
            .expect("missing btrfs_old_snapshot item");
        assert!(!snap.eligible);
        assert_eq!(snap.action, CollectorAction::Report);
        assert!(matches!(snap.prune_op, CollectorPruneOp::None));
        assert!(snap.label.contains("snapshots/old-win11"));
        assert!(snap.label.contains("id=301"));
        assert!(snap.label.contains("124d"));
    }

    #[test]
    fn evaluate_btrfs_health_json_silent_when_healthy() {
        let raw = r#"{
            "mount_point": "/",
            "device_size_bytes": 1099511627776,
            "device_allocated_bytes": 549755813888,
            "device_unallocated_bytes": 549755813888,
            "free_estimated_bytes": 600000000000,
            "data_allocated_bytes": 536870912000,
            "data_used_bytes": 500000000000,
            "metadata_allocated_bytes": 12884901888,
            "metadata_used_bytes": 6000000000,
            "snapshots": [
                {"id": 500, "otime": "2026-12-25 00:00:00", "path": "snapshots/fresh"}
            ]
        }"#;

        let cfg = FsHealthCollectorConfig::default();
        let now = DateTime::parse_from_rfc3339("2026-12-29T15:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut next_id = 1usize;

        let (items, summary) = evaluate_btrfs_health_json(raw, &cfg, now, &mut next_id).unwrap();
        assert!(items.is_empty());
        assert!(summary.contains("old_snapshots=0"));
    }

    #[test]
    fn parse_tmutil_local_snapshots_skips_header_and_os_updates() {
        let sample = "\
Snapshots for disk /:
com.apple.os.update-B4D9F8E7A6C51234567890
com.apple.TimeMachine.2026-12-28-120000.local
com.apple.TimeMachine.2026-12-29-093015.local
";
        let snaps = parse_tmutil_local_snapshots(sample);
        assert_eq!(
            snaps,
            vec![
                "com.apple.TimeMachine.2026-12-28-120000.local".to_string(),
                "com.apple.TimeMachine.2026-12-29-093015.local".to_string(),
            ]
        );
        assert_eq!(
            extract_tm_snapshot_date(&snaps[0]),
            Some("2026-12-28-120000")
        );
    }

    #[test]
    fn collect_reads_fresh_btrfs_json_and_refuses_symlinks() {
        let tmp = TempDir::new().unwrap();
        let json_path = tmp.path().join("btrfs-health.json");
        std::fs::write(
            &json_path,
            r#"{
                "mount_point": "/",
                "device_size_bytes": 100000000000,
                "device_allocated_bytes": 99000000000,
                "device_unallocated_bytes": 1000000000,
                "free_estimated_bytes": 20000000000,
                "data_allocated_bytes": 95000000000,
                "data_used_bytes": 75000000000,
                "metadata_allocated_bytes": 4000000000,
                "metadata_used_bytes": 2000000000,
                "snapshots": []
            }"#,
        )
        .unwrap();

        let now = Utc::now();
        let mut next_id = 1usize;
        let cfg = FsHealthCollectorConfig {
            enabled: true,
            btrfs_health_json_path: Some(json_path.clone()),
            btrfs_min_unallocated_gib: 5,
            snapshot_min_age_days: 30,
            check_apfs_snapshots: false,
        };
        let rep = collect(&cfg, now, &mut next_id);
        assert!(rep.ok);
        assert_eq!(rep.items.len(), 1);
        assert_eq!(rep.items[0].kind, "btrfs_chunk_pressure");

        // Symlinked JSON path MUST be refused.
        let sym = tmp.path().join("sym.json");
        std::os::unix::fs::symlink(&json_path, &sym).unwrap();
        let sym_cfg = FsHealthCollectorConfig {
            btrfs_health_json_path: Some(sym),
            ..cfg
        };
        let rep_sym = collect(&sym_cfg, now, &mut next_id);
        assert!(rep_sym.items.is_empty());
        assert!(rep_sym.detail.contains("refused"));
    }

    #[test]
    fn tmutil_snapshot_cache_hits_expires_invalidates_on_free_space_delta_and_bypasses_procs() {
        use std::collections::HashSet;

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path();
        let snaps = vec!["com.apple.TimeMachine.2026-12-29-120000.local".to_string()];
        let t0 = 1_800_000_000i64;
        let base_free = 100 * GIB;
        save_cached_tmutil_snapshots(state_dir, t0, &snaps, Some(base_free));

        // Hit within 120s TTL when idle and free space drifted <= 1% (0.5 GiB = 0.5%).
        assert_eq!(
            load_cached_tmutil_snapshots(
                state_dir,
                t0 + 60,
                false,
                Some(base_free - 512 * 1024 * 1024)
            ),
            Some(snaps.clone())
        );

        // Immediate invalidation when `/` free space changed by > 1% (2 GiB = 2%).
        assert!(
            load_cached_tmutil_snapshots(state_dir, t0 + 5, false, Some(base_free - 2 * GIB))
                .is_none(),
            "free-space change >1% must immediately invalidate fs_health cache"
        );
        assert!(
            load_cached_tmutil_snapshots(state_dir, t0 + 5, false, Some(base_free + 2 * GIB))
                .is_none(),
            "free-space increase >1% must immediately invalidate fs_health cache"
        );

        // Miss after TTL (> 120s).
        assert!(
            load_cached_tmutil_snapshots(state_dir, t0 + 121, false, Some(base_free)).is_none()
        );

        // Bypassed ONLY when `tmutil` is active (idle resident `backupd` must NOT bypass cache!).
        assert_eq!(TMUTIL_CACHE_BYPASS_PROCS, &["tmutil"]);
        let mut tmutil_comms = HashSet::new();
        tmutil_comms.insert("tmutil".to_string());
        let tmutil_snap = ProcessSnapshot {
            healthy: true,
            detail: "busy".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: tmutil_comms,
        };
        assert!(tmutil_snap.any_process_named(TMUTIL_CACHE_BYPASS_PROCS));
        assert!(
            load_cached_tmutil_snapshots(
                state_dir,
                t0 + 10,
                tmutil_snap.any_process_named(TMUTIL_CACHE_BYPASS_PROCS),
                Some(base_free),
            )
            .is_none()
        );

        // Resident idle `backupd` must still hit cache within TTL when free space is unchanged.
        let mut backupd_comms = HashSet::new();
        backupd_comms.insert("backupd".to_string());
        let backupd_snap = ProcessSnapshot {
            healthy: true,
            detail: "idle backupd".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: backupd_comms,
        };
        assert!(!backupd_snap.any_process_named(TMUTIL_CACHE_BYPASS_PROCS));
        assert_eq!(
            load_cached_tmutil_snapshots(
                state_dir,
                t0 + 10,
                backupd_snap.any_process_named(TMUTIL_CACHE_BYPASS_PROCS),
                Some(base_free),
            ),
            Some(snaps)
        );
    }

    #[test]
    fn inspect_cryptex_mounts_in_detects_duplicate_metal_toolchain_cryptexes_report_only() {
        let tmp = TempDir::new().unwrap();
        let mnt = tmp.path();

        // Duplicate MetalToolchainCryptex family (3 versions: 27.2.47.0, 27.3.47.0, 27.10.1.0).
        // Highest version `27.10.1.0` MUST be preserved (numeric comparison: 10 > 3 > 2)!
        let old1 = mnt.join("com.apple.MobileAsset.MetalToolchain-v27.2.47.0.mb6JXe");
        let old2 = mnt.join("com.apple.MobileAsset.MetalToolchain-v27.3.47.0.mN2ugz");
        let newest = mnt.join("com.apple.MobileAsset.MetalToolchain-v27.10.1.0.aBcDeF");
        // Single-version family (must NOT be flagged).
        let single = mnt.join("com.apple.MobileAsset.iOSSimulatorRuntime-v22.4.0.xYz123");
        // Non-versioned entry (must be ignored).
        let other = mnt.join("com.apple.cryptex.os");

        for dir in [&old1, &old2, &newest, &single, &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(old1.join("Metal.dmg"), vec![1u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(old2.join("Metal.dmg"), vec![2u8; 3 * 1024 * 1024]).unwrap();
        std::fs::write(newest.join("Metal.dmg"), vec![3u8; 5 * 1024 * 1024]).unwrap();
        std::fs::write(single.join("Sim.dmg"), vec![4u8; 4 * 1024 * 1024]).unwrap();

        let mut next_id = 1usize;
        let items = inspect_cryptex_mounts_in(mnt, &mut next_id);
        assert_eq!(items.len(), 1, "expected only 1 duplicate family: {:?}", items);

        let item = &items[0];
        assert_eq!(item.kind, "macos_duplicate_cryptex");
        assert!(!item.eligible);
        assert_eq!(item.action, CollectorAction::Report);
        assert!(matches!(item.prune_op, CollectorPruneOp::None));
        assert_eq!(item.reclaimable_bytes, 0);
        // Sum of the 2 older versions ONLY (2 MiB + 3 MiB = 5 MiB), excluding newest (5 MiB) and single (4 MiB)!
        assert_eq!(item.size_bytes, 5 * 1024 * 1024);
        assert!(item.label.contains("27.2.47.0"));
        assert!(item.label.contains("27.3.47.0"));
        assert!(item.label.contains("keeping v27.10.1.0"));
        assert!(item.label.contains("xcodebuild -showComponent MetalToolchain"));
        assert!(item.label.contains("xcrun simctl runtime list"));

        // Direct statvfs_used_bytes helper returns Some on valid filesystem paths.
        assert!(statvfs_used_bytes(mnt).is_some());
    }
}

use crate::config::{Policy, RadarConfig};
use crate::detectors::ActivityState;
use crate::detectors::t3::T3Snapshot;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path,
    measure_directory_cached_with_delta, sanitize_basename,
};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use jwalk::rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Hard-coded personal/system directory names that `wsgc radar` NEVER flags.
const PERSONAL_EXCLUDES: &[&str] = &[
    "Downloads",
    "Documents",
    "Desktop",
    "Pictures",
    "Movies",
    "Music",
    "Library",
    "Applications",
    "Public",
    ".ssh",
    ".gnupg",
    ".Trash",
    ".t3",
    ".cache",
];

/// Immediate child directory names inspected (best-effort via `DirSizeCache`) for
/// `RadarEntry::regenerable_hint_bytes` on already-discovered `>= min_bytes` entries.
const RADAR_REGENERABLE_CHILDREN: &[&str] = &[
    "target",
    "node_modules",
    ".venv",
    "venv",
    ".build",
    "build",
    ".next",
    ".gradle",
    "zig-out",
    ".zig-cache",
    ".codex-worktrees",
    ".claude",
    ".mypy_cache",
    ".pytest_cache",
    "cmake-build-release",
    "cmake-build-debug",
];

const RADAR_ZONE_CACHE_SCHEMA: u32 = 2;

/// Minimum size (512 MiB) for sub-threshold directories held in the internal cluster pool
/// so clusters of 1-4 GiB clones surface cleanly without polluting `RadarReport.entries`.
const CLUSTER_POOL_MIN_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRadarZone {
    schema: u32,
    zone_dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    cached_at: i64,
    summary: RadarZoneSummary,
    entries: Vec<RadarEntry>,
    #[serde(default)]
    cluster_pool: Vec<RadarEntry>,
}

fn build_zone_cache_key(
    zone: &crate::config::RadarZoneConfig,
    min_size_gib: u64,
    known_paths: &[PathBuf],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(zone.name.as_bytes());
    hasher.update(b"\0");
    hasher.update(zone.path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(&zone.max_depth.to_le_bytes());
    hasher.update(&min_size_gib.to_le_bytes());
    for ex in &zone.exclude {
        hasher.update(ex.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"\xff");
    let mut sorted_known: Vec<&PathBuf> = known_paths.iter().collect();
    sorted_known.sort();
    sorted_known.dedup();
    for kp in sorted_known {
        hasher.update(kp.to_string_lossy().as_bytes());
        hasher.update(b"\0");
    }
    let hex = hasher.finalize().to_hex();
    format!("radar_zone:{}:{}", zone.path.display(), &hex.as_str()[..16])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarEntry {
    pub id: String,
    pub zone: String,
    pub path: PathBuf,
    pub sanitized_name: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub idle_hours: f64,
    pub is_git_repo: bool,
    pub has_worktrees: bool,
    pub has_cachedir_tag: bool,
    pub t3_state: String,
    pub t3_detail: String,
    pub markers: Vec<String>,
    pub top_extensions: Vec<(String, u64)>,
    #[serde(default)]
    pub is_dated_backup: bool,
    #[serde(default)]
    pub regenerable_hint_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarZoneSummary {
    pub name: String,
    pub path: PathBuf,
    pub total_unmanaged_bytes: u64,
    pub item_count: usize,
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarCluster {
    pub id: String,
    pub zone: String,
    pub parent_dir: PathBuf,
    pub cluster_key: String,
    pub member_count: usize,
    pub total_bytes: u64,
    pub older_reclaimable_hint_bytes: u64,
    pub keep_latest: usize,
    pub newest_member: PathBuf,
    pub older_members: Vec<PathBuf>,
    #[serde(default)]
    pub cow_dedup_hint: Option<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RadarReport {
    pub enabled: bool,
    pub min_size_gib: u64,
    pub zones: Vec<RadarZoneSummary>,
    pub entries: Vec<RadarEntry>,
    #[serde(default)]
    pub clusters: Vec<RadarCluster>,
}

/// Top-down read-only unmanaged bloat radar (uses incremental `DirSizeCache` for cold dirs).
///
/// Scans configured non-personal watch zones (e.g. `$HOME` excluding personal folders,
/// `/srv/share`, `/var/lib/fpga-build`) to surface directories `>= min_size_gib` that are
/// NOT already covered by a configured `root` or `collector` path. Strictly read-only.
pub fn scan_radar(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    covered_paths: &[PathBuf],
) -> RadarReport {
    scan_radar_cached(policy, now, t3_snap, covered_paths, true)
}

/// Top-down read-only unmanaged bloat radar with parallel zone-directory measurement
/// and optional incremental SQLite directory-size caching for untouched directories.
///
/// - When `use_dir_cache` is true, directories untouched for >= `RADAR_DIR_CACHE_STABLE_SECS`
///   (1 hour, within 6h TTL and with matching `(dev, top_mtime, top_ctime)`) are served from
///   `dir_cache.sqlite` without re-walking disk; active directories (< 1h) are ALWAYS measured live.
/// - Candidate directories across zones are measured in parallel via Rayon (`par_iter`),
///   then sorted deterministically and assigned `rad_0001..` after measurement.
pub fn scan_radar_cached(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    covered_paths: &[PathBuf],
    use_dir_cache: bool,
) -> RadarReport {
    let cfg: &RadarConfig = &policy.radar;
    if !cfg.enabled || cfg.zones.is_empty() {
        return RadarReport {
            enabled: cfg.enabled,
            min_size_gib: cfg.min_size_gib,
            zones: Vec::new(),
            entries: Vec::new(),
            clusters: Vec::new(),
        };
    }

    let dir_cache = if use_dir_cache {
        DirSizeCache::open_optional(&policy.state_dir)
    } else {
        None
    };

    let report = scan_radar_with_cache(policy, now, t3_snap, covered_paths, dir_cache.as_ref());

    if let Some(ref cache) = dir_cache {
        let _ = cache.prune_stale(now.timestamp());
        cache.flush();
    }

    report
}

/// Top-down read-only unmanaged bloat radar accepting a shared `DirSizeCache` reference.
///
/// Uses `RADAR_DIR_CACHE_STABLE_SECS` (1h stability) and `RADAR_DIR_CACHE_TTL_SECS` (6h TTL)
/// for strictly read-only accounting so untouched subdirs inside large watch zones hit SQLite
/// in O(1) while active directories (< 1h modified) are always measured live.
pub fn scan_radar_with_cache(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    covered_paths: &[PathBuf],
    dir_cache: Option<&DirSizeCache>,
) -> RadarReport {
    scan_radar_with_delta(policy, now, t3_snap, covered_paths, dir_cache, None)
}

/// Top-down read-only unmanaged bloat radar accepting a shared `DirSizeCache` and
/// optional kernel `FsChangeDelta` (`FSEvents` / `fanotify`) for O(1) clean subtree hits.
pub fn scan_radar_with_delta(
    policy: &Policy,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    covered_paths: &[PathBuf],
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> RadarReport {
    let cfg: &RadarConfig = &policy.radar;
    if !cfg.enabled || cfg.zones.is_empty() {
        return RadarReport {
            enabled: cfg.enabled,
            min_size_gib: cfg.min_size_gib,
            zones: Vec::new(),
            entries: Vec::new(),
            clusters: Vec::new(),
        };
    }

    let min_bytes = cfg.min_size_gib * 1024 * 1024 * 1024;
    let now_ts = now.timestamp();

    let mut known_paths: Vec<PathBuf> = covered_paths.to_vec();
    for r in policy.roots.values() {
        known_paths.push(r.path.clone());
    }

    let mut zone_summaries: Vec<RadarZoneSummary> = Vec::with_capacity(cfg.zones.len());
    let mut cached_entries: Vec<RadarEntry> = Vec::new();
    let mut cached_cluster_pool: Vec<RadarEntry> = Vec::new();
    let mut work_items: Vec<(usize, String, PathBuf)> = Vec::new();
    let mut zones_to_cache: Vec<(usize, String, u64, i64, i64)> = Vec::new();

    for zone in &cfg.zones {
        if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(&zone.path) {
            zone_summaries.push(RadarZoneSummary {
                name: zone.name.clone(),
                path: zone.path.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: Some(format!("skipped network/non-local zone: {}", reason)),
            });
            continue;
        }
        if crate::fs::macos_tcc_skip_path(&zone.path) {
            zone_summaries.push(RadarZoneSummary {
                name: zone.name.clone(),
                path: zone.path.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: Some(
                    "skipped macOS TCC-protected zone (grant Full Disk Access to /Applications/WSGC.app)"
                        .into(),
                ),
            });
            continue;
        }
        let Ok(base_meta) = std::fs::symlink_metadata(&zone.path) else {
            zone_summaries.push(RadarZoneSummary {
                name: zone.name.clone(),
                path: zone.path.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: Some("zone directory does not exist".into()),
            });
            continue;
        };
        if base_meta.file_type().is_symlink() {
            zone_summaries.push(RadarZoneSummary {
                name: zone.name.clone(),
                path: zone.path.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: Some("zone path is a symlink".into()),
            });
            continue;
        }
        if !base_meta.is_dir() {
            zone_summaries.push(RadarZoneSummary {
                name: zone.name.clone(),
                path: zone.path.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: Some("zone directory does not exist".into()),
            });
            continue;
        }

        let zone_dev = base_meta.dev();
        let zone_mtime = base_meta.mtime();
        let zone_ctime = base_meta.ctime();
        let zone_cache_key = build_zone_cache_key(zone, cfg.min_size_gib, &known_paths);
        let zone_delta_clean = delta
            .map(|d| d.is_subtree_clean(&zone.path) && !d.requires_meta_check_for(&zone.path))
            .unwrap_or(false);

        // Whole-zone delta cache fast path: when kernel FSEvents/fanotify proves the entire
        // zone subtree is untouched, serve the whole zone summary + entries from in-memory KV
        // cache with ZERO readdir/stat syscalls on zone children, while refreshing live T3
        // state in-memory!
        if zone_delta_clean
            && let Some(dc) = dir_cache
            && let Some(raw_json) = dc.get_kv(&zone_cache_key, RADAR_DIR_CACHE_TTL_SECS, now_ts)
            && let Ok(cached) = serde_json::from_str::<CachedRadarZone>(&raw_json)
            && cached.schema == RADAR_ZONE_CACHE_SCHEMA
            && cached.zone_dev == zone_dev
            && cached.top_mtime == zone_mtime
            && cached.top_ctime == zone_ctime
        {
            let elapsed_hours = (now_ts.saturating_sub(cached.cached_at) as f64) / 3600.0;
            zone_summaries.push(cached.summary);
            for mut entry in cached.entries {
                entry.idle_hours += elapsed_hours;
                let tv = t3_snap.check_path(&entry.path, false);
                entry.t3_state = match tv.state {
                    ActivityState::Active => "active",
                    ActivityState::Idle => "idle",
                    ActivityState::Unknown => "unknown",
                }
                .to_string();
                entry.t3_detail = tv.reason;
                cached_entries.push(entry);
            }
            for mut pool_entry in cached.cluster_pool {
                pool_entry.idle_hours += elapsed_hours;
                cached_cluster_pool.push(pool_entry);
            }
            continue;
        }

        let summary_idx = zone_summaries.len();
        zone_summaries.push(RadarZoneSummary {
            name: zone.name.clone(),
            path: zone.path.clone(),
            total_unmanaged_bytes: 0,
            item_count: 0,
            skipped_reason: None,
        });
        zones_to_cache.push((summary_idx, zone_cache_key, zone_dev, zone_mtime, zone_ctime));

        let excludes = build_zone_excludes(&zone.exclude);
        let depth = zone.max_depth.clamp(1, 3);

        let mut zone_candidates: Vec<PathBuf> = Vec::new();
        collect_zone_dirs(
            &zone.path,
            zone_dev,
            depth,
            1,
            &excludes,
            &known_paths,
            &mut zone_candidates,
        );
        for dir in zone_candidates {
            work_items.push((summary_idx, zone.name.clone(), dir));
        }
    }

    let pool_floor_bytes = min_bytes.min(CLUSTER_POOL_MIN_BYTES);

    let measure_one = |(summary_idx, zone_name, dir): &(usize, String, PathBuf)| -> Option<(usize, bool, RadarEntry)> {
        let meta = std::fs::symlink_metadata(dir).ok()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return None;
        }
        let stats = measure_directory_cached_with_delta(
            dir_cache,
            dir,
            meta.dev(),
            now_ts,
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            delta,
        )
        .ok()?;
        if stats.total_bytes < pool_floor_bytes {
            return None;
        }
        let is_above_min = stats.total_bytes >= min_bytes;

        let idle_hours = ((now_ts - stats.newest_mtime_secs).max(0) as f64) / 3600.0;

        let mut exts: Vec<(String, u64)> = stats.extension_bytes.into_iter().collect();
        exts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exts.truncate(5);

        let mut markers = stats.markers;
        markers.sort();

        if !is_above_min {
            // Sub-threshold cluster-pool entry (512 MiB <= size < min_bytes): zero extra stat/walk!
            return Some((
                *summary_idx,
                false,
                RadarEntry {
                    id: String::new(),
                    zone: zone_name.clone(),
                    path: dir.clone(),
                    sanitized_name: sanitize_basename(dir),
                    size_bytes: stats.total_bytes,
                    file_count: stats.file_count,
                    idle_hours,
                    is_git_repo: false,
                    has_worktrees: false,
                    has_cachedir_tag: false,
                    t3_state: "idle".into(),
                    t3_detail: String::new(),
                    markers,
                    top_extensions: exts,
                    is_dated_backup: is_dated_backup_dir(dir),
                    regenerable_hint_bytes: 0,
                },
            ));
        }

        let tv = t3_snap.check_path(dir, false);
        let t3_state = match tv.state {
            ActivityState::Active => "active",
            ActivityState::Idle => "idle",
            ActivityState::Unknown => "unknown",
        }
        .to_string();

        let is_git_repo = dir.join(".git").exists();
        let has_worktrees = dir.join(".codex-worktrees").is_dir()
            || dir.join(".worktrees").is_dir()
            || dir.join(".claude/worktrees").is_dir()
            || dir.join(".claude-worktrees").is_dir()
            || dir.join(".codex/worktrees").is_dir()
            || dir.join(".agent-worktrees").is_dir();
        let has_cachedir_tag = dir.join("CACHEDIR.TAG").is_file();
        let is_dated_backup = is_dated_backup_dir(dir);

        let expected_dev = meta.dev();
        let mut regenerable_hint_bytes = 0u64;
        for child_name in RADAR_REGENERABLE_CHILDREN {
            let child = dir.join(child_name);
            if let Ok(cmeta) = std::fs::symlink_metadata(&child)
                && cmeta.is_dir()
                && !cmeta.file_type().is_symlink()
                && cmeta.dev() == expected_dev
                && !is_hard_denied_path(&child)
                && let Ok(cstats) = measure_directory_cached_with_delta(
                    dir_cache,
                    &child,
                    expected_dev,
                    now_ts,
                    RADAR_DIR_CACHE_STABLE_SECS,
                    RADAR_DIR_CACHE_TTL_SECS,
                    delta,
                )
            {
                regenerable_hint_bytes = regenerable_hint_bytes.saturating_add(cstats.total_bytes);
            }
        }
        regenerable_hint_bytes = regenerable_hint_bytes.min(stats.total_bytes);

        Some((
            *summary_idx,
            true,
            RadarEntry {
                id: String::new(),
                zone: zone_name.clone(),
                path: dir.clone(),
                sanitized_name: sanitize_basename(dir),
                size_bytes: stats.total_bytes,
                file_count: stats.file_count,
                idle_hours,
                is_git_repo,
                has_worktrees,
                has_cachedir_tag,
                t3_state,
                t3_detail: tv.reason,
                markers,
                top_extensions: exts,
                is_dated_backup,
                regenerable_hint_bytes,
            },
        ))
    };

    // Measure in parallel via Rayon when multiple candidate dirs exist; for a single dir,
    // run on the caller thread so `jwalk` / recursive caching can use the full Rayon pool.
    let measured: Vec<(usize, bool, RadarEntry)> = if work_items.len() > 1 {
        work_items.par_iter().filter_map(measure_one).collect()
    } else {
        work_items.iter().filter_map(measure_one).collect()
    };

    let mut entries = Vec::with_capacity(cached_entries.len() + measured.len());
    entries.extend(cached_entries);
    let mut cluster_pool = Vec::with_capacity(cached_cluster_pool.len());
    cluster_pool.extend(cached_cluster_pool);
    let mut per_zone_measured: BTreeMap<usize, Vec<RadarEntry>> = BTreeMap::new();
    let mut per_zone_pool: BTreeMap<usize, Vec<RadarEntry>> = BTreeMap::new();
    for (summary_idx, is_above_min, entry) in measured {
        if is_above_min {
            let z = &mut zone_summaries[summary_idx];
            z.total_unmanaged_bytes = z.total_unmanaged_bytes.saturating_add(entry.size_bytes);
            z.item_count += 1;
            per_zone_measured
                .entry(summary_idx)
                .or_default()
                .push(entry.clone());
            entries.push(entry);
        } else {
            per_zone_pool
                .entry(summary_idx)
                .or_default()
                .push(entry.clone());
            cluster_pool.push(entry);
        }
    }

    // Persist newly scanned zones (including sub-threshold `cluster_pool`) into `dir_cache`'s
    // KV store so subsequent delta-clean scans return the entire zone in <0.2ms with zero disk I/O.
    if let Some(dc) = dir_cache {
        for (summary_idx, key, zone_dev, top_mtime, top_ctime) in zones_to_cache {
            let zone_entries = per_zone_measured.remove(&summary_idx).unwrap_or_default();
            let zone_pool = per_zone_pool.remove(&summary_idx).unwrap_or_default();
            let payload = CachedRadarZone {
                schema: RADAR_ZONE_CACHE_SCHEMA,
                zone_dev,
                top_mtime,
                top_ctime,
                cached_at: now_ts,
                summary: zone_summaries[summary_idx].clone(),
                entries: zone_entries,
                cluster_pool: zone_pool,
            };
            if let Ok(json) = serde_json::to_string(&payload) {
                dc.put_kv(&key, json, now_ts);
            }
        }
    }

    entries.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    // Assign deterministic rad_0001.. IDs strictly AFTER parallel measurement & sorting.
    for (idx, entry) in entries.iter_mut().enumerate() {
        entry.id = format!("rad_{:04}", idx + 1);
    }

    let clusters = if cluster_pool.is_empty() {
        build_radar_clusters(&entries)
    } else {
        let mut all_for_clustering = Vec::with_capacity(entries.len() + cluster_pool.len());
        all_for_clustering.extend(entries.iter().cloned());
        all_for_clustering.extend(cluster_pool);
        build_radar_clusters(&all_for_clustering)
    };

    RadarReport {
        enabled: true,
        min_size_gib: cfg.min_size_gib,
        zones: zone_summaries,
        entries,
        clusters,
    }
}

fn path_overlaps_covered(path: &Path, covered_paths: &[PathBuf]) -> bool {
    covered_paths.iter().any(|k| {
        k != Path::new("/") && (path == k.as_path() || path.starts_with(k) || k.starts_with(path))
    })
}

fn format_cluster_recommendation(
    keep_latest: usize,
    newest_member: &Path,
    older_count: usize,
    older_reclaimable_hint_bytes: u64,
    parent_dir: &Path,
) -> String {
    let newest_name = newest_member
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| newest_member.display().to_string());
    let older_gib = older_reclaimable_hint_bytes as f64 / (CLUSTER_GIB as f64);
    format!(
        "keep latest {} ({}); review/archive {} older sibling dir(s) (~{:.1} GiB) under {}",
        keep_latest,
        newest_name,
        older_count,
        older_gib,
        parent_dir.display()
    )
}

/// Strip any radar entries overlapping `covered_paths` (e.g. non-dedup collector paths discovered
/// concurrently with `scan_radar_with_cache`), then recompute per-zone totals/item counts,
/// assign deterministic `rad_0001..` IDs, and filter/recompute sibling `clusters` purely in-memory
/// while preserving sub-threshold clusters whose members are not covered.
pub fn filter_radar_covered_paths(report: &mut RadarReport, covered_paths: &[PathBuf]) {
    if !report.enabled {
        return;
    }

    let had_existing_clusters = !report.clusters.is_empty();
    let entry_sizes: HashMap<PathBuf, u64> = if had_existing_clusters && !covered_paths.is_empty() {
        report
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.size_bytes))
            .collect()
    } else {
        HashMap::new()
    };

    if !covered_paths.is_empty() {
        report
            .entries
            .retain(|entry| !path_overlaps_covered(&entry.path, covered_paths));

        report.entries.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        for (idx, entry) in report.entries.iter_mut().enumerate() {
            entry.id = format!("rad_{:04}", idx + 1);
        }

        for zone in &mut report.zones {
            if zone.skipped_reason.is_some() {
                continue;
            }
            let mut total_bytes = 0u64;
            let mut count = 0usize;
            for entry in &report.entries {
                if entry.zone == zone.name {
                    total_bytes = total_bytes.saturating_add(entry.size_bytes);
                    count += 1;
                }
            }
            zone.total_unmanaged_bytes = total_bytes;
            zone.item_count = count;
        }
    }

    if !had_existing_clusters {
        report.clusters = build_radar_clusters(&report.entries);
        return;
    }

    if covered_paths.is_empty() {
        return;
    }

    let mut filtered_clusters = Vec::with_capacity(report.clusters.len());
    for mut cluster in std::mem::take(&mut report.clusters) {
        // Drop the entire cluster if a covered path equals or contains its `parent_dir`.
        if covered_paths
            .iter()
            .any(|k| k != Path::new("/") && (cluster.parent_dir == *k || cluster.parent_dir.starts_with(k)))
        {
            continue;
        }

        let avg_member_bytes = cluster.total_bytes / (cluster.member_count.max(1) as u64);
        let newest_covered = path_overlaps_covered(&cluster.newest_member, covered_paths);
        let mut kept_older = Vec::with_capacity(cluster.older_members.len());
        let mut dropped_older = Vec::new();
        for m in cluster.older_members {
            if path_overlaps_covered(&m, covered_paths) {
                dropped_older.push(m);
            } else {
                kept_older.push(m);
            }
        }

        if !newest_covered && dropped_older.is_empty() {
            cluster.older_members = kept_older;
            filtered_clusters.push(cluster);
            continue;
        }

        let removed_count = usize::from(newest_covered) + dropped_older.len();
        let new_member_count = cluster.member_count.saturating_sub(removed_count);
        if new_member_count < 2 {
            continue;
        }

        let mut removed_total_bytes = 0u64;
        if newest_covered {
            removed_total_bytes = removed_total_bytes.saturating_add(
                entry_sizes
                    .get(&cluster.newest_member)
                    .copied()
                    .unwrap_or(avg_member_bytes),
            );
        }
        let mut removed_older_bytes = 0u64;
        for d in &dropped_older {
            let sz = entry_sizes.get(d).copied().unwrap_or(avg_member_bytes);
            removed_total_bytes = removed_total_bytes.saturating_add(sz);
            removed_older_bytes = removed_older_bytes.saturating_add(sz);
        }

        cluster.total_bytes = cluster.total_bytes.saturating_sub(removed_total_bytes);
        cluster.older_reclaimable_hint_bytes = cluster
            .older_reclaimable_hint_bytes
            .saturating_sub(removed_older_bytes)
            .min(cluster.total_bytes);

        if newest_covered {
            if kept_older.is_empty() {
                continue;
            }
            let promoted = kept_older.remove(0);
            let promoted_sz = entry_sizes
                .get(&promoted)
                .copied()
                .unwrap_or(avg_member_bytes);
            cluster.newest_member = promoted;
            cluster.older_reclaimable_hint_bytes = cluster
                .older_reclaimable_hint_bytes
                .saturating_sub(promoted_sz);
        }

        if kept_older.is_empty() {
            continue;
        }
        cluster.member_count = new_member_count;
        cluster.keep_latest = if new_member_count >= 5 { 2 } else { 1 };
        cluster.older_members = kept_older;
        cluster.recommendation = format_cluster_recommendation(
            cluster.keep_latest,
            &cluster.newest_member,
            cluster.older_members.len(),
            cluster.older_reclaimable_hint_bytes,
            &cluster.parent_dir,
        );
        filtered_clusters.push(cluster);
    }

    filtered_clusters.sort_by(|a, b| {
        b.older_reclaimable_hint_bytes
            .cmp(&a.older_reclaimable_hint_bytes)
            .then_with(|| b.total_bytes.cmp(&a.total_bytes))
            .then_with(|| a.parent_dir.cmp(&b.parent_dir))
            .then_with(|| a.cluster_key.cmp(&b.cluster_key))
    });
    for (idx, cluster) in filtered_clusters.iter_mut().enumerate() {
        cluster.id = format!("clu_{:04}", idx + 1);
    }
    report.clusters = filtered_clusters;
}

const CLUSTER_GIB: u64 = 1024 * 1024 * 1024;
const CLUSTER_TWO_ENTRY_MIN_BYTES: u64 = 2 * CLUSTER_GIB;
const CLUSTER_THREE_ENTRY_MIN_BYTES: u64 = CLUSTER_GIB;
const CLUSTER_SUFFIX_MIN_BYTES: u64 = 2 * CLUSTER_GIB;
const CLUSTER_STRUCTURAL_TWIN_MIN_BYTES: u64 = 3 * CLUSTER_GIB;
const CLUSTER_STRUCTURAL_TWIN_MIN_IDLE_HOURS: f64 = 30.0 * 24.0;
const CLUSTER_COW_DEDUP_MIN_BYTES: u64 = 2 * CLUSTER_GIB;

const KNOWN_CLUSTER_SUFFIXES: &[&str] = &[
    "-verify", "_verify", "-backup", "_backup", "-old", "_old", "-tmp", "_tmp", "-run", "_run",
    "-test", "_test",
];

const COW_DEDUP_BINARY_EXTS: &[&str] = &[
    ".img",
    ".bin",
    ".safetensors",
    ".wav",
    ".mov",
    ".raw",
    ".gguf",
    ".ckpt",
    ".hds",
];

const KNOWN_CLUSTER_VARIANT_KEYWORDS: &[&str] = &[
    "live", "nat", "run", "runs", "nightly", "eval", "bench", "exp", "trial", "test", "stage",
    "staging", "prod", "dev", "backup", "bak", "old", "copy", "clone", "ci", "work",
];

fn is_run_pool_parent(parent_dir: &Path) -> bool {
    let Some(name) = parent_dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "runs" | "work" | "experiments" | "trials" | "benchmarks" | "corpus-work"
    ) || lower.ends_with("-runs")
        || lower.ends_with("_runs")
        || lower.ends_with("-ci")
        || lower.ends_with("_ci")
        || lower.ends_with("-work")
        || lower.ends_with("_work")
        || lower.starts_with("padlane-")
        || lower.starts_with("padlane_")
}

fn is_known_variant_token(tok: &str, is_last: bool) -> bool {
    if tok.is_empty() {
        return false;
    }
    // Pure digits (e.g. `01`, `02`, `2026`, `20261225`).
    if tok.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // `v\d+` or `r\d+` (e.g. `v1`, `v2`, `r01`).
    if tok.len() >= 2
        && (tok.starts_with('v') || tok.starts_with('r'))
        && tok[1..].bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    // Year-prefixed token `20\d\d...` (e.g. `2026q1`, `2026a`).
    if tok.len() >= 4
        && tok.starts_with("20")
        && tok.as_bytes()[2].is_ascii_digit()
        && tok.as_bytes()[3].is_ascii_digit()
    {
        return true;
    }
    // Known run/env/variant keyword (exact or keyword + digits, e.g. `live`, `nat66`, `run01`).
    for kw in KNOWN_CLUSTER_VARIANT_KEYWORDS {
        if tok == *kw
            || (tok.starts_with(kw) && tok[kw.len()..].bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    // Single-letter variant suffix as final token (e.g. `exp_a`, `exp_b`).
    if is_last && tok.len() == 1 && tok.as_bytes()[0].is_ascii_lowercase() {
        return true;
    }
    false
}

/// Extract normalized stem prefix candidates from a directory basename.
/// Returns `(normalized_name, known_variant_stems, single_token_suffix_stems)`.
fn extract_stem_candidates(name: &str) -> (String, Vec<String>, Vec<String>) {
    let lower = name.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(['-', '_', '.'])
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return (String::new(), Vec::new(), Vec::new());
    }

    let normalized = tokens.join("-");
    let mut known_stems: Vec<String> = Vec::new();
    let mut suffix_stems: Vec<String> = Vec::new();

    let push_unique = |out: &mut Vec<String>, s: String| {
        if s.len() >= 3
            && s.bytes().any(|b| b.is_ascii_alphanumeric())
            && !out.iter().any(|x| x == &s)
        {
            out.push(s);
        }
    };

    // 1. Separator-delimited prefix before the first known run/env/date/variant token.
    if tokens.len() >= 2 {
        for i in 1..tokens.len() {
            let prefix = tokens[..i].join("-");
            if prefix.len() < 3 {
                continue;
            }
            let is_last = i == tokens.len() - 1;
            if is_known_variant_token(tokens[i], is_last) {
                push_unique(&mut known_stems, prefix);
                break;
            }
        }

        // Single-token suffix fallback (only qualifies when >= 3 siblings share this prefix).
        let single_prefix = tokens[..tokens.len() - 1].join("-");
        if !known_stems.iter().any(|k| k == &single_prefix) {
            push_unique(&mut suffix_stems, single_prefix);
        }
    }

    // 2. Trailing digits attached directly to the final token (e.g. `pclk1`, `pclk2`, `my-node01`).
    if let Some(last_tok) = tokens.last() {
        let non_digit_prefix = last_tok.trim_end_matches(|c: char| c.is_ascii_digit());
        if non_digit_prefix.len() < last_tok.len() && non_digit_prefix.len() >= 3 {
            let stem = if tokens.len() == 1 {
                non_digit_prefix.to_string()
            } else {
                let mut head = tokens[..tokens.len() - 1].join("-");
                head.push('-');
                head.push_str(non_digit_prefix);
                head
            };
            push_unique(&mut known_stems, stem);
        }
    }

    (normalized, known_stems, suffix_stems)
}

fn finalize_radar_cluster(
    zone: &str,
    parent_dir: &Path,
    cluster_key: String,
    mut members: Vec<&RadarEntry>,
) -> RadarCluster {
    members.sort_by(|a, b| {
        a.idle_hours
            .total_cmp(&b.idle_hours)
            .then_with(|| a.path.cmp(&b.path))
    });

    let member_count = members.len();
    let keep_latest = if member_count >= 5 { 2 } else { 1 };
    let newest_member = members[0].path.clone();
    let older_members: Vec<PathBuf> = members[keep_latest..]
        .iter()
        .map(|e| e.path.clone())
        .collect();
    let total_bytes: u64 = members
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
    let older_reclaimable_hint_bytes: u64 = members[keep_latest..]
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));

    let mut dup_ext_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut dup_total_bytes = 0u64;
    for m in &members {
        for (ext, bytes) in &m.top_extensions {
            let ext_lower = ext.to_ascii_lowercase();
            if COW_DEDUP_BINARY_EXTS.contains(&ext_lower.as_str()) {
                dup_total_bytes = dup_total_bytes.saturating_add(*bytes);
                let slot = dup_ext_totals.entry(ext_lower).or_insert(0);
                *slot = slot.saturating_add(*bytes);
            }
        }
    }

    let cow_dedup_hint = if dup_total_bytes >= CLUSTER_COW_DEDUP_MIN_BYTES {
        let mut ranked: Vec<(String, u64)> = dup_ext_totals.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let ext_list = ranked
            .iter()
            .take(3)
            .map(|(ext, _)| ext.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let gib = dup_total_bytes as f64 / (CLUSTER_GIB as f64);
        Some(format!(
            "contains {:.1} GiB of {} files — add {} to dedup.dirs for zero-loss CoW dedup",
            gib,
            ext_list,
            parent_dir.display()
        ))
    } else {
        None
    };

    let recommendation = format_cluster_recommendation(
        keep_latest,
        &newest_member,
        older_members.len(),
        older_reclaimable_hint_bytes,
        parent_dir,
    );

    RadarCluster {
        id: String::new(),
        zone: zone.to_string(),
        parent_dir: parent_dir.to_path_buf(),
        cluster_key,
        member_count,
        total_bytes,
        older_reclaimable_hint_bytes,
        keep_latest,
        newest_member,
        older_members,
        cow_dedup_hint,
        recommendation,
    }
}

/// Group read-only `RadarEntry` siblings into clone / experiment-run clusters purely in-memory
/// (`<0.2ms`, zero extra disk I/O). Each entry belongs to at most one cluster.
pub fn build_radar_clusters(entries: &[RadarEntry]) -> Vec<RadarCluster> {
    let mut by_parent: BTreeMap<(&str, &Path), Vec<&RadarEntry>> = BTreeMap::new();
    for entry in entries {
        let Some(parent_dir) = entry.path.parent() else {
            continue;
        };
        if entry.path.file_name().is_none() {
            continue;
        }
        by_parent
            .entry((entry.zone.as_str(), parent_dir))
            .or_default()
            .push(entry);
    }

    let mut clusters: Vec<RadarCluster> = Vec::new();

    for ((zone, parent_dir), siblings) in by_parent {
        if siblings.len() < 2 {
            continue;
        }

        // Mechanism (ii): Run/CI/work pool parent directory -> group ALL siblings when >= 3 exist.
        if is_run_pool_parent(parent_dir) && siblings.len() >= 3 {
            let pool_total: u64 = siblings
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
            if pool_total >= CLUSTER_THREE_ENTRY_MIN_BYTES {
                let cluster_key = parent_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "pool".into());
                clusters.push(finalize_radar_cluster(
                    zone,
                    parent_dir,
                    cluster_key,
                    siblings,
                ));
                continue;
            }
        }

        // Mechanism (a): Common normalized stem prefix among siblings.
        // `known_groups`: stem -> (suffixed_indices, exact_base_indices)
        let mut known_groups: BTreeMap<String, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        let mut suffix_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut normalized_names: Vec<String> = Vec::with_capacity(siblings.len());

        for (idx, entry) in siblings.iter().enumerate() {
            let name = entry
                .path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let (norm, known_stems, suffix_stems) = extract_stem_candidates(&name);
            normalized_names.push(norm);
            for stem in known_stems {
                known_groups.entry(stem).or_default().0.push(idx);
            }
            for stem in suffix_stems {
                suffix_groups.entry(stem).or_default().push(idx);
            }
        }

        // Include exact-base sibling (e.g. `pclk` alongside `pclk1`, `pclk2`) when another sibling
        // produced that stem via a known variant token.
        for (idx, norm) in normalized_names.iter().enumerate() {
            if let Some((suffixed, exact_bases)) = known_groups.get_mut(norm)
                && !suffixed.contains(&idx)
                && !exact_bases.contains(&idx)
            {
                exact_bases.push(idx);
            }
        }

        struct CandidateGroup {
            stem: String,
            is_known: bool,
            suffixed: Vec<usize>,
            all_members: Vec<usize>,
        }

        let mut cand_groups: Vec<CandidateGroup> = Vec::new();
        for (stem, (mut suffixed, exact_bases)) in known_groups {
            suffixed.sort_unstable();
            suffixed.dedup();
            let mut all_members = suffixed.clone();
            for b in exact_bases {
                if !all_members.contains(&b) {
                    all_members.push(b);
                }
            }
            all_members.sort_unstable();
            cand_groups.push(CandidateGroup {
                stem,
                is_known: true,
                suffixed,
                all_members,
            });
        }
        for (stem, mut members) in suffix_groups {
            members.sort_unstable();
            members.dedup();
            cand_groups.push(CandidateGroup {
                stem,
                is_known: false,
                suffixed: members.clone(),
                all_members: members,
            });
        }

        let mut used = vec![false; siblings.len()];
        loop {
            let mut best: Option<(usize, Vec<usize>, u64)> = None;
            for (gidx, g) in cand_groups.iter().enumerate() {
                let rem: Vec<usize> = g
                    .all_members
                    .iter()
                    .copied()
                    .filter(|&i| !used[i])
                    .collect();
                let rem_bytes: u64 = rem
                    .iter()
                    .fold(0u64, |acc, &i| acc.saturating_add(siblings[i].size_bytes));

                let qualifies = if g.is_known {
                    let has_suffixed = g.suffixed.iter().any(|&i| !used[i]);
                    has_suffixed
                        && ((rem.len() >= 2 && rem_bytes >= CLUSTER_TWO_ENTRY_MIN_BYTES)
                            || (rem.len() >= 3 && rem_bytes >= CLUSTER_THREE_ENTRY_MIN_BYTES))
                } else {
                    rem.len() >= 3 && rem_bytes >= CLUSTER_THREE_ENTRY_MIN_BYTES
                };
                if !qualifies {
                    continue;
                }

                let replace = match &best {
                    None => true,
                    Some((b_idx, b_rem, b_bytes)) => {
                        let bg = &cand_groups[*b_idx];
                        (
                            rem.len(),
                            g.is_known,
                            rem_bytes,
                            std::cmp::Reverse(g.stem.len()),
                            std::cmp::Reverse(g.stem.as_str()),
                        ) > (
                            b_rem.len(),
                            bg.is_known,
                            *b_bytes,
                            std::cmp::Reverse(bg.stem.len()),
                            std::cmp::Reverse(bg.stem.as_str()),
                        )
                    }
                };
                if replace {
                    best = Some((gidx, rem, rem_bytes));
                }
            }

            let Some((best_gidx, chosen_indices, _)) = best else {
                break;
            };
            for &i in &chosen_indices {
                used[i] = true;
            }
            let chosen_members: Vec<&RadarEntry> =
                chosen_indices.iter().map(|&i| siblings[i]).collect();
            clusters.push(finalize_radar_cluster(
                zone,
                parent_dir,
                cand_groups[best_gidx].stem.clone(),
                chosen_members,
            ));
        }

        // Mechanism (b): Exact suffix clustering among remaining unclustered siblings
        // (e.g. `*-verify`, `*_backup`, `*-old`, `*-tmp`, `*-run`, `*-test`) when >= 3
        // siblings in the same `(zone, parent_dir)` share that exact suffix and >= 2 GiB combined.
        let mut by_suffix: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
        for (idx, entry) in siblings.iter().enumerate() {
            if used[idx] {
                continue;
            }
            let Some(name) = entry.path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            for &sfx in KNOWN_CLUSTER_SUFFIXES {
                if lower.len() > sfx.len() && lower.ends_with(sfx) {
                    by_suffix.entry(sfx).or_default().push(idx);
                    break;
                }
            }
        }
        for (sfx, idxs) in by_suffix {
            if idxs.len() < 3 {
                continue;
            }
            let total_bytes: u64 = idxs
                .iter()
                .fold(0u64, |acc, &i| acc.saturating_add(siblings[i].size_bytes));
            if total_bytes < CLUSTER_SUFFIX_MIN_BYTES {
                continue;
            }
            for &i in &idxs {
                used[i] = true;
            }
            let chosen_members: Vec<&RadarEntry> = idxs.iter().map(|&i| siblings[i]).collect();
            clusters.push(finalize_radar_cluster(
                zone,
                parent_dir,
                format!("*{}", sfx),
                chosen_members,
            ));
        }

        // Mechanism (c): Structural twin fingerprint clustering among remaining unclustered
        // cold siblings (`idle_hours >= 30d`, `size_bytes >= 512 MiB`) sharing
        // `(top1_ext, top2_ext, idle_age_bucket_14d)` with compatible `file_count`
        // (`0.25x..=4.0x` of median when median `>= 10`), `>= 3` members, and `>= 3 GiB` total.
        let mut by_twin_sig: BTreeMap<(String, String, u64), Vec<usize>> = BTreeMap::new();
        for (idx, entry) in siblings.iter().enumerate() {
            if used[idx]
                || entry.idle_hours < CLUSTER_STRUCTURAL_TWIN_MIN_IDLE_HOURS
                || entry.size_bytes < CLUSTER_POOL_MIN_BYTES
            {
                continue;
            }
            let Some((top1_ext, top2_ext)) = structural_twin_top2_exts(entry) else {
                continue;
            };
            let idle_age_bucket_14d = (entry.idle_hours / (14.0 * 24.0)).floor().max(0.0) as u64;
            by_twin_sig
                .entry((top1_ext, top2_ext, idle_age_bucket_14d))
                .or_default()
                .push(idx);
        }
        for ((top1_ext, top2_ext, _bucket), idxs) in by_twin_sig {
            if idxs.len() < 3 {
                continue;
            }
            let mut counts: Vec<u64> = idxs.iter().map(|&i| siblings[i].file_count).collect();
            counts.sort_unstable();
            let median_fc = if counts.len() % 2 == 1 {
                counts[counts.len() / 2]
            } else {
                let lo = counts[counts.len() / 2 - 1];
                let hi = counts[counts.len() / 2];
                lo / 2 + hi / 2 + ((lo % 2 + hi % 2) / 2)
            };
            let filtered: Vec<usize> = if median_fc >= 10 {
                idxs.into_iter()
                    .filter(|&i| {
                        let fc = siblings[i].file_count;
                        fc.saturating_mul(4) >= median_fc && fc <= median_fc.saturating_mul(4)
                    })
                    .collect()
            } else {
                idxs
            };
            if filtered.len() < 3 {
                continue;
            }
            let total_bytes: u64 = filtered
                .iter()
                .fold(0u64, |acc, &i| acc.saturating_add(siblings[i].size_bytes));
            if total_bytes < CLUSTER_STRUCTURAL_TWIN_MIN_BYTES {
                continue;
            }
            for &i in &filtered {
                used[i] = true;
            }
            let chosen_members: Vec<&RadarEntry> = filtered.iter().map(|&i| siblings[i]).collect();
            clusters.push(finalize_radar_cluster(
                zone,
                parent_dir,
                format!("structural-twins({}+{})", top1_ext, top2_ext),
                chosen_members,
            ));
        }
    }

    clusters.sort_by(|a, b| {
        b.older_reclaimable_hint_bytes
            .cmp(&a.older_reclaimable_hint_bytes)
            .then_with(|| b.total_bytes.cmp(&a.total_bytes))
            .then_with(|| a.parent_dir.cmp(&b.parent_dir))
            .then_with(|| a.cluster_key.cmp(&b.cluster_key))
    });
    for (idx, cluster) in clusters.iter_mut().enumerate() {
        cluster.id = format!("clu_{:04}", idx + 1);
    }

    clusters
}

fn structural_twin_top2_exts(entry: &RadarEntry) -> Option<(String, String)> {
    if entry.size_bytes == 0 {
        return None;
    }
    let mut ranked: Vec<(String, u64)> = entry
        .top_extensions
        .iter()
        .filter_map(|(ext, bytes)| {
            let norm = ext.trim().to_ascii_lowercase();
            if norm.is_empty() || norm == "(none)" || *bytes == 0 {
                None
            } else {
                Some((norm, *bytes))
            }
        })
        .collect();
    if ranked.len() < 2 {
        return None;
    }
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top2_bytes = (ranked[0].1 as u128).saturating_add(ranked[1].1 as u128);
    if top2_bytes.saturating_mul(100) < (entry.size_bytes as u128).saturating_mul(40) {
        return None;
    }
    Some((ranked[0].0.clone(), ranked[1].0.clone()))
}

fn collect_zone_dirs(
    dir: &Path,
    expected_dev: u64,
    target_depth: usize,
    cur_depth: usize,
    excludes: &GlobSet,
    known_paths: &[PathBuf],
    out: &mut Vec<PathBuf>,
) {
    if crate::fs::is_network_share_path(dir) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if PERSONAL_EXCLUDES.contains(&name.as_str())
            || excludes.is_match(&name)
            || is_hard_denied_path(&p)
            || crate::fs::is_network_share_path(&p)
        {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
            continue;
        }
        // Skip anything already directly owned by a managed root or collector!
        if known_paths.iter().any(|k| &p == k || p.starts_with(k)) {
            continue;
        }
        if cur_depth < target_depth && !known_paths.iter().any(|k| k.starts_with(&p)) {
            // If this dir has non-excluded subdirectories and we want depth 2/3
            // (e.g. /srv/share/<proj>/<subproj>/<run>), descend.
            let mut sub_found = false;
            if let Ok(sub_rd) = std::fs::read_dir(&p) {
                for s in sub_rd.flatten() {
                    let sp = s.path();
                    let sname = s.file_name().to_string_lossy().into_owned();
                    if PERSONAL_EXCLUDES.contains(&sname.as_str())
                        || excludes.is_match(&sname)
                        || is_hard_denied_path(&sp)
                        || crate::fs::is_network_share_path(&sp)
                    {
                        continue;
                    }
                    if let Ok(sm) = std::fs::symlink_metadata(&sp)
                        && sm.is_dir()
                        && !sm.file_type().is_symlink()
                        && sm.dev() == expected_dev
                    {
                        sub_found = true;
                        break;
                    }
                }
            }
            if sub_found {
                collect_zone_dirs(
                    &p,
                    expected_dev,
                    target_depth,
                    cur_depth + 1,
                    excludes,
                    known_paths,
                    out,
                );
                continue;
            }
        }
        // If a managed root is strictly INSIDE `p` (e.g. zone=`~`, root=`~/dev/projects`),
        // descend into `p`'s unmanaged sibling directories (e.g. `~/dev/llm-db`) rather than
        // dropping all of `p`, while still skipping the managed roots themselves!
        if known_paths.iter().any(|k| k.starts_with(&p)) {
            collect_zone_dirs(
                &p,
                expected_dev,
                target_depth.max(cur_depth + 1),
                cur_depth + 1,
                excludes,
                known_paths,
                out,
            );
            continue;
        }
        out.push(p);
    }
}

fn matches_backup_marker(lower: &str, marker: &str) -> bool {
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

/// Returns true if a directory basename matches common dated/suffixed backup patterns
/// (`.backup-`, `.bak`, `_bak`, `-bak`, `.old`, `-old`, `_old`, case-insensitive).
fn is_dated_backup_dir(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let lower = name.to_string_lossy().to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        ".backup", "-backup", "_backup", ".bak", "_bak", "-bak", ".old", "-old", "_old",
    ];
    MARKERS.iter().any(|m| matches_backup_marker(&lower, m))
}

fn build_zone_excludes(extra: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for pat in extra {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    b.build().unwrap_or_else(|_| GlobSet::empty())
}

pub fn summarize_by_zone(report: &RadarReport) -> BTreeMap<String, (u64, usize)> {
    let mut m = BTreeMap::new();
    for z in &report.zones {
        m.insert(z.name.clone(), (z.total_unmanaged_bytes, z.item_count));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(id: &str, zone: &str, path: &str, size_bytes: u64) -> RadarEntry {
        RadarEntry {
            id: id.into(),
            zone: zone.into(),
            path: PathBuf::from(path),
            sanitized_name: sanitize_basename(Path::new(path)),
            size_bytes,
            file_count: 10,
            idle_hours: 48.0,
            is_git_repo: false,
            has_worktrees: false,
            has_cachedir_tag: false,
            t3_state: "idle".into(),
            t3_detail: String::new(),
            markers: Vec::new(),
            top_extensions: Vec::new(),
            is_dated_backup: false,
            regenerable_hint_bytes: 0,
        }
    }

    #[test]
    fn filter_radar_covered_paths_strips_overlaps_and_recomputes_zones_and_ids() {
        let mut report = RadarReport {
            enabled: true,
            min_size_gib: 1,
            zones: vec![
                RadarZoneSummary {
                    name: "home".into(),
                    path: PathBuf::from("/Users/test"),
                    total_unmanaged_bytes: 900,
                    item_count: 3,
                    skipped_reason: None,
                },
                RadarZoneSummary {
                    name: "share".into(),
                    path: PathBuf::from("/srv/share"),
                    total_unmanaged_bytes: 200,
                    item_count: 1,
                    skipped_reason: None,
                },
            ],
            entries: vec![
                mk_entry("rad_0001", "home", "/Users/test/.platformio", 500),
                mk_entry("rad_0002", "home", "/Users/test/.cargo", 300),
                mk_entry("rad_0003", "share", "/srv/share/papercut", 200),
                mk_entry("rad_0004", "home", "/Users/test/padlane-ci", 100),
            ],
            clusters: Vec::new(),
        };

        let covered = vec![
            PathBuf::from("/Users/test/.platformio"),
            PathBuf::from("/Users/test/.cargo/registry/cache"),
        ];

        filter_radar_covered_paths(&mut report, &covered);

        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].id, "rad_0001");
        assert_eq!(report.entries[0].path, PathBuf::from("/srv/share/papercut"));
        assert_eq!(report.entries[1].id, "rad_0002");
        assert_eq!(report.entries[1].path, PathBuf::from("/Users/test/padlane-ci"));

        assert_eq!(report.zones[0].total_unmanaged_bytes, 100);
        assert_eq!(report.zones[0].item_count, 1);
        assert_eq!(report.zones[1].total_unmanaged_bytes, 200);
        assert_eq!(report.zones[1].item_count, 1);
    }

    #[test]
    fn scan_radar_with_cache_uses_1h_stability_threshold_on_shared_cache() {
        use crate::config::{Mode, Policy, QuarantineConfig, RadarZoneConfig, T3Config};
        use chrono::Duration;
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use tempfile::TempDir;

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
        let zone_root = tmp.path().join("zone");
        let stable_dir = zone_root.join("padlane-ci");
        let hot_dir = zone_root.join("active-job");
        std::fs::create_dir_all(&stable_dir).unwrap();
        std::fs::create_dir_all(&hot_dir).unwrap();
        std::fs::write(stable_dir.join("data.bin"), vec![1u8; 64 * 1024]).unwrap();
        std::fs::write(hot_dir.join("live.bin"), vec![2u8; 32 * 1024]).unwrap();

        let now = Utc::now();
        let two_hours_ago = (now - Duration::hours(2)).timestamp();
        let five_mins_ago = (now - Duration::minutes(5)).timestamp();
        set_mtime(&stable_dir.join("data.bin"), two_hours_ago);
        set_mtime(&stable_dir, two_hours_ago);
        set_mtime(&hot_dir.join("live.bin"), five_mins_ago);
        set_mtime(&hot_dir, five_mins_ago);

        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig {
                dir_name: ".wsgc-quarantine".into(),
                grace_hours: 168,
                max_bytes_per_run: 1024 * 1024 * 1024,
            },
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: RadarConfig {
                enabled: true,
                min_size_gib: 0,
                zones: vec![RadarZoneConfig {
                    name: "home".into(),
                    path: zone_root,
                    max_depth: 1,
                    exclude: Vec::new(),
                }],
            },
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let cache = DirSizeCache::open(&policy.state_dir).unwrap();
        let t3 = T3Snapshot::disabled();

        // Run 1 populates both dirs (0 hits, 2 misses).
        let r1 = scan_radar_with_cache(&policy, now, &t3, &[], Some(&cache));
        assert_eq!(r1.entries.len(), 2);
        assert_eq!(cache.stats(), (0, 2));

        // Run 2 (30s later): 2h-idle `padlane-ci` HITS (1h radar threshold!),
        // while 5m-idle `active-job` MISSES and measures live!
        let r2 = scan_radar_with_cache(
            &policy,
            now + Duration::seconds(30),
            &t3,
            &[],
            Some(&cache),
        );
        assert_eq!(r2.entries.len(), 2);
        assert_eq!(
            cache.stats(),
            (1, 3),
            "2h-idle dir must hit 1h radar cache while 5m-idle dir must miss"
        );
    }

    #[test]
    fn radar_supports_max_depth_3_dated_backups_and_regenerable_hint_bytes() {
        use crate::config::{Mode, Policy, QuarantineConfig, RadarZoneConfig, T3Config};
        use tempfile::TempDir;

        // Direct unit check on dated-backup name matching (case-insensitive, no false positives).
        assert!(is_dated_backup_dir(Path::new(
            "/srv/share/SMIP-1P-Debug.backup-2026-12-23"
        )));
        assert!(is_dated_backup_dir(Path::new("/srv/share/corpus.BAK")));
        assert!(is_dated_backup_dir(Path::new("/srv/share/exp_bak")));
        assert!(is_dated_backup_dir(Path::new("/srv/share/exp-bak-2025")));
        assert!(is_dated_backup_dir(Path::new("/srv/share/run.OLD")));
        assert!(is_dated_backup_dir(Path::new("/srv/share/run-old-01")));
        assert!(is_dated_backup_dir(Path::new("/srv/share/run_old")));
        assert!(!is_dated_backup_dir(Path::new("/srv/share/my-folder")));
        assert!(!is_dated_backup_dir(Path::new("/srv/share/my-older-repo")));
        assert!(!is_dated_backup_dir(Path::new("/srv/share/my-bakery")));

        let tmp = TempDir::new().unwrap();
        let share_zone = tmp.path().join("share");
        let run_backup = share_zone.join("papercut/corpus-work/SMIP-1P-Debug.backup-2026-12-23");
        let run_build = share_zone.join("papercut/corpus-work/exp-run-02");
        std::fs::create_dir_all(&run_backup).unwrap();
        std::fs::create_dir_all(run_build.join("target")).unwrap();
        std::fs::create_dir_all(run_build.join("node_modules")).unwrap();
        std::fs::create_dir_all(run_build.join("src")).unwrap();

        std::fs::write(run_backup.join("dump.bin"), vec![1u8; 80 * 1024]).unwrap();
        std::fs::write(run_build.join("target/out.o"), vec![2u8; 40 * 1024]).unwrap();
        std::fs::write(run_build.join("node_modules/pkg.js"), vec![3u8; 25 * 1024]).unwrap();
        std::fs::write(run_build.join("src/main.rs"), vec![4u8; 10 * 1024]).unwrap();

        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig {
                dir_name: ".wsgc-quarantine".into(),
                grace_hours: 168,
                max_bytes_per_run: 1024 * 1024 * 1024,
            },
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: RadarConfig {
                enabled: true,
                min_size_gib: 0,
                zones: vec![RadarZoneConfig {
                    name: "share".into(),
                    path: share_zone,
                    max_depth: 3,
                    exclude: Vec::new(),
                }],
            },
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let cache = DirSizeCache::open(&policy.state_dir).unwrap();
        let t3 = T3Snapshot::disabled();
        let report = scan_radar_with_cache(&policy, Utc::now(), &t3, &[], Some(&cache));
        assert_eq!(
            report.entries.len(),
            2,
            "max_depth=3 must surface individual depth-3 runs: {:?}",
            report.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
        );

        let backup_entry = report
            .entries
            .iter()
            .find(|e| e.path == run_backup)
            .expect("depth-3 backup run must be discovered");
        assert!(backup_entry.is_dated_backup);
        assert_eq!(backup_entry.regenerable_hint_bytes, 0);

        let build_entry = report
            .entries
            .iter()
            .find(|e| e.path == run_build)
            .expect("depth-3 build run must be discovered");
        assert!(!build_entry.is_dated_backup);
        assert!(
            build_entry.regenerable_hint_bytes >= (40 + 25) * 1024,
            "expected regenerable_hint_bytes >= 65 KiB (target + node_modules), got {}",
            build_entry.regenerable_hint_bytes
        );
        assert!(build_entry.regenerable_hint_bytes < build_entry.size_bytes);
    }

    #[test]
    fn radar_whole_zone_delta_cache_hits_with_zero_dir_walks_and_refreshes_live_t3_state() {
        use crate::config::{Mode, Policy, QuarantineConfig, RadarZoneConfig, T3Config};
        use crate::detectors::canonical_or_raw;
        use chrono::Duration;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let zone_root = tmp.path().join("share");
        let entry_a = zone_root.join("fpga-work");
        let entry_b = zone_root.join("sim-archive");
        std::fs::create_dir_all(entry_a.join(".codex-worktrees")).unwrap();
        std::fs::create_dir_all(&entry_b).unwrap();
        std::fs::write(entry_a.join("wave.vcd"), vec![1u8; 64 * 1024]).unwrap();
        std::fs::write(entry_a.join(".codex-worktrees/blob.bin"), vec![2u8; 32 * 1024]).unwrap();
        std::fs::write(entry_b.join("run.log"), vec![3u8; 48 * 1024]).unwrap();

        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig {
                dir_name: ".wsgc-quarantine".into(),
                grace_hours: 168,
                max_bytes_per_run: 1024 * 1024 * 1024,
            },
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: RadarConfig {
                enabled: true,
                min_size_gib: 0,
                zones: vec![RadarZoneConfig {
                    name: "share".into(),
                    path: zone_root.clone(),
                    max_depth: 1,
                    exclude: Vec::new(),
                }],
            },
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let now = Utc::now();
        let cache = DirSizeCache::open(&policy.state_dir).unwrap();
        let t3_idle = T3Snapshot::disabled();

        // Run 1 (no delta): populates whole-zone KV cache + regenerable_hint_bytes for .codex-worktrees.
        let r1 = scan_radar_with_delta(&policy, now, &t3_idle, &[], Some(&cache), None);
        assert_eq!(r1.entries.len(), 2);
        let a1 = r1.entries.iter().find(|e| e.path == entry_a).unwrap();
        assert!(a1.regenerable_hint_bytes >= 32 * 1024);
        assert_eq!(a1.t3_state, "idle");
        let stats_after_r1 = cache.stats();

        // Run 2 with clean delta AND a live T3Snapshot marking `entry_a` active!
        // Must serve the whole zone from KV cache with ZERO additional DirSizeCache lookups/misses
        // AND refresh `entry_a.t3_state` live to `"active"`!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut t3_active = T3Snapshot::disabled();
        t3_active.enabled = true;
        t3_active.healthy = true;
        t3_active.threads.push(crate::detectors::t3::T3ThreadInfo {
            thread_id: "fpga-debug".into(),
            worktree_path: Some(canonical_or_raw(&entry_a)),
            settled: false,
            archived: false,
            pinned: false,
            deleted: false,
            live_active: true,
            has_open_pr: false,
        });

        let r2 = scan_radar_with_delta(
            &policy,
            now + Duration::minutes(30),
            &t3_active,
            &[],
            Some(&cache),
            Some(&clean_delta),
        );
        assert_eq!(r2.entries.len(), 2);
        assert_eq!(r2.zones[0].item_count, 2);
        assert_eq!(
            cache.stats(),
            stats_after_r1,
            "whole-zone delta cache hit must perform zero per-entry DirSizeCache walks"
        );
        let a2 = r2.entries.iter().find(|e| e.path == entry_a).unwrap();
        assert_eq!(a2.t3_state, "active");
        assert!(a2.t3_detail.contains("fpga-debug"));
        let b2 = r2.entries.iter().find(|e| e.path == entry_b).unwrap();
        assert_eq!(b2.t3_state, "idle");
    }

    #[test]
    fn radar_clusters_detect_prefix_run_pool_cow_hint_and_filter_recompute() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let mk_full = |zone: &str,
                       path: &str,
                       size_bytes: u64,
                       idle_hours: f64,
                       top_extensions: Vec<(&str, u64)>| {
            let mut e = mk_entry("", zone, path, size_bytes);
            e.idle_hours = idle_hours;
            e.top_extensions = top_extensions
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
            e
        };

        let entries = vec![
            // Prefix cluster #1: gardenbus-live-* + gardenbus-nat66 (4 members -> keep_latest=1, CoW dedup >= 2 GiB)
            mk_full(
                "home",
                "/Users/test/gardenbus-live-stability",
                2 * GIB,
                120.0,
                vec![(".img", 1500 * 1024 * 1024)],
            ),
            mk_full(
                "home",
                "/Users/test/gardenbus-live-acceptance",
                2 * GIB,
                48.0,
                vec![(".img", 1500 * 1024 * 1024)],
            ),
            mk_full(
                "home",
                "/Users/test/gardenbus-live-demo",
                2 * GIB,
                6.0, // newest
                vec![(".bin", 512 * 1024 * 1024)],
            ),
            mk_full(
                "home",
                "/Users/test/gardenbus-nat66",
                2 * GIB,
                96.0,
                vec![(".bin", 512 * 1024 * 1024)],
            ),
            // Prefix cluster #2: trailing digits `pclk1`, `pclk2` (>= 2 GiB combined)
            mk_full("home", "/Users/test/pclk1", 1500 * 1024 * 1024, 72.0, vec![]),
            mk_full("home", "/Users/test/pclk2", 1500 * 1024 * 1024, 12.0, vec![]),
            // Prefix cluster #3: single-letter variant `exp_a`, `exp_b`
            mk_full("home", "/Users/test/exp_a", 1200 * 1024 * 1024, 30.0, vec![]),
            mk_full("home", "/Users/test/exp_b", 1200 * 1024 * 1024, 5.0, vec![]),
            // Prefix cluster #4: dated nightly runs
            mk_full(
                "home",
                "/Users/test/nightly-2026-12-25",
                1100 * 1024 * 1024,
                50.0,
                vec![],
            ),
            mk_full(
                "home",
                "/Users/test/nightly-2026-12-26",
                1100 * 1024 * 1024,
                10.0,
                vec![],
            ),
            // Run-pool cluster under `final2-runs/` with 5 arbitrary members -> keep_latest=2!
            mk_full("share", "/srv/share/final2-runs/alpha", 3 * GIB, 200.0, vec![]),
            mk_full("share", "/srv/share/final2-runs/beta", 3 * GIB, 150.0, vec![]),
            mk_full("share", "/srv/share/final2-runs/gamma", 3 * GIB, 100.0, vec![]),
            mk_full("share", "/srv/share/final2-runs/delta", 3 * GIB, 24.0, vec![]),
            mk_full(
                "share",
                "/srv/share/final2-runs/epsilon",
                3 * GIB,
                2.0,
                vec![(".safetensors", 3 * GIB)],
            ),
            // Non-clusters (MUST NOT group): stem < 3 chars, and 2 unrelated dirs with non-variant suffix
            mk_full("home", "/Users/test/my-01", 2 * GIB, 40.0, vec![]),
            mk_full("home", "/Users/test/my-02", 2 * GIB, 20.0, vec![]),
            mk_full("home", "/Users/test/apple-music", 2 * GIB, 40.0, vec![]),
            mk_full("home", "/Users/test/apple-photos", 2 * GIB, 20.0, vec![]),
        ];

        let clusters = build_radar_clusters(&entries);
        assert_eq!(clusters.len(), 5, "clusters: {:?}", clusters);

        // Deterministic ordering by older_reclaimable_hint_bytes desc:
        // 1. final2-runs: 5 dirs * 3 GiB = 15 GiB, keep_latest=2 -> 9 GiB older
        // 2. gardenbus:   4 dirs * 2 GiB = 8 GiB, keep_latest=1 -> 6 GiB older
        assert_eq!(clusters[0].id, "clu_0001");
        assert_eq!(clusters[0].cluster_key, "final2-runs");
        assert_eq!(clusters[0].member_count, 5);
        assert_eq!(clusters[0].keep_latest, 2);
        assert_eq!(clusters[0].total_bytes, 15 * GIB);
        assert_eq!(clusters[0].older_reclaimable_hint_bytes, 9 * GIB);
        assert_eq!(
            clusters[0].newest_member,
            PathBuf::from("/srv/share/final2-runs/epsilon")
        );
        assert_eq!(clusters[0].older_members.len(), 3);
        let pool_cow = clusters[0]
            .cow_dedup_hint
            .as_deref()
            .expect("3 GiB .safetensors must emit cow_dedup_hint");
        assert!(pool_cow.contains(".safetensors"));
        assert!(pool_cow.contains("dedup.dirs"));

        assert_eq!(clusters[1].id, "clu_0002");
        assert_eq!(clusters[1].cluster_key, "gardenbus");
        assert_eq!(clusters[1].member_count, 4);
        assert_eq!(clusters[1].keep_latest, 1);
        assert_eq!(clusters[1].total_bytes, 8 * GIB);
        assert_eq!(clusters[1].older_reclaimable_hint_bytes, 6 * GIB);
        assert_eq!(
            clusters[1].newest_member,
            PathBuf::from("/Users/test/gardenbus-live-demo")
        );
        assert_eq!(clusters[1].older_members.len(), 3);
        let gb_cow = clusters[1]
            .cow_dedup_hint
            .as_deref()
            .expect("4 GiB of .img/.bin must emit cow_dedup_hint");
        assert!(gb_cow.contains(".img"));
        assert!(gb_cow.contains("/Users/test"));

        let keys: Vec<&str> = clusters.iter().map(|c| c.cluster_key.as_str()).collect();
        assert!(keys.contains(&"pclk"));
        assert!(keys.contains(&"exp"));
        assert!(keys.contains(&"nightly"));
        assert!(!keys.contains(&"my"));
        assert!(!keys.contains(&"apple"));

        // Verify backwards-compatible serde deserialization when `clusters` is absent in JSON.
        let legacy_json = r#"{"enabled":true,"min_size_gib":1,"zones":[],"entries":[]}"#;
        let parsed: RadarReport = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.clusters.is_empty());

        // Verify `filter_radar_covered_paths` recomputes `report.clusters` cleanly!
        let mut report = RadarReport {
            enabled: true,
            min_size_gib: 1,
            zones: vec![
                RadarZoneSummary {
                    name: "home".into(),
                    path: PathBuf::from("/Users/test"),
                    total_unmanaged_bytes: 0,
                    item_count: 0,
                    skipped_reason: None,
                },
                RadarZoneSummary {
                    name: "share".into(),
                    path: PathBuf::from("/srv/share"),
                    total_unmanaged_bytes: 0,
                    item_count: 0,
                    skipped_reason: None,
                },
            ],
            entries,
            clusters: Vec::new(),
        };
        filter_radar_covered_paths(
            &mut report,
            &[PathBuf::from("/srv/share/final2-runs")],
        );
        assert_eq!(report.clusters.len(), 4);
        assert_eq!(report.clusters[0].id, "clu_0001");
        assert_eq!(report.clusters[0].cluster_key, "gardenbus");
    }

    #[test]
    fn radar_suffix_and_structural_twin_clusters_and_subthreshold_filter_preservation() {
        const GIB: u64 = 1024 * 1024 * 1024;
        const MIB: u64 = 1024 * 1024;

        let mk_sub = |zone: &str,
                      path: &str,
                      size_bytes: u64,
                      file_count: u64,
                      idle_hours: f64,
                      top_extensions: Vec<(&str, u64)>| {
            let mut e = mk_entry("", zone, path, size_bytes);
            e.file_count = file_count;
            e.idle_hours = idle_hours;
            e.top_extensions = top_extensions
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
            e
        };

        // 1. Suffix cluster (`*-verify`): 3 sub-threshold 1 GiB dirs (>= 2 GiB total)
        //    under a non-run-pool parent directory (`/srv/share/projects`).
        let mut pool = vec![
            mk_sub("share", "/srv/share/projects/alpha-verify", GIB, 40, 120.0, vec![]),
            mk_sub("share", "/srv/share/projects/beta-verify", GIB, 45, 72.0, vec![]),
            mk_sub("share", "/srv/share/projects/gamma-verify", GIB, 42, 12.0, vec![]),
            // Only 2 `*_old` dirs -> MUST NOT cluster (< 3)
            mk_sub("share", "/srv/share/projects/foo_old", 1500 * MIB, 30, 50.0, vec![]),
            mk_sub("share", "/srv/share/projects/bar_old", 1500 * MIB, 30, 40.0, vec![]),
        ];

        // 2. Structural twin cluster: differently-named 1.2 GiB clones (`.pdf`/`.json`/`.vtt`, 144d idle)
        //    plus one outlier with 10x file_count (MUST be excluded) and one recent 10d dir (MUST be excluded).
        let twin_exts = vec![
            (".pdf", 700 * MIB),
            (".json", 350 * MIB),
            (".vtt", 150 * MIB),
        ];
        for (name, fc, idle_days) in [
            ("defects", 120, 144.0),
            ("ladder", 125, 145.0),
            ("corpus", 118, 143.0),
            ("rebootfix", 130, 146.0),
            ("hooks", 115, 142.0),
            // Outlier file_count (2000 >> 4x median ~122) -> excluded!
            ("outlier_files", 2000, 144.0),
            // Recent (< 30d idle) -> excluded!
            ("fresh_twin", 120, 10.0),
            // Below 512 MiB floor -> excluded!
        ] {
            pool.push(mk_sub(
                "share",
                &format!("/srv/share/clones/{}", name),
                1200 * MIB,
                fc,
                idle_days * 24.0,
                twin_exts.clone(),
            ));
        }
        pool.push(mk_sub(
            "share",
            "/srv/share/clones/tiny_twin",
            256 * MIB,
            120,
            144.0 * 24.0,
            vec![(".pdf", 150 * MIB), (".json", 80 * MIB)],
        ));

        let clusters = build_radar_clusters(&pool);
        assert_eq!(clusters.len(), 2, "clusters: {:?}", clusters);

        let twins = clusters
            .iter()
            .find(|c| c.cluster_key == "structural-twins(.pdf+.json)")
            .expect("expected structural-twins(.pdf+.json) cluster");
        assert_eq!(twins.member_count, 5);
        assert_eq!(twins.keep_latest, 2);
        assert_eq!(twins.newest_member, PathBuf::from("/srv/share/clones/hooks"));
        assert!(!twins.older_members.contains(&PathBuf::from("/srv/share/clones/outlier_files")));
        assert!(!twins.older_members.contains(&PathBuf::from("/srv/share/clones/fresh_twin")));
        assert!(!twins.older_members.contains(&PathBuf::from("/srv/share/clones/tiny_twin")));

        let verify = clusters
            .iter()
            .find(|c| c.cluster_key == "*-verify")
            .expect("expected *-verify suffix cluster");
        assert_eq!(verify.member_count, 3);
        assert_eq!(verify.total_bytes, 3 * GIB);
        assert_eq!(
            verify.newest_member,
            PathBuf::from("/srv/share/projects/gamma-verify")
        );

        // 3. `filter_radar_covered_paths` MUST preserve sub-threshold clusters even when
        //    `report.entries` is empty, while pruning covered members and dropping <2-member clusters!
        let mut report = RadarReport {
            enabled: true,
            min_size_gib: 5, // all members above were 1-1.2 GiB (< 5 GiB), so `entries` is empty!
            zones: vec![RadarZoneSummary {
                name: "share".into(),
                path: PathBuf::from("/srv/share"),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: None,
            }],
            entries: Vec::new(),
            clusters,
        };

        // Cover one older member of `structural-twins` (`defects`) and two members of `*-verify`
        // (leaving only 1 member in `*-verify` -> dropped, while `structural-twins` drops 5 -> 4!).
        filter_radar_covered_paths(
            &mut report,
            &[
                PathBuf::from("/srv/share/clones/defects"),
                PathBuf::from("/srv/share/projects/alpha-verify"),
                PathBuf::from("/srv/share/projects/beta-verify"),
            ],
        );
        assert_eq!(
            report.clusters.len(),
            1,
            "sub-threshold structural-twins cluster must survive while 1-member *-verify is dropped: {:?}",
            report.clusters
        );
        assert_eq!(report.clusters[0].id, "clu_0001");
        assert_eq!(
            report.clusters[0].cluster_key,
            "structural-twins(.pdf+.json)"
        );
        assert_eq!(report.clusters[0].member_count, 4);
        assert!(
            !report.clusters[0]
                .older_members
                .contains(&PathBuf::from("/srv/share/clones/defects"))
        );
    }

    #[test]
    fn two_tier_radar_persists_subthreshold_cluster_pool_in_zone_cache() {
        use crate::config::{Mode, Policy, QuarantineConfig, RadarZoneConfig, T3Config};
        use tempfile::TempDir;

        // Verify schema v2 `CachedRadarZone` round-trips `cluster_pool` cleanly and
        // `scan_radar_with_delta` uses `CachedRadarZone` v2 on delta-clean warm hits!
        let tmp = TempDir::new().unwrap();
        let zone_root = tmp.path().join("share");
        let work = zone_root.join("clones");
        std::fs::create_dir_all(&work).unwrap();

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
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: RadarConfig {
                enabled: true,
                min_size_gib: 5,
                zones: vec![RadarZoneConfig {
                    name: "share".into(),
                    path: zone_root.clone(),
                    max_depth: 2,
                    exclude: Vec::new(),
                }],
            },
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let now = Utc::now();
        let cache = DirSizeCache::open(&policy.state_dir).unwrap();
        let zone_meta = std::fs::symlink_metadata(&zone_root).unwrap();
        let key = build_zone_cache_key(&policy.radar.zones[0], 5, &[]);

        const GIB: u64 = 1024 * 1024 * 1024;
        let payload = CachedRadarZone {
            schema: RADAR_ZONE_CACHE_SCHEMA,
            zone_dev: zone_meta.dev(),
            top_mtime: zone_meta.mtime(),
            top_ctime: zone_meta.ctime(),
            cached_at: now.timestamp(),
            summary: RadarZoneSummary {
                name: "share".into(),
                path: zone_root.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: None,
            },
            entries: Vec::new(),
            cluster_pool: vec![
                mk_entry("", "share", "/srv/share/projects/a-verify", GIB),
                mk_entry("", "share", "/srv/share/projects/b-verify", GIB),
                mk_entry("", "share", "/srv/share/projects/c-verify", GIB),
            ],
        };
        cache.put_kv(&key, serde_json::to_string(&payload).unwrap(), now.timestamp());

        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let t3 = T3Snapshot::disabled();
        let rep = scan_radar_with_delta(
            &policy,
            now + chrono::Duration::minutes(5),
            &t3,
            &[],
            Some(&cache),
            Some(&clean_delta),
        );
        assert!(
            rep.entries.is_empty(),
            "sub-threshold entries must not pollute RadarReport.entries"
        );
        assert_eq!(rep.clusters.len(), 1);
        assert_eq!(rep.clusters[0].cluster_key, "*-verify");
        assert_eq!(rep.clusters[0].member_count, 3);
    }
}

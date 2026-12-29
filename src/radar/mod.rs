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
use std::collections::BTreeMap;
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

const RADAR_ZONE_CACHE_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRadarZone {
    schema: u32,
    zone_dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    cached_at: i64,
    summary: RadarZoneSummary,
    entries: Vec<RadarEntry>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RadarReport {
    pub enabled: bool,
    pub min_size_gib: u64,
    pub zones: Vec<RadarZoneSummary>,
    pub entries: Vec<RadarEntry>,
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
    let mut work_items: Vec<(usize, String, PathBuf)> = Vec::new();
    let mut zones_to_cache: Vec<(usize, String, u64, i64, i64)> = Vec::new();

    for zone in &cfg.zones {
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

    let measure_one = |(summary_idx, zone_name, dir): &(usize, String, PathBuf)| -> Option<(usize, RadarEntry)> {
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
        if stats.total_bytes < min_bytes {
            return None;
        }

        let idle_hours = ((now_ts - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        let tv = t3_snap.check_path(dir, false);
        let t3_state = match tv.state {
            ActivityState::Active => "active",
            ActivityState::Idle => "idle",
            ActivityState::Unknown => "unknown",
        }
        .to_string();

        let mut exts: Vec<(String, u64)> = stats.extension_bytes.into_iter().collect();
        exts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exts.truncate(5);

        let mut markers = stats.markers;
        markers.sort();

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
    let measured: Vec<(usize, RadarEntry)> = if work_items.len() > 1 {
        work_items.par_iter().filter_map(measure_one).collect()
    } else {
        work_items.iter().filter_map(measure_one).collect()
    };

    let mut entries = Vec::with_capacity(cached_entries.len() + measured.len());
    entries.extend(cached_entries);
    let mut per_zone_measured: BTreeMap<usize, Vec<RadarEntry>> = BTreeMap::new();
    for (summary_idx, entry) in measured {
        let z = &mut zone_summaries[summary_idx];
        z.total_unmanaged_bytes = z.total_unmanaged_bytes.saturating_add(entry.size_bytes);
        z.item_count += 1;
        per_zone_measured
            .entry(summary_idx)
            .or_default()
            .push(entry.clone());
        entries.push(entry);
    }

    // Persist newly scanned zones into `dir_cache`'s KV store so subsequent delta-clean scans
    // return the entire zone in <0.2ms with zero child readdir/stat syscalls.
    if let Some(dc) = dir_cache {
        for (summary_idx, key, zone_dev, top_mtime, top_ctime) in zones_to_cache {
            let zone_entries = per_zone_measured.remove(&summary_idx).unwrap_or_default();
            let payload = CachedRadarZone {
                schema: RADAR_ZONE_CACHE_SCHEMA,
                zone_dev,
                top_mtime,
                top_ctime,
                cached_at: now_ts,
                summary: zone_summaries[summary_idx].clone(),
                entries: zone_entries,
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

    RadarReport {
        enabled: true,
        min_size_gib: cfg.min_size_gib,
        zones: zone_summaries,
        entries,
    }
}

/// Strip any radar entries overlapping `covered_paths` (e.g. non-dedup collector paths discovered
/// concurrently with `scan_radar_with_cache`), then recompute per-zone totals/item counts and
/// assign deterministic `rad_0001..` IDs.
pub fn filter_radar_covered_paths(report: &mut RadarReport, covered_paths: &[PathBuf]) {
    if !report.enabled || covered_paths.is_empty() {
        return;
    }

    report.entries.retain(|entry| {
        !covered_paths.iter().any(|k| {
            k != Path::new("/")
                && (entry.path == *k || entry.path.starts_with(k) || k.starts_with(&entry.path))
        })
    });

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

fn collect_zone_dirs(
    dir: &Path,
    target_depth: usize,
    cur_depth: usize,
    excludes: &GlobSet,
    known_paths: &[PathBuf],
    out: &mut Vec<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if PERSONAL_EXCLUDES.contains(&name.as_str())
            || excludes.is_match(&name)
            || is_hard_denied_path(&p)
        {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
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
                    {
                        continue;
                    }
                    if let Ok(sm) = std::fs::symlink_metadata(&sp)
                        && sm.is_dir()
                        && !sm.file_type().is_symlink()
                    {
                        sub_found = true;
                        break;
                    }
                }
            }
            if sub_found {
                collect_zone_dirs(&p, target_depth, cur_depth + 1, excludes, known_paths, out);
                continue;
            }
        }
        // If a managed root is strictly INSIDE `p` (e.g. zone=`~`, root=`~/dev/projects`),
        // descend into `p`'s unmanaged sibling directories (e.g. `~/dev/llm-db`) rather than
        // dropping all of `p`, while still skipping the managed roots themselves!
        if known_paths.iter().any(|k| k.starts_with(&p)) {
            collect_zone_dirs(
                &p,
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
}

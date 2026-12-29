use crate::config::{Policy, RadarConfig};
use crate::detectors::ActivityState;
use crate::detectors::t3::T3Snapshot;
use crate::fs::{
    DEFAULT_DIR_CACHE_COLD_IDLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache,
    is_hard_denied_path, measure_directory_cached, sanitize_basename,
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
/// and optional incremental SQLite directory-size caching for cold untouched directories.
///
/// - When `use_dir_cache` is true, directories untouched for >= 7 days (within 12h TTL
///   and with matching `(dev, top_mtime, top_ctime)`) are served from `dir_cache.sqlite`
///   without re-walking disk; active/warm directories are ALWAYS measured live.
/// - Candidate directories within each zone are measured in parallel via Rayon (`par_iter`),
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

    let min_bytes = cfg.min_size_gib * 1024 * 1024 * 1024;
    let now_ts = now.timestamp();
    let dir_cache = if use_dir_cache {
        DirSizeCache::open_optional(&policy.state_dir)
    } else {
        None
    };

    let mut zone_summaries = Vec::new();
    let mut entries = Vec::new();

    let mut known_paths: Vec<PathBuf> = covered_paths.to_vec();
    for r in policy.roots.values() {
        known_paths.push(r.path.clone());
    }

    for zone in &cfg.zones {
        if !zone.path.is_dir() {
            zone_summaries.push(RadarZoneSummary {
                name: zone.name.clone(),
                path: zone.path.clone(),
                total_unmanaged_bytes: 0,
                item_count: 0,
                skipped_reason: Some("zone directory does not exist".into()),
            });
            continue;
        }
        let Ok(base_meta) = std::fs::symlink_metadata(&zone.path) else {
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
        let excludes = build_zone_excludes(&zone.exclude);
        let depth = zone.max_depth.clamp(1, 2);

        let mut candidates_to_measure: Vec<PathBuf> = Vec::new();
        collect_zone_dirs(
            &zone.path,
            depth,
            1,
            &excludes,
            &known_paths,
            &mut candidates_to_measure,
        );

        let measure_one = |dir: &PathBuf| -> Option<RadarEntry> {
            let meta = std::fs::symlink_metadata(dir).ok()?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return None;
            }
            let stats = measure_directory_cached(
                dir_cache.as_ref(),
                dir,
                meta.dev(),
                now_ts,
                DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
                DEFAULT_DIR_CACHE_TTL_SECS,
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
                || dir.join(".claude/worktrees").is_dir();
            let has_cachedir_tag = dir.join("CACHEDIR.TAG").is_file();

            Some(RadarEntry {
                id: String::new(),
                zone: zone.name.clone(),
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
            })
        };

        // Measure in parallel via Rayon when multiple candidate dirs exist; for a single dir,
        // run on the caller thread so `jwalk` can use the full Rayon pool inside that directory.
        let zone_entries: Vec<RadarEntry> = if candidates_to_measure.len() > 1 {
            candidates_to_measure
                .par_iter()
                .filter_map(measure_one)
                .collect()
        } else {
            candidates_to_measure
                .iter()
                .filter_map(measure_one)
                .collect()
        };

        let zone_bytes: u64 = zone_entries.iter().map(|e| e.size_bytes).sum();
        let zone_count = zone_entries.len();
        entries.extend(zone_entries);

        zone_summaries.push(RadarZoneSummary {
            name: zone.name.clone(),
            path: zone.path.clone(),
            total_unmanaged_bytes: zone_bytes,
            item_count: zone_count,
            skipped_reason: None,
        });
    }

    if let Some(ref cache) = dir_cache {
        let _ = cache.prune_stale(now_ts);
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
            // If this dir has subdirectories and we want depth 2 (e.g. /srv/share/<proj>/<subproj>), descend.
            let mut sub_found = false;
            if let Ok(sub_rd) = std::fs::read_dir(&p) {
                for s in sub_rd.flatten() {
                    if let Ok(sm) = std::fs::symlink_metadata(s.path())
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

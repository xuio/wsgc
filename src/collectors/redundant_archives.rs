use crate::collectors::file_index::{
    ArchiveCandidate, FileIndexParams, SharedFileIndex, DEFAULT_FILE_INDEX_MAX_DEPTH,
};
use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::{CollectorAction, Policy, RedundantArchivesCollectorConfig};
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{DirSizeCache, is_hard_denied_path, sanitize_basename};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Directory-component tokens indicating work/CI/staging trees eligible for
/// strictly report-only `stale_archive_shard` advisories.
const STALE_SHARD_DIR_TOKENS: &[&str] = &[
    "work",
    "tars",
    "ci",
    "runs",
    "staging",
    "build",
    "out",
];

/// Parsed metadata for a recognized single or multi-part archive filename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedArchive {
    /// Lowercase normalized stem after stripping archive extension, part suffix,
    /// and optional `_extensions` suffix.
    pub base_stem: String,
    /// Lowercase stem right after stripping archive extension and part suffix
    /// (retained for exact grouping and primary sibling matching).
    pub raw_stem: String,
    /// True if filename is an explicit multi-part segment (`*.part1.rar`, `*_part_1.rar`,
    /// `*-part-1.rar`, `*.7z.001`, `*.z01`).
    pub is_multipart: bool,
    /// Canonical archive format family used to group multi-part segments together.
    pub archive_kind: &'static str,
    /// True for standalone formats eligible for `stale_archive_shard` /
    /// `stale_installer_archive` detection (`.tar`, `.tar.gz`, `.tgz`, `.iso`, `.xip`).
    pub is_shard_ext: bool,
}

/// Returns `true` when `name` is a split-ZIP volume segment (`*.z01`, `*.z02`, ...).
pub(crate) fn is_split_zip_part(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some((stem, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    let Some(digits) = ext.strip_prefix('z') else {
        return false;
    };
    (2..=3).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Parse a filename into archive family, multi-part flag, and normalized stems.
///
/// Recognizes:
/// - Single archives: `.rar`, `.zip`, `.tar`, `.tgz`, `.tar.gz`, `.tar.zst`,
///   `.tar.xz`, `.tar.bz2`, `.7z`, `.iso`, `.xip`
/// - Multi-part groups: `*.part1.rar`..`*.partN.rar`, `*_part_1.rar`..`*_part_N.rar`,
///   `*-part-1.rar`..`*-part-N.rar`, `*.7z.001`..`*.7z.00N`, `*.z01`..`*.zip`
pub(crate) fn parse_archive_name(name: &str) -> Option<ParsedArchive> {
    let lower = name.to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }

    // 1. Multi-part 7z segments: `*.7z.001` .. `*.7z.NNN`
    if let Some(dot_pos) = lower.rfind('.') {
        let ext = &lower[dot_pos + 1..];
        let before = &lower[..dot_pos];
        if !ext.is_empty()
            && ext.bytes().all(|b| b.is_ascii_digit())
            && let Some(stem_before_7z) = before.strip_suffix(".7z")
            && !stem_before_7z.is_empty()
        {
            let (raw_stem, _) = strip_part_suffix(stem_before_7z);
            if raw_stem.is_empty() {
                return None;
            }
            let base_stem = normalize_base_stem(&raw_stem);
            return Some(ParsedArchive {
                base_stem,
                raw_stem,
                is_multipart: true,
                archive_kind: "7z",
                is_shard_ext: false,
            });
        }
    }

    // 2. Multi-part split ZIP segments: `*.z01` .. `*.z999`
    if is_split_zip_part(&lower)
        && let Some((stem, _)) = lower.rsplit_once('.')
        && !stem.is_empty()
    {
        let (raw_stem, _) = strip_part_suffix(stem);
        if raw_stem.is_empty() {
            return None;
        }
        let base_stem = normalize_base_stem(&raw_stem);
        return Some(ParsedArchive {
            base_stem,
            raw_stem,
            is_multipart: true,
            archive_kind: "zip",
            is_shard_ext: false,
        });
    }

    // 3. Compound and single archive extensions (order matters: compound `.tar.*` first!).
    let ext_table: &[(&str, &'static str, bool)] = &[
        (".tar.gz", "tar.gz", true),
        (".tar.zst", "tar.zst", false),
        (".tar.xz", "tar.xz", false),
        (".tar.bz2", "tar.bz2", false),
        (".rar", "rar", false),
        (".zip", "zip", false),
        (".tar", "tar", true),
        (".tgz", "tgz", true),
        (".7z", "7z", false),
        (".iso", "iso", true),
        (".xip", "xip", true),
    ];

    let (stem_after_ext, archive_kind, is_shard_ext) = ext_table
        .iter()
        .find_map(|&(suffix, kind, shard)| {
            lower
                .strip_suffix(suffix)
                .filter(|s| !s.is_empty())
                .map(|s| (s, kind, shard))
        })?;

    let (raw_stem, had_part_suffix) = strip_part_suffix(stem_after_ext);
    if raw_stem.is_empty() {
        return None;
    }
    let base_stem = normalize_base_stem(&raw_stem);

    Some(ParsedArchive {
        base_stem,
        raw_stem,
        is_multipart: had_part_suffix,
        archive_kind,
        is_shard_ext,
    })
}

/// Strip trailing `.part<digits>`, `_part_<digits>`, `-part-<digits>`, `_part<digits>`,
/// or `-part<digits>` from a lowercased stem.
fn strip_part_suffix(stem: &str) -> (String, bool) {
    let bytes = stem.as_bytes();
    let mut digit_start = bytes.len();
    while digit_start > 0 && bytes[digit_start - 1].is_ascii_digit() {
        digit_start -= 1;
    }
    if digit_start < bytes.len() {
        let prefix = &stem[..digit_start];
        for marker in [".part", "_part_", "-part-", "_part", "-part"] {
            if let Some(stripped) = prefix.strip_suffix(marker)
                && !stripped.is_empty()
            {
                return (stripped.to_string(), true);
            }
        }
    }
    (stem.to_string(), false)
}

fn normalize_base_stem(raw_stem: &str) -> String {
    if let Some(stripped) = raw_stem.strip_suffix("_extensions")
        && !stripped.is_empty()
    {
        return stripped.to_string();
    }
    if let Some(stripped) = raw_stem.strip_suffix("-extensions")
        && !stripped.is_empty()
    {
        return stripped.to_string();
    }
    raw_stem.to_string()
}

/// Strictly read-only collector detecting archives sitting next to an already-extracted
/// sibling directory in the same parent folder, plus large idle archive shards in
/// work/CI/staging directories.
///
/// SECURITY INVARIANT: ALWAYS emits `eligible = false`, `CollectorAction::Report`,
/// `CollectorPruneOp::None`, `reclaimable_bytes = 0`. NEVER auto-deletes archives.
pub fn collect(policy: &Policy, now: DateTime<Utc>, next_id: &mut usize) -> CollectorReport {
    collect_with_index(policy, now, None, None, None, next_id)
}

/// Same as `collect`, leveraging `DirSizeCache` and kernel `FsChangeDelta`.
pub fn collect_with_delta(
    policy: &Policy,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index(policy, now, dir_cache, delta, None, next_id)
}

/// Same as `collect_with_delta`, consuming a pre-built `SharedFileIndex` (`<0.2 ms` on warm scans).
pub fn collect_with_index(
    policy: &Policy,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    shared_index: Option<&SharedFileIndex>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index_in_home(policy, None, now, dir_cache, delta, shared_index, next_id)
}

/// Hermetic variant resolving `~/` dirs relative to `home_override` (for deterministic tests).
pub fn collect_with_index_in_home(
    policy: &Policy,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    shared_index: Option<&SharedFileIndex>,
    next_id: &mut usize,
) -> CollectorReport {
    let cfg = &policy.collectors.redundant_archives;
    let now_ts = now.timestamp();
    let min_archive_bytes = cfg.min_archive_mib.saturating_mul(1024 * 1024);
    let stale_shard_min_bytes = cfg.stale_shard_min_mib.saturating_mul(1024 * 1024);
    let stale_shard_idle_secs = cfg.stale_shard_idle_days.saturating_mul(86_400) as i64;

    let scan_roots = derive_scan_roots(policy, cfg, home_override);
    let mut index_root_hits = 0usize;
    let mut fallback_roots = Vec::new();
    let mut all_cands: Vec<ArchiveCandidate> = Vec::new();

    for root in &scan_roots {
        if let Some(idx) = shared_index
            && let Some(cands) = idx.archives_for_root(root)
        {
            index_root_hits += 1;
            all_cands.extend(cands);
        } else {
            fallback_roots.push(root.clone());
        }
    }

    let mut fallback_stats = (0usize, 0usize, 0usize);
    if !fallback_roots.is_empty() {
        let params = FileIndexParams::archives_only(
            min_archive_bytes.min(stale_shard_min_bytes),
            DEFAULT_FILE_INDEX_MAX_DEPTH,
        );
        let local_idx = SharedFileIndex::build_for_roots(
            fallback_roots.clone(),
            params,
            home_override,
            now_ts,
            dir_cache,
            delta,
        );
        fallback_stats = local_idx.stats();
        all_cands.extend(local_idx.archives_for_roots(&fallback_roots));
    }

    // Deduplicate overlapping roots deterministically by `(dev, ino)` (or path when dev/ino == 0).
    all_cands.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut deduped: Vec<ArchiveCandidate> = Vec::with_capacity(all_cands.len());
    for c in all_cands {
        if is_hard_denied_path(&c.path) {
            continue;
        }
        let is_new = if c.dev != 0 || c.ino != 0 {
            seen_inodes.insert((c.dev, c.ino))
        } else {
            seen_paths.insert(c.path.clone())
        };
        if is_new {
            deduped.push(c);
        }
    }

    // Group archives by `(parent_dir, archive_kind, raw_stem)` so multi-part volumes
    // (`orcad_part_1..5.rar`, `altium_new.part1..2.rar`, `foo.7z.001..00N`, `foo.z01..foo.zip`)
    // collapse into ONE combined report item.
    struct ArchiveGroup {
        parsed: ParsedArchive,
        parts: Vec<ArchiveCandidate>,
    }

    let mut groups: BTreeMap<(PathBuf, &'static str, String), ArchiveGroup> = BTreeMap::new();
    for cand in deduped {
        let Some(parsed) = parse_archive_name(&cand.file_name) else {
            continue;
        };
        let key = (
            cand.parent_dir.clone(),
            parsed.archive_kind,
            parsed.raw_stem.clone(),
        );
        groups
            .entry(key)
            .and_modify(|g| {
                if parsed.is_multipart {
                    g.parsed.is_multipart = true;
                }
                g.parts.push(cand.clone());
            })
            .or_insert_with(|| ArchiveGroup {
                parsed,
                parts: vec![cand],
            });
    }

    let mut items: Vec<CollectorItem> = Vec::new();
    let mut extracted_matches = 0usize;
    let mut stale_shards = 0usize;
    let mut stale_installers = 0usize;

    for (_key, mut group) in groups {
        group.parts.sort_by(|a, b| a.file_name.cmp(&b.file_name));

        // Merge sibling directory basenames observed across parts in the same parent dir.
        let mut sibling_dirs: Vec<String> = Vec::new();
        let mut seen_sibs: HashSet<String> = HashSet::new();
        for part in &group.parts {
            for s in &part.sibling_dirs {
                if seen_sibs.insert(s.clone()) {
                    sibling_dirs.push(s.clone());
                }
            }
        }
        sibling_dirs.sort();

        let total_size: u64 = group.parts.iter().map(|p| p.size).sum();
        let newest_mtime: i64 = group
            .parts
            .iter()
            .map(|p| p.mtime)
            .max()
            .unwrap_or(now_ts);
        let idle_secs = now_ts.saturating_sub(newest_mtime);
        let idle_hours = (idle_secs.max(0) as f64) / 3600.0;
        let primary = &group.parts[0];

        if let Some(matched_dir) = find_matching_sibling_dir(&group.parsed, &sibling_dirs) {
            if total_size < min_archive_bytes {
                continue;
            }
            extracted_matches += 1;
            let part_count = group.parts.len();
            let label = if part_count > 1 || group.parsed.is_multipart {
                format!(
                    "{}-part archive ({}) beside extracted dir '{}/' — verify extraction before removing archive (report-only)",
                    part_count,
                    format_bytes(total_size),
                    matched_dir
                )
            } else {
                format!(
                    "Archive '{}' ({}) beside extracted dir '{}/' — verify extraction before removing archive (report-only)",
                    sanitize_basename(&primary.path),
                    format_bytes(total_size),
                    matched_dir
                )
            };

            let extracted_path = primary.parent_dir.join(&matched_dir);
            let mut block_reasons = vec![format!(
                "report-only: matched extracted sibling dir '{}'; verify contents manually before removing archive",
                extracted_path.display()
            )];
            if part_count > 1 {
                let sample: Vec<String> = group
                    .parts
                    .iter()
                    .take(8)
                    .map(|p| p.file_name.clone())
                    .collect();
                let extra = part_count.saturating_sub(sample.len());
                if extra > 0 {
                    block_reasons.push(format!(
                        "archive parts ({}): {}, (+{} more)",
                        part_count,
                        sample.join(", "),
                        extra
                    ));
                } else {
                    block_reasons.push(format!(
                        "archive parts ({}): {}",
                        part_count,
                        sample.join(", ")
                    ));
                }
            }

            items.push(CollectorItem {
                id: String::new(),
                collector: "redundant_archives".into(),
                kind: "redundant_archive_extracted".into(),
                label,
                path: Some(primary.path.clone()),
                size_bytes: total_size,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons,
            });
            continue;
        }

        // Unmatched standalone Apple signed `.xip` installer archives (e.g. `Xcode_13.4.1.xip`
        // left idle in `~/Downloads` or staging/work dirs after extraction to `/Applications`).
        if group.parts.len() == 1
            && !group.parsed.is_multipart
            && group.parsed.archive_kind == "xip"
        {
            if total_size >= stale_shard_min_bytes && idle_secs >= stale_shard_idle_secs {
                stale_installers += 1;
                let idle_days = idle_secs.max(0) / 86_400;
                let label = format!(
                    "Stale Xcode/Apple .xip installer archive '{}' ({}, idle {}d) — review and remove manually (report-only)",
                    sanitize_basename(&primary.path),
                    format_bytes(total_size),
                    idle_days
                );
                items.push(CollectorItem {
                    id: String::new(),
                    collector: "redundant_archives".into(),
                    kind: "stale_installer_archive".into(),
                    label,
                    path: Some(primary.path.clone()),
                    size_bytes: total_size,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_hours),
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![format!(
                        "report-only: unmatched Apple .xip installer archive >= {} MiB idle {}d; verify installation and remove manually",
                        cfg.stale_shard_min_mib, idle_days
                    )],
                });
            }
            continue;
        }

        // Unmatched standalone `.tar` / `.tar.gz` / `.tgz` / `.iso` shards in work/CI/staging dirs.
        if group.parts.len() == 1
            && !group.parsed.is_multipart
            && group.parsed.is_shard_ext
            && primary.size >= stale_shard_min_bytes
            && idle_secs >= stale_shard_idle_secs
            && is_stale_shard_location(&primary.path, &primary.file_name, &scan_roots)
        {
            stale_shards += 1;
            let idle_days = idle_secs.max(0) / 86_400;
            let label = format!(
                "Stale archive shard '{}' ({}, idle {}d) in work/CI/staging dir — review and remove manually (report-only)",
                sanitize_basename(&primary.path),
                format_bytes(primary.size),
                idle_days
            );
            items.push(CollectorItem {
                id: String::new(),
                collector: "redundant_archives".into(),
                kind: "stale_archive_shard".into(),
                label,
                path: Some(primary.path.clone()),
                size_bytes: primary.size,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![format!(
                    "report-only: unmatched standalone {} shard >= {} MiB idle {}d inside work/CI/staging path; archive or delete manually",
                    group.parsed.archive_kind, cfg.stale_shard_min_mib, idle_days
                )],
            });
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.path.cmp(&b.path))
    });
    for item in &mut items {
        item.id = next_collector_id(next_id);
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let detail = if let Some(idx) = shared_index {
        let (rh, ch, cw) = idx.stats();
        format!(
            "extracted_matches={}, stale_shards={}, stale_installers={}, roots={} (index_hits={}, fidx_roots_hit={}, fidx_child_hits={}, fidx_walked={})",
            extracted_matches,
            stale_shards,
            stale_installers,
            scan_roots.len(),
            index_root_hits,
            rh,
            ch,
            cw
        )
    } else {
        format!(
            "extracted_matches={}, stale_shards={}, stale_installers={}, roots={} (fidx_roots_hit={}, fidx_child_hits={}, fidx_walked={})",
            extracted_matches,
            stale_shards,
            stale_installers,
            scan_roots.len(),
            fallback_stats.0,
            fallback_stats.1,
            fallback_stats.2
        )
    };

    CollectorReport {
        name: "redundant_archives".into(),
        enabled: true,
        ok: true,
        detail,
        total_bytes,
        reclaimable_bytes: 0,
        items,
    }
}

/// Find the best matching extracted sibling directory name (preserving original casing)
/// in the same parent directory as the archive.
fn find_matching_sibling_dir(parsed: &ParsedArchive, sibling_dirs: &[String]) -> Option<String> {
    if sibling_dirs.is_empty() {
        return None;
    }

    // Priority-ordered candidate stem names (all lowercase):
    // 1. exact `raw_stem` (e.g. `altium_new`, `keyshot`, `foo`, `orcad`)
    // 2. normalized `base_stem` (e.g. `orcad` for `orcad_extensions.rar`)
    // 3. `<raw_stem>_part_1`, `<raw_stem>_part_01`, `<raw_stem>-part-1`, `<raw_stem>-part-01`, `<raw_stem>.part1`, `<raw_stem>.part01`
    // 4. same part-1 variants for `base_stem` when different from `raw_stem`
    let mut targets: Vec<String> = Vec::with_capacity(10);
    targets.push(parsed.raw_stem.clone());
    if parsed.base_stem != parsed.raw_stem {
        targets.push(parsed.base_stem.clone());
    }
    for suffix in ["_part_1", "_part_01", "-part-1", "-part-01", ".part1", ".part01"] {
        targets.push(format!("{}{}", parsed.raw_stem, suffix));
    }
    if parsed.base_stem != parsed.raw_stem {
        for suffix in ["_part_1", "_part_01", "-part-1", "-part-01", ".part1", ".part01"] {
            targets.push(format!("{}{}", parsed.base_stem, suffix));
        }
    }

    for target in &targets {
        if let Some(found) = sibling_dirs
            .iter()
            .find(|s| s.to_ascii_lowercase() == *target)
        {
            return Some(found.clone());
        }
    }
    None
}

/// Returns `true` when `path`/`file_name` matches a work/CI/staging shard location
/// (checked strictly within the relative path below the matching scan root so system
/// mount prefixes like `/build` or `/work` never cause false positives) or explicit
/// shard basename (`setup.iso`, `shard-*.tar*`).
fn is_stale_shard_location(path: &Path, file_name: &str, scan_roots: &[PathBuf]) -> bool {
    let lower_name = file_name.to_ascii_lowercase();
    if lower_name == "setup.iso" {
        return true;
    }
    if lower_name.starts_with("shard-")
        && (lower_name.ends_with(".tar")
            || lower_name.ends_with(".tar.gz")
            || lower_name.ends_with(".tgz"))
    {
        return true;
    }

    // Strip the longest matching scan_root prefix so ancestor components above the
    // scan root (e.g. `/build` in a Nix sandbox or a `/work` mount point) are ignored.
    let rel_path = scan_roots
        .iter()
        .filter_map(|root| path.strip_prefix(root).ok())
        .min_by_key(|rel| rel.components().count())
        .unwrap_or(path);

    if let Some(parent) = rel_path.parent() {
        for comp in parent.components() {
            let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            if STALE_SHARD_DIR_TOKENS.iter().any(|&tok| {
                s == tok
                    || s.split(['-', '_', '.', ' '])
                        .any(|part| part == tok)
            }) {
                return true;
            }
        }
    }
    false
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

pub(crate) fn derive_scan_roots(
    policy: &Policy,
    cfg: &RedundantArchivesCollectorConfig,
    home_override: Option<&Path>,
) -> Vec<PathBuf> {
    let mut raw_roots: Vec<PathBuf> = Vec::new();
    if !cfg.dirs.is_empty() {
        for d in &cfg.dirs {
            let expanded = if home_override.is_some() {
                resolve_home_path(&d.to_string_lossy(), home_override)
            } else {
                crate::config::expand_tilde(d)
            };
            raw_roots.push(expanded);
        }
    } else {
        for r in policy.roots.values() {
            raw_roots.push(r.path.clone());
        }
        for z in &policy.radar.zones {
            raw_roots.push(z.path.clone());
        }
        let downloads = resolve_home_path("~/Downloads", home_override);
        if !crate::fs::macos_tcc_skip_path(&downloads) {
            raw_roots.push(downloads);
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for root in raw_roots {
        if crate::fs::macos_tcc_skip_path(&root) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&root) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if is_hard_denied_path(&root) {
            continue;
        }
        let dedup_key = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        if seen.insert(dedup_key) {
            out.push(root);
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CollectorsConfig, Mode, QuarantineConfig, RadarConfig, T3Config};

    fn set_mtime_secs(path: &Path, secs: i64) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timeval {
                tv_sec: secs as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: secs as libc::time_t,
                tv_usec: 0,
            },
        ];
        let rc = unsafe { libc::utimes(c_path.as_ptr(), times.as_ptr()) };
        assert_eq!(rc, 0, "utimes failed on {}", path.display());
    }

    fn test_policy(state_dir: PathBuf, dirs: Vec<PathBuf>) -> Policy {
        let mut collectors = CollectorsConfig::default();
        collectors.redundant_archives.enabled = true;
        collectors.redundant_archives.min_archive_mib = 1;
        collectors.redundant_archives.stale_shard_min_mib = 2;
        collectors.redundant_archives.stale_shard_idle_days = 30;
        collectors.redundant_archives.dirs = dirs;
        Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir,
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors,
            radar: RadarConfig::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        }
    }

    #[test]
    fn parse_archive_name_handles_single_compound_and_multipart_formats() {
        let p1 = parse_archive_name("orcad_part_1.rar").unwrap();
        assert_eq!(p1.raw_stem, "orcad");
        assert_eq!(p1.base_stem, "orcad");
        assert!(p1.is_multipart);
        assert_eq!(p1.archive_kind, "rar");

        let p2 = parse_archive_name("altium_new.part2.RAR").unwrap();
        assert_eq!(p2.raw_stem, "altium_new");
        assert!(p2.is_multipart);
        assert_eq!(p2.archive_kind, "rar");

        let p3 = parse_archive_name("cad-suite-part-3.rar").unwrap();
        assert_eq!(p3.raw_stem, "cad-suite");
        assert!(p3.is_multipart);

        let p4 = parse_archive_name("bundle.7z.001").unwrap();
        assert_eq!(p4.raw_stem, "bundle");
        assert!(p4.is_multipart);
        assert_eq!(p4.archive_kind, "7z");

        let p5 = parse_archive_name("pack.z01").unwrap();
        let p6 = parse_archive_name("pack.zip").unwrap();
        assert_eq!(p5.raw_stem, p6.raw_stem);
        assert_eq!(p5.archive_kind, p6.archive_kind);
        assert!(p5.is_multipart);
        assert!(!p6.is_multipart);

        let p7 = parse_archive_name("orcad_extensions.tar.gz").unwrap();
        assert_eq!(p7.raw_stem, "orcad_extensions");
        assert_eq!(p7.base_stem, "orcad");
        assert_eq!(p7.archive_kind, "tar.gz");
        assert!(p7.is_shard_ext);

        let p8 = parse_archive_name("Xcode_13.4.1.xip").unwrap();
        assert_eq!(p8.raw_stem, "xcode_13.4.1");
        assert_eq!(p8.base_stem, "xcode_13.4.1");
        assert!(!p8.is_multipart);
        assert_eq!(p8.archive_kind, "xip");
        assert!(p8.is_shard_ext);

        assert!(parse_archive_name("notes.txt").is_none());
        assert!(parse_archive_name(".rar").is_none());
        assert!(parse_archive_name(".xip").is_none());
    }

    #[test]
    fn redundant_archives_matches_multipart_and_single_ignores_unmatched_and_flags_stale_shards() {
        let tmp = tempfile::TempDir::new().unwrap();
        let share = tmp.path().join("share");
        let cad = share.join("cad");
        let tars = share.join("corpus-work/tars");
        let personal = share.join("about/docs");
        std::fs::create_dir_all(&cad).unwrap();
        std::fs::create_dir_all(&tars).unwrap();
        std::fs::create_dir_all(&personal).unwrap();

        let now = Utc::now();
        let old_ts = now.timestamp() - 45 * 86_400;

        // 1. Multi-part `orcad_part_1..5.rar` beside `orcad_part_1/` -> ONE 5-part item!
        std::fs::create_dir_all(cad.join("orcad_part_1")).unwrap();
        for i in 1..=5 {
            let p = cad.join(format!("orcad_part_{}.rar", i));
            std::fs::write(&p, vec![i as u8; 512 * 1024]).unwrap(); // 5 * 512 KiB = 2.5 MiB
        }

        // 2. Multi-part `altium_new.part1..2.rar` beside `altium_new/` -> ONE 2-part item!
        std::fs::create_dir_all(cad.join("altium_new")).unwrap();
        for i in 1..=2 {
            let p = cad.join(format!("altium_new.part{}.rar", i));
            std::fs::write(&p, vec![0xAA; 800 * 1024]).unwrap(); // 2 * 800 KiB = 1.6 MiB
        }

        // 3. Single `keyshot.rar` beside `keyshot/` -> ONE item!
        std::fs::create_dir_all(cad.join("keyshot")).unwrap();
        std::fs::write(cad.join("keyshot.rar"), vec![0xBB; 1_200 * 1024]).unwrap();

        // 4. Unmatched archive `unmatched_backup.rar` (no sibling dir) -> MUST be ignored!
        std::fs::write(cad.join("unmatched_backup.rar"), vec![0xCC; 2 * 1024 * 1024]).unwrap();

        // 5. Stale archive shard `corpus-work/tars/out-ax.tar` (>= 2 MiB, idle 45d) -> stale_archive_shard!
        let stale_tar = tars.join("out-ax.tar");
        std::fs::write(&stale_tar, vec![0xDD; 2_500 * 1024]).unwrap();
        set_mtime_secs(&stale_tar, old_ts);

        // 6. Fresh shard in `tars/` (0d idle) -> MUST NOT be flagged!
        std::fs::write(tars.join("fresh-shard.tar"), vec![0xEE; 2_500 * 1024]).unwrap();

        // 7. Old `.tar` inside `about/docs/` (not a work/CI/staging dir; "about" must NOT match "out"!) -> ignored!
        let non_work_tar = personal.join("family-backup.tar");
        std::fs::write(&non_work_tar, vec![0xFF; 2_500 * 1024]).unwrap();
        set_mtime_secs(&non_work_tar, old_ts);

        let state_dir = tmp.path().join("state");
        let policy = test_policy(state_dir.clone(), vec![share.clone()]);
        let cache = DirSizeCache::open(&state_dir).unwrap();

        let shared_index = SharedFileIndex::build(&policy, now, Some(&cache), None);
        let mut next_id = 1usize;
        let rep = collect_with_index(
            &policy,
            now,
            Some(&cache),
            None,
            Some(&shared_index),
            &mut next_id,
        );

        assert!(rep.ok);
        assert_eq!(rep.reclaimable_bytes, 0, "redundant_archives must be strictly report-only");
        assert_eq!(
            rep.items.len(),
            4,
            "expected 3 extracted matches + 1 stale shard, got: {:?}",
            rep.items
        );

        // Every item must be strictly report-only!
        for item in &rep.items {
            assert!(!item.eligible, "item must never be eligible: {:?}", item);
            assert_eq!(item.action, CollectorAction::Report);
            assert_eq!(item.reclaimable_bytes, 0);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }

        // Verify orcad 5-part group
        let orcad = rep
            .items
            .iter()
            .find(|i| i.label.contains("orcad_part_1/"))
            .expect("missing orcad 5-part group");
        assert_eq!(orcad.kind, "redundant_archive_extracted");
        assert_eq!(orcad.size_bytes, 5 * 512 * 1024);
        assert!(orcad.label.contains("5-part archive"), "label: {}", orcad.label);

        // Verify altium 2-part group
        let altium = rep
            .items
            .iter()
            .find(|i| i.label.contains("altium_new/"))
            .expect("missing altium 2-part group");
        assert_eq!(altium.kind, "redundant_archive_extracted");
        assert_eq!(altium.size_bytes, 2 * 800 * 1024);
        assert!(altium.label.contains("2-part archive"), "label: {}", altium.label);

        // Verify keyshot single archive
        let keyshot = rep
            .items
            .iter()
            .find(|i| i.label.contains("keyshot/"))
            .expect("missing keyshot archive");
        assert_eq!(keyshot.kind, "redundant_archive_extracted");
        assert_eq!(keyshot.size_bytes, 1_200 * 1024);

        // Verify stale shard
        let shard = rep
            .items
            .iter()
            .find(|i| i.kind == "stale_archive_shard")
            .expect("missing stale_archive_shard");
        assert_eq!(shard.path.as_deref(), Some(stale_tar.as_path()));
        assert_eq!(shard.size_bytes, 2_500 * 1024);

        // Ensure unmatched archive and non-work tar were NOT reported
        assert!(
            !rep.items
                .iter()
                .any(|i| i.label.contains("unmatched") || i.label.contains("family-backup"))
        );

        // Regression test: ancestor components ABOVE the scan root (such as `/build` in a Nix
        // sandbox or `/work` mount prefix) must NOT trigger `stale_archive_shard`.
        let root_under_build = PathBuf::from("/build/sandbox/share");
        let personal_under_build = root_under_build.join("about/docs/family-backup.tar");
        assert!(
            !is_stale_shard_location(
                &personal_under_build,
                "family-backup.tar",
                std::slice::from_ref(&root_under_build)
            ),
            "ancestor /build above scan root must not classify personal archive as stale shard"
        );
        let work_under_build = root_under_build.join("corpus-work/tars/out-ax.tar");
        assert!(is_stale_shard_location(
            &work_under_build,
            "out-ax.tar",
            std::slice::from_ref(&root_under_build)
        ));
    }

    #[test]
    fn redundant_archives_detects_stale_xip_installer_in_downloads() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let downloads = home.join("Downloads");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&downloads).unwrap();

        let now = Utc::now();
        let old_ts = now.timestamp() - 67 * 86_400;

        // 1. Stale Apple Xcode .xip in ~/Downloads (3 MiB, idle 67d) -> stale_installer_archive!
        let stale_xip = downloads.join("Xcode_13.4.1.xip");
        std::fs::write(&stale_xip, vec![0x11; 3 * 1024 * 1024]).unwrap();
        set_mtime_secs(&stale_xip, old_ts);

        // 2. Fresh .xip in ~/Downloads (0d idle) -> MUST NOT be flagged!
        let fresh_xip = downloads.join("Xcode_16.0.xip");
        std::fs::write(&fresh_xip, vec![0x22; 3 * 1024 * 1024]).unwrap();

        // 3. Undersized stale .xip (< stale_shard_min_mib = 2 MiB) -> MUST NOT be flagged!
        let small_xip = downloads.join("small_tool.xip");
        std::fs::write(&small_xip, vec![0x33; 512 * 1024]).unwrap();
        set_mtime_secs(&small_xip, old_ts);

        // 4. Stale .tar in ~/Downloads (NOT a work/CI/staging dir) -> MUST NOT emit stale_archive_shard!
        let plain_tar = downloads.join("personal_backup.tar");
        std::fs::write(&plain_tar, vec![0x44; 3 * 1024 * 1024]).unwrap();
        set_mtime_secs(&plain_tar, old_ts);

        // 5. Extracted .xip with matching sibling dir -> redundant_archive_extracted!
        std::fs::create_dir_all(downloads.join("Command_Line_Tools")).unwrap();
        let extracted_xip = downloads.join("Command_Line_Tools.xip");
        std::fs::write(&extracted_xip, vec![0x55; 2 * 1024 * 1024]).unwrap();

        // Empty `cfg.dirs` so `derive_scan_roots` auto-discovers `~/Downloads` via `home_override`.
        let policy = test_policy(state_dir.clone(), Vec::new());
        let cache = DirSizeCache::open(&state_dir).unwrap();

        let shared_index = SharedFileIndex::build_in_home(&policy, Some(&home), now, Some(&cache), None);
        let mut next_id = 1usize;
        let rep = collect_with_index_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            Some(&shared_index),
            &mut next_id,
        );

        assert!(rep.ok);
        assert_eq!(rep.reclaimable_bytes, 0);
        assert_eq!(
            rep.items.len(),
            2,
            "expected 1 stale_installer_archive + 1 redundant_archive_extracted, got: {:?}",
            rep.items
        );

        for item in &rep.items {
            assert!(!item.eligible);
            assert_eq!(item.action, CollectorAction::Report);
            assert_eq!(item.reclaimable_bytes, 0);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }

        let xip_item = rep
            .items
            .iter()
            .find(|i| i.kind == "stale_installer_archive")
            .expect("missing stale_installer_archive for Xcode_13.4.1.xip");
        assert_eq!(xip_item.path.as_deref(), Some(stale_xip.as_path()));
        assert_eq!(xip_item.size_bytes, 3 * 1024 * 1024);
        assert!(
            xip_item.label.contains("Stale Xcode/Apple .xip installer archive")
                && xip_item.label.contains("Xcode_13.4.1.xip")
                && xip_item.label.contains("idle 67d")
                && xip_item.label.contains("report-only"),
            "unexpected label: {}",
            xip_item.label
        );

        let extracted_item = rep
            .items
            .iter()
            .find(|i| i.kind == "redundant_archive_extracted")
            .expect("missing redundant_archive_extracted for Command_Line_Tools.xip");
        assert_eq!(extracted_item.path.as_deref(), Some(extracted_xip.as_path()));

        assert!(
            !rep.items.iter().any(|i| {
                i.label.contains("Xcode_16.0.xip")
                    || i.label.contains("small_tool.xip")
                    || i.label.contains("personal_backup.tar")
            }),
            "unexpected extra items: {:?}",
            rep.items
        );
    }
}

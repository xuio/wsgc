use crate::collectors::file_index::{FLAG_ML_HF_BLOB, SharedFileIndex};
use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::{CollectorAction, MlModelsCollectorConfig, Policy};
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path,
    measure_directory_cached_with_delta, sanitize_basename,
};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// TTL (6 hours) for root scan results when kernel `FsChangeDelta` confirms a clean subtree.
const ROOT_CACHE_CLEAN_TTL_SECS: i64 = 6 * 3_600;

/// TTL (15 minutes) for root scan results validated by `(dev, top_mtime, top_ctime)` without FSEvents.
const ROOT_CACHE_COLD_TTL_SECS: i64 = 900;

/// TTL (30 days) for content-addressed 128 KiB head+tail BLAKE3 fingerprints keyed by `(dev, ino, size, mtime)`.
const FP_CACHE_TTL_SECS: i64 = 30 * 86_400;

/// Window size (64 KiB head + 64 KiB tail = 128 KiB total) for fast ML model fingerprinting.
const FP_WINDOW_BYTES: usize = 64 * 1024;

/// Target ML model regular-file extensions (matched case-insensitively without leading dot).
const MODEL_FILE_EXTENSIONS: &[&str] = &["safetensors", "gguf", "ckpt", "pt", "pth", "onnx"];

/// Directory names skipped during ML model traversal.
const SKIP_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".wsgc-quarantine",
    ".Trash",
    ".Spotlight-V100",
    ".fseventsd",
    "__pycache__",
    ".cargo",
    ".rustup",
    "CoreSimulator",
    "DerivedData",
    "Photos Library.photoslibrary",
];

/// macOS TCC-protected directories under `~/Library` that should never be entered when
/// scanning broad home-derived zones (prevents TCC prompts / `EPERM` noise).
const SKIP_MACOS_LIBRARY_SUBDIRS: &[&str] = &[
    "Mail",
    "Messages",
    "Calendars",
    "Contacts",
    "Photos",
    "Safari",
    "Cookies",
    "HomeKit",
    "IdentityServices",
    "PersonalizationPortrait",
    "Suggestions",
    "CloudStorage",
];

/// Default standard ML cache roots scanned when `cfg.dirs` is empty.
const DEFAULT_ML_CACHE_DIRS: &[&str] = &[
    "~/.cache/huggingface",
    "~/.cache/torch",
    "~/.ollama/models",
    "~/.cache/lm-studio",
    "~/.cache/whisper",
    "~/.cache/vllm",
];

/// Standard ML cache roots considered "managed caches" (files inside these are NOT
/// reported as `ml_model_scattered`, though duplicates across them ARE reported).
const STANDARD_ML_CACHE_PREFIXES: &[&str] = &[
    "~/.cache/huggingface",
    "~/.ollama",
    "~/.cache/lm-studio",
    "~/.cache/torch",
    "~/.cache/whisper",
    "~/.cache/vllm",
];

/// Schema version for `CachedRootScan` stored in `DirSizeCache` KV (`ml_models_root:*`).
const ROOT_SCAN_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelFileMeta {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    #[serde(default)]
    is_bundle: bool,
    #[serde(default)]
    is_blob: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRootScan {
    #[serde(default)]
    schema: u32,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    min_file_mib: u64,
    max_depth: usize,
    files: Vec<ModelFileMeta>,
}

/// Strictly read-only collector detecting duplicate ML model weights (via cached 128 KiB
/// head+tail BLAKE3 fingerprints) and large idle standalone models scattered outside
/// standard model caches.
///
/// SECURITY INVARIANT: ALWAYS emits `eligible = false`, `CollectorAction::Report`,
/// `CollectorPruneOp::None`. Never follows symlinks, never crosses `st_dev` per root,
/// and skips hard-denied paths.
pub fn collect(policy: &Policy, now: DateTime<Utc>, next_id: &mut usize) -> CollectorReport {
    collect_with_delta(policy, now, None, None, next_id)
}

/// Same as `collect`, leveraging `DirSizeCache` KV cache and kernel `FsChangeDelta`
/// (`FSEvents` / `fanotify`) for `<1 ms` warm scans with zero file reads.
pub fn collect_with_delta(
    policy: &Policy,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index(policy, now, dir_cache, delta, None, next_id)
}

/// Same as `collect_with_delta`, consuming a pre-built `SharedFileIndex` to eliminate
/// redundant directory walks across `dedup`, `ml_models`, `sqlite_bloat`, and `redundant_archives`.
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

/// Hermetic variant resolving `~/` cache roots relative to `home_override` (for deterministic tests).
pub fn collect_with_delta_in_home(
    policy: &Policy,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index_in_home(policy, home_override, now, dir_cache, delta, None, next_id)
}

/// Hermetic variant of `collect_with_index` resolving `~/` cache roots relative to `home_override`.
pub fn collect_with_index_in_home(
    policy: &Policy,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    shared_index: Option<&SharedFileIndex>,
    next_id: &mut usize,
) -> CollectorReport {
    let cfg = &policy.collectors.ml_models;
    let now_ts = now.timestamp();
    let min_bytes = cfg.min_file_mib.saturating_mul(1024 * 1024);
    let scattered_min_bytes = cfg.scattered_min_mib.saturating_mul(1024 * 1024);
    let scattered_idle_secs = cfg.scattered_idle_days.saturating_mul(86_400) as i64;

    let scan_roots = derive_scan_roots(policy, cfg, home_override);
    let standard_cache_prefixes = build_standard_cache_prefixes(home_override);

    let mut root_cache_hits = 0usize;
    let mut root_scans = 0usize;
    let mut all_files: Vec<ModelFileMeta> = Vec::new();

    for root in &scan_roots {
        if let Some(idx) = shared_index
            && let Some(indexed) = idx.ml_models_for_root(root, min_bytes, cfg.max_depth)
        {
            root_cache_hits += 1;
            all_files.extend(indexed.into_iter().map(|f| ModelFileMeta {
                path: f.path,
                dev: f.dev,
                ino: f.ino,
                size: f.size,
                mtime: f.mtime,
                is_bundle: f.is_dir,
                is_blob: (f.flags & FLAG_ML_HF_BLOB) != 0,
            }));
            continue;
        }
        let (files, was_hit) = scan_or_load_root(
            root,
            cfg,
            min_bytes,
            now_ts,
            dir_cache,
            delta,
            home_override,
        );
        if was_hit {
            root_cache_hits += 1;
        } else {
            root_scans += 1;
        }
        all_files.extend(files);
    }

    // Deduplicate discovered entries by `(dev, ino)` so overlapping roots/zones or hardlinks
    // never double-count the same inode. Sort deterministically first (preferring paths inside
    // standard caches as representative when the same inode appears under multiple root views).
    all_files.sort_by(|a, b| {
        let a_in_cache = is_inside_standard_cache(&a.path, &standard_cache_prefixes);
        let b_in_cache = is_inside_standard_cache(&b.path, &standard_cache_prefixes);
        b_in_cache
            .cmp(&a_in_cache)
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut deduped: Vec<ModelFileMeta> = Vec::with_capacity(all_files.len());
    for f in all_files {
        if seen_inodes.insert((f.dev, f.ino)) {
            deduped.push(f);
        }
    }

    // Group candidate regular-file model weights by exact byte size.
    let mut size_buckets: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, f) in deduped.iter().enumerate() {
        if !f.is_bundle && f.size >= min_bytes {
            size_buckets.entry(f.size).or_default().push(idx);
        }
    }

    let mut fp_cache_hits = 0usize;
    let mut fp_computed = 0usize;
    let mut already_cloned_skipped = 0usize;
    let mut duplicate_indices: HashSet<usize> = HashSet::new();
    let mut items: Vec<CollectorItem> = Vec::new();

    for (file_size, indices) in size_buckets {
        if indices.len() < 2 {
            continue;
        }
        let mut fp_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for idx in indices {
            let f = &deduped[idx];
            match fingerprint_cached(f, now_ts, dir_cache) {
                Some((fp, hit)) => {
                    if hit {
                        fp_cache_hits += 1;
                    } else {
                        fp_computed += 1;
                    }
                    fp_groups.entry(fp).or_default().push(idx);
                }
                None => continue,
            }
        }

        for (_fp, mut group_indices) in fp_groups {
            if group_indices.len() < 2 {
                continue;
            }
            // Mark all members of a confirmed duplicate fingerprint group so none are
            // double-reported as `ml_model_scattered`.
            for &idx in &group_indices {
                duplicate_indices.insert(idx);
            }

            // Sort oldest mtime first, then path lexicographically for deterministic canonical choice.
            group_indices.sort_by(|&a, &b| {
                deduped[a]
                    .mtime
                    .cmp(&deduped[b].mtime)
                    .then_with(|| deduped[a].path.cmp(&deduped[b].path))
            });

            // Skip files already sharing the same physical disk extent on the same device
            // (APFS clonefile / btrfs/xfs reflink).
            let mut unique_physical: Vec<&ModelFileMeta> = Vec::new();
            let mut seen_phys: HashSet<(u64, u64)> = HashSet::new();
            for &idx in &group_indices {
                let f = &deduped[idx];
                if let Some(off) = first_physical_offset(&f.path)
                    && off > 0
                    && !seen_phys.insert((f.dev, off))
                {
                    already_cloned_skipped += 1;
                    continue;
                }
                unique_physical.push(f);
            }

            if unique_physical.len() < 2 {
                continue;
            }

            let copies = unique_physical.len() as u64;
            let total_bytes = file_size.saturating_mul(copies);
            let reclaimable_bytes = file_size.saturating_mul(copies - 1);
            let canonical = unique_physical[0];
            let newest_mtime = unique_physical
                .iter()
                .map(|f| f.mtime)
                .max()
                .unwrap_or(canonical.mtime);
            let idle_hours = ((now_ts - newest_mtime).max(0) as f64) / 3600.0;

            let cow_hint = if cfg!(target_os = "macos") {
                "APFS clonefile (cp -c)"
            } else {
                "btrfs/xfs reflink (cp --reflink=always)"
            };
            // Prefer a human-readable named model filename (e.g. `model.safetensors`) over a raw
            // content-addressed HF/Ollama hex digest when displaying mixed duplicate groups.
            let display_member = unique_physical
                .iter()
                .find(|f| !f.is_blob)
                .copied()
                .unwrap_or(canonical);
            let display_name = sanitize_basename(&display_member.path);
            let label = format!(
                "{}x {} duplicate ML weight: {} (reclaim ~{} via {} or shared HF cache)",
                copies,
                format_bytes(file_size),
                display_name,
                format_bytes(reclaimable_bytes),
                cow_hint
            );

            let mut block_reasons = vec![format!(
                "report-only: {} identical copies of {} ({} each); consolidate into shared ~/.cache/huggingface or run zero-loss {}",
                copies,
                display_name,
                format_bytes(file_size),
                cow_hint
            )];
            for dup in &unique_physical[1..] {
                block_reasons.push(format!("duplicate copy: {}", dup.path.display()));
            }

            items.push(CollectorItem {
                id: String::new(),
                collector: "ml_models".into(),
                kind: "ml_model_duplicate".into(),
                label,
                path: Some(canonical.path.clone()),
                size_bytes: total_bytes,
                reclaimable_bytes,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons,
            });
        }
    }

    // Report standalone (non-duplicate) large idle ML weights outside standard model caches.
    for (idx, f) in deduped.iter().enumerate() {
        if duplicate_indices.contains(&idx) {
            continue;
        }
        if f.size < scattered_min_bytes {
            continue;
        }
        let idle_secs = now_ts.saturating_sub(f.mtime);
        if idle_secs < scattered_idle_secs {
            continue;
        }
        if is_inside_standard_cache(&f.path, &standard_cache_prefixes) {
            continue;
        }
        let idle_hours = (idle_secs.max(0) as f64) / 3600.0;
        let idle_days = idle_secs.max(0) / 86_400;
        let kind_note = if f.is_bundle {
            "CoreML bundle"
        } else if f.is_blob {
            "ML model blob"
        } else {
            "ML model"
        };
        items.push(CollectorItem {
            id: String::new(),
            collector: "ml_models".into(),
            kind: "ml_model_scattered".into(),
            label: format!(
                "Scattered idle {} ({}, idle {}d): {} (outside standard caches; report-only)",
                kind_note,
                format_bytes(f.size),
                idle_days,
                sanitize_basename(&f.path)
            ),
            path: Some(f.path.clone()),
            size_bytes: f.size,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: large idle ML model weight outside standard caches (~/.cache/huggingface, ~/.ollama, ~/.cache/lm-studio, ~/.cache/torch, ~/.cache/whisper, ~/.cache/vllm); consolidate or archive manually"
                    .into(),
            ],
        });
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
    let dup_count = items
        .iter()
        .filter(|i| i.kind == "ml_model_duplicate")
        .count();
    let scattered_count = items
        .iter()
        .filter(|i| i.kind == "ml_model_scattered")
        .count();

    let detail = format!(
        "models={}, duplicates={}, scattered={}, roots={} (cache_hits={}, walked={}), fp_hits={}, fp_hashed={}, cloned_skipped={}",
        deduped.len(),
        dup_count,
        scattered_count,
        scan_roots.len(),
        root_cache_hits,
        root_scans,
        fp_cache_hits,
        fp_computed,
        already_cloned_skipped
    );

    CollectorReport {
        name: "ml_models".into(),
        enabled: true,
        ok: true,
        detail,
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

pub(crate) fn derive_scan_roots(
    policy: &Policy,
    cfg: &MlModelsCollectorConfig,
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
        for cache_dir in DEFAULT_ML_CACHE_DIRS {
            raw_roots.push(resolve_home_path(cache_dir, home_override));
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for root in raw_roots {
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

fn build_standard_cache_prefixes(home_override: Option<&Path>) -> Vec<PathBuf> {
    let mut prefixes = Vec::new();
    for raw in STANDARD_ML_CACHE_PREFIXES {
        let p = resolve_home_path(raw, home_override);
        if let Ok(canon) = std::fs::canonicalize(&p)
            && canon != p
        {
            prefixes.push(canon);
        }
        prefixes.push(p);
    }
    prefixes
}

fn is_inside_standard_cache(path: &Path, standard_prefixes: &[PathBuf]) -> bool {
    if standard_prefixes.iter().any(|pref| path.starts_with(pref)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path)
        && standard_prefixes.iter().any(|pref| canon.starts_with(pref))
    {
        return true;
    }
    false
}

pub(crate) fn is_model_file_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    MODEL_FILE_EXTENSIONS
        .iter()
        .any(|target| ext.eq_ignore_ascii_case(target))
}

/// Returns `true` when `path`/`name` is an extensionless HuggingFace or Ollama
/// content-addressed model weight blob:
/// - `**/hub/blobs/**` with a 40..=64 char ASCII hex digest filename
/// - `**/models--*/blobs/**` with a 40..=64 char ASCII hex digest filename
/// - `**/blobs/sha256-<40..=64 hex>` (Ollama model blobs)
pub(crate) fn is_ml_blob_file(path: &Path, name: &str) -> bool {
    let is_ollama_hex = name.strip_prefix("sha256-").is_some_and(|hex| {
        (40..=64).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    });
    let is_plain_hex = !is_ollama_hex
        && (40..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_ollama_hex && !is_plain_hex {
        return false;
    }

    let Some(parent) = path.parent() else {
        return false;
    };
    let comps: Vec<String> = parent
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();

    if is_ollama_hex && comps.last().map(|s| s.as_str()) == Some("blobs") {
        return true;
    }

    comps
        .windows(2)
        .any(|w| w[1] == "blobs" && (w[0] == "hub" || w[0].starts_with("models--")))
}

pub(crate) fn is_mlmodelc_bundle_name(name: &str) -> bool {
    name.len() > 9 && name.as_bytes()[name.len() - 9..].eq_ignore_ascii_case(b".mlmodelc")
}

fn should_skip_dir(name: &str, dir_path: &Path, library_root: Option<&Path>) -> bool {
    if SKIP_DIR_NAMES.contains(&name) {
        return true;
    }
    if let Some(lib_root) = library_root
        && dir_path.parent() == Some(lib_root)
        && SKIP_MACOS_LIBRARY_SUBDIRS.contains(&name)
    {
        return true;
    }
    false
}

fn scan_or_load_root(
    root: &Path,
    cfg: &MlModelsCollectorConfig,
    min_bytes: u64,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    home_override: Option<&Path>,
) -> (Vec<ModelFileMeta>, bool) {
    let cache_key = format!("ml_models_root:{}", root.to_string_lossy());
    let subtree_clean =
        delta.is_some_and(|d| d.is_subtree_clean(root) && !d.requires_meta_check_for(root));
    let delta_known_dirty = delta.is_some_and(|d| {
        d.available && !d.is_untracked_subtree(root) && !d.is_subtree_clean(root)
    });

    // Fast path 1: kernel delta proves subtree is clean -> serve 6h TTL cache with ZERO stat/readdir!
    if subtree_clean
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, ROOT_CACHE_CLEAN_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedRootScan>(&raw)
        && cached.schema == ROOT_SCAN_SCHEMA_VERSION
        && cached.min_file_mib == cfg.min_file_mib
        && cached.max_depth == cfg.max_depth
    {
        return (cached.files, true);
    }

    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return (Vec::new(), false);
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return (Vec::new(), false);
    }
    let dev = meta.dev();
    let top_mtime = meta.mtime();
    let top_ctime = meta.ctime();

    // Fast path 2: `(dev, top_mtime, top_ctime)` match within 15m TTL when kernel delta is
    // absent/untracked (never bypass a kernel-confirmed dirty subtree!).
    if !delta_known_dirty
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, ROOT_CACHE_COLD_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedRootScan>(&raw)
        && cached.schema == ROOT_SCAN_SCHEMA_VERSION
        && cached.dev == dev
        && cached.top_mtime == top_mtime
        && cached.top_ctime == top_ctime
        && cached.min_file_mib == cfg.min_file_mib
        && cached.max_depth == cfg.max_depth
    {
        return (cached.files, true);
    }

    let library_root = resolve_home_path("~/Library", home_override);
    let mut found = Vec::new();
    walk_root_for_models(
        root,
        dev,
        min_bytes,
        cfg.max_depth,
        now_ts,
        dir_cache,
        delta,
        Some(&library_root),
        &mut found,
    );

    if let Some(dc) = dir_cache {
        let payload = CachedRootScan {
            schema: ROOT_SCAN_SCHEMA_VERSION,
            dev,
            top_mtime,
            top_ctime,
            min_file_mib: cfg.min_file_mib,
            max_depth: cfg.max_depth,
            files: found.clone(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            dc.put_kv(&cache_key, json, now_ts);
        }
    }

    (found, false)
}

#[allow(clippy::too_many_arguments)]
fn walk_root_for_models(
    root: &Path,
    expected_dev: u64,
    min_bytes: u64,
    max_depth: usize,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    library_root: Option<&Path>,
    out: &mut Vec<ModelFileMeta>,
) {
    if max_depth == 0 {
        return;
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let child_depth = depth + 1;
        let can_descend = child_depth < max_depth;

        #[allow(unused_mut)]
        let mut used_fast_bulk = false;

        #[cfg(target_os = "macos")]
        {
            match crate::fs::fast_list_dir_entries(&dir) {
                Ok(entries) => {
                    used_fast_bulk = true;
                    for entry in entries {
                        if entry.is_mountpoint {
                            continue;
                        }
                        if let Some(d) = entry.dev
                            && d != expected_dev
                        {
                            continue;
                        }
                        match entry.file_type {
                            crate::fs::FastFileType::File => {
                                let p = dir.join(&entry.name);
                                let is_named = is_model_file_name(&entry.name);
                                let is_blob = !is_named && is_ml_blob_file(&p, &entry.name);
                                if !is_named && !is_blob {
                                    continue;
                                }
                                if let Some(len) = entry.data_length
                                    && len < min_bytes
                                {
                                    continue;
                                }
                                if is_hard_denied_path(&p) {
                                    continue;
                                }
                                if let Some(cand) = inspect_model_regular_file(
                                    p,
                                    expected_dev,
                                    min_bytes,
                                    is_blob,
                                ) {
                                    out.push(cand);
                                }
                            }
                            crate::fs::FastFileType::Dir => {
                                let p = dir.join(&entry.name);
                                if is_hard_denied_path(&p) {
                                    continue;
                                }
                                if is_mlmodelc_bundle_name(&entry.name) {
                                    if let Some(bundle) = inspect_mlmodelc_bundle(
                                        p,
                                        expected_dev,
                                        min_bytes,
                                        now_ts,
                                        dir_cache,
                                        delta,
                                    ) {
                                        out.push(bundle);
                                    }
                                    continue;
                                }
                                if !can_descend || entry.dir_entry_count == Some(0) {
                                    continue;
                                }
                                if should_skip_dir(&entry.name, &p, library_root) {
                                    continue;
                                }
                                if entry.dev.is_none() {
                                    let Ok(dm) = std::fs::symlink_metadata(&p) else {
                                        continue;
                                    };
                                    if !dm.is_dir()
                                        || dm.file_type().is_symlink()
                                        || dm.dev() != expected_dev
                                    {
                                        continue;
                                    }
                                }
                                stack.push((p, child_depth));
                            }
                            _ => {}
                        }
                    }
                }
                Err(err) => {
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::EACCES | libc::ENOENT | libc::ENOTDIR)
                    ) {
                        continue;
                    }
                    let Ok(dm) = std::fs::symlink_metadata(&dir) else {
                        continue;
                    };
                    if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                        continue;
                    }
                }
            }
        }

        if !used_fast_bulk {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let p = entry.path();
                if ft.is_file() {
                    let is_named = is_model_file_name(&name);
                    let is_blob = !is_named && is_ml_blob_file(&p, &name);
                    if (!is_named && !is_blob) || is_hard_denied_path(&p) {
                        continue;
                    }
                    if let Some(cand) =
                        inspect_model_regular_file(p, expected_dev, min_bytes, is_blob)
                    {
                        out.push(cand);
                    }
                } else if ft.is_dir() {
                    if is_hard_denied_path(&p) {
                        continue;
                    }
                    if is_mlmodelc_bundle_name(&name) {
                        if let Some(bundle) = inspect_mlmodelc_bundle(
                            p,
                            expected_dev,
                            min_bytes,
                            now_ts,
                            dir_cache,
                            delta,
                        ) {
                            out.push(bundle);
                        }
                        continue;
                    }
                    if !can_descend || should_skip_dir(&name, &p, library_root) {
                        continue;
                    }
                    let Ok(dm) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                        continue;
                    }
                    stack.push((p, child_depth));
                }
            }
        }
    }
}

fn inspect_model_regular_file(
    path: PathBuf,
    expected_dev: u64,
    min_bytes: u64,
    is_blob: bool,
) -> Option<ModelFileMeta> {
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
        return None;
    }
    let size = meta.len();
    if size < min_bytes {
        return None;
    }
    // Skip dataless/completely sparse placeholders (e.g. iCloud offloaded files) to avoid
    // triggering downloads when computing head+tail BLAKE3 fingerprints.
    let alloc = meta.blocks().saturating_mul(512);
    if size > 0 && alloc == 0 {
        return None;
    }
    Some(ModelFileMeta {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
        size,
        mtime: meta.mtime(),
        is_bundle: false,
        is_blob,
    })
}

fn inspect_mlmodelc_bundle(
    path: PathBuf,
    expected_dev: u64,
    min_bytes: u64,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<ModelFileMeta> {
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
        return None;
    }
    let stats = measure_directory_cached_with_delta(
        dir_cache,
        &path,
        expected_dev,
        now_ts,
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    )
    .ok()?;
    if stats.total_bytes < min_bytes {
        return None;
    }
    Some(ModelFileMeta {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
        size: stats.total_bytes,
        mtime: stats.newest_mtime_secs,
        is_bundle: true,
        is_blob: false,
    })
}

/// Fetch or compute the 128 KiB head+tail BLAKE3 fingerprint (`first 64 KiB + last 64 KiB + size`),
/// cached in `DirSizeCache` KV store under `ml_fp:<dev>:<ino>:<size>:<mtime>` so warm scans do ZERO file reads.
fn fingerprint_cached(
    f: &ModelFileMeta,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
) -> Option<(String, bool)> {
    let key = format!("ml_fp:{}:{}:{}:{}", f.dev, f.ino, f.size, f.mtime);
    if let Some(dc) = dir_cache
        && let Some(cached_hex) = dc.get_kv(&key, FP_CACHE_TTL_SECS, now_ts)
        && cached_hex.len() == 64
    {
        return Some((cached_hex, true));
    }

    let hex = compute_head_tail_blake3(&f.path, f.dev, f.ino, f.size).ok()?;
    if let Some(dc) = dir_cache {
        dc.put_kv(&key, hex.clone(), now_ts);
    }
    Some((hex, false))
}

fn compute_head_tail_blake3(
    path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    expected_size: u64,
) -> std::io::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.dev() != expected_dev
        || meta.ino() != expected_ino
        || meta.len() != expected_size
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "model file changed before fingerprinting",
        ));
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(&expected_size.to_le_bytes());

    let mut buf = vec![0u8; FP_WINDOW_BYTES];
    let head_len = expected_size.min(FP_WINDOW_BYTES as u64) as usize;
    read_exact_or_eof(&mut file, &mut buf[..head_len])?;
    hasher.update(&buf[..head_len]);

    if expected_size > FP_WINDOW_BYTES as u64 {
        let tail_start = expected_size - FP_WINDOW_BYTES as u64;
        file.seek(SeekFrom::Start(tail_start))?;
        let n = read_exact_or_eof(&mut file, &mut buf)?;
        hasher.update(&buf[..n]);
    }

    Ok(hasher.finalize().to_hex().to_string())
}

fn read_exact_or_eof(file: &mut std::fs::File, mut buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while !buf.is_empty() {
        match file.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                let tmp = buf;
                buf = &mut tmp[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Query physical disk offset of byte 0 to detect already-CoW-cloned files on APFS (`F_LOG2PHYS`)
/// and Linux btrfs/xfs (`FS_IOC_FIEMAP`). Returns `None` if unsupported.
fn first_physical_offset(path: &Path) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let mut l2p = libc::log2phys {
            l2p_flags: 0,
            l2p_contigbytes: 0,
            l2p_devoffset: 0,
        };
        let rc = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_LOG2PHYS, &mut l2p) };
        if rc == 0 && l2p.l2p_devoffset > 0 {
            Some(l2p.l2p_devoffset as u64)
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        #[repr(C)]
        #[derive(Default)]
        struct FiemapExtent {
            fe_logical: u64,
            fe_physical: u64,
            fe_length: u64,
            fe_reserved64: [u64; 2],
            fe_flags: u32,
            fe_reserved: [u32; 3],
        }
        #[repr(C)]
        #[derive(Default)]
        struct FiemapSingle {
            fm_start: u64,
            fm_length: u64,
            fm_flags: u32,
            fm_mapped_extents: u32,
            fm_extent_count: u32,
            fm_reserved: u32,
            extent: FiemapExtent,
        }
        const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let mut fm = FiemapSingle {
            fm_start: 0,
            fm_length: u64::MAX,
            fm_extent_count: 1,
            ..Default::default()
        };
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP as _, &mut fm) };
        if rc == 0 && fm.fm_mapped_extents >= 1 && fm.extent.fe_physical > 0 {
            Some(fm.extent.fe_physical)
        } else {
            None
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CollectorsConfig, Mode, QuarantineConfig, RadarConfig, T3Config};
    use std::collections::BTreeMap;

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
        collectors.ml_models.enabled = true;
        collectors.ml_models.min_file_mib = 1;
        collectors.ml_models.scattered_min_mib = 2;
        collectors.ml_models.scattered_idle_days = 30;
        collectors.ml_models.dirs = dirs;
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
    fn ml_models_detects_duplicate_safetensors_and_hits_fingerprint_and_root_cache() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let proj_a = home.join("dev/proj_a/weights");
        let proj_b = home.join("dev/proj_b/models");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();

        let payload: Vec<u8> = (0..(1_200 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let copy_a = proj_a.join("llama-3.safetensors");
        let copy_b = proj_b.join("llama-3-copy.safetensors");
        let distinct = proj_b.join("other.safetensors");
        std::fs::write(&copy_a, &payload).unwrap();
        std::fs::write(&copy_b, &payload).unwrap();
        let mut diff_payload = payload.clone();
        // Flip a byte in the tail 64 KiB window so head+tail fingerprint diverges!
        let tail_idx = diff_payload.len() - 128;
        diff_payload[tail_idx] ^= 0xAA;
        std::fs::write(&distinct, &diff_payload).unwrap();

        let policy = test_policy(state_dir.clone(), vec![home.join("dev")]);
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        let mut id1 = 1usize;
        let rep1 = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            &mut id1,
        );
        assert!(rep1.ok);
        assert_eq!(rep1.reclaimable_bytes, 0, "collector must be strictly report-only");
        let dups: Vec<&CollectorItem> = rep1
            .items
            .iter()
            .filter(|i| i.kind == "ml_model_duplicate")
            .collect();
        assert_eq!(dups.len(), 1, "expected 1 duplicate group, got {:?}", rep1.items);
        let dup = dups[0];
        assert!(!dup.eligible);
        assert_eq!(dup.action, CollectorAction::Report);
        assert!(matches!(dup.prune_op, CollectorPruneOp::None));
        assert_eq!(dup.size_bytes, (payload.len() as u64) * 2);
        assert_eq!(dup.reclaimable_bytes, payload.len() as u64);
        assert!(dup.label.contains("2x"));
        assert!(dup.label.contains("safetensors"));
        assert!(rep1.detail.contains("fp_hashed=3"), "detail: {}", rep1.detail);

        // Warm scan with clean kernel delta MUST hit BOTH root cache and fingerprint cache (0 hashes)!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id2 = 1usize;
        let rep2 = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            Some(&clean_delta),
            &mut id2,
        );
        assert_eq!(rep2.items.len(), rep1.items.len());
        assert_eq!(rep2.total_bytes, rep1.total_bytes);
        assert!(
            rep2.detail.contains("cache_hits=1") && rep2.detail.contains("fp_hits=3") && rep2.detail.contains("fp_hashed=0"),
            "expected full warm cache hit, got: {}",
            rep2.detail
        );
    }

    #[test]
    fn ml_models_detects_scattered_idle_gguf_outside_cache_and_skips_standard_cache_and_fresh() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let outside_dir = home.join("dev/experiments");
        let hf_cache = home.join(".cache/huggingface/models");
        let ollama_cache = home.join(".ollama/models/blobs");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::create_dir_all(&hf_cache).unwrap();
        std::fs::create_dir_all(&ollama_cache).unwrap();

        let now = Utc::now();
        let old_ts = now.timestamp() - 45 * 86_400; // 45 days idle (>= 30d)
        let fresh_ts = now.timestamp() - 2 * 86_400; // 2 days idle (< 30d)

        let scattered_gguf = outside_dir.join("qwen-32b.Q4_K_M.gguf");
        let fresh_gguf = outside_dir.join("fresh-model.gguf");
        let cached_hf_gguf = hf_cache.join("cached-hf.gguf");
        let cached_ollama_gguf = ollama_cache.join("cached-ollama.gguf");

        std::fs::write(&scattered_gguf, vec![1u8; 2_200 * 1024]).unwrap();
        std::fs::write(&fresh_gguf, vec![2u8; 2_300 * 1024]).unwrap();
        std::fs::write(&cached_hf_gguf, vec![3u8; 2_400 * 1024]).unwrap();
        std::fs::write(&cached_ollama_gguf, vec![4u8; 2_500 * 1024]).unwrap();

        set_mtime_secs(&scattered_gguf, old_ts);
        set_mtime_secs(&fresh_gguf, fresh_ts);
        set_mtime_secs(&cached_hf_gguf, old_ts);
        set_mtime_secs(&cached_ollama_gguf, old_ts);

        let policy = test_policy(
            state_dir.clone(),
            vec![outside_dir.clone(), hf_cache.clone(), ollama_cache.clone()],
        );
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let mut id = 1usize;
        let rep = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            &mut id,
        );
        assert!(rep.ok);
        assert_eq!(rep.items.len(), 1, "only scattered idle outside-cache model should be reported, got {:?}", rep.items);
        let item = &rep.items[0];
        assert_eq!(item.kind, "ml_model_scattered");
        assert_eq!(item.path.as_deref(), Some(scattered_gguf.as_path()));
        assert!(!item.eligible);
        assert_eq!(item.action, CollectorAction::Report);
        assert_eq!(item.reclaimable_bytes, 0);
        assert!(matches!(item.prune_op, CollectorPruneOp::None));
    }

    #[test]
    fn ml_models_deduplicates_overlapping_roots_by_inode_and_never_follows_symlinks() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let parent = home.join("dev");
        let child = parent.join("ml_sub");
        std::fs::create_dir_all(&child).unwrap();

        let real_model = child.join("weights.onnx");
        std::fs::write(&real_model, vec![9u8; 1_500 * 1024]).unwrap();
        std::os::unix::fs::symlink(&real_model, child.join("weights_link.onnx")).unwrap();

        // Both parent and child are listed as roots -> same inode seen twice must NOT trigger false duplicate!
        let policy = test_policy(state_dir.clone(), vec![parent, child]);
        let mut id = 1usize;
        let rep = collect_with_delta_in_home(&policy, Some(&home), Utc::now(), None, None, &mut id);
        assert!(rep.ok);
        assert!(
            rep.items.is_empty(),
            "overlapping roots / symlink must not produce false duplicates: {:?}",
            rep.items
        );
        assert!(rep.detail.contains("models=1"), "detail: {}", rep.detail);
    }

    #[test]
    fn ml_models_detects_scattered_idle_mlmodelc_bundle_and_invalidates_on_dirty_delta() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let dev_dir = home.join("dev/coreml");
        let bundle = dev_dir.join("WhisperLarge.mlmodelc");
        std::fs::create_dir_all(&bundle).unwrap();
        let weights = bundle.join("weights.bin");
        std::fs::write(&weights, vec![7u8; 2_200 * 1024]).unwrap();

        let now = Utc::now();
        let old_ts = now.timestamp() - 40 * 86_400;
        set_mtime_secs(&weights, old_ts);
        set_mtime_secs(&bundle, old_ts);

        let policy = test_policy(state_dir.clone(), vec![dev_dir.clone()]);
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let mut id1 = 1usize;
        let rep1 = collect_with_delta_in_home(&policy, Some(&home), now, Some(&cache), None, &mut id1);
        assert_eq!(rep1.items.len(), 1);
        assert_eq!(rep1.items[0].kind, "ml_model_scattered");
        assert_eq!(rep1.items[0].path.as_deref(), Some(bundle.as_path()));
        assert!(rep1.items[0].label.contains("CoreML bundle"));

        // Add a new model inside a nested subdir (leaving `dev_dir` top_mtime untouched) and
        // pass a dirty FsChangeDelta -> MUST NOT serve stale root cache!
        let nested = dev_dir.join("sub");
        std::fs::create_dir_all(&nested).unwrap();
        let new_pt = nested.join("extra.PT");
        std::fs::write(&new_pt, vec![8u8; 2_300 * 1024]).unwrap();
        set_mtime_secs(&new_pt, old_ts);

        let mut dirty_delta = FsChangeDelta {
            available: true,
            source: "test:dirty".into(),
            ..Default::default()
        };
        dirty_delta.record_dirty_dir(&nested);

        let mut id2 = 1usize;
        let rep2 = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            Some(&dirty_delta),
            &mut id2,
        );
        assert_eq!(
            rep2.items.len(),
            2,
            "dirty delta must bypass cold root cache and discover new .PT model: {:?}",
            rep2.items
        );
    }

    #[test]
    fn ml_models_detects_hf_and_ollama_extensionless_blobs_as_duplicates_and_scattered() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let share = tmp.path().join("srv_share");

        // 1. Extensionless HF blob in `wsp1/hf/hub/blobs/64/<64-hex>` matching named `whisper-large-v3/model.safetensors`
        let hf_blob_dir = share.join("wsp1/hf/hub/blobs/64");
        let named_dir = share.join("whisper-large-v3");
        // 2. Scattered standalone HF blob in `corpus-work/e3probe/hf/hub/blobs/41/<64-hex>` (idle 45d)
        let scattered_hf_dir = share.join("corpus-work/e3probe/hf/hub/blobs/41");
        // 3. Scattered HF `models--*/blobs/<40-hex>` (idle 45d)
        let models_blob_dir = share.join("work/models--Qwen--Qwen3-ForcedAligner-0.6B/blobs");
        // 4. Ollama `blobs/sha256-<64-hex>` inside `~/.ollama` (NOT scattered) AND a copy in `work/ollama/blobs/sha256-...` (duplicate!)
        let ollama_std_blobs = home.join(".ollama/models/blobs");
        let ollama_dup_blobs = share.join("work/ollama/blobs");
        // 5. Noise files that MUST NOT be misclassified: non-hex inside `hub/blobs/` and hex outside `blobs/`
        let random_dir = share.join("random_dir");

        for d in [
            &hf_blob_dir,
            &named_dir,
            &scattered_hf_dir,
            &models_blob_dir,
            &ollama_std_blobs,
            &ollama_dup_blobs,
            &random_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let now = Utc::now();
        let old_ts = now.timestamp() - 45 * 86_400;

        let whisper_bytes: Vec<u8> = (0..(1_300 * 1024))
            .map(|i| ((i * 29 + 7) % 251) as u8)
            .collect();
        let hf_blob = hf_blob_dir
            .join("64ab5cd60123456789abcdef0123456789abcdef0123456789abcdef01234567");
        let whisper_named = named_dir.join("model.safetensors");
        std::fs::write(&hf_blob, &whisper_bytes).unwrap();
        std::fs::write(&whisper_named, &whisper_bytes).unwrap();

        let scattered_hf = scattered_hf_dir
            .join("41db91eb0123456789abcdef0123456789abcdef0123456789abcdef01234567");
        std::fs::write(&scattered_hf, vec![0x31u8; 2_200 * 1024]).unwrap();
        set_mtime_secs(&scattered_hf, old_ts);

        let scattered_models_blob =
            models_blob_dir.join("abcdef0123456789abcdef0123456789abcdef01");
        std::fs::write(&scattered_models_blob, vec![0x32u8; 2_300 * 1024]).unwrap();
        set_mtime_secs(&scattered_models_blob, old_ts);

        let ollama_bytes: Vec<u8> = (0..(1_500 * 1024))
            .map(|i| ((i * 17 + 11) % 241) as u8)
            .collect();
        let ollama_name =
            "sha256-9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba";
        let ollama_std = ollama_std_blobs.join(ollama_name);
        let ollama_dup = ollama_dup_blobs.join(ollama_name);
        std::fs::write(&ollama_std, &ollama_bytes).unwrap();
        std::fs::write(&ollama_dup, &ollama_bytes).unwrap();
        // Standalone Ollama blob inside `~/.ollama/models/blobs/` -> standard cache, NOT scattered!
        let ollama_std_only = ollama_std_blobs
            .join("sha256-1111111111111111111111111111111111111111111111111111111111111111");
        std::fs::write(&ollama_std_only, vec![0x33u8; 2_400 * 1024]).unwrap();
        set_mtime_secs(&ollama_std_only, old_ts);

        // False-positive traps (must be ignored!)
        let incomplete_blob = hf_blob_dir.join(
            "64ab5cd60123456789abcdef0123456789abcdef0123456789abcdef01234567.incomplete",
        );
        let random_non_blob = hf_blob_dir.join("notes_not_hex");
        let hex_outside_blobs = random_dir
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        std::fs::write(&incomplete_blob, vec![0x44u8; 2_500 * 1024]).unwrap();
        std::fs::write(&random_non_blob, vec![0x45u8; 2_500 * 1024]).unwrap();
        std::fs::write(&hex_outside_blobs, vec![0x46u8; 2_500 * 1024]).unwrap();
        set_mtime_secs(&incomplete_blob, old_ts);
        set_mtime_secs(&random_non_blob, old_ts);
        set_mtime_secs(&hex_outside_blobs, old_ts);

        let policy = test_policy(
            state_dir.clone(),
            vec![share.clone(), ollama_std_blobs.clone()],
        );
        let cache = DirSizeCache::open(&state_dir).unwrap();

        // Test 1: via SharedFileIndex
        let shared_idx = SharedFileIndex::build_in_home(&policy, Some(&home), now, Some(&cache), None);
        let mut id1 = 1usize;
        let rep_idx = collect_with_index_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            Some(&shared_idx),
            &mut id1,
        );

        // Test 2: standalone walk (without SharedFileIndex) -> MUST produce identical results!
        let mut id2 = 1usize;
        let rep_standalone = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            None,
            None,
            &mut id2,
        );

        for (label, rep) in [("indexed", &rep_idx), ("standalone", &rep_standalone)] {
            assert!(rep.ok, "{} failed", label);
            let dups: Vec<&CollectorItem> = rep
                .items
                .iter()
                .filter(|i| i.kind == "ml_model_duplicate")
                .collect();
            let scattered: Vec<&CollectorItem> = rep
                .items
                .iter()
                .filter(|i| i.kind == "ml_model_scattered")
                .collect();
            assert_eq!(
                dups.len(),
                2,
                "{}: expected 2 duplicate groups (HF blob+safetensors AND Ollama blob dup), got {:?}",
                label,
                dups
            );
            assert!(
                dups.iter().any(|d| d.label.contains("model.safetensors")),
                "{}: expected HF blob + model.safetensors group, got {:?}",
                label,
                dups
            );
            assert!(
                dups.iter().any(|d| d.label.contains("sha256-9876543210")),
                "{}: expected Ollama sha256-* duplicate group, got {:?}",
                label,
                dups
            );
            assert_eq!(
                scattered.len(),
                2,
                "{}: expected 2 scattered HF blobs outside standard cache, got {:?}",
                label,
                scattered
            );
            let scattered_paths: HashSet<&Path> = scattered
                .iter()
                .filter_map(|i| i.path.as_deref())
                .collect();
            assert!(scattered_paths.contains(scattered_hf.as_path()));
            assert!(scattered_paths.contains(scattered_models_blob.as_path()));
            assert!(!scattered_paths.contains(ollama_std_only.as_path()));
            assert!(!scattered_paths.contains(incomplete_blob.as_path()));
            assert!(!scattered_paths.contains(random_non_blob.as_path()));
            assert!(!scattered_paths.contains(hex_outside_blobs.as_path()));
        }
    }

    #[test]
    fn is_mlmodelc_bundle_name_handles_multibyte_utf8_without_panicking() {
        // Multi-byte UTF-8 chars where `len() - 9` falls mid-codepoint (e.g. 'Ö' [0..2], 'т' [2..4]).
        assert!(!is_mlmodelc_bundle_name("Öffentlich"));
        assert!(!is_mlmodelc_bundle_name("abт12345678"));
        assert!(is_mlmodelc_bundle_name("Öffentlich.mlmodelc"));
        assert!(is_mlmodelc_bundle_name("модель.MLMODELC"));
        assert!(!is_mlmodelc_bundle_name(".mlmodelc"));
    }
}

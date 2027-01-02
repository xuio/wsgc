use crate::collectors::dedup::is_btrfs_nocow;
use crate::collectors::ml_models::{
    derive_scan_roots as derive_ml_roots, is_ml_blob_file, is_mlmodelc_bundle_name,
    is_model_file_name,
};
use crate::collectors::redundant_archives::{
    derive_scan_roots as derive_archive_roots, is_split_zip_part, parse_archive_name,
};
use crate::collectors::sqlite_bloat::{
    derive_scan_roots as derive_sqlite_roots, is_sqlite_candidate_name,
};
use crate::config::Policy;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path,
    measure_directory_cached_with_delta,
};
use chrono::{DateTime, Utc};
use globset::GlobSet;
use jwalk::rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Schema version persisted inside `fidx_root:*` and `fidx_child:*` KV cache entries.
pub const FILE_INDEX_SCHEMA_VERSION: u32 = 2;

/// Default maximum recursion depth from each indexed root.
pub const DEFAULT_FILE_INDEX_MAX_DEPTH: usize = 8;

/// TTL (6 hours) for kernel-clean `fidx_root:*` / `fidx_child:*` cache entries.
const FIDX_CLEAN_TTL_SECS: i64 = 6 * 3_600;

/// TTL (15 minutes) for cold `(dev, top_mtime, top_ctime)` validation when kernel delta is absent.
const FIDX_COLD_TTL_SECS: i64 = 900;

/// Compact classification bitmask for `IndexedFile.flags`.
pub const FLAG_LARGE_DEDUP: u8 = 1 << 0;
pub const FLAG_ML_MODEL: u8 = 1 << 1;
pub const FLAG_ML_HF_BLOB: u8 = 1 << 2;
pub const FLAG_SQLITE: u8 = 1 << 3;
pub const FLAG_ARCHIVE: u8 = 1 << 4;
pub const FLAG_NOCOW: u8 = 1 << 5;

/// Directory names skipped during shared index traversal.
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

/// macOS TCC-protected directories under `~/Library` skipped when scanning broad home zones.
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

/// Compact indexed filesystem entry captured during the single-pass walk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedFile {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub mtime: i64,
    #[serde(default)]
    pub ctime: i64,
    pub nlink: u64,
    pub is_dir: bool,
    pub flags: u8,
}

/// Archive file candidate paired with immediate sibling directory basenames captured
/// during the exact same directory enumeration (ZERO extra syscalls).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveCandidate {
    pub path: PathBuf,
    pub parent_dir: PathBuf,
    pub file_name: String,
    pub size: u64,
    pub mtime: i64,
    #[serde(default)]
    pub dev: u64,
    #[serde(default)]
    pub ino: u64,
    pub sibling_dirs: Vec<String>,
}

/// Minimum thresholds and depth parameters governing a `SharedFileIndex` build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndexParams {
    pub min_large_bytes: u64,
    pub min_ml_bytes: u64,
    pub min_sqlite_bytes: u64,
    pub min_archive_bytes: u64,
    pub max_depth: usize,
}

impl FileIndexParams {
    /// Derive index parameters from enabled collectors in `policy`.
    pub fn from_policy(policy: &Policy) -> Self {
        let c = &policy.collectors;
        let min_large_bytes = if c.dedup.enabled {
            c.dedup.min_file_mib.max(1).saturating_mul(1024 * 1024)
        } else {
            u64::MAX
        };
        let min_ml_bytes = if c.ml_models.enabled {
            c.ml_models.min_file_mib.saturating_mul(1024 * 1024)
        } else {
            u64::MAX
        };
        let min_sqlite_bytes = if c.sqlite_bloat.enabled {
            c.sqlite_bloat.min_db_mib.saturating_mul(1024 * 1024)
        } else {
            u64::MAX
        };
        let min_archive_bytes = if c.redundant_archives.enabled {
            c.redundant_archives
                .min_archive_mib
                .min(c.redundant_archives.stale_shard_min_mib)
                .saturating_mul(1024 * 1024)
        } else {
            u64::MAX
        };

        let mut max_depth = DEFAULT_FILE_INDEX_MAX_DEPTH;
        if c.dedup.enabled {
            max_depth = max_depth.max(c.dedup.max_depth);
        }
        if c.ml_models.enabled {
            max_depth = max_depth.max(c.ml_models.max_depth);
        }
        if c.sqlite_bloat.enabled {
            max_depth = max_depth.max(c.sqlite_bloat.max_depth);
        }
        // Defensive ceiling so misconfigured policies cannot explode traversal depth.
        max_depth = max_depth.min(16);

        Self {
            min_large_bytes,
            min_ml_bytes,
            min_sqlite_bytes,
            min_archive_bytes,
            max_depth,
        }
    }

    /// Minimal parameter set indexing ONLY archive candidates (used by standalone `redundant_archives`).
    pub fn archives_only(min_archive_bytes: u64, max_depth: usize) -> Self {
        Self {
            min_large_bytes: u64::MAX,
            min_ml_bytes: u64::MAX,
            min_sqlite_bytes: u64::MAX,
            min_archive_bytes,
            max_depth,
        }
    }

    /// Minimum per-part byte size for multi-part archive segments so multi-part groups whose
    /// combined size exceeds `min_archive_bytes` are still captured even if individual segments are smaller.
    fn min_multipart_archive_bytes(&self) -> u64 {
        if self.min_archive_bytes == u64::MAX {
            u64::MAX
        } else {
            (self.min_archive_bytes / 16).min(1024 * 1024)
        }
    }

    fn want_large(&self) -> bool {
        self.min_large_bytes != u64::MAX
    }

    fn want_ml(&self) -> bool {
        self.min_ml_bytes != u64::MAX
    }

    fn want_sqlite(&self) -> bool {
        self.min_sqlite_bytes != u64::MAX
    }

    fn want_archive(&self) -> bool {
        self.min_archive_bytes != u64::MAX
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRootIndex {
    schema: u32,
    dev: u64,
    params: FileIndexParams,
    files: Vec<IndexedFile>,
    archives: Vec<ArchiveCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedChildIndex {
    schema: u32,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    remaining_depth: usize,
    params: FileIndexParams,
    files: Vec<IndexedFile>,
    archives: Vec<ArchiveCandidate>,
}

#[derive(Debug, Clone)]
struct IndexedRoot {
    root: PathBuf,
    dev: u64,
    max_depth: usize,
    files: Vec<IndexedFile>,
    archives: Vec<ArchiveCandidate>,
}

/// Unified single-pass, depth-1 dirty-child incremental filesystem index shared across
/// `dedup`, `ml_models`, `sqlite_bloat`, and `redundant_archives`.
#[derive(Debug, Clone)]
pub struct SharedFileIndex {
    params: FileIndexParams,
    roots: Vec<IndexedRoot>,
    root_lookup: HashMap<PathBuf, usize>,
    /// Collapsed child roots (`child_root -> parent_idx` in `roots`) already covered by an
    /// indexed ancestor root on the same `st_dev` with sufficient remaining depth.
    collapsed_roots: HashMap<PathBuf, usize>,
    roots_hit: usize,
    child_hits: usize,
    children_walked: usize,
}

impl SharedFileIndex {
    /// Build a unified single-pass file index for all roots needed by the enabled indexed
    /// collectors (`dedup`, `ml_models`, `sqlite_bloat`, `redundant_archives`).
    pub fn build(
        policy: &Policy,
        now: DateTime<Utc>,
        dir_cache: Option<&DirSizeCache>,
        delta: Option<&FsChangeDelta>,
    ) -> Self {
        Self::build_in_home(policy, None, now, dir_cache, delta)
    }

    /// Hermetic variant resolving `~/` roots relative to `home_override`.
    pub fn build_in_home(
        policy: &Policy,
        home_override: Option<&Path>,
        now: DateTime<Utc>,
        dir_cache: Option<&DirSizeCache>,
        delta: Option<&FsChangeDelta>,
    ) -> Self {
        let params = FileIndexParams::from_policy(policy);
        let requested = collect_policy_roots(policy, home_override);
        Self::build_from_requested(
            requested,
            params,
            home_override,
            now.timestamp(),
            dir_cache,
            delta,
        )
    }

    /// Build a `SharedFileIndex` over an explicit list of roots with custom parameters.
    pub fn build_for_roots(
        roots: Vec<PathBuf>,
        params: FileIndexParams,
        home_override: Option<&Path>,
        now_ts: i64,
        dir_cache: Option<&DirSizeCache>,
        delta: Option<&FsChangeDelta>,
    ) -> Self {
        let requested: Vec<(PathBuf, usize)> = roots
            .into_iter()
            .map(|r| (r, params.max_depth))
            .collect();
        Self::build_from_requested(requested, params, home_override, now_ts, dir_cache, delta)
    }

    fn build_from_requested(
        requested: Vec<(PathBuf, usize)>,
        params: FileIndexParams,
        home_override: Option<&Path>,
        now_ts: i64,
        dir_cache: Option<&DirSizeCache>,
        delta: Option<&FsChangeDelta>,
    ) -> Self {
        let library_root = resolve_home_path("~/Library", home_override);
        let (effective_roots, collapsed_pairs) =
            collapse_requested_roots(requested, params.max_depth, Some(&library_root));

        let roots_hit_ctr = AtomicUsize::new(0);
        let child_hits_ctr = AtomicUsize::new(0);
        let children_walked_ctr = AtomicUsize::new(0);

        let index_one = |(root, root_dev): &(PathBuf, u64)| -> Option<IndexedRoot> {
            index_single_root(
                root,
                *root_dev,
                params,
                now_ts,
                dir_cache,
                delta,
                Some(&library_root),
                &roots_hit_ctr,
                &child_hits_ctr,
                &children_walked_ctr,
            )
        };

        let indexed_roots: Vec<IndexedRoot> = if effective_roots.len() > 1 {
            effective_roots
                .par_iter()
                .filter_map(index_one)
                .collect()
        } else {
            effective_roots
                .iter()
                .filter_map(index_one)
                .collect()
        };

        let mut root_lookup = HashMap::with_capacity(indexed_roots.len());
        for (idx, ir) in indexed_roots.iter().enumerate() {
            root_lookup.insert(ir.root.clone(), idx);
        }

        let mut collapsed_roots = HashMap::new();
        for (child_root, parent_root) in collapsed_pairs {
            if let Some(&parent_idx) = root_lookup.get(&parent_root) {
                collapsed_roots.insert(child_root, parent_idx);
            }
        }

        Self {
            params,
            roots: indexed_roots,
            root_lookup,
            collapsed_roots,
            roots_hit: roots_hit_ctr.load(Ordering::Relaxed),
            child_hits: child_hits_ctr.load(Ordering::Relaxed),
            children_walked: children_walked_ctr.load(Ordering::Relaxed),
        }
    }

    /// Summary cache stats: `(roots_hit, child_hits, children_walked)`.
    pub fn stats(&self) -> (usize, usize, usize) {
        (self.roots_hit, self.child_hits, self.children_walked)
    }

    /// Total number of distinct top-level roots indexed.
    pub fn root_count(&self) -> usize {
        self.roots.len()
    }

    /// Look up the indexed root covering `query_root`, returning `(indexed_root, is_exact_or_collapsed)`.
    fn resolve_root(&self, query_root: &Path) -> Option<(&IndexedRoot, bool)> {
        if let Some(&idx) = self.root_lookup.get(query_root) {
            return Some((&self.roots[idx], true));
        }
        if let Some(&idx) = self.collapsed_roots.get(query_root) {
            return Some((&self.roots[idx], true));
        }
        // Fallback: check if any indexed root is a strict path prefix of `query_root`.
        for ir in &self.roots {
            if query_root.starts_with(&ir.root) {
                return Some((ir, false));
            }
        }
        None
    }

    /// Return indexed ML model entries (named weights, extensionless HF/Ollama blobs,
    /// and `.mlmodelc` bundles) across all requested `roots`.
    pub fn ml_models_for_roots(&self, roots: &[PathBuf]) -> Vec<IndexedFile> {
        let mut out = Vec::new();
        for root in roots {
            if let Some(files) =
                self.ml_models_for_root(root, self.params.min_ml_bytes, self.params.max_depth)
            {
                out.extend(files);
            }
        }
        out
    }

    /// Return indexed ML model entries under a single `root`, or `None` if `root` is not
    /// adequately covered by this `SharedFileIndex`.
    pub fn ml_models_for_root(
        &self,
        root: &Path,
        min_bytes: u64,
        max_depth: usize,
    ) -> Option<Vec<IndexedFile>> {
        if !self.params.want_ml() || self.params.min_ml_bytes > min_bytes {
            return None;
        }
        let (ir, exact_or_collapsed) = self.resolve_root(root)?;
        if !exact_or_collapsed {
            let depth_diff = root.strip_prefix(&ir.root).ok()?.components().count();
            if depth_diff.saturating_add(max_depth) > ir.max_depth {
                return None;
            }
        } else if ir.root == root && ir.max_depth < max_depth {
            return None;
        }

        let mut out = Vec::new();
        for f in &ir.files {
            if (f.flags & (FLAG_ML_MODEL | FLAG_ML_HF_BLOB)) == 0 {
                continue;
            }
            if f.size < min_bytes {
                continue;
            }
            let Ok(rel) = f.path.strip_prefix(root) else {
                continue;
            };
            let rel_depth = rel.components().count();
            if rel_depth == 0 || rel_depth > max_depth {
                continue;
            }
            out.push(f.clone());
        }
        Some(out)
    }

    /// Return indexed SQLite candidate files across all requested `roots` up to `max_depth`.
    pub fn sqlite_files_for_roots(&self, roots: &[PathBuf], max_depth: usize) -> Vec<IndexedFile> {
        let mut out = Vec::new();
        for root in roots {
            if let Some(files) =
                self.sqlite_files_for_root(root, self.params.min_sqlite_bytes, max_depth)
            {
                out.extend(files);
            }
        }
        out
    }

    /// Return indexed SQLite candidate files under a single `root`, or `None` if `root` is not
    /// adequately covered by this `SharedFileIndex`.
    pub fn sqlite_files_for_root(
        &self,
        root: &Path,
        min_bytes: u64,
        max_depth: usize,
    ) -> Option<Vec<IndexedFile>> {
        if !self.params.want_sqlite() || self.params.min_sqlite_bytes > min_bytes {
            return None;
        }
        let (ir, exact_or_collapsed) = self.resolve_root(root)?;
        if !exact_or_collapsed {
            let depth_diff = root.strip_prefix(&ir.root).ok()?.components().count();
            if depth_diff.saturating_add(max_depth) > ir.max_depth {
                return None;
            }
        } else if ir.root == root && ir.max_depth < max_depth {
            return None;
        }

        let mut out = Vec::new();
        for f in &ir.files {
            if (f.flags & FLAG_SQLITE) == 0 || f.is_dir {
                continue;
            }
            if f.size < min_bytes {
                continue;
            }
            let Ok(rel) = f.path.strip_prefix(root) else {
                continue;
            };
            let rel_depth = rel.components().count();
            if rel_depth == 0 || rel_depth > max_depth {
                continue;
            }
            out.push(f.clone());
        }
        Some(out)
    }

    /// Return indexed archive candidates (with sibling dir names) across all requested `roots`.
    pub fn archives_for_roots(&self, roots: &[PathBuf]) -> Vec<ArchiveCandidate> {
        let mut out = Vec::new();
        for root in roots {
            if let Some(cands) = self.archives_for_root(root) {
                out.extend(cands);
            }
        }
        out
    }

    /// Return indexed archive candidates under a single `root`, or `None` if not covered.
    pub fn archives_for_root(&self, root: &Path) -> Option<Vec<ArchiveCandidate>> {
        if !self.params.want_archive() {
            return None;
        }
        let (ir, _) = self.resolve_root(root)?;
        let mut out = Vec::new();
        for a in &ir.archives {
            if a.path.starts_with(root) {
                out.push(a.clone());
            }
        }
        Some(out)
    }

    /// Return indexed large regular files (`>= min_bytes`, non-sparse, non-NOCOW, respecting
    /// `excludes` globs) under `root`, or `None` if `root` is not covered by this index.
    pub fn large_files_for_root(
        &self,
        root: &Path,
        min_bytes: u64,
        excludes: &GlobSet,
    ) -> Option<Vec<IndexedFile>> {
        self.large_files_for_root_with_depth(root, min_bytes, self.params.max_depth, excludes)
    }

    /// Same as `large_files_for_root`, enforcing an explicit `max_depth` relative to `root`.
    pub fn large_files_for_root_with_depth(
        &self,
        root: &Path,
        min_bytes: u64,
        max_depth: usize,
        excludes: &GlobSet,
    ) -> Option<Vec<IndexedFile>> {
        if !self.params.want_large() || self.params.min_large_bytes > min_bytes {
            return None;
        }
        let (ir, exact_or_collapsed) = self.resolve_root(root)?;
        let depth_diff = root.strip_prefix(&ir.root).ok()?.components().count();
        if !exact_or_collapsed && depth_diff.saturating_add(max_depth) > ir.max_depth {
            return None;
        }
        if ir.root == root && ir.max_depth < max_depth {
            return None;
        }

        let mut out = Vec::new();
        for f in &ir.files {
            if f.is_dir
                || (f.flags & FLAG_LARGE_DEDUP) == 0
                || (f.flags & FLAG_NOCOW) != 0
            {
                continue;
            }
            if f.size < min_bytes || f.blocks.saturating_mul(512) < min_bytes / 2 {
                continue;
            }
            if f.dev != ir.dev || is_hard_denied_path(&f.path) {
                continue;
            }
            let Ok(rel) = f.path.strip_prefix(root) else {
                continue;
            };
            let rel_depth = rel.components().count();
            if rel_depth == 0 || rel_depth > max_depth {
                continue;
            }
            if excludes.is_match(rel)
                || rel
                    .components()
                    .any(|c| excludes.is_match(c.as_os_str()))
            {
                continue;
            }
            out.push(f.clone());
        }
        Some(out)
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

fn collect_policy_roots(policy: &Policy, home_override: Option<&Path>) -> Vec<(PathBuf, usize)> {
    let mut requested: HashMap<PathBuf, usize> = HashMap::new();
    let mut add = |path: PathBuf, req_depth: usize| {
        requested
            .entry(path)
            .and_modify(|d| *d = (*d).max(req_depth))
            .or_insert(req_depth);
    };

    if policy.collectors.dedup.enabled {
        for d in &policy.collectors.dedup.dirs {
            let expanded = if home_override.is_some() {
                resolve_home_path(&d.to_string_lossy(), home_override)
            } else {
                crate::config::expand_tilde(d)
            };
            add(expanded, policy.collectors.dedup.max_depth);
        }
    }

    if policy.collectors.ml_models.enabled {
        let cfg = &policy.collectors.ml_models;
        let explicit = !cfg.dirs.is_empty();
        for d in derive_ml_roots(policy, cfg, home_override) {
            // Auto-derived standard ML caches (`~/.cache/huggingface`, `~/.ollama/models`, etc.)
            // only need depth <= 5 (covering `hub/models--*/blobs/<sha>` and `blobs/sha256-*`),
            // allowing them to collapse cleanly under `/home/<user>` when home is already indexed!
            let req = if !explicit && is_default_ml_subcache(&d, home_override) {
                cfg.max_depth.min(5)
            } else {
                cfg.max_depth
            };
            add(d, req);
        }
    }

    if policy.collectors.sqlite_bloat.enabled {
        let cfg = &policy.collectors.sqlite_bloat;
        for d in derive_sqlite_roots(policy, cfg, home_override) {
            add(d, cfg.max_depth);
        }
    }

    if policy.collectors.redundant_archives.enabled {
        let cfg = &policy.collectors.redundant_archives;
        let explicit = !cfg.dirs.is_empty();
        let default_downloads = resolve_home_path("~/Downloads", home_override);
        for d in derive_archive_roots(policy, cfg, home_override) {
            let req = if !explicit && d == default_downloads {
                DEFAULT_FILE_INDEX_MAX_DEPTH.saturating_sub(1).max(1)
            } else {
                DEFAULT_FILE_INDEX_MAX_DEPTH
            };
            add(d, req);
        }
    }

    let mut out: Vec<(PathBuf, usize)> = requested.into_iter().collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn is_default_ml_subcache(path: &Path, home_override: Option<&Path>) -> bool {
    for raw in [
        "~/.cache/huggingface",
        "~/.cache/torch",
        "~/.ollama/models",
        "~/.cache/lm-studio",
        "~/.cache/whisper",
        "~/.cache/vllm",
    ] {
        if path == resolve_home_path(raw, home_override) {
            return true;
        }
    }
    false
}

/// Filter to existing non-symlink non-hard-denied directories and collapse child roots
/// that are already covered by an ancestor root on the same `st_dev` with sufficient depth.
#[allow(clippy::type_complexity)]
fn collapse_requested_roots(
    requested: Vec<(PathBuf, usize)>,
    index_max_depth: usize,
    library_root: Option<&Path>,
) -> (Vec<(PathBuf, u64)>, Vec<(PathBuf, PathBuf)>) {
    // Keep only valid existing non-symlink directories, deduplicating exact paths while
    // retaining the maximum requested depth per unique path.
    let mut valid: Vec<(PathBuf, u64, usize)> = Vec::new();
    let mut seen_exact: HashSet<PathBuf> = HashSet::new();
    for (root, req_depth) in requested {
        if !seen_exact.insert(root.clone()) {
            continue;
        }
        if is_hard_denied_path(&root) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&root) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        valid.push((root, meta.dev(), req_depth));
    }

    // Sort shallowest first so ancestors are considered before descendants.
    valid.sort_by(|a, b| {
        a.0.components()
            .count()
            .cmp(&b.0.components().count())
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut kept: Vec<(PathBuf, u64)> = Vec::new();
    let mut collapsed: Vec<(PathBuf, PathBuf)> = Vec::new();

    'outer: for (cand, cand_dev, req_depth) in valid {
        for (parent, parent_dev) in &kept {
            if cand_dev != *parent_dev {
                continue;
            }
            if let Ok(rel) = cand.strip_prefix(parent) {
                let depth_diff = rel.components().count();
                if depth_diff == 0 {
                    continue 'outer;
                }
                if depth_diff.saturating_add(req_depth) > index_max_depth {
                    continue;
                }
                // Verify no intermediate component between `parent` and `cand` would be skipped.
                let mut cur = parent.clone();
                let mut blocked = false;
                for comp in rel.components() {
                    let name = comp.as_os_str().to_string_lossy();
                    cur.push(comp.as_os_str());
                    if is_hard_denied_path(&cur)
                        || should_skip_dir(&name, &cur, library_root)
                        || is_mlmodelc_bundle_name(&name)
                    {
                        blocked = true;
                        break;
                    }
                }
                if !blocked {
                    collapsed.push((cand, parent.clone()));
                    continue 'outer;
                }
            }
        }
        kept.push((cand, cand_dev));
    }

    kept.sort_by(|a, b| a.0.cmp(&b.0));
    (kept, collapsed)
}

fn should_skip_dir(name: &str, dir_path: &Path, library_root: Option<&Path>) -> bool {
    if SKIP_DIR_NAMES.contains(&name) {
        return true;
    }
    if crate::fs::macos_tcc_skip_path(dir_path) || crate::fs::is_network_share_path(dir_path) {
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

struct Depth1ChildDir {
    path: PathBuf,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    known_empty: bool,
}

#[allow(clippy::too_many_arguments)]
fn index_single_root(
    root: &Path,
    root_dev: u64,
    params: FileIndexParams,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    library_root: Option<&Path>,
    roots_hit_ctr: &AtomicUsize,
    child_hits_ctr: &AtomicUsize,
    children_walked_ctr: &AtomicUsize,
) -> Option<IndexedRoot> {
    if crate::fs::macos_tcc_skip_path(root) || crate::fs::is_network_share_path_deep(root) {
        return None;
    }
    let root_key = format!("fidx_root:{}", root.to_string_lossy());
    let root_delta_clean_no_meta =
        delta.is_some_and(|d| d.is_subtree_clean(root) && !d.requires_meta_check_for(root));

    // Step 1: Kernel proves entire root is clean with no meta check needed -> 0 extra syscalls (`0.05 ms`)!
    if root_delta_clean_no_meta
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&root_key, FIDX_CLEAN_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedRootIndex>(&raw)
        && cached.schema == FILE_INDEX_SCHEMA_VERSION
        && cached.dev == root_dev
        && cached.params == params
    {
        roots_hit_ctr.fetch_add(1, Ordering::Relaxed);
        return Some(IndexedRoot {
            root: root.to_path_buf(),
            dev: cached.dev,
            max_depth: params.max_depth,
            files: cached.files,
            archives: cached.archives,
        });
    }

    let root_nocow = params.want_large() && is_btrfs_nocow(root);

    // Step 2: Enumerate ONLY immediate depth-1 entries of `root` (<0.5 ms).
    let (mut files, mut archives, depth1_children) = enumerate_depth1_root(
        root,
        root_dev,
        root_nocow,
        params,
        now_ts,
        dir_cache,
        delta,
        library_root,
    );

    if params.max_depth > 1 && !depth1_children.is_empty() {
        let remaining_depth = params.max_depth - 1;
        let mut dirty_children: Vec<Depth1ChildDir> = Vec::new();

        // Step 3: Partition immediate depth-1 child dirs into cached (`fidx_child:<C>`) vs dirty!
        for child in depth1_children {
            if child.known_empty {
                child_hits_ctr.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let child_key = format!("fidx_child:{}", child.path.to_string_lossy());
            let child_delta_active =
                delta.is_some_and(|d| d.available && !d.is_untracked_subtree(&child.path));
            let child_clean = delta.is_some_and(|d| d.is_subtree_clean(&child.path));
            let child_needs_meta =
                delta.is_some_and(|d| d.requires_meta_check_for(&child.path));

            let mut hit_entry: Option<CachedChildIndex> = None;
            if let Some(dc) = dir_cache {
                if child_clean {
                    // Kernel confirms `child` is clean -> 6h TTL (cross-checking free depth-1
                    // `(dev, top_mtime, top_ctime)` when `fd_write_only` requires meta check).
                    if let Some(raw) = dc.get_kv(&child_key, FIDX_CLEAN_TTL_SECS, now_ts)
                        && let Ok(cached) = serde_json::from_str::<CachedChildIndex>(&raw)
                        && cached.schema == FILE_INDEX_SCHEMA_VERSION
                        && cached.dev == child.dev
                        && cached.remaining_depth == remaining_depth
                        && cached.params == params
                        && (!child_needs_meta
                            || (cached.top_mtime == child.top_mtime
                                && cached.top_ctime == child.top_ctime))
                    {
                        hit_entry = Some(cached);
                    }
                } else if !child_delta_active {
                    // Cold macOS / zero-FSEvents path: `(dev, top_mtime, top_ctime)` match within 15m TTL.
                    if let Some(raw) = dc.get_kv(&child_key, FIDX_COLD_TTL_SECS, now_ts)
                        && let Ok(cached) = serde_json::from_str::<CachedChildIndex>(&raw)
                        && cached.schema == FILE_INDEX_SCHEMA_VERSION
                        && cached.dev == child.dev
                        && cached.top_mtime == child.top_mtime
                        && cached.top_ctime == child.top_ctime
                        && cached.remaining_depth == remaining_depth
                        && cached.params == params
                    {
                        hit_entry = Some(cached);
                    }
                }
            }

            if let Some(cached) = hit_entry {
                child_hits_ctr.fetch_add(1, Ordering::Relaxed);
                files.extend(cached.files);
                archives.extend(cached.archives);
            } else {
                dirty_children.push(child);
            }
        }

        // Step 4: Walk ONLY dirty/missed depth-1 child directories in parallel via Rayon!
        if !dirty_children.is_empty() {
            let walk_child = |child: Depth1ChildDir| -> (Depth1ChildDir, Vec<IndexedFile>, Vec<ArchiveCandidate>) {
                children_walked_ctr.fetch_add(1, Ordering::Relaxed);
                let mut c_files = Vec::new();
                let mut c_archives = Vec::new();
                let child_nocow =
                    root_nocow || (params.want_large() && is_btrfs_nocow(&child.path));
                walk_subtree(
                    &child.path,
                    child.dev,
                    child_nocow,
                    1,
                    params,
                    now_ts,
                    dir_cache,
                    delta,
                    library_root,
                    &mut c_files,
                    &mut c_archives,
                );
                (child, c_files, c_archives)
            };

            let walked: Vec<(Depth1ChildDir, Vec<IndexedFile>, Vec<ArchiveCandidate>)> =
                if dirty_children.len() > 1 {
                    dirty_children.into_par_iter().map(walk_child).collect()
                } else {
                    dirty_children.into_iter().map(walk_child).collect()
                };

            for (child, c_files, c_archives) in walked {
                if let Some(dc) = dir_cache {
                    let child_key = format!("fidx_child:{}", child.path.to_string_lossy());
                    let payload = CachedChildIndex {
                        schema: FILE_INDEX_SCHEMA_VERSION,
                        dev: child.dev,
                        top_mtime: child.top_mtime,
                        top_ctime: child.top_ctime,
                        remaining_depth,
                        params,
                        files: c_files.clone(),
                        archives: c_archives.clone(),
                    };
                    if let Ok(json) = serde_json::to_string(&payload) {
                        dc.put_kv(&child_key, json, now_ts);
                    }
                }
                files.extend(c_files);
                archives.extend(c_archives);
            }
        }
    }

    // Persist assembled root index into `fidx_root:<R>` for O(1) 0-syscall clean hits!
    if let Some(dc) = dir_cache {
        let payload = CachedRootIndex {
            schema: FILE_INDEX_SCHEMA_VERSION,
            dev: root_dev,
            params,
            files: files.clone(),
            archives: archives.clone(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            dc.put_kv(&root_key, json, now_ts);
        }
    }

    Some(IndexedRoot {
        root: root.to_path_buf(),
        dev: root_dev,
        max_depth: params.max_depth,
        files,
        archives,
    })
}

/// Enumerate immediate depth-1 entries of `root`, returning
/// `(depth1_files_and_bundles, depth1_archives, depth1_child_dirs)`.
#[allow(clippy::too_many_arguments)]
fn enumerate_depth1_root(
    root: &Path,
    expected_dev: u64,
    parent_nocow: bool,
    params: FileIndexParams,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    library_root: Option<&Path>,
) -> (Vec<IndexedFile>, Vec<ArchiveCandidate>, Vec<Depth1ChildDir>) {
    let mut files = Vec::new();
    let mut archives = Vec::new();
    let mut child_dirs = Vec::new();

    // Collect immediate directory entries once so we know all `sibling_dirs` (for depth-1 archives)
    // and whether split-ZIP segments exist before classifying files.
    let mut sibling_dirs: Vec<String> = Vec::new();
    let mut regular_files: Vec<(String, PathBuf, Option<u64>)> = Vec::new();

    #[allow(unused_mut)]
    let mut used_fast_bulk = false;

    #[cfg(target_os = "macos")]
    {
        match crate::fs::fast_list_dir_entries(root) {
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
                    let p = root.join(&entry.name);
                    match entry.file_type {
                        crate::fs::FastFileType::File => {
                            regular_files.push((entry.name, p, entry.data_length));
                        }
                        crate::fs::FastFileType::Dir => {
                            sibling_dirs.push(entry.name.clone());
                            if is_hard_denied_path(&p) {
                                continue;
                            }
                            if params.want_ml() && is_mlmodelc_bundle_name(&entry.name) {
                                if let Some(bundle) = inspect_mlmodelc_bundle(
                                    p,
                                    expected_dev,
                                    params.min_ml_bytes,
                                    now_ts,
                                    dir_cache,
                                    delta,
                                ) {
                                    files.push(bundle);
                                }
                                continue;
                            }
                            if should_skip_dir(&entry.name, &p, library_root) {
                                continue;
                            }
                            let known_empty = entry.dir_entry_count == Some(0);
                            if let (Some(dev), Some(ctime)) = (entry.dev, entry.ctime_secs) {
                                child_dirs.push(Depth1ChildDir {
                                    path: p,
                                    dev,
                                    top_mtime: entry.mtime_secs,
                                    top_ctime: ctime,
                                    known_empty,
                                });
                            } else if let Ok(dm) = std::fs::symlink_metadata(&p)
                                && dm.is_dir()
                                && !dm.file_type().is_symlink()
                                && dm.dev() == expected_dev
                            {
                                child_dirs.push(Depth1ChildDir {
                                    path: p,
                                    dev: dm.dev(),
                                    top_mtime: dm.mtime(),
                                    top_ctime: dm.ctime(),
                                    known_empty,
                                });
                            }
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
                    return (files, archives, child_dirs);
                }
                let Ok(dm) = std::fs::symlink_metadata(root) else {
                    return (files, archives, child_dirs);
                };
                if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                    return (files, archives, child_dirs);
                }
            }
        }
    }

    if !used_fast_bulk {
        let Ok(rd) = std::fs::read_dir(root) else {
            return (files, archives, child_dirs);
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
                regular_files.push((name, p, None));
            } else if ft.is_dir() {
                sibling_dirs.push(name.clone());
                if is_hard_denied_path(&p) {
                    continue;
                }
                if params.want_ml() && is_mlmodelc_bundle_name(&name) {
                    if let Some(bundle) = inspect_mlmodelc_bundle(
                        p,
                        expected_dev,
                        params.min_ml_bytes,
                        now_ts,
                        dir_cache,
                        delta,
                    ) {
                        files.push(bundle);
                    }
                    continue;
                }
                if should_skip_dir(&name, &p, library_root) {
                    continue;
                }
                let Ok(dm) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                    continue;
                }
                child_dirs.push(Depth1ChildDir {
                    path: p,
                    dev: dm.dev(),
                    top_mtime: dm.mtime(),
                    top_ctime: dm.ctime(),
                    known_empty: false,
                });
            }
        }
    }

    classify_dir_files(
        root,
        expected_dev,
        parent_nocow,
        params,
        &regular_files,
        &sibling_dirs,
        &mut files,
        &mut archives,
    );

    (files, archives, child_dirs)
}

#[allow(clippy::too_many_arguments)]
fn walk_subtree(
    start_dir: &Path,
    expected_dev: u64,
    start_nocow: bool,
    start_depth: usize,
    params: FileIndexParams,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    library_root: Option<&Path>,
    out_files: &mut Vec<IndexedFile>,
    out_archives: &mut Vec<ArchiveCandidate>,
) {
    if start_depth >= params.max_depth {
        return;
    }

    let mut stack: Vec<(PathBuf, usize, bool)> =
        vec![(start_dir.to_path_buf(), start_depth, start_nocow)];

    while let Some((dir, depth, dir_nocow)) = stack.pop() {
        let child_depth = depth + 1;
        let can_descend = child_depth < params.max_depth;

        let mut sibling_dirs: Vec<String> = Vec::new();
        let mut regular_files: Vec<(String, PathBuf, Option<u64>)> = Vec::new();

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
                        let p = dir.join(&entry.name);
                        match entry.file_type {
                            crate::fs::FastFileType::File => {
                                regular_files.push((entry.name, p, entry.data_length));
                            }
                            crate::fs::FastFileType::Dir => {
                                sibling_dirs.push(entry.name.clone());
                                if is_hard_denied_path(&p) {
                                    continue;
                                }
                                if params.want_ml() && is_mlmodelc_bundle_name(&entry.name) {
                                    if let Some(bundle) = inspect_mlmodelc_bundle(
                                        p,
                                        expected_dev,
                                        params.min_ml_bytes,
                                        now_ts,
                                        dir_cache,
                                        delta,
                                    ) {
                                        out_files.push(bundle);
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
                                let sub_nocow =
                                    dir_nocow || (params.want_large() && is_btrfs_nocow(&p));
                                stack.push((p, child_depth, sub_nocow));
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
                    regular_files.push((name, p, None));
                } else if ft.is_dir() {
                    sibling_dirs.push(name.clone());
                    if is_hard_denied_path(&p) {
                        continue;
                    }
                    if params.want_ml() && is_mlmodelc_bundle_name(&name) {
                        if let Some(bundle) = inspect_mlmodelc_bundle(
                            p,
                            expected_dev,
                            params.min_ml_bytes,
                            now_ts,
                            dir_cache,
                            delta,
                        ) {
                            out_files.push(bundle);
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
                    let sub_nocow = dir_nocow || (params.want_large() && is_btrfs_nocow(&p));
                    stack.push((p, child_depth, sub_nocow));
                }
            }
        }

        classify_dir_files(
            &dir,
            expected_dev,
            dir_nocow,
            params,
            &regular_files,
            &sibling_dirs,
            out_files,
            out_archives,
        );
    }
}

/// Classify all immediate regular files in `dir` in a single pass, calling `symlink_metadata`
/// ONLY on files that pass fast filename/size pre-filters.
#[allow(clippy::too_many_arguments)]
fn classify_dir_files(
    dir: &Path,
    expected_dev: u64,
    dir_nocow: bool,
    params: FileIndexParams,
    regular_files: &[(String, PathBuf, Option<u64>)],
    sibling_dirs: &[String],
    out_files: &mut Vec<IndexedFile>,
    out_archives: &mut Vec<ArchiveCandidate>,
) {
    if regular_files.is_empty() {
        return;
    }

    let has_split_zip = params.want_archive()
        && regular_files
            .iter()
            .any(|(name, _, _)| is_split_zip_part(name));
    let min_multipart_bytes = params.min_multipart_archive_bytes();

    for (name, path, bulk_len) in regular_files {
        let maybe_ml_ext = params.want_ml() && is_model_file_name(name);
        let maybe_ml_blob = params.want_ml() && !maybe_ml_ext && is_ml_blob_file(path, name);
        let maybe_sqlite = params.want_sqlite() && is_sqlite_candidate_name(name);
        let parsed_archive = if params.want_archive() {
            parse_archive_name(name)
        } else {
            None
        };
        let archive_min = parsed_archive.as_ref().map(|pa| {
            if pa.is_multipart || (has_split_zip && pa.archive_kind == "zip") {
                min_multipart_bytes
            } else {
                params.min_archive_bytes
            }
        });

        // Fast size filter using `getattrlistbulk` `data_length` on macOS (ZERO `lstat()` on 99.9% of files!).
        if let Some(len) = *bulk_len {
            let pass_large = params.want_large() && len >= params.min_large_bytes;
            let pass_ml = (maybe_ml_ext || maybe_ml_blob) && len >= params.min_ml_bytes;
            let pass_sqlite = maybe_sqlite && len >= params.min_sqlite_bytes;
            let pass_archive = archive_min.is_some_and(|min_b| len >= min_b);
            if !pass_large && !pass_ml && !pass_sqlite && !pass_archive {
                continue;
            }
        } else {
            // On Linux (`read_dir`, no pre-fetched size): if `dedup` is disabled and filename
            // matches none of ML/SQLite/archive, skip `lstat()` completely!
            if !params.want_large()
                && !maybe_ml_ext
                && !maybe_ml_blob
                && !maybe_sqlite
                && parsed_archive.is_none()
            {
                continue;
            }
        }

        if is_hard_denied_path(path) {
            continue;
        }

        let Ok(meta) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
            continue;
        }

        let size = meta.len();
        let blocks = meta.blocks();
        let alloc = blocks.saturating_mul(512);
        let is_dataless = size > 0 && alloc == 0;

        let mut flags = 0u8;

        if params.want_large() && size >= params.min_large_bytes && alloc >= params.min_large_bytes / 2 {
            flags |= FLAG_LARGE_DEDUP;
            if dir_nocow || is_btrfs_nocow(path) {
                flags |= FLAG_NOCOW;
            }
        }

        if !is_dataless && size >= params.min_ml_bytes {
            if maybe_ml_ext {
                flags |= FLAG_ML_MODEL;
            } else if maybe_ml_blob {
                flags |= FLAG_ML_MODEL | FLAG_ML_HF_BLOB;
            }
        }

        if maybe_sqlite && size >= params.min_sqlite_bytes {
            flags |= FLAG_SQLITE;
        }

        let matched_archive = archive_min.is_some_and(|min_b| size >= min_b);
        if matched_archive {
            flags |= FLAG_ARCHIVE;
        }

        if flags == 0 {
            continue;
        }

        if matched_archive {
            out_archives.push(ArchiveCandidate {
                path: path.clone(),
                parent_dir: dir.to_path_buf(),
                file_name: name.clone(),
                size,
                mtime: meta.mtime(),
                dev: meta.dev(),
                ino: meta.ino(),
                sibling_dirs: sibling_dirs.to_vec(),
            });
        }

        out_files.push(IndexedFile {
            path: path.clone(),
            dev: meta.dev(),
            ino: meta.ino(),
            size,
            blocks,
            mtime: meta.mtime(),
            ctime: meta.ctime(),
            nlink: meta.nlink(),
            is_dir: false,
            flags,
        });
    }
}

fn inspect_mlmodelc_bundle(
    path: PathBuf,
    expected_dev: u64,
    min_bytes: u64,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<IndexedFile> {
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
    Some(IndexedFile {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
        size: stats.total_bytes,
        blocks: stats.total_bytes / 512,
        mtime: stats.newest_mtime_secs,
        ctime: meta.ctime(),
        nlink: meta.nlink(),
        is_dir: true,
        flags: FLAG_ML_MODEL,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::{dedup, ml_models, redundant_archives, sqlite_bloat};
    use crate::config::{CollectorsConfig, Mode, QuarantineConfig, RadarConfig, T3Config};
    use crate::detectors::process::ProcessSnapshot;
    use rusqlite::Connection;
    use std::collections::BTreeMap;

    fn test_policy(state_dir: PathBuf, root: PathBuf) -> Policy {
        let mut collectors = CollectorsConfig::default();
        collectors.dedup.enabled = true;
        collectors.dedup.dirs = vec![root.clone()];
        collectors.dedup.min_file_mib = 1;
        collectors.dedup.max_depth = 6;
        collectors.ml_models.enabled = true;
        collectors.ml_models.dirs = vec![root.clone()];
        collectors.ml_models.min_file_mib = 1;
        collectors.ml_models.scattered_min_mib = 1;
        collectors.ml_models.scattered_idle_days = 30;
        collectors.sqlite_bloat.enabled = true;
        collectors.sqlite_bloat.dirs = vec![root.clone()];
        collectors.sqlite_bloat.min_db_mib = 1;
        collectors.sqlite_bloat.min_reclaim_mib = 1;
        collectors.sqlite_bloat.max_depth = 4;
        collectors.redundant_archives.enabled = true;
        collectors.redundant_archives.dirs = vec![root];
        collectors.redundant_archives.min_archive_mib = 1;
        collectors.redundant_archives.stale_shard_min_mib = 2;
        collectors.redundant_archives.stale_shard_idle_days = 30;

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
    fn shared_file_index_reuses_clean_depth1_children_and_walks_only_dirty_child() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("home_operator");
        let state_dir = tmp.path().join("state");
        let child_clean_a = root.join("child_clean_a");
        let child_clean_b = root.join("child_clean_b");
        let child_dirty = root.join("child_dirty");
        std::fs::create_dir_all(&child_clean_a).unwrap();
        std::fs::create_dir_all(&child_clean_b).unwrap();
        std::fs::create_dir_all(&child_dirty).unwrap();

        let payload: Vec<u8> = (0..(1_100 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(child_clean_a.join("weights_a.safetensors"), &payload).unwrap();
        std::fs::write(child_clean_b.join("weights_b.safetensors"), &payload).unwrap();
        std::fs::write(child_dirty.join("draft_v1.bin"), &payload).unwrap();

        let policy = test_policy(state_dir.clone(), root.clone());
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        // Run 1 (cold): walks all 3 depth-1 children and populates `fidx_child:*` & `fidx_root:*`.
        let idx1 = SharedFileIndex::build(&policy, now, Some(&cache), None);
        assert_eq!(idx1.stats(), (0, 0, 3), "expected 3 walked children on cold run");

        // Run 2 (all clean delta): hits `fidx_root:*` in O(1) with ZERO walked children!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let idx2 = SharedFileIndex::build(&policy, now, Some(&cache), Some(&clean_delta));
        assert_eq!(idx2.stats(), (1, 0, 0), "expected O(1) fidx_root hit on clean delta");

        // Run 3 (ONLY `child_dirty` mutated): root misses, `child_clean_a` + `child_clean_b`
        // HIT `fidx_child:*` (2 hits), and ONLY `child_dirty` is walked (1 walked)!
        let new_file = child_dirty.join("new_model.gguf");
        std::fs::write(&new_file, &payload).unwrap();
        let mut partial_dirty = FsChangeDelta {
            available: true,
            source: "test:partial_dirty".into(),
            ..Default::default()
        };
        partial_dirty.record_dirty_dir(&child_dirty);

        let idx3 = SharedFileIndex::build(&policy, now, Some(&cache), Some(&partial_dirty));
        assert_eq!(
            idx3.stats(),
            (0, 2, 1),
            "expected 2 depth-1 child cache hits and ONLY 1 dirty child walked"
        );
        let ml = idx3.ml_models_for_roots(std::slice::from_ref(&root));
        assert_eq!(ml.len(), 3, "expected 2 cached safetensors + 1 new gguf: {:?}", ml);
        assert!(ml.iter().any(|f| f.path == new_file));
    }

    #[test]
    fn shared_file_index_single_pass_feeds_all_four_collectors_simultaneously() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("workspace");
        let state_dir = tmp.path().join("state");
        let ml_a = root.join("proj_a/hf/hub/blobs/64");
        let ml_b = root.join("proj_b/whisper-large-v3");
        let sql_dir = root.join("app_data");
        let arch_dir = root.join("cad_downloads");
        std::fs::create_dir_all(&ml_a).unwrap();
        std::fs::create_dir_all(&ml_b).unwrap();
        std::fs::create_dir_all(&sql_dir).unwrap();
        std::fs::create_dir_all(arch_dir.join("keyshot")).unwrap();

        // 1. Duplicate ML model (extensionless HF blob == named model.safetensors) -> caught by BOTH dedup & ml_models!
        let model_bytes: Vec<u8> = (0..(1_200 * 1024))
            .map(|i| ((i * 19 + 3) % 251) as u8)
            .collect();
        let hf_blob = ml_a.join("64ab5cd60123456789abcdef0123456789abcdef0123456789abcdef01234567");
        let named_model = ml_b.join("model.safetensors");
        std::fs::write(&hf_blob, &model_bytes).unwrap();
        std::fs::write(&named_model, &model_bytes).unwrap();

        // 2. Bloated SQLite DB -> caught by sqlite_bloat!
        let db_path = sql_dir.join("events.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 4096;
                 PRAGMA auto_vacuum = NONE;
                 CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
            let row = vec![0x42u8; 4000];
            let tx = conn.unchecked_transaction().unwrap();
            {
                let mut stmt = tx.prepare("INSERT INTO blobs (data) VALUES (?1)").unwrap();
                for _ in 0..450 {
                    stmt.execute([row.as_slice()]).unwrap();
                }
            }
            tx.commit().unwrap();
            conn.execute("DELETE FROM blobs WHERE id > 40", []).unwrap();
        }

        // 3. Redundant archive beside extracted dir `keyshot/` -> caught by redundant_archives!
        std::fs::write(arch_dir.join("keyshot.rar"), vec![0x77u8; 1_300 * 1024]).unwrap();

        let policy = test_policy(state_dir.clone(), root.clone());
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        let idx = SharedFileIndex::build(&policy, now, Some(&cache), None);
        assert_eq!(idx.root_count(), 1);

        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };

        let mut id = 1usize;
        let rep_dedup = dedup::collect_with_index(
            &policy.collectors.dedup,
            &policy.state_dir,
            &proc_snap,
            &[],
            None,
            Some(&idx),
            &mut id,
        );
        let rep_ml = ml_models::collect_with_index(
            &policy,
            now,
            Some(&cache),
            None,
            Some(&idx),
            &mut id,
        );
        let rep_sql = sqlite_bloat::collect_with_index(
            &policy,
            now,
            Some(&cache),
            None,
            Some(&idx),
            &mut id,
        );
        let rep_arch = redundant_archives::collect_with_index(
            &policy,
            now,
            Some(&cache),
            None,
            Some(&idx),
            &mut id,
        );

        assert_eq!(rep_dedup.items.len(), 1, "dedup items: {:?}", rep_dedup.items);
        assert_eq!(rep_ml.items.len(), 1, "ml_models items: {:?}", rep_ml.items);
        assert_eq!(rep_ml.items[0].kind, "ml_model_duplicate");
        assert_eq!(rep_sql.items.len(), 1, "sqlite items: {:?}", rep_sql.items);
        assert_eq!(rep_sql.items[0].path.as_deref(), Some(db_path.as_path()));
        assert_eq!(rep_arch.items.len(), 1, "archive items: {:?}", rep_arch.items);
        assert_eq!(rep_arch.items[0].kind, "redundant_archive_extracted");
    }

    #[test]
    fn shared_file_index_respects_dedup_excludes_while_preserving_ml_and_sqlite_caches() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let hf_blobs = home.join(".cache/huggingface/hub/blobs/64");
        let local_app = home.join(".local/share/notesapp");
        let proj = home.join("projects/work");
        std::fs::create_dir_all(&hf_blobs).unwrap();
        std::fs::create_dir_all(&local_app).unwrap();
        std::fs::create_dir_all(&proj).unwrap();

        let dup_bytes: Vec<u8> = (0..(1_200 * 1024))
            .map(|i| ((i * 23 + 5) % 251) as u8)
            .collect();
        // Same bytes inside `~/.cache/huggingface` AND `~/projects/work`:
        // - `dedup` has exclude `[".cache", ".local"]` -> MUST NOT report duplicate against `.cache`!
        // - `ml_models` STILL indexes `~/.cache/huggingface` AND `~/projects/work` -> MUST report `ml_model_duplicate`!
        let hf_blob = hf_blobs
            .join("64ab5cd60123456789abcdef0123456789abcdef0123456789abcdef01234567");
        let proj_model = proj.join("model.safetensors");
        std::fs::write(&hf_blob, &dup_bytes).unwrap();
        std::fs::write(&proj_model, &dup_bytes).unwrap();

        // Bloated SQLite DB inside `~/.local/share/notesapp` -> MUST be indexed for `sqlite_bloat`
        // even though `.local` is excluded from `dedup`!
        let db_path = local_app.join("notes.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 4096;
                 PRAGMA auto_vacuum = NONE;
                 CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
            let row = vec![0x55u8; 4000];
            let tx = conn.unchecked_transaction().unwrap();
            {
                let mut stmt = tx.prepare("INSERT INTO blobs (data) VALUES (?1)").unwrap();
                for _ in 0..450 {
                    stmt.execute([row.as_slice()]).unwrap();
                }
            }
            tx.commit().unwrap();
            conn.execute("DELETE FROM blobs WHERE id > 40", []).unwrap();
        }

        let mut policy = test_policy(state_dir.clone(), home.clone());
        policy.collectors.dedup.exclude = vec![".cache".into(), ".local".into()];
        // Use auto-derived roots for ml_models & sqlite_bloat (collapsed under `home`)!
        policy.collectors.ml_models.dirs = Vec::new();
        policy.collectors.sqlite_bloat.dirs = Vec::new();
        policy.radar.zones.push(crate::config::RadarZoneConfig {
            name: "home".into(),
            path: home.clone(),
            max_depth: 1,
            exclude: Vec::new(),
        });

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();
        let idx = SharedFileIndex::build_in_home(&policy, Some(&home), now, Some(&cache), None);
        // `~/.cache/huggingface` and `~/.local/share` should collapse cleanly under `home`!
        assert_eq!(idx.root_count(), 1, "expected nested subcaches to collapse into home");

        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let mut id = 1usize;
        let rep_dedup = dedup::collect_with_index(
            &policy.collectors.dedup,
            &policy.state_dir,
            &proc_snap,
            &[],
            None,
            Some(&idx),
            &mut id,
        );
        let rep_ml = ml_models::collect_with_index_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            Some(&idx),
            &mut id,
        );
        let rep_sql = sqlite_bloat::collect_with_index_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            Some(&idx),
            &mut id,
        );

        assert!(
            rep_dedup.items.is_empty(),
            "dedup must honor .cache/.local excludes: {:?}",
            rep_dedup.items
        );
        assert_eq!(
            rep_ml.items.len(),
            1,
            "ml_models must still see ~/.cache/huggingface blob + projects/work model: {:?}",
            rep_ml.items
        );
        assert_eq!(rep_ml.items[0].kind, "ml_model_duplicate");
        assert_eq!(
            rep_sql.items.len(),
            1,
            "sqlite_bloat must still see ~/.local/share DB: {:?}",
            rep_sql.items
        );
        assert_eq!(rep_sql.items[0].path.as_deref(), Some(db_path.as_path()));
    }

    #[test]
    fn shared_file_index_supports_cold_15m_ttl_and_fd_write_only_meta_validation() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("root");
        let state_dir = tmp.path().join("state");
        let child_a = root.join("child_a");
        let child_b = root.join("child_b");
        std::fs::create_dir_all(&child_a).unwrap();
        std::fs::create_dir_all(&child_b).unwrap();
        std::fs::write(child_a.join("m.gguf"), vec![1u8; 1_100 * 1024]).unwrap();
        std::fs::write(child_b.join("n.gguf"), vec![2u8; 1_100 * 1024]).unwrap();

        let policy = test_policy(state_dir.clone(), root.clone());
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        // Run 1 (cold): walks both children.
        let idx1 = SharedFileIndex::build(&policy, now, Some(&cache), None);
        assert_eq!(idx1.stats(), (0, 0, 2));

        // Run 2 (delta = None, within 15m TTL): hits `fidx_child` for BOTH unchanged children!
        let idx2 = SharedFileIndex::build(&policy, now, Some(&cache), None);
        assert_eq!(idx2.stats(), (0, 2, 0));

        // Run 3 (fd_write_only mode covering root): cannot skip via fidx_root without meta check,
        // so it enumerates depth-1 and hits `fidx_child` via free (dev, top_mtime, top_ctime)!
        let fd_only_delta = FsChangeDelta {
            available: true,
            source: "linux:fanotify:fd_write_only".into(),
            fd_write_only_mounts: vec![PathBuf::from("/")],
            ..Default::default()
        };
        let idx3 = SharedFileIndex::build(&policy, now, Some(&cache), Some(&fd_only_delta));
        assert_eq!(idx3.stats(), (0, 2, 0));

        // Run 4 (fd_write_only + clean Btrfs subvol covering root): requires_meta_check_for == false -> O(1) fidx_root hit!
        let mut clean_subvol_delta = fd_only_delta;
        clean_subvol_delta.clean_btrfs_subvols.insert(root.clone());
        let idx4 = SharedFileIndex::build(&policy, now, Some(&cache), Some(&clean_subvol_delta));
        assert_eq!(idx4.stats(), (1, 0, 0));
    }

    #[test]
    fn shared_file_index_flags_xip_as_archive_and_invalidates_v1_cache() {
        assert_eq!(FILE_INDEX_SCHEMA_VERSION, 2);
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let downloads = home.join("Downloads");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&downloads).unwrap();

        let xip_path = downloads.join("Xcode_15.4.xip");
        std::fs::write(&xip_path, vec![0x99u8; 2 * 1024 * 1024]).unwrap();

        let mut policy = test_policy(state_dir.clone(), downloads.clone());
        policy.collectors.dedup.enabled = false;
        policy.collectors.ml_models.enabled = false;
        policy.collectors.sqlite_bloat.enabled = false;
        policy.collectors.redundant_archives.dirs = Vec::new();

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        // Seed a legacy schema=1 cached root entry with empty archives to verify v2 invalidates it!
        let root_meta = std::fs::symlink_metadata(&downloads).unwrap();
        let legacy_payload = CachedRootIndex {
            schema: 1,
            dev: root_meta.dev(),
            params: FileIndexParams::from_policy(&policy),
            files: Vec::new(),
            archives: Vec::new(),
        };
        cache.put_kv(
            &format!("fidx_root:{}", downloads.to_string_lossy()),
            serde_json::to_string(&legacy_payload).unwrap(),
            now.timestamp(),
        );

        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let idx = SharedFileIndex::build_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            Some(&clean_delta),
        );
        // Must miss legacy v1 cache and index Xcode_15.4.xip with FLAG_ARCHIVE!
        assert_eq!(idx.stats().0, 0, "legacy schema v1 cache entry must not hit");

        let indexed_xip = idx
            .roots
            .iter()
            .flat_map(|r| r.files.iter())
            .find(|f| f.path == xip_path)
            .expect("expected Xcode_15.4.xip in IndexedFile list");
        assert_ne!(
            indexed_xip.flags & FLAG_ARCHIVE,
            0,
            "Xcode_15.4.xip must carry FLAG_ARCHIVE"
        );

        let cands = idx.archives_for_roots(std::slice::from_ref(&downloads));
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].path, xip_path);
    }
}

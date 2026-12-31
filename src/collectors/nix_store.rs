use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::NixStoreCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ACTIVE_NIX_PROCS: &[&str] = &[
    "nix",
    "nix-build",
    "nix-store",
    "nixos-rebuild",
    "darwin-rebuild",
];

const MAX_STALE_GCROOTS_ATTRIBUTION: usize = 40;
const STALE_GCROOT_MIN_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const COLD_AUTO_GCROOT_MIN_AGE_DAYS: u64 = 30;
const EXTRA_GCROOT_MIN_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB per individual non-result/tmp gcroot item
const MAX_EXTRA_GCROOT_ITEMS_PER_KIND: usize = 10;
const NIX_DB_PATH: &str = "/nix/var/nix/db/db.sqlite";
const NIX_DB_WAL_PATH: &str = "/nix/var/nix/db/db.sqlite-wal";
const NIX_CONF_PATH: &str = "/etc/nix/nix.conf";
const NIX_CUSTOM_CONF_PATH: &str = "/etc/nix/nix.custom.conf";
const NIX_STORE_CACHE_FILENAME: &str = "nix_store_cache.json";
const NIX_STORE_CACHE_SCHEMA_VERSION: u32 = 6;
const NIX_STORE_CACHE_TTL_SECS: i64 = 3600; // 1 hour (validated by db/gcroots/profiles mtime+size + live roots)
const ACTIVE_NIX_BUILD_TMP_MAX_AGE_SECS: i64 = 12 * 3600; // Ignore stale --keep-failed /tmp/nix-build-* older than 12h
const MAX_GCROOT_WALK_DEPTH: usize = 8;
const MAX_SYMLINK_HOPS: usize = 8;
const MAX_TEMPROOT_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB

/// Parse Nix GC retention flags `(keep_derivations, keep_outputs)` from one or more `nix.conf`
/// file contents in precedence order (later lines and later files override earlier ones;
/// `#` comments are ignored).
///
/// Defaults to `(true, false)` per the Nix 2.x specification (`keep-derivations = true`,
/// `keep-outputs = false`).
pub fn parse_nix_keep_flags(conf_texts: &[&str]) -> (bool, bool) {
    let mut keep_derivations = true;
    let mut keep_outputs = false;

    for text in conf_texts {
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            let parsed = match val.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            };
            let Some(flag) = parsed else {
                continue;
            };
            match key {
                "keep-derivations" | "gc-keep-derivations" => keep_derivations = flag,
                "keep-outputs" | "gc-keep-outputs" => keep_outputs = flag,
                _ => {}
            }
        }
    }

    (keep_derivations, keep_outputs)
}

fn read_host_nix_keep_flags() -> (bool, bool) {
    let mut owned: Vec<String> = Vec::with_capacity(2);
    for path in [NIX_CONF_PATH, NIX_CUSTOM_CONF_PATH] {
        if let Ok(content) = std::fs::read_to_string(path) {
            owned.push(content);
        }
    }
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    parse_nix_keep_flags(&refs)
}

/// Extract unique `/nix/store/<entry>` root paths held open by running processes in `proc_snap`,
/// mirroring Nix's live-process root protection during `nix-store --gc`.
pub fn collect_process_nix_store_roots(proc_snap: &ProcessSnapshot) -> Vec<String> {
    let mut roots = Vec::new();
    for p in &proc_snap.proc_active_paths {
        if let Some(root) = extract_store_root_path(p) {
            roots.push(root);
        }
    }
    for (p, _) in &proc_snap.proc_path_comms {
        if let Some(root) = extract_store_root_path(p) {
            roots.push(root);
        }
    }
    for p in &proc_snap.tmux_paths {
        if let Some(root) = extract_store_root_path(p) {
            roots.push(root);
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

/// In-memory directed reference graph loaded directly (read-only) from Nix's `db.sqlite`.
#[derive(Debug, Clone)]
pub struct NixDbGraph {
    path_to_idx: HashMap<String, usize>,
    paths: Vec<String>,
    nar_sizes: Vec<u64>,
    refs: Vec<Vec<usize>>,
    deriver_idx: Vec<Option<usize>>,
    outputs_of_drv: Vec<Vec<usize>>,
}

impl NixDbGraph {
    /// Load `ValidPaths` and `Refs` strictly read-only from `db_path`.
    ///
    /// First tries standard read-only mode; if opening or querying fails (e.g. a WAL-mode DB
    /// inside a root-owned directory where SQLite cannot create/mmap `-shm`), retries with
    /// `file:<path>?mode=ro&immutable=1`. NEVER writes to `db.sqlite`.
    pub fn load(db_path: &Path) -> std::result::Result<Self, String> {
        if !db_path.is_file() {
            return Err(format!("nix sqlite db not found: {}", db_path.display()));
        }

        let primary_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let primary_err = match Connection::open_with_flags(db_path, primary_flags).and_then(|c| {
            let _ = c.busy_timeout(Duration::from_millis(250));
            Self::load_from_conn(&c)
        }) {
            Ok(graph) => return Ok(graph),
            Err(err) => err,
        };

        let uri = format!("file:{}?mode=ro&immutable=1", escape_sqlite_uri_path(db_path));
        let immutable_flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Connection::open_with_flags(&uri, immutable_flags)
            .and_then(|c| Self::load_from_conn(&c))
            .map_err(|err| {
                format!(
                    "failed to load nix sqlite db {} (ro: {}; immutable: {})",
                    db_path.display(),
                    primary_err,
                    err
                )
            })
    }

    fn load_from_conn(conn: &Connection) -> rusqlite::Result<Self> {
        let mut id_to_idx: HashMap<i64, usize> = HashMap::new();
        let mut path_to_idx: HashMap<String, usize> = HashMap::new();
        let mut paths: Vec<String> = Vec::new();
        let mut nar_sizes: Vec<u64> = Vec::new();
        let mut raw_derivers: Vec<Option<String>> = Vec::new();

        {
            let mut stmt =
                conn.prepare("SELECT id, path, COALESCE(narSize, 0), deriver FROM ValidPaths")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let path: String = row.get(1)?;
                let nar_size: i64 = row.get(2)?;
                let deriver: Option<String> = row.get(3)?;
                let idx = paths.len();
                id_to_idx.insert(id, idx);
                path_to_idx.insert(path.clone(), idx);
                paths.push(path);
                nar_sizes.push(nar_size.max(0) as u64);
                raw_derivers.push(deriver);
            }
        }

        let mut deriver_idx: Vec<Option<usize>> = vec![None; paths.len()];
        let mut outputs_of_drv: Vec<Vec<usize>> = vec![Vec::new(); paths.len()];
        for (out_idx, maybe_drv) in raw_derivers.into_iter().enumerate() {
            if let Some(drv_str) = maybe_drv
                && !drv_str.is_empty()
            {
                let resolved_drv = path_to_idx.get(&drv_str).copied().or_else(|| {
                    extract_store_root_path(Path::new(&drv_str))
                        .and_then(|norm| path_to_idx.get(&norm).copied())
                });
                if let Some(d_idx) = resolved_drv
                    && d_idx != out_idx
                {
                    deriver_idx[out_idx] = Some(d_idx);
                    outputs_of_drv[d_idx].push(out_idx);
                }
            }
        }

        let mut refs: Vec<Vec<usize>> = vec![Vec::new(); paths.len()];
        {
            let mut stmt = conn.prepare("SELECT referrer, reference FROM Refs")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let referrer: i64 = row.get(0)?;
                let reference: i64 = row.get(1)?;
                if let (Some(&u), Some(&v)) = (id_to_idx.get(&referrer), id_to_idx.get(&reference))
                    && u != v
                {
                    refs[u].push(v);
                }
            }
        }

        Ok(Self {
            path_to_idx,
            paths,
            nar_sizes,
            refs,
            deriver_idx,
            outputs_of_drv,
        })
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    fn resolve_idx(&self, path: &str) -> Option<usize> {
        if let Some(&idx) = self.path_to_idx.get(path) {
            return Some(idx);
        }
        let normalized = extract_store_root_path(Path::new(path))?;
        self.path_to_idx.get(&normalized).copied()
    }

    /// Iterative DFS marking all store paths reachable from `root_paths` (inclusive),
    /// following runtime `Refs` edges only (equivalent to `nix-store --query --requisites`).
    pub fn closure_mask(&self, root_paths: &[String]) -> Vec<bool> {
        self.closure_mask_with_flags(root_paths, false, false)
    }

    /// Iterative DFS marking all store paths reachable from `root_paths` (inclusive),
    /// honoring Nix's `keep-derivations` (`ValidPaths.deriver` forward edges) and
    /// `keep-outputs` (reverse `.drv -> outputs` edges).
    pub fn closure_mask_with_flags(
        &self,
        root_paths: &[String],
        keep_derivations: bool,
        keep_outputs: bool,
    ) -> Vec<bool> {
        let mut mask = vec![false; self.paths.len()];
        let mut stack = Vec::with_capacity(root_paths.len().min(self.paths.len()));

        for root in root_paths {
            if let Some(idx) = self.resolve_idx(root)
                && !mask[idx]
            {
                mask[idx] = true;
                stack.push(idx);
            }
        }

        while let Some(u) = stack.pop() {
            for &v in &self.refs[u] {
                if !mask[v] {
                    mask[v] = true;
                    stack.push(v);
                }
            }
            if keep_derivations
                && let Some(d_idx) = self.deriver_idx[u]
                && !mask[d_idx]
            {
                mask[d_idx] = true;
                stack.push(d_idx);
            }
            if keep_outputs {
                for &out_idx in &self.outputs_of_drv[u] {
                    if !mask[out_idx] {
                        mask[out_idx] = true;
                        stack.push(out_idx);
                    }
                }
            }
        }

        mask
    }

    /// Compute `(exclusive_path_count, exclusive_nar_bytes)` for all paths reachable from
    /// `target_paths` where `!keep_mask[idx]`.
    pub fn exclusive_bytes_against(
        &self,
        target_paths: &[String],
        keep_mask: &[bool],
    ) -> (usize, u64) {
        let mut visited = vec![false; self.paths.len()];
        let mut touched = Vec::new();
        let mut stack = Vec::new();
        self.exclusive_bytes_against_with_scratch(
            target_paths,
            keep_mask,
            false,
            &mut visited,
            &mut touched,
            &mut stack,
        )
    }

    fn exclusive_bytes_against_with_scratch(
        &self,
        target_paths: &[String],
        keep_mask: &[bool],
        keep_mask_is_closed: bool,
        visited: &mut [bool],
        touched: &mut Vec<usize>,
        stack: &mut Vec<usize>,
    ) -> (usize, u64) {
        debug_assert_eq!(visited.len(), self.paths.len());
        touched.clear();
        stack.clear();

        let mut count = 0usize;
        let mut bytes = 0u64;
        let is_kept = |idx: usize| keep_mask.get(idx).copied().unwrap_or(false);

        for target in target_paths {
            if let Some(idx) = self.resolve_idx(target) {
                if keep_mask_is_closed && is_kept(idx) {
                    continue;
                }
                if !visited[idx] {
                    visited[idx] = true;
                    touched.push(idx);
                    stack.push(idx);
                }
            }
        }

        while let Some(u) = stack.pop() {
            if !is_kept(u) {
                count += 1;
                bytes = bytes.saturating_add(self.nar_sizes[u]);
            }
            for &v in &self.refs[u] {
                if keep_mask_is_closed && is_kept(v) {
                    continue;
                }
                if !visited[v] {
                    visited[v] = true;
                    touched.push(v);
                    stack.push(v);
                }
            }
        }

        for idx in touched.drain(..) {
            visited[idx] = false;
        }

        (count, bytes)
    }

    /// Compute `(dead_path_count, dead_nar_bytes)` for all valid paths unreachable from
    /// `all_live_roots` using runtime `Refs` edges only.
    pub fn dead_paths_stats(&self, all_live_roots: &[String]) -> (usize, u64) {
        self.dead_paths_stats_with_flags(all_live_roots, false, false)
    }

    /// Compute `(dead_path_count, dead_nar_bytes)` for all valid paths unreachable from
    /// `all_live_roots`, honoring Nix's `keep-derivations` and `keep-outputs` GC settings.
    pub fn dead_paths_stats_with_flags(
        &self,
        all_live_roots: &[String],
        keep_derivations: bool,
        keep_outputs: bool,
    ) -> (usize, u64) {
        let (dead_count, dead_bytes, _) =
            self.dead_paths_with_flags(all_live_roots, keep_derivations, keep_outputs);
        (dead_count, dead_bytes)
    }

    /// Compute `(dead_path_count, dead_nar_bytes, dead_store_paths)` for all valid paths
    /// unreachable from `all_live_roots`, honoring Nix's `keep-derivations` and `keep-outputs`.
    pub fn dead_paths_with_flags(
        &self,
        all_live_roots: &[String],
        keep_derivations: bool,
        keep_outputs: bool,
    ) -> (usize, u64, Vec<String>) {
        let live_mask =
            self.closure_mask_with_flags(all_live_roots, keep_derivations, keep_outputs);
        let mut dead_count = 0usize;
        let mut dead_bytes = 0u64;
        let mut dead_paths = Vec::new();
        for (idx, &is_live) in live_mask.iter().enumerate() {
            if !is_live {
                dead_count += 1;
                dead_bytes = dead_bytes.saturating_add(self.nar_sizes[idx]);
                dead_paths.push(self.paths[idx].clone());
            }
        }
        (dead_count, dead_bytes, dead_paths)
    }
}

fn escape_sqlite_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            other => out.push(other),
        }
    }
    out
}

/// Pure filesystem discovery of live Nix GC roots across gcroots, profiles, system links,
/// and readable temproots (zero subprocesses).
pub fn collect_all_filesystem_gc_roots() -> Vec<String> {
    let xdg_profiles = crate::config::expand_tilde(&PathBuf::from("~/.local/state/nix/profiles"));
    let user_nix_profile = crate::config::expand_tilde(&PathBuf::from("~/.nix-profile"));
    let walk_dirs = [
        Path::new("/nix/var/nix/gcroots"),
        Path::new("/nix/var/nix/profiles"),
        xdg_profiles.as_path(),
    ];
    let link_paths = [
        Path::new("/run/current-system"),
        Path::new("/run/booted-system"),
        user_nix_profile.as_path(),
    ];
    collect_gc_roots_from_paths(
        &walk_dirs,
        &link_paths,
        Some(Path::new("/nix/var/nix/temproots")),
    )
}

fn collect_all_filesystem_gc_roots_excluding(
    excluded_link_paths: &HashSet<PathBuf>,
) -> Vec<String> {
    let xdg_profiles = crate::config::expand_tilde(&PathBuf::from("~/.local/state/nix/profiles"));
    let user_nix_profile = crate::config::expand_tilde(&PathBuf::from("~/.nix-profile"));
    let walk_dirs = [
        Path::new("/nix/var/nix/gcroots"),
        Path::new("/nix/var/nix/profiles"),
        xdg_profiles.as_path(),
    ];
    let link_paths = [
        Path::new("/run/current-system"),
        Path::new("/run/booted-system"),
        user_nix_profile.as_path(),
    ];
    collect_gc_roots_from_paths_excluding(
        &walk_dirs,
        &link_paths,
        Some(Path::new("/nix/var/nix/temproots")),
        excluded_link_paths,
    )
}

fn normalize_link_path(path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

fn is_excluded_link_path(path: &Path, excluded: &HashSet<PathBuf>) -> bool {
    if excluded.is_empty() {
        return false;
    }
    if excluded.contains(path) {
        return true;
    }
    excluded.contains(&normalize_link_path(path))
}

fn collect_gc_roots_from_paths(
    walk_dirs: &[&Path],
    link_paths: &[&Path],
    temproots_dir: Option<&Path>,
) -> Vec<String> {
    let empty = HashSet::new();
    collect_gc_roots_from_paths_excluding(walk_dirs, link_paths, temproots_dir, &empty)
}

fn collect_gc_roots_from_paths_excluding(
    walk_dirs: &[&Path],
    link_paths: &[&Path],
    temproots_dir: Option<&Path>,
    excluded_link_paths: &HashSet<PathBuf>,
) -> Vec<String> {
    let mut roots = Vec::new();

    for dir in walk_dirs {
        collect_roots_in_dir_excluding(dir, 0, excluded_link_paths, &mut roots);
    }

    for link in link_paths {
        if is_excluded_link_path(link, excluded_link_paths) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(link) {
            if meta.file_type().is_symlink() {
                if let Some(root) = resolve_symlink_to_store_root(link) {
                    roots.push(root);
                }
            } else if let Ok(canon) = std::fs::canonicalize(link)
                && let Some(root) = extract_store_root_path(&canon)
            {
                roots.push(root);
            }
        }
    }

    if let Some(temp_dir) = temproots_dir {
        collect_temproots_in_dir(temp_dir, &mut roots);
    }

    roots.sort();
    roots.dedup();
    roots
}

fn collect_roots_in_dir_excluding(
    dir: &Path,
    depth: usize,
    excluded_link_paths: &HashSet<PathBuf>,
    out: &mut Vec<String>,
) {
    if depth >= MAX_GCROOT_WALK_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if is_excluded_link_path(&path, excluded_link_paths) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            // Also skip indirect `/nix/var/nix/gcroots/auto/<hash>` symlinks pointing to an
            // excluded old user/home-manager generation link so it does not self-pin!
            if !excluded_link_paths.is_empty()
                && let Ok(target) = std::fs::read_link(&path)
            {
                let resolved_target = if target.is_absolute() {
                    target
                } else {
                    path.parent().map(|p| p.join(&target)).unwrap_or(target)
                };
                if is_excluded_link_path(&resolved_target, excluded_link_paths) {
                    continue;
                }
            }
            if let Some(root) = resolve_symlink_to_store_root(&path) {
                out.push(root);
            }
        } else if ft.is_dir() {
            collect_roots_in_dir_excluding(&path, depth + 1, excluded_link_paths, out);
        }
    }
}

fn resolve_symlink_to_store_root(start: &Path) -> Option<String> {
    let mut current = start.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        let target = match std::fs::read_link(&current) {
            Ok(t) => t,
            Err(_) => {
                return std::fs::canonicalize(&current)
                    .ok()
                    .and_then(|c| extract_store_root_path(&c));
            }
        };
        let next = if target.is_absolute() {
            target
        } else {
            match current.parent() {
                Some(parent) => parent.join(target),
                None => target,
            }
        };
        if let Some(root) = extract_store_root_path(&next) {
            return Some(root);
        }
        current = next;
    }
    std::fs::canonicalize(&current)
        .ok()
        .and_then(|c| extract_store_root_path(&c))
}

fn collect_temproots_in_dir(dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_TEMPROOT_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        for chunk in bytes.split(|&b| b == 0 || b == b'\n' || b == b'\r') {
            if chunk.is_empty() {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(chunk)
                && let Some(root) = extract_store_root_path(Path::new(text.trim()))
            {
                out.push(root);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleAutoGcroot {
    pub symlink_target_path: PathBuf,
    pub resolved_store_path: String,
    pub age_days: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NixStoreCacheFingerprint {
    db_mtime: i64,
    db_size: u64,
    db_wal_mtime: i64,
    db_wal_size: u64,
    profiles_mtime: i64,
    #[serde(default)]
    user_profiles_mtimes: Vec<(String, i64)>,
    gcroots_auto_mtime: i64,
    nix_conf_mtime: i64,
    nix_conf_size: u64,
    nix_custom_conf_mtime: i64,
    nix_custom_conf_size: u64,
    user_nix_cache_mtime: i64,
    #[serde(default)]
    has_live_temproots: bool,
    nix_busy: bool,
    cfg_hash: String,
}

impl NixStoreCacheFingerprint {
    /// Returns true if all store-graph inputs match (ignoring `user_nix_cache_mtime`),
    /// allowing callers to reuse cached `db.sqlite` graph results when only `~/.cache/nix`
    /// changed (e.g. from `nix eval` touching its fetcher SQLite journal).
    fn matches_store_graph(&self, other: &Self) -> bool {
        self.db_mtime == other.db_mtime
            && self.db_size == other.db_size
            && self.db_wal_mtime == other.db_wal_mtime
            && self.db_wal_size == other.db_wal_size
            && self.profiles_mtime == other.profiles_mtime
            && self.user_profiles_mtimes == other.user_profiles_mtimes
            && self.gcroots_auto_mtime == other.gcroots_auto_mtime
            && self.nix_conf_mtime == other.nix_conf_mtime
            && self.nix_conf_size == other.nix_conf_size
            && self.nix_custom_conf_mtime == other.nix_custom_conf_mtime
            && self.nix_custom_conf_size == other.nix_custom_conf_size
            && self.has_live_temproots == other.has_live_temproots
            && self.nix_busy == other.nix_busy
            && self.cfg_hash == other.cfg_hash
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NixStoreReportCache {
    schema_version: u32,
    cached_at: i64,
    fingerprint: NixStoreCacheFingerprint,
    #[serde(default)]
    dead_store_paths: Vec<String>,
    report: CollectorReport,
}

fn stat_mtime_size(path: &Path) -> (i64, u64) {
    std::fs::symlink_metadata(path)
        .map(|m| (m.mtime(), m.len()))
        .unwrap_or((0, 0))
}

fn max_mtime_across(paths: &[&Path]) -> i64 {
    let mut best = 0i64;
    for p in paths {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            best = best.max(m.mtime());
        }
    }
    best
}

fn hash_nix_store_cfg(cfg: &NixStoreCollectorConfig) -> String {
    let bytes = serde_json::to_vec(cfg).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

fn collect_live_temproots(dir: &Path) -> Vec<String> {
    let mut roots = Vec::new();
    collect_temproots_in_dir(dir, &mut roots);
    roots.sort();
    roots.dedup();
    roots
}

fn current_username() -> Option<String> {
    if let Ok(u) = std::env::var("USER")
        && !u.trim().is_empty()
    {
        return Some(u);
    }
    if let Ok(u) = std::env::var("LOGNAME")
        && !u.trim().is_empty()
    {
        return Some(u);
    }
    let uid = unsafe { libc::geteuid() };
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
        let cstr = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
        if let Ok(s) = cstr.to_str()
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn current_per_user_profile_dir() -> Option<PathBuf> {
    current_username().map(|u| PathBuf::from("/nix/var/nix/profiles/per-user").join(u))
}

fn capture_user_profiles_mtimes_in(
    xdg_profiles: &Path,
    per_user_dir: Option<&Path>,
    user_nix_profile: Option<&Path>,
) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    let mut push_stat = |tag: &str, p: &Path| {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            out.push((tag.to_string(), m.mtime()));
        }
    };
    push_stat("xdg_profiles", xdg_profiles);
    push_stat("xdg_hm_link", &xdg_profiles.join("home-manager"));
    push_stat("xdg_profile_link", &xdg_profiles.join("profile"));
    if let Some(pu) = per_user_dir {
        push_stat("per_user_profiles", pu);
        push_stat("per_user_hm_link", &pu.join("home-manager"));
        push_stat("per_user_profile_link", &pu.join("profile"));
    }
    if let Some(np) = user_nix_profile {
        push_stat("user_nix_profile", np);
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn capture_nix_store_fingerprint(
    cfg: &NixStoreCollectorConfig,
    nix_busy: bool,
    has_live_temproots: bool,
) -> NixStoreCacheFingerprint {
    let (db_mtime, db_size) = stat_mtime_size(Path::new(NIX_DB_PATH));
    let (db_wal_mtime, db_wal_size) = stat_mtime_size(Path::new(NIX_DB_WAL_PATH));
    let xdg_profiles = crate::config::expand_tilde(&PathBuf::from("~/.local/state/nix/profiles"));
    let user_nix_profile = crate::config::expand_tilde(&PathBuf::from("~/.nix-profile"));
    let per_user_dir = current_per_user_profile_dir();
    let profiles_mtime = max_mtime_across(&[
        Path::new("/nix/var/nix/profiles"),
        Path::new("/nix/var/nix/profiles/per-user"),
        xdg_profiles.as_path(),
        user_nix_profile.as_path(),
        Path::new("/run/current-system"),
        Path::new("/run/booted-system"),
    ]);
    let user_profiles_mtimes = capture_user_profiles_mtimes_in(
        &xdg_profiles,
        per_user_dir.as_deref(),
        Some(user_nix_profile.as_path()),
    );
    // Do NOT include `/nix/var/nix/temproots` dir mtime here: transient `nix eval`/`direnv`
    // commands touch and remove temproot files constantly, updating the directory mtime even
    // when zero temproots remain and `db.sqlite` + `gcroots/auto` did not change. Active
    // temproots are checked directly via `has_live_temproots` + dead-path overlap!
    let gcroots_auto_mtime = max_mtime_across(&[
        Path::new("/nix/var/nix/gcroots/auto"),
        Path::new("/nix/var/nix/gcroots"),
    ]);
    let (nix_conf_mtime, nix_conf_size) = stat_mtime_size(Path::new(NIX_CONF_PATH));
    let (nix_custom_conf_mtime, nix_custom_conf_size) =
        stat_mtime_size(Path::new(NIX_CUSTOM_CONF_PATH));
    let user_cache_dir = crate::config::expand_tilde(&PathBuf::from("~/.cache/nix"));
    let (user_nix_cache_mtime, _) = stat_mtime_size(&user_cache_dir);

    NixStoreCacheFingerprint {
        db_mtime,
        db_size,
        db_wal_mtime,
        db_wal_size,
        profiles_mtime,
        user_profiles_mtimes,
        gcroots_auto_mtime,
        nix_conf_mtime,
        nix_conf_size,
        nix_custom_conf_mtime,
        nix_custom_conf_size,
        user_nix_cache_mtime,
        has_live_temproots,
        nix_busy,
        cfg_hash: hash_nix_store_cfg(cfg),
    }
}

fn load_cached_nix_store_envelope(
    state_dir: &Path,
    expected_fp: &NixStoreCacheFingerprint,
    live_extra_roots: &[String],
    now_ts: i64,
    allow_user_cache_mtime_diff: bool,
) -> Option<NixStoreReportCache> {
    if expected_fp.nix_busy {
        return None;
    }
    let cache_path = state_dir.join(NIX_STORE_CACHE_FILENAME);
    let raw = std::fs::read(&cache_path).ok()?;
    let cached: NixStoreReportCache = serde_json::from_slice(&raw).ok()?;
    if cached.schema_version != NIX_STORE_CACHE_SCHEMA_VERSION || !cached.report.ok {
        return None;
    }
    let age = now_ts.checked_sub(cached.cached_at)?;
    if !(0..=NIX_STORE_CACHE_TTL_SECS).contains(&age) {
        return None;
    }
    let fp_ok = if allow_user_cache_mtime_diff {
        cached.fingerprint.matches_store_graph(expected_fp)
    } else {
        cached.fingerprint == *expected_fp
    };
    if !fp_ok {
        return None;
    }
    // Only invalidate on live process/temproot `/nix/store/*` roots if a running process
    // or active temproot actually holds a path that was classified as dead in the cache.
    if !cached.dead_store_paths.is_empty() && !live_extra_roots.is_empty() {
        let dead_set: HashSet<&str> = cached.dead_store_paths.iter().map(String::as_str).collect();
        if live_extra_roots
            .iter()
            .any(|root| dead_set.contains(root.as_str()))
        {
            return None;
        }
    }
    Some(cached)
}

fn load_cached_nix_store_report(
    state_dir: &Path,
    expected_fp: &NixStoreCacheFingerprint,
    proc_store_roots: &[String],
    now_ts: i64,
    next_id: &mut usize,
) -> Option<CollectorReport> {
    let mut cached = load_cached_nix_store_envelope(
        state_dir,
        expected_fp,
        proc_store_roots,
        now_ts,
        false,
    )?;
    for item in &mut cached.report.items {
        item.id = next_collector_id(next_id);
    }
    if cached.report.detail == "ok" {
        cached.report.detail = "cache=hit".into();
    } else if !cached.report.detail.contains("cache=hit") {
        cached.report.detail.push_str(", cache=hit");
    }
    Some(cached.report)
}

fn save_cached_nix_store_report(
    state_dir: &Path,
    fingerprint: NixStoreCacheFingerprint,
    now_ts: i64,
    report: &CollectorReport,
    mut dead_store_paths: Vec<String>,
) {
    if !report.ok || fingerprint.nix_busy {
        return;
    }
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    dead_store_paths.sort();
    dead_store_paths.dedup();
    let envelope = NixStoreReportCache {
        schema_version: NIX_STORE_CACHE_SCHEMA_VERSION,
        cached_at: now_ts,
        fingerprint,
        dead_store_paths,
        report: report.clone(),
    };
    let Ok(bytes) = serde_json::to_vec(&envelope) else {
        return;
    };
    let cache_path = state_dir.join(NIX_STORE_CACHE_FILENAME);
    let tmp_path = state_dir.join(format!(
        ".{}.tmp.{}",
        NIX_STORE_CACHE_FILENAME,
        std::process::id()
    ));
    if std::fs::write(&tmp_path, bytes).is_ok()
        && std::fs::rename(&tmp_path, &cache_path).is_err()
    {
        let _ = std::fs::remove_file(&tmp_path);
    }
}

pub fn collect(
    cfg: &NixStoreCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_state_dir(cfg, None, now, proc_snap, next_id)
}

pub fn collect_with_state_dir(
    cfg: &NixStoreCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    let nix_busy = proc_snap.any_process_named(ACTIVE_NIX_PROCS)
        || has_active_nix_build_tmp(now.timestamp());
    let proc_store_roots = collect_process_nix_store_roots(proc_snap);
    let live_temproots = collect_live_temproots(Path::new("/nix/var/nix/temproots"));
    let mut live_extra_roots = proc_store_roots.clone();
    live_extra_roots.extend(live_temproots.iter().cloned());

    let cache_fp =
        state_dir.map(|_| capture_nix_store_fingerprint(cfg, nix_busy, !live_temproots.is_empty()));
    if let (Some(dir), Some(fp)) = (state_dir, cache_fp.as_ref()) {
        if let Some(cached) =
            load_cached_nix_store_report(dir, fp, &live_extra_roots, now.timestamp(), next_id)
        {
            return cached;
        }
        // Fast graph-cache reuse: if `db.sqlite` + `gcroots` + `profiles` + `nix.conf`
        // are completely unchanged and ONLY `~/.cache/nix` mtime shifted (e.g. from `nix eval`
        // touching fetcher-cache SQLite journals), skip re-reading `db.sqlite` and refresh
        // only the lightweight `nix_user_cache` item!
        if let Some(mut env) = load_cached_nix_store_envelope(
            dir,
            fp,
            &live_extra_roots,
            now.timestamp(),
            true,
        ) {
            env.report.items.retain(|i| i.kind != "nix_user_cache");
            if let Some(cache_item) = measure_user_nix_cache_item(cfg, now, nix_busy, next_id) {
                env.report.items.push(cache_item);
            }
            for item in &mut env.report.items {
                item.id = next_collector_id(next_id);
            }
            env.report.total_bytes = env.report.items.iter().map(|i| i.size_bytes).sum();
            env.report.reclaimable_bytes = env
                .report
                .items
                .iter()
                .filter(|i| i.eligible)
                .map(|i| i.reclaimable_bytes)
                .sum();
            if env.report.detail == "ok" {
                env.report.detail = "cache=hit".into();
            } else if !env.report.detail.contains("cache=hit") {
                env.report.detail.push_str(", cache=hit");
            }
            save_cached_nix_store_report(
                dir,
                fp.clone(),
                now.timestamp(),
                &env.report,
                env.dead_store_paths,
            );
            return env.report;
        }
    }

    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut ok = true;
    let mut cached_dead_store_paths = Vec::new();

    let timeout = Duration::from_secs(cfg.timeout_seconds);
    let (keep_derivations, keep_outputs) = read_host_nix_keep_flags();

    let need_store_graph =
        cfg.scan_dead_paths || cfg.scan_old_generations || cfg.scan_stale_gcroots;
    let (db_graph, all_live_roots) = if need_store_graph {
        match NixDbGraph::load(Path::new(NIX_DB_PATH)) {
            Ok(graph) => {
                let mut roots = collect_all_filesystem_gc_roots();
                roots.extend(proc_store_roots.iter().cloned());
                roots.sort();
                roots.dedup();
                let has_valid_root =
                    graph.is_empty() || roots.iter().any(|r| graph.resolve_idx(r).is_some());
                if !roots.is_empty() && has_valid_root {
                    (Some(graph), roots)
                } else {
                    (None, Vec::new())
                }
            }
            Err(_) => (None, Vec::new()),
        }
    } else {
        (None, Vec::new())
    };

    // 1. Inspect dead Nix store paths (fast SQLite graph path with `nix-store` CLI fallback).
    if cfg.scan_dead_paths {
        let dead_result = if let Some(graph) = db_graph.as_ref() {
            Ok(graph.dead_paths_with_flags(&all_live_roots, keep_derivations, keep_outputs))
        } else {
            inspect_dead_nix_store(timeout)
        };
        match dead_result {
            Ok((dead_count, dead_bytes, dead_paths)) => {
                cached_dead_store_paths = dead_paths;
                details.push(format!("dead_paths={}", dead_count));
                if db_graph.is_some() {
                    details.push("src=sqlite".into());
                }
                let mut blocks = Vec::new();
                if nix_busy {
                    blocks.push("active nix build/rebuild detected".into());
                }
                let eligible = dead_bytes > 0 && blocks.is_empty();
                if dead_count > 0 {
                    items.push(CollectorItem {
                        id: next_collector_id(next_id),
                        collector: "nix_store".into(),
                        kind: "nix_dead_store".into(),
                        label: format!("Nix dead store paths ({} paths)", dead_count),
                        path: Some(PathBuf::from("/nix/store")),
                        size_bytes: dead_bytes,
                        reclaimable_bytes: dead_bytes,
                        idle_hours: None,
                        eligible,
                        action: cfg.action,
                        prune_op: CollectorPruneOp::NixStoreGc,
                        block_reasons: blocks,
                    });
                }
            }
            Err(err) => {
                if err.contains("No such file") || err.contains("NotFound") {
                    details.push("nix-store not installed".into());
                } else {
                    ok = false;
                    details.push(format!("dead_scan_err={}", err));
                }
            }
        }
    } else if db_graph.is_some() {
        details.push("src=sqlite".into());
    }

    // 2. Generation-aware exclusive closure accounting:
    //    - System generations (`/nix/var/nix/profiles/system-*-link`, plus non-current-user legacy profiles)
    //    - User & Home-Manager generations (`~/.local/state/nix/profiles/{home-manager,profile}-*-link`,
    //      `/nix/var/nix/profiles/per-user/<USER>/{home-manager,profile}-*-link`)
    let current_user = current_username();
    let system_gen_families = collect_system_profile_generation_families(current_user.as_deref());
    let xdg_profiles_dir =
        crate::config::expand_tilde(&PathBuf::from("~/.local/state/nix/profiles"));
    let user_nix_profile = crate::config::expand_tilde(&PathBuf::from("~/.nix-profile"));
    let per_user_dir = current_user
        .as_deref()
        .map(|u| PathBuf::from("/nix/var/nix/profiles/per-user").join(u));
    let user_gen_families = collect_user_profile_families_in(
        &xdg_profiles_dir,
        per_user_dir.as_deref(),
        Some(user_nix_profile.as_path()),
    );

    let total_sys_gens: usize = system_gen_families.iter().map(|(_, v)| v.len()).sum();
    let total_user_gens: usize = user_gen_families.iter().map(|f| f.links.len()).sum();
    let total_gens = total_sys_gens + total_user_gens;
    if total_gens > 0 {
        details.push(format!("generations={}", total_gens));
    }
    if cfg.scan_old_generations && total_sys_gens > 0 {
        match inspect_old_generations_exclusive_bytes(
            &system_gen_families,
            now,
            cfg.keep_generations,
            cfg.generation_min_age_days,
            timeout,
            db_graph.as_ref(),
        ) {
            Ok((old_gen_count, exclusive_paths, exclusive_bytes)) => {
                if old_gen_count > 0 {
                    details.push(format!("old_gens={}", old_gen_count));
                }
                if exclusive_bytes > 0 {
                    items.push(CollectorItem {
                        id: next_collector_id(next_id),
                        collector: "nix_store".into(),
                        kind: "nix_old_generations".into(),
                        label: format!(
                            "Exclusive bytes pinned by {} old generation(s) (>{} kept / >{}d; {} store paths)",
                            old_gen_count, cfg.keep_generations, cfg.generation_min_age_days, exclusive_paths
                        ),
                        path: Some(PathBuf::from("/nix/var/nix/profiles")),
                        size_bytes: exclusive_bytes,
                        reclaimable_bytes: exclusive_bytes,
                        idle_hours: None,
                        // Deleting system generations requires root/sudo, so keep report-only!
                        eligible: false,
                        action: crate::config::CollectorAction::Report,
                        prune_op: CollectorPruneOp::None,
                        block_reasons: vec![
                            "report-only: prune old system generations explicitly (sudo nix-env --delete-generations + nix-store --gc)".into(),
                        ],
                    });
                }
            }
            Err(err) => {
                details.push(format!("old_gen_scan={}", err));
            }
        }
    }

    // 2b. Detector #8b: User-level Nix & Home-Manager generations (reuses already-loaded NixDbGraph!).
    if cfg.scan_old_generations && total_user_gens > 0 {
        let user_partition = partition_user_profile_generations(
            &user_gen_families,
            now,
            cfg.keep_generations,
            cfg.generation_min_age_days,
        );
        if user_partition.old_gen_count > 0 {
            let mut keep_roots =
                collect_all_filesystem_gc_roots_excluding(&user_partition.old_link_paths);
            keep_roots.extend(proc_store_roots.iter().cloned());
            for (_, links) in &system_gen_families {
                for link in links {
                    if let Some(sr) = extract_store_root_path(&link.store_target) {
                        keep_roots.push(sr);
                    }
                }
            }
            match inspect_old_user_generations_from_partition_with_prune(
                &user_partition,
                &keep_roots,
                cfg.keep_generations,
                cfg.generation_min_age_days,
                keep_derivations,
                keep_outputs,
                cfg.action == crate::config::CollectorAction::Prune
                    && cfg.prune_old_user_generations,
                nix_busy,
                timeout,
                db_graph.as_ref(),
                next_id,
            ) {
                Ok(Some(item)) => {
                    details.push(format!("old_user_gens={}", user_partition.old_gen_count));
                    items.push(item);
                }
                Ok(None) => {}
                Err(err) => {
                    details.push(format!("old_user_gen_scan={}", err));
                }
            }
        }
    }

    // Combine system + user generation families as live roots for stale auto-gcroot attribution.
    let mut all_gen_families = system_gen_families;
    for uf in &user_gen_families {
        all_gen_families.push((uf.kind.label().to_string(), uf.links.clone()));
    }

    // 3. Stale / broken / temp-dir / cold auto GC roots in /nix/var/nix/gcroots/auto + exclusive-closure attribution.
    if cfg.scan_stale_gcroots {
        let auto_min_age_days = if cfg.prune_stale_gcroots {
            cfg.generation_min_age_days.min(cfg.stale_gcroot_min_age_days)
        } else {
            cfg.generation_min_age_days
        };
        let auto = inspect_auto_gcroots_in_dir(
            Path::new("/nix/var/nix/gcroots/auto"),
            now,
            auto_min_age_days,
        );
        let gcroot_prune_policy = GcrootPrunePolicy {
            enabled: cfg.action == crate::config::CollectorAction::Prune && cfg.prune_stale_gcroots,
            nix_busy,
            min_age_days: cfg.stale_gcroot_min_age_days,
            now,
        };
        if auto.total > 0 {
            details.push(format!(
                "auto_gcroots={} (broken={}, stale_result={})",
                auto.total,
                auto.broken,
                auto.stale.len()
            ));
        }
        if !auto.tmp_gcroots.is_empty() {
            details.push(format!("tmp_gcroots={}", auto.tmp_gcroots.len()));
        }
        if !auto.cold_auto.is_empty() {
            details.push(format!("cold_auto={}", auto.cold_auto.len()));
        }
        if !auto.stale.is_empty() {
            match attribute_stale_auto_gcroots_with_prune(
                &all_gen_families,
                &auto.fresh_store_paths,
                &auto.stale,
                Some(gcroot_prune_policy),
                timeout,
                db_graph.as_ref(),
                next_id,
            ) {
                Ok(mut stale_items) => {
                    items.append(&mut stale_items);
                }
                Err(err) => {
                    details.push(format!("stale_gcroot_scan={}", err));
                }
            }
        }
        if !auto.tmp_gcroots.is_empty() {
            match attribute_extra_auto_gcroots_with_prune(
                "nix_tmp_gcroot",
                &all_gen_families,
                &auto.fresh_store_paths,
                &auto.tmp_gcroots,
                EXTRA_GCROOT_MIN_BYTES,
                MAX_EXTRA_GCROOT_ITEMS_PER_KIND,
                Some(gcroot_prune_policy),
                timeout,
                db_graph.as_ref(),
                next_id,
            ) {
                Ok(mut tmp_items) => {
                    items.append(&mut tmp_items);
                }
                Err(err) => {
                    details.push(format!("tmp_gcroot_scan={}", err));
                }
            }
        }
        if !auto.cold_auto.is_empty() {
            match attribute_extra_auto_gcroots_with_prune(
                "nix_cold_auto_gcroot",
                &all_gen_families,
                &auto.fresh_store_paths,
                &auto.cold_auto,
                EXTRA_GCROOT_MIN_BYTES,
                MAX_EXTRA_GCROOT_ITEMS_PER_KIND,
                None,
                timeout,
                db_graph.as_ref(),
                next_id,
            ) {
                Ok(mut cold_items) => {
                    items.append(&mut cold_items);
                }
                Err(err) => {
                    details.push(format!("cold_auto_gcroot_scan={}", err));
                }
            }
        }
    }

    // 4. Measure user Nix eval/tarball cache (`~/.cache/nix`).
    if let Some(cache_item) = measure_user_nix_cache_item(cfg, now, nix_busy, next_id) {
        items.push(cache_item);
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    let report = CollectorReport {
        name: "nix_store".into(),
        enabled: true,
        ok,
        detail: if details.is_empty() {
            "ok".into()
        } else {
            details.join(", ")
        },
        total_bytes,
        reclaimable_bytes,
        items,
    };

    if let (Some(dir), Some(fp)) = (state_dir, cache_fp) {
        save_cached_nix_store_report(
            dir,
            fp,
            now.timestamp(),
            &report,
            cached_dead_store_paths,
        );
    }

    report
}

fn inspect_dead_nix_store(
    timeout: Duration,
) -> std::result::Result<(usize, u64, Vec<String>), String> {
    let nix_store_bin = resolve_nix_store_bin();
    let out = run_cmd_with_timeout(&nix_store_bin, &["--gc", "--print-dead"], timeout)?;
    if !out.success {
        return Err(format!(
            "nix-store --gc --print-dead failed: {}",
            out.stderr.trim()
        ));
    }

    let paths: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("/nix/store/"))
        .map(ToOwned::to_owned)
        .collect();
    if paths.is_empty() {
        return Ok((0, 0, Vec::new()));
    }
    let total_bytes = query_store_paths_size(&nix_store_bin, &paths, timeout);
    Ok((paths.len(), total_bytes, paths))
}

#[derive(Debug, Clone)]
struct GenLink {
    num: u64,
    mtime_secs: i64,
    link_path: PathBuf,
    store_target: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UserProfileKind {
    HomeManager,
    UserProfile,
}

impl UserProfileKind {
    fn label(&self) -> &'static str {
        match self {
            Self::HomeManager => "home-manager",
            Self::UserProfile => "user-profile",
        }
    }
}

#[derive(Debug, Clone)]
struct UserProfileFamily {
    kind: UserProfileKind,
    dir: PathBuf,
    links: Vec<GenLink>,
    active_store_roots: Vec<String>,
    active_gen_nums: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
struct UserGenerationsPartition {
    old_gen_count: usize,
    old_counts_by_kind: BTreeMap<UserProfileKind, usize>,
    kept_targets: Vec<String>,
    old_targets: Vec<String>,
    old_link_paths: HashSet<PathBuf>,
    primary_dir: Option<PathBuf>,
}

fn collect_system_profile_generation_families(
    exclude_current_user: Option<&str>,
) -> Vec<(String, Vec<GenLink>)> {
    let mut families = Vec::new();

    // System profile links (/nix/var/nix/profiles/system-N-link)
    let sys_links = collect_links_in_dir(Path::new("/nix/var/nix/profiles"), "system-");
    if !sys_links.is_empty() {
        families.push(("system".into(), sys_links));
    }

    // Other users' legacy profiles (/nix/var/nix/profiles/per-user/<other>/profile-N-link);
    // the current user's profiles are tracked separately as `nix_old_user_generations`.
    if let Ok(users) = std::fs::read_dir("/nix/var/nix/profiles/per-user") {
        for u in users.flatten() {
            let uname = u.file_name().to_string_lossy().into_owned();
            if exclude_current_user == Some(uname.as_str()) {
                continue;
            }
            let links = collect_links_in_dir(&u.path(), "profile-");
            if !links.is_empty() {
                families.push((format!("per-user:{}", uname), links));
            }
        }
    }

    families
}

/// Resolve an active profile symlink (e.g. `home-manager -> home-manager-42-link -> /nix/store/...`,
/// or `~/.nix-profile -> /nix/var/nix/profiles/per-user/<USER>/profile`) into
/// `(active_store_roots, active_gen_nums)` for `prefix` in `profile_dir`.
fn inspect_active_profile_symlink(
    symlink_path: &Path,
    profile_dir: &Path,
    prefix: &str,
    active_store_roots: &mut Vec<String>,
    active_gen_nums: &mut Vec<u64>,
) {
    let Ok(meta) = std::fs::symlink_metadata(symlink_path) else {
        return;
    };
    if !meta.file_type().is_symlink() {
        return;
    }

    let norm_profile_dir =
        std::fs::canonicalize(profile_dir).unwrap_or_else(|_| profile_dir.to_path_buf());
    let mut current = symlink_path.to_path_buf();

    for _ in 0..MAX_SYMLINK_HOPS {
        let Ok(target) = std::fs::read_link(&current) else {
            break;
        };
        let next = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .map(|p| p.join(&target))
                .unwrap_or(target)
        };

        // Record generation number if this hop lands on `<profile_dir>/<prefix><N>-link`.
        if let (Some(parent), Some(fname)) = (next.parent(), next.file_name()) {
            let norm_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            if norm_parent == norm_profile_dir
                && let Some(rest) = fname
                    .to_string_lossy()
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_suffix("-link"))
                && let Ok(num) = rest.parse::<u64>()
                && !active_gen_nums.contains(&num)
            {
                active_gen_nums.push(num);
            }
        }

        if let Some(store_root) = extract_store_root_path(&next) {
            if !active_store_roots.contains(&store_root) {
                active_store_roots.push(store_root);
            }
            return;
        }
        current = next;
    }

    if let Some(store_root) = resolve_symlink_to_store_root(symlink_path)
        && !active_store_roots.contains(&store_root)
    {
        active_store_roots.push(store_root);
    }
}

/// Discover user-level Nix & Home-Manager profile generation families across
/// `~/.local/state/nix/profiles` and `/nix/var/nix/profiles/per-user/<USER>`.
fn collect_user_profile_families_in(
    xdg_profiles_dir: &Path,
    per_user_dir: Option<&Path>,
    user_nix_profile: Option<&Path>,
) -> Vec<UserProfileFamily> {
    let mut families = Vec::new();
    let mut seen_dirs: HashSet<(UserProfileKind, PathBuf)> = HashSet::new();

    let mut dirs_to_scan: Vec<PathBuf> = vec![xdg_profiles_dir.to_path_buf()];
    if let Some(pu) = per_user_dir {
        dirs_to_scan.push(pu.to_path_buf());
    }

    for dir in dirs_to_scan {
        let canon_dir = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        for (kind, prefix, active_name) in [
            (
                UserProfileKind::HomeManager,
                "home-manager-",
                "home-manager",
            ),
            (UserProfileKind::UserProfile, "profile-", "profile"),
        ] {
            if !seen_dirs.insert((kind, canon_dir.clone())) {
                continue;
            }
            let links = collect_links_in_dir(&dir, prefix);
            if links.is_empty() {
                continue;
            }
            let mut active_store_roots = Vec::new();
            let mut active_gen_nums = Vec::new();
            inspect_active_profile_symlink(
                &dir.join(active_name),
                &dir,
                prefix,
                &mut active_store_roots,
                &mut active_gen_nums,
            );
            if kind == UserProfileKind::UserProfile
                && let Some(np) = user_nix_profile
            {
                inspect_active_profile_symlink(
                    np,
                    &dir,
                    prefix,
                    &mut active_store_roots,
                    &mut active_gen_nums,
                );
            }
            families.push(UserProfileFamily {
                kind,
                dir: dir.clone(),
                links,
                active_store_roots,
                active_gen_nums,
            });
        }
    }

    families
}

fn partition_user_profile_generations(
    families: &[UserProfileFamily],
    now: DateTime<Utc>,
    keep_generations: usize,
    min_age_days: u64,
) -> UserGenerationsPartition {
    let min_age_secs = (min_age_days * 86_400) as i64;
    let mut part = UserGenerationsPartition::default();

    for family in families {
        for active in &family.active_store_roots {
            part.kept_targets.push(active.clone());
        }
        for (idx, link) in family.links.iter().enumerate() {
            let age_secs = now.timestamp().saturating_sub(link.mtime_secs);
            let store_root = extract_store_root_path(&link.store_target)
                .unwrap_or_else(|| link.store_target.to_string_lossy().into_owned());
            let is_active = family.active_gen_nums.contains(&link.num)
                || family.active_store_roots.contains(&store_root);
            if is_active || idx < keep_generations || age_secs < min_age_secs {
                part.kept_targets.push(store_root);
            } else {
                part.old_gen_count += 1;
                *part.old_counts_by_kind.entry(family.kind).or_insert(0) += 1;
                part.old_targets.push(store_root);
                part.old_link_paths.insert(link.link_path.clone());
                part.old_link_paths
                    .insert(normalize_link_path(&link.link_path));
                if part.primary_dir.is_none() {
                    part.primary_dir = Some(family.dir.clone());
                }
            }
        }
    }

    part.kept_targets.sort();
    part.kept_targets.dedup();
    part.old_targets.sort();
    part.old_targets.dedup();
    part
}

/// Compute exact exclusive closure for old user/home-manager generations reusing the already-loaded
/// `NixDbGraph` (zero extra SQLite reads!) or `compute_exclusive_closure_paths` CLI fallback,
/// emitting a strictly report-only `nix_old_user_generations` item whenever `>= 1` old generation exists.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
fn inspect_old_user_generations_from_partition(
    part: &UserGenerationsPartition,
    other_live_roots: &[String],
    keep_generations: usize,
    min_age_days: u64,
    keep_derivations: bool,
    keep_outputs: bool,
    timeout: Duration,
    db_graph: Option<&NixDbGraph>,
    next_id: &mut usize,
) -> std::result::Result<Option<CollectorItem>, String> {
    inspect_old_user_generations_from_partition_with_prune(
        part,
        other_live_roots,
        keep_generations,
        min_age_days,
        keep_derivations,
        keep_outputs,
        false,
        false,
        timeout,
        db_graph,
        next_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_old_user_generations_from_partition_with_prune(
    part: &UserGenerationsPartition,
    other_live_roots: &[String],
    keep_generations: usize,
    min_age_days: u64,
    keep_derivations: bool,
    keep_outputs: bool,
    prune_enabled: bool,
    nix_busy: bool,
    timeout: Duration,
    db_graph: Option<&NixDbGraph>,
    next_id: &mut usize,
) -> std::result::Result<Option<CollectorItem>, String> {
    if part.old_gen_count == 0 {
        return Ok(None);
    }

    let mut keep_roots: Vec<String> = other_live_roots.to_vec();
    keep_roots.extend(part.kept_targets.iter().cloned());
    keep_roots.sort();
    keep_roots.dedup();

    let (exclusive_paths, exclusive_bytes) = if let Some(graph) = db_graph {
        let keep_mask = graph.closure_mask_with_flags(&keep_roots, keep_derivations, keep_outputs);
        let mut visited = vec![false; graph.len()];
        let mut touched = Vec::new();
        let mut stack = Vec::new();
        graph.exclusive_bytes_against_with_scratch(
            &part.old_targets,
            &keep_mask,
            true,
            &mut visited,
            &mut touched,
            &mut stack,
        )
    } else {
        let nix_store_bin = resolve_nix_store_bin();
        let existing_keep: Vec<String> = keep_roots
            .iter()
            .filter(|p| Path::new(p).exists())
            .cloned()
            .collect();
        let existing_old: Vec<String> = part
            .old_targets
            .iter()
            .filter(|p| Path::new(p).exists())
            .cloned()
            .collect();
        if existing_old.is_empty() {
            (0, 0)
        } else {
            let keep_closure = if existing_keep.is_empty() {
                HashSet::new()
            } else {
                query_requisites(&nix_store_bin, &existing_keep, timeout)?
            };
            let old_closure = query_requisites(&nix_store_bin, &existing_old, timeout)?;
            let exclusive = compute_exclusive_closure_paths(&old_closure, &keep_closure);
            let bytes = if exclusive.is_empty() {
                0
            } else {
                query_store_paths_size(&nix_store_bin, &exclusive, timeout)
            };
            (exclusive.len(), bytes)
        }
    };

    let has_hm = part
        .old_counts_by_kind
        .contains_key(&UserProfileKind::HomeManager);
    let has_user = part
        .old_counts_by_kind
        .contains_key(&UserProfileKind::UserProfile);

    let profile_parts: Vec<String> = part
        .old_counts_by_kind
        .iter()
        .map(|(k, count)| format!("{} ({})", k.label(), count))
        .collect();
    let profile_desc = profile_parts.join(", ");

    let safe_cmd = match (has_hm, has_user) {
        (true, true) => format!(
            "home-manager expire-generations \"-{} days\" && nix-env --delete-generations +{}",
            min_age_days, keep_generations
        ),
        (true, false) => format!("home-manager expire-generations \"-{} days\"", min_age_days),
        (false, true) | (false, false) => {
            format!("nix-env --delete-generations +{}", keep_generations)
        }
    };

    let (eligible, action, prune_op, block_reasons) = if prune_enabled && !nix_busy {
        (
            true,
            crate::config::CollectorAction::Prune,
            CollectorPruneOp::NixDeleteUserGenerations {
                keep_generations: keep_generations.max(1),
            },
            Vec::new(),
        )
    } else if prune_enabled && nix_busy {
        (
            false,
            crate::config::CollectorAction::Prune,
            CollectorPruneOp::None,
            vec!["active nix build/rebuild detected".into()],
        )
    } else {
        (
            false,
            crate::config::CollectorAction::Report,
            CollectorPruneOp::None,
            vec![format!(
                "report-only: prune old user/home-manager generations explicitly (`{}` + `nix-store --gc`)",
                safe_cmd
            )],
        )
    };

    Ok(Some(CollectorItem {
        id: next_collector_id(next_id),
        collector: "nix_store".into(),
        kind: "nix_old_user_generations".into(),
        label: format!(
            "Old Nix user generations [{}] ({} old gen(s), {} exclusive store paths; run `{}`)",
            profile_desc, part.old_gen_count, exclusive_paths, safe_cmd
        ),
        path: part.primary_dir.clone(),
        size_bytes: exclusive_bytes,
        reclaimable_bytes: exclusive_bytes,
        idle_hours: None,
        eligible,
        action,
        prune_op,
        block_reasons,
    }))
}

fn collect_links_in_dir(dir: &Path, prefix: &str) -> Vec<GenLink> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix(prefix).and_then(|s| s.strip_suffix("-link")) else {
            continue;
        };
        let Ok(num) = rest.parse::<u64>() else {
            continue;
        };
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Some(store_root) = resolve_symlink_to_store_root(&p) else {
            continue;
        };
        out.push(GenLink {
            num,
            mtime_secs: meta.mtime(),
            link_path: p,
            store_target: PathBuf::from(store_root),
        });
    }
    // Sort newest generation first.
    out.sort_by(|a, b| b.num.cmp(&a.num));
    out
}

fn inspect_old_generations_exclusive_bytes(
    families: &[(String, Vec<GenLink>)],
    now: DateTime<Utc>,
    keep_generations: usize,
    min_age_days: u64,
    timeout: Duration,
    db_graph: Option<&NixDbGraph>,
) -> std::result::Result<(usize, usize, u64), String> {
    let min_age_secs = (min_age_days * 86400) as i64;
    let mut keep_targets: Vec<String> = Vec::new();
    let mut old_targets: Vec<String> = Vec::new();
    let mut old_gen_count = 0usize;

    for (_family, links) in families {
        for (idx, link) in links.iter().enumerate() {
            let age_secs = now.timestamp().saturating_sub(link.mtime_secs);
            let store_root = extract_store_root_path(&link.store_target)
                .unwrap_or_else(|| link.store_target.to_string_lossy().into_owned());
            if idx < keep_generations || age_secs < min_age_secs {
                keep_targets.push(store_root);
            } else {
                old_gen_count += 1;
                old_targets.push(store_root);
            }
        }
    }

    if old_targets.is_empty() {
        return Ok((0, 0, 0));
    }

    keep_targets.sort();
    keep_targets.dedup();
    old_targets.sort();
    old_targets.dedup();

    if let Some(graph) = db_graph {
        let keep_mask = graph.closure_mask(&keep_targets);
        let mut visited = vec![false; graph.len()];
        let mut touched = Vec::new();
        let mut stack = Vec::new();
        let (exclusive_paths, exclusive_bytes) = graph.exclusive_bytes_against_with_scratch(
            &old_targets,
            &keep_mask,
            true,
            &mut visited,
            &mut touched,
            &mut stack,
        );
        return Ok((old_gen_count, exclusive_paths, exclusive_bytes));
    }

    let nix_store_bin = resolve_nix_store_bin();
    let keep_closure = query_requisites(&nix_store_bin, &keep_targets, timeout)?;
    let old_closure = query_requisites(&nix_store_bin, &old_targets, timeout)?;

    let exclusive: Vec<String> = old_closure
        .into_iter()
        .filter(|p| !keep_closure.contains(p))
        .collect();
    if exclusive.is_empty() {
        return Ok((old_gen_count, 0, 0));
    }

    let bytes = query_store_paths_size(&nix_store_bin, &exclusive, timeout);
    Ok((old_gen_count, exclusive.len(), bytes))
}

fn query_requisites(
    nix_store_bin: &str,
    roots: &[String],
    timeout: Duration,
) -> std::result::Result<HashSet<String>, String> {
    let mut set = HashSet::new();
    for chunk in roots.chunks(64) {
        let mut args = Vec::with_capacity(chunk.len() + 2);
        args.push("--query");
        args.push("--requisites");
        for r in chunk {
            args.push(r.as_str());
        }
        let out = run_cmd_with_timeout(nix_store_bin, &args, timeout)?;
        if !out.success {
            return Err(format!("nix-store --query --requisites failed: {}", out.stderr.trim()));
        }
        for line in out.stdout.lines() {
            let t = line.trim();
            if t.starts_with("/nix/store/") {
                set.insert(t.to_string());
            }
        }
    }
    Ok(set)
}

fn query_store_paths_size(nix_store_bin: &str, paths: &[String], timeout: Duration) -> u64 {
    let mut total_bytes = 0u64;
    for chunk in paths.chunks(500) {
        let mut args = Vec::with_capacity(chunk.len() + 2);
        args.push("--query");
        args.push("--size");
        for p in chunk {
            args.push(p.as_str());
        }
        if let Ok(q) = run_cmd_with_timeout(nix_store_bin, &args, timeout)
            && q.success
        {
            for line in q.stdout.lines() {
                if let Ok(sz) = line.trim().parse::<u64>() {
                    total_bytes = total_bytes.saturating_add(sz);
                }
            }
        }
    }
    total_bytes
}

#[derive(Debug, Clone, Default)]
struct AutoGcrootsSummary {
    total: usize,
    broken: usize,
    fresh_store_paths: Vec<String>,
    stale: Vec<StaleAutoGcroot>,
    tmp_gcroots: Vec<StaleAutoGcroot>,
    cold_auto: Vec<StaleAutoGcroot>,
}

/// Pure helper: compute sorted store paths in `candidate_closure` that are NOT in `keep_closure`.
pub fn compute_exclusive_closure_paths(
    candidate_closure: &HashSet<String>,
    keep_closure: &HashSet<String>,
) -> Vec<String> {
    let mut exclusive: Vec<String> = candidate_closure
        .iter()
        .filter(|p| !keep_closure.contains(*p))
        .cloned()
        .collect();
    exclusive.sort();
    exclusive
}

/// Pure helper: select up to `max_targets` oldest stale auto-gcroots with unique resolved store paths.
pub fn select_stale_gcroot_targets(
    stale_gcroots: &[StaleAutoGcroot],
    max_targets: usize,
) -> Vec<StaleAutoGcroot> {
    let mut sorted = stale_gcroots.to_vec();
    sorted.sort_by(|a, b| {
        b.age_days
            .cmp(&a.age_days)
            .then_with(|| a.symlink_target_path.cmp(&b.symlink_target_path))
            .then_with(|| a.resolved_store_path.cmp(&b.resolved_store_path))
    });

    let mut seen_store_paths: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(max_targets.min(sorted.len()));
    for item in sorted {
        if out.len() >= max_targets {
            break;
        }
        if seen_store_paths.insert(item.resolved_store_path.clone()) {
            out.push(item);
        }
    }
    out
}

/// Normalize any path inside `/nix/store/<entry>/...` to its top-level `/nix/store/<entry>` root.
pub fn extract_store_root_path(path: &Path) -> Option<String> {
    let rest = path.strip_prefix("/nix/store").ok()?;
    let first = rest.components().next()?;
    match first {
        std::path::Component::Normal(name) => {
            let s = name.to_str()?;
            if s.is_empty() {
                None
            } else {
                Some(format!("/nix/store/{}", s))
            }
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
struct GcrootPrunePolicy {
    enabled: bool,
    nix_busy: bool,
    min_age_days: u64,
    now: DateTime<Utc>,
}

/// Strict safety validator for user-owned Nix gcroot symlinks before unlinking:
/// - Must be an absolute path, NOT hard-denied, NOT an excluded system/profile/FastSpice path,
///   and NOT under `/nix/`.
/// - `symlink_metadata` must confirm `file_type().is_symlink()` and `meta.uid() == geteuid()`.
/// - `read_link` target (with no `..` traversal) OR canonical target must point into `/nix/store/`.
/// - Parent (and ancestors up to `$HOME`) must NOT have an active `.wsgc-keep` pin.
pub(crate) fn validate_user_nix_gcroot_symlink(
    symlink_path: &Path,
    now: DateTime<Utc>,
) -> std::result::Result<(), String> {
    if !symlink_path.is_absolute() {
        return Err(format!(
            "refusing non-absolute gcroot path '{}'",
            symlink_path.display()
        ));
    }
    if crate::fs::is_hard_denied_path(symlink_path) {
        return Err(format!(
            "refusing hard-denied path '{}'",
            symlink_path.display()
        ));
    }
    if is_excluded_auto_gcroot_target(symlink_path)
        || crate::fs::is_hard_denied_root(symlink_path)
    {
        return Err(format!(
            "refusing protected Nix/system/profile path '{}'",
            symlink_path.display()
        ));
    }

    let meta = std::fs::symlink_metadata(symlink_path)
        .map_err(|e| format!("lstat '{}' failed: {}", symlink_path.display(), e))?;
    if !meta.file_type().is_symlink() {
        return Err(format!(
            "refusing non-symlink path '{}'",
            symlink_path.display()
        ));
    }

    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err(format!(
            "report-only: gcroot '{}' is owned by uid {} (current uid {})",
            symlink_path.display(),
            meta.uid(),
            my_uid
        ));
    }

    let raw_target = std::fs::read_link(symlink_path)
        .map_err(|e| format!("read_link '{}' failed: {}", symlink_path.display(), e))?;
    let has_parent_dir = raw_target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir));
    let direct_store_ok = !has_parent_dir && extract_store_root_path(&raw_target).is_some();
    let canon_store_ok = std::fs::canonicalize(symlink_path)
        .ok()
        .and_then(|c| extract_store_root_path(&c))
        .is_some();
    if !direct_store_ok && !canon_store_ok {
        return Err(format!(
            "refusing symlink '{}' whose target '{}' does not point into /nix/store/",
            symlink_path.display(),
            raw_target.display()
        ));
    }

    if let Some(pin) = crate::detectors::keep_marker::find_active_keep_pin(symlink_path, None, now)
    {
        return Err(crate::detectors::keep_marker::format_keep_pin_reason(&pin));
    }

    Ok(())
}

fn evaluate_single_gcroot_prune(
    target: &StaleAutoGcroot,
    prune_policy: Option<GcrootPrunePolicy>,
    exclusive_paths_count: usize,
) -> (
    bool,
    crate::config::CollectorAction,
    CollectorPruneOp,
    Vec<String>,
) {
    let Some(policy) = prune_policy.filter(|p| p.enabled) else {
        return (
            false,
            crate::config::CollectorAction::Report,
            CollectorPruneOp::None,
            vec![format!(
                "report-only: pins {} exclusive store path(s); remove '{}' and run nix-store --gc",
                exclusive_paths_count,
                target.symlink_target_path.display()
            )],
        );
    };

    let mut block_reasons = Vec::new();
    if policy.nix_busy {
        block_reasons.push("active nix build/rebuild detected".into());
    }
    if target.age_days < policy.min_age_days {
        block_reasons.push(format!(
            "age {}d < required stale_gcroot_min_age_days ({}d)",
            target.age_days, policy.min_age_days
        ));
    }
    if let Err(err) = validate_user_nix_gcroot_symlink(&target.symlink_target_path, policy.now) {
        block_reasons.push(err);
    }

    if block_reasons.is_empty() {
        (
            true,
            crate::config::CollectorAction::Prune,
            CollectorPruneOp::NixRemoveUserGcrootsAndGc {
                symlinks: vec![target.symlink_target_path.clone()],
            },
            Vec::new(),
        )
    } else {
        (
            false,
            crate::config::CollectorAction::Report,
            CollectorPruneOp::None,
            block_reasons,
        )
    }
}

fn attribute_stale_auto_gcroots_with_prune(
    gen_families: &[(String, Vec<GenLink>)],
    fresh_store_paths: &[String],
    stale_gcroots: &[StaleAutoGcroot],
    prune_policy: Option<GcrootPrunePolicy>,
    timeout: Duration,
    db_graph: Option<&NixDbGraph>,
    next_id: &mut usize,
) -> std::result::Result<Vec<CollectorItem>, String> {
    let selected = select_stale_gcroot_targets(stale_gcroots, MAX_STALE_GCROOTS_ATTRIBUTION);
    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let mut keep_roots: Vec<String> = Vec::new();
    for (_family, links) in gen_families {
        for link in links {
            let store_root = extract_store_root_path(&link.store_target)
                .unwrap_or_else(|| link.store_target.to_string_lossy().into_owned());
            keep_roots.push(store_root);
        }
    }
    keep_roots.extend(fresh_store_paths.iter().cloned());
    keep_roots.sort();
    keep_roots.dedup();

    let mut attributed: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
    if let Some(graph) = db_graph {
        let keep_mask = graph.closure_mask(&keep_roots);
        let mut visited = vec![false; graph.len()];
        let mut touched = Vec::new();
        let mut stack = Vec::new();
        for stale in selected {
            let (exclusive_paths_count, exclusive_bytes) = graph
                .exclusive_bytes_against_with_scratch(
                    std::slice::from_ref(&stale.resolved_store_path),
                    &keep_mask,
                    true,
                    &mut visited,
                    &mut touched,
                    &mut stack,
                );
            if exclusive_paths_count == 0 {
                continue;
            }
            if exclusive_bytes >= STALE_GCROOT_MIN_BYTES {
                attributed.push((stale, exclusive_paths_count, exclusive_bytes));
            }
        }
    } else {
        let nix_store_bin = resolve_nix_store_bin();
        let keep_closure = if keep_roots.is_empty() {
            HashSet::new()
        } else {
            query_requisites(&nix_store_bin, &keep_roots, timeout)?
        };

        for stale in selected {
            let stale_closure = match query_requisites(
                &nix_store_bin,
                std::slice::from_ref(&stale.resolved_store_path),
                timeout,
            ) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let exclusive = compute_exclusive_closure_paths(&stale_closure, &keep_closure);
            if exclusive.is_empty() {
                continue;
            }
            let exclusive_bytes = query_store_paths_size(&nix_store_bin, &exclusive, timeout);
            if exclusive_bytes >= STALE_GCROOT_MIN_BYTES {
                attributed.push((stale, exclusive.len(), exclusive_bytes));
            }
        }
    }

    attributed.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.symlink_target_path.cmp(&b.0.symlink_target_path))
    });

    let mut items = Vec::with_capacity(attributed.len());
    for (stale, exclusive_paths_count, exclusive_bytes) in attributed {
        let (eligible, action, prune_op, block_reasons) =
            evaluate_single_gcroot_prune(&stale, prune_policy, exclusive_paths_count);
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "nix_store".into(),
            kind: "nix_stale_gcroot".into(),
            label: format!(
                "Stale Nix result gcroot (age {}d; remove symlink + nix-store --gc)",
                stale.age_days
            ),
            path: Some(stale.symlink_target_path.clone()),
            size_bytes: exclusive_bytes,
            reclaimable_bytes: exclusive_bytes,
            idle_hours: Some((stale.age_days as f64) * 24.0),
            eligible,
            action,
            prune_op,
            block_reasons,
        });
    }

    Ok(items)
}

/// Returns true for protected system, profile, service, and FastSpice auto-gcroots that
/// must NEVER be surfaced as stale, temp-dir, or cold auto-gcroots.
fn is_excluded_auto_gcroot_target(target: &Path) -> bool {
    let s = target.to_string_lossy();
    s.starts_with("/nix/var/nix/profiles/")
        || s.contains("/.local/state/nix/profiles/")
        || s.starts_with("/var/tmp/fastspice-port")
        || s.starts_with("/private/var/tmp/fastspice-port")
        || s == "/root/.cache/nix/flake-registry.json"
        || s.starts_with("/var/db/")
        || s.starts_with("/private/var/db/")
        || s.starts_with("/etc/")
        || s.starts_with("/private/etc/")
}

fn is_tmp_auto_gcroot_target(target: &Path) -> bool {
    if is_excluded_auto_gcroot_target(target) {
        return false;
    }
    let s = target.to_string_lossy();
    s.starts_with("/tmp/")
        || s.starts_with("/private/tmp/")
        || s.starts_with("/var/tmp/")
        || s.starts_with("/private/var/tmp/")
}

fn is_result_auto_gcroot_target(target: &Path) -> bool {
    target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "result" || n.starts_with("result-"))
}

/// Attribute temp-dir (`nix_tmp_gcroot`) or cold non-`result` (`nix_cold_auto_gcroot`)
/// auto-gcroots strictly report-only, reusing the already-loaded `NixDbGraph` (or
/// `compute_exclusive_closure_paths` CLI fallback) to compute exact exclusive `/nix/store` bytes.
///
/// Emits up to `max_items` individual items with `>= min_item_bytes` exclusive bytes, plus a
/// single crisp grouped summary item for any remaining targets whose combined exclusive closure
/// is non-empty (so shared dependencies among smaller/overflow targets are never double-counted).
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
fn attribute_extra_auto_gcroots(
    kind: &str,
    gen_families: &[(String, Vec<GenLink>)],
    fresh_store_paths: &[String],
    targets: &[StaleAutoGcroot],
    min_item_bytes: u64,
    max_items: usize,
    timeout: Duration,
    db_graph: Option<&NixDbGraph>,
    next_id: &mut usize,
) -> std::result::Result<Vec<CollectorItem>, String> {
    attribute_extra_auto_gcroots_with_prune(
        kind,
        gen_families,
        fresh_store_paths,
        targets,
        min_item_bytes,
        max_items,
        None,
        timeout,
        db_graph,
        next_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn attribute_extra_auto_gcroots_with_prune(
    kind: &str,
    gen_families: &[(String, Vec<GenLink>)],
    fresh_store_paths: &[String],
    targets: &[StaleAutoGcroot],
    min_item_bytes: u64,
    max_items: usize,
    prune_policy: Option<GcrootPrunePolicy>,
    timeout: Duration,
    db_graph: Option<&NixDbGraph>,
    next_id: &mut usize,
) -> std::result::Result<Vec<CollectorItem>, String> {
    let cap = if db_graph.is_some() {
        targets.len().max(1)
    } else {
        MAX_STALE_GCROOTS_ATTRIBUTION
    };
    let selected = select_stale_gcroot_targets(targets, cap);
    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let mut keep_roots: Vec<String> = Vec::new();
    for (_family, links) in gen_families {
        for link in links {
            let store_root = extract_store_root_path(&link.store_target)
                .unwrap_or_else(|| link.store_target.to_string_lossy().into_owned());
            keep_roots.push(store_root);
        }
    }
    keep_roots.extend(fresh_store_paths.iter().cloned());
    keep_roots.sort();
    keep_roots.dedup();

    let mut attributed: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
    let keep_mask_opt = db_graph.map(|g| g.closure_mask(&keep_roots));

    if let (Some(graph), Some(keep_mask)) = (db_graph, keep_mask_opt.as_ref()) {
        let mut visited = vec![false; graph.len()];
        let mut touched = Vec::new();
        let mut stack = Vec::new();
        for target in selected {
            let (exclusive_paths_count, exclusive_bytes) = graph
                .exclusive_bytes_against_with_scratch(
                    std::slice::from_ref(&target.resolved_store_path),
                    keep_mask,
                    true,
                    &mut visited,
                    &mut touched,
                    &mut stack,
                );
            if exclusive_paths_count == 0 {
                continue;
            }
            attributed.push((target, exclusive_paths_count, exclusive_bytes));
        }
    } else {
        let nix_store_bin = resolve_nix_store_bin();
        let keep_closure = if keep_roots.is_empty() {
            HashSet::new()
        } else {
            query_requisites(&nix_store_bin, &keep_roots, timeout)?
        };
        for target in selected {
            let target_closure = match query_requisites(
                &nix_store_bin,
                std::slice::from_ref(&target.resolved_store_path),
                timeout,
            ) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let exclusive = compute_exclusive_closure_paths(&target_closure, &keep_closure);
            if exclusive.is_empty() {
                continue;
            }
            let exclusive_bytes = query_store_paths_size(&nix_store_bin, &exclusive, timeout);
            attributed.push((target, exclusive.len(), exclusive_bytes));
        }
    }

    attributed.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.symlink_target_path.cmp(&b.0.symlink_target_path))
    });

    let mut individual: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
    let mut remainder: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
    for entry in attributed {
        if individual.len() < max_items && entry.2 >= min_item_bytes {
            individual.push(entry);
        } else if entry.2 > 0 {
            remainder.push(entry);
        }
    }

    let is_tmp = kind == "nix_tmp_gcroot";
    let effective_policy = if is_tmp { prune_policy } else { None };
    let mut items = Vec::with_capacity(individual.len() + usize::from(!remainder.is_empty()));

    for (target, exclusive_paths_count, exclusive_bytes) in &individual {
        let (eligible, action, prune_op, block_reasons) =
            evaluate_single_gcroot_prune(target, effective_policy, *exclusive_paths_count);
        let label = if is_tmp {
            if eligible {
                format!(
                    "Temp-dir Nix auto-gcroot (age {}d; remove symlink + nix-store --gc)",
                    target.age_days
                )
            } else {
                format!(
                    "Temp-dir Nix auto-gcroot (age {}d; remove symlink + nix-store --gc) (report-only)",
                    target.age_days
                )
            }
        } else {
            format!(
                "Cold Nix auto-gcroot (age {}d >= {}d; remove symlink + nix-store --gc) (report-only)",
                target.age_days, COLD_AUTO_GCROOT_MIN_AGE_DAYS
            )
        };
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "nix_store".into(),
            kind: kind.into(),
            label,
            path: Some(target.symlink_target_path.clone()),
            size_bytes: *exclusive_bytes,
            reclaimable_bytes: if eligible { *exclusive_bytes } else { 0 },
            idle_hours: Some((target.age_days as f64) * 24.0),
            eligible,
            action,
            prune_op,
            block_reasons,
        });
    }

    if !remainder.is_empty() {
        let compute_union = |group: &[(StaleAutoGcroot, usize, u64)]| -> (usize, u64) {
            if let (Some(graph), Some(keep_mask)) = (db_graph, keep_mask_opt.as_ref()) {
                let store_paths: Vec<String> = group
                    .iter()
                    .map(|(t, _, _)| t.resolved_store_path.clone())
                    .collect();
                let mut visited = vec![false; graph.len()];
                let mut touched = Vec::new();
                let mut stack = Vec::new();
                graph.exclusive_bytes_against_with_scratch(
                    &store_paths,
                    keep_mask,
                    true,
                    &mut visited,
                    &mut touched,
                    &mut stack,
                )
            } else {
                let sum_paths: usize = group.iter().map(|(_, c, _)| *c).sum();
                let sum_bytes: u64 = group.iter().map(|(_, _, b)| *b).sum();
                (sum_paths, sum_bytes)
            }
        };

        let mut eligible_rem: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
        let mut blocked_rem: Vec<(StaleAutoGcroot, usize, u64)> = Vec::new();
        if let Some(policy) = effective_policy.filter(|p| p.enabled) {
            for entry in remainder {
                let ok = !policy.nix_busy
                    && entry.0.age_days >= policy.min_age_days
                    && validate_user_nix_gcroot_symlink(&entry.0.symlink_target_path, policy.now)
                        .is_ok();
                if ok {
                    eligible_rem.push(entry);
                } else {
                    blocked_rem.push(entry);
                }
            }
        } else {
            blocked_rem = remainder;
        }

        if !eligible_rem.is_empty() {
            let (union_paths, union_bytes) = compute_union(&eligible_rem);
            if union_bytes > 0 {
                let max_age_days = eligible_rem
                    .iter()
                    .map(|(t, _, _)| t.age_days)
                    .max()
                    .unwrap_or(0);
                let symlinks: Vec<PathBuf> = eligible_rem
                    .iter()
                    .map(|(t, _, _)| t.symlink_target_path.clone())
                    .collect();
                let prefix = if individual.is_empty() {
                    "Temp-dir Nix auto-gcroots"
                } else {
                    "Other temp-dir Nix auto-gcroots"
                };
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "nix_store".into(),
                    kind: kind.into(),
                    label: format!(
                        "{} ({} root(s), {} exclusive store paths; remove symlinks + nix-store --gc)",
                        prefix,
                        eligible_rem.len(),
                        union_paths
                    ),
                    path: Some(PathBuf::from("/nix/var/nix/gcroots/auto")),
                    size_bytes: union_bytes,
                    reclaimable_bytes: union_bytes,
                    idle_hours: Some((max_age_days as f64) * 24.0),
                    eligible: true,
                    action: crate::config::CollectorAction::Prune,
                    prune_op: CollectorPruneOp::NixRemoveUserGcrootsAndGc { symlinks },
                    block_reasons: Vec::new(),
                });
            }
        }

        if !blocked_rem.is_empty() {
            let (union_paths, union_bytes) = compute_union(&blocked_rem);
            if union_bytes > 0 {
                let max_age_days = blocked_rem
                    .iter()
                    .map(|(t, _, _)| t.age_days)
                    .max()
                    .unwrap_or(0);
                let sample_paths: Vec<String> = blocked_rem
                    .iter()
                    .take(3)
                    .map(|(t, _, _)| t.symlink_target_path.display().to_string())
                    .collect();
                let prefix = if individual.is_empty() && eligible_rem.is_empty() {
                    if is_tmp {
                        "Temp-dir Nix auto-gcroots"
                    } else {
                        "Cold Nix auto-gcroots"
                    }
                } else if is_tmp {
                    "Other temp-dir Nix auto-gcroots"
                } else {
                    "Other cold Nix auto-gcroots"
                };
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "nix_store".into(),
                    kind: kind.into(),
                    label: format!(
                        "{} ({} root(s), {} exclusive store paths; report-only)",
                        prefix,
                        blocked_rem.len(),
                        union_paths
                    ),
                    path: Some(PathBuf::from("/nix/var/nix/gcroots/auto")),
                    size_bytes: union_bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some((max_age_days as f64) * 24.0),
                    eligible: false,
                    action: crate::config::CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![format!(
                        "report-only: grouped auto-gcroots (e.g. {}); remove unneeded symlinks and run nix-store --gc",
                        sample_paths.join(", ")
                    )],
                });
            }
        }
    }

    Ok(items)
}

fn inspect_auto_gcroots_in_dir(
    auto_dir: &Path,
    now: DateTime<Utc>,
    min_age_days: u64,
) -> AutoGcrootsSummary {
    inspect_auto_gcroots_in_dir_inner(auto_dir, now, min_age_days, true)
}

fn inspect_auto_gcroots_in_dir_inner(
    auto_dir: &Path,
    now: DateTime<Utc>,
    min_age_days: u64,
    require_store_exists: bool,
) -> AutoGcrootsSummary {
    let Ok(entries) = std::fs::read_dir(auto_dir) else {
        return AutoGcrootsSummary::default();
    };
    let min_age_secs = (min_age_days * 86400) as i64;
    let cold_min_age_secs = (COLD_AUTO_GCROOT_MIN_AGE_DAYS * 86400) as i64;
    let mut summary = AutoGcrootsSummary::default();

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        summary.total += 1;
        let Ok(target) = std::fs::read_link(&p) else {
            summary.broken += 1;
            continue;
        };
        let target_ok = if require_store_exists {
            target.exists()
        } else {
            std::fs::symlink_metadata(&target).is_ok()
        };
        if !target_ok {
            summary.broken += 1;
            continue;
        }
        let resolved_store_path = if require_store_exists {
            std::fs::canonicalize(&target)
                .ok()
                .and_then(|c| extract_store_root_path(&c))
                .or_else(|| resolve_symlink_to_store_root(&target))
        } else {
            resolve_symlink_to_store_root(&target)
        };

        if is_excluded_auto_gcroot_target(&target) {
            if let Some(store_path) = resolved_store_path {
                summary.fresh_store_paths.push(store_path);
            }
            continue;
        }

        let newest_mtime = std::fs::symlink_metadata(&target)
            .map(|tm| meta.mtime().max(tm.mtime()))
            .unwrap_or(meta.mtime());
        let age = now.timestamp().saturating_sub(newest_mtime);
        let age_days = (age / 86_400) as u64;

        if is_tmp_auto_gcroot_target(&target) {
            if let Some(store_path) = resolved_store_path {
                summary.tmp_gcroots.push(StaleAutoGcroot {
                    symlink_target_path: target,
                    resolved_store_path: store_path,
                    age_days,
                });
            }
        } else if is_result_auto_gcroot_target(&target) {
            if age >= min_age_secs {
                if let Some(store_path) = resolved_store_path {
                    summary.stale.push(StaleAutoGcroot {
                        symlink_target_path: target,
                        resolved_store_path: store_path,
                        age_days,
                    });
                }
            } else if let Some(store_path) = resolved_store_path {
                summary.fresh_store_paths.push(store_path);
            }
        } else if age >= cold_min_age_secs {
            if let Some(store_path) = resolved_store_path {
                summary.cold_auto.push(StaleAutoGcroot {
                    symlink_target_path: target,
                    resolved_store_path: store_path,
                    age_days,
                });
            }
        } else if let Some(store_path) = resolved_store_path {
            summary.fresh_store_paths.push(store_path);
        }
    }

    summary
}

fn resolve_nix_store_bin() -> String {
    for cand in [
        "/run/current-system/sw/bin/nix-store",
        "/nix/var/nix/profiles/default/bin/nix-store",
    ] {
        if Path::new(cand).is_file() {
            return cand.to_string();
        }
    }
    "nix-store".to_string()
}

fn measure_user_nix_cache_item(
    cfg: &NixStoreCollectorConfig,
    now: DateTime<Utc>,
    nix_busy: bool,
    next_id: &mut usize,
) -> Option<CollectorItem> {
    if !cfg.scan_user_nix_cache {
        return None;
    }
    let cache_dir = crate::config::expand_tilde(&PathBuf::from("~/.cache/nix"));
    if !cache_dir.is_dir() {
        return None;
    }
    let meta = std::fs::symlink_metadata(&cache_dir).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let stats = measure_directory(&cache_dir, meta.dev()).ok()?;
    if stats.total_bytes < 32 * 1024 * 1024 {
        return None;
    }
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    let req_idle = cfg.cache_idle_hours as f64;
    let mut blocks = Vec::new();
    if nix_busy {
        blocks.push("active nix process detected".into());
    }
    if idle_hours < req_idle {
        blocks.push(format!(
            "idle {:.1}h < required {}h",
            idle_hours, cfg.cache_idle_hours
        ));
    }
    let eligible = blocks.is_empty();
    Some(CollectorItem {
        id: next_collector_id(next_id),
        collector: "nix_store".into(),
        kind: "nix_user_cache".into(),
        label: "User Nix eval/tarball cache (~/.cache/nix)".into(),
        path: Some(cache_dir.clone()),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: stats.total_bytes,
        idle_hours: Some(idle_hours),
        eligible,
        action: cfg.action,
        prune_op: CollectorPruneOp::RemoveDirChecked {
            path: cache_dir,
            expected_dev: meta.dev(),
        },
        block_reasons: blocks,
    })
}

fn has_active_nix_build_tmp(now_ts: i64) -> bool {
    has_active_nix_build_tmp_in(Path::new("/tmp"), now_ts)
}

fn has_active_nix_build_tmp_in(tmp_dir: &Path, now_ts: i64) -> bool {
    let Ok(entries) = std::fs::read_dir(tmp_dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        if !e
            .file_name()
            .to_string_lossy()
            .starts_with("nix-build-")
        {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
            return false;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return false;
        }
        now_ts.saturating_sub(meta.mtime()) < ACTIVE_NIX_BUILD_TMP_MAX_AGE_SECS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_exclusive_closure_paths_subtracts_keep_closure() {
        let keep: HashSet<String> = [
            "/nix/store/aaaa-glibc",
            "/nix/store/bbbb-gcc-lib",
            "/nix/store/cccc-bash",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let stale: HashSet<String> = [
            "/nix/store/aaaa-glibc",
            "/nix/store/dddd-old-sdk",
            "/nix/store/eeee-old-app",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let exclusive = compute_exclusive_closure_paths(&stale, &keep);
        assert_eq!(
            exclusive,
            vec![
                "/nix/store/dddd-old-sdk".to_string(),
                "/nix/store/eeee-old-app".to_string(),
            ]
        );

        // Fully covered by keep_closure -> empty exclusive set.
        let covered: HashSet<String> = ["/nix/store/aaaa-glibc", "/nix/store/cccc-bash"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(compute_exclusive_closure_paths(&covered, &keep).is_empty());
    }

    #[test]
    fn select_stale_gcroot_targets_dedups_store_paths_sorts_oldest_first_and_caps() {
        let mut gcroots = Vec::new();
        // Two symlinks pointing to the same store path: should keep the older one (90d).
        gcroots.push(StaleAutoGcroot {
            symlink_target_path: PathBuf::from("/home/u/proj-b/result"),
            resolved_store_path: "/nix/store/shared-target".into(),
            age_days: 30,
        });
        gcroots.push(StaleAutoGcroot {
            symlink_target_path: PathBuf::from("/home/u/proj-a/result"),
            resolved_store_path: "/nix/store/shared-target".into(),
            age_days: 90,
        });
        for i in 0..50u64 {
            gcroots.push(StaleAutoGcroot {
                symlink_target_path: PathBuf::from(format!("/home/u/p{}/result", i)),
                resolved_store_path: format!("/nix/store/{:04}-pkg", i),
                age_days: 15 + i,
            });
        }

        let selected = select_stale_gcroot_targets(&gcroots, MAX_STALE_GCROOTS_ATTRIBUTION);
        assert_eq!(selected.len(), MAX_STALE_GCROOTS_ATTRIBUTION);
        assert_eq!(selected[0].age_days, 90);
        assert_eq!(
            selected[0].symlink_target_path,
            PathBuf::from("/home/u/proj-a/result")
        );
        assert_eq!(
            selected
                .iter()
                .filter(|s| s.resolved_store_path == "/nix/store/shared-target")
                .count(),
            1
        );
        assert!(selected.windows(2).all(|w| w[0].age_days >= w[1].age_days));
    }

    #[test]
    fn extract_store_root_path_handles_store_roots_subpaths_and_non_store() {
        assert_eq!(
            extract_store_root_path(Path::new("/nix/store/abc123-my-pkg")),
            Some("/nix/store/abc123-my-pkg".to_string())
        );
        assert_eq!(
            extract_store_root_path(Path::new("/nix/store/abc123-my-pkg/bin/tool")),
            Some("/nix/store/abc123-my-pkg".to_string())
        );
        assert_eq!(extract_store_root_path(Path::new("/nix/store")), None);
        assert_eq!(extract_store_root_path(Path::new("/home/user/result")), None);
    }

    fn create_sample_nix_db(db_path: &Path, wal_mode: bool) {
        let conn = Connection::open(db_path).unwrap();
        if wal_mode {
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        }
        conn.execute_batch(
            "CREATE TABLE ValidPaths (
                id integer primary key autoincrement not null,
                path text unique not null,
                hash text not null,
                registrationTime integer not null,
                deriver text,
                narSize integer
            );
            CREATE TABLE Refs (
                referrer integer not null,
                reference integer not null,
                primary key (referrer, reference)
            );",
        )
        .unwrap();

        let paths: &[(i64, &str, Option<i64>)] = &[
            (1, "/nix/store/0001-glibc", Some(1_000)),
            (2, "/nix/store/0002-sys-new", Some(500)),
            (3, "/nix/store/0003-app-new", Some(4_000)),
            (4, "/nix/store/0004-sys-old", Some(600)),
            (5, "/nix/store/0005-app-old", Some(5_000)),
            (6, "/nix/store/0006-shared-old-dep", Some(700)),
            (7, "/nix/store/0007-sys-old2", Some(800)),
            (8, "/nix/store/0008-stale-result", Some(900)),
            (9, "/nix/store/0009-stale-dep", Some(10_000)),
            (10, "/nix/store/0010-cyc-a", Some(200)),
            (11, "/nix/store/0011-cyc-b", Some(300)),
            (12, "/nix/store/0012-dead-root", Some(3_000)),
            (13, "/nix/store/0013-dead-leaf", Some(2_000)),
            (14, "/nix/store/0014-dead-null-size", None),
        ];
        for &(id, path, size) in paths {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize) VALUES (?1, ?2, 'sha256:0', 1700000000, ?3)",
                rusqlite::params![id, path, size],
            )
            .unwrap();
        }

        let edges: &[(i64, i64)] = &[
            // Self-reference (common in Nix DB).
            (1, 1),
            // Current system generation closure.
            (2, 1),
            (2, 3),
            (3, 1),
            // Old generations sharing glibc (live) and shared-old-dep (exclusive to old gens).
            (4, 1),
            (4, 5),
            (4, 6),
            (5, 1),
            (7, 1),
            (7, 6),
            // Stale auto-gcroot pointing into a 2-node cycle + shared glibc.
            (8, 1),
            (8, 9),
            (9, 10),
            (10, 11),
            (11, 10),
            // Unrooted dead paths referencing both dead and live paths.
            (12, 13),
            (12, 1),
        ];
        for &(u, v) in edges {
            conn.execute(
                "INSERT INTO Refs (referrer, reference) VALUES (?1, ?2)",
                rusqlite::params![u, v],
            )
            .unwrap();
        }
    }

    #[test]
    fn nix_db_graph_loads_and_computes_dead_and_exclusive_closures() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("db.sqlite");
        create_sample_nix_db(&db_path, false);

        let graph = NixDbGraph::load(&db_path).expect("load sqlite graph");
        assert_eq!(graph.len(), 14);
        assert!(!graph.is_empty());

        // Live roots include sys-new, sys-old, sys-old2, and stale-result (with subpath normalization).
        let all_live_roots = vec![
            "/nix/store/0002-sys-new/bin/switch".to_string(),
            "/nix/store/0004-sys-old".to_string(),
            "/nix/store/0007-sys-old2".to_string(),
            "/nix/store/0008-stale-result".to_string(),
        ];
        // Unreachable paths: dead-root (3000), dead-leaf (2000), dead-null-size (0).
        let (dead_count, dead_bytes) = graph.dead_paths_stats(&all_live_roots);
        assert_eq!(dead_count, 3);
        assert_eq!(dead_bytes, 5_000);

        // Old generation exclusive bytes against current kept generation (`sys-new`):
        // Exclusive: sys-old (600) + app-old (5000) + shared-old-dep (700) + sys-old2 (800) = 7100.
        // Shared glibc (1000) must contribute 0, and shared-old-dep must be counted exactly once!
        let keep_mask = graph.closure_mask(&["/nix/store/0002-sys-new".to_string()]);
        let old_targets = vec![
            "/nix/store/0004-sys-old".to_string(),
            "/nix/store/0007-sys-old2".to_string(),
        ];
        assert_eq!(
            graph.exclusive_bytes_against(&old_targets, &keep_mask),
            (4, 7_100)
        );

        // Stale gcroot exclusive bytes against kept generation (`sys-new`):
        // Exclusive: stale-result (900) + stale-dep (10000) + cyc-a (200) + cyc-b (300) = 11400.
        let stale_targets = vec!["/nix/store/0008-stale-result".to_string()];
        assert_eq!(
            graph.exclusive_bytes_against(&stale_targets, &keep_mask),
            (4, 11_400)
        );

        // Reusable scratch buffer path must match across multiple sequential queries and reset cleanly.
        let mut visited = vec![false; graph.len()];
        let mut touched = Vec::new();
        let mut stack = Vec::new();
        assert_eq!(
            graph.exclusive_bytes_against_with_scratch(
                &old_targets,
                &keep_mask,
                true,
                &mut visited,
                &mut touched,
                &mut stack,
            ),
            (4, 7_100)
        );
        assert!(visited.iter().all(|&v| !v));
        assert_eq!(
            graph.exclusive_bytes_against_with_scratch(
                &stale_targets,
                &keep_mask,
                true,
                &mut visited,
                &mut touched,
                &mut stack,
            ),
            (4, 11_400)
        );
        assert!(visited.iter().all(|&v| !v));
        // Fully covered target must yield (0, 0).
        assert_eq!(
            graph.exclusive_bytes_against_with_scratch(
                &["/nix/store/0003-app-new".to_string()],
                &keep_mask,
                true,
                &mut visited,
                &mut touched,
                &mut stack,
            ),
            (0, 0)
        );
    }

    #[test]
    fn nix_db_graph_loads_wal_db_in_readonly_dir_via_immutable_fallback() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let ro_dir = tmp.path().join("db");
        std::fs::create_dir_all(&ro_dir).unwrap();
        let db_path = ro_dir.join("db.sqlite");
        create_sample_nix_db(&db_path, true);

        // Make both DB file and parent dir read-only so WAL `-shm` creation fails unless immutable=1 is used.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let loaded = NixDbGraph::load(&db_path);

        // Restore write permissions before assertions/drop so TempDir cleanup always succeeds.
        let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644));

        let graph = loaded.expect("immutable fallback should load WAL db in read-only dir");
        assert_eq!(graph.len(), 14);
    }

    #[test]
    fn collect_gc_roots_from_paths_resolves_direct_indirect_relative_and_temproots() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let gcroots_auto = root.join("gcroots/auto");
        let gcroots_user = root.join("gcroots/per-user/alice");
        let profiles = root.join("profiles");
        let temproots = root.join("temproots");
        let ws = root.join("workspace");
        for d in [&gcroots_auto, &gcroots_user, &profiles, &temproots, &ws] {
            std::fs::create_dir_all(d).unwrap();
        }

        // Direct gcroot symlink.
        symlink("/nix/store/aaaa-direct", gcroots_user.join("direct-root")).unwrap();

        // Indirect auto gcroot -> workspace/result -> /nix/store/bbbb-indirect.
        let ws_result = ws.join("result");
        symlink("/nix/store/bbbb-indirect", &ws_result).unwrap();
        symlink(&ws_result, gcroots_auto.join("hash1")).unwrap();

        // Broken auto gcroot -> missing path (must be ignored).
        symlink(ws.join("deleted-result"), gcroots_auto.join("broken")).unwrap();

        // Relative symlink chain in profiles: profile -> profile-1-link -> /nix/store/cccc-profile.
        symlink("/nix/store/cccc-profile", profiles.join("profile-1-link")).unwrap();
        symlink("profile-1-link", profiles.join("profile")).unwrap();

        // Symlink cycle (must not hang).
        symlink(gcroots_auto.join("loop-b"), gcroots_auto.join("loop-a")).unwrap();
        symlink(gcroots_auto.join("loop-a"), gcroots_auto.join("loop-b")).unwrap();

        // System link path.
        let current_sys = root.join("current-system");
        symlink("/nix/store/dddd-system", &current_sys).unwrap();

        // Temproots file with NUL and newline separated store paths (including subpath).
        std::fs::write(
            temproots.join("12345"),
            b"/nix/store/eeee-temp1/bin/tool\0/nix/store/ffff-temp2\n/not/a/store/path\0",
        )
        .unwrap();

        let walk_dirs = [root.join("gcroots"), profiles];
        let walk_refs: Vec<&Path> = walk_dirs.iter().map(PathBuf::as_path).collect();
        let link_refs = [current_sys.as_path()];

        let roots = collect_gc_roots_from_paths(&walk_refs, &link_refs, Some(&temproots));
        assert_eq!(
            roots,
            vec![
                "/nix/store/aaaa-direct".to_string(),
                "/nix/store/bbbb-indirect".to_string(),
                "/nix/store/cccc-profile".to_string(),
                "/nix/store/dddd-system".to_string(),
                "/nix/store/eeee-temp1".to_string(),
                "/nix/store/ffff-temp2".to_string(),
            ]
        );
    }

    #[test]
    fn parse_nix_keep_flags_defaults_overrides_and_comments() {
        // Nix 2.x specification default: keep-derivations = true, keep-outputs = false.
        assert_eq!(parse_nix_keep_flags(&[]), (true, false));
        assert_eq!(
            parse_nix_keep_flags(&["# empty config\nexperimental-features = nix-command flakes\n"]),
            (true, false)
        );

        // Commented-out settings must be ignored; inline comments stripped.
        let conf = r#"
            # keep-derivations = false
            keep-outputs = true # keep build outputs
            # keep-outputs = false
        "#;
        assert_eq!(parse_nix_keep_flags(&[conf]), (true, true));

        // Later lines in the same file override earlier lines.
        let override_same = r#"
            keep-derivations = false
            keep-outputs = true
            keep-derivations = true
            keep-outputs = false
        "#;
        assert_eq!(parse_nix_keep_flags(&[override_same]), (true, false));

        // Later files (e.g. nix.custom.conf) override earlier files (nix.conf),
        // including legacy gc-keep-* aliases.
        let base = "keep-derivations = true\ngc-keep-outputs = false\n";
        let custom = "gc-keep-derivations = false\nkeep-outputs = true\n";
        assert_eq!(parse_nix_keep_flags(&[base, custom]), (false, true));
    }

    #[test]
    fn nix_db_graph_closure_mask_with_flags_follows_derivers_and_outputs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("db.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ValidPaths (
                id integer primary key autoincrement not null,
                path text unique not null,
                hash text not null,
                registrationTime integer not null,
                deriver text,
                narSize integer
            );
            CREATE TABLE Refs (
                referrer integer not null,
                reference integer not null,
                primary key (referrer, reference)
            );",
        )
        .unwrap();

        // Graph topology:
        // - out-app (1, 1000) has deriver -> app.drv (2, 200)
        // - app.drv (2, 200) refs -> src.tar (3, 300) and dep.drv (4, 400)
        // - out-dep (5, 5000) has deriver -> dep.drv (4, 400) (build-time dep output; not in out-app runtime Refs!)
        // - out-app-doc (6, 600) has deriver -> app.drv (2, 200) (multi-output sibling of out-app)
        // - dead.drv (7, 700) and dead-out (8, 8000, deriver -> dead.drv) are completely unreachable
        let rows: &[(i64, &str, Option<&str>, i64)] = &[
            (1, "/nix/store/0001-out-app", Some("/nix/store/0002-app.drv"), 1_000),
            (2, "/nix/store/0002-app.drv", None, 200),
            (3, "/nix/store/0003-src.tar", None, 300),
            (4, "/nix/store/0004-dep.drv", None, 400),
            (5, "/nix/store/0005-out-dep", Some("/nix/store/0004-dep.drv"), 5_000),
            (6, "/nix/store/0006-out-app-doc", Some("/nix/store/0002-app.drv"), 600),
            (7, "/nix/store/0007-dead.drv", None, 700),
            (8, "/nix/store/0008-dead-out", Some("/nix/store/0007-dead.drv"), 8_000),
        ];
        for &(id, path, deriver, size) in rows {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize)
                 VALUES (?1, ?2, 'sha256:0', 1700000000, ?3, ?4)",
                rusqlite::params![id, path, deriver, size],
            )
            .unwrap();
        }
        for &(u, v) in &[(2i64, 3i64), (2, 4)] {
            conn.execute(
                "INSERT INTO Refs (referrer, reference) VALUES (?1, ?2)",
                rusqlite::params![u, v],
            )
            .unwrap();
        }

        let graph = NixDbGraph::load(&db_path).unwrap();
        let roots = vec!["/nix/store/0001-out-app".to_string()];

        // 1. (keep_derivations=false, keep_outputs=false): only out-app is live.
        let m_none = graph.closure_mask_with_flags(&roots, false, false);
        assert_eq!(m_none.iter().filter(|&&b| b).count(), 1);
        assert_eq!(graph.dead_paths_stats_with_flags(&roots, false, false), (7, 15_200));

        // 2. (keep_derivations=true, keep_outputs=false) — Nix 2.x default:
        //    live: out-app, app.drv, src.tar, dep.drv (4 live).
        //    dead: out-dep (5000), out-app-doc (600), dead.drv (700), dead-out (8000) -> (4, 14_300).
        let m_drv = graph.closure_mask_with_flags(&roots, true, false);
        assert!(m_drv[graph.resolve_idx("/nix/store/0001-out-app").unwrap()]);
        assert!(m_drv[graph.resolve_idx("/nix/store/0002-app.drv").unwrap()]);
        assert!(m_drv[graph.resolve_idx("/nix/store/0003-src.tar").unwrap()]);
        assert!(m_drv[graph.resolve_idx("/nix/store/0004-dep.drv").unwrap()]);
        assert!(!m_drv[graph.resolve_idx("/nix/store/0005-out-dep").unwrap()]);
        assert!(!m_drv[graph.resolve_idx("/nix/store/0006-out-app-doc").unwrap()]);
        assert!(!m_drv[graph.resolve_idx("/nix/store/0007-dead.drv").unwrap()]);
        assert!(!m_drv[graph.resolve_idx("/nix/store/0008-dead-out").unwrap()]);
        assert_eq!(graph.dead_paths_stats_with_flags(&roots, true, false), (4, 14_300));

        // 3. (keep_derivations=true, keep_outputs=true):
        //    also keeps out-app-doc (via app.drv) AND out-dep (via dep.drv)!
        //    dead: only dead.drv (700) + dead-out (8000) -> (2, 8_700).
        let m_both = graph.closure_mask_with_flags(&roots, true, true);
        assert!(m_both[graph.resolve_idx("/nix/store/0005-out-dep").unwrap()]);
        assert!(m_both[graph.resolve_idx("/nix/store/0006-out-app-doc").unwrap()]);
        assert!(!m_both[graph.resolve_idx("/nix/store/0007-dead.drv").unwrap()]);
        assert!(!m_both[graph.resolve_idx("/nix/store/0008-dead-out").unwrap()]);
        assert_eq!(graph.dead_paths_stats_with_flags(&roots, true, true), (2, 8_700));

        // 4. (keep_derivations=false, keep_outputs=true) rooted directly at app.drv:
        //    keeps app.drv, src.tar, dep.drv, out-app, out-app-doc, out-dep -> dead = (2, 8_700).
        let drv_root = vec!["/nix/store/0002-app.drv".to_string()];
        assert_eq!(graph.dead_paths_stats_with_flags(&drv_root, false, true), (2, 8_700));
    }

    #[test]
    fn collect_process_nix_store_roots_extracts_and_dedups_store_paths() {
        let snap = ProcessSnapshot {
            healthy: true,
            detail: "synthetic".into(),
            tmux_paths: vec![PathBuf::from("/nix/store/cccc-shell/bin")],
            docker_mounts: Vec::new(),
            proc_active_paths: vec![
                PathBuf::from("/nix/store/aaaa-glibc/lib/libc.so.6"),
                PathBuf::from("/nix/store/aaaa-glibc/bin/ldd"),
                PathBuf::from("/usr/bin/env"),
            ],
            proc_path_comms: vec![
                (PathBuf::from("/nix/store/bbbb-bash/bin/bash"), "bash".into()),
                (PathBuf::from("/tmp/scratch"), "bash".into()),
            ],
            running_comms: HashSet::new(),
        };

        assert_eq!(
            collect_process_nix_store_roots(&snap),
            vec![
                "/nix/store/aaaa-glibc".to_string(),
                "/nix/store/bbbb-bash".to_string(),
                "/nix/store/cccc-shell".to_string(),
            ]
        );
    }

    #[test]
    fn nix_store_report_cache_hits_validates_ttl_invalidates_and_renumbers_ids() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path();
        let fp = NixStoreCacheFingerprint {
            db_mtime: 1_700_000_000,
            db_size: 42_000,
            db_wal_mtime: 0,
            db_wal_size: 0,
            profiles_mtime: 1_700_000_001,
            user_profiles_mtimes: vec![("xdg_profiles".into(), 1_700_000_001)],
            gcroots_auto_mtime: 1_700_000_002,
            nix_conf_mtime: 1_700_000_003,
            nix_conf_size: 128,
            nix_custom_conf_mtime: 0,
            nix_custom_conf_size: 0,
            user_nix_cache_mtime: 1_700_000_004,
            has_live_temproots: false,
            nix_busy: false,
            cfg_hash: "def".into(),
        };

        let sample_report = CollectorReport {
            name: "nix_store".into(),
            enabled: true,
            ok: true,
            detail: "dead_paths=5, src=sqlite".into(),
            total_bytes: 10_000,
            reclaimable_bytes: 10_000,
            items: vec![CollectorItem {
                id: "col_0001".into(),
                collector: "nix_store".into(),
                kind: "nix_dead_store".into(),
                label: "Nix dead store paths (5 paths)".into(),
                path: Some(PathBuf::from("/nix/store")),
                size_bytes: 10_000,
                reclaimable_bytes: 10_000,
                idle_hours: None,
                eligible: true,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::NixStoreGc,
                block_reasons: Vec::new(),
            }],
        };

        let dead_paths = vec![
            "/nix/store/dddd-dead-tool".to_string(),
            "/nix/store/eeee-dead-lib".to_string(),
        ];

        let t0 = 1_800_000_000i64;
        save_cached_nix_store_report(state_dir, fp.clone(), t0, &sample_report, dead_paths);

        // Transient unrelated `proc_store_roots` MUST NOT bust the cache!
        let unrelated_proc_roots = vec![
            "/nix/store/aaaa-glibc".to_string(),
            "/nix/store/bbbb-transient-shell".to_string(),
        ];
        let mut next_id = 7usize;
        let hit = load_cached_nix_store_report(
            state_dir,
            &fp,
            &unrelated_proc_roots,
            t0 + 300,
            &mut next_id,
        )
        .expect("expected cache hit within TTL even when unrelated proc_store_roots change");
        assert_eq!(hit.items.len(), 1);
        assert_eq!(hit.items[0].id, "col_0007");
        assert_eq!(next_id, 8);
        assert!(hit.detail.contains("cache=hit"));

        // A live process holding an open FD on a cached dead store path MUST invalidate the cache!
        let overlapping_proc_roots = vec![
            "/nix/store/aaaa-glibc".to_string(),
            "/nix/store/dddd-dead-tool".to_string(),
        ];
        let mut id_overlap = 1usize;
        assert!(
            load_cached_nix_store_report(
                state_dir,
                &fp,
                &overlapping_proc_roots,
                t0 + 300,
                &mut id_overlap,
            )
            .is_none(),
            "proc_store_root overlapping a cached dead store path must bust the cache"
        );

        // Expired TTL (> 3600s) must miss.
        let mut id2 = 1usize;
        assert!(
            load_cached_nix_store_report(
                state_dir,
                &fp,
                &[],
                t0 + NIX_STORE_CACHE_TTL_SECS + 1,
                &mut id2
            )
            .is_none()
        );

        // Full fingerprint mismatch when user_nix_cache_mtime changes must miss full load,
        // while `allow_user_cache_mtime_diff = true` STILL reuses the expensive db.sqlite graph!
        let mut changed = fp.clone();
        changed.user_nix_cache_mtime += 1;
        assert!(
            load_cached_nix_store_report(state_dir, &changed, &[], t0 + 10, &mut id2).is_none()
        );
        assert!(
            load_cached_nix_store_envelope(state_dir, &changed, &[], t0 + 10, true).is_some(),
            "graph cache must still hit when only user_nix_cache_mtime changed"
        );

        // Any db.sqlite or live-temproots change must bust BOTH full and graph-only caches.
        let mut db_changed = fp.clone();
        db_changed.db_mtime += 1;
        assert!(
            load_cached_nix_store_envelope(state_dir, &db_changed, &[], t0 + 10, true).is_none()
        );

        let mut tr_changed = fp.clone();
        tr_changed.has_live_temproots = true;
        assert!(
            load_cached_nix_store_envelope(state_dir, &tr_changed, &[], t0 + 10, true).is_none()
        );

        let mut user_prof_changed = fp.clone();
        user_prof_changed.user_profiles_mtimes = vec![("xdg_profiles".into(), 1_700_000_999)];
        assert!(
            load_cached_nix_store_envelope(state_dir, &user_prof_changed, &[], t0 + 10, true)
                .is_none(),
            "user profile dir mtime change must bust nix_store_report_cache"
        );

        let mut busy = fp;
        busy.nix_busy = true;
        assert!(load_cached_nix_store_report(state_dir, &busy, &[], t0 + 10, &mut id2).is_none());
    }

    #[test]
    fn active_nix_build_tmp_ignores_stale_keep_failed_dirs_and_flags_recent_builds() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let build_dir = tmp.path().join("nix-build-pkg.drv-0");
        std::fs::create_dir_all(&build_dir).unwrap();

        let now_ts = Utc::now().timestamp();
        // Fresh nix-build-* directory -> active!
        assert!(has_active_nix_build_tmp_in(tmp.path(), now_ts));

        // Backdate to 24h ago (e.g. forgotten `--keep-failed` dir) -> NOT active!
        let old_ts = now_ts - 24 * 3600;
        let cpath = CString::new(build_dir.as_os_str().as_bytes()).unwrap();
        let tv = [
            libc::timeval {
                tv_sec: old_ts as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: old_ts as libc::time_t,
                tv_usec: 0,
            },
        ];
        assert_eq!(unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) }, 0);
        assert!(!has_active_nix_build_tmp_in(tmp.path(), now_ts));
    }

    #[test]
    fn detector_8b_discovers_user_home_manager_and_profile_generations_with_exact_exclusive_closure()
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let db_path = root.join("db.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ValidPaths (
                id integer primary key autoincrement not null,
                path text unique not null,
                hash text not null,
                registrationTime integer not null,
                deriver text,
                narSize integer
            );
            CREATE TABLE Refs (
                referrer integer not null,
                reference integer not null,
                primary key (referrer, reference)
            );",
        )
        .unwrap();

        // Store graph:
        //  1: glibc (shared by everything: 1_000)
        //  2: sys-current (live system root: 500) -> refs glibc
        //  3: hm-gen-1 (rolled-back ACTIVE home-manager gen: 600) -> refs glibc, hm-active-dep (4: 2_000)
        //  5: hm-gen-2 (OLD home-manager gen: 700) -> refs glibc, hm-old-dep (6: 8_000)
        //  7: hm-gen-3 (kept newest home-manager gen: 800) -> refs glibc
        //  8: prof-gen-1 (OLD user-profile gen: 900) -> refs glibc, prof-old-dep (9: 4_000)
        // 10: prof-gen-2 (kept newest user-profile gen: 1_000) -> refs glibc
        // 11: hm-gen-old-pinned (OLD gen ALSO pinned by another auto gcroot: 5_000) -> refs glibc
        let rows: &[(i64, &str, i64)] = &[
            (1, "/nix/store/0001-glibc", 1_000),
            (2, "/nix/store/0002-sys-current", 500),
            (3, "/nix/store/0003-hm-gen-1-active", 600),
            (4, "/nix/store/0004-hm-active-dep", 2_000),
            (5, "/nix/store/0005-hm-gen-2-old", 700),
            (6, "/nix/store/0006-hm-old-dep", 8_000),
            (7, "/nix/store/0007-hm-gen-3-new", 800),
            (8, "/nix/store/0008-prof-gen-1-old", 900),
            (9, "/nix/store/0009-prof-old-dep", 4_000),
            (10, "/nix/store/0010-prof-gen-2-new", 1_000),
            (11, "/nix/store/0011-hm-gen-old-pinned", 5_000),
        ];
        for &(id, path, size) in rows {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize) VALUES (?1, ?2, 'sha256:0', 1700000000, ?3)",
                rusqlite::params![id, path, size],
            )
            .unwrap();
        }
        for &(u, v) in &[
            (2i64, 1i64),
            (3, 1),
            (3, 4),
            (5, 1),
            (5, 6),
            (7, 1),
            (8, 1),
            (8, 9),
            (10, 1),
            (11, 1),
        ] {
            conn.execute(
                "INSERT INTO Refs (referrer, reference) VALUES (?1, ?2)",
                rusqlite::params![u, v],
            )
            .unwrap();
        }
        drop(conn);

        let graph = NixDbGraph::load(&db_path).unwrap();

        let xdg_profiles = root.join("home/.local/state/nix/profiles");
        let per_user = root.join("nix/var/nix/profiles/per-user/alice");
        let gcroots_auto = root.join("nix/var/nix/gcroots/auto");
        let ws = root.join("workspace");
        for d in [&xdg_profiles, &per_user, &gcroots_auto, &ws] {
            std::fs::create_dir_all(d).unwrap();
        }

        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(30)).timestamp();
        let fresh_ts = (now - chrono::Duration::days(2)).timestamp();

        let set_symlink_mtime = |p: &Path, ts: i64| {
            let cpath = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            let times = [
                libc::timespec {
                    tv_sec: ts as libc::time_t,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: ts as libc::time_t,
                    tv_nsec: 0,
                },
            ];
            let rc = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    cpath.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(rc, 0, "utimensat failed for {}", p.display());
        };

        // Home-Manager generations in XDG profiles:
        // - home-manager-1-link (old, 30d) -> ACTIVE rollback target! MUST be preserved!
        // - home-manager-2-link (old, 30d) -> exclusive old generation (700 + 8_000 = 8_700)
        // - home-manager-3-link (old, 30d) -> ALSO pinned by workspace/result gcroot (0 exclusive bytes!)
        // - home-manager-4-link (fresh, 2d) -> kept newest!
        let hm1 = xdg_profiles.join("home-manager-1-link");
        let hm2 = xdg_profiles.join("home-manager-2-link");
        let hm3 = xdg_profiles.join("home-manager-3-link");
        let hm4 = xdg_profiles.join("home-manager-4-link");
        symlink("/nix/store/0003-hm-gen-1-active", &hm1).unwrap();
        symlink("/nix/store/0005-hm-gen-2-old", &hm2).unwrap();
        symlink("/nix/store/0011-hm-gen-old-pinned", &hm3).unwrap();
        symlink("/nix/store/0007-hm-gen-3-new", &hm4).unwrap();
        set_symlink_mtime(&hm1, old_ts);
        set_symlink_mtime(&hm2, old_ts);
        set_symlink_mtime(&hm3, old_ts);
        set_symlink_mtime(&hm4, fresh_ts);
        // Active `home-manager` symlink rolled back to gen 1!
        symlink("home-manager-1-link", xdg_profiles.join("home-manager")).unwrap();

        // Simulate indirect auto-gcroot pointing to hm2 (MUST NOT self-pin hm2!).
        symlink(&hm2, gcroots_auto.join("auto-hm2")).unwrap();
        // Simulate unrelated workspace result pinning hm3 (MUST subtract hm3 from exclusive bytes!).
        let ws_res = ws.join("result");
        symlink("/nix/store/0011-hm-gen-old-pinned", &ws_res).unwrap();
        symlink(&ws_res, gcroots_auto.join("auto-ws-result")).unwrap();

        // Per-user legacy profile generations in `/nix/var/nix/profiles/per-user/alice`:
        // - profile-1-link (old, 30d) -> exclusive old generation (900 + 4_000 = 4_900)
        // - profile-2-link (fresh, 2d) -> kept newest + active!
        let p1 = per_user.join("profile-1-link");
        let p2 = per_user.join("profile-2-link");
        symlink("/nix/store/0008-prof-gen-1-old", &p1).unwrap();
        symlink("/nix/store/0010-prof-gen-2-new", &p2).unwrap();
        set_symlink_mtime(&p1, old_ts);
        set_symlink_mtime(&p2, fresh_ts);
        symlink("profile-2-link", per_user.join("profile")).unwrap();

        let user_families =
            collect_user_profile_families_in(&xdg_profiles, Some(&per_user), None);
        assert_eq!(user_families.len(), 2);

        // Keep newest 1 generation + active symlink + min_age_days = 14:
        // Old gens: hm2, hm3 (2 home-manager), p1 (1 user-profile) -> 3 old gens total!
        let part = partition_user_profile_generations(&user_families, now, 1, 14);
        assert_eq!(part.old_gen_count, 3);
        assert_eq!(
            part.old_counts_by_kind.get(&UserProfileKind::HomeManager),
            Some(&2)
        );
        assert_eq!(
            part.old_counts_by_kind.get(&UserProfileKind::UserProfile),
            Some(&1)
        );
        assert!(
            part.kept_targets
                .contains(&"/nix/store/0003-hm-gen-1-active".to_string()),
            "active rollback home-manager gen 1 must be preserved"
        );

        // Collect all other live roots excluding the selected old user generation symlinks,
        // plus live system root `/nix/store/0002-sys-current`.
        let walk_dirs = [
            gcroots_auto.as_path(),
            xdg_profiles.as_path(),
            per_user.as_path(),
        ];
        let mut other_live_roots = collect_gc_roots_from_paths_excluding(
            &walk_dirs,
            &[],
            None,
            &part.old_link_paths,
        );
        other_live_roots.push("/nix/store/0002-sys-current".to_string());

        let mut next_id = 1usize;
        let item = inspect_old_user_generations_from_partition(
            &part,
            &other_live_roots,
            5,
            14,
            true,
            false,
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .expect("exclusive closure computation should succeed")
        .expect("expected nix_old_user_generations item");

        assert_eq!(item.kind, "nix_old_user_generations");
        assert!(!item.eligible);
        assert_eq!(item.action, crate::config::CollectorAction::Report);
        assert!(matches!(item.prune_op, CollectorPruneOp::None));
        // Exact exclusive bytes:
        //   hm2 (700) + hm-old-dep (8_000) + p1 (900) + prof-old-dep (4_000) = 13_600!
        //   - glibc (1_000) subtracted (shared with sys-current & kept gens)
        //   - hm1 active rollback (600 + 2_000) preserved!
        //   - hm3 (5_000) subtracted (pinned by workspace/result gcroot!)
        assert_eq!(item.size_bytes, 13_600);
        assert!(item.label.contains("home-manager (2)"));
        assert!(item.label.contains("user-profile (1)"));
        assert!(item.label.contains("home-manager expire-generations \"-14 days\""));
        assert!(item.label.contains("nix-env --delete-generations +5"));

        // Even when exclusive bytes == 0 (all old gens pinned by another root), >= 1 old gen
        // MUST STILL emit strictly report-only `nix_old_user_generations`!
        let mut all_pinned_roots = other_live_roots.clone();
        all_pinned_roots.push("/nix/store/0005-hm-gen-2-old".to_string());
        all_pinned_roots.push("/nix/store/0008-prof-gen-1-old".to_string());
        let item_zero = inspect_old_user_generations_from_partition(
            &part,
            &all_pinned_roots,
            5,
            14,
            true,
            false,
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap()
        .expect("must still emit nix_old_user_generations when old_gen_count >= 1 even at 0 exclusive bytes");
        assert_eq!(item_zero.kind, "nix_old_user_generations");
        assert_eq!(item_zero.size_bytes, 0);
        assert!(!item_zero.eligible);

        // User profile dir mtime helper captures both xdg_profiles and per_user dir mtimes!
        let mtimes_before = capture_user_profiles_mtimes_in(&xdg_profiles, Some(&per_user), None);
        assert!(mtimes_before.iter().any(|(k, _)| k == "xdg_profiles"));
        assert!(mtimes_before.iter().any(|(k, _)| k == "per_user_profiles"));
    }

    #[test]
    fn detector_3_surfaces_tmp_and_cold_auto_gcroots_excluding_fastspice_and_profiles() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let db_path = root.join("db.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ValidPaths (
                id integer primary key autoincrement not null,
                path text unique not null,
                hash text not null,
                registrationTime integer not null,
                deriver text,
                narSize integer
            );
            CREATE TABLE Refs (
                referrer integer not null,
                reference integer not null,
                primary key (referrer, reference)
            );",
        )
        .unwrap();

        const MIB: i64 = 1024 * 1024;
        // Store graph:
        //  1: glibc (shared live dep: 10 MiB)
        //  2: sys-current (active generation: 5 MiB) -> refs glibc
        //  3: fastspice-env (pinned by /var/tmp/fastspice-port: 50 MiB) -> refs glibc
        //  4: tmp-big (pinned by /tmp/build-out: 25 MiB) -> refs glibc, tmp-big-dep (5: 15 MiB), fastspice-env (3)
        //  6: tmp-small (pinned by /var/tmp/tiny-out: 2 MiB) -> refs glibc
        //  7: cold-direnv (pinned by /home/u/old/.direnv/flake-profile: 30 MiB) -> refs glibc, cold-dep (8: 12 MiB)
        //  9: warm-direnv (pinned by /home/u/active/.direnv/flake-profile, 5d old: 20 MiB) -> refs glibc
        // 10: stale-result (pinned by /home/u/proj/result, 20d old: 80 MiB) -> refs glibc
        let rows: &[(i64, &str, i64)] = &[
            (1, "/nix/store/0001-glibc", 10 * MIB),
            (2, "/nix/store/0002-sys-current", 5 * MIB),
            (3, "/nix/store/0003-fastspice-env", 50 * MIB),
            (4, "/nix/store/0004-tmp-big", 25 * MIB),
            (5, "/nix/store/0005-tmp-big-dep", 15 * MIB),
            (6, "/nix/store/0006-tmp-small", 2 * MIB),
            (7, "/nix/store/0007-cold-direnv", 30 * MIB),
            (8, "/nix/store/0008-cold-dep", 12 * MIB),
            (9, "/nix/store/0009-warm-direnv", 20 * MIB),
            (10, "/nix/store/0010-stale-result", 80 * MIB),
        ];
        for &(id, path, size) in rows {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize) VALUES (?1, ?2, 'sha256:0', 1700000000, ?3)",
                rusqlite::params![id, path, size],
            )
            .unwrap();
        }
        for &(u, v) in &[
            (2i64, 1i64),
            (3, 1),
            (4, 1),
            (4, 5),
            (4, 3), // tmp-big shares fastspice-env, which MUST be subtracted!
            (6, 1),
            (7, 1),
            (7, 8),
            (9, 1),
            (10, 1),
        ] {
            conn.execute(
                "INSERT INTO Refs (referrer, reference) VALUES (?1, ?2)",
                rusqlite::params![u, v],
            )
            .unwrap();
        }
        drop(conn);
        let graph = NixDbGraph::load(&db_path).unwrap();

        // Pure target exclusion & classification checks (including FastSpice, profiles, /etc, /var/db, flake-registry).
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/var/tmp/fastspice-port"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/var/tmp/fastspice-port/env-link"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/var/tmp/fastspice-port-worker/out"
        )));
        assert!(!is_tmp_auto_gcroot_target(Path::new(
            "/var/tmp/fastspice-port/env-link"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/nix/var/nix/profiles/system-42-link"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/home/alice/.local/state/nix/profiles/home-manager-9-link"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/root/.cache/nix/flake-registry.json"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/var/db/nix-darwin/current"
        )));
        assert!(is_excluded_auto_gcroot_target(Path::new(
            "/etc/static/nix-link"
        )));
        assert!(is_tmp_auto_gcroot_target(Path::new("/tmp/nix-out-123")));
        assert!(is_tmp_auto_gcroot_target(Path::new("/var/tmp/scratch-out")));
        assert!(is_result_auto_gcroot_target(Path::new("/home/u/proj/result")));
        assert!(is_result_auto_gcroot_target(Path::new(
            "/home/u/proj/result-bin"
        )));
        assert!(!is_result_auto_gcroot_target(Path::new(
            "/home/u/proj/.direnv/flake-profile-1"
        )));

        // Build realistic auto-gcroot symlink directory testing classification & age gating.
        let auto_dir = root.join("gcroots/auto");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&auto_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        let now = Utc::now();
        let ts_45d = (now - chrono::Duration::days(45)).timestamp();
        let ts_20d = (now - chrono::Duration::days(20)).timestamp();
        let ts_5d = (now - chrono::Duration::days(5)).timestamp();

        let set_symlink_mtime = |p: &Path, ts: i64| {
            let cpath = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            let times = [
                libc::timespec {
                    tv_sec: ts as libc::time_t,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: ts as libc::time_t,
                    tv_nsec: 0,
                },
            ];
            let rc = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    cpath.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(rc, 0);
        };

        // 1. Cold non-result auto-gcroot (45d >= 30d) -> classified into `cold_auto`.
        let cold_link = work_dir.join("flake-profile-old");
        symlink("/nix/store/0007-cold-direnv", &cold_link).unwrap();
        set_symlink_mtime(&cold_link, ts_45d);
        let auto_cold = auto_dir.join("hash-cold");
        symlink(&cold_link, &auto_cold).unwrap();
        set_symlink_mtime(&auto_cold, ts_45d);

        // 2. Warm non-result auto-gcroot (5d < 30d) -> kept in `fresh_store_paths` (NOT flagged!).
        let warm_link = work_dir.join("flake-profile-warm");
        symlink("/nix/store/0009-warm-direnv", &warm_link).unwrap();
        set_symlink_mtime(&warm_link, ts_5d);
        let auto_warm = auto_dir.join("hash-warm");
        symlink(&warm_link, &auto_warm).unwrap();
        set_symlink_mtime(&auto_warm, ts_5d);

        // 3. Stale result symlink (20d >= 14d) -> classified into `stale`, NOT `cold_auto`.
        let res_link = work_dir.join("result");
        symlink("/nix/store/0010-stale-result", &res_link).unwrap();
        set_symlink_mtime(&res_link, ts_20d);
        let auto_res = auto_dir.join("hash-result");
        symlink(&res_link, &auto_res).unwrap();
        set_symlink_mtime(&auto_res, ts_20d);

        // 4. Broken auto-gcroot -> counted in `broken`, never emitted.
        symlink(work_dir.join("missing-link"), auto_dir.join("hash-broken")).unwrap();

        let summary = inspect_auto_gcroots_in_dir_inner(&auto_dir, now, 14, false);
        assert_eq!(summary.total, 4);
        assert_eq!(summary.broken, 1);
        assert_eq!(summary.stale.len(), 1);
        assert_eq!(summary.cold_auto.len(), 1);
        assert!(summary
            .fresh_store_paths
            .contains(&"/nix/store/0009-warm-direnv".to_string()));

        // Verify exact exclusive closure attribution for BOTH `nix_tmp_gcroot` (large individual +
        // small grouped summary, subtracting live sys-current AND protected fastspice-port!) and
        // `nix_cold_auto_gcroot`!
        let gen_families = vec![(
            "system".to_string(),
            vec![GenLink {
                num: 1,
                mtime_secs: ts_5d,
                link_path: PathBuf::from("/nix/var/nix/profiles/system-1-link"),
                store_target: PathBuf::from("/nix/store/0002-sys-current"),
            }],
        )];
        let mut fresh_roots = summary.fresh_store_paths.clone();
        // Protected /var/tmp/fastspice-port root stays live in fresh_roots!
        fresh_roots.push("/nix/store/0003-fastspice-env".to_string());

        let tmp_targets = vec![
            StaleAutoGcroot {
                symlink_target_path: PathBuf::from("/tmp/old-build-out"),
                resolved_store_path: "/nix/store/0004-tmp-big".into(),
                age_days: 2,
            },
            StaleAutoGcroot {
                symlink_target_path: PathBuf::from("/var/tmp/tiny-out"),
                resolved_store_path: "/nix/store/0006-tmp-small".into(),
                age_days: 1,
            },
        ];

        let mut next_id = 1usize;
        let tmp_items = attribute_extra_auto_gcroots(
            "nix_tmp_gcroot",
            &gen_families,
            &fresh_roots,
            &tmp_targets,
            EXTRA_GCROOT_MIN_BYTES,
            MAX_EXTRA_GCROOT_ITEMS_PER_KIND,
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap();
        // 1 individual item for /tmp/old-build-out (25 + 15 = 40 MiB, subtracting 10 MiB glibc & 50 MiB fastspice-env!)
        // + 1 grouped summary item for /var/tmp/tiny-out (2 MiB < 10 MiB threshold!).
        assert_eq!(tmp_items.len(), 2, "got tmp_items: {:?}", tmp_items);
        let big_tmp = &tmp_items[0];
        assert_eq!(big_tmp.kind, "nix_tmp_gcroot");
        assert_eq!(
            big_tmp.path.as_deref(),
            Some(Path::new("/tmp/old-build-out"))
        );
        assert_eq!(big_tmp.size_bytes, (40 * MIB) as u64);
        assert!(!big_tmp.eligible);
        assert_eq!(big_tmp.action, crate::config::CollectorAction::Report);
        assert!(matches!(big_tmp.prune_op, CollectorPruneOp::None));
        assert_eq!(big_tmp.reclaimable_bytes, 0);

        let small_tmp = &tmp_items[1];
        assert_eq!(small_tmp.kind, "nix_tmp_gcroot");
        assert_eq!(small_tmp.size_bytes, (2 * MIB) as u64);
        assert!(!small_tmp.eligible);
        assert_eq!(small_tmp.action, crate::config::CollectorAction::Report);
        assert!(matches!(small_tmp.prune_op, CollectorPruneOp::None));

        let cold_items = attribute_extra_auto_gcroots(
            "nix_cold_auto_gcroot",
            &gen_families,
            &fresh_roots,
            &summary.cold_auto,
            EXTRA_GCROOT_MIN_BYTES,
            MAX_EXTRA_GCROOT_ITEMS_PER_KIND,
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap();
        assert_eq!(cold_items.len(), 1);
        let cold_item = &cold_items[0];
        assert_eq!(cold_item.kind, "nix_cold_auto_gcroot");
        // Exact exclusive bytes: cold-direnv (30 MiB) + cold-dep (12 MiB) = 42 MiB (glibc subtracted!)
        assert_eq!(cold_item.size_bytes, (42 * MIB) as u64);
        assert!(!cold_item.eligible);
        assert_eq!(cold_item.action, crate::config::CollectorAction::Report);
        assert!(matches!(cold_item.prune_op, CollectorPruneOp::None));
        assert_eq!(cold_item.reclaimable_bytes, 0);
    }

    #[test]
    fn validate_user_nix_gcroot_symlink_rejects_non_symlinks_non_store_traversal_and_keep_pins() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let now = Utc::now();

        // 1. Relative path -> rejected.
        assert!(validate_user_nix_gcroot_symlink(Path::new("result"), now).is_err());

        // 2. Regular file -> rejected.
        let file = tmp.path().join("regular");
        std::fs::write(&file, b"hello").unwrap();
        assert!(validate_user_nix_gcroot_symlink(&file, now).is_err());

        // 3. Directory -> rejected.
        let dir = tmp.path().join("adir");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(validate_user_nix_gcroot_symlink(&dir, now).is_err());

        // 4. Symlink pointing outside /nix/store/ -> rejected.
        let bad_target = tmp.path().join("non-store-result");
        symlink("/etc/hosts", &bad_target).unwrap();
        assert!(validate_user_nix_gcroot_symlink(&bad_target, now).is_err());

        // 5. Symlink with parent-dir traversal out of /nix/store/ -> rejected.
        let traversal = tmp.path().join("traversal-result");
        symlink("/nix/store/aaaa-pkg/../../etc/hosts", &traversal).unwrap();
        assert!(validate_user_nix_gcroot_symlink(&traversal, now).is_err());

        // 6. Hard-denied path (e.g. `secrets/result`) -> rejected even with /nix/store/ target.
        let secrets_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        let secret_link = secrets_dir.join("result");
        symlink("/nix/store/aaaa-pkg", &secret_link).unwrap();
        assert!(validate_user_nix_gcroot_symlink(&secret_link, now).is_err());

        // 7. Excluded profile path -> rejected even if user-owned symlink to /nix/store/.
        let prof_dir = tmp.path().join(".local/state/nix/profiles");
        std::fs::create_dir_all(&prof_dir).unwrap();
        let prof_link = prof_dir.join("home-manager-1-link");
        symlink("/nix/store/aaaa-pkg", &prof_link).unwrap();
        assert!(validate_user_nix_gcroot_symlink(&prof_link, now).is_err());

        // 8. Valid user-owned symlink pointing to /nix/store/<entry> -> accepted!
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let ok_link = proj.join("result");
        symlink("/nix/store/aaaa-valid-pkg", &ok_link).unwrap();
        assert!(validate_user_nix_gcroot_symlink(&ok_link, now).is_ok());

        // 9. Adding `.wsgc-keep` in parent directory vetoes the symlink!
        std::fs::write(proj.join(".wsgc-keep"), "reason = \"keep build\"\n").unwrap();
        let pin_err = validate_user_nix_gcroot_symlink(&ok_link, now)
            .expect_err(".wsgc-keep in parent must veto gcroot symlink");
        assert!(pin_err.contains(".wsgc-keep"));
    }

    #[test]
    fn opt_in_user_generations_and_stale_tmp_gcroots_pruning_respects_gates() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("db.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ValidPaths (
                id integer primary key autoincrement not null,
                path text unique not null,
                hash text not null,
                registrationTime integer not null,
                deriver text,
                narSize integer
            );
            CREATE TABLE Refs (
                referrer integer not null,
                reference integer not null,
                primary key (referrer, reference)
            );",
        )
        .unwrap();

        const MIB: i64 = 1024 * 1024;
        for &(id, path, size) in &[
            (1i64, "/nix/store/0001-glibc", 10 * MIB),
            (2, "/nix/store/0002-sys-current", 5 * MIB),
            (3, "/nix/store/0003-user-old", 80 * MIB),
            (4, "/nix/store/0004-stale-old", 100 * MIB),
            (5, "/nix/store/0005-stale-young", 90 * MIB),
            (6, "/nix/store/0006-stale-pinned", 85 * MIB),
            (7, "/nix/store/0007-tmp-old", 30 * MIB),
            (8, "/nix/store/0008-tmp-rem-old", 2 * MIB),
            (9, "/nix/store/0009-tmp-rem-young", 3 * MIB),
        ] {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize) VALUES (?1, ?2, 'sha256:0', 1700000000, ?3)",
                rusqlite::params![id, path, size],
            )
            .unwrap();
        }
        drop(conn);
        let graph = NixDbGraph::load(&db_path).unwrap();
        let now = Utc::now();

        // 1. User generations opt-in pruning (keep_generations clamped >= 1; nix_busy vetoes).
        let mut old_counts = BTreeMap::new();
        old_counts.insert(UserProfileKind::UserProfile, 2);
        let part = UserGenerationsPartition {
            old_gen_count: 2,
            old_counts_by_kind: old_counts,
            kept_targets: vec!["/nix/store/0002-sys-current".into()],
            old_targets: vec!["/nix/store/0003-user-old".into()],
            old_link_paths: HashSet::new(),
            primary_dir: Some(tmp.path().to_path_buf()),
        };

        let mut next_id = 1usize;
        let gen_item = inspect_old_user_generations_from_partition_with_prune(
            &part,
            &[],
            0, // must clamp to 1!
            14,
            true,
            false,
            true,
            false,
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap()
        .unwrap();
        assert!(gen_item.eligible);
        assert_eq!(gen_item.action, crate::config::CollectorAction::Prune);
        assert!(matches!(
            gen_item.prune_op,
            CollectorPruneOp::NixDeleteUserGenerations {
                keep_generations: 1
            }
        ));

        let gen_busy = inspect_old_user_generations_from_partition_with_prune(
            &part,
            &[],
            5,
            14,
            true,
            false,
            true,
            true,
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap()
        .unwrap();
        assert!(!gen_busy.eligible);
        assert!(matches!(gen_busy.prune_op, CollectorPruneOp::None));

        // 2. Stale & tmp gcroots opt-in pruning with age, ownership, and `.wsgc-keep` gates!
        let proj_ok = tmp.path().join("proj-ok");
        let proj_young = tmp.path().join("proj-young");
        let proj_pinned = tmp.path().join("proj-pinned");
        let tmp_dir = tmp.path().join("tmp-links");
        for d in [&proj_ok, &proj_young, &proj_pinned, &tmp_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(proj_pinned.join(".wsgc-keep"), "reason = \"keep\"\n").unwrap();

        let link_ok = proj_ok.join("result");
        let link_young = proj_young.join("result");
        let link_pinned = proj_pinned.join("result");
        let link_tmp_old = tmp_dir.join("tmp-old");
        let link_tmp_rem_old = tmp_dir.join("tmp-rem-old");
        let link_tmp_rem_young = tmp_dir.join("tmp-rem-young");
        symlink("/nix/store/0004-stale-old", &link_ok).unwrap();
        symlink("/nix/store/0005-stale-young", &link_young).unwrap();
        symlink("/nix/store/0006-stale-pinned", &link_pinned).unwrap();
        symlink("/nix/store/0007-tmp-old", &link_tmp_old).unwrap();
        symlink("/nix/store/0008-tmp-rem-old", &link_tmp_rem_old).unwrap();
        symlink("/nix/store/0009-tmp-rem-young", &link_tmp_rem_young).unwrap();

        let prune_policy = GcrootPrunePolicy {
            enabled: true,
            nix_busy: false,
            min_age_days: 30,
            now,
        };
        let stale_targets = vec![
            StaleAutoGcroot {
                symlink_target_path: link_ok.clone(),
                resolved_store_path: "/nix/store/0004-stale-old".into(),
                age_days: 45,
            },
            StaleAutoGcroot {
                symlink_target_path: link_young.clone(),
                resolved_store_path: "/nix/store/0005-stale-young".into(),
                age_days: 20,
            },
            StaleAutoGcroot {
                symlink_target_path: link_pinned.clone(),
                resolved_store_path: "/nix/store/0006-stale-pinned".into(),
                age_days: 45,
            },
        ];

        let stale_items = attribute_stale_auto_gcroots_with_prune(
            &[],
            &["/nix/store/0002-sys-current".into()],
            &stale_targets,
            Some(prune_policy),
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap();
        assert_eq!(stale_items.len(), 3);

        let it_ok = stale_items
            .iter()
            .find(|i| i.path.as_deref() == Some(link_ok.as_path()))
            .unwrap();
        assert!(it_ok.eligible);
        assert_eq!(it_ok.action, crate::config::CollectorAction::Prune);
        assert!(matches!(
            &it_ok.prune_op,
            CollectorPruneOp::NixRemoveUserGcrootsAndGc { symlinks } if symlinks == &vec![link_ok.clone()]
        ));

        let it_young = stale_items
            .iter()
            .find(|i| i.path.as_deref() == Some(link_young.as_path()))
            .unwrap();
        assert!(!it_young.eligible);
        assert_eq!(it_young.action, crate::config::CollectorAction::Report);
        assert!(matches!(it_young.prune_op, CollectorPruneOp::None));

        let it_pinned = stale_items
            .iter()
            .find(|i| i.path.as_deref() == Some(link_pinned.as_path()))
            .unwrap();
        assert!(!it_pinned.eligible);
        assert_eq!(it_pinned.action, crate::config::CollectorAction::Report);
        assert!(matches!(it_pinned.prune_op, CollectorPruneOp::None));
        assert!(it_pinned.block_reasons.iter().any(|r| r.contains(".wsgc-keep")));

        // Verify nix_tmp_gcroot individual + split eligible/blocked remainder!
        let tmp_targets = vec![
            StaleAutoGcroot {
                symlink_target_path: link_tmp_old.clone(),
                resolved_store_path: "/nix/store/0007-tmp-old".into(),
                age_days: 40,
            },
            StaleAutoGcroot {
                symlink_target_path: link_tmp_rem_old.clone(),
                resolved_store_path: "/nix/store/0008-tmp-rem-old".into(),
                age_days: 35,
            },
            StaleAutoGcroot {
                symlink_target_path: link_tmp_rem_young.clone(),
                resolved_store_path: "/nix/store/0009-tmp-rem-young".into(),
                age_days: 5,
            },
        ];
        let tmp_items = attribute_extra_auto_gcroots_with_prune(
            "nix_tmp_gcroot",
            &[],
            &[],
            &tmp_targets,
            EXTRA_GCROOT_MIN_BYTES,
            MAX_EXTRA_GCROOT_ITEMS_PER_KIND,
            Some(prune_policy),
            Duration::from_secs(5),
            Some(&graph),
            &mut next_id,
        )
        .unwrap();
        assert_eq!(tmp_items.len(), 3);
        let indiv = tmp_items
            .iter()
            .find(|i| i.path.as_deref() == Some(link_tmp_old.as_path()))
            .unwrap();
        assert!(indiv.eligible);
        assert_eq!(indiv.reclaimable_bytes, (30 * MIB) as u64);
        assert!(matches!(
            &indiv.prune_op,
            CollectorPruneOp::NixRemoveUserGcrootsAndGc { symlinks } if symlinks == &vec![link_tmp_old.clone()]
        ));

        let rem_elig = tmp_items
            .iter()
            .find(|i| i.eligible && i.size_bytes == (2 * MIB) as u64)
            .expect("expected eligible grouped tmp remainder for 35d symlink");
        assert!(matches!(
            &rem_elig.prune_op,
            CollectorPruneOp::NixRemoveUserGcrootsAndGc { symlinks } if symlinks == &vec![link_tmp_rem_old.clone()]
        ));
        let rem_blocked = tmp_items
            .iter()
            .find(|i| !i.eligible && i.size_bytes == (3 * MIB) as u64)
            .expect("expected report-only grouped tmp remainder for 5d symlink");
        assert_eq!(rem_blocked.action, crate::config::CollectorAction::Report);
        assert!(matches!(rem_blocked.prune_op, CollectorPruneOp::None));
    }
}

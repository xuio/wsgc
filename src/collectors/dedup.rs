use crate::collectors::file_index::SharedFileIndex;
use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::DedupCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::keep_marker::{find_active_keep_pin, format_keep_pin_reason};
use crate::detectors::process::ProcessSnapshot;
use crate::fs::{is_hard_denied_path, sanitize_basename};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use jwalk::rayon::prelude::*;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Built-in excludes for duplicate-file scanning (git internals, virtual envs, caches).
const BUILTIN_DEDUP_EXCLUDES: &[&str] = &[
    ".git",
    ".wsgc-quarantine",
    "node_modules",
    ".venv",
    "venv",
    ".t3",
    "*.code_sign_clone*",
];

/// Minimum untouched idle duration (2 hours) before a cached subtree index entry can be served.
const DEDUP_DIR_INDEX_STABLE_SECS: i64 = 2 * 3_600;

/// Maximum cache TTL (6 hours) for entries in `dedup_dir_index`.
const DEDUP_DIR_INDEX_TTL_SECS: i64 = 6 * 3_600;

/// Prune `dedup_dir_index` rows older than 7 days.
const DEDUP_DIR_INDEX_PRUNE_SECS: i64 = 7 * 86_400;

/// Key in `dedup_meta` tracking the last time `HashCache::prune_stale` ran.
const DEDUP_META_LAST_PRUNE_KEY: &str = "last_prune_at";

/// Minimum interval (1 hour) between `HashCache::prune_stale` write transactions.
const DEDUP_PRUNE_INTERVAL_SECS: i64 = 3_600;

/// Switch recursive directory traversal to an iterative heap stack past this depth.
const MAX_RECURSIVE_DEPTH: usize = 64;

/// Primary key for the single default whole-collector snapshot in `dedup_report_cache`.
const DEDUP_REPORT_CACHE_KEY: &str = "default";

#[derive(Debug, Clone)]
struct FileCand {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    ctime: i64,
    nlink: u64,
    phys_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedFileCand {
    path: String,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    ctime: i64,
    #[serde(default)]
    nlink: u64,
    #[serde(default)]
    nocow: bool,
}

struct DedupDirIndexRow {
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    min_bytes: u64,
    max_depth: usize,
    cached_at: i64,
    files_json: String,
}

struct DedupDirIndexUpsert {
    dir_path: String,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    min_bytes: u64,
    max_depth: usize,
    files_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedDedupGroup {
    canonical: PathBuf,
    duplicates: Vec<PathBuf>,
    expected_dev: u64,
    size_bytes: u64,
    reclaimable_bytes: u64,
    label: String,
}

struct DedupReportCacheRow {
    cfg_hash: String,
    roots_sig: String,
    cached_at: i64,
    scanned_files: usize,
    already_cloned_skipped: usize,
    groups_json: String,
}

struct HashCache {
    conn: Connection,
}

impl HashCache {
    fn open(state_dir: &Path) -> Option<Self> {
        std::fs::create_dir_all(state_dir).ok()?;
        let db_path = state_dir.join("hash_cache.sqlite");
        let conn = Connection::open(db_path).ok()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 3000;
             CREATE TABLE IF NOT EXISTS file_hashes_blake3 (
                 dev INTEGER NOT NULL,
                 ino INTEGER NOT NULL,
                 size INTEGER NOT NULL,
                 mtime_secs INTEGER NOT NULL,
                 ctime_secs INTEGER NOT NULL,
                 partial_blake3 BLOB,
                 full_blake3 BLOB,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY(dev, ino)
             );
             CREATE TABLE IF NOT EXISTS dedup_dir_index (
                 dir_path TEXT PRIMARY KEY,
                 dev INTEGER NOT NULL,
                 top_mtime INTEGER NOT NULL,
                 top_ctime INTEGER NOT NULL,
                 min_bytes INTEGER NOT NULL,
                 max_depth INTEGER NOT NULL,
                 cached_at INTEGER NOT NULL,
                 files_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS dedup_report_cache (
                 cache_key TEXT PRIMARY KEY,
                 cfg_hash TEXT NOT NULL,
                 roots_sig TEXT NOT NULL,
                 cached_at INTEGER NOT NULL,
                 scanned_files INTEGER NOT NULL,
                 already_cloned_skipped INTEGER NOT NULL,
                 groups_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS dedup_meta (
                 k TEXT PRIMARY KEY,
                 v INTEGER NOT NULL
             );",
        )
        .ok()?;
        Some(Self { conn })
    }

    fn get_report_cache(&self, cache_key: &str) -> Option<DedupReportCacheRow> {
        self.conn
            .query_row(
                "SELECT cfg_hash, roots_sig, cached_at, scanned_files, already_cloned_skipped, groups_json
                 FROM dedup_report_cache
                 WHERE cache_key = ?1",
                params![cache_key],
                |r| {
                    Ok(DedupReportCacheRow {
                        cfg_hash: r.get(0)?,
                        roots_sig: r.get(1)?,
                        cached_at: r.get(2)?,
                        scanned_files: r.get::<_, i64>(3)?.max(0) as usize,
                        already_cloned_skipped: r.get::<_, i64>(4)?.max(0) as usize,
                        groups_json: r.get(5)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    fn put_report_cache(
        &mut self,
        cache_key: &str,
        cfg_hash: &str,
        roots_sig: &str,
        now_ts: i64,
        scanned_files: usize,
        already_cloned_skipped: usize,
        groups_json: &str,
    ) {
        let _ = self.conn.execute(
            "INSERT INTO dedup_report_cache (
                 cache_key, cfg_hash, roots_sig, cached_at,
                 scanned_files, already_cloned_skipped, groups_json
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(cache_key) DO UPDATE SET
                 cfg_hash = excluded.cfg_hash,
                 roots_sig = excluded.roots_sig,
                 cached_at = excluded.cached_at,
                 scanned_files = excluded.scanned_files,
                 already_cloned_skipped = excluded.already_cloned_skipped,
                 groups_json = excluded.groups_json",
            params![
                cache_key,
                cfg_hash,
                roots_sig,
                now_ts,
                scanned_files as i64,
                already_cloned_skipped as i64,
                groups_json,
            ],
        );
    }

    /// Load all non-expired `dedup_dir_index` rows for `min_bytes` into an in-memory map ONCE
    /// so Rayon worker threads can read lock-free with zero SQLite contention.
    fn load_dir_index(&self, min_bytes: u64, now_ts: i64) -> HashMap<String, DedupDirIndexRow> {
        let min_cached_at = now_ts.saturating_sub(DEDUP_DIR_INDEX_TTL_SECS);
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT dir_path, dev, top_mtime, top_ctime, min_bytes, max_depth, cached_at, files_json
             FROM dedup_dir_index
             WHERE min_bytes = ?1 AND cached_at >= ?2 AND cached_at <= ?3",
        ) else {
            return HashMap::new();
        };
        let Ok(rows) = stmt.query_map(params![min_bytes as i64, min_cached_at, now_ts], |r| {
            let dir_path: String = r.get(0)?;
            let dev = r.get::<_, i64>(1)? as u64;
            let top_mtime: i64 = r.get(2)?;
            let top_ctime: i64 = r.get(3)?;
            let row_min_bytes = r.get::<_, i64>(4)?.max(0) as u64;
            let max_depth = r.get::<_, i64>(5)?.max(0) as usize;
            let cached_at: i64 = r.get(6)?;
            let files_json: String = r.get(7)?;
            Ok((
                dir_path,
                DedupDirIndexRow {
                    dev,
                    top_mtime,
                    top_ctime,
                    min_bytes: row_min_bytes,
                    max_depth,
                    cached_at,
                    files_json,
                },
            ))
        }) else {
            return HashMap::new();
        };
        let mut map = HashMap::new();
        for row in rows.flatten() {
            map.insert(row.0, row.1);
        }
        map
    }

    fn put_dir_index_batch(&mut self, rows: &[DedupDirIndexUpsert], now_ts: i64) {
        if rows.is_empty() {
            return;
        }
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if let Ok(mut stmt) = tx.prepare_cached(
            "INSERT INTO dedup_dir_index (
                 dir_path, dev, top_mtime, top_ctime, min_bytes, max_depth, cached_at, files_json
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(dir_path) DO UPDATE SET
                 dev = excluded.dev,
                 top_mtime = excluded.top_mtime,
                 top_ctime = excluded.top_ctime,
                 min_bytes = excluded.min_bytes,
                 max_depth = excluded.max_depth,
                 cached_at = excluded.cached_at,
                 files_json = excluded.files_json",
        ) {
            for r in rows {
                let _ = stmt.execute(params![
                    &r.dir_path,
                    r.dev as i64,
                    r.top_mtime,
                    r.top_ctime,
                    r.min_bytes as i64,
                    r.max_depth as i64,
                    now_ts,
                    &r.files_json,
                ]);
            }
        }
        let _ = tx.commit();
    }

    fn get_partial_batch(&self, cands: &[FileCand]) -> Vec<Option<[u8; 32]>> {
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT partial_blake3 FROM file_hashes_blake3 WHERE dev=?1 AND ino=?2 AND size=?3 AND mtime_secs=?4 AND ctime_secs=?5",
        ) else {
            return vec![None; cands.len()];
        };
        cands
            .iter()
            .map(|c| {
                let blob: Option<Vec<u8>> = stmt
                    .query_row(
                        params![c.dev as i64, c.ino as i64, c.size as i64, c.mtime, c.ctime],
                        |r| r.get(0),
                    )
                    .ok()
                    .flatten();
                blob.and_then(|v| v.try_into().ok())
            })
            .collect()
    }

    fn get_full_batch(&self, cands: &[FileCand]) -> Vec<Option<[u8; 32]>> {
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT full_blake3 FROM file_hashes_blake3 WHERE dev=?1 AND ino=?2 AND size=?3 AND mtime_secs=?4 AND ctime_secs=?5",
        ) else {
            return vec![None; cands.len()];
        };
        cands
            .iter()
            .map(|c| {
                let blob: Option<Vec<u8>> = stmt
                    .query_row(
                        params![c.dev as i64, c.ino as i64, c.size as i64, c.mtime, c.ctime],
                        |r| r.get(0),
                    )
                    .ok()
                    .flatten();
                blob.and_then(|v| v.try_into().ok())
            })
            .collect()
    }

    fn put_partial_batch(&mut self, rows: &[(FileCand, [u8; 32])], now_ts: i64) {
        if rows.is_empty() {
            return;
        }
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if let Ok(mut stmt) = tx.prepare_cached(
            "INSERT INTO file_hashes_blake3 (dev, ino, size, mtime_secs, ctime_secs, partial_blake3, full_blake3, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)
             ON CONFLICT(dev, ino) DO UPDATE SET
               size = excluded.size,
               mtime_secs = excluded.mtime_secs,
               ctime_secs = excluded.ctime_secs,
               partial_blake3 = excluded.partial_blake3,
               full_blake3 = CASE
                 WHEN file_hashes_blake3.size = excluded.size
                  AND file_hashes_blake3.mtime_secs = excluded.mtime_secs
                  AND file_hashes_blake3.ctime_secs = excluded.ctime_secs
                 THEN file_hashes_blake3.full_blake3
                 ELSE NULL
               END,
               updated_at = excluded.updated_at",
        ) {
            for (c, hash) in rows {
                let _ = stmt.execute(params![
                    c.dev as i64,
                    c.ino as i64,
                    c.size as i64,
                    c.mtime,
                    c.ctime,
                    hash.as_slice(),
                    now_ts
                ]);
            }
        }
        let _ = tx.commit();
    }

    fn put_full_batch(&mut self, rows: &[(FileCand, [u8; 32])], now_ts: i64) {
        if rows.is_empty() {
            return;
        }
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if let Ok(mut stmt) = tx.prepare_cached(
            "INSERT INTO file_hashes_blake3 (dev, ino, size, mtime_secs, ctime_secs, partial_blake3, full_blake3, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)
             ON CONFLICT(dev, ino) DO UPDATE SET
               size = excluded.size,
               mtime_secs = excluded.mtime_secs,
               ctime_secs = excluded.ctime_secs,
               full_blake3 = excluded.full_blake3,
               updated_at = excluded.updated_at",
        ) {
            for (c, hash) in rows {
                let _ = stmt.execute(params![
                    c.dev as i64,
                    c.ino as i64,
                    c.size as i64,
                    c.mtime,
                    c.ctime,
                    hash.as_slice(),
                    now_ts
                ]);
            }
        }
        let _ = tx.commit();
    }

    /// Prune expired hash, dir-index, and report-cache rows, throttled to at most once
    /// per hour via `dedup_meta["last_prune_at"]` so warm scans avoid SQLite write overhead.
    fn prune_stale(&mut self, now_ts: i64) {
        let last_prune: Option<i64> = self
            .conn
            .query_row(
                "SELECT v FROM dedup_meta WHERE k = ?1",
                params![DEDUP_META_LAST_PRUNE_KEY],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if let Some(ts) = last_prune
            && ts > 0
            && now_ts.saturating_sub(ts) < DEDUP_PRUNE_INTERVAL_SECS
        {
            return;
        }

        let hash_cutoff = now_ts - 30 * 86_400;
        let dir_cutoff = now_ts - DEDUP_DIR_INDEX_PRUNE_SECS;
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        let _ = tx.execute(
            "DELETE FROM file_hashes_blake3 WHERE updated_at < ?1",
            params![hash_cutoff],
        );
        let _ = tx.execute(
            "DELETE FROM dedup_dir_index WHERE cached_at < ?1",
            params![dir_cutoff],
        );
        let _ = tx.execute(
            "DELETE FROM dedup_report_cache WHERE cached_at < ?1",
            params![dir_cutoff],
        );
        let _ = tx.execute(
            "INSERT INTO dedup_meta (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![DEDUP_META_LAST_PRUNE_KEY, now_ts],
        );
        let _ = tx.commit();
    }
}

struct DedupWalkCtx<'a> {
    root_dir: &'a Path,
    expected_dev: u64,
    min_bytes: u64,
    max_depth: usize,
    now: DateTime<Utc>,
    now_ts: i64,
    excludes: &'a GlobSet,
    dir_index: &'a HashMap<String, DedupDirIndexRow>,
    pending_upserts: &'a Mutex<Vec<DedupDirIndexUpsert>>,
    dir_index_hits: &'a AtomicUsize,
    delta_hits: &'a AtomicUsize,
    is_subtree_clean: Option<&'a (dyn Fn(&Path) -> bool + Sync)>,
}

fn find_dedup_root_for<'a>(path: &Path, roots: &'a [PathBuf]) -> Option<&'a Path> {
    roots
        .iter()
        .filter(|r| path.starts_with(r))
        .max_by_key(|r| r.components().count())
        .map(PathBuf::as_path)
}

/// Returns `true` on Linux when `path` has `FS_NOCOW_FL` (`chattr +C`, `0x0080_0000`)
/// set via `FS_IOC_GETFLAGS` (`0x8008_6601`). Works on both regular files and directories
/// without following symlinks. Always returns `false` on non-Linux OSes or filesystems
/// that do not support `FS_IOC_GETFLAGS`.
pub fn is_btrfs_nocow(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
        const FS_NOCOW_FL: u32 = 0x0080_0000;

        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
        else {
            return false;
        };
        // `FS_IOC_GETFLAGS` writes a 32-bit `int` flag word; a 2-element array
        // guarantees 8 zero-initialized bytes across 64-bit ABIs while reading `flags[0]`
        // cleanly regardless of endianness.
        let mut flags: [u32; 2] = [0, 0];
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS as _, flags.as_mut_ptr()) };
        rc == 0 && (flags[0] & FS_NOCOW_FL) != 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

struct SubdirWork {
    path: PathBuf,
    /// Pre-fetched `(mtime, ctime)` when already obtained via `symlink_metadata`.
    cache_meta: Option<(i64, i64)>,
    /// True if `dev` was not yet confirmed by `getattrlistbulk` (macOS fallback).
    needs_dev_check: bool,
}

fn is_dedup_dir_index_hit(
    row: &DedupDirIndexRow,
    expected_dev: u64,
    subdir_mtime: i64,
    subdir_ctime: i64,
    min_bytes: u64,
    remaining_depth: usize,
    now_ts: i64,
) -> bool {
    if row.dev != expected_dev
        || row.top_mtime != subdir_mtime
        || row.top_ctime != subdir_ctime
        || row.min_bytes != min_bytes
        || row.max_depth != remaining_depth
    {
        return false;
    }
    let Some(idle_secs) = now_ts.checked_sub(subdir_mtime) else {
        return false;
    };
    if idle_secs < DEDUP_DIR_INDEX_STABLE_SECS {
        return false;
    }
    let Some(cache_age) = now_ts.checked_sub(row.cached_at) else {
        return false;
    };
    (0..=DEDUP_DIR_INDEX_TTL_SECS).contains(&cache_age)
}

/// Kernel-delta cache match for `dedup_dir_index`: ignores the 2-hour `top_mtime` stability
/// threshold and skips `symlink_metadata` / `read_dir` completely when the kernel event stream
/// confirms zero mutations under the directory since the last scan.
fn is_dedup_dir_index_delta_hit(
    row: &DedupDirIndexRow,
    expected_dev: Option<u64>,
    min_bytes: u64,
    remaining_depth: usize,
    now_ts: i64,
) -> bool {
    if let Some(dev) = expected_dev
        && row.dev != dev
    {
        return false;
    }
    if row.min_bytes != min_bytes || row.max_depth != remaining_depth {
        return false;
    }
    let Some(cache_age) = now_ts.checked_sub(row.cached_at) else {
        return false;
    };
    (0..=DEDUP_DIR_INDEX_TTL_SECS).contains(&cache_age)
}

fn decode_cached_file_cands(
    files_json: &str,
    expected_dev: u64,
    min_bytes: u64,
) -> Option<Vec<FileCand>> {
    let cached_cands = serde_json::from_str::<Vec<CachedFileCand>>(files_json).ok()?;
    Some(
        cached_cands
            .into_iter()
            .filter_map(|c| {
                let p = PathBuf::from(c.path);
                if c.nocow || is_hard_denied_path(&p) || c.dev != expected_dev || c.size < min_bytes
                {
                    return None;
                }
                Some(FileCand {
                    path: p,
                    dev: c.dev,
                    ino: c.ino,
                    size: c.size,
                    mtime: c.mtime,
                    ctime: c.ctime,
                    nlink: c.nlink,
                    phys_offset: None,
                })
            })
            .collect(),
    )
}

#[allow(clippy::too_many_arguments)]
fn queue_dir_index_upsert(
    pending_upserts: &Mutex<Vec<DedupDirIndexUpsert>>,
    dir: &Path,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    min_bytes: u64,
    remaining_depth: usize,
    files: &[FileCand],
) {
    let Some(dir_key) = dir.to_str() else {
        return;
    };
    if !files.iter().all(|c| c.path.to_str().is_some()) {
        return;
    }
    let compact: Vec<CachedFileCand> = files
        .iter()
        .map(|c| CachedFileCand {
            path: c.path.to_string_lossy().into_owned(),
            dev: c.dev,
            ino: c.ino,
            size: c.size,
            mtime: c.mtime,
            ctime: c.ctime,
            nlink: c.nlink,
            nocow: false,
        })
        .collect();
    if let Ok(files_json) = serde_json::to_string(&compact) {
        let mut guard = pending_upserts.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(DedupDirIndexUpsert {
            dir_path: dir_key.to_string(),
            dev,
            top_mtime,
            top_ctime,
            min_bytes,
            max_depth: remaining_depth,
            files_json,
        });
    }
}

fn file_cand_from_path(path: PathBuf, expected_dev: u64, min_bytes: u64) -> Option<FileCand> {
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
        return None;
    }
    let size = meta.len();
    if size < min_bytes {
        return None;
    }
    let alloc = meta.blocks().saturating_mul(512);
    if alloc < min_bytes / 2 {
        return None;
    }
    if is_btrfs_nocow(&path) {
        return None;
    }
    Some(FileCand {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
        size,
        mtime: meta.mtime(),
        ctime: meta.ctime(),
        nlink: meta.nlink(),
        phys_offset: None,
    })
}

/// Enumerate immediate children of `dir`, returning `(large_files, subdirs_to_visit)`.
///
/// On macOS uses `getattrlistbulk(2)` to filter out `< min_bytes` files (99.85%+ of files)
/// and empty directories (`ATTR_DIR_ENTRYCOUNT == 0`) with ZERO `lstat()` syscalls, calling
/// `symlink_metadata` ONLY on regular files `>= min_bytes`.
fn enumerate_dedup_dir(
    dir: &Path,
    child_depth: usize,
    ctx: &DedupWalkCtx<'_>,
) -> (Vec<FileCand>, Vec<SubdirWork>) {
    let descend_subdirs = child_depth < ctx.max_depth;
    let check_cache = (1..=3).contains(&child_depth);
    let mut files: Vec<FileCand> = Vec::new();
    let mut subdirs: Vec<SubdirWork> = Vec::new();

    #[allow(unused_mut)]
    let mut used_fast_bulk = false;

    #[cfg(target_os = "macos")]
    {
        match crate::fs::fast_list_dir_entries(dir) {
            Ok(entries) => {
                used_fast_bulk = true;
                for entry in entries {
                    if entry.is_mountpoint {
                        continue;
                    }
                    match entry.file_type {
                        crate::fs::FastFileType::File | crate::fs::FastFileType::Dir => {}
                        _ => continue,
                    }
                    if ctx.excludes.is_match(&entry.name) {
                        continue;
                    }
                    if let Some(dev) = entry.dev
                        && dev != ctx.expected_dev
                    {
                        continue;
                    }
                    let p = dir.join(&entry.name);
                    if is_hard_denied_path(&p) {
                        continue;
                    }
                    match entry.file_type {
                        crate::fs::FastFileType::File => {
                            // Fast-skip 99.85%+ of small files directly from bulk data_length (ZERO lstat!).
                            if let Some(len) = entry.data_length
                                && len < ctx.min_bytes
                            {
                                continue;
                            }
                            if let Some(cand) = file_cand_from_path(p, ctx.expected_dev, ctx.min_bytes) {
                                files.push(cand);
                            }
                        }
                        crate::fs::FastFileType::Dir => {
                            if descend_subdirs && entry.dir_entry_count != Some(0) {
                                subdirs.push(SubdirWork {
                                    path: p,
                                    cache_meta: None,
                                    needs_dev_check: entry.dev.is_none(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => {
                // Never fall back to `read_dir` on ELOOP (symlink race) or permission/missing errors.
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ELOOP | libc::EACCES | libc::ENOENT | libc::ENOTDIR)
                ) {
                    return (files, subdirs);
                }
                // Verify `dir` is still a non-symlink directory on `expected_dev` before fallback.
                let Ok(dm) = std::fs::symlink_metadata(dir) else {
                    return (files, subdirs);
                };
                if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != ctx.expected_dev {
                    return (files, subdirs);
                }
            }
        }
    }

    if !used_fast_bulk {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return (files, subdirs);
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if ctx.excludes.is_match(&name) {
                continue;
            }
            let p = entry.path();
            if is_hard_denied_path(&p) {
                continue;
            }
            if ft.is_dir() {
                if !descend_subdirs {
                    continue;
                }
                // Kernel-delta fast path: if this depth 1..=3 subdir is clean and has a valid
                // cached index row on `expected_dev`, skip `symlink_metadata` and `FS_IOC_GETFLAGS`
                // completely and let `process_dedup_subdir` serve cached candidates in O(1).
                if check_cache
                    && let Some(clean_fn) = ctx.is_subtree_clean
                    && clean_fn(&p)
                    && let Some(dir_key) = p.to_str()
                    && let Some(row) = ctx.dir_index.get(dir_key)
                    && is_dedup_dir_index_delta_hit(
                        row,
                        Some(ctx.expected_dev),
                        ctx.min_bytes,
                        ctx.max_depth.saturating_sub(child_depth),
                        ctx.now_ts,
                    )
                {
                    subdirs.push(SubdirWork {
                        path: p,
                        cache_meta: None,
                        needs_dev_check: false,
                    });
                    continue;
                }
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !m.is_dir() || m.file_type().is_symlink() || m.dev() != ctx.expected_dev {
                    continue;
                }
                // Hard safety veto: never enter Linux Btrfs NOCOW (`chattr +C`) directories
                // (e.g. VM image pools or databases).
                if is_btrfs_nocow(&p) {
                    continue;
                }
                subdirs.push(SubdirWork {
                    path: p,
                    cache_meta: if check_cache {
                        Some((m.mtime(), m.ctime()))
                    } else {
                        None
                    },
                    needs_dev_check: false,
                });
            } else if let Some(cand) = file_cand_from_path(p, ctx.expected_dev, ctx.min_bytes) {
                files.push(cand);
            }
        }
    }

    (files, subdirs)
}

fn process_dedup_subdir(
    sub: SubdirWork,
    child_depth: usize,
    ctx: &DedupWalkCtx<'_>,
) -> Vec<FileCand> {
    if find_active_keep_pin(&sub.path, Some(ctx.root_dir), ctx.now).is_some() {
        return Vec::new();
    }
    let remaining_depth = ctx.max_depth.saturating_sub(child_depth);

    if (1..=3).contains(&child_depth) {
        // Kernel-delta fast path: skip `symlink_metadata` and `read_dir` completely when the
        // kernel watcher guarantees this subtree had zero writes since `row.cached_at`.
        if let Some(clean_fn) = ctx.is_subtree_clean
            && clean_fn(&sub.path)
            && let Some(dir_key) = sub.path.to_str()
            && let Some(row) = ctx.dir_index.get(dir_key)
            && is_dedup_dir_index_delta_hit(
                row,
                Some(ctx.expected_dev),
                ctx.min_bytes,
                remaining_depth,
                ctx.now_ts,
            )
            && let Some(cands) =
                decode_cached_file_cands(&row.files_json, ctx.expected_dev, ctx.min_bytes)
        {
            ctx.dir_index_hits.fetch_add(1, Ordering::Relaxed);
            ctx.delta_hits.fetch_add(1, Ordering::Relaxed);
            return cands;
        }

        let (sub_mtime, sub_ctime) = match sub.cache_meta {
            Some(mc) => mc,
            None => {
                let Ok(m) = std::fs::symlink_metadata(&sub.path) else {
                    return Vec::new();
                };
                if !m.is_dir() || m.file_type().is_symlink() || m.dev() != ctx.expected_dev {
                    return Vec::new();
                }
                if is_btrfs_nocow(&sub.path) {
                    return Vec::new();
                }
                (m.mtime(), m.ctime())
            }
        };

        if let Some(dir_key) = sub.path.to_str()
            && let Some(row) = ctx.dir_index.get(dir_key)
            && is_dedup_dir_index_hit(
                row,
                ctx.expected_dev,
                sub_mtime,
                sub_ctime,
                ctx.min_bytes,
                remaining_depth,
                ctx.now_ts,
            )
            && let Some(cands) =
                decode_cached_file_cands(&row.files_json, ctx.expected_dev, ctx.min_bytes)
        {
            ctx.dir_index_hits.fetch_add(1, Ordering::Relaxed);
            return cands;
        }

        // Cache MISS: walk this subtree recursively in parallel, then record for batch upsert.
        let subtree_files = walk_dir_dedup(&sub.path, child_depth, ctx);
        queue_dir_index_upsert(
            ctx.pending_upserts,
            &sub.path,
            ctx.expected_dev,
            sub_mtime,
            sub_ctime,
            ctx.min_bytes,
            remaining_depth,
            &subtree_files,
        );

        return subtree_files;
    }

    if sub.needs_dev_check {
        let Ok(m) = std::fs::symlink_metadata(&sub.path) else {
            return Vec::new();
        };
        if !m.is_dir() || m.file_type().is_symlink() || m.dev() != ctx.expected_dev {
            return Vec::new();
        }
        if is_btrfs_nocow(&sub.path) {
            return Vec::new();
        }
    }

    walk_dir_dedup(&sub.path, child_depth, ctx)
}

fn walk_dir_dedup_iterative(
    start_dir: &Path,
    start_depth: usize,
    ctx: &DedupWalkCtx<'_>,
) -> Vec<FileCand> {
    let mut out: Vec<FileCand> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir.to_path_buf(), start_depth)];
    while let Some((cur, depth)) = stack.pop() {
        if depth >= ctx.max_depth {
            continue;
        }
        if find_active_keep_pin(&cur, Some(ctx.root_dir), ctx.now).is_some() {
            continue;
        }
        let child_depth = depth + 1;
        let (files, subdirs) = enumerate_dedup_dir(&cur, child_depth, ctx);
        out.extend(files);
        for sub in subdirs {
            if sub.needs_dev_check {
                let Ok(m) = std::fs::symlink_metadata(&sub.path) else {
                    continue;
                };
                if !m.is_dir() || m.file_type().is_symlink() || m.dev() != ctx.expected_dev {
                    continue;
                }
            }
            stack.push((sub.path, child_depth));
        }
    }
    out
}

fn walk_dir_dedup(dir: &Path, current_depth: usize, ctx: &DedupWalkCtx<'_>) -> Vec<FileCand> {
    if current_depth >= ctx.max_depth {
        return Vec::new();
    }
    if current_depth >= MAX_RECURSIVE_DEPTH {
        return walk_dir_dedup_iterative(dir, current_depth, ctx);
    }

    let child_depth = current_depth + 1;
    let (mut files, subdirs) = enumerate_dedup_dir(dir, child_depth, ctx);

    if !subdirs.is_empty() {
        let sub_results: Vec<Vec<FileCand>> = if subdirs.len() > 1 {
            subdirs
                .into_par_iter()
                .map(|sub| process_dedup_subdir(sub, child_depth, ctx))
                .collect()
        } else {
            subdirs
                .into_iter()
                .map(|sub| process_dedup_subdir(sub, child_depth, ctx))
                .collect()
        };
        for chunk in sub_results {
            files.extend(chunk);
        }
    }

    files
}

/// Detect exact duplicate large files (`>= min_file_mib`) across configured directories.
///
/// Pipeline (zero false positives, bounded I/O):
/// 1. Parallel bulk-enumerated (`getattrlistbulk(2)` on macOS, `read_dir` on Linux) + subtree-cached
///    (`dedup_dir_index` at depths 1..=3) walk collecting regular files `>= min_file_mib`, grouped
///    by `(dev, size)` while deduplicating hardlinks `(dev, ino)`.
/// 2. Compute 3-window partial BLAKE3 (head + mid + tail 64 KiB) in parallel for cache misses.
/// 3. Compute full streaming BLAKE3 in parallel for colliding partial hashes, batching SQLite
///    `hash_cache.sqlite` (`file_hashes_blake3`) updates in a single `BEGIN IMMEDIATE ... COMMIT`
///    transaction per stage.
/// 4. Filter out files that are ALREADY CoW clones on APFS (`F_LOG2PHYS`) or Linux btrfs/xfs (`FIEMAP`).
///
/// Suggests both zero-data-loss CoW deduplication (`cp -c` / `cp --reflink=always`)
/// and manual removal of redundant copies. Strictly read-only unless `mode = "enforce"`
/// and `action = "prune"` (which performs CoW reflink replacement only, never unlinking paths).
pub fn collect(
    cfg: &DedupCollectorConfig,
    state_dir: &Path,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, state_dir, proc_snap, &[], None, next_id)
}

/// Same as `collect`, plus optional pre-discovered `extra_files` fed directly into Stage 1
/// (applying identical symlink, hard-deny, size, sparse-file, and hardlink-inode checks).
pub fn collect_with_extra_candidates(
    cfg: &DedupCollectorConfig,
    state_dir: &Path,
    proc_snap: &ProcessSnapshot,
    extra_files: &[PathBuf],
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, state_dir, proc_snap, extra_files, None, next_id)
}

fn compute_dedup_cfg_hash(cfg: &DedupCollectorConfig) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut h = blake3::Hasher::new();
    h.update(&cfg.min_file_mib.to_le_bytes());
    h.update(&(cfg.max_depth as u64).to_le_bytes());
    h.update(&(cfg.max_files_hashed as u64).to_le_bytes());
    let action_str = format!("{:?}", cfg.action);
    h.update(&(action_str.len() as u64).to_le_bytes());
    h.update(action_str.as_bytes());
    h.update(&(cfg.exclude.len() as u64).to_le_bytes());
    for pat in &cfg.exclude {
        h.update(&(pat.len() as u64).to_le_bytes());
        h.update(pat.as_bytes());
    }
    h.update(&(cfg.dirs.len() as u64).to_le_bytes());
    for dir in &cfg.dirs {
        let b = dir.as_os_str().as_bytes();
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    }
    h.finalize().to_hex().to_string()
}

fn compute_existing_roots_sig(dirs: &[PathBuf]) -> (Vec<&PathBuf>, String) {
    use std::os::unix::ffi::OsStrExt;
    let mut existing_roots: Vec<&PathBuf> = Vec::new();
    let mut h = blake3::Hasher::new();
    for root_dir in dirs {
        if is_hard_denied_path(root_dir) || crate::fs::is_network_share_path_deep(root_dir) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(root_dir) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if is_btrfs_nocow(root_dir) {
            continue;
        }
        existing_roots.push(root_dir);
        let b = root_dir.as_os_str().as_bytes();
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
        h.update(&meta.dev().to_le_bytes());
    }
    (existing_roots, h.finalize().to_hex().to_string())
}

/// Kernel-delta-aware duplicate file collector.
///
/// - **Whole-collector delta fast path**: when `is_subtree_clean` confirms EVERY existing
///   root in `cfg.dirs` is clean and `extra_files` is empty, serves the post-Stage-4 cached
///   duplicate groups from `dedup_report_cache` (still evaluating live `proc_snap.check_path`
///   on every canonical and duplicate path!) in <5ms with zero SQLite hash queries or
///   `F_LOG2PHYS`/`FIEMAP` ioctls.
/// - **Per-subtree delta fast path**: when any root is dirty, checks `dedup_dir_index` at
///   depth 0 (configured `cfg.dirs` roots) AND depths 1..=3. Any clean directory with a
///   non-expired cached index row (`<= 6h`, matching `dev`, `min_bytes`, and `remaining_depth`)
///   emits its cached `FileCand`s directly in O(1) without calling `symlink_metadata` or `read_dir`.
pub fn collect_with_delta(
    cfg: &DedupCollectorConfig,
    state_dir: &Path,
    proc_snap: &ProcessSnapshot,
    extra_files: &[PathBuf],
    is_subtree_clean: Option<&(dyn Fn(&Path) -> bool + Sync)>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index(
        cfg,
        state_dir,
        proc_snap,
        extra_files,
        is_subtree_clean,
        None,
        next_id,
    )
}

/// Same as `collect_with_delta`, optionally consuming a pre-built `SharedFileIndex`
/// for Stage 1 file discovery (while preserving the whole-collector `dedup_report_cache`
/// fast path and all CoW / `FS_NOCOW_FL` / BLAKE3 safety invariants).
pub fn collect_with_index(
    cfg: &DedupCollectorConfig,
    state_dir: &Path,
    proc_snap: &ProcessSnapshot,
    extra_files: &[PathBuf],
    is_subtree_clean: Option<&(dyn Fn(&Path) -> bool + Sync)>,
    shared_index: Option<&SharedFileIndex>,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_file_mib.max(1) * 1024 * 1024;
    let mut hash_cache = HashCache::open(state_dir);
    let now = Utc::now();
    let now_ts = now.timestamp();

    let (existing_roots, roots_sig, cfg_hash) = if extra_files.is_empty() && hash_cache.is_some() {
        let (roots, sig) = compute_existing_roots_sig(&cfg.dirs);
        (roots, sig, compute_dedup_cfg_hash(cfg))
    } else {
        (Vec::new(), String::new(), String::new())
    };

    // Whole-collector delta fast path: when EVERY existing root in `cfg.dirs` is kernel-clean,
    // skip `dedup_dir_index`, `by_dev_size`, SQLite `file_hashes_blake3`, and Stage 4
    // `F_LOG2PHYS`/`FIEMAP` ioctls completely, while STILL running live `proc_snap.check_path`!
    if extra_files.is_empty()
        && !existing_roots.is_empty()
        && let Some(clean_fn) = is_subtree_clean
        && existing_roots.iter().all(|root_dir| clean_fn(root_dir))
        && let Some(ref cache) = hash_cache
        && let Some(cached_report) = cache.get_report_cache(DEDUP_REPORT_CACHE_KEY)
        && cached_report.cfg_hash == cfg_hash
        && cached_report.roots_sig == roots_sig
        && let Some(cache_age) = now_ts.checked_sub(cached_report.cached_at)
        && (0..=DEDUP_DIR_INDEX_TTL_SECS).contains(&cache_age)
        && let Ok(cached_groups) =
            serde_json::from_str::<Vec<CachedDedupGroup>>(&cached_report.groups_json)
    {
        let mut items = Vec::with_capacity(cached_groups.len());
        let cow_hint = if cfg!(target_os = "macos") {
            "lossless APFS CoW clonefile (cp -c; keeps all paths & checksums)"
        } else {
            "lossless btrfs/xfs reflink (cp --reflink=always; keeps all paths & checksums)"
        };
        for g in cached_groups {
            if is_hard_denied_path(&g.canonical)
                || g.duplicates.iter().any(|d| is_hard_denied_path(d))
            {
                continue;
            }
            let total_copies = 1 + g.duplicates.len();
            let file_size = g.size_bytes / (total_copies as u64).max(1);
            let mut unpinned: Vec<PathBuf> = Vec::with_capacity(total_copies);
            if find_active_keep_pin(
                &g.canonical,
                find_dedup_root_for(&g.canonical, &cfg.dirs),
                now,
            )
            .is_none()
            {
                unpinned.push(g.canonical);
            }
            for dup in g.duplicates {
                if find_active_keep_pin(&dup, find_dedup_root_for(&dup, &cfg.dirs), now).is_none() {
                    unpinned.push(dup);
                }
            }
            if unpinned.len() < 2 {
                continue;
            }
            let canonical = unpinned.remove(0);
            let duplicates = unpinned;
            let copies = (1 + duplicates.len()) as u64;
            let (size_bytes, reclaimable_bytes, label) = if copies as usize == total_copies {
                (g.size_bytes, g.reclaimable_bytes, g.label)
            } else {
                (
                    file_size.saturating_mul(copies),
                    file_size.saturating_mul(copies - 1),
                    format!(
                        "{}x {} identical: {} (+{} copy; {})",
                        copies,
                        crate::planner::explain::format_bytes(file_size),
                        sanitize_basename(&canonical),
                        copies - 1,
                        cow_hint
                    ),
                )
            };
            let mut blocks = Vec::new();
            let pv = proc_snap.check_path(&canonical);
            if pv.state != ActivityState::Idle {
                blocks.push(format!(
                    "os_process: {} ({})",
                    pv.reason,
                    sanitize_basename(&canonical)
                ));
            }
            for dup in &duplicates {
                let pv = proc_snap.check_path(dup);
                if pv.state != ActivityState::Idle {
                    blocks.push(format!(
                        "os_process: {} ({})",
                        pv.reason,
                        sanitize_basename(dup)
                    ));
                }
            }
            let eligible = blocks.is_empty();
            items.push(CollectorItem {
                id: String::new(),
                collector: "dedup".into(),
                kind: "duplicate_files".into(),
                label,
                path: Some(canonical.clone()),
                size_bytes,
                reclaimable_bytes,
                idle_hours: None,
                eligible,
                action: cfg.action,
                prune_op: CollectorPruneOp::CowDeduplicate {
                    canonical,
                    duplicates,
                    expected_dev: g.expected_dev,
                },
                block_reasons: blocks,
            });
        }

        items.sort_by(|a, b| {
            b.reclaimable_bytes
                .cmp(&a.reclaimable_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        for item in &mut items {
            item.id = next_collector_id(next_id);
        }
        let total_bytes = items.iter().map(|i| i.size_bytes).sum();
        let reclaimable_bytes = items
            .iter()
            .filter(|i| i.eligible)
            .map(|i| i.reclaimable_bytes)
            .sum();
        let clean_root_count = existing_roots.len();

        return CollectorReport {
            name: "dedup".into(),
            enabled: true,
            ok: true,
            detail: format!(
                "scanned {} large file(s) >={} MiB, {} duplicate group(s) ({} already CoW-cloned skipped, hash_cache_hits=0, full_hashed=0, dir_index_hits={}, delta_hits={}, report_delta_hit=true)",
                cached_report.scanned_files,
                cfg.min_file_mib,
                items.len(),
                cached_report.already_cloned_skipped,
                clean_root_count,
                clean_root_count,
            ),
            total_bytes,
            reclaimable_bytes,
            items,
        };
    }

    let excludes = build_excludes(&cfg.exclude);
    let mut by_dev_size: BTreeMap<(u64, u64), Vec<FileCand>> = BTreeMap::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut scanned_files = 0usize;

    let mut discovered_cands: Vec<FileCand> = Vec::new();
    let mut fallback_dirs: Vec<PathBuf> = Vec::new();
    let mut shared_index_hits = 0usize;

    for root_dir in &cfg.dirs {
        if is_hard_denied_path(root_dir) || is_btrfs_nocow(root_dir) {
            continue;
        }
        if let Some(idx) = shared_index
            && let Some(indexed_files) =
                idx.large_files_for_root_with_depth(root_dir, min_bytes, cfg.max_depth, &excludes)
        {
            shared_index_hits += 1;
            discovered_cands.extend(indexed_files.into_iter().map(|f| FileCand {
                path: f.path,
                dev: f.dev,
                ino: f.ino,
                size: f.size,
                mtime: f.mtime,
                ctime: f.ctime,
                nlink: f.nlink,
                phys_offset: None,
            }));
        } else {
            fallback_dirs.push(root_dir.clone());
        }
    }

    let dir_index_hits = AtomicUsize::new(0);
    let delta_hits = AtomicUsize::new(0);

    if !fallback_dirs.is_empty() {
        // Load `dedup_dir_index` ONCE into an immutable in-memory map for lock-free parallel reads.
        let dir_index: HashMap<String, DedupDirIndexRow> = hash_cache
            .as_ref()
            .map(|c| c.load_dir_index(min_bytes, now_ts))
            .unwrap_or_default();
        let pending_upserts: Mutex<Vec<DedupDirIndexUpsert>> = Mutex::new(Vec::new());

        let walk_root = |root_dir: &PathBuf| -> Vec<FileCand> {
            if is_hard_denied_path(root_dir) {
                return Vec::new();
            }
            if find_active_keep_pin(root_dir, Some(root_dir), now).is_some() {
                return Vec::new();
            }
            // Depth-0 kernel-delta fast path: emit cached root candidates in O(1) without touching disk!
            if let Some(clean_fn) = is_subtree_clean
                && clean_fn(root_dir)
                && let Some(root_key) = root_dir.to_str()
                && let Some(row) = dir_index.get(root_key)
                && is_dedup_dir_index_delta_hit(row, None, min_bytes, cfg.max_depth, now_ts)
                && let Some(cands) = decode_cached_file_cands(&row.files_json, row.dev, min_bytes)
            {
                dir_index_hits.fetch_add(1, Ordering::Relaxed);
                delta_hits.fetch_add(1, Ordering::Relaxed);
                return cands;
            }

            let Ok(root_meta) = std::fs::symlink_metadata(root_dir) else {
                return Vec::new();
            };
            if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
                return Vec::new();
            }
            if is_btrfs_nocow(root_dir) {
                return Vec::new();
            }
            let ctx = DedupWalkCtx {
                root_dir,
                expected_dev: root_meta.dev(),
                min_bytes,
                max_depth: cfg.max_depth,
                now,
                now_ts,
                excludes: &excludes,
                dir_index: &dir_index,
                pending_upserts: &pending_upserts,
                dir_index_hits: &dir_index_hits,
                delta_hits: &delta_hits,
                is_subtree_clean,
            };
            let root_files = walk_dir_dedup(root_dir, 0, &ctx);
            // Persist depth-0 root index so subsequent kernel-clean runs finish in O(1).
            queue_dir_index_upsert(
                &pending_upserts,
                root_dir,
                root_meta.dev(),
                root_meta.mtime(),
                root_meta.ctime(),
                min_bytes,
                cfg.max_depth,
                &root_files,
            );
            root_files
        };

        let walked_cands: Vec<FileCand> = if fallback_dirs.len() > 1 {
            fallback_dirs.par_iter().flat_map(walk_root).collect()
        } else {
            fallback_dirs.iter().flat_map(walk_root).collect()
        };
        discovered_cands.extend(walked_cands);

        // Persist newly walked depth 0..=3 subtree indices in ONE single SQLite transaction.
        if let Some(ref mut cache) = hash_cache {
            let upserts = pending_upserts
                .into_inner()
                .unwrap_or_else(|e| e.into_inner());
            cache.put_dir_index_batch(&upserts, now_ts);
        }
    }

    // Sort deterministically before hardlink inode deduplication so results are 100% repeatable.
    discovered_cands.sort_by(|a, b| a.path.cmp(&b.path));
    let mut keep_pin_dir_cache: HashMap<PathBuf, bool> = HashMap::new();
    for cand in discovered_cands {
        let is_pinned = if let Some(parent) = cand.path.parent() {
            if let Some(&cached) = keep_pin_dir_cache.get(parent) {
                cached
            } else {
                let stop = find_dedup_root_for(parent, &cfg.dirs);
                let pinned = find_active_keep_pin(parent, stop, now).is_some();
                keep_pin_dir_cache.insert(parent.to_path_buf(), pinned);
                pinned
            }
        } else {
            false
        };
        if is_pinned {
            continue;
        }
        // Deduplicate existing hardlinks so they aren't counted as separate copies.
        if !seen_inodes.insert((cand.dev, cand.ino)) {
            continue;
        }
        scanned_files += 1;
        by_dev_size
            .entry((cand.dev, cand.size))
            .or_default()
            .push(cand);
    }

    // Ingest any caller-supplied extra candidate files with identical safety/size filters.
    for extra in extra_files {
        if is_hard_denied_path(extra) {
            continue;
        }
        if find_active_keep_pin(extra, find_dedup_root_for(extra, &cfg.dirs), now).is_some() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(extra) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let size = meta.len();
        if size < min_bytes {
            continue;
        }
        let alloc = meta.blocks().saturating_mul(512);
        if alloc < min_bytes / 2 {
            continue;
        }
        if is_btrfs_nocow(extra) {
            continue;
        }
        if !seen_inodes.insert((meta.dev(), meta.ino())) {
            continue;
        }
        scanned_files += 1;
        by_dev_size
            .entry((meta.dev(), size))
            .or_default()
            .push(FileCand {
                path: extra.clone(),
                dev: meta.dev(),
                ino: meta.ino(),
                size,
                mtime: meta.mtime(),
                ctime: meta.ctime(),
                nlink: meta.nlink(),
                phys_offset: None,
            });
    }

    // Keep only size buckets with >= 2 distinct files, sorted deterministically before capping.
    let mut stage2_cands: Vec<FileCand> = Vec::new();
    for mut bucket in by_dev_size.into_values() {
        if bucket.len() < 2 {
            continue;
        }
        bucket.sort_by(|a, b| a.path.cmp(&b.path));
        for cand in bucket {
            if stage2_cands.len() >= cfg.max_files_hashed {
                break;
            }
            stage2_cands.push(cand);
        }
        if stage2_cands.len() >= cfg.max_files_hashed {
            break;
        }
    }

    // Stage 2: 3-window partial hash (batched SQLite lookup -> parallel miss hashing -> single tx write).
    let mut partial_buckets: BTreeMap<(u64, [u8; 32]), Vec<FileCand>> = BTreeMap::new();
    let mut cache_hits = 0usize;
    let mut full_hashed = 0usize;

    let cached_partials = hash_cache
        .as_ref()
        .map(|c| c.get_partial_batch(&stage2_cands))
        .unwrap_or_else(|| vec![None; stage2_cands.len()]);

    let mut partial_misses: Vec<FileCand> = Vec::new();
    for (cand, cached) in stage2_cands.into_iter().zip(cached_partials.into_iter()) {
        if let Some(ph) = cached {
            cache_hits += 1;
            partial_buckets.entry((cand.dev, ph)).or_default().push(cand);
        } else {
            partial_misses.push(cand);
        }
    }

    let newly_partial: Vec<(FileCand, [u8; 32])> = if partial_misses.len() > 1 {
        partial_misses
            .into_par_iter()
            .filter_map(|cand| partial_blake3(&cand.path, cand.size).ok().map(|h| (cand, h)))
            .collect()
    } else {
        partial_misses
            .into_iter()
            .filter_map(|cand| partial_blake3(&cand.path, cand.size).ok().map(|h| (cand, h)))
            .collect()
    };

    if let Some(ref mut cache) = hash_cache {
        cache.put_partial_batch(&newly_partial, now_ts);
    }
    for (cand, ph) in newly_partial {
        partial_buckets.entry((cand.dev, ph)).or_default().push(cand);
    }

    // Stage 3: Full streaming BLAKE3 on partial-hash collisions + LIVE physical extent check!
    // SAFETY INVARIANT: physical extent offset is NEVER cached so external CoW clones/reflinks
    // are always detected immediately, and `cow_deduplicate_group` always re-hashes live.
    let mut stage3_cands: Vec<FileCand> = Vec::new();
    for (_key, bucket) in partial_buckets {
        if bucket.len() >= 2 {
            stage3_cands.extend(bucket);
        }
    }

    let cached_fulls = hash_cache
        .as_ref()
        .map(|c| c.get_full_batch(&stage3_cands))
        .unwrap_or_else(|| vec![None; stage3_cands.len()]);

    let mut full_ready: Vec<(FileCand, [u8; 32])> = Vec::new();
    let mut full_misses: Vec<FileCand> = Vec::new();
    for (cand, cached) in stage3_cands.into_iter().zip(cached_fulls.into_iter()) {
        if let Some(fh) = cached {
            cache_hits += 1;
            full_ready.push((cand, fh));
        } else {
            full_misses.push(cand);
        }
    }

    let newly_full: Vec<(FileCand, [u8; 32])> = if full_misses.len() > 1 {
        full_misses
            .into_par_iter()
            .filter_map(|cand| full_blake3(&cand.path).ok().map(|h| (cand, h)))
            .collect()
    } else {
        full_misses
            .into_iter()
            .filter_map(|cand| full_blake3(&cand.path).ok().map(|h| (cand, h)))
            .collect()
    };
    full_hashed += newly_full.len();

    if let Some(ref mut cache) = hash_cache {
        cache.put_full_batch(&newly_full, now_ts);
        cache.prune_stale(now_ts);
    }
    full_ready.extend(newly_full);

    // LIVE existence + physical extent check (never cached) to skip vanished files,
    // Btrfs NOCOW (+C) files, and already-CoW-cloned files. When a candidate's parent
    // subtree is kernel-clean, skip the redundant `FS_IOC_GETFLAGS` ioctl because its
    // cached `dedup_dir_index` row already verified `!is_btrfs_nocow` (and execution
    // always re-verifies live inside `cow_deduplicate_group`).
    let verify_and_phys = |(mut cand, fh): (FileCand, [u8; 32])| -> Option<(FileCand, [u8; 32])> {
        let m = std::fs::symlink_metadata(&cand.path).ok()?;
        let path_clean = is_subtree_clean.is_some_and(|clean_fn| clean_fn(&cand.path));
        if !m.is_file()
            || m.file_type().is_symlink()
            || m.dev() != cand.dev
            || m.len() != cand.size
            || (!path_clean && is_btrfs_nocow(&cand.path))
        {
            return None;
        }
        cand.phys_offset = first_physical_offset(&cand.path);
        Some((cand, fh))
    };
    let with_phys: Vec<(FileCand, [u8; 32])> = if full_ready.len() > 1 {
        full_ready
            .into_par_iter()
            .filter_map(verify_and_phys)
            .collect()
    } else {
        full_ready
            .into_iter()
            .filter_map(verify_and_phys)
            .collect()
    };

    let mut full_buckets: BTreeMap<(u64, [u8; 32]), Vec<FileCand>> = BTreeMap::new();
    for (cand, fh) in with_phys {
        full_buckets.entry((cand.dev, fh)).or_default().push(cand);
    }

    let mut items = Vec::new();
    let mut cached_groups: Vec<CachedDedupGroup> = Vec::new();
    let mut already_cloned_groups = 0usize;

    for ((dev, _hash), mut group) in full_buckets {
        if group.len() < 2 {
            continue;
        }
        // Prefer any hardlinked (`nlink > 1`) file as the untouched canonical master,
        // then oldest mtime first. Never put `nlink > 1` files into `duplicates` because
        // atomic rename of a CoW clone over a hardlinked path would sever its hardlink.
        group.sort_by(|a, b| {
            (b.nlink > 1)
                .cmp(&(a.nlink > 1))
                .then_with(|| a.mtime.cmp(&b.mtime))
                .then_with(|| a.path.cmp(&b.path))
        });

        // Deduplicate files that ALREADY share the same physical disk extent (APFS clone / btrfs reflink).
        let mut unique_physical: Vec<FileCand> = Vec::new();
        let mut seen_phys: HashSet<u64> = HashSet::new();
        for c in group {
            if let Some(off) = c.phys_offset
                && off > 0
                && !seen_phys.insert(off)
            {
                already_cloned_groups += 1;
                continue;
            }
            unique_physical.push(c);
        }

        if unique_physical.len() < 2 {
            continue;
        }

        let canonical_cand = &unique_physical[0];
        let dup_cands: Vec<&FileCand> = unique_physical[1..]
            .iter()
            .filter(|c| c.nlink <= 1)
            .collect();
        if dup_cands.is_empty() {
            continue;
        }

        let file_size = canonical_cand.size;
        let copies = (dup_cands.len() + 1) as u64;
        let total_bytes = file_size.saturating_mul(copies);
        let reclaimable_bytes = file_size.saturating_mul(copies - 1);

        let canonical = canonical_cand.path.clone();
        let duplicates: Vec<PathBuf> = dup_cands.iter().map(|c| c.path.clone()).collect();

        let mut blocks = Vec::new();
        for c in std::iter::once(canonical_cand).chain(dup_cands.iter().copied()) {
            let pv = proc_snap.check_path(&c.path);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {} ({})", pv.reason, sanitize_basename(&c.path)));
            }
        }

        let eligible = blocks.is_empty();
        // Record every copy path in block_reasons only when blocked; for review clarity,
        // store the canonical path in `path` and duplicate count in `label`, and list
        // duplicate copy paths in `prune_op` (visible in `wsgc explain col_XXXX` & JSON!).
        let cow_hint = if cfg!(target_os = "macos") {
            "lossless APFS CoW clonefile (cp -c; keeps all paths & checksums)"
        } else {
            "lossless btrfs/xfs reflink (cp --reflink=always; keeps all paths & checksums)"
        };
        let label = format!(
            "{}x {} identical: {} (+{} copy; {})",
            copies,
            crate::planner::explain::format_bytes(file_size),
            sanitize_basename(&canonical),
            copies - 1,
            cow_hint
        );

        if extra_files.is_empty() && !existing_roots.is_empty() {
            cached_groups.push(CachedDedupGroup {
                canonical: canonical.clone(),
                duplicates: duplicates.clone(),
                expected_dev: dev,
                size_bytes: total_bytes,
                reclaimable_bytes,
                label: label.clone(),
            });
        }

        items.push(CollectorItem {
            id: String::new(),
            collector: "dedup".into(),
            kind: "duplicate_files".into(),
            label,
            path: Some(canonical.clone()),
            size_bytes: total_bytes,
            reclaimable_bytes,
            idle_hours: None,
            eligible,
            action: cfg.action,
            prune_op: CollectorPruneOp::CowDeduplicate {
                canonical,
                duplicates,
                expected_dev: dev,
            },
            block_reasons: blocks,
        });
    }

    // Persist finalized post-Stage-4 (post-clone-filter, post-NOCOW-filter) duplicate groups
    // into `dedup_report_cache` so subsequent all-clean scans return in <5ms!
    if extra_files.is_empty()
        && !existing_roots.is_empty()
        && let Some(ref mut cache) = hash_cache
        && let Ok(groups_json) = serde_json::to_string(&cached_groups)
    {
        cache.put_report_cache(
            DEDUP_REPORT_CACHE_KEY,
            &cfg_hash,
            &roots_sig,
            now_ts,
            scanned_files,
            already_cloned_groups,
            &groups_json,
        );
    }

    items.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    for item in &mut items {
        item.id = next_collector_id(next_id);
    }
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();
    let total_dir_index_hits = dir_index_hits.load(Ordering::Relaxed);
    let total_delta_hits = delta_hits.load(Ordering::Relaxed);

    let shared_suffix = if shared_index_hits > 0 {
        format!(", shared_index_roots={}", shared_index_hits)
    } else {
        String::new()
    };

    CollectorReport {
        name: "dedup".into(),
        enabled: true,
        ok: true,
        detail: if total_delta_hits > 0 {
            format!(
                "scanned {} large file(s) >={} MiB, {} duplicate group(s) ({} already CoW-cloned skipped, hash_cache_hits={}, full_hashed={}, dir_index_hits={}, delta_hits={}{})",
                scanned_files,
                cfg.min_file_mib,
                items.len(),
                already_cloned_groups,
                cache_hits,
                full_hashed,
                total_dir_index_hits,
                total_delta_hits,
                shared_suffix,
            )
        } else {
            format!(
                "scanned {} large file(s) >={} MiB, {} duplicate group(s) ({} already CoW-cloned skipped, hash_cache_hits={}, full_hashed={}, dir_index_hits={}{})",
                scanned_files,
                cfg.min_file_mib,
                items.len(),
                already_cloned_groups,
                cache_hits,
                full_hashed,
                total_dir_index_hits,
                shared_suffix,
            )
        },
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

/// Zero-data-loss CoW deduplication: replace each duplicate file with an atomic
/// APFS clone (`cp -c`) or Linux btrfs/xfs reflink (`cp --reflink=always`) of `canonical`,
/// after verifying both files still have identical live full BLAKE3 hashes, no open FDs,
/// and neither file carries the Linux Btrfs `FS_NOCOW_FL` (`+C`) attribute.
pub fn cow_deduplicate_group(
    canonical: &Path,
    duplicates: &[PathBuf],
    expected_dev: u64,
) -> std::result::Result<String, String> {
    if is_hard_denied_path(canonical) {
        return Err("canonical path is hard-denied".into());
    }
    if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(canonical) {
        return Err(format!(
            "refusing to CoW-reflink network/non-local canonical file: {}",
            reason
        ));
    }
    let now = Utc::now();
    if let Some(pin) = find_active_keep_pin(canonical, None, now) {
        return Err(format!(
            "refusing to CoW-reflink pinned canonical file: {}",
            format_keep_pin_reason(&pin)
        ));
    }
    let canon_meta = std::fs::symlink_metadata(canonical).map_err(|e| e.to_string())?;
    if !canon_meta.is_file() || canon_meta.file_type().is_symlink() || canon_meta.dev() != expected_dev {
        return Err("canonical file changed or crossed device".into());
    }
    if is_btrfs_nocow(canonical) {
        return Err("refusing to CoW-reflink Btrfs NOCOW (+C) canonical file".into());
    }
    let canon_hash = full_blake3(canonical).map_err(|e| e.to_string())?;
    let mut deduped = 0usize;
    let mut nocow_skipped = 0usize;
    let mut pinned_skipped = 0usize;

    for dup in duplicates {
        if is_hard_denied_path(dup) || crate::fs::is_network_share_path_deep(dup) {
            continue;
        }
        if find_active_keep_pin(dup, None, now).is_some() {
            pinned_skipped += 1;
            continue;
        }
        let Ok(dm) = std::fs::symlink_metadata(dup) else {
            continue;
        };
        if !dm.is_file()
            || dm.file_type().is_symlink()
            || dm.dev() != expected_dev
            || dm.len() != canon_meta.len()
            || dm.nlink() > 1
        {
            continue;
        }
        if is_btrfs_nocow(dup) {
            nocow_skipped += 1;
            continue;
        }
        if crate::detectors::process::has_open_files_now(dup).unwrap_or(true) {
            continue;
        }
        let Ok(dh) = full_blake3(dup) else {
            continue;
        };
        if dh != canon_hash {
            continue;
        }
        // Re-check Btrfs NOCOW (`+C`) immediately before `cp --reflink=always` so a concurrent
        // `chattr +C` never loses VM/DB nodatacow performance.
        if is_btrfs_nocow(canonical) {
            return Err("refusing to CoW-reflink Btrfs NOCOW (+C) canonical file".into());
        }
        if is_btrfs_nocow(dup) {
            nocow_skipped += 1;
            continue;
        }
        let Some(parent) = dup.parent() else {
            continue;
        };
        let tmp = parent.join(format!(
            ".wsgc-cow-{}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            sanitize_basename(dup)
        ));

        let status = if cfg!(target_os = "macos") {
            std::process::Command::new("/bin/cp")
                .args(["-c", "-p"])
                .arg(canonical)
                .arg(&tmp)
                .status()
        } else {
            std::process::Command::new("cp")
                .args(["--reflink=always", "-p"])
                .arg(canonical)
                .arg(&tmp)
                .status()
        };

        match status {
            Ok(s) if s.success() => {
                if std::fs::rename(&tmp, dup).is_ok() {
                    deduped += 1;
                } else {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
            _ => {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }

    if deduped == 0 && pinned_skipped > 0 && nocow_skipped == 0 {
        return Err(format!(
            "refused to CoW-reflink {} .wsgc-keep pinned duplicate file(s)",
            pinned_skipped
        ));
    }
    if deduped == 0 && nocow_skipped > 0 {
        return Err(format!(
            "refused to CoW-reflink {} Btrfs NOCOW (+C) duplicate file(s)",
            nocow_skipped
        ));
    }
    if nocow_skipped > 0 {
        Ok(format!(
            "CoW-deduplicated {} duplicate file(s) ({} Btrfs NOCOW +C skipped)",
            deduped, nocow_skipped
        ))
    } else {
        Ok(format!("CoW-deduplicated {} duplicate file(s)", deduped))
    }
}

fn partial_blake3(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    const WINDOW: usize = 64 * 1024;
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; WINDOW];

    // Head 64 KiB
    let n = f.read(&mut buf)?;
    hasher.update(&buf[..n]);

    // Middle 64 KiB
    if size > (WINDOW as u64) * 2 {
        let mid = size / 2;
        f.seek(SeekFrom::Start(mid))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);
    }

    // Tail 64 KiB
    if size > WINDOW as u64 {
        f.seek(SeekFrom::Start(size - WINDOW as u64))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);
    }

    Ok(*hasher.finalize().as_bytes())
}

pub fn full_blake3(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Query physical disk offset of byte 0 to detect already-CoW-cloned files on APFS (`F_LOG2PHYS`)
/// and Linux btrfs/xfs (`FS_IOC_FIEMAP`). Returns `None` if unsupported.
fn first_physical_offset(path: &Path) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let f = File::open(path).ok()?;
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
        let f = File::open(path).ok()?;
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

fn build_excludes(extra: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for pat in BUILTIN_DEDUP_EXCLUDES {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    for pat in extra {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    b.build().unwrap_or_else(|_| GlobSet::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_matches_official_test_vectors() {
        let empty_hex = blake3::hash(b"").to_hex().to_string();
        assert_eq!(
            empty_hex,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        let abc_hex = blake3::hash(b"abc").to_hex().to_string();
        assert_eq!(
            abc_hex,
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        let tmp = tempfile::TempDir::new().unwrap();
        let f = tmp.path().join("abc.txt");
        std::fs::write(&f, b"abc").unwrap();
        let digest = full_blake3(&f).unwrap();
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, abc_hex);
    }

    #[test]
    fn dedup_delta_fast_path_hits_depth0_and_depth1_without_age_requirement() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root_dir = tmp.path().join("scan_root");
        let sub_a = root_dir.join("fresh_sub_a");
        let sub_b = root_dir.join("fresh_sub_b");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();

        let payload: Vec<u8> = (0..(1_200 * 1024)).map(|i| ((i * 5 + 1) % 251) as u8).collect();
        std::fs::write(sub_a.join("a.bin"), &payload).unwrap();
        std::fs::write(sub_b.join("b.bin"), &payload).unwrap();

        let state_dir = tmp.path().join("state");
        let cfg = DedupCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![root_dir.clone()],
            min_file_mib: 1,
            max_depth: 4,
            max_files_hashed: 100,
            exclude: Vec::new(),
        };
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };

        // Run 1: cold walk populates depth-0 AND depth-1..=3 rows in `dedup_dir_index`.
        let mut id1 = 1usize;
        let rep1 = collect_with_delta(&cfg, &state_dir, &proc_snap, &[], None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 1);
        assert!(rep1.detail.contains("dir_index_hits=0"));
        assert!(!rep1.detail.contains("delta_hits="));

        // Run 2: kernel delta says entire root is clean -> depth-0 O(1) hit even though files are <2h old!
        let mut id2 = 1usize;
        let always_clean = |_: &Path| true;
        let rep2 = collect_with_delta(
            &cfg,
            &state_dir,
            &proc_snap,
            &[],
            Some(&always_clean),
            &mut id2,
        );
        assert!(rep2.ok);
        assert_eq!(rep2.items.len(), 1);
        assert!(
            rep2.detail.contains("dir_index_hits=1") && rep2.detail.contains("delta_hits=1"),
            "expected depth-0 delta hit, got: {}",
            rep2.detail
        );

        // Run 3: root dirty, sub_a clean, sub_b dirty -> depth-1 delta hit on sub_a even though <2h old!
        let mut id3 = 1usize;
        let sub_a_only_clean = |p: &Path| p == sub_a;
        let rep3 = collect_with_delta(
            &cfg,
            &state_dir,
            &proc_snap,
            &[],
            Some(&sub_a_only_clean),
            &mut id3,
        );
        assert!(rep3.ok);
        assert_eq!(rep3.items.len(), 1);
        assert!(
            rep3.detail.contains("dir_index_hits=1") && rep3.detail.contains("delta_hits=1"),
            "expected depth-1 delta hit on sub_a, got: {}",
            rep3.detail
        );

        // Smoke-check `is_btrfs_nocow` on normal regular file & dir (returns false on non-NOCOW / non-Linux).
        assert!(!is_btrfs_nocow(&sub_a));
        assert!(!is_btrfs_nocow(&sub_a.join("a.bin")));
    }

    #[test]
    fn dedup_report_cache_whole_collector_delta_fast_path_and_live_process_blocking() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root_a = tmp.path().join("root_a");
        let root_b = tmp.path().join("root_b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();

        let payload: Vec<u8> = (0..(1_200 * 1024))
            .map(|i| ((i * 11 + 3) % 251) as u8)
            .collect();
        let file_a = root_a.join("dup_a.bin");
        let file_b = root_b.join("dup_b.bin");
        std::fs::write(&file_a, &payload).unwrap();
        std::fs::write(&file_b, &payload).unwrap();

        let state_dir = tmp.path().join("state");
        let cfg = DedupCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![root_a.clone(), root_b.clone()],
            min_file_mib: 1,
            max_depth: 4,
            max_files_hashed: 100,
            exclude: Vec::new(),
        };
        let idle_proc = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };

        // Run 1: populates `dedup_report_cache`.
        let mut id1 = 1usize;
        let rep1 = collect_with_delta(&cfg, &state_dir, &idle_proc, &[], None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 1);
        assert!(rep1.items[0].eligible);
        assert!(!rep1.detail.contains("report_delta_hit=true"));

        // Run 2: all roots clean -> hits `dedup_report_cache` (`report_delta_hit=true`),
        // emits the exact same duplicate group, AND marks it BLOCKED immediately when
        // `proc_snap` reports an open file on one of the duplicate paths!
        let dup_path = match &rep1.items[0].prune_op {
            CollectorPruneOp::CowDeduplicate { duplicates, .. } => {
                std::fs::canonicalize(&duplicates[0]).unwrap()
            }
            other => panic!("expected CowDeduplicate op, got: {:?}", other),
        };
        let dup_name = dup_path.file_name().unwrap().to_string_lossy().into_owned();
        let mut blocked_proc = idle_proc.clone();
        blocked_proc.proc_active_paths.push(dup_path.clone());
        blocked_proc
            .proc_path_comms
            .push((dup_path, "test_reader".into()));
        let all_clean = |_: &Path| true;
        let mut id2 = 1usize;
        let rep2 = collect_with_delta(
            &cfg,
            &state_dir,
            &blocked_proc,
            &[],
            Some(&all_clean),
            &mut id2,
        );
        assert!(rep2.ok);
        assert!(
            rep2.detail.contains("report_delta_hit=true"),
            "expected whole-collector report_delta_hit=true, got: {}",
            rep2.detail
        );
        assert_eq!(rep2.items.len(), 1);
        assert_eq!(rep2.items[0].size_bytes, rep1.items[0].size_bytes);
        assert_eq!(
            rep2.items[0].reclaimable_bytes,
            rep1.items[0].reclaimable_bytes
        );
        match (&rep1.items[0].prune_op, &rep2.items[0].prune_op) {
            (
                CollectorPruneOp::CowDeduplicate {
                    canonical: c1,
                    duplicates: d1,
                    expected_dev: dev1,
                },
                CollectorPruneOp::CowDeduplicate {
                    canonical: c2,
                    duplicates: d2,
                    expected_dev: dev2,
                },
            ) => {
                assert_eq!(c1, c2);
                assert_eq!(d1, d2);
                assert_eq!(dev1, dev2);
            }
            other => panic!("expected CowDeduplicate ops, got: {:?}", other),
        }
        assert!(
            !rep2.items[0].eligible,
            "dedup_report_cache fast path must still evaluate live proc_snap blocks"
        );
        assert_eq!(rep2.reclaimable_bytes, 0);
        assert!(
            rep2.items[0]
                .block_reasons
                .iter()
                .any(|r| r.contains(&dup_name)),
            "expected block reason mentioning {}, got: {:?}",
            dup_name,
            rep2.items[0].block_reasons
        );

        // Run 3: one root dirty (`root_b` dirty, `root_a` clean) -> misses `dedup_report_cache`
        // and rescans live (picking up a newly added third duplicate in `root_b`)!
        let file_c = root_b.join("dup_c.bin");
        std::fs::write(&file_c, &payload).unwrap();
        let root_a_only_clean = |p: &Path| p == root_a;
        let mut id3 = 1usize;
        let rep3 = collect_with_delta(
            &cfg,
            &state_dir,
            &idle_proc,
            &[],
            Some(&root_a_only_clean),
            &mut id3,
        );
        assert!(rep3.ok);
        assert!(
            !rep3.detail.contains("report_delta_hit=true"),
            "dirty root must bypass dedup_report_cache, got: {}",
            rep3.detail
        );
        assert_eq!(rep3.items.len(), 1);
        assert_eq!(rep3.items[0].size_bytes, (payload.len() as u64) * 3);
        assert_eq!(rep3.items[0].reclaimable_bytes, (payload.len() as u64) * 2);
    }

    #[test]
    fn hash_cache_prune_stale_is_throttled_to_once_per_hour() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cache = HashCache::open(tmp.path()).unwrap();
        let base_ts: i64 = 1_800_000_000;

        // Seed stale entries in all three tables.
        cache
            .conn
            .execute(
                "INSERT INTO dedup_dir_index (dir_path, dev, top_mtime, top_ctime, min_bytes, max_depth, cached_at, files_json)
                 VALUES ('/tmp/stale_dir_1', 1, 10, 10, 1024, 3, ?1, '[]')",
                params![base_ts - 10 * 86_400],
            )
            .unwrap();
        cache.put_report_cache(
            "old_key",
            "h",
            "s",
            base_ts - 10 * 86_400,
            0,
            0,
            "[]",
        );

        // First call prunes immediately and records `last_prune_at`.
        cache.prune_stale(base_ts);
        let c1: i64 = cache
            .conn
            .query_row("SELECT COUNT(*) FROM dedup_dir_index", [], |r| r.get(0))
            .unwrap();
        assert_eq!(c1, 0);
        assert!(cache.get_report_cache("old_key").is_none());

        // Insert another stale row and call prune_stale 10 minutes later (< 3600s) -> skipped!
        cache
            .conn
            .execute(
                "INSERT INTO dedup_dir_index (dir_path, dev, top_mtime, top_ctime, min_bytes, max_depth, cached_at, files_json)
                 VALUES ('/tmp/stale_dir_2', 1, 10, 10, 1024, 3, ?1, '[]')",
                params![base_ts - 10 * 86_400],
            )
            .unwrap();
        cache.prune_stale(base_ts + 600);
        let c2: i64 = cache
            .conn
            .query_row("SELECT COUNT(*) FROM dedup_dir_index", [], |r| r.get(0))
            .unwrap();
        assert_eq!(c2, 1, "throttled prune_stale within 1h must not execute DELETE");

        // Call prune_stale at +3600s -> runs and deletes stale_dir_2!
        cache.prune_stale(base_ts + 3_600);
        let c3: i64 = cache
            .conn
            .query_row("SELECT COUNT(*) FROM dedup_dir_index", [], |r| r.get(0))
            .unwrap();
        assert_eq!(c3, 0, "prune_stale after >= 3600s must delete stale rows");
    }

    #[test]
    fn dedup_supports_4_mib_threshold_and_reuses_clean_root_listing_when_sibling_root_is_dirty() {
        let tmp = tempfile::TempDir::new().unwrap();
        let clean_root = tmp.path().join("srv_share");
        let dirty_root = tmp.path().join("dev_dir");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&clean_root).unwrap();
        std::fs::create_dir_all(&dirty_root).unwrap();

        // 3 MiB duplicate pair -> MUST be skipped when `min_file_mib = 4`.
        let small_payload: Vec<u8> = (0..(3 * 1024 * 1024))
            .map(|i| ((i * 3 + 7) % 251) as u8)
            .collect();
        std::fs::write(clean_root.join("small_a.bin"), &small_payload).unwrap();
        std::fs::write(dirty_root.join("small_b.bin"), &small_payload).unwrap();

        // 4 MiB unique file in `clean_root` (no duplicate yet on Run 1) + 4 MiB duplicate pair.
        let payload_4m_a: Vec<u8> = (0..(4 * 1024 * 1024))
            .map(|i| ((i * 13 + 5) % 251) as u8)
            .collect();
        let payload_4m_b: Vec<u8> = (0..(4 * 1024 * 1024))
            .map(|i| ((i * 17 + 9) % 241) as u8)
            .collect();
        std::fs::write(clean_root.join("asset_a.bin"), &payload_4m_a).unwrap();
        std::fs::write(clean_root.join("pair_1.bin"), &payload_4m_b).unwrap();
        std::fs::write(clean_root.join("pair_2.bin"), &payload_4m_b).unwrap();

        let cfg = DedupCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![clean_root.clone(), dirty_root.clone()],
            min_file_mib: 4,
            max_depth: 5,
            max_files_hashed: 200,
            exclude: Vec::new(),
        };
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };

        // Run 1 (cold): detects ONLY the 4 MiB pair (skips 3 MiB files!) and caches `clean_root`
        // (including `asset_a.bin`, `nlink`, `nocow`) into `dedup_dir_index`.
        let mut id1 = 1usize;
        let rep1 = collect_with_delta(&cfg, &state_dir, &proc_snap, &[], None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 1);
        assert_eq!(rep1.items[0].reclaimable_bytes, 4 * 1024 * 1024);

        // Now add a 4 MiB copy of `asset_a.bin` into `dirty_root`, AND sneak an unannounced 4 MiB
        // third copy into `clean_root` while telling `clean_fn` that `clean_root` is clean:
        // proves `clean_root` is served directly from `dedup_dir_index` (ZERO walk of `clean_root`!)
        // while STILL catching the new cross-root 4 MiB duplicate between cached `clean_root` and
        // live-walked `dirty_root`!
        std::fs::write(dirty_root.join("asset_a_copy.bin"), &payload_4m_a).unwrap();
        std::fs::write(clean_root.join("unannounced_pair_3.bin"), &payload_4m_b).unwrap();

        let only_clean_root_clean = |p: &Path| p == clean_root || p.starts_with(&clean_root);
        let mut id2 = 1usize;
        let rep2 = collect_with_delta(
            &cfg,
            &state_dir,
            &proc_snap,
            &[],
            Some(&only_clean_root_clean),
            &mut id2,
        );
        assert!(rep2.ok);
        assert!(
            !rep2.detail.contains("report_delta_hit=true"),
            "dirty sibling root must bypass whole-report cache, got: {}",
            rep2.detail
        );
        assert!(
            rep2.detail.contains("dir_index_hits=1") && rep2.detail.contains("delta_hits=1"),
            "expected clean_root depth-0 reuse from dedup_dir_index, got: {}",
            rep2.detail
        );
        // 2 duplicate groups: pair_1+pair_2 (2x, NOT 3x -> proves clean_root was NOT re-walked!)
        // AND asset_a+asset_a_copy (cross-root match between cached clean_root and dirty_root!).
        assert_eq!(rep2.items.len(), 2, "unexpected groups: {:?}", rep2.items);
        for item in &rep2.items {
            assert_eq!(item.size_bytes, 8 * 1024 * 1024);
            assert_eq!(item.reclaimable_bytes, 4 * 1024 * 1024);
        }
    }

    #[test]
    fn dedup_skips_files_in_wsgc_keep_pinned_directories_and_report_cache() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root_dir = tmp.path().join("dedup_root");
        let sub_a = root_dir.join("dir_a");
        let sub_b = root_dir.join("dir_b");
        let sub_c = root_dir.join("dir_c/nested");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        std::fs::create_dir_all(&sub_c).unwrap();

        let payload: Vec<u8> = (0..(1_200 * 1024))
            .map(|i| ((i * 7 + 5) % 251) as u8)
            .collect();
        std::fs::write(sub_a.join("blob.bin"), &payload).unwrap();
        std::fs::write(sub_b.join("blob.bin"), &payload).unwrap();
        std::fs::write(sub_c.join("blob.bin"), &payload).unwrap();

        // Pin `dir_c` (ancestor of `dir_c/nested/blob.bin`) before initial scan.
        std::fs::write(
            root_dir.join("dir_c").join(crate::detectors::keep_marker::KEEP_MARKER_FILENAME),
            "reason = \"golden dataset\"\n",
        )
        .unwrap();

        let state_dir = tmp.path().join("state");
        let cfg = DedupCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![root_dir.clone()],
            min_file_mib: 1,
            max_depth: 5,
            max_files_hashed: 100,
            exclude: Vec::new(),
        };
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };

        // Run 1: dir_c is skipped, leaving only dir_a + dir_b (2 copies, 1 reclaimable).
        let mut id1 = 1usize;
        let rep1 = collect_with_delta(&cfg, &state_dir, &proc_snap, &[], None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 1);
        assert_eq!(rep1.items[0].reclaimable_bytes, payload.len() as u64);

        // Pin `dir_b` after report cache was populated; whole-report fast path MUST still skip it!
        std::fs::write(
            sub_b.join(crate::detectors::keep_marker::KEEP_MARKER_FILENAME),
            "reason = \"late pin\"\n",
        )
        .unwrap();
        let always_clean = |_: &Path| true;
        let mut id2 = 1usize;
        let rep2 = collect_with_delta(
            &cfg,
            &state_dir,
            &proc_snap,
            &[],
            Some(&always_clean),
            &mut id2,
        );
        assert!(rep2.ok);
        assert!(
            rep2.items.is_empty(),
            "only 1 unpinned copy remains after pinning dir_b; expected 0 dedup groups, got: {:?}",
            rep2.items
        );
        assert_eq!(rep2.reclaimable_bytes, 0);
    }

    #[test]
    fn dedup_never_replaces_hardlinked_files_and_keeps_hardlink_intact() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("hl");
        std::fs::create_dir_all(&root).unwrap();
        let payload: Vec<u8> = (0..(1_200 * 1024))
            .map(|i| ((i * 13 + 3) % 251) as u8)
            .collect();
        let a = root.join("a.bin");
        let a_hl = root.join("a_hardlink.bin");
        let b = root.join("b.bin");
        std::fs::write(&a, &payload).unwrap();
        std::fs::hard_link(&a, &a_hl).unwrap();
        std::fs::write(&b, &payload).unwrap();

        let dev = std::fs::symlink_metadata(&a).unwrap().dev();
        let a_ino_before = std::fs::symlink_metadata(&a).unwrap().ino();
        let hl_ino_before = std::fs::symlink_metadata(&a_hl).unwrap().ino();
        assert_eq!(a_ino_before, hl_ino_before);

        // cow_deduplicate_group MUST refuse to overwrite hardlinked path `a_hl` even if passed as duplicate!
        let _ = cow_deduplicate_group(&b, std::slice::from_ref(&a_hl), dev).unwrap();
        let hl_meta_after = std::fs::symlink_metadata(&a_hl).unwrap();
        assert_eq!(
            hl_meta_after.ino(),
            a_ino_before,
            "hardlinked file inode must NOT be severed by cow_deduplicate_group"
        );
        assert_eq!(hl_meta_after.nlink(), 2);

        // And collect_with_delta chooses the hardlinked copy as canonical, only targeting unlinked `b.bin`!
        let state_dir = tmp.path().join("state");
        let cfg = DedupCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Prune,
            dirs: vec![root],
            min_file_mib: 1,
            max_depth: 3,
            max_files_hashed: 100,
            exclude: Vec::new(),
        };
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
        let rep = collect_with_delta(&cfg, &state_dir, &proc_snap, &[], None, &mut id);
        assert_eq!(rep.items.len(), 1);
        match &rep.items[0].prune_op {
            CollectorPruneOp::CowDeduplicate { duplicates, .. } => {
                assert_eq!(duplicates, &[b]);
            }
            other => panic!("expected CowDeduplicate, got {:?}", other),
        }
    }
}

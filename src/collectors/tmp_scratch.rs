use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::TmpScratchCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path,
    measure_directory_cached_with_delta, measure_directory_serial, sanitize_basename,
};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use jwalk::rayon::prelude::*;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Built-in non-overridable temp entry excludes (system sockets, nix builds,
/// ssh/gpg/tmux agents, and APFS code_sign_clone directories whose logical size
/// reflects shared clonefile blocks rather than physical disk usage).
const BUILTIN_TMP_EXCLUDES: &[&str] = &[
    ".X11-unix",
    ".ICE-unix",
    ".font-unix",
    "systemd-private-*",
    "ssh-*",
    "tmux-*",
    "gpg-*",
    "nix-build-*",
    "com.apple.*",
    "*.code_sign_clone*",
    "com.google.Chrome.code_sign_clone*",
    ".wsgc-*",
    "wsgc.*",
];

/// Stat-stability tier (10 minutes) before cached temp directory measurements are served
/// without re-walking disk (still validated by `(dev, top_mtime, top_ctime)`, and `prune`
/// always performs live pre-delete FD/mtime/process checks).
const TMP_SCAN_STABLE_SECS: i64 = 600;

/// Minimum size (512 MiB) for flagging user home scratch directories (`~/tmp`, `~/temp`).
const USER_HOME_TMP_MIN_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum cache TTL (24 hours) for entries in `<state_dir>/tmp_cache.sqlite`.
const TMP_CACHE_TTL_SECS: i64 = 24 * 3_600;

/// Large directories (`>= min_bytes`) are always re-verified live if idle for less than 24 hours.
const TMP_CACHE_LARGE_REVERIFY_IDLE_SECS: i64 = 24 * 3_600;

/// Prune stale cache rows older than 7 days.
const TMP_CACHE_PRUNE_SECS: i64 = 7 * 86_400;

/// Key inside `tmp_meta` tracking the last time `TmpDirCache::prune_stale` ran.
const TMP_META_LAST_PRUNE_KEY: &str = "last_prune_at";

/// Minimum interval (1 hour) between `TmpDirCache` stale-row prune write transactions.
const TMP_CACHE_PRUNE_INTERVAL_SECS: i64 = 3_600;

/// Maximum cache TTL (6 hours) for kernel-clean whole-root snapshots in `tmp_root_snapshots`.
const TMP_ROOT_SNAPSHOT_TTL_SECS: i64 = 6 * 3_600;

/// Maximum number of dirty immediate children under a clean temp root before Fast Path A2
/// falls back to the normal bulk scan.
const TMP_PARTIAL_DELTA_MAX_DIRTY_CHILDREN: usize = 256;

#[derive(Debug, Clone, Copy)]
struct CachedTmpDirRow {
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    size_bytes: u64,
    newest_mtime: i64,
    cached_at: i64,
}

struct TmpDirUpsertRow {
    path: String,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    size_bytes: u64,
    newest_mtime: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedTmpRootItem {
    path: String,
    name: String,
    is_dir: bool,
    size_bytes: u64,
    newest_mtime: i64,
}

struct TmpRootSnapshotRow {
    dev: u64,
    min_bytes: u64,
    idle_hours: u64,
    cached_at: i64,
    tiny_idle_count: usize,
    tiny_idle_bytes: u64,
    items_json: String,
    top_mtime: i64,
    top_ctime: i64,
    fresh_small_bytes: u64,
    other_user_count: usize,
    other_user_bytes: u64,
}

struct TmpRootSnapshotUpsert {
    root_path: String,
    dev: u64,
    min_bytes: u64,
    idle_hours: u64,
    tiny_idle_count: usize,
    tiny_idle_bytes: u64,
    items_json: String,
    top_mtime: i64,
    top_ctime: i64,
    fresh_small_bytes: u64,
    other_user_count: usize,
    other_user_bytes: u64,
}

struct NonEmptyDirCand {
    path: PathBuf,
    name: String,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    dir_entry_count: Option<u32>,
}

struct TmpDirCache {
    conn: Connection,
}

impl TmpDirCache {
    fn open(state_dir: &Path) -> Option<Self> {
        std::fs::create_dir_all(state_dir).ok()?;
        let db_path = state_dir.join("tmp_cache.sqlite");
        let conn = Connection::open(db_path).ok()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 3000;
             CREATE TABLE IF NOT EXISTS tmp_dir_sizes (
                 path TEXT PRIMARY KEY,
                 dev INTEGER NOT NULL,
                 top_mtime INTEGER NOT NULL,
                 top_ctime INTEGER NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 newest_mtime INTEGER NOT NULL,
                 cached_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tmp_root_snapshots (
                 root_path TEXT PRIMARY KEY,
                 dev INTEGER NOT NULL,
                 min_bytes INTEGER NOT NULL,
                 idle_hours INTEGER NOT NULL,
                 cached_at INTEGER NOT NULL,
                 tiny_idle_count INTEGER NOT NULL,
                 tiny_idle_bytes INTEGER NOT NULL,
                 items_json TEXT NOT NULL,
                 top_mtime INTEGER NOT NULL DEFAULT 0,
                 top_ctime INTEGER NOT NULL DEFAULT 0,
                 fresh_small_bytes INTEGER NOT NULL DEFAULT 0,
                 other_user_count INTEGER NOT NULL DEFAULT 0,
                 other_user_bytes INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS tmp_meta (
                 k TEXT PRIMARY KEY,
                 v INTEGER NOT NULL
             );",
        )
        .ok()?;
        // Safe idempotent migration for pre-existing `tmp_cache.sqlite` databases.
        let mut existing_cols: HashSet<String> = HashSet::new();
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(tmp_root_snapshots)")
            && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1))
        {
            for col in rows.flatten() {
                existing_cols.insert(col);
            }
        }
        for (col, alter_sql) in [
            (
                "top_mtime",
                "ALTER TABLE tmp_root_snapshots ADD COLUMN top_mtime INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "top_ctime",
                "ALTER TABLE tmp_root_snapshots ADD COLUMN top_ctime INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "fresh_small_bytes",
                "ALTER TABLE tmp_root_snapshots ADD COLUMN fresh_small_bytes INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "other_user_count",
                "ALTER TABLE tmp_root_snapshots ADD COLUMN other_user_count INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "other_user_bytes",
                "ALTER TABLE tmp_root_snapshots ADD COLUMN other_user_bytes INTEGER NOT NULL DEFAULT 0",
            ),
        ] {
            if !existing_cols.contains(col) {
                conn.execute(alter_sql, []).ok()?;
            }
        }
        Some(Self { conn })
    }

    fn get_root_snapshot(&self, root_path: &str) -> Option<TmpRootSnapshotRow> {
        self.conn
            .query_row(
                "SELECT dev, min_bytes, idle_hours, cached_at, tiny_idle_count, tiny_idle_bytes,
                        items_json, top_mtime, top_ctime, fresh_small_bytes, other_user_count, other_user_bytes
                 FROM tmp_root_snapshots
                 WHERE root_path = ?1",
                params![root_path],
                |r| {
                    Ok(TmpRootSnapshotRow {
                        dev: r.get::<_, i64>(0)? as u64,
                        min_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                        idle_hours: r.get::<_, i64>(2)?.max(0) as u64,
                        cached_at: r.get(3)?,
                        tiny_idle_count: r.get::<_, i64>(4)?.max(0) as usize,
                        tiny_idle_bytes: r.get::<_, i64>(5)?.max(0) as u64,
                        items_json: r.get(6)?,
                        top_mtime: r.get(7)?,
                        top_ctime: r.get(8)?,
                        fresh_small_bytes: r.get::<_, i64>(9)?.max(0) as u64,
                        other_user_count: r.get::<_, i64>(10)?.max(0) as usize,
                        other_user_bytes: r.get::<_, i64>(11)?.max(0) as u64,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Load all non-expired cached rows (`0 <= now_ts - cached_at <= 24h`) in ONE single read query.
    fn load_valid(&self, now_ts: i64) -> HashMap<String, CachedTmpDirRow> {
        let min_cached_at = now_ts.saturating_sub(TMP_CACHE_TTL_SECS);
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT path, dev, top_mtime, top_ctime, size_bytes, newest_mtime, cached_at
             FROM tmp_dir_sizes
             WHERE cached_at >= ?1 AND cached_at <= ?2",
        ) else {
            return HashMap::new();
        };
        let Ok(rows) = stmt.query_map(params![min_cached_at, now_ts], |r| {
            let path: String = r.get(0)?;
            let dev = r.get::<_, i64>(1)? as u64;
            let top_mtime: i64 = r.get(2)?;
            let top_ctime: i64 = r.get(3)?;
            let size_bytes = r.get::<_, i64>(4)?.max(0) as u64;
            let newest_mtime: i64 = r.get(5)?;
            let cached_at: i64 = r.get(6)?;
            Ok((
                path,
                CachedTmpDirRow {
                    dev,
                    top_mtime,
                    top_ctime,
                    size_bytes,
                    newest_mtime,
                    cached_at,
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

    fn should_prune(&self, now_ts: i64) -> bool {
        let last_prune: Option<i64> = self
            .conn
            .query_row(
                "SELECT v FROM tmp_meta WHERE k = ?1",
                params![TMP_META_LAST_PRUNE_KEY],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        !matches!(
            last_prune,
            Some(ts) if ts > 0 && now_ts.saturating_sub(ts) < TMP_CACHE_PRUNE_INTERVAL_SECS
        )
    }

    /// Prune stale rows older than 7 days, throttled to once per hour via `tmp_meta`
    /// so clean Fast Path A scans execute zero SQLite write transactions.
    fn prune_stale(&mut self, now_ts: i64) {
        if !self.should_prune(now_ts) {
            return;
        }
        let prune_cutoff = now_ts.saturating_sub(TMP_CACHE_PRUNE_SECS);
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        let _ = tx.execute(
            "DELETE FROM tmp_dir_sizes WHERE cached_at < ?1",
            params![prune_cutoff],
        );
        let _ = tx.execute(
            "DELETE FROM tmp_root_snapshots WHERE cached_at < ?1",
            params![prune_cutoff],
        );
        let _ = tx.execute(
            "INSERT INTO tmp_meta (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![TMP_META_LAST_PRUNE_KEY, now_ts],
        );
        let _ = tx.commit();
    }

    /// Batch-upsert all newly measured dirs and root snapshots, and (at most once per hour)
    /// prune rows older than 7 days in ONE single `BEGIN IMMEDIATE ... COMMIT` transaction.
    fn upsert_batch_and_prune(
        &mut self,
        rows: &[TmpDirUpsertRow],
        root_snapshots: &[TmpRootSnapshotUpsert],
        now_ts: i64,
    ) {
        if rows.is_empty() && root_snapshots.is_empty() {
            self.prune_stale(now_ts);
            return;
        }
        let do_prune = self.should_prune(now_ts);
        let prune_cutoff = now_ts.saturating_sub(TMP_CACHE_PRUNE_SECS);
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if !rows.is_empty()
            && let Ok(mut stmt) = tx.prepare_cached(
                "INSERT INTO tmp_dir_sizes (
                     path, dev, top_mtime, top_ctime, size_bytes, newest_mtime, cached_at
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(path) DO UPDATE SET
                     dev = excluded.dev,
                     top_mtime = excluded.top_mtime,
                     top_ctime = excluded.top_ctime,
                     size_bytes = excluded.size_bytes,
                     newest_mtime = excluded.newest_mtime,
                     cached_at = excluded.cached_at",
            )
        {
            for r in rows {
                let _ = stmt.execute(params![
                    &r.path,
                    r.dev as i64,
                    r.top_mtime,
                    r.top_ctime,
                    r.size_bytes as i64,
                    r.newest_mtime,
                    now_ts,
                ]);
            }
        }
        if !root_snapshots.is_empty()
            && let Ok(mut stmt) = tx.prepare_cached(
                "INSERT INTO tmp_root_snapshots (
                     root_path, dev, min_bytes, idle_hours, cached_at,
                     tiny_idle_count, tiny_idle_bytes, items_json, top_mtime, top_ctime,
                     fresh_small_bytes, other_user_count, other_user_bytes
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(root_path) DO UPDATE SET
                     dev = excluded.dev,
                     min_bytes = excluded.min_bytes,
                     idle_hours = excluded.idle_hours,
                     cached_at = excluded.cached_at,
                     tiny_idle_count = excluded.tiny_idle_count,
                     tiny_idle_bytes = excluded.tiny_idle_bytes,
                     items_json = excluded.items_json,
                     top_mtime = excluded.top_mtime,
                     top_ctime = excluded.top_ctime,
                     fresh_small_bytes = excluded.fresh_small_bytes,
                     other_user_count = excluded.other_user_count,
                     other_user_bytes = excluded.other_user_bytes",
            )
        {
            for snap in root_snapshots {
                let _ = stmt.execute(params![
                    &snap.root_path,
                    snap.dev as i64,
                    snap.min_bytes as i64,
                    snap.idle_hours as i64,
                    now_ts,
                    snap.tiny_idle_count as i64,
                    snap.tiny_idle_bytes as i64,
                    &snap.items_json,
                    snap.top_mtime,
                    snap.top_ctime,
                    snap.fresh_small_bytes as i64,
                    snap.other_user_count as i64,
                    snap.other_user_bytes as i64,
                ]);
            }
        }
        if do_prune {
            let _ = tx.execute(
                "DELETE FROM tmp_dir_sizes WHERE cached_at < ?1",
                params![prune_cutoff],
            );
            let _ = tx.execute(
                "DELETE FROM tmp_root_snapshots WHERE cached_at < ?1",
                params![prune_cutoff],
            );
            let _ = tx.execute(
                "INSERT INTO tmp_meta (k, v) VALUES (?1, ?2)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![TMP_META_LAST_PRUNE_KEY, now_ts],
            );
        }
        let _ = tx.commit();
    }
}

fn is_tmp_root_snapshot_hit(
    snap: &TmpRootSnapshotRow,
    expected_dev: u64,
    min_bytes: u64,
    idle_hours: u64,
    now_ts: i64,
) -> bool {
    if snap.dev != expected_dev || snap.min_bytes != min_bytes || snap.idle_hours != idle_hours {
        return false;
    }
    let Some(cache_age) = now_ts.checked_sub(snap.cached_at) else {
        return false;
    };
    (0..=TMP_ROOT_SNAPSHOT_TTL_SECS).contains(&cache_age)
}

fn is_tmp_delta_subdir_hit(row: &CachedTmpDirRow, expected_dev: u64, now_ts: i64) -> bool {
    if row.dev != expected_dev {
        return false;
    }
    let Some(cache_age) = now_ts.checked_sub(row.cached_at) else {
        return false;
    };
    (0..=TMP_CACHE_TTL_SECS).contains(&cache_age)
}

fn is_tmp_cache_hit(
    row: &CachedTmpDirRow,
    cand: &NonEmptyDirCand,
    now_ts: i64,
    min_bytes: u64,
) -> bool {
    if row.dev != cand.dev || row.top_mtime != cand.top_mtime || row.top_ctime != cand.top_ctime {
        return false;
    }
    let Some(cache_age) = now_ts.checked_sub(row.cached_at) else {
        return false;
    };
    if !(0..=TMP_CACHE_TTL_SECS).contains(&cache_age) {
        return false;
    }
    let Some(idle_secs) = now_ts.checked_sub(row.newest_mtime) else {
        return false;
    };
    if idle_secs < TMP_SCAN_STABLE_SECS {
        return false;
    }
    // Cache hit directly for `< min_bytes` dirs (all 75k-200k tiny temp dirs);
    // re-verify `>= min_bytes` dirs live if idle < 24h!
    if row.size_bytes >= min_bytes && idle_secs < TMP_CACHE_LARGE_REVERIFY_IDLE_SECS {
        return false;
    }
    true
}

/// Super-fast 1-level macOS helper for small leaf temp dirs (`dir_entry_count <= Some(8)`):
/// calls `fast_list_dir_entries` ONCE; if all children are regular files on `expected_dev`
/// (no subdirs, no symlinks, no mountpoints), sums sizes & max mtime in ~1 syscall with zero
/// `jwalk`/`BTreeMap`/`HashMap` allocations. Returns `None` to fall back to `measure_directory_serial`.
#[cfg(target_os = "macos")]
fn measure_tmp_dir_fast_leaf(
    path: &Path,
    expected_dev: u64,
    root_mtime: i64,
    dir_entry_count: Option<u32>,
) -> Option<(u64, i64)> {
    let count = dir_entry_count?;
    if count == 0 || count > 8 {
        return None;
    }
    let entries = crate::fs::fast_list_dir_entries(path).ok()?;
    let mut total_bytes = 0u64;
    let mut newest_mtime = root_mtime;
    for e in entries {
        if e.is_mountpoint {
            return None;
        }
        match e.file_type {
            crate::fs::FastFileType::File => {
                let dev = e.dev?;
                if dev != expected_dev {
                    return None;
                }
                let len = e.data_length?;
                let alloc = e.alloc_size.unwrap_or(0);
                let b = if alloc > 0 && alloc < len { alloc } else { len };
                total_bytes = total_bytes.saturating_add(b);
                if e.mtime_secs > newest_mtime {
                    newest_mtime = e.mtime_secs;
                }
            }
            _ => return None,
        }
    }
    Some((total_bytes, newest_mtime))
}

fn measure_non_empty_tmp_dir(cand: NonEmptyDirCand) -> Option<(NonEmptyDirCand, u64, i64)> {
    #[cfg(target_os = "macos")]
    if let Some((size_bytes, newest_mtime)) =
        measure_tmp_dir_fast_leaf(&cand.path, cand.dev, cand.top_mtime, cand.dir_entry_count)
    {
        return Some((cand, size_bytes, newest_mtime));
    }

    let stats = measure_directory_serial(&cand.path, cand.dev).ok()?;
    Some((cand, stats.total_bytes, stats.newest_mtime_secs))
}

pub fn collect(
    cfg: &TmpScratchCollectorConfig,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, None, now, t3_snap, proc_snap, None, next_id)
}

pub fn collect_with_state_dir(
    cfg: &TmpScratchCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, state_dir, now, t3_snap, proc_snap, None, next_id)
}

/// Kernel-delta-aware temp/scratch collector.
///
/// - **Fast path A (whole temp root clean)**: when `is_subtree_clean(&resolved_dir)` is `true`
///   and `tmp_root_snapshots` has a fresh snapshot (`<= 6h`, matching `dev`, `min_bytes`,
///   `idle_hours`), skips enumerating all temp entries, verifies existence and live
///   age/process/t3 blocks on ONLY the cached large items, and re-emits `tmp_inode_bloat` if
///   applicable.
/// - **Fast path B (temp root dirty)**: when enumerating entries, reuses cached
///   `(size_bytes, newest_mtime)` directly for any non-empty subdir where
///   `is_subtree_clean(&p)` is `true` and `tmp_dir_sizes` has a valid `<= 24h` row on `dev`,
///   eliminating per-subdir `symlink_metadata()` syscalls.
pub fn collect_with_delta(
    cfg: &TmpScratchCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    is_subtree_clean: Option<&(dyn Fn(&Path) -> bool + Sync)>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_inner(
        cfg,
        state_dir,
        None,
        now,
        t3_snap,
        proc_snap,
        is_subtree_clean,
        None,
        next_id,
    )
}

/// Kernel-delta-aware temp/scratch collector accepting the full `FsChangeDelta`.
///
/// Enables all three delta fast paths:
/// - **Fast path A (whole temp root clean)**: skips enumerating all temp entries completely.
/// - **Fast path A2 (root dir itself clean, <=256 dirty immediate children)**: re-measures ONLY
///   the dirty immediate children under `resolved_dir`, patches `tmp_root_snapshots`, and skips
///   enumerating hundreds of thousands of clean siblings in `$TMPDIR`.
/// - **Fast path B (root dir itself dirty)**: bulk-enumerates root and reuses cached clean subdirs.
pub fn collect_with_fs_delta(
    cfg: &TmpScratchCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    delta: Option<&crate::fs::fsevents::FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_fs_delta_in_home(cfg, state_dir, None, now, t3_snap, proc_snap, delta, next_id)
}

/// Hermetic variant of `collect_with_fs_delta` resolving `~/tmp` and `~/temp` relative to
/// `home_override` when provided (for deterministic unit tests).
#[allow(clippy::too_many_arguments)]
pub fn collect_with_fs_delta_in_home(
    cfg: &TmpScratchCollectorConfig,
    state_dir: Option<&Path>,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    delta: Option<&crate::fs::fsevents::FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    if let Some(d) = delta.filter(|d| d.available) {
        let clean_fn = |p: &Path| d.is_subtree_clean(p) && !d.requires_meta_check_for(p);
        collect_inner(
            cfg,
            state_dir,
            home_override,
            now,
            t3_snap,
            proc_snap,
            Some(&clean_fn),
            Some(d),
            next_id,
        )
    } else {
        collect_inner(
            cfg,
            state_dir,
            home_override,
            now,
            t3_snap,
            proc_snap,
            None,
            None,
            next_id,
        )
    }
}

struct PartialDirtyChildOutcome {
    path_key: String,
    item: Option<CachedTmpRootItem>,
    dir_upsert: Option<TmpDirUpsertRow>,
    measured_dir: bool,
}

fn collect_dirty_immediate_children(
    resolved_dir: &Path,
    delta: &crate::fs::fsevents::FsChangeDelta,
) -> Vec<PathBuf> {
    let norm_root = crate::fs::fsevents::normalize_event_path(resolved_dir);
    let mut seen: HashSet<std::ffi::OsString> = HashSet::new();
    let mut children: Vec<PathBuf> = Vec::new();

    for dp in delta
        .dirty_dirs
        .iter()
        .chain(delta.must_rescan_subtrees.iter())
    {
        let norm_dp = crate::fs::fsevents::normalize_event_path(dp);
        if let Ok(rel) = norm_dp.strip_prefix(&norm_root)
            && let Some(std::path::Component::Normal(first)) = rel.components().next()
            && seen.insert(first.to_os_string())
        {
            children.push(resolved_dir.join(first));
        }
    }

    children.sort();
    children
}

const TMP_SMALL_STALE_AGG_MIN_COUNT: usize = 10;
const TMP_SMALL_STALE_AGG_MIN_BYTES: u64 = 64 * 1024 * 1024;
const TMP_SMALL_STALE_AGG_HIGH_COUNT: usize = 500;

fn emit_small_stale_or_inode_bloat(
    tiny_idle_count: usize,
    tiny_idle_bytes: u64,
    dir: &Path,
    resolved_dir: &Path,
    min_bytes: u64,
    cfg: &TmpScratchCollectorConfig,
    items: &mut Vec<CollectorItem>,
) {
    if tiny_idle_count >= 10_000 {
        items.push(CollectorItem {
            id: String::new(),
            collector: "tmp_scratch".into(),
            kind: "tmp_inode_bloat".into(),
            label: format!(
                "{}: {} stale small entries (>{}h idle, inode bloat)",
                short_tmp_prefix(dir),
                tiny_idle_count,
                cfg.idle_hours
            ),
            path: Some(resolved_dir.to_path_buf()),
            size_bytes: tiny_idle_bytes,
            reclaimable_bytes: tiny_idle_bytes,
            idle_hours: Some(cfg.idle_hours as f64),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: bulk inode bloat; prune aged temp entries safely with `wsgc prune-tmp-inodes`"
                    .into(),
            ],
        });
    } else if (tiny_idle_count >= TMP_SMALL_STALE_AGG_MIN_COUNT && tiny_idle_bytes >= min_bytes)
        || tiny_idle_bytes >= TMP_SMALL_STALE_AGG_MIN_BYTES
        || tiny_idle_count >= TMP_SMALL_STALE_AGG_HIGH_COUNT
    {
        items.push(CollectorItem {
            id: String::new(),
            collector: "tmp_scratch".into(),
            kind: "tmp_small_stale_aggregate".into(),
            label: format!(
                "{}: {} stale small entries ({}, >{}h idle)",
                short_tmp_prefix(dir),
                tiny_idle_count,
                crate::planner::explain::format_bytes(tiny_idle_bytes),
                cfg.idle_hours
            ),
            path: Some(resolved_dir.to_path_buf()),
            size_bytes: tiny_idle_bytes,
            reclaimable_bytes: tiny_idle_bytes,
            idle_hours: Some(cfg.idle_hours as f64),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: stale small temp entries aggregate; prune safely with `wsgc prune-tmp-inodes`"
                    .into(),
            ],
        });
    }
}

/// Pre-collect active process / T3 paths strictly inside `resolved_dir` once per root so
/// small-entry idle aggregation skips live-used entries in O(1) without calling `canonicalize`
/// on every tiny temp entry.
fn collect_active_paths_under_root(
    resolved_dir: &Path,
    proc_snap: &ProcessSnapshot,
    t3_snap: &T3Snapshot,
) -> Vec<PathBuf> {
    let mut active = Vec::new();
    for p in proc_snap
        .tmux_paths
        .iter()
        .chain(proc_snap.docker_mounts.iter())
        .chain(proc_snap.proc_active_paths.iter())
        .chain(proc_snap.proc_path_comms.iter().map(|(p, _)| p))
    {
        if p.starts_with(resolved_dir) {
            active.push(p.clone());
        }
    }
    if t3_snap.enabled {
        for p in t3_snap
            .project_roots
            .iter()
            .chain(t3_snap.tracked_folders.iter())
            .chain(t3_snap.scheduled_task_paths.iter())
        {
            if p.starts_with(resolved_dir) {
                active.push(p.clone());
            }
        }
        for th in &t3_snap.threads {
            if let Some(ref wt) = th.worktree_path
                && wt.starts_with(resolved_dir)
            {
                active.push(wt.clone());
            }
        }
    }
    active
}

fn format_soon_eligible(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if (bytes as f64) >= GIB {
        format!("{:.1} GiB", (bytes as f64) / GIB)
    } else {
        crate::planner::explain::format_bytes(bytes)
    }
}

fn format_tmp_accounting_suffix(
    soon_eligible_bytes: u64,
    idle_hours: u64,
    fresh_small_bytes: u64,
    other_user_count: usize,
    other_user_bytes: u64,
) -> String {
    let mut suffix = String::new();
    if soon_eligible_bytes > 0 {
        suffix.push_str(&format!(
            ", soon_eligible={} (24h..{}h)",
            format_soon_eligible(soon_eligible_bytes),
            idle_hours
        ));
    }
    if fresh_small_bytes > 0 {
        suffix.push_str(&format!(
            ", fresh_small={}",
            format_soon_eligible(fresh_small_bytes)
        ));
    }
    if other_user_count > 0 {
        if other_user_bytes > 0 {
            suffix.push_str(&format!(
                ", other_uid={} entries ({})",
                other_user_count,
                format_soon_eligible(other_user_bytes)
            ));
        } else {
            suffix.push_str(&format!(", other_uid={} entries", other_user_count));
        }
    }
    suffix
}

/// Detector #6c: inspect `~/tmp` and `~/temp` (strictly report-only, skipping symlinks and
/// any directory already covered by `cfg.dirs`), measured via `DirSizeCache` + `delta` with
/// `TMP_SCAN_STABLE_SECS` (10 min).
#[allow(clippy::too_many_arguments)]
fn inspect_user_home_tmp_dirs(
    home_override: Option<&Path>,
    seen_canonical: &mut HashSet<PathBuf>,
    state_dir: Option<&Path>,
    now_ts: i64,
    delta: Option<&crate::fs::fsevents::FsChangeDelta>,
    min_bytes: u64,
    items: &mut Vec<CollectorItem>,
) {
    let mut candidates: Vec<(&str, PathBuf, u64)> = Vec::new();
    for (subdir, display) in [("tmp", "~/tmp"), ("temp", "~/temp")] {
        let p = if let Some(home) = home_override {
            home.join(subdir)
        } else {
            crate::config::expand_tilde(&PathBuf::from(display))
        };
        if is_hard_denied_path(&p) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if !seen_canonical.insert(canon) {
            continue;
        }
        candidates.push((display, p, meta.dev()));
    }

    if candidates.is_empty() {
        return;
    }

    let dir_cache = state_dir.and_then(DirSizeCache::open_optional);
    for (display, path, dev) in candidates {
        let Ok(stats) = measure_directory_cached_with_delta(
            dir_cache.as_ref(),
            &path,
            dev,
            now_ts,
            TMP_SCAN_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            delta,
        ) else {
            continue;
        };
        if stats.total_bytes < min_bytes {
            continue;
        }
        let idle_hours = ((now_ts - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        items.push(CollectorItem {
            id: String::new(),
            collector: "tmp_scratch".into(),
            kind: "user_home_tmp".into(),
            label: format!("User home temp dir {} (report-only)", display),
            path: Some(path),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: user home scratch directory {} ({}); review and clean manually",
                display,
                crate::planner::explain::format_bytes(stats.total_bytes)
            )],
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_cached_root_items(
    cached_items: Vec<CachedTmpRootItem>,
    tiny_idle_count: usize,
    tiny_idle_bytes: u64,
    dir: &Path,
    resolved_dir: &Path,
    expected_dev: u64,
    min_bytes: u64,
    my_uid: u32,
    now: DateTime<Utc>,
    cfg: &TmpScratchCollectorConfig,
    excludes: &GlobSet,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    items: &mut Vec<CollectorItem>,
) {
    let now_ts = now.timestamp();
    for entry in cached_items {
        if entry.size_bytes < min_bytes {
            continue;
        }
        let p = PathBuf::from(&entry.path);
        if excludes.is_match(&entry.name) || is_hard_denied_path(&p) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink()
            || m.dev() != expected_dev
            || m.uid() != my_uid
            || m.is_dir() != entry.is_dir
        {
            continue;
        }

        let idle_hours = ((now_ts - entry.newest_mtime).max(0) as f64) / 3600.0;
        let mut blocks = Vec::new();
        if idle_hours < cfg.idle_hours as f64 {
            blocks.push(format!(
                "idle {:.1}h < required {}h",
                idle_hours, cfg.idle_hours
            ));
        }
        let pv = proc_snap.check_path(&p);
        if pv.state != ActivityState::Idle {
            blocks.push(format!("os_process: {}", pv.reason));
        }
        let tv = t3_snap.check_path(&p, false);
        if tv.state != ActivityState::Idle {
            blocks.push(format!("t3_code: {}", tv.reason));
        }
        if let Some(pin) = crate::detectors::keep_marker::find_active_keep_pin(
            &p,
            Some(resolved_dir),
            now,
        ) {
            blocks.push(crate::detectors::keep_marker::format_keep_pin_reason(&pin));
        }

        let eligible = blocks.is_empty();
        items.push(CollectorItem {
            id: String::new(),
            collector: "tmp_scratch".into(),
            kind: if entry.is_dir {
                "tmp_dir".into()
            } else {
                "tmp_file".into()
            },
            label: format!(
                "{}/{}",
                short_tmp_prefix(dir),
                sanitize_basename(Path::new(&entry.name))
            ),
            path: Some(p.clone()),
            size_bytes: entry.size_bytes,
            reclaimable_bytes: entry.size_bytes,
            idle_hours: Some(idle_hours),
            eligible,
            action: cfg.action,
            prune_op: CollectorPruneOp::RemoveDirChecked {
                path: p,
                expected_dev,
            },
            block_reasons: blocks,
        });
    }

    emit_small_stale_or_inode_bloat(
        tiny_idle_count,
        tiny_idle_bytes,
        dir,
        resolved_dir,
        min_bytes,
        cfg,
        items,
    );
}

#[allow(clippy::too_many_arguments)]
fn collect_inner(
    cfg: &TmpScratchCollectorConfig,
    state_dir: Option<&Path>,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    is_subtree_clean: Option<&(dyn Fn(&Path) -> bool + Sync)>,
    delta: Option<&crate::fs::fsevents::FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    let my_uid = unsafe { libc::geteuid() };
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let now_ts = now.timestamp();
    let excludes = match build_exclude_globs(&cfg.exclude) {
        Ok(g) => g,
        Err(err) => {
            return CollectorReport {
                name: "tmp_scratch".into(),
                enabled: true,
                ok: false,
                detail: format!("invalid exclude glob: {}", err),
                total_bytes: 0,
                reclaimable_bytes: 0,
                items: Vec::new(),
            };
        }
    };

    let mut dirs_to_scan: Vec<PathBuf> = cfg.dirs.clone();
    if cfg.include_user_tmpdir
        && let Some(user_tmp) = detect_macos_user_tmpdir()
    {
        dirs_to_scan.push(user_tmp);
    }

    let mut tmp_cache = state_dir.and_then(TmpDirCache::open);
    let mut cached_map: Option<HashMap<String, CachedTmpDirRow>> = None;
    let mut all_upserts: Vec<TmpDirUpsertRow> = Vec::new();
    let mut all_root_snapshots: Vec<TmpRootSnapshotUpsert> = Vec::new();
    let mut dir_cache_hits = 0usize;
    let mut dir_measured = 0usize;
    let mut root_delta_hits = 0usize;
    let mut root_partial_delta_hits = 0usize;
    let mut delta_subdir_hits = 0usize;
    let mut total_fresh_small_bytes = 0u64;
    let mut total_other_user_count = 0usize;
    let mut total_other_user_bytes = 0u64;

    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
    let mut items = Vec::new();
    let mut scanned_dirs = 0usize;

    for dir in &dirs_to_scan {
        if crate::fs::is_network_share_path_deep(dir) {
            continue;
        }
        let Ok(base_meta) = std::fs::symlink_metadata(dir) else {
            continue;
        };
        // /tmp on macOS is a symlink to /private/tmp; resolve top-level dir cleanly.
        let resolved_dir = if base_meta.file_type().is_symlink() {
            match std::fs::canonicalize(dir) {
                Ok(c) => c,
                Err(_) => continue,
            }
        } else {
            match std::fs::canonicalize(dir) {
                Ok(c) => c,
                Err(_) => dir.clone(),
            }
        };
        if crate::fs::is_network_share_path_deep(&resolved_dir) {
            continue;
        }
        if !seen_canonical.insert(resolved_dir.clone()) {
            continue;
        }
        let Ok(dir_meta) = std::fs::symlink_metadata(&resolved_dir) else {
            continue;
        };
        if !dir_meta.is_dir() {
            continue;
        }
        let expected_dev = dir_meta.dev();

        // Fast path A: entire temp root clean according to kernel event stream -> skip
        // enumerating potentially 200k+ entries and re-evaluate ONLY the cached large items!
        // Also hits on Linux Btrfs `fd_write_only` mounts (where fanotify proves zero writes
        // anywhere in the subtree) IF AND ONLY IF `(top_mtime, top_ctime)` match `dir_meta`
        // (proving zero top-level additions, deletions, or renames).
        let fast_path_a_direct = is_subtree_clean.is_some_and(|clean_fn| clean_fn(&resolved_dir));
        let fast_path_a_meta_checked = !fast_path_a_direct
            && delta.is_some_and(|d| {
                d.available
                    && d.is_subtree_clean(&resolved_dir)
                    && d.requires_meta_check_for(&resolved_dir)
            });
        if (fast_path_a_direct || fast_path_a_meta_checked)
            && let Some(ref cache) = tmp_cache
            && let Some(root_key) = resolved_dir.to_str()
            && let Some(snap) = cache.get_root_snapshot(root_key)
            && is_tmp_root_snapshot_hit(&snap, expected_dev, min_bytes, cfg.idle_hours, now_ts)
            && (!fast_path_a_meta_checked
                || (snap.top_mtime != 0
                    && snap.top_mtime == dir_meta.mtime()
                    && snap.top_ctime == dir_meta.ctime()))
            && let Ok(cached_items) = serde_json::from_str::<Vec<CachedTmpRootItem>>(&snap.items_json)
        {
            scanned_dirs += 1;
            root_delta_hits += 1;
            total_fresh_small_bytes =
                total_fresh_small_bytes.saturating_add(snap.fresh_small_bytes);
            total_other_user_count += snap.other_user_count;
            total_other_user_bytes = total_other_user_bytes.saturating_add(snap.other_user_bytes);
            emit_cached_root_items(
                cached_items,
                snap.tiny_idle_count,
                snap.tiny_idle_bytes,
                dir,
                &resolved_dir,
                expected_dev,
                min_bytes,
                my_uid,
                now,
                cfg,
                &excludes,
                t3_snap,
                proc_snap,
                &mut items,
            );
            continue;
        }

        // Fast path A2: root dir itself is clean (only specific child subdirs are dirty) ->
        // re-measure ONLY those dirty immediate children (up to 256), patch `tmp_root_snapshots`,
        // and skip enumerating potentially 200k+ clean siblings!
        if let Some(d) = delta
            && d.available
            && !d.requires_meta_check_for(&resolved_dir)
            && !d.is_subtree_clean(&resolved_dir)
            && d.is_dir_itself_clean(&resolved_dir)
            && let Some(ref cache) = tmp_cache
            && let Some(root_key) = resolved_dir.to_str()
            && let Some(snap) = cache.get_root_snapshot(root_key)
            && is_tmp_root_snapshot_hit(&snap, expected_dev, min_bytes, cfg.idle_hours, now_ts)
            && let Ok(cached_items) = serde_json::from_str::<Vec<CachedTmpRootItem>>(&snap.items_json)
        {
            let dirty_children = collect_dirty_immediate_children(&resolved_dir, d);
            if !dirty_children.is_empty()
                && dirty_children.len() <= TMP_PARTIAL_DELTA_MAX_DIRTY_CHILDREN
                && dirty_children.iter().all(|p| p.to_str().is_some())
            {
                scanned_dirs += 1;
                root_partial_delta_hits += 1;

                let eval_dirty_child = |child_path: PathBuf| -> PartialDirtyChildOutcome {
                    let path_key = child_path
                        .to_str()
                        .expect("verified UTF-8 path before partial delta")
                        .to_string();
                    let Some(name) = child_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                    else {
                        return PartialDirtyChildOutcome {
                            path_key,
                            item: None,
                            dir_upsert: None,
                            measured_dir: false,
                        };
                    };
                    if excludes.is_match(&name) || is_hard_denied_path(&child_path) {
                        return PartialDirtyChildOutcome {
                            path_key,
                            item: None,
                            dir_upsert: None,
                            measured_dir: false,
                        };
                    }
                    let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                        return PartialDirtyChildOutcome {
                            path_key,
                            item: None,
                            dir_upsert: None,
                            measured_dir: false,
                        };
                    };
                    if meta.file_type().is_symlink()
                        || meta.dev() != expected_dev
                        || meta.uid() != my_uid
                    {
                        return PartialDirtyChildOutcome {
                            path_key,
                            item: None,
                            dir_upsert: None,
                            measured_dir: false,
                        };
                    }
                    if meta.is_dir() {
                        let Ok(stats) = measure_directory_serial(&child_path, expected_dev) else {
                            return PartialDirtyChildOutcome {
                                path_key,
                                item: None,
                                dir_upsert: None,
                                measured_dir: false,
                            };
                        };
                        let dir_upsert = TmpDirUpsertRow {
                            path: path_key.clone(),
                            dev: expected_dev,
                            top_mtime: meta.mtime(),
                            top_ctime: meta.ctime(),
                            size_bytes: stats.total_bytes,
                            newest_mtime: stats.newest_mtime_secs,
                        };
                        let item = if stats.total_bytes >= min_bytes {
                            Some(CachedTmpRootItem {
                                path: path_key.clone(),
                                name,
                                is_dir: true,
                                size_bytes: stats.total_bytes,
                                newest_mtime: stats.newest_mtime_secs,
                            })
                        } else {
                            None
                        };
                        PartialDirtyChildOutcome {
                            path_key,
                            item,
                            dir_upsert: Some(dir_upsert),
                            measured_dir: true,
                        }
                    } else if meta.is_file() {
                        let alloc = meta.blocks().saturating_mul(512);
                        let b = if alloc > 0 && alloc < meta.len() {
                            alloc
                        } else {
                            meta.len()
                        };
                        let item = if b >= min_bytes {
                            Some(CachedTmpRootItem {
                                path: path_key.clone(),
                                name,
                                is_dir: false,
                                size_bytes: b,
                                newest_mtime: meta.mtime(),
                            })
                        } else {
                            None
                        };
                        PartialDirtyChildOutcome {
                            path_key,
                            item,
                            dir_upsert: None,
                            measured_dir: false,
                        }
                    } else {
                        PartialDirtyChildOutcome {
                            path_key,
                            item: None,
                            dir_upsert: None,
                            measured_dir: false,
                        }
                    }
                };

                let outcomes: Vec<PartialDirtyChildOutcome> = if dirty_children.len() > 4 {
                    dirty_children
                        .into_par_iter()
                        .map(eval_dirty_child)
                        .collect()
                } else {
                    dirty_children.into_iter().map(eval_dirty_child).collect()
                };

                let mut patched_map: BTreeMap<String, CachedTmpRootItem> = cached_items
                    .into_iter()
                    .map(|it| (it.path.clone(), it))
                    .collect();
                for outcome in outcomes {
                    if outcome.measured_dir {
                        dir_measured += 1;
                    }
                    if let Some(upsert) = outcome.dir_upsert {
                        all_upserts.push(upsert);
                    }
                    if let Some(item) = outcome.item {
                        patched_map.insert(outcome.path_key, item);
                    } else {
                        patched_map.remove(&outcome.path_key);
                    }
                }

                let patched_items: Vec<CachedTmpRootItem> = patched_map.into_values().collect();
                total_fresh_small_bytes =
                    total_fresh_small_bytes.saturating_add(snap.fresh_small_bytes);
                total_other_user_count += snap.other_user_count;
                total_other_user_bytes =
                    total_other_user_bytes.saturating_add(snap.other_user_bytes);
                if let Ok(items_json) = serde_json::to_string(&patched_items) {
                    all_root_snapshots.push(TmpRootSnapshotUpsert {
                        root_path: root_key.to_string(),
                        dev: expected_dev,
                        min_bytes,
                        idle_hours: cfg.idle_hours,
                        tiny_idle_count: snap.tiny_idle_count,
                        tiny_idle_bytes: snap.tiny_idle_bytes,
                        items_json,
                        top_mtime: dir_meta.mtime(),
                        top_ctime: dir_meta.ctime(),
                        fresh_small_bytes: snap.fresh_small_bytes,
                        other_user_count: snap.other_user_count,
                        other_user_bytes: snap.other_user_bytes,
                    });
                }

                emit_cached_root_items(
                    patched_items,
                    snap.tiny_idle_count,
                    snap.tiny_idle_bytes,
                    dir,
                    &resolved_dir,
                    expected_dev,
                    min_bytes,
                    my_uid,
                    now,
                    cfg,
                    &excludes,
                    t3_snap,
                    proc_snap,
                    &mut items,
                );
                continue;
            }
        }

        // Preload cached subdir map before enumeration when kernel delta is available so
        // Fast path B can short-circuit clean subdirs BEFORE calling `symlink_metadata`.
        if is_subtree_clean.is_some()
            && cached_map.is_none()
            && let Some(ref cache) = tmp_cache
        {
            cached_map = Some(cache.load_valid(now_ts));
        }

        let mut tiny_idle_count = 0usize;
        let mut tiny_idle_bytes = 0u64;
        let mut fresh_small_bytes = 0u64;
        let mut other_user_count = 0usize;
        let mut other_user_bytes = 0u64;
        let mut root_large_items: Vec<CachedTmpRootItem> = Vec::new();
        let mut root_snapshot_all_utf8 = true;
        let active_under_root = collect_active_paths_under_root(&resolved_dir, proc_snap, t3_snap);
        let root_detectors_healthy = proc_snap.healthy && (!t3_snap.enabled || t3_snap.healthy);

        let mut record_entry = |p: PathBuf,
                                name: String,
                                is_dir: bool,
                                size_bytes: u64,
                                newest_mtime: i64| {
            if size_bytes < min_bytes {
                let age_h = ((now_ts - newest_mtime).max(0) as f64) / 3600.0;
                if age_h < cfg.idle_hours as f64 {
                    fresh_small_bytes = fresh_small_bytes.saturating_add(size_bytes);
                } else if root_detectors_healthy {
                    let is_active = !active_under_root.is_empty()
                        && active_under_root
                            .iter()
                            .any(|a| a == &p || a.starts_with(&p) || p.starts_with(a));
                    if !is_active {
                        tiny_idle_count += 1;
                        tiny_idle_bytes = tiny_idle_bytes.saturating_add(size_bytes.max(4096));
                    }
                }
                return;
            }

            if let Some(path_str) = p.to_str() {
                root_large_items.push(CachedTmpRootItem {
                    path: path_str.to_string(),
                    name: name.clone(),
                    is_dir,
                    size_bytes,
                    newest_mtime,
                });
            } else {
                root_snapshot_all_utf8 = false;
            }

            let idle_hours = ((now_ts - newest_mtime).max(0) as f64) / 3600.0;
            let mut blocks = Vec::new();
            if idle_hours < cfg.idle_hours as f64 {
                blocks.push(format!(
                    "idle {:.1}h < required {}h",
                    idle_hours, cfg.idle_hours
                ));
            }
            let pv = proc_snap.check_path(&p);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {}", pv.reason));
            }
            let tv = t3_snap.check_path(&p, false);
            if tv.state != ActivityState::Idle {
                blocks.push(format!("t3_code: {}", tv.reason));
            }
            if let Some(pin) = crate::detectors::keep_marker::find_active_keep_pin(
                &p,
                Some(&resolved_dir),
                now,
            ) {
                blocks.push(crate::detectors::keep_marker::format_keep_pin_reason(&pin));
            }

            let eligible = blocks.is_empty();
            items.push(CollectorItem {
                id: String::new(),
                collector: "tmp_scratch".into(),
                kind: if is_dir {
                    "tmp_dir".into()
                } else {
                    "tmp_file".into()
                },
                label: format!(
                    "{}/{}",
                    short_tmp_prefix(dir),
                    sanitize_basename(Path::new(&name))
                ),
                path: Some(p.clone()),
                size_bytes,
                reclaimable_bytes: size_bytes,
                idle_hours: Some(idle_hours),
                eligible,
                action: cfg.action,
                prune_op: CollectorPruneOp::RemoveDirChecked {
                    path: p,
                    expected_dev,
                },
                block_reasons: blocks,
            });
        };

        // Never touch TCC-protected paths (e.g., `/Volumes/Dev/tmp`) from an unprivileged
        // headless macOS daemon without Full Disk Access.
        if crate::fs::macos_tcc_guard_active()
            && crate::fs::is_macos_tcc_protected_path(&resolved_dir)
        {
            continue;
        }

        let mut non_empty_dirs: Vec<NonEmptyDirCand> = Vec::new();

        // Step 1-3: On macOS, prefer `getattrlistbulk(2)` to enumerate thousands of `$TMPDIR`
        // entries in bulk with zero per-entry `lstat()` and zero `open()`/`readdir()` on empty dirs.
        // Automatically falls back to `std::fs::read_dir` on any error or non-macOS OS.
        #[allow(unused_mut)]
        let mut used_fast_bulk = false;
        #[cfg(target_os = "macos")]
        {
            if let Ok(fast_entries) = crate::fs::fast_list_dir_entries(&resolved_dir) {
                used_fast_bulk = true;
                scanned_dirs += 1;
                let mut raw_non_empty: Vec<(PathBuf, String, Option<u32>)> = Vec::new();

                for entry in fast_entries {
                    let is_dir = match entry.file_type {
                        crate::fs::FastFileType::Dir => true,
                        crate::fs::FastFileType::File => false,
                        _ => continue,
                    };
                    if excludes.is_match(&entry.name) {
                        continue;
                    }
                    let p = resolved_dir.join(&entry.name);
                    if is_hard_denied_path(&p) || entry.is_mountpoint {
                        continue;
                    }
                    // HARD INVARIANT: strictly inspect ONLY entries owned by the unprivileged wsgc user;
                    // record best-effort single-level count/size for other-UID entries without recursing.
                    if entry.uid != my_uid {
                        other_user_count += 1;
                        if !is_dir
                            && let Some(len) = entry.data_length
                        {
                            let alloc = entry.alloc_size.unwrap_or(0);
                            let b = if alloc > 0 && alloc < len { alloc } else { len };
                            other_user_bytes = other_user_bytes.saturating_add(b);
                        }
                        continue;
                    }
                    // Verify filesystem boundary without extra syscall when ATTR_CMN_DEVID was returned.
                    if let Some(dev) = entry.dev {
                        if dev != expected_dev {
                            continue;
                        }
                    } else if !is_dir || entry.dir_entry_count == Some(0) {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                            continue;
                        }
                    }

                    if is_dir {
                        // APFS `ATTR_DIR_ENTRYCOUNT == 0` identifies empty dirs directly from
                        // the bulk syscall: zero open(), zero lstat(), zero readdir()!
                        if entry.dir_entry_count == Some(0) {
                            record_entry(p, entry.name, true, 0, entry.mtime_secs);
                        } else if entry.dev == Some(expected_dev)
                            && let Some(clean_fn) = is_subtree_clean
                            && let Some(map) = cached_map.as_ref()
                            && let Some(path_str) = p.to_str()
                            && let Some(row) = map.get(path_str)
                            && is_tmp_delta_subdir_hit(row, expected_dev, now_ts)
                            && clean_fn(&p)
                        {
                            // Fast path B: kernel delta confirms this non-empty subdir is clean ->
                            // reuse cached `(size_bytes, newest_mtime)` with ZERO `symlink_metadata()`!
                            dir_cache_hits += 1;
                            delta_subdir_hits += 1;
                            record_entry(p, entry.name, true, row.size_bytes, row.newest_mtime);
                        } else if entry.dev == Some(expected_dev)
                            && let Some(top_ctime) = entry.ctime_secs
                        {
                            // `getattrlistbulk(2)` already provided `(dev, mtime, ctime, uid, dir_entry_count)`
                            // -> ZERO per-entry `symlink_metadata()` syscalls even when dirty or cold!
                            non_empty_dirs.push(NonEmptyDirCand {
                                path: p,
                                name: entry.name,
                                dev: expected_dev,
                                top_mtime: entry.mtime_secs,
                                top_ctime,
                                dir_entry_count: entry.dir_entry_count,
                            });
                        } else {
                            raw_non_empty.push((p, entry.name, entry.dir_entry_count));
                        }
                    } else if let Some(len) = entry.data_length {
                        let alloc = entry.alloc_size.unwrap_or(0);
                        let b = if alloc > 0 && alloc < len { alloc } else { len };
                        record_entry(p, entry.name, false, b, entry.mtime_secs);
                    } else {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        let alloc = meta.blocks().saturating_mul(512);
                        let b = if alloc > 0 && alloc < meta.len() {
                            alloc
                        } else {
                            meta.len()
                        };
                        record_entry(p, entry.name, false, b, meta.mtime());
                    }
                }

                // Fallback `symlink_metadata` only when `getattrlistbulk` omitted `dev` or `ctime`.
                if !raw_non_empty.is_empty() {
                    let stat_non_empty =
                        |(p, name, dir_entry_count): (PathBuf, String, Option<u32>)| -> Option<NonEmptyDirCand> {
                            let meta = std::fs::symlink_metadata(&p).ok()?;
                            if meta.file_type().is_symlink()
                                || !meta.is_dir()
                                || meta.dev() != expected_dev
                                || meta.uid() != my_uid
                            {
                                return None;
                            }
                            Some(NonEmptyDirCand {
                                path: p,
                                name,
                                dev: expected_dev,
                                top_mtime: meta.mtime(),
                                top_ctime: meta.ctime(),
                                dir_entry_count,
                            })
                        };
                    let fallback_dirs: Vec<NonEmptyDirCand> = if raw_non_empty.len() > 32 {
                        raw_non_empty
                            .into_par_iter()
                            .filter_map(stat_non_empty)
                            .collect()
                    } else {
                        raw_non_empty
                            .into_iter()
                            .filter_map(stat_non_empty)
                            .collect()
                    };
                    non_empty_dirs.extend(fallback_dirs);
                }
            }
        }

        if !used_fast_bulk {
            let Ok(entries) = std::fs::read_dir(&resolved_dir) else {
                continue;
            };
            scanned_dirs += 1;

            let mut raw_entries: Vec<(PathBuf, String, bool)> = Vec::new();
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if excludes.is_match(&name) || is_hard_denied_path(&p) {
                    continue;
                }
                // Fast path B on Linux/fallback: skip `symlink_metadata` for clean cached subdirs!
                if ft.is_dir()
                    && let Some(clean_fn) = is_subtree_clean
                    && let Some(map) = cached_map.as_ref()
                    && let Some(path_str) = p.to_str()
                    && let Some(row) = map.get(path_str)
                    && is_tmp_delta_subdir_hit(row, expected_dev, now_ts)
                    && clean_fn(&p)
                {
                    dir_cache_hits += 1;
                    delta_subdir_hits += 1;
                    record_entry(p, name, true, row.size_bytes, row.newest_mtime);
                    continue;
                }
                raw_entries.push((p, name, ft.is_dir()));
            }

            enum StatedTmpEntry {
                Owned(PathBuf, String, bool, std::fs::Metadata),
                OtherUser(u64),
            }

            let stat_entry = |(p, name, is_dir): (PathBuf, String, bool)| -> Option<StatedTmpEntry> {
                let meta = std::fs::symlink_metadata(&p).ok()?;
                if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                    return None;
                }
                if meta.uid() != my_uid {
                    let b = if meta.is_file() {
                        let alloc = meta.blocks().saturating_mul(512);
                        if alloc > 0 && alloc < meta.len() {
                            alloc
                        } else {
                            meta.len()
                        }
                    } else {
                        0
                    };
                    return Some(StatedTmpEntry::OtherUser(b));
                }
                Some(StatedTmpEntry::Owned(p, name, is_dir, meta))
            };

            let stated: Vec<StatedTmpEntry> = if raw_entries.len() > 64 {
                raw_entries.into_par_iter().filter_map(stat_entry).collect()
            } else {
                raw_entries.into_iter().filter_map(stat_entry).collect()
            };

            for entry in stated {
                let (p, name, is_dir, meta) = match entry {
                    StatedTmpEntry::OtherUser(b) => {
                        other_user_count += 1;
                        other_user_bytes = other_user_bytes.saturating_add(b);
                        continue;
                    }
                    StatedTmpEntry::Owned(p, name, is_dir, meta) => (p, name, is_dir, meta),
                };
                if is_dir {
                    if cfg!(target_os = "macos") && meta.nlink() == 2 && meta.len() <= 64 {
                        record_entry(p, name, true, 0, meta.mtime());
                    } else {
                        non_empty_dirs.push(NonEmptyDirCand {
                            path: p,
                            name,
                            dev: expected_dev,
                            top_mtime: meta.mtime(),
                            top_ctime: meta.ctime(),
                            dir_entry_count: None,
                        });
                    }
                } else {
                    let alloc = meta.blocks().saturating_mul(512);
                    let b = if alloc > 0 && alloc < meta.len() {
                        alloc
                    } else {
                        meta.len()
                    };
                    record_entry(p, name, false, b, meta.mtime());
                }
            }
        }

        // Step 4: Batch SQLite cache lookup for all non-empty candidate dirs.
        if !non_empty_dirs.is_empty() {
            if cached_map.is_none()
                && let Some(ref cache) = tmp_cache
            {
                cached_map = Some(cache.load_valid(now_ts));
            }

            let mut cache_misses: Vec<NonEmptyDirCand> = Vec::new();
            for cand in non_empty_dirs {
                if let Some(map) = cached_map.as_ref()
                    && let Some(path_str) = cand.path.to_str()
                    && let Some(row) = map.get(path_str)
                    && is_tmp_cache_hit(row, &cand, now_ts, min_bytes)
                {
                    dir_cache_hits += 1;
                    record_entry(cand.path, cand.name, true, row.size_bytes, row.newest_mtime);
                } else {
                    cache_misses.push(cand);
                }
            }

            // Step 5: Measure all cache-missed non-empty dirs IN PARALLEL via Rayon.
            let measured: Vec<(NonEmptyDirCand, u64, i64)> = if cache_misses.len() > 1 {
                cache_misses
                    .into_par_iter()
                    .filter_map(measure_non_empty_tmp_dir)
                    .collect()
            } else {
                cache_misses
                    .into_iter()
                    .filter_map(measure_non_empty_tmp_dir)
                    .collect()
            };

            for (cand, size_bytes, newest_mtime) in measured {
                dir_measured += 1;
                if tmp_cache.is_some()
                    && let Some(path_str) = cand.path.to_str()
                {
                    all_upserts.push(TmpDirUpsertRow {
                        path: path_str.to_string(),
                        dev: cand.dev,
                        top_mtime: cand.top_mtime,
                        top_ctime: cand.top_ctime,
                        size_bytes,
                        newest_mtime,
                    });
                }
                record_entry(cand.path, cand.name, true, size_bytes, newest_mtime);
            }
        }

        total_fresh_small_bytes = total_fresh_small_bytes.saturating_add(fresh_small_bytes);
        total_other_user_count += other_user_count;
        total_other_user_bytes = total_other_user_bytes.saturating_add(other_user_bytes);

        // Queue updated whole-root snapshot for batch persistence in the single SQLite transaction.
        if tmp_cache.is_some()
            && root_snapshot_all_utf8
            && let Some(root_key) = resolved_dir.to_str()
            && let Ok(items_json) = serde_json::to_string(&root_large_items)
        {
            all_root_snapshots.push(TmpRootSnapshotUpsert {
                root_path: root_key.to_string(),
                dev: expected_dev,
                min_bytes,
                idle_hours: cfg.idle_hours,
                tiny_idle_count,
                tiny_idle_bytes,
                items_json,
                top_mtime: dir_meta.mtime(),
                top_ctime: dir_meta.ctime(),
                fresh_small_bytes,
                other_user_count,
                other_user_bytes,
            });
        }

        // Surface stale small temp aggregates & inode-bomb temp directories.
        emit_small_stale_or_inode_bloat(
            tiny_idle_count,
            tiny_idle_bytes,
            dir,
            &resolved_dir,
            min_bytes,
            cfg,
            &mut items,
        );
    }

    // Detector #6c: inspect `~/tmp` and `~/temp` strictly report-only when running on real host
    // configs (`include_user_tmpdir`, `/tmp`, `/var/tmp`) or when an explicit `home_override` is passed.
    let scan_user_home_tmp = home_override.is_some()
        || cfg.include_user_tmpdir
        || cfg
            .dirs
            .iter()
            .any(|d| d == Path::new("/tmp") || d == Path::new("/var/tmp"));
    if scan_user_home_tmp {
        inspect_user_home_tmp_dirs(
            home_override,
            &mut seen_canonical,
            state_dir,
            now_ts,
            delta,
            USER_HOME_TMP_MIN_BYTES,
            &mut items,
        );
    }

    // Step 6: Batch-upsert all newly measured dirs & root snapshots in ONE transaction
    // and prune >7d stale rows.
    if let Some(ref mut cache) = tmp_cache {
        cache.upsert_batch_and_prune(&all_upserts, &all_root_snapshots, now_ts);
    }

    // Step 7: Deterministic sort and ID assignment.
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.label.cmp(&b.label))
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
    let soon_eligible_bytes: u64 = if cfg.idle_hours > 24 {
        items
            .iter()
            .filter(|i| i.kind == "tmp_dir" || i.kind == "tmp_file")
            .filter(|i| {
                i.idle_hours
                    .is_some_and(|h| h >= 24.0 && h < cfg.idle_hours as f64)
            })
            .map(|i| i.size_bytes)
            .sum()
    } else {
        0
    };
    let accounting_suffix = format_tmp_accounting_suffix(
        soon_eligible_bytes,
        cfg.idle_hours,
        total_fresh_small_bytes,
        total_other_user_count,
        total_other_user_bytes,
    );

    CollectorReport {
        name: "tmp_scratch".into(),
        enabled: true,
        ok: true,
        detail: if root_delta_hits > 0 || root_partial_delta_hits > 0 || delta_subdir_hits > 0 {
            format!(
                "scanned {} tmp dir(s), {} user-owned item(s) >={} MiB (dir_cache_hits={}, dir_measured={}, root_delta_hits={}, root_partial_delta_hits={}, delta_subdir_hits={}){}",
                scanned_dirs,
                items.len(),
                cfg.min_size_mib,
                dir_cache_hits,
                dir_measured,
                root_delta_hits,
                root_partial_delta_hits,
                delta_subdir_hits,
                accounting_suffix,
            )
        } else {
            format!(
                "scanned {} tmp dir(s), {} user-owned item(s) >={} MiB (dir_cache_hits={}, dir_measured={}){}",
                scanned_dirs,
                items.len(),
                cfg.min_size_mib,
                dir_cache_hits,
                dir_measured,
                accounting_suffix,
            )
        },
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

fn detect_macos_user_tmpdir() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    if let Ok(env_tmp) = std::env::var("TMPDIR") {
        let p = PathBuf::from(env_tmp.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(out) = run_cmd_with_timeout(
        "/usr/bin/getconf",
        &["DARWIN_USER_TEMP_DIR"],
        Duration::from_secs(5),
    ) && out.success
    {
        let p = PathBuf::from(out.stdout.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn short_tmp_prefix(dir: &Path) -> String {
    let s = dir.to_string_lossy();
    if s.contains("/var/folders/") {
        "$TMPDIR".to_string()
    } else {
        s.trim_end_matches('/').to_string()
    }
}

fn build_exclude_globs(extra: &[String]) -> std::result::Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for pat in BUILTIN_TMP_EXCLUDES {
        b.add(Glob::new(pat).map_err(|e| e.to_string())?);
    }
    for pat in extra {
        b.add(Glob::new(pat).map_err(|e| e.to_string())?);
    }
    b.build().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    fn idle_proc_snap() -> ProcessSnapshot {
        ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        }
    }

    #[test]
    fn tmp_scratch_delta_fast_paths_a_and_b_skip_enumeration_and_reevaluate_live_blocks() {
        let tmp = tempfile::TempDir::new().unwrap();
        let scratch = tmp.path().join("scratch");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&scratch).unwrap();

        let big_dir = scratch.join("big_job");
        let small_dir = scratch.join("small_job");
        std::fs::create_dir_all(&big_dir).unwrap();
        std::fs::create_dir_all(&small_dir).unwrap();
        std::fs::write(big_dir.join("out.bin"), vec![1u8; 1_500 * 1024]).unwrap();
        std::fs::write(small_dir.join("tiny.txt"), b"hello").unwrap();
        let big_file = scratch.join("dump.raw");
        std::fs::write(&big_file, vec![2u8; 1_200 * 1024]).unwrap();

        let cfg = TmpScratchCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![scratch.clone()],
            include_user_tmpdir: false,
            idle_hours: 1,
            min_size_mib: 1,
            exclude: Vec::new(),
        };
        let t3 = T3Snapshot::disabled();
        let proc_snap = idle_proc_snap();
        let now = Utc::now() + ChronoDuration::hours(2);

        // Run 1: populates `tmp_dir_sizes` and `tmp_root_snapshots` in one transaction.
        let mut id1 = 1usize;
        let rep1 = collect_with_delta(&cfg, Some(&state_dir), now, &t3, &proc_snap, None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 2);
        assert!(rep1.items.iter().all(|i| i.eligible));

        // Run 2 (Fast path A): entire temp root clean -> skips enumeration, re-evaluates live process blocks!
        let mut blocked_proc = idle_proc_snap();
        let canon_big_dir = std::fs::canonicalize(&big_dir).unwrap();
        blocked_proc.tmux_paths.push(canon_big_dir.clone());
        let always_clean = |_: &Path| true;
        let mut id2 = 1usize;
        let rep2 = collect_with_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(60),
            &t3,
            &blocked_proc,
            Some(&always_clean),
            &mut id2,
        );
        assert!(rep2.ok);
        assert_eq!(rep2.items.len(), 2);
        assert!(
            rep2.detail.contains("root_delta_hits=1"),
            "expected Fast path A root_delta_hits=1, got: {}",
            rep2.detail
        );
        let big_item = rep2
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(canon_big_dir.as_path()))
            .unwrap();
        assert!(
            !big_item.eligible,
            "Fast path A must still evaluate live proc_snap blocks"
        );

        // Run 3 (Fast path B): root dirty, but existing subdirs clean -> reuses cached subdirs with 0 measured!
        let canon_root = std::fs::canonicalize(&scratch).unwrap();
        let root_dirty_subdirs_clean = |p: &Path| p != canon_root;
        let mut id3 = 1usize;
        let rep3 = collect_with_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(120),
            &t3,
            &proc_snap,
            Some(&root_dirty_subdirs_clean),
            &mut id3,
        );
        assert!(rep3.ok);
        assert_eq!(rep3.items.len(), 2);
        assert!(
            rep3.detail.contains("delta_subdir_hits=2")
                && rep3.detail.contains("dir_measured=0"),
            "expected Fast path B delta_subdir_hits=2 & dir_measured=0, got: {}",
            rep3.detail
        );

        // Fast path A must skip vanished items even if `clean_fn` claims clean!
        std::fs::remove_file(&big_file).unwrap();
        let mut id4 = 1usize;
        let rep4 = collect_with_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(180),
            &t3,
            &proc_snap,
            Some(&always_clean),
            &mut id4,
        );
        assert_eq!(rep4.items.len(), 1);
        assert!(rep4.detail.contains("root_delta_hits=1"));
    }

    #[test]
    fn tmp_scratch_fast_path_a2_patches_only_dirty_subdirs_and_updates_snapshot() {
        let tmp = tempfile::TempDir::new().unwrap();
        let scratch = tmp.path().join("scratch");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&scratch).unwrap();

        // Populate 100 clean small dirs + 1 existing large dir + 1 dirty_child initially tiny.
        for i in 0..100usize {
            let d = scratch.join(format!("clean_{:03}", i));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("tiny.txt"), b"ok").unwrap();
        }
        let existing_big = scratch.join("existing_big");
        std::fs::create_dir_all(&existing_big).unwrap();
        std::fs::write(existing_big.join("blob.bin"), vec![1u8; 1_500 * 1024]).unwrap();

        let dirty_child = scratch.join("dirty_child");
        let dirty_nested = dirty_child.join("nested");
        std::fs::create_dir_all(&dirty_nested).unwrap();
        std::fs::write(dirty_nested.join("small.txt"), b"init").unwrap();

        let cfg = TmpScratchCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![scratch.clone()],
            include_user_tmpdir: false,
            idle_hours: 1,
            min_size_mib: 1,
            exclude: Vec::new(),
        };
        let t3 = T3Snapshot::disabled();
        let proc_snap = idle_proc_snap();
        let now = Utc::now() + ChronoDuration::hours(2);

        // Run 1: full scan seeds `tmp_root_snapshots` with ONLY `existing_big`.
        let mut id1 = 1usize;
        let rep1 = collect_with_fs_delta(&cfg, Some(&state_dir), now, &t3, &proc_snap, None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 1);
        let canon_root = std::fs::canonicalize(&scratch).unwrap();
        let canon_existing_big = std::fs::canonicalize(&existing_big).unwrap();
        let canon_dirty_child = std::fs::canonicalize(&dirty_child).unwrap();
        assert_eq!(
            rep1.items[0].path.as_deref(),
            Some(canon_existing_big.as_path())
        );

        // Grow `dirty_child/nested` past `min_bytes` (1 MiB) and construct an `FsChangeDelta`
        // where `root` is NOT subtree-clean (`dirty_ancestors` contains `root`), `root` IS
        // dir-itself-clean, and `dirty_dirs` contains ONLY `root/dirty_child/nested`.
        std::fs::write(dirty_nested.join("grown.bin"), vec![7u8; 1_400 * 1024]).unwrap();
        let mut partial_delta = crate::fs::fsevents::FsChangeDelta {
            available: true,
            source: "test:partial".into(),
            ..Default::default()
        };
        partial_delta.record_dirty_dir(&canon_root.join("dirty_child/nested"));
        assert!(!partial_delta.is_subtree_clean(&canon_root));
        assert!(partial_delta.is_dir_itself_clean(&canon_root));

        // Run 2 (Fast Path A2): catches newly grown `dirty_child`, preserves `existing_big`,
        // measures ONLY 1 dir (not the 100 clean dirs!), updates `tmp_root_snapshots`, and
        // reports `root_partial_delta_hits=1`!
        let mut id2 = 1usize;
        let rep2 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(60),
            &t3,
            &proc_snap,
            Some(&partial_delta),
            &mut id2,
        );
        assert!(rep2.ok);
        assert!(
            rep2.detail.contains("root_partial_delta_hits=1"),
            "expected Fast Path A2 root_partial_delta_hits=1, got: {}",
            rep2.detail
        );
        assert!(
            rep2.detail.contains("dir_measured=1"),
            "expected only the 1 dirty child to be measured, got: {}",
            rep2.detail
        );
        assert_eq!(rep2.items.len(), 2);
        let paths2: HashSet<PathBuf> = rep2
            .items
            .iter()
            .filter_map(|i| i.path.clone())
            .collect();
        assert!(paths2.contains(&canon_existing_big));
        assert!(paths2.contains(&canon_dirty_child));

        // Run 3 (Fast Path A): all-clean delta reads updated `tmp_root_snapshots` and proves
        // `dirty_child` was persisted into the snapshot!
        let clean_delta = crate::fs::fsevents::FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id3 = 1usize;
        let rep3 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(120),
            &t3,
            &proc_snap,
            Some(&clean_delta),
            &mut id3,
        );
        assert!(rep3.ok);
        assert!(
            rep3.detail.contains("root_delta_hits=1"),
            "expected Fast Path A root_delta_hits=1, got: {}",
            rep3.detail
        );
        assert_eq!(rep3.items.len(), 2);
        let paths3: HashSet<PathBuf> = rep3
            .items
            .iter()
            .filter_map(|i| i.path.clone())
            .collect();
        assert!(paths3.contains(&canon_existing_big));
        assert!(paths3.contains(&canon_dirty_child));

        // Run 4 (Fast Path A2 shrink): remove `grown.bin` inside `dirty_child/nested` ->
        // `dirty_child` drops below `min_bytes` and is removed from emitted items & snapshot!
        std::fs::remove_file(dirty_nested.join("grown.bin")).unwrap();
        let mut id4 = 1usize;
        let rep4 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(180),
            &t3,
            &proc_snap,
            Some(&partial_delta),
            &mut id4,
        );
        assert!(rep4.ok);
        assert!(rep4.detail.contains("root_partial_delta_hits=1"));
        assert_eq!(rep4.items.len(), 1);
        assert_eq!(
            rep4.items[0].path.as_deref(),
            Some(canon_existing_big.as_path())
        );
    }

    #[test]
    fn tmp_scratch_fd_write_only_fast_path_a_verifies_top_mtime_ctime_and_throttles_prune() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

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

        let tmp = tempfile::TempDir::new().unwrap();
        let scratch = tmp.path().join("var_tmp");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&scratch).unwrap();

        let big_a = scratch.join("artifact_a.bin");
        let big_b = scratch.join("artifact_b.bin");
        std::fs::write(&big_a, vec![1u8; 1_300 * 1024]).unwrap();
        std::fs::write(&big_b, vec![2u8; 1_200 * 1024]).unwrap();

        let canon_root = std::fs::canonicalize(&scratch).unwrap();
        // Pre-seed a legacy `tmp_cache.sqlite` WITHOUT `top_mtime`/`top_ctime` columns to verify
        // seamless idempotent `PRAGMA table_info` + `ALTER TABLE` migration!
        std::fs::create_dir_all(&state_dir).unwrap();
        {
            let conn = Connection::open(state_dir.join("tmp_cache.sqlite")).unwrap();
            conn.execute_batch(
                "CREATE TABLE tmp_root_snapshots (
                     root_path TEXT PRIMARY KEY,
                     dev INTEGER NOT NULL,
                     min_bytes INTEGER NOT NULL,
                     idle_hours INTEGER NOT NULL,
                     cached_at INTEGER NOT NULL,
                     tiny_idle_count INTEGER NOT NULL,
                     tiny_idle_bytes INTEGER NOT NULL,
                     items_json TEXT NOT NULL
                 );",
            )
            .unwrap();
        }

        // Back-date `scratch` mtime relative to real wall-clock `Utc::now()` so a later
        // unlink/rename deterministically bumps `mtime` even within the same wall-clock second.
        let wall_now = Utc::now();
        let now = wall_now + ChronoDuration::hours(2);
        set_mtime(&scratch, wall_now.timestamp() - 120);

        let cfg = TmpScratchCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![scratch.clone()],
            include_user_tmpdir: false,
            idle_hours: 1,
            min_size_mib: 1,
            exclude: Vec::new(),
        };
        let t3 = T3Snapshot::disabled();
        let proc_snap = idle_proc_snap();

        // Run 1: migrates DB and persists `(top_mtime, top_ctime)` into `tmp_root_snapshots`.
        let mut id1 = 1usize;
        let rep1 = collect_with_fs_delta(&cfg, Some(&state_dir), now, &t3, &proc_snap, None, &mut id1);
        assert!(rep1.ok);
        assert_eq!(rep1.items.len(), 2);

        // Construct an `fd_write_only` delta covering `canon_root` (simulating Btrfs `/var/tmp`).
        let fd_write_only_delta = crate::fs::fsevents::FsChangeDelta {
            available: true,
            source: "linux:fanotify:fd_write_only (0 events)".into(),
            fd_write_only_mounts: vec![canon_root.clone()],
            ..Default::default()
        };
        assert!(fd_write_only_delta.is_subtree_clean(&canon_root));
        assert!(fd_write_only_delta.requires_meta_check_for(&canon_root));

        // Run 2: `(top_mtime, top_ctime)` match -> HITS Fast Path A on `fd_write_only`!
        let mut id2 = 1usize;
        let rep2 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(60),
            &t3,
            &proc_snap,
            Some(&fd_write_only_delta),
            &mut id2,
        );
        assert!(rep2.ok);
        assert_eq!(rep2.items.len(), 2);
        assert!(
            rep2.detail.contains("root_delta_hits=1"),
            "expected fd_write_only Fast Path A hit when (top_mtime, top_ctime) match, got: {}",
            rep2.detail
        );

        // Verify `prune_stale` throttling: insert a >7d stale row and confirm a Fast Path A scan
        // within `< 3600s` does NOT execute a DELETE write transaction, while `>= 3600s` DOES prune!
        {
            let conn = Connection::open(state_dir.join("tmp_cache.sqlite")).unwrap();
            conn.execute(
                "INSERT INTO tmp_dir_sizes (path, dev, top_mtime, top_ctime, size_bytes, newest_mtime, cached_at)
                 VALUES ('/tmp/old_stale_entry', 1, 100, 100, 1024, 100, ?1)",
                params![now.timestamp() - 10 * 86_400],
            )
            .unwrap();
        }
        let mut id2b = 1usize;
        let _ = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(120),
            &t3,
            &proc_snap,
            Some(&fd_write_only_delta),
            &mut id2b,
        );
        {
            let mut cache = TmpDirCache::open(&state_dir).unwrap();
            let count_before: i64 = cache
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM tmp_dir_sizes WHERE path = '/tmp/old_stale_entry'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                count_before, 1,
                "throttled prune_stale within 1h must not execute DELETE on clean Fast Path A scan"
            );

            cache.prune_stale(now.timestamp() + 3_600);
            let count_after: i64 = cache
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM tmp_dir_sizes WHERE path = '/tmp/old_stale_entry'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count_after, 0, "prune_stale after >= 3600s must delete stale row");
        }

        // Rename/delete a top-level entry in `scratch` (simulating an unlink/rename invisible to
        // `fd_write_only` fanotify): bumps `scratch` `top_mtime`/`top_ctime`!
        let renamed_b = scratch.join("artifact_b_renamed.bin");
        std::fs::rename(&big_b, &renamed_b).unwrap();
        std::fs::remove_file(&big_a).unwrap();

        // Run 3: `fd_write_only` delta still claims subtree clean, but `(top_mtime, top_ctime)`
        // mismatch -> MUST immediately miss Fast Path A and re-enumerate live!
        let mut id3 = 1usize;
        let rep3 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(180),
            &t3,
            &proc_snap,
            Some(&fd_write_only_delta),
            &mut id3,
        );
        assert!(rep3.ok);
        assert!(
            !rep3.detail.contains("root_delta_hits=1"),
            "top-level unlink/rename must immediately miss fd_write_only Fast Path A, got: {}",
            rep3.detail
        );
        assert_eq!(rep3.items.len(), 1);
        assert_eq!(
            rep3.items[0].path.as_deref(),
            Some(std::fs::canonicalize(&renamed_b).unwrap().as_path())
        );
    }

    #[test]
    fn tmp_scratch_emits_small_stale_aggregate_and_soon_eligible_detail() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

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

        let tmp = tempfile::TempDir::new().unwrap();
        let scratch = tmp.path().join("scratch");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&scratch).unwrap();

        let now = Utc::now();
        let stale_ts = (now - ChronoDuration::hours(96)).timestamp();
        let soon_ts = (now - ChronoDuration::hours(54)).timestamp(); // 24h..72h window!
        let fresh_ts = (now - ChronoDuration::hours(2)).timestamp();

        // 12 stale small files (200 KiB each = 2.4 MiB >= min_size_mib=1 MiB, idle 96h >= 72h).
        for i in 0..12usize {
            let f = scratch.join(format!("small_stale_{:02}.tmp", i));
            std::fs::write(&f, vec![1u8; 200 * 1024]).unwrap();
            set_mtime(&f, stale_ts);
        }
        // 1 active small file (must be excluded from small stale aggregate via proc_snap!).
        let active_small = scratch.join("small_active.tmp");
        std::fs::write(&active_small, vec![2u8; 200 * 1024]).unwrap();
        set_mtime(&active_small, stale_ts);

        // 1 large soon-eligible file (2 MiB, idle 54h -> inside 24h..72h window!).
        let soon_file = scratch.join("soon_big.bin");
        std::fs::write(&soon_file, vec![3u8; 2 * 1024 * 1024]).unwrap();
        set_mtime(&soon_file, soon_ts);

        // 1 large fresh file (2 MiB, idle 2h -> NOT soon-eligible!).
        let fresh_file = scratch.join("fresh_big.bin");
        std::fs::write(&fresh_file, vec![4u8; 2 * 1024 * 1024]).unwrap();
        set_mtime(&fresh_file, fresh_ts);

        let cfg = TmpScratchCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![scratch.clone()],
            include_user_tmpdir: false,
            idle_hours: 72,
            min_size_mib: 1,
            exclude: Vec::new(),
        };
        let t3 = T3Snapshot::disabled();
        let mut proc_snap = idle_proc_snap();
        let canon_active = std::fs::canonicalize(&active_small).unwrap();
        proc_snap.proc_active_paths.push(canon_active.clone());
        proc_snap
            .proc_path_comms
            .push((canon_active, "worker".into()));

        let mut id1 = 1usize;
        let rep1 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now,
            &t3,
            &proc_snap,
            None,
            &mut id1,
        );
        assert!(rep1.ok);

        let agg = rep1
            .items
            .iter()
            .find(|i| i.kind == "tmp_small_stale_aggregate")
            .expect("expected tmp_small_stale_aggregate item");
        assert!(!agg.eligible);
        assert_eq!(agg.action, crate::config::CollectorAction::Report);
        assert!(matches!(agg.prune_op, CollectorPruneOp::None));
        // Only the 12 idle non-active files (2,457,600 B) are counted, NOT the active 13th!
        assert_eq!(agg.size_bytes, 12 * 200 * 1024);
        assert!(agg.label.contains("12 stale small entries"));
        assert!(
            agg.block_reasons
                .iter()
                .any(|r| r.contains("wsgc prune-tmp-inodes"))
        );

        // Detail includes soon_eligible=2.0 MiB (24h..72h) covering ONLY soon_big.bin!
        assert!(
            rep1.detail.contains("soon_eligible=2.0 MiB (24h..72h)"),
            "expected soon_eligible in detail, got: {}",
            rep1.detail
        );

        // Fast Path A (clean delta) preserves BOTH tmp_small_stale_aggregate AND soon_eligible!
        let clean_delta = crate::fs::fsevents::FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id2 = 1usize;
        let rep2 = collect_with_fs_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(60),
            &t3,
            &proc_snap,
            Some(&clean_delta),
            &mut id2,
        );
        assert!(rep2.detail.contains("root_delta_hits=1"));
        assert!(
            rep2.items
                .iter()
                .any(|i| i.kind == "tmp_small_stale_aggregate")
        );
        assert!(rep2.detail.contains("soon_eligible=2.0 MiB (24h..72h)"));
    }

    #[test]
    fn tmp_scratch_detects_user_home_tmp_and_reports_fresh_small_and_other_uid_accounting() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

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

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let scratch = tmp.path().join("scratch");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(home.join("tmp")).unwrap();
        std::fs::create_dir_all(home.join("real_target")).unwrap();

        let now = Utc::now();
        let fresh_ts = (now - ChronoDuration::hours(2)).timestamp();
        let old_ts = (now - ChronoDuration::days(30)).timestamp();

        // 1. ~/tmp >= 512 MiB (sparse 600 MiB file -> report-only `user_home_tmp`!)
        let home_tmp_file = home.join("tmp/scratch_dump.bin");
        let f = std::fs::File::create(&home_tmp_file).unwrap();
        f.set_len(600 * 1024 * 1024).unwrap();
        set_mtime(&home_tmp_file, old_ts);
        set_mtime(&home.join("tmp"), old_ts);

        // 2. ~/temp is a symlink -> MUST be skipped!
        std::os::unix::fs::symlink(home.join("real_target"), home.join("temp")).unwrap();
        let f_sym = std::fs::File::create(home.join("real_target/big.bin")).unwrap();
        f_sym.set_len(600 * 1024 * 1024).unwrap();

        // 3. Fresh small user-owned entries inside `scratch` (< min_size_mib=2 MiB, idle=2h < 72h)
        //    -> total 1.5 MiB counted in `fresh_small=...` in detail!
        for i in 0..3usize {
            let p = scratch.join(format!("fresh_small_{}.tmp", i));
            std::fs::write(&p, vec![1u8; 512 * 1024]).unwrap();
            set_mtime(&p, fresh_ts);
        }

        let cfg = TmpScratchCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Prune,
            dirs: vec![scratch.clone()],
            include_user_tmpdir: false,
            idle_hours: 72,
            min_size_mib: 2,
            exclude: Vec::new(),
        };
        let t3 = T3Snapshot::disabled();
        let proc_snap = idle_proc_snap();

        let mut id1 = 1usize;
        let rep1 = collect_with_fs_delta_in_home(
            &cfg,
            Some(&state_dir),
            Some(&home),
            now,
            &t3,
            &proc_snap,
            None,
            &mut id1,
        );
        assert!(rep1.ok);

        let home_tmp_items: Vec<_> = rep1
            .items
            .iter()
            .filter(|i| i.kind == "user_home_tmp")
            .collect();
        assert_eq!(
            home_tmp_items.len(),
            1,
            "expected only non-symlink ~/tmp as user_home_tmp, got: {:?}",
            rep1.items
        );
        let hitem = home_tmp_items[0];
        assert_eq!(hitem.label, "User home temp dir ~/tmp (report-only)");
        assert_eq!(hitem.size_bytes, 600 * 1024 * 1024);
        assert!(!hitem.eligible);
        assert_eq!(hitem.action, crate::config::CollectorAction::Report);
        assert!(matches!(hitem.prune_op, CollectorPruneOp::None));
        assert_eq!(hitem.reclaimable_bytes, 0);

        // Fresh small bytes accounted in detail!
        assert!(
            rep1.detail.contains("fresh_small=1.5 MiB"),
            "expected fresh_small=1.5 MiB in detail, got: {}",
            rep1.detail
        );

        // Fast Path A preserves `fresh_small` from `tmp_root_snapshots`!
        let clean_delta = crate::fs::fsevents::FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id2 = 1usize;
        let rep2 = collect_with_fs_delta_in_home(
            &cfg,
            Some(&state_dir),
            Some(&home),
            now + ChronoDuration::seconds(60),
            &t3,
            &proc_snap,
            Some(&clean_delta),
            &mut id2,
        );
        assert!(rep2.detail.contains("root_delta_hits=1"));
        assert!(
            rep2.detail.contains("fresh_small=1.5 MiB"),
            "Fast Path A must preserve fresh_small in detail, got: {}",
            rep2.detail
        );

        // If ~/tmp is already explicitly in `cfg.dirs`, it MUST NOT be double-counted as `user_home_tmp`!
        let cfg_with_home_tmp = TmpScratchCollectorConfig {
            dirs: vec![scratch, home.join("tmp")],
            ..cfg
        };
        let mut id3 = 1usize;
        let rep3 = collect_with_fs_delta_in_home(
            &cfg_with_home_tmp,
            Some(&state_dir),
            Some(&home),
            now,
            &t3,
            &proc_snap,
            None,
            &mut id3,
        );
        assert!(
            !rep3.items.iter().any(|i| i.kind == "user_home_tmp"),
            "~/tmp already in cfg.dirs must not double-count as user_home_tmp"
        );

        // Verify complete accounting formatter including `other_uid` (with and without bytes).
        let suffix_both = format_tmp_accounting_suffix(
            0,
            72,
            12 * 1024 * 1024 * 1024 + 300 * 1024 * 1024,
            18,
            0,
        );
        assert_eq!(suffix_both, ", fresh_small=12.3 GiB, other_uid=18 entries");
        let suffix_with_bytes =
            format_tmp_accounting_suffix(0, 72, 0, 4, 2 * 1024 * 1024);
        assert_eq!(suffix_with_bytes, ", other_uid=4 entries (2.0 MiB)");
    }

    #[test]
    fn tmp_scratch_respects_wsgc_keep_marker_on_live_and_cached_scans() {
        let tmp = tempfile::TempDir::new().unwrap();
        let scratch = tmp.path().join("scratch");
        let state_dir = tmp.path().join("state");
        let pinned_dir = scratch.join("pinned_job");
        let unpinned_dir = scratch.join("unpinned_job");
        std::fs::create_dir_all(&pinned_dir).unwrap();
        std::fs::create_dir_all(&unpinned_dir).unwrap();
        std::fs::write(pinned_dir.join("out.bin"), vec![1u8; 1_500 * 1024]).unwrap();
        std::fs::write(unpinned_dir.join("out.bin"), vec![2u8; 1_500 * 1024]).unwrap();
        std::fs::write(
            pinned_dir.join(crate::detectors::keep_marker::KEEP_MARKER_FILENAME),
            "reason = \"hold scratch\"\n",
        )
        .unwrap();

        let cfg = TmpScratchCollectorConfig {
            enabled: true,
            action: crate::config::CollectorAction::Report,
            dirs: vec![scratch.clone()],
            include_user_tmpdir: false,
            idle_hours: 1,
            min_size_mib: 1,
            exclude: Vec::new(),
        };
        let t3 = T3Snapshot::disabled();
        let proc_snap = idle_proc_snap();
        let now = Utc::now() + ChronoDuration::hours(2);

        // Live scan blocks `pinned_job` and leaves `unpinned_job` eligible.
        let mut id1 = 1usize;
        let rep1 = collect_with_delta(&cfg, Some(&state_dir), now, &t3, &proc_snap, None, &mut id1);
        assert_eq!(rep1.items.len(), 2);
        let canon_pinned = std::fs::canonicalize(&pinned_dir).unwrap();
        let canon_unpinned = std::fs::canonicalize(&unpinned_dir).unwrap();
        let p_item = rep1
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(canon_pinned.as_path()))
            .unwrap();
        assert!(!p_item.eligible);
        assert!(
            p_item
                .block_reasons
                .iter()
                .any(|r| r.contains(".wsgc-keep") && r.contains("hold scratch")),
            "expected .wsgc-keep block reason, got: {:?}",
            p_item.block_reasons
        );
        let u_item = rep1
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(canon_unpinned.as_path()))
            .unwrap();
        assert!(u_item.eligible);

        // Fast Path A also re-checks `.wsgc-keep` live when newly added to `unpinned_job`!
        std::fs::write(
            unpinned_dir.join(crate::detectors::keep_marker::KEEP_MARKER_FILENAME),
            "reason = \"late pin\"\n",
        )
        .unwrap();
        let always_clean = |_: &Path| true;
        let mut id2 = 1usize;
        let rep2 = collect_with_delta(
            &cfg,
            Some(&state_dir),
            now + ChronoDuration::seconds(30),
            &t3,
            &proc_snap,
            Some(&always_clean),
            &mut id2,
        );
        assert!(rep2.detail.contains("root_delta_hits=1"));
        assert!(
            rep2.items.iter().all(|i| !i.eligible),
            "Fast Path A must live-veto newly pinned tmp_scratch entries: {:?}",
            rep2.items
        );
    }
}

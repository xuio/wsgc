use crate::config::T3Config;
use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const T3_CACHE_SCHEMA_VERSION: u32 = 3;
const T3_CACHE_TTL_SECS: i64 = 600;
const T3_CACHE_FILENAME: &str = "t3_snapshot_cache.json";
const INCREMENTAL_MAX_CHANGED_ROWS: usize = 500;

const FLAG_SETTLED: u8 = 1 << 0;
const FLAG_ARCHIVED: u8 = 1 << 1;
const FLAG_PINNED: u8 = 1 << 2;
const FLAG_DELETED: u8 = 1 << 3;
const FLAG_LIVE_ACTIVE: u8 = 1 << 4;
const FLAG_HAS_OPEN_PR: u8 = 1 << 5;
const FLAG_INLINE_ACTIVE: u8 = 1 << 6;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3Attribution {
    pub thread_id: String,
    pub active: bool,
    pub settled: bool,
    pub is_worktree: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3ThreadInfo {
    pub thread_id: String,
    pub worktree_path: Option<PathBuf>,
    pub settled: bool,
    pub archived: bool,
    pub pinned: bool,
    pub deleted: bool,
    pub live_active: bool,
    pub has_open_pr: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3Snapshot {
    pub enabled: bool,
    pub healthy: bool,
    pub health_detail: String,
    pub project_roots: Vec<PathBuf>,
    pub tracked_folders: Vec<PathBuf>,
    pub threads: Vec<T3ThreadInfo>,
    pub scheduled_task_paths: Vec<PathBuf>,
    pub canary_checked: usize,
    pub canary_missing: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileStamp {
    mtime_secs: i64,
    mtime_nanos: u32,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct T3SqliteFingerprint {
    db: Option<FileStamp>,
    wal: Option<FileStamp>,
    shm: Option<FileStamp>,
    cfg_db_path: PathBuf,
    cfg_worktrees_dir: PathBuf,
    cfg_cli_bin: String,
    cfg_require_worktree_canary: bool,
}

impl T3SqliteFingerprint {
    fn capture(cfg: &T3Config) -> Self {
        let wal_path = append_path_suffix(&cfg.db_path, "-wal");
        let shm_path = append_path_suffix(&cfg.db_path, "-shm");
        Self {
            db: capture_file_stamp(&cfg.db_path),
            wal: capture_file_stamp(&wal_path),
            shm: capture_file_stamp(&shm_path),
            cfg_db_path: cfg.db_path.clone(),
            cfg_worktrees_dir: cfg.worktrees_dir.clone(),
            cfg_cli_bin: cfg.cli_bin.clone(),
            cfg_require_worktree_canary: cfg.require_worktree_canary,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct T3TableWatermarks {
    v2_thread_count: usize,
    v2_max_rowid: i64,
    v2_has_updated_at: bool,
    v2_max_updated_at: Option<String>,
    has_projects_table: bool,
    projects_count: usize,
    projects_max_rowid: i64,
    projects_has_updated_at: bool,
    projects_max_updated_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedT3Snapshot {
    schema_version: u32,
    cached_at_secs: i64,
    fingerprint: T3SqliteFingerprint,
    active_runs: usize,
    used_cli_fallback: bool,
    watermarks: T3TableWatermarks,
    project_roots: Vec<PathBuf>,
    tracked_folders: Vec<PathBuf>,
    /// Compact tuple encoding `(thread_id, worktree_path, bitflags)` for sub-2ms deserialization.
    threads: Vec<(String, Option<PathBuf>, u8)>,
    scheduled_task_paths: Vec<PathBuf>,
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn capture_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let (mtime_secs, mtime_nanos) = match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    };
    Some(FileStamp {
        mtime_secs,
        mtime_nanos,
        size: meta.len(),
    })
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn pack_thread_flags_with_inline(t: &T3ThreadInfo, inline_active: bool) -> u8 {
    let mut f = 0u8;
    if t.settled {
        f |= FLAG_SETTLED;
    }
    if t.archived {
        f |= FLAG_ARCHIVED;
    }
    if t.pinned {
        f |= FLAG_PINNED;
    }
    if t.deleted {
        f |= FLAG_DELETED;
    }
    if t.live_active {
        f |= FLAG_LIVE_ACTIVE;
    }
    if t.has_open_pr {
        f |= FLAG_HAS_OPEN_PR;
    }
    if inline_active {
        f |= FLAG_INLINE_ACTIVE;
    }
    f
}

fn unpack_thread_info_with_inline(
    (thread_id, worktree_path, flags): (String, Option<PathBuf>, u8),
) -> (T3ThreadInfo, bool) {
    let info = T3ThreadInfo {
        thread_id,
        worktree_path,
        settled: (flags & FLAG_SETTLED) != 0,
        archived: (flags & FLAG_ARCHIVED) != 0,
        pinned: (flags & FLAG_PINNED) != 0,
        deleted: (flags & FLAG_DELETED) != 0,
        live_active: (flags & FLAG_LIVE_ACTIVE) != 0,
        has_open_pr: (flags & FLAG_HAS_OPEN_PR) != 0,
    };
    let inline_active = (flags & FLAG_INLINE_ACTIVE) != 0;
    (info, inline_active)
}

fn read_eligible_cached_entry(
    cache_path: &Path,
    cfg: &T3Config,
    now_secs: i64,
) -> Option<CachedT3Snapshot> {
    let bytes = std::fs::read(cache_path).ok()?;
    let entry: CachedT3Snapshot = serde_json::from_slice(&bytes).ok()?;
    if entry.schema_version != T3_CACHE_SCHEMA_VERSION {
        return None;
    }
    if now_secs < entry.cached_at_secs || now_secs - entry.cached_at_secs > T3_CACHE_TTL_SECS {
        return None;
    }
    if entry.fingerprint.cfg_db_path != cfg.db_path
        || entry.fingerprint.cfg_worktrees_dir != cfg.worktrees_dir
        || entry.fingerprint.cfg_cli_bin != cfg.cli_bin
        || entry.fingerprint.cfg_require_worktree_canary != cfg.require_worktree_canary
    {
        return None;
    }
    if entry.used_cli_fallback {
        return None;
    }
    Some(entry)
}

fn verify_worktrees_canary(
    cfg: &T3Config,
    known_worktrees: &HashSet<&Path>,
) -> (usize, Vec<PathBuf>) {
    if !(cfg.require_worktree_canary && cfg.worktrees_dir.is_dir()) {
        return (0, Vec::new());
    }
    let canary_dirs: Vec<PathBuf> = collect_t3_worktree_dirs(&cfg.worktrees_dir)
        .into_iter()
        .map(|d| canonical_or_raw(&d))
        .collect();
    let checked = canary_dirs.len();
    let missing = canary_dirs
        .into_iter()
        .filter(|d| !known_worktrees.contains(d.as_path()))
        .collect();
    (checked, missing)
}

fn try_fast_fingerprint_hit(
    entry: &CachedT3Snapshot,
    cfg: &T3Config,
    fp: &T3SqliteFingerprint,
) -> Option<T3Snapshot> {
    if entry.fingerprint != *fp {
        return None;
    }
    // CRITICAL SAFETY INVARIANT: if cached state saw active runs, NEVER serve from the
    // zero-SQLite fingerprint cache — always open SQLite read-only to check live runs.
    if entry.active_runs > 0 {
        return None;
    }

    // CRITICAL SAFETY INVARIANT: even on a SQLite fingerprint hit, ALWAYS run the fast (<1ms)
    // live canary check against `cfg.worktrees_dir` so any brand-new worktree triggers an
    // immediate live SQLite reload (and fail-closed if untracked).
    let known_worktrees: HashSet<&Path> = entry
        .threads
        .iter()
        .filter_map(|(_, wt, _)| wt.as_deref())
        .collect();
    let (canary_checked, canary_missing) = verify_worktrees_canary(cfg, &known_worktrees);
    if !canary_missing.is_empty() {
        return None;
    }

    let threads: Vec<T3ThreadInfo> = entry
        .threads
        .iter()
        .cloned()
        .map(|row| unpack_thread_info_with_inline(row).0)
        .collect();
    let health_detail = format!(
        "ok (cached): {} projects, {} v2 threads, canary {}/{} worktrees matched",
        entry.project_roots.len(),
        entry.watermarks.v2_thread_count,
        canary_checked,
        canary_checked
    );

    Some(T3Snapshot {
        enabled: true,
        healthy: true,
        health_detail,
        project_roots: entry.project_roots.clone(),
        tracked_folders: entry.tracked_folders.clone(),
        threads,
        scheduled_task_paths: entry.scheduled_task_paths.clone(),
        canary_checked,
        canary_missing: Vec::new(),
    })
}

/// Exact incremental SQLite refresh (~0.5–3ms instead of ~150–250ms full scan) when
/// `statev2.sqlite-wal` changed (e.g. a heartbeat or single thread update) or active runs
/// require a live check.
///
/// Opens `statev2.sqlite` strictly read-only, ALWAYS queries all live runtime active-run
/// tables and ALWAYS enforces the live worktree canary. Uses covering-index watermark queries
/// (`COUNT(*)`, `MAX(rowid)`, `MAX(updated_at)`) and a two-step covering-index + primary
/// `rowid` fetch for changed rows so megabytes of untouched `payload_json` blobs are never read.
/// Returns `None` on any deletion, rowid reset, schema change, mass update (>500 rows), or
/// canary mismatch so `load_cached` falls back cleanly to a full SQLite read.
fn try_incremental_sqlite_refresh(
    cfg: &T3Config,
    entry: CachedT3Snapshot,
    state_dir: &Path,
    fp_before: &T3SqliteFingerprint,
) -> Option<T3Snapshot> {
    // Only safe when `orchestration_v2_projection_threads` has an `updated_at` column
    // so in-place UPDATEs are reliably detected without scanning `payload_json`.
    if !entry.watermarks.v2_has_updated_at {
        return None;
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&cfg.db_path, flags).ok()?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 2000;")
        .ok()?;

    let tables = list_tables(&conn).ok()?;
    if !tables.contains("orchestration_v2_projection_threads")
        || !tables.contains("orchestration_v2_projection_runs")
    {
        return None;
    }

    let v2_cols = table_columns(&conn, "orchestration_v2_projection_threads").ok()?;
    if !v2_cols.contains("payload_json") || !v2_cols.contains("updated_at") {
        return None;
    }

    let cur_wm = query_table_watermarks(&conn, &tables, &v2_cols).ok()?;
    if cur_wm.has_projects_table != entry.watermarks.has_projects_table {
        return None;
    }
    // Deletions, vacuums, or timestamp regressions fall back cleanly to full read.
    if cur_wm.v2_thread_count < entry.watermarks.v2_thread_count
        || cur_wm.v2_max_rowid < entry.watermarks.v2_max_rowid
        || cur_wm.v2_max_updated_at < entry.watermarks.v2_max_updated_at
    {
        return None;
    }

    // ALWAYS query live active runs from all 5 indexed runtime tables (<1ms).
    let active_thread_ids = query_active_thread_ids(&conn, &tables);

    // Refresh `projection_projects` (~0.1ms) only if its watermarks changed or lack `updated_at`.
    let (project_roots, tracked_folders) = if cur_wm.has_projects_table {
        let projects_unchanged = cur_wm.projects_has_updated_at
            && entry.watermarks.projects_has_updated_at
            && cur_wm.projects_count == entry.watermarks.projects_count
            && cur_wm.projects_max_rowid == entry.watermarks.projects_max_rowid
            && cur_wm.projects_max_updated_at == entry.watermarks.projects_max_updated_at;
        if projects_unchanged {
            (entry.project_roots, entry.tracked_folders)
        } else {
            read_projection_projects(&conn).ok()?
        }
    } else {
        (Vec::new(), Vec::new())
    };

    let threads_unchanged = cur_wm.v2_thread_count == entry.watermarks.v2_thread_count
        && cur_wm.v2_max_rowid == entry.watermarks.v2_max_rowid
        && cur_wm.v2_max_updated_at == entry.watermarks.v2_max_updated_at;

    let run_canary = cfg.require_worktree_canary && cfg.worktrees_dir.is_dir();

    if threads_unchanged {
        let mut unpacked: Vec<(T3ThreadInfo, bool)> = entry
            .threads
            .into_iter()
            .map(unpack_thread_info_with_inline)
            .collect();

        // If any live active runtime thread_id is not in our cached subset, check by PK
        // whether it actually has a worktree or is unsettled/pinned; if so, fall back to full load.
        if !active_thread_ids.is_empty() {
            let cached_ids: HashSet<&str> = unpacked
                .iter()
                .map(|(t, _)| t.thread_id.as_str())
                .collect();
            for active_tid in &active_thread_ids {
                if !cached_ids.contains(active_tid.as_str()) {
                    let row = fetch_v2_thread_by_id(&conn, active_tid).ok()?;
                    if let Some(rt) = row
                        && (rt.raw_worktree_path.is_some() || !rt.settled || rt.pinned)
                    {
                        return None;
                    }
                }
            }
        }

        let mut active_runs = active_thread_ids.len();
        let mut inline_active_ids: HashSet<String> = HashSet::new();
        for (t, inline_active) in &mut unpacked {
            if *inline_active {
                inline_active_ids.insert(t.thread_id.clone());
            }
            t.live_active = *inline_active || active_thread_ids.contains(&t.thread_id);
            if *inline_active && !active_thread_ids.contains(&t.thread_id) {
                active_runs += 1;
            }
        }

        let threads: Vec<T3ThreadInfo> = unpacked.into_iter().map(|(t, _)| t).collect();
        let known_worktrees: HashSet<&Path> = threads
            .iter()
            .filter_map(|t| t.worktree_path.as_deref())
            .collect();
        let (canary_checked, canary_missing) = verify_worktrees_canary(cfg, &known_worktrees);
        if !canary_missing.is_empty() {
            // Fall through to full SQLite read so untracked worktree either gets found or fails closed.
            return None;
        }

        let health_detail = format!(
            "ok (cached, wal-verified): {} projects, {} v2 threads, canary {}/{} worktrees matched",
            project_roots.len(),
            cur_wm.v2_thread_count,
            canary_checked,
            canary_checked
        );
        let snap = T3Snapshot {
            enabled: true,
            healthy: true,
            health_detail,
            project_roots,
            tracked_folders,
            threads,
            scheduled_task_paths: entry.scheduled_task_paths,
            canary_checked,
            canary_missing: Vec::new(),
        };

        let fp_after = T3SqliteFingerprint::capture(cfg);
        if fp_after == *fp_before {
            save_cached_snapshot(
                state_dir,
                &snap,
                &inline_active_ids,
                fp_after,
                entry.cached_at_secs,
                active_runs,
                false,
                cur_wm,
            );
        }
        return Some(snap);
    }

    // Rows were inserted (`rowid > prev`) or updated (`updated_at > prev`).
    // If count grew without max_rowid or max_updated_at advancing (gap fill), fall back to full load.
    if cur_wm.v2_max_rowid == entry.watermarks.v2_max_rowid
        && cur_wm.v2_max_updated_at == entry.watermarks.v2_max_updated_at
    {
        return None;
    }

    let changed_rowids = query_changed_v2_rowids(
        &conn,
        entry.watermarks.v2_max_rowid,
        entry.watermarks.v2_max_updated_at.as_deref(),
    )
    .ok()?;
    if changed_rowids.is_empty() || changed_rowids.len() > INCREMENTAL_MAX_CHANGED_ROWS {
        return None;
    }

    let changed_raw = fetch_v2_threads_by_rowids(&conn, &changed_rowids).ok()?;
    let changed_count = changed_raw.len();

    let canary_dirs: Vec<PathBuf> = if run_canary {
        collect_t3_worktree_dirs(&cfg.worktrees_dir)
            .into_iter()
            .map(|d| canonical_or_raw(&d))
            .collect()
    } else {
        Vec::new()
    };
    let canary_set: HashSet<PathBuf> = canary_dirs.iter().cloned().collect();
    let canon_wt_root = run_canary.then(|| canonical_or_raw(&cfg.worktrees_dir));
    let mut parent_canon_cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();

    // Index existing cached threads by `thread_id` for O(1) incremental merge.
    let mut merged: Vec<(T3ThreadInfo, bool)> = entry
        .threads
        .into_iter()
        .map(unpack_thread_info_with_inline)
        .collect();
    let mut index_by_id: HashMap<String, usize> = merged
        .iter()
        .enumerate()
        .map(|(i, (t, _))| (t.thread_id.clone(), i))
        .collect();
    let mut remove_ids: HashSet<String> = HashSet::new();

    for rt in changed_raw {
        let keep_in_subset = rt.raw_worktree_path.is_some() || !rt.settled || rt.pinned;
        if !keep_in_subset {
            remove_ids.insert(rt.thread_id);
            continue;
        }
        remove_ids.remove(&rt.thread_id);
        let wt = rt.raw_worktree_path.map(|raw_s| {
            resolve_worktree_path_fast(
                Path::new(&raw_s),
                canon_wt_root.as_deref(),
                &canary_set,
                &mut parent_canon_cache,
            )
        });
        let info = T3ThreadInfo {
            thread_id: rt.thread_id.clone(),
            worktree_path: wt,
            settled: rt.settled,
            archived: rt.archived,
            pinned: rt.pinned,
            deleted: rt.deleted,
            live_active: rt.inline_active,
            has_open_pr: rt.has_open_pr,
        };
        if let Some(&idx) = index_by_id.get(&rt.thread_id) {
            merged[idx] = (info, rt.inline_active);
        } else {
            let idx = merged.len();
            index_by_id.insert(rt.thread_id, idx);
            merged.push((info, rt.inline_active));
        }
    }

    if !remove_ids.is_empty() {
        merged.retain(|(t, _)| !remove_ids.contains(&t.thread_id));
    }

    // Recompute live_active & active_runs across the merged set.
    let mut active_runs = active_thread_ids.len();
    let mut inline_active_ids: HashSet<String> = HashSet::new();
    let mut known_worktrees: HashSet<PathBuf> = HashSet::new();
    let mut threads = Vec::with_capacity(merged.len());
    for (mut t, inline_active) in merged {
        if inline_active {
            inline_active_ids.insert(t.thread_id.clone());
        }
        t.live_active = inline_active || active_thread_ids.contains(&t.thread_id);
        if inline_active && !active_thread_ids.contains(&t.thread_id) {
            active_runs += 1;
        }
        if let Some(ref w) = t.worktree_path {
            known_worktrees.insert(w.clone());
        }
        threads.push(t);
    }

    let canary_checked = canary_dirs.len();
    let canary_missing: Vec<PathBuf> = canary_dirs
        .into_iter()
        .filter(|canon| !known_worktrees.contains(canon))
        .collect();
    if !canary_missing.is_empty() {
        return None;
    }

    let health_detail = format!(
        "ok (incremental +{} rows): {} projects, {} v2 threads, canary {}/{} worktrees matched",
        changed_count,
        project_roots.len(),
        cur_wm.v2_thread_count,
        canary_checked,
        canary_checked
    );
    let snap = T3Snapshot {
        enabled: true,
        healthy: true,
        health_detail,
        project_roots,
        tracked_folders,
        threads,
        scheduled_task_paths: entry.scheduled_task_paths,
        canary_checked,
        canary_missing: Vec::new(),
    };

    let fp_after = T3SqliteFingerprint::capture(cfg);
    if fp_after == *fp_before {
        save_cached_snapshot(
            state_dir,
            &snap,
            &inline_active_ids,
            fp_after,
            entry.cached_at_secs,
            active_runs,
            false,
            cur_wm,
        );
    }
    Some(snap)
}

#[allow(clippy::too_many_arguments)]
fn save_cached_snapshot(
    state_dir: &Path,
    snap: &T3Snapshot,
    inline_active_ids: &HashSet<String>,
    fp: T3SqliteFingerprint,
    cached_at_secs: i64,
    active_runs: usize,
    used_cli_fallback: bool,
    watermarks: T3TableWatermarks,
) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let entry = CachedT3Snapshot {
        schema_version: T3_CACHE_SCHEMA_VERSION,
        cached_at_secs,
        fingerprint: fp,
        active_runs,
        used_cli_fallback,
        watermarks,
        project_roots: snap.project_roots.clone(),
        tracked_folders: snap.tracked_folders.clone(),
        threads: snap
            .threads
            .iter()
            .map(|t| {
                let inline = inline_active_ids.contains(&t.thread_id);
                (
                    t.thread_id.clone(),
                    t.worktree_path.clone(),
                    pack_thread_flags_with_inline(t, inline),
                )
            })
            .collect(),
        scheduled_task_paths: snap.scheduled_task_paths.clone(),
    };
    let Ok(bytes) = serde_json::to_vec(&entry) else {
        return;
    };
    let tmp_path = state_dir.join(format!("{}.tmp.{}", T3_CACHE_FILENAME, std::process::id()));
    let final_path = state_dir.join(T3_CACHE_FILENAME);
    if std::fs::write(&tmp_path, &bytes).is_ok() {
        if std::fs::rename(&tmp_path, &final_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
    } else {
        let _ = std::fs::remove_file(&tmp_path);
    }
}

impl T3Snapshot {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            healthy: true,
            health_detail: "T3 detector disabled by policy".into(),
            project_roots: Vec::new(),
            tracked_folders: Vec::new(),
            threads: Vec::new(),
            scheduled_task_paths: Vec::new(),
            canary_checked: 0,
            canary_missing: Vec::new(),
        }
    }

    pub fn load(cfg: &T3Config) -> Self {
        Self::load_cached(cfg, None)
    }

    pub fn load_cached(cfg: &T3Config, state_dir: Option<&Path>) -> Self {
        if !cfg.enabled {
            return Self::disabled();
        }
        if !cfg.db_path.exists() {
            // T3 Code may not be installed on every machine; fail-closed only if
            // worktrees_dir exists while db_path is missing!
            if cfg.worktrees_dir.is_dir() {
                return Self {
                    enabled: true,
                    healthy: false,
                    health_detail: format!(
                        "T3 worktrees dir {} exists but DB {} is missing (fail-closed)",
                        cfg.worktrees_dir.display(),
                        cfg.db_path.display()
                    ),
                    project_roots: Vec::new(),
                    tracked_folders: Vec::new(),
                    threads: Vec::new(),
                    scheduled_task_paths: Vec::new(),
                    canary_checked: 0,
                    canary_missing: Vec::new(),
                };
            }
            return Self {
                enabled: true,
                healthy: true,
                health_detail: "T3 Code not installed on this host (no DB or worktrees dir)".into(),
                project_roots: Vec::new(),
                tracked_folders: Vec::new(),
                threads: Vec::new(),
                scheduled_task_paths: Vec::new(),
                canary_checked: 0,
                canary_missing: Vec::new(),
            };
        }

        let fp_before = state_dir.map(|_| T3SqliteFingerprint::capture(cfg));
        let now_secs = unix_now_secs();

        if let (Some(dir), Some(fp)) = (state_dir, fp_before.as_ref()) {
            let cache_path = dir.join(T3_CACHE_FILENAME);
            if let Some(entry) = read_eligible_cached_entry(&cache_path, cfg, now_secs) {
                if let Some(cached) = try_fast_fingerprint_hit(&entry, cfg, fp) {
                    return cached;
                }
                if let Some(refreshed) = try_incremental_sqlite_refresh(cfg, entry, dir, fp) {
                    return refreshed;
                }
            }
        }

        match Self::load_inner(cfg) {
            Ok((snap, inline_active_ids, active_runs, used_cli_fallback, watermarks)) => {
                if let (Some(dir), Some(fp_b)) = (state_dir, fp_before)
                    && snap.healthy
                {
                    // Guard against concurrent SQLite mutation during our live read:
                    // only persist cache if the DB/WAL/SHM fingerprint is unchanged.
                    let fp_after = T3SqliteFingerprint::capture(cfg);
                    if fp_after == fp_b {
                        save_cached_snapshot(
                            dir,
                            &snap,
                            &inline_active_ids,
                            fp_b,
                            now_secs,
                            active_runs,
                            used_cli_fallback,
                            watermarks,
                        );
                    }
                }
                snap
            }
            Err(err) => Self {
                enabled: true,
                healthy: false,
                health_detail: format!("T3 SQLite/CLI discovery failed (fail-closed): {}", err),
                project_roots: Vec::new(),
                tracked_folders: Vec::new(),
                threads: Vec::new(),
                scheduled_task_paths: Vec::new(),
                canary_checked: 0,
                canary_missing: Vec::new(),
            },
        }
    }

    #[allow(clippy::type_complexity)]
    fn load_inner(
        cfg: &T3Config,
    ) -> Result<(Self, HashSet<String>, usize, bool, T3TableWatermarks), String> {
        // Strictly WAL-safe read-only mode (NEVER `immutable=1`).
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&cfg.db_path, flags)
            .map_err(|e| format!("open {}: {}", cfg.db_path.display(), e))?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 2000;")
            .map_err(|e| format!("set pragmas: {}", e))?;

        let tables = list_tables(&conn)?;

        // T3 v2's SQLite projection tables (`orchestration_v2_projection_runs`,
        // `orchestration_v2_projection_runtime_requests`, `orchestration_v2_projection_subagents`,
        // `orchestration_v2_thread_launch_workflows`) already persist live execution state in
        // indexed WAL-safe tables (<1ms, zero subprocesses). Only invoke the slower `t3` CLI
        // live probe when `orchestration_v2_projection_runs` is absent, and run it concurrently
        // with SQLite + worktree canary!
        let has_v2_runs_table = tables.contains("orchestration_v2_projection_runs");
        let run_canary = cfg.require_worktree_canary && cfg.worktrees_dir.is_dir();

        let (sqlite_res, canary_dirs, cli_active) = std::thread::scope(|s| {
            let h_canary = run_canary.then(|| {
                s.spawn(|| {
                    collect_t3_worktree_dirs(&cfg.worktrees_dir)
                        .into_iter()
                        .map(|d| canonical_or_raw(&d))
                        .collect::<Vec<PathBuf>>()
                })
            });
            let h_cli = (!has_v2_runs_table)
                .then(|| s.spawn(|| probe_t3_cli_active_threads(&cfg.cli_bin)));

            let sqlite_res = read_t3_sqlite(&conn, &tables);

            let canary_dirs = h_canary
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default();
            let cli_active = h_cli.and_then(|h| h.join().ok().flatten());
            (sqlite_res, canary_dirs, cli_active)
        });

        let SqliteT3Data {
            project_roots,
            tracked_folders,
            watermarks,
            raw_threads,
            mut active_thread_ids,
        } = sqlite_res?;

        if let Some(cli_map) = cli_active {
            for (tid, is_active) in cli_map {
                if is_active {
                    active_thread_ids.insert(tid);
                }
            }
        }

        let canary_set: HashSet<PathBuf> = canary_dirs.iter().cloned().collect();
        let canon_wt_root = run_canary.then(|| canonical_or_raw(&cfg.worktrees_dir));
        let mut parent_canon_cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();

        let mut threads = Vec::with_capacity(raw_threads.len());
        let mut known_worktrees: HashSet<PathBuf> = HashSet::new();
        let mut inline_active_ids: HashSet<String> = HashSet::new();
        let mut active_runs: usize = active_thread_ids.len();

        for rt in raw_threads {
            let wt = rt.raw_worktree_path.map(|raw_s| {
                resolve_worktree_path_fast(
                    Path::new(&raw_s),
                    canon_wt_root.as_deref(),
                    &canary_set,
                    &mut parent_canon_cache,
                )
            });
            if let Some(ref w) = wt {
                known_worktrees.insert(w.clone());
            }
            if rt.inline_active {
                inline_active_ids.insert(rt.thread_id.clone());
            }
            let live_active = rt.inline_active || active_thread_ids.contains(&rt.thread_id);
            if rt.inline_active && !active_thread_ids.contains(&rt.thread_id) {
                active_runs += 1;
            }
            threads.push(T3ThreadInfo {
                thread_id: rt.thread_id,
                worktree_path: wt,
                settled: rt.settled,
                archived: rt.archived,
                pinned: rt.pinned,
                deleted: rt.deleted,
                live_active,
                has_open_pr: rt.has_open_pr,
            });
        }

        // Nightly schema canary: verify that every directory under ~/.t3/worktrees/<project>/<wt>
        // (depth 1 or 2) is accounted for in `orchestration_v2_projection_threads`.
        let canary_checked = canary_dirs.len();
        let mut canary_missing = Vec::new();
        for canon in canary_dirs {
            if !known_worktrees.contains(&canon) {
                canary_missing.push(canon);
            }
        }

        let healthy = canary_missing.is_empty();
        let health_detail = if healthy {
            format!(
                "ok: {} projects, {} v2 threads, canary {}/{} worktrees matched",
                project_roots.len(),
                watermarks.v2_thread_count,
                canary_checked,
                canary_checked
            )
        } else {
            format!(
                "canary failed: {} of {} dirs under {} not found in orchestration_v2_projection_threads (fail-closed)",
                canary_missing.len(),
                canary_checked,
                cfg.worktrees_dir.display()
            )
        };

        Ok((
            Self {
                enabled: true,
                healthy,
                health_detail,
                project_roots,
                tracked_folders,
                threads,
                scheduled_task_paths: Vec::new(),
                canary_checked,
                canary_missing,
            },
            inline_active_ids,
            active_runs,
            !has_v2_runs_table,
            watermarks,
        ))
    }

    pub fn health(&self) -> DetectorHealth {
        DetectorHealth {
            name: "t3_code".into(),
            ok: self.healthy,
            detail: self.health_detail.clone(),
        }
    }

    /// Look up the best-matching T3 Code thread for provenance attribution.
    /// Prefers an active thread over a settled thread when multiple threads overlap a path.
    pub fn lookup_attribution(&self, path: &Path) -> Option<T3Attribution> {
        if !self.enabled || !self.healthy {
            return None;
        }
        let canon = canonical_or_raw(path);
        let mut best: Option<T3Attribution> = None;

        for t in &self.threads {
            let Some(ref wt) = t.worktree_path else {
                continue;
            };
            if paths_overlap(&canon, wt) {
                let active = !t.deleted && (t.live_active || !t.settled || t.pinned || t.has_open_pr);
                let cand = T3Attribution {
                    thread_id: t.thread_id.clone(),
                    active,
                    settled: t.settled || t.archived || t.deleted,
                    is_worktree: true,
                };
                if active {
                    return Some(cand);
                }
                if best.is_none() {
                    best = Some(cand);
                }
            }
        }
        best
    }

    /// Evaluate T3 protection for a candidate path.
    /// `is_root_or_worktree_removal` distinguishes removing a directory/worktree itself
    /// from dehydrating a regenerable build cache *inside* an idle project.
    pub fn check_path(
        &self,
        candidate: &Path,
        is_root_or_worktree_removal: bool,
    ) -> DetectorVerdict {
        if !self.enabled {
            return DetectorVerdict {
                detector: "t3_code".into(),
                state: ActivityState::Idle,
                reason: "T3 detector disabled".into(),
            };
        }
        if !self.healthy {
            return DetectorVerdict {
                detector: "t3_code".into(),
                state: ActivityState::Unknown,
                reason: self.health_detail.clone(),
            };
        }

        let canon = canonical_or_raw(candidate);

        // 1. Check all non-deleted threads overlapping this path.
        for t in &self.threads {
            if t.deleted {
                continue;
            }
            let Some(ref wt) = t.worktree_path else {
                continue;
            };
            if !paths_overlap(&canon, wt) {
                continue;
            }
            if t.live_active {
                return DetectorVerdict {
                    detector: "t3_code".into(),
                    state: ActivityState::Active,
                    reason: format!(
                        "T3 thread {} is actively running at {}",
                        t.thread_id,
                        wt.display()
                    ),
                };
            }
            if t.pinned {
                return DetectorVerdict {
                    detector: "t3_code".into(),
                    state: ActivityState::Active,
                    reason: format!("T3 thread {} is pinned at {}", t.thread_id, wt.display()),
                };
            }
            if t.has_open_pr {
                return DetectorVerdict {
                    detector: "t3_code".into(),
                    state: ActivityState::Active,
                    reason: format!(
                        "T3 thread {} has an open PR at {}",
                        t.thread_id,
                        wt.display()
                    ),
                };
            }
            if !t.settled && !t.archived {
                // Active unsettled thread protects worktree removal unconditionally.
                // For regenerable build caches inside an unsettled thread, still block
                // unless the thread is settled/archived.
                return DetectorVerdict {
                    detector: "t3_code".into(),
                    state: ActivityState::Active,
                    reason: format!(
                        "T3 thread {} is unsettled/active at {}",
                        t.thread_id,
                        wt.display()
                    ),
                };
            }
        }

        // 2. If removing a project root / worktree itself, protect registered T3 project roots
        //    and tracked folders unconditionally.
        if is_root_or_worktree_removal {
            for p in self.project_roots.iter().chain(self.tracked_folders.iter()) {
                if paths_overlap(&canon, p) {
                    return DetectorVerdict {
                        detector: "t3_code".into(),
                        state: ActivityState::Active,
                        reason: format!(
                            "path overlaps registered T3 project/tracked folder {}",
                            p.display()
                        ),
                    };
                }
            }
        }

        DetectorVerdict {
            detector: "t3_code".into(),
            state: ActivityState::Idle,
            reason: "no active/unsettled T3 thread references this path".into(),
        }
    }
}

struct RawV2Thread {
    thread_id: String,
    raw_worktree_path: Option<String>,
    settled: bool,
    archived: bool,
    pinned: bool,
    deleted: bool,
    inline_active: bool,
    has_open_pr: bool,
}

struct SqliteT3Data {
    project_roots: Vec<PathBuf>,
    tracked_folders: Vec<PathBuf>,
    watermarks: T3TableWatermarks,
    raw_threads: Vec<RawV2Thread>,
    active_thread_ids: HashSet<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum PendingTasksField {
    Count(usize),
    List(Vec<serde::de::IgnoredAny>),
    #[default]
    Null,
}

impl PendingTasksField {
    fn has_pending(&self) -> bool {
        match self {
            Self::Count(n) => *n > 0,
            Self::List(items) => !items.is_empty(),
            Self::Null => false,
        }
    }
}

fn is_active_status(status: &str) -> bool {
    matches!(
        status.to_ascii_lowercase().as_str(),
        "running" | "starting" | "working" | "waiting" | "queued" | "preparing" | "pending"
    )
}

const V2_THREAD_SELECT_SQL_PREFIX: &str = r#"
SELECT thread_id,
       CASE WHEN json_type(payload_json, '$.worktreePath') = 'text'
            THEN json_extract(payload_json, '$.worktreePath')
       END,
       json_extract(payload_json, '$.settledAt') IS NOT NULL,
       json_extract(payload_json, '$.archivedAt') IS NOT NULL,
       (json_extract(payload_json, '$.pinnedAt') IS NOT NULL
            OR coalesce(json_extract(payload_json, '$.pinned') = 1, 0)),
       json_extract(payload_json, '$.deletedAt') IS NOT NULL,
       CASE WHEN json_type(payload_json, '$.status') = 'text'
            THEN json_extract(payload_json, '$.status')
       END,
       coalesce(json_extract(payload_json, '$.waitingForInput') = 1, 0),
       coalesce(json_extract(payload_json, '$.blockedOnThreadWait') = 1, 0),
       CASE json_type(payload_json, '$.pendingBackgroundTasks')
            WHEN 'integer' THEN coalesce(json_extract(payload_json, '$.pendingBackgroundTasks') > 0, 0)
            WHEN 'array' THEN coalesce(json_array_length(payload_json, '$.pendingBackgroundTasks') > 0, 0)
            ELSE 0
       END,
       (lower(coalesce(json_extract(payload_json, '$.linkedPullRequest.state'), '')) = 'open'
            OR lower(coalesce(json_extract(payload_json, '$.branchPullRequest.state'), '')) = 'open'
            OR coalesce(json_extract(payload_json, '$.hasOpenPr') = 1, 0)
            OR coalesce(json_type(payload_json, '$.openPr') = 'true', 0)
            OR lower(coalesce(json_extract(payload_json, '$.openPr.state'), '')) = 'open'
            OR CASE
                 WHEN json_type(payload_json, '$.pullRequests') = 'array'
                  AND json_array_length(payload_json, '$.pullRequests') > 0
                 THEN EXISTS (
                     SELECT 1
                     FROM json_each(payload_json, '$.pullRequests')
                     WHERE lower(coalesce(json_extract(value, '$.state'), '')) = 'open'
                 )
                 ELSE 0
            END)
FROM orchestration_v2_projection_threads
"#;

fn parse_v2_thread_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawV2Thread> {
    let thread_id: String = row.get(0)?;
    let raw_worktree_path: Option<String> = row
        .get::<_, Option<String>>(1)?
        .filter(|s| !s.is_empty());
    let settled: bool = row.get(2)?;
    let archived: bool = row.get(3)?;
    let pinned: bool = row.get(4)?;
    let deleted: bool = row.get(5)?;
    let status: Option<String> = row.get(6)?;
    let waiting_for_input: bool = row.get(7)?;
    let blocked_on_thread_wait: bool = row.get(8)?;
    let has_pending_bg: bool = row.get(9)?;
    let has_open_pr: bool = row.get(10)?;

    let inline_active = waiting_for_input
        || blocked_on_thread_wait
        || has_pending_bg
        || status.as_deref().is_some_and(is_active_status);

    Ok(RawV2Thread {
        thread_id,
        raw_worktree_path,
        settled,
        archived,
        pinned,
        deleted,
        inline_active,
        has_open_pr,
    })
}

fn read_projection_projects(conn: &Connection) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let mut project_roots = Vec::new();
    let mut tracked_folders = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT workspace_root, tracked_folders_json FROM projection_projects WHERE deleted_at IS NULL",
        )
        .map_err(|e| format!("query projection_projects: {}", e))?;
    let rows = stmt
        .query_map([], |row| {
            let root: String = row.get(0)?;
            let tracked: Option<String> = row.get(1)?;
            Ok((root, tracked))
        })
        .map_err(|e| format!("map projection_projects: {}", e))?;

    for row in rows {
        let (root, tracked_json) = row.map_err(|e| e.to_string())?;
        if !root.is_empty() {
            project_roots.push(canonical_or_raw(Path::new(&root)));
        }
        if let Some(raw) = tracked_json
            && let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&raw)
        {
            for item in items {
                if let Some(p) = item.get("path").and_then(|v| v.as_str()) {
                    tracked_folders.push(canonical_or_raw(Path::new(p)));
                }
            }
        }
    }
    Ok((project_roots, tracked_folders))
}

fn query_table_watermarks(
    conn: &Connection,
    tables: &HashSet<String>,
    v2_cols: &HashSet<String>,
) -> Result<T3TableWatermarks, String> {
    let mut wm = T3TableWatermarks::default();

    if tables.contains("orchestration_v2_projection_threads") {
        let has_upd = v2_cols.contains("updated_at");
        wm.v2_has_updated_at = has_upd;
        if has_upd {
            let (cnt, max_rid, max_upd): (i64, i64, Option<String>) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(MAX(rowid), 0), MAX(updated_at) FROM orchestration_v2_projection_threads",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|e| format!("v2 thread watermarks: {}", e))?;
            wm.v2_thread_count = cnt.max(0) as usize;
            wm.v2_max_rowid = max_rid;
            wm.v2_max_updated_at = max_upd;
        } else {
            let (cnt, max_rid): (i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM orchestration_v2_projection_threads",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(|e| format!("v2 thread count: {}", e))?;
            wm.v2_thread_count = cnt.max(0) as usize;
            wm.v2_max_rowid = max_rid;
        }
    }

    if tables.contains("projection_projects") {
        wm.has_projects_table = true;
        let proj_cols = table_columns(conn, "projection_projects")?;
        let has_upd = proj_cols.contains("updated_at");
        wm.projects_has_updated_at = has_upd;
        if has_upd {
            let (cnt, max_rid, max_upd): (i64, i64, Option<String>) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(MAX(rowid), 0), MAX(updated_at) FROM projection_projects",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|e| format!("projection_projects watermarks: {}", e))?;
            wm.projects_count = cnt.max(0) as usize;
            wm.projects_max_rowid = max_rid;
            wm.projects_max_updated_at = max_upd;
        } else {
            let (cnt, max_rid): (i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM projection_projects",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(|e| format!("projection_projects count: {}", e))?;
            wm.projects_count = cnt.max(0) as usize;
            wm.projects_max_rowid = max_rid;
        }
    }

    Ok(wm)
}

/// Find changed rowids using the covering index (`project_id, updated_at, rowid`) without
/// touching `payload_json` table B-tree pages (~0.35ms even on 8,890-row DBs).
fn query_changed_v2_rowids(
    conn: &Connection,
    prev_max_rowid: i64,
    prev_max_updated_at: Option<&str>,
) -> Result<Vec<i64>, String> {
    let mut rowids = Vec::new();
    if let Some(prev_upd) = prev_max_updated_at {
        let mut stmt = conn
            .prepare(
                "SELECT rowid FROM orchestration_v2_projection_threads WHERE rowid > ?1 \
                 UNION \
                 SELECT rowid FROM orchestration_v2_projection_threads WHERE updated_at >= ?2",
            )
            .map_err(|e| format!("prepare changed v2 rowids: {}", e))?;
        let rows = stmt
            .query_map(rusqlite::params![prev_max_rowid, prev_upd], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|e| format!("query changed v2 rowids: {}", e))?;
        for r in rows {
            rowids.push(r.map_err(|e| e.to_string())?);
        }
    } else {
        let mut stmt = conn
            .prepare("SELECT rowid FROM orchestration_v2_projection_threads WHERE rowid > ?1")
            .map_err(|e| format!("prepare new v2 rowids: {}", e))?;
        let rows = stmt
            .query_map(rusqlite::params![prev_max_rowid], |r| r.get::<_, i64>(0))
            .map_err(|e| format!("query new v2 rowids: {}", e))?;
        for r in rows {
            rowids.push(r.map_err(|e| e.to_string())?);
        }
    }
    Ok(rowids)
}

fn fetch_v2_threads_by_rowids(
    conn: &Connection,
    rowids: &[i64],
) -> Result<Vec<RawV2Thread>, String> {
    let sql = format!("{} WHERE rowid = ?1", V2_THREAD_SELECT_SQL_PREFIX);
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("prepare v2 thread by rowid: {}", e))?;
    let mut out = Vec::with_capacity(rowids.len());
    for &rid in rowids {
        let mut rows = stmt
            .query(rusqlite::params![rid])
            .map_err(|e| format!("query v2 thread rowid {}: {}", rid, e))?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            out.push(parse_v2_thread_row(row).map_err(|e| e.to_string())?);
        }
    }
    Ok(out)
}

fn fetch_v2_thread_by_id(
    conn: &Connection,
    thread_id: &str,
) -> Result<Option<RawV2Thread>, String> {
    let sql = format!("{} WHERE thread_id = ?1", V2_THREAD_SELECT_SQL_PREFIX);
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("prepare v2 thread by id: {}", e))?;
    let mut rows = stmt
        .query(rusqlite::params![thread_id])
        .map_err(|e| format!("query v2 thread id {}: {}", thread_id, e))?;
    if let Some(row) = rows.next().map_err(|e| e.to_string())? {
        Ok(Some(parse_v2_thread_row(row).map_err(|e| e.to_string())?))
    } else {
        Ok(None)
    }
}

fn query_active_thread_ids(conn: &Connection, tables: &HashSet<String>) -> HashSet<String> {
    let mut active_thread_ids: HashSet<String> = HashSet::new();
    let runtime_queries: &[(&str, &str)] = &[
        (
            "provider_session_runtime",
            "SELECT DISTINCT thread_id FROM provider_session_runtime WHERE status IN ('running', 'starting', 'working', 'waiting', 'queued')",
        ),
        (
            "orchestration_v2_projection_runs",
            "SELECT DISTINCT thread_id FROM orchestration_v2_projection_runs WHERE status IN ('queued', 'preparing', 'starting', 'running', 'working', 'waiting')",
        ),
        (
            "orchestration_v2_projection_runtime_requests",
            "SELECT DISTINCT thread_id FROM orchestration_v2_projection_runtime_requests WHERE status = 'pending'",
        ),
        (
            "orchestration_v2_projection_subagents",
            "SELECT DISTINCT thread_id FROM orchestration_v2_projection_subagents WHERE status IN ('queued', 'preparing', 'starting', 'running', 'working', 'waiting', 'pending')",
        ),
        (
            "orchestration_v2_thread_launch_workflows",
            "SELECT DISTINCT thread_id FROM orchestration_v2_thread_launch_workflows WHERE status IN ('queued', 'preparing', 'starting', 'running', 'working', 'waiting', 'pending')",
        ),
    ];
    for &(table, sql) in runtime_queries {
        if tables.contains(table)
            && let Ok(cols) = table_columns(conn, table)
            && cols.contains("thread_id")
            && cols.contains("status")
            && let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0))
        {
            for id in rows.flatten() {
                active_thread_ids.insert(id);
            }
        }
    }
    active_thread_ids
}

fn read_t3_sqlite(conn: &Connection, tables: &HashSet<String>) -> Result<SqliteT3Data, String> {
    let (project_roots, tracked_folders) = if tables.contains("projection_projects") {
        read_projection_projects(conn)?
    } else {
        (Vec::new(), Vec::new())
    };

    // Read live T3 v2 threads from `orchestration_v2_projection_threads` (the real live table;
    // `projection_threads` is legacy and often has NULL worktree_path).
    // Push JSON extraction and filtering into SQLite so megabytes of settled NULL-worktree
    // chat payloads are never transferred or deserialized in Rust.
    let mut raw_threads = Vec::new();
    let v2_cols = if tables.contains("orchestration_v2_projection_threads") {
        let cols = table_columns(conn, "orchestration_v2_projection_threads")?;
        if !cols.contains("payload_json") {
            return Err(
                "T3 nightly schema drift: orchestration_v2_projection_threads missing payload_json"
                    .into(),
            );
        }
        cols
    } else if tables.contains("projection_threads") {
        return Err(
            "T3 schema mismatch: orchestration_v2_projection_threads table absent (legacy-only DB)"
                .into(),
        );
    } else {
        HashSet::new()
    };

    let watermarks = query_table_watermarks(conn, tables, &v2_cols)?;

    if tables.contains("orchestration_v2_projection_threads") {
        let sql = format!(
            "{} WHERE json_extract(payload_json, '$.worktreePath') IS NOT NULL
                   OR json_extract(payload_json, '$.settledAt') IS NULL
                   OR json_extract(payload_json, '$.pinnedAt') IS NOT NULL
                   OR json_extract(payload_json, '$.pinned') = 1",
            V2_THREAD_SELECT_SQL_PREFIX
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("query v2 threads: {}", e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("map v2 threads: {}", e))?;

        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            raw_threads.push(parse_v2_thread_row(row).map_err(|e| e.to_string())?);
        }
    }

    // Collect active runtime sessions directly from indexed SQLite projection tables (<1ms total).
    let active_thread_ids = query_active_thread_ids(conn, tables);

    Ok(SqliteT3Data {
        project_roots,
        tracked_folders,
        watermarks,
        raw_threads,
        active_thread_ids,
    })
}

/// Fast parent-cached canonicalization for thousands of historical T3 worktree paths:
/// avoids expensive failing `realpath(3)` syscalls on deleted worktrees (both under
/// `worktrees_dir` and arbitrary historical paths) while keeping normalized paths for
/// exact/prefix checks.
fn resolve_worktree_path_fast(
    raw: &Path,
    canon_wt_root: Option<&Path>,
    existing_canary_set: &HashSet<PathBuf>,
    parent_canon_cache: &mut HashMap<PathBuf, Option<PathBuf>>,
) -> PathBuf {
    let (Some(parent), Some(file_name)) = (raw.parent(), raw.file_name()) else {
        return if std::fs::symlink_metadata(raw).is_ok() {
            canonical_or_raw(raw)
        } else {
            crate::fs::fsevents::normalize_event_path(raw)
        };
    };
    let canon_parent = parent_canon_cache
        .entry(parent.to_path_buf())
        .or_insert_with(|| std::fs::canonicalize(parent).ok());

    let Some(cp) = canon_parent else {
        // Parent directory does not exist on disk -> `raw` cannot exist either.
        return crate::fs::fsevents::normalize_event_path(raw);
    };

    let cand = cp.join(file_name);
    if existing_canary_set.contains(&cand) {
        return cand;
    }
    if canon_wt_root.is_some_and(|root| cand.starts_with(root)) {
        // Under the already-enumerated `worktrees_dir` but not in `existing_canary_set`:
        // deleted historical worktree (zero syscalls needed!).
        return cand;
    }
    // Check existence before canonicalizing: if non-existent (deleted historical worktree)
    // or a regular non-symlink entry under an already-canonical parent `cp`, skip `canonicalize`.
    match std::fs::symlink_metadata(&cand) {
        Ok(meta) if meta.file_type().is_symlink() => canonical_or_raw(&cand),
        Ok(_) | Err(_) => cand,
    }
}

fn list_tables(conn: &Connection) -> Result<HashSet<String>, String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for r in rows {
        out.insert(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, String> {
    let sql = format!("PRAGMA table_info({})", table);
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for r in rows {
        out.insert(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn collect_t3_worktree_dirs(worktrees_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(projects) = std::fs::read_dir(worktrees_root) else {
        return out;
    };
    for proj in projects.flatten() {
        let proj_path = proj.path();
        if !proj_path.is_dir() {
            continue;
        }
        // T3 worktrees live at ~/.t3/worktrees/<project>/<worktree> (with a .git file inside).
        if proj_path.join(".git").exists() {
            out.push(proj_path);
            continue;
        }
        if let Ok(wts) = std::fs::read_dir(&proj_path) {
            for wt in wts.flatten() {
                let wt_path = wt.path();
                if wt_path.is_dir() && wt_path.join(".git").exists() {
                    out.push(wt_path);
                }
            }
        }
    }
    out
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliThreadRow {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    waiting_for_input: Option<bool>,
    #[serde(default)]
    blocked_on_thread_wait: Option<bool>,
    #[serde(default)]
    pending_background_tasks: PendingTasksField,
}

fn probe_t3_cli_active_threads(cli_bin: &str) -> Option<HashMap<String, bool>> {
    let out = crate::collectors::run_cmd_with_timeout(
        cli_bin,
        &["thread", "list", "--json"],
        Duration::from_secs(5),
    )
    .ok()?;
    if !out.success {
        return None;
    }
    let rows: Vec<CliThreadRow> = serde_json::from_str(&out.stdout).ok()?;
    let mut map = HashMap::new();
    for r in rows {
        let tid = r
            .thread_id
            .filter(|s| !s.is_empty())
            .or_else(|| r.id.filter(|s| !s.is_empty()))
            .unwrap_or_default();
        if tid.is_empty() {
            continue;
        }
        let active = r.pinned.unwrap_or(false)
            || r.waiting_for_input.unwrap_or(false)
            || r.blocked_on_thread_wait.unwrap_or(false)
            || r.pending_background_tasks.has_pending()
            || r.status.as_deref().is_some_and(is_active_status);
        map.insert(tid, active);
    }
    Some(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn t3_sqlite_v2_runs_detects_live_active_without_cli_and_parses_cli_array_tasks() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("statev2.sqlite");
        let wt_root = tmp.path().join("worktrees");
        let wt_running = wt_root.join("proj/running-wt");
        let wt_idle = wt_root.join("proj/idle-wt");
        std::fs::create_dir_all(&wt_running).unwrap();
        std::fs::create_dir_all(&wt_idle).unwrap();
        std::fs::write(wt_running.join(".git"), "gitdir: /tmp/fake").unwrap();
        std::fs::write(wt_idle.join(".git"), "gitdir: /tmp/fake").unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE orchestration_v2_projection_runs (
                run_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                status TEXT NOT NULL
            );
            "#,
        )
        .unwrap();

        // Settled thread that STILL has a running v2 run -> MUST be marked live_active!
        let settled_running = serde_json::json!({
            "worktreePath": wt_running.to_string_lossy(),
            "settledAt": "2026-12-20T00:00:00Z",
            "archivedAt": null,
            "pinnedAt": null,
            "deletedAt": null,
            "pullRequests": null
        });
        let settled_idle = serde_json::json!({
            "worktreePath": wt_idle.to_string_lossy(),
            "settledAt": "2026-12-20T00:00:00Z",
            "archivedAt": "2026-12-20T00:00:00Z",
            "pinnedAt": null,
            "deletedAt": null,
            "pullRequests": []
        });
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
            ("thr_run", settled_running.to_string()),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
            ("thr_idle", settled_idle.to_string()),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, status) VALUES ('r1', 'thr_run', 'running')",
            [],
        )
        .unwrap();
        drop(conn);

        let cfg = T3Config {
            enabled: true,
            db_path,
            worktrees_dir: wt_root,
            cli_bin: "nonexistent-t3-cli".into(),
            require_worktree_canary: true,
        };
        let snap = T3Snapshot::load(&cfg);
        assert!(snap.healthy, "unexpected unhealthy: {}", snap.health_detail);
        assert_eq!(
            snap.check_path(&wt_running, true).state,
            ActivityState::Active
        );
        assert_eq!(snap.check_path(&wt_idle, true).state, ActivityState::Idle);

        // Verify CliThreadRow accepts BOTH empty/non-empty array AND integer `pendingBackgroundTasks`.
        let sample = r#"[
            {"threadId":"t1","status":"idle","pendingBackgroundTasks":[],"waitingForInput":false,"pinned":false},
            {"threadId":"t2","status":"idle","pendingBackgroundTasks":[{"id":"bg1"}],"waitingForInput":false,"pinned":false},
            {"threadId":"t3","status":"idle","pendingBackgroundTasks":2,"waitingForInput":null,"pinned":null}
        ]"#;
        let rows: Vec<CliThreadRow> = serde_json::from_str(sample).unwrap();
        assert!(!rows[0].pending_background_tasks.has_pending());
        assert!(rows[1].pending_background_tasks.has_pending());
        assert!(rows[2].pending_background_tasks.has_pending());
    }

    #[test]
    fn t3_load_cached_hits_invalidates_on_db_wal_change_and_enforces_live_canary() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let db_path = tmp.path().join("statev2.sqlite");
        let wt_root = tmp.path().join("worktrees");
        let wt_idle = wt_root.join("proj/idle-wt");
        std::fs::create_dir_all(&wt_idle).unwrap();
        std::fs::write(wt_idle.join(".git"), "gitdir: /tmp/fake").unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE orchestration_v2_projection_runs (
                run_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                status TEXT NOT NULL
            );
            "#,
        )
        .unwrap();

        let settled_idle = serde_json::json!({
            "worktreePath": wt_idle.to_string_lossy(),
            "settledAt": "2026-12-20T00:00:00Z",
            "archivedAt": "2026-12-20T00:00:00Z",
            "pinnedAt": null,
            "deletedAt": null,
            "pullRequests": []
        });
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
            ("thr_idle", settled_idle.to_string()),
        )
        .unwrap();

        let cfg = T3Config {
            enabled: true,
            db_path: db_path.clone(),
            worktrees_dir: wt_root.clone(),
            cli_bin: "nonexistent-t3-cli".into(),
            require_worktree_canary: true,
        };

        // 1. Cold load writes cache file and reads live SQLite.
        let snap1 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(snap1.healthy, "unexpected unhealthy: {}", snap1.health_detail);
        assert!(!snap1.health_detail.contains("cached"));
        assert!(state_dir.join(T3_CACHE_FILENAME).is_file());
        assert_eq!(snap1.check_path(&wt_idle, true).state, ActivityState::Idle);

        // 2. Unchanged DB/WAL/SHM + unchanged worktrees -> cache hit!
        let snap2 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(snap2.healthy);
        assert!(
            snap2.health_detail.contains("cached"),
            "expected cache hit, got: {}",
            snap2.health_detail
        );
        assert_eq!(snap2.threads.len(), snap1.threads.len());
        assert_eq!(snap2.check_path(&wt_idle, true).state, ActivityState::Idle);

        // 3. Brand-new untracked worktree directory appears WITHOUT touching SQLite:
        //    live canary MUST detect it, bypass cache, and fail closed!
        let wt_new = wt_root.join("proj/brand-new-wt");
        std::fs::create_dir_all(&wt_new).unwrap();
        std::fs::write(wt_new.join(".git"), "gitdir: /tmp/fake").unwrap();

        let snap3 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(
            !snap3.healthy,
            "new untracked worktree must trigger live canary fail-closed"
        );
        assert_eq!(
            snap3.check_path(&wt_idle, true).state,
            ActivityState::Unknown
        );

        // 4. Register the new worktree in SQLite (WAL write updates -wal/-shm immediately):
        //    cache MUST invalidate and reload the new unsettled/active thread!
        let new_thread = serde_json::json!({
            "worktreePath": wt_new.to_string_lossy(),
            "settledAt": null,
            "archivedAt": null,
            "pinnedAt": null,
            "deletedAt": null,
            "pullRequests": null
        });
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
            ("thr_new", new_thread.to_string()),
        )
        .unwrap();

        let snap4 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(snap4.healthy, "unexpected unhealthy: {}", snap4.health_detail);
        assert!(!snap4.health_detail.contains("cached"));
        assert_eq!(snap4.check_path(&wt_new, true).state, ActivityState::Active);
        assert_eq!(snap4.check_path(&wt_idle, true).state, ActivityState::Idle);

        // 5. Next call with unchanged DB/WAL hits the refreshed cache again!
        let snap5 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(snap5.healthy);
        assert!(snap5.health_detail.contains("cached"));
        assert_eq!(snap5.check_path(&wt_new, true).state, ActivityState::Active);

        // 6. Active run in orchestration_v2_projection_runs (`active_runs > 0`) MUST never
        //    be served from cache on subsequent loads.
        conn.execute(
            "INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, status) VALUES ('run1', 'thr_idle', 'running')",
            [],
        )
        .unwrap();
        let snap6 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(snap6.healthy);
        assert!(!snap6.health_detail.contains("cached"));
        assert_eq!(
            snap6.check_path(&wt_idle, true).state,
            ActivityState::Active
        );
        // Even with DB untouched, `active_runs > 0` forces live SQLite reload!
        let snap7 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(snap7.healthy);
        assert!(
            !snap7.health_detail.contains("cached"),
            "active_runs > 0 must bypass cache"
        );
    }

    #[test]
    fn t3_sqlite_json_extract_pushdown_filters_settled_null_wt_and_preserves_all_fields() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("statev2.sqlite");
        let wt_root = tmp.path().join("worktrees");
        let wt_pr_arr = wt_root.join("proj/open-pr-arr");
        let wt_bg = wt_root.join("proj/bg-tasks");
        let wt_pinned = wt_root.join("proj/pinned-wt");
        let wt_deleted_hist = tmp.path().join("gone-parent/deleted-wt");
        for d in [&wt_pr_arr, &wt_bg, &wt_pinned] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join(".git"), "gitdir: /tmp/fake").unwrap();
        }

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE orchestration_v2_projection_runs (
                run_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                status TEXT NOT NULL
            );
            "#,
        )
        .unwrap();

        let rows = [
            // 1. Settled NULL-worktree unpinned thread -> skipped by WHERE pushdown, still counted in total!
            (
                "thr_skip_1",
                serde_json::json!({
                    "worktreePath": null,
                    "settledAt": "2026-12-01T00:00:00Z",
                    "archivedAt": "2026-12-02T00:00:00Z",
                    "pinnedAt": null,
                    "deletedAt": null
                }),
            ),
            // 2. Settled thread with open PR in `pullRequests` array -> MUST block!
            (
                "thr_pr_arr",
                serde_json::json!({
                    "worktreePath": wt_pr_arr.to_string_lossy(),
                    "settledAt": "2026-12-01T00:00:00Z",
                    "pullRequests": [{"state": "CLOSED"}, {"state": "OPEN"}]
                }),
            ),
            // 3. Settled thread with non-empty `pendingBackgroundTasks` array -> live_active!
            (
                "thr_bg",
                serde_json::json!({
                    "worktreePath": wt_bg.to_string_lossy(),
                    "settledAt": "2026-12-01T00:00:00Z",
                    "pendingBackgroundTasks": [{"id": "bg1"}]
                }),
            ),
            // 4. Settled pinned thread (`pinnedAt` set) -> MUST block!
            (
                "thr_pinned",
                serde_json::json!({
                    "worktreePath": wt_pinned.to_string_lossy(),
                    "settledAt": "2026-12-01T00:00:00Z",
                    "pinnedAt": "2026-12-10T00:00:00Z"
                }),
            ),
            // 5. Historical deleted worktree path (non-existent parent) -> kept normalized, no canonicalize failure.
            (
                "thr_hist_gone",
                serde_json::json!({
                    "worktreePath": wt_deleted_hist.to_string_lossy(),
                    "settledAt": "2026-12-01T00:00:00Z"
                }),
            ),
            // 6. Unsettled NULL-worktree thread with integer pendingBackgroundTasks -> retained.
            (
                "thr_unsettled_null",
                serde_json::json!({
                    "worktreePath": null,
                    "settledAt": null,
                    "pendingBackgroundTasks": 2
                }),
            ),
        ];
        for (id, payload) in rows {
            conn.execute(
                "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
                (id, payload.to_string()),
            )
            .unwrap();
        }
        drop(conn);

        let cfg = T3Config {
            enabled: true,
            db_path,
            worktrees_dir: wt_root,
            cli_bin: "nonexistent-t3-cli".into(),
            require_worktree_canary: true,
        };
        let snap = T3Snapshot::load(&cfg);
        assert!(snap.healthy, "unexpected unhealthy: {}", snap.health_detail);
        assert!(
            snap.health_detail.contains("6 v2 threads"),
            "expected total count 6 in health_detail, got: {}",
            snap.health_detail
        );
        // `thr_skip_1` was filtered out in SQLite, leaving 5 tracked threads.
        assert_eq!(snap.threads.len(), 5);
        assert!(!snap.threads.iter().any(|t| t.thread_id == "thr_skip_1"));

        assert_eq!(snap.check_path(&wt_pr_arr, true).state, ActivityState::Active);
        assert_eq!(snap.check_path(&wt_bg, true).state, ActivityState::Active);
        assert_eq!(snap.check_path(&wt_pinned, true).state, ActivityState::Active);

        let hist_thread = snap
            .threads
            .iter()
            .find(|t| t.thread_id == "thr_hist_gone")
            .unwrap();
        assert_eq!(
            hist_thread.worktree_path.as_deref(),
            Some(crate::fs::fsevents::normalize_event_path(&wt_deleted_hist).as_path())
        );
        let bg_int = snap
            .threads
            .iter()
            .find(|t| t.thread_id == "thr_unsettled_null")
            .unwrap();
        assert!(bg_int.live_active);
    }

    #[test]
    fn t3_incremental_sqlite_refresh_handles_wal_heartbeat_inserts_updates_runs_and_deletes() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let db_path = tmp.path().join("statev2.sqlite");
        let wt_root = tmp.path().join("worktrees");
        let wt_a = wt_root.join("proj/wt-a");
        let wt_b = wt_root.join("proj/wt-b");
        std::fs::create_dir_all(&wt_a).unwrap();
        std::fs::write(wt_a.join(".git"), "gitdir: /tmp/fake").unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE projection_projects (
                project_id TEXT PRIMARY KEY,
                workspace_root TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT,
                tracked_folders_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE INDEX idx_projection_projects_updated_at ON projection_projects(updated_at);
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX orchestration_v2_projection_threads_project_updated_idx
                ON orchestration_v2_projection_threads(project_id, updated_at);
            CREATE TABLE orchestration_v2_projection_runs (
                run_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                status TEXT NOT NULL
            );
            CREATE TABLE heartbeat_noise (id INTEGER PRIMARY KEY, note TEXT);
            "#,
        )
        .unwrap();

        let proj_root = tmp.path().join("my_project");
        std::fs::create_dir_all(&proj_root).unwrap();
        conn.execute(
            "INSERT INTO projection_projects (project_id, workspace_root, updated_at) VALUES ('p1', ?1, '2026-12-29T10:00:00.000Z')",
            [proj_root.to_string_lossy().as_ref()],
        )
        .unwrap();
        let settled_a = serde_json::json!({
            "worktreePath": wt_a.to_string_lossy(),
            "settledAt": "2026-12-29T09:00:00.000Z",
            "archivedAt": "2026-12-29T09:00:00.000Z"
        });
        let unsettled_null = serde_json::json!({
            "worktreePath": null,
            "settledAt": null
        });
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, project_id, updated_at, payload_json) VALUES ('thr_a', 'p1', '2026-12-29T10:00:00.000Z', ?1)",
            [settled_a.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, project_id, updated_at, payload_json) VALUES ('thr_null', 'p1', '2026-12-29T10:01:00.000Z', ?1)",
            [unsettled_null.to_string()],
        )
        .unwrap();

        let cfg = T3Config {
            enabled: true,
            db_path: db_path.clone(),
            worktrees_dir: wt_root.clone(),
            cli_bin: "nonexistent-t3-cli".into(),
            require_worktree_canary: true,
        };

        // 1. Initial full load populates schema v3 cache with watermarks.
        let s1 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s1.healthy, "{}", s1.health_detail);
        assert!(s1.health_detail.starts_with("ok: "));
        assert_eq!(s1.threads.len(), 2);
        assert_eq!(s1.check_path(&wt_a, true).state, ActivityState::Idle);

        // 2. Unrelated WAL heartbeat changes `-wal` stamp without modifying threads/projects ->
        //    must hit `wal-verified` zero-row-parse incremental fast path and refresh fingerprint!
        conn.execute("INSERT INTO heartbeat_noise (note) VALUES ('tick-1')", [])
            .unwrap();
        let s2 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s2.healthy, "{}", s2.health_detail);
        assert!(
            s2.health_detail.contains("wal-verified"),
            "expected wal-verified fast path, got: {}",
            s2.health_detail
        );
        assert_eq!(s2.threads.len(), 2);
        assert_eq!(s2.check_path(&wt_a, true).state, ActivityState::Idle);

        // Subsequent scan with unchanged WAL hits pure fingerprint cache!
        let s2b = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s2b.health_detail.starts_with("ok (cached):"));

        // 3. Insert a brand-new worktree thread + settle `thr_null` in-place ->
        //    must incrementally fetch ONLY changed rows and merge cleanly!
        std::fs::create_dir_all(&wt_b).unwrap();
        std::fs::write(wt_b.join(".git"), "gitdir: /tmp/fake").unwrap();
        let active_b = serde_json::json!({
            "worktreePath": wt_b.to_string_lossy(),
            "settledAt": null
        });
        let settled_null = serde_json::json!({
            "worktreePath": null,
            "settledAt": "2026-12-29T10:05:00.000Z"
        });
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, project_id, updated_at, payload_json) VALUES ('thr_b', 'p1', '2026-12-29T10:05:00.000Z', ?1)",
            [active_b.to_string()],
        )
        .unwrap();
        conn.execute(
            "UPDATE orchestration_v2_projection_threads SET updated_at = '2026-12-29T10:06:00.000Z', payload_json = ?1 WHERE thread_id = 'thr_null'",
            [settled_null.to_string()],
        )
        .unwrap();

        let s3 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s3.healthy, "{}", s3.health_detail);
        assert!(
            s3.health_detail.contains("incremental"),
            "expected incremental delta merge, got: {}",
            s3.health_detail
        );
        // `thr_null` became settled+null-worktree so it must be pruned, leaving `thr_a` + `thr_b`.
        assert_eq!(s3.threads.len(), 2);
        assert!(!s3.threads.iter().any(|t| t.thread_id == "thr_null"));
        assert_eq!(s3.check_path(&wt_b, true).state, ActivityState::Active);
        assert_eq!(s3.check_path(&wt_a, true).state, ActivityState::Idle);

        // 4. Start a live run on `thr_a` -> incremental check MUST immediately report `wt_a` Active!
        conn.execute(
            "INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, status) VALUES ('r1', 'thr_a', 'running')",
            [],
        )
        .unwrap();
        let s4 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s4.healthy, "{}", s4.health_detail);
        assert!(s4.health_detail.contains("wal-verified"));
        assert_eq!(s4.check_path(&wt_a, true).state, ActivityState::Active);

        // Finish the run -> next call must NOT trust fingerprint-only cache (because active_runs > 0)
        // and must observe `thr_a` returned to Idle!
        conn.execute(
            "UPDATE orchestration_v2_projection_runs SET status = 'completed' WHERE run_id = 'r1'",
            [],
        )
        .unwrap();
        let s5 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s5.healthy, "{}", s5.health_detail);
        assert!(s5.health_detail.contains("wal-verified"));
        assert_eq!(s5.check_path(&wt_a, true).state, ActivityState::Idle);

        // 5. Row deletion (`COUNT(*) < cached_count`) MUST fall back cleanly to full SQLite load!
        conn.execute(
            "DELETE FROM orchestration_v2_projection_threads WHERE thread_id = 'thr_null'",
            [],
        )
        .unwrap();
        let s6 = T3Snapshot::load_cached(&cfg, Some(&state_dir));
        assert!(s6.healthy, "{}", s6.health_detail);
        assert!(
            s6.health_detail.starts_with("ok: "),
            "row deletion must fall back to full load, got: {}",
            s6.health_detail
        );
        assert!(s6.health_detail.contains("2 v2 threads"));
    }
}

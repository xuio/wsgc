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

const T3_CACHE_SCHEMA_VERSION: u32 = 2;
const T3_CACHE_TTL_SECS: i64 = 600;
const T3_CACHE_FILENAME: &str = "t3_snapshot_cache.json";

const FLAG_SETTLED: u8 = 1 << 0;
const FLAG_ARCHIVED: u8 = 1 << 1;
const FLAG_PINNED: u8 = 1 << 2;
const FLAG_DELETED: u8 = 1 << 3;
const FLAG_LIVE_ACTIVE: u8 = 1 << 4;
const FLAG_HAS_OPEN_PR: u8 = 1 << 5;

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

#[derive(Debug, Serialize, Deserialize)]
struct CachedT3Snapshot {
    schema_version: u32,
    cached_at_secs: i64,
    fingerprint: T3SqliteFingerprint,
    active_runs: usize,
    used_cli_fallback: bool,
    v2_thread_count: usize,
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

fn pack_thread_flags(t: &T3ThreadInfo) -> u8 {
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
    f
}

fn unpack_thread_info((thread_id, worktree_path, flags): (String, Option<PathBuf>, u8)) -> T3ThreadInfo {
    T3ThreadInfo {
        thread_id,
        worktree_path,
        settled: (flags & FLAG_SETTLED) != 0,
        archived: (flags & FLAG_ARCHIVED) != 0,
        pinned: (flags & FLAG_PINNED) != 0,
        deleted: (flags & FLAG_DELETED) != 0,
        live_active: (flags & FLAG_LIVE_ACTIVE) != 0,
        has_open_pr: (flags & FLAG_HAS_OPEN_PR) != 0,
    }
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

fn try_load_cached_snapshot(
    cache_path: &Path,
    cfg: &T3Config,
    fp: &T3SqliteFingerprint,
    now_secs: i64,
) -> Option<T3Snapshot> {
    let bytes = std::fs::read(cache_path).ok()?;
    let entry: CachedT3Snapshot = serde_json::from_slice(&bytes).ok()?;
    if entry.schema_version != T3_CACHE_SCHEMA_VERSION {
        return None;
    }
    if entry.fingerprint != *fp {
        return None;
    }
    if now_secs < entry.cached_at_secs || now_secs - entry.cached_at_secs > T3_CACHE_TTL_SECS {
        return None;
    }
    // CRITICAL SAFETY INVARIANT: if cached state saw active runs or relied on CLI fallback,
    // always fall through to a live SQLite/CLI read.
    if entry.active_runs > 0 || entry.used_cli_fallback {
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

    let threads: Vec<T3ThreadInfo> = entry.threads.into_iter().map(unpack_thread_info).collect();
    let health_detail = format!(
        "ok (cached): {} projects, {} v2 threads, canary {}/{} worktrees matched",
        entry.project_roots.len(),
        entry.v2_thread_count,
        canary_checked,
        canary_checked
    );

    Some(T3Snapshot {
        enabled: true,
        healthy: true,
        health_detail,
        project_roots: entry.project_roots,
        tracked_folders: entry.tracked_folders,
        threads,
        scheduled_task_paths: entry.scheduled_task_paths,
        canary_checked,
        canary_missing: Vec::new(),
    })
}

fn save_cached_snapshot(
    state_dir: &Path,
    snap: &T3Snapshot,
    fp: T3SqliteFingerprint,
    now_secs: i64,
    active_runs: usize,
    used_cli_fallback: bool,
    v2_thread_count: usize,
) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let entry = CachedT3Snapshot {
        schema_version: T3_CACHE_SCHEMA_VERSION,
        cached_at_secs: now_secs,
        fingerprint: fp,
        active_runs,
        used_cli_fallback,
        v2_thread_count,
        project_roots: snap.project_roots.clone(),
        tracked_folders: snap.tracked_folders.clone(),
        threads: snap
            .threads
            .iter()
            .map(|t| (t.thread_id.clone(), t.worktree_path.clone(), pack_thread_flags(t)))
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
            if let Some(cached) = try_load_cached_snapshot(&cache_path, cfg, fp, now_secs) {
                return cached;
            }
        }

        match Self::load_inner(cfg) {
            Ok((snap, active_runs, used_cli_fallback, v2_thread_count)) => {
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
                            fp_b,
                            now_secs,
                            active_runs,
                            used_cli_fallback,
                            v2_thread_count,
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

    fn load_inner(cfg: &T3Config) -> Result<(Self, usize, bool, usize), String> {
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
            v2_thread_count,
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
                v2_thread_count,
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
            active_runs,
            !has_v2_runs_table,
            v2_thread_count,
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
    v2_thread_count: usize,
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

fn read_t3_sqlite(conn: &Connection, tables: &HashSet<String>) -> Result<SqliteT3Data, String> {
    let mut project_roots = Vec::new();
    let mut tracked_folders = Vec::new();
    if tables.contains("projection_projects") {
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
    }

    // Read live T3 v2 threads from `orchestration_v2_projection_threads` (the real live table;
    // `projection_threads` is legacy and often has NULL worktree_path).
    // Push JSON extraction and filtering into SQLite so megabytes of settled NULL-worktree
    // chat payloads are never transferred or deserialized in Rust.
    let mut v2_thread_count: usize = 0;
    let mut raw_threads = Vec::new();
    if tables.contains("orchestration_v2_projection_threads") {
        let cols = table_columns(conn, "orchestration_v2_projection_threads")?;
        if !cols.contains("payload_json") {
            return Err(
                "T3 nightly schema drift: orchestration_v2_projection_threads missing payload_json"
                    .into(),
            );
        }
        v2_thread_count = conn
            .query_row(
                "SELECT COUNT(*) FROM orchestration_v2_projection_threads",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|e| format!("count v2 threads: {}", e))?
            .max(0) as usize;

        let mut stmt = conn
            .prepare(
                r#"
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
                WHERE json_extract(payload_json, '$.worktreePath') IS NOT NULL
                   OR json_extract(payload_json, '$.settledAt') IS NULL
                   OR json_extract(payload_json, '$.pinnedAt') IS NOT NULL
                   OR json_extract(payload_json, '$.pinned') = 1
                "#,
            )
            .map_err(|e| format!("query v2 threads: {}", e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("map v2 threads: {}", e))?;

        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let thread_id: String = row.get(0).map_err(|e| e.to_string())?;
            let raw_worktree_path: Option<String> = row
                .get::<_, Option<String>>(1)
                .map_err(|e| e.to_string())?
                .filter(|s| !s.is_empty());
            let settled: bool = row.get(2).map_err(|e| e.to_string())?;
            let archived: bool = row.get(3).map_err(|e| e.to_string())?;
            let pinned: bool = row.get(4).map_err(|e| e.to_string())?;
            let deleted: bool = row.get(5).map_err(|e| e.to_string())?;
            let status: Option<String> = row.get(6).map_err(|e| e.to_string())?;
            let waiting_for_input: bool = row.get(7).map_err(|e| e.to_string())?;
            let blocked_on_thread_wait: bool = row.get(8).map_err(|e| e.to_string())?;
            let has_pending_bg: bool = row.get(9).map_err(|e| e.to_string())?;
            let has_open_pr: bool = row.get(10).map_err(|e| e.to_string())?;

            let inline_active = waiting_for_input
                || blocked_on_thread_wait
                || has_pending_bg
                || status.as_deref().is_some_and(is_active_status);

            raw_threads.push(RawV2Thread {
                thread_id,
                raw_worktree_path,
                settled,
                archived,
                pinned,
                deleted,
                inline_active,
                has_open_pr,
            });
        }
    } else if tables.contains("projection_threads") {
        return Err(
            "T3 schema mismatch: orchestration_v2_projection_threads table absent (legacy-only DB)"
                .into(),
        );
    }

    // Collect active runtime sessions directly from indexed SQLite projection tables (<1ms total).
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

    Ok(SqliteT3Data {
        project_roots,
        tracked_folders,
        v2_thread_count,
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
}

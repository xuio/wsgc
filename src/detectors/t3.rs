use crate::config::T3Config;
use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct T3Attribution {
    pub thread_id: String,
    pub active: bool,
    pub settled: bool,
    pub is_worktree: bool,
}

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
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

        match Self::load_inner(cfg) {
            Ok(snap) => snap,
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

    fn load_inner(cfg: &T3Config) -> Result<Self, String> {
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
                threads.len(),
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

        Ok(Self {
            enabled: true,
            healthy,
            health_detail,
            project_roots,
            tracked_folders,
            threads,
            scheduled_task_paths: Vec::new(),
            canary_checked,
            canary_missing,
        })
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
    raw_threads: Vec<RawV2Thread>,
    active_thread_ids: HashSet<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum PendingTasksField {
    Count(usize),
    List(Vec<serde_json::Value>),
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

#[derive(Debug, Default, Deserialize)]
struct PrStateRef {
    #[serde(default)]
    state: Option<String>,
}

/// Lightweight typed projection of `orchestration_v2_projection_threads.payload_json`.
/// Avoids building full `serde_json::Value` DOM maps for thousands of threads.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2ThreadPayload {
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    settled_at: Option<serde_json::Value>,
    #[serde(default)]
    archived_at: Option<serde_json::Value>,
    #[serde(default)]
    pinned_at: Option<serde_json::Value>,
    #[serde(default)]
    deleted_at: Option<serde_json::Value>,
    #[serde(default)]
    linked_pull_request: Option<PrStateRef>,
    #[serde(default)]
    branch_pull_request: Option<PrStateRef>,
    #[serde(default)]
    pull_requests: Option<Vec<PrStateRef>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    waiting_for_input: Option<bool>,
    #[serde(default)]
    blocked_on_thread_wait: Option<bool>,
    #[serde(default)]
    pending_background_tasks: PendingTasksField,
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
    let mut raw_threads = Vec::new();
    if tables.contains("orchestration_v2_projection_threads") {
        let cols = table_columns(conn, "orchestration_v2_projection_threads")?;
        if !cols.contains("payload_json") {
            return Err(
                "T3 nightly schema drift: orchestration_v2_projection_threads missing payload_json"
                    .into(),
            );
        }
        let mut stmt = conn
            .prepare("SELECT thread_id, payload_json FROM orchestration_v2_projection_threads")
            .map_err(|e| format!("query v2 threads: {}", e))?;
        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let payload: String = row.get(1)?;
                Ok((id, payload))
            })
            .map_err(|e| format!("map v2 threads: {}", e))?;

        for row in rows {
            let (thread_id, payload_raw) = row.map_err(|e| e.to_string())?;
            let payload: V2ThreadPayload = serde_json::from_str(&payload_raw)
                .map_err(|e| format!("parse v2 thread payload_json for {}: {}", thread_id, e))?;

            let raw_worktree_path = payload.worktree_path.filter(|s| !s.is_empty());
            let settled = payload.settled_at.is_some();
            let archived = payload.archived_at.is_some();
            let pinned = payload.pinned_at.is_some();
            let deleted = payload.deleted_at.is_some();

            let pr_is_open = |pr: &Option<PrStateRef>| {
                pr.as_ref()
                    .and_then(|p| p.state.as_deref())
                    .is_some_and(|s| s.eq_ignore_ascii_case("open"))
            };
            let has_open_pr = pr_is_open(&payload.linked_pull_request)
                || pr_is_open(&payload.branch_pull_request)
                || payload.pull_requests.iter().flatten().any(|p| {
                    p.state
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("open"))
                });

            let inline_active = payload.waiting_for_input.unwrap_or(false)
                || payload.blocked_on_thread_wait.unwrap_or(false)
                || payload.pending_background_tasks.has_pending()
                || payload.status.as_deref().is_some_and(is_active_status);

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
        raw_threads,
        active_thread_ids,
    })
}

/// Fast parent-cached canonicalization for thousands of historical T3 worktree paths:
/// avoids thousands of failing `realpath(3)` syscalls on deleted worktrees under `worktrees_dir`.
fn resolve_worktree_path_fast(
    raw: &Path,
    canon_wt_root: Option<&Path>,
    existing_canary_set: &HashSet<PathBuf>,
    parent_canon_cache: &mut HashMap<PathBuf, Option<PathBuf>>,
) -> PathBuf {
    let (Some(parent), Some(file_name)) = (raw.parent(), raw.file_name()) else {
        return canonical_or_raw(raw);
    };
    let canon_parent = parent_canon_cache
        .entry(parent.to_path_buf())
        .or_insert_with(|| std::fs::canonicalize(parent).ok());

    let Some(cp) = canon_parent else {
        // Parent directory does not exist on disk -> `raw` cannot exist either.
        return raw.to_path_buf();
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
    canonical_or_raw(&cand)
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
}

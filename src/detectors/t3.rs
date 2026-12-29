use crate::config::T3Config;
use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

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
        let mut threads = Vec::new();
        let mut known_worktrees: HashSet<PathBuf> = HashSet::new();

        if tables.contains("orchestration_v2_projection_threads") {
            let cols = table_columns(&conn, "orchestration_v2_projection_threads")?;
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
                let payload: serde_json::Value =
                    serde_json::from_str(&payload_raw).map_err(|e| {
                        format!("parse v2 thread payload_json for {}: {}", thread_id, e)
                    })?;

                let wt = payload
                    .get("worktreePath")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| canonical_or_raw(Path::new(s)));
                if let Some(ref w) = wt {
                    known_worktrees.insert(w.clone());
                }

                let settled = payload
                    .get("settledAt")
                    .map(|v| !v.is_null())
                    .unwrap_or(false);
                let archived = payload
                    .get("archivedAt")
                    .map(|v| !v.is_null())
                    .unwrap_or(false);
                let pinned = payload
                    .get("pinnedAt")
                    .map(|v| !v.is_null())
                    .unwrap_or(false);
                let deleted = payload
                    .get("deletedAt")
                    .map(|v| !v.is_null())
                    .unwrap_or(false);
                let has_open_pr = payload
                    .get("linkedPullRequest")
                    .or_else(|| payload.get("branchPullRequest"))
                    .and_then(|v| v.get("state"))
                    .and_then(|s| s.as_str())
                    .map(|s| s.eq_ignore_ascii_case("open"))
                    .unwrap_or(false);

                threads.push(T3ThreadInfo {
                    thread_id,
                    worktree_path: wt,
                    settled,
                    archived,
                    pinned,
                    deleted,
                    live_active: false,
                    has_open_pr,
                });
            }
        } else if tables.contains("projection_threads") {
            return Err(
                "T3 schema mismatch: orchestration_v2_projection_threads table absent (legacy-only DB)"
                    .into(),
            );
        }

        // Check active runtime sessions in SQLite if present.
        let mut active_thread_ids: HashSet<String> = HashSet::new();
        if tables.contains("provider_session_runtime")
            && let Ok(cols) = table_columns(&conn, "provider_session_runtime")
                && cols.contains("thread_id") && cols.contains("status")
                    && let Ok(mut stmt) = conn.prepare(
                        "SELECT thread_id FROM provider_session_runtime WHERE status IN ('running', 'starting', 'working', 'waiting', 'queued')",
                    )
                        && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                            for id in rows.flatten() {
                                active_thread_ids.insert(id);
                            }
                        }

        // Enrich with `t3 thread list --json` if available (live status, waiting, pending tasks).
        if let Some(cli_active) = probe_t3_cli_active_threads(&cfg.cli_bin) {
            for (tid, is_active) in cli_active {
                if is_active {
                    active_thread_ids.insert(tid);
                }
            }
        }

        for t in &mut threads {
            if active_thread_ids.contains(&t.thread_id) {
                t.live_active = true;
            }
        }

        // Nightly schema canary: verify that every directory under ~/.t3/worktrees/<project>/<wt>
        // (depth 1 or 2) is accounted for in `orchestration_v2_projection_threads`.
        let mut canary_checked = 0usize;
        let mut canary_missing = Vec::new();
        if cfg.require_worktree_canary && cfg.worktrees_dir.is_dir() {
            let wt_dirs = collect_t3_worktree_dirs(&cfg.worktrees_dir);
            canary_checked = wt_dirs.len();
            for d in wt_dirs {
                let canon = canonical_or_raw(&d);
                if !known_worktrees.contains(&canon) {
                    canary_missing.push(canon);
                }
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
    id: String,
    #[serde(default)]
    thread_id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    waiting_for_input: bool,
    #[serde(default)]
    pending_background_tasks: usize,
}

fn probe_t3_cli_active_threads(cli_bin: &str) -> Option<HashMap<String, bool>> {
    let out = Command::new(cli_bin)
        .args(["thread", "list", "--json"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let rows: Vec<CliThreadRow> = serde_json::from_str(&text).ok()?;
    let mut map = HashMap::new();
    for r in rows {
        let tid = if !r.thread_id.is_empty() {
            r.thread_id
        } else {
            r.id
        };
        if tid.is_empty() {
            continue;
        }
        let active = r.pinned
            || r.waiting_for_input
            || r.pending_background_tasks > 0
            || matches!(
                r.status.to_ascii_lowercase().as_str(),
                "running" | "starting" | "working" | "waiting" | "queued"
            );
        map.insert(tid, active);
    }
    Some(map)
}

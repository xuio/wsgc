use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::{AiSessionsCollectorConfig, CollectorAction};
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS,
    measure_directory_cached_with_delta, sanitize_basename,
};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Dedicated collector for AI agent transcript, attachment, runtime, and log bloat across
/// Claude Code, Codex CLI, T3 Code, Antigravity/Gemini, Cursor, and user-configured extra dirs.
///
/// SECURITY INVARIANT:
/// - Transcripts, edit history, T3 userdata/SQLite state, Antigravity/Gemini brain data,
///   Cursor workspaceStorage, and extra dirs are STRICTLY report-only (`eligible = false`,
///   `CollectorAction::Report`, `CollectorPruneOp::None`).
/// - Only disposable debug/log/shell-snapshot/tmp directories can ever be marked eligible,
///   and only when idle >= `cfg.idle_hours`, no matching AI agent process is running, and
///   `ProcessSnapshot::check_path` confirms zero open FDs/CWDs/mounts (while `cfg.action`
///   still defaults to `CollectorAction::Report`).
pub fn collect(
    cfg: &AiSessionsCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, now, proc_snap, None, None, next_id)
}

/// Same as `collect`, reusing `DirSizeCache` and kernel `FsChangeDelta` (`FSEvents` / `fanotify`)
/// so warm scans measure untouched AI session directories in O(1) (`<1ms`).
pub fn collect_with_delta(
    cfg: &AiSessionsCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta_in_home(cfg, None, now, proc_snap, dir_cache, delta, next_id)
}

/// Hermetic variant of `collect_with_delta` resolving `~/` targets relative to `home_override`
/// when provided (for deterministic unit tests).
pub fn collect_with_delta_in_home(
    cfg: &AiSessionsCollectorConfig,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib.saturating_mul(1024 * 1024);
    let mut items: Vec<CollectorItem> = Vec::new();
    let mut details: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    // 1. Claude Code (~/.claude, ~/.claude-3p)
    if cfg.scan_claude {
        for (raw, kind, label, tag) in [
            (
                "~/.claude-3p/projects",
                "claude_transcripts",
                "Claude Code (3p) project transcripts (report-only)",
                "claude-3p",
            ),
            (
                "~/.claude/projects",
                "claude_transcripts",
                "Claude Code project transcripts (report-only)",
                "claude",
            ),
            (
                "~/.claude/file-history",
                "claude_file_history",
                "Claude Code file edit history (report-only)",
                "claude",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_report_only_dir(
                path,
                kind,
                label,
                "report-only: AI coding session transcripts/history; review and prune manually",
                min_bytes,
                now,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, tag);
            }
        }

        for (raw, kind, label, tag) in [
            (
                "~/.claude/debug",
                "claude_debug_logs",
                "Claude Code debug logs",
                "claude",
            ),
            (
                "~/.claude-3p/debug",
                "claude_debug_logs",
                "Claude Code (3p) debug logs",
                "claude-3p",
            ),
            (
                "~/.claude/shell-snapshots",
                "claude_shell_snapshots",
                "Claude Code shell snapshots",
                "claude",
            ),
            (
                "~/.claude-3p/shell-snapshots",
                "claude_shell_snapshots",
                "Claude Code (3p) shell snapshots",
                "claude-3p",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_disposable_dir(
                path,
                kind,
                label,
                &["claude"],
                cfg,
                min_bytes,
                now,
                proc_snap,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, tag);
            }
        }
    }

    // 2. Codex CLI (~/.codex)
    if cfg.scan_codex {
        let sessions_path = resolve_home_path("~/.codex/sessions", home_override);
        if inspect_report_only_dir(
            sessions_path,
            "codex_sessions",
            "Codex CLI session transcripts (report-only)",
            "report-only: Codex session transcripts; review and archive/prune manually",
            min_bytes,
            now,
            dir_cache,
            delta,
            &mut seen_paths,
            &mut items,
        ) {
            push_detail(&mut details, "codex");
        }

        for (raw, kind, label) in [
            ("~/.codex/log", "codex_logs", "Codex CLI logs"),
            ("~/.codex/tmp", "codex_tmp", "Codex CLI temporary scratch"),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_disposable_dir(
                path,
                kind,
                label,
                &["codex"],
                cfg,
                min_bytes,
                now,
                proc_snap,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, "codex");
            }
        }
    }

    // 3. T3 Code (~/.t3 — STRICTLY report-only; NEVER touch active T3 DB!)
    if cfg.scan_t3 {
        for (raw, kind, label) in [
            (
                "~/.t3/userdata/logs",
                "t3_logs",
                "T3 Code log archive (report-only)",
            ),
            (
                "~/.t3/userdata/attachments",
                "t3_attachments",
                "T3 Code thread attachments (report-only)",
            ),
            (
                "~/.t3/runtime",
                "t3_runtime",
                "T3 Code managed runtimes (report-only)",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_report_only_dir(
                path,
                kind,
                label,
                "report-only: T3 Code userdata/runtime is never deleted automatically",
                min_bytes,
                now,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, "t3");
            }
        }

        if inspect_t3_sqlite_bloat(cfg, home_override, now, &mut items) {
            push_detail(&mut details, "t3");
        }
    }

    // 4. Antigravity / Gemini (STRICTLY report-only)
    if cfg.scan_antigravity {
        for (raw, kind, label) in [
            (
                "~/.antigravity",
                "antigravity_data",
                "Antigravity agent storage (report-only)",
            ),
            (
                "~/.gemini/antigravity/brain",
                "antigravity_brain",
                "Gemini Antigravity brain artifacts (report-only)",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_report_only_dir(
                path,
                kind,
                label,
                "report-only: Antigravity/Gemini agent state and brain artifacts",
                min_bytes,
                now,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, "antigravity");
            }
        }
    }

    // 5. Cursor workspaceStorage (STRICTLY report-only)
    if cfg.scan_cursor {
        for raw in [
            "~/Library/Application Support/Cursor/User/workspaceStorage",
            "~/.config/Cursor/User/workspaceStorage",
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_report_only_dir(
                path,
                "cursor_workspace_storage",
                "Cursor workspaceStorage (report-only)",
                "report-only: Cursor IDE workspace/chat state; prune stale workspaces manually",
                min_bytes,
                now,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, "cursor");
            }
        }
    }

    // 6. User-configured extra_dirs (STRICTLY report-only)
    for raw_dir in &cfg.extra_dirs {
        let path = resolve_extra_path(raw_dir, home_override);
        let label = format!(
            "Extra AI session dir ({}) (report-only)",
            sanitize_basename(&path)
        );
        if inspect_report_only_dir(
            path,
            "ai_session_extra",
            &label,
            "report-only: user-configured AI session directory",
            min_bytes,
            now,
            dir_cache,
            delta,
            &mut seen_paths,
            &mut items,
        ) {
            push_detail(&mut details, "extra");
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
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

    CollectorReport {
        name: "ai_sessions".into(),
        enabled: true,
        ok: true,
        detail: if details.is_empty() {
            format!("no AI session bloat >= {} MiB", cfg.min_size_mib)
        } else {
            details.join(", ")
        },
        total_bytes,
        reclaimable_bytes,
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

fn resolve_extra_path(path: &Path, home_override: Option<&Path>) -> PathBuf {
    if let Some(home) = home_override {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix("~/") {
            home.join(rest)
        } else if s == "~" {
            home.to_path_buf()
        } else {
            path.to_path_buf()
        }
    } else {
        crate::config::expand_tilde(path)
    }
}

fn push_detail(details: &mut Vec<String>, tag: &str) {
    if !details.iter().any(|d| d == tag) {
        details.push(tag.to_string());
    }
}

fn measure_dir_cached(
    path: &Path,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<(u64, f64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    let dev = meta.dev();
    let stats = measure_directory_cached_with_delta(
        dir_cache,
        path,
        dev,
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    )
    .ok()?;
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    Some((stats.total_bytes, idle_hours, dev))
}

#[allow(clippy::too_many_arguments)]
fn inspect_report_only_dir(
    path: PathBuf,
    kind: &str,
    label: &str,
    block_reason: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some((bytes, idle_hours, _dev)) = measure_dir_cached(&path, now, dir_cache, delta) else {
        return false;
    };
    if bytes < min_bytes {
        return false;
    }
    if !seen_paths.insert(path.clone()) {
        return false;
    }
    out.push(CollectorItem {
        id: String::new(),
        collector: "ai_sessions".into(),
        kind: kind.into(),
        label: label.into(),
        path: Some(path),
        size_bytes: bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![block_reason.into()],
    });
    true
}

#[allow(clippy::too_many_arguments)]
fn inspect_disposable_dir(
    path: PathBuf,
    kind: &str,
    label: &str,
    active_procs: &[&str],
    cfg: &AiSessionsCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some((bytes, idle_hours, dev)) = measure_dir_cached(&path, now, dir_cache, delta) else {
        return false;
    };
    if bytes < min_bytes {
        return false;
    }
    if !seen_paths.insert(path.clone()) {
        return false;
    }

    let mut blocks = Vec::new();
    if proc_snap.any_process_named(active_procs) {
        blocks.push(format!(
            "active AI agent process ({:?}) detected",
            active_procs
        ));
    }
    if idle_hours < cfg.idle_hours as f64 {
        blocks.push(format!(
            "idle {:.1}h < required {}h",
            idle_hours, cfg.idle_hours
        ));
    }
    let pv = proc_snap.check_path(&path);
    if pv.state != ActivityState::Idle {
        blocks.push(format!("os_process: {}", pv.reason));
    }

    let eligible = blocks.is_empty();
    out.push(CollectorItem {
        id: String::new(),
        collector: "ai_sessions".into(),
        kind: kind.into(),
        label: label.into(),
        path: Some(path.clone()),
        size_bytes: bytes,
        reclaimable_bytes: bytes,
        idle_hours: Some(idle_hours),
        eligible,
        action: cfg.action,
        prune_op: CollectorPruneOp::RemoveDirChecked {
            path,
            expected_dev: dev,
        },
        block_reasons: blocks,
    });
    true
}

/// Instant O(1) `symlink_metadata` check on `~/.t3/userdata/statev2.sqlite` + `-wal`.
/// Strictly report-only: NEVER touches or deletes the active T3 SQLite database.
fn inspect_t3_sqlite_bloat(
    cfg: &AiSessionsCollectorConfig,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let db_path = resolve_home_path("~/.t3/userdata/statev2.sqlite", home_override);
    let wal_path = resolve_home_path("~/.t3/userdata/statev2.sqlite-wal", home_override);

    let db_meta = std::fs::symlink_metadata(&db_path)
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink());
    let wal_meta = std::fs::symlink_metadata(&wal_path)
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink());

    let db_bytes = db_meta.as_ref().map_or(0, |m| m.len());
    let wal_bytes = wal_meta.as_ref().map_or(0, |m| m.len());
    let combined = db_bytes.saturating_add(wal_bytes);
    let threshold = cfg.min_size_mib.max(512).saturating_mul(1024 * 1024);
    if combined < threshold {
        return false;
    }

    let newest_mtime = db_meta
        .as_ref()
        .map(|m| m.mtime())
        .into_iter()
        .chain(wal_meta.as_ref().map(|m| m.mtime()))
        .max()
        .unwrap_or_else(|| now.timestamp());
    let idle_hours = ((now.timestamp() - newest_mtime).max(0) as f64) / 3600.0;
    let display_path = if db_meta.is_some() { db_path } else { wal_path };

    out.push(CollectorItem {
        id: String::new(),
        collector: "ai_sessions".into(),
        kind: "t3_sqlite_bloat".into(),
        label: format!(
            "T3 Code statev2.sqlite bloat (DB {}, WAL {}) (report-only)",
            format_bytes(db_bytes),
            format_bytes(wal_bytes)
        ),
        path: Some(display_path),
        size_bytes: combined,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![format!(
            "report-only: active T3 SQLite DB (DB {}, WAL {}); stop T3 and run offline VACUUM / thread pruning",
            format_bytes(db_bytes),
            format_bytes(wal_bytes)
        )],
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    fn idle_proc_snap() -> ProcessSnapshot {
        ProcessSnapshot {
            healthy: true,
            detail: "synthetic idle".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        }
    }

    fn write_blob(path: &Path, size: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, vec![b'x'; size]).unwrap();
    }

    #[test]
    fn ai_sessions_reports_transcripts_t3_sqlite_and_gates_disposable_logs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        // Claude report-only + disposable
        write_blob(
            &home.join(".claude-3p/projects/demo/transcript.jsonl"),
            3 * 1024 * 1024,
        );
        write_blob(&home.join(".claude/debug/run.log"), 2 * 1024 * 1024);

        // Codex report-only + disposable
        write_blob(
            &home.join(".codex/sessions/s1.jsonl"),
            2 * 1024 * 1024 + 512,
        );
        write_blob(&home.join(".codex/log/codex.log"), 2 * 1024 * 1024);

        // T3 report-only dirs + oversized sparse SQLite DB + WAL (400 MiB + 150 MiB = 550 MiB >= 512 MiB)
        write_blob(&home.join(".t3/userdata/logs/t3.log"), 2 * 1024 * 1024);
        write_blob(
            &home.join(".t3/userdata/attachments/shot.bin"),
            2 * 1024 * 1024,
        );
        write_blob(&home.join(".t3/runtime/node.bin"), 2 * 1024 * 1024);
        let db_file = File::create(home.join(".t3/userdata/statev2.sqlite")).unwrap();
        db_file.set_len(400 * 1024 * 1024).unwrap();
        let wal_file = File::create(home.join(".t3/userdata/statev2.sqlite-wal")).unwrap();
        wal_file.set_len(150 * 1024 * 1024).unwrap();

        // Antigravity, Cursor, and extra_dirs
        write_blob(&home.join(".antigravity/state.bin"), 2 * 1024 * 1024);
        write_blob(
            &home.join(".gemini/antigravity/brain/conv/note.md"),
            2 * 1024 * 1024,
        );
        write_blob(
            &home.join(".config/Cursor/User/workspaceStorage/ws1/state.vscdb"),
            2 * 1024 * 1024,
        );
        let extra = home.join("custom-agent-logs");
        write_blob(&extra.join("trace.jsonl"), 2 * 1024 * 1024);

        let cfg = AiSessionsCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            min_size_mib: 1,
            idle_hours: 168,
            scan_claude: true,
            scan_codex: true,
            scan_t3: true,
            scan_antigravity: true,
            scan_cursor: true,
            extra_dirs: vec![extra],
        };

        let cold_now = Utc::now() + chrono::Duration::hours(200);
        let mut next_id = 1;
        let rep = collect_with_delta_in_home(
            &cfg,
            Some(home),
            cold_now,
            &idle_proc_snap(),
            None,
            None,
            &mut next_id,
        );

        assert!(rep.ok);
        assert_eq!(rep.name, "ai_sessions");
        for tag in [
            "claude-3p",
            "claude",
            "codex",
            "t3",
            "antigravity",
            "cursor",
            "extra",
        ] {
            assert!(
                rep.detail.contains(tag),
                "expected detail '{}' to mention '{}'",
                rep.detail,
                tag
            );
        }
        // Sorted largest-first: T3 SQLite bloat (550 MiB) must be first!
        assert!(
            rep.items
                .windows(2)
                .all(|w| w[0].size_bytes >= w[1].size_bytes)
        );
        assert_eq!(rep.items[0].kind, "t3_sqlite_bloat");
        assert!(!rep.items[0].eligible);
        assert_eq!(rep.items[0].action, CollectorAction::Report);
        assert!(matches!(rep.items[0].prune_op, CollectorPruneOp::None));
        assert!(rep.items[0].block_reasons[0].contains("VACUUM"));

        // Transcripts and T3 dirs remain strictly report-only even when cfg.action == Prune.
        for kind in [
            "claude_transcripts",
            "codex_sessions",
            "t3_logs",
            "t3_attachments",
            "t3_runtime",
            "antigravity_data",
            "antigravity_brain",
            "cursor_workspace_storage",
            "ai_session_extra",
        ] {
            let item = rep
                .items
                .iter()
                .find(|i| i.kind == kind)
                .unwrap_or_else(|| panic!("missing expected item kind {}", kind));
            assert!(!item.eligible, "{} must never be eligible", kind);
            assert_eq!(item.action, CollectorAction::Report);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }

        // Disposable Claude debug logs & Codex logs are eligible when idle >= 168h and idle procs.
        let claude_dbg = rep
            .items
            .iter()
            .find(|i| i.kind == "claude_debug_logs")
            .unwrap();
        assert!(claude_dbg.eligible);
        assert!(matches!(
            claude_dbg.prune_op,
            CollectorPruneOp::RemoveDirChecked { .. }
        ));
        let codex_log = rep.items.iter().find(|i| i.kind == "codex_logs").unwrap();
        assert!(codex_log.eligible);

        // Active `claude` process blocks Claude debug logs while leaving Codex logs eligible!
        let mut busy_claude = idle_proc_snap();
        busy_claude.running_comms.insert("claude".into());
        let mut next_id = 1;
        let rep_busy = collect_with_delta_in_home(
            &cfg,
            Some(home),
            cold_now,
            &busy_claude,
            None,
            None,
            &mut next_id,
        );
        let claude_dbg_busy = rep_busy
            .items
            .iter()
            .find(|i| i.kind == "claude_debug_logs")
            .unwrap();
        assert!(!claude_dbg_busy.eligible);
        assert!(
            claude_dbg_busy
                .block_reasons
                .iter()
                .any(|r| r.contains("active AI agent process"))
        );
        let codex_log_busy = rep_busy
            .items
            .iter()
            .find(|i| i.kind == "codex_logs")
            .unwrap();
        assert!(codex_log_busy.eligible);

        // Hot timestamp (< idle_hours) blocks disposable dirs by age!
        let mut next_id = 1;
        let rep_hot = collect_with_delta_in_home(
            &cfg,
            Some(home),
            Utc::now(),
            &idle_proc_snap(),
            None,
            None,
            &mut next_id,
        );
        let claude_dbg_hot = rep_hot
            .items
            .iter()
            .find(|i| i.kind == "claude_debug_logs")
            .unwrap();
        assert!(!claude_dbg_hot.eligible);
        assert!(
            claude_dbg_hot
                .block_reasons
                .iter()
                .any(|r| r.contains("idle"))
        );
    }

    #[test]
    fn ai_sessions_warm_scan_hits_dir_cache_with_clean_delta() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let home = tmp.path().join("home");
        write_blob(
            &home.join(".claude-3p/projects/demo/session.jsonl"),
            2 * 1024 * 1024,
        );

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let cfg = AiSessionsCollectorConfig {
            enabled: true,
            min_size_mib: 1,
            scan_codex: false,
            scan_t3: false,
            scan_antigravity: false,
            scan_cursor: false,
            ..Default::default()
        };
        let now = Utc::now();
        let proc_snap = idle_proc_snap();

        // First scan populates cache (1 miss).
        let mut next_id = 1;
        let r1 = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            None,
            &mut next_id,
        );
        assert_eq!(r1.items.len(), 1);
        assert_eq!(cache.stats(), (0, 1));

        // Second scan with clean kernel delta hits cache in O(1)!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut next_id = 1;
        let r2 = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &proc_snap,
            Some(&cache),
            Some(&clean_delta),
            &mut next_id,
        );
        assert_eq!(r2.items.len(), 1);
        assert_eq!(r2.items[0].size_bytes, r1.items[0].size_bytes);
        assert_eq!(cache.stats(), (1, 1));
    }
}

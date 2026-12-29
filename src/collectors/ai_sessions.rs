use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::{AiSessionsCollectorConfig, CollectorAction};
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, DirStats, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS,
    is_hard_denied_path, measure_directory_cached_with_delta, sanitize_basename,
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
            (
                "~/.claude/todos",
                "claude_todos",
                "Claude Code todo lists (report-only)",
                "claude",
            ),
            (
                "~/.claude/paste-cache",
                "claude_paste_cache",
                "Claude Code paste cache (report-only)",
                "claude",
            ),
            (
                "~/.claude/plans",
                "claude_plans",
                "Claude Code saved plans (report-only)",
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

        if inspect_superseded_claude_versions(
            cfg,
            home_override,
            min_bytes,
            now,
            dir_cache,
            delta,
            &mut seen_paths,
            &mut items,
        ) {
            push_detail(&mut details, "claude");
        }

        for (raw, kind, label, procs, tag) in [
            (
                "~/.claude/debug",
                "claude_debug_logs",
                "Claude Code debug logs",
                &["claude"][..],
                "claude",
            ),
            (
                "~/.claude-3p/debug",
                "claude_debug_logs",
                "Claude Code (3p) debug logs",
                &["claude"][..],
                "claude-3p",
            ),
            (
                "~/.claude/shell-snapshots",
                "claude_shell_snapshots",
                "Claude Code shell snapshots",
                &["claude"][..],
                "claude",
            ),
            (
                "~/.claude-3p/shell-snapshots",
                "claude_shell_snapshots",
                "Claude Code (3p) shell snapshots",
                &["claude"][..],
                "claude-3p",
            ),
            (
                "~/Library/Application Support/Claude/Cache",
                "claude_desktop_cache",
                "Claude Desktop HTTP cache",
                &["Claude"][..],
                "claude",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_disposable_dir(
                path,
                kind,
                label,
                procs,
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

    // 2. Codex CLI (~/.codex, ~/.cache/codex-runtimes)
    if cfg.scan_codex {
        for (raw, kind, label, reason) in [
            (
                "~/.codex/sessions",
                "codex_sessions",
                "Codex CLI session transcripts (report-only)",
                "report-only: Codex session transcripts; review and archive/prune manually",
            ),
            (
                "~/.cache/codex-runtimes",
                "codex_runtimes",
                "Codex CLI cached runtimes (report-only)",
                "report-only: Codex cached runtimes; remove superseded runtimes manually",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_report_only_dir(
                path,
                kind,
                label,
                reason,
                min_bytes,
                now,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, "codex");
            }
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

    // 3. T3 Code (~/.t3 — STRICTLY report-only; NEVER touch active T3 DB! ~/.cache/t3code disposable)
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
            (
                "~/.t3/tools",
                "t3_tools",
                "T3 Code managed tools (report-only)",
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_report_only_dir(
                path,
                kind,
                label,
                "report-only: T3 Code userdata/runtime/tools are never deleted automatically",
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

        if let Some(has_antigravity_brain) = inspect_t3_providers(
            home_override,
            min_bytes,
            now,
            dir_cache,
            delta,
            &mut seen_paths,
            &mut items,
        ) {
            push_detail(&mut details, "t3");
            if has_antigravity_brain {
                push_detail(&mut details, "antigravity");
            }
        }

        if let Some(old_rt_bytes) = inspect_t3_old_runtime_versions(
            home_override,
            min_bytes,
            now,
            dir_cache,
            delta,
            &mut seen_paths,
            &mut items,
        ) {
            push_detail(&mut details, "t3");
            push_detail(
                &mut details,
                &format!("t3_old_runtimes={}", format_bytes(old_rt_bytes)),
            );
        }

        let t3_compile_cache = resolve_home_path("~/.cache/t3code", home_override);
        if inspect_disposable_dir(
            t3_compile_cache,
            "t3_compile_cache",
            "T3 Code compile cache",
            &["t3"],
            cfg,
            min_bytes,
            now,
            proc_snap,
            dir_cache,
            delta,
            &mut seen_paths,
            &mut items,
        ) {
            push_detail(&mut details, "t3");
        }

        if inspect_t3_sqlite_bloat(cfg, home_override, now, &mut items) {
            push_detail(&mut details, "t3");
        }
    }

    // 4. Antigravity / Gemini (STRICTLY report-only)
    if cfg.scan_antigravity {
        let ag_data = resolve_home_path("~/.antigravity", home_override);
        if inspect_report_only_dir(
            ag_data,
            "antigravity_data",
            "Antigravity agent storage (report-only)",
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

        let ag_brain = resolve_home_path("~/.gemini/antigravity/brain", home_override);
        if let Some((bytes, idle_hours, _dev)) = measure_dir_cached(&ag_brain, now, dir_cache, delta)
            && bytes >= min_bytes
            && seen_paths.insert(ag_brain.clone())
        {
            let largest = find_largest_subdir(&ag_brain, min_bytes, now, dir_cache, delta);
            let (label, reason) = if let Some((ref name, b)) = largest {
                let short = short_conversation_id(name);
                (
                    format!(
                        "Gemini Antigravity brain artifacts (largest: {} ({})) (report-only)",
                        short,
                        format_bytes(b)
                    ),
                    format!(
                        "report-only: Antigravity/Gemini brain artifacts (largest conversation: {} ({})); review and prune old conversations manually",
                        short,
                        format_bytes(b)
                    ),
                )
            } else {
                (
                    "Gemini Antigravity brain artifacts (report-only)".into(),
                    "report-only: Antigravity/Gemini agent state and brain artifacts".into(),
                )
            };
            items.push(CollectorItem {
                id: String::new(),
                collector: "ai_sessions".into(),
                kind: "antigravity_brain".into(),
                label,
                path: Some(ag_brain),
                size_bytes: bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![reason],
            });
            push_detail(&mut details, "antigravity");
        }

        let ag_conv = resolve_home_path("~/.gemini/antigravity/conversations", home_override);
        if inspect_report_only_dir(
            ag_conv,
            "antigravity_conversations",
            "Gemini Antigravity conversations (report-only)",
            "report-only: Antigravity/Gemini conversation history; review and prune manually",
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

    // 5. Cursor / VS Code workspaceStorage (report-only) & CachedData (disposable)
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

        for (raw, kind, label, procs) in [
            (
                "~/Library/Application Support/Cursor/CachedData",
                "cursor_cached_data",
                "Cursor IDE CachedData",
                &["Cursor"][..],
            ),
            (
                "~/.config/Cursor/CachedData",
                "cursor_cached_data",
                "Cursor IDE CachedData",
                &["Cursor", "cursor"][..],
            ),
            (
                "~/Library/Application Support/Code/CachedData",
                "vscode_cached_data",
                "VS Code IDE CachedData",
                &["Code", "Electron"][..],
            ),
        ] {
            let path = resolve_home_path(raw, home_override);
            if inspect_disposable_dir(
                path,
                kind,
                label,
                procs,
                cfg,
                min_bytes,
                now,
                proc_snap,
                dir_cache,
                delta,
                &mut seen_paths,
                &mut items,
            ) {
                push_detail(&mut details, "cursor");
            }
        }
    }

    // 5b. Oversized MCP server dotdir log directories (e.g. ~/.kicad-mcp) (STRICTLY report-only)
    if inspect_mcp_server_logs(
        home_override,
        min_bytes,
        now,
        dir_cache,
        delta,
        &mut seen_paths,
        &mut items,
    ) > 0
    {
        push_detail(&mut details, "mcp_logs");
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

fn measure_dir_stats_cached(
    path: &Path,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<(DirStats, f64, u64)> {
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
    Some((stats, idle_hours, dev))
}

fn measure_dir_cached(
    path: &Path,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<(u64, f64, u64)> {
    let (stats, idle_hours, dev) = measure_dir_stats_cached(path, now, dir_cache, delta)?;
    Some((stats.total_bytes, idle_hours, dev))
}

fn short_conversation_id(name: &str) -> String {
    if name.chars().count() > 12 {
        let prefix: String = name.chars().take(8).collect();
        format!("{}...", prefix)
    } else {
        name.to_string()
    }
}

/// Inspect immediate non-hidden non-symlink subdirectories of `parent_dir` via `DirSizeCache`
/// and return the single largest subdirectory meeting `>= min_bytes`.
fn find_largest_subdir(
    parent_dir: &Path,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<(String, u64)> {
    let rd = std::fs::read_dir(parent_dir).ok()?;
    let mut best: Option<(String, u64)> = None;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        if let Some((b, _, _)) = measure_dir_cached(&p, now, dir_cache, delta)
            && b >= min_bytes
        {
            let replace = match &best {
                None => true,
                Some((best_name, best_b)) => b > *best_b || (b == *best_b && name < *best_name),
            };
            if replace {
                best = Some((name, b));
            }
        }
    }
    best
}

/// Enumerate immediate hidden directories in `$HOME` (`~/.<name>`) whose name ends in `-mcp`
/// or contains `mcp` (e.g. `~/.kicad-mcp`), skipping sensitive/already-managed dotdirs.
/// If `>= min_bytes` and dominated (`>= 50%`) by `.log`/`.ndjson`/`.jsonl`/`.txt` files,
/// emit strictly report-only `kind = "mcp_server_logs"`.
#[allow(clippy::too_many_arguments)]
fn inspect_mcp_server_logs(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    const SKIPPED_DOTDIRS: &[&str] = &[
        ".ssh",
        ".gnupg",
        ".t3",
        ".codex",
        ".cache",
        ".local",
        ".config",
        ".antigravity",
        ".gemini",
        ".aws",
        ".kube",
        ".git",
    ];
    const LOG_EXTENSIONS: &[&str] = &[".log", ".ndjson", ".jsonl", ".txt"];

    let home_dir = resolve_home_path("~", home_override);
    let Ok(rd) = std::fs::read_dir(&home_dir) else {
        return 0;
    };

    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') || name.len() <= 1 {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if SKIPPED_DOTDIRS.contains(&lower.as_str()) || lower.starts_with(".claude") {
            continue;
        }
        if !lower.ends_with("-mcp") && !lower.contains("mcp") {
            continue;
        }
        let p = entry.path();
        if is_hard_denied_path(&p) || seen_paths.contains(&p) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            candidates.push((name, p));
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let mut added = 0usize;
    for (_name, path) in candidates {
        let Some((stats, idle_hours, _dev)) = measure_dir_stats_cached(&path, now, dir_cache, delta)
        else {
            continue;
        };
        if stats.total_bytes < min_bytes || stats.total_bytes == 0 {
            continue;
        }
        let log_bytes: u64 = stats
            .extension_bytes
            .iter()
            .filter(|(ext, _)| {
                let norm = ext.to_ascii_lowercase();
                LOG_EXTENSIONS.contains(&norm.as_str())
            })
            .fold(0u64, |acc, (_, b)| acc.saturating_add(*b));
        if log_bytes.saturating_mul(2) < stats.total_bytes {
            continue;
        }
        if !seen_paths.insert(path.clone()) {
            continue;
        }
        let log_pct = ((log_bytes as f64) * 100.0 / (stats.total_bytes as f64)).round() as u64;
        out.push(CollectorItem {
            id: String::new(),
            collector: "ai_sessions".into(),
            kind: "mcp_server_logs".into(),
            label: format!(
                "MCP server log directory ~/{} ({}% logs) (report-only)",
                sanitize_basename(&path),
                log_pct
            ),
            path: Some(path),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: oversized MCP dotdir log storage ({} of {} in .log/.ndjson/.jsonl/.txt); rotate or truncate logs manually",
                format_bytes(log_bytes),
                format_bytes(stats.total_bytes)
            )],
        });
        added += 1;
    }
    added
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

/// Inspect `~/.t3/userdata/providers` (strictly report-only) and clearly surface
/// nested `antigravity/*/antigravity-acp/brain`, `antigravity-acp/conversations`, and the
/// single largest brain conversation offender when present.
/// Returns `Some(has_antigravity)` when an item is emitted.
#[allow(clippy::too_many_arguments)]
fn inspect_t3_providers(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<CollectorItem>,
) -> Option<bool> {
    let providers_path = resolve_home_path("~/.t3/userdata/providers", home_override);
    let (bytes, idle_hours, _dev) = measure_dir_cached(&providers_path, now, dir_cache, delta)?;
    if bytes < min_bytes {
        return None;
    }
    if !seen_paths.insert(providers_path.clone()) {
        return None;
    }

    let mut brain_bytes = 0u64;
    let mut brain_dirs = 0usize;
    let mut conversations_bytes = 0u64;
    let mut conversations_dirs = 0usize;
    let mut largest_brain: Option<(String, u64)> = None;
    let ag_root = providers_path.join("antigravity");
    if let Ok(entries) = std::fs::read_dir(&ag_root) {
        for entry in entries.flatten() {
            let acp_dir = entry.path().join("antigravity-acp");
            let brain = acp_dir.join("brain");
            if let Some((b, _, _)) = measure_dir_cached(&brain, now, dir_cache, delta) {
                brain_dirs += 1;
                brain_bytes = brain_bytes.saturating_add(b);
                if let Some((name, sub_b)) =
                    find_largest_subdir(&brain, min_bytes, now, dir_cache, delta)
                {
                    let replace = match &largest_brain {
                        None => true,
                        Some((best_name, best_b)) => {
                            sub_b > *best_b || (sub_b == *best_b && name < *best_name)
                        }
                    };
                    if replace {
                        largest_brain = Some((name, sub_b));
                    }
                }
            }
            let conversations = acp_dir.join("conversations");
            if let Some((b, _, _)) = measure_dir_cached(&conversations, now, dir_cache, delta) {
                conversations_dirs += 1;
                conversations_bytes = conversations_bytes.saturating_add(b);
            }
        }
    }

    let has_ag = brain_dirs > 0 || conversations_dirs > 0;
    let mut breakdown_parts: Vec<String> = Vec::new();
    if brain_dirs > 0 {
        breakdown_parts.push(format!("antigravity-acp/brain: {}", format_bytes(brain_bytes)));
    }
    if conversations_dirs > 0 {
        breakdown_parts.push(format!(
            "conversations: {}",
            format_bytes(conversations_bytes)
        ));
    }
    if let Some((ref name, b)) = largest_brain {
        breakdown_parts.push(format!(
            "largest: {} ({})",
            short_conversation_id(name),
            format_bytes(b)
        ));
    }

    let label = if has_ag {
        format!(
            "T3 Code provider state (includes {}) (report-only)",
            breakdown_parts.join(", ")
        )
    } else {
        "T3 Code provider state (report-only)".into()
    };
    let block_reason = if has_ag {
        format!(
            "report-only: T3 Code provider state breakdown ({}); prune old conversations via T3/Antigravity manually",
            breakdown_parts.join(", ")
        )
    } else {
        "report-only: T3 Code provider state is never deleted automatically".into()
    };

    out.push(CollectorItem {
        id: String::new(),
        collector: "ai_sessions".into(),
        kind: "t3_providers".into(),
        label,
        path: Some(providers_path),
        size_bytes: bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![block_reason],
    });
    Some(has_ag)
}

/// Inspect `~/.local/share/claude/versions/*` to surface superseded old Claude Code binaries.
/// Protects BOTH the active `~/.local/bin/claude` symlink target (when it resolves inside
/// `versions/`) AND the newest-mtime entry as a fallback safety belt. Strictly report-only.
#[allow(clippy::too_many_arguments)]
fn inspect_superseded_claude_versions(
    cfg: &AiSessionsCollectorConfig,
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let versions_dir = resolve_home_path("~/.local/share/claude/versions", home_override);
    let Ok(base_meta) = std::fs::symlink_metadata(&versions_dir) else {
        return false;
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return false;
    }

    let claude_bin = resolve_home_path("~/.local/bin/claude", home_override);
    let active_target_canon = std::fs::canonicalize(&claude_bin).ok();

    let Ok(rd) = std::fs::read_dir(&versions_dir) else {
        return false;
    };
    let mut entries: Vec<(String, PathBuf, Option<PathBuf>, u64, i64)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let (size_bytes, mtime_secs) = if meta.is_file() {
            let alloc = meta.blocks().saturating_mul(512);
            let b = if alloc > 0 && alloc < meta.len() {
                alloc
            } else {
                meta.len()
            };
            (b, meta.mtime())
        } else if meta.is_dir() {
            let Some((b, idle_h, _)) = measure_dir_cached(&p, now, dir_cache, delta) else {
                continue;
            };
            let newest = now.timestamp() - (idle_h * 3600.0) as i64;
            (b, newest)
        } else {
            continue;
        };
        let canon = std::fs::canonicalize(&p).ok();
        entries.push((name, p, canon, size_bytes, mtime_secs));
    }

    if entries.len() < 2 {
        return false;
    }

    // Identify the newest-mtime entry as fallback safety belt.
    entries.sort_by(|a, b| b.4.cmp(&a.4).then_with(|| b.0.cmp(&a.0)));
    let newest_name = entries[0].0.clone();

    let mut preserved: Vec<String> = Vec::new();
    let mut superseded: Vec<(String, u64, f64)> = Vec::new();

    for (name, _p, canon, size_bytes, mtime_secs) in entries {
        let is_active_symlink = active_target_canon.as_ref().is_some_and(|target| {
            canon
                .as_ref()
                .is_some_and(|c| target == c || target.starts_with(c))
        });
        let is_newest = name == newest_name;
        if is_active_symlink || is_newest {
            if !preserved.contains(&name) {
                preserved.push(name);
            }
            continue;
        }
        let idle_hours = ((now.timestamp() - mtime_secs).max(0) as f64) / 3600.0;
        if idle_hours >= cfg.idle_hours as f64 {
            superseded.push((name, size_bytes, idle_hours));
        }
    }

    if superseded.is_empty() {
        return false;
    }
    let total_superseded: u64 = superseded.iter().map(|(_, b, _)| *b).sum();
    if total_superseded < min_bytes {
        return false;
    }
    if !seen_paths.insert(versions_dir.clone()) {
        return false;
    }

    superseded.sort_by(|a, b| a.0.cmp(&b.0));
    preserved.sort();
    let min_idle = superseded
        .iter()
        .map(|(_, _, h)| *h)
        .fold(f64::INFINITY, f64::min);
    let superseded_names: Vec<&str> = superseded.iter().map(|(n, _, _)| n.as_str()).collect();
    let preserved_str = preserved.join(", ");

    out.push(CollectorItem {
        id: String::new(),
        collector: "ai_sessions".into(),
        kind: "claude_old_versions".into(),
        label: format!(
            "Claude Code superseded versions [{}] (preserving active: {}) (report-only)",
            superseded_names.join(", "),
            preserved_str
        ),
        path: Some(versions_dir),
        size_bytes: total_superseded,
        reclaimable_bytes: 0,
        idle_hours: Some(min_idle),
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![format!(
            "report-only: {} superseded Claude Code version(s) [{}]; active/newest preserved ({}); remove old binaries manually",
            superseded.len(),
            superseded_names.join(", "),
            preserved_str
        )],
    });
    true
}

/// Inspect `~/.t3/runtime/versions/*`: when >= 2 version entries exist, preserve the newest
/// (and any active `current` symlink target) and report older versions' size strictly report-only.
#[allow(clippy::too_many_arguments)]
fn inspect_t3_old_runtime_versions(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<CollectorItem>,
) -> Option<u64> {
    let versions_dir = resolve_home_path("~/.t3/runtime/versions", home_override);
    let base_meta = std::fs::symlink_metadata(&versions_dir).ok()?;
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return None;
    }

    let current_link = resolve_home_path("~/.t3/runtime/current", home_override);
    let active_target_canon = std::fs::canonicalize(&current_link).ok();

    let rd = std::fs::read_dir(&versions_dir).ok()?;
    let mut entries: Vec<(String, Option<PathBuf>, u64, i64)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let (size_bytes, mtime_secs) = if meta.is_dir() {
            let Some((b, idle_h, _)) = measure_dir_cached(&p, now, dir_cache, delta) else {
                continue;
            };
            let newest = now.timestamp() - (idle_h * 3600.0) as i64;
            (b, newest)
        } else if meta.is_file() {
            let alloc = meta.blocks().saturating_mul(512);
            let b = if alloc > 0 && alloc < meta.len() {
                alloc
            } else {
                meta.len()
            };
            (b, meta.mtime())
        } else {
            continue;
        };
        let canon = std::fs::canonicalize(&p).ok();
        entries.push((name, canon, size_bytes, mtime_secs));
    }

    if entries.len() < 2 {
        return None;
    }
    entries.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| b.0.cmp(&a.0)));
    let newest_name = entries[0].0.clone();

    let mut preserved: Vec<String> = Vec::new();
    let mut older: Vec<(String, u64, f64)> = Vec::new();
    for (name, canon, size_bytes, mtime_secs) in entries {
        let is_active = active_target_canon.as_ref().is_some_and(|target| {
            canon
                .as_ref()
                .is_some_and(|c| target == c || target.starts_with(c))
        });
        if is_active || name == newest_name {
            if !preserved.contains(&name) {
                preserved.push(name);
            }
            continue;
        }
        let idle_hours = ((now.timestamp() - mtime_secs).max(0) as f64) / 3600.0;
        older.push((name, size_bytes, idle_hours));
    }

    if older.is_empty() {
        return None;
    }
    let old_bytes: u64 = older.iter().map(|(_, b, _)| *b).sum();
    if old_bytes < min_bytes {
        return None;
    }
    if !seen_paths.insert(versions_dir.clone()) {
        return None;
    }

    older.sort_by(|a, b| a.0.cmp(&b.0));
    preserved.sort();
    let min_idle = older
        .iter()
        .map(|(_, _, h)| *h)
        .fold(f64::INFINITY, f64::min);
    let older_names: Vec<&str> = older.iter().map(|(n, _, _)| n.as_str()).collect();

    out.push(CollectorItem {
        id: String::new(),
        collector: "ai_sessions".into(),
        kind: "t3_old_runtime_versions".into(),
        label: format!(
            "T3 Code superseded runtime versions [{}] (preserving: {}) (report-only)",
            older_names.join(", "),
            preserved.join(", ")
        ),
        path: Some(versions_dir),
        size_bytes: old_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(min_idle),
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: superseded T3 Code runtime versions; prune manually when T3 is stopped"
                .into(),
        ],
    });
    Some(old_bytes)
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

    fn set_mtime(path: &Path, secs: i64) {
        use std::os::unix::ffi::OsStrExt;
        let cp = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let tv = [
            libc::timeval {
                tv_sec: secs as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: secs as libc::time_t,
                tv_usec: 0,
            },
        ];
        assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
    }

    #[test]
    fn ai_sessions_discovers_t3_providers_tools_compile_cache_codex_runtimes_and_claude_versions() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::hours(240)).timestamp();
        let mid_ts = (now - chrono::Duration::hours(200)).timestamp();
        let new_ts = (now - chrono::Duration::hours(10)).timestamp();

        // 1. ~/.t3/userdata/providers with antigravity/*/antigravity-acp/brain
        write_blob(
            &home.join(".t3/userdata/providers/antigravity/acct1/antigravity-acp/brain/c1/out.bin"),
            3 * 1024 * 1024,
        );
        write_blob(
            &home.join(".t3/userdata/providers/other/blob.bin"),
            1024 * 1024,
        );

        // 2. ~/.t3/tools (report-only) and ~/.cache/t3code (disposable)
        write_blob(
            &home.join(".t3/tools/chrome-headless-shell/chrome"),
            2 * 1024 * 1024,
        );
        let t3_cache_file = home.join(".cache/t3code/compile-cache/v8.bin");
        write_blob(&t3_cache_file, 2 * 1024 * 1024);
        set_mtime(&t3_cache_file, old_ts);
        set_mtime(&home.join(".cache/t3code/compile-cache"), old_ts);
        set_mtime(&home.join(".cache/t3code"), old_ts);

        // 3. ~/.t3/runtime/versions (2 versions -> preserve newest, report older)
        let rt_old = home.join(".t3/runtime/versions/0.1.0");
        let rt_new = home.join(".t3/runtime/versions/0.2.0");
        write_blob(&rt_old.join("node"), 2 * 1024 * 1024);
        write_blob(&rt_new.join("node"), 2 * 1024 * 1024);
        set_mtime(&rt_old.join("node"), old_ts);
        set_mtime(&rt_old, old_ts);
        set_mtime(&rt_new.join("node"), new_ts);
        set_mtime(&rt_new, new_ts);

        // 4. ~/.local/share/claude/versions/* with ~/.local/bin/claude symlink pointing to 1.0.20
        //    (1.0.10 old superseded, 1.0.15 old superseded, 1.0.20 active symlink target, 1.0.25 newest mtime!)
        let v_old1 = home.join(".local/share/claude/versions/1.0.10");
        let v_old2 = home.join(".local/share/claude/versions/1.0.15");
        let v_active = home.join(".local/share/claude/versions/1.0.20");
        let v_newest = home.join(".local/share/claude/versions/1.0.25");
        write_blob(&v_old1, 2 * 1024 * 1024);
        write_blob(&v_old2, 3 * 1024 * 1024);
        write_blob(&v_active, 4 * 1024 * 1024);
        write_blob(&v_newest, 4 * 1024 * 1024);
        set_mtime(&v_old1, old_ts);
        set_mtime(&v_old2, mid_ts);
        set_mtime(&v_active, old_ts); // even if older mtime, symlink target MUST be preserved!
        set_mtime(&v_newest, new_ts);
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink(
            "../share/claude/versions/1.0.20",
            home.join(".local/bin/claude"),
        )
        .unwrap();

        // 5. ~/.cache/codex-runtimes + ~/.claude/{todos,paste-cache,plans} + IDE CachedData
        write_blob(
            &home.join(".cache/codex-runtimes/v1/codex.bin"),
            2 * 1024 * 1024,
        );
        write_blob(&home.join(".claude/todos/t.json"), 2 * 1024 * 1024);
        write_blob(&home.join(".claude/paste-cache/p.txt"), 2 * 1024 * 1024);
        write_blob(&home.join(".claude/plans/plan.md"), 2 * 1024 * 1024);
        let cursor_cached = home.join(".config/Cursor/CachedData/v1/code.cache");
        write_blob(&cursor_cached, 2 * 1024 * 1024);
        set_mtime(&cursor_cached, old_ts);
        set_mtime(&home.join(".config/Cursor/CachedData/v1"), old_ts);
        set_mtime(&home.join(".config/Cursor/CachedData"), old_ts);

        let cache = DirSizeCache::open(&state_dir).unwrap();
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
            extra_dirs: Vec::new(),
        };

        let mut next_id = 1;
        let rep = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &idle_proc_snap(),
            Some(&cache),
            None,
            &mut next_id,
        );
        assert!(rep.ok);

        // T3 providers surfaces antigravity-acp/brain clearly and is strictly report-only!
        let providers = rep
            .items
            .iter()
            .find(|i| i.kind == "t3_providers")
            .expect("missing t3_providers");
        assert!(!providers.eligible);
        assert_eq!(providers.action, CollectorAction::Report);
        assert!(matches!(providers.prune_op, CollectorPruneOp::None));
        assert_eq!(providers.size_bytes, 4 * 1024 * 1024);
        assert!(
            providers.label.contains("antigravity-acp/brain"),
            "expected antigravity-acp/brain in label: {}",
            providers.label
        );

        // T3 tools is strictly report-only; T3 compile cache is disposable when idle & no t3 proc!
        let tools = rep.items.iter().find(|i| i.kind == "t3_tools").unwrap();
        assert!(!tools.eligible);
        assert_eq!(tools.action, CollectorAction::Report);
        let t3_cache = rep
            .items
            .iter()
            .find(|i| i.kind == "t3_compile_cache")
            .unwrap();
        assert!(t3_cache.eligible);
        assert!(matches!(
            t3_cache.prune_op,
            CollectorPruneOp::RemoveDirChecked { .. }
        ));

        // T3 old runtime versions preserves 0.2.0 and reports 0.1.0 strictly report-only!
        let t3_old_rt = rep
            .items
            .iter()
            .find(|i| i.kind == "t3_old_runtime_versions")
            .expect("missing t3_old_runtime_versions");
        assert!(!t3_old_rt.eligible);
        assert_eq!(t3_old_rt.size_bytes, 2 * 1024 * 1024);
        assert!(t3_old_rt.label.contains("0.1.0"));
        assert!(t3_old_rt.label.contains("0.2.0"));

        // Superseded Claude versions: counts ONLY 1.0.10 (2 MiB) + 1.0.15 (3 MiB) = 5 MiB,
        // preserving BOTH active symlink 1.0.20 AND newest mtime 1.0.25!
        let claude_old = rep
            .items
            .iter()
            .find(|i| i.kind == "claude_old_versions")
            .expect("missing claude_old_versions");
        assert!(!claude_old.eligible);
        assert_eq!(claude_old.action, CollectorAction::Report);
        assert!(matches!(claude_old.prune_op, CollectorPruneOp::None));
        assert_eq!(claude_old.size_bytes, 5 * 1024 * 1024);
        assert!(claude_old.label.contains("1.0.10"));
        assert!(claude_old.label.contains("1.0.15"));
        assert!(claude_old.label.contains("1.0.20"));
        assert!(claude_old.label.contains("1.0.25"));

        // Codex runtimes, Claude todos/paste-cache/plans are report-only; Cursor CachedData is eligible!
        for ro_kind in [
            "codex_runtimes",
            "claude_todos",
            "claude_paste_cache",
            "claude_plans",
        ] {
            let it = rep
                .items
                .iter()
                .find(|i| i.kind == ro_kind)
                .unwrap_or_else(|| panic!("missing {}", ro_kind));
            assert!(!it.eligible);
            assert_eq!(it.action, CollectorAction::Report);
            assert!(matches!(it.prune_op, CollectorPruneOp::None));
        }
        let cursor_cd = rep
            .items
            .iter()
            .find(|i| i.kind == "cursor_cached_data")
            .unwrap();
        assert!(cursor_cd.eligible);

        // Running `t3` process blocks ~/.cache/t3code!
        let mut busy_t3 = idle_proc_snap();
        busy_t3.running_comms.insert("t3".into());
        let mut next_id = 1;
        let rep_busy = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &busy_t3,
            Some(&cache),
            None,
            &mut next_id,
        );
        let t3_cache_busy = rep_busy
            .items
            .iter()
            .find(|i| i.kind == "t3_compile_cache")
            .unwrap();
        assert!(!t3_cache_busy.eligible);
        assert!(
            t3_cache_busy
                .block_reasons
                .iter()
                .any(|r| r.contains("active AI agent process"))
        );
    }

    #[test]
    fn ai_sessions_reports_antigravity_brain_conversations_top_offender_and_mcp_server_logs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let now = Utc::now();

        // 1. T3 Antigravity brain + conversations + two brain UUID subdirs (largest = 171c5603-...)
        write_blob(
            &home.join(".t3/userdata/providers/antigravity/acct1/antigravity-acp/brain/171c5603-1111-2222-3333-444455556666/artifact.bin"),
            4 * 1024 * 1024,
        );
        write_blob(
            &home.join(".t3/userdata/providers/antigravity/acct1/antigravity-acp/brain/aaaa0000-0000-0000-0000-000000000000/small.bin"),
            2 * 1024 * 1024,
        );
        write_blob(
            &home.join(".t3/userdata/providers/antigravity/acct1/antigravity-acp/conversations/conv1.pb"),
            3 * 1024 * 1024,
        );

        // 2. ~/.gemini/antigravity/brain + conversations
        write_blob(
            &home.join(".gemini/antigravity/brain/deadbeef-9999-8888-7777-666655554444/out.bin"),
            3 * 1024 * 1024,
        );
        write_blob(
            &home.join(".gemini/antigravity/conversations/chat.pb"),
            2 * 1024 * 1024,
        );

        // 3. Oversized log-dominated MCP dotdir (~/.kicad-mcp: 3 MiB .log + 1 MiB .bin = 75% logs -> emitted!)
        write_blob(&home.join(".kicad-mcp/server.log"), 2 * 1024 * 1024);
        write_blob(&home.join(".kicad-mcp/events.ndjson"), 1024 * 1024);
        write_blob(&home.join(".kicad-mcp/state.bin"), 1024 * 1024);

        // 4. Non-log-dominated MCP dotdir (~/.binary-mcp: 90% .bin -> MUST NOT emit mcp_server_logs!)
        write_blob(&home.join(".binary-mcp/weights.bin"), 4 * 1024 * 1024);
        write_blob(&home.join(".binary-mcp/tiny.log"), 256 * 1024);

        // 5. Excluded dotdirs matching *mcp* (e.g. .claude-mcp) MUST NOT emit mcp_server_logs!
        write_blob(&home.join(".claude-mcp/debug.log"), 4 * 1024 * 1024);

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let cfg = AiSessionsCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            min_size_mib: 1,
            idle_hours: 168,
            scan_claude: false,
            scan_codex: false,
            scan_t3: true,
            scan_antigravity: true,
            scan_cursor: false,
            extra_dirs: Vec::new(),
        };

        let mut next_id = 1;
        let rep = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            now,
            &idle_proc_snap(),
            Some(&cache),
            None,
            &mut next_id,
        );
        assert!(rep.ok);
        assert!(rep.detail.contains("antigravity"));
        assert!(rep.detail.contains("mcp_logs"));

        // T3 providers surfaces brain (6 MiB), conversations (3 MiB), AND top offender `171c5603... (4.00 MiB)`!
        let providers = rep
            .items
            .iter()
            .find(|i| i.kind == "t3_providers")
            .expect("missing t3_providers");
        assert!(!providers.eligible);
        assert_eq!(providers.action, CollectorAction::Report);
        assert!(matches!(providers.prune_op, CollectorPruneOp::None));
        assert!(
            providers.label.contains("antigravity-acp/brain: 6.0 MiB"),
            "unexpected providers label: {}",
            providers.label
        );
        assert!(
            providers.label.contains("conversations: 3.0 MiB"),
            "unexpected providers label: {}",
            providers.label
        );
        assert!(
            providers.label.contains("largest: 171c5603... (4.0 MiB)"),
            "unexpected providers label: {}",
            providers.label
        );

        // ~/.gemini/antigravity/brain reports top offender + conversations reported separately!
        let ag_brain = rep
            .items
            .iter()
            .find(|i| i.kind == "antigravity_brain")
            .expect("missing antigravity_brain");
        assert!(ag_brain.label.contains("deadbeef... (3.0 MiB)"));
        assert!(!ag_brain.eligible);

        let ag_conv = rep
            .items
            .iter()
            .find(|i| i.kind == "antigravity_conversations")
            .expect("missing antigravity_conversations");
        assert_eq!(ag_conv.size_bytes, 2 * 1024 * 1024);
        assert!(!ag_conv.eligible);
        assert_eq!(ag_conv.action, CollectorAction::Report);
        assert!(matches!(ag_conv.prune_op, CollectorPruneOp::None));

        // ONLY ~/.kicad-mcp emitted as `mcp_server_logs` (strictly report-only)!
        let mcp_items: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "mcp_server_logs")
            .collect();
        assert_eq!(mcp_items.len(), 1, "got mcp_items: {:?}", mcp_items);
        let kicad = mcp_items[0];
        assert!(!kicad.eligible);
        assert_eq!(kicad.action, CollectorAction::Report);
        assert!(matches!(kicad.prune_op, CollectorPruneOp::None));
        assert_eq!(kicad.reclaimable_bytes, 0);
        assert_eq!(kicad.size_bytes, 4 * 1024 * 1024);
        assert!(kicad.label.contains(".kicad-mcp"));
        assert!(kicad.label.contains("75% logs"));
    }
}

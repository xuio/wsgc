use crate::collectors::run_cmd_with_timeout;
use crate::config::{NudgeMode, Policy, ProvenanceConfig};
use crate::detectors::lease::LeaseStore;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::error::{Result, WsgcError};
use crate::fs::is_hard_denied_path;
use crate::planner::Plan;
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CACHEDIR_TAG_HEADER: &str = "Signature: 8a477f597d28d172789f06886806bc55\n# Tagged as disposable AI/workspace scratch by wsgc self-tag\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactOrigin {
    AiAgent,
    HumanOrUnknown,
}

impl ArtifactOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AiAgent => "ai_agent",
            Self::HumanOrUnknown => "human_or_unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "ai_agent" => Self::AiAgent,
            _ => Self::HumanOrUnknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    pub path: PathBuf,
    pub origin: ArtifactOrigin,
    pub agent: Option<String>,
    pub thread_id: Option<String>,
    pub root_or_zone: String,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub first_bytes: u64,
    pub prev_bytes: u64,
    pub latest_bytes: u64,
    pub peak_bytes: u64,
    pub delta_bytes: i64,
    pub growth_bytes_per_hour: f64,
    pub settled_thread: bool,
    pub agent_tagged_disposable: bool,
    pub tag_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentNudge {
    pub path: PathBuf,
    pub origin: ArtifactOrigin,
    pub agent: Option<String>,
    pub thread_id: Option<String>,
    pub trigger: String,
    pub size_bytes: u64,
    pub delta_bytes: i64,
    pub dry_run: bool,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvenanceSummary {
    pub enabled: bool,
    pub snapshot_count: usize,
    pub ai_total_bytes: u64,
    pub human_total_bytes: u64,
    pub ai_growth_bytes: u64,
    pub human_growth_bytes: u64,
    pub settled_leftover_bytes: u64,
    pub agent_tagged_bytes: u64,
    pub growth_spikes: Vec<ProvenanceRecord>,
    pub settled_leftovers: Vec<ProvenanceRecord>,
    pub nudges: Vec<AgentNudge>,
}

struct ExistingProvRow {
    origin: String,
    agent: Option<String>,
    thread_id: Option<String>,
    first_seen_at: i64,
    first_bytes: u64,
    latest_bytes: u64,
    peak_bytes: u64,
    tagged: bool,
    tag_reason: Option<String>,
}

struct Observation {
    path: PathBuf,
    source_kind: String,
    root_or_zone: String,
    size_bytes: u64,
    file_count: u64,
}

/// Record the current plan's observed directories into `<state_dir>/provenance.sqlite`,
/// attribute each directory deterministically (AI agent vs human/unknown), compute
/// snapshot-to-snapshot growth deltas, and evaluate rate-limited agent nudges.
///
/// SECURITY INVARIANT:
/// - Never deletes any files.
/// - In `nudge_mode = "off"` or `"dry_run"`, sends ZERO live messages to agents.
/// - Even in `nudge_mode = "notify"`, skips live notifications if UPS protection
///   or a benchmark timing lease is active.
pub fn record_and_analyze(
    policy: &Policy,
    plan: &Plan,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
) -> Result<ProvenanceSummary> {
    let cfg = &policy.provenance;
    if !cfg.enabled {
        return Ok(ProvenanceSummary::default());
    }

    let db_path = policy.state_dir.join("provenance.sqlite");
    let conn = open_db(&db_path)?;

    let observations = collect_observations(plan);
    let now_ts = now.timestamp();
    let host = hostname_short();
    let min_free = plan
        .volumes
        .values()
        .filter(|v| v.mounted)
        .map(|v| v.available_bytes)
        .min()
        .unwrap_or(0);
    let max_tier = plan
        .volumes
        .values()
        .map(|v| v.pressure_tier.as_u8() as i64)
        .max()
        .unwrap_or(0);

    // Find the previous snapshot timestamp so we can compute growth rate per hour.
    let prev_snap_ts: Option<i64> = conn
        .query_row(
            "SELECT created_at FROM snapshots ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .ok();
    let elapsed_hours = prev_snap_ts
        .map(|t| ((now_ts - t).max(60) as f64) / 3600.0)
        .unwrap_or(0.0);

    conn.execute(
        "INSERT OR REPLACE INTO snapshots (snapshot_id, created_at, host, free_bytes, pressure_tier) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![plan.plan_id, now_ts, host, min_free as i64, max_tier],
    )
    .map_err(|e| WsgcError::Config(format!("provenance snapshot insert failed: {}", e)))?;

    let mut records = Vec::new();

    for obs in &observations {
        let pstr = obs.path.to_string_lossy().into_owned();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO dir_observations (snapshot_id, path, source_kind, size_bytes, file_count) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![plan.plan_id, pstr, obs.source_kind, obs.size_bytes as i64, obs.file_count as i64],
        );

        let existing: Option<ExistingProvRow> = conn
            .query_row(
                "SELECT origin, agent, thread_id, first_seen_at, first_bytes, latest_bytes, peak_bytes, agent_tagged_disposable, tag_reason FROM provenance WHERE path = ?1",
                params![pstr],
                |r| {
                    Ok(ExistingProvRow {
                        origin: r.get(0)?,
                        agent: r.get(1)?,
                        thread_id: r.get(2)?,
                        first_seen_at: r.get(3)?,
                        first_bytes: r.get::<_, i64>(4)?.max(0) as u64,
                        latest_bytes: r.get::<_, i64>(5)?.max(0) as u64,
                        peak_bytes: r.get::<_, i64>(6)?.max(0) as u64,
                        tagged: r.get::<_, i64>(7)? != 0,
                        tag_reason: r.get(8)?,
                    })
                },
            )
            .ok();

        let fresh_attr = attribute_path(&obs.path, &obs.source_kind, t3_snap, proc_snap, lease_store);

        let (origin, agent, thread_id, first_seen_at, first_bytes, prev_bytes, prev_peak, tagged, tag_reason) =
            match existing {
                Some(ex) => {
                    let ex_origin = ArtifactOrigin::parse(&ex.origin);
                    // Sticky AI provenance: once attributed to an AI agent, never downgrade to human/unknown.
                    let (orig, ag, tid) = if fresh_attr.origin == ArtifactOrigin::AiAgent {
                        (
                            ArtifactOrigin::AiAgent,
                            fresh_attr.agent.or(ex.agent),
                            fresh_attr.thread_id.or(ex.thread_id),
                        )
                    } else if ex_origin == ArtifactOrigin::AiAgent {
                        (ArtifactOrigin::AiAgent, ex.agent, ex.thread_id)
                    } else {
                        (ArtifactOrigin::HumanOrUnknown, None, None)
                    };
                    (
                        orig,
                        ag,
                        tid,
                        ex.first_seen_at,
                        ex.first_bytes,
                        ex.latest_bytes,
                        ex.peak_bytes,
                        ex.tagged,
                        ex.tag_reason,
                    )
                }
                None => (
                    fresh_attr.origin,
                    fresh_attr.agent,
                    fresh_attr.thread_id,
                    now_ts,
                    obs.size_bytes,
                    obs.size_bytes,
                    obs.size_bytes,
                    false,
                    None,
                ),
            };

        let delta_bytes = (obs.size_bytes as i64) - (prev_bytes as i64);
        let growth_rate = if elapsed_hours > 0.0 && delta_bytes > 0 {
            (delta_bytes as f64) / elapsed_hours
        } else {
            0.0
        };
        let peak_bytes = prev_peak.max(obs.size_bytes);
        let settled_thread = fresh_attr.settled_thread;

        let _ = conn.execute(
            "INSERT OR REPLACE INTO provenance (path, origin, agent, thread_id, root_or_zone, first_seen_at, last_seen_at, first_bytes, prev_bytes, latest_bytes, peak_bytes, delta_bytes, growth_bytes_per_hour, settled_thread, agent_tagged_disposable, tag_reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                pstr,
                origin.as_str(),
                agent,
                thread_id,
                obs.root_or_zone,
                first_seen_at,
                now_ts,
                first_bytes as i64,
                prev_bytes as i64,
                obs.size_bytes as i64,
                peak_bytes as i64,
                delta_bytes,
                growth_rate,
                if settled_thread { 1 } else { 0 },
                if tagged { 1 } else { 0 },
                tag_reason,
            ],
        );

        records.push(ProvenanceRecord {
            path: obs.path.clone(),
            origin,
            agent,
            thread_id,
            root_or_zone: obs.root_or_zone.clone(),
            first_seen_at,
            last_seen_at: now_ts,
            first_bytes,
            prev_bytes,
            latest_bytes: obs.size_bytes,
            peak_bytes,
            delta_bytes,
            growth_bytes_per_hour: growth_rate,
            settled_thread,
            agent_tagged_disposable: tagged,
            tag_reason,
        });
    }

    // Prune snapshots older than `cfg.max_snapshots` so provenance.sqlite stays tiny.
    prune_old_snapshots(&conn, cfg.max_snapshots);
    let snapshot_count: usize = conn
        .query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as usize;

    // Aggregate totals + detect growth spikes & settled-thread leftovers.
    let mut ai_total_bytes = 0u64;
    let mut human_total_bytes = 0u64;
    let mut ai_growth_bytes = 0u64;
    let mut human_growth_bytes = 0u64;
    let mut settled_leftover_bytes = 0u64;
    let mut agent_tagged_bytes = 0u64;
    let mut growth_spikes = Vec::new();
    let mut settled_leftovers = Vec::new();

    let growth_alert_bytes = (cfg.growth_alert_mib * 1024 * 1024) as i64;
    let settled_threshold_bytes = cfg.settled_leftover_gib * 1024 * 1024 * 1024;

    for r in &records {
        match r.origin {
            ArtifactOrigin::AiAgent => {
                ai_total_bytes = ai_total_bytes.saturating_add(r.latest_bytes);
                if r.delta_bytes > 0 {
                    ai_growth_bytes = ai_growth_bytes.saturating_add(r.delta_bytes as u64);
                }
            }
            ArtifactOrigin::HumanOrUnknown => {
                human_total_bytes = human_total_bytes.saturating_add(r.latest_bytes);
                if r.delta_bytes > 0 {
                    human_growth_bytes = human_growth_bytes.saturating_add(r.delta_bytes as u64);
                }
            }
        }
        if r.agent_tagged_disposable {
            agent_tagged_bytes = agent_tagged_bytes.saturating_add(r.latest_bytes);
        }
        if r.delta_bytes >= growth_alert_bytes {
            growth_spikes.push(r.clone());
        }
        if r.origin == ArtifactOrigin::AiAgent
            && r.settled_thread
            && r.latest_bytes >= settled_threshold_bytes
        {
            settled_leftover_bytes = settled_leftover_bytes.saturating_add(r.latest_bytes);
            settled_leftovers.push(r.clone());
        }
    }

    growth_spikes.sort_by(|a, b| b.delta_bytes.cmp(&a.delta_bytes));
    settled_leftovers.sort_by(|a, b| b.latest_bytes.cmp(&a.latest_bytes));

    // Evaluate proactive, rate-limited agent nudges (dry-run by default!).
    let nudges = evaluate_nudges(
        &conn,
        policy,
        plan,
        cfg,
        &records,
        now_ts,
        min_free,
        &host,
    );

    // Persist active nudges JSON for ultra-fast `wsgc hook-check` lookups.
    write_active_nudges_json(&policy.state_dir, &nudges);

    Ok(ProvenanceSummary {
        enabled: true,
        snapshot_count,
        ai_total_bytes,
        human_total_bytes,
        ai_growth_bytes,
        human_growth_bytes,
        settled_leftover_bytes,
        agent_tagged_bytes,
        growth_spikes,
        settled_leftovers,
        nudges,
    })
}

/// Read stored provenance records (no filesystem scan) for fast `wsgc provenance` inspection.
pub fn list_records(state_dir: &Path, origin_filter: Option<ArtifactOrigin>) -> Result<Vec<ProvenanceRecord>> {
    let db_path = state_dir.join("provenance.sqlite");
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let conn = open_db(&db_path)?;
    let mut stmt = conn
        .prepare(
            "SELECT path, origin, agent, thread_id, root_or_zone, first_seen_at, last_seen_at, first_bytes, prev_bytes, latest_bytes, peak_bytes, delta_bytes, growth_bytes_per_hour, settled_thread, agent_tagged_disposable, tag_reason FROM provenance ORDER BY latest_bytes DESC",
        )
        .map_err(|e| WsgcError::Config(format!("query provenance: {}", e)))?;

    let rows = stmt
        .query_map([], |r| {
            Ok(ProvenanceRecord {
                path: PathBuf::from(r.get::<_, String>(0)?),
                origin: ArtifactOrigin::parse(&r.get::<_, String>(1)?),
                agent: r.get(2)?,
                thread_id: r.get(3)?,
                root_or_zone: r.get(4)?,
                first_seen_at: r.get(5)?,
                last_seen_at: r.get(6)?,
                first_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                prev_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                latest_bytes: r.get::<_, i64>(9)?.max(0) as u64,
                peak_bytes: r.get::<_, i64>(10)?.max(0) as u64,
                delta_bytes: r.get(11)?,
                growth_bytes_per_hour: r.get(12)?,
                settled_thread: r.get::<_, i64>(13)? != 0,
                agent_tagged_disposable: r.get::<_, i64>(14)? != 0,
                tag_reason: r.get(15)?,
            })
        })
        .map_err(|e| WsgcError::Config(format!("map provenance: {}", e)))?;

    let mut out = Vec::new();
    for row in rows.flatten() {
        if let Some(filter) = origin_filter
            && row.origin != filter
        {
            continue;
        }
        out.push(row);
    }
    Ok(out)
}

/// Safe agent self-tagging: lets an AI agent (or user) mark a scratch directory
/// inside an allowed managed root or tmp_scratch dir as disposable in `provenance.sqlite`,
/// optionally writing a standard `CACHEDIR.TAG`. NEVER deletes anything and refuses
/// paths outside managed roots / tmp dirs or any hard-denied path!
pub fn self_tag_disposable(
    policy: &Policy,
    raw_path: &Path,
    reason: &str,
    write_cachedir_tag: bool,
) -> Result<PathBuf> {
    let expanded = crate::config::expand_tilde(raw_path);
    let meta = std::fs::symlink_metadata(&expanded).map_err(|source| WsgcError::Io {
        path: expanded.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WsgcError::SafetyViolation(format!(
            "self-tag requires an existing non-symlink directory: {}",
            expanded.display()
        )));
    }
    let canon = std::fs::canonicalize(&expanded).map_err(|source| WsgcError::Io {
        path: expanded.clone(),
        source,
    })?;
    if is_hard_denied_path(&canon) {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to self-tag hard-denied path: {}",
            canon.display()
        )));
    }

    // Must be STRICTLY inside a configured root or tmp_scratch dir (never a root itself!).
    let mut allowed = false;
    for r in policy.roots.values() {
        if let Ok(rc) = std::fs::canonicalize(&r.path)
            && canon.starts_with(&rc)
            && canon != rc
        {
            allowed = true;
            break;
        }
    }
    if !allowed {
        for td in &policy.collectors.tmp_scratch.dirs {
            if let Ok(tc) = std::fs::canonicalize(td)
                && canon.starts_with(&tc)
                && canon != tc
            {
                allowed = true;
                break;
            }
        }
    }
    if !allowed {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to self-tag path outside configured wsgc roots/tmp_scratch dirs: {}",
            canon.display()
        )));
    }

    if write_cachedir_tag {
        let tag_path = canon.join("CACHEDIR.TAG");
        if !tag_path.exists() {
            std::fs::write(&tag_path, CACHEDIR_TAG_HEADER).map_err(|source| WsgcError::Io {
                path: tag_path,
                source,
            })?;
        }
    }

    let db_path = policy.state_dir.join("provenance.sqlite");
    let conn = open_db(&db_path)?;
    let now_ts = Utc::now().timestamp();
    let pstr = canon.to_string_lossy().into_owned();
    let updated = conn
        .execute(
            "UPDATE provenance SET agent_tagged_disposable = 1, tag_reason = ?2, last_seen_at = ?3 WHERE path = ?1",
            params![pstr, reason, now_ts],
        )
        .unwrap_or(0);
    if updated == 0 {
        let _ = conn.execute(
            "INSERT INTO provenance (path, origin, agent, thread_id, root_or_zone, first_seen_at, last_seen_at, first_bytes, prev_bytes, latest_bytes, peak_bytes, delta_bytes, growth_bytes_per_hour, settled_thread, agent_tagged_disposable, tag_reason) VALUES (?1, 'ai_agent', 'self_tag', NULL, 'self_tagged', ?2, ?2, 0, 0, 0, 0, 0, 0.0, 0, 1, ?3)",
            params![pstr, now_ts, reason],
        );
    }

    Ok(canon)
}

/// Ultra-fast (<5ms) check designed for Claude Code / Codex / shell hooks:
/// reads `<state_dir>/active-nudges.json` and returns matching nudge messages for `--cwd`.
/// Respects kill-switch `WSGC_HOOK_DISABLE=1`.
pub fn hook_check(state_dir: &Path, cwd: &Path) -> Vec<AgentNudge> {
    if std::env::var("WSGC_HOOK_DISABLE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return Vec::new();
    }
    let path = state_dir.join("active-nudges.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(nudges) = serde_json::from_str::<Vec<AgentNudge>>(&raw) else {
        return Vec::new();
    };
    let canon_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    nudges
        .into_iter()
        .filter(|n| {
            let np = std::fs::canonicalize(&n.path).unwrap_or_else(|_| n.path.clone());
            canon_cwd == np || canon_cwd.starts_with(&np) || np.starts_with(&canon_cwd)
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HooksStatus {
    pub nudge_mode: String,
    pub active_nudges_count: usize,
    pub claude_settings_path: PathBuf,
    pub claude_hook_wired: bool,
    pub codex_config_path: PathBuf,
    pub codex_hook_wired: bool,
    pub helper_script_path: PathBuf,
    pub helper_script_present: bool,
}

/// Strictly read-only inspection of whether Claude Code / Codex hooks are wired on this host.
pub fn inspect_hooks_status(policy: &Policy) -> HooksStatus {
    let claude_path = crate::config::expand_tilde(&PathBuf::from("~/.claude/settings.json"));
    let claude_wired = std::fs::read_to_string(&claude_path)
        .map(|s| s.contains("wsgc") && s.contains("hook-check"))
        .unwrap_or(false);

    let codex_path = crate::config::expand_tilde(&PathBuf::from("~/.codex/config.toml"));
    let codex_wired = std::fs::read_to_string(&codex_path)
        .map(|s| s.contains("wsgc") && s.contains("hook-check"))
        .unwrap_or(false);

    let helper_script_path = PathBuf::from("/etc/wsgc/agent-hook.sh");
    let helper_script_present = helper_script_path.is_file();

    let active_nudges_count = std::fs::read_to_string(policy.state_dir.join("active-nudges.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<AgentNudge>>(&raw).ok())
        .map(|v| v.len())
        .unwrap_or(0);

    let nudge_mode = match policy.provenance.nudge_mode {
        NudgeMode::Off => "off",
        NudgeMode::DryRun => "dry_run",
        NudgeMode::Notify => "notify",
    }
    .to_string();

    HooksStatus {
        nudge_mode,
        active_nudges_count,
        claude_settings_path: claude_path,
        claude_hook_wired: claude_wired,
        codex_config_path: codex_path,
        codex_hook_wired: codex_wired,
        helper_script_path,
        helper_script_present,
    }
}

/// Render ready-to-enable hook snippets for Claude Code, shell/Codex, and CLAUDE.md/AGENTS.md
/// WITHOUT modifying any user config files.
pub fn render_hooks_snippets(config_path: &Path, wsgc_bin: &Path) -> String {
    let bin = wsgc_bin.display();
    let cfg = config_path.display();
    format!(
        r#"# wsgc Agent Hook Snippets (NOT enabled automatically — paste/enable explicitly when ready)
# Kill-switch at any time: export WSGC_HOOK_DISABLE=1

## 1. Claude Code (~/.claude/settings.json -> "hooks")
{{
  "hooks": {{
    "UserPromptSubmit": [
      {{
        "hooks": [
          {{
            "type": "command",
            "command": "{bin} --config {cfg} hook-check --cwd \"$PWD\" || true",
            "timeout": 3
          }}
        ]
      }}
    ]
  }}
}}

## 2. Shell / Codex wrapper (e.g. ~/.zshrc or /etc/wsgc/agent-hook.sh)
wsgc_hook_check() {{
  [ "${{WSGC_HOOK_DISABLE:-0}}" = "1" ] && return 0
  command -v wsgc >/dev/null 2>&1 || return 0
  "{bin}" --config "{cfg}" hook-check --cwd "$PWD" 2>/dev/null || true
}}

## 3. Agent prompt guidance (CLAUDE.md / AGENTS.md)
When creating large throwaway simulation/build/scratch output directories inside a workspace:
- Tag disposable scratch directories with:
  `wsgc --config {cfg} self-tag --path <dir> --write-cachedir-tag --reason "throwaway scratch"`
- Never delete files outside your current task; rely on `wsgc` review/quarantine for shared caches.
"#
    )
}

struct Attribution {
    origin: ArtifactOrigin,
    agent: Option<String>,
    thread_id: Option<String>,
    settled_thread: bool,
}

fn attribute_path(
    path: &Path,
    source_kind: &str,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
) -> Attribution {
    // 1. Exact T3 Code v2 SQLite thread attribution.
    if let Some(t3_attr) = t3_snap.lookup_attribution(path) {
        return Attribution {
            origin: ArtifactOrigin::AiAgent,
            agent: Some("t3_code".into()),
            thread_id: Some(t3_attr.thread_id),
            settled_thread: t3_attr.settled && !t3_attr.active,
        };
    }

    // 2. Cooperative lease attribution.
    for lease in &lease_store.leases {
        if path.starts_with(&lease.path) || lease.path.starts_with(path) {
            return Attribution {
                origin: ArtifactOrigin::AiAgent,
                agent: Some(lease.owner.clone()),
                thread_id: None,
                settled_thread: lease.done,
            };
        }
    }

    // 3. Deterministic path-signature attribution for known AI agent pools & worker queues.
    let s = path.to_string_lossy();
    if s.contains("/.t3/worktrees/") {
        return Attribution {
            origin: ArtifactOrigin::AiAgent,
            agent: Some("t3_code".into()),
            thread_id: None,
            settled_thread: false,
        };
    }
    if s.contains("/.codex-worktrees") || s.contains("/codex_test") {
        return Attribution {
            origin: ArtifactOrigin::AiAgent,
            agent: Some("codex".into()),
            thread_id: None,
            settled_thread: false,
        };
    }
    if s.contains("/.claude/") || s.contains("/.claude-3p") || s.contains("-opus") || s.contains("-astra") {
        return Attribution {
            origin: ArtifactOrigin::AiAgent,
            agent: Some("claude_code".into()),
            thread_id: None,
            settled_thread: false,
        };
    }
    if s.contains("/spice-work.noindex/")
        || s.contains("/fs-e2e-")
        || s.contains("/bar02_fs_")
        || s.contains("/s1b_fs_")
        || s.contains("/exp120-")
        || s.contains("/cutter-ci")
        || s.contains("/padlane-ci")
    {
        return Attribution {
            origin: ArtifactOrigin::AiAgent,
            agent: Some("ai_worker_queue".into()),
            thread_id: None,
            settled_thread: false,
        };
    }

    // 4. Active AI process holding an open FD/CWD on this path.
    let pv = proc_snap.check_path(path);
    if pv.state == crate::detectors::ActivityState::Active {
        let lower = pv.reason.to_ascii_lowercase();
        for known in ["claude", "codex", "antigravity", "t3", "cursor", "opencode", "aider"] {
            if lower.contains(known) {
                return Attribution {
                    origin: ArtifactOrigin::AiAgent,
                    agent: Some(known.into()),
                    thread_id: None,
                    settled_thread: false,
                };
            }
        }
    }

    // `tmp_scratch` entries created by pytest/benchmark harnesses under AI sessions remain
    // human_or_unknown unless matched above — strictly conservative!
    let _ = source_kind;
    Attribution {
        origin: ArtifactOrigin::HumanOrUnknown,
        agent: None,
        thread_id: None,
        settled_thread: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_nudges(
    conn: &Connection,
    policy: &Policy,
    plan: &Plan,
    cfg: &ProvenanceConfig,
    records: &[ProvenanceRecord],
    now_ts: i64,
    host_free_bytes: u64,
    host: &str,
) -> Vec<AgentNudge> {
    if cfg.nudge_mode == NudgeMode::Off {
        return Vec::new();
    }

    let quota_bytes = cfg.thread_soft_quota_gib * 1024 * 1024 * 1024;
    let growth_bytes = (cfg.growth_alert_mib * 1024 * 1024) as i64;
    let settled_bytes = cfg.settled_leftover_gib * 1024 * 1024 * 1024;
    let cooldown_secs = (cfg.nudge_cooldown_hours * 3600) as i64;
    let live_blocked_by_host = plan.ups_blocked || plan.timing_lease_veto.is_some();

    let mut nudges = Vec::new();

    // Group AI records by (thread_id or path) to avoid spamming per subdirectory.
    let mut best_by_key: BTreeMap<String, (&ProvenanceRecord, &'static str)> = BTreeMap::new();

    for r in records {
        if r.origin != ArtifactOrigin::AiAgent || r.agent_tagged_disposable {
            continue;
        }
        let trigger = if r.delta_bytes >= growth_bytes {
            Some("growth_spike")
        } else if r.settled_thread && r.latest_bytes >= settled_bytes {
            Some("settled_leftover")
        } else if r.latest_bytes >= quota_bytes {
            Some("soft_quota_exceeded")
        } else {
            None
        };
        let Some(trig) = trigger else {
            continue;
        };

        let key = r
            .thread_id
            .clone()
            .unwrap_or_else(|| r.path.to_string_lossy().into_owned());
        match best_by_key.get(&key) {
            Some((prev, _)) if prev.latest_bytes >= r.latest_bytes => {}
            _ => {
                best_by_key.insert(key, (r, trig));
            }
        }
    }

    for (_key, (r, trigger)) in best_by_key {
        let pstr = r.path.to_string_lossy().into_owned();
        let recently_nudged: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM nudge_log WHERE path = ?1 AND created_at > ?2 AND dry_run = ?3",
                params![
                    pstr,
                    now_ts - cooldown_secs,
                    if cfg.nudge_mode == NudgeMode::DryRun { 1 } else { 0 }
                ],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            > 0;

        let msg = format!(
            "[wsgc on {}] {} ({}) on {} (size={}, delta=+{}, host free={}). If these files are throwaway scratch, please clean them or tag disposable dirs with `wsgc self-tag --path {:?} --write-cachedir-tag --reason \"scratch\"`.",
            host,
            trigger,
            r.agent.as_deref().unwrap_or("ai_agent"),
            r.path.display(),
            format_bytes(r.latest_bytes),
            format_bytes(r.delta_bytes.max(0) as u64),
            format_bytes(host_free_bytes),
            r.path
        );

        let (dry_run, status) = if cfg.nudge_mode == NudgeMode::DryRun {
            (true, if recently_nudged { "dry_run_cooldown" } else { "dry_run" }.to_string())
        } else if live_blocked_by_host {
            (true, "deferred_host_veto".to_string())
        } else if recently_nudged {
            (false, "rate_limited".to_string())
        } else if let Some(ref tid) = r.thread_id {
            match send_t3_thread_nudge(&policy.t3.cli_bin, tid, &msg) {
                Ok(()) => (false, "sent_t3_thread".to_string()),
                Err(e) => (false, format!("t3_send_failed: {}", e)),
            }
        } else {
            (false, "recorded_for_hook".to_string())
        };

        if !recently_nudged {
            let _ = conn.execute(
                "INSERT INTO nudge_log (created_at, thread_id, path, channel, threshold_gib, dry_run, status, message) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    now_ts,
                    r.thread_id,
                    pstr,
                    if r.thread_id.is_some() { "t3_thread" } else { "hook" },
                    cfg.thread_soft_quota_gib as i64,
                    if dry_run { 1 } else { 0 },
                    status,
                    msg,
                ],
            );
        }

        nudges.push(AgentNudge {
            path: r.path.clone(),
            origin: r.origin,
            agent: r.agent.clone(),
            thread_id: r.thread_id.clone(),
            trigger: trigger.into(),
            size_bytes: r.latest_bytes,
            delta_bytes: r.delta_bytes,
            dry_run,
            status,
            message: msg,
        });
    }

    nudges.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    nudges
}

fn send_t3_thread_nudge(cli_bin: &str, thread_id: &str, message: &str) -> std::result::Result<(), String> {
    if thread_id.is_empty()
        || !thread_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.'))
    {
        return Err("refusing unsafe thread_id".into());
    }
    let out = run_cmd_with_timeout(
        cli_bin,
        &["thread", "send", thread_id, message],
        Duration::from_secs(15),
    )?;
    if out.success {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

fn collect_observations(plan: &Plan) -> Vec<Observation> {
    let mut seen: BTreeMap<PathBuf, Observation> = BTreeMap::new();

    for c in &plan.candidates {
        seen.entry(c.path.clone()).or_insert_with(|| Observation {
            path: c.path.clone(),
            source_kind: c.class.as_str().into(),
            root_or_zone: format!("root:{}", c.root),
            size_bytes: c.stats.total_bytes,
            file_count: c.stats.file_count,
        });
    }
    for e in &plan.radar.entries {
        seen.entry(e.path.clone()).or_insert_with(|| Observation {
            path: e.path.clone(),
            source_kind: "radar".into(),
            root_or_zone: format!("radar:{}", e.zone),
            size_bytes: e.size_bytes,
            file_count: e.file_count,
        });
    }
    for col in &plan.collectors {
        if col.name != "tmp_scratch" {
            continue;
        }
        for item in &col.items {
            if let Some(ref p) = item.path {
                seen.entry(p.clone()).or_insert_with(|| Observation {
                    path: p.clone(),
                    source_kind: item.kind.clone(),
                    root_or_zone: "collector:tmp_scratch".into(),
                    size_bytes: item.size_bytes,
                    file_count: 1,
                });
            }
        }
    }

    seen.into_values().collect()
}

fn open_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| WsgcError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let conn = Connection::open(path)
        .map_err(|e| WsgcError::Config(format!("open provenance db {}: {}", path.display(), e)))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 3000;
         CREATE TABLE IF NOT EXISTS snapshots (
             snapshot_id TEXT PRIMARY KEY,
             created_at INTEGER NOT NULL,
             host TEXT NOT NULL,
             free_bytes INTEGER NOT NULL,
             pressure_tier INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS dir_observations (
             snapshot_id TEXT NOT NULL,
             path TEXT NOT NULL,
             source_kind TEXT NOT NULL,
             size_bytes INTEGER NOT NULL,
             file_count INTEGER NOT NULL,
             PRIMARY KEY(snapshot_id, path)
         );
         CREATE TABLE IF NOT EXISTS provenance (
             path TEXT PRIMARY KEY,
             origin TEXT NOT NULL,
             agent TEXT,
             thread_id TEXT,
             root_or_zone TEXT NOT NULL,
             first_seen_at INTEGER NOT NULL,
             last_seen_at INTEGER NOT NULL,
             first_bytes INTEGER NOT NULL,
             prev_bytes INTEGER NOT NULL,
             latest_bytes INTEGER NOT NULL,
             peak_bytes INTEGER NOT NULL,
             delta_bytes INTEGER NOT NULL,
             growth_bytes_per_hour REAL NOT NULL,
             settled_thread INTEGER NOT NULL DEFAULT 0,
             agent_tagged_disposable INTEGER NOT NULL DEFAULT 0,
             tag_reason TEXT
         );
         CREATE TABLE IF NOT EXISTS nudge_log (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             created_at INTEGER NOT NULL,
             thread_id TEXT,
             path TEXT NOT NULL,
             channel TEXT NOT NULL,
             threshold_gib INTEGER NOT NULL,
             dry_run INTEGER NOT NULL,
             status TEXT NOT NULL,
             message TEXT NOT NULL
         );",
    )
    .map_err(|e| WsgcError::Config(format!("init provenance schema: {}", e)))?;
    Ok(conn)
}

fn prune_old_snapshots(conn: &Connection, max_snapshots: usize) {
    let keep = max_snapshots.max(2) as i64;
    let _ = conn.execute(
        "DELETE FROM dir_observations WHERE snapshot_id NOT IN (SELECT snapshot_id FROM snapshots ORDER BY created_at DESC LIMIT ?1)",
        params![keep],
    );
    let _ = conn.execute(
        "DELETE FROM snapshots WHERE snapshot_id NOT IN (SELECT snapshot_id FROM snapshots ORDER BY created_at DESC LIMIT ?1)",
        params![keep],
    );
}

fn write_active_nudges_json(state_dir: &Path, nudges: &[AgentNudge]) {
    let _ = std::fs::create_dir_all(state_dir);
    let tmp = state_dir.join("active-nudges.json.tmp");
    let final_path = state_dir.join("active-nudges.json");
    if let Ok(raw) = serde_json::to_string_pretty(nudges)
        && std::fs::write(&tmp, raw).is_ok()
    {
        let _ = std::fs::rename(&tmp, &final_path);
    }
}

fn hostname_short() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| {
            run_cmd_with_timeout("hostname", &["-s"], Duration::from_secs(2))
                .map(|o| o.stdout.trim().to_string())
        })
        .unwrap_or_else(|_| "unknown-host".into())
}

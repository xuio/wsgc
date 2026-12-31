use crate::collectors::run_cmd_with_timeout;
use crate::config::{NudgeMode, Policy, ProvenanceConfig};
use crate::detectors::lease::LeaseStore;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::detectors::writers::{self, LiveWriterAlert};
use crate::error::{Result, WsgcError};
use crate::fs::is_hard_denied_path;
use crate::fs::volume::{PressureTier, inspect_volume};
use crate::planner::Plan;
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CACHEDIR_TAG_HEADER: &str = "Signature: 8a477f597d28d172789f06886806bc55\n# Tagged as disposable AI/workspace scratch by wsgc self-tag\n";

/// Unchanged provenance rows seen within this window (10 minutes) skip SQLite INSERT/UPDATE
/// so warm scans with identical observations incur zero SQLite write I/O.
const PROVENANCE_UNCHANGED_SKIP_SECS: i64 = 600;

/// Free-space drop threshold (64 MiB) that forces a new snapshot even within 10 minutes so
/// sudden disk burn outside tracked directories is still captured promptly.
const SNAPSHOT_FREE_DROP_TRIGGER_BYTES: u64 = 64 * 1024 * 1024;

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
    #[serde(default)]
    pub prev_files: u64,
    #[serde(default)]
    pub latest_files: u64,
    #[serde(default)]
    pub delta_files: i64,
    #[serde(default)]
    pub files_per_hour: f64,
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
    #[serde(default = "default_urgency")]
    pub urgency: String,
    pub size_bytes: u64,
    pub delta_bytes: i64,
    #[serde(default)]
    pub delta_files: i64,
    pub dry_run: bool,
    pub status: String,
    pub message: String,
}

fn default_urgency() -> String {
    "normal".into()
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
    pub volume_burn_bytes_per_hour: f64,
    pub projected_hours_to_full: Option<f64>,
    pub growth_spikes: Vec<ProvenanceRecord>,
    pub file_storms: Vec<ProvenanceRecord>,
    pub settled_leftovers: Vec<ProvenanceRecord>,
    pub live_writers: Vec<LiveWriterAlert>,
    pub nudges: Vec<AgentNudge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchWritersReport {
    pub host: String,
    pub sampled_at: DateTime<Utc>,
    pub min_free_bytes: u64,
    pub volume_burn_bytes_per_hour: f64,
    pub projected_hours_to_full: Option<f64>,
    pub live_writers: Vec<LiveWriterAlert>,
    pub nudges: Vec<AgentNudge>,
}

struct ExistingProvRow {
    origin: String,
    agent: Option<String>,
    thread_id: Option<String>,
    first_seen_at: i64,
    last_seen_at: i64,
    first_bytes: u64,
    latest_bytes: u64,
    peak_bytes: u64,
    latest_files: u64,
    settled_thread: bool,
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
    let mut conn = open_db(&db_path)?;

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

    // Preload ALL existing provenance rows + previous snapshot metadata in read-only SELECTs
    // BEFORE opening any write transaction so unchanged warm scans (<10m) execute ZERO SQLite writes!
    let existing_map = preload_existing_provenance(&conn);
    let prev_snap: Option<(i64, u64, i64)> = conn
        .prepare_cached(
            "SELECT created_at, free_bytes, pressure_tier FROM snapshots ORDER BY created_at DESC LIMIT 1",
        )
        .ok()
        .and_then(|mut s| {
            s.query_row([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?.max(0) as u64,
                    r.get::<_, i64>(2)?,
                ))
            })
            .optional()
            .ok()
            .flatten()
        });
    let existing_snapshot_count: usize = conn
        .prepare_cached("SELECT COUNT(*) FROM snapshots")
        .ok()
        .and_then(|mut s| s.query_row([], |r| r.get::<_, i64>(0)).ok())
        .unwrap_or(0)
        .max(0) as usize;

    let prev_snap_ts = prev_snap.map(|(ts, _, _)| ts);
    let elapsed_hours = prev_snap_ts
        .map(|t| ((now_ts - t).max(60) as f64) / 3600.0)
        .unwrap_or(0.0);

    let mut records = Vec::with_capacity(observations.len());
    let mut dirty_indices: Vec<usize> = Vec::new();

    for (idx, obs) in observations.iter().enumerate() {
        let pstr = obs.path.to_string_lossy();
        let existing = existing_map.get(pstr.as_ref());
        let fresh_attr =
            attribute_path(&obs.path, &obs.source_kind, t3_snap, proc_snap, lease_store);

        let (
            origin,
            agent,
            thread_id,
            first_seen_at,
            first_bytes,
            prev_bytes,
            prev_peak,
            prev_files,
            tagged,
            tag_reason,
        ) = match existing {
            Some(ex) => {
                let ex_origin = ArtifactOrigin::parse(&ex.origin);
                // Sticky AI provenance: once attributed to an AI agent, never downgrade to human/unknown.
                let (orig, ag, tid) = if fresh_attr.origin == ArtifactOrigin::AiAgent {
                    (
                        ArtifactOrigin::AiAgent,
                        fresh_attr.agent.or_else(|| ex.agent.clone()),
                        fresh_attr.thread_id.or_else(|| ex.thread_id.clone()),
                    )
                } else if ex_origin == ArtifactOrigin::AiAgent {
                    (
                        ArtifactOrigin::AiAgent,
                        ex.agent.clone(),
                        ex.thread_id.clone(),
                    )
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
                    // Guard against schema-migration baseline: existing v0.4/v0.5 rows have latest_files=0.
                    if ex.latest_files == 0 && ex.latest_bytes > 0 {
                        obs.file_count
                    } else {
                        ex.latest_files
                    },
                    ex.tagged,
                    ex.tag_reason.clone(),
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
                obs.file_count,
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
        let delta_files = (obs.file_count as i64) - (prev_files as i64);
        let files_rate = if elapsed_hours > 0.0 && delta_files > 0 {
            (delta_files as f64) / elapsed_hours
        } else {
            0.0
        };
        let peak_bytes = prev_peak.max(obs.size_bytes);
        let settled_thread = fresh_attr.settled_thread;

        let unchanged_and_recent = match existing {
            Some(ex) => {
                ex.latest_bytes == obs.size_bytes
                    && ex.latest_files == obs.file_count
                    && ArtifactOrigin::parse(&ex.origin) == origin
                    && ex.agent == agent
                    && ex.thread_id == thread_id
                    && ex.settled_thread == settled_thread
                    && ex.tagged == tagged
                    && now_ts >= ex.last_seen_at
                    && now_ts.saturating_sub(ex.last_seen_at) < PROVENANCE_UNCHANGED_SKIP_SECS
            }
            None => false,
        };
        if !unchanged_and_recent {
            dirty_indices.push(idx);
        }

        let record_last_seen = if unchanged_and_recent {
            existing.map(|ex| ex.last_seen_at).unwrap_or(now_ts)
        } else {
            now_ts
        };

        records.push(ProvenanceRecord {
            path: obs.path.clone(),
            origin,
            agent,
            thread_id,
            root_or_zone: obs.root_or_zone.clone(),
            first_seen_at,
            last_seen_at: record_last_seen,
            first_bytes,
            prev_bytes,
            latest_bytes: obs.size_bytes,
            peak_bytes,
            delta_bytes,
            growth_bytes_per_hour: growth_rate,
            prev_files,
            latest_files: obs.file_count,
            delta_files,
            files_per_hour: files_rate,
            settled_thread,
            agent_tagged_disposable: tagged,
            tag_reason,
        });
    }

    // Aggregate totals + detect growth spikes, file-count storms & settled-thread leftovers
    // in pure memory (identical for both the zero-write fast path and write path).
    let mut ai_total_bytes = 0u64;
    let mut human_total_bytes = 0u64;
    let mut ai_growth_bytes = 0u64;
    let mut human_growth_bytes = 0u64;
    let mut settled_leftover_bytes = 0u64;
    let mut agent_tagged_bytes = 0u64;
    let mut growth_spikes = Vec::new();
    let mut file_storms = Vec::new();
    let mut settled_leftovers = Vec::new();

    let growth_alert_bytes = (cfg.growth_alert_mib * 1024 * 1024) as i64;
    let settled_threshold_bytes = cfg.settled_leftover_gib * 1024 * 1024 * 1024;
    let file_storm_delta = cfg.file_storm_delta as i64;
    let file_storm_total = cfg.file_storm_total;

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
        if r.delta_files >= file_storm_delta
            || (r.origin == ArtifactOrigin::AiAgent && r.latest_files >= file_storm_total)
        {
            file_storms.push(r.clone());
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
    file_storms.sort_by(|a, b| {
        b.delta_files
            .cmp(&a.delta_files)
            .then_with(|| b.latest_files.cmp(&a.latest_files))
    });
    settled_leftovers.sort_by(|a, b| b.latest_bytes.cmp(&a.latest_bytes));

    let keep_snapshots = cfg.max_snapshots.max(2);
    let prune_due = existing_snapshot_count > keep_snapshots;
    let snapshot_due = match prev_snap {
        None => true,
        Some((prev_ts, prev_free, prev_tier)) => {
            now_ts < prev_ts
                || now_ts.saturating_sub(prev_ts) >= PROVENANCE_UNCHANGED_SKIP_SECS
                || prev_tier != max_tier
                || prev_free.saturating_sub(min_free) >= SNAPSHOT_FREE_DROP_TRIGGER_BYTES
        }
    };

    let live_blocked_by_host = plan.ups_blocked || plan.timing_lease_veto.is_some();
    let critical_pressure = max_tier >= PressureTier::Critical.as_u8() as i64;

    // Zero-write unchanged fast path: when ZERO provenance rows changed/aged out, no snapshot
    // or prune is due, and no fresh unrecorded nudge needs logging, skip opening ANY SQLite
    // write transaction completely (0ms SQLite write I/O on warm scans)!
    if dirty_indices.is_empty() && !snapshot_due && !prune_due {
        let (volume_burn_bytes_per_hour, projected_hours_to_full) =
            compute_volume_burn_rate(&conn, now_ts, min_free);
        if let Some(nudges) = try_evaluate_nudges_readonly(
            &conn,
            cfg,
            &records,
            now_ts,
            min_free,
            volume_burn_bytes_per_hour,
            projected_hours_to_full,
            critical_pressure,
            live_blocked_by_host,
            &host,
        ) {
            write_active_nudges_json_if_changed(&policy.state_dir, &nudges);
            return Ok(ProvenanceSummary {
                enabled: true,
                snapshot_count: existing_snapshot_count,
                ai_total_bytes,
                human_total_bytes,
                ai_growth_bytes,
                human_growth_bytes,
                settled_leftover_bytes,
                agent_tagged_bytes,
                volume_burn_bytes_per_hour,
                projected_hours_to_full,
                growth_spikes,
                file_storms,
                settled_leftovers,
                live_writers: Vec::new(),
                nudges,
            });
        }
    }

    // Batch ALL SQLite writes for this scan (snapshot, dirty observations/provenance upserts,
    // pruning, PID I/O samples, and nudge log entries) into ONE immediate transaction.
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| WsgcError::Config(format!("begin provenance transaction: {}", e)))?;

    let wrote_snapshot = snapshot_due || !dirty_indices.is_empty();
    if wrote_snapshot {
        let mut stmt_snap = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO snapshots (snapshot_id, created_at, host, free_bytes, pressure_tier) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| WsgcError::Config(format!("prepare provenance snapshot insert: {}", e)))?;
        stmt_snap
            .execute(params![plan.plan_id, now_ts, host, min_free as i64, max_tier])
            .map_err(|e| WsgcError::Config(format!("provenance snapshot insert failed: {}", e)))?;
    }

    if !dirty_indices.is_empty() {
        let mut stmt_obs = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO dir_observations (snapshot_id, path, source_kind, size_bytes, file_count) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| WsgcError::Config(format!("prepare dir_observations insert: {}", e)))?;
        let mut stmt_upsert_prov = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO provenance (path, origin, agent, thread_id, root_or_zone, first_seen_at, last_seen_at, first_bytes, prev_bytes, latest_bytes, peak_bytes, delta_bytes, growth_bytes_per_hour, prev_files, latest_files, delta_files, files_per_hour, settled_thread, agent_tagged_disposable, tag_reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
            )
            .map_err(|e| WsgcError::Config(format!("prepare provenance upsert: {}", e)))?;

        for idx in dirty_indices {
            let obs = &observations[idx];
            let r = &records[idx];
            let pstr = obs.path.to_string_lossy();
            let _ = stmt_obs.execute(params![
                plan.plan_id,
                pstr.as_ref(),
                obs.source_kind,
                obs.size_bytes as i64,
                obs.file_count as i64
            ]);
            let _ = stmt_upsert_prov.execute(params![
                pstr.as_ref(),
                r.origin.as_str(),
                r.agent,
                r.thread_id,
                r.root_or_zone,
                r.first_seen_at,
                r.last_seen_at,
                r.first_bytes as i64,
                r.prev_bytes as i64,
                r.latest_bytes as i64,
                r.peak_bytes as i64,
                r.delta_bytes,
                r.growth_bytes_per_hour,
                r.prev_files as i64,
                r.latest_files as i64,
                r.delta_files,
                r.files_per_hour,
                if r.settled_thread { 1 } else { 0 },
                if r.agent_tagged_disposable { 1 } else { 0 },
                r.tag_reason,
            ]);
        }
    }

    // Prune snapshots only when count exceeds `cfg.max_snapshots`.
    if prune_due || (wrote_snapshot && existing_snapshot_count + 1 > keep_snapshots) {
        prune_old_snapshots(&tx, cfg.max_snapshots);
    }
    let snapshot_count: usize = tx
        .prepare_cached("SELECT COUNT(*) FROM snapshots")
        .ok()
        .and_then(|mut s| s.query_row([], |r| r.get::<_, i64>(0)).ok())
        .unwrap_or(0)
        .max(0) as usize;

    // Rolling volume burn rate & projected time to exhaustion.
    let (volume_burn_bytes_per_hour, projected_hours_to_full) =
        compute_volume_burn_rate(&tx, now_ts, min_free);

    // Live process-tree disk-writer tracing (exact PID -> ancestor agent -> T3 thread).
    // Executed inside `tx` so all `pid_io_samples` upserts share the single SQLite commit.
    let live_writers = writers::sample_and_trace_writers(
        &tx,
        policy,
        t3_snap,
        now_ts,
        cfg.live_write_alert_mib * 1024 * 1024,
    );

    // Evaluate proactive, rate-limited agent nudges (dry-run by default!) inside the
    // same transaction so `nudge_log` writes also share the single SQLite commit.
    let nudges = evaluate_nudges(
        &tx,
        policy,
        cfg,
        &records,
        &live_writers,
        now_ts,
        min_free,
        volume_burn_bytes_per_hour,
        projected_hours_to_full,
        critical_pressure,
        live_blocked_by_host,
        &host,
    );

    tx.commit()
        .map_err(|e| WsgcError::Config(format!("commit provenance transaction: {}", e)))?;

    // Persist active nudges JSON for ultra-fast `wsgc hook-check` lookups.
    write_active_nudges_json_if_changed(&policy.state_dir, &nudges);

    Ok(ProvenanceSummary {
        enabled: true,
        snapshot_count,
        ai_total_bytes,
        human_total_bytes,
        ai_growth_bytes,
        human_growth_bytes,
        settled_leftover_bytes,
        agent_tagged_bytes,
        volume_burn_bytes_per_hour,
        projected_hours_to_full,
        growth_spikes,
        file_storms,
        settled_leftovers,
        live_writers,
        nudges,
    })
}

fn preload_existing_provenance(conn: &Connection) -> HashMap<String, ExistingProvRow> {
    let mut map = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT path, origin, agent, thread_id, first_seen_at, last_seen_at, first_bytes, latest_bytes, peak_bytes, latest_files, settled_thread, agent_tagged_disposable, tag_reason FROM provenance",
    ) else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            ExistingProvRow {
                origin: r.get(1)?,
                agent: r.get(2)?,
                thread_id: r.get(3)?,
                first_seen_at: r.get(4)?,
                last_seen_at: r.get(5)?,
                first_bytes: r.get::<_, i64>(6)?.max(0) as u64,
                latest_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                peak_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                latest_files: r.get::<_, i64>(9)?.max(0) as u64,
                settled_thread: r.get::<_, i64>(10)? != 0,
                tagged: r.get::<_, i64>(11)? != 0,
                tag_reason: r.get(12)?,
            },
        ))
    }) else {
        return map;
    };
    for (k, v) in rows.flatten() {
        map.insert(k, v);
    }
    map
}

/// Lightweight (<1s, zero disk walk) runaway-writer watchdog designed for 1-2 min timers:
/// checks live volume free space + burn rate, diffs per-PID kernel disk write counters,
/// traces heavy writers up their PPID chain to the exact responsible agent/thread,
/// and evaluates targeted `runaway_live_writer` alerts (respecting `nudge_mode`).
pub fn watch_live_writers(policy: &Policy) -> Result<WatchWritersReport> {
    let now = Utc::now();
    let now_ts = now.timestamp();
    let host = hostname_short();
    let db_path = policy.state_dir.join("provenance.sqlite");
    let mut conn = open_db(&db_path)?;

    let mut min_free = u64::MAX;
    let mut max_tier = 0i64;
    for (vname, vcfg) in &policy.volumes {
        if let Ok(vs) = inspect_volume(vname, vcfg)
            && vs.mounted
        {
            min_free = min_free.min(vs.available_bytes);
            max_tier = max_tier.max(vs.pressure_tier.as_u8() as i64);
        }
    }
    if min_free == u64::MAX {
        min_free = 0;
    }

    let t3_snap = T3Snapshot::load_cached(&policy.t3, Some(&policy.state_dir));
    let ups_blocked = policy.ups_sentinels.iter().any(|p| p.exists());

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| WsgcError::Config(format!("begin provenance writer transaction: {}", e)))?;

    let (burn_rate, hours_to_full) = compute_volume_burn_rate(&tx, now_ts, min_free);
    let live_writers = writers::sample_and_trace_writers(
        &tx,
        policy,
        &t3_snap,
        now_ts,
        policy.provenance.live_write_alert_mib * 1024 * 1024,
    );

    let nudges = evaluate_nudges(
        &tx,
        policy,
        &policy.provenance,
        &[],
        &live_writers,
        now_ts,
        min_free,
        burn_rate,
        hours_to_full,
        max_tier >= PressureTier::Critical.as_u8() as i64,
        ups_blocked,
        &host,
    );

    tx.commit()
        .map_err(|e| WsgcError::Config(format!("commit provenance writer transaction: {}", e)))?;

    if !nudges.is_empty() {
        // Merge live-writer nudges into active-nudges.json without clobbering scan nudges.
        let existing_path = policy.state_dir.join("active-nudges.json");
        let mut merged: Vec<AgentNudge> = std::fs::read_to_string(&existing_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        merged.retain(|n| n.trigger != "runaway_live_writer");
        merged.extend(nudges.clone());
        write_active_nudges_json(&policy.state_dir, &merged);
    }

    Ok(WatchWritersReport {
        host,
        sampled_at: now,
        min_free_bytes: min_free,
        volume_burn_bytes_per_hour: burn_rate,
        projected_hours_to_full: hours_to_full,
        live_writers,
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
            "SELECT path, origin, agent, thread_id, root_or_zone, first_seen_at, last_seen_at, first_bytes, prev_bytes, latest_bytes, peak_bytes, delta_bytes, growth_bytes_per_hour, prev_files, latest_files, delta_files, files_per_hour, settled_thread, agent_tagged_disposable, tag_reason FROM provenance ORDER BY latest_bytes DESC",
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
                prev_files: r.get::<_, i64>(13)?.max(0) as u64,
                latest_files: r.get::<_, i64>(14)?.max(0) as u64,
                delta_files: r.get(15)?,
                files_per_hour: r.get(16)?,
                settled_thread: r.get::<_, i64>(17)? != 0,
                agent_tagged_disposable: r.get::<_, i64>(18)? != 0,
                tag_reason: r.get(19)?,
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

/// Compute rolling volume burn rate (bytes/hour) and projected hours until 0 bytes free
/// across recent snapshots spanning at least 5 minutes (up to 4 hours).
fn compute_volume_burn_rate(conn: &Connection, now_ts: i64, current_free_bytes: u64) -> (f64, Option<f64>) {
    let mut stmt = match conn.prepare_cached(
        "SELECT created_at, free_bytes FROM snapshots WHERE created_at >= ?1 ORDER BY created_at ASC",
    ) {
        Ok(s) => s,
        Err(_) => return (0.0, None),
    };
    let rows: Vec<(i64, u64)> = stmt
        .query_map(params![now_ts - 4 * 3600], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();

    // Pick the earliest snapshot in the window at least 5 minutes older than now.
    let Some((old_ts, old_free)) = rows
        .into_iter()
        .find(|(ts, _)| now_ts - *ts >= 300)
    else {
        return (0.0, None);
    };

    if old_free <= current_free_bytes {
        return (0.0, None);
    }
    let dt_hours = ((now_ts - old_ts) as f64) / 3600.0;
    if dt_hours <= 0.0 {
        return (0.0, None);
    }
    let burn_bph = ((old_free - current_free_bytes) as f64) / dt_hours;
    if burn_bph < 1024.0 * 1024.0 {
        // Ignore tiny <1 MiB/hr noise.
        return (0.0, None);
    }
    let hours_to_full = (current_free_bytes as f64) / burn_bph;
    (burn_bph, Some(hours_to_full))
}

fn trigger_priority(trigger: &str) -> u8 {
    match trigger {
        "disk_exhaustion_imminent" => 5,
        "runaway_live_writer" => 5,
        "file_count_storm" => 4,
        "growth_spike" => 3,
        "settled_leftover" => 2,
        "soft_quota_exceeded" => 1,
        _ => 0,
    }
}

fn trigger_urgency(trigger: &str) -> &'static str {
    match trigger {
        "disk_exhaustion_imminent" | "runaway_live_writer" => "critical",
        "file_count_storm" | "growth_spike" => "high",
        _ => "normal",
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_dir_nudge_candidates<'a>(
    cfg: &ProvenanceConfig,
    records: &'a [ProvenanceRecord],
    projected_hours_to_full: Option<f64>,
    critical_pressure: bool,
) -> BTreeMap<String, (&'a ProvenanceRecord, &'static str)> {
    let quota_bytes = cfg.thread_soft_quota_gib * 1024 * 1024 * 1024;
    let growth_bytes = (cfg.growth_alert_mib * 1024 * 1024) as i64;
    let settled_bytes = cfg.settled_leftover_gib * 1024 * 1024 * 1024;
    let file_storm_delta = cfg.file_storm_delta as i64;
    let file_storm_total = cfg.file_storm_total;
    let exhaustion_imminent = critical_pressure
        || projected_hours_to_full
            .map(|h| h <= cfg.exhaustion_alert_hours)
            .unwrap_or(false);

    let now_pin = Utc::now();
    let mut best_by_key: BTreeMap<String, (&'a ProvenanceRecord, &'static str)> = BTreeMap::new();
    for r in records {
        if r.agent_tagged_disposable {
            continue;
        }
        // Suppress advisory nudges (including `file_count_storm`) for explicitly pinned `.wsgc-keep` dirs.
        if crate::detectors::keep_marker::find_active_keep_pin(&r.path, None, now_pin).is_some() {
            continue;
        }
        let is_ai = r.origin == ArtifactOrigin::AiAgent;
        let trigger = if exhaustion_imminent
            && r.delta_bytes >= (256 * 1024 * 1024)
            && is_ai
        {
            Some("disk_exhaustion_imminent")
        } else if r.delta_files >= file_storm_delta
            || (is_ai && r.latest_files >= file_storm_total)
        {
            Some("file_count_storm")
        } else if is_ai && r.delta_bytes >= growth_bytes {
            Some("growth_spike")
        } else if is_ai && r.settled_thread && r.latest_bytes >= settled_bytes {
            Some("settled_leftover")
        } else if is_ai && r.latest_bytes >= quota_bytes {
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
            Some((prev_r, prev_t))
                if trigger_priority(prev_t) > trigger_priority(trig)
                    || (trigger_priority(prev_t) == trigger_priority(trig)
                        && prev_r.latest_bytes >= r.latest_bytes) => {}
            _ => {
                best_by_key.insert(key, (r, trig));
            }
        }
    }
    best_by_key
}

fn format_dir_nudge_message(
    r: &ProvenanceRecord,
    trigger: &str,
    host: &str,
    host_free_bytes: u64,
    volume_burn_bph: f64,
    projected_hours_to_full: Option<f64>,
) -> String {
    let extra_context = match trigger {
        "disk_exhaustion_imminent" => {
            let eta = projected_hours_to_full
                .map(|h| {
                    format!(
                        "~{:.1}h to full at {}/h",
                        h,
                        format_bytes(volume_burn_bph as u64)
                    )
                })
                .unwrap_or_else(|| "CRITICAL low free space".into());
            format!(
                " URGENT DISK EXHAUSTION WARNING ({}) — pause heavy outputs or clean temporary artifacts immediately!",
                eta
            )
        }
        "file_count_storm" => format!(
            " HIGH FILE-COUNT STORM (+{} files, {} total files) — avoid creating thousands of uncleaned temporary files.",
            r.delta_files.max(0),
            r.latest_files
        ),
        _ => String::new(),
    };

    format!(
        "[wsgc on {}] {} ({}) on {} (size={}, delta=+{}{}, host free={}).{} If these files are throwaway scratch, please clean them or tag disposable dirs with `wsgc self-tag --path {:?} --write-cachedir-tag --reason \"scratch\"`.",
        host,
        trigger,
        r.agent.as_deref().unwrap_or("ai_agent"),
        r.path.display(),
        format_bytes(r.latest_bytes),
        format_bytes(r.delta_bytes.max(0) as u64),
        if r.delta_files > 0 {
            format!(", +{} files", r.delta_files)
        } else {
            String::new()
        },
        format_bytes(host_free_bytes),
        extra_context,
        r.path
    )
}

/// Strictly read-only nudge evaluation for the zero-write fast path: returns `Some(nudges)`
/// ONLY when zero nudges need writing to `nudge_log` or sending via T3 CLI (i.e. `nudge_mode == Off`,
/// 0 candidates, or every candidate is already within cooldown). Returns `None` if any fresh
/// nudge must be logged/dispatched inside a write transaction.
#[allow(clippy::too_many_arguments)]
fn try_evaluate_nudges_readonly(
    conn: &Connection,
    cfg: &ProvenanceConfig,
    records: &[ProvenanceRecord],
    now_ts: i64,
    host_free_bytes: u64,
    volume_burn_bph: f64,
    projected_hours_to_full: Option<f64>,
    critical_pressure: bool,
    live_blocked_by_host: bool,
    host: &str,
) -> Option<Vec<AgentNudge>> {
    if cfg.nudge_mode == NudgeMode::Off {
        return Some(Vec::new());
    }

    let best_by_key =
        collect_dir_nudge_candidates(cfg, records, projected_hours_to_full, critical_pressure);
    if best_by_key.is_empty() {
        return Some(Vec::new());
    }

    let normal_cooldown_secs = (cfg.nudge_cooldown_hours * 3600) as i64;
    let critical_cooldown_secs = normal_cooldown_secs.min(2 * 3600);
    let mut nudges = Vec::with_capacity(best_by_key.len());

    for (_key, (r, trigger)) in best_by_key {
        let pstr = r.path.to_string_lossy();
        let urgency = trigger_urgency(trigger);
        let cooldown = if urgency == "critical" {
            critical_cooldown_secs
        } else {
            normal_cooldown_secs
        };
        let recently_nudged: bool = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM nudge_log WHERE path = ?1 AND created_at > ?2 AND dry_run = ?3",
            )
            .ok()
            .and_then(|mut s| {
                s.query_row(
                    params![
                        pstr.as_ref(),
                        now_ts - cooldown,
                        if cfg.nudge_mode == NudgeMode::DryRun { 1 } else { 0 }
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
            > 0;

        if !recently_nudged {
            // Fresh nudge requires writing to `nudge_log` (and possibly dispatching).
            return None;
        }

        let (dry_run, status) = if cfg.nudge_mode == NudgeMode::DryRun {
            (true, "dry_run_cooldown".to_string())
        } else if live_blocked_by_host {
            (true, "deferred_host_veto".to_string())
        } else {
            (false, "rate_limited".to_string())
        };
        let msg = format_dir_nudge_message(
            r,
            trigger,
            host,
            host_free_bytes,
            volume_burn_bph,
            projected_hours_to_full,
        );
        nudges.push(AgentNudge {
            path: r.path.clone(),
            origin: r.origin,
            agent: r.agent.clone(),
            thread_id: r.thread_id.clone(),
            trigger: trigger.into(),
            urgency: urgency.into(),
            size_bytes: r.latest_bytes,
            delta_bytes: r.delta_bytes,
            delta_files: r.delta_files,
            dry_run,
            status,
            message: msg,
        });
    }

    nudges.sort_by(|a, b| {
        trigger_priority(&b.trigger)
            .cmp(&trigger_priority(&a.trigger))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });
    Some(nudges)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_nudges(
    conn: &Connection,
    policy: &Policy,
    cfg: &ProvenanceConfig,
    records: &[ProvenanceRecord],
    live_writers: &[LiveWriterAlert],
    now_ts: i64,
    host_free_bytes: u64,
    volume_burn_bph: f64,
    projected_hours_to_full: Option<f64>,
    critical_pressure: bool,
    live_blocked_by_host: bool,
    host: &str,
) -> Vec<AgentNudge> {
    if cfg.nudge_mode == NudgeMode::Off {
        return Vec::new();
    }

    let normal_cooldown_secs = (cfg.nudge_cooldown_hours * 3600) as i64;
    let critical_cooldown_secs = normal_cooldown_secs.min(2 * 3600);

    let mut nudges = Vec::new();

    // 1. Directory-level provenance nudges (grouped by thread_id or path; highest urgency wins).
    let best_by_key =
        collect_dir_nudge_candidates(cfg, records, projected_hours_to_full, critical_pressure);

    for (_key, (r, trigger)) in best_by_key {
        let pstr = r.path.to_string_lossy().into_owned();
        let urgency = trigger_urgency(trigger);
        let cooldown = if urgency == "critical" {
            critical_cooldown_secs
        } else {
            normal_cooldown_secs
        };
        let recently_nudged: bool = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM nudge_log WHERE path = ?1 AND created_at > ?2 AND dry_run = ?3",
            )
            .ok()
            .and_then(|mut s| {
                s.query_row(
                    params![
                        pstr,
                        now_ts - cooldown,
                        if cfg.nudge_mode == NudgeMode::DryRun { 1 } else { 0 }
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
            > 0;

        let msg = format_dir_nudge_message(
            r,
            trigger,
            host,
            host_free_bytes,
            volume_burn_bph,
            projected_hours_to_full,
        );

        let (dry_run, status) = dispatch_or_record_nudge(
            conn,
            policy,
            cfg,
            r.thread_id.as_deref(),
            &pstr,
            now_ts,
            recently_nudged,
            live_blocked_by_host,
            &msg,
        );

        nudges.push(AgentNudge {
            path: r.path.clone(),
            origin: r.origin,
            agent: r.agent.clone(),
            thread_id: r.thread_id.clone(),
            trigger: trigger.into(),
            urgency: urgency.into(),
            size_bytes: r.latest_bytes,
            delta_bytes: r.delta_bytes,
            delta_files: r.delta_files,
            dry_run,
            status,
            message: msg,
        });
    }

    // 2. Live process-tree polluter alerts (`runaway_live_writer`, traced PID -> ancestor agent).
    for lw in live_writers {
        let pstr = lw.target_path.to_string_lossy().into_owned();
        let recently_nudged: bool = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM nudge_log WHERE path = ?1 AND created_at > ?2 AND dry_run = ?3",
            )
            .ok()
            .and_then(|mut s| {
                s.query_row(
                    params![
                        pstr,
                        now_ts - critical_cooldown_secs,
                        if cfg.nudge_mode == NudgeMode::DryRun { 1 } else { 0 }
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
            > 0;

        let eta_str = projected_hours_to_full
            .map(|h| format!(", projected ~{:.1}h to disk full", h))
            .unwrap_or_default();
        let chain_str = lw.ancestor_chain.join(" <- ");
        let msg = format!(
            "[wsgc on {}] runaway_live_writer ({}, traced: {}) writing heavily to {} (+{} recent, {}/h, host free={}{}). Please check if a runaway job/simulation is filling the disk and clean or tag disposable scratch dirs.",
            host,
            lw.agent,
            chain_str,
            lw.target_path.display(),
            format_bytes(lw.delta_write_bytes),
            format_bytes(lw.write_bytes_per_hour as u64),
            format_bytes(host_free_bytes),
            eta_str
        );

        let (dry_run, status) = dispatch_or_record_nudge(
            conn,
            policy,
            cfg,
            lw.thread_id.as_deref(),
            &pstr,
            now_ts,
            recently_nudged,
            live_blocked_by_host,
            &msg,
        );

        nudges.push(AgentNudge {
            path: lw.target_path.clone(),
            origin: ArtifactOrigin::AiAgent,
            agent: Some(lw.agent.clone()),
            thread_id: lw.thread_id.clone(),
            trigger: "runaway_live_writer".into(),
            urgency: "critical".into(),
            size_bytes: lw.total_write_bytes,
            delta_bytes: lw.delta_write_bytes as i64,
            delta_files: 0,
            dry_run,
            status,
            message: msg,
        });
    }

    nudges.sort_by(|a, b| {
        trigger_priority(&b.trigger)
            .cmp(&trigger_priority(&a.trigger))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });
    nudges
}

#[allow(clippy::too_many_arguments)]
fn dispatch_or_record_nudge(
    conn: &Connection,
    policy: &Policy,
    cfg: &ProvenanceConfig,
    thread_id: Option<&str>,
    pstr: &str,
    now_ts: i64,
    recently_nudged: bool,
    live_blocked_by_host: bool,
    msg: &str,
) -> (bool, String) {
    let (dry_run, status) = if cfg.nudge_mode == NudgeMode::DryRun {
        (
            true,
            if recently_nudged {
                "dry_run_cooldown"
            } else {
                "dry_run"
            }
            .to_string(),
        )
    } else if live_blocked_by_host {
        (true, "deferred_host_veto".to_string())
    } else if recently_nudged {
        (false, "rate_limited".to_string())
    } else if let Some(tid) = thread_id {
        match send_t3_thread_nudge(&policy.t3.cli_bin, tid, msg) {
            Ok(()) => (false, "sent_t3_thread".to_string()),
            Err(e) => (false, format!("t3_send_failed: {}", e)),
        }
    } else {
        (false, "recorded_for_hook".to_string())
    };

    if !recently_nudged
        && let Ok(mut stmt) = conn.prepare_cached(
            "INSERT INTO nudge_log (created_at, thread_id, path, channel, threshold_gib, dry_run, status, message) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
    {
        let _ = stmt.execute(params![
            now_ts,
            thread_id,
            pstr,
            if thread_id.is_some() { "t3_thread" } else { "hook" },
            cfg.thread_soft_quota_gib as i64,
            if dry_run { 1 } else { 0 },
            status,
            msg,
        ]);
    }

    (dry_run, status)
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
         PRAGMA temp_store = MEMORY;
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
             prev_files INTEGER NOT NULL DEFAULT 0,
             latest_files INTEGER NOT NULL DEFAULT 0,
             delta_files INTEGER NOT NULL DEFAULT 0,
             files_per_hour REAL NOT NULL DEFAULT 0.0,
             settled_thread INTEGER NOT NULL DEFAULT 0,
             agent_tagged_disposable INTEGER NOT NULL DEFAULT 0,
             tag_reason TEXT
         );
         CREATE TABLE IF NOT EXISTS pid_io_samples (
             pid INTEGER PRIMARY KEY,
             comm TEXT NOT NULL,
             write_bytes INTEGER NOT NULL,
             sampled_at INTEGER NOT NULL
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

    // Safe additive schema migrations for existing v0.4/v0.5 provenance.sqlite databases.
    let existing_cols: HashSet<String> = conn
        .prepare("PRAGMA table_info(provenance)")
        .and_then(|mut s| {
            let rows = s.query_map([], |r| r.get::<_, String>(1))?;
            Ok(rows.flatten().collect())
        })
        .unwrap_or_default();
    for (col, stmt) in [
        (
            "prev_files",
            "ALTER TABLE provenance ADD COLUMN prev_files INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "latest_files",
            "ALTER TABLE provenance ADD COLUMN latest_files INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "delta_files",
            "ALTER TABLE provenance ADD COLUMN delta_files INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "files_per_hour",
            "ALTER TABLE provenance ADD COLUMN files_per_hour REAL NOT NULL DEFAULT 0.0",
        ),
    ] {
        if !existing_cols.contains(col) {
            let _ = conn.execute(stmt, []);
        }
    }
    Ok(conn)
}

fn prune_old_snapshots(conn: &Connection, max_snapshots: usize) {
    let keep = max_snapshots.max(2) as i64;
    if let Ok(mut stmt) = conn.prepare_cached(
        "DELETE FROM dir_observations WHERE snapshot_id NOT IN (SELECT snapshot_id FROM snapshots ORDER BY created_at DESC LIMIT ?1)",
    ) {
        let _ = stmt.execute(params![keep]);
    }
    if let Ok(mut stmt) = conn.prepare_cached(
        "DELETE FROM snapshots WHERE snapshot_id NOT IN (SELECT snapshot_id FROM snapshots ORDER BY created_at DESC LIMIT ?1)",
    ) {
        let _ = stmt.execute(params![keep]);
    }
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

fn write_active_nudges_json_if_changed(state_dir: &Path, nudges: &[AgentNudge]) {
    let Ok(raw) = serde_json::to_string_pretty(nudges) else {
        return;
    };
    let final_path = state_dir.join("active-nudges.json");
    if let Ok(existing) = std::fs::read_to_string(&final_path)
        && existing == raw
    {
        return;
    }
    let _ = std::fs::create_dir_all(state_dir);
    let tmp = state_dir.join("active-nudges.json.tmp");
    if std::fs::write(&tmp, raw).is_ok() {
        let _ = std::fs::rename(&tmp, &final_path);
    }
}

fn hostname_short() -> String {
    if let Ok(h) = std::env::var("HOSTNAME")
        && !h.trim().is_empty()
    {
        return h.trim().to_string();
    }
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len() - 1) };
    if rc == 0
        && let Ok(cstr) = CStr::from_bytes_until_nul(&buf)
        && let Ok(s) = cstr.to_str()
    {
        let short = s.split('.').next().unwrap_or(s).trim();
        if !short.is_empty() {
            return short.to_string();
        }
    }
    run_cmd_with_timeout("hostname", &["-s"], Duration::from_secs(2))
        .ok()
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-host".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ArtifactClass, ClassAction, Mode, Policy, ProvenanceConfig, T3Config};
    use crate::fs::{DirStats, FileIdentity};
    use crate::fs::volume::VolumeStatus;
    use crate::planner::Candidate;
    use tempfile::TempDir;

    fn make_test_plan(plan_id: &str, now: DateTime<Utc>, count: usize, size_bytes: u64) -> Plan {
        let mut volumes = BTreeMap::new();
        volumes.insert(
            "root".into(),
            VolumeStatus {
                name: "root".into(),
                mount_point: PathBuf::from("/"),
                mounted: true,
                uuid_matched: true,
                detected_uuid: None,
                dev: Some(1),
                total_bytes: 500 * 1024 * 1024 * 1024,
                available_bytes: 100 * 1024 * 1024 * 1024,
                free_percent: 20.0,
                pressure_tier: PressureTier::Normal,
                snapshot_count: None,
                reason: None,
            },
        );
        let candidates = (0..count)
            .map(|i| Candidate {
                id: format!("cand_{:04}", i + 1),
                root: "worktrees".into(),
                volume: "root".into(),
                path: PathBuf::from(format!("/tmp/fake/.t3/worktrees/proj/wt-{:04}", i)),
                sanitized_name: format!("wt-{:04}", i),
                class: ArtifactClass::WorktreeDehydrate,
                identity: FileIdentity {
                    dev: 1,
                    ino: i as u64 + 1,
                    mtime_secs: now.timestamp(),
                },
                stats: DirStats {
                    total_bytes: size_bytes,
                    file_count: 10,
                    newest_mtime_secs: now.timestamp(),
                    extension_bytes: BTreeMap::new(),
                    markers: Vec::new(),
                },
                idle_hours: 1.0,
                required_idle_hours: 24,
                intended_action: ClassAction::Report,
                eligible: false,
                verdicts: Vec::new(),
                block_reasons: Vec::new(),
            })
            .collect();

        Plan {
            schema: 1,
            plan_id: plan_id.into(),
            created_at: now,
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes,
            roots: Vec::new(),
            candidates,
            collectors: Vec::new(),
            radar: crate::radar::RadarReport::default(),
            provenance: ProvenanceSummary::default(),
        }
    }

    #[test]
    fn record_and_analyze_batches_many_observations_in_single_transaction() {
        let tmp = TempDir::new().unwrap();
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().to_path_buf(),
            t3: T3Config {
                enabled: false,
                ..T3Config::default()
            },
            quarantine: Default::default(),
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: ProvenanceConfig {
                enabled: true,
                max_snapshots: 2,
                growth_alert_mib: 512,
                nudge_mode: NudgeMode::DryRun,
                ..ProvenanceConfig::default()
            },
            unknown_large_mib: 512,
        };

        let t3_snap = T3Snapshot::disabled();
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let lease_store = LeaseStore::load(tmp.path());

        let t1 = Utc::now() - chrono::Duration::hours(2);
        let plan1 = make_test_plan("plan-1", t1, 150, 100 * 1024 * 1024);
        let sum1 = record_and_analyze(&policy, &plan1, t1, &t3_snap, &proc_snap, &lease_store)
            .expect("first record_and_analyze should succeed");
        assert_eq!(sum1.snapshot_count, 1);
        assert_eq!(sum1.ai_total_bytes, 150 * 100 * 1024 * 1024);

        // Second scan grows all 150 dirs by +600 MiB -> triggers growth spikes & dry-run nudges!
        let t2 = t1 + chrono::Duration::hours(1);
        let plan2 = make_test_plan("plan-2", t2, 150, 700 * 1024 * 1024);
        let sum2 = record_and_analyze(&policy, &plan2, t2, &t3_snap, &proc_snap, &lease_store)
            .expect("second record_and_analyze should succeed");
        assert_eq!(sum2.snapshot_count, 2);
        assert_eq!(sum2.growth_spikes.len(), 150);
        assert_eq!(sum2.nudges.len(), 150);

        // Third scan verifies pruning keeps at most `max_snapshots` (= 2).
        let t3 = t2 + chrono::Duration::hours(1);
        let plan3 = make_test_plan("plan-3", t3, 150, 700 * 1024 * 1024);
        let sum3 = record_and_analyze(&policy, &plan3, t3, &t3_snap, &proc_snap, &lease_store)
            .expect("third record_and_analyze should succeed");
        assert_eq!(sum3.snapshot_count, 2);

        let stored = list_records(tmp.path(), Some(ArtifactOrigin::AiAgent)).unwrap();
        assert_eq!(stored.len(), 150);
    }

    #[test]
    fn record_and_analyze_skips_sqlite_writes_when_observations_are_unchanged_and_recent() {
        let tmp = TempDir::new().unwrap();
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().to_path_buf(),
            t3: T3Config {
                enabled: false,
                ..T3Config::default()
            },
            quarantine: Default::default(),
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: ProvenanceConfig {
                enabled: true,
                max_snapshots: 5,
                growth_alert_mib: 512,
                nudge_mode: NudgeMode::DryRun,
                ..ProvenanceConfig::default()
            },
            unknown_large_mib: 512,
        };
        let t3_snap = T3Snapshot::disabled();
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let lease_store = LeaseStore::load(tmp.path());

        let t1 = Utc::now() - chrono::Duration::minutes(20);
        let plan1 = make_test_plan("plan-init", t1, 20, 50 * 1024 * 1024);
        let sum1 = record_and_analyze(&policy, &plan1, t1, &t3_snap, &proc_snap, &lease_store)
            .expect("initial scan should succeed");
        assert_eq!(sum1.snapshot_count, 1);
        assert_eq!(sum1.ai_total_bytes, 20 * 50 * 1024 * 1024);

        // Open an observer connection to watch `PRAGMA data_version` — SQLite increments
        // `data_version` on another connection whenever ANY write transaction commits!
        let observer = Connection::open(tmp.path().join("provenance.sqlite")).unwrap();
        let dv_before: i64 = observer
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap();

        // Warm scan 120 seconds later (< 600s) with identical observations ->
        // MUST execute ZERO SQLite write transactions while returning identical summary!
        let t2 = t1 + chrono::Duration::seconds(120);
        let plan2 = make_test_plan("plan-warm-unchanged", t2, 20, 50 * 1024 * 1024);
        let sum2 = record_and_analyze(&policy, &plan2, t2, &t3_snap, &proc_snap, &lease_store)
            .expect("unchanged warm scan should succeed");
        let dv_after_warm: i64 = observer
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            dv_before, dv_after_warm,
            "unchanged warm scan within 600s must commit ZERO SQLite write transactions"
        );
        assert_eq!(sum2.snapshot_count, 1);
        assert_eq!(sum2.ai_total_bytes, sum1.ai_total_bytes);
        assert_eq!(sum2.human_total_bytes, sum1.human_total_bytes);
        assert!(sum2.growth_spikes.is_empty());

        // Partial mutation within 600s: mutate ONLY candidate 0; only that row gets updated
        // while the other 19 keep `last_seen_at == t1.timestamp()`!
        let t3 = t1 + chrono::Duration::seconds(240);
        let mut plan3 = make_test_plan("plan-partial", t3, 20, 50 * 1024 * 1024);
        plan3.candidates[0].stats.total_bytes = 80 * 1024 * 1024;
        let sum3 = record_and_analyze(&policy, &plan3, t3, &t3_snap, &proc_snap, &lease_store)
            .expect("partial dirty scan should succeed");
        assert_eq!(sum3.snapshot_count, 2);
        assert_eq!(sum3.ai_growth_bytes, 30 * 1024 * 1024);

        let stored = list_records(tmp.path(), Some(ArtifactOrigin::AiAgent)).unwrap();
        let updated_count = stored
            .iter()
            .filter(|r| r.last_seen_at == t3.timestamp())
            .count();
        let skipped_count = stored
            .iter()
            .filter(|r| r.last_seen_at == t1.timestamp())
            .count();
        assert_eq!(updated_count, 1, "only the 1 changed path should be updated");
        assert_eq!(skipped_count, 19, "19 unchanged paths within 600s must be skipped");

        // After >= 600s elapsed, all rows refresh cleanly.
        let t4 = t1 + chrono::Duration::seconds(605);
        let plan4 = make_test_plan("plan-refresh-10m", t4, 20, 50 * 1024 * 1024);
        let sum4 = record_and_analyze(&policy, &plan4, t4, &t3_snap, &proc_snap, &lease_store)
            .expect("10m refresh scan should succeed");
        assert_eq!(sum4.snapshot_count, 3);
        let stored_after = list_records(tmp.path(), Some(ArtifactOrigin::AiAgent)).unwrap();
        assert!(
            stored_after.iter().all(|r| r.last_seen_at == t4.timestamp()),
            "all rows must refresh after >= 600s"
        );
    }

    #[test]
    fn open_db_enables_wal_normal_sync_and_memory_temp_store() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("provenance.sqlite");
        let conn = open_db(&db_path).unwrap();
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        let temp_store: i64 = conn
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
        assert_eq!(synchronous, 1, "expected PRAGMA synchronous = NORMAL (1)");
        assert_eq!(temp_store, 2, "expected PRAGMA temp_store = MEMORY (2)");
    }
}

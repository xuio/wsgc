use crate::config::{ClassAction, Mode, Policy};
use crate::detectors::process::has_open_files_now;
use crate::error::{Result, WsgcError};
use crate::fs::{FileIdentity, is_hard_denied_path};
use crate::planner::{Candidate, Plan};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub schema: u32,
    pub quarantine_id: String,
    pub plan_id: String,
    pub candidate_id: String,
    pub original_path: PathBuf,
    pub payload_path: PathBuf,
    pub class: crate::config::ArtifactClass,
    pub size_bytes: u64,
    pub quarantined_at: DateTime<Utc>,
    pub purge_after: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub timestamp: DateTime<Utc>,
    pub plan_id: String,
    pub candidate_id: String,
    pub path: PathBuf,
    pub action: String,
    pub outcome: String,
    pub bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub plan_id: String,
    pub mode: Mode,
    pub applied_count: usize,
    pub quarantined_bytes: u64,
    pub deleted_bytes: u64,
    pub skipped_count: usize,
    pub race_aborted_count: usize,
    pub entries: Vec<JournalEntry>,
}

/// Execute eligible actions from a deterministic `Plan` strictly within `policy.mode`.
/// In `Mode::Report` (default), performs ZERO filesystem mutations.
pub fn apply_plan(policy: &Policy, plan: &Plan) -> Result<ApplyReport> {
    let mut report = ApplyReport {
        plan_id: plan.plan_id.clone(),
        mode: policy.mode,
        applied_count: 0,
        quarantined_bytes: 0,
        deleted_bytes: 0,
        skipped_count: 0,
        race_aborted_count: 0,
        entries: Vec::new(),
    };

    if policy.mode == Mode::Report {
        return Ok(report);
    }

    // Hard safety guard: never mutate as root.
    if unsafe { libc::geteuid() } == 0 {
        return Err(WsgcError::SafetyViolation(
            "wsgc refuses to mutate filesystems as root (UID 0)".into(),
        ));
    }

    // Hard safety guard: never mutate during UPS protection or benchmark timing leases.
    if plan.ups_blocked || policy.ups_sentinels.iter().any(|p| p.exists()) {
        return Err(WsgcError::SafetyViolation(
            "UPS workload-block sentinel is active; aborting mutation".into(),
        ));
    }
    if let Some(ref veto) = plan.timing_lease_veto {
        return Err(WsgcError::SafetyViolation(veto.clone()));
    }

    let mut bytes_this_run: u64 = 0;

    for cand in &plan.candidates {
        if !cand.eligible || cand.intended_action == ClassAction::Report {
            continue;
        }
        if bytes_this_run.saturating_add(cand.stats.total_bytes)
            > policy.quarantine.max_bytes_per_run
        {
            report.skipped_count += 1;
            continue;
        }

        // In Mode::Quarantine, downgrade even `Delete` actions to `Quarantine`.
        let effective_action = match (policy.mode, cand.intended_action) {
            (Mode::Report, _) | (_, ClassAction::Report) => continue,
            (Mode::Quarantine, ClassAction::Delete | ClassAction::Quarantine) => {
                ClassAction::Quarantine
            }
            (Mode::Enforce, ClassAction::Delete) if cand.class.is_regenerable_cache() => {
                ClassAction::Delete
            }
            (Mode::Enforce, ClassAction::Delete | ClassAction::Quarantine) => {
                ClassAction::Quarantine
            }
        };

        // Revalidation gate immediately before mutation (anti-TOCTOU).
        if let Err(reason) = revalidate_candidate(cand) {
            report.skipped_count += 1;
            let entry = JournalEntry {
                timestamp: Utc::now(),
                plan_id: plan.plan_id.clone(),
                candidate_id: cand.id.clone(),
                path: cand.path.clone(),
                action: format!("{:?}", effective_action),
                outcome: "revalidation_skipped".into(),
                bytes: 0,
                detail: reason,
            };
            append_journal(&policy.state_dir, &entry)?;
            report.entries.push(entry);
            continue;
        }

        match effective_action {
            ClassAction::Quarantine => {
                let vol = &policy.volumes[&cand.volume];
                let q_root = vol.mount_point.join(&policy.quarantine.dir_name);
                match quarantine_candidate(policy, &plan.plan_id, cand, &q_root) {
                    Ok(QuarantineOutcome::Quarantined(manifest)) => {
                        bytes_this_run = bytes_this_run.saturating_add(cand.stats.total_bytes);
                        report.applied_count += 1;
                        report.quarantined_bytes += cand.stats.total_bytes;
                        let entry = JournalEntry {
                            timestamp: Utc::now(),
                            plan_id: plan.plan_id.clone(),
                            candidate_id: cand.id.clone(),
                            path: cand.path.clone(),
                            action: "quarantine".into(),
                            outcome: "ok".into(),
                            bytes: cand.stats.total_bytes,
                            detail: format!("quarantine_id={}", manifest.quarantine_id),
                        };
                        append_journal(&policy.state_dir, &entry)?;
                        report.entries.push(entry);
                    }
                    Ok(QuarantineOutcome::RaceRestored(msg)) => {
                        report.race_aborted_count += 1;
                        let entry = JournalEntry {
                            timestamp: Utc::now(),
                            plan_id: plan.plan_id.clone(),
                            candidate_id: cand.id.clone(),
                            path: cand.path.clone(),
                            action: "quarantine".into(),
                            outcome: "race_restored".into(),
                            bytes: 0,
                            detail: msg,
                        };
                        append_journal(&policy.state_dir, &entry)?;
                        report.entries.push(entry);
                    }
                    Err(e) => return Err(e),
                }
            }
            ClassAction::Delete => {
                // Only regenerable caches can ever reach direct delete, and we still
                // atomically rename aside on the same volume first, recheck open FDs,
                // then unlink the renamed copy.
                let vol = &policy.volumes[&cand.volume];
                let q_root = vol.mount_point.join(&policy.quarantine.dir_name);
                match quarantine_candidate(policy, &plan.plan_id, cand, &q_root)? {
                    QuarantineOutcome::Quarantined(manifest) => {
                        let entry_dir = manifest
                            .payload_path
                            .parent()
                            .unwrap_or(&manifest.payload_path);
                        std::fs::remove_dir_all(entry_dir).map_err(|source| WsgcError::Io {
                            path: entry_dir.to_path_buf(),
                            source,
                        })?;
                        bytes_this_run = bytes_this_run.saturating_add(cand.stats.total_bytes);
                        report.applied_count += 1;
                        report.deleted_bytes += cand.stats.total_bytes;
                        let entry = JournalEntry {
                            timestamp: Utc::now(),
                            plan_id: plan.plan_id.clone(),
                            candidate_id: cand.id.clone(),
                            path: cand.path.clone(),
                            action: "delete".into(),
                            outcome: "ok".into(),
                            bytes: cand.stats.total_bytes,
                            detail: "atomic rename + open-fd recheck + unlink".into(),
                        };
                        append_journal(&policy.state_dir, &entry)?;
                        report.entries.push(entry);
                    }
                    QuarantineOutcome::RaceRestored(msg) => {
                        report.race_aborted_count += 1;
                        let entry = JournalEntry {
                            timestamp: Utc::now(),
                            plan_id: plan.plan_id.clone(),
                            candidate_id: cand.id.clone(),
                            path: cand.path.clone(),
                            action: "delete".into(),
                            outcome: "race_restored".into(),
                            bytes: 0,
                            detail: msg,
                        };
                        append_journal(&policy.state_dir, &entry)?;
                        report.entries.push(entry);
                    }
                }
            }
            ClassAction::Report => {}
        }
    }

    // System collectors execute ONLY in Mode::Enforce (never in Report or Quarantine).
    if policy.mode == Mode::Enforce {
        let (col_applied, col_deleted, col_skipped, col_race, col_entries) =
            crate::collectors::execute_collectors(policy, plan)?;
        report.applied_count += col_applied;
        report.deleted_bytes = report.deleted_bytes.saturating_add(col_deleted);
        report.skipped_count += col_skipped;
        report.race_aborted_count += col_race;
        for entry in col_entries {
            append_journal(&policy.state_dir, &entry)?;
            report.entries.push(entry);
        }
    }

    Ok(report)
}

enum QuarantineOutcome {
    Quarantined(QuarantineManifest),
    RaceRestored(String),
}

fn quarantine_candidate(
    policy: &Policy,
    plan_id: &str,
    cand: &Candidate,
    q_root: &Path,
) -> Result<QuarantineOutcome> {
    std::fs::create_dir_all(q_root).map_err(|source| WsgcError::Io {
        path: q_root.to_path_buf(),
        source,
    })?;

    let now = Utc::now();
    let qid = format!("{}_{}", now.format("%Y%m%dT%H%M%SZ"), cand.id);
    let slot_dir = q_root.join(&qid);
    std::fs::create_dir_all(&slot_dir).map_err(|source| WsgcError::Io {
        path: slot_dir.clone(),
        source,
    })?;
    let payload_path = slot_dir.join("payload");

    // Atomic same-filesystem rename(2).
    std::fs::rename(&cand.path, &payload_path).map_err(|source| WsgcError::Io {
        path: cand.path.clone(),
        source,
    })?;

    // Post-rename open-file race recheck: if any process opened a file while we moved it,
    // immediately restore it back to its original path!
    match has_open_files_now(&payload_path) {
        Ok(true) => {
            let _ = std::fs::rename(&payload_path, &cand.path);
            let _ = std::fs::remove_dir(&slot_dir);
            return Ok(QuarantineOutcome::RaceRestored(
                "open file detected immediately after rename; restored to original path".into(),
            ));
        }
        Err(err) => {
            let _ = std::fs::rename(&payload_path, &cand.path);
            let _ = std::fs::remove_dir(&slot_dir);
            return Ok(QuarantineOutcome::RaceRestored(format!(
                "post-rename open-FD recheck failed ({}); restored defensively",
                err
            )));
        }
        Ok(false) => {}
    }

    let manifest = QuarantineManifest {
        schema: 1,
        quarantine_id: qid,
        plan_id: plan_id.to_string(),
        candidate_id: cand.id.clone(),
        original_path: cand.path.clone(),
        payload_path,
        class: cand.class,
        size_bytes: cand.stats.total_bytes,
        quarantined_at: now,
        purge_after: now + Duration::hours(policy.quarantine.grace_hours as i64),
    };
    let manifest_path = slot_dir.join("manifest.json");
    let raw = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(&manifest_path, raw).map_err(|source| WsgcError::Io {
        path: manifest_path,
        source,
    })?;

    Ok(QuarantineOutcome::Quarantined(manifest))
}

fn revalidate_candidate(cand: &Candidate) -> std::result::Result<(), String> {
    if is_hard_denied_path(&cand.path) {
        return Err("path matched hard-denied list on revalidation".into());
    }
    if let Some(pin) =
        crate::detectors::keep_marker::find_active_keep_pin(&cand.path, None, Utc::now())
    {
        return Err(format!(
            "vetoed at execution time: {}",
            crate::detectors::keep_marker::format_keep_pin_reason(&pin)
        ));
    }
    let current = FileIdentity::capture(&cand.path).map_err(|e| e.to_string())?;
    if current != cand.identity {
        return Err(format!(
            "TOCTOU mismatch: expected {:?}, got {:?}",
            cand.identity, current
        ));
    }
    match has_open_files_now(&cand.path) {
        Ok(true) => Err("open file detected on immediate pre-action recheck".into()),
        Err(e) => Err(format!("open-FD recheck error (fail-closed): {}", e)),
        Ok(false) => Ok(()),
    }
}

pub fn list_quarantine(policy: &Policy) -> Result<Vec<QuarantineManifest>> {
    let mut manifests = Vec::new();
    for vol in policy.volumes.values() {
        let q_root = vol.mount_point.join(&policy.quarantine.dir_name);
        let Ok(entries) = std::fs::read_dir(&q_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let mpath = entry.path().join("manifest.json");
            if let Ok(raw) = std::fs::read_to_string(&mpath)
                && let Ok(m) = serde_json::from_str::<QuarantineManifest>(&raw)
            {
                manifests.push(m);
            }
        }
    }
    manifests.sort_by_key(|m| m.quarantined_at);
    Ok(manifests)
}

/// Atomically restore a quarantined item back to its exact original path.
/// Refuses to overwrite if the destination already exists.
pub fn restore_quarantine(policy: &Policy, quarantine_id: &str) -> Result<PathBuf> {
    let manifests = list_quarantine(policy)?;
    let manifest = manifests
        .into_iter()
        .find(|m| m.quarantine_id == quarantine_id)
        .ok_or_else(|| {
            WsgcError::Quarantine(format!("quarantine_id '{}' not found", quarantine_id))
        })?;

    if manifest.original_path.exists() {
        return Err(WsgcError::Quarantine(format!(
            "refusing to restore over existing path: {}",
            manifest.original_path.display()
        )));
    }
    if let Some(parent) = manifest.original_path.parent()
        && !parent.is_dir()
    {
        return Err(WsgcError::Quarantine(format!(
            "original parent directory no longer exists: {}",
            parent.display()
        )));
    }

    std::fs::rename(&manifest.payload_path, &manifest.original_path).map_err(|source| {
        WsgcError::Io {
            path: manifest.original_path.clone(),
            source,
        }
    })?;
    if let Some(slot_dir) = manifest.payload_path.parent() {
        let _ = std::fs::remove_dir_all(slot_dir);
    }

    let entry = JournalEntry {
        timestamp: Utc::now(),
        plan_id: manifest.plan_id,
        candidate_id: manifest.candidate_id,
        path: manifest.original_path.clone(),
        action: "restore".into(),
        outcome: "ok".into(),
        bytes: manifest.size_bytes,
        detail: format!("restored quarantine_id={}", manifest.quarantine_id),
    };
    append_journal(&policy.state_dir, &entry)?;

    Ok(manifest.original_path)
}

pub fn purge_expired_quarantine(policy: &Policy) -> Result<(usize, u64)> {
    if policy.ups_sentinels.iter().any(|p| p.exists()) {
        return Err(WsgcError::SafetyViolation(
            "UPS sentinel active; refusing quarantine purge".into(),
        ));
    }
    let now = Utc::now();
    let manifests = list_quarantine(policy)?;
    let mut purged_count = 0usize;
    let mut purged_bytes = 0u64;

    for m in manifests {
        if m.purge_after > now {
            continue;
        }
        if let Some(slot_dir) = m.payload_path.parent() {
            std::fs::remove_dir_all(slot_dir).map_err(|source| WsgcError::Io {
                path: slot_dir.to_path_buf(),
                source,
            })?;
            purged_count += 1;
            purged_bytes = purged_bytes.saturating_add(m.size_bytes);
            let entry = JournalEntry {
                timestamp: Utc::now(),
                plan_id: m.plan_id,
                candidate_id: m.candidate_id,
                path: m.original_path,
                action: "purge_expired".into(),
                outcome: "ok".into(),
                bytes: m.size_bytes,
                detail: format!("purged quarantine_id={}", m.quarantine_id),
            };
            append_journal(&policy.state_dir, &entry)?;
        }
    }

    Ok((purged_count, purged_bytes))
}

fn append_journal(state_dir: &Path, entry: &JournalEntry) -> Result<()> {
    std::fs::create_dir_all(state_dir).map_err(|source| WsgcError::Io {
        path: state_dir.to_path_buf(),
        source,
    })?;
    let jpath = state_dir.join("journal.jsonl");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&jpath)
        .map_err(|source| WsgcError::Io {
            path: jpath.clone(),
            source,
        })?;
    let line = serde_json::to_string(entry)?;
    writeln!(file, "{}", line).map_err(|source| WsgcError::Io {
        path: jpath,
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ArtifactClass;
    use crate::fs::DirStats;

    #[test]
    fn revalidate_candidate_vetoes_when_keep_marker_added_after_plan() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        let target = proj.join("target");
        std::fs::create_dir_all(&target).unwrap();

        let identity = FileIdentity::capture(&target).unwrap();
        let cand = Candidate {
            id: "cand_0001".into(),
            root: "projects".into(),
            volume: "vol".into(),
            path: target.clone(),
            sanitized_name: "target".into(),
            class: ArtifactClass::BuildCache,
            identity,
            stats: DirStats::default(),
            idle_hours: 100.0,
            required_idle_hours: 48,
            intended_action: ClassAction::Quarantine,
            eligible: true,
            verdicts: Vec::new(),
            block_reasons: Vec::new(),
        };

        // Initially passes revalidation.
        assert!(revalidate_candidate(&cand).is_ok());

        // Drop `.wsgc-keep` on parent project directory (simulating TOCTOU creation after plan).
        std::fs::write(
            proj.join(crate::detectors::keep_marker::KEEP_MARKER_FILENAME),
            "reason = \"active debug session\"\n",
        )
        .unwrap();

        let err = revalidate_candidate(&cand)
            .expect_err("revalidate_candidate must veto when .wsgc-keep exists on ancestor");
        assert!(
            err.contains("vetoed at execution time:") && err.contains("active debug session"),
            "unexpected veto message: {}",
            err
        );
    }
}

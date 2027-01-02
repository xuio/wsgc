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
    #[serde(default)]
    pub purged_quarantine_count: usize,
    #[serde(default)]
    pub purged_quarantine_bytes: u64,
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
        purged_quarantine_count: 0,
        purged_quarantine_bytes: 0,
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
        if bytes_this_run > 0
            && bytes_this_run.saturating_add(cand.stats.total_bytes)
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
                let q_root = resolve_quarantine_root(policy, &cand.root, &cand.volume);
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
                let q_root = resolve_quarantine_root(policy, &cand.root, &cand.volume);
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

    // System collectors and expired-quarantine purges execute ONLY in Mode::Enforce
    // (never in Report or Quarantine).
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

        let (purged_count, purged_bytes) = purge_expired_quarantine(policy)?;
        report.purged_quarantine_count = purged_count;
        report.purged_quarantine_bytes = purged_bytes;
    }

    Ok(report)
}

enum QuarantineOutcome {
    Quarantined(QuarantineManifest),
    RaceRestored(String),
}

/// Resolve a writable, same-filesystem quarantine root for a candidate.
///
/// Priority:
/// 1. Explicit `roots.<name>.quarantine_dir` (needed when a root sits on its own subvolume/mount)
/// 2. Explicit `volumes.<name>.quarantine_dir`
/// 3. For `mount_point == "/"` (read-only on macOS, root-owned on Linux): `<state_dir>/quarantine`
/// 4. Otherwise `<mount_point>/<quarantine.dir_name>` (e.g. `/Volumes/Dev/.wsgc-quarantine`)
pub fn resolve_quarantine_root(policy: &Policy, root_name: &str, vol_name: &str) -> PathBuf {
    if let Some(q) = policy
        .roots
        .get(root_name)
        .and_then(|r| r.quarantine_dir.as_ref())
    {
        return q.clone();
    }
    if let Some(vol) = policy.volumes.get(vol_name) {
        if let Some(ref q) = vol.quarantine_dir {
            return q.clone();
        }
        if vol.mount_point == Path::new("/") {
            return policy.state_dir.join("quarantine");
        }
        return vol.mount_point.join(&policy.quarantine.dir_name);
    }
    policy.state_dir.join("quarantine")
}

/// Enumerate all unique configured/fallback quarantine roots across volumes and roots.
pub fn all_quarantine_roots(policy: &Policy) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !roots.iter().any(|x| x == &p) {
            roots.push(p);
        }
    };
    for (rname, rcfg) in &policy.roots {
        push_unique(resolve_quarantine_root(policy, rname, &rcfg.volume));
    }
    for (vname, vol) in &policy.volumes {
        if let Some(ref q) = vol.quarantine_dir {
            push_unique(q.clone());
        } else if vol.mount_point == Path::new("/") {
            push_unique(policy.state_dir.join("quarantine"));
        } else {
            push_unique(vol.mount_point.join(&policy.quarantine.dir_name));
        }
        let _ = vname;
    }
    roots
}

fn quarantine_candidate(
    policy: &Policy,
    plan_id: &str,
    cand: &Candidate,
    q_root: &Path,
) -> Result<QuarantineOutcome> {
    use std::os::unix::fs::MetadataExt;
    std::fs::create_dir_all(q_root).map_err(|source| WsgcError::Io {
        path: q_root.to_path_buf(),
        source,
    })?;
    let q_meta = std::fs::symlink_metadata(q_root).map_err(|source| WsgcError::Io {
        path: q_root.to_path_buf(),
        source,
    })?;
    if q_meta.dev() != cand.identity.dev {
        return Err(WsgcError::SafetyViolation(format!(
            "quarantine_dir {} (dev {}) is on a different filesystem than {} (dev {}); set a same-device quarantine_dir on the root or volume",
            q_root.display(),
            q_meta.dev(),
            cand.path.display(),
            cand.identity.dev
        )));
    }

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
    if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(&cand.path) {
        return Err(format!("refusing network/non-local target: {}", reason));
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
    for q_root in all_quarantine_roots(policy) {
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
            let worktree_repo = if m.class == crate::config::ArtifactClass::WorktreePrune {
                find_enclosing_git_repo(&m.original_path)
                    .or_else(|| read_worktree_parent_repo_from_payload(&m.payload_path))
            } else {
                None
            };
            std::fs::remove_dir_all(slot_dir).map_err(|source| WsgcError::Io {
                path: slot_dir.to_path_buf(),
                source,
            })?;
            if let Some(repo_dir) = worktree_repo {
                best_effort_prune_git_worktree_metadata(&repo_dir);
            }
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

/// Walk up to 4 ancestor directories of `original_path` looking for a git repository root
/// whose `.git` entry is a real (non-symlink) directory.
fn find_enclosing_git_repo(original_path: &Path) -> Option<PathBuf> {
    let mut cur = original_path.parent();
    for _ in 0..4 {
        let dir = cur?;
        let dot_git = dir.join(".git");
        if std::fs::symlink_metadata(&dot_git)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

/// Fallback for external linked git worktrees (e.g. `~/.t3/worktrees/<repo>/<wt>`) whose
/// main repository is not an ancestor of `original_path`: inspect the quarantined payload's
/// `.git` file before removal to locate `<repo>/.git/worktrees/<name>`'s parent `<repo>`.
fn read_worktree_parent_repo_from_payload(payload_path: &Path) -> Option<PathBuf> {
    let dot_git = payload_path.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4096 {
        return None;
    }
    let content = std::fs::read_to_string(&dot_git).ok()?;
    let raw_gitdir = content
        .lines()
        .find_map(|line| line.strip_prefix("gitdir:"))?
        .trim();
    if raw_gitdir.is_empty() {
        return None;
    }
    let gitdir = Path::new(raw_gitdir);
    if !gitdir.is_absolute() {
        return None;
    }
    let worktrees_dir = gitdir.parent()?;
    if worktrees_dir.file_name().and_then(|s| s.to_str()) != Some("worktrees") {
        return None;
    }
    let dot_git_dir = worktrees_dir.parent()?;
    if dot_git_dir.file_name().and_then(|s| s.to_str()) != Some(".git") {
        return None;
    }
    let repo_dir = dot_git_dir.parent()?;
    if std::fs::symlink_metadata(dot_git_dir)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
    {
        Some(repo_dir.to_path_buf())
    } else {
        None
    }
}

/// Best-effort tidy of `.git/worktrees/<name>` metadata after permanently purging an expired
/// quarantined linked worktree. Never passes `--force`, never touches branches, uses a 10s
/// timeout, and silently ignores errors if the repo was moved or `git` is unavailable.
fn best_effort_prune_git_worktree_metadata(repo_dir: &Path) {
    let Ok(mut child) = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "maintenance.auto=false",
            "worktree",
            "prune",
            "--expire=now",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };

    let timeout = std::time::Duration::from_secs(10);
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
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

    #[test]
    fn purge_expired_quarantine_prunes_git_worktree_metadata_and_preserves_branch() {
        use crate::config::{QuarantineConfig, T3Config, VolumeConfig};
        use std::collections::BTreeMap;
        use std::process::Command;

        let run_git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .arg("-C")
                .arg(dir)
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "gc.auto=0",
                    "-c",
                    "maintenance.auto=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let tmp = tempfile::TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "t@example.com"]);
        run_git(&repo, &["config", "user.name", "Test"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "init"]);

        // 1. Repo-local linked worktree (`repo/.worktrees/wt-local`, discovered via ancestor walk).
        let local_wt = repo.join(".worktrees/wt-local");
        std::fs::create_dir_all(local_wt.parent().unwrap()).unwrap();
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feature/keep-local",
                local_wt.to_str().unwrap(),
            ],
        );
        let local_meta_dir = repo.join(".git/worktrees/wt-local");
        assert!(local_meta_dir.is_dir());

        // 2. External linked worktree (`tmp/ext-wt/wt-ext`, discovered via payload `.git` fallback).
        let ext_wt = tmp.path().join("ext-wt/wt-ext");
        std::fs::create_dir_all(ext_wt.parent().unwrap()).unwrap();
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "feature/keep-ext",
                ext_wt.to_str().unwrap(),
            ],
        );
        let ext_meta_dir = repo.join(".git/worktrees/wt-ext");
        assert!(ext_meta_dir.is_dir());

        // Simulate both linked worktrees having been quarantined and now expired.
        let q_root = tmp.path().join(".wsgc-quarantine");
        let now = Utc::now();
        for (qid, orig_wt) in [("qid_local", &local_wt), ("qid_ext", &ext_wt)] {
            let slot_dir = q_root.join(qid);
            let payload_path = slot_dir.join("payload");
            std::fs::create_dir_all(&slot_dir).unwrap();
            std::fs::rename(orig_wt, &payload_path).unwrap();
            let manifest = QuarantineManifest {
                schema: 1,
                quarantine_id: qid.into(),
                plan_id: "plan-test".into(),
                candidate_id: format!("cand_{}", qid),
                original_path: orig_wt.clone(),
                payload_path,
                class: ArtifactClass::WorktreePrune,
                size_bytes: 4096,
                quarantined_at: now - Duration::hours(200),
                purge_after: now - Duration::hours(1),
            };
            std::fs::write(
                slot_dir.join("manifest.json"),
                serde_json::to_string_pretty(&manifest).unwrap(),
            )
            .unwrap();
        }

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "vol".into(),
            VolumeConfig {
                mount_point: tmp.path().to_path_buf(),
                uuid: None,
                quarantine_dir: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Quarantine,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let (purged_count, purged_bytes) = purge_expired_quarantine(&policy).unwrap();
        assert_eq!(purged_count, 2);
        assert_eq!(purged_bytes, 8192);

        // Quarantine slots must be gone.
        assert!(!q_root.join("qid_local").exists());
        assert!(!q_root.join("qid_ext").exists());

        // Stale `.git/worktrees/<name>` metadata must be pruned cleanly!
        assert!(
            !local_meta_dir.exists(),
            "expected .git/worktrees/wt-local to be pruned after purge"
        );
        assert!(
            !ext_meta_dir.exists(),
            "expected .git/worktrees/wt-ext to be pruned after purge"
        );

        // Branches MUST be 100% preserved!
        run_git(&repo, &["rev-parse", "--verify", "refs/heads/feature/keep-local"]);
        run_git(&repo, &["rev-parse", "--verify", "refs/heads/feature/keep-ext"]);
    }

    #[test]
    fn resolve_quarantine_root_avoids_slash_and_allows_single_oversized_candidate() {
        use crate::config::VolumeConfig;
        use std::collections::BTreeMap;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let custom_vol_q = tmp.path().join("vol-q");
        let custom_root_q = tmp.path().join("root-q");
        let root_path = tmp.path().join("proj-root");
        let target = root_path.join("big-cache");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("blob.bin"), vec![1u8; 4096]).unwrap();

        let mut policy = Policy::parse_str("version = 1\nmode = \"quarantine\"\n").unwrap();
        policy.state_dir = state_dir.clone();
        policy.quarantine.max_bytes_per_run = 1024; // smaller than candidate!
        policy.volumes.insert(
            "slash".into(),
            VolumeConfig {
                mount_point: PathBuf::from("/"),
                uuid: None,
                quarantine_dir: None,
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        // Fallback for `/` must use state_dir/quarantine, NEVER `/.wsgc-quarantine`!
        assert_eq!(
            resolve_quarantine_root(&policy, "missing", "slash"),
            state_dir.join("quarantine")
        );

        // Explicit volume quarantine_dir overrides fallback, and root quarantine_dir overrides volume!
        policy.volumes.get_mut("slash").unwrap().quarantine_dir = Some(custom_vol_q.clone());
        assert_eq!(
            resolve_quarantine_root(&policy, "missing", "slash"),
            custom_vol_q
        );
        policy.roots.insert(
            "r1".into(),
            crate::config::RootConfig {
                volume: "slash".into(),
                path: root_path.clone(),
                kind: crate::config::RootKind::Projects,
                quarantine_dir: Some(custom_root_q.clone()),
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        assert_eq!(resolve_quarantine_root(&policy, "r1", "slash"), custom_root_q);

        // A single eligible candidate larger than max_bytes_per_run must NOT starve forever!
        let identity = FileIdentity::capture(&target).unwrap();
        let plan = Plan {
            schema: 1,
            plan_id: "plan-oversized".into(),
            created_at: Utc::now(),
            mode: Mode::Quarantine,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: vec![Candidate {
                id: "cand_0001".into(),
                root: "r1".into(),
                volume: "slash".into(),
                path: target.clone(),
                sanitized_name: "big-cache".into(),
                class: ArtifactClass::BuildCache,
                identity,
                stats: DirStats {
                    total_bytes: 4096,
                    file_count: 1,
                    newest_mtime_secs: 0,
                    extension_bytes: BTreeMap::new(),
                    markers: Vec::new(),
                },
                idle_hours: 100.0,
                required_idle_hours: 48,
                intended_action: ClassAction::Quarantine,
                eligible: true,
                verdicts: Vec::new(),
                block_reasons: Vec::new(),
            }],
            collectors: Vec::new(),
            radar: Default::default(),
            provenance: Default::default(),
        };

        let report = apply_plan(&policy, &plan).unwrap();
        assert_eq!(report.applied_count, 1);
        assert_eq!(report.quarantined_bytes, 4096);
        assert!(!target.exists());
        let manifests = list_quarantine(&policy).unwrap();
        assert_eq!(manifests.len(), 1);
        assert!(manifests[0].payload_path.starts_with(&custom_root_q));
    }

    #[test]
    fn apply_plan_auto_purges_expired_quarantine_only_in_enforce_mode() {
        use crate::config::{ArtifactClass, QuarantineConfig, T3Config, VolumeConfig};
        use std::collections::BTreeMap;

        let tmp = tempfile::TempDir::new().unwrap();
        let q_root = tmp.path().join("vol-q");
        let expired_slot = q_root.join("qid_expired");
        let fresh_slot = q_root.join("qid_fresh");
        std::fs::create_dir_all(expired_slot.join("payload")).unwrap();
        std::fs::create_dir_all(fresh_slot.join("payload")).unwrap();
        std::fs::write(expired_slot.join("payload/a.bin"), vec![1u8; 2048]).unwrap();
        std::fs::write(fresh_slot.join("payload/b.bin"), vec![2u8; 4096]).unwrap();

        let now = Utc::now();
        let expired_m = QuarantineManifest {
            schema: 1,
            quarantine_id: "qid_expired".into(),
            plan_id: "plan-old".into(),
            candidate_id: "cand_0001".into(),
            original_path: tmp.path().join("old-item"),
            payload_path: expired_slot.join("payload"),
            class: ArtifactClass::BuildCache,
            size_bytes: 2048,
            quarantined_at: now - Duration::hours(200),
            purge_after: now - Duration::hours(1),
        };
        let fresh_m = QuarantineManifest {
            schema: 1,
            quarantine_id: "qid_fresh".into(),
            plan_id: "plan-new".into(),
            candidate_id: "cand_0002".into(),
            original_path: tmp.path().join("new-item"),
            payload_path: fresh_slot.join("payload"),
            class: ArtifactClass::BuildCache,
            size_bytes: 4096,
            quarantined_at: now - Duration::hours(1),
            purge_after: now + Duration::hours(167),
        };
        std::fs::write(
            expired_slot.join("manifest.json"),
            serde_json::to_string_pretty(&expired_m).unwrap(),
        )
        .unwrap();
        std::fs::write(
            fresh_slot.join("manifest.json"),
            serde_json::to_string_pretty(&fresh_m).unwrap(),
        )
        .unwrap();

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
            VolumeConfig {
                mount_point: tmp.path().to_path_buf(),
                uuid: None,
                quarantine_dir: Some(q_root.clone()),
                optional: false,
                warn_free_percent: 15.0,
                warn_free_gib: 1,
                pressure_free_percent: 10.0,
                pressure_free_gib: 1,
                critical_free_percent: 5.0,
                critical_free_gib: 1,
            },
        );
        let mut policy = Policy {
            version: 1,
            mode: Mode::Quarantine,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };
        let empty_plan = Plan {
            schema: 1,
            plan_id: "plan-auto-purge".into(),
            created_at: now,
            mode: Mode::Quarantine,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: Default::default(),
            provenance: Default::default(),
        };

        // 1. In Mode::Quarantine: expired quarantine slot MUST NOT be auto-purged!
        let q_rep = apply_plan(&policy, &empty_plan).unwrap();
        assert_eq!(q_rep.purged_quarantine_count, 0);
        assert_eq!(q_rep.purged_quarantine_bytes, 0);
        assert!(expired_slot.exists());
        assert!(fresh_slot.exists());

        // 2. In Mode::Enforce: expired slot IS auto-purged, fresh slot stays untouched!
        policy.mode = Mode::Enforce;
        let mut enforce_plan = empty_plan;
        enforce_plan.mode = Mode::Enforce;
        let e_rep = apply_plan(&policy, &enforce_plan).unwrap();
        assert_eq!(e_rep.purged_quarantine_count, 1);
        assert_eq!(e_rep.purged_quarantine_bytes, 2048);
        assert!(!expired_slot.exists());
        assert!(fresh_slot.exists());
    }
}

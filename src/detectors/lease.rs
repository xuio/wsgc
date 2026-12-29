use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use crate::error::{Result, WsgcError};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub schema: u32,
    pub id: String,
    pub owner: String,
    pub path: PathBuf,
    pub pid: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub done: bool,
    pub collected: bool,
}

#[derive(Debug, Clone)]
pub struct LeaseStore {
    pub dir: PathBuf,
    pub leases: Vec<LeaseRecord>,
    pub healthy: bool,
    pub detail: String,
}

impl LeaseStore {
    pub fn load(state_dir: &Path) -> Self {
        let dir = state_dir.join("leases");
        if !dir.exists() {
            return Self {
                dir,
                leases: Vec::new(),
                healthy: true,
                detail: "no lease directory yet (0 active leases)".into(),
            };
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Self {
                dir: dir.clone(),
                leases: Vec::new(),
                healthy: false,
                detail: format!("failed to read lease dir {}", dir.display()),
            };
        };

        let mut leases = Vec::new();
        let mut parse_errors = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match std::fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<LeaseRecord>(&raw).ok())
            {
                Some(rec) => leases.push(rec),
                None => parse_errors += 1,
            }
        }

        let healthy = parse_errors == 0;
        let detail = if healthy {
            format!("{} lease record(s) loaded", leases.len())
        } else {
            format!(
                "{} corrupt lease file(s) in {} (fail-closed)",
                parse_errors,
                dir.display()
            )
        };

        Self {
            dir,
            leases,
            healthy,
            detail,
        }
    }

    pub fn health(&self) -> DetectorHealth {
        DetectorHealth {
            name: "cooperative_leases".into(),
            ok: self.healthy,
            detail: self.detail.clone(),
        }
    }

    /// Evaluate lease state for `candidate`.
    /// INVARIANT: An expired lease that was NOT explicitly marked `done = true`
    /// returns `Unknown` (fail-closed reconciliation required), NEVER `Idle`.
    pub fn check_path(
        &self,
        candidate: &Path,
        require_collected: bool,
        require_done: bool,
    ) -> DetectorVerdict {
        if !self.healthy {
            return DetectorVerdict {
                detector: "cooperative_leases".into(),
                state: ActivityState::Unknown,
                reason: self.detail.clone(),
            };
        }

        let canon = canonical_or_raw(candidate);
        let now = Utc::now();

        let matching: Vec<&LeaseRecord> = self
            .leases
            .iter()
            .filter(|l| paths_overlap(&canon, &canonical_or_raw(&l.path)))
            .collect();

        if matching.is_empty() {
            if require_done || require_collected {
                return DetectorVerdict {
                    detector: "cooperative_leases".into(),
                    state: ActivityState::Unknown,
                    reason:
                        "policy requires explicit lease completion/collection record, none present"
                            .into(),
                };
            }
            return DetectorVerdict {
                detector: "cooperative_leases".into(),
                state: ActivityState::Idle,
                reason: "no overlapping cooperative lease".into(),
            };
        }

        for lease in &matching {
            if !lease.done {
                if let Some(pid) = lease.pid
                    && pid_is_alive(pid)
                {
                    return DetectorVerdict {
                        detector: "cooperative_leases".into(),
                        state: ActivityState::Active,
                        reason: format!(
                            "active lease {} held by {} (PID {} alive)",
                            lease.id, lease.owner, pid
                        ),
                    };
                }
                if lease.expires_at > now {
                    return DetectorVerdict {
                        detector: "cooperative_leases".into(),
                        state: ActivityState::Active,
                        reason: format!(
                            "active lease {} held by {} until {}",
                            lease.id, lease.owner, lease.expires_at
                        ),
                    };
                }
                // Expired without explicit completion => fail closed!
                return DetectorVerdict {
                    detector: "cooperative_leases".into(),
                    state: ActivityState::Unknown,
                    reason: format!(
                        "lease {} ({}) expired at {} without explicit done (requires reconciliation)",
                        lease.id, lease.owner, lease.expires_at
                    ),
                };
            }
        }

        if require_collected && !matching.iter().any(|l| l.collected) {
            return DetectorVerdict {
                detector: "cooperative_leases".into(),
                state: ActivityState::Active,
                reason: "lease marked done but outputs not marked --collected".into(),
            };
        }

        DetectorVerdict {
            detector: "cooperative_leases".into(),
            state: ActivityState::Idle,
            reason: "matching lease(s) explicitly completed".into(),
        }
    }
}

pub fn create_hold_lease(
    state_dir: &Path,
    dir: &Path,
    owner: &str,
    ttl_seconds: i64,
    pid: Option<u32>,
) -> Result<LeaseRecord> {
    let leases_dir = state_dir.join("leases");
    std::fs::create_dir_all(&leases_dir).map_err(|source| WsgcError::Io {
        path: leases_dir.clone(),
        source,
    })?;
    let now = Utc::now();
    let id = format!("lease-{}-{}", now.timestamp_millis(), std::process::id());
    let rec = LeaseRecord {
        schema: 1,
        id: id.clone(),
        owner: owner.to_string(),
        path: canonical_or_raw(dir),
        pid,
        created_at: now,
        expires_at: now + Duration::seconds(ttl_seconds),
        done: false,
        collected: false,
    };
    write_lease_atomic(&leases_dir.join(format!("{}.json", id)), &rec)?;
    Ok(rec)
}

pub fn mark_lease_done(state_dir: &Path, dir: &Path, collected: bool) -> Result<usize> {
    let store = LeaseStore::load(state_dir);
    let canon = canonical_or_raw(dir);
    let mut updated = 0usize;
    for mut rec in store.leases {
        if canonical_or_raw(&rec.path) == canon && !rec.done {
            rec.done = true;
            rec.collected = collected;
            rec.pid = None;
            write_lease_atomic(&store.dir.join(format!("{}.json", rec.id)), &rec)?;
            updated += 1;
        }
    }
    Ok(updated)
}

/// Run a child command while holding a process-lifetime lease; automatically marks
/// the lease done (not collected) when the command finishes.
pub fn run_with_lease(
    state_dir: &Path,
    dir: &Path,
    owner: &str,
    ttl_seconds: i64,
    collected_on_success: bool,
    command: &[String],
) -> Result<i32> {
    if command.is_empty() {
        return Err(WsgcError::Config(
            "lease run requires a command after --".into(),
        ));
    }
    let mut rec = create_hold_lease(state_dir, dir, owner, ttl_seconds, Some(std::process::id()))?;
    let lease_file = state_dir.join("leases").join(format!("{}.json", rec.id));

    let status = Command::new(&command[0])
        .args(&command[1..])
        .status()
        .map_err(|source| WsgcError::Io {
            path: PathBuf::from(&command[0]),
            source,
        })?;

    rec.done = true;
    rec.collected = collected_on_success && status.success();
    rec.pid = None;
    let _ = write_lease_atomic(&lease_file, &rec);

    Ok(status.code().unwrap_or(1))
}

fn write_lease_atomic(target: &Path, rec: &LeaseRecord) -> Result<()> {
    let tmp = target.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(rec)?;
    std::fs::write(&tmp, data).map_err(|source| WsgcError::Io {
        path: tmp.clone(),
        source,
    })?;
    std::fs::rename(&tmp, target).map_err(|source| WsgcError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn pid_is_alive(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM means the process exists but belongs to another user.
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

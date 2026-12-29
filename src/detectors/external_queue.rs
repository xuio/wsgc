use crate::config::ExternalQueueConfig;
use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ExternalQueueSnapshot {
    pub name: String,
    pub protected_roots: Vec<String>,
    pub healthy: bool,
    pub detail: String,
    pub timing_lease_active: bool,
    pub active_dirs: Vec<(PathBuf, String)>,
    pub min_idle_hours_between_jobs: u64,
}

#[derive(Debug, Clone)]
pub struct ExternalQueuesSnapshot {
    pub queues: Vec<ExternalQueueSnapshot>,
}

impl ExternalQueuesSnapshot {
    pub fn load_all(configs: &BTreeMap<String, ExternalQueueConfig>) -> Self {
        let mut queues = Vec::new();
        for (name, cfg) in configs {
            queues.push(load_one_queue(name, cfg));
        }
        Self { queues }
    }

    pub fn health(&self) -> Vec<DetectorHealth> {
        self.queues
            .iter()
            .map(|q| DetectorHealth {
                name: format!("external_queue:{}", q.name),
                ok: q.healthy,
                detail: q.detail.clone(),
            })
            .collect()
    }

    /// Returns true if any external queue reports an active benchmark timing lease
    /// (which must veto ALL disk-I/O mutations on this host to avoid spoiling measurements).
    pub fn timing_lease_veto(&self) -> Option<String> {
        for q in &self.queues {
            if q.timing_lease_active {
                return Some(format!(
                    "external queue '{}' holds an active timing lease on this host",
                    q.name
                ));
            }
        }
        None
    }

    pub fn check_path(&self, root_name: &str, candidate: &Path) -> DetectorVerdict {
        let canon = canonical_or_raw(candidate);
        for q in &self.queues {
            if q.timing_lease_active {
                return DetectorVerdict {
                    detector: format!("external_queue:{}", q.name),
                    state: ActivityState::Active,
                    reason: format!("timing lease active in queue '{}'", q.name),
                };
            }
            let covers_root =
                q.protected_roots.is_empty() || q.protected_roots.iter().any(|r| r == root_name);
            if !covers_root {
                continue;
            }
            if !q.healthy {
                return DetectorVerdict {
                    detector: format!("external_queue:{}", q.name),
                    state: ActivityState::Unknown,
                    reason: format!(
                        "queue '{}' unreachable/unhealthy (fail-closed): {}",
                        q.name, q.detail
                    ),
                };
            }
            for (dir, job_desc) in &q.active_dirs {
                if paths_overlap(&canon, dir) {
                    return DetectorVerdict {
                        detector: format!("external_queue:{}", q.name),
                        state: ActivityState::Active,
                        reason: format!(
                            "active/queued job ({}) targets {}",
                            job_desc,
                            dir.display()
                        ),
                    };
                }
            }
        }

        DetectorVerdict {
            detector: "external_queue".into(),
            state: ActivityState::Idle,
            reason: "no external queue jobs or timing leases overlap this path".into(),
        }
    }

    pub fn min_idle_hours_for_root(&self, root_name: &str) -> u64 {
        self.queues
            .iter()
            .filter(|q| {
                q.protected_roots.is_empty() || q.protected_roots.iter().any(|r| r == root_name)
            })
            .map(|q| q.min_idle_hours_between_jobs)
            .max()
            .unwrap_or(0)
    }
}

fn load_one_queue(name: &str, cfg: &ExternalQueueConfig) -> ExternalQueueSnapshot {
    if cfg.kind != "fsq" {
        return ExternalQueueSnapshot {
            name: name.to_string(),
            protected_roots: cfg.protected_roots.clone(),
            healthy: false,
            detail: format!("unsupported external queue kind '{}'", cfg.kind),
            timing_lease_active: false,
            active_dirs: Vec::new(),
            min_idle_hours_between_jobs: cfg.min_idle_hours_between_jobs,
        };
    }

    let timing_lease_active = check_timing_lease(cfg);

    let jobs_res = if let Some(ref ssh_host) = cfg.ssh_host {
        let remote_dir = cfg.remote_jobs_dir.as_deref().unwrap_or("~/.fsq/jobs");
        fetch_remote_fsq_jobs(ssh_host, remote_dir, &cfg.host_alias)
    } else if let Some(ref local_dir) = cfg.jobs_dir {
        read_local_fsq_jobs(local_dir, &cfg.host_alias)
    } else {
        Err("neither jobs_dir nor ssh_host configured".into())
    };

    match jobs_res {
        Ok(active_dirs) => ExternalQueueSnapshot {
            name: name.to_string(),
            protected_roots: cfg.protected_roots.clone(),
            healthy: true,
            detail: format!(
                "{} active/queued job dir(s) for host '{}', timing_lease={}",
                active_dirs.len(),
                cfg.host_alias,
                timing_lease_active
            ),
            timing_lease_active,
            active_dirs,
            min_idle_hours_between_jobs: cfg.min_idle_hours_between_jobs,
        },
        Err(err) => ExternalQueueSnapshot {
            name: name.to_string(),
            protected_roots: cfg.protected_roots.clone(),
            healthy: false,
            detail: err,
            timing_lease_active,
            active_dirs: Vec::new(),
            min_idle_hours_between_jobs: cfg.min_idle_hours_between_jobs,
        },
    }
}

fn read_local_fsq_jobs(
    jobs_dir: &Path,
    host_alias: &str,
) -> Result<Vec<(PathBuf, String)>, String> {
    if !jobs_dir.is_dir() {
        return Err(format!(
            "fsq jobs_dir {} does not exist",
            jobs_dir.display()
        ));
    }
    let entries =
        std::fs::read_dir(jobs_dir).map_err(|e| format!("read {}: {}", jobs_dir.display(), e))?;
    let mut active = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw =
            std::fs::read_to_string(&p).map_err(|e| format!("read {}: {}", p.display(), e))?;
        let val: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("parse {}: {}", p.display(), e))?;
        extract_fsq_job_dir(&val, host_alias, &mut active);
    }
    Ok(active)
}

fn fetch_remote_fsq_jobs(
    ssh_host: &str,
    remote_dir: &str,
    host_alias: &str,
) -> Result<Vec<(PathBuf, String)>, String> {
    // Read all JSON files in remote_jobs_dir in a single fast SSH round-trip.
    let remote_cmd = format!(
        "python3 -c 'import glob,json,os; d=os.path.expanduser({:?}); print(json.dumps([json.load(open(f)) for f in glob.glob(os.path.join(d, \"*.json\"))]))'",
        remote_dir
    );
    let out = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            ssh_host,
            &remote_cmd,
        ])
        .output()
        .map_err(|e| format!("ssh {} failed: {}", ssh_host, e))?;
    if !out.status.success() {
        return Err(format!(
            "ssh {} exited {}: {}",
            ssh_host,
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let arr: Vec<serde_json::Value> =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("parse remote fsq JSON: {}", e))?;
    let mut active = Vec::new();
    for val in &arr {
        extract_fsq_job_dir(val, host_alias, &mut active);
    }
    Ok(active)
}

fn extract_fsq_job_dir(
    val: &serde_json::Value,
    host_alias: &str,
    out: &mut Vec<(PathBuf, String)>,
) {
    let job_host = val
        .get("host")
        .or_else(|| val.get("target_host"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !job_host.is_empty() && job_host != host_alias {
        return;
    }
    let job_id = val
        .get("id")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "unknown".into());
    for key in ["dir", "remote_dir", "work_dir", "rdir"] {
        if let Some(d) = val.get(key).and_then(|v| v.as_str())
            && !d.is_empty()
        {
            let expanded = crate::config::expand_tilde(Path::new(d));
            out.push((canonical_or_raw(&expanded), format!("fsq job {}", job_id)));
        }
    }
}

fn check_timing_lease(cfg: &ExternalQueueConfig) -> bool {
    if cfg.timing_status_cmd.is_empty() {
        return false;
    }
    let out = if let Some(ref ssh_host) = cfg.ssh_host {
        let joined = cfg.timing_status_cmd.join(" ");
        Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                ssh_host,
                &joined,
            ])
            .output()
    } else {
        Command::new(&cfg.timing_status_cmd[0])
            .args(&cfg.timing_status_cmd[1..])
            .output()
    };
    let Ok(out) = out else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_fsq_timing_lease(&text)
}

pub fn parse_fsq_timing_lease(status_output: &str) -> bool {
    // fsq prints a line starting with `timing (` and includes "no lease" when idle.
    status_output
        .lines()
        .map(|l| l.trim_start().to_ascii_lowercase())
        .any(|l| l.starts_with("timing (") && !l.contains("no lease"))
}

#[cfg(test)]
mod tests {
    use super::parse_fsq_timing_lease;

    #[test]
    fn fsq_timing_lease_parser_ignores_header_and_detects_active_lease() {
        let idle = "\
timing (mmm): open until 08:00; share 0/60 min in the last hour; no lease; last: job 21748 ended
queued id needs slots wait prio rank name / reason (rank T<n>: n-th in the timing-lease queue)
";
        assert!(!parse_fsq_timing_lease(idle));

        let active = "\
timing (mmm): open until 08:00; share 12/60 min; lease held by job 22199 (remaining 4m)
";
        assert!(parse_fsq_timing_lease(active));
    }
}

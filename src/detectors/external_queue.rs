use crate::config::ExternalQueueConfig;
use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

/// OpenSSH connection-multiplexing flags for remote `fsq` inspection.
/// Uses a short deterministic ControlPath under `/tmp` with `%C` hash so the path
/// stays well under macOS's 104-byte Unix domain socket limit while SSH enforces 0600 UID ownership.
const SSH_MUX_ARGS: [&str; 10] = [
    "-o",
    "ControlMaster=auto",
    "-o",
    "ControlPath=/tmp/wsgc-ssh-%C",
    "-o",
    "ControlPersist=300",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=5",
];

const LEASES_TAIL_BYTES: u64 = 16_384;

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

    /// Ultra-fast (<0.5ms, zero SSH, zero subprocesses) early-exit check for an active local
    /// `fsq` timing lease across configured queues.
    ///
    /// Inspects ONLY local (`ssh_host.is_none()`) `fsq` queues via `<jobs_dir>/../state/leases.jsonl`
    /// and returns `Some(reason)` if a non-expired timing lease is currently active, else `None`.
    pub fn has_local_active_timing_lease(
        queues: &[crate::config::ExternalQueueConfig],
    ) -> Option<String> {
        for cfg in queues {
            if cfg.kind != "fsq" || cfg.ssh_host.is_some() {
                continue;
            }
            let Some(ref local_dir) = cfg.jobs_dir else {
                continue;
            };
            if check_local_fsq_timing_lease(local_dir, &[]) == Some(true) {
                return Some(format!(
                    "local fsq queue for host '{}' holds an active timing lease",
                    cfg.host_alias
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

    let (jobs_res, local_host_jobs) = if let Some(ref ssh_host) = cfg.ssh_host {
        let remote_dir = cfg.remote_jobs_dir.as_deref().unwrap_or("~/.fsq/jobs");
        (
            fetch_remote_fsq_jobs(ssh_host, remote_dir, &cfg.host_alias),
            Vec::new(),
        )
    } else if let Some(ref local_dir) = cfg.jobs_dir {
        match read_local_fsq_jobs(local_dir, &cfg.host_alias) {
            Ok((dirs, jobs)) => (Ok(dirs), jobs),
            Err(err) => (Err(err), Vec::new()),
        }
    } else {
        (
            Err("neither jobs_dir nor ssh_host configured".into()),
            Vec::new(),
        )
    };

    let timing_lease_active = check_timing_lease(cfg, &local_host_jobs);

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

fn job_matches_host(val: &serde_json::Value, host_alias: &str) -> bool {
    let job_host = val
        .get("host")
        .or_else(|| val.get("target_host"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    job_host.is_empty() || job_host == host_alias
}

#[allow(clippy::type_complexity)]
fn read_local_fsq_jobs(
    jobs_dir: &Path,
    host_alias: &str,
) -> Result<(Vec<(PathBuf, String)>, Vec<serde_json::Value>), String> {
    if !jobs_dir.is_dir() {
        return Err(format!(
            "fsq jobs_dir {} does not exist",
            jobs_dir.display()
        ));
    }
    let entries =
        std::fs::read_dir(jobs_dir).map_err(|e| format!("read {}: {}", jobs_dir.display(), e))?;
    let mut active = Vec::new();
    let mut host_jobs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw =
            std::fs::read_to_string(&p).map_err(|e| format!("read {}: {}", p.display(), e))?;
        let val: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("parse {}: {}", p.display(), e))?;
        if job_matches_host(&val, host_alias) {
            extract_fsq_job_dir(&val, host_alias, &mut active);
            host_jobs.push(val);
        }
    }
    Ok((active, host_jobs))
}

fn shell_single_quote(s: &str) -> Result<String, String> {
    if s.as_bytes().contains(&0) {
        return Err("remote_dir contains NUL byte".into());
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

fn build_remote_fsq_jobs_cmd(remote_dir: &str) -> Result<String, String> {
    let quoted = shell_single_quote(remote_dir)?;
    // Pure zero-Python POSIX `sh` reader wrapped in `sh -c` so remote zsh `NOMATCH`
    // cannot fail when 0 `*.json` files exist, and `if [ -f "$f" ]` keeps exit code 0.
    Ok(format!(
        "sh -c 'd=$1; case \"$d\" in \"~/\"*) d=\"$HOME/${{d#~/}}\" ;; \"~\") d=\"$HOME\" ;; esac; for f in \"$d\"/*.json; do if [ -f \"$f\" ]; then cat \"$f\" && printf \"\\n\"; fi; done' _ {}",
        quoted
    ))
}

fn parse_fsq_jobs_stream(
    bytes: &[u8],
    host_alias: &str,
) -> Result<Vec<(PathBuf, String)>, String> {
    let mut active = Vec::new();
    let stream = serde_json::Deserializer::from_slice(bytes).into_iter::<serde_json::Value>();
    for item in stream {
        let val = item.map_err(|e| format!("parse remote fsq JSON: {}", e))?;
        extract_fsq_job_dir(&val, host_alias, &mut active);
    }
    Ok(active)
}

fn fetch_remote_fsq_jobs(
    ssh_host: &str,
    remote_dir: &str,
    host_alias: &str,
) -> Result<Vec<(PathBuf, String)>, String> {
    // Read all JSON files in remote_jobs_dir in a single zero-Python multiplexed SSH round-trip.
    let remote_cmd = build_remote_fsq_jobs_cmd(remote_dir)?;
    let out = Command::new("ssh")
        .args(SSH_MUX_ARGS)
        .args([ssh_host, &remote_cmd])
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
    parse_fsq_jobs_stream(&out.stdout, host_alias)
}

fn extract_fsq_job_dir(
    val: &serde_json::Value,
    host_alias: &str,
    out: &mut Vec<(PathBuf, String)>,
) {
    if !job_matches_host(val, host_alias) {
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

#[derive(Deserialize)]
struct LeaseEventLine {
    #[serde(default)]
    ev: Option<String>,
    #[serde(default)]
    expires_at: Option<f64>,
}

fn unix_now_secs_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Fast local timing-lease check (<0.2ms, zero subprocesses) for local `fsq` pools:
/// 1. If any already-loaded active job for this host has `needs == "timing"` and
///    `status`/`state` in `("running", "draining")`, immediately returns `Some(true)`.
/// 2. Otherwise reads the last 16 KiB of `<jobs_dir>/../state/leases.jsonl` in reverse,
///    skipping `bulk_open` / `bulk_close` events, and returns `Some(true)` on the latest
///    `open` or `Some(false)` on the latest `close`.
/// 3. Returns `None` if `leases.jsonl` is missing, unreadable, empty, or has no parseable
///    `open`/`close` line (caller falls back to spawning `timing_status_cmd`).
pub fn check_local_fsq_timing_lease(
    jobs_dir: &Path,
    active_jobs: &[serde_json::Value],
) -> Option<bool> {
    for job in active_jobs {
        let needs_timing = job
            .get("needs")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("timing"));
        if !needs_timing {
            continue;
        }
        let state = job
            .get("status")
            .or_else(|| job.get("state"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if state.eq_ignore_ascii_case("running") || state.eq_ignore_ascii_case("draining") {
            return Some(true);
        }
    }

    let leases_path = jobs_dir.parent()?.join("state").join("leases.jsonl");
    let mut file = File::open(&leases_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let file_len = meta.len();
    if file_len == 0 {
        return None;
    }

    let offset = file_len.saturating_sub(LEASES_TAIL_BYTES);
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).ok()?;
    }
    let mut buf = Vec::with_capacity(file_len.min(LEASES_TAIL_BYTES) as usize);
    file.take(LEASES_TAIL_BYTES).read_to_end(&mut buf).ok()?;

    let raw = String::from_utf8_lossy(&buf);
    let tail = if offset > 0 {
        // Drop the potentially truncated first line when seeking mid-file.
        let idx = raw.find('\n')?;
        &raw[idx + 1..]
    } else {
        raw.as_ref()
    };

    for line in tail.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<LeaseEventLine>(trimmed) else {
            continue;
        };
        match parsed.ev.as_deref() {
            Some("open") => {
                if let Some(exp) = parsed.expires_at
                    && exp > 0.0
                    && exp <= unix_now_secs_f64()
                {
                    return Some(false);
                }
                return Some(true);
            }
            Some("close") => return Some(false),
            Some("bulk_open" | "bulk_close") => continue,
            _ => continue,
        }
    }

    None
}

fn check_timing_lease(cfg: &ExternalQueueConfig, local_host_jobs: &[serde_json::Value]) -> bool {
    if cfg.timing_status_cmd.is_empty() {
        return false;
    }
    if cfg.ssh_host.is_none()
        && let Some(ref local_dir) = cfg.jobs_dir
        && let Some(active) = check_local_fsq_timing_lease(local_dir, local_host_jobs)
    {
        return active;
    }

    let out = if let Some(ref ssh_host) = cfg.ssh_host {
        let joined = cfg.timing_status_cmd.join(" ");
        Command::new("ssh")
            .args(SSH_MUX_ARGS)
            .args([ssh_host, &joined])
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
    use super::{
        SSH_MUX_ARGS, build_remote_fsq_jobs_cmd, check_local_fsq_timing_lease,
        parse_fsq_jobs_stream, parse_fsq_timing_lease, shell_single_quote,
    };
    use serde_json::json;
    use std::path::PathBuf;
    use tempfile::TempDir;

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

    #[test]
    fn local_fsq_timing_lease_parses_open_close_skips_bulk_and_handles_missing() {
        let tmp = TempDir::new().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&jobs_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let leases = state_dir.join("leases.jsonl");

        // Missing file -> None fallback
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), None);

        // open -> Some(true)
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 21748, \"start\": 1798536276.64, \"strict\": false}\n",
        )
        .unwrap();
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), Some(true));

        // close -> Some(false)
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 21748, \"start\": 1.0, \"strict\": false}\n\
             {\"ev\": \"close\", \"job\": 21748, \"start\": 1.0, \"end\": 2.0, \"why\": \"done\"}\n",
        )
        .unwrap();
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), Some(false));

        // trailing bulk_open after close -> Some(false)
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 21748, \"start\": 1.0, \"strict\": false}\n\
             {\"ev\": \"close\", \"job\": 21748, \"start\": 1.0, \"end\": 2.0, \"why\": \"done\"}\n\
             {\"ev\": \"bulk_open\", \"start\": 3.0, \"jobs\": [21750, 21751]}\n",
        )
        .unwrap();
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), Some(false));

        // trailing bulk_close after open -> Some(true)
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 21749, \"start\": 1.0, \"strict\": false}\n\
             {\"ev\": \"bulk_close\", \"start\": 2.0, \"end\": 3.0, \"jobs\": [21750]}\n",
        )
        .unwrap();
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), Some(true));

        // Large file (> 16 KiB) seeks to tail cleanly
        let mut large = String::new();
        for i in 0..400 {
            large.push_str(&format!(
                "{{\"ev\": \"close\", \"job\": {}, \"start\": 1.0, \"end\": 2.0, \"why\": \"pad-padding-padding\"}}\n",
                i
            ));
        }
        large.push_str("{\"ev\": \"open\", \"job\": 99999, \"start\": 9.0, \"strict\": true}\n");
        assert!(large.len() > 16_384);
        std::fs::write(&leases, &large).unwrap();
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), Some(true));

        // Corrupt / only bulk events -> None fallback
        std::fs::write(
            &leases,
            "not valid json\n{\"ev\": \"bulk_open\", \"jobs\": [1]}\n",
        )
        .unwrap();
        assert_eq!(check_local_fsq_timing_lease(&jobs_dir, &[]), None);
    }

    #[test]
    fn local_fsq_timing_lease_active_timing_job_returns_true_immediately() {
        let tmp = TempDir::new().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&jobs_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            state_dir.join("leases.jsonl"),
            "{\"ev\": \"close\", \"job\": 1, \"start\": 1.0, \"end\": 2.0, \"why\": \"done\"}\n",
        )
        .unwrap();

        let running_timing = vec![json!({
            "id": 22001,
            "needs": "timing",
            "status": "running",
        })];
        assert_eq!(
            check_local_fsq_timing_lease(&jobs_dir, &running_timing),
            Some(true)
        );

        let draining_timing = vec![json!({
            "id": 22002,
            "needs": "timing",
            "state": "draining",
        })];
        assert_eq!(
            check_local_fsq_timing_lease(&jobs_dir, &draining_timing),
            Some(true)
        );

        let queued_timing = vec![json!({
            "id": 22003,
            "needs": "timing",
            "state": "queued",
        })];
        assert_eq!(
            check_local_fsq_timing_lease(&jobs_dir, &queued_timing),
            Some(false)
        );

        let running_private = vec![json!({
            "id": 22004,
            "needs": "private",
            "status": "running",
        })];
        assert_eq!(
            check_local_fsq_timing_lease(&jobs_dir, &running_private),
            Some(false)
        );
    }

    #[test]
    fn remote_ssh_uses_controlmaster_multiplexing_flags() {
        assert!(SSH_MUX_ARGS.contains(&"ControlMaster=auto"));
        assert!(SSH_MUX_ARGS.contains(&"ControlPath=/tmp/wsgc-ssh-%C"));
        assert!(SSH_MUX_ARGS.contains(&"ControlPersist=300"));
        assert!(SSH_MUX_ARGS.contains(&"BatchMode=yes"));
        assert!(SSH_MUX_ARGS.contains(&"ConnectTimeout=5"));
    }

    #[test]
    fn remote_fsq_stream_parser_handles_empty_concatenated_and_newline_delimited_json() {
        // 0 active jobs (empty or whitespace-only output)
        assert!(parse_fsq_jobs_stream(b"", "mmm").unwrap().is_empty());
        assert!(parse_fsq_jobs_stream(b"  \n\t\n", "mmm").unwrap().is_empty());

        // Multiple concatenated + newline-delimited + multi-line pretty-printed objects
        let stream = br#"{"id": 101, "host": "mmm", "dir": "/tmp/wsgc-fsq-a"}{"id": 102, "host": "other-host", "dir": "/tmp/wsgc-fsq-skip"}
{
  "id": 103,
  "target_host": "mmm",
  "work_dir": "/tmp/wsgc-fsq-b"
}
{"id": 104, "rdir": "/tmp/wsgc-fsq-c"}
"#;
        let parsed = parse_fsq_jobs_stream(stream, "mmm").unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].1, "fsq job 101");
        assert!(parsed[0].0.ends_with(PathBuf::from("wsgc-fsq-a")));
        assert_eq!(parsed[1].1, "fsq job 103");
        assert!(parsed[1].0.ends_with(PathBuf::from("wsgc-fsq-b")));
        assert_eq!(parsed[2].1, "fsq job 104");
        assert!(parsed[2].0.ends_with(PathBuf::from("wsgc-fsq-c")));

        // Malformed JSON fails closed
        assert!(parse_fsq_jobs_stream(b"{\"id\": 101}\n{broken", "mmm").is_err());

        // Zero-Python POSIX shell quoting & NUL rejection
        assert_eq!(shell_single_quote("~/.fsq/jobs").unwrap(), "'~/.fsq/jobs'");
        assert_eq!(
            shell_single_quote("/tmp/a'b").unwrap(),
            "'/tmp/a'\\''b'"
        );
        assert!(shell_single_quote("/tmp/bad\0dir").is_err());
        let cmd = build_remote_fsq_jobs_cmd("~/.fsq/jobs").unwrap();
        assert!(!cmd.contains("python3"));
        assert!(cmd.contains("'~/.fsq/jobs'"));
    }

    #[test]
    fn has_local_active_timing_lease_checks_local_fsq_only_without_ssh_or_subprocesses() {
        let tmp = TempDir::new().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&jobs_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let leases = state_dir.join("leases.jsonl");

        let make_cfg = |kind: &str, ssh: Option<&str>, jdir: Option<PathBuf>| {
            crate::config::ExternalQueueConfig {
                kind: kind.into(),
                host_alias: "mmm".into(),
                jobs_dir: jdir,
                ssh_host: ssh.map(ToOwned::to_owned),
                remote_jobs_dir: None,
                timing_status_cmd: vec!["nonexistent-fsq-cmd".into()],
                protected_roots: vec!["work".into()],
                min_idle_hours_between_jobs: 48,
                notify_thread_id: None,
            }
        };

        // Remote SSH queue with local jobs_dir set is still skipped (zero SSH).
        let remote_cfg = make_cfg("fsq", Some("unreachable.invalid"), Some(jobs_dir.clone()));
        let other_cfg = make_cfg("slurm", None, Some(jobs_dir.clone()));
        let local_cfg = make_cfg("fsq", None, Some(jobs_dir.clone()));

        // Missing leases.jsonl -> None (never spawns timing_status_cmd).
        assert!(
            super::ExternalQueuesSnapshot::has_local_active_timing_lease(std::slice::from_ref(
                &local_cfg
            ))
            .is_none()
        );

        // Open timing lease -> Some(reason) for local, None for remote/non-fsq.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55001, \"start\": 1798536276.0, \"strict\": false}\n",
        )
        .unwrap();
        assert!(
            super::ExternalQueuesSnapshot::has_local_active_timing_lease(&[
                remote_cfg.clone(),
                other_cfg.clone()
            ])
            .is_none()
        );
        let reason = super::ExternalQueuesSnapshot::has_local_active_timing_lease(&[
            remote_cfg,
            local_cfg.clone(),
        ])
        .expect("local active open timing lease must return Some");
        assert!(reason.contains("mmm"));
        assert!(reason.contains("timing lease"));

        // Explicitly expired open lease -> None.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55002, \"start\": 1.0, \"expires_at\": 100.0}\n",
        )
        .unwrap();
        assert!(
            super::ExternalQueuesSnapshot::has_local_active_timing_lease(std::slice::from_ref(
                &local_cfg
            ))
            .is_none()
        );

        // Future non-expired open lease -> Some.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55003, \"start\": 1.0, \"expires_at\": 9999999999.0}\n",
        )
        .unwrap();
        assert!(
            super::ExternalQueuesSnapshot::has_local_active_timing_lease(std::slice::from_ref(
                &local_cfg
            ))
            .is_some()
        );

        // Closed lease -> None.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55003, \"start\": 1.0}\n\
             {\"ev\": \"close\", \"job\": 55003, \"start\": 1.0, \"end\": 2.0, \"why\": \"done\"}\n",
        )
        .unwrap();
        assert!(super::ExternalQueuesSnapshot::has_local_active_timing_lease(&[local_cfg]).is_none());
    }
}

use crate::config::ExternalQueueConfig;
use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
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
const LOCAL_DONE_MAX_FILES: usize = 512;
const REMOTE_DONE_MAX_FILES: usize = 256;
const REMOTE_DONE_SENTINEL: &str = "---WSGC-FSQ-DONE---";
const LANE_ANCESTOR_DEPTH: usize = 5; // candidate itself + up to 4 ancestor levels

const REMOTE_DIR_KEYS: [&str; 4] = ["dir", "remote_dir", "work_dir", "rdir"];
const LOCAL_DIR_KEYS: [&str; 5] = ["dir", "remote_dir", "work_dir", "rdir", "cwd"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentDoneJob {
    pub last_ended_ts: i64,
    pub no_sync: bool,
    pub job_id: String,
    pub job_name: String,
}

#[derive(Debug, Clone)]
pub struct ExternalQueueSnapshot {
    pub name: String,
    pub protected_roots: Vec<String>,
    pub healthy: bool,
    pub detail: String,
    pub timing_lease_active: bool,
    pub active_dirs: Vec<(PathBuf, String)>,
    pub recent_done_dirs: BTreeMap<PathBuf, RecentDoneJob>,
    pub active_lane_prefixes: BTreeMap<String, String>,
    pub min_idle_hours_between_jobs: u64,
    pub no_sync_idle_hours: u64,
    pub protect_lane_siblings: bool,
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
        self.check_path_at(root_name, candidate, unix_now_secs_i64())
    }

    fn check_path_at(&self, root_name: &str, candidate: &Path, now_ts: i64) -> DetectorVerdict {
        let canon = canonicalize_best_effort(candidate);
        for q in &self.queues {
            // 1. Active timing lease vetoes all mutations on this host regardless of root.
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
            // 2. Unhealthy/unreachable queue fails closed.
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
            // 3. Direct overlap with active/queued job directory.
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
            // 4. Active lane-prefix sibling protection (e.g. fs-rustapi130 protects fs-rustapi130-base).
            if q.protect_lane_siblings && !q.active_lane_prefixes.is_empty() {
                for anc in canon.ancestors().take(LANE_ANCESTOR_DEPTH) {
                    if let Some(prefix) = extract_lane_prefix(anc)
                        && let Some(job_desc) = q.active_lane_prefixes.get(&prefix)
                    {
                        let job_label = job_desc.strip_prefix("fsq job ").unwrap_or(job_desc);
                        return DetectorVerdict {
                            detector: format!("external_queue:{}", q.name),
                            state: ActivityState::Active,
                            reason: format!(
                                "active fsq lane '{}' (job {}) protects sibling workspace {}",
                                prefix,
                                job_label,
                                anc.display()
                            ),
                        };
                    }
                }
            }
            // 5. Recent `done/*.json` history cooldown (`--no-sync` extended + between-job).
            for (dir, info) in &q.recent_done_dirs {
                if !paths_overlap(&canon, dir) {
                    continue;
                }
                let age_hours = now_ts.saturating_sub(info.last_ended_ts).max(0) as f64 / 3600.0;
                let job_label = if info.job_name.is_empty() {
                    info.job_id.clone()
                } else {
                    format!("{} ({})", info.job_id, info.job_name)
                };
                if info.no_sync && age_hours < q.no_sync_idle_hours as f64 {
                    return DetectorVerdict {
                        detector: format!("external_queue:{}", q.name),
                        state: ActivityState::Active,
                        reason: format!(
                            "fsq --no-sync workspace recently used by job {} ({:.1}h ago < {}h no_sync cooldown)",
                            job_label, age_hours, q.no_sync_idle_hours
                        ),
                    };
                } else if age_hours < q.min_idle_hours_between_jobs as f64 {
                    return DetectorVerdict {
                        detector: format!("external_queue:{}", q.name),
                        state: ActivityState::Active,
                        reason: format!(
                            "fsq job {} finished {:.1}h ago (< {}h between-job cooldown)",
                            job_label, age_hours, q.min_idle_hours_between_jobs
                        ),
                    };
                }
            }
        }

        // 6. Otherwise Idle.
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

/// Canonicalize `path` if it exists; otherwise canonicalize its deepest existing ancestor
/// and re-join the remaining relative components. This ensures non-existent leaves under
/// symlinked prefixes (e.g. `~/dev -> /Volumes/Dev` or macOS `/var -> /private/var`) still
/// normalize to the same canonical prefix as existing directories.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut suffix: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name);
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon) = std::fs::canonicalize(parent) {
            for comp in suffix.into_iter().rev() {
                canon.push(comp);
            }
            return canon;
        }
        cur = parent;
    }
    canonical_or_raw(path)
}

/// Resolve an `fsq` job directory path (`rdir`, `dir`, `remote_dir`, `work_dir`, `cwd`):
/// - `~` or `~/...`: expanded via `home_override` or `$HOME`.
/// - Absolute paths: returned as-is.
/// - Relative paths (e.g. `fsq`'s `"rdir": "dev/projects/spice-work.noindex/fs-relm58-web"`):
///   joined onto `home_override` or `$HOME` so non-interactive daemons (`cwd = /`) still resolve
///   them against `$HOME` before `canonical_or_raw` follows symlinks like `~/dev -> /Volumes/Dev`.
pub fn resolve_fsq_dir(raw: &str, home_override: Option<&Path>) -> PathBuf {
    if raw.is_empty() {
        return PathBuf::new();
    }
    let home = || {
        home_override.map(Path::to_path_buf).or_else(|| {
            std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(PathBuf::from)
        })
    };

    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(h) = home() {
            return h.join(rest);
        }
        return PathBuf::from(raw);
    }
    if raw == "~" {
        if let Some(h) = home() {
            return h;
        }
        return PathBuf::from(raw);
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(h) = home() {
        let trimmed = raw.strip_prefix("./").unwrap_or(raw);
        h.join(trimmed)
    } else {
        p.to_path_buf()
    }
}

/// Extract a normalized lane prefix (`"fs-<token>"`, lowercased) from a worker directory basename
/// such as `fs-rustapi130`, `fs-rustapi130-base`, `fs-core120-a`, or `fs-relm58-web`.
///
/// Requires the basename to start with `"fs-"` (case-insensitive) and the second hyphen-separated
/// token to be non-empty and either contain at least one ASCII digit or have length >= 4.
pub fn extract_lane_prefix(dir: &Path) -> Option<String> {
    let name = dir.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix("fs-")?;
    let token = rest.split('-').next()?;
    if token.is_empty() {
        return None;
    }
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    if !has_digit && token.len() < 4 {
        return None;
    }
    Some(format!("fs-{}", token))
}

fn build_active_lane_prefixes(
    active_dirs: &[(PathBuf, String)],
    protect_lane_siblings: bool,
) -> BTreeMap<String, String> {
    let mut prefixes = BTreeMap::new();
    if !protect_lane_siblings {
        return prefixes;
    }
    for (dir, job_desc) in active_dirs {
        for anc in dir.ancestors().take(LANE_ANCESTOR_DEPTH) {
            if let Some(prefix) = extract_lane_prefix(anc) {
                prefixes.entry(prefix).or_insert_with(|| job_desc.clone());
                break;
            }
        }
    }
    prefixes
}

fn compute_done_lookback_secs(cfg: &ExternalQueueConfig) -> u64 {
    cfg.min_idle_hours_between_jobs
        .max(cfg.no_sync_idle_hours)
        .max(48)
        .saturating_mul(3600)
        .saturating_add(86_400)
}

fn derive_local_done_dir(cfg: &ExternalQueueConfig) -> Option<PathBuf> {
    if let Some(ref d) = cfg.done_dir {
        return Some(d.clone());
    }
    cfg.jobs_dir
        .as_ref()
        .and_then(|j| j.parent().map(|p| p.join("done")))
}

fn derive_remote_done_dir(cfg: &ExternalQueueConfig, remote_jobs_dir: &str) -> String {
    if let Some(ref d) = cfg.remote_done_dir {
        return d.clone();
    }
    let trimmed = remote_jobs_dir.trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/jobs") {
        format!("{}/done", prefix)
    } else {
        "~/.fsq/done".to_string()
    }
}

struct ParseCtx<'a> {
    host_alias: &'a str,
    include_cwd: bool,
    now_ts: i64,
    no_sync_idle_hours: u64,
    home_override: Option<&'a Path>,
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
            recent_done_dirs: BTreeMap::new(),
            active_lane_prefixes: BTreeMap::new(),
            min_idle_hours_between_jobs: cfg.min_idle_hours_between_jobs,
            no_sync_idle_hours: cfg.no_sync_idle_hours,
            protect_lane_siblings: cfg.protect_lane_siblings,
        };
    }

    let lookback_secs = compute_done_lookback_secs(cfg);
    let (state_res, local_host_jobs) = if let Some(ref ssh_host) = cfg.ssh_host {
        let remote_jobs_dir = cfg.remote_jobs_dir.as_deref().unwrap_or("~/.fsq/jobs");
        let remote_done_dir = derive_remote_done_dir(cfg, remote_jobs_dir);
        let lookback_days = lookback_secs.div_ceil(86_400).max(1);
        (
            fetch_remote_fsq_state(
                ssh_host,
                remote_jobs_dir,
                &remote_done_dir,
                &cfg.host_alias,
                lookback_days,
                cfg.no_sync_idle_hours,
            ),
            Vec::new(),
        )
    } else if let Some(ref local_dir) = cfg.jobs_dir {
        match read_local_fsq_jobs(local_dir, &cfg.host_alias, true, None) {
            Ok((dirs, jobs)) => {
                let done_res = if let Some(done_dir) = derive_local_done_dir(cfg) {
                    read_local_fsq_done(
                        &done_dir,
                        &cfg.host_alias,
                        lookback_secs,
                        true,
                        cfg.no_sync_idle_hours,
                    )
                } else {
                    Ok(BTreeMap::new())
                };
                match done_res {
                    Ok(recent_done) => (Ok((dirs, recent_done)), jobs),
                    Err(err) => (Err(err), jobs),
                }
            }
            Err(err) => (Err(err), Vec::new()),
        }
    } else {
        (
            Err("neither jobs_dir nor ssh_host configured".into()),
            Vec::new(),
        )
    };

    let timing_lease_active = check_timing_lease(cfg, &local_host_jobs);

    match state_res {
        Ok((active_dirs, recent_done_dirs)) => {
            let active_lane_prefixes =
                build_active_lane_prefixes(&active_dirs, cfg.protect_lane_siblings);
            ExternalQueueSnapshot {
                name: name.to_string(),
                protected_roots: cfg.protected_roots.clone(),
                healthy: true,
                detail: format!(
                    "{} active/queued job dir(s), {} recent done dir(s), {} active lane(s) for host '{}', timing_lease={}",
                    active_dirs.len(),
                    recent_done_dirs.len(),
                    active_lane_prefixes.len(),
                    cfg.host_alias,
                    timing_lease_active
                ),
                timing_lease_active,
                active_dirs,
                recent_done_dirs,
                active_lane_prefixes,
                min_idle_hours_between_jobs: cfg.min_idle_hours_between_jobs,
                no_sync_idle_hours: cfg.no_sync_idle_hours,
                protect_lane_siblings: cfg.protect_lane_siblings,
            }
        }
        Err(err) => ExternalQueueSnapshot {
            name: name.to_string(),
            protected_roots: cfg.protected_roots.clone(),
            healthy: false,
            detail: err,
            timing_lease_active,
            active_dirs: Vec::new(),
            recent_done_dirs: BTreeMap::new(),
            active_lane_prefixes: BTreeMap::new(),
            min_idle_hours_between_jobs: cfg.min_idle_hours_between_jobs,
            no_sync_idle_hours: cfg.no_sync_idle_hours,
            protect_lane_siblings: cfg.protect_lane_siblings,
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
    include_cwd: bool,
    home_override: Option<&Path>,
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
            extract_fsq_job_dir(&val, host_alias, include_cwd, home_override, &mut active);
            host_jobs.push(val);
        }
    }
    Ok((active, host_jobs))
}

#[cfg(target_os = "macos")]
fn try_fast_list_recent_done(done_dir: &Path, cutoff_ts: i64) -> Option<Vec<(i64, PathBuf)>> {
    let scan_dir = canonical_or_raw(done_dir);
    let entries = crate::fs::fast_list_dir_entries(&scan_dir).ok()?;
    let mut out = Vec::new();
    for entry in entries {
        if entry.file_type == crate::fs::FastFileType::File
            && entry.name.ends_with(".json")
            && entry.mtime_secs >= cutoff_ts
        {
            out.push((entry.mtime_secs, done_dir.join(&entry.name)));
        }
    }
    Some(out)
}

#[cfg(not(target_os = "macos"))]
fn try_fast_list_recent_done(_done_dir: &Path, _cutoff_ts: i64) -> Option<Vec<(i64, PathBuf)>> {
    None
}

fn list_recent_done_files(
    done_dir: &Path,
    cutoff_ts: i64,
    max_files: usize,
) -> Result<Vec<(i64, PathBuf)>, String> {
    let mut candidates = match try_fast_list_recent_done(done_dir, cutoff_ts) {
        Some(fast) => fast,
        None => {
            let entries = std::fs::read_dir(done_dir)
                .map_err(|e| format!("read {}: {}", done_dir.display(), e))?;
            let mut out = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let mtime_secs = meta.mtime();
                if mtime_secs >= cutoff_ts {
                    out.push((mtime_secs, path));
                }
            }
            out
        }
    };

    if candidates.len() > max_files {
        candidates.select_nth_unstable_by(max_files, |a, b| b.0.cmp(&a.0));
        candidates.truncate(max_files);
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    Ok(candidates)
}

fn read_local_fsq_done(
    done_dir: &Path,
    host_alias: &str,
    lookback_secs: u64,
    is_local_host: bool,
    no_sync_idle_hours: u64,
) -> Result<BTreeMap<PathBuf, RecentDoneJob>, String> {
    let ctx = ParseCtx {
        host_alias,
        include_cwd: is_local_host,
        now_ts: unix_now_secs_i64(),
        no_sync_idle_hours,
        home_override: None,
    };
    read_local_fsq_done_with_ctx(done_dir, lookback_secs, &ctx)
}

fn read_local_fsq_done_with_ctx(
    done_dir: &Path,
    lookback_secs: u64,
    ctx: &ParseCtx<'_>,
) -> Result<BTreeMap<PathBuf, RecentDoneJob>, String> {
    if !done_dir.is_dir() {
        return Ok(BTreeMap::new());
    }
    let lookback_i64 = i64::try_from(lookback_secs).unwrap_or(i64::MAX);
    let cutoff_ts = ctx.now_ts.saturating_sub(lookback_i64);
    let files = list_recent_done_files(done_dir, cutoff_ts, LOCAL_DONE_MAX_FILES)?;

    let mut recent_done = BTreeMap::new();
    for (file_mtime, path) in files {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        record_fsq_done_job(&val, ctx, Some(file_mtime), &mut recent_done);
    }
    Ok(recent_done)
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

fn build_remote_fsq_state_cmd(
    remote_jobs_dir: &str,
    remote_done_dir: &str,
    lookback_days: u64,
) -> Result<String, String> {
    let quoted_jobs = shell_single_quote(remote_jobs_dir)?;
    let quoted_done = shell_single_quote(remote_done_dir)?;
    let days = lookback_days.max(1);
    // Pure zero-Python POSIX `sh` reader wrapped in `sh -c` so remote zsh `NOMATCH`
    // cannot fail when 0 `*.json` files exist. Missing `jobs_dir` exits non-zero (fail-closed);
    // missing `done_dir` or 0 matching done files still exits 0 cleanly.
    // NOTE: quote `"~/"` inside `${jd#"~/"}` because macOS `/bin/sh` (bash 3.2 POSIX mode)
    // otherwise tilde-expands unquoted `~/` inside `${var#pattern}`!
    Ok(format!(
        "sh -c 'jd=$1; dd=$2; days=$3; \
         case \"$jd\" in \"~/\"*) jd=\"$HOME/${{jd#\"~/\"}}\" ;; \"~\") jd=\"$HOME\" ;; esac; \
         case \"$dd\" in \"~/\"*) dd=\"$HOME/${{dd#\"~/\"}}\" ;; \"~\") dd=\"$HOME\" ;; esac; \
         if [ ! -d \"$jd\" ]; then echo \"missing remote fsq jobs_dir: $jd\" >&2; exit 2; fi; \
         for f in \"$jd\"/*.json; do if [ -f \"$f\" ]; then cat \"$f\" && printf \"\\n\"; fi; done; \
         printf \"\\n{sentinel}\\n\"; \
         if [ -d \"$dd\" ]; then \
           find \"$dd/.\" -maxdepth 1 -type f -name \"*.json\" -mtime -\"$days\" -exec ls -1t -- {{}} + 2>/dev/null \
           | head -n {max_done} \
           | while IFS= read -r f; do if [ -f \"$f\" ]; then cat \"$f\" 2>/dev/null && printf \"\\n\"; fi; done; \
         fi; \
         true' _ {quoted_jobs} {quoted_done} {days}",
        sentinel = REMOTE_DONE_SENTINEL,
        max_done = REMOTE_DONE_MAX_FILES,
        quoted_jobs = quoted_jobs,
        quoted_done = quoted_done,
        days = days,
    ))
}

fn split_remote_fsq_stream(bytes: &[u8]) -> (&[u8], &[u8]) {
    let sentinel = REMOTE_DONE_SENTINEL.as_bytes();
    let mut line_start = 0usize;
    while line_start <= bytes.len() {
        let rel_end = bytes[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(bytes.len() - line_start);
        let line_end = line_start + rel_end;
        let line = bytes[line_start..line_end]
            .strip_suffix(b"\r")
            .unwrap_or(&bytes[line_start..line_end]);
        if line == sentinel {
            let jobs_part = &bytes[..line_start];
            let done_start = if line_end < bytes.len() {
                line_end + 1
            } else {
                bytes.len()
            };
            return (jobs_part, &bytes[done_start..]);
        }
        if line_end == bytes.len() {
            break;
        }
        line_start = line_end + 1;
    }
    (bytes, b"")
}

fn parse_fsq_jobs_stream_with_ctx(
    bytes: &[u8],
    ctx: &ParseCtx<'_>,
) -> Result<Vec<(PathBuf, String)>, String> {
    let mut active = Vec::new();
    let stream = serde_json::Deserializer::from_slice(bytes).into_iter::<serde_json::Value>();
    for item in stream {
        let val = item.map_err(|e| format!("parse remote fsq JSON: {}", e))?;
        extract_fsq_job_dir(
            &val,
            ctx.host_alias,
            ctx.include_cwd,
            ctx.home_override,
            &mut active,
        );
    }
    Ok(active)
}

#[allow(clippy::type_complexity)]
fn parse_remote_fsq_state_stream_with_ctx(
    bytes: &[u8],
    ctx: &ParseCtx<'_>,
) -> Result<(Vec<(PathBuf, String)>, BTreeMap<PathBuf, RecentDoneJob>), String> {
    let (jobs_bytes, done_bytes) = split_remote_fsq_stream(bytes);
    let active_dirs = parse_fsq_jobs_stream_with_ctx(jobs_bytes, ctx)?;
    let mut recent_done = BTreeMap::new();
    let stream = serde_json::Deserializer::from_slice(done_bytes).into_iter::<serde_json::Value>();
    for item in stream {
        let Ok(val) = item else {
            break;
        };
        record_fsq_done_job(&val, ctx, None, &mut recent_done);
    }
    Ok((active_dirs, recent_done))
}

#[allow(clippy::type_complexity)]
fn fetch_remote_fsq_state(
    ssh_host: &str,
    remote_jobs_dir: &str,
    remote_done_dir: &str,
    host_alias: &str,
    lookback_days: u64,
    no_sync_idle_hours: u64,
) -> Result<(Vec<(PathBuf, String)>, BTreeMap<PathBuf, RecentDoneJob>), String> {
    // Read both remote `jobs/*.json` and recent `done/*.json` in ONE multiplexed SSH round-trip.
    let remote_cmd = build_remote_fsq_state_cmd(remote_jobs_dir, remote_done_dir, lookback_days)?;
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
    let ctx = ParseCtx {
        host_alias,
        include_cwd: false, // remote SSH job's `cwd` is the submitting host's dir, not this worker's
        now_ts: unix_now_secs_i64(),
        no_sync_idle_hours,
        home_override: None,
    };
    parse_remote_fsq_state_stream_with_ctx(&out.stdout, &ctx)
}

fn extract_job_id(val: &serde_json::Value) -> String {
    match val.get("id") {
        Some(serde_json::Value::String(s)) if !s.is_empty() => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(v) if !v.is_null() => v.to_string(),
        _ => "unknown".into(),
    }
}

fn extract_fsq_job_paths(
    val: &serde_json::Value,
    include_cwd: bool,
    home_override: Option<&Path>,
) -> Vec<PathBuf> {
    let keys: &[&str] = if include_cwd {
        &LOCAL_DIR_KEYS
    } else {
        &REMOTE_DIR_KEYS
    };
    let mut dirs = Vec::new();
    for key in keys {
        if let Some(d) = val.get(*key).and_then(|v| v.as_str())
            && !d.is_empty()
        {
            let resolved = resolve_fsq_dir(d, home_override);
            if resolved.as_os_str().is_empty() {
                continue;
            }
            let canon = canonicalize_best_effort(&resolved);
            if !dirs.contains(&canon) {
                dirs.push(canon);
            }
        }
    }
    dirs
}

fn extract_fsq_job_dir(
    val: &serde_json::Value,
    host_alias: &str,
    include_cwd: bool,
    home_override: Option<&Path>,
    out: &mut Vec<(PathBuf, String)>,
) {
    if !job_matches_host(val, host_alias) {
        return;
    }
    let job_id = extract_job_id(val);
    let label = format!("fsq job {}", job_id);
    for dir in extract_fsq_job_paths(val, include_cwd, home_override) {
        out.push((dir, label.clone()));
    }
}

fn json_unix_ts_secs(v: &serde_json::Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return (i > 0).then_some(i);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f > 0.0
    {
        return Some(f.floor() as i64);
    }
    None
}

fn extract_done_ended_ts(val: &serde_json::Value, fallback_mtime: Option<i64>) -> Option<i64> {
    val.get("ended")
        .and_then(json_unix_ts_secs)
        .or_else(|| val.get("cmd_ended").and_then(json_unix_ts_secs))
        .or_else(|| fallback_mtime.filter(|&ts| ts > 0))
}

fn string_has_no_sync_flag(s: &str) -> bool {
    s.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '&' | '|' | '(' | ')' | '`')
    })
    .any(|tok| tok == "--no-sync" || tok.starts_with("--no-sync="))
}

fn detect_no_sync(val: &serde_json::Value) -> bool {
    if val
        .get("no_sync")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(args) = val.get("args") {
        match args {
            serde_json::Value::Array(arr) => {
                if arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .any(string_has_no_sync_flag)
                {
                    return true;
                }
            }
            serde_json::Value::String(s) => {
                if string_has_no_sync_flag(s) {
                    return true;
                }
            }
            _ => {}
        }
    }
    if let Some(script) = val.get("script").and_then(|v| v.as_str())
        && string_has_no_sync_flag(script)
    {
        return true;
    }
    false
}

fn is_within_no_sync_window(ended_ts: i64, now_ts: i64, no_sync_idle_hours: u64) -> bool {
    if no_sync_idle_hours == 0 {
        return false;
    }
    let window_secs = i64::try_from(no_sync_idle_hours.saturating_mul(3600)).unwrap_or(i64::MAX);
    let age_secs = now_ts.saturating_sub(ended_ts).max(0);
    age_secs < window_secs
}

fn record_fsq_done_job(
    val: &serde_json::Value,
    ctx: &ParseCtx<'_>,
    fallback_mtime: Option<i64>,
    out: &mut BTreeMap<PathBuf, RecentDoneJob>,
) {
    if !job_matches_host(val, ctx.host_alias) {
        return;
    }
    let Some(ended_ts) = extract_done_ended_ts(val, fallback_mtime) else {
        return;
    };
    let job_id = extract_job_id(val);
    let job_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let effective_no_sync =
        detect_no_sync(val) && is_within_no_sync_window(ended_ts, ctx.now_ts, ctx.no_sync_idle_hours);

    for dir in extract_fsq_job_paths(val, ctx.include_cwd, ctx.home_override) {
        match out.get_mut(&dir) {
            Some(existing) => {
                existing.no_sync |= effective_no_sync;
                if ended_ts > existing.last_ended_ts {
                    existing.last_ended_ts = ended_ts;
                    existing.job_id = job_id.clone();
                    existing.job_name = job_name.clone();
                }
            }
            None => {
                out.insert(
                    dir,
                    RecentDoneJob {
                        last_ended_ts: ended_ts,
                        no_sync: effective_no_sync,
                        job_id: job_id.clone(),
                        job_name: job_name.clone(),
                    },
                );
            }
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

fn unix_now_secs_i64() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
        ExternalQueueSnapshot, ExternalQueuesSnapshot, ParseCtx, REMOTE_DONE_SENTINEL,
        RecentDoneJob, SSH_MUX_ARGS, build_active_lane_prefixes, build_remote_fsq_state_cmd,
        check_local_fsq_timing_lease, derive_remote_done_dir, extract_lane_prefix,
        list_recent_done_files, parse_fsq_jobs_stream_with_ctx, parse_fsq_timing_lease,
        parse_remote_fsq_state_stream_with_ctx, read_local_fsq_done_with_ctx, read_local_fsq_jobs,
        resolve_fsq_dir, shell_single_quote, unix_now_secs_i64,
    };
    use crate::config::ExternalQueueConfig;
    use crate::detectors::{ActivityState, canonical_or_raw};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use tempfile::TempDir;

    fn make_fsq_cfg(
        host_alias: &str,
        ssh: Option<&str>,
        jobs_dir: Option<PathBuf>,
    ) -> ExternalQueueConfig {
        ExternalQueueConfig {
            kind: "fsq".into(),
            host_alias: host_alias.into(),
            jobs_dir,
            done_dir: None,
            ssh_host: ssh.map(ToOwned::to_owned),
            remote_jobs_dir: None,
            remote_done_dir: None,
            timing_status_cmd: Vec::new(),
            protected_roots: vec!["spice".into()],
            min_idle_hours_between_jobs: 48,
            no_sync_idle_hours: 168,
            protect_lane_siblings: true,
            notify_thread_id: None,
        }
    }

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
        let ctx = ParseCtx {
            host_alias: "mmm",
            include_cwd: false,
            now_ts: 1_800_000_000,
            no_sync_idle_hours: 168,
            home_override: None,
        };
        // 0 active jobs (empty or whitespace-only output)
        assert!(parse_fsq_jobs_stream_with_ctx(b"", &ctx).unwrap().is_empty());
        assert!(
            parse_fsq_jobs_stream_with_ctx(b"  \n\t\n", &ctx)
                .unwrap()
                .is_empty()
        );

        // Multiple concatenated + newline-delimited + multi-line pretty-printed objects
        let stream = br#"{"id": 101, "host": "mmm", "dir": "/tmp/wsgc-fsq-a"}{"id": 102, "host": "other-host", "dir": "/tmp/wsgc-fsq-skip"}
{
  "id": 103,
  "target_host": "mmm",
  "work_dir": "/tmp/wsgc-fsq-b"
}
{"id": 104, "rdir": "/tmp/wsgc-fsq-c"}
"#;
        let parsed = parse_fsq_jobs_stream_with_ctx(stream, &ctx).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].1, "fsq job 101");
        assert!(parsed[0].0.ends_with(PathBuf::from("wsgc-fsq-a")));
        assert_eq!(parsed[1].1, "fsq job 103");
        assert!(parsed[1].0.ends_with(PathBuf::from("wsgc-fsq-b")));
        assert_eq!(parsed[2].1, "fsq job 104");
        assert!(parsed[2].0.ends_with(PathBuf::from("wsgc-fsq-c")));

        // Malformed JSON fails closed
        assert!(parse_fsq_jobs_stream_with_ctx(b"{\"id\": 101}\n{broken", &ctx).is_err());

        // Zero-Python POSIX shell quoting & NUL rejection
        assert_eq!(shell_single_quote("~/.fsq/jobs").unwrap(), "'~/.fsq/jobs'");
        assert_eq!(shell_single_quote("/tmp/a'b").unwrap(), "'/tmp/a'\\''b'");
        assert!(shell_single_quote("/tmp/bad\0dir").is_err());

        let cmd = build_remote_fsq_state_cmd("~/.fsq/jobs", "~/.fsq/done", 8).unwrap();
        assert!(!cmd.contains("python3"));
        assert!(cmd.contains("'~/.fsq/jobs'"));
        assert!(cmd.contains("'~/.fsq/done'"));
        assert!(cmd.contains(REMOTE_DONE_SENTINEL));
        assert!(cmd.contains(" 8"));
    }

    #[test]
    fn has_local_active_timing_lease_checks_local_fsq_only_without_ssh_or_subprocesses() {
        let tmp = TempDir::new().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&jobs_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let leases = state_dir.join("leases.jsonl");

        let make_cfg = |kind: &str, ssh: Option<&str>, jdir: Option<PathBuf>| ExternalQueueConfig {
            kind: kind.into(),
            host_alias: "mmm".into(),
            jobs_dir: jdir,
            done_dir: None,
            ssh_host: ssh.map(ToOwned::to_owned),
            remote_jobs_dir: None,
            remote_done_dir: None,
            timing_status_cmd: vec!["nonexistent-fsq-cmd".into()],
            protected_roots: vec!["work".into()],
            min_idle_hours_between_jobs: 48,
            no_sync_idle_hours: 168,
            protect_lane_siblings: true,
            notify_thread_id: None,
        };

        // Remote SSH queue with local jobs_dir set is still skipped (zero SSH).
        let remote_cfg = make_cfg("fsq", Some("unreachable.invalid"), Some(jobs_dir.clone()));
        let other_cfg = make_cfg("slurm", None, Some(jobs_dir.clone()));
        let local_cfg = make_cfg("fsq", None, Some(jobs_dir.clone()));

        // Missing leases.jsonl -> None (never spawns timing_status_cmd).
        assert!(
            ExternalQueuesSnapshot::has_local_active_timing_lease(std::slice::from_ref(&local_cfg))
                .is_none()
        );

        // Open timing lease -> Some(reason) for local, None for remote/non-fsq.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55001, \"start\": 1798536276.0, \"strict\": false}\n",
        )
        .unwrap();
        assert!(
            ExternalQueuesSnapshot::has_local_active_timing_lease(&[
                remote_cfg.clone(),
                other_cfg.clone()
            ])
            .is_none()
        );
        let reason = ExternalQueuesSnapshot::has_local_active_timing_lease(&[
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
            ExternalQueuesSnapshot::has_local_active_timing_lease(std::slice::from_ref(&local_cfg))
                .is_none()
        );

        // Future non-expired open lease -> Some.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55003, \"start\": 1.0, \"expires_at\": 9999999999.0}\n",
        )
        .unwrap();
        assert!(
            ExternalQueuesSnapshot::has_local_active_timing_lease(std::slice::from_ref(&local_cfg))
                .is_some()
        );

        // Closed lease -> None.
        std::fs::write(
            &leases,
            "{\"ev\": \"open\", \"job\": 55003, \"start\": 1.0}\n\
             {\"ev\": \"close\", \"job\": 55003, \"start\": 1.0, \"end\": 2.0, \"why\": \"done\"}\n",
        )
        .unwrap();
        assert!(ExternalQueuesSnapshot::has_local_active_timing_lease(&[local_cfg]).is_none());
    }

    #[test]
    fn resolve_fsq_dir_handles_relative_rdir_tilde_absolute_and_home_symlink() {
        let fake_home = Path::new("/Users/moritz");
        assert_eq!(
            resolve_fsq_dir("dev/projects/spice-work.noindex/fs-relm58-web", Some(fake_home)),
            PathBuf::from("/Users/moritz/dev/projects/spice-work.noindex/fs-relm58-web")
        );
        assert_eq!(
            resolve_fsq_dir("./dev/projects/spice-work.noindex/fs-relm58-web", Some(fake_home)),
            PathBuf::from("/Users/moritz/dev/projects/spice-work.noindex/fs-relm58-web")
        );
        assert_eq!(
            resolve_fsq_dir("~/dev/projects/spice-work.noindex/fs-relm58-web", Some(fake_home)),
            PathBuf::from("/Users/moritz/dev/projects/spice-work.noindex/fs-relm58-web")
        );
        assert_eq!(resolve_fsq_dir("~", Some(fake_home)), PathBuf::from("/Users/moritz"));
        assert_eq!(
            resolve_fsq_dir("/Volumes/Dev/projects/spice-work.noindex/fs-relm58-web", Some(fake_home)),
            PathBuf::from("/Volumes/Dev/projects/spice-work.noindex/fs-relm58-web")
        );
        assert_eq!(resolve_fsq_dir("", Some(fake_home)), PathBuf::new());

        // Real symlink test: `$HOME/dev -> /real_vol/dev` canonicalizes relative `rdir`
        // to the same canonical target path as the volume root (both existing and not-yet-created).
        let tmp = TempDir::new().unwrap();
        let home_dir = tmp.path().join("home");
        let vol_dev = tmp.path().join("vol_dev");
        let worker_dir = vol_dev.join("projects/spice-work.noindex/fs-relm58-web");
        std::fs::create_dir_all(&home_dir).unwrap();
        std::fs::create_dir_all(&worker_dir).unwrap();
        std::os::unix::fs::symlink(&vol_dev, home_dir.join("dev")).unwrap();

        let resolved = resolve_fsq_dir(
            "dev/projects/spice-work.noindex/fs-relm58-web",
            Some(&home_dir),
        );
        assert_eq!(canonical_or_raw(&resolved), canonical_or_raw(&worker_dir));

        let uncreated_resolved = resolve_fsq_dir(
            "dev/projects/spice-work.noindex/fs-queued-future",
            Some(&home_dir),
        );
        assert_eq!(
            super::canonicalize_best_effort(&uncreated_resolved),
            canonical_or_raw(&vol_dev.join("projects/spice-work.noindex")).join("fs-queued-future")
        );
    }

    #[test]
    fn cwd_extracted_only_for_local_host_and_never_for_remote_ssh_host() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let rdir_abs = home.join("dev/projects/spice-work.noindex/fs-relm58-web");
        let submit_cwd = tmp.path().join("mmm-submit-worktree");
        std::fs::create_dir_all(&rdir_abs).unwrap();
        std::fs::create_dir_all(&submit_cwd).unwrap();

        let jobs_dir = tmp.path().join("jobs");
        let done_dir = tmp.path().join("done");
        std::fs::create_dir_all(&jobs_dir).unwrap();
        std::fs::create_dir_all(&done_dir).unwrap();

        let now = unix_now_secs_i64();
        let job_json = json!({
            "id": 24473,
            "name": "m6-dev140-web",
            "host": "m6",
            "rdir": "dev/projects/spice-work.noindex/fs-relm58-web",
            "cwd": submit_cwd.to_string_lossy(),
            "ended": (now - 3600) as f64,
            "no_sync": false
        });
        std::fs::write(jobs_dir.join("24473.json"), job_json.to_string()).unwrap();
        std::fs::write(done_dir.join("24473.json"), job_json.to_string()).unwrap();

        let canon_rdir = canonical_or_raw(&rdir_abs);
        let canon_cwd = canonical_or_raw(&submit_cwd);

        // Local host (`include_cwd = true`): extracts BOTH relative `rdir` and `cwd`.
        let (local_active, _) = read_local_fsq_jobs(&jobs_dir, "m6", true, Some(&home)).unwrap();
        let local_active_paths: Vec<PathBuf> = local_active.iter().map(|(p, _)| p.clone()).collect();
        assert!(local_active_paths.contains(&canon_rdir));
        assert!(local_active_paths.contains(&canon_cwd));

        let local_ctx = ParseCtx {
            host_alias: "m6",
            include_cwd: true,
            now_ts: now,
            no_sync_idle_hours: 168,
            home_override: Some(&home),
        };
        let local_done = read_local_fsq_done_with_ctx(&done_dir, 86_400 * 8, &local_ctx).unwrap();
        assert!(local_done.contains_key(&canon_rdir));
        assert!(local_done.contains_key(&canon_cwd));

        // Remote SSH host (`include_cwd = false`): extracts `rdir` ONLY, never `cwd`.
        let stream = format!("{}\n{}\n{}\n", job_json, REMOTE_DONE_SENTINEL, job_json);
        let remote_ctx = ParseCtx {
            host_alias: "m6",
            include_cwd: false,
            now_ts: now,
            no_sync_idle_hours: 168,
            home_override: Some(&home),
        };
        let (remote_active, remote_done) =
            parse_remote_fsq_state_stream_with_ctx(stream.as_bytes(), &remote_ctx).unwrap();
        let remote_active_paths: Vec<PathBuf> =
            remote_active.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(remote_active_paths, vec![canon_rdir.clone()]);
        assert!(!remote_active_paths.contains(&canon_cwd));
        assert!(remote_done.contains_key(&canon_rdir));
        assert!(!remote_done.contains_key(&canon_cwd));
    }

    #[test]
    fn extract_lane_prefix_matches_real_lanes_and_rejects_short_generic_names() {
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/fs-rustapi130")),
            Some("fs-rustapi130".into())
        );
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/fs-rustapi130-base")),
            Some("fs-rustapi130".into())
        );
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/FS-RustApi130-Lint")),
            Some("fs-rustapi130".into())
        );
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/fs-core120-a")),
            Some("fs-core120".into())
        );
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/fs-relm58-web")),
            Some("fs-relm58".into())
        );
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/fs-main-web")),
            Some("fs-main".into())
        );
        assert_eq!(
            extract_lane_prefix(Path::new("/vol/spice/fs-a2")),
            Some("fs-a2".into())
        );

        // Generic short tokens without digits must not over-match.
        assert_eq!(extract_lane_prefix(Path::new("/vol/spice/fs-a")), None);
        assert_eq!(extract_lane_prefix(Path::new("/vol/spice/fs-a-base")), None);
        assert_eq!(extract_lane_prefix(Path::new("/vol/spice/fs-dev-1")), None);
        assert_eq!(extract_lane_prefix(Path::new("/vol/spice/fs-")), None);
        assert_eq!(extract_lane_prefix(Path::new("/vol/spice/fs--foo")), None);
        assert_eq!(extract_lane_prefix(Path::new("/vol/spice/other-123")), None);
    }

    #[test]
    fn active_lane_prefix_protects_siblings_and_respects_config_flag() {
        let tmp = TempDir::new().unwrap();
        let active_lane = tmp.path().join("spice/fs-rustapi130");
        let sibling_deps = tmp.path().join("spice/fs-rustapi130-base/target/release/deps");
        let sibling_lint = tmp.path().join("spice/fs-rustapi130-lint");
        let other_target = tmp.path().join("spice/fs-other99/target");
        std::fs::create_dir_all(&active_lane).unwrap();
        std::fs::create_dir_all(&sibling_deps).unwrap();
        std::fs::create_dir_all(&sibling_lint).unwrap();
        std::fs::create_dir_all(&other_target).unwrap();

        let active_dirs = vec![(canonical_or_raw(&active_lane), "fsq job 24480".to_string())];
        let active_lane_prefixes = build_active_lane_prefixes(&active_dirs, true);
        assert_eq!(
            active_lane_prefixes.get("fs-rustapi130").map(String::as_str),
            Some("fsq job 24480")
        );

        let snap = ExternalQueuesSnapshot {
            queues: vec![ExternalQueueSnapshot {
                name: "fsq".into(),
                protected_roots: vec!["spice".into()],
                healthy: true,
                detail: "ok".into(),
                timing_lease_active: false,
                active_dirs: active_dirs.clone(),
                recent_done_dirs: BTreeMap::new(),
                active_lane_prefixes,
                min_idle_hours_between_jobs: 48,
                no_sync_idle_hours: 168,
                protect_lane_siblings: true,
            }],
        };

        // Sibling nested 3 levels deep (`deps` -> `release` -> `target` -> `fs-rustapi130-base`).
        let v_sib = snap.check_path("spice", &sibling_deps);
        assert_eq!(v_sib.state, ActivityState::Active);
        assert!(v_sib.reason.contains("active fsq lane 'fs-rustapi130'"));
        assert!(v_sib.reason.contains("job 24480"));
        assert!(v_sib.reason.contains("fs-rustapi130-base"));

        // Direct sibling dir.
        let v_lint = snap.check_path("spice", &sibling_lint);
        assert_eq!(v_lint.state, ActivityState::Active);
        assert!(v_lint.reason.contains("active fsq lane 'fs-rustapi130'"));

        // Different lane must remain Idle.
        let v_other = snap.check_path("spice", &other_target);
        assert_eq!(v_other.state, ActivityState::Idle);

        // Uncovered root is unaffected.
        let v_other_root = snap.check_path("projects", &sibling_deps);
        assert_eq!(v_other_root.state, ActivityState::Idle);

        // Disabling `protect_lane_siblings` allows cleaning sibling workspace.
        let snap_disabled = ExternalQueuesSnapshot {
            queues: vec![ExternalQueueSnapshot {
                name: "fsq".into(),
                protected_roots: vec!["spice".into()],
                healthy: true,
                detail: "ok".into(),
                timing_lease_active: false,
                active_dirs,
                recent_done_dirs: BTreeMap::new(),
                active_lane_prefixes: BTreeMap::new(),
                min_idle_hours_between_jobs: 48,
                no_sync_idle_hours: 168,
                protect_lane_siblings: false,
            }],
        };
        assert_eq!(
            snap_disabled.check_path("spice", &sibling_deps).state,
            ActivityState::Idle
        );
    }

    #[test]
    fn recent_done_cooldown_and_no_sync_extended_cooldown_blocking_and_expiry() {
        let tmp = TempDir::new().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        let done_dir = tmp.path().join("done");
        let ws_recent = tmp.path().join("spice/fs-recent1");
        let ws_expired = tmp.path().join("spice/fs-expired2");
        let ws_nosync = tmp.path().join("spice/fs-nosync3");
        let ws_nosync_expired = tmp.path().join("spice/fs-nosync4");
        let ws_merged = tmp.path().join("spice/fs-merged5");
        let ws_old_nosync_merged = tmp.path().join("spice/fs-oldnosync6");
        let ws_script_nosync = tmp.path().join("spice/fs-script7");
        for d in [
            &jobs_dir,
            &done_dir,
            &ws_recent,
            &ws_expired,
            &ws_nosync,
            &ws_nosync_expired,
            &ws_merged,
            &ws_old_nosync_merged,
            &ws_script_nosync,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let now = unix_now_secs_i64();
        let write_done = |fname: &str, val: serde_json::Value| {
            std::fs::write(done_dir.join(fname), val.to_string()).unwrap();
        };

        // 12h ago, normal -> blocked (< 48h)
        write_done(
            "1001.json",
            json!({
                "id": 1001,
                "name": "recent-job",
                "host": "m6",
                "rdir": ws_recent.to_string_lossy(),
                "ended": (now - 12 * 3600) as f64,
                "no_sync": false
            }),
        );
        // 50h ago, normal -> expired (>= 48h)
        write_done(
            "1002.json",
            json!({
                "id": 1002,
                "name": "expired-job",
                "host": "m6",
                "rdir": ws_expired.to_string_lossy(),
                "cmd_ended": (now - 50 * 3600) as f64,
                "no_sync": false
            }),
        );
        // 100h ago, `no_sync: true` -> blocked (< 168h even though > 48h!)
        write_done(
            "1003.json",
            json!({
                "id": 1003,
                "name": "nosync-job",
                "host": "m6",
                "rdir": ws_nosync.to_string_lossy(),
                "ended": (now - 100 * 3600) as f64,
                "no_sync": true
            }),
        );
        // 170h ago, `no_sync: true` -> expired (>= 168h)
        write_done(
            "1004.json",
            json!({
                "id": 1004,
                "name": "nosync-old",
                "host": "m6",
                "rdir": ws_nosync_expired.to_string_lossy(),
                "ended": (now - 170 * 3600) as f64,
                "no_sync": true
            }),
        );
        // Same dir: older job (100h ago, within 168h) had `no_sync: true`, newer job (50h ago) had `no_sync: false`.
        // OR-ing recent `no_sync` must keep it protected!
        write_done(
            "1005.json",
            json!({
                "id": 1005,
                "name": "merged-nosync",
                "host": "m6",
                "rdir": ws_merged.to_string_lossy(),
                "ended": (now - 100 * 3600) as f64,
                "no_sync": true
            }),
        );
        write_done(
            "1006.json",
            json!({
                "id": 1006,
                "name": "merged-normal",
                "host": "m6",
                "rdir": ws_merged.to_string_lossy(),
                "ended": (now - 50 * 3600) as f64,
                "no_sync": false
            }),
        );
        // Same dir: expired `no_sync: true` (200h ago, outside 168h) + normal job (50h ago, outside 48h).
        // Expired `no_sync` must NOT pollute the newer normal job!
        write_done(
            "1007.json",
            json!({
                "id": 1007,
                "name": "old-nosync",
                "host": "m6",
                "rdir": ws_old_nosync_merged.to_string_lossy(),
                "ended": (now - 200 * 3600) as f64,
                "no_sync": true
            }),
        );
        write_done(
            "1008.json",
            json!({
                "id": 1008,
                "name": "newer-normal",
                "host": "m6",
                "rdir": ws_old_nosync_merged.to_string_lossy(),
                "ended": (now - 50 * 3600) as f64,
                "no_sync": false
            }),
        );
        // `no_sync` detected via `--no-sync` in `script` / `args` even when `no_sync` bool omitted.
        write_done(
            "1009.json",
            json!({
                "id": 1009,
                "name": "script-nosync",
                "host": "m6",
                "rdir": ws_script_nosync.to_string_lossy(),
                "ended": (now - 90 * 3600) as f64,
                "script": "bash -c 'fsq submit --no-sync cargo test'"
            }),
        );
        // Missing `ended` and `cmd_ended` falls back to file mtime (just written -> recent -> blocked).
        let ws_mtime_fallback = tmp.path().join("spice/fs-mtime8");
        std::fs::create_dir_all(&ws_mtime_fallback).unwrap();
        write_done(
            "1010.json",
            json!({
                "id": 1010,
                "name": "mtime-fallback",
                "host": "m6",
                "rdir": ws_mtime_fallback.to_string_lossy(),
                "args": ["--host", "m6", "--no-sync"]
            }),
        );

        let mut cfg_map = BTreeMap::new();
        cfg_map.insert("fsq".into(), make_fsq_cfg("m6", None, Some(jobs_dir)));
        let snap = ExternalQueuesSnapshot::load_all(&cfg_map);
        assert!(snap.queues[0].healthy);

        // Recent normal job blocked (< 48h).
        let v_recent = snap.check_path_at("spice", &ws_recent.join("target"), now);
        assert_eq!(v_recent.state, ActivityState::Active);
        assert!(v_recent.reason.contains("1001"));
        assert!(v_recent.reason.contains("between-job cooldown"));

        // Expired normal job idle (>= 48h).
        let v_expired = snap.check_path_at("spice", &ws_expired.join("target"), now);
        assert_eq!(v_expired.state, ActivityState::Idle);

        // Recent --no-sync job blocked (< 168h).
        let v_nosync = snap.check_path_at("spice", &ws_nosync.join("target"), now);
        assert_eq!(v_nosync.state, ActivityState::Active);
        assert!(v_nosync.reason.contains("--no-sync"));
        assert!(v_nosync.reason.contains("1003"));
        assert!(v_nosync.reason.contains("168h no_sync cooldown"));

        // Expired --no-sync job idle (>= 168h).
        let v_nosync_exp = snap.check_path_at("spice", &ws_nosync_expired, now);
        assert_eq!(v_nosync_exp.state, ActivityState::Idle);

        // Merged dir with recent no_sync OR'd into newer normal job stays blocked.
        let v_merged = snap.check_path_at("spice", &ws_merged, now);
        assert_eq!(v_merged.state, ActivityState::Active);
        assert!(v_merged.reason.contains("--no-sync"));
        assert!(v_merged.reason.contains("1006"));

        // Merged dir with EXPIRED no_sync does NOT stay blocked.
        let v_old_merged = snap.check_path_at("spice", &ws_old_nosync_merged, now);
        assert_eq!(v_old_merged.state, ActivityState::Idle);

        // Script `--no-sync` fallback blocks.
        let v_script = snap.check_path_at("spice", &ws_script_nosync, now);
        assert_eq!(v_script.state, ActivityState::Active);
        assert!(v_script.reason.contains("--no-sync"));

        // Missing `ended`/`cmd_ended` falls back to file mtime and `args` `--no-sync` flag.
        let v_mtime = snap.check_path_at("spice", &ws_mtime_fallback, now);
        assert_eq!(v_mtime.state, ActivityState::Active);
        assert!(v_mtime.reason.contains("--no-sync"));
        assert!(v_mtime.reason.contains("1010"));
    }

    #[test]
    fn missing_done_dir_does_not_fail_closed_while_missing_jobs_dir_does() {
        let tmp = TempDir::new().unwrap();
        let jobs_dir = tmp.path().join("fsq/jobs");
        std::fs::create_dir_all(&jobs_dir).unwrap();
        // Deliberately do NOT create `tmp/fsq/done`.

        let mut cfg_map = BTreeMap::new();
        cfg_map.insert("fsq".into(), make_fsq_cfg("m6", None, Some(jobs_dir)));
        let snap = ExternalQueuesSnapshot::load_all(&cfg_map);
        assert!(snap.queues[0].healthy);
        assert!(snap.queues[0].recent_done_dirs.is_empty());
        assert_eq!(
            snap.check_path("spice", tmp.path()).state,
            ActivityState::Idle
        );

        // Missing `jobs_dir` must still fail closed (`Unknown`).
        cfg_map.get_mut("fsq").unwrap().jobs_dir = Some(tmp.path().join("nonexistent/jobs"));
        let broken = ExternalQueuesSnapshot::load_all(&cfg_map);
        assert!(!broken.queues[0].healthy);
        assert_eq!(
            broken.check_path("spice", tmp.path()).state,
            ActivityState::Unknown
        );
    }

    #[test]
    fn combined_remote_ssh_stream_parser_and_posix_shell_script_end_to_end() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let active_ws = home.join("dev/projects/spice-work.noindex/fs-rustapi130");
        let done_ws = home.join("dev/projects/spice-work.noindex/fs-relm58-web");
        let submit_cwd = tmp.path().join("mmm-cwd");
        let jobs_dir = tmp.path().join("remote-fsq/jobs");
        let done_dir = tmp.path().join("remote-fsq/done");
        for d in [&active_ws, &done_ws, &submit_cwd, &jobs_dir, &done_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let now = unix_now_secs_i64();
        std::fs::write(
            jobs_dir.join("24480.json"),
            serde_json::to_string_pretty(&json!({
                "id": 24480,
                "host": "m6",
                "rdir": "dev/projects/spice-work.noindex/fs-rustapi130",
                "cwd": submit_cwd.to_string_lossy()
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            done_dir.join("24473.json"),
            serde_json::to_string_pretty(&json!({
                "id": 24473,
                "name": "m6-dev140-web",
                "host": "m6",
                "rdir": "dev/projects/spice-work.noindex/fs-relm58-web",
                "cwd": submit_cwd.to_string_lossy(),
                "ended": (now - 80 * 3600) as f64,
                "no_sync": true
            }))
            .unwrap(),
        )
        .unwrap();
        // Different host in done/ must be ignored.
        std::fs::write(
            done_dir.join("24474.json"),
            json!({
                "id": 24474,
                "name": "hv-job",
                "host": "hv",
                "rdir": "dev/projects/spice-work.noindex/fs-other-hv",
                "ended": (now - 100) as f64,
                "no_sync": true
            })
            .to_string(),
        )
        .unwrap();

        // Execute the actual generated POSIX shell command locally via `sh -c`.
        let cmd = build_remote_fsq_state_cmd(
            &jobs_dir.to_string_lossy(),
            &done_dir.to_string_lossy(),
            8,
        )
        .unwrap();
        let out = Command::new("sh").args(["-c", &cmd]).output().unwrap();
        assert!(
            out.status.success(),
            "remote shell command failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let ctx = ParseCtx {
            host_alias: "m6",
            include_cwd: false,
            now_ts: now,
            no_sync_idle_hours: 168,
            home_override: Some(&home),
        };
        let (active_dirs, recent_done) =
            parse_remote_fsq_state_stream_with_ctx(&out.stdout, &ctx).unwrap();

        let canon_active = canonical_or_raw(&active_ws);
        let canon_done = canonical_or_raw(&done_ws);
        let canon_cwd = canonical_or_raw(&submit_cwd);

        assert_eq!(active_dirs.len(), 1);
        assert_eq!(active_dirs[0].0, canon_active);
        assert_eq!(active_dirs[0].1, "fsq job 24480");

        assert_eq!(recent_done.len(), 1);
        assert!(!recent_done.contains_key(&canon_cwd));
        let done_entry = recent_done.get(&canon_done).expect("done ws parsed");
        assert!(done_entry.no_sync);
        assert_eq!(done_entry.job_id, "24473");
        assert_eq!(done_entry.job_name, "m6-dev140-web");

        // Missing remote `done_dir` exits 0 cleanly.
        let cmd_no_done = build_remote_fsq_state_cmd(
            &jobs_dir.to_string_lossy(),
            &tmp.path().join("no-such-done").to_string_lossy(),
            8,
        )
        .unwrap();
        let out_no_done = Command::new("sh").args(["-c", &cmd_no_done]).output().unwrap();
        assert!(out_no_done.status.success());
        let (act2, done2) =
            parse_remote_fsq_state_stream_with_ctx(&out_no_done.stdout, &ctx).unwrap();
        assert_eq!(act2.len(), 1);
        assert!(done2.is_empty());

        // Missing remote `jobs_dir` exits non-zero (fail-closed).
        let cmd_no_jobs = build_remote_fsq_state_cmd(
            &tmp.path().join("no-such-jobs").to_string_lossy(),
            &done_dir.to_string_lossy(),
            8,
        )
        .unwrap();
        let out_no_jobs = Command::new("sh").args(["-c", &cmd_no_jobs]).output().unwrap();
        assert!(!out_no_jobs.status.success());

        // Malformed jobs JSON before sentinel still fails closed.
        let bad = format!("{{broken\n{}\n{{}}\n", REMOTE_DONE_SENTINEL);
        assert!(parse_remote_fsq_state_stream_with_ctx(bad.as_bytes(), &ctx).is_err());

        // Remote done_dir derivation helper.
        let mut cfg = make_fsq_cfg("m6", Some("mmm.local"), None);
        assert_eq!(derive_remote_done_dir(&cfg, "~/.fsq/jobs"), "~/.fsq/done");
        assert_eq!(
            derive_remote_done_dir(&cfg, "/srv/fsq/jobs/"),
            "/srv/fsq/done"
        );
        assert_eq!(
            derive_remote_done_dir(&cfg, "/custom/queue"),
            "~/.fsq/done"
        );
        cfg.remote_done_dir = Some("/explicit/done".into());
        assert_eq!(
            derive_remote_done_dir(&cfg, "~/.fsq/jobs"),
            "/explicit/done"
        );
    }

    #[test]
    fn check_path_enforces_exact_priority_order() {
        let now = 1_800_000_000i64;
        let dir_active = PathBuf::from("/vol/spice/fs-lane10");
        let dir_sibling = PathBuf::from("/vol/spice/fs-lane10-base");
        let mut recent_done_dirs = BTreeMap::new();
        recent_done_dirs.insert(
            dir_active.clone(),
            RecentDoneJob {
                last_ended_ts: now - 3600,
                no_sync: true,
                job_id: "900".into(),
                job_name: "done-on-active".into(),
            },
        );
        recent_done_dirs.insert(
            dir_sibling.clone(),
            RecentDoneJob {
                last_ended_ts: now - 3600,
                no_sync: true,
                job_id: "901".into(),
                job_name: "done-on-sibling".into(),
            },
        );

        let active_dirs = vec![(dir_active.clone(), "fsq job 999".into())];
        let active_lane_prefixes = build_active_lane_prefixes(&active_dirs, true);

        // 1. Timing lease takes priority even over unhealthy queue and non-protected roots.
        let lease_snap = ExternalQueuesSnapshot {
            queues: vec![ExternalQueueSnapshot {
                name: "fsq".into(),
                protected_roots: vec!["spice".into()],
                healthy: false,
                detail: "ssh failed".into(),
                timing_lease_active: true,
                active_dirs: active_dirs.clone(),
                recent_done_dirs: recent_done_dirs.clone(),
                active_lane_prefixes: active_lane_prefixes.clone(),
                min_idle_hours_between_jobs: 48,
                no_sync_idle_hours: 168,
                protect_lane_siblings: true,
            }],
        };
        let v1 = lease_snap.check_path_at("other_root", Path::new("/vol/other"), now);
        assert_eq!(v1.state, ActivityState::Active);
        assert!(v1.reason.contains("timing lease"));

        // 2. Unhealthy fails closed (`Unknown`) before checking active/done dirs.
        let mut unhealthy_snap = lease_snap.clone();
        unhealthy_snap.queues[0].timing_lease_active = false;
        let v2 = unhealthy_snap.check_path_at("spice", &dir_active, now);
        assert_eq!(v2.state, ActivityState::Unknown);

        // 3. Direct active_dirs beats active_lane_prefixes and recent_done_dirs.
        let mut healthy_snap = unhealthy_snap;
        healthy_snap.queues[0].healthy = true;
        let v3 = healthy_snap.check_path_at("spice", &dir_active, now);
        assert_eq!(v3.state, ActivityState::Active);
        assert!(v3.reason.contains("active/queued job"));

        // 4. Active lane-prefix sibling protection beats recent_done_dirs.
        let v4 = healthy_snap.check_path_at("spice", &dir_sibling, now);
        assert_eq!(v4.state, ActivityState::Active);
        assert!(v4.reason.contains("active fsq lane 'fs-lane10'"));
    }

    #[test]
    fn list_recent_done_files_filters_by_mtime_ignores_non_json_and_caps_count() {
        let tmp = TempDir::new().unwrap();
        let done_dir = tmp.path().join("done");
        std::fs::create_dir_all(done_dir.join("sub.json")).unwrap();
        std::fs::write(done_dir.join("notes.txt"), "not json").unwrap();

        // 4 old files backdated to 2020-01-01 (must be filtered out before reading).
        for i in 0..4 {
            let p = done_dir.join(format!("old_{}.json", i));
            std::fs::write(&p, "{corrupt json that should never be opened").unwrap();
            let status = Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&p)
                .status()
                .unwrap();
            assert!(status.success());
        }

        // 8 fresh files (cap = 5 must keep only 5).
        for i in 0..8 {
            let p = done_dir.join(format!("fresh_{:02}.json", i));
            std::fs::write(&p, format!("{{\"id\": {}}}", i)).unwrap();
        }

        let now = unix_now_secs_i64();
        let cutoff = now - 86_400;
        let files = list_recent_done_files(&done_dir, cutoff, 5).unwrap();
        assert_eq!(files.len(), 5);
        for (mtime, path) in &files {
            assert!(*mtime >= cutoff);
            let fname = path.file_name().unwrap().to_string_lossy();
            assert!(fname.starts_with("fresh_"), "unexpected file: {}", fname);
            assert!(fname.ends_with(".json"));
        }
        // Sorted newest-first.
        for pair in files.windows(2) {
            assert!(pair[0].0 >= pair[1].0);
        }
    }

    #[test]
    fn remote_fsq_state_cmd_expands_tilde_under_posix_sh() {
        let tmp = TempDir::new().unwrap();
        let jobs = tmp.path().join(".fsq/jobs");
        let done = tmp.path().join(".fsq/done");
        std::fs::create_dir_all(&jobs).unwrap();
        std::fs::create_dir_all(&done).unwrap();
        std::fs::write(
            jobs.join("1.json"),
            r#"{"id": 1, "host": "m6", "rdir": "dev/projects/spice-work.noindex/fs-tilde1"}"#,
        )
        .unwrap();
        std::fs::write(
            done.join("2.json"),
            r#"{"id": 2, "host": "m6", "rdir": "dev/projects/spice-work.noindex/fs-tilde2", "ended": 1798706700.0, "no_sync": true}"#,
        )
        .unwrap();

        let cmd = build_remote_fsq_state_cmd("~/.fsq/jobs", "~/.fsq/done", 7).unwrap();
        let out = Command::new("/bin/sh")
            .args(["-c", &cmd])
            .env("HOME", tmp.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "remote tilde cmd failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let ctx = ParseCtx {
            host_alias: "m6",
            include_cwd: false,
            now_ts: 1_798_707_000,
            no_sync_idle_hours: 168,
            home_override: Some(tmp.path()),
        };
        let (active, recent_done) =
            parse_remote_fsq_state_stream_with_ctx(&out.stdout, &ctx).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(recent_done.len(), 1);
    }
}

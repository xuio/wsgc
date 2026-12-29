use crate::config::Policy;
use crate::detectors::t3::T3Snapshot;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Snapshot of a single running process owned by the current user.
#[derive(Debug, Clone)]
pub struct ProcNode {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub args: String,
    pub cwd: Option<PathBuf>,
    pub write_bytes: u64,
    pub open_paths: Vec<PathBuf>,
}

/// Traced attribution from a heavy disk-writing process tree back to the responsible agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveWriterAlert {
    pub agent: String,
    pub thread_id: Option<String>,
    pub root_pid: u32,
    pub writer_pids: Vec<u32>,
    pub ancestor_chain: Vec<String>,
    pub target_path: PathBuf,
    pub delta_write_bytes: u64,
    pub total_write_bytes: u64,
    pub write_bytes_per_hour: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracedAgent {
    pub agent: String,
    pub thread_id: Option<String>,
    pub root_pid: u32,
    pub workspace_path: Option<PathBuf>,
    pub ancestor_chain: Vec<String>,
}

/// Sample all user-owned processes, diff disk `write_bytes` against the previous sample
/// stored in `provenance.sqlite` (`pid_io_samples`), trace heavy writers up their PPID chain
/// to the exact responsible AI agent / T3 thread, and aggregate descendant writes per agent.
pub fn sample_and_trace_writers(
    conn: &Connection,
    policy: &Policy,
    t3_snap: &T3Snapshot,
    now_ts: i64,
    min_delta_bytes: u64,
) -> Vec<LiveWriterAlert> {
    let mut procs = collect_user_processes();
    if procs.is_empty() {
        return Vec::new();
    }

    // Load previous PID I/O samples from SQLite.
    let mut prev: HashMap<u32, (String, u64, i64)> = HashMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT pid, comm, write_bytes, sampled_at FROM pid_io_samples")
        && let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.max(0) as u64,
                r.get::<_, i64>(3)?,
            ))
        })
    {
        for row in rows.flatten() {
            prev.insert(row.0, (row.1, row.2, row.3));
        }
    }

    // Compute delta_write_bytes per PID (guarding against PID reuse via `comm` match and monotonicity).
    let mut deltas: HashMap<u32, (u64, f64)> = HashMap::new();
    for (&pid, node) in &procs {
        if let Some((prev_comm, prev_bytes, prev_ts)) = prev.get(&pid)
            && prev_comm == &node.comm
            && node.write_bytes >= *prev_bytes
        {
            let delta = node.write_bytes - *prev_bytes;
            let dt_h = ((now_ts - *prev_ts).max(1) as f64) / 3600.0;
            if delta > 0 {
                deltas.insert(pid, (delta, (delta as f64) / dt_h));
            }
        }
    }

    // Refresh `pid_io_samples` atomically with current live processes.
    let _ = conn.execute("DELETE FROM pid_io_samples", []);
    if let Ok(mut ins) = conn.prepare(
        "INSERT OR REPLACE INTO pid_io_samples (pid, comm, write_bytes, sampled_at) VALUES (?1, ?2, ?3, ?4)",
    ) {
        for node in procs.values() {
            if node.write_bytes > 0 {
                let _ = ins.execute(params![
                    node.pid as i64,
                    node.comm,
                    node.write_bytes as i64,
                    now_ts
                ]);
            }
        }
    }

    // Only enrich CWD + open file targets for PIDs with meaningful writes (or their ancestors)
    // so normal runs incur zero `lsof` overhead on macOS.
    let interesting_floor = (min_delta_bytes / 8).max(16 * 1024 * 1024);
    let heavy_pids: Vec<u32> = deltas
        .iter()
        .filter(|(_, (d, _))| *d >= interesting_floor)
        .map(|(&pid, _)| pid)
        .collect();
    if heavy_pids.is_empty() {
        return Vec::new();
    }

    enrich_heavy_writers(&mut procs, &heavy_pids);

    let queue_notify_thread = policy
        .external_queues
        .values()
        .find_map(|q| q.notify_thread_id.clone());

    // Aggregate writes by traced responsible `(agent, thread_id, target_path)`.
    #[allow(clippy::type_complexity)]
    let mut grouped: BTreeMap<(String, Option<String>, PathBuf), LiveWriterAlert> = BTreeMap::new();

    for pid in heavy_pids {
        let Some((delta, rate)) = deltas.get(&pid).copied() else {
            continue;
        };
        let Some(node) = procs.get(&pid) else {
            continue;
        };
        let Some(traced) = trace_pid_to_agent(pid, &procs, t3_snap, queue_notify_thread.as_deref())
        else {
            continue;
        };

        let target = traced
            .workspace_path
            .clone()
            .or_else(|| pick_best_write_target(node))
            .or_else(|| node.cwd.clone())
            .unwrap_or_else(|| PathBuf::from("/"));

        let key = (traced.agent.clone(), traced.thread_id.clone(), target.clone());
        let entry = grouped.entry(key).or_insert_with(|| LiveWriterAlert {
            agent: traced.agent.clone(),
            thread_id: traced.thread_id.clone(),
            root_pid: traced.root_pid,
            writer_pids: Vec::new(),
            ancestor_chain: traced.ancestor_chain.clone(),
            target_path: target,
            delta_write_bytes: 0,
            total_write_bytes: 0,
            write_bytes_per_hour: 0.0,
        });
        entry.writer_pids.push(pid);
        entry.delta_write_bytes = entry.delta_write_bytes.saturating_add(delta);
        entry.total_write_bytes = entry.total_write_bytes.saturating_add(node.write_bytes);
        entry.write_bytes_per_hour += rate;
    }

    let mut alerts: Vec<LiveWriterAlert> = grouped
        .into_values()
        .filter(|a| a.delta_write_bytes >= min_delta_bytes)
        .collect();
    alerts.sort_by(|a, b| b.delta_write_bytes.cmp(&a.delta_write_bytes));
    alerts
}

/// Pure, testable process-tree tracer: walks `pid -> ppid -> ...` up to depth 16
/// and attributes disk writes back to the exact T3 thread, AI CLI agent, worker queue,
/// or SSH worker that spawned the writing subprocess.
pub fn trace_pid_to_agent(
    start_pid: u32,
    procs: &HashMap<u32, ProcNode>,
    t3_snap: &T3Snapshot,
    queue_notify_thread: Option<&str>,
) -> Option<TracedAgent> {
    let mut chain_nodes: Vec<&ProcNode> = Vec::new();
    let mut visited: HashSet<u32> = HashSet::new();
    let mut cur = start_pid;
    for _ in 0..16 {
        if cur <= 1 || !visited.insert(cur) {
            break;
        }
        let Some(n) = procs.get(&cur) else {
            break;
        };
        chain_nodes.push(n);
        if n.ppid == cur || n.ppid <= 1 {
            break;
        }
        cur = n.ppid;
    }
    if chain_nodes.is_empty() {
        return None;
    }

    let ancestor_chain: Vec<String> = chain_nodes.iter().map(|n| n.comm.clone()).collect();

    // 1. Highest precision: match any CWD or open write path in the chain against T3 v2 SQLite threads!
    for n in &chain_nodes {
        let mut candidate_paths: Vec<&Path> = Vec::new();
        if let Some(ref c) = n.cwd {
            candidate_paths.push(c.as_path());
        }
        for op in &n.open_paths {
            candidate_paths.push(op.as_path());
        }
        for p in candidate_paths {
            if let Some(t3_attr) = t3_snap.lookup_attribution(p) {
                return Some(TracedAgent {
                    agent: "t3_code".into(),
                    thread_id: Some(t3_attr.thread_id),
                    root_pid: n.pid,
                    workspace_path: Some(p.to_path_buf()),
                    ancestor_chain,
                });
            }
        }
    }

    // 2. Check for known AI worker queue paths (`spice-work.noindex`, `fastspice-port`, `fsq`, `bar02_fs_`, `cutter-ci`).
    for n in &chain_nodes {
        let hay = format!(
            "{} {} {}",
            n.args,
            n.cwd
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            n.open_paths
                .first()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        );
        if hay.contains("spice-work.noindex")
            || hay.contains("fastspice-port")
            || hay.contains("/fsq")
            || hay.contains("bar02_fs_")
            || hay.contains("cutter-ci")
            || hay.contains("padlane-ci")
            || n.comm.contains("fastspice")
        {
            return Some(TracedAgent {
                agent: "ai_worker_queue".into(),
                thread_id: queue_notify_thread.map(ToOwned::to_owned),
                root_pid: n.pid,
                workspace_path: pick_best_write_target(chain_nodes[0])
                    .or_else(|| n.cwd.clone()),
                ancestor_chain,
            });
        }
    }

    // 3. Check for known AI agent CLI/harness processes in the ancestor chain.
    for n in &chain_nodes {
        let lower_comm = n.comm.to_ascii_lowercase();
        let lower_args = n.args.to_ascii_lowercase();
        let detected = if lower_comm.contains("claude") || lower_args.contains("/claude") {
            Some("claude_code")
        } else if lower_comm.contains("codex") || lower_args.contains("/codex") {
            Some("codex")
        } else if lower_comm.contains("antigravity") || lower_args.contains("antigravity") {
            Some("antigravity")
        } else if lower_comm.contains("cursor") {
            Some("cursor")
        } else if lower_comm.contains("aider") {
            Some("aider")
        } else if lower_comm.contains("opencode") {
            Some("opencode")
        } else if lower_comm.contains("gemini") {
            Some("gemini_cli")
        } else if lower_comm == "t3" || lower_args.contains("/.t3/") {
            Some("t3_code")
        } else {
            None
        };
        if let Some(agent) = detected {
            return Some(TracedAgent {
                agent: agent.into(),
                thread_id: None,
                root_pid: n.pid,
                workspace_path: n
                    .cwd
                    .clone()
                    .or_else(|| pick_best_write_target(chain_nodes[0])),
                ancestor_chain,
            });
        }
    }

    // 4. SSH remote worker fallback.
    if chain_nodes
        .iter()
        .any(|n| n.comm.to_ascii_lowercase().contains("sshd"))
    {
        return Some(TracedAgent {
            agent: "ssh_worker".into(),
            thread_id: None,
            root_pid: chain_nodes[0].pid,
            workspace_path: pick_best_write_target(chain_nodes[0])
                .or_else(|| chain_nodes[0].cwd.clone()),
            ancestor_chain,
        });
    }

    // 5. Fallback: attribute to the writing process itself (`local_process:<comm>`) so heavy
    // non-agent polluters (e.g. runaway simulator) are still visible in `watch-writers`.
    Some(TracedAgent {
        agent: format!("process:{}", chain_nodes[0].comm),
        thread_id: None,
        root_pid: chain_nodes[0].pid,
        workspace_path: pick_best_write_target(chain_nodes[0])
            .or_else(|| chain_nodes[0].cwd.clone()),
        ancestor_chain,
    })
}

fn pick_best_write_target(node: &ProcNode) -> Option<PathBuf> {
    for p in &node.open_paths {
        let s = p.to_string_lossy();
        if s.starts_with("/dev")
            || s.starts_with("/proc")
            || s.starts_with("/System")
            || s.starts_with("/usr")
            || s.starts_with("/nix/store")
        {
            continue;
        }
        return p.parent().map(Path::to_path_buf).or_else(|| Some(p.clone()));
    }
    None
}

#[cfg(target_os = "linux")]
fn collect_user_processes() -> HashMap<u32, ProcNode> {
    use std::os::unix::fs::MetadataExt;
    let my_uid = unsafe { libc::geteuid() };
    let my_pid = std::process::id();
    let mut map = HashMap::new();

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let pdir = entry.path();
        let Ok(meta) = std::fs::metadata(&pdir) else {
            continue;
        };
        if meta.uid() != my_uid {
            continue;
        }
        let Ok(stat_raw) = std::fs::read_to_string(pdir.join("stat")) else {
            continue;
        };
        let Some((comm, ppid)) = parse_linux_proc_stat(&stat_raw) else {
            continue;
        };
        let args = std::fs::read(pdir.join("cmdline"))
            .map(|bytes| {
                let s = bytes
                    .into_iter()
                    .map(|b| if b == 0 { b' ' } else { b })
                    .collect::<Vec<u8>>();
                String::from_utf8_lossy(&s).trim().chars().take(512).collect()
            })
            .unwrap_or_default();
        let cwd = std::fs::read_link(pdir.join("cwd")).ok();
        let write_bytes = std::fs::read_to_string(pdir.join("io"))
            .ok()
            .and_then(|s| parse_linux_proc_io_write_bytes(&s))
            .unwrap_or(0);

        map.insert(
            pid,
            ProcNode {
                pid,
                ppid,
                comm,
                args,
                cwd,
                write_bytes,
                open_paths: Vec::new(),
            },
        );
    }

    map
}

#[cfg(target_os = "linux")]
fn enrich_heavy_writers(procs: &mut HashMap<u32, ProcNode>, heavy_pids: &[u32]) {
    for &pid in heavy_pids {
        let fd_dir = PathBuf::from(format!("/proc/{}/fd", pid));
        let Ok(entries) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut seen = HashSet::new();
        let mut paths = Vec::new();
        for e in entries.flatten().take(64) {
            if let Ok(target) = std::fs::read_link(e.path())
                && target.is_absolute()
                && seen.insert(target.clone())
            {
                paths.push(target);
            }
        }
        if let Some(node) = procs.get_mut(&pid) {
            node.open_paths = paths;
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_user_processes() -> HashMap<u32, ProcNode> {
    let my_uid = unsafe { libc::geteuid() };
    let my_pid = std::process::id();
    let mut map = HashMap::new();

    let uid_str = my_uid.to_string();
    let Ok(out) = crate::collectors::run_cmd_with_timeout(
        "/bin/ps",
        &["-u", &uid_str, "-o", "pid=,ppid=,comm=,args="],
        std::time::Duration::from_secs(5),
    ) else {
        return map;
    };
    if !out.success {
        return map;
    }

    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid_s) = parts.next() else {
            continue;
        };
        let Some(ppid_s) = parts.next() else {
            continue;
        };
        let Some(comm_raw) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        let Ok(ppid) = ppid_s.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let comm = Path::new(comm_raw)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| comm_raw.to_string());
        let args: String = parts.collect::<Vec<_>>().join(" ").chars().take(512).collect();
        let write_bytes = darwin_pid_bytes_written(pid).unwrap_or(0);

        map.insert(
            pid,
            ProcNode {
                pid,
                ppid,
                comm,
                args,
                cwd: None,
                write_bytes,
                open_paths: Vec::new(),
            },
        );
    }

    map
}

#[cfg(target_os = "macos")]
fn darwin_pid_bytes_written(pid: u32) -> Option<u64> {
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V2,
            (&mut info as *mut libc::rusage_info_v2).cast::<libc::rusage_info_t>(),
        )
    };
    if rc == 0 {
        Some(info.ri_diskio_byteswritten)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn enrich_heavy_writers(procs: &mut HashMap<u32, ProcNode>, heavy_pids: &[u32]) {
    // Collect heavy PIDs plus their direct ancestor PIDs so we also resolve ancestor agent CWDs.
    let mut target_pids: HashSet<u32> = HashSet::new();
    for &p in heavy_pids {
        let mut cur = p;
        for _ in 0..8 {
            if cur <= 1 || !target_pids.insert(cur) {
                break;
            }
            match procs.get(&cur) {
                Some(n) if n.ppid > 1 => cur = n.ppid,
                _ => break,
            }
        }
    }
    if target_pids.is_empty() {
        return;
    }
    let pid_list = target_pids
        .iter()
        .take(32)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let Ok(out) = crate::collectors::run_cmd_with_timeout(
        "/usr/sbin/lsof",
        &["-n", "-P", "-Fn", "-p", &pid_list],
        std::time::Duration::from_secs(5),
    ) else {
        return;
    };
    if !out.success {
        return;
    }

    let mut cur_pid: Option<u32> = None;
    let mut cur_fd: Option<String> = None;
    for line in out.stdout.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            cur_pid = rest.parse::<u32>().ok();
            cur_fd = None;
        } else if let Some(rest) = line.strip_prefix('f') {
            cur_fd = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix('n')
            && let Some(pid) = cur_pid
            && rest.starts_with('/')
            && let Some(node) = procs.get_mut(&pid)
        {
            if cur_fd.as_deref() == Some("cwd") {
                node.cwd = Some(PathBuf::from(rest));
            } else if node.open_paths.len() < 32 {
                let p = PathBuf::from(rest);
                if !node.open_paths.contains(&p) {
                    node.open_paths.push(p);
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn collect_user_processes() -> HashMap<u32, ProcNode> {
    HashMap::new()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn enrich_heavy_writers(_procs: &mut HashMap<u32, ProcNode>, _heavy_pids: &[u32]) {}

pub fn parse_linux_proc_stat(raw: &str) -> Option<(String, u32)> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    let comm = raw[open + 1..close].to_string();
    let after = raw[close + 1..].trim();
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some((comm, ppid))
}

pub fn parse_linux_proc_io_write_bytes(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("write_bytes:") {
            return rest.trim().parse::<u64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_stat_and_io() {
        let stat = "2629588 (fastspice sim) R 2629000 100 100 0 -1 0 0 0";
        let (comm, ppid) = parse_linux_proc_stat(stat).unwrap();
        assert_eq!(comm, "fastspice sim");
        assert_eq!(ppid, 2629000);

        let io = "rchar: 1234\nwchar: 5678\nread_bytes: 0\nwrite_bytes: 4294967296\n";
        assert_eq!(parse_linux_proc_io_write_bytes(io), Some(4_294_967_296));
    }

    #[test]
    fn traces_deep_child_writer_back_to_ancestor_agent() {
        let mut procs = HashMap::new();
        procs.insert(
            100,
            ProcNode {
                pid: 100,
                ppid: 1,
                comm: "claude".into(),
                args: "/usr/local/bin/claude --dangerously-skip-permissions".into(),
                cwd: Some(PathBuf::from("/tmp/project-a")),
                write_bytes: 0,
                open_paths: vec![],
            },
        );
        procs.insert(
            200,
            ProcNode {
                pid: 200,
                ppid: 100,
                comm: "zsh".into(),
                args: "zsh -c cargo test".into(),
                cwd: Some(PathBuf::from("/tmp/project-a")),
                write_bytes: 0,
                open_paths: vec![],
            },
        );
        procs.insert(
            300,
            ProcNode {
                pid: 300,
                ppid: 200,
                comm: "sim_runner".into(),
                args: "./sim_runner --dump-waveforms".into(),
                cwd: Some(PathBuf::from("/tmp/project-a")),
                write_bytes: 5 * 1024 * 1024 * 1024,
                open_paths: vec![PathBuf::from("/tmp/sim_dump/wave.raw")],
            },
        );

        let t3 = T3Snapshot::disabled();
        let traced = trace_pid_to_agent(300, &procs, &t3, None).unwrap();
        assert_eq!(traced.agent, "claude_code");
        assert_eq!(traced.root_pid, 100);
        assert_eq!(traced.ancestor_chain, vec!["sim_runner", "zsh", "claude"]);
    }
}

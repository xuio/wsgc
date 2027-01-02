use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::project::ProjectConfig;
use crate::config::{CollectorAction, Policy, RootKind};
use crate::detectors::ActivityState;
use crate::detectors::git::verdict_for_cache_dehydration;
use crate::detectors::keep_marker::{find_active_keep_pin, format_keep_pin_reason};
use crate::detectors::process::ProcessSnapshot;
use crate::fs::{DirSizeCache, is_hard_denied_path, macos_tcc_skip_path, sanitize_basename};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const GIT_LFS_PRUNE_TIMEOUT: Duration = Duration::from_secs(180);

const GIT_IN_PROGRESS_MARKERS: &[&str] = &[
    "MERGE_HEAD",
    "REBASE_HEAD",
    "BISECT_START",
    "CHERRY_PICK_HEAD",
    "rebase-merge",
    "rebase-apply",
];

/// Dedicated collector for bloated `.git/lfs/objects` caches across configured
/// `Projects` / `WorkerPool` roots and `policy.collectors.git_lfs.extra_repos`.
pub fn collect(
    policy: &Policy,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_cache(policy, now, proc_snap, None, next_id)
}

/// Same as `collect`, sharing an already-open `DirSizeCache` (which caches
/// `estimate_prunable_git_lfs` results in `kv_cache` for O(1) warm scans).
pub fn collect_with_cache(
    policy: &Policy,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    next_id: &mut usize,
) -> CollectorReport {
    let cfg = &policy.collectors.git_lfs;
    let min_reclaim_bytes = cfg.min_reclaim_mib * 1024 * 1024;
    let discovered = discover_git_lfs_repos(policy);
    let git_lfs_running = proc_snap.any_process_named(&["git-lfs"]);

    let mut items = Vec::new();
    for (repo, root_stop) in discovered {
        let Some(est) = crate::reclaim::worktrees::estimate_prunable_git_lfs(
            &repo,
            dir_cache,
            now.timestamp(),
        ) else {
            continue;
        };
        if est.total_bytes == 0
            || (est.total_bytes < min_reclaim_bytes && est.prunable_bytes < min_reclaim_bytes)
        {
            continue;
        }

        let idle_hours = compute_repo_idle_hours(&repo, now.timestamp());
        let mut block_reasons = Vec::new();

        if let Some(pin) = find_active_keep_pin(&repo, root_stop.as_deref(), now) {
            block_reasons.push(format_keep_pin_reason(&pin));
        }

        let git_lock = verdict_for_cache_dehydration(&repo);
        if git_lock.state != ActivityState::Idle {
            block_reasons.push(format!("{}: {}", git_lock.detector, git_lock.reason));
        }

        if has_git_in_progress_op(&repo.join(".git")) {
            block_reasons
                .push("git_lock: git operation in progress (merge/rebase/bisect/cherry-pick)".into());
        }

        let proc_v = proc_snap.check_path(&repo);
        if proc_v.state != ActivityState::Idle {
            block_reasons.push(format!("{}: {}", proc_v.detector, proc_v.reason));
        }

        if git_lfs_running {
            block_reasons.push("active git-lfs process detected".into());
        }

        if idle_hours < cfg.idle_hours as f64 {
            block_reasons.push(format!(
                "idle {:.1}h < required {}h",
                idle_hours, cfg.idle_hours
            ));
        }

        if est.prunable_bytes == 0 || est.prunable_bytes < min_reclaim_bytes {
            block_reasons.push(format!(
                "prunable LFS bytes ({}) < min_reclaim_mib ({} MiB)",
                format_bytes(est.prunable_bytes),
                cfg.min_reclaim_mib
            ));
        }

        let eligible = cfg.action == CollectorAction::Prune
            && est.prunable_bytes > 0
            && est.prunable_bytes >= min_reclaim_bytes
            && block_reasons.is_empty();

        if cfg.action != CollectorAction::Prune {
            block_reasons.push(
                "report-only: set [collectors.git_lfs] action = \"prune\" to allow automated git lfs prune"
                    .into(),
            );
        }

        let prune_op = if eligible {
            CollectorPruneOp::GitLfsPrune {
                repo_path: repo.clone(),
                verify_remote: cfg.verify_remote,
            }
        } else {
            CollectorPruneOp::None
        };

        let label = format!(
            "Git LFS cache in {} ({} total, {} prunable across {} object(s) via {})",
            sanitize_basename(&repo),
            format_bytes(est.total_bytes),
            format_bytes(est.prunable_bytes),
            est.prunable_objects,
            est.method
        );

        items.push(CollectorItem {
            id: String::new(),
            collector: "git_lfs".into(),
            kind: "git_lfs_prunable".into(),
            label,
            path: Some(repo),
            size_bytes: est.total_bytes,
            reclaimable_bytes: est.prunable_bytes,
            idle_hours: Some(idle_hours),
            eligible,
            action: cfg.action,
            prune_op,
            block_reasons,
        });
    }

    items.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    for item in &mut items {
        item.id = next_collector_id(next_id);
    }

    let total_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes: u64 = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();
    let eligible_count = items.iter().filter(|i| i.eligible).count();

    CollectorReport {
        name: "git_lfs".into(),
        enabled: true,
        ok: true,
        detail: if items.is_empty() {
            format!("no git-lfs caches >= {} MiB", cfg.min_reclaim_mib)
        } else {
            format!(
                "{} git-lfs repo(s) ({} eligible)",
                items.len(),
                eligible_count
            )
        },
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

fn discover_git_lfs_repos(policy: &Policy) -> Vec<(PathBuf, Option<PathBuf>)> {
    let mut repos = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for rcfg in policy.roots.values() {
        if !matches!(rcfg.kind, RootKind::Projects | RootKind::WorkerPool) {
            continue;
        }
        if macos_tcc_skip_path(&rcfg.path) || crate::fs::is_network_share_path_deep(&rcfg.path) {
            continue;
        }
        let Ok(root_meta) = std::fs::symlink_metadata(&rcfg.path) else {
            continue;
        };
        if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
            continue;
        }
        let root_dev = root_meta.dev();
        let protect_globs = compile_glob_set(&rcfg.protect);

        let Ok(entries) = std::fs::read_dir(&rcfg.path) else {
            continue;
        };
        let mut children: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        children.sort_by(|a, b| a.1.cmp(&b.1));

        for (name, proj_dir) in children {
            if name == policy.quarantine.dir_name {
                continue;
            }
            if !rcfg.opt_in_subdirs.is_empty() && !rcfg.opt_in_subdirs.iter().any(|o| o == &name) {
                continue;
            }
            if macos_tcc_skip_path(&proj_dir)
                || is_hard_denied_path(&proj_dir)
                || crate::fs::is_network_share_path(&proj_dir)
            {
                continue;
            }
            if protect_globs.is_match(&name) || protect_globs.is_match(&proj_dir) {
                continue;
            }
            if !is_same_dev_dir(&proj_dir, root_dev) {
                continue;
            }
            if !has_git_lfs_objects_dir(&proj_dir, root_dev) {
                continue;
            }
            if rcfg.allow_project_config
                && let Ok(Some(pcfg)) = ProjectConfig::load_optional(&proj_dir)
            {
                let proj_protect = compile_glob_set(&pcfg.protect);
                if proj_protect.is_match(&name)
                    || proj_protect.is_match(".git/lfs")
                    || proj_protect.is_match(".git/lfs/objects")
                {
                    continue;
                }
            }
            let canon = std::fs::canonicalize(&proj_dir).unwrap_or_else(|_| proj_dir.clone());
            if seen.insert(canon) {
                repos.push((proj_dir, Some(rcfg.path.clone())));
            }
        }
    }

    for raw in &policy.collectors.git_lfs.extra_repos {
        let repo = crate::config::expand_tilde(raw);
        if macos_tcc_skip_path(&repo) || is_hard_denied_path(&repo) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&repo) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if !has_git_lfs_objects_dir(&repo, meta.dev()) {
            continue;
        }
        let canon = std::fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone());
        if seen.insert(canon) {
            repos.push((repo, None));
        }
    }

    repos
}

fn compile_glob_set(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let trimmed = pat.trim();
        if !trimmed.is_empty()
            && let Ok(g) = Glob::new(trimmed)
        {
            builder.add(g);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

fn is_same_dev_dir(path: &Path, expected_dev: u64) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink() && m.dev() == expected_dev)
        .unwrap_or(false)
}

fn has_git_lfs_objects_dir(repo: &Path, expected_dev: u64) -> bool {
    let dot_git = repo.join(".git");
    let lfs_dir = dot_git.join("lfs");
    let lfs_objects = lfs_dir.join("objects");
    is_same_dev_dir(&dot_git, expected_dev)
        && is_same_dev_dir(&lfs_dir, expected_dev)
        && is_same_dev_dir(&lfs_objects, expected_dev)
}

fn has_git_in_progress_op(dot_git: &Path) -> bool {
    GIT_IN_PROGRESS_MARKERS
        .iter()
        .any(|m| dot_git.join(m).exists())
}

fn compute_repo_idle_hours(repo: &Path, now_ts: i64) -> f64 {
    let dot_git = repo.join(".git");
    let lfs_objects = dot_git.join("lfs").join("objects");
    let index_file = dot_git.join("index");

    let mut newest: Option<i64> = None;
    for p in [&lfs_objects, &index_file] {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            newest = Some(newest.map_or(m.mtime(), |cur| cur.max(m.mtime())));
        }
    }
    let mtime = newest.unwrap_or_else(|| {
        std::fs::symlink_metadata(&dot_git)
            .map(|m| m.mtime())
            .unwrap_or(now_ts)
    });
    ((now_ts.saturating_sub(mtime)).max(0) as f64) / 3600.0
}

/// Strictly validate a repository before executing `git lfs prune`:
/// - Not hard-denied
/// - `repo_path` and `repo_path/.git` are non-symlink directories on the same device
/// - No `.git/index.lock` or `.git/HEAD.lock`
/// - No in-progress merge, rebase, bisect, or cherry-pick
/// - No active `.wsgc-keep` pin
pub(crate) fn validate_git_lfs_prune_repo(
    repo_path: &Path,
    now: DateTime<Utc>,
) -> std::result::Result<(), String> {
    if is_hard_denied_path(repo_path) {
        return Err(format!("refusing hard-denied path {}", repo_path.display()));
    }
    let repo_meta = std::fs::symlink_metadata(repo_path)
        .map_err(|e| format!("lstat {} failed: {}", repo_path.display(), e))?;
    if !repo_meta.is_dir() || repo_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing non-directory or symlink repo path {}",
            repo_path.display()
        ));
    }
    let dot_git = repo_path.join(".git");
    let git_meta = std::fs::symlink_metadata(&dot_git)
        .map_err(|e| format!("missing .git dir in {}: {}", repo_path.display(), e))?;
    if !git_meta.is_dir() || git_meta.file_type().is_symlink() || git_meta.dev() != repo_meta.dev()
    {
        return Err(format!(
            "refusing repo {} without a same-device .git directory",
            repo_path.display()
        ));
    }
    if dot_git.join("index.lock").exists() || dot_git.join("HEAD.lock").exists() {
        return Err(format!(
            "refusing git lfs prune in {}: index.lock or HEAD.lock present",
            repo_path.display()
        ));
    }
    if has_git_in_progress_op(&dot_git) {
        return Err(format!(
            "refusing git lfs prune in {}: merge/rebase/bisect/cherry-pick in progress",
            repo_path.display()
        ));
    }
    if let Some(pin) = find_active_keep_pin(repo_path, None, now) {
        return Err(format_keep_pin_reason(&pin));
    }
    Ok(())
}

/// Execute fixed-argv `git -C <repo> -c core.fsmonitor=false lfs prune [--verify-remote]`
/// after strict repository validation, with a 180s wall-clock timeout and bounded pipe drain.
pub(crate) fn execute_git_lfs_prune(
    repo_path: &Path,
    verify_remote: bool,
) -> std::result::Result<String, String> {
    validate_git_lfs_prune_repo(repo_path, Utc::now())?;

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_path)
        .args(["-c", "core.fsmonitor=false", "lfs", "prune"]);
    if verify_remote {
        cmd.arg("--verify-remote");
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn git lfs prune failed: {}", e))?;

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let _out_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_string(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let _err_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_string(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= GIT_LFS_PRUNE_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "git lfs prune timed out after {}s",
                        GIT_LFS_PRUNE_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("wait git lfs prune failed: {}", e));
            }
        }
    };

    let drain_timeout = Duration::from_millis(500);
    let _stdout = out_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stderr = err_rx.recv_timeout(drain_timeout).unwrap_or_default();

    if status.success() {
        let extra = if verify_remote {
            " --verify-remote"
        } else {
            ""
        };
        Ok(format!(
            "git -C {} -c core.fsmonitor=false lfs prune{}",
            repo_path.display(),
            extra
        ))
    } else {
        Err(format!(
            "git lfs prune failed (code {:?}): {}",
            status.code(),
            stderr.trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RootConfig, RootKind};
    use std::collections::{BTreeMap, HashSet};
    use std::os::unix::ffi::OsStrExt;

    fn idle_proc_snap() -> ProcessSnapshot {
        ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        }
    }

    fn set_mtime(path: &Path, ts: i64) {
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let tv = [
            libc::timeval {
                tv_sec: ts as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: ts as libc::time_t,
                tv_usec: 0,
            },
        ];
        assert_eq!(unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) }, 0);
    }

    /// Create a real git repo with one HEAD-referenced LFS pointer and one old unreferenced
    /// LFS object (>= 10 days old), with `.git/index` and `.git/lfs/objects` backdated by `idle_days`.
    fn make_test_lfs_repo(repo: &Path, now: DateTime<Utc>, idle_days: i64) {
        std::fs::create_dir_all(repo).unwrap();
        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(["-c", "core.fsmonitor=false"])
                .args(args)
                .status()
                .expect("git must be installed");
            assert!(st.success(), "git {:?} failed", args);
        };

        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@example.com"]);

        let active_oid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let stale_oid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 65536\n",
            active_oid
        );
        std::fs::write(repo.join("model.bin"), &pointer).unwrap();
        run_git(&["add", "model.bin"]);
        run_git(&["commit", "-q", "-m", "add lfs pointer"]);

        let objs = repo.join(".git/lfs/objects");
        let active_obj = objs.join(&active_oid[0..2]).join(&active_oid[2..4]).join(active_oid);
        let stale_obj = objs.join(&stale_oid[0..2]).join(&stale_oid[2..4]).join(stale_oid);
        std::fs::create_dir_all(active_obj.parent().unwrap()).unwrap();
        std::fs::create_dir_all(stale_obj.parent().unwrap()).unwrap();
        std::fs::write(&active_obj, vec![1u8; 64 * 1024]).unwrap();
        std::fs::write(&stale_obj, vec![2u8; 2 * 1024 * 1024]).unwrap();

        let old_obj_ts = (now - chrono::Duration::days(10)).timestamp();
        set_mtime(&active_obj, old_obj_ts);
        set_mtime(&stale_obj, old_obj_ts);

        let repo_ts = (now - chrono::Duration::days(idle_days)).timestamp();
        set_mtime(&objs, repo_ts);
        if repo.join(".git/index").exists() {
            set_mtime(&repo.join(".git/index"), repo_ts);
        }
    }

    #[test]
    fn git_lfs_collector_discovers_dedups_respects_protect_keep_locks_and_prune_action() {
        let tmp = tempfile::TempDir::new().unwrap();
        let projects_root = tmp.path().join("projects");
        let extra_dir = tmp.path().join("extra");
        std::fs::create_dir_all(&projects_root).unwrap();
        std::fs::create_dir_all(&extra_dir).unwrap();

        let now = Utc::now();
        let repo_ok = projects_root.join("repo-ok");
        let repo_protected = projects_root.join("repo-protected");
        let repo_pinned = projects_root.join("repo-pinned");
        let repo_locked = projects_root.join("repo-locked");
        let repo_fresh = projects_root.join("repo-fresh");
        let repo_extra = extra_dir.join("repo-extra");

        make_test_lfs_repo(&repo_ok, now, 5);
        make_test_lfs_repo(&repo_protected, now, 5);
        make_test_lfs_repo(&repo_pinned, now, 5);
        make_test_lfs_repo(&repo_locked, now, 5);
        make_test_lfs_repo(&repo_fresh, now, 0);
        make_test_lfs_repo(&repo_extra, now, 5);

        // Pin `repo_pinned` with `.wsgc-keep`.
        std::fs::write(repo_pinned.join(".wsgc-keep"), "reason = \"keep lfs\"\n").unwrap();
        // Hold `.git/index.lock` on `repo_locked`.
        std::fs::write(repo_locked.join(".git/index.lock"), b"").unwrap();

        let mut policy = Policy::parse_str("version = 1\nmode = \"report\"\n").unwrap();
        policy.state_dir = tmp.path().join("state");
        policy.roots.insert(
            "projects".into(),
            RootConfig {
                volume: "root".into(),
                path: projects_root.clone(),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: true,
                budget_gib: None,
                require_lease: false,
                protect: vec!["repo-protected".into()],
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        policy.collectors.git_lfs.enabled = true;
        policy.collectors.git_lfs.action = CollectorAction::Prune;
        policy.collectors.git_lfs.min_reclaim_mib = 1;
        policy.collectors.git_lfs.idle_hours = 48;
        policy.collectors.git_lfs.verify_remote = false;
        // Include BOTH repo_extra AND a duplicate reference to repo_ok to verify canonical dedup!
        policy.collectors.git_lfs.extra_repos = vec![repo_extra.clone(), repo_ok.clone()];

        let proc_snap = idle_proc_snap();
        let mut next_id = 1usize;
        let rep = collect(&policy, now, &proc_snap, &mut next_id);

        assert!(rep.ok);
        assert_eq!(rep.name, "git_lfs");
        // Protected repo must be skipped; duplicate repo_ok must appear only once!
        assert!(
            !rep.items
                .iter()
                .any(|i| i.path.as_deref() == Some(repo_protected.as_path()))
        );
        assert_eq!(
            rep.items
                .iter()
                .filter(|i| i.path.as_deref() == Some(repo_ok.as_path()))
                .count(),
            1
        );

        let find_item = |p: &Path| {
            rep.items
                .iter()
                .find(|i| i.path.as_deref() == Some(p))
                .unwrap_or_else(|| panic!("missing item for {}", p.display()))
        };

        let ok_item = find_item(&repo_ok);
        assert_eq!(ok_item.collector, "git_lfs");
        assert_eq!(ok_item.kind, "git_lfs_prunable");
        assert!(ok_item.eligible, "repo-ok should be eligible: {:?}", ok_item);
        assert_eq!(ok_item.action, CollectorAction::Prune);
        assert!(matches!(
            ok_item.prune_op,
            CollectorPruneOp::GitLfsPrune {
                verify_remote: false,
                ..
            }
        ));

        let extra_item = find_item(&repo_extra);
        assert!(extra_item.eligible);

        let pinned_item = find_item(&repo_pinned);
        assert!(!pinned_item.eligible);
        assert!(matches!(pinned_item.prune_op, CollectorPruneOp::None));
        assert!(
            pinned_item
                .block_reasons
                .iter()
                .any(|r| r.contains(".wsgc-keep"))
        );

        let locked_item = find_item(&repo_locked);
        assert!(!locked_item.eligible);
        assert!(matches!(locked_item.prune_op, CollectorPruneOp::None));
        assert!(
            locked_item
                .block_reasons
                .iter()
                .any(|r| r.contains("index.lock") || r.contains("git_lock"))
        );

        let fresh_item = find_item(&repo_fresh);
        assert!(!fresh_item.eligible);
        assert!(matches!(fresh_item.prune_op, CollectorPruneOp::None));
        assert!(
            fresh_item
                .block_reasons
                .iter()
                .any(|r| r.contains("idle"))
        );

        // CollectorReport.reclaimable_bytes sums ONLY eligible items (repo_ok + repo_extra).
        assert_eq!(
            rep.reclaimable_bytes,
            ok_item.reclaimable_bytes + extra_item.reclaimable_bytes
        );

        // Running `git-lfs` process vetoes all repos!
        let mut busy_proc = idle_proc_snap();
        busy_proc.running_comms.insert("git-lfs".into());
        let mut id2 = 1usize;
        let rep_busy = collect(&policy, now, &busy_proc, &mut id2);
        assert!(rep_busy.items.iter().all(|i| !i.eligible));
        assert_eq!(rep_busy.reclaimable_bytes, 0);

        // Report action emits `eligible = false` and `CollectorPruneOp::None`.
        policy.collectors.git_lfs.action = CollectorAction::Report;
        let mut id3 = 1usize;
        let rep_report = collect(&policy, now, &proc_snap, &mut id3);
        assert!(rep_report.items.iter().all(|i| !i.eligible));
        assert!(
            rep_report
                .items
                .iter()
                .all(|i| matches!(i.prune_op, CollectorPruneOp::None))
        );
    }

    #[test]
    fn validate_git_lfs_prune_repo_rejects_locks_rebase_non_git_denied_and_keep_pin() {
        let tmp = tempfile::TempDir::new().unwrap();
        let now = Utc::now();

        // Non-git directory -> rejected.
        let plain = tmp.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        assert!(validate_git_lfs_prune_repo(&plain, now).is_err());

        // Linked worktree (`.git` is a file, not a directory) -> rejected.
        let wt = tmp.path().join("worktree");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), "gitdir: /tmp/somewhere\n").unwrap();
        assert!(validate_git_lfs_prune_repo(&wt, now).is_err());

        // Hard-denied path (e.g. contains `secrets`) -> rejected.
        let secret_repo = tmp.path().join("secrets");
        std::fs::create_dir_all(secret_repo.join(".git")).unwrap();
        assert!(validate_git_lfs_prune_repo(&secret_repo, now).is_err());

        // Valid git dir passes, then index.lock, HEAD.lock, MERGE_HEAD, rebase-merge, and `.wsgc-keep` each reject!
        let repo = tmp.path().join("clean-repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(validate_git_lfs_prune_repo(&repo, now).is_ok());

        for blocker in ["index.lock", "HEAD.lock", "MERGE_HEAD", "REBASE_HEAD"] {
            let p = repo.join(".git").join(blocker);
            std::fs::write(&p, b"").unwrap();
            assert!(
                validate_git_lfs_prune_repo(&repo, now).is_err(),
                "{} must block git lfs prune",
                blocker
            );
            std::fs::remove_file(&p).unwrap();
        }

        let rebase_dir = repo.join(".git/rebase-merge");
        std::fs::create_dir_all(&rebase_dir).unwrap();
        assert!(validate_git_lfs_prune_repo(&repo, now).is_err());
        std::fs::remove_dir_all(&rebase_dir).unwrap();

        let keep = repo.join(".wsgc-keep");
        std::fs::write(&keep, "reason = \"do not prune\"\n").unwrap();
        assert!(validate_git_lfs_prune_repo(&repo, now).is_err());
        std::fs::remove_file(&keep).unwrap();

        assert!(validate_git_lfs_prune_repo(&repo, now).is_ok());
    }
}

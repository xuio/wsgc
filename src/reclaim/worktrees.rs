use crate::config::{Policy, RootConfig, RootKind};
use crate::detectors::external_queue::ExternalQueuesSnapshot;
use crate::detectors::git::inspect_git_worktree;
use crate::detectors::lease::LeaseStore;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::detectors::{ActivityState, canonical_or_raw};
use crate::error::Result;
use crate::fs::{DirSizeCache, is_hard_denied_path, measure_directory, sanitize_basename};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use jwalk::rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BLOATED_GIT_DIR_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const BLOATED_GIT_LFS_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
const GIT_LFS_PRUNE_CACHE_SCHEMA: u32 = 1;
const GIT_LFS_PRUNE_CACHE_TTL_SECS: i64 = 6 * 3_600;
const GIT_LFS_RECENT_GRACE_SECS: i64 = 3 * 86_400;
const GIT_LFS_MAX_POINTER_BLOBS: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLfsPruneEstimate {
    pub total_objects: usize,
    pub total_bytes: u64,
    pub prunable_objects: usize,
    pub prunable_bytes: u64,
    pub method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GitLfsPruneStamp {
    lfs_objects_mtime: i64,
    head_mtime: i64,
    packed_refs_mtime: i64,
    refs_mtime: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedGitLfsPruneEstimate {
    schema: u32,
    stamp: GitLfsPruneStamp,
    estimate: GitLfsPruneEstimate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeDisposition {
    CleanPushed,
    CleanLocalOnly,
    ActiveProtected,
    DirtyOrRisky,
    OrphanedPrunable,
}

impl WorktreeDisposition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CleanPushed => "clean_pushed",
            Self::CleanLocalOnly => "clean_local_only",
            Self::ActiveProtected => "active_protected",
            Self::DirtyOrRisky => "dirty_or_risky",
            Self::OrphanedPrunable => "orphaned_prunable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeAuditItem {
    pub repo_root: PathBuf,
    pub worktree_path: PathBuf,
    pub pool_kind: String,
    pub branch: Option<String>,
    pub detached_head: bool,
    pub size_bytes: u64,
    pub idle_hours: f64,
    pub disposition: WorktreeDisposition,
    #[serde(default)]
    pub safe_ignored_count: usize,
    pub reasons: Vec<String>,
    pub suggested_command: Option<String>,
    pub bundle_backup_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloatedGitRepo {
    pub repo_path: PathBuf,
    pub git_dir_bytes: u64,
    #[serde(default)]
    pub git_lfs_bytes: u64,
    #[serde(default)]
    pub git_lfs_prunable_bytes: u64,
    #[serde(default)]
    pub git_lfs_prunable_objects: usize,
    pub suggested_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lfs_suggested_command: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorktreesAuditReport {
    pub total_worktrees: usize,
    pub total_bytes: u64,
    pub clean_pushed_bytes: u64,
    pub clean_local_only_bytes: u64,
    pub dirty_or_risky_bytes: u64,
    pub active_protected_bytes: u64,
    #[serde(default)]
    pub orphaned_prunable_bytes: u64,
    pub items: Vec<WorktreeAuditItem>,
    pub bloated_git_repos: Vec<BloatedGitRepo>,
}

struct DiscoveredWorktree {
    root_name: String,
    require_lease: bool,
    fallback_repo_root: PathBuf,
    worktree_path: PathBuf,
    expected_dev: u64,
    pool_kind: String,
}

/// Strictly read-only audit of all linked Git worktrees and bloated `.git` / `.git/lfs`
/// directories across configured `policy.roots`.
pub fn audit_worktrees(policy: &Policy) -> Result<WorktreesAuditReport> {
    audit_worktrees_with_thresholds(
        policy,
        BLOATED_GIT_DIR_THRESHOLD_BYTES,
        BLOATED_GIT_LFS_THRESHOLD_BYTES,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn audit_worktrees_with_git_threshold(
    policy: &Policy,
    bloated_git_threshold_bytes: u64,
) -> Result<WorktreesAuditReport> {
    audit_worktrees_with_thresholds(
        policy,
        bloated_git_threshold_bytes,
        bloated_git_threshold_bytes.min(BLOATED_GIT_LFS_THRESHOLD_BYTES),
    )
}

fn audit_worktrees_with_thresholds(
    policy: &Policy,
    bloated_git_threshold_bytes: u64,
    bloated_lfs_threshold_bytes: u64,
) -> Result<WorktreesAuditReport> {
    let now = Utc::now();
    let now_ts = now.timestamp();
    let dir_cache = DirSizeCache::open_optional(&policy.state_dir);
    let t3_snap = T3Snapshot::load(&policy.t3);
    let proc_snap = ProcessSnapshot::capture();
    let lease_store = LeaseStore::load(&policy.state_dir);
    let ext_queues = ExternalQueuesSnapshot::load_all(&policy.external_queues);

    let t3_wt_canon = canonical_or_raw(&policy.t3.worktrees_dir);

    let mut discovered: Vec<DiscoveredWorktree> = Vec::new();
    let mut seen_worktrees: HashSet<PathBuf> = HashSet::new();
    let mut bloated_git_repos: Vec<BloatedGitRepo> = Vec::new();
    let mut seen_repos: HashSet<PathBuf> = HashSet::new();

    for (root_name, rcfg) in &policy.roots {
        if !rcfg.path.is_dir() {
            continue;
        }
        let Ok(root_meta) = std::fs::symlink_metadata(&rcfg.path) else {
            continue;
        };
        if root_meta.file_type().is_symlink() {
            continue;
        }
        let expected_dev = root_meta.dev();

        match rcfg.kind {
            RootKind::Worktrees => {
                discover_in_worktrees_root(
                    policy,
                    root_name,
                    rcfg,
                    expected_dev,
                    &t3_wt_canon,
                    &mut seen_worktrees,
                    &mut discovered,
                );
            }
            RootKind::Projects | RootKind::WorkerPool => {
                discover_in_projects_root(
                    policy,
                    root_name,
                    rcfg,
                    expected_dev,
                    bloated_git_threshold_bytes,
                    bloated_lfs_threshold_bytes,
                    dir_cache.as_ref(),
                    now_ts,
                    &mut seen_worktrees,
                    &mut seen_repos,
                    &mut discovered,
                    &mut bloated_git_repos,
                );
            }
            RootKind::Caches => {}
        }
    }

    let mut items: Vec<WorktreeAuditItem> = if discovered.len() <= 1 {
        discovered
            .iter()
            .filter_map(|wt| {
                classify_worktree(
                    policy,
                    wt,
                    now,
                    &t3_snap,
                    &proc_snap,
                    &lease_store,
                    &ext_queues,
                )
            })
            .collect()
    } else {
        discovered
            .par_iter()
            .filter_map(|wt| {
                classify_worktree(
                    policy,
                    wt,
                    now,
                    &t3_snap,
                    &proc_snap,
                    &lease_store,
                    &ext_queues,
                )
            })
            .collect()
    };

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.worktree_path.cmp(&b.worktree_path))
    });
    bloated_git_repos.sort_by(|a, b| {
        b.git_dir_bytes
            .cmp(&a.git_dir_bytes)
            .then_with(|| a.repo_path.cmp(&b.repo_path))
    });

    let mut total_bytes = 0u64;
    let mut clean_pushed_bytes = 0u64;
    let mut clean_local_only_bytes = 0u64;
    let mut dirty_or_risky_bytes = 0u64;
    let mut active_protected_bytes = 0u64;
    let mut orphaned_prunable_bytes = 0u64;

    for item in &items {
        total_bytes = total_bytes.saturating_add(item.size_bytes);
        match item.disposition {
            WorktreeDisposition::CleanPushed => {
                clean_pushed_bytes = clean_pushed_bytes.saturating_add(item.size_bytes);
            }
            WorktreeDisposition::CleanLocalOnly => {
                clean_local_only_bytes = clean_local_only_bytes.saturating_add(item.size_bytes);
            }
            WorktreeDisposition::DirtyOrRisky => {
                dirty_or_risky_bytes = dirty_or_risky_bytes.saturating_add(item.size_bytes);
            }
            WorktreeDisposition::ActiveProtected => {
                active_protected_bytes = active_protected_bytes.saturating_add(item.size_bytes);
            }
            WorktreeDisposition::OrphanedPrunable => {
                orphaned_prunable_bytes = orphaned_prunable_bytes.saturating_add(item.size_bytes);
            }
        }
    }

    if let Some(ref dc) = dir_cache {
        dc.flush();
    }

    Ok(WorktreesAuditReport {
        total_worktrees: items.len(),
        total_bytes,
        clean_pushed_bytes,
        clean_local_only_bytes,
        dirty_or_risky_bytes,
        active_protected_bytes,
        orphaned_prunable_bytes,
        items,
        bloated_git_repos,
    })
}

fn discover_in_worktrees_root(
    policy: &Policy,
    root_name: &str,
    rcfg: &RootConfig,
    expected_dev: u64,
    t3_wt_canon: &Path,
    seen_worktrees: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredWorktree>,
) {
    let root_canon = canonical_or_raw(&rcfg.path);
    let is_t3_root = root_canon == t3_wt_canon
        || root_name.to_ascii_lowercase().contains("t3")
        || root_canon.to_string_lossy().contains("/.t3/worktrees");
    let pool_kind = if is_t3_root {
        "t3_worktrees"
    } else {
        "worktrees_root"
    };

    if crate::fs::is_network_share_path_deep(&rcfg.path)
        || (crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(&rcfg.path))
    {
        return;
    }

    let Ok(entries) = std::fs::read_dir(&rcfg.path) else {
        return;
    };

    for entry in entries.flatten() {
        let p = entry.path();
        if !is_same_dev_dir(&p, expected_dev) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == policy.quarantine.dir_name || is_hard_denied_path(&p) {
            continue;
        }

        let dot_git = p.join(".git");
        if dot_git.is_file() {
            if !rcfg.opt_in_subdirs.is_empty() && !rcfg.opt_in_subdirs.iter().any(|o| o == &name) {
                continue;
            }
            let canon = canonical_or_raw(&p);
            if seen_worktrees.insert(canon) {
                out.push(DiscoveredWorktree {
                    root_name: root_name.to_string(),
                    require_lease: rcfg.require_lease,
                    fallback_repo_root: p.parent().unwrap_or(&rcfg.path).to_path_buf(),
                    worktree_path: p,
                    expected_dev,
                    pool_kind: pool_kind.to_string(),
                });
            }
        } else if !dot_git.exists()
            && let Ok(sub_entries) = std::fs::read_dir(&p)
        {
            // Nested T3-style `<root>/<proj>/<wt>` layout.
            for sub in sub_entries.flatten() {
                let sp = sub.path();
                if !is_same_dev_dir(&sp, expected_dev) || is_hard_denied_path(&sp) {
                    continue;
                }
                let sname = format!("{}/{}", name, sub.file_name().to_string_lossy());
                if !rcfg.opt_in_subdirs.is_empty()
                    && !rcfg.opt_in_subdirs.iter().any(|o| o == &sname || o == &name)
                {
                    continue;
                }
                if sp.join(".git").is_file() {
                    let canon = canonical_or_raw(&sp);
                    if seen_worktrees.insert(canon) {
                        out.push(DiscoveredWorktree {
                            root_name: root_name.to_string(),
                            require_lease: rcfg.require_lease,
                            fallback_repo_root: p.clone(),
                            worktree_path: sp,
                            expected_dev,
                            pool_kind: pool_kind.to_string(),
                        });
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_in_projects_root(
    policy: &Policy,
    root_name: &str,
    rcfg: &RootConfig,
    expected_dev: u64,
    bloated_git_threshold_bytes: u64,
    bloated_lfs_threshold_bytes: u64,
    dir_cache: Option<&DirSizeCache>,
    now_ts: i64,
    seen_worktrees: &mut HashSet<PathBuf>,
    seen_repos: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredWorktree>,
    bloated_git_repos: &mut Vec<BloatedGitRepo>,
) {
    if crate::fs::is_network_share_path_deep(&rcfg.path)
        || (crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(&rcfg.path))
    {
        return;
    }

    let Ok(entries) = std::fs::read_dir(&rcfg.path) else {
        return;
    };

    for entry in entries.flatten() {
        let proj_dir = entry.path();
        if !is_same_dev_dir(&proj_dir, expected_dev) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == policy.quarantine.dir_name || is_hard_denied_path(&proj_dir) {
            continue;
        }
        if !rcfg.opt_in_subdirs.is_empty() && !rcfg.opt_in_subdirs.iter().any(|o| o == &name) {
            continue;
        }

        let dot_git = proj_dir.join(".git");
        if dot_git.is_file() {
            // A linked worktree directly inside a projects root.
            let canon = canonical_or_raw(&proj_dir);
            if seen_worktrees.insert(canon) {
                out.push(DiscoveredWorktree {
                    root_name: root_name.to_string(),
                    require_lease: rcfg.require_lease,
                    fallback_repo_root: proj_dir.parent().unwrap_or(&rcfg.path).to_path_buf(),
                    worktree_path: proj_dir.clone(),
                    expected_dev,
                    pool_kind: "project_worktree".to_string(),
                });
            }
        } else if dot_git.is_dir() && is_same_dev_dir(&dot_git, expected_dev) {
            // Check `.git` and `.git/lfs` bloat on every top-level Git repo in project roots.
            let repo_canon = canonical_or_raw(&proj_dir);
            if seen_repos.insert(repo_canon)
                && let Ok(git_stats) = measure_directory(&dot_git, expected_dev)
            {
                let lfs_dir = dot_git.join("lfs");
                let git_lfs_bytes = if is_same_dev_dir(&lfs_dir, expected_dev) {
                    measure_directory(&lfs_dir, expected_dev)
                        .map(|s| s.total_bytes)
                        .unwrap_or(0)
                } else {
                    0
                };
                let lfs_bloated = git_lfs_bytes >= bloated_lfs_threshold_bytes;
                if git_stats.total_bytes >= bloated_git_threshold_bytes || lfs_bloated {
                    let (git_lfs_prunable_bytes, git_lfs_prunable_objects) = if lfs_bloated {
                        estimate_prunable_git_lfs(&proj_dir, dir_cache, now_ts)
                            .map(|est| (est.prunable_bytes, est.prunable_objects))
                            .unwrap_or((0, 0))
                    } else {
                        (0, 0)
                    };
                    bloated_git_repos.push(BloatedGitRepo {
                        repo_path: proj_dir.clone(),
                        git_dir_bytes: git_stats.total_bytes,
                        git_lfs_bytes,
                        git_lfs_prunable_bytes,
                        git_lfs_prunable_objects,
                        suggested_command: format!(
                            "git -C {} gc --prune=now",
                            shell_quote_path(&proj_dir)
                        ),
                        lfs_suggested_command: lfs_bloated.then(|| {
                            format!(
                                "git -C {} lfs prune --dry-run",
                                shell_quote_path(&proj_dir)
                            )
                        }),
                    });
                }
            }
        }

        // Discover repo-local AI worktree pools: `.codex-worktrees/*`, `.claude/worktrees/*`,
        // `.claude-worktrees/*`, `.codex/worktrees/*`, `.worktrees/*`, `.agent-worktrees/*`,
        // `*-worktrees/*`, `*_worktrees/*`.
        for pool_dir in find_repo_worktree_pools(&proj_dir, expected_dev) {
            if is_hard_denied_path(&pool_dir) {
                continue;
            }
            let Ok(wt_entries) = std::fs::read_dir(&pool_dir) else {
                continue;
            };
            for wte in wt_entries.flatten() {
                let wt_dir = wte.path();
                if !is_same_dev_dir(&wt_dir, expected_dev) || is_hard_denied_path(&wt_dir) {
                    continue;
                }
                if !wt_dir.join(".git").is_file() {
                    continue;
                }
                let canon = canonical_or_raw(&wt_dir);
                if seen_worktrees.insert(canon) {
                    out.push(DiscoveredWorktree {
                        root_name: root_name.to_string(),
                        require_lease: rcfg.require_lease,
                        fallback_repo_root: proj_dir.clone(),
                        worktree_path: wt_dir,
                        expected_dev,
                        pool_kind: "repo_local_pool".to_string(),
                    });
                }
            }
        }
    }
}

fn classify_worktree(
    policy: &Policy,
    wt: &DiscoveredWorktree,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    lease_store: &LeaseStore,
    ext_queues: &ExternalQueuesSnapshot,
) -> Option<WorktreeAuditItem> {
    let stats = measure_directory(&wt.worktree_path, wt.expected_dev).ok()?;
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    let orphaned_gitdir = detect_orphaned_gitdir(&wt.worktree_path);
    let repo_root =
        resolve_main_repo_root(&wt.worktree_path).unwrap_or_else(|| wt.fallback_repo_root.clone());

    // 1. Check live activity/protection detectors (fail-closed: Active or Unknown -> ActiveProtected).
    let verdicts = [
        t3_snap.check_path(&wt.worktree_path, true),
        proc_snap.check_path(&wt.worktree_path),
        lease_store.check_path(&wt.worktree_path, false, wt.require_lease),
        ext_queues.check_path(&wt.root_name, &wt.worktree_path),
    ];

    let mut active_reasons = Vec::new();
    for v in &verdicts {
        if v.state != ActivityState::Idle {
            let tag = match v.state {
                ActivityState::Active => "active",
                ActivityState::Unknown => "unknown",
                ActivityState::Idle => "idle",
            };
            active_reasons.push(format!("{}: [{}] {}", v.detector, tag, v.reason));
        }
    }

    if !active_reasons.is_empty() {
        let (branch, detached_head, safe_ignored_count) = if orphaned_gitdir.is_some() {
            (None, false, 0)
        } else {
            let gi = inspect_git_worktree(&wt.worktree_path);
            let det = gi.is_git_repo && gi.branch.is_none();
            (gi.branch, det, gi.safe_ignored_count)
        };
        return Some(WorktreeAuditItem {
            repo_root,
            worktree_path: wt.worktree_path.clone(),
            pool_kind: wt.pool_kind.clone(),
            branch,
            detached_head,
            size_bytes: stats.total_bytes,
            idle_hours,
            disposition: WorktreeDisposition::ActiveProtected,
            safe_ignored_count,
            reasons: active_reasons,
            suggested_command: None,
            bundle_backup_command: None,
        });
    }

    // 1b. Cross-host orphaned/prunable linked worktree: `.git` file points to a `gitdir:`
    // target that does not exist on this host (e.g. macOS `/Users/...` copied onto Linux).
    // Strictly report-only: never falsely claim `clean_pushed` or fail with opaque git errors!
    if let Some(missing_gitdir) = orphaned_gitdir {
        return Some(WorktreeAuditItem {
            repo_root,
            worktree_path: wt.worktree_path.clone(),
            pool_kind: wt.pool_kind.clone(),
            branch: None,
            detached_head: false,
            size_bytes: stats.total_bytes,
            idle_hours,
            disposition: WorktreeDisposition::OrphanedPrunable,
            safe_ignored_count: 0,
            reasons: vec![format!(
                "report-only: cross-host orphaned/prunable AI worktree (missing gitdir: {})",
                missing_gitdir.display()
            )],
            suggested_command: None,
            bundle_backup_command: None,
        });
    }

    let git_info = inspect_git_worktree(&wt.worktree_path);
    let detached_head = git_info.is_git_repo && git_info.branch.is_none();

    // 2. Check Git cleanliness / integrity risks.
    let mut dirty_reasons = Vec::new();
    if !git_info.is_git_repo {
        dirty_reasons.push("not a valid git worktree".into());
    }
    if git_info.in_progress_op {
        dirty_reasons.push("git operation in progress (merge/rebase/bisect/cherry-pick)".into());
    }
    if git_info.has_lock_file {
        dirty_reasons.push("git lockfile present (index.lock or HEAD.lock)".into());
    }
    if git_info.dirty_tracked_or_untracked {
        dirty_reasons.push("uncommitted tracked, staged, or untracked changes".into());
    }
    if git_info.unrecognized_ignored_files > 0 {
        dirty_reasons.push(format!(
            "{} unrecognized ignored file(s) present",
            git_info.unrecognized_ignored_files
        ));
    }
    if git_info.head_sha.is_none() {
        dirty_reasons.push("unable to resolve HEAD commit".into());
    }
    if git_info
        .blockers
        .iter()
        .any(|b| b.contains("rev-parse --absolute-git-dir failed"))
    {
        dirty_reasons.push("git rev-parse --absolute-git-dir failed".into());
    }
    if detached_head && !git_info.head_on_remote {
        dirty_reasons.push("detached HEAD commit is not reachable from any remote ref".into());
    }

    if !dirty_reasons.is_empty() {
        return Some(WorktreeAuditItem {
            repo_root,
            worktree_path: wt.worktree_path.clone(),
            pool_kind: wt.pool_kind.clone(),
            branch: git_info.branch,
            detached_head,
            size_bytes: stats.total_bytes,
            idle_hours,
            disposition: WorktreeDisposition::DirtyOrRisky,
            safe_ignored_count: git_info.safe_ignored_count,
            reasons: dirty_reasons,
            suggested_command: None,
            bundle_backup_command: None,
        });
    }

    // 3. Clean working tree and HEAD is reachable from a remote tracking ref -> CleanPushed.
    let remove_cmd = format!(
        "git -C {} worktree remove {}",
        shell_quote_path(&repo_root),
        shell_quote_path(&wt.worktree_path)
    );

    if git_info.head_on_remote {
        let mut reasons = vec![format!(
            "clean working tree ({}); HEAD reachable from a remote tracking ref",
            git_info.branch.as_deref().unwrap_or("detached HEAD")
        )];
        if git_info.safe_ignored_count > 0 {
            if git_info.safe_ignored_examples.is_empty() {
                reasons.push(format!(
                    "+{} regenerable ignored cache(s)",
                    git_info.safe_ignored_count
                ));
            } else {
                reasons.push(format!(
                    "+{} regenerable ignored cache(s): {}",
                    git_info.safe_ignored_count,
                    git_info.safe_ignored_examples.join(", ")
                ));
            }
        }
        if git_info.stash_count > 0 {
            reasons.push(format!(
                "note: repo has {} stash entry/entries (preserved in main .git)",
                git_info.stash_count
            ));
        }
        return Some(WorktreeAuditItem {
            repo_root,
            worktree_path: wt.worktree_path.clone(),
            pool_kind: wt.pool_kind.clone(),
            branch: git_info.branch,
            detached_head,
            size_bytes: stats.total_bytes,
            idle_hours,
            disposition: WorktreeDisposition::CleanPushed,
            safe_ignored_count: git_info.safe_ignored_count,
            reasons,
            suggested_command: Some(remove_cmd),
            bundle_backup_command: None,
        });
    }

    // 4. Clean working tree on a local named branch -> CleanLocalOnly.
    // `git worktree remove` preserves the branch ref in `.git`; also offer a bundle backup command.
    if let Some(ref branch_name) = git_info.branch {
        let safe_repo = sanitize_basename(&repo_root);
        let safe_branch: String = branch_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let bundle_path = policy
            .state_dir
            .join("bundles")
            .join(format!("{}-{}.bundle", safe_repo, safe_branch));
        let bundle_cmd = format!(
            "git -C {} bundle create {} {}",
            shell_quote_path(&repo_root),
            shell_quote_path(&bundle_path),
            shell_quote(branch_name)
        );
        let mut reasons = vec![format!(
            "clean working tree on local-only branch '{}'; git worktree remove preserves the branch ref in .git",
            branch_name
        )];
        if git_info.safe_ignored_count > 0 {
            if git_info.safe_ignored_examples.is_empty() {
                reasons.push(format!(
                    "+{} regenerable ignored cache(s)",
                    git_info.safe_ignored_count
                ));
            } else {
                reasons.push(format!(
                    "+{} regenerable ignored cache(s): {}",
                    git_info.safe_ignored_count,
                    git_info.safe_ignored_examples.join(", ")
                ));
            }
        }
        if git_info.stash_count > 0 {
            reasons.push(format!(
                "note: repo has {} stash entry/entries (preserved in main .git)",
                git_info.stash_count
            ));
        }
        return Some(WorktreeAuditItem {
            repo_root,
            worktree_path: wt.worktree_path.clone(),
            pool_kind: wt.pool_kind.clone(),
            branch: Some(branch_name.clone()),
            detached_head: false,
            size_bytes: stats.total_bytes,
            idle_hours,
            disposition: WorktreeDisposition::CleanLocalOnly,
            safe_ignored_count: git_info.safe_ignored_count,
            reasons,
            suggested_command: Some(remove_cmd),
            bundle_backup_command: Some(bundle_cmd),
        });
    }

    // Defensive fallback (should already be covered by detached + !head_on_remote above).
    Some(WorktreeAuditItem {
        repo_root,
        worktree_path: wt.worktree_path.clone(),
        pool_kind: wt.pool_kind.clone(),
        branch: git_info.branch,
        detached_head,
        size_bytes: stats.total_bytes,
        idle_hours,
        disposition: WorktreeDisposition::DirtyOrRisky,
        safe_ignored_count: git_info.safe_ignored_count,
        reasons: vec!["unclassified git worktree state (fail-closed)".into()],
        suggested_command: None,
        bundle_backup_command: None,
    })
}

pub fn render_worktrees_audit(rep: &WorktreesAuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Git Worktrees Audit ({} worktree(s), {} total):\n",
        rep.total_worktrees,
        format_bytes(rep.total_bytes)
    ));
    out.push_str(&format!(
        "  clean_pushed:     {}\n",
        format_bytes(rep.clean_pushed_bytes)
    ));
    out.push_str(&format!(
        "  clean_local_only: {}\n",
        format_bytes(rep.clean_local_only_bytes)
    ));
    out.push_str(&format!(
        "  dirty_or_risky:   {}\n",
        format_bytes(rep.dirty_or_risky_bytes)
    ));
    out.push_str(&format!(
        "  active_protected:  {}\n",
        format_bytes(rep.active_protected_bytes)
    ));
    if rep.orphaned_prunable_bytes > 0
        || rep
            .items
            .iter()
            .any(|i| i.disposition == WorktreeDisposition::OrphanedPrunable)
    {
        out.push_str(&format!(
            "  orphaned_prunable: {}\n",
            format_bytes(rep.orphaned_prunable_bytes)
        ));
    }

    if !rep.items.is_empty() {
        out.push_str("\nWorktrees:\n");
        for item in &rep.items {
            let branch_disp = match (&item.branch, item.detached_head) {
                (Some(b), _) => b.as_str(),
                (None, true) => "(detached)",
                (None, false) => "(unknown)",
            };
            let safe_ignored_suffix = if item.safe_ignored_count > 0 {
                format!("  safe_ignored={}", item.safe_ignored_count)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "  {:>10}  {:16}  {:15}  idle={:>6.1}h  branch={}{}  {}\n",
                format_bytes(item.size_bytes),
                item.disposition.as_str(),
                item.pool_kind,
                item.idle_hours,
                branch_disp,
                safe_ignored_suffix,
                item.worktree_path.display()
            ));
            for r in &item.reasons {
                out.push_str(&format!("      reason: {}\n", r));
            }
            if let Some(ref cmd) = item.suggested_command {
                out.push_str(&format!("      remove: {}\n", cmd));
            }
            if let Some(ref bcmd) = item.bundle_backup_command {
                out.push_str(&format!("      backup: {}\n", bcmd));
            }
        }
    }

    if !rep.bloated_git_repos.is_empty() {
        out.push_str(&format!(
            "\nBloated .git / .git/lfs Directories ({} repo(s)):\n",
            rep.bloated_git_repos.len()
        ));
        for repo in &rep.bloated_git_repos {
            let lfs_suffix = if repo.git_lfs_bytes > 0 {
                if repo.git_lfs_prunable_objects > 0 {
                    format!(
                        " (lfs: {}, ~{} prunable across {} object(s))",
                        format_bytes(repo.git_lfs_bytes),
                        format_bytes(repo.git_lfs_prunable_bytes),
                        repo.git_lfs_prunable_objects
                    )
                } else {
                    format!(" (lfs: {})", format_bytes(repo.git_lfs_bytes))
                }
            } else {
                String::new()
            };
            out.push_str(&format!(
                "  {:>10}{}  {}\n      gc: {}\n",
                format_bytes(repo.git_dir_bytes),
                lfs_suffix,
                repo.repo_path.display(),
                repo.suggested_command
            ));
            if let Some(ref lfs_cmd) = repo.lfs_suggested_command {
                out.push_str(&format!("      lfs: {}\n", lfs_cmd));
            }
        }
    }

    out
}

/// Strictly read-only estimator for how many bytes inside `<repo_dir>/.git/lfs/objects`
/// can be safely reclaimed by `git lfs prune`.
///
/// - Cached in `DirSizeCache`'s `kv_cache` for 6 hours keyed by lightweight `.git` mtimes
///   (`<0.05ms` warm!).
/// - Strategy A: `git -C <repo> lfs prune --dry-run --verbose` (10s timeout) when `git-lfs`
///   is installed and succeeds.
/// - Strategy B: pure-Rust + plain `git` fallback (`ls-tree -r -l HEAD` + `cat-file --batch`)
///   comparing local `.git/lfs/objects` (>= 3 days old) against LFS pointer OIDs referenced
///   by `HEAD`.
pub fn estimate_prunable_git_lfs(
    repo_dir: &Path,
    dir_cache: Option<&DirSizeCache>,
    now_ts: i64,
) -> Option<GitLfsPruneEstimate> {
    let dot_git = repo_dir.join(".git");
    let dot_git_meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if !dot_git_meta.is_dir() || dot_git_meta.file_type().is_symlink() {
        return None;
    }
    let expected_dev = dot_git_meta.dev();

    let lfs_dir = dot_git.join("lfs");
    let lfs_objects_dir = lfs_dir.join("objects");
    if !is_same_dev_dir(&lfs_dir, expected_dev) || !is_same_dev_dir(&lfs_objects_dir, expected_dev)
    {
        return None;
    }

    let path_mtime = |p: &Path| -> i64 {
        std::fs::symlink_metadata(p)
            .map(|m| m.mtime())
            .unwrap_or(0)
    };
    let stamp = GitLfsPruneStamp {
        lfs_objects_mtime: path_mtime(&lfs_objects_dir),
        head_mtime: path_mtime(&dot_git.join("HEAD")),
        packed_refs_mtime: path_mtime(&dot_git.join("packed-refs")),
        refs_mtime: path_mtime(&dot_git.join("refs")),
    };

    let cache_key = format!("git_lfs_prune:{}", repo_dir.display());
    if let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, GIT_LFS_PRUNE_CACHE_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedGitLfsPruneEstimate>(&raw)
        && cached.schema == GIT_LFS_PRUNE_CACHE_SCHEMA
        && cached.stamp == stamp
    {
        return Some(cached.estimate);
    }

    let local_objects = scan_local_lfs_objects(&lfs_objects_dir, expected_dev);
    if local_objects.is_empty() {
        return None;
    }

    let estimate = estimate_git_lfs_via_dry_run(repo_dir, &lfs_objects_dir, expected_dev, &local_objects)
        .or_else(|| estimate_git_lfs_via_oid_head_diff(repo_dir, &local_objects, now_ts))?;

    if let Some(dc) = dir_cache {
        let payload = CachedGitLfsPruneEstimate {
            schema: GIT_LFS_PRUNE_CACHE_SCHEMA,
            stamp,
            estimate: estimate.clone(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            dc.put_kv(&cache_key, json, now_ts);
        }
    }

    Some(estimate)
}

fn is_hex_oid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn file_logical_or_sparse_bytes(meta: &std::fs::Metadata) -> u64 {
    let allocated = meta.blocks().saturating_mul(512);
    if allocated > 0 && allocated < meta.len() {
        allocated
    } else {
        meta.len()
    }
}

/// Walk `.git/lfs/objects/<aa>/<bb>/<64-hex-oid>` strictly without following symlinks or
/// crossing devices, returning `oid_lowercase -> (size_bytes, mtime_secs)`.
fn scan_local_lfs_objects(lfs_objects_dir: &Path, expected_dev: u64) -> HashMap<String, (u64, i64)> {
    let mut objects = HashMap::new();
    let Ok(level1) = std::fs::read_dir(lfs_objects_dir) else {
        return objects;
    };
    for e1 in level1.flatten() {
        let p1 = e1.path();
        if !is_same_dev_dir(&p1, expected_dev) {
            continue;
        }
        let n1 = e1.file_name();
        let n1s = n1.to_string_lossy();
        if n1s.len() != 2 || !n1s.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(level2) = std::fs::read_dir(&p1) else {
            continue;
        };
        for e2 in level2.flatten() {
            let p2 = e2.path();
            if !is_same_dev_dir(&p2, expected_dev) {
                continue;
            }
            let n2 = e2.file_name();
            let n2s = n2.to_string_lossy();
            if n2s.len() != 2 || !n2s.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let Ok(level3) = std::fs::read_dir(&p2) else {
                continue;
            };
            for e3 in level3.flatten() {
                let p3 = e3.path();
                let Ok(meta) = std::fs::symlink_metadata(&p3) else {
                    continue;
                };
                if !meta.is_file() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
                    continue;
                }
                let oid_raw = e3.file_name().to_string_lossy().into_owned();
                if !is_hex_oid(&oid_raw) {
                    continue;
                }
                let size_bytes = file_logical_or_sparse_bytes(&meta);
                objects.insert(oid_raw.to_ascii_lowercase(), (size_bytes, meta.mtime()));
            }
        }
    }
    objects
}

fn run_git_bytes_with_timeout(
    repo_dir: &Path,
    args: &[&str],
    stdin_bytes: Option<Vec<u8>>,
    timeout: Duration,
) -> Option<(bool, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new("git");
    // Disable fsmonitor/auto-maintenance/auto-gc so read-only git probes NEVER spawn
    // background daemons (e.g. `git fsmonitor--daemon`) that inherit stdout/stderr pipe FDs!
    cmd.arg("-C")
        .arg(repo_dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().ok()?;

    let in_thread = if let Some(payload) = stdin_bytes {
        let mut in_pipe = child.stdin.take();
        Some(std::thread::spawn(move || {
            if let Some(ref mut p) = in_pipe {
                let _ = p.write_all(&payload);
                let _ = p.flush();
            }
            drop(in_pipe);
        }))
    } else {
        None
    };

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let _out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let _err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    if let Some(h) = in_thread {
        let _ = h.join();
    }
    // Bounded pipe drain: if a grandchild process ever inherited stdout/stderr FDs,
    // never hang indefinitely waiting for EOF after the direct git child already exited.
    let drain_timeout = Duration::from_millis(500);
    let stdout = out_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stderr = err_rx.recv_timeout(drain_timeout).unwrap_or_default();
    Some((status.success(), stdout, stderr))
}

/// Strategy A: `git -C <repo> lfs prune --dry-run --verbose` (10s timeout, strictly read-only).
fn estimate_git_lfs_via_dry_run(
    repo_dir: &Path,
    lfs_objects_dir: &Path,
    expected_dev: u64,
    local_objects: &HashMap<String, (u64, i64)>,
) -> Option<GitLfsPruneEstimate> {
    let (ok, stdout, stderr) = run_git_bytes_with_timeout(
        repo_dir,
        &["lfs", "prune", "--dry-run", "--verbose"],
        None,
        Duration::from_secs(10),
    )?;
    if !ok {
        return None;
    }

    let mut combined = String::from_utf8_lossy(&stdout).into_owned();
    if !stderr.is_empty() {
        combined.push('\n');
        combined.push_str(&String::from_utf8_lossy(&stderr));
    }
    parse_git_lfs_dry_run_output(&combined, lfs_objects_dir, expected_dev, local_objects)
}

fn parse_git_lfs_dry_run_output(
    output: &str,
    lfs_objects_dir: &Path,
    expected_dev: u64,
    local_objects: &HashMap<String, (u64, i64)>,
) -> Option<GitLfsPruneEstimate> {
    let total_objects = local_objects.len();
    let total_bytes: u64 = local_objects
        .values()
        .fold(0u64, |acc, (sz, _)| acc.saturating_add(*sz));

    let mut pruned_oids: HashSet<String> = HashSet::new();
    let mut parsed_local_count: Option<usize> = None;
    let mut parsed_retained_count: Option<usize> = None;
    let mut parsed_summary_pruned: Option<(usize, Option<u64>)> = None;

    for raw_line in output.split(['\n', '\r']) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Parse summary line: e.g. `prune: 4 local object(s), 2 retained, done.`
        if lower.contains("local object") {
            let tokens: Vec<&str> = lower.split_whitespace().collect();
            for win in tokens.windows(3) {
                if win[1] == "local" && win[2].starts_with("object")
                    && let Ok(n) = win[0].trim_matches(|c: char| !c.is_ascii_digit()).parse::<usize>()
                {
                    parsed_local_count = Some(n);
                }
            }
            for win in tokens.windows(2) {
                if win[1].starts_with("retained")
                    && let Ok(r) = win[0].trim_matches(|c: char| !c.is_ascii_digit()).parse::<usize>()
                {
                    parsed_retained_count = Some(r);
                }
            }
        }

        // Parse summary line: e.g. `2 files would be pruned (12.5 MB)` or `0 files would be pruned`
        if lower.contains("would be pruned") {
            let tokens: Vec<&str> = lower.split_whitespace().collect();
            for win in tokens.windows(2) {
                if win[1].starts_with("file")
                    && let Ok(n) = win[0].trim_matches(|c: char| !c.is_ascii_digit()).parse::<usize>()
                {
                    let bytes_hint = parse_parenthesized_size(line);
                    parsed_summary_pruned = Some((n, bytes_hint));
                }
            }
        }

        // Extract individual prunable 64-hex OIDs while strictly excluding `retain` lines.
        if lower.contains("retain") {
            continue;
        }
        if lower.contains("would prune")
            || lower.starts_with("* ")
            || (lower.starts_with("prune:") && !lower.contains("local object"))
        {
            for tok in line.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ':')) {
                if is_hex_oid(tok) {
                    pruned_oids.insert(tok.to_ascii_lowercase());
                }
            }
        }
    }

    if !pruned_oids.is_empty() {
        let mut prunable_bytes = 0u64;
        for oid in &pruned_oids {
            if let Some(&(sz, _)) = local_objects.get(oid) {
                prunable_bytes = prunable_bytes.saturating_add(sz);
            } else {
                let obj_path = lfs_objects_dir.join(&oid[0..2]).join(&oid[2..4]).join(oid);
                if let Ok(meta) = std::fs::symlink_metadata(&obj_path)
                    && meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.dev() == expected_dev
                {
                    prunable_bytes =
                        prunable_bytes.saturating_add(file_logical_or_sparse_bytes(&meta));
                }
            }
        }
        return Some(GitLfsPruneEstimate {
            total_objects,
            total_bytes,
            prunable_objects: pruned_oids.len(),
            prunable_bytes,
            method: "git-lfs-dry-run".into(),
        });
    }

    if let Some((count, bytes_opt)) = parsed_summary_pruned {
        if count == 0 {
            return Some(GitLfsPruneEstimate {
                total_objects,
                total_bytes,
                prunable_objects: 0,
                prunable_bytes: 0,
                method: "git-lfs-dry-run".into(),
            });
        }
        if let Some(bytes) = bytes_opt {
            return Some(GitLfsPruneEstimate {
                total_objects,
                total_bytes,
                prunable_objects: count,
                prunable_bytes: bytes.min(total_bytes),
                method: "git-lfs-dry-run".into(),
            });
        }
    }

    if let (Some(n), Some(r)) = (parsed_local_count, parsed_retained_count)
        && n == r
    {
        return Some(GitLfsPruneEstimate {
            total_objects,
            total_bytes,
            prunable_objects: 0,
            prunable_bytes: 0,
            method: "git-lfs-dry-run".into(),
        });
    }

    None
}

fn parse_parenthesized_size(line: &str) -> Option<u64> {
    let start = line.rfind('(')?;
    let end = line[start..].find(')')? + start;
    let inner = line[start + 1..end].trim();
    let mut parts = inner.split_whitespace();
    let num: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next()?.to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "b" | "bytes" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1024.0,
        "mb" => 1_000_000.0,
        "mib" => 1024.0 * 1024.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    if num.is_finite() && num >= 0.0 {
        Some((num * mult).round() as u64)
    } else {
        None
    }
}

/// Strategy B: Pure-Rust + plain `git` fallback (when `git-lfs` is unavailable or fails).
///
/// Inspects `HEAD` via `git ls-tree -r -l HEAD` + `git cat-file --batch` for standard
/// 80..=256-byte Git LFS pointer blobs, extracts every `oid sha256:<64-hex>`, and counts
/// local `.git/lfs/objects` entries NOT referenced by `HEAD` with mtime >= 3 days old.
fn estimate_git_lfs_via_oid_head_diff(
    repo_dir: &Path,
    local_objects: &HashMap<String, (u64, i64)>,
    now_ts: i64,
) -> Option<GitLfsPruneEstimate> {
    let (ok, ls_out, _) = run_git_bytes_with_timeout(
        repo_dir,
        &["ls-tree", "-r", "-l", "HEAD"],
        None,
        Duration::from_secs(5),
    )?;
    if !ok {
        return None;
    }

    let mut seen_blobs: HashSet<String> = HashSet::new();
    let mut candidate_blobs: Vec<String> = Vec::new();
    for raw_line in ls_out.split(|&b| b == b'\n') {
        if raw_line.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(raw_line);
        let Some((meta_part, _path)) = line.split_once('\t') else {
            continue;
        };
        let mut parts = meta_part.split_whitespace();
        let Some(_mode) = parts.next() else {
            continue;
        };
        let Some(obj_type) = parts.next() else {
            continue;
        };
        let Some(blob_hash) = parts.next() else {
            continue;
        };
        let Some(size_str) = parts.next() else {
            continue;
        };
        if obj_type != "blob" {
            continue;
        }
        let Ok(blob_size) = size_str.parse::<u64>() else {
            continue;
        };
        if (80..=256).contains(&blob_size) && seen_blobs.insert(blob_hash.to_string()) {
            candidate_blobs.push(blob_hash.to_string());
            if candidate_blobs.len() >= GIT_LFS_MAX_POINTER_BLOBS {
                break;
            }
        }
    }

    let mut head_referenced_oids: HashSet<String> = HashSet::new();
    if !candidate_blobs.is_empty() {
        let mut stdin_payload = Vec::with_capacity(candidate_blobs.len() * 42);
        for hash in &candidate_blobs {
            stdin_payload.extend_from_slice(hash.as_bytes());
            stdin_payload.push(b'\n');
        }
        let (cat_ok, cat_out, _) = run_git_bytes_with_timeout(
            repo_dir,
            &["cat-file", "--batch"],
            Some(stdin_payload),
            Duration::from_secs(10),
        )?;
        if !cat_ok {
            return None;
        }
        parse_cat_file_batch_lfs_oids(&cat_out, &mut head_referenced_oids);
    }

    let total_objects = local_objects.len();
    let mut total_bytes = 0u64;
    let mut prunable_objects = 0usize;
    let mut prunable_bytes = 0u64;

    for (oid, &(size_bytes, mtime)) in local_objects {
        total_bytes = total_bytes.saturating_add(size_bytes);
        if !head_referenced_oids.contains(oid)
            && now_ts.saturating_sub(mtime) >= GIT_LFS_RECENT_GRACE_SECS
        {
            prunable_objects += 1;
            prunable_bytes = prunable_bytes.saturating_add(size_bytes);
        }
    }

    Some(GitLfsPruneEstimate {
        total_objects,
        total_bytes,
        prunable_objects,
        prunable_bytes,
        method: "oid-head-diff".into(),
    })
}

/// Parse framed `git cat-file --batch` output (safe for arbitrary binary blobs) and collect
/// every `oid sha256:<64-hex>` line from Git LFS pointer files.
fn parse_cat_file_batch_lfs_oids(data: &[u8], out_oids: &mut HashSet<String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(nl_rel) = data[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header_bytes = &data[pos..pos + nl_rel];
        pos += nl_rel + 1;

        let header = String::from_utf8_lossy(header_bytes);
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() == 2 && parts[1] == "missing" {
            continue;
        }
        if parts.len() < 3 {
            break;
        }
        let Ok(size) = parts[2].parse::<usize>() else {
            break;
        };
        if pos.saturating_add(size) > data.len() {
            break;
        }
        let payload = &data[pos..pos + size];
        pos += size;
        if pos < data.len() && data[pos] == b'\n' {
            pos += 1;
        }

        if parts[1] != "blob" {
            continue;
        }
        for line_bytes in payload.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(line_bytes);
            let trimmed = line.trim_end_matches('\r').trim();
            if let Some(rest) = trimmed.strip_prefix("oid sha256:")
                && is_hex_oid(rest)
            {
                out_oids.insert(rest.to_ascii_lowercase());
            }
        }
    }
}

fn resolve_main_repo_root(wt_path: &Path) -> Option<PathBuf> {
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(wt_path)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "rev-parse",
            "--git-common-dir",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !raw.is_empty() {
            let p = PathBuf::from(&raw);
            let abs = if p.is_absolute() {
                p
            } else {
                wt_path.join(p)
            };
            let canon = canonical_or_raw(&abs);
            if canon.file_name().and_then(|s| s.to_str()) == Some(".git")
                && let Some(parent) = canon.parent()
            {
                return Some(parent.to_path_buf());
            }
            return Some(canon);
        }
    }

    // Fallback: parse `gitdir: <path>` from the worktree's `.git` file.
    if let Ok(raw) = std::fs::read_to_string(wt_path.join(".git"))
        && let Some(rest) = raw
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("gitdir:"))
            .map(str::trim)
    {
        let p = PathBuf::from(rest);
        let abs = if p.is_absolute() {
            p
        } else {
            wt_path.join(p)
        };
        let canon = canonical_or_raw(&abs);
        // Typically `<repo>/.git/worktrees/<name>` -> walk up to parent of `.git`.
        if let Some(worktrees_dir) = canon.parent()
            && worktrees_dir.file_name().and_then(|s| s.to_str()) == Some("worktrees")
            && let Some(dot_git) = worktrees_dir.parent()
            && dot_git.file_name().and_then(|s| s.to_str()) == Some(".git")
            && let Some(repo) = dot_git.parent()
        {
            return Some(repo.to_path_buf());
        }
    }

    None
}

/// Detect whether a linked Git worktree's `.git` file contains `gitdir: <target>`
/// pointing to a non-existent path on this host (e.g. a macOS worktree synced onto Linux).
pub fn detect_orphaned_gitdir(wt_path: &Path) -> Option<PathBuf> {
    let dot_git = wt_path.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4096 {
        return None;
    }
    let raw = std::fs::read_to_string(&dot_git).ok()?;
    let target_raw = raw
        .lines()
        .find_map(|line| line.strip_prefix("gitdir:"))?
        .trim();
    if target_raw.is_empty() {
        return None;
    }
    let p = Path::new(target_raw);
    let resolved = if p.is_absolute() {
        p.to_path_buf()
    } else {
        wt_path.join(p)
    };
    if !resolved.exists() {
        Some(resolved)
    } else {
        None
    }
}

fn find_repo_worktree_pools(proj_dir: &Path, expected_dev: u64) -> Vec<PathBuf> {
    let mut pools = Vec::new();
    for fixed in [
        ".codex-worktrees",
        ".claude/worktrees",
        ".claude-worktrees",
        ".codex/worktrees",
        ".worktrees",
        ".agent-worktrees",
    ] {
        let p = proj_dir.join(fixed);
        if is_same_dev_dir(&p, expected_dev) {
            pools.push(p);
        }
    }
    if let Ok(entries) = std::fs::read_dir(proj_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with("-worktrees") || name.ends_with("_worktrees") {
                let p = entry.path();
                if is_same_dev_dir(&p, expected_dev) {
                    pools.push(p);
                }
            }
        }
    }
    pools.sort();
    pools.dedup();
    pools
}

fn is_same_dev_dir(path: &Path, expected_dev: u64) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink() && m.dev() == expected_dev)
        .unwrap_or(false)
}

fn shell_quote_path(path: &Path) -> String {
    shell_quote(&path.to_string_lossy())
}

fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '@' | '+' | '='))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Mode, QuarantineConfig, T3Config, VolumeConfig};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    #[test]
    fn bloated_git_dir_above_threshold_is_reported_with_gc_command() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("projects/bloated-repo");
        let dot_git = proj.join(".git/objects/pack");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::write(dot_git.join("pack-big.pack"), vec![7u8; 8192]).unwrap();

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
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
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "v".into(),
                path: tmp.path().join("projects"),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: true,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        let rep = audit_worktrees_with_git_threshold(&policy, 4096).unwrap();
        assert_eq!(rep.bloated_git_repos.len(), 1);
        assert_eq!(rep.bloated_git_repos[0].repo_path, proj);
        assert!(rep.bloated_git_repos[0].git_dir_bytes >= 4096);
        assert!(rep.bloated_git_repos[0].suggested_command.contains("gc --prune=now"));
        let rendered = render_worktrees_audit(&rep);
        assert!(rendered.contains("Bloated .git"));
    }

    #[test]
    fn audit_discovers_all_ai_worktree_pools_cross_host_orphaned_and_git_lfs() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("projects/cross-host-repo");
        let lfs_dir = proj.join(".git/lfs/objects/aa");
        std::fs::create_dir_all(&lfs_dir).unwrap();
        std::fs::write(lfs_dir.join("blob.bin"), vec![1u8; 8192]).unwrap();

        let pools = [
            ".codex-worktrees/lane-codex",
            ".claude/worktrees/lane-claude",
            ".claude-worktrees/lane-claude-flat",
            ".codex/worktrees/lane-codex-nested",
            ".worktrees/lane-generic",
            ".agent-worktrees/lane-agent",
        ];
        for rel in pools {
            let wt = proj.join(rel);
            std::fs::create_dir_all(&wt).unwrap();
            std::fs::write(
                wt.join(".git"),
                format!("gitdir: /Users/moritz/missing-host/repo/.git/worktrees/{}\n", rel),
            )
            .unwrap();
            std::fs::write(wt.join("data.bin"), vec![2u8; 2048]).unwrap();
        }

        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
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
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "v".into(),
                path: tmp.path().join("projects"),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: true,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };

        // Thresholds: git_dir = 1 GiB (not met), lfs = 4 KiB (met!).
        let rep = audit_worktrees_with_thresholds(&policy, BLOATED_GIT_DIR_THRESHOLD_BYTES, 4096)
            .unwrap();
        assert_eq!(rep.total_worktrees, 6);
        assert!(rep.orphaned_prunable_bytes >= 6 * 2048);
        assert_eq!(rep.clean_pushed_bytes, 0);
        for item in &rep.items {
            assert_eq!(item.disposition, WorktreeDisposition::OrphanedPrunable);
            assert!(item.suggested_command.is_none());
            assert!(
                item.reasons
                    .iter()
                    .any(|r| r.contains("orphaned/prunable") && r.contains("missing gitdir"))
            );
        }

        assert_eq!(rep.bloated_git_repos.len(), 1);
        assert!(rep.bloated_git_repos[0].git_lfs_bytes >= 8192);
        assert!(
            rep.bloated_git_repos[0]
                .lfs_suggested_command
                .as_deref()
                .unwrap_or("")
                .contains("lfs prune --dry-run")
        );
        let rendered = render_worktrees_audit(&rep);
        assert!(rendered.contains("orphaned_prunable:"));
        assert!(rendered.contains("lfs:"));
    }

    #[test]
    fn estimate_prunable_git_lfs_oid_head_diff_and_kv_cache() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let set_mtime = |p: &Path, ts: i64| {
            let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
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
            assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
        };

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("projects/lfs-repo");
        std::fs::create_dir_all(&repo).unwrap();

        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .expect("git invocation");
            assert!(
                st.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&st.stderr)
            );
        };

        run_git(&["init"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);

        let oid_ref = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let oid_old_unref = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let oid_new_unref = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        // Commit a valid Git LFS pointer for `oid_ref` plus a ~120-byte non-UTF8 binary file
        // to prove `cat-file --batch` framing handles arbitrary binary blobs safely.
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 32768\n",
            oid_ref
        );
        std::fs::write(repo.join("model.safetensors"), pointer).unwrap();
        std::fs::write(repo.join("binary_120b.dat"), vec![0xffu8; 120]).unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "add lfs pointer and small binary"]);

        let write_lfs_obj = |oid: &str, bytes: usize, mtime: i64| -> PathBuf {
            let p = repo
                .join(".git/lfs/objects")
                .join(&oid[0..2])
                .join(&oid[2..4])
                .join(oid);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, vec![3u8; bytes]).unwrap();
            set_mtime(&p, mtime);
            p
        };

        let now_ts = Utc::now().timestamp();
        let ten_days_ago = now_ts - 10 * 86_400;
        let one_hour_ago = now_ts - 3_600;

        write_lfs_obj(oid_ref, 32 * 1024, ten_days_ago);
        let old_unref_path = write_lfs_obj(oid_old_unref, 64 * 1024, ten_days_ago);
        write_lfs_obj(oid_new_unref, 16 * 1024, one_hour_ago);

        // 1. Direct Strategy B (`oid-head-diff`) verification:
        let lfs_objects_dir = repo.join(".git/lfs/objects");
        let dev = std::fs::symlink_metadata(&repo).unwrap().dev();
        let local_objs = scan_local_lfs_objects(&lfs_objects_dir, dev);
        assert_eq!(local_objs.len(), 3);

        let est = estimate_git_lfs_via_oid_head_diff(&repo, &local_objs, now_ts)
            .expect("oid-head-diff estimate must succeed on valid git repo");
        assert_eq!(est.method, "oid-head-diff");
        assert_eq!(est.total_objects, 3);
        assert_eq!(est.total_bytes, (32 + 64 + 16) * 1024);
        assert_eq!(est.prunable_objects, 1);
        assert_eq!(est.prunable_bytes, 64 * 1024);

        // 2. End-to-end `estimate_prunable_git_lfs` + `DirSizeCache` KV caching:
        let cache = DirSizeCache::open(&tmp.path().join("state")).unwrap();
        let est1 = estimate_prunable_git_lfs(&repo, Some(&cache), now_ts)
            .expect("estimate_prunable_git_lfs must succeed");
        assert_eq!(est1.prunable_objects, 1);
        assert_eq!(est1.prunable_bytes, 64 * 1024);

        let kv_key = format!("git_lfs_prune:{}", repo.display());
        assert!(
            cache
                .get_kv(&kv_key, GIT_LFS_PRUNE_CACHE_TTL_SECS, now_ts)
                .is_some(),
            "estimate must be persisted into DirSizeCache kv_cache"
        );

        // Remove the old unreferenced object without changing `.git/lfs/objects` top mtime:
        // warm KV cache must return the cached estimate in <0.05ms!
        let objs_top_mtime = std::fs::symlink_metadata(&lfs_objects_dir)
            .unwrap()
            .mtime();
        std::fs::remove_file(&old_unref_path).unwrap();
        set_mtime(&lfs_objects_dir, objs_top_mtime);
        let est_cached = estimate_prunable_git_lfs(&repo, Some(&cache), now_ts + 10)
            .expect("cached estimate must hit kv_cache");
        assert_eq!(est_cached.prunable_objects, 1);
        assert_eq!(est_cached.prunable_bytes, 64 * 1024);

        // Bumping `.git/HEAD` mtime invalidates the lightweight stamp -> live recompute sees 0 prunable!
        set_mtime(&repo.join(".git/HEAD"), now_ts + 20);
        let est_recomputed = estimate_prunable_git_lfs(&repo, Some(&cache), now_ts + 20)
            .expect("invalidated stamp must recompute");
        assert_eq!(est_recomputed.prunable_objects, 0);
        assert_eq!(est_recomputed.prunable_bytes, 0);

        // 3. Strategy A (`git-lfs-dry-run`) output parser sanity: ignores `retain` lines, sums `would prune` OIDs!
        let fake_dry_run = format!(
            "prune: 3 local object(s), 2 retained, done.\n\
             prune: retain {} (HEAD)\n\
             prune: would prune {}\n\
             prune: 1 file(s) would be pruned (64 KB)\n",
            oid_ref, oid_old_unref
        );
        let parsed = parse_git_lfs_dry_run_output(&fake_dry_run, &lfs_objects_dir, dev, &local_objs)
            .expect("dry-run parser must parse verbose OID output");
        assert_eq!(parsed.method, "git-lfs-dry-run");
        assert_eq!(parsed.prunable_objects, 1);
        assert_eq!(parsed.prunable_bytes, 64 * 1024);

        // 4. `audit_worktrees_with_thresholds` + `render_worktrees_audit` surface prunable counts:
        write_lfs_obj(oid_old_unref, 64 * 1024, ten_days_ago);
        set_mtime(&repo.join(".git/HEAD"), now_ts + 30);
        let mut volumes = BTreeMap::new();
        volumes.insert(
            "v".into(),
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
        let mut roots = BTreeMap::new();
        roots.insert(
            "projects".into(),
            RootConfig {
                volume: "v".into(),
                path: tmp.path().join("projects"),
                kind: RootKind::Projects,
                quarantine_dir: None,
                allow_project_config: false,
                budget_gib: None,
                require_lease: false,
                protect: Vec::new(),
                opt_in_subdirs: Vec::new(),
                classes: BTreeMap::new(),
            },
        );
        let policy = Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: tmp.path().join("state2"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes,
            roots,
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: Default::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        };
        let audit =
            audit_worktrees_with_thresholds(&policy, BLOATED_GIT_DIR_THRESHOLD_BYTES, 16 * 1024)
                .unwrap();
        assert_eq!(audit.bloated_git_repos.len(), 1);
        assert_eq!(audit.bloated_git_repos[0].git_lfs_prunable_objects, 1);
        assert_eq!(audit.bloated_git_repos[0].git_lfs_prunable_bytes, 64 * 1024);
        let rendered = render_worktrees_audit(&audit);
        assert!(rendered.contains("prunable across 1 object(s)"));
    }
}

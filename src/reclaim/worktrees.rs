use crate::config::{Policy, RootConfig, RootKind};
use crate::detectors::external_queue::ExternalQueuesSnapshot;
use crate::detectors::git::inspect_git_worktree;
use crate::detectors::lease::LeaseStore;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::detectors::{ActivityState, canonical_or_raw};
use crate::error::Result;
use crate::fs::{is_hard_denied_path, measure_directory, sanitize_basename};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use jwalk::rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const BLOATED_GIT_DIR_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const BLOATED_GIT_LFS_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB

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
    seen_worktrees: &mut HashSet<PathBuf>,
    seen_repos: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredWorktree>,
    bloated_git_repos: &mut Vec<BloatedGitRepo>,
) {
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
                    bloated_git_repos.push(BloatedGitRepo {
                        repo_path: proj_dir.clone(),
                        git_dir_bytes: git_stats.total_bytes,
                        git_lfs_bytes,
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
                format!(" (lfs: {})", format_bytes(repo.git_lfs_bytes))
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

fn resolve_main_repo_root(wt_path: &Path) -> Option<PathBuf> {
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(wt_path)
        .args(["rev-parse", "--git-common-dir"])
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
}

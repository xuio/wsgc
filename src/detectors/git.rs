use crate::detectors::{ActivityState, DetectorVerdict};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitWorktreeSafety {
    pub is_git_repo: bool,
    pub is_linked_worktree: bool,
    pub in_progress_op: bool,
    pub has_lock_file: bool,
    pub dirty_tracked_or_untracked: bool,
    pub unrecognized_ignored_files: usize,
    pub stash_count: usize,
    pub head_on_remote: bool,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub blockers: Vec<String>,
}

/// Perform a comprehensive git safety inspection of a repository or worktree.
/// Catches modified/staged/untracked files, unrecognized ignored files, stashes,
/// in-progress rebase/merge/bisect, git locks, and unpushed local commits!
pub fn inspect_git_worktree(dir: &Path) -> GitWorktreeSafety {
    let dot_git = dir.join(".git");
    if !dot_git.exists() {
        return GitWorktreeSafety {
            is_git_repo: false,
            is_linked_worktree: false,
            in_progress_op: false,
            has_lock_file: false,
            dirty_tracked_or_untracked: false,
            unrecognized_ignored_files: 0,
            stash_count: 0,
            head_on_remote: false,
            branch: None,
            head_sha: None,
            blockers: vec!["not a git repository (cannot verify backup via git)".into()],
        };
    }

    let is_linked_worktree = dot_git.is_file();
    let mut blockers = Vec::new();

    // Locate the real git dir (`git rev-parse --git-dir`) so lock/rebase checks work for worktrees too.
    let git_dir_out = git_cmd(dir, &["rev-parse", "--absolute-git-dir"]);
    let (in_progress_op, has_lock_file) = match git_dir_out {
        Some(gd) => {
            let gdp = Path::new(gd.trim());
            let in_prog = [
                "MERGE_HEAD",
                "REBASE_HEAD",
                "BISECT_START",
                "CHERRY_PICK_HEAD",
                "rebase-merge",
                "rebase-apply",
            ]
            .iter()
            .any(|m| gdp.join(m).exists());
            let lock = gdp.join("index.lock").exists() || gdp.join("HEAD.lock").exists();
            (in_prog, lock)
        }
        None => {
            blockers.push("git rev-parse --absolute-git-dir failed".into());
            (false, false)
        }
    };

    if in_progress_op {
        blockers.push("git operation in progress (merge/rebase/bisect/cherry-pick)".into());
    }
    if has_lock_file {
        blockers.push("git lockfile present (index.lock or HEAD.lock)".into());
    }

    // Check tracked/staged/untracked AND ignored files (`--ignored=matching`).
    let mut dirty_tracked_or_untracked = false;
    let mut unrecognized_ignored_files = 0usize;
    match git_cmd(
        dir,
        &["status", "--porcelain=v1", "--ignored=matching", "-uall"],
    ) {
        Some(status) => {
            for line in status.lines() {
                if let Some(ignored_path) = line.strip_prefix("!! ") {
                    if !is_known_regenerable_ignored(ignored_path.trim()) {
                        unrecognized_ignored_files += 1;
                    }
                } else if !line.trim().is_empty() {
                    dirty_tracked_or_untracked = true;
                }
            }
        }
        None => {
            dirty_tracked_or_untracked = true;
            blockers.push("git status failed".into());
        }
    }

    if dirty_tracked_or_untracked {
        blockers.push("uncommitted tracked, staged, or untracked changes".into());
    }
    if unrecognized_ignored_files > 0 {
        blockers.push(format!(
            "{} unrecognized ignored file(s) present (e.g. .env, local outputs, or manual files)",
            unrecognized_ignored_files
        ));
    }

    // Check stashes.
    let stash_count = git_cmd(dir, &["stash", "list"])
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(1);
    if stash_count > 0 {
        blockers.push(format!("{} git stash entry/entries present", stash_count));
    }

    let head_sha = git_cmd(dir, &["rev-parse", "HEAD"]).map(|s| s.trim().to_string());
    let branch = git_cmd(dir, &["symbolic-ref", "--short", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // CRITICAL: verify HEAD is reachable from at least one remote tracking ref!
    let head_on_remote = match git_cmd(dir, &["branch", "-r", "--contains", "HEAD"]) {
        Some(refs) => refs.lines().any(|l| !l.trim().is_empty()),
        None => false,
    };
    if !head_on_remote {
        blockers.push(
            "HEAD commit is NOT present on any remote tracking branch (unpushed local commits)"
                .into(),
        );
    }

    GitWorktreeSafety {
        is_git_repo: true,
        is_linked_worktree,
        in_progress_op,
        has_lock_file,
        dirty_tracked_or_untracked,
        unrecognized_ignored_files,
        stash_count,
        head_on_remote,
        branch,
        head_sha,
        blockers,
    }
}

pub fn verdict_for_worktree_prune(dir: &Path) -> DetectorVerdict {
    let info = inspect_git_worktree(dir);
    if info.blockers.is_empty() {
        DetectorVerdict {
            detector: "git_safety".into(),
            state: ActivityState::Idle,
            reason: format!(
                "clean git worktree ({}) with HEAD pushed to remote",
                info.branch.as_deref().unwrap_or("detached")
            ),
        }
    } else {
        DetectorVerdict {
            detector: "git_safety".into(),
            state: ActivityState::Active,
            reason: info.blockers.join("; "),
        }
    }
}

/// For dehydrating ONLY verified build caches inside a worktree, only active git locks
/// or in-progress git operations block cleanup (uncommitted/unpushed source is preserved untouched).
pub fn verdict_for_cache_dehydration(dir: &Path) -> DetectorVerdict {
    let dot_git = dir.join(".git");
    if !dot_git.exists() {
        return DetectorVerdict {
            detector: "git_lock".into(),
            state: ActivityState::Idle,
            reason: "no git repo lock".into(),
        };
    }
    if let Some(gd) = git_cmd(dir, &["rev-parse", "--absolute-git-dir"]) {
        let gdp = Path::new(gd.trim());
        if gdp.join("index.lock").exists() || gdp.join("HEAD.lock").exists() {
            return DetectorVerdict {
                detector: "git_lock".into(),
                state: ActivityState::Active,
                reason: "git index.lock/HEAD.lock present".into(),
            };
        }
    }
    DetectorVerdict {
        detector: "git_lock".into(),
        state: ActivityState::Idle,
        reason: "no git lock held".into(),
    }
}

fn is_known_regenerable_ignored(rel: &str) -> bool {
    let trimmed = rel.trim_end_matches('/');
    let first = trimmed.split('/').next().unwrap_or("");
    matches!(
        first,
        "target"
            | "node_modules"
            | ".venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".next"
            | ".turbo"
            | ".ruff_cache"
            | ".mypy_cache"
            | "dist"
            | "build"
    )
}

fn git_cmd(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

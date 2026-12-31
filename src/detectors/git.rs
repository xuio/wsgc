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
    #[serde(default)]
    pub safe_ignored_count: usize,
    #[serde(default)]
    pub safe_ignored_examples: Vec<String>,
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
            safe_ignored_count: 0,
            safe_ignored_examples: Vec::new(),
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

    // Check tracked/staged/untracked AND ignored files (`--ignored=matching -z` for exact paths).
    let mut dirty_tracked_or_untracked = false;
    let mut unrecognized_ignored_files = 0usize;
    let mut safe_ignored_count = 0usize;
    let mut safe_ignored_examples: Vec<String> = Vec::new();
    match git_cmd(
        dir,
        &["status", "--porcelain=v1", "--ignored=matching", "-uall", "-z"],
    ) {
        Some(status) => {
            let mut entries = status.split('\0');
            while let Some(entry) = entries.next() {
                if entry.is_empty() {
                    continue;
                }
                if let Some(ignored_path) = entry.strip_prefix("!! ") {
                    if let Some(kind) = classify_safe_regenerable_ignored(dir, ignored_path) {
                        safe_ignored_count += 1;
                        if safe_ignored_examples.len() < 4
                            && !safe_ignored_examples.iter().any(|e| e == &kind)
                        {
                            safe_ignored_examples.push(kind);
                        }
                    } else {
                        unrecognized_ignored_files += 1;
                    }
                } else {
                    dirty_tracked_or_untracked = true;
                    // In `-z` mode, rename/copy records emit a second NUL-delimited source path.
                    let bytes = entry.as_bytes();
                    if bytes.len() >= 2
                        && matches!(bytes[0], b'R' | b'C')
                        || (bytes.len() >= 2 && matches!(bytes[1], b'R' | b'C'))
                    {
                        let _ = entries.next();
                    }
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
        safe_ignored_count,
        safe_ignored_examples,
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
        let mut reason = format!(
            "clean git worktree ({}) with HEAD pushed to remote",
            info.branch.as_deref().unwrap_or("detached")
        );
        if info.safe_ignored_count > 0 && info.unrecognized_ignored_files == 0 {
            if info.safe_ignored_examples.is_empty() {
                reason.push_str(&format!(
                    " (+{} regenerable ignored cache(s))",
                    info.safe_ignored_count
                ));
            } else {
                reason.push_str(&format!(
                    " (+{} regenerable ignored cache(s): {})",
                    info.safe_ignored_count,
                    info.safe_ignored_examples.join(", ")
                ));
            }
        }
        DetectorVerdict {
            detector: "git_safety".into(),
            state: ActivityState::Idle,
            reason,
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

/// Strict, narrow, evidence-verified classifier for ignored files/directories reported by
/// `git status --porcelain --ignored=matching`.
///
/// Returns `true` ONLY for demonstrably regenerable compiler/test cache directories or files
/// (backed by sibling build-project markers for ambiguous names such as `bin/`, `obj/`,
/// `target/`, `node_modules/`, `.next/`, `.gradle/`, `.build/`, or internal `pyvenv.cfg` /
/// `CACHEDIR.TAG` markers for `.venv/` / `venv/`).
/// NEVER allows `.env*`, credentials, databases, data/output files, or unknown ignored paths.
pub fn is_safe_regenerable_ignored(wt_path: &Path, rel_path: &str) -> bool {
    classify_safe_regenerable_ignored(wt_path, rel_path).is_some()
}

fn classify_safe_regenerable_ignored(wt_path: &Path, rel_path: &str) -> Option<String> {
    if rel_path.is_empty() {
        return None;
    }
    let had_trailing_slash = rel_path.ends_with('/');
    let trimmed = rel_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }

    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return None;
    }

    // Hard security/credential check first.
    if crate::fs::is_hard_denied_path(rel) {
        return None;
    }

    // Reject any path traversal (`..`, `.`, root, prefix) and extract normal UTF-8 components.
    let mut components: Vec<&str> = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(os) => {
                let s = os.to_str()?;
                if s.is_empty() {
                    return None;
                }
                components.push(s);
            }
            _ => return None,
        }
    }
    if components.is_empty() {
        return None;
    }

    // Defense-in-depth: explicitly reject sensitive, database, document, or raw-data filenames.
    for comp in &components {
        let lower = comp.to_ascii_lowercase();
        if lower == ".env"
            || lower.starts_with(".env.")
            || lower.ends_with(".sqlite")
            || lower.ends_with(".sqlite3")
            || lower.ends_with(".sqlite-wal")
            || lower.ends_with(".sqlite-shm")
            || lower.ends_with(".db")
            || lower.ends_with(".db-wal")
            || lower.ends_with(".db-shm")
            || lower.ends_with(".pdf")
            || lower.ends_with(".csv")
            || lower.ends_with(".raw")
            || lower.ends_with(".key")
            || lower.ends_with(".pem")
            || lower.ends_with(".p12")
            || lower.ends_with(".kdbx")
        {
            return None;
        }
    }

    let mut cur_parent = wt_path.to_path_buf();
    for (idx, comp) in components.iter().enumerate() {
        if idx > 0 && is_symlink(&cur_parent) {
            return None;
        }
        let is_last = idx + 1 == components.len();
        let comp_path = cur_parent.join(comp);
        if is_symlink(&comp_path) {
            return None;
        }
        let is_dir = is_non_symlink_dir_or_expected_dir(&comp_path, had_trailing_slash, is_last);

        // 1. Python bytecode caches: `__pycache__/` (any component) and `*.pyc` / `*.pyo`.
        if *comp == "__pycache__" && is_dir {
            return Some("__pycache__/".into());
        }
        if is_last && !had_trailing_slash && !comp_path.is_dir() {
            if comp.ends_with(".pyc") {
                return Some("*.pyc".into());
            }
            if comp.ends_with(".pyo") {
                return Some("*.pyo".into());
            }
        }

        // 2. Python test/lint/coverage caches.
        if matches!(
            *comp,
            ".pytest_cache" | ".mypy_cache" | ".ruff_cache" | ".tox" | ".hypothesis"
        ) && is_dir
        {
            return Some(format!("{}/", comp));
        }
        if is_last && !had_trailing_slash && *comp == ".coverage" && !comp_path.is_dir() {
            return Some(".coverage".into());
        }

        // 3. JS/TS `node_modules/` and frontend bundler caches ONLY with sibling `package.json`.
        if matches!(
            *comp,
            "node_modules" | ".next" | ".nuxt" | ".turbo" | ".parcel-cache" | ".vite"
        ) && is_dir
            && has_sibling_file(&cur_parent, "package.json")
        {
            return Some(format!("{}/", comp));
        }

        // 4. Rust `target/` ONLY with internal `CACHEDIR.TAG` OR sibling `Cargo.toml`.
        if *comp == "target"
            && is_dir
            && (has_sibling_file(&comp_path, "CACHEDIR.TAG")
                || has_sibling_file(&cur_parent, "Cargo.toml"))
        {
            return Some("target/".into());
        }

        // 5. .NET `bin/` or `obj/` ONLY with sibling `*.csproj`, `*.fsproj`, or `*.vbproj`.
        if matches!(*comp, "bin" | "obj") && is_dir && has_dotnet_project_sibling(&cur_parent) {
            return Some(format!("{}/", comp));
        }

        // 6. Gradle `.gradle/` and Swift/Gradle `.build/` ONLY with matching sibling project file.
        if *comp == ".gradle"
            && is_dir
            && (has_sibling_file(&cur_parent, "build.gradle")
                || has_sibling_file(&cur_parent, "build.gradle.kts"))
        {
            return Some(".gradle/".into());
        }
        if *comp == ".build"
            && is_dir
            && (has_sibling_file(&cur_parent, "Package.swift")
                || has_sibling_file(&cur_parent, "build.gradle")
                || has_sibling_file(&cur_parent, "build.gradle.kts"))
        {
            return Some(".build/".into());
        }

        // 7. Verified Python virtualenvs (`.venv/` or `venv/`) ONLY when internal `pyvenv.cfg`
        //    or `CACHEDIR.TAG` is present on disk.
        if matches!(*comp, ".venv" | "venv")
            && is_dir
            && (has_sibling_file(&comp_path, "pyvenv.cfg")
                || has_sibling_file(&comp_path, "CACHEDIR.TAG"))
        {
            return Some(".venv/".into());
        }

        cur_parent = comp_path;
    }

    None
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_non_symlink_dir_or_expected_dir(
    path: &Path,
    had_trailing_slash: bool,
    is_last: bool,
) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.is_dir() && !meta.file_type().is_symlink(),
        Err(_) => !is_last || had_trailing_slash,
    }
}

fn has_sibling_file(parent: &Path, filename: &str) -> bool {
    std::fs::metadata(parent.join(filename))
        .map(|m| m.is_file())
        .unwrap_or(false)
}

fn has_dotnet_project_sibling(parent: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();
        if (lower.ends_with(".csproj")
            || lower.ends_with(".fsproj")
            || lower.ends_with(".vbproj"))
            && std::fs::metadata(entry.path())
                .map(|m| m.is_file())
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn git_cmd(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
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
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn safe_regenerable_ignored_enforces_strict_evidence_rules() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path();

        // Python caches.
        std::fs::create_dir_all(wt.join("pkg/__pycache__")).unwrap();
        std::fs::write(wt.join("pkg/__pycache__/mod.cpython-312.pyc"), b"pyc").unwrap();
        std::fs::create_dir_all(wt.join(".pytest_cache")).unwrap();
        std::fs::create_dir_all(wt.join("sub/.mypy_cache")).unwrap();
        std::fs::create_dir_all(wt.join(".ruff_cache")).unwrap();
        std::fs::create_dir_all(wt.join(".tox")).unwrap();
        std::fs::create_dir_all(wt.join(".hypothesis")).unwrap();
        std::fs::write(wt.join(".coverage"), b"cov").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "pkg/__pycache__/"));
        assert!(is_safe_regenerable_ignored(
            wt,
            "pkg/__pycache__/mod.cpython-312.pyc"
        ));
        assert!(is_safe_regenerable_ignored(wt, "pkg/helper.pyo"));
        assert!(is_safe_regenerable_ignored(wt, ".pytest_cache/"));
        assert!(is_safe_regenerable_ignored(wt, "sub/.mypy_cache/"));
        assert!(is_safe_regenerable_ignored(wt, ".ruff_cache/"));
        assert!(is_safe_regenerable_ignored(wt, ".tox/"));
        assert!(is_safe_regenerable_ignored(wt, ".hypothesis/"));
        assert!(is_safe_regenerable_ignored(wt, ".coverage"));

        // .NET bin/ and obj/ ONLY with sibling *.csproj / *.fsproj / *.vbproj!
        std::fs::create_dir_all(wt.join("src/App/bin")).unwrap();
        std::fs::create_dir_all(wt.join("src/App/obj")).unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "src/App/bin/"));
        assert!(!is_safe_regenerable_ignored(wt, "src/App/obj/"));
        std::fs::write(wt.join("src/App/App.csproj"), "<Project/>").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "src/App/bin/"));
        assert!(is_safe_regenerable_ignored(wt, "src/App/obj/"));

        // Random top-level bin/ WITHOUT *.csproj MUST return false!
        std::fs::create_dir_all(wt.join("bin")).unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "bin/"));

        // Rust target/ ONLY with Cargo.toml or CACHEDIR.TAG.
        std::fs::create_dir_all(wt.join("crate_a/target")).unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "crate_a/target/"));
        std::fs::write(wt.join("crate_a/Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "crate_a/target/"));

        std::fs::create_dir_all(wt.join("crate_b/target")).unwrap();
        std::fs::write(
            wt.join("crate_b/target/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        assert!(is_safe_regenerable_ignored(wt, "crate_b/target/"));

        // JS node_modules/ and .next/.vite/ ONLY with sibling package.json.
        std::fs::create_dir_all(wt.join("web/node_modules")).unwrap();
        std::fs::create_dir_all(wt.join("web/.next")).unwrap();
        std::fs::create_dir_all(wt.join("web/.vite")).unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "web/node_modules/"));
        assert!(!is_safe_regenerable_ignored(wt, "web/.next/"));
        assert!(!is_safe_regenerable_ignored(wt, "web/.vite/"));
        std::fs::write(wt.join("web/package.json"), "{}").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "web/node_modules/"));
        assert!(is_safe_regenerable_ignored(wt, "web/.next/"));
        assert!(is_safe_regenerable_ignored(wt, "web/.vite/"));

        // Gradle .gradle/ and Swift .build/ ONLY with matching project files.
        std::fs::create_dir_all(wt.join("android/.gradle")).unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "android/.gradle/"));
        std::fs::write(wt.join("android/build.gradle.kts"), "").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "android/.gradle/"));

        std::fs::create_dir_all(wt.join("ios/.build")).unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "ios/.build/"));
        std::fs::write(wt.join("ios/Package.swift"), "").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "ios/.build/"));

        // Python virtualenvs (.venv/ and venv/) ONLY with pyvenv.cfg or CACHEDIR.TAG!
        std::fs::create_dir_all(wt.join("tools/altium-automation/.venv/lib")).unwrap();
        std::fs::write(wt.join("tools/altium-automation/.venv/.lock"), "").unwrap();
        assert!(!is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/lib/"
        ));
        assert!(!is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/.lock"
        ));
        std::fs::write(
            wt.join("tools/altium-automation/.venv/pyvenv.cfg"),
            "home = /usr/bin\n",
        )
        .unwrap();
        assert!(is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/"
        ));
        assert!(is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/pyvenv.cfg"
        ));
        assert!(is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/.lock"
        ));
        assert!(is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/lib/"
        ));
        // Sensitive files inside a verified .venv MUST still be rejected!
        assert!(!is_safe_regenerable_ignored(
            wt,
            "tools/altium-automation/.venv/.env"
        ));

        // CACHEDIR.TAG alone also verifies .venv/ and venv/.
        std::fs::create_dir_all(wt.join("uv_proj/.venv/lib")).unwrap();
        std::fs::write(
            wt.join("uv_proj/.venv/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        std::fs::write(wt.join("uv_proj/.venv/.lock"), "").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "uv_proj/.venv/.lock"));
        assert!(is_safe_regenerable_ignored(wt, "uv_proj/.venv/lib/"));

        std::fs::create_dir_all(wt.join("py_app/venv/lib")).unwrap();
        std::fs::write(wt.join("py_app/venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        assert!(is_safe_regenerable_ignored(wt, "py_app/venv/"));
        assert!(is_safe_regenerable_ignored(wt, "py_app/venv/lib/"));

        // Unverified .venv/ or venv/ without pyvenv.cfg AND without CACHEDIR.TAG MUST return false!
        std::fs::create_dir_all(wt.join("fake/.venv")).unwrap();
        std::fs::write(wt.join("fake/.venv/secret.txt"), "top secret").unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "fake/.venv/secret.txt"));
        assert!(!is_safe_regenerable_ignored(wt, "fake/.venv/"));

        std::fs::create_dir_all(wt.join("fake/venv")).unwrap();
        std::fs::write(wt.join("fake/venv/secret.txt"), "top secret").unwrap();
        assert!(!is_safe_regenerable_ignored(wt, "fake/venv/secret.txt"));

        // Symlinked .venv MUST return false even if target has pyvenv.cfg!
        #[cfg(unix)]
        {
            std::fs::create_dir_all(wt.join("sym_proj")).unwrap();
            std::os::unix::fs::symlink(
                wt.join("tools/altium-automation/.venv"),
                wt.join("sym_proj/.venv"),
            )
            .unwrap();
            assert!(!is_safe_regenerable_ignored(
                wt,
                "sym_proj/.venv/pyvenv.cfg"
            ));
        }

        // NEVER allow secrets, databases, documents, raw outputs, or unknown dirs!
        for forbidden in [
            ".env",
            ".env.local",
            "secrets/token.txt",
            "app.sqlite",
            "state.db",
            "report.pdf",
            "data.csv",
            "waveform.raw",
            "out/",
            "results/",
            "results/dump.raw",
            "hardware/",
            "unknown_cache/",
            "../target/",
            "/etc/passwd",
        ] {
            assert!(
                !is_safe_regenerable_ignored(wt, forbidden),
                "path '{}' MUST NOT be classified as safe regenerable ignored",
                forbidden
            );
        }
    }
}

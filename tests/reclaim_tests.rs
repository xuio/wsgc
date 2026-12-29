use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use wsgc::config::{
    ArtifactClass, Mode, Policy, QuarantineConfig, RootConfig, RootKind, T3Config, VolumeConfig,
};
use wsgc::detectors::lease::create_hold_lease;
use wsgc::detectors::process::ProcessSnapshot;
use wsgc::fs::{DirStats, FileIdentity, sanitize_basename};
use wsgc::planner::{Candidate, Plan};
use wsgc::radar::{RadarEntry, RadarReport};
use wsgc::reclaim::compress::{
    apply_cold_compression, compute_compressible_ratio, plan_cold_compression,
    render_cold_compression,
};
use wsgc::reclaim::inode_prune::{prune_stale_tmp_entries, render_inode_prune};
use wsgc::reclaim::worktrees::{WorktreeDisposition, audit_worktrees, render_worktrees_audit};

fn set_mtime_secs(path: &Path, secs: i64) {
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let tv = libc::timeval {
        tv_sec: secs as libc::time_t,
        tv_usec: 0,
    };
    let times = [tv, tv];
    let rc = unsafe { libc::utimes(cpath.as_ptr(), times.as_ptr()) };
    assert_eq!(
        rc,
        0,
        "utimes failed on {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git -C {} {:?} failed:\nstdout: {}\nstderr: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_base_policy(tmp: &Path) -> Policy {
    let mut volumes = BTreeMap::new();
    volumes.insert(
        "testvol".into(),
        VolumeConfig {
            mount_point: tmp.to_path_buf(),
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
            volume: "testvol".into(),
            path: tmp.join("projects"),
            kind: RootKind::Projects,
            allow_project_config: true,
            budget_gib: None,
            require_lease: false,
            protect: Vec::new(),
            opt_in_subdirs: Vec::new(),
            classes: BTreeMap::new(),
        },
    );
    roots.insert(
        "t3_worktrees".into(),
        RootConfig {
            volume: "testvol".into(),
            path: tmp.join("t3-worktrees"),
            kind: RootKind::Worktrees,
            allow_project_config: true,
            budget_gib: None,
            require_lease: false,
            protect: Vec::new(),
            opt_in_subdirs: Vec::new(),
            classes: BTreeMap::new(),
        },
    );

    Policy {
        version: 1,
        mode: Mode::Report,
        ups_sentinels: vec![tmp.join("ups-blocked.json")],
        state_dir: tmp.join("state"),
        t3: T3Config {
            enabled: false,
            worktrees_dir: tmp.join("t3-worktrees"),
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
    }
}

fn clean_proc_snapshot() -> ProcessSnapshot {
    ProcessSnapshot {
        healthy: true,
        detail: "synthetic test snapshot".into(),
        tmux_paths: Vec::new(),
        docker_mounts: Vec::new(),
        proc_active_paths: Vec::new(),
        proc_path_comms: Vec::new(),
        running_comms: HashSet::new(),
    }
}

#[test]
fn audit_worktrees_classifies_clean_pushed_local_only_dirty_and_protected() {
    let tmp = TempDir::new().unwrap();
    let remote = tmp.path().join("remote.git");
    let projects = tmp.path().join("projects");
    let repo = projects.join("demo-app");
    let t3_wt_root = tmp.path().join("t3-worktrees/demo-app");
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&t3_wt_root).unwrap();

    // 1. Initialize bare remote + main repo and push main.
    run_git(&remote, &["init", "--bare", "-b", "main"]);
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test User"]);
    run_git(&repo, &["remote", "add", "origin", remote.to_str().unwrap()]);
    std::fs::write(repo.join("README.md"), "hello world\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial commit"]);
    run_git(&repo, &["push", "-u", "origin", "main"]);

    let pool_dir = repo.join(".codex-worktrees");
    std::fs::create_dir_all(&pool_dir).unwrap();

    // (a) Clean pushed worktree in repo-local pool -> CleanPushed.
    let wt_pushed = pool_dir.join("wt-clean-pushed");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/pushed",
            wt_pushed.to_str().unwrap(),
            "main",
        ],
    );
    std::fs::write(wt_pushed.join("pushed.txt"), vec![b'a'; 8192]).unwrap();
    run_git(&wt_pushed, &["add", "pushed.txt"]);
    run_git(&wt_pushed, &["commit", "-m", "pushed work"]);
    run_git(&wt_pushed, &["push", "-u", "origin", "feat/pushed"]);

    // (b) Clean local-only named branch worktree -> CleanLocalOnly.
    let wt_local = pool_dir.join("wt-local-only");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/local-wip",
            wt_local.to_str().unwrap(),
            "main",
        ],
    );
    std::fs::write(wt_local.join("local.txt"), vec![b'b'; 4096]).unwrap();
    run_git(&wt_local, &["add", "local.txt"]);
    run_git(&wt_local, &["commit", "-m", "unpushed local commit"]);

    // (c) Dirty/untracked worktree -> DirtyOrRisky.
    let wt_dirty = pool_dir.join("wt-dirty");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/dirty",
            wt_dirty.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_dirty, &["push", "-u", "origin", "feat/dirty"]);
    std::fs::write(wt_dirty.join("untracked-notes.txt"), "unsaved work\n").unwrap();

    // (d) Detached HEAD not on remote in T3 nested layout -> DirtyOrRisky.
    let wt_detached = t3_wt_root.join("wt-detached");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            wt_detached.to_str().unwrap(),
            "main",
        ],
    );
    std::fs::write(wt_detached.join("orphan.txt"), "detached commit\n").unwrap();
    run_git(&wt_detached, &["add", "orphan.txt"]);
    run_git(&wt_detached, &["commit", "-m", "detached local commit"]);

    // (e) Clean pushed worktree protected by an active cooperative lease -> ActiveProtected.
    let wt_leased = t3_wt_root.join("wt-leased");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/leased",
            wt_leased.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_leased, &["push", "-u", "origin", "feat/leased"]);

    let policy = make_base_policy(tmp.path());
    create_hold_lease(&policy.state_dir, &wt_leased, "agent:thr_1", 3600, None).unwrap();

    let report = audit_worktrees(&policy).unwrap();
    assert_eq!(
        report.total_worktrees, 5,
        "expected 5 linked worktrees, got: {:?}",
        report.items
    );
    assert_eq!(
        report.total_bytes,
        report.clean_pushed_bytes
            + report.clean_local_only_bytes
            + report.dirty_or_risky_bytes
            + report.active_protected_bytes
    );

    let find_item = |p: &Path| {
        let canon = std::fs::canonicalize(p).unwrap();
        report
            .items
            .iter()
            .find(|i| std::fs::canonicalize(&i.worktree_path).unwrap() == canon)
            .unwrap_or_else(|| panic!("missing audit item for {}", p.display()))
    };

    // Check (a) CleanPushed
    let pushed_item = find_item(&wt_pushed);
    assert_eq!(pushed_item.disposition, WorktreeDisposition::CleanPushed);
    assert_eq!(pushed_item.pool_kind, "repo_local_pool");
    assert_eq!(pushed_item.branch.as_deref(), Some("feat/pushed"));
    assert!(!pushed_item.detached_head);
    let pushed_cmd = pushed_item
        .suggested_command
        .as_deref()
        .expect("CleanPushed should provide suggested_command");
    assert!(pushed_cmd.contains("worktree remove"));
    assert!(!pushed_cmd.contains("--force"));
    assert!(pushed_item.bundle_backup_command.is_none());

    // Check (b) CleanLocalOnly
    let local_item = find_item(&wt_local);
    assert_eq!(local_item.disposition, WorktreeDisposition::CleanLocalOnly);
    assert_eq!(local_item.branch.as_deref(), Some("feat/local-wip"));
    assert!(!local_item.detached_head);
    let local_cmd = local_item
        .suggested_command
        .as_deref()
        .expect("CleanLocalOnly should provide worktree remove command");
    assert!(local_cmd.contains("worktree remove"));
    assert!(!local_cmd.contains("--force"));
    let bundle_cmd = local_item
        .bundle_backup_command
        .as_deref()
        .expect("CleanLocalOnly should provide bundle_backup_command");
    assert!(bundle_cmd.contains("bundle create"));
    assert!(bundle_cmd.contains("feat/local-wip"));

    // Check (c) DirtyOrRisky (untracked)
    let dirty_item = find_item(&wt_dirty);
    assert_eq!(dirty_item.disposition, WorktreeDisposition::DirtyOrRisky);
    assert!(dirty_item.suggested_command.is_none());
    assert!(dirty_item.bundle_backup_command.is_none());

    // Check (d) DirtyOrRisky (detached HEAD not on remote)
    let detached_item = find_item(&wt_detached);
    assert_eq!(detached_item.disposition, WorktreeDisposition::DirtyOrRisky);
    assert_eq!(detached_item.pool_kind, "t3_worktrees");
    assert!(detached_item.detached_head);
    assert!(detached_item.suggested_command.is_none());

    // Check (e) ActiveProtected (lease active)
    let leased_item = find_item(&wt_leased);
    assert_eq!(
        leased_item.disposition,
        WorktreeDisposition::ActiveProtected
    );
    assert!(leased_item.suggested_command.is_none());

    // Render and JSON round-trip sanity check.
    let rendered = render_worktrees_audit(&report);
    assert!(rendered.contains("clean_pushed"));
    assert!(rendered.contains("clean_local_only"));
    assert!(rendered.contains("dirty_or_risky"));
    assert!(rendered.contains("active_protected"));
    let json = serde_json::to_string(&report).unwrap();
    let roundtrip: wsgc::reclaim::worktrees::WorktreesAuditReport =
        serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip.total_worktrees, report.total_worktrees);
}

#[test]
fn plan_and_apply_cold_compression_respects_ratio_idle_age_and_safety_guards() {
    let tmp = TempDir::new().unwrap();
    let now = Utc::now();
    let old_ts = now.timestamp() - 40 * 86400;

    // 1. Compressible cold dir with `.log` and `.txt` files.
    let cold_logs = tmp.path().join("cold-logs");
    std::fs::create_dir_all(cold_logs.join("sub")).unwrap();
    let repeated_log = "INFO 2026-01-01 simulation step converged successfully\n".repeat(1200);
    let repeated_txt = "benchmark summary row value=0.00012345\n".repeat(1200);
    std::fs::write(cold_logs.join("run.log"), &repeated_log).unwrap();
    std::fs::write(cold_logs.join("sub/notes.txt"), &repeated_txt).unwrap();
    set_mtime_secs(&cold_logs.join("run.log"), old_ts);
    set_mtime_secs(&cold_logs.join("sub/notes.txt"), old_ts);
    set_mtime_secs(&cold_logs.join("sub"), old_ts);
    set_mtime_secs(&cold_logs, old_ts);

    // 2. Incompressible `.zip`-heavy cold dir (`compressible_ratio < 0.25`).
    let cold_zips = tmp.path().join("cold-archives");
    std::fs::create_dir_all(&cold_zips).unwrap();
    std::fs::write(cold_zips.join("bundle.zip"), vec![0x5Au8; 64 * 1024]).unwrap();
    std::fs::write(cold_zips.join("readme.txt"), "tiny\n").unwrap();

    // 3. Recent `.log` dir (below min_idle_days).
    let recent_logs = tmp.path().join("recent-logs");
    std::fs::create_dir_all(&recent_logs).unwrap();
    std::fs::write(recent_logs.join("today.log"), &repeated_log).unwrap();

    // 4. Hard-denied path (`secrets`).
    let cold_secrets = tmp.path().join("secrets");
    std::fs::create_dir_all(&cold_secrets).unwrap();
    std::fs::write(cold_secrets.join("audit.log"), &repeated_log).unwrap();

    // 5. Cold dir containing `.git` repository.
    let cold_git = tmp.path().join("cold-git-repo");
    std::fs::create_dir_all(cold_git.join(".git")).unwrap();
    std::fs::write(cold_git.join("history.log"), &repeated_log).unwrap();

    // 6. Cold dir containing a SQLite database.
    let cold_db = tmp.path().join("cold-db-dir");
    std::fs::create_dir_all(&cold_db).unwrap();
    std::fs::write(cold_db.join("app.log"), &repeated_log).unwrap();
    std::fs::write(cold_db.join("state.sqlite"), vec![0u8; 4096]).unwrap();

    // Verify helper ratio calculation directly.
    let mut exts = BTreeMap::new();
    exts.insert(".zip".into(), 90_000);
    exts.insert(".log".into(), 10_000);
    assert!((compute_compressible_ratio(&exts) - 0.10).abs() < 1e-6);

    let make_radar = |id: &str, path: &Path, idle_hours: f64, is_git: bool, exts: Vec<(&str, u64)>| {
        let size_bytes: u64 = exts.iter().map(|(_, b)| *b).sum();
        RadarEntry {
            id: id.into(),
            zone: "scratch".into(),
            path: path.to_path_buf(),
            sanitized_name: sanitize_basename(path),
            size_bytes,
            file_count: 2,
            idle_hours,
            is_git_repo: is_git,
            has_worktrees: false,
            has_cachedir_tag: false,
            t3_state: "idle".into(),
            t3_detail: "idle".into(),
            markers: Vec::new(),
            top_extensions: exts.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        }
    };

    // Put cold_logs in `plan.candidates` as `UnknownLarge`, and the rest in `plan.radar.entries`
    // so both input sources are exercised!
    let mut logs_ext = BTreeMap::new();
    logs_ext.insert(".log".into(), repeated_log.len() as u64);
    logs_ext.insert(".txt".into(), repeated_txt.len() as u64);
    let logs_cand = Candidate {
        id: "cand_0001".into(),
        root: "projects".into(),
        volume: "testvol".into(),
        path: cold_logs.clone(),
        sanitized_name: sanitize_basename(&cold_logs),
        class: ArtifactClass::UnknownLarge,
        identity: FileIdentity::capture(&cold_logs).unwrap(),
        stats: DirStats {
            total_bytes: (repeated_log.len() + repeated_txt.len()) as u64,
            file_count: 2,
            newest_mtime_secs: old_ts,
            extension_bytes: logs_ext,
            markers: Vec::new(),
        },
        idle_hours: 40.0 * 24.0,
        required_idle_hours: u64::MAX,
        intended_action: wsgc::config::ClassAction::Report,
        eligible: false,
        verdicts: Vec::new(),
        block_reasons: Vec::new(),
    };

    let plan = Plan {
        schema: 1,
        plan_id: "plan-test-compress".into(),
        created_at: now,
        mode: Mode::Report,
        ups_blocked: false,
        timing_lease_veto: None,
        detectors: Vec::new(),
        volumes: BTreeMap::new(),
        roots: Vec::new(),
        candidates: vec![logs_cand],
        collectors: Vec::new(),
        radar: RadarReport {
            enabled: true,
            min_size_gib: 0,
            zones: Vec::new(),
            entries: vec![
                make_radar(
                    "rad_0001",
                    &cold_zips,
                    40.0 * 24.0,
                    false,
                    vec![(".zip", 64 * 1024), (".txt", 5)],
                ),
                make_radar(
                    "rad_0002",
                    &recent_logs,
                    48.0,
                    false,
                    vec![(".log", repeated_log.len() as u64)],
                ),
                make_radar(
                    "rad_0003",
                    &cold_secrets,
                    40.0 * 24.0,
                    false,
                    vec![(".log", repeated_log.len() as u64)],
                ),
                make_radar(
                    "rad_0004",
                    &cold_git,
                    40.0 * 24.0,
                    true,
                    vec![(".log", repeated_log.len() as u64)],
                ),
                make_radar(
                    "rad_0005",
                    &cold_db,
                    40.0 * 24.0,
                    false,
                    vec![(".log", repeated_log.len() as u64), (".sqlite", 4096)],
                ),
            ],
        },
        provenance: Default::default(),
    };

    let policy = make_base_policy(tmp.path());
    let report = plan_cold_compression(&policy, &plan, 14, 0);
    assert!(report.dry_run);

    // Recent directory (< 14 days idle) must be filtered out completely.
    assert!(
        !report.candidates.iter().any(|c| c.path == recent_logs),
        "recent dir should not be in cold compression candidates"
    );

    let get_cand = |p: &Path| {
        report
            .candidates
            .iter()
            .find(|c| c.path == p)
            .unwrap_or_else(|| panic!("missing candidate for {}", p.display()))
    };

    // `.zip`-heavy dir must be blocked with low compressible_ratio.
    let zips_c = get_cand(&cold_zips);
    assert!(zips_c.compressible_ratio < 0.25);
    assert!(!zips_c.eligible);
    assert!(
        zips_c
            .block_reasons
            .iter()
            .any(|r| r.contains("compressible_ratio")),
        "expected ratio block, got: {:?}",
        zips_c.block_reasons
    );

    // Hard-denied `secrets`, `.git`, and `.sqlite` dirs must all be blocked.
    let sec_c = get_cand(&cold_secrets);
    assert!(!sec_c.eligible);
    assert!(sec_c.block_reasons.iter().any(|r| r.contains("hard-denied")));

    let git_c = get_cand(&cold_git);
    assert!(!git_c.eligible);
    assert!(git_c.block_reasons.iter().any(|r| r.contains(".git")));

    let db_c = get_cand(&cold_db);
    assert!(!db_c.eligible);
    assert!(db_c.block_reasons.iter().any(|r| r.contains("database")));

    // Compressible cold `.log`/`.txt` dir must have high ratio and be eligible on APFS/btrfs.
    let logs_c = get_cand(&cold_logs);
    assert!(logs_c.compressible_ratio > 0.99);
    if report.backend != "unsupported" {
        assert!(
            logs_c.eligible,
            "expected cold_logs eligible on {}, got blocks: {:?}",
            report.backend, logs_c.block_reasons
        );
        assert_eq!(report.total_candidate_bytes, logs_c.size_bytes);
        if cfg!(target_os = "macos") {
            assert_eq!(logs_c.backend, "apfs_ditto_hfs");
            assert!(logs_c.suggested_command.contains("ditto --hfsCompression"));
        } else if cfg!(target_os = "linux") {
            assert_eq!(logs_c.backend, "btrfs_zstd");
            assert!(
                logs_c
                    .suggested_command
                    .contains("btrfs filesystem defragment -r -czstd")
            );
        }
    }

    // UPS sentinel must block apply_cold_compression with SafetyViolation!
    std::fs::write(&policy.ups_sentinels[0], "{}").unwrap();
    assert!(apply_cold_compression(&policy, &report, 1).is_err());
    std::fs::remove_file(&policy.ups_sentinels[0]).unwrap();

    // Timing lease veto in Plan must mark all candidates ineligible in `plan_cold_compression`!
    let mut vetoed_plan = plan.clone();
    vetoed_plan.timing_lease_veto = Some("benchmark timing lease active".into());
    let vetoed_report = plan_cold_compression(&policy, &vetoed_plan, 14, 0);
    assert!(vetoed_report.candidates.iter().all(|c| !c.eligible));
    assert_eq!(vetoed_report.total_candidate_bytes, 0);

    // On macOS APFS, verify both live open-FD refusal AND lossless end-to-end `apply_cold_compression`!
    if report.backend == "apfs_ditto_hfs" {
        // Hold an open file descriptor inside `cold_logs`: live open-FD recheck MUST skip it!
        {
            let _open_guard = std::fs::File::open(cold_logs.join("run.log")).unwrap();
            let blocked_apply = apply_cold_compression(&policy, &report, 1).unwrap();
            assert_eq!(
                blocked_apply.applied_count, 0,
                "open FD should have blocked cold compression"
            );
        }

        let applied = apply_cold_compression(&policy, &report, 1).unwrap();
        assert!(!applied.dry_run);
        assert_eq!(applied.applied_count, 1);
        assert_eq!(
            std::fs::read_to_string(cold_logs.join("run.log")).unwrap(),
            repeated_log
        );
        assert_eq!(
            std::fs::read_to_string(cold_logs.join("sub/notes.txt")).unwrap(),
            repeated_txt
        );
        // No leftover `.wsgc-hfs-*` temp dirs in parent!
        for entry in std::fs::read_dir(tmp.path()).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".wsgc-hfs-"),
                "leftover temp dir found: {}",
                name
            );
        }
        let rendered = render_cold_compression(&applied);
        assert!(rendered.contains("applied"));
    } else {
        let rendered = render_cold_compression(&report);
        assert!(rendered.contains("dry-run"));
    }
}

#[test]
fn prune_stale_tmp_entries_dry_run_vs_apply_enforces_safety_gates() {
    let tmp = TempDir::new().unwrap();
    let scratch = tmp.path().join("fake-tmpdir");
    let external_target = tmp.path().join("symlink-target");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::create_dir_all(&external_target).unwrap();
    std::fs::write(external_target.join("keep.txt"), "precious").unwrap();

    let now_ts = Utc::now().timestamp();
    let old_ts = now_ts - 10 * 86400; // 240h old (> 72h)

    // Eligible aged entries (4 total):
    let old_empty_1 = scratch.join(".tmpAAA111");
    let old_empty_2 = scratch.join(".tmpBBB222");
    let old_small_dir = scratch.join(".tmpCCC333");
    let old_small_file = scratch.join("stale_scratch.tmp");
    std::fs::create_dir(&old_empty_1).unwrap();
    std::fs::create_dir(&old_empty_2).unwrap();
    std::fs::create_dir(&old_small_dir).unwrap();
    std::fs::write(old_small_dir.join("note.txt"), vec![b'x'; 512]).unwrap();
    std::fs::write(&old_small_file, vec![b'y'; 256]).unwrap();
    set_mtime_secs(&old_empty_1, old_ts);
    set_mtime_secs(&old_empty_2, old_ts);
    set_mtime_secs(&old_small_dir.join("note.txt"), old_ts);
    set_mtime_secs(&old_small_dir, old_ts);
    set_mtime_secs(&old_small_file, old_ts);

    // Recent entries (must be preserved):
    let recent_empty = scratch.join(".tmpRECENT");
    std::fs::create_dir(&recent_empty).unwrap();

    let old_parent_recent_child = scratch.join(".tmpMIXED");
    std::fs::create_dir(&old_parent_recent_child).unwrap();
    std::fs::write(old_parent_recent_child.join("fresh.txt"), "new").unwrap();
    set_mtime_secs(&old_parent_recent_child, old_ts); // child stays fresh!

    // Oversized entry (> 1 MiB, must be preserved):
    let big_dir = scratch.join(".tmpBIG");
    std::fs::create_dir(&big_dir).unwrap();
    std::fs::write(big_dir.join("blob.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    set_mtime_secs(&big_dir.join("blob.bin"), old_ts);
    set_mtime_secs(&big_dir, old_ts);

    // Symlink entry (must NEVER be removed or followed):
    let sym_entry = scratch.join(".tmpSYMLINK");
    symlink(&external_target, &sym_entry).unwrap();

    // Protected built-in exclude names (all aged 10 days -> MUST be preserved!):
    let protected_names = [
        "ssh-agent-1234",
        "tmux-501",
        "gpg-agent-xyz",
        "nix-build-pkg.drv-0",
        "com.apple.launchd.test",
        "App.code_sign_clone.123",
        "fastspice-port-42",
        ".wsgc-staging",
        "wsgc.lock",
        ".AddressBookLocks",
        ".LINKS",
    ];
    let mut protected_paths: Vec<PathBuf> = Vec::new();
    for name in protected_names {
        let p = scratch.join(name);
        std::fs::create_dir(&p).unwrap();
        set_mtime_secs(&p, old_ts);
        protected_paths.push(p);
    }

    // Hard-denied path (aged 10 days -> MUST be preserved!):
    let env_file = scratch.join(".env.local");
    std::fs::write(&env_file, "TOKEN=secret").unwrap();
    set_mtime_secs(&env_file, old_ts);

    // Active process entry (aged 10 days, but tmux CWD points inside -> MUST be preserved!):
    let active_dir = scratch.join(".tmpACTIVE");
    std::fs::create_dir(&active_dir).unwrap();
    set_mtime_secs(&active_dir, old_ts);

    let mut proc_snap = clean_proc_snapshot();
    proc_snap
        .tmux_paths
        .push(std::fs::canonicalize(&active_dir).unwrap());

    // Safety rejection checks for forbidden directories:
    assert!(prune_stale_tmp_entries(Path::new("/"), 72, 1024 * 1024, 10, true, &proc_snap).is_err());
    assert!(
        prune_stale_tmp_entries(Path::new("/etc"), 72, 1024 * 1024, 10, true, &proc_snap).is_err()
    );
    assert!(
        prune_stale_tmp_entries(Path::new("/nix"), 72, 1024 * 1024, 10, true, &proc_snap).is_err()
    );
    assert!(
        prune_stale_tmp_entries(Path::new("/nix/store"), 72, 1024 * 1024, 10, true, &proc_snap)
            .is_err()
    );
    assert!(
        prune_stale_tmp_entries(
            Path::new("/nix/var/nix/profiles"),
            72,
            1024 * 1024,
            10,
            true,
            &proc_snap
        )
        .is_err()
    );
    assert!(
        prune_stale_tmp_entries(
            Path::new("/nix/var/nix/builds"),
            72,
            1024 * 1024,
            10,
            true,
            &proc_snap
        )
        .is_err()
    );
    assert!(
        prune_stale_tmp_entries(Path::new("relative/tmp"), 72, 1024 * 1024, 10, true, &proc_snap)
            .is_err()
    );

    // 1. Dry-run: deletes NOTHING, finds all 4 eligible aged entries!
    let dry = prune_stale_tmp_entries(&scratch, 72, 1024 * 1024, 2, true, &proc_snap).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.eligible_entries, 4, "dry report: {:?}", dry);
    assert_eq!(dry.pruned_entries, 0);
    assert_eq!(dry.pruned_bytes, 0);
    assert_eq!(dry.skipped_reasons.get("symlink"), Some(&1));
    assert_eq!(dry.skipped_reasons.get("too_recent"), Some(&2));
    assert_eq!(dry.skipped_reasons.get("exceeds_max_bytes"), Some(&1));
    assert_eq!(
        dry.skipped_reasons.get("excluded_name"),
        Some(&protected_names.len())
    );
    assert_eq!(dry.skipped_reasons.get("hard_denied_path"), Some(&1));
    assert_eq!(dry.skipped_reasons.get("process_active_or_unknown"), Some(&1));
    assert!(old_empty_1.exists());
    assert!(old_empty_2.exists());
    assert!(old_small_dir.exists());
    assert!(old_small_file.exists());

    // Fail-closed check: unhealthy ProcessSnapshot MUST prune 0 entries even when dry_run == false!
    let mut unhealthy_proc = clean_proc_snapshot();
    unhealthy_proc.healthy = false;
    let fail_closed =
        prune_stale_tmp_entries(&scratch, 72, 1024 * 1024, 100, false, &unhealthy_proc).unwrap();
    assert_eq!(fail_closed.eligible_entries, 0);
    assert_eq!(fail_closed.pruned_entries, 0);
    assert!(old_empty_1.exists());

    // 2. Bounded apply (`max_delete = 2`): removes exactly 2 of the 4 eligible entries.
    let batch1 = prune_stale_tmp_entries(&scratch, 72, 1024 * 1024, 2, false, &proc_snap).unwrap();
    assert!(!batch1.dry_run);
    assert_eq!(batch1.eligible_entries, 4);
    assert_eq!(batch1.pruned_entries, 2);
    assert_eq!(batch1.skipped_reasons.get("max_delete_limit"), Some(&2));

    // 3. Second apply (`max_delete = 100`): removes remaining 2 eligible entries.
    let batch2 =
        prune_stale_tmp_entries(&scratch, 72, 1024 * 1024, 100, false, &proc_snap).unwrap();
    assert_eq!(batch2.eligible_entries, 2);
    assert_eq!(batch2.pruned_entries, 2);

    // All 4 eligible entries are gone:
    assert!(!old_empty_1.exists());
    assert!(!old_empty_2.exists());
    assert!(!old_small_dir.exists());
    assert!(!old_small_file.exists());

    // All protected, recent, oversized, active, hard-denied, and symlink entries are preserved!
    assert!(recent_empty.is_dir());
    assert!(old_parent_recent_child.join("fresh.txt").is_file());
    assert!(big_dir.join("blob.bin").is_file());
    assert!(std::fs::symlink_metadata(&sym_entry).unwrap().file_type().is_symlink());
    assert!(external_target.join("keep.txt").is_file());
    assert!(env_file.is_file());
    assert!(active_dir.is_dir());
    for p in &protected_paths {
        assert!(p.is_dir(), "protected path was deleted: {}", p.display());
    }

    let rendered = render_inode_prune(&batch2);
    assert!(rendered.contains("Stale Temp Inode Prune"));
    assert!(rendered.contains("pruned_entries:"));
}

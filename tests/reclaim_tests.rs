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
use wsgc::detectors::ActivityState;
use wsgc::detectors::git::{is_safe_regenerable_ignored, verdict_for_worktree_prune};
use wsgc::detectors::lease::create_hold_lease;
use wsgc::detectors::process::ProcessSnapshot;
use wsgc::fs::{DirStats, FileIdentity, sanitize_basename};
use wsgc::planner::{Candidate, Plan};
use wsgc::radar::{RadarEntry, RadarReport};
use wsgc::reclaim::compress::{
    FS_NOCOMP_FL, FS_NOCOW_FL, apply_cold_compression, btrfs_compression_xattr_disallows,
    compute_compressible_ratio, evaluate_already_compressed_ratio,
    inode_flags_disallow_compression, parse_mountinfo_disallows_compression, plan_cold_compression,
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
            volume: "testvol".into(),
            path: tmp.join("projects"),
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
    roots.insert(
        "t3_worktrees".into(),
        RootConfig {
            volume: "testvol".into(),
            path: tmp.join("t3-worktrees"),
            kind: RootKind::Worktrees,
                quarantine_dir: None,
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
            is_dated_backup: false,
            regenerable_hint_bytes: 0,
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
            clusters: Vec::new(),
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

#[test]
fn audit_worktrees_allows_verified_dotnet_python_caches_but_blocks_random_bin_env_and_raw_results() {
    let tmp = TempDir::new().unwrap();
    let remote = tmp.path().join("remote.git");
    let projects = tmp.path().join("projects");
    let repo = projects.join("baldower-controller");
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    run_git(&remote, &["init", "--bare", "-b", "main"]);
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test User"]);
    run_git(&repo, &["remote", "add", "origin", remote.to_str().unwrap()]);

    std::fs::write(
        repo.join(".gitignore"),
        "bin/\nobj/\n__pycache__/\n*.pyc\n.env\nresults/\n",
    )
    .unwrap();
    std::fs::create_dir_all(repo.join("src/Controller")).unwrap();
    std::fs::write(
        repo.join("src/Controller/Foo.csproj"),
        "<Project Sdk=\"Microsoft.NET.Sdk\"/>\n",
    )
    .unwrap();
    std::fs::create_dir_all(repo.join("py/pkg")).unwrap();
    std::fs::write(repo.join("py/pkg/mod.py"), "x = 1\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial commit"]);
    run_git(&repo, &["push", "-u", "origin", "main"]);

    let pool_dir = repo.join(".codex-worktrees");
    std::fs::create_dir_all(&pool_dir).unwrap();

    // (1) Clean pushed worktree containing ONLY verified .NET bin/ & obj/ (next to Foo.csproj)
    //     and Python __pycache__/ -> MUST classify as CleanPushed with safe_ignored_count > 0!
    let wt_safe = pool_dir.join("wt-dotnet-python");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/dotnet-py",
            wt_safe.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_safe, &["push", "-u", "origin", "feat/dotnet-py"]);
    std::fs::create_dir_all(wt_safe.join("src/Controller/bin/Debug/net8.0")).unwrap();
    std::fs::write(
        wt_safe.join("src/Controller/bin/Debug/net8.0/Controller.dll"),
        vec![0u8; 4096],
    )
    .unwrap();
    std::fs::create_dir_all(wt_safe.join("src/Controller/obj/Debug/net8.0")).unwrap();
    std::fs::write(
        wt_safe.join("src/Controller/obj/Debug/net8.0/project.assets.json"),
        "{}",
    )
    .unwrap();
    std::fs::create_dir_all(wt_safe.join("py/pkg/__pycache__")).unwrap();
    std::fs::write(
        wt_safe.join("py/pkg/__pycache__/mod.cpython-312.pyc"),
        b"bytecode",
    )
    .unwrap();

    assert!(is_safe_regenerable_ignored(
        &wt_safe,
        "src/Controller/bin/"
    ));
    assert!(is_safe_regenerable_ignored(
        &wt_safe,
        "src/Controller/obj/"
    ));
    assert!(is_safe_regenerable_ignored(&wt_safe, "py/pkg/__pycache__/"));

    let verdict = verdict_for_worktree_prune(&wt_safe);
    assert_eq!(verdict.state, ActivityState::Idle, "verdict: {:?}", verdict);
    assert!(
        verdict.reason.contains("regenerable ignored cache(s)"),
        "expected transparent safe-ignored note in verdict reason, got: {}",
        verdict.reason
    );
    assert!(verdict.reason.contains("bin/"));
    assert!(verdict.reason.contains("obj/"));
    assert!(verdict.reason.contains("__pycache__/"));

    // (2) Random `bin/` WITHOUT a sibling `*.csproj`/`*.fsproj`/`*.vbproj` -> MUST be DirtyOrRisky!
    let wt_random_bin = pool_dir.join("wt-random-bin");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/random-bin",
            wt_random_bin.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_random_bin, &["push", "-u", "origin", "feat/random-bin"]);
    std::fs::create_dir_all(wt_random_bin.join("bin")).unwrap();
    std::fs::write(wt_random_bin.join("bin/custom-helper"), "#!/bin/sh\n").unwrap();
    assert!(!is_safe_regenerable_ignored(&wt_random_bin, "bin/"));

    // (3) `.env` file -> MUST be DirtyOrRisky!
    let wt_env = pool_dir.join("wt-env");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/env",
            wt_env.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_env, &["push", "-u", "origin", "feat/env"]);
    std::fs::write(wt_env.join(".env"), "API_KEY=supersecret\n").unwrap();
    assert!(!is_safe_regenerable_ignored(&wt_env, ".env"));

    // (4) `results/dump.raw` -> MUST be DirtyOrRisky!
    let wt_results = pool_dir.join("wt-results");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/results",
            wt_results.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_results, &["push", "-u", "origin", "feat/results"]);
    std::fs::create_dir_all(wt_results.join("results")).unwrap();
    std::fs::write(wt_results.join("results/dump.raw"), vec![1u8; 2048]).unwrap();
    assert!(!is_safe_regenerable_ignored(&wt_results, "results/"));
    assert!(!is_safe_regenerable_ignored(&wt_results, "results/dump.raw"));

    let policy = make_base_policy(tmp.path());
    let report = audit_worktrees(&policy).unwrap();
    assert_eq!(report.total_worktrees, 4);

    let find_item = |p: &Path| {
        let canon = std::fs::canonicalize(p).unwrap();
        report
            .items
            .iter()
            .find(|i| std::fs::canonicalize(&i.worktree_path).unwrap() == canon)
            .unwrap_or_else(|| panic!("missing audit item for {}", p.display()))
    };

    let safe_item = find_item(&wt_safe);
    assert_eq!(safe_item.disposition, WorktreeDisposition::CleanPushed);
    assert_eq!(safe_item.safe_ignored_count, 3);
    assert!(safe_item.suggested_command.is_some());

    let random_bin_item = find_item(&wt_random_bin);
    assert_eq!(
        random_bin_item.disposition,
        WorktreeDisposition::DirtyOrRisky
    );
    assert_eq!(random_bin_item.safe_ignored_count, 0);
    assert!(random_bin_item.suggested_command.is_none());

    let env_item = find_item(&wt_env);
    assert_eq!(env_item.disposition, WorktreeDisposition::DirtyOrRisky);
    assert!(env_item.suggested_command.is_none());

    let results_item = find_item(&wt_results);
    assert_eq!(results_item.disposition, WorktreeDisposition::DirtyOrRisky);
    assert!(results_item.suggested_command.is_none());

    let rendered = render_worktrees_audit(&report);
    assert!(
        rendered.contains("safe_ignored=3"),
        "expected safe_ignored count in rendered output:\n{}",
        rendered
    );
}

#[test]
fn compress_cold_detects_already_compressed_files_and_blocks_redundant_recompression() {
    // Pure helper unit assertions.
    assert_eq!(evaluate_already_compressed_ratio(0, 0), 0.0);
    assert_eq!(evaluate_already_compressed_ratio(0, 100_000), 0.0);
    assert!((evaluate_already_compressed_ratio(85_000, 100_000) - 0.85).abs() < 1e-9);
    assert_eq!(evaluate_already_compressed_ratio(100_000, 100_000), 1.0);
    assert_eq!(evaluate_already_compressed_ratio(120_000, 100_000), 1.0);

    let tmp = TempDir::new().unwrap();
    let now = Utc::now();
    let old_ts = now.timestamp() - 40 * 86400;

    // Create a cold compressible directory with >= 64 KiB regular `.log` files.
    let src_dir = tmp.path().join("cold-already-comp");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = "INFO 2026-01-01 solver converged residual=1.23e-12 ok\n".repeat(2500);
    assert!(payload.len() >= 64 * 1024);
    std::fs::write(src_dir.join("sim_a.log"), &payload).unwrap();
    std::fs::write(src_dir.join("sim_b.log"), &payload).unwrap();
    set_mtime_secs(&src_dir.join("sim_a.log"), old_ts);
    set_mtime_secs(&src_dir.join("sim_b.log"), old_ts);
    set_mtime_secs(&src_dir, old_ts);

    let total_size = (payload.len() * 2) as u64;
    let make_plan = |dir: &Path| Plan {
        schema: 1,
        plan_id: "plan-already-comp".into(),
        created_at: now,
        mode: Mode::Report,
        ups_blocked: false,
        timing_lease_veto: None,
        detectors: Vec::new(),
        volumes: BTreeMap::new(),
        roots: Vec::new(),
        candidates: Vec::new(),
        collectors: Vec::new(),
        radar: RadarReport {
            enabled: true,
            min_size_gib: 0,
            zones: Vec::new(),
            clusters: Vec::new(),
            entries: vec![RadarEntry {
                id: "rad_comp_1".into(),
                zone: "scratch".into(),
                path: dir.to_path_buf(),
                sanitized_name: sanitize_basename(dir),
                size_bytes: total_size,
                file_count: 2,
                idle_hours: 40.0 * 24.0,
                is_git_repo: false,
                has_worktrees: false,
                has_cachedir_tag: false,
                t3_state: "idle".into(),
                t3_detail: "idle".into(),
                markers: Vec::new(),
                top_extensions: vec![(".log".into(), total_size)],
                is_dated_backup: false,
                regenerable_hint_bytes: 0,
            }],
        },
        provenance: Default::default(),
    };

    let policy = make_base_policy(tmp.path());
    let before_rep = plan_cold_compression(&policy, &make_plan(&src_dir), 14, 0);
    assert_eq!(before_rep.candidates.len(), 1);
    let before_c = &before_rep.candidates[0];
    assert!(
        before_c.already_compressed_ratio < 0.85,
        "freshly written files should not appear already compressed, got {}",
        before_c.already_compressed_ratio
    );
    let rendered_before = render_cold_compression(&before_rep);
    assert!(rendered_before.contains("already_comp="));
    assert!(rendered_before.contains("uncomp="));

    // On macOS APFS, run real `ditto --hfsCompression` to set `UF_COMPRESSED` and verify
    // `plan_cold_compression` detects >= 85% already-compressed bytes and blocks re-compression!
    if cfg!(target_os = "macos") && before_rep.backend == "apfs_ditto_hfs" {
        assert!(before_c.eligible);
        let compressed_dir = tmp.path().join("cold-already-comp-ditto");
        let st = Command::new("/usr/bin/ditto")
            .args(["--hfsCompression", "--noclone"])
            .arg(&src_dir)
            .arg(&compressed_dir)
            .status()
            .unwrap();
        assert!(st.success(), "ditto --hfsCompression failed");
        set_mtime_secs(&compressed_dir.join("sim_a.log"), old_ts);
        set_mtime_secs(&compressed_dir.join("sim_b.log"), old_ts);
        set_mtime_secs(&compressed_dir, old_ts);

        let after_rep = plan_cold_compression(&policy, &make_plan(&compressed_dir), 14, 0);
        assert_eq!(after_rep.candidates.len(), 1);
        let after_c = &after_rep.candidates[0];
        assert!(
            after_c.already_compressed_ratio >= 0.85,
            "expected UF_COMPRESSED ratio >= 0.85 after ditto --hfsCompression, got {}",
            after_c.already_compressed_ratio
        );
        assert_eq!(after_c.estimated_uncompressed_bytes, 0);
        assert!(
            !after_c.eligible,
            "already-compressed dir MUST be marked ineligible"
        );
        assert!(
            after_c
                .block_reasons
                .iter()
                .any(|r| r.contains("already compressed on disk")),
            "expected already-compressed block reason, got: {:?}",
            after_c.block_reasons
        );
        let rendered_after = render_cold_compression(&after_rep);
        assert!(rendered_after.contains("already_comp=100.0%"));
        assert!(rendered_after.contains("uncomp="));
    }
}

#[test]
fn compress_cold_vetoes_btrfs_nocow_nocomp_and_nodatacow_mount() {
    // 1. Inode flags: +C (FS_NOCOW_FL) and +m (FS_NOCOMP_FL) must hard-veto compression.
    let nocow_reason = inode_flags_disallow_compression(FS_NOCOW_FL)
        .expect("FS_NOCOW_FL (+C) must disallow compression");
    assert!(nocow_reason.contains("NOCOW"));
    assert!(nocow_reason.contains("+C"));

    let nocomp_reason = inode_flags_disallow_compression(FS_NOCOMP_FL)
        .expect("FS_NOCOMP_FL (+m) must disallow compression");
    assert!(nocomp_reason.contains("NOCOMP"));
    assert!(nocomp_reason.contains("+m"));

    assert!(inode_flags_disallow_compression(FS_NOCOW_FL | FS_NOCOMP_FL).is_some());
    assert_eq!(inode_flags_disallow_compression(0), None);
    // Unrelated flags (e.g. FS_EXTENT_FL = 0x80000) must not trigger a false veto.
    assert_eq!(inode_flags_disallow_compression(0x0008_0000), None);

    // 2. btrfs.compression xattr values.
    assert!(btrfs_compression_xattr_disallows(b"no"));
    assert!(btrfs_compression_xattr_disallows(b"none"));
    assert!(btrfs_compression_xattr_disallows(b"NO\n"));
    assert!(btrfs_compression_xattr_disallows(b"none\0"));
    assert!(!btrfs_compression_xattr_disallows(b"zstd"));
    assert!(!btrfs_compression_xattr_disallows(b"zstd:3"));
    assert!(!btrfs_compression_xattr_disallows(b""));

    // 3. Realistic /proc/self/mountinfo parsing with longest-prefix matching and \040 escapes.
    let mountinfo = "\
29 1 0:25 /@ / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,compress=zstd:3,ssd,discard=async,space_cache=v2,subvol=/@
74 29 0:25 /@libvirt /var/lib/libvirt/images rw,relatime shared:32 - btrfs /dev/nvme0n1p2 rw,nodatacow,ssd,space_cache=v2,subvol=/@libvirt
75 29 0:25 /@vm-nocomp /var/lib/vm-nocomp rw,noatime shared:33 - btrfs /dev/nvme0n1p2 rw,compress=no,ssd,subvol=/@vm-nocomp
76 29 0:25 /@vm-none /var/lib/vm-none rw,compress=none shared:34 - btrfs /dev/nvme0n1p2 rw,ssd,subvol=/@vm-none
77 29 0:25 /@vm-space /srv/my\\040vm\\040images rw,relatime shared:35 - btrfs /dev/nvme0n1p2 rw,nodatacow,subvol=/@vm-space
78 29 0:26 /@share /srv/share rw,relatime shared:36 - btrfs /dev/sda1 rw,compress=zstd:3,space_cache=v2,subvol=/@share
";

    // /var/lib/libvirt/images and anything inside it MUST be blocked due to `nodatacow`.
    let libvirt_block =
        parse_mountinfo_disallows_compression(mountinfo, Path::new("/var/lib/libvirt/images"))
            .expect("/var/lib/libvirt/images mounted nodatacow must be blocked");
    assert!(libvirt_block.contains("nodatacow"));

    let win_vm_block = parse_mountinfo_disallows_compression(
        mountinfo,
        Path::new("/var/lib/libvirt/images/win11/disk"),
    )
    .expect("subdirectory under nodatacow mount must inherit block");
    assert!(win_vm_block.contains("nodatacow"));

    // Component-boundary check: `/var/lib/libvirt/images2` falls back to `/` (compress=zstd:3) -> allowed.
    assert_eq!(
        parse_mountinfo_disallows_compression(mountinfo, Path::new("/var/lib/libvirt/images2/cold")),
        None
    );

    // `compress=no` in superblock options and `compress=none` in mount options (field 5).
    let nocomp_block =
        parse_mountinfo_disallows_compression(mountinfo, Path::new("/var/lib/vm-nocomp/disk"))
            .expect("compress=no mount must be blocked");
    assert!(nocomp_block.contains("compress=no"));

    let none_block =
        parse_mountinfo_disallows_compression(mountinfo, Path::new("/var/lib/vm-none/disk"))
            .expect("compress=none mount option must be blocked");
    assert!(none_block.contains("compress=none"));

    // Octal `\040` escaped mount path.
    let escaped_block =
        parse_mountinfo_disallows_compression(mountinfo, Path::new("/srv/my vm images/win11"))
            .expect("octal-escaped mount path with nodatacow must be blocked");
    assert!(escaped_block.contains("nodatacow"));

    // `/srv/share` mounted `compress=zstd:3` MUST be allowed!
    assert_eq!(
        parse_mountinfo_disallows_compression(mountinfo, Path::new("/srv/share/cold-archive")),
        None
    );
}

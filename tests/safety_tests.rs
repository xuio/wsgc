use rusqlite::Connection;
use std::collections::BTreeMap;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use wsgc::advise;
use wsgc::config::project::ProjectConfig;
use wsgc::config::{
    ArtifactClass, ClassAction, ClassPolicy, ExternalQueueConfig, Mode, Policy, QuarantineConfig,
    RootConfig, RootKind, T3Config, VolumeConfig,
};
use wsgc::detectors::ActivityState;
use wsgc::detectors::external_queue::ExternalQueuesSnapshot;
use wsgc::detectors::git;
use wsgc::detectors::lease::{LeaseStore, create_hold_lease, mark_lease_done};
use wsgc::detectors::t3::T3Snapshot;
use wsgc::executor::{apply_plan, list_quarantine, restore_quarantine};
use wsgc::fs::{FileIdentity, is_hard_denied_path, sanitize_basename};
use wsgc::planner::build_plan;
use wsgc::telemetry::render_prometheus;

fn base_policy(tmp: &Path, mode: Mode) -> Policy {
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

    let mut classes = BTreeMap::new();
    classes.insert(
        ArtifactClass::BuildCache,
        ClassPolicy {
            enabled: true,
            idle_hours: 0,
            action: ClassAction::Quarantine,
            keep_last: 0,
            require_collected: false,
            require_lease_done: false,
            patterns: Vec::new(),
            pin_markers: Vec::new(),
            preserve_release_binaries: false,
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
            budget_gib: Some(10),
            require_lease: false,
            protect: Vec::new(),
            opt_in_subdirs: Vec::new(),
            classes,
        },
    );

    Policy {
        version: 1,
        mode,
        ups_sentinels: vec![tmp.join("ups-blocked.json")],
        state_dir: tmp.join("state"),
        t3: T3Config {
            enabled: false,
            ..Default::default()
        },
        quarantine: QuarantineConfig {
            dir_name: ".wsgc-quarantine".into(),
            grace_hours: 168,
            max_bytes_per_run: 10 * 1024 * 1024 * 1024,
        },
        volumes,
        roots,
        external_queues: BTreeMap::new(),
        collectors: Default::default(),
        radar: Default::default(),
        provenance: Default::default(),
        unknown_large_mib: 512,
    }
}

#[test]
fn hard_denied_paths_and_direct_delete_of_sim_output_are_rejected() {
    assert!(is_hard_denied_path(Path::new("/tmp/repo/.git/objects")));
    assert!(is_hard_denied_path(Path::new("/tmp/repo/.env.local")));
    assert!(is_hard_denied_path(Path::new("/tmp/repo/prod-secret.json")));
    assert!(is_hard_denied_path(Path::new("/tmp/repo/server.key")));
    assert!(is_hard_denied_path(Path::new(
        "/home/user/.t3/userdata/statev2.sqlite"
    )));
    assert!(!is_hard_denied_path(Path::new(
        "/home/user/.t3/worktrees/proj/wt/target"
    )));
    assert!(!is_hard_denied_path(Path::new("/tmp/repo/target/debug")));

    let raw = r#"
version = 1
mode = "enforce"
[volumes.v]
mount_point = "/tmp"
[roots.r]
volume = "v"
path = "/tmp/wsgc-test-root"
[roots.r.classes.sim_output]
enabled = true
action = "delete"
"#;
    let err = Policy::parse_str(raw).unwrap_err();
    assert!(
        err.to_string().contains("cannot use direct 'delete'"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn repo_local_config_can_only_tighten_and_rejects_traversal() {
    let bad: ProjectConfig = toml::from_str(
        r#"
version = 1
protect = ["../escape/**"]
"#,
    )
    .unwrap();
    assert!(bad.validate().is_err());

    let too_broad: ProjectConfig = toml::from_str(
        r#"
version = 1
[[sim_output]]
match = ["*"]
"#,
    )
    .unwrap();
    assert!(too_broad.validate().is_err());

    // Tighten-only check: project tries to lower idle_hours from 48 -> 1, host 48 wins!
    let proj: ProjectConfig = toml::from_str(
        r#"
version = 1
protect = ["golden/**"]
[build_cache]
min_idle_hours = 1
"#,
    )
    .unwrap();
    proj.validate().unwrap();

    let mut host_classes = BTreeMap::new();
    host_classes.insert(
        ArtifactClass::BuildCache,
        ClassPolicy {
            enabled: true,
            idle_hours: 48,
            action: ClassAction::Delete,
            keep_last: 0,
            require_collected: false,
            require_lease_done: false,
            patterns: Vec::new(),
            pin_markers: Vec::new(),
            preserve_release_binaries: false,
        },
    );
    let eff = ProjectConfig::tighten(Some(&proj), &[], &host_classes).unwrap();
    assert_eq!(eff.build_cache_idle_hours, 48);
    assert!(eff.protect_globs.is_match("golden/run1"));
}

#[test]
fn symlink_refused_by_file_identity() {
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = tmp.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(FileIdentity::capture(&link).is_err());
}

#[test]
fn t3_v2_sqlite_detector_protects_active_threads_and_canary_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("statev2.sqlite");
    let wt_root = tmp.path().join("worktrees");
    let wt_active = wt_root.join("repo/active-wt");
    let wt_settled = wt_root.join("repo/settled-wt");
    std::fs::create_dir_all(&wt_active).unwrap();
    std::fs::create_dir_all(&wt_settled).unwrap();
    std::fs::write(wt_active.join(".git"), "gitdir: /tmp/fake").unwrap();
    std::fs::write(wt_settled.join(".git"), "gitdir: /tmp/fake").unwrap();

    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE projection_projects (
            project_id TEXT PRIMARY KEY,
            workspace_root TEXT NOT NULL,
            tracked_folders_json TEXT,
            deleted_at TEXT
        );
        CREATE TABLE orchestration_v2_projection_threads (
            thread_id TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL
        );
        "#,
    )
    .unwrap();

    let active_payload = serde_json::json!({
        "worktreePath": wt_active.to_string_lossy(),
        "settledAt": null,
        "archivedAt": null,
        "pinnedAt": null,
        "deletedAt": null
    });
    let settled_payload = serde_json::json!({
        "worktreePath": wt_settled.to_string_lossy(),
        "settledAt": "2026-12-20T00:00:00Z",
        "archivedAt": "2026-12-20T00:00:00Z",
        "pinnedAt": null,
        "deletedAt": null
    });
    conn.execute(
        "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
        ("thr_active", active_payload.to_string()),
    )
    .unwrap();
    conn.execute(
        "INSERT INTO orchestration_v2_projection_threads (thread_id, payload_json) VALUES (?1, ?2)",
        ("thr_settled", settled_payload.to_string()),
    )
    .unwrap();
    drop(conn);

    let cfg = T3Config {
        enabled: true,
        db_path: db_path.clone(),
        worktrees_dir: wt_root.clone(),
        cli_bin: "nonexistent-t3-cli".into(),
        require_worktree_canary: true,
    };

    let snap = T3Snapshot::load(&cfg);
    assert!(
        snap.healthy,
        "expected healthy canary: {}",
        snap.health_detail
    );
    assert_eq!(
        snap.check_path(&wt_active, true).state,
        ActivityState::Active
    );
    assert_eq!(
        snap.check_path(&wt_settled, true).state,
        ActivityState::Idle
    );

    // Add an untracked worktree directory on disk -> canary MUST fail closed!
    let wt_orphan = wt_root.join("repo/orphan-wt");
    std::fs::create_dir_all(&wt_orphan).unwrap();
    std::fs::write(wt_orphan.join(".git"), "gitdir: /tmp/fake").unwrap();

    let broken = T3Snapshot::load(&cfg);
    assert!(!broken.healthy);
    assert_eq!(
        broken.check_path(&wt_settled, true).state,
        ActivityState::Unknown
    );
}

#[test]
fn git_safety_blocks_unpushed_local_commits_and_unrecognized_ignored_files() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();

    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    std::fs::write(repo.join(".gitignore"), "secret.dat\ntarget/\n").unwrap();
    std::fs::write(repo.join("README.md"), "hello\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);

    // Even when working tree is clean, HEAD is not on any remote -> MUST block!
    let info = git::inspect_git_worktree(&repo);
    assert!(!info.head_on_remote);
    assert!(!info.blockers.is_empty());

    // Unrecognized ignored file must also be detected.
    std::fs::write(repo.join("secret.dat"), "precious local data").unwrap();
    let info2 = git::inspect_git_worktree(&repo);
    assert_eq!(info2.unrecognized_ignored_files, 1);
}

#[test]
fn cooperative_leases_fail_closed_when_expired_without_done() {
    let tmp = TempDir::new().unwrap();
    let work = tmp.path().join("worker-a");
    std::fs::create_dir(&work).unwrap();

    // Create an already-expired lease (ttl = -10s) without calling `done`.
    create_hold_lease(tmp.path(), &work, "mmm:thr1", -10, None).unwrap();
    let store = LeaseStore::load(tmp.path());
    assert_eq!(
        store.check_path(&work, false, true).state,
        ActivityState::Unknown
    );

    // Mark explicitly done + collected -> now Idle!
    mark_lease_done(tmp.path(), &work, true).unwrap();
    let store2 = LeaseStore::load(tmp.path());
    assert_eq!(
        store2.check_path(&work, true, true).state,
        ActivityState::Idle
    );
}

#[test]
fn external_fsq_queue_protects_active_job_dirs_and_fails_closed_when_missing() {
    let tmp = TempDir::new().unwrap();
    let jobs_dir = tmp.path().join("fsq-jobs");
    std::fs::create_dir(&jobs_dir).unwrap();
    let active_dir = tmp.path().join("spice/fs-active");
    let idle_dir = tmp.path().join("spice/fs-idle");
    std::fs::create_dir_all(&active_dir).unwrap();
    std::fs::create_dir_all(&idle_dir).unwrap();

    std::fs::write(
        jobs_dir.join("22085.json"),
        serde_json::json!({
            "id": 22085,
            "host": "m6",
            "dir": active_dir.to_string_lossy()
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg_map = BTreeMap::new();
    cfg_map.insert(
        "fsq".into(),
        ExternalQueueConfig {
            kind: "fsq".into(),
            host_alias: "m6".into(),
            jobs_dir: Some(jobs_dir),
            done_dir: None,
            ssh_host: None,
            remote_jobs_dir: None,
            remote_done_dir: None,
            timing_status_cmd: Vec::new(),
            protected_roots: vec!["spice".into()],
            min_idle_hours_between_jobs: 48,
            no_sync_idle_hours: 168,
            protect_lane_siblings: true,
            notify_thread_id: None,
        },
    );

    let snap = ExternalQueuesSnapshot::load_all(&cfg_map);
    assert_eq!(
        snap.check_path("spice", &active_dir).state,
        ActivityState::Active
    );
    assert_eq!(
        snap.check_path("spice", &idle_dir).state,
        ActivityState::Idle
    );

    // Missing jobs dir => fail closed!
    cfg_map.get_mut("fsq").unwrap().jobs_dir = Some(tmp.path().join("missing-dir"));
    let broken = ExternalQueuesSnapshot::load_all(&cfg_map);
    assert_eq!(
        broken.check_path("spice", &idle_dir).state,
        ActivityState::Unknown
    );
}

#[test]
fn quarantine_restore_roundtrip_and_ups_sentinel_guard() {
    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("projects/demo-rust");
    let target = proj.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    std::fs::write(
        target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(target.join("artifact.bin"), vec![42u8; 4096]).unwrap();

    // Also place a manual user folder without project markers -> must NEVER be touched!
    let manual = tmp.path().join("projects/manual-archive");
    std::fs::create_dir_all(&manual).unwrap();
    std::fs::write(manual.join("important.zip"), vec![1u8; 1024]).unwrap();

    let policy = base_policy(tmp.path(), Mode::Quarantine);
    let plan = build_plan(&policy).unwrap();
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].path, target);
    assert!(
        plan.candidates[0].eligible,
        "expected eligible candidate, got block_reasons: {:?}",
        plan.candidates[0].block_reasons
    );

    // UPS sentinel present -> apply_plan MUST abort!
    std::fs::write(&policy.ups_sentinels[0], "{}").unwrap();
    assert!(apply_plan(&policy, &plan).is_err());
    std::fs::remove_file(&policy.ups_sentinels[0]).unwrap();

    // Apply quarantine -> moves target/ into .wsgc-quarantine, leaves manual folder untouched!
    let report = apply_plan(&policy, &plan).unwrap();
    assert_eq!(report.applied_count, 1);
    assert!(!target.exists());
    assert!(manual.join("important.zip").exists());

    let q_items = list_quarantine(&policy).unwrap();
    assert_eq!(q_items.len(), 1);

    // Restore brings target/ back atomically!
    let restored = restore_quarantine(&policy, &q_items[0].quarantine_id).unwrap();
    assert_eq!(restored, target);
    assert!(target.join("artifact.bin").is_file());

    // Telemetry renders valid Prometheus lines with no raw paths.
    let prom = render_prometheus(&policy, &plan);
    assert!(prom.contains("wsgc_volume_free_bytes"));
    assert!(!prom.contains("demo-rust"));
}

#[test]
fn advise_export_sanitizes_and_validator_enforces_one_way_authority() {
    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("projects/demo");
    let target = proj.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    std::fs::write(
        target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(target.join("a.o"), vec![7u8; 2048]).unwrap();

    assert_eq!(
        sanitize_basename(Path::new("/tmp/evil\n\x1b[31mname")),
        "evil[31mname"
    );

    let policy = base_policy(tmp.path(), Mode::Report);
    let plan = build_plan(&policy).unwrap();
    let exported = advise::export_sanitized(&plan);
    let exported_json = serde_json::to_string(&exported).unwrap();
    assert!(!exported_json.contains(tmp.path().to_str().unwrap()));

    // Hallucinated candidate ID -> rejected!
    let bad_id = serde_json::json!({
        "schema": 1,
        "plan_id": plan.plan_id,
        "summary": "test",
        "recommendations": [{"kind": "hold", "candidate_id": "cand_9999", "reason": "fake"}]
    });
    assert!(advise::validate_proposal(&plan, &bad_id.to_string()).is_err());

    // Unauthorized delete action -> rejected by deny_unknown_fields / enum tag!
    let bad_action = serde_json::json!({
        "schema": 1,
        "plan_id": plan.plan_id,
        "summary": "test",
        "recommendations": [{"kind": "delete", "candidate_id": "cand_0001"}]
    });
    assert!(advise::validate_proposal(&plan, &bad_action.to_string()).is_err());

    // Valid conservative hold -> accepted!
    let good = serde_json::json!({
        "schema": 1,
        "plan_id": plan.plan_id,
        "summary": "hold demo target",
        "recommendations": [{"kind": "hold", "candidate_id": plan.candidates[0].id, "reason": "keep warm"}]
    });
    assert!(advise::validate_proposal(&plan, &good.to_string()).is_ok());

    let _unused: PathBuf = proj;
}

#[test]
fn nested_monorepo_caches_discovered_without_double_counting_or_touching_manual_files() {
    let tmp = TempDir::new().unwrap();
    let mono = tmp.path().join("projects/my-monorepo");

    // Root pnpm lockfile so nested web workspace node_modules is verified reproducible.
    std::fs::create_dir_all(&mono).unwrap();
    std::fs::write(mono.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

    // Depth-2 nested Rust subcrate with target/CACHEDIR.TAG.
    let subcrate = mono.join("crates/sim");
    let sub_target = subcrate.join("target");
    std::fs::create_dir_all(&sub_target).unwrap();
    std::fs::write(subcrate.join("Cargo.toml"), "[package]\nname = \"sim\"\n").unwrap();
    std::fs::write(
        sub_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(sub_target.join("libsim.rlib"), vec![9u8; 4096]).unwrap();

    // Depth-2 nested web package with node_modules AND a nested node_modules inside it (must NOT double count).
    let web_pkg = mono.join("apps/web");
    let web_nm = web_pkg.join("node_modules");
    let nested_nm = web_nm.join("foo/node_modules");
    std::fs::create_dir_all(&nested_nm).unwrap();
    std::fs::write(web_pkg.join("package.json"), "{\"name\":\"web\"}\n").unwrap();
    std::fs::write(web_nm.join("foo/package.json"), "{\"name\":\"foo\"}\n").unwrap();
    std::fs::write(nested_nm.join("index.js"), "module.exports = {};\n").unwrap();

    // Manual data directory inside the monorepo with a random `target/` lacking Cargo.toml -> MUST be ignored!
    let manual_target = mono.join("docs/target");
    std::fs::create_dir_all(&manual_target).unwrap();
    std::fs::write(manual_target.join("spec.pdf"), vec![1u8; 2048]).unwrap();

    let policy = base_policy(tmp.path(), Mode::Report);
    let plan = build_plan(&policy).unwrap();
    let paths: Vec<PathBuf> = plan.candidates.iter().map(|c| c.path.clone()).collect();

    assert!(
        paths.contains(&sub_target),
        "missing nested Rust target: {:?}",
        paths
    );
    assert!(
        paths.contains(&web_nm),
        "missing nested web node_modules: {:?}",
        paths
    );
    assert!(
        !paths.contains(&nested_nm),
        "double-counted nested node_modules!"
    );
    assert!(
        !paths.contains(&manual_target),
        "matched unverified docs/target!"
    );
    assert_eq!(paths.len(), 2);
}

#[test]
fn broader_workspace_build_caches_require_sibling_manifests() {
    let tmp = TempDir::new().unwrap();

    // 1. SwiftPM project with Package.swift + .build/workspace-state.json
    let swift = tmp.path().join("projects/swift-app");
    let swift_build = swift.join(".build");
    std::fs::create_dir_all(&swift_build).unwrap();
    std::fs::write(swift.join("Package.swift"), "// swift-tools-version:6.0\n").unwrap();
    std::fs::write(swift_build.join("workspace-state.json"), "{}\n").unwrap();

    // 2. Python project with setup.py + venv/pyvenv.cfg + .pytest_cache
    let py = tmp.path().join("projects/py-app");
    let py_venv = py.join("venv");
    let py_pytest = py.join(".pytest_cache");
    std::fs::create_dir_all(&py_venv).unwrap();
    std::fs::create_dir_all(&py_pytest).unwrap();
    std::fs::write(py.join("setup.py"), "from setuptools import setup\n").unwrap();
    std::fs::write(py_venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    std::fs::write(py_pytest.join("README.md"), "cache\n").unwrap();

    // 3. CMake project with CMakeLists.txt + cmake-build-release/CMakeCache.txt
    let cmake = tmp.path().join("projects/cpp-app");
    let cmake_build = cmake.join("cmake-build-release");
    std::fs::create_dir_all(&cmake_build).unwrap();
    std::fs::write(cmake.join("CMakeLists.txt"), "cmake_minimum_required(VERSION 3.20)\n").unwrap();
    std::fs::write(cmake_build.join("CMakeCache.txt"), "# cache\n").unwrap();

    // 4. Zig project with build.zig + .zig-cache
    let zig = tmp.path().join("projects/zig-app");
    let zig_cache = zig.join(".zig-cache");
    std::fs::create_dir_all(&zig_cache).unwrap();
    std::fs::write(zig.join("build.zig"), "pub fn build() void {}\n").unwrap();
    std::fs::write(zig_cache.join("h"), "data\n").unwrap();

    // 5. Direnv with .envrc + .direnv
    let env_proj = tmp.path().join("projects/nix-app");
    let direnv = env_proj.join(".direnv");
    std::fs::create_dir_all(&direnv).unwrap();
    std::fs::write(env_proj.join(".envrc"), "use flake\n").unwrap();
    std::fs::write(direnv.join("flake-profile"), "x\n").unwrap();

    // 6. Unverified manual folders (no sibling manifest!) -> MUST NOT be matched!
    let unverified = tmp.path().join("projects/random-folder");
    std::fs::create_dir_all(unverified.join(".build")).unwrap();
    std::fs::create_dir_all(unverified.join("build")).unwrap();
    std::fs::create_dir_all(unverified.join("venv")).unwrap();
    std::fs::create_dir_all(unverified.join(".direnv")).unwrap();
    std::fs::write(unverified.join(".build/keep.bin"), vec![1u8; 512]).unwrap();
    std::fs::write(unverified.join("build/keep.bin"), vec![1u8; 512]).unwrap();

    let policy = base_policy(tmp.path(), Mode::Report);
    let plan = build_plan(&policy).unwrap();
    let paths: Vec<PathBuf> = plan.candidates.iter().map(|c| c.path.clone()).collect();

    for expected in [&swift_build, &py_venv, &py_pytest, &cmake_build, &zig_cache, &direnv] {
        assert!(paths.contains(expected), "missing expected cache {:?}", expected);
    }
    assert!(
        !paths.iter().any(|p| p.starts_with(&unverified)),
        "unverified folder matched: {:?}",
        paths
    );
}

#[test]
fn tmp_scratch_collector_honors_excludes_modes_and_prometheus_metrics() {
    let tmp = TempDir::new().unwrap();
    let scratch_root = tmp.path().join("fake-tmp");
    let eligible_dir = scratch_root.join("bar02_fs_old");
    let excluded_dir = scratch_root.join("fastspice-port");
    let builtin_excluded = scratch_root.join("nix-build-foo.drv-0");
    std::fs::create_dir_all(&eligible_dir).unwrap();
    std::fs::create_dir_all(&excluded_dir).unwrap();
    std::fs::create_dir_all(&builtin_excluded).unwrap();
    std::fs::write(eligible_dir.join("sim.raw"), vec![5u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(excluded_dir.join("ref.raw"), vec![6u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(builtin_excluded.join("build.o"), vec![7u8; 2 * 1024 * 1024]).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Quarantine);
    policy.collectors.tmp_scratch.enabled = true;
    policy.collectors.tmp_scratch.action = wsgc::config::CollectorAction::Prune;
    policy.collectors.tmp_scratch.dirs = vec![scratch_root.clone()];
    policy.collectors.tmp_scratch.idle_hours = 0;
    policy.collectors.tmp_scratch.min_size_mib = 1;
    policy.collectors.tmp_scratch.exclude = vec!["fastspice-port*".into()];

    let plan = build_plan(&policy).unwrap();
    assert_eq!(plan.collectors.len(), 1);
    let col = &plan.collectors[0];
    assert_eq!(col.name, "tmp_scratch");
    assert!(col.ok);
    assert_eq!(col.items.len(), 1, "only eligible_dir should match, got {:?}", col.items);
    assert_eq!(
        col.items[0].path.as_deref(),
        Some(std::fs::canonicalize(&eligible_dir).unwrap().as_path())
    );
    assert!(col.items[0].eligible);

    // Prometheus metrics expose collector gauges with zero raw paths.
    let prom = render_prometheus(&policy, &plan);
    assert!(prom.contains("wsgc_collector_ok{collector=\"tmp_scratch\"} 1"));
    assert!(prom.contains("wsgc_collector_reclaimable_bytes{collector=\"tmp_scratch\"}"));
    assert!(!prom.contains("bar02_fs_old"));

    // Mode::Quarantine MUST NOT execute system collector prunes!
    let q_rep = apply_plan(&policy, &plan).unwrap();
    assert_eq!(q_rep.applied_count, 0);
    assert!(eligible_dir.exists());

    // Mode::Enforce DOES remove eligible_dir while preserving excluded dirs!
    policy.mode = Mode::Enforce;
    let e_rep = apply_plan(&policy, &plan).unwrap();
    assert_eq!(e_rep.applied_count, 1);
    assert!(!eligible_dir.exists());
    assert!(excluded_dir.join("ref.raw").is_file());
    assert!(builtin_excluded.join("build.o").is_file());
}

#[test]
fn tmp_scratch_rejects_hard_denied_dirs_in_policy_validation() {
    let raw = r#"
version = 1
mode = "report"

[collectors.tmp_scratch]
enabled = true
dirs = ["/etc"]
"#;
    assert!(Policy::parse_str(raw).is_err());
}

#[test]
fn cachedir_tag_and_repo_local_worktree_pools_are_discovered() {
    let tmp = TempDir::new().unwrap();

    // 1. Custom-named Cargo target dir (`target-shared/main`) identified purely via standard CACHEDIR.TAG.
    let proj1 = tmp.path().join("projects/custom-target");
    let custom_cache = proj1.join("target-shared/main");
    std::fs::create_dir_all(&custom_cache).unwrap();
    std::fs::write(
        custom_cache.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n# Created by cargo\n",
    )
    .unwrap();
    std::fs::write(custom_cache.join("obj.rlib"), vec![3u8; 4096]).unwrap();

    // Fake/invalid CACHEDIR.TAG must NOT be matched!
    let bad_tag_dir = proj1.join("not-a-cache");
    std::fs::create_dir_all(&bad_tag_dir).unwrap();
    std::fs::write(bad_tag_dir.join("CACHEDIR.TAG"), "not a valid signature").unwrap();

    // 2. Repo-local `.codex-worktrees/<wt>/target` discovered as WorktreeDehydrate.
    let proj2 = tmp.path().join("projects/big-repo");
    let wt_target = proj2.join(".codex-worktrees/lane-1/target");
    std::fs::create_dir_all(&wt_target).unwrap();
    std::fs::write(
        proj2.join(".codex-worktrees/lane-1/Cargo.toml"),
        "[package]\nname = \"lane\"\n",
    )
    .unwrap();
    std::fs::write(
        wt_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(wt_target.join("bin"), vec![4u8; 4096]).unwrap();

    let policy = base_policy(tmp.path(), Mode::Report);
    let plan = build_plan(&policy).unwrap();
    let paths: Vec<PathBuf> = plan.candidates.iter().map(|c| c.path.clone()).collect();

    assert!(paths.contains(&custom_cache), "missed CACHEDIR.TAG cache: {:?}", paths);
    assert!(paths.contains(&wt_target), "missed .codex-worktrees target: {:?}", paths);
    assert!(!paths.contains(&bad_tag_dir), "matched invalid CACHEDIR.TAG!");
}

#[test]
fn dedup_collector_detects_exact_large_duplicates_and_reports_savings() {
    let tmp = TempDir::new().unwrap();
    let scan_dir = tmp.path().join("archives");
    std::fs::create_dir_all(&scan_dir).unwrap();

    let payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let copy1 = scan_dir.join("installer_a.bin");
    let copy2 = scan_dir.join("installer_b.bin");
    let diff = scan_dir.join("different.bin");
    std::fs::write(&copy1, &payload).unwrap();
    std::fs::write(&copy2, &payload).unwrap();
    let mut diff_payload = payload.clone();
    diff_payload[1024 * 1024] ^= 0xff;
    std::fs::write(&diff, &diff_payload).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Report);
    policy.collectors.dedup.enabled = true;
    policy.collectors.dedup.dirs = vec![scan_dir.clone()];
    policy.collectors.dedup.min_file_mib = 1;

    let plan = build_plan(&policy).unwrap();
    let dedup = plan
        .collectors
        .iter()
        .find(|c| c.name == "dedup")
        .expect("dedup collector report missing");
    assert!(dedup.ok);
    assert_eq!(dedup.items.len(), 1, "expected 1 duplicate group, got {:?}", dedup.items);
    assert_eq!(dedup.items[0].reclaimable_bytes, 2 * 1024 * 1024);
    assert_eq!(dedup.items[0].size_bytes, 4 * 1024 * 1024);
    assert!(dedup.detail.contains("full_hashed=2"), "unexpected detail: {}", dedup.detail);

    // Second scan on unchanged files MUST hit SQLite hash_cache.sqlite with 0 full re-hashes!
    let plan2 = build_plan(&policy).unwrap();
    let dedup2 = plan2
        .collectors
        .iter()
        .find(|c| c.name == "dedup")
        .unwrap();
    assert_eq!(dedup2.items.len(), 1);
    assert!(dedup2.detail.contains("full_hashed=0"), "expected hash cache hit, got: {}", dedup2.detail);
    assert!(dedup2.detail.contains("hash_cache_hits="));

    // Strictly report-only in Mode::Report -> both files untouched!
    let rep = apply_plan(&policy, &plan).unwrap();
    assert_eq!(rep.applied_count, 0);
    assert!(copy1.is_file() && copy2.is_file());
}

#[test]
fn radar_surfaces_unmanaged_bloat_and_excludes_personal_dirs() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let unmanaged = fake_home.join("cutter-ci");
    let downloads = fake_home.join("Downloads");
    std::fs::create_dir_all(&unmanaged).unwrap();
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::write(unmanaged.join("blob.bin"), vec![9u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(downloads.join("personal.zip"), vec![8u8; 2 * 1024 * 1024]).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Report);
    policy.radar.enabled = true;
    policy.radar.min_size_gib = 0; // 0 GiB threshold for small unit-test fixture
    policy.radar.zones = vec![wsgc::config::RadarZoneConfig {
        name: "home".into(),
        path: fake_home,
        max_depth: 1,
        exclude: Vec::new(),
    }];

    let plan = build_plan(&policy).unwrap();
    assert!(plan.radar.enabled);
    assert_eq!(plan.radar.entries.len(), 1);
    assert_eq!(plan.radar.entries[0].path, unmanaged);

    let prom = render_prometheus(&policy, &plan);
    assert!(prom.contains("wsgc_radar_unmanaged_bytes{zone=\"home\"}"));
    assert!(prom.contains("wsgc_radar_unmanaged_count{zone=\"home\"} 1"));
    assert!(!prom.contains("cutter-ci"));
}

#[test]
fn provenance_tracks_ai_vs_human_growth_dry_run_nudges_and_hook_check() {
    let tmp = TempDir::new().unwrap();

    // Create a repo-local Codex worktree target (AI-attributed!) and a manual project target (human/unknown).
    let ai_proj = tmp.path().join("projects/repo-a");
    let ai_target = ai_proj.join(".codex-worktrees/lane-1/target");
    std::fs::create_dir_all(&ai_target).unwrap();
    std::fs::write(
        ai_proj.join(".codex-worktrees/lane-1/Cargo.toml"),
        "[package]\nname = \"lane\"\n",
    )
    .unwrap();
    std::fs::write(
        ai_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(ai_target.join("a.bin"), vec![1u8; 1024 * 1024]).unwrap();

    let human_proj = tmp.path().join("projects/manual-rust");
    let human_target = human_proj.join("target");
    std::fs::create_dir_all(&human_target).unwrap();
    std::fs::write(human_proj.join("Cargo.toml"), "[package]\nname = \"m\"\n").unwrap();
    std::fs::write(
        human_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(human_target.join("b.bin"), vec![2u8; 512 * 1024]).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Report);
    policy.provenance.enabled = true;
    policy.provenance.growth_alert_mib = 1; // 1 MiB threshold for unit test
    policy.provenance.thread_soft_quota_gib = 100;
    policy.provenance.nudge_mode = wsgc::config::NudgeMode::DryRun;

    // Scan 1: baseline snapshot.
    let plan1 = build_plan(&policy).unwrap();
    assert!(plan1.provenance.enabled);
    assert_eq!(plan1.provenance.snapshot_count, 1);
    assert!(plan1.provenance.ai_total_bytes >= 1024 * 1024);
    assert!(plan1.provenance.human_total_bytes >= 512 * 1024);
    assert_eq!(plan1.provenance.ai_growth_bytes, 0);

    // Grow AI target by +2 MiB -> Scan 2 MUST detect a +2 MiB AI growth spike + dry-run nudge!
    std::fs::write(ai_target.join("big.bin"), vec![3u8; 2 * 1024 * 1024]).unwrap();
    let plan2 = build_plan(&policy).unwrap();
    assert!(plan2.provenance.ai_growth_bytes >= 2 * 1024 * 1024);
    assert_eq!(plan2.provenance.growth_spikes.len(), 1);
    assert_eq!(plan2.provenance.nudges.len(), 1);
    assert!(plan2.provenance.nudges[0].dry_run);
    assert_eq!(plan2.provenance.nudges[0].trigger, "growth_spike");

    // `hook_check` finds the active nudge for a CWD inside the AI worktree, and returns empty for unrelated CWDs!
    let hits = wsgc::provenance::hook_check(&policy.state_dir, &ai_target);
    assert_eq!(hits.len(), 1);
    let misses = wsgc::provenance::hook_check(&policy.state_dir, &human_target);
    assert!(misses.is_empty());

    // Prometheus exposes provenance gauges with ZERO raw paths.
    let prom = render_prometheus(&policy, &plan2);
    assert!(prom.contains("wsgc_provenance_bytes{origin=\"ai_agent\"}"));
    assert!(prom.contains("wsgc_provenance_growth_bytes{origin=\"ai_agent\"}"));
    assert!(prom.contains("wsgc_provenance_pending_nudges 1"));
    assert!(!prom.contains("lane-1"));
}

#[test]
fn self_tag_enforces_root_boundaries_and_writes_cachedir_tag() {
    let tmp = TempDir::new().unwrap();
    let inside = tmp.path().join("projects/my-app/scratch-run-1");
    let git_dir = tmp.path().join("projects/my-app/.git");
    let outside = tmp.path().join("outside-dir");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let policy = base_policy(tmp.path(), Mode::Report);

    // Outside configured roots -> MUST BE REJECTED!
    assert!(wsgc::provenance::self_tag_disposable(&policy, &outside, "nope", true).is_err());
    // Hard-denied subpath (.git) -> MUST BE REJECTED!
    assert!(wsgc::provenance::self_tag_disposable(&policy, &git_dir, "nope", true).is_err());
    // Root directory itself -> MUST BE REJECTED!
    assert!(
        wsgc::provenance::self_tag_disposable(&policy, &tmp.path().join("projects"), "nope", true)
            .is_err()
    );
    // Inside configured root -> succeeds, writes standard CACHEDIR.TAG, records in SQLite!
    let tagged =
        wsgc::provenance::self_tag_disposable(&policy, &inside, "throwaway sim", true).unwrap();
    assert!(tagged.join("CACHEDIR.TAG").is_file());
    let recs = wsgc::provenance::list_records(&policy.state_dir, None).unwrap();
    assert!(recs.iter().any(|r| r.path == tagged && r.agent_tagged_disposable));
}

#[test]
fn repo_local_worktree_pool_and_residual_subdirs_not_hidden_by_tiny_cache() {
    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("projects/big-hardware-repo");
    let tiny_cache = proj.join(".codex-worktrees/lane-oct/.pytest_cache");
    let wt_bulk = proj.join(".codex-worktrees/lane-oct/hardware_blobs");
    let proj_bulk = proj.join("hardware");
    std::fs::create_dir_all(&tiny_cache).unwrap();
    std::fs::create_dir_all(&wt_bulk).unwrap();
    std::fs::create_dir_all(&proj_bulk).unwrap();
    std::fs::write(proj.join(".codex-worktrees/lane-oct/pyproject.toml"), "[project]\nname='x'\n").unwrap();
    std::fs::write(tiny_cache.join("v"), b"tiny").unwrap();
    std::fs::write(wt_bulk.join("bitstream.bin"), vec![5u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(proj_bulk.join("pcb.bin"), vec![6u8; 2 * 1024 * 1024]).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Report);
    policy.unknown_large_mib = 1; // 1 MiB threshold for test

    let plan = build_plan(&policy).unwrap();
    let paths: Vec<PathBuf> = plan.candidates.iter().map(|c| c.path.clone()).collect();
    assert!(
        paths.contains(&proj.join(".codex-worktrees/lane-oct")),
        "175G-class worktree hidden behind tiny .pytest_cache! paths={:?}",
        paths
    );
    assert!(
        paths.contains(&proj_bulk),
        "large project subdir hidden behind tiny cache! paths={:?}",
        paths
    );
}

#[test]
fn radar_descends_into_parent_of_managed_root_without_double_counting() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let managed_projects = fake_home.join("dev/projects");
    let unmanaged_sibling = fake_home.join("dev/llm-db");
    std::fs::create_dir_all(&managed_projects).unwrap();
    std::fs::create_dir_all(&unmanaged_sibling).unwrap();
    std::fs::write(managed_projects.join("proj.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(unmanaged_sibling.join("weights.bin"), vec![2u8; 2 * 1024 * 1024]).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Report);
    policy.roots.get_mut("projects").unwrap().path = managed_projects.clone();
    policy.radar.enabled = true;
    policy.radar.min_size_gib = 0;
    policy.radar.zones = vec![wsgc::config::RadarZoneConfig {
        name: "home".into(),
        path: fake_home,
        max_depth: 1,
        exclude: Vec::new(),
    }];

    let plan = build_plan(&policy).unwrap();
    let rpaths: Vec<PathBuf> = plan.radar.entries.iter().map(|e| e.path.clone()).collect();
    assert!(
        rpaths.contains(&unmanaged_sibling),
        "radar missed unmanaged sibling ~/dev/llm-db: {:?}",
        rpaths
    );
    assert!(
        !rpaths.contains(&managed_projects),
        "radar double-counted managed root ~/dev/projects: {:?}",
        rpaths
    );
}

#[test]
fn hooks_status_and_snippets_are_read_only() {
    let tmp = TempDir::new().unwrap();
    let policy = base_policy(tmp.path(), Mode::Report);
    let st = wsgc::provenance::inspect_hooks_status(&policy);
    assert_eq!(st.nudge_mode, "dry_run");
    let snippets = wsgc::provenance::render_hooks_snippets(
        Path::new("/etc/wsgc/policy.toml"),
        Path::new("/usr/local/bin/wsgc"),
    );
    assert!(snippets.contains("WSGC_HOOK_DISABLE"));
    assert!(snippets.contains("hook-check --cwd"));
    assert!(snippets.contains("self-tag --path"));
}

#[test]
fn file_count_storm_triggers_targeted_high_urgency_nudge() {
    let tmp = TempDir::new().unwrap();
    let ai_proj = tmp.path().join("projects/sim-repo");
    let ai_target = ai_proj.join(".codex-worktrees/storm-lane/target");
    std::fs::create_dir_all(&ai_target).unwrap();
    std::fs::write(
        ai_proj.join(".codex-worktrees/storm-lane/Cargo.toml"),
        "[package]\nname = \"storm\"\n",
    )
    .unwrap();
    std::fs::write(
        ai_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(ai_target.join("init.bin"), b"0").unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Report);
    policy.provenance.enabled = true;
    policy.provenance.file_storm_delta = 15; // Low threshold for fast unit test
    policy.provenance.growth_alert_mib = 500;
    policy.provenance.thread_soft_quota_gib = 100;
    policy.provenance.nudge_mode = wsgc::config::NudgeMode::DryRun;

    // Baseline scan
    let p1 = build_plan(&policy).unwrap();
    assert!(p1.provenance.file_storms.is_empty());

    // Create 25 tiny files (negligible bytes, huge file count!) -> MUST fire file_count_storm!
    for i in 0..25 {
        std::fs::write(ai_target.join(format!("tiny_{:03}.tmp", i)), b"x").unwrap();
    }
    let p2 = build_plan(&policy).unwrap();
    assert_eq!(p2.provenance.file_storms.len(), 1);
    assert!(p2.provenance.file_storms[0].delta_files >= 25);
    assert_eq!(p2.provenance.nudges.len(), 1);
    assert_eq!(p2.provenance.nudges[0].trigger, "file_count_storm");
    assert_eq!(p2.provenance.nudges[0].urgency, "high");
    assert!(p2.provenance.nudges[0].dry_run);
    assert_eq!(p2.provenance.nudges[0].agent.as_deref(), Some("codex"));

    let prom = render_prometheus(&policy, &p2);
    assert!(prom.contains("wsgc_provenance_file_storms 1"));
    assert!(prom.contains("wsgc_volume_burn_bytes_per_hour"));
}

#[test]
fn surgical_cargo_intermediate_pruning_deletes_deps_and_preserves_release_binaries() {
    use std::os::unix::io::AsRawFd;

    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("projects/fastspice");
    let target = proj.join("target");
    let rel_deps = target.join("release/deps");
    let rel_fp = target.join("release/.fingerprint");
    let dbg_fp = target.join("debug/.fingerprint");
    let proto_target = target.join("proto-target");
    let proto_deps = proto_target.join("release/deps");
    std::fs::create_dir_all(&rel_deps).unwrap();
    std::fs::create_dir_all(&rel_fp).unwrap();
    std::fs::create_dir_all(&dbg_fp).unwrap();
    std::fs::create_dir_all(&proto_deps).unwrap();

    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"fastspice\"\n").unwrap();
    std::fs::write(
        target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(
        proto_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();

    // 17 MiB real non-zero payloads in both `deps/` directories (above 16 MiB surgical threshold).
    std::fs::write(rel_deps.join("libfoo.rlib"), vec![0xABu8; 17 * 1024 * 1024]).unwrap();
    std::fs::write(proto_deps.join("libbar.rlib"), vec![0xCDu8; 17 * 1024 * 1024]).unwrap();
    // Small `release/.fingerprint` (< 16 MiB) MUST be paired with `release/deps` so Cargo rebuilds
    // cleanly afterwards, whereas an unpaired tiny `debug/.fingerprint` (no >=16 MiB `debug/deps`)
    // must NOT be emitted as noisy spam.
    std::fs::write(rel_fp.join("tiny.json"), b"{}").unwrap();
    std::fs::write(dbg_fp.join("tiny.json"), b"{}").unwrap();

    // Compiled release binaries sitting directly under profile dirs — MUST survive byte-for-byte!
    let compare_bin = target.join("release/my-compare-bin");
    let proto_bin = proto_target.join("release/proto-bin");
    let compare_payload = b"\x7fELF-my-compare-bin-golden-bytes-0123456789".to_vec();
    let proto_payload = b"\x7fELF-proto-bin-golden-bytes-abcdefghij".to_vec();
    std::fs::write(&compare_bin, &compare_payload).unwrap();
    std::fs::write(&proto_bin, &proto_payload).unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Enforce);
    policy.unknown_large_mib = 1; // Low threshold to ensure preserved `target/` never triggers UnknownLarge
    let bc = policy
        .roots
        .get_mut("projects")
        .unwrap()
        .classes
        .get_mut(&ArtifactClass::BuildCache)
        .unwrap();
    bc.action = ClassAction::Delete;
    bc.idle_hours = 0;
    bc.preserve_release_binaries = true;

    // 1. Verify ancestor `.cargo-lock` blocks nested surgical intermediate pruning!
    let proto_lock = proto_target.join(".cargo-lock");
    std::fs::write(&proto_lock, b"").unwrap();
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&proto_lock)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let locked_plan = build_plan(&policy).unwrap();
    let proto_cand = locked_plan
        .candidates
        .iter()
        .find(|c| c.path == proto_deps)
        .expect("proto-target/release/deps should be discovered");
    assert!(
        !proto_cand.eligible,
        "held enclosing proto-target/.cargo-lock must block proto-target/release/deps"
    );
    assert!(
        proto_cand
            .block_reasons
            .iter()
            .any(|r| r.contains("held Cargo flock")),
        "expected Cargo flock block reason, got {:?}",
        proto_cand.block_reasons
    );
    let rel_cand = locked_plan
        .candidates
        .iter()
        .find(|c| c.path == rel_deps)
        .expect("target/release/deps should be discovered");
    assert!(
        rel_cand.eligible,
        "unrelated target/release/deps should remain eligible: {:?}",
        rel_cand.block_reasons
    );
    drop(lock_file);

    // 2. Unlocked plan + Mode::Enforce Delete: deletes both `deps/` dirs AND paired `release/.fingerprint`,
    //    while leaving unpaired tiny `debug/.fingerprint` untouched!
    let plan = build_plan(&policy).unwrap();
    let mut paths: Vec<PathBuf> = plan.candidates.iter().map(|c| c.path.clone()).collect();
    paths.sort();
    let mut expected = vec![rel_fp.clone(), rel_deps.clone(), proto_deps.clone()];
    expected.sort();
    assert_eq!(
        paths, expected,
        "expected the two >=16 MiB deps/ subdirs plus paired release/.fingerprint, got {:?}",
        paths
    );
    assert!(plan.candidates.iter().all(|c| c.eligible));

    let report = apply_plan(&policy, &plan).unwrap();
    assert_eq!(report.applied_count, 3);
    assert!(!rel_deps.exists(), "target/release/deps should be deleted");
    assert!(
        !rel_fp.exists(),
        "paired target/release/.fingerprint should be deleted alongside release/deps"
    );
    assert!(
        dbg_fp.exists(),
        "unpaired tiny debug/.fingerprint should remain untouched"
    );
    assert!(
        !proto_deps.exists(),
        "target/proto-target/release/deps should be deleted"
    );

    // Both release binaries MUST survive intact byte-for-byte!
    assert_eq!(std::fs::read(&compare_bin).unwrap(), compare_payload);
    assert_eq!(std::fs::read(&proto_bin).unwrap(), proto_payload);

    // 3. Re-plan after surgical cleanup: 0 intermediate subdirs >= 16 MiB remain ->
    //    MUST emit 0 candidates (NEVER falls back to deleting whole `target/` or UnknownLarge!).
    let post_plan = build_plan(&policy).unwrap();
    assert!(
        post_plan.candidates.is_empty(),
        "expected 0 candidates after surgical cleanup, got {:?}",
        post_plan
            .candidates
            .iter()
            .map(|c| (&c.path, c.class, c.eligible))
            .collect::<Vec<_>>()
    );

    // 4. Verify `.wsgc.toml` one-way tightening in `build_plan`:
    //    Recreate 17 MiB deps and test BOTH directions!
    std::fs::create_dir_all(&rel_deps).unwrap();
    std::fs::write(rel_deps.join("libfoo.rlib"), vec![0xABu8; 17 * 1024 * 1024]).unwrap();

    // 4a. Host false + `.wsgc.toml` preserve_release_binaries = true -> tightens to surgical mode!
    std::fs::write(
        proj.join(".wsgc.toml"),
        "version = 1\n[build_cache]\npreserve_release_binaries = true\n",
    )
    .unwrap();
    policy
        .roots
        .get_mut("projects")
        .unwrap()
        .classes
        .get_mut(&ArtifactClass::BuildCache)
        .unwrap()
        .preserve_release_binaries = false;
    let tightened_plan = build_plan(&policy).unwrap();
    assert_eq!(tightened_plan.candidates.len(), 1);
    assert_eq!(tightened_plan.candidates[0].path, rel_deps);

    // 4b. Host true + `.wsgc.toml` preserve_release_binaries = false -> CANNOT weaken; stays surgical!
    std::fs::write(
        proj.join(".wsgc.toml"),
        "version = 1\n[build_cache]\npreserve_release_binaries = false\n",
    )
    .unwrap();
    policy
        .roots
        .get_mut("projects")
        .unwrap()
        .classes
        .get_mut(&ArtifactClass::BuildCache)
        .unwrap()
        .preserve_release_binaries = true;
    let cannot_weaken_plan = build_plan(&policy).unwrap();
    assert_eq!(cannot_weaken_plan.candidates.len(), 1);
    assert_eq!(cannot_weaken_plan.candidates[0].path, rel_deps);
}

#[test]
fn wsgc_keep_marker_blocks_project_target_in_plan() {
    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("projects/pinned-rust");
    let target = proj.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"pinned\"\n").unwrap();
    std::fs::write(
        target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(target.join("artifact.bin"), vec![11u8; 4096]).unwrap();

    // Place a `.wsgc-keep` marker at project root (ancestor of `target/`).
    std::fs::write(
        proj.join(wsgc::detectors::keep_marker::KEEP_MARKER_FILENAME),
        "reason = \"pinned for benchmark comparison\"\n",
    )
    .unwrap();

    // Also create a dated backup / UnknownLarge directory with `.wsgc-keep`.
    let backup = tmp.path().join("projects/old-sim.backup-2026-01");
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::write(backup.join("dump.bin"), vec![22u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(
        backup.join(wsgc::detectors::keep_marker::KEEP_MARKER_FILENAME),
        "reason = \"reference baseline\"\n",
    )
    .unwrap();

    let mut policy = base_policy(tmp.path(), Mode::Quarantine);
    policy.unknown_large_mib = 1;
    let plan = build_plan(&policy).unwrap();

    let cand = plan
        .candidates
        .iter()
        .find(|c| c.path == target)
        .expect("missing pinned target candidate");
    assert!(
        !cand.eligible,
        "expected .wsgc-keep on project root to block target/, got eligible=true"
    );
    assert!(
        cand.block_reasons
            .iter()
            .any(|r| r.contains("keep_marker") && r.contains(".wsgc-keep")),
        "expected keep_marker block reason, got {:?}",
        cand.block_reasons
    );

    let backup_cand = plan
        .candidates
        .iter()
        .find(|c| c.path == backup)
        .expect("missing dated backup candidate");
    assert!(!backup_cand.eligible);
    assert!(
        backup_cand
            .block_reasons
            .iter()
            .any(|r| r.contains("pinned by .wsgc-keep") && r.contains("reference baseline")),
        "expected keep pin reason on UnknownLarge dated backup, got {:?}",
        backup_cand.block_reasons
    );

    // Executor must leave pinned target untouched!
    let report = apply_plan(&policy, &plan).unwrap();
    assert_eq!(report.applied_count, 0);
    assert!(target.join("artifact.bin").is_file());
}

#[test]
fn cargo_build_rebuilds_cleanly_after_surgical_deps_and_fingerprint_prune() {
    use std::process::Command;

    // Skip cleanly only if `cargo` is unavailable in a minimal test environment.
    if Command::new("cargo").arg("--version").output().is_err() {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("projects/surgical-probe");
    let lib_crate = proj.join("helper");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(lib_crate.join("src")).unwrap();

    // Pure-std offline workspace (bin + local path lib crate) so it works offline in Nix sandbox too!
    std::fs::write(
        proj.join("Cargo.toml"),
        r#"[package]
name = "surgical_probe"
version = "0.1.0"
edition = "2021"

[dependencies]
helper = { path = "helper" }
"#,
    )
    .unwrap();
    std::fs::write(
        proj.join("src/main.rs"),
        "fn main() { println!(\"ok:{}\", helper::answer()); }\n",
    )
    .unwrap();
    std::fs::write(
        lib_crate.join("Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        lib_crate.join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();

    // 1. Initial `cargo build --release` (isolate from any inherited Nix CARGO_* / .cargo/config.toml)
    let isolated_cargo_home = tmp.path().join("cargo-home");
    std::fs::create_dir_all(&isolated_cargo_home).unwrap();
    let build1 = Command::new("cargo")
        .args(["build", "--release", "--offline"])
        .current_dir(&proj)
        .env("CARGO_HOME", &isolated_cargo_home)
        .env("CARGO_TARGET_DIR", proj.join("target"))
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .unwrap();
    assert!(
        build1.status.success(),
        "initial cargo build failed: {}",
        String::from_utf8_lossy(&build1.stderr)
    );

    let bin_path = proj.join("target/release/surgical_probe");
    let rel_deps = proj.join("target/release/deps");
    let rel_fp = proj.join("target/release/.fingerprint");
    let rel_build = proj.join("target/release/build");
    assert!(bin_path.is_file());

    // Support both classic Cargo (<1.100: `deps/` + `.fingerprint/`) and Cargo >=1.100
    // unified `build-dir` layout (`build/<crate>/<hash>/`).
    let classic_layout = rel_deps.is_dir();
    let primary_intermediate = if classic_layout {
        assert!(rel_fp.is_dir(), "expected release/.fingerprint alongside release/deps");
        &rel_deps
    } else {
        assert!(
            rel_build.is_dir(),
            "expected release/deps or Cargo 1.100+ release/build"
        );
        &rel_build
    };

    // Pad the primary intermediate dir past the 16 MiB surgical threshold while leaving any
    // `.fingerprint/` tiny (< 1 MiB) to prove paired `.fingerprint` pruning too.
    std::fs::write(
        primary_intermediate.join("dummy-pad.rlib"),
        vec![0x5Au8; 17 * 1024 * 1024],
    )
    .unwrap();

    // 2. Plan & apply surgical cleanup with `preserve_release_binaries = true`
    let mut policy = base_policy(tmp.path(), Mode::Enforce);
    let bc = policy
        .roots
        .get_mut("projects")
        .unwrap()
        .classes
        .get_mut(&ArtifactClass::BuildCache)
        .unwrap();
    bc.action = ClassAction::Delete;
    bc.idle_hours = 0;
    bc.preserve_release_binaries = true;

    let plan = build_plan(&policy).unwrap();
    assert!(
        plan.candidates
            .iter()
            .any(|c| &c.path == primary_intermediate && c.eligible),
        "expected primary intermediate candidate {}, got {:?}",
        primary_intermediate.display(),
        plan.candidates.iter().map(|c| &c.path).collect::<Vec<_>>()
    );
    if classic_layout {
        assert!(
            plan.candidates.iter().any(|c| c.path == rel_fp && c.eligible),
            "expected paired release/.fingerprint candidate (<16 MiB), got {:?}",
            plan.candidates.iter().map(|c| &c.path).collect::<Vec<_>>()
        );
    }

    let report = apply_plan(&policy, &plan).unwrap();
    assert!(report.applied_count >= if classic_layout { 2 } else { 1 });
    assert!(
        !primary_intermediate.exists(),
        "primary intermediate dir should be pruned"
    );
    if classic_layout {
        assert!(
            !rel_fp.exists(),
            "release/.fingerprint should be pruned alongside release/deps"
        );
    }

    // 3. Pre-existing release binary MUST survive AND execute cleanly!
    assert!(bin_path.is_file(), "release binary must survive surgical prune");
    let run_before = Command::new(&bin_path).output().unwrap();
    assert!(run_before.status.success());
    assert_eq!(String::from_utf8_lossy(&run_before.stdout).trim(), "ok:42");

    // 4. Subsequent `cargo build --release` (even after editing helper) MUST rebuild 100% cleanly!
    std::fs::write(
        lib_crate.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .unwrap();
    let build2 = Command::new("cargo")
        .args(["build", "--release", "--offline"])
        .current_dir(&proj)
        .env("CARGO_HOME", &isolated_cargo_home)
        .env("CARGO_TARGET_DIR", proj.join("target"))
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .unwrap();
    assert!(
        build2.status.success(),
        "cargo rebuild after surgical deps+.fingerprint prune failed: {}",
        String::from_utf8_lossy(&build2.stderr)
    );
    let run_after = Command::new(&bin_path).output().unwrap();
    assert!(run_after.status.success());
    assert_eq!(String::from_utf8_lossy(&run_after.stdout).trim(), "ok:43");
}

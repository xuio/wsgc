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
            ssh_host: None,
            remote_jobs_dir: None,
            timing_status_cmd: Vec::new(),
            protected_roots: vec!["spice".into()],
            min_idle_hours_between_jobs: 48,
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

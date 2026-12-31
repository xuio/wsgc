use chrono::{Duration, Utc};
use rusqlite::Connection;
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use wsgc::collectors::{ScanProfile, collect_all_with_profile, dedup, package_caches, tmp_scratch};
use wsgc::config::{
    ArtifactClass, ClassAction, ClassPolicy, CollectorAction, DedupCollectorConfig, Mode,
    PackageCachesCollectorConfig, Policy, QuarantineConfig, RadarZoneConfig, RootConfig, RootKind,
    T3Config, TmpScratchCollectorConfig, VolumeConfig,
};
use wsgc::detectors::process::{ProcessSnapshot, is_uv_mutator_active, is_uv_mutator_cmdline};
use wsgc::detectors::{ActivityState, DetectorVerdict};
use wsgc::detectors::t3::T3Snapshot;
#[cfg(target_os = "macos")]
use wsgc::fs::measure_directory_jwalk;
use wsgc::fs::{
    DEFAULT_DIR_CACHE_COLD_IDLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache,
    measure_directory, measure_directory_cached,
};
use wsgc::planner::build_plan;
use wsgc::radar::scan_radar_cached;

fn idle_proc_snap() -> ProcessSnapshot {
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

fn minimal_policy(tmp: &Path) -> Policy {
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

    Policy {
        version: 1,
        mode: Mode::Report,
        ups_sentinels: Vec::new(),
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
        roots: BTreeMap::new(),
        external_queues: BTreeMap::new(),
        collectors: Default::default(),
        radar: Default::default(),
        provenance: Default::default(),
        unknown_large_mib: 512,
    }
}

#[test]
fn dir_size_cache_hits_on_cold_dir_and_invalidates_on_change_or_ttl() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let target = tmp.path().join("cold_repo");
    let nested = target.join("sub");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(target.join("Cargo.toml"), "[package]\nname = \"cold\"\n").unwrap();
    std::fs::write(nested.join("weights.bin"), vec![1u8; 64 * 1024]).unwrap();
    std::fs::write(nested.join("notes.txt"), vec![2u8; 8 * 1024]).unwrap();

    let meta = std::fs::symlink_metadata(&target).unwrap();
    let dev = meta.dev();
    let base_mtime = meta.mtime();

    let cache = DirSizeCache::open(&state_dir).unwrap();
    assert_eq!(cache.stats(), (0, 0));

    // 1. Warm/recently-modified dir (now_ts == base_mtime + 60s < 7 days) MUST NEVER hit cache!
    let warm_now = base_mtime + 60;
    let s_warm_1 = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        warm_now,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    let s_warm_2 = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        warm_now + 10,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    assert_eq!(cache.stats(), (0, 2), "warm directory must always measure live");
    assert_eq!(s_warm_1.total_bytes, s_warm_2.total_bytes);
    assert_eq!(s_warm_1.file_count, 3);

    // 2. Cold dir (now_ts == base_mtime + 10 days >= 7 days):
    // First call at cold_now populates cached_at = cold_now; second call at cold_now + 60 MUST hit!
    let cold_now = base_mtime + 10 * 86_400;
    let live_stats = measure_directory(&target, dev).unwrap();
    let s_cold_1 = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        cold_now,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    // Note: warm entry had cached_at = warm_now+10, so cold_now - cached_at > 12h TTL -> miss + refresh!
    assert_eq!(cache.stats(), (0, 3));
    assert_eq!(s_cold_1.total_bytes, live_stats.total_bytes);

    let s_cold_2 = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        cold_now + 60,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    assert_eq!(cache.stats(), (1, 3), "expected cache HIT on unchanged cold dir");
    assert_eq!(s_cold_2.total_bytes, live_stats.total_bytes);
    assert_eq!(s_cold_2.file_count, live_stats.file_count);
    assert_eq!(s_cold_2.newest_mtime_secs, live_stats.newest_mtime_secs);
    assert_eq!(s_cold_2.markers, live_stats.markers);
    assert_eq!(s_cold_2.extension_bytes, live_stats.extension_bytes);

    // Verify exact SQLite schema & persisted row in <state_dir>/dir_cache.sqlite.
    cache.flush();
    let db_path = state_dir.join("dir_cache.sqlite");
    assert!(db_path.is_file());
    let conn = Connection::open(&db_path).unwrap();
    let (row_dev, row_size, row_files): (i64, i64, i64) = conn
        .query_row(
            "SELECT dev, size_bytes, file_count FROM dir_sizes WHERE path = ?1",
            [target.to_string_lossy().as_ref()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row_dev as u64, dev);
    assert_eq!(row_size as u64, live_stats.total_bytes);
    assert_eq!(row_files as u64, 3);
    drop(conn);

    // 3. Mutate top directory (add a new file + bump mtime by >= 1s) -> immediate cache invalidation!
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(target.join("added.dat"), vec![9u8; 32 * 1024]).unwrap();
    let new_meta = std::fs::symlink_metadata(&target).unwrap();
    let after_mut_now = new_meta.mtime() + 10 * 86_400;
    // Wait: first test invalidation at `cold_now + 120` (still within previous TTL!)
    let s_after_add = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        cold_now + 120,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    assert_eq!(
        cache.stats(),
        (1, 4),
        "adding a file to the dir MUST immediately invalidate the cache entry"
    );
    assert_eq!(s_after_add.file_count, 4);
    assert!(s_after_add.total_bytes >= live_stats.total_bytes + 32 * 1024);

    // 4. Re-hit at cold_now + 180 (assuming new_meta.mtime <= cold_now + 180 - 7d), then expire TTL!
    let s_hit_again = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        after_mut_now,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    let (hits_before_ttl, misses_before_ttl) = cache.stats();
    assert_eq!(s_hit_again.file_count, 4);
    let _ = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        after_mut_now + 60,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    assert_eq!(cache.stats(), (hits_before_ttl + 1, misses_before_ttl));

    // Advance past 12h TTL -> MUST miss!
    let _ = measure_directory_cached(
        Some(&cache),
        &target,
        dev,
        after_mut_now + DEFAULT_DIR_CACHE_TTL_SECS + 1,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    assert_eq!(
        cache.stats(),
        (hits_before_ttl + 1, misses_before_ttl + 1),
        "expired TTL must trigger a live re-measurement"
    );

    // 5. prune_stale drops entries older than 30 days.
    let pruned = cache.prune_stale(after_mut_now + 32 * 86_400);
    assert_eq!(pruned, 1);

    // 6. Safety: symlink target is still refused.
    let link = tmp.path().join("link_to_cold");
    symlink(&target, &link).unwrap();
    assert!(
        measure_directory_cached(
            Some(&cache),
            &link,
            dev,
            after_mut_now,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS
        )
        .is_err()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_fast_list_dir_entries_matches_read_dir_and_detects_empty_dirs() {
    use wsgc::fs::{FastFileType, fast_list_dir_entries};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("bulk_test");
    std::fs::create_dir(&root).unwrap();

    // Empty directories
    std::fs::create_dir(root.join("empty_a")).unwrap();
    std::fs::create_dir(root.join("empty_b")).unwrap();
    for i in 0..250 {
        std::fs::create_dir(root.join(format!(".tmp_empty_{:04}", i))).unwrap();
    }

    // Populated directories
    let pop1 = root.join("pop_1");
    std::fs::create_dir(&pop1).unwrap();
    std::fs::write(pop1.join("only.txt"), b"hello").unwrap();

    let pop3 = root.join("pop_3");
    std::fs::create_dir_all(pop3.join("sub")).unwrap();
    std::fs::write(pop3.join("a.bin"), vec![1u8; 4096]).unwrap();
    std::fs::write(pop3.join("b.bin"), vec![2u8; 8192]).unwrap();

    // Regular files (0B, small, medium, UTF-8 name)
    std::fs::write(root.join("zero.bin"), b"").unwrap();
    std::fs::write(root.join("small.txt"), vec![b'a'; 123]).unwrap();
    std::fs::write(root.join("medium.dat"), vec![7u8; 256 * 1024]).unwrap();
    std::fs::write(root.join("caf\u{00e9}-\u{03bb}.txt"), b"unicode").unwrap();

    // Symlinks (to file, to dir, and dangling)
    symlink(root.join("small.txt"), root.join("link_file")).unwrap();
    symlink(&pop1, root.join("link_dir")).unwrap();
    symlink(root.join("does_not_exist"), root.join("link_dangling")).unwrap();

    // Run macOS getattrlistbulk enumerator
    let fast = fast_list_dir_entries(&root).unwrap();
    let fast_map: BTreeMap<String, _> = fast.into_iter().map(|e| (e.name.clone(), e)).collect();

    // Compare against std::fs::read_dir + symlink_metadata
    let mut std_names = Vec::new();
    for entry in std::fs::read_dir(&root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = std::fs::symlink_metadata(entry.path()).unwrap();
        std_names.push(name.clone());

        let fe = fast_map
            .get(&name)
            .unwrap_or_else(|| panic!("missing entry '{}' in fast_list_dir_entries", name));

        let expected_type = if meta.file_type().is_symlink() {
            FastFileType::Symlink
        } else if meta.is_dir() {
            FastFileType::Dir
        } else if meta.is_file() {
            FastFileType::File
        } else {
            FastFileType::Other
        };
        assert_eq!(fe.file_type, expected_type, "type mismatch for {}", name);
        assert_eq!(fe.mtime_secs, meta.mtime(), "mtime mismatch for {}", name);
        assert_eq!(fe.uid, meta.uid(), "uid mismatch for {}", name);
        assert_eq!(fe.file_id, meta.ino(), "inode/file_id mismatch for {}", name);
        assert_eq!(fe.dev, Some(meta.dev()), "dev mismatch for {}", name);
        assert!(!fe.is_mountpoint, "unexpected mountpoint for {}", name);

        if expected_type == FastFileType::File {
            assert_eq!(
                fe.data_length,
                Some(meta.len()),
                "data_length mismatch for {}",
                name
            );
            assert!(fe.alloc_size.is_some(), "expected alloc_size for {}", name);
        }
    }

    assert_eq!(
        fast_map.len(),
        std_names.len(),
        "entry count mismatch between getattrlistbulk and read_dir"
    );

    // Explicitly verify ATTR_DIR_ENTRYCOUNT fast empty detection!
    assert_eq!(fast_map["empty_a"].dir_entry_count, Some(0));
    assert_eq!(fast_map["empty_b"].dir_entry_count, Some(0));
    assert_eq!(fast_map[".tmp_empty_0123"].dir_entry_count, Some(0));
    assert_eq!(fast_map["pop_1"].dir_entry_count, Some(1));
    assert_eq!(fast_map["pop_3"].dir_entry_count, Some(3));
    assert_eq!(fast_map["link_dir"].file_type, FastFileType::Symlink);
    assert_eq!(fast_map["link_dangling"].file_type, FastFileType::Symlink);

    // Safety: symlink passed as `dir` MUST be rejected (O_NOFOLLOW).
    let dir_link = tmp.path().join("root_symlink");
    symlink(&root, &dir_link).unwrap();
    assert!(fast_list_dir_entries(&dir_link).is_err());
}

#[test]
fn tmp_scratch_handles_empty_dirs_files_symlinks_and_excludes_identically() {
    let tmp = TempDir::new().unwrap();
    let scratch = tmp.path().join("scratch");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Outside large file pointed to by symlink inside scratch -> MUST NOT be followed!
    let outside_big = outside.join("precious.bin");
    std::fs::write(&outside_big, vec![1u8; 3 * 1024 * 1024]).unwrap();
    symlink(&outside_big, scratch.join("sneaky_link.bin")).unwrap();
    symlink(&outside, scratch.join("sneaky_dir_link")).unwrap();

    // Many empty dirs (fast-skipped on macOS via ATTR_DIR_ENTRYCOUNT == 0)
    for i in 0..50 {
        std::fs::create_dir(scratch.join(format!("empty_{:02}", i))).unwrap();
    }

    // Populated dir >= 1 MiB + regular file >= 2 MiB + excluded dir
    let big_dir = scratch.join("stale_build_dir");
    std::fs::create_dir(&big_dir).unwrap();
    std::fs::write(big_dir.join("out.bin"), vec![4u8; 1500 * 1024]).unwrap();

    let big_file = scratch.join("stale_dump.raw");
    std::fs::write(&big_file, vec![5u8; 2500 * 1024]).unwrap();

    let excluded = scratch.join("nix-build-test.drv-0");
    std::fs::create_dir(&excluded).unwrap();
    std::fs::write(excluded.join("obj.o"), vec![6u8; 2 * 1024 * 1024]).unwrap();

    let cfg = TmpScratchCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![scratch.clone()],
        include_user_tmpdir: false,
        idle_hours: 0,
        min_size_mib: 1,
        exclude: Vec::new(),
    };
    let mut next_id = 1usize;
    let rep = tmp_scratch::collect(
        &cfg,
        Utc::now(),
        &T3Snapshot::disabled(),
        &idle_proc_snap(),
        &mut next_id,
    );

    assert!(rep.ok);
    assert_eq!(rep.items.len(), 2, "unexpected tmp items: {:?}", rep.items);
    assert_eq!(rep.items[0].id, "col_0001");
    assert_eq!(rep.items[0].kind, "tmp_file");
    assert_eq!(rep.items[1].id, "col_0002");
    assert_eq!(rep.items[1].kind, "tmp_dir");
    assert!(rep.items[0].size_bytes > rep.items[1].size_bytes);
}

#[test]
fn parallel_collect_all_with_profile_deterministic_ids_and_fast_filtering() {
    let tmp = TempDir::new().unwrap();
    let scratch = tmp.path().join("tmp_work");
    let dup_dir = tmp.path().join("dup_work");
    let vm_dir = tmp.path().join("vm_work");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::create_dir_all(&dup_dir).unwrap();
    std::fs::create_dir_all(&vm_dir).unwrap();

    // Two tmp_scratch items
    std::fs::write(scratch.join("a_dump.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(scratch.join("b_dump.bin"), vec![2u8; 1500 * 1024]).unwrap();

    // Two distinct dedup groups
    let p1: Vec<u8> = (0..(1200 * 1024)).map(|i| (i % 251) as u8).collect();
    let p2: Vec<u8> = (0..(1600 * 1024)).map(|i| ((i * 7) % 241) as u8).collect();
    std::fs::write(dup_dir.join("g1_a.bin"), &p1).unwrap();
    std::fs::write(dup_dir.join("g1_b.bin"), &p1).unwrap();
    std::fs::write(dup_dir.join("g2_a.bin"), &p2).unwrap();
    std::fs::write(dup_dir.join("g2_b.bin"), &p2).unwrap();

    let mut policy = minimal_policy(tmp.path());
    policy.collectors.tmp_scratch = TmpScratchCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![scratch],
        include_user_tmpdir: false,
        idle_hours: 0,
        min_size_mib: 1,
        exclude: Vec::new(),
    };
    policy.collectors.dedup = DedupCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![dup_dir],
        min_file_mib: 1,
        max_depth: 4,
        max_files_hashed: 200,
        exclude: Vec::new(),
    };
    policy.collectors.vm_storage.enabled = true;
    policy.collectors.vm_storage.scan_lima = false;
    policy.collectors.vm_storage.scan_parallels = false;
    policy.collectors.vm_storage.scan_utm = false;
    policy.collectors.vm_storage.scan_claude_vm = false;
    policy.collectors.vm_storage.extra_vm_dirs = vec![vm_dir];
    policy.collectors.vm_storage.min_size_mib = 1;

    let now = Utc::now();
    let t3 = T3Snapshot::disabled();
    let proc_snap = idle_proc_snap();

    // Full profile runs ALL enabled collectors in parallel and joins in canonical order.
    let full1 = collect_all_with_profile(&policy, now, &t3, &proc_snap, ScanProfile::Full);
    let full2 = collect_all_with_profile(&policy, now, &t3, &proc_snap, ScanProfile::Full);

    let names1: Vec<&str> = full1.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names1, vec!["tmp_scratch", "vm_storage", "dedup"]);

    let ids1: Vec<String> = full1
        .iter()
        .flat_map(|r| r.items.iter().map(|i| i.id.clone()))
        .collect();
    let ids2: Vec<String> = full2
        .iter()
        .flat_map(|r| r.items.iter().map(|i| i.id.clone()))
        .collect();
    assert_eq!(ids1, vec!["col_0001", "col_0002", "col_0003", "col_0004"]);
    assert_eq!(ids1, ids2, "parallel collector IDs must be 100% deterministic");

    let paths1: Vec<Option<PathBuf>> = full1
        .iter()
        .flat_map(|r| r.items.iter().map(|i| i.path.clone()))
        .collect();
    let paths2: Vec<Option<PathBuf>> = full2
        .iter()
        .flat_map(|r| r.items.iter().map(|i| i.path.clone()))
        .collect();
    assert_eq!(paths1, paths2);

    // Fast profile runs ONLY fast collectors (tmp_scratch here), skipping vm_storage & dedup!
    let fast = collect_all_with_profile(&policy, now, &t3, &proc_snap, ScanProfile::Fast);
    let fast_names: Vec<&str> = fast.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(fast_names, vec!["tmp_scratch"]);
    let fast_ids: Vec<String> = fast
        .iter()
        .flat_map(|r| r.items.iter().map(|i| i.id.clone()))
        .collect();
    assert_eq!(fast_ids, vec!["col_0001", "col_0002"]);
}

#[test]
fn parallel_cached_radar_deterministic_ids_and_cache_hits() {
    let tmp = TempDir::new().unwrap();
    let zone_root = tmp.path().join("home_zone");
    std::fs::create_dir_all(&zone_root).unwrap();

    // Personal folder -> must always be skipped
    let downloads = zone_root.join("Downloads");
    std::fs::create_dir(&downloads).unwrap();
    std::fs::write(downloads.join("iso.dmg"), vec![1u8; 4 * 1024 * 1024]).unwrap();

    // Already covered folder -> must be skipped
    let covered = zone_root.join("already_managed");
    std::fs::create_dir(&covered).unwrap();
    std::fs::write(covered.join("blob.bin"), vec![2u8; 3 * 1024 * 1024]).unwrap();

    // 6 unmanaged cold directories (including a size tie between tie_a and tie_b!)
    let specs: &[(&str, usize, &str)] = &[
        ("alpha_big", 500 * 1024, "bin"),
        ("beta_med", 300 * 1024, "gguf"),
        ("tie_b", 200 * 1024, "dat"),
        ("tie_a", 200 * 1024, "dat"),
        ("delta_small", 100 * 1024, "log"),
        ("epsilon_tiny", 50 * 1024, "txt"),
    ];
    for (name, size, ext) in specs {
        let d = zone_root.join(name);
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join(format!("payload.{}", ext)), vec![3u8; *size]).unwrap();
    }
    std::fs::write(
        zone_root.join("alpha_big/CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();

    let mut policy = minimal_policy(tmp.path());
    policy.radar.enabled = true;
    policy.radar.min_size_gib = 0; // include all dirs in test fixture
    policy.radar.zones = vec![RadarZoneConfig {
        name: "home".into(),
        path: zone_root.clone(),
        max_depth: 1,
        exclude: Vec::new(),
    }];

    // Use a timestamp 10 days in the future so fixture dirs satisfy the 7-day cold threshold.
    let cold_now = Utc::now() + Duration::days(10);
    let t3 = T3Snapshot::disabled();
    let covered_slice = [covered];

    // Run 1 (populates dir_cache.sqlite via parallel measurement)
    let r1 = scan_radar_cached(&policy, cold_now, &t3, &covered_slice, true);
    assert!(r1.enabled);
    assert_eq!(r1.entries.len(), 6);
    assert_eq!(r1.zones[0].item_count, 6);

    let ids1: Vec<&str> = r1.entries.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(
        ids1,
        vec![
            "rad_0001", "rad_0002", "rad_0003", "rad_0004", "rad_0005", "rad_0006"
        ]
    );
    let names1: Vec<&str> = r1
        .entries
        .iter()
        .map(|e| e.sanitized_name.as_str())
        .collect();
    assert_eq!(
        names1,
        vec![
            "alpha_big",
            "beta_med",
            "tie_a",
            "tie_b",
            "delta_small",
            "epsilon_tiny"
        ],
        "radar must sort deterministically by size desc then path asc"
    );
    assert!(r1.entries[0].has_cachedir_tag);

    // Verify dir_cache.sqlite serves cache hits for all 6 cold dirs!
    let verify_cache = DirSizeCache::open(&policy.state_dir).unwrap();
    for entry in &r1.entries {
        let m = std::fs::symlink_metadata(&entry.path).unwrap();
        let st = measure_directory_cached(
            Some(&verify_cache),
            &entry.path,
            m.dev(),
            (cold_now + Duration::seconds(60)).timestamp(),
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        assert_eq!(st.total_bytes, entry.size_bytes);
    }
    assert_eq!(
        verify_cache.stats(),
        (6, 0),
        "all 6 cold radar directories should hit DirSizeCache"
    );

    // Run 2 (cached) vs Run 3 (uncached): 100% identical IDs, sizes, markers, extensions!
    let r2 = scan_radar_cached(
        &policy,
        cold_now + Duration::seconds(60),
        &t3,
        &covered_slice,
        true,
    );
    let r3 = scan_radar_cached(
        &policy,
        cold_now + Duration::seconds(60),
        &t3,
        &covered_slice,
        false,
    );
    for (a, b) in r2.entries.iter().zip(r3.entries.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.path, b.path);
        assert_eq!(a.size_bytes, b.size_bytes);
        assert_eq!(a.file_count, b.file_count);
        assert_eq!(a.markers, b.markers);
        assert_eq!(a.top_extensions, b.top_extensions);
    }

    // Mutate epsilon_tiny to become the largest dir -> cache MUST invalidate immediately!
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(
        zone_root.join("epsilon_tiny/huge.bin"),
        vec![9u8; 1024 * 1024],
    )
    .unwrap();
    let r4 = scan_radar_cached(
        &policy,
        cold_now + Duration::seconds(120),
        &t3,
        &covered_slice,
        true,
    );
    assert_eq!(r4.entries[0].id, "rad_0001");
    assert_eq!(r4.entries[0].sanitized_name, "epsilon_tiny");
}

#[test]
fn dedup_parallel_batch_cache_and_extra_candidates() {
    let tmp = TempDir::new().unwrap();
    let scan_dir = tmp.path().join("scan");
    let extra_dir = tmp.path().join("extra");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&scan_dir).unwrap();
    std::fs::create_dir_all(&extra_dir).unwrap();

    // 3 duplicate pairs inside scan_dir (distinct sizes) + two decoys of matching size:
    // - grp0_mid_decoy differs inside the middle 64 KiB window -> rejected at Stage 2 (never full-hashed)
    // - grp0_full_decoy differs at len/3 (between partial windows) -> enters Stage 3 and is rejected by full SHA-256
    for g in 0..3usize {
        let len = (1024 + g * 128) * 1024;
        let payload: Vec<u8> = (0..len).map(|i| ((i + g * 31) % 251) as u8).collect();
        std::fs::write(scan_dir.join(format!("grp{}_a.bin", g)), &payload).unwrap();
        std::fs::write(scan_dir.join(format!("grp{}_b.bin", g)), &payload).unwrap();
        if g == 0 {
            let mut mid_decoy = payload.clone();
            mid_decoy[len / 2] ^= 0x55;
            std::fs::write(scan_dir.join("grp0_mid_decoy.bin"), &mid_decoy).unwrap();

            let mut full_decoy = payload.clone();
            full_decoy[len / 3] ^= 0x55;
            std::fs::write(scan_dir.join("grp0_full_decoy.bin"), &full_decoy).unwrap();
        }
    }

    // 1 duplicate pair where one copy lives in scan_dir and the other is supplied via extra_files
    let extra_payload: Vec<u8> = (0..(1536 * 1024)).map(|i| ((i * 13) % 239) as u8).collect();
    std::fs::write(scan_dir.join("cross_a.bin"), &extra_payload).unwrap();
    let extra_copy = extra_dir.join("cross_b.bin");
    std::fs::write(&extra_copy, &extra_payload).unwrap();

    let cfg = DedupCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![scan_dir],
        min_file_mib: 1,
        max_depth: 4,
        max_files_hashed: 200,
        exclude: Vec::new(),
    };
    let proc_snap = idle_proc_snap();

    // Run 1: parallel hashing + single-tx SQLite batch upsert.
    // 8 real duplicates + 1 Stage-3 decoy = 9 full hashes (Stage-2 mid_decoy skipped!).
    let mut next_id = 1usize;
    let rep1 = dedup::collect_with_extra_candidates(
        &cfg,
        &state_dir,
        &proc_snap,
        std::slice::from_ref(&extra_copy),
        &mut next_id,
    );
    assert!(rep1.ok);
    assert_eq!(rep1.items.len(), 4, "expected 4 duplicate groups: {:?}", rep1.items);
    assert!(
        rep1.detail.contains("full_hashed=9"),
        "expected 9 full hashes (8 dupes + 1 stage-3 decoy, stage-2 decoy pruned), got: {}",
        rep1.detail
    );

    // Run 2: every hash hits SQLite batch cache with 0 full re-hashes!
    let mut next_id2 = 1usize;
    let rep2 = dedup::collect_with_extra_candidates(
        &cfg,
        &state_dir,
        &proc_snap,
        std::slice::from_ref(&extra_copy),
        &mut next_id2,
    );
    assert!(rep2.ok);
    assert_eq!(rep2.items.len(), 4);
    assert!(
        rep2.detail.contains("full_hashed=0"),
        "expected 0 full hashes on warm cache, got: {}",
        rep2.detail
    );
    let ids1: Vec<&str> = rep1.items.iter().map(|i| i.id.as_str()).collect();
    let ids2: Vec<&str> = rep2.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids1, vec!["col_0001", "col_0002", "col_0003", "col_0004"]);
    assert_eq!(ids1, ids2);
}

fn set_path_mtime(path: &Path, mtime_secs: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let tv = [
        libc::timeval {
            tv_sec: mtime_secs as libc::time_t,
            tv_usec: 0,
        },
        libc::timeval {
            tv_sec: mtime_secs as libc::time_t,
            tv_usec: 0,
        },
    ];
    let rc = unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) };
    assert_eq!(
        rc,
        0,
        "utimes failed on {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

fn set_tree_mtime(root: &Path, mtime_secs: i64) {
    // Post-order traversal so modifying child mtimes does not overwrite parent directory mtime.
    let mut dirs = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            dirs.push(cur.clone());
            if let Ok(rd) = std::fs::read_dir(&cur) {
                for entry in rd.flatten() {
                    stack.push(entry.path());
                }
            }
        } else {
            set_path_mtime(&cur, mtime_secs);
        }
    }
    for dir in dirs.into_iter().rev() {
        set_path_mtime(&dir, mtime_secs);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_recursive_getattrlistbulk_matches_jwalk_dir_stats() {
    use std::io::{Seek, SeekFrom, Write};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("tree");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Outside large file pointed to by symlinks -> MUST NOT be followed or counted!
    let outside_file = outside.join("huge_secret.bin");
    std::fs::write(&outside_file, vec![0xAA; 2 * 1024 * 1024]).unwrap();

    // Top-level markers
    std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"bulk\"\n").unwrap();
    std::fs::write(
        root.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::create_dir(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    // Varied regular files (0B, tiny, uppercase ext, multi-dot, no ext, UTF-8)
    std::fs::write(root.join("empty.dat"), b"").unwrap();
    std::fs::write(root.join("tiny.RS"), b"fn x(){}").unwrap();
    std::fs::write(root.join("Makefile"), b"all:\n\techo ok\n").unwrap();
    std::fs::write(root.join("bundle.tar.gz"), vec![3u8; 32 * 1024]).unwrap();
    std::fs::write(root.join("caf\u{00e9}-\u{03bb}.txt"), b"unicode content").unwrap();

    // Sparse file (2 MiB logical with 4 KiB allocated at start)
    let sparse_path = root.join("sparse.img");
    {
        let mut f = std::fs::File::create(&sparse_path).unwrap();
        f.write_all(&[1u8; 4096]).unwrap();
        f.seek(SeekFrom::Start(2 * 1024 * 1024 - 1)).unwrap();
        f.write_all(&[2u8]).unwrap();
    }

    // Nested dirs with nested marker (should NOT appear in top-level markers) + deep tree
    let deep = root.join("a/b/c/d");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(root.join("a/package.json"), "{}\n").unwrap();
    std::fs::write(deep.join("leaf.o"), vec![7u8; 16 * 1024]).unwrap();
    std::fs::write(root.join("a/b/mid.rs"), b"pub const X: u32 = 1;\n").unwrap();

    // 30 empty directories (fast-skipped by ATTR_DIR_ENTRYCOUNT == Some(0))
    for i in 0..30 {
        std::fs::create_dir(root.join(format!("empty_dir_{:02}", i))).unwrap();
    }

    // Symlinks (file, dir, dangling) -> MUST be skipped identically!
    symlink(&outside_file, root.join("link_to_outside.bin")).unwrap();
    symlink(&outside, root.join("link_to_outside_dir")).unwrap();
    symlink(root.join("does_not_exist"), root.join("dangling_link")).unwrap();

    // Set an explicitly newer mtime on a deep leaf so `newest_mtime_secs` must recurse.
    let now_ts = Utc::now().timestamp();
    set_tree_mtime(&root, now_ts - 86_400);
    set_path_mtime(&deep.join("leaf.o"), now_ts - 60);

    let dev = std::fs::symlink_metadata(&root).unwrap().dev();
    let bulk_stats = measure_directory(&root, dev).unwrap();
    let jwalk_stats = measure_directory_jwalk(&root, dev).unwrap();

    assert_eq!(bulk_stats.total_bytes, jwalk_stats.total_bytes);
    assert_eq!(bulk_stats.file_count, jwalk_stats.file_count);
    assert_eq!(bulk_stats.newest_mtime_secs, jwalk_stats.newest_mtime_secs);
    assert_eq!(bulk_stats.extension_bytes, jwalk_stats.extension_bytes);
    assert_eq!(bulk_stats.markers, jwalk_stats.markers);
    assert_eq!(bulk_stats.newest_mtime_secs, now_ts - 60);
    assert_eq!(
        bulk_stats.markers,
        vec!["CACHEDIR.TAG", "Cargo.toml", ".git"]
    );
    assert_eq!(bulk_stats.file_count, 12);

    // Also verify invoking `measure_directory` from inside a Rayon thread does not deadlock
    // and returns identical results.
    use jwalk::rayon::prelude::*;
    let par_results: Vec<_> = (0..4)
        .into_par_iter()
        .map(|_| measure_directory(&root, dev).unwrap())
        .collect();
    for st in par_results {
        assert_eq!(st.total_bytes, jwalk_stats.total_bytes);
        assert_eq!(st.file_count, jwalk_stats.file_count);
        assert_eq!(st.extension_bytes, jwalk_stats.extension_bytes);
        assert_eq!(st.markers, jwalk_stats.markers);
    }
}

#[test]
fn hierarchical_dir_size_cache_reuses_cold_children_when_depth0_is_hot_and_caches_git_verdicts() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let parent = tmp.path().join("mono_project");
    let cold_sub = parent.join("cold_artifacts");
    let hot_sub = parent.join("hot_logs");
    let empty_sub = parent.join("empty_sub");
    std::fs::create_dir_all(&cold_sub).unwrap();
    std::fs::create_dir_all(&hot_sub).unwrap();
    std::fs::create_dir_all(&empty_sub).unwrap();

    std::fs::write(parent.join("Cargo.toml"), "[package]\nname = \"mono\"\n").unwrap();
    // 40 files in cold_sub (>= CHILD_CACHE_MIN_FILES) so it is persisted in SQLite.
    for i in 0..40usize {
        std::fs::write(
            cold_sub.join(format!("obj_{:03}.o", i)),
            vec![(i % 251) as u8; 4096],
        )
        .unwrap();
    }
    std::fs::write(hot_sub.join("latest.log"), b"live build log\n").unwrap();

    let now_ts = Utc::now().timestamp();
    let cold_ts = now_ts - 15 * 86_400;
    let hot_ts = now_ts - 120;
    set_tree_mtime(&cold_sub, cold_ts);
    set_tree_mtime(&empty_sub, cold_ts);
    set_path_mtime(&parent.join("Cargo.toml"), cold_ts);
    set_tree_mtime(&hot_sub, hot_ts);
    set_path_mtime(&parent, hot_ts);

    let dev = std::fs::symlink_metadata(&parent).unwrap().dev();
    let cache = DirSizeCache::open(&state_dir).unwrap();

    // Run 1: depth-0 is hot -> misses depth 0, walks depth 1, persists cold_sub + parent in 1 tx.
    let s1 = measure_directory_cached(
        Some(&cache),
        &parent,
        dev,
        now_ts,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    let live1 = measure_directory(&parent, dev).unwrap();
    assert_eq!(cache.stats(), (0, 1));
    assert_eq!(cache.child_hits(), 0);
    assert_eq!(s1.total_bytes, live1.total_bytes);
    assert_eq!(s1.file_count, 42);
    assert_eq!(s1.extension_bytes, live1.extension_bytes);
    assert_eq!(s1.markers, vec!["Cargo.toml"]);

    // Touch a sibling file at depth 0 (changes depth-0 top_mtime, keeps cold_sub untouched!).
    std::fs::write(parent.join("hot_status.txt"), b"updated\n").unwrap();
    set_path_mtime(&parent.join("hot_status.txt"), now_ts - 30);
    set_path_mtime(&parent, now_ts - 30);

    // Run 2: depth 0 misses, cold_sub HITS depth-1 cache in O(1)!
    let s2 = measure_directory_cached(
        Some(&cache),
        &parent,
        dev,
        now_ts + 60,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    let live2 = measure_directory(&parent, dev).unwrap();
    assert_eq!(cache.stats(), (0, 2));
    assert_eq!(
        cache.child_hits(),
        1,
        "cold_sub must be served from depth-1 SQLite cache when depth-0 sibling is hot"
    );
    assert_eq!(s2.total_bytes, live2.total_bytes);
    assert_eq!(s2.file_count, 43);
    assert_eq!(s2.extension_bytes, live2.extension_bytes);
    assert_eq!(s2.markers, vec!["Cargo.toml"]);

    // Stale-proof proof: flush to SQLite, inject a sentinel size into cold_sub's SQLite row,
    // reopen the preloaded cache, and verify Run 3 returns it WITHOUT touching cold_sub on disk!
    cache.flush();
    let sentinel_bytes: i64 = 123_456_789;
    {
        let conn = Connection::open(state_dir.join("dir_cache.sqlite")).unwrap();
        let updated = conn
            .execute(
                "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                rusqlite::params![sentinel_bytes, cold_sub.to_string_lossy().as_ref()],
            )
            .unwrap();
        assert_eq!(updated, 1, "cold_sub row must exist in dir_sizes");
    }
    let cache = DirSizeCache::open(&state_dir).unwrap();
    let s3 = measure_directory_cached(
        Some(&cache),
        &parent,
        dev,
        now_ts + 120,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    assert_eq!(cache.child_hits(), 1);
    assert!(
        s3.total_bytes >= sentinel_bytes as u64,
        "expected cold_sub to be served from SQLite without re-walking disk (got {} bytes)",
        s3.total_bytes
    );

    // Mutate cold_sub itself -> MUST immediately invalidate cold_sub and drop the sentinel!
    std::fs::write(cold_sub.join("fresh.o"), vec![9u8; 4096]).unwrap();
    set_path_mtime(&cold_sub, now_ts - 10);
    let s4 = measure_directory_cached(
        Some(&cache),
        &parent,
        dev,
        now_ts + 180,
        DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
    )
    .unwrap();
    let live4 = measure_directory(&parent, dev).unwrap();
    assert_eq!(
        cache.child_hits(),
        1,
        "mutated cold_sub must miss depth-1 cache"
    );
    assert_eq!(s4.total_bytes, live4.total_bytes);
    assert_eq!(s4.file_count, 44);

    // Verify `git_verdicts` table semantics (4-mtime + cold + 12h TTL).
    let wt_path = tmp.path().join("fake_wt");
    let verdict = DetectorVerdict {
        detector: "git_safety".into(),
        state: ActivityState::Idle,
        reason: "clean git worktree (main) with HEAD pushed to remote".into(),
    };
    cache.put_git_verdict(&wt_path, 100, 200, 300, 400, now_ts, &verdict);
    // Warm worktree (`is_cold == false`) MUST NOT hit!
    assert!(
        cache
            .get_git_verdict(
                &wt_path,
                100,
                200,
                300,
                400,
                now_ts + 60,
                DEFAULT_DIR_CACHE_TTL_SECS,
                false
            )
            .is_none()
    );
    // Cold + matching 4 mtimes + within 12h TTL -> HIT!
    let hit = cache
        .get_git_verdict(
            &wt_path,
            100,
            200,
            300,
            400,
            now_ts + 60,
            DEFAULT_DIR_CACHE_TTL_SECS,
            true,
        )
        .expect("expected git_verdicts cache hit");
    assert_eq!(hit.state, ActivityState::Idle);
    assert_eq!(hit.reason, verdict.reason);
    // Any single mtime mismatch -> MISS!
    for (t, i, h, p) in [
        (101, 200, 300, 400),
        (100, 201, 300, 400),
        (100, 200, 301, 400),
        (100, 200, 300, 401),
    ] {
        assert!(
            cache
                .get_git_verdict(
                    &wt_path,
                    t,
                    i,
                    h,
                    p,
                    now_ts + 60,
                    DEFAULT_DIR_CACHE_TTL_SECS,
                    true
                )
                .is_none()
        );
    }
    // Expired TTL -> MISS!
    assert!(
        cache
            .get_git_verdict(
                &wt_path,
                100,
                200,
                300,
                400,
                now_ts + DEFAULT_DIR_CACHE_TTL_SECS + 1,
                DEFAULT_DIR_CACHE_TTL_SECS,
                true
            )
            .is_none()
    );
}

fn run_git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "wsgc-test")
        .env("GIT_AUTHOR_EMAIL", "wsgc@example.com")
        .env("GIT_COMMITTER_NAME", "wsgc-test")
        .env("GIT_COMMITTER_EMAIL", "wsgc@example.com")
        .output()
        .expect("git failed to spawn");
    assert!(
        status.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn parallel_scan_root_deterministic_ids_and_no_double_walk_on_cold_worktrees() {
    let tmp = TempDir::new().unwrap();
    let projects_root = tmp.path().join("projects");
    let origin_bare = tmp.path().join("origin.git");
    let main_repo = projects_root.join("alpha_repo");
    std::fs::create_dir_all(&origin_bare).unwrap();
    std::fs::create_dir_all(&main_repo).unwrap();

    // Initialize bare origin + main_repo + 3 linked worktrees in .codex-worktrees/
    run_git(&origin_bare, &["init", "--bare"]);
    run_git(&main_repo, &["init", "-b", "main"]);
    std::fs::write(main_repo.join("README.md"), "# alpha\n").unwrap();
    run_git(&main_repo, &["add", "README.md"]);
    run_git(&main_repo, &["commit", "-m", "initial"]);
    run_git(
        &main_repo,
        &["remote", "add", "origin", origin_bare.to_str().unwrap()],
    );
    run_git(&main_repo, &["push", "-u", "origin", "main"]);

    let pool = main_repo.join(".codex-worktrees");
    std::fs::create_dir_all(&pool).unwrap();
    let wt_specs: &[(&str, usize)] = &[
        ("wt_small", 1200 * 1024),
        ("wt_large", 3200 * 1024),
        ("wt_medium", 2200 * 1024),
    ];
    let mut wt_paths = Vec::new();
    for (name, bytes) in wt_specs {
        let wt = pool.join(name);
        run_git(
            &main_repo,
            &[
                "worktree",
                "add",
                "-b",
                name,
                wt.to_str().unwrap(),
                "main",
            ],
        );
        std::fs::write(wt.join("payload.bin"), vec![5u8; *bytes]).unwrap();
        run_git(&wt, &["add", "payload.bin"]);
        run_git(&wt, &["commit", "-m", name]);
        run_git(&wt, &["push", "-u", "origin", name]);
        wt_paths.push(wt);
    }

    // Add 2 additional projects with verified build caches so `scan_root` parallelizes across projects!
    for (proj_name, bytes) in [("beta_proj", 1800 * 1024), ("gamma_proj", 1500 * 1024)] {
        let proj = projects_root.join(proj_name);
        let target = proj.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        std::fs::write(target.join("lib.rlib"), vec![3u8; bytes]).unwrap();
    }

    // Backdate everything to 10 days ago so worktrees & caches are genuinely cold (>= 7d).
    let cold_ts = Utc::now().timestamp() - 10 * 86_400;
    set_tree_mtime(&projects_root, cold_ts);

    let mut policy = minimal_policy(tmp.path());
    policy.unknown_large_mib = 1;
    let mut classes = BTreeMap::new();
    classes.insert(
        ArtifactClass::BuildCache,
        ClassPolicy {
            enabled: true,
            idle_hours: 48,
            action: ClassAction::Report,
            keep_last: 0,
            patterns: Vec::new(),
            pin_markers: Vec::new(),
            require_collected: false,
            require_lease_done: false,
            preserve_release_binaries: false,
        },
    );
    classes.insert(
        ArtifactClass::WorktreePrune,
        ClassPolicy {
            enabled: true,
            idle_hours: 168,
            action: ClassAction::Report,
            keep_last: 0,
            patterns: Vec::new(),
            pin_markers: Vec::new(),
            require_collected: false,
            require_lease_done: false,
            preserve_release_binaries: false,
        },
    );
    policy.roots.insert(
        "projects".into(),
        RootConfig {
            volume: "testvol".into(),
            path: projects_root.clone(),
            kind: RootKind::Projects,
                quarantine_dir: None,
            budget_gib: None,
            allow_project_config: false,
            require_lease: false,
            opt_in_subdirs: Vec::new(),
            protect: Vec::new(),
            classes,
        },
    );

    // Run 1: populates dir_sizes & git_verdicts in parallel.
    let p1 = build_plan(&policy).unwrap();
    assert_eq!(p1.candidates.len(), 5, "expected 3 worktrees + 2 caches: {:?}", p1.candidates);
    let ids1: Vec<&str> = p1.candidates.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids1,
        vec!["cand_0001", "cand_0002", "cand_0003", "cand_0004", "cand_0005"]
    );
    let names1: Vec<&str> = p1
        .candidates
        .iter()
        .map(|c| c.sanitized_name.as_str())
        .collect();
    // Largest first: wt_large (3.2M), wt_medium (2.2M), beta target (1.8M), gamma target (1.5M), wt_small (1.2M)
    assert_eq!(
        names1,
        vec!["wt_large", "wt_medium", "target", "target", "wt_small"]
    );
    // All 3 pushed clean cold worktrees should be eligible!
    for c in p1
        .candidates
        .iter()
        .filter(|c| c.class == ArtifactClass::WorktreePrune)
    {
        assert!(
            c.eligible,
            "clean pushed cold worktree {} should be eligible, blocks: {:?}",
            c.sanitized_name, c.block_reasons
        );
    }

    // Verify `git_verdicts` cached all 3 cold worktrees!
    let db_path = policy.state_dir.join("dir_cache.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        let git_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM git_verdicts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(git_rows, 3, "expected 3 cached git verdicts for cold worktrees");
    }

    // Run 2: prove `evaluate_candidate` does NOT double-walk cold cached worktrees!
    // Replace wt_small's cached `size_bytes` with 9 MiB in SQLite (leaving top_mtime/top_ctime intact).
    // If `evaluate_candidate` mistakenly called un-cached `measure_directory()`, wt_small would
    // revert to 1.2 MiB instead of staying 9 MiB from `precomputed_stats`!
    let sentinel_wt_bytes: u64 = 9 * 1024 * 1024;
    let wt_small_path = &wt_paths[0];
    let orig_wt_small_bytes: i64;
    {
        let conn = Connection::open(&db_path).unwrap();
        orig_wt_small_bytes = conn
            .query_row(
                "SELECT size_bytes FROM dir_sizes WHERE path = ?1",
                [wt_small_path.to_string_lossy().as_ref()],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
            rusqlite::params![sentinel_wt_bytes as i64, wt_small_path.to_string_lossy().as_ref()],
        )
        .unwrap();
    }

    let p2 = build_plan(&policy).unwrap();
    assert_eq!(
        p2.candidates[0].sanitized_name, "wt_small",
        "wt_small should use cached precomputed_stats without double-walking disk"
    );
    assert_eq!(p2.candidates[0].stats.total_bytes, sentinel_wt_bytes);
    assert_eq!(p2.candidates[0].id, "cand_0001");

    // Restore original cached bytes and verify Run 3 matches Run 1 deterministically!
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
            rusqlite::params![orig_wt_small_bytes, wt_small_path.to_string_lossy().as_ref()],
        )
        .unwrap();
    }
    let p3 = build_plan(&policy).unwrap();
    let pairs1: Vec<(&str, &Path, u64)> = p1
        .candidates
        .iter()
        .map(|c| (c.id.as_str(), c.path.as_path(), c.stats.total_bytes))
        .collect();
    let pairs3: Vec<(&str, &Path, u64)> = p3
        .candidates
        .iter()
        .map(|c| (c.id.as_str(), c.path.as_path(), c.stats.total_bytes))
        .collect();
    assert_eq!(pairs1, pairs3, "parallel scan_root must be 100% deterministic");
}

#[test]
fn blake3_dedup_isolates_cache_table_and_skips_cow_clones() {
    let tmp = TempDir::new().unwrap();
    let scan_dir = tmp.path().join("dedup_b3");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&scan_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();

    // Seed a legacy `file_hashes` SHA-256 table to verify strict cache table isolation!
    {
        let conn = Connection::open(state_dir.join("hash_cache.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE file_hashes (
                 dev INTEGER NOT NULL,
                 ino INTEGER NOT NULL,
                 size INTEGER NOT NULL,
                 mtime_secs INTEGER NOT NULL,
                 ctime_secs INTEGER NOT NULL,
                 partial_sha256 BLOB,
                 full_sha256 BLOB,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY(dev, ino)
             );
             INSERT INTO file_hashes VALUES (1, 1, 999, 10, 10, X'00', X'00', 10);",
        )
        .unwrap();
    }

    let len = 1536 * 1024;
    let payload: Vec<u8> = (0..len).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    let dup_a = scan_dir.join("model_a.bin");
    let dup_b = scan_dir.join("model_b.bin");
    std::fs::write(&dup_a, &payload).unwrap();
    std::fs::write(&dup_b, &payload).unwrap();

    // On macOS APFS, create an already-CoW-cloned pair using `/bin/cp -c` and verify it is skipped!
    #[cfg(target_os = "macos")]
    let cow_created = {
        let clone_src = scan_dir.join("cloned_a.bin");
        let clone_dst = scan_dir.join("cloned_b.bin");
        let cow_payload: Vec<u8> = (0..(2048 * 1024)).map(|i| ((i * 29 + 7) % 241) as u8).collect();
        std::fs::write(&clone_src, &cow_payload).unwrap();
        std::process::Command::new("/bin/cp")
            .args(["-c"])
            .arg(&clone_src)
            .arg(&clone_dst)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    let cfg = DedupCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![scan_dir],
        min_file_mib: 1,
        max_depth: 4,
        max_files_hashed: 100,
        exclude: Vec::new(),
    };
    let proc_snap = idle_proc_snap();

    let mut next_id = 1usize;
    let rep1 = dedup::collect(&cfg, &state_dir, &proc_snap, &mut next_id);
    assert!(rep1.ok);
    assert_eq!(
        rep1.items.len(),
        1,
        "expected only the non-cloned duplicate pair, got: {:?}",
        rep1.items
    );
    assert_eq!(rep1.items[0].reclaimable_bytes, len as u64);

    #[cfg(target_os = "macos")]
    if cow_created {
        assert!(
            rep1.detail.contains("1 already CoW-cloned skipped"),
            "expected APFS CoW clone to be skipped, got detail: {}",
            rep1.detail
        );
    }

    // Verify `file_hashes_blake3` contains exact BLAKE3 digests and legacy `file_hashes` is untouched!
    let expected_b3 = dedup::full_blake3(&dup_a).unwrap();
    let meta_a = std::fs::symlink_metadata(&dup_a).unwrap();
    {
        let conn = Connection::open(state_dir.join("hash_cache.sqlite")).unwrap();
        let stored: Vec<u8> = conn
            .query_row(
                "SELECT full_blake3 FROM file_hashes_blake3 WHERE dev = ?1 AND ino = ?2",
                rusqlite::params![meta_a.dev() as i64, meta_a.ino() as i64],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored.as_slice(), expected_b3.as_slice());

        let legacy_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM file_hashes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            legacy_count, 1,
            "legacy SHA-256 file_hashes table must remain untouched"
        );
    }

    // Run 2 hits `file_hashes_blake3` with zero full re-hashing!
    let mut next_id2 = 1usize;
    let rep2 = dedup::collect(&cfg, &state_dir, &proc_snap, &mut next_id2);
    assert_eq!(rep2.items.len(), 1);
    assert!(
        rep2.detail.contains("full_hashed=0"),
        "expected warm BLAKE3 cache hit, got: {}",
        rep2.detail
    );
}

#[test]
fn package_caches_parallel_collection_caching_and_smart_uv_mutator_parser() {
    // 1. Smart uv mutator cmdline parser checks
    assert!(!is_uv_mutator_cmdline(
        "uv tool uvx unifi-network-mcp@latest"
    ));
    assert!(!is_uv_mutator_cmdline(
        "/opt/homebrew/bin/uv tool uvx --from mcp-server-fetch mcp-server-fetch"
    ));
    assert!(!is_uv_mutator_cmdline("uvx unifi-network-mcp@latest"));
    assert!(is_uv_mutator_cmdline("uv sync"));
    assert!(is_uv_mutator_cmdline("uv pip install numpy"));
    assert!(is_uv_mutator_cmdline("/opt/homebrew/bin/uv --directory /tmp add requests"));
    assert!(is_uv_mutator_cmdline("uv tool install ruff"));
    assert!(is_uv_mutator_cmdline("uv cache prune --ci"));

    // 2. Parallel package_caches collection with DirSizeCache in a hermetic home dir
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("fake_home");
    let state_dir = tmp.path().join("state");

    let uv_archive = home.join(".cache/uv/archive-v0/mcp123/bin");
    let npm_dir = home.join(".npm/_cacache");
    let pip_dir = home.join(".cache/pip");
    let cargo_dir = home.join(".cargo/registry/cache");
    let brew_dir = home.join("Library/Caches/Homebrew");
    let shipit_dir = home.join("Library/Caches/com.example.App.ShipIt");
    for d in [
        &uv_archive,
        &npm_dir,
        &pip_dir,
        &cargo_dir,
        &brew_dir,
        &shipit_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("cache.blob"), vec![4u8; 1300 * 1024]).unwrap();
    }

    let cfg = PackageCachesCollectorConfig {
        enabled: true,
        action: CollectorAction::Prune,
        idle_hours: 168,
        native_prune_cooldown_hours: 1,
        min_size_mib: 1,
        targets: vec![
            "uv".into(),
            "homebrew".into(),
            "npm".into(),
            "pip".into(),
            "cargo_cache".into(),
            "shipit_updaters".into(),
        ],
    };

    // Simulate active "npm" process AND a read-only `uvx` MCP server holding an open file
    // inside `~/.cache/uv/archive-v0/` plus `"uv"` in `running_comms`.
    let mut proc_snap = idle_proc_snap();
    proc_snap.running_comms.insert("npm".into());
    proc_snap.running_comms.insert("uv".into());
    let uv_open = std::fs::canonicalize(&uv_archive)
        .unwrap_or(uv_archive.clone())
        .join("cache.blob");
    proc_snap.proc_active_paths.push(uv_open.clone());
    proc_snap
        .proc_path_comms
        .push((uv_open, "python3".into()));

    let cold_now = Utc::now() + Duration::days(10);
    let cache = DirSizeCache::open(&state_dir).unwrap();

    // Run 1 (populates DirSizeCache in parallel across all 6 targets)
    let mut id1 = 1usize;
    let r1 = package_caches::collect_with_cache_in_home(
        &cfg,
        &home,
        cold_now,
        &proc_snap,
        Some(&cache),
        &mut id1,
    );
    assert!(r1.ok);
    assert_eq!(r1.items.len(), 6, "unexpected items: {:?}", r1.items);
    let kinds1: Vec<&str> = r1.items.iter().map(|i| i.kind.as_str()).collect();
    assert_eq!(
        kinds1,
        vec![
            "uv_cache",
            "homebrew_cache",
            "npm_cache",
            "pip_cache",
            "cargo_registry_cache",
            "app_updater_cache"
        ]
    );
    let ids1: Vec<&str> = r1.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(
        ids1,
        vec![
            "col_0001", "col_0002", "col_0003", "col_0004", "col_0005", "col_0006"
        ]
    );

    // `npm` (RemoveDirChecked) MUST still be blocked by running_comms `"npm"`!
    let npm_item = r1.items.iter().find(|i| i.kind == "npm_cache").unwrap();
    assert!(!npm_item.eligible);
    assert!(
        npm_item
            .block_reasons
            .iter()
            .any(|b| b.contains("active tool process"))
    );

    // `pip`, `cargo_registry_cache`, `homebrew_cache`, and `app_updater_cache` are eligible.
    for kind in [
        "homebrew_cache",
        "pip_cache",
        "cargo_registry_cache",
        "app_updater_cache",
    ] {
        let item = r1.items.iter().find(|i| i.kind == kind).unwrap();
        assert!(
            item.eligible,
            "expected {} to be eligible, blocks: {:?}",
            kind, item.block_reasons
        );
    }

    // `uv` MUST NOT be blocked by `running_comms: "uv"` or open FD in `archive-v0/`!
    let uv_item = r1.items.iter().find(|i| i.kind == "uv_cache").unwrap();
    assert!(
        !uv_item
            .block_reasons
            .iter()
            .any(|b| b.contains("os_process") || b.contains("active tool process")),
        "uv should ignore archive-v0 uvx FD and raw running_comms, got: {:?}",
        uv_item.block_reasons
    );
    if !is_uv_mutator_active() {
        assert!(
            uv_item.eligible,
            "uv should be eligible when no mutating uv command is active, blocks: {:?}",
            uv_item.block_reasons
        );
    }

    // Run 2: all 6 cold caches hit DirSizeCache and produce identical deterministic IDs/sizes!
    let (hits_before, misses_before) = cache.stats();
    let mut id2 = 1usize;
    let r2 = package_caches::collect_with_cache_in_home(
        &cfg,
        &home,
        cold_now + Duration::seconds(60),
        &proc_snap,
        Some(&cache),
        &mut id2,
    );
    let (hits_after, misses_after) = cache.stats();
    assert_eq!(
        hits_after - hits_before,
        6,
        "all 6 cold package caches should hit DirSizeCache on Run 2"
    );
    assert_eq!(misses_after, misses_before);
    for (a, b) in r1.items.iter().zip(r2.items.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.kind, b.kind);
        assert_eq!(a.size_bytes, b.size_bytes);
    }
}

#[test]
fn tmp_scratch_parallel_and_cached_matches_uncached_and_invalidates_on_change() {
    let tmp = TempDir::new().unwrap();
    let scratch = tmp.path().join("scratch");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&scratch).unwrap();

    // 110 tiny non-empty temp dirs:
    // - 90 small leaf dirs (1..=3 regular files -> hits macOS fast 1-level leaf helper)
    // - 20 nested temp dirs (subdirs inside -> falls back to measure_directory_serial)
    for i in 0..90usize {
        let d = scratch.join(format!(".tmp_leaf_{:03}", i));
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("a.txt"), vec![b'x'; 512 + (i % 7) * 128]).unwrap();
        if i % 3 == 0 {
            std::fs::write(d.join("b.txt"), vec![b'y'; 256]).unwrap();
        }
    }
    for i in 0..20usize {
        let d = scratch.join(format!(".tmp_nested_{:02}", i));
        let sub = d.join("inner");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("meta.bin"), vec![1u8; 4096]).unwrap();
    }

    // 20 empty dirs (handled in O(1) without touching cache or sub-walking)
    for i in 0..20usize {
        std::fs::create_dir(scratch.join(format!(".tmp_empty_{:02}", i))).unwrap();
    }

    // 2 cold large temp dirs (>= 1 MiB, backdated 48h -> cacheable on Run 2)
    let big_dir_a = scratch.join("big_build_a");
    std::fs::create_dir(&big_dir_a).unwrap();
    std::fs::write(big_dir_a.join("blob_a.bin"), vec![2u8; 2_200 * 1024]).unwrap();

    let big_dir_b = scratch.join("big_build_b");
    std::fs::create_dir_all(big_dir_b.join("sub")).unwrap();
    std::fs::write(big_dir_b.join("sub/blob_b.bin"), vec![3u8; 1_500 * 1024]).unwrap();

    // 1 warm-ish large temp dir (2h old < 24h -> must be re-verified live on Run 2!)
    let recent_big = scratch.join("recent_big_c");
    std::fs::create_dir(&recent_big).unwrap();
    std::fs::write(recent_big.join("blob_c.bin"), vec![4u8; 1_200 * 1024]).unwrap();

    // 1 large regular file
    let big_file = scratch.join("dump.raw");
    std::fs::write(&big_file, vec![5u8; 2_800 * 1024]).unwrap();

    let now = Utc::now();
    let cold_ts = (now - Duration::hours(48)).timestamp();
    set_tree_mtime(&scratch, cold_ts);
    set_tree_mtime(&recent_big, (now - Duration::hours(2)).timestamp());

    let cfg = TmpScratchCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![scratch.clone()],
        include_user_tmpdir: false,
        idle_hours: 1,
        min_size_mib: 1,
        exclude: Vec::new(),
    };
    let t3 = T3Snapshot::disabled();
    let proc_snap = idle_proc_snap();

    // Baseline uncached run
    let mut id_uncached = 1usize;
    let rep_uncached = tmp_scratch::collect(&cfg, now, &t3, &proc_snap, &mut id_uncached);
    assert!(rep_uncached.ok);
    assert_eq!(rep_uncached.items.len(), 4);

    // Run 1 with state_dir: populates <state_dir>/tmp_cache.sqlite and matches uncached identically!
    let mut id1 = 1usize;
    let rep1 = tmp_scratch::collect_with_state_dir(
        &cfg,
        Some(&state_dir),
        now,
        &t3,
        &proc_snap,
        &mut id1,
    );
    assert!(rep1.ok);
    assert_eq!(rep1.items.len(), rep_uncached.items.len());
    assert_eq!(rep1.total_bytes, rep_uncached.total_bytes);
    assert_eq!(rep1.reclaimable_bytes, rep_uncached.reclaimable_bytes);
    for (a, b) in rep1.items.iter().zip(rep_uncached.items.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.kind, b.kind);
        assert_eq!(a.path, b.path);
        assert_eq!(a.size_bytes, b.size_bytes);
        assert_eq!(a.eligible, b.eligible);
    }
    assert!(
        rep1.detail.contains("dir_cache_hits=0"),
        "expected 0 cache hits on Run 1, got: {}",
        rep1.detail
    );

    // Verify tmp_cache.sqlite schema & row count:
    // On macOS, the 20 empty dirs are skipped in O(1) via ATTR_DIR_ENTRYCOUNT == 0 (113 rows);
    // on Linux, all 133 dirs enter tmp_dir_sizes (110 non-empty tiny + 20 empty + 3 large).
    let expected_cached_dirs: i64 = if cfg!(target_os = "macos") { 113 } else { 133 };
    let expected_hits_run2: usize = if cfg!(target_os = "macos") { 112 } else { 132 };
    let expected_hits_run3: usize = if cfg!(target_os = "macos") { 110 } else { 130 };

    let db_path = state_dir.join("tmp_cache.sqlite");
    assert!(db_path.is_file(), "expected tmp_cache.sqlite to be created");
    {
        let conn = Connection::open(&db_path).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM tmp_dir_sizes WHERE dev IS NOT NULL AND top_mtime IS NOT NULL AND top_ctime IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            count, expected_cached_dirs,
            "expected all {} cached temp dirs persisted in tmp_dir_sizes",
            expected_cached_dirs
        );
    }

    // Run 2: all tiny dirs + 2 cold (>=24h) large dirs HIT cache;
    // only `recent_big` (idle 2h < 24h) is re-verified live (1 measured)!
    let mut id2 = 1usize;
    let rep2 = tmp_scratch::collect_with_state_dir(
        &cfg,
        Some(&state_dir),
        now + Duration::seconds(30),
        &t3,
        &proc_snap,
        &mut id2,
    );
    assert!(rep2.ok);
    assert_eq!(rep2.items.len(), 4);
    assert_eq!(rep2.total_bytes, rep1.total_bytes);
    assert!(
        rep2.detail
            .contains(&format!("dir_cache_hits={}", expected_hits_run2))
            && rep2.detail.contains("dir_measured=1"),
        "expected {} cache hits and 1 live re-verification on Run 2, got: {}",
        expected_hits_run2,
        rep2.detail
    );
    for (a, b) in rep1.items.iter().zip(rep2.items.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.path, b.path);
        assert_eq!(a.size_bytes, b.size_bytes);
    }

    // Inject a sentinel cached size into `big_dir_a`'s row to prove Run 2b actually reads from SQLite
    // without touching disk when unchanged.
    let canonical_big_a = std::fs::canonicalize(&big_dir_a).unwrap();
    let sentinel_bytes: i64 = 9_876_543;
    {
        let conn = Connection::open(&db_path).unwrap();
        let updated = conn
            .execute(
                "UPDATE tmp_dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                rusqlite::params![sentinel_bytes, canonical_big_a.to_string_lossy().as_ref()],
            )
            .unwrap();
        assert_eq!(updated, 1);
    }
    let mut id2b = 1usize;
    let rep2b = tmp_scratch::collect_with_state_dir(
        &cfg,
        Some(&state_dir),
        now + Duration::seconds(45),
        &t3,
        &proc_snap,
        &mut id2b,
    );
    let item_a = rep2b
        .items
        .iter()
        .find(|i| i.path.as_deref() == Some(canonical_big_a.as_path()))
        .unwrap();
    assert_eq!(
        item_a.size_bytes, sentinel_bytes as u64,
        "unchanged cold dir must serve cached size from tmp_cache.sqlite"
    );

    // Mutate BOTH `big_dir_a` and a previously tiny leaf dir -> immediate cache invalidation!
    let mutated_tiny = scratch.join(".tmp_leaf_005");
    std::fs::write(big_dir_a.join("added_tiny.txt"), b"changed").unwrap();
    std::fs::write(mutated_tiny.join("now_huge.bin"), vec![9u8; 2 * 1024 * 1024]).unwrap();

    let mut id3 = 1usize;
    let rep3 = tmp_scratch::collect_with_state_dir(
        &cfg,
        Some(&state_dir),
        now + Duration::seconds(60),
        &t3,
        &proc_snap,
        &mut id3,
    );
    assert!(rep3.ok);
    assert_eq!(
        rep3.items.len(),
        5,
        "mutated tiny dir growing >=1 MiB must invalidate cache and appear in report: {:?}",
        rep3.items
    );
    let item_a_live = rep3
        .items
        .iter()
        .find(|i| i.path.as_deref() == Some(canonical_big_a.as_path()))
        .unwrap();
    assert_ne!(
        item_a_live.size_bytes, sentinel_bytes as u64,
        "mutating big_dir_a must invalidate sentinel cached row"
    );
    assert!(
        rep3.detail
            .contains(&format!("dir_cache_hits={}", expected_hits_run3))
            && rep3.detail.contains("dir_measured=3"),
        "expected {} hits and 3 measured (2 mutated + 1 recent_big), got: {}",
        expected_hits_run3,
        rep3.detail
    );
}

#[test]
fn dedup_dir_index_caches_unchanged_subtrees_and_invalidates_on_mtime_change() {
    let tmp = TempDir::new().unwrap();
    let scan_dir = tmp.path().join("dedup_roots");
    let state_dir = tmp.path().join("state");

    let cold_a = scan_dir.join("cold_a");
    let cold_a_nested = cold_a.join("nested");
    let cold_b = scan_dir.join("cold_b");
    let cold_b_nested = cold_b.join("nested");
    let cold_small = scan_dir.join("cold_small_only");
    let warm_c = scan_dir.join("warm_c");
    for d in [&cold_a_nested, &cold_b_nested, &cold_small, &warm_c] {
        std::fs::create_dir_all(d).unwrap();
    }

    // Payloads >= 1 MiB
    let dup_top: Vec<u8> = (0..(1_200 * 1024)).map(|i| ((i * 3 + 1) % 251) as u8).collect();
    let dup_deep: Vec<u8> = (0..(1_400 * 1024)).map(|i| ((i * 7 + 5) % 241) as u8).collect();
    let unique_a: Vec<u8> = (0..(1_300 * 1024)).map(|i| ((i * 11 + 2) % 239) as u8).collect();
    let warm_dup: Vec<u8> = (0..(1_100 * 1024)).map(|i| ((i * 13 + 9) % 233) as u8).collect();

    std::fs::write(cold_a.join("dup_1.bin"), &dup_top).unwrap();
    std::fs::write(cold_a.join("unique_a.bin"), &unique_a).unwrap();
    std::fs::write(cold_a_nested.join("deep_1.bin"), &dup_deep).unwrap();

    std::fs::write(cold_b.join("dup_2.bin"), &dup_top).unwrap();
    std::fs::write(cold_b_nested.join("deep_2.bin"), &dup_deep).unwrap();

    for i in 0..20usize {
        std::fs::write(cold_small.join(format!("tiny_{:02}.txt", i)), b"small").unwrap();
    }

    std::fs::write(warm_c.join("warm_1.bin"), &warm_dup).unwrap();
    std::fs::write(warm_c.join("warm_2.bin"), &warm_dup).unwrap();

    // Backdate cold subtrees to 4 hours ago (> 3h old, >= 2h stability threshold); keep warm_c fresh!
    let now_ts = Utc::now().timestamp();
    let cold_ts = now_ts - 4 * 3_600;
    set_tree_mtime(&cold_a, cold_ts);
    set_tree_mtime(&cold_b, cold_ts);
    set_tree_mtime(&cold_small, cold_ts);

    let cfg = DedupCollectorConfig {
        enabled: true,
        action: CollectorAction::Report,
        dirs: vec![scan_dir.clone()],
        min_file_mib: 1,
        max_depth: 5,
        max_files_hashed: 200,
        exclude: Vec::new(),
    };
    let proc_snap = idle_proc_snap();

    // Run 1: populates `dedup_dir_index` + `file_hashes_blake3`
    let mut id1 = 1usize;
    let rep1 = dedup::collect(&cfg, &state_dir, &proc_snap, &mut id1);
    assert!(rep1.ok);
    assert_eq!(
        rep1.items.len(),
        3,
        "expected 3 duplicate groups on Run 1, got: {:?}",
        rep1.items
    );
    assert!(
        rep1.detail.contains("dir_index_hits=0"),
        "expected 0 dir_index_hits on cold Run 1, got: {}",
        rep1.detail
    );

    // Verify `dedup_dir_index` table exists with expected columns and populated rows
    let db_path = state_dir.join("hash_cache.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM dedup_dir_index
                 WHERE dev IS NOT NULL AND top_mtime IS NOT NULL AND top_ctime IS NOT NULL
                   AND min_bytes = ?1 AND files_json IS NOT NULL",
                rusqlite::params![1024_i64 * 1024_i64],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            rows >= 4,
            "expected depth 1..=3 subdirs cached in dedup_dir_index, got {} rows",
            rows
        );
    }

    // Run 2: all 3 cold depth-1 subtrees (`cold_a`, `cold_b`, `cold_small_only`) hit `dedup_dir_index`!
    // `warm_c` stays live because it is < 2h old.
    let mut id2 = 1usize;
    let rep2 = dedup::collect(&cfg, &state_dir, &proc_snap, &mut id2);
    assert!(rep2.ok);
    assert_eq!(rep2.items.len(), 3);
    assert!(
        rep2.detail.contains("dir_index_hits=3"),
        "expected dir_index_hits=3 on warm Run 2, got: {}",
        rep2.detail
    );
    assert!(
        rep2.detail.contains("full_hashed=0"),
        "expected 0 full re-hashes on warm Run 2, got: {}",
        rep2.detail
    );
    for (a, b) in rep1.items.iter().zip(rep2.items.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.path, b.path);
        assert_eq!(a.size_bytes, b.size_bytes);
        assert_eq!(a.reclaimable_bytes, b.reclaimable_bytes);
    }

    // Touch `cold_b` by writing a new duplicate matching `cold_a/unique_a.bin` -> MUST invalidate `cold_b`!
    // Meanwhile `cold_a` (depth 1), `cold_small_only` (depth 1), and `cold_b/nested` (depth 2!)
    // remain untouched and STILL serve cache hits (`dir_index_hits=3`)!
    std::fs::write(cold_b.join("match_unique_a.bin"), &unique_a).unwrap();
    let mut id3 = 1usize;
    let rep3 = dedup::collect(&cfg, &state_dir, &proc_snap, &mut id3);
    assert!(rep3.ok);
    assert_eq!(
        rep3.items.len(),
        4,
        "mutating cold_b must invalidate dedup_dir_index and detect the new 4th duplicate group: {:?}",
        rep3.items
    );
    assert!(
        rep3.detail.contains("dir_index_hits=3"),
        "expected cold_a + cold_small_only (depth 1) + cold_b/nested (depth 2) to hit (3), got: {}",
        rep3.detail
    );
    {
        let conn = Connection::open(&db_path).unwrap();
        let files_json: String = conn
            .query_row(
                "SELECT files_json FROM dedup_dir_index WHERE dir_path = ?1",
                [cold_b.to_string_lossy().as_ref()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            files_json.contains("match_unique_a.bin"),
            "invalidated cold_b row must be refreshed with match_unique_a.bin, got: {}",
            files_json
        );
    }

    // Also verify invalidation when a mutated subdir is still >2h old (mtime changed from -4h to -3h):
    std::fs::write(cold_small.join("third_copy_top.bin"), &dup_top).unwrap();
    set_path_mtime(&cold_small.join("third_copy_top.bin"), now_ts - 3 * 3_600);
    set_path_mtime(&cold_small, now_ts - 3 * 3_600);

    let mut id4 = 1usize;
    let rep4 = dedup::collect(&cfg, &state_dir, &proc_snap, &mut id4);
    assert!(rep4.ok);
    assert_eq!(rep4.items.len(), 4);
    let top_group = rep4
        .items
        .iter()
        .find(|i| i.reclaimable_bytes == 2 * (dup_top.len() as u64))
        .expect("mutating cold_small (even with mtime still >2h old) must invalidate and find 3rd copy");
    assert_eq!(top_group.size_bytes, 3 * (dup_top.len() as u64));
}

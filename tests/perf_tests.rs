use chrono::{Duration, Utc};
use rusqlite::Connection;
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use wsgc::collectors::{ScanProfile, collect_all_with_profile, dedup, tmp_scratch};
use wsgc::config::{
    CollectorAction, DedupCollectorConfig, Mode, Policy, QuarantineConfig, RadarZoneConfig,
    T3Config, TmpScratchCollectorConfig, VolumeConfig,
};
use wsgc::detectors::process::ProcessSnapshot;
use wsgc::detectors::t3::T3Snapshot;
use wsgc::fs::{
    DEFAULT_DIR_CACHE_COLD_IDLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache,
    measure_directory, measure_directory_cached,
};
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

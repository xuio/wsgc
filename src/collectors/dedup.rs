use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::DedupCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::{is_hard_denied_path, sanitize_basename};
use chrono::Utc;
use globset::{Glob, GlobSet, GlobSetBuilder};
use jwalk::WalkDirGeneric;
use jwalk::rayon::prelude::*;
use rusqlite::{Connection, TransactionBehavior, params};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Built-in excludes for duplicate-file scanning (git internals, virtual envs, caches).
const BUILTIN_DEDUP_EXCLUDES: &[&str] = &[
    ".git",
    ".wsgc-quarantine",
    "node_modules",
    ".venv",
    "venv",
    ".t3",
    "*.code_sign_clone*",
];

#[derive(Debug, Clone)]
struct FileCand {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    ctime: i64,
    phys_offset: Option<u64>,
}

struct HashCache {
    conn: Connection,
}

impl HashCache {
    fn open(state_dir: &Path) -> Option<Self> {
        std::fs::create_dir_all(state_dir).ok()?;
        let db_path = state_dir.join("hash_cache.sqlite");
        let conn = Connection::open(db_path).ok()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 3000;
             CREATE TABLE IF NOT EXISTS file_hashes_blake3 (
                 dev INTEGER NOT NULL,
                 ino INTEGER NOT NULL,
                 size INTEGER NOT NULL,
                 mtime_secs INTEGER NOT NULL,
                 ctime_secs INTEGER NOT NULL,
                 partial_blake3 BLOB,
                 full_blake3 BLOB,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY(dev, ino)
             );",
        )
        .ok()?;
        Some(Self { conn })
    }

    fn get_partial_batch(&self, cands: &[FileCand]) -> Vec<Option<[u8; 32]>> {
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT partial_blake3 FROM file_hashes_blake3 WHERE dev=?1 AND ino=?2 AND size=?3 AND mtime_secs=?4 AND ctime_secs=?5",
        ) else {
            return vec![None; cands.len()];
        };
        cands
            .iter()
            .map(|c| {
                let blob: Option<Vec<u8>> = stmt
                    .query_row(
                        params![c.dev as i64, c.ino as i64, c.size as i64, c.mtime, c.ctime],
                        |r| r.get(0),
                    )
                    .ok()
                    .flatten();
                blob.and_then(|v| v.try_into().ok())
            })
            .collect()
    }

    fn get_full_batch(&self, cands: &[FileCand]) -> Vec<Option<[u8; 32]>> {
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT full_blake3 FROM file_hashes_blake3 WHERE dev=?1 AND ino=?2 AND size=?3 AND mtime_secs=?4 AND ctime_secs=?5",
        ) else {
            return vec![None; cands.len()];
        };
        cands
            .iter()
            .map(|c| {
                let blob: Option<Vec<u8>> = stmt
                    .query_row(
                        params![c.dev as i64, c.ino as i64, c.size as i64, c.mtime, c.ctime],
                        |r| r.get(0),
                    )
                    .ok()
                    .flatten();
                blob.and_then(|v| v.try_into().ok())
            })
            .collect()
    }

    fn put_partial_batch(&mut self, rows: &[(FileCand, [u8; 32])], now_ts: i64) {
        if rows.is_empty() {
            return;
        }
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if let Ok(mut stmt) = tx.prepare_cached(
            "INSERT INTO file_hashes_blake3 (dev, ino, size, mtime_secs, ctime_secs, partial_blake3, full_blake3, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)
             ON CONFLICT(dev, ino) DO UPDATE SET
               size = excluded.size,
               mtime_secs = excluded.mtime_secs,
               ctime_secs = excluded.ctime_secs,
               partial_blake3 = excluded.partial_blake3,
               full_blake3 = CASE
                 WHEN file_hashes_blake3.size = excluded.size
                  AND file_hashes_blake3.mtime_secs = excluded.mtime_secs
                  AND file_hashes_blake3.ctime_secs = excluded.ctime_secs
                 THEN file_hashes_blake3.full_blake3
                 ELSE NULL
               END,
               updated_at = excluded.updated_at",
        ) {
            for (c, hash) in rows {
                let _ = stmt.execute(params![
                    c.dev as i64,
                    c.ino as i64,
                    c.size as i64,
                    c.mtime,
                    c.ctime,
                    hash.as_slice(),
                    now_ts
                ]);
            }
        }
        let _ = tx.commit();
    }

    fn put_full_batch(&mut self, rows: &[(FileCand, [u8; 32])], now_ts: i64) {
        if rows.is_empty() {
            return;
        }
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if let Ok(mut stmt) = tx.prepare_cached(
            "INSERT INTO file_hashes_blake3 (dev, ino, size, mtime_secs, ctime_secs, partial_blake3, full_blake3, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)
             ON CONFLICT(dev, ino) DO UPDATE SET
               size = excluded.size,
               mtime_secs = excluded.mtime_secs,
               ctime_secs = excluded.ctime_secs,
               full_blake3 = excluded.full_blake3,
               updated_at = excluded.updated_at",
        ) {
            for (c, hash) in rows {
                let _ = stmt.execute(params![
                    c.dev as i64,
                    c.ino as i64,
                    c.size as i64,
                    c.mtime,
                    c.ctime,
                    hash.as_slice(),
                    now_ts
                ]);
            }
        }
        let _ = tx.commit();
    }

    fn prune_stale(&self, now_ts: i64) {
        let cutoff = now_ts - 30 * 86400;
        let _ = self
            .conn
            .execute("DELETE FROM file_hashes_blake3 WHERE updated_at < ?1", params![cutoff]);
    }
}

/// Detect exact duplicate large files (`>= min_file_mib`) across configured directories.
///
/// Pipeline (zero false positives, bounded I/O):
/// 1. Group regular files `>= min_file_mib` by `(dev, size)`, deduplicating hardlinks `(dev, ino)`.
/// 2. Compute 3-window partial BLAKE3 (head + mid + tail 64 KiB) in parallel for cache misses.
/// 3. Compute full streaming BLAKE3 in parallel for colliding partial hashes, batching SQLite
///    `hash_cache.sqlite` (`file_hashes_blake3`) updates in a single `BEGIN IMMEDIATE ... COMMIT`
///    transaction per stage.
/// 4. Filter out files that are ALREADY CoW clones on APFS (`F_LOG2PHYS`) or Linux btrfs/xfs (`FIEMAP`).
///
/// Suggests both zero-data-loss CoW deduplication (`cp -c` / `cp --reflink=always`)
/// and manual removal of redundant copies. Strictly read-only unless `mode = "enforce"`
/// and `action = "prune"` (which performs CoW reflink replacement only, never unlinking paths).
pub fn collect(
    cfg: &DedupCollectorConfig,
    state_dir: &Path,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_extra_candidates(cfg, state_dir, proc_snap, &[], next_id)
}

/// Same as `collect`, plus optional pre-discovered `extra_files` fed directly into Stage 1
/// (applying identical symlink, hard-deny, size, sparse-file, and hardlink-inode checks).
pub fn collect_with_extra_candidates(
    cfg: &DedupCollectorConfig,
    state_dir: &Path,
    proc_snap: &ProcessSnapshot,
    extra_files: &[PathBuf],
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_file_mib * 1024 * 1024;
    let excludes = build_excludes(&cfg.exclude);
    let mut by_dev_size: BTreeMap<(u64, u64), Vec<FileCand>> = BTreeMap::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut scanned_files = 0usize;
    let mut hash_cache = HashCache::open(state_dir);
    let now_ts = Utc::now().timestamp();

    let walk_parallelism = if jwalk::rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: Duration::from_secs(10),
        }
    };

    for root_dir in &cfg.dirs {
        let Ok(root_meta) = std::fs::symlink_metadata(root_dir) else {
            continue;
        };
        if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
            continue;
        }
        let expected_dev = root_meta.dev();
        let ex_clone = excludes.clone();

        for entry in WalkDirGeneric::<((), Option<FileCand>)>::new(root_dir)
            .parallelism(walk_parallelism.clone())
            .follow_links(false)
            .skip_hidden(false)
            .max_depth(cfg.max_depth)
            .process_read_dir(move |_depth, _path, _state, children| {
                // Filter symlinks, excludes, hard-denied paths, cross-device boundaries,
                // and small/sparse files IN PARALLEL on jwalk worker threads so only
                // large candidate files cross the channel to the main thread!
                children.retain_mut(|res| match res {
                    Ok(e) => {
                        if e.file_type.is_symlink() {
                            return false;
                        }
                        let name = e.file_name.to_string_lossy();
                        if ex_clone.is_match(name.as_ref()) {
                            return false;
                        }
                        let p = e.path();
                        if is_hard_denied_path(&p) {
                            return false;
                        }
                        if e.file_type.is_dir() {
                            return std::fs::symlink_metadata(&p)
                                .map(|m| !m.file_type().is_symlink() && m.dev() == expected_dev)
                                .unwrap_or(false);
                        }
                        if !e.file_type.is_file() {
                            return false;
                        }
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            return false;
                        };
                        if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                            return false;
                        }
                        let size = meta.len();
                        if size < min_bytes {
                            return false;
                        }
                        let alloc = meta.blocks().saturating_mul(512);
                        if alloc < min_bytes / 2 {
                            return false;
                        }
                        e.client_state = Some(FileCand {
                            path: p,
                            dev: meta.dev(),
                            ino: meta.ino(),
                            size,
                            mtime: meta.mtime(),
                            ctime: meta.ctime(),
                            phys_offset: None,
                        });
                        true
                    }
                    Err(_) => false,
                });
            })
        {
            let Ok(entry) = entry else {
                continue;
            };
            let Some(cand) = entry.client_state else {
                continue;
            };
            // Deduplicate existing hardlinks so they aren't counted as separate copies.
            if !seen_inodes.insert((cand.dev, cand.ino)) {
                continue;
            }
            scanned_files += 1;
            by_dev_size
                .entry((cand.dev, cand.size))
                .or_default()
                .push(cand);
        }
    }

    // Ingest any caller-supplied extra candidate files with identical safety/size filters.
    for extra in extra_files {
        if is_hard_denied_path(extra) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(extra) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let size = meta.len();
        if size < min_bytes {
            continue;
        }
        let alloc = meta.blocks().saturating_mul(512);
        if alloc < min_bytes / 2 {
            continue;
        }
        if !seen_inodes.insert((meta.dev(), meta.ino())) {
            continue;
        }
        scanned_files += 1;
        by_dev_size
            .entry((meta.dev(), size))
            .or_default()
            .push(FileCand {
                path: extra.clone(),
                dev: meta.dev(),
                ino: meta.ino(),
                size,
                mtime: meta.mtime(),
                ctime: meta.ctime(),
                phys_offset: None,
            });
    }

    // Keep only size buckets with >= 2 distinct files, sorted deterministically before capping.
    let mut stage2_cands: Vec<FileCand> = Vec::new();
    for mut bucket in by_dev_size.into_values() {
        if bucket.len() < 2 {
            continue;
        }
        bucket.sort_by(|a, b| a.path.cmp(&b.path));
        for cand in bucket {
            if stage2_cands.len() >= cfg.max_files_hashed {
                break;
            }
            stage2_cands.push(cand);
        }
        if stage2_cands.len() >= cfg.max_files_hashed {
            break;
        }
    }

    // Stage 2: 3-window partial hash (batched SQLite lookup -> parallel miss hashing -> single tx write).
    let mut partial_buckets: BTreeMap<(u64, [u8; 32]), Vec<FileCand>> = BTreeMap::new();
    let mut cache_hits = 0usize;
    let mut full_hashed = 0usize;

    let cached_partials = hash_cache
        .as_ref()
        .map(|c| c.get_partial_batch(&stage2_cands))
        .unwrap_or_else(|| vec![None; stage2_cands.len()]);

    let mut partial_misses: Vec<FileCand> = Vec::new();
    for (cand, cached) in stage2_cands.into_iter().zip(cached_partials.into_iter()) {
        if let Some(ph) = cached {
            cache_hits += 1;
            partial_buckets.entry((cand.dev, ph)).or_default().push(cand);
        } else {
            partial_misses.push(cand);
        }
    }

    let newly_partial: Vec<(FileCand, [u8; 32])> = if partial_misses.len() > 1 {
        partial_misses
            .into_par_iter()
            .filter_map(|cand| partial_blake3(&cand.path, cand.size).ok().map(|h| (cand, h)))
            .collect()
    } else {
        partial_misses
            .into_iter()
            .filter_map(|cand| partial_blake3(&cand.path, cand.size).ok().map(|h| (cand, h)))
            .collect()
    };

    if let Some(ref mut cache) = hash_cache {
        cache.put_partial_batch(&newly_partial, now_ts);
    }
    for (cand, ph) in newly_partial {
        partial_buckets.entry((cand.dev, ph)).or_default().push(cand);
    }

    // Stage 3: Full streaming BLAKE3 on partial-hash collisions + LIVE physical extent check!
    // SAFETY INVARIANT: physical extent offset is NEVER cached so external CoW clones/reflinks
    // are always detected immediately, and `cow_deduplicate_group` always re-hashes live.
    let mut stage3_cands: Vec<FileCand> = Vec::new();
    for (_key, bucket) in partial_buckets {
        if bucket.len() >= 2 {
            stage3_cands.extend(bucket);
        }
    }

    let cached_fulls = hash_cache
        .as_ref()
        .map(|c| c.get_full_batch(&stage3_cands))
        .unwrap_or_else(|| vec![None; stage3_cands.len()]);

    let mut full_ready: Vec<(FileCand, [u8; 32])> = Vec::new();
    let mut full_misses: Vec<FileCand> = Vec::new();
    for (cand, cached) in stage3_cands.into_iter().zip(cached_fulls.into_iter()) {
        if let Some(fh) = cached {
            cache_hits += 1;
            full_ready.push((cand, fh));
        } else {
            full_misses.push(cand);
        }
    }

    let newly_full: Vec<(FileCand, [u8; 32])> = if full_misses.len() > 1 {
        full_misses
            .into_par_iter()
            .filter_map(|cand| full_blake3(&cand.path).ok().map(|h| (cand, h)))
            .collect()
    } else {
        full_misses
            .into_iter()
            .filter_map(|cand| full_blake3(&cand.path).ok().map(|h| (cand, h)))
            .collect()
    };
    full_hashed += newly_full.len();

    if let Some(ref mut cache) = hash_cache {
        cache.put_full_batch(&newly_full, now_ts);
        cache.prune_stale(now_ts);
    }
    full_ready.extend(newly_full);

    // LIVE physical extent check (never cached) to skip files that are already CoW clones.
    let with_phys: Vec<(FileCand, [u8; 32])> = if full_ready.len() > 1 {
        full_ready
            .into_par_iter()
            .map(|(mut cand, fh)| {
                cand.phys_offset = first_physical_offset(&cand.path);
                (cand, fh)
            })
            .collect()
    } else {
        full_ready
            .into_iter()
            .map(|(mut cand, fh)| {
                cand.phys_offset = first_physical_offset(&cand.path);
                (cand, fh)
            })
            .collect()
    };

    let mut full_buckets: BTreeMap<(u64, [u8; 32]), Vec<FileCand>> = BTreeMap::new();
    for (cand, fh) in with_phys {
        full_buckets.entry((cand.dev, fh)).or_default().push(cand);
    }

    let mut items = Vec::new();
    let mut already_cloned_groups = 0usize;

    for ((dev, _hash), mut group) in full_buckets {
        if group.len() < 2 {
            continue;
        }
        // Sort oldest mtime first -> treat oldest copy as the canonical master.
        group.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path)));

        // Deduplicate files that ALREADY share the same physical disk extent (APFS clone / btrfs reflink).
        let mut unique_physical: Vec<FileCand> = Vec::new();
        let mut seen_phys: HashSet<u64> = HashSet::new();
        for c in group {
            if let Some(off) = c.phys_offset
                && off > 0
                && !seen_phys.insert(off)
            {
                already_cloned_groups += 1;
                continue;
            }
            unique_physical.push(c);
        }

        if unique_physical.len() < 2 {
            continue;
        }

        let file_size = unique_physical[0].size;
        let copies = unique_physical.len() as u64;
        let total_bytes = file_size.saturating_mul(copies);
        let reclaimable_bytes = file_size.saturating_mul(copies - 1);

        let canonical = unique_physical[0].path.clone();
        let duplicates: Vec<PathBuf> = unique_physical[1..].iter().map(|c| c.path.clone()).collect();

        let mut blocks = Vec::new();
        for c in &unique_physical {
            let pv = proc_snap.check_path(&c.path);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {} ({})", pv.reason, sanitize_basename(&c.path)));
            }
        }

        let eligible = blocks.is_empty();
        // Record every copy path in block_reasons only when blocked; for review clarity,
        // store the canonical path in `path` and duplicate count in `label`, and list
        // duplicate copy paths in `prune_op` (visible in `wsgc explain col_XXXX` & JSON!).
        let cow_hint = if cfg!(target_os = "macos") {
            "APFS clonefile (cp -c) or remove redundant copy"
        } else {
            "btrfs/xfs reflink (cp --reflink=always) or remove redundant copy"
        };
        let label = format!(
            "{}x {} identical: {} (+{} copy; {})",
            copies,
            crate::planner::explain::format_bytes(file_size),
            sanitize_basename(&canonical),
            copies - 1,
            cow_hint
        );

        items.push(CollectorItem {
            id: String::new(),
            collector: "dedup".into(),
            kind: "duplicate_files".into(),
            label,
            path: Some(canonical.clone()),
            size_bytes: total_bytes,
            reclaimable_bytes,
            idle_hours: None,
            eligible,
            action: cfg.action,
            prune_op: CollectorPruneOp::CowDeduplicate {
                canonical,
                duplicates,
                expected_dev: dev,
            },
            block_reasons: blocks,
        });
    }

    items.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    for item in &mut items {
        item.id = next_collector_id(next_id);
    }
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    CollectorReport {
        name: "dedup".into(),
        enabled: true,
        ok: true,
        detail: format!(
            "scanned {} large file(s) >={} MiB, {} duplicate group(s) ({} already CoW-cloned skipped, hash_cache_hits={}, full_hashed={})",
            scanned_files,
            cfg.min_file_mib,
            items.len(),
            already_cloned_groups,
            cache_hits,
            full_hashed
        ),
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

/// Zero-data-loss CoW deduplication: replace each duplicate file with an atomic
/// APFS clone (`cp -c`) or Linux btrfs/xfs reflink (`cp --reflink=always`) of `canonical`,
/// after verifying both files still have identical live full BLAKE3 hashes and no open FDs.
pub fn cow_deduplicate_group(
    canonical: &Path,
    duplicates: &[PathBuf],
    expected_dev: u64,
) -> std::result::Result<String, String> {
    if is_hard_denied_path(canonical) {
        return Err("canonical path is hard-denied".into());
    }
    let canon_meta = std::fs::symlink_metadata(canonical).map_err(|e| e.to_string())?;
    if !canon_meta.is_file() || canon_meta.file_type().is_symlink() || canon_meta.dev() != expected_dev {
        return Err("canonical file changed or crossed device".into());
    }
    let canon_hash = full_blake3(canonical).map_err(|e| e.to_string())?;
    let mut deduped = 0usize;

    for dup in duplicates {
        if is_hard_denied_path(dup) {
            continue;
        }
        let Ok(dm) = std::fs::symlink_metadata(dup) else {
            continue;
        };
        if !dm.is_file() || dm.file_type().is_symlink() || dm.dev() != expected_dev || dm.len() != canon_meta.len() {
            continue;
        }
        if crate::detectors::process::has_open_files_now(dup).unwrap_or(true) {
            continue;
        }
        let Ok(dh) = full_blake3(dup) else {
            continue;
        };
        if dh != canon_hash {
            continue;
        }
        let Some(parent) = dup.parent() else {
            continue;
        };
        let tmp = parent.join(format!(
            ".wsgc-cow-{}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            sanitize_basename(dup)
        ));

        let status = if cfg!(target_os = "macos") {
            std::process::Command::new("/bin/cp")
                .args(["-c", "-p"])
                .arg(canonical)
                .arg(&tmp)
                .status()
        } else {
            std::process::Command::new("cp")
                .args(["--reflink=always", "-p"])
                .arg(canonical)
                .arg(&tmp)
                .status()
        };

        match status {
            Ok(s) if s.success() => {
                if std::fs::rename(&tmp, dup).is_ok() {
                    deduped += 1;
                } else {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
            _ => {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }

    Ok(format!("CoW-deduplicated {} duplicate file(s)", deduped))
}

fn partial_blake3(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    const WINDOW: usize = 64 * 1024;
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; WINDOW];

    // Head 64 KiB
    let n = f.read(&mut buf)?;
    hasher.update(&buf[..n]);

    // Middle 64 KiB
    if size > (WINDOW as u64) * 2 {
        let mid = size / 2;
        f.seek(SeekFrom::Start(mid))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);
    }

    // Tail 64 KiB
    if size > WINDOW as u64 {
        f.seek(SeekFrom::Start(size - WINDOW as u64))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);
    }

    Ok(*hasher.finalize().as_bytes())
}

pub fn full_blake3(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Query physical disk offset of byte 0 to detect already-CoW-cloned files on APFS (`F_LOG2PHYS`)
/// and Linux btrfs/xfs (`FS_IOC_FIEMAP`). Returns `None` if unsupported.
fn first_physical_offset(path: &Path) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let f = File::open(path).ok()?;
        let mut l2p = libc::log2phys {
            l2p_flags: 0,
            l2p_contigbytes: 0,
            l2p_devoffset: 0,
        };
        let rc = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_LOG2PHYS, &mut l2p) };
        if rc == 0 && l2p.l2p_devoffset > 0 {
            Some(l2p.l2p_devoffset as u64)
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        #[repr(C)]
        #[derive(Default)]
        struct FiemapExtent {
            fe_logical: u64,
            fe_physical: u64,
            fe_length: u64,
            fe_reserved64: [u64; 2],
            fe_flags: u32,
            fe_reserved: [u32; 3],
        }
        #[repr(C)]
        #[derive(Default)]
        struct FiemapSingle {
            fm_start: u64,
            fm_length: u64,
            fm_flags: u32,
            fm_mapped_extents: u32,
            fm_extent_count: u32,
            fm_reserved: u32,
            extent: FiemapExtent,
        }
        const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
        let f = File::open(path).ok()?;
        let mut fm = FiemapSingle {
            fm_start: 0,
            fm_length: u64::MAX,
            fm_extent_count: 1,
            ..Default::default()
        };
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP as _, &mut fm) };
        if rc == 0 && fm.fm_mapped_extents >= 1 && fm.extent.fe_physical > 0 {
            Some(fm.extent.fe_physical)
        } else {
            None
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        None
    }
}

fn build_excludes(extra: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for pat in BUILTIN_DEDUP_EXCLUDES {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    for pat in extra {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    b.build().unwrap_or_else(|_| GlobSet::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_matches_official_test_vectors() {
        let empty_hex = blake3::hash(b"").to_hex().to_string();
        assert_eq!(
            empty_hex,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        let abc_hex = blake3::hash(b"abc").to_hex().to_string();
        assert_eq!(
            abc_hex,
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        let tmp = tempfile::TempDir::new().unwrap();
        let f = tmp.path().join("abc.txt");
        std::fs::write(&f, b"abc").unwrap();
        let digest = full_blake3(&f).unwrap();
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, abc_hex);
    }
}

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
             CREATE TABLE IF NOT EXISTS file_hashes (
                 dev INTEGER NOT NULL,
                 ino INTEGER NOT NULL,
                 size INTEGER NOT NULL,
                 mtime_secs INTEGER NOT NULL,
                 ctime_secs INTEGER NOT NULL,
                 partial_sha256 BLOB,
                 full_sha256 BLOB,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY(dev, ino)
             );",
        )
        .ok()?;
        Some(Self { conn })
    }

    fn get_partial_batch(&self, cands: &[FileCand]) -> Vec<Option<[u8; 32]>> {
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT partial_sha256 FROM file_hashes WHERE dev=?1 AND ino=?2 AND size=?3 AND mtime_secs=?4 AND ctime_secs=?5",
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
            "SELECT full_sha256 FROM file_hashes WHERE dev=?1 AND ino=?2 AND size=?3 AND mtime_secs=?4 AND ctime_secs=?5",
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
            "INSERT INTO file_hashes (dev, ino, size, mtime_secs, ctime_secs, partial_sha256, full_sha256, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)
             ON CONFLICT(dev, ino) DO UPDATE SET
               size = excluded.size,
               mtime_secs = excluded.mtime_secs,
               ctime_secs = excluded.ctime_secs,
               partial_sha256 = excluded.partial_sha256,
               full_sha256 = CASE
                 WHEN file_hashes.size = excluded.size
                  AND file_hashes.mtime_secs = excluded.mtime_secs
                  AND file_hashes.ctime_secs = excluded.ctime_secs
                 THEN file_hashes.full_sha256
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
            "INSERT INTO file_hashes (dev, ino, size, mtime_secs, ctime_secs, partial_sha256, full_sha256, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)
             ON CONFLICT(dev, ino) DO UPDATE SET
               size = excluded.size,
               mtime_secs = excluded.mtime_secs,
               ctime_secs = excluded.ctime_secs,
               full_sha256 = excluded.full_sha256,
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
            .execute("DELETE FROM file_hashes WHERE updated_at < ?1", params![cutoff]);
    }
}

/// Detect exact duplicate large files (`>= min_file_mib`) across configured directories.
///
/// Pipeline (zero false positives, bounded I/O):
/// 1. Group regular files `>= min_file_mib` by `(dev, size)`, deduplicating hardlinks `(dev, ino)`.
/// 2. Compute 3-window partial SHA-256 (head + mid + tail 64 KiB) in parallel for cache misses.
/// 3. Compute full streaming SHA-256 in parallel for colliding partial hashes, batching SQLite
///    `hash_cache.sqlite` updates in a single `BEGIN IMMEDIATE ... COMMIT` transaction per stage.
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
            .filter_map(|cand| partial_sha256(&cand.path, cand.size).ok().map(|h| (cand, h)))
            .collect()
    } else {
        partial_misses
            .into_iter()
            .filter_map(|cand| partial_sha256(&cand.path, cand.size).ok().map(|h| (cand, h)))
            .collect()
    };

    if let Some(ref mut cache) = hash_cache {
        cache.put_partial_batch(&newly_partial, now_ts);
    }
    for (cand, ph) in newly_partial {
        partial_buckets.entry((cand.dev, ph)).or_default().push(cand);
    }

    // Stage 3: Full streaming SHA-256 on partial-hash collisions + LIVE physical extent check!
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
            .filter_map(|cand| full_sha256(&cand.path).ok().map(|h| (cand, h)))
            .collect()
    } else {
        full_misses
            .into_iter()
            .filter_map(|cand| full_sha256(&cand.path).ok().map(|h| (cand, h)))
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
/// after verifying both files still have identical full SHA-256 and no open FDs.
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
    let canon_hash = full_sha256(canonical).map_err(|e| e.to_string())?;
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
        let Ok(dh) = full_sha256(dup) else {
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

fn partial_sha256(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    const WINDOW: usize = 64 * 1024;
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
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

    Ok(hasher.finalize())
}

pub fn full_sha256(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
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

/// Self-contained FIPS 180-4 SHA-256 implementation (zero external crate dependencies).
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = [0u8; 64];
            let rem = 64 - self.buf_len;
            self.update(&pad[..rem]);
        }
        let pad = [0u8; 56];
        let rem = 56 - self.buf_len;
        self.update(&pad[..rem]);
        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_test_vectors() {
        let mut h = Sha256::new();
        h.update(b"abc");
        let hex: String = h.finalize().iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let h2 = Sha256::new();
        let hex2: String = h2.finalize().iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex2,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}

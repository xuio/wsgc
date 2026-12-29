use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::TmpScratchCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::detectors::t3::T3Snapshot;
use crate::fs::{is_hard_denied_path, measure_directory_serial, sanitize_basename};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use jwalk::rayon::prelude::*;
use rusqlite::{Connection, TransactionBehavior, params};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Built-in non-overridable temp entry excludes (system sockets, nix builds,
/// ssh/gpg/tmux agents, and APFS code_sign_clone directories whose logical size
/// reflects shared clonefile blocks rather than physical disk usage).
const BUILTIN_TMP_EXCLUDES: &[&str] = &[
    ".X11-unix",
    ".ICE-unix",
    ".font-unix",
    "systemd-private-*",
    "ssh-*",
    "tmux-*",
    "gpg-*",
    "nix-build-*",
    "com.apple.*",
    "*.code_sign_clone*",
    "com.google.Chrome.code_sign_clone*",
    ".wsgc-*",
    "wsgc.*",
];

/// Minimum idle time (1 hour) before a cached temp directory size can be served without re-walking.
const TMP_CACHE_STABLE_SECS: i64 = 3_600;

/// Maximum cache TTL (24 hours) for entries in `<state_dir>/tmp_cache.sqlite`.
const TMP_CACHE_TTL_SECS: i64 = 24 * 3_600;

/// Large directories (`>= min_bytes`) are always re-verified live if idle for less than 24 hours.
const TMP_CACHE_LARGE_REVERIFY_IDLE_SECS: i64 = 24 * 3_600;

/// Prune stale cache rows older than 7 days.
const TMP_CACHE_PRUNE_SECS: i64 = 7 * 86_400;

#[derive(Debug, Clone, Copy)]
struct CachedTmpDirRow {
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    size_bytes: u64,
    newest_mtime: i64,
    cached_at: i64,
}

struct TmpDirUpsertRow {
    path: String,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    size_bytes: u64,
    newest_mtime: i64,
}

struct NonEmptyDirCand {
    path: PathBuf,
    name: String,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    dir_entry_count: Option<u32>,
}

struct TmpDirCache {
    conn: Connection,
}

impl TmpDirCache {
    fn open(state_dir: &Path) -> Option<Self> {
        std::fs::create_dir_all(state_dir).ok()?;
        let db_path = state_dir.join("tmp_cache.sqlite");
        let conn = Connection::open(db_path).ok()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 3000;
             CREATE TABLE IF NOT EXISTS tmp_dir_sizes (
                 path TEXT PRIMARY KEY,
                 dev INTEGER NOT NULL,
                 top_mtime INTEGER NOT NULL,
                 top_ctime INTEGER NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 newest_mtime INTEGER NOT NULL,
                 cached_at INTEGER NOT NULL
             );",
        )
        .ok()?;
        Some(Self { conn })
    }

    /// Load all non-expired cached rows (`0 <= now_ts - cached_at <= 24h`) in ONE single read query.
    fn load_valid(&self, now_ts: i64) -> HashMap<String, CachedTmpDirRow> {
        let min_cached_at = now_ts.saturating_sub(TMP_CACHE_TTL_SECS);
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT path, dev, top_mtime, top_ctime, size_bytes, newest_mtime, cached_at
             FROM tmp_dir_sizes
             WHERE cached_at >= ?1 AND cached_at <= ?2",
        ) else {
            return HashMap::new();
        };
        let Ok(rows) = stmt.query_map(params![min_cached_at, now_ts], |r| {
            let path: String = r.get(0)?;
            let dev = r.get::<_, i64>(1)? as u64;
            let top_mtime: i64 = r.get(2)?;
            let top_ctime: i64 = r.get(3)?;
            let size_bytes = r.get::<_, i64>(4)?.max(0) as u64;
            let newest_mtime: i64 = r.get(5)?;
            let cached_at: i64 = r.get(6)?;
            Ok((
                path,
                CachedTmpDirRow {
                    dev,
                    top_mtime,
                    top_ctime,
                    size_bytes,
                    newest_mtime,
                    cached_at,
                },
            ))
        }) else {
            return HashMap::new();
        };
        let mut map = HashMap::new();
        for row in rows.flatten() {
            map.insert(row.0, row.1);
        }
        map
    }

    /// Batch-upsert all newly measured dirs and prune rows older than 7 days in ONE transaction.
    fn upsert_batch_and_prune(&mut self, rows: &[TmpDirUpsertRow], now_ts: i64) {
        let prune_cutoff = now_ts.saturating_sub(TMP_CACHE_PRUNE_SECS);
        if rows.is_empty() {
            let _ = self.conn.execute(
                "DELETE FROM tmp_dir_sizes WHERE cached_at < ?1",
                params![prune_cutoff],
            );
            return;
        }
        let Ok(tx) = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        if let Ok(mut stmt) = tx.prepare_cached(
            "INSERT INTO tmp_dir_sizes (
                 path, dev, top_mtime, top_ctime, size_bytes, newest_mtime, cached_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(path) DO UPDATE SET
                 dev = excluded.dev,
                 top_mtime = excluded.top_mtime,
                 top_ctime = excluded.top_ctime,
                 size_bytes = excluded.size_bytes,
                 newest_mtime = excluded.newest_mtime,
                 cached_at = excluded.cached_at",
        ) {
            for r in rows {
                let _ = stmt.execute(params![
                    &r.path,
                    r.dev as i64,
                    r.top_mtime,
                    r.top_ctime,
                    r.size_bytes as i64,
                    r.newest_mtime,
                    now_ts,
                ]);
            }
        }
        let _ = tx.execute(
            "DELETE FROM tmp_dir_sizes WHERE cached_at < ?1",
            params![prune_cutoff],
        );
        let _ = tx.commit();
    }
}

fn is_tmp_cache_hit(
    row: &CachedTmpDirRow,
    cand: &NonEmptyDirCand,
    now_ts: i64,
    min_bytes: u64,
) -> bool {
    if row.dev != cand.dev || row.top_mtime != cand.top_mtime || row.top_ctime != cand.top_ctime {
        return false;
    }
    let Some(cache_age) = now_ts.checked_sub(row.cached_at) else {
        return false;
    };
    if !(0..=TMP_CACHE_TTL_SECS).contains(&cache_age) {
        return false;
    }
    let Some(idle_secs) = now_ts.checked_sub(row.newest_mtime) else {
        return false;
    };
    if idle_secs < TMP_CACHE_STABLE_SECS {
        return false;
    }
    // Cache hit directly for `< min_bytes` dirs (all 75k-200k tiny temp dirs);
    // re-verify `>= min_bytes` dirs live if idle < 24h!
    if row.size_bytes >= min_bytes && idle_secs < TMP_CACHE_LARGE_REVERIFY_IDLE_SECS {
        return false;
    }
    true
}

/// Super-fast 1-level macOS helper for small leaf temp dirs (`dir_entry_count <= Some(8)`):
/// calls `fast_list_dir_entries` ONCE; if all children are regular files on `expected_dev`
/// (no subdirs, no symlinks, no mountpoints), sums sizes & max mtime in ~1 syscall with zero
/// `jwalk`/`BTreeMap`/`HashMap` allocations. Returns `None` to fall back to `measure_directory_serial`.
#[cfg(target_os = "macos")]
fn measure_tmp_dir_fast_leaf(
    path: &Path,
    expected_dev: u64,
    root_mtime: i64,
    dir_entry_count: Option<u32>,
) -> Option<(u64, i64)> {
    let count = dir_entry_count?;
    if count == 0 || count > 8 {
        return None;
    }
    let entries = crate::fs::fast_list_dir_entries(path).ok()?;
    let mut total_bytes = 0u64;
    let mut newest_mtime = root_mtime;
    for e in entries {
        if e.is_mountpoint {
            return None;
        }
        match e.file_type {
            crate::fs::FastFileType::File => {
                let dev = e.dev?;
                if dev != expected_dev {
                    return None;
                }
                let len = e.data_length?;
                let alloc = e.alloc_size.unwrap_or(0);
                let b = if alloc > 0 && alloc < len { alloc } else { len };
                total_bytes = total_bytes.saturating_add(b);
                if e.mtime_secs > newest_mtime {
                    newest_mtime = e.mtime_secs;
                }
            }
            _ => return None,
        }
    }
    Some((total_bytes, newest_mtime))
}

fn measure_non_empty_tmp_dir(cand: NonEmptyDirCand) -> Option<(NonEmptyDirCand, u64, i64)> {
    #[cfg(target_os = "macos")]
    if let Some((size_bytes, newest_mtime)) =
        measure_tmp_dir_fast_leaf(&cand.path, cand.dev, cand.top_mtime, cand.dir_entry_count)
    {
        return Some((cand, size_bytes, newest_mtime));
    }

    let stats = measure_directory_serial(&cand.path, cand.dev).ok()?;
    Some((cand, stats.total_bytes, stats.newest_mtime_secs))
}

pub fn collect(
    cfg: &TmpScratchCollectorConfig,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_state_dir(cfg, None, now, t3_snap, proc_snap, next_id)
}

pub fn collect_with_state_dir(
    cfg: &TmpScratchCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    t3_snap: &T3Snapshot,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    let my_uid = unsafe { libc::geteuid() };
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let now_ts = now.timestamp();
    let excludes = match build_exclude_globs(&cfg.exclude) {
        Ok(g) => g,
        Err(err) => {
            return CollectorReport {
                name: "tmp_scratch".into(),
                enabled: true,
                ok: false,
                detail: format!("invalid exclude glob: {}", err),
                total_bytes: 0,
                reclaimable_bytes: 0,
                items: Vec::new(),
            };
        }
    };

    let mut dirs_to_scan: Vec<PathBuf> = cfg.dirs.clone();
    if cfg.include_user_tmpdir
        && let Some(user_tmp) = detect_macos_user_tmpdir()
    {
        dirs_to_scan.push(user_tmp);
    }

    let mut tmp_cache = state_dir.and_then(TmpDirCache::open);
    let mut cached_map: Option<HashMap<String, CachedTmpDirRow>> = None;
    let mut all_upserts: Vec<TmpDirUpsertRow> = Vec::new();
    let mut dir_cache_hits = 0usize;
    let mut dir_measured = 0usize;

    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
    let mut items = Vec::new();
    let mut scanned_dirs = 0usize;

    for dir in &dirs_to_scan {
        let Ok(base_meta) = std::fs::symlink_metadata(dir) else {
            continue;
        };
        // /tmp on macOS is a symlink to /private/tmp; resolve top-level dir cleanly.
        let resolved_dir = if base_meta.file_type().is_symlink() {
            match std::fs::canonicalize(dir) {
                Ok(c) => c,
                Err(_) => continue,
            }
        } else {
            match std::fs::canonicalize(dir) {
                Ok(c) => c,
                Err(_) => dir.clone(),
            }
        };
        if !seen_canonical.insert(resolved_dir.clone()) {
            continue;
        }
        let Ok(dir_meta) = std::fs::symlink_metadata(&resolved_dir) else {
            continue;
        };
        if !dir_meta.is_dir() {
            continue;
        }
        let expected_dev = dir_meta.dev();

        let mut tiny_idle_count = 0usize;
        let mut tiny_idle_bytes = 0u64;

        let mut record_entry = |p: PathBuf,
                                name: String,
                                is_dir: bool,
                                size_bytes: u64,
                                newest_mtime: i64| {
            if size_bytes < min_bytes {
                let age_h = ((now_ts - newest_mtime).max(0) as f64) / 3600.0;
                if age_h >= cfg.idle_hours as f64 {
                    tiny_idle_count += 1;
                    tiny_idle_bytes = tiny_idle_bytes.saturating_add(size_bytes.max(4096));
                }
                return;
            }

            let idle_hours = ((now_ts - newest_mtime).max(0) as f64) / 3600.0;
            let mut blocks = Vec::new();
            if idle_hours < cfg.idle_hours as f64 {
                blocks.push(format!(
                    "idle {:.1}h < required {}h",
                    idle_hours, cfg.idle_hours
                ));
            }
            let pv = proc_snap.check_path(&p);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {}", pv.reason));
            }
            let tv = t3_snap.check_path(&p, false);
            if tv.state != ActivityState::Idle {
                blocks.push(format!("t3_code: {}", tv.reason));
            }

            let eligible = blocks.is_empty();
            items.push(CollectorItem {
                id: String::new(),
                collector: "tmp_scratch".into(),
                kind: if is_dir {
                    "tmp_dir".into()
                } else {
                    "tmp_file".into()
                },
                label: format!(
                    "{}/{}",
                    short_tmp_prefix(dir),
                    sanitize_basename(Path::new(&name))
                ),
                path: Some(p.clone()),
                size_bytes,
                reclaimable_bytes: size_bytes,
                idle_hours: Some(idle_hours),
                eligible,
                action: cfg.action,
                prune_op: CollectorPruneOp::RemoveDirChecked {
                    path: p,
                    expected_dev,
                },
                block_reasons: blocks,
            });
        };

        let mut non_empty_dirs: Vec<NonEmptyDirCand> = Vec::new();

        // Step 1-3: On macOS, prefer `getattrlistbulk(2)` to enumerate thousands of `$TMPDIR`
        // entries in bulk with zero per-entry `lstat()` and zero `open()`/`readdir()` on empty dirs.
        // Automatically falls back to `std::fs::read_dir` on any error or non-macOS OS.
        #[allow(unused_mut)]
        let mut used_fast_bulk = false;
        #[cfg(target_os = "macos")]
        {
            if let Ok(fast_entries) = crate::fs::fast_list_dir_entries(&resolved_dir) {
                used_fast_bulk = true;
                scanned_dirs += 1;
                let mut raw_non_empty: Vec<(PathBuf, String, Option<u32>)> = Vec::new();

                for entry in fast_entries {
                    let is_dir = match entry.file_type {
                        crate::fs::FastFileType::Dir => true,
                        crate::fs::FastFileType::File => false,
                        _ => continue,
                    };
                    if excludes.is_match(&entry.name) {
                        continue;
                    }
                    let p = resolved_dir.join(&entry.name);
                    if is_hard_denied_path(&p) || entry.is_mountpoint {
                        continue;
                    }
                    // HARD INVARIANT: strictly inspect ONLY entries owned by the unprivileged wsgc user.
                    if entry.uid != my_uid {
                        continue;
                    }
                    // Verify filesystem boundary without extra syscall when ATTR_CMN_DEVID was returned.
                    if let Some(dev) = entry.dev {
                        if dev != expected_dev {
                            continue;
                        }
                    } else if !is_dir || entry.dir_entry_count == Some(0) {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                            continue;
                        }
                    }

                    if is_dir {
                        // APFS `ATTR_DIR_ENTRYCOUNT == 0` identifies empty dirs directly from
                        // the bulk syscall: zero open(), zero lstat(), zero readdir()!
                        if entry.dir_entry_count == Some(0) {
                            record_entry(p, entry.name, true, 0, entry.mtime_secs);
                        } else {
                            raw_non_empty.push((p, entry.name, entry.dir_entry_count));
                        }
                    } else if let Some(len) = entry.data_length {
                        let alloc = entry.alloc_size.unwrap_or(0);
                        let b = if alloc > 0 && alloc < len { alloc } else { len };
                        record_entry(p, entry.name, false, b, entry.mtime_secs);
                    } else {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        let alloc = meta.blocks().saturating_mul(512);
                        let b = if alloc > 0 && alloc < meta.len() {
                            alloc
                        } else {
                            meta.len()
                        };
                        record_entry(p, entry.name, false, b, meta.mtime());
                    }
                }

                // Resolve (top_mtime, top_ctime) for non-empty dirs (in parallel when large).
                let stat_non_empty =
                    |(p, name, dir_entry_count): (PathBuf, String, Option<u32>)| -> Option<NonEmptyDirCand> {
                        let meta = std::fs::symlink_metadata(&p).ok()?;
                        if meta.file_type().is_symlink()
                            || !meta.is_dir()
                            || meta.dev() != expected_dev
                            || meta.uid() != my_uid
                        {
                            return None;
                        }
                        Some(NonEmptyDirCand {
                            path: p,
                            name,
                            dev: expected_dev,
                            top_mtime: meta.mtime(),
                            top_ctime: meta.ctime(),
                            dir_entry_count,
                        })
                    };
                non_empty_dirs = if raw_non_empty.len() > 32 {
                    raw_non_empty
                        .into_par_iter()
                        .filter_map(stat_non_empty)
                        .collect()
                } else {
                    raw_non_empty
                        .into_iter()
                        .filter_map(stat_non_empty)
                        .collect()
                };
            }
        }

        if !used_fast_bulk {
            let Ok(entries) = std::fs::read_dir(&resolved_dir) else {
                continue;
            };
            scanned_dirs += 1;

            let mut raw_entries: Vec<(PathBuf, String, bool)> = Vec::new();
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if excludes.is_match(&name) || is_hard_denied_path(&p) {
                    continue;
                }
                raw_entries.push((p, name, ft.is_dir()));
            }

            let stat_entry = |(p, name, is_dir): (PathBuf, String, bool)| -> Option<(PathBuf, String, bool, std::fs::Metadata)> {
                let meta = std::fs::symlink_metadata(&p).ok()?;
                if meta.file_type().is_symlink()
                    || meta.dev() != expected_dev
                    || meta.uid() != my_uid
                {
                    return None;
                }
                Some((p, name, is_dir, meta))
            };

            let stated: Vec<(PathBuf, String, bool, std::fs::Metadata)> = if raw_entries.len() > 64 {
                raw_entries.into_par_iter().filter_map(stat_entry).collect()
            } else {
                raw_entries.into_iter().filter_map(stat_entry).collect()
            };

            for (p, name, is_dir, meta) in stated {
                if is_dir {
                    if cfg!(target_os = "macos") && meta.nlink() == 2 && meta.len() <= 64 {
                        record_entry(p, name, true, 0, meta.mtime());
                    } else {
                        non_empty_dirs.push(NonEmptyDirCand {
                            path: p,
                            name,
                            dev: expected_dev,
                            top_mtime: meta.mtime(),
                            top_ctime: meta.ctime(),
                            dir_entry_count: None,
                        });
                    }
                } else {
                    let alloc = meta.blocks().saturating_mul(512);
                    let b = if alloc > 0 && alloc < meta.len() {
                        alloc
                    } else {
                        meta.len()
                    };
                    record_entry(p, name, false, b, meta.mtime());
                }
            }
        }

        // Step 4: Batch SQLite cache lookup for all non-empty candidate dirs.
        if !non_empty_dirs.is_empty() {
            if cached_map.is_none()
                && let Some(ref cache) = tmp_cache
            {
                cached_map = Some(cache.load_valid(now_ts));
            }

            let mut cache_misses: Vec<NonEmptyDirCand> = Vec::new();
            for cand in non_empty_dirs {
                if let Some(map) = cached_map.as_ref()
                    && let Some(path_str) = cand.path.to_str()
                    && let Some(row) = map.get(path_str)
                    && is_tmp_cache_hit(row, &cand, now_ts, min_bytes)
                {
                    dir_cache_hits += 1;
                    record_entry(cand.path, cand.name, true, row.size_bytes, row.newest_mtime);
                } else {
                    cache_misses.push(cand);
                }
            }

            // Step 5: Measure all cache-missed non-empty dirs IN PARALLEL via Rayon.
            let measured: Vec<(NonEmptyDirCand, u64, i64)> = if cache_misses.len() > 1 {
                cache_misses
                    .into_par_iter()
                    .filter_map(measure_non_empty_tmp_dir)
                    .collect()
            } else {
                cache_misses
                    .into_iter()
                    .filter_map(measure_non_empty_tmp_dir)
                    .collect()
            };

            for (cand, size_bytes, newest_mtime) in measured {
                dir_measured += 1;
                if tmp_cache.is_some()
                    && let Some(path_str) = cand.path.to_str()
                {
                    all_upserts.push(TmpDirUpsertRow {
                        path: path_str.to_string(),
                        dev: cand.dev,
                        top_mtime: cand.top_mtime,
                        top_ctime: cand.top_ctime,
                        size_bytes,
                        newest_mtime,
                    });
                }
                record_entry(cand.path, cand.name, true, size_bytes, newest_mtime);
            }
        }

        // Surface inode-bomb temp directories (e.g. >10k stale `.tmp*` dirs in macOS $TMPDIR).
        if tiny_idle_count >= 10_000 {
            items.push(CollectorItem {
                id: String::new(),
                collector: "tmp_scratch".into(),
                kind: "tmp_inode_bloat".into(),
                label: format!(
                    "{}: {} stale small entries (>{}h idle, inode bloat)",
                    short_tmp_prefix(dir),
                    tiny_idle_count,
                    cfg.idle_hours
                ),
                path: Some(resolved_dir.clone()),
                size_bytes: tiny_idle_bytes,
                reclaimable_bytes: tiny_idle_bytes,
                idle_hours: Some(cfg.idle_hours as f64),
                eligible: false,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: bulk inode bloat; prune aged temp entries carefully".into(),
                ],
            });
        }
    }

    // Step 6: Batch-upsert all newly measured dirs in ONE transaction and prune >7d stale rows.
    if let Some(ref mut cache) = tmp_cache {
        cache.upsert_batch_and_prune(&all_upserts, now_ts);
    }

    // Step 7: Deterministic sort and ID assignment.
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.label.cmp(&b.label))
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
        name: "tmp_scratch".into(),
        enabled: true,
        ok: true,
        detail: format!(
            "scanned {} tmp dir(s), {} user-owned item(s) >={} MiB (dir_cache_hits={}, dir_measured={})",
            scanned_dirs,
            items.len(),
            cfg.min_size_mib,
            dir_cache_hits,
            dir_measured,
        ),
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

fn detect_macos_user_tmpdir() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    if let Ok(env_tmp) = std::env::var("TMPDIR") {
        let p = PathBuf::from(env_tmp.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(out) = run_cmd_with_timeout(
        "/usr/bin/getconf",
        &["DARWIN_USER_TEMP_DIR"],
        Duration::from_secs(5),
    ) && out.success
    {
        let p = PathBuf::from(out.stdout.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn short_tmp_prefix(dir: &Path) -> String {
    let s = dir.to_string_lossy();
    if s.contains("/var/folders/") {
        "$TMPDIR".to_string()
    } else {
        s.trim_end_matches('/').to_string()
    }
}

fn build_exclude_globs(extra: &[String]) -> std::result::Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for pat in BUILTIN_TMP_EXCLUDES {
        b.add(Glob::new(pat).map_err(|e| e.to_string())?);
    }
    for pat in extra {
        b.add(Glob::new(pat).map_err(|e| e.to_string())?);
    }
    b.build().map_err(|e| e.to_string())
}

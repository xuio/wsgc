use crate::collectors::file_index::SharedFileIndex;
use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::{CollectorAction, Policy, SqliteBloatCollectorConfig};
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{DirSizeCache, is_hard_denied_path, sanitize_basename};
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// TTL (6 hours) for root SQLite discovery cache when kernel `FsChangeDelta` confirms a clean subtree.
const ROOT_CACHE_CLEAN_TTL_SECS: i64 = 6 * 3_600;

/// TTL (15 minutes) for root SQLite discovery cache validated by `(dev, top_mtime, top_ctime)`.
const ROOT_CACHE_COLD_TTL_SECS: i64 = 900;

/// TTL (30 days) for per-DB inspection cache (revalidated live against `(db_mtime, db_size, wal_mtime, wal_size)`).
const INSPECT_CACHE_TTL_SECS: i64 = 30 * 86_400;

/// SQLite 3 database header magic bytes (first 16 bytes of every valid SQLite 3 file).
const SQLITE3_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Target SQLite file extensions (matched case-insensitively without leading dot).
const SQLITE_EXTENSIONS: &[&str] = &["sqlite", "sqlite3", "db"];

/// Directory names skipped during SQLite file discovery.
const SKIP_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    ".wsgc-quarantine",
    ".Trash",
    ".Spotlight-V100",
    ".fseventsd",
    "__pycache__",
    ".cargo",
    ".rustup",
    "CoreSimulator",
    "DerivedData",
    "Photos Library.photoslibrary",
];

/// macOS TCC-protected directories under `~/Library` skipped when scanning broad home zones.
const SKIP_MACOS_LIBRARY_SUBDIRS: &[&str] = &[
    "Mail",
    "Messages",
    "Calendars",
    "Contacts",
    "Photos",
    "Safari",
    "Cookies",
    "HomeKit",
    "IdentityServices",
    "PersonalizationPortrait",
    "Suggestions",
    "CloudStorage",
];

/// Default standard application data roots scanned when `cfg.dirs` is empty.
const DEFAULT_SQLITE_DATA_DIRS: &[&str] = &[
    "~/.local/share",
    "~/.config",
    "~/Library/Application Support",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SqliteCandMeta {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedSqliteRoot {
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    min_db_mib: u64,
    max_depth: usize,
    dbs: Vec<SqliteCandMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedSqliteInspect {
    db_mtime: i64,
    db_size: u64,
    wal_mtime: i64,
    wal_size: u64,
    is_sqlite: bool,
    page_size: u64,
    page_count: u64,
    freelist_count: u64,
}

/// Strictly read-only fleet-wide SQLite `VACUUM` / WAL bloat scanner.
///
/// SECURITY INVARIANT:
/// - ALWAYS emits `eligible = false`, `CollectorAction::Report`, `CollectorPruneOp::None`,
///   `reclaimable_bytes = 0`.
/// - Opens candidate DBs strictly read-only (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`)
///   with `PRAGMA query_only = ON; PRAGMA busy_timeout = 100;` ONLY after verifying the
///   16-byte `"SQLite format 3\0"` magic header via `O_NOFOLLOW`.
/// - Explicitly excludes `~/.t3/userdata/statev2.sqlite` (and `policy.t3.db_path`) so
///   `ai_sessions` / T3 state is never double-counted or contended.
pub fn collect(policy: &Policy, now: DateTime<Utc>, next_id: &mut usize) -> CollectorReport {
    collect_with_delta(policy, now, None, None, next_id)
}

/// Same as `collect`, leveraging `DirSizeCache` KV cache and kernel `FsChangeDelta`
/// (`FSEvents` / `fanotify`) so warm scans complete in `<1 ms` with ZERO SQLite opens.
pub fn collect_with_delta(
    policy: &Policy,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index(policy, now, dir_cache, delta, None, next_id)
}

/// Same as `collect_with_delta`, consuming a pre-built `SharedFileIndex` to eliminate
/// redundant directory walks across `dedup`, `ml_models`, `sqlite_bloat`, and `redundant_archives`.
pub fn collect_with_index(
    policy: &Policy,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    shared_index: Option<&SharedFileIndex>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index_in_home(policy, None, now, dir_cache, delta, shared_index, next_id)
}

/// Hermetic variant resolving `~/` roots relative to `home_override` (for deterministic tests).
pub fn collect_with_delta_in_home(
    policy: &Policy,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_index_in_home(policy, home_override, now, dir_cache, delta, None, next_id)
}

/// Hermetic variant of `collect_with_index` resolving `~/` roots relative to `home_override`.
pub fn collect_with_index_in_home(
    policy: &Policy,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    shared_index: Option<&SharedFileIndex>,
    next_id: &mut usize,
) -> CollectorReport {
    let cfg = &policy.collectors.sqlite_bloat;
    let now_ts = now.timestamp();
    let min_db_bytes = cfg.min_db_mib.saturating_mul(1024 * 1024);
    let min_reclaim_bytes = cfg.min_reclaim_mib.saturating_mul(1024 * 1024);

    let excluded_t3_paths = build_excluded_t3_paths(policy, home_override);
    let scan_roots = derive_scan_roots(policy, cfg, home_override);

    let mut root_cache_hits = 0usize;
    let mut root_walked = 0usize;
    let mut all_cands: Vec<SqliteCandMeta> = Vec::new();

    for root in &scan_roots {
        if let Some(idx) = shared_index
            && let Some(indexed) = idx.sqlite_files_for_root(root, min_db_bytes, cfg.max_depth)
        {
            root_cache_hits += 1;
            all_cands.extend(indexed.into_iter().map(|f| SqliteCandMeta {
                path: f.path,
                dev: f.dev,
                ino: f.ino,
                size: f.size,
                mtime: f.mtime,
            }));
            continue;
        }
        let (dbs, hit) = scan_or_load_root(
            root,
            cfg,
            min_db_bytes,
            now_ts,
            dir_cache,
            delta,
            home_override,
            &excluded_t3_paths,
        );
        if hit {
            root_cache_hits += 1;
        } else {
            root_walked += 1;
        }
        all_cands.extend(dbs);
    }

    // Deduplicate candidate DBs across overlapping roots by `(dev, ino)`.
    all_cands.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut deduped: Vec<SqliteCandMeta> = Vec::with_capacity(all_cands.len());
    for c in all_cands {
        if is_excluded_t3_db(&c.path, &excluded_t3_paths) {
            continue;
        }
        if seen_inodes.insert((c.dev, c.ino)) {
            deduped.push(c);
        }
    }

    let mut inspect_cache_hits = 0usize;
    let mut sqlite_opened = 0usize;
    let mut non_sqlite_skipped = 0usize;
    let mut items: Vec<CollectorItem> = Vec::new();

    for cand in &deduped {
        // Re-check live metadata of the DB and its companion `-wal` file (~2µs) so
        // per-DB cache validation always reflects fresh mtime/size while avoiding any SQLite open!
        let Ok(db_meta) = std::fs::symlink_metadata(&cand.path) else {
            continue;
        };
        if !db_meta.is_file() || db_meta.file_type().is_symlink() {
            continue;
        }
        let db_size = db_meta.len();
        if db_size < min_db_bytes {
            continue;
        }
        let db_mtime = db_meta.mtime();

        let wal_path = companion_wal_path(&cand.path);
        let (wal_size, wal_mtime) = std::fs::symlink_metadata(&wal_path)
            .ok()
            .filter(|m| m.is_file() && !m.file_type().is_symlink())
            .map(|m| (m.len(), m.mtime()))
            .unwrap_or((0, 0));

        let Some((inspected, hit)) = inspect_sqlite_cached(
            &cand.path,
            db_mtime,
            db_size,
            wal_mtime,
            wal_size,
            now_ts,
            dir_cache,
        ) else {
            continue;
        };
        if hit {
            inspect_cache_hits += 1;
        } else if inspected.is_sqlite {
            sqlite_opened += 1;
        } else {
            non_sqlite_skipped += 1;
        }

        if !inspected.is_sqlite {
            continue;
        }

        let freelist_bytes = inspected
            .freelist_count
            .saturating_mul(inspected.page_size);
        let reclaim_est = freelist_bytes.saturating_add(wal_size);
        if reclaim_est < min_reclaim_bytes {
            continue;
        }

        let total_db_bytes = db_size.saturating_add(wal_size);
        let newest_mtime = db_mtime.max(wal_mtime);
        let idle_hours = ((now_ts - newest_mtime).max(0) as f64) / 3600.0;

        let label = format!(
            "SQLite bloat: {} (db {}, freelist {}, wal {}, ~{} reclaimable via offline VACUUM)",
            sanitize_basename(&cand.path),
            format_bytes(db_size),
            format_bytes(freelist_bytes),
            format_bytes(wal_size),
            format_bytes(reclaim_est)
        );
        let block_reason = format!(
            "report-only: close owning application and run `sqlite3 '{}' 'VACUUM;'` offline to reclaim ~{} (freelist {} across {} pages + WAL {})",
            cand.path.display(),
            format_bytes(reclaim_est),
            format_bytes(freelist_bytes),
            inspected.freelist_count,
            format_bytes(wal_size)
        );

        items.push(CollectorItem {
            id: String::new(),
            collector: "sqlite_bloat".into(),
            kind: "sqlite_vacuum_bloat".into(),
            label,
            path: Some(cand.path.clone()),
            size_bytes: total_db_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![block_reason],
        });
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    for item in &mut items {
        item.id = next_collector_id(next_id);
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let detail = format!(
        "candidates={}, bloated={}, roots={} (cache_hits={}, walked={}), inspect_hits={}, opened={}, non_sqlite_skipped={}",
        deduped.len(),
        items.len(),
        scan_roots.len(),
        root_cache_hits,
        root_walked,
        inspect_cache_hits,
        sqlite_opened,
        non_sqlite_skipped
    );

    CollectorReport {
        name: "sqlite_bloat".into(),
        enabled: true,
        ok: true,
        detail,
        total_bytes,
        reclaimable_bytes: 0,
        items,
    }
}

fn resolve_home_path(raw: &str, home_override: Option<&Path>) -> PathBuf {
    if let Some(home) = home_override {
        if let Some(rest) = raw.strip_prefix("~/") {
            home.join(rest)
        } else if raw == "~" {
            home.to_path_buf()
        } else {
            PathBuf::from(raw)
        }
    } else {
        crate::config::expand_tilde(&PathBuf::from(raw))
    }
}

fn build_excluded_t3_paths(policy: &Policy, home_override: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let default_t3 = resolve_home_path("~/.t3/userdata/statev2.sqlite", home_override);
    if let Ok(canon) = std::fs::canonicalize(&default_t3)
        && canon != default_t3
    {
        out.push(canon);
    }
    out.push(default_t3);

    let policy_t3 = if home_override.is_some() {
        resolve_home_path(&policy.t3.db_path.to_string_lossy(), home_override)
    } else {
        crate::config::expand_tilde(&policy.t3.db_path)
    };
    if let Ok(canon) = std::fs::canonicalize(&policy_t3)
        && canon != policy_t3
    {
        out.push(canon);
    }
    out.push(policy_t3);
    out
}

fn is_excluded_t3_db(path: &Path, excluded_paths: &[PathBuf]) -> bool {
    if excluded_paths.iter().any(|ex| ex == path) {
        return true;
    }
    let lossy = path.to_string_lossy();
    if lossy.ends_with("/.t3/userdata/statev2.sqlite") {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if excluded_paths.iter().any(|ex| ex == &canon) {
            return true;
        }
        if canon
            .to_string_lossy()
            .ends_with("/.t3/userdata/statev2.sqlite")
        {
            return true;
        }
    }
    false
}

pub(crate) fn derive_scan_roots(
    policy: &Policy,
    cfg: &SqliteBloatCollectorConfig,
    home_override: Option<&Path>,
) -> Vec<PathBuf> {
    let mut raw_roots: Vec<PathBuf> = Vec::new();
    if !cfg.dirs.is_empty() {
        for d in &cfg.dirs {
            let expanded = if home_override.is_some() {
                resolve_home_path(&d.to_string_lossy(), home_override)
            } else {
                crate::config::expand_tilde(d)
            };
            raw_roots.push(expanded);
        }
    } else {
        for r in policy.roots.values() {
            raw_roots.push(r.path.clone());
        }
        for z in &policy.radar.zones {
            raw_roots.push(z.path.clone());
        }
        for data_dir in DEFAULT_SQLITE_DATA_DIRS {
            raw_roots.push(resolve_home_path(data_dir, home_override));
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for root in raw_roots {
        let Ok(meta) = std::fs::symlink_metadata(&root) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if is_hard_denied_path(&root) {
            continue;
        }
        let dedup_key = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        if seen.insert(dedup_key) {
            out.push(root);
        }
    }
    out.sort();
    out
}

pub(crate) fn is_sqlite_candidate_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    SQLITE_EXTENSIONS
        .iter()
        .any(|target| ext.eq_ignore_ascii_case(target))
}

fn should_skip_dir(name: &str, dir_path: &Path, library_root: Option<&Path>) -> bool {
    if SKIP_DIR_NAMES.contains(&name) {
        return true;
    }
    if let Some(lib_root) = library_root
        && dir_path.parent() == Some(lib_root)
        && SKIP_MACOS_LIBRARY_SUBDIRS.contains(&name)
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_or_load_root(
    root: &Path,
    cfg: &SqliteBloatCollectorConfig,
    min_db_bytes: u64,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    home_override: Option<&Path>,
    excluded_t3_paths: &[PathBuf],
) -> (Vec<SqliteCandMeta>, bool) {
    let cache_key = format!("sqlite_roots:{}", root.to_string_lossy());
    let subtree_clean =
        delta.is_some_and(|d| d.is_subtree_clean(root) && !d.requires_meta_check_for(root));
    let delta_known_dirty = delta.is_some_and(|d| {
        d.available && !d.is_untracked_subtree(root) && !d.is_subtree_clean(root)
    });

    // Fast path 1: kernel delta proves subtree is clean -> 6h TTL cache with ZERO stat/readdir!
    if subtree_clean
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, ROOT_CACHE_CLEAN_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedSqliteRoot>(&raw)
        && cached.min_db_mib == cfg.min_db_mib
        && cached.max_depth == cfg.max_depth
    {
        return (cached.dbs, true);
    }

    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return (Vec::new(), false);
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return (Vec::new(), false);
    }
    let dev = meta.dev();
    let top_mtime = meta.mtime();
    let top_ctime = meta.ctime();

    // Fast path 2: `(dev, top_mtime, top_ctime)` match within 15m TTL when kernel delta is
    // absent/untracked (never bypass a kernel-confirmed dirty subtree!).
    if !delta_known_dirty
        && let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&cache_key, ROOT_CACHE_COLD_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedSqliteRoot>(&raw)
        && cached.dev == dev
        && cached.top_mtime == top_mtime
        && cached.top_ctime == top_ctime
        && cached.min_db_mib == cfg.min_db_mib
        && cached.max_depth == cfg.max_depth
    {
        return (cached.dbs, true);
    }

    let library_root = resolve_home_path("~/Library", home_override);
    let mut found = Vec::new();
    walk_root_for_sqlite(
        root,
        dev,
        min_db_bytes,
        cfg.max_depth,
        Some(&library_root),
        excluded_t3_paths,
        &mut found,
    );

    if let Some(dc) = dir_cache {
        let payload = CachedSqliteRoot {
            dev,
            top_mtime,
            top_ctime,
            min_db_mib: cfg.min_db_mib,
            max_depth: cfg.max_depth,
            dbs: found.clone(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            dc.put_kv(&cache_key, json, now_ts);
        }
    }

    (found, false)
}

fn walk_root_for_sqlite(
    root: &Path,
    expected_dev: u64,
    min_db_bytes: u64,
    max_depth: usize,
    library_root: Option<&Path>,
    excluded_t3_paths: &[PathBuf],
    out: &mut Vec<SqliteCandMeta>,
) {
    if max_depth == 0 {
        return;
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let child_depth = depth + 1;
        let can_descend = child_depth < max_depth;

        #[allow(unused_mut)]
        let mut used_fast_bulk = false;

        #[cfg(target_os = "macos")]
        {
            match crate::fs::fast_list_dir_entries(&dir) {
                Ok(entries) => {
                    used_fast_bulk = true;
                    for entry in entries {
                        if entry.is_mountpoint {
                            continue;
                        }
                        if let Some(d) = entry.dev
                            && d != expected_dev
                        {
                            continue;
                        }
                        match entry.file_type {
                            crate::fs::FastFileType::File => {
                                if !is_sqlite_candidate_name(&entry.name) {
                                    continue;
                                }
                                if let Some(len) = entry.data_length
                                    && len < min_db_bytes
                                {
                                    continue;
                                }
                                let p = dir.join(&entry.name);
                                if is_hard_denied_path(&p)
                                    || is_excluded_t3_db(&p, excluded_t3_paths)
                                {
                                    continue;
                                }
                                if let Some(cand) =
                                    inspect_candidate_meta(p, expected_dev, min_db_bytes)
                                {
                                    out.push(cand);
                                }
                            }
                            crate::fs::FastFileType::Dir => {
                                if !can_descend || entry.dir_entry_count == Some(0) {
                                    continue;
                                }
                                let p = dir.join(&entry.name);
                                if is_hard_denied_path(&p)
                                    || should_skip_dir(&entry.name, &p, library_root)
                                {
                                    continue;
                                }
                                if entry.dev.is_none() {
                                    let Ok(dm) = std::fs::symlink_metadata(&p) else {
                                        continue;
                                    };
                                    if !dm.is_dir()
                                        || dm.file_type().is_symlink()
                                        || dm.dev() != expected_dev
                                    {
                                        continue;
                                    }
                                }
                                stack.push((p, child_depth));
                            }
                            _ => {}
                        }
                    }
                }
                Err(err) => {
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::EACCES | libc::ENOENT | libc::ENOTDIR)
                    ) {
                        continue;
                    }
                    let Ok(dm) = std::fs::symlink_metadata(&dir) else {
                        continue;
                    };
                    if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                        continue;
                    }
                }
            }
        }

        if !used_fast_bulk {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let p = entry.path();
                if ft.is_file() {
                    if !is_sqlite_candidate_name(&name)
                        || is_hard_denied_path(&p)
                        || is_excluded_t3_db(&p, excluded_t3_paths)
                    {
                        continue;
                    }
                    if let Some(cand) = inspect_candidate_meta(p, expected_dev, min_db_bytes) {
                        out.push(cand);
                    }
                } else if ft.is_dir() {
                    if !can_descend
                        || is_hard_denied_path(&p)
                        || should_skip_dir(&name, &p, library_root)
                    {
                        continue;
                    }
                    let Ok(dm) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if !dm.is_dir() || dm.file_type().is_symlink() || dm.dev() != expected_dev {
                        continue;
                    }
                    stack.push((p, child_depth));
                }
            }
        }
    }
}

fn inspect_candidate_meta(
    path: PathBuf,
    expected_dev: u64,
    min_db_bytes: u64,
) -> Option<SqliteCandMeta> {
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.dev() != expected_dev {
        return None;
    }
    let size = meta.len();
    if size < min_db_bytes {
        return None;
    }
    Some(SqliteCandMeta {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
        size,
        mtime: meta.mtime(),
    })
}

fn companion_wal_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

/// Peek the first 16 bytes with `O_NOFOLLOW` to verify `"SQLite format 3\0"` BEFORE invoking
/// `rusqlite`, skipping non-SQLite `.db` files (BerkeleyDB, LMDB, Xcode `build.db`, etc.) in ~5µs.
fn has_sqlite3_magic(path: &Path) -> std::io::Result<bool> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut hdr = [0u8; 16];
    match f.read_exact(&mut hdr) {
        Ok(()) => Ok(&hdr == SQLITE3_HEADER_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn inspect_sqlite_cached(
    path: &Path,
    db_mtime: i64,
    db_size: u64,
    wal_mtime: i64,
    wal_size: u64,
    now_ts: i64,
    dir_cache: Option<&DirSizeCache>,
) -> Option<(CachedSqliteInspect, bool)> {
    let key = format!("sqlite_inspect:{}", path.to_string_lossy());
    if let Some(dc) = dir_cache
        && let Some(raw) = dc.get_kv(&key, INSPECT_CACHE_TTL_SECS, now_ts)
        && let Ok(cached) = serde_json::from_str::<CachedSqliteInspect>(&raw)
        && cached.db_mtime == db_mtime
        && cached.db_size == db_size
        && cached.wal_mtime == wal_mtime
        && cached.wal_size == wal_size
    {
        return Some((cached, true));
    }

    let is_magic = has_sqlite3_magic(path).ok()?;
    let inspected = if !is_magic {
        CachedSqliteInspect {
            db_mtime,
            db_size,
            wal_mtime,
            wal_size,
            is_sqlite: false,
            page_size: 0,
            page_count: 0,
            freelist_count: 0,
        }
    } else {
        let (page_size, page_count, freelist_count) = query_sqlite_page_stats(path)?;
        CachedSqliteInspect {
            db_mtime,
            db_size,
            wal_mtime,
            wal_size,
            is_sqlite: true,
            page_size,
            page_count,
            freelist_count,
        }
    };

    if let Some(dc) = dir_cache
        && let Ok(json) = serde_json::to_string(&inspected)
    {
        dc.put_kv(&key, json, now_ts);
    }

    Some((inspected, false))
}

fn query_sqlite_page_stats(path: &Path) -> Option<(u64, u64, u64)> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 100;")
        .ok()?;
    let page_size: i64 = conn
        .query_row("PRAGMA page_size;", [], |r| r.get(0))
        .ok()?;
    let page_count: i64 = conn
        .query_row("PRAGMA page_count;", [], |r| r.get(0))
        .ok()?;
    let freelist_count: i64 = conn
        .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
        .ok()?;
    Some((
        page_size.max(0) as u64,
        page_count.max(0) as u64,
        freelist_count.max(0) as u64,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CollectorsConfig, Mode, QuarantineConfig, RadarConfig, T3Config};
    use std::collections::BTreeMap;

    fn test_policy(state_dir: PathBuf, dirs: Vec<PathBuf>, t3_db: PathBuf) -> Policy {
        let mut collectors = CollectorsConfig::default();
        collectors.sqlite_bloat.enabled = true;
        collectors.sqlite_bloat.min_db_mib = 1;
        collectors.sqlite_bloat.min_reclaim_mib = 1;
        collectors.sqlite_bloat.max_depth = 4;
        collectors.sqlite_bloat.dirs = dirs;
        Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir,
            t3: T3Config {
                enabled: false,
                db_path: t3_db,
                ..Default::default()
            },
            quarantine: QuarantineConfig::default(),
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors,
            radar: RadarConfig::default(),
            provenance: Default::default(),
            unknown_large_mib: 512,
        }
    }

    fn create_bloated_sqlite_db(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA auto_vacuum = NONE;
             CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        let payload = vec![0x5Au8; 4000];
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut stmt = tx
                .prepare("INSERT INTO blobs (data) VALUES (?1)")
                .unwrap();
            for _ in 0..450 {
                stmt.execute([payload.as_slice()]).unwrap();
            }
        }
        tx.commit().unwrap();
        // Delete most rows without VACUUM -> large freelist (> 1.4 MiB) in main DB file.
        conn.execute("DELETE FROM blobs WHERE id > 50", []).unwrap();
        // Enable WAL and append uncheckpointed writes while keeping connection open so
        // a real companion `-wal` file stays present on disk during read-only inspection!
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;",
        )
        .unwrap();
        let tx2 = conn.unchecked_transaction().unwrap();
        {
            let mut stmt = tx2
                .prepare("INSERT INTO blobs (data) VALUES (?1)")
                .unwrap();
            for _ in 0..64 {
                stmt.execute([payload.as_slice()]).unwrap();
            }
        }
        tx2.commit().unwrap();
        conn
    }

    #[test]
    fn sqlite_bloat_detects_freelist_and_wal_skips_non_sqlite_and_t3_and_caches_warm_scans() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let app_dir = home.join(".local/share/myapp");
        let t3_dir = home.join(".t3/userdata");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&t3_dir).unwrap();

        // 1. Real bloated SQLite DB with freelist + active companion `-wal`
        let bloated_db = app_dir.join("history.sqlite");
        let _live_conn = create_bloated_sqlite_db(&bloated_db);
        let wal_path = companion_wal_path(&bloated_db);
        assert!(wal_path.is_file(), "expected companion -wal file to exist");
        let wal_len = std::fs::metadata(&wal_path).unwrap().len();
        assert!(wal_len > 0, "expected non-empty -wal file");

        // 2. Non-SQLite `.db` file (e.g. BerkeleyDB / LMDB / Xcode build.db) -> skipped via 16-byte magic!
        let fake_db = app_dir.join("not_sqlite.db");
        std::fs::write(&fake_db, vec![0xDEu8; 2 * 1024 * 1024]).unwrap();

        // 3. Clean (zero-freelist, zero-WAL) SQLite DB >= 1 MiB -> must NOT be flagged!
        let clean_db = app_dir.join("clean.sqlite3");
        {
            let conn = Connection::open(&clean_db).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 4096;
                 CREATE TABLE items (id INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
            let payload = vec![0x33u8; 4000];
            let tx = conn.unchecked_transaction().unwrap();
            {
                let mut stmt = tx
                    .prepare("INSERT INTO items (data) VALUES (?1)")
                    .unwrap();
                for _ in 0..320 {
                    stmt.execute([payload.as_slice()]).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        // 4. T3 Code DB `~/.t3/userdata/statev2.sqlite` -> MUST be explicitly skipped!
        let t3_db = t3_dir.join("statev2.sqlite");
        let _t3_conn = create_bloated_sqlite_db(&t3_db);

        let policy = test_policy(
            state_dir.clone(),
            vec![app_dir.clone(), t3_dir.clone()],
            t3_db.clone(),
        );
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        let mut id1 = 1usize;
        let rep1 = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            None,
            &mut id1,
        );
        assert!(rep1.ok);
        assert_eq!(
            rep1.items.len(),
            1,
            "expected only bloated myapp DB (not clean DB, fake .db, or t3 statev2.sqlite), got {:?}",
            rep1.items
        );
        let item = &rep1.items[0];
        assert_eq!(item.kind, "sqlite_vacuum_bloat");
        assert_eq!(item.path.as_deref(), Some(bloated_db.as_path()));
        assert!(!item.eligible);
        assert_eq!(item.action, CollectorAction::Report);
        assert_eq!(item.reclaimable_bytes, 0);
        assert!(matches!(item.prune_op, CollectorPruneOp::None));
        assert!(item.label.contains("VACUUM"));
        assert!(item.label.contains("freelist"));
        assert!(item.label.contains("wal"));
        let db_len = std::fs::metadata(&bloated_db).unwrap().len();
        assert_eq!(item.size_bytes, db_len + wal_len);
        assert!(
            rep1.detail.contains("opened=2") && rep1.detail.contains("non_sqlite_skipped=1"),
            "detail: {}",
            rep1.detail
        );

        // Warm scan with unchanged DB + WAL MUST hit cache with ZERO SQLite opens!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut id2 = 1usize;
        let rep2 = collect_with_delta_in_home(
            &policy,
            Some(&home),
            now,
            Some(&cache),
            Some(&clean_delta),
            &mut id2,
        );
        assert_eq!(rep2.items.len(), 1);
        assert_eq!(rep2.total_bytes, rep1.total_bytes);
        assert!(
            rep2.detail.contains("inspect_hits=3")
                && rep2.detail.contains("opened=0")
                && rep2.detail.contains("non_sqlite_skipped=0"),
            "expected warm cache hits with zero opens, got: {}",
            rep2.detail
        );
    }
}

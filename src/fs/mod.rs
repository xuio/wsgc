pub mod fanotify_daemon;
pub mod fsevents;
pub mod mounts;
pub mod volume;

pub use mounts::{
    is_network_share_path, is_network_share_path_deep, network_share_reason,
    network_share_reason_resolving_symlinks,
};

use crate::error::{Result, WsgcError};
use jwalk::WalkDirGeneric;
use jwalk::rayon::prelude::*;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

/// Default cold-idle threshold (7 days) before `DirSizeCache` will serve a cached directory size.
/// Directories with any file modified more recently than this are ALWAYS measured live.
pub const DEFAULT_DIR_CACHE_COLD_IDLE_SECS: i64 = 7 * 86_400;

/// Default TTL (12 hours) for cached cold directory measurements.
pub const DEFAULT_DIR_CACHE_TTL_SECS: i64 = 12 * 3_600;

/// Stability threshold (1 hour) for 100% read-only radar and report-only directory accounting.
/// Directories idle for at least 1 hour with matching `(dev, top_mtime, top_ctime)` can be
/// served from SQLite without re-walking disk; active directories (< 1h) are always measured live.
pub const RADAR_DIR_CACHE_STABLE_SECS: i64 = 3_600;

/// TTL (6 hours) for read-only radar and report-only cached directory measurements.
pub const RADAR_DIR_CACHE_TTL_SECS: i64 = 6 * 3_600;

/// Stability threshold (24 hours) for mutable build and package caches whose deletion paths
/// always perform live pre-removal FD/TOCTOU re-checks or delegate to native self-pruners.
pub const CACHE_DIR_STABLE_SECS: i64 = 24 * 3_600;

/// Immediate top-level marker filenames recorded in `DirStats.markers` (canonical order).
const DIR_MARKERS: &[&str] = &[
    "CACHEDIR.TAG",
    ".rustc_info.json",
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    ".git",
    ".wsgc.toml",
    ".keep",
    ".fs-commit",
];

/// Minimum depth-1 child subdirectory footprint before persisting it into `dir_cache.sqlite`.
const CHILD_CACHE_MIN_FILES: u64 = 32;
const CHILD_CACHE_MIN_BYTES: u64 = 1024 * 1024;

/// Minimum depth-2/depth-3 child subdirectory footprint before persisting into `dir_cache.sqlite`
/// (avoids bloating SQLite with tiny deep leaf folders).
const DEEP_CHILD_CACHE_MIN_FILES: u64 = 64;
const DEEP_CHILD_CACHE_MIN_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum recursive hierarchical cache depth (caches depth 0, 1, 2, and 3 subdirectories).
const DEFAULT_MAX_CACHE_DEPTH: usize = 3;

/// Maximum targeted dirty-branch recursion depth when a kernel `FsChangeDelta` proves
/// only a narrow subtree (e.g. `target/debug/deps/...` or `target/debug/incremental/...`)
/// changed while sibling directories stay clean.
const MAX_DIRTY_CACHE_DEPTH: usize = 6;

/// Minimum previously-observed file count for a missed depth >= 1 subdirectory to recurse
/// another level for finer-grained child caching before falling back to a direct bulk walk.
const HIERARCHICAL_RECURSE_MIN_FILES: u64 = 500;

/// Bookmark key inside `fs_bookmarks` tracking the last time `DirSizeCache::prune_stale` ran.
const DIR_CACHE_LAST_PRUNE_KEY: &str = "wsgc:dir_cache_last_prune";

/// Bookmark key inside `fs_bookmarks` tracking the `dir_sizes` schema version.
/// Schema v2 introduced hardlink-accurate byte accounting and the `has_hardlinks` column,
/// clearing stale pre-v2 `dir_sizes` rows once on upgrade.
const DIR_CACHE_SCHEMA_KEY: &str = "wsgc:dir_cache_schema";
const DIR_CACHE_SCHEMA_VERSION: u64 = 2;

/// Cap on unique hardlinked `(dev, ino)` entries tracked per tree measurement to bound
/// memory on pathological trees while accurately deduplicating large snapshot pools.
const MAX_TRACKED_HARDLINKS: usize = 200_000;

/// Minimum interval (1 hour) between `DirSizeCache::prune_stale` write transactions.
const DIR_CACHE_PRUNE_INTERVAL_SECS: i64 = 3_600;

/// Hard-coded non-overridable path components that wsgc will NEVER delete or quarantine.
const DENIED_COMPONENTS: &[&str] = &[".git", ".ssh", ".gnupg", ".aws", ".kube", "secrets", "sops"];

/// Hard-coded prefixes that can never be declared as a managed cleanup root.
const DENIED_ROOT_PREFIXES: &[&str] = &[
    "/nix/store",
    "/nix/var/nix/profiles",
    "/nix/var/nix/gcroots",
    "/nix/var/nix/db",
    "/nix/var/nix/temproots",
    "/nix/var/nix/daemon-socket",
    "/nix/var/nix/userpool",
    "/nix/var/nix/channel-cache",
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var/db",
    "/Library",
    "/Applications",
];

/// Exact Nix hierarchy directories that can never be declared as a cleanup root
/// (while still permitting ephemeral Darwin Nix sandbox build tempdirs under
/// `/nix/var/nix/builds/nix-*` during `nix build` checks).
const DENIED_EXACT_ROOTS: &[&str] = &[
    "/nix",
    "/nix/var",
    "/nix/var/nix",
    "/nix/var/nix/builds",
];

/// Snapshot of a path's filesystem identity used for anti-TOCTOU revalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
}

impl FileIdentity {
    pub fn capture(path: &Path) -> Result<Self> {
        if let Some(reason) = network_share_reason_resolving_symlinks(path) {
            return Err(WsgcError::SafetyViolation(format!(
                "refusing network/non-local target {}: {}",
                path.display(),
                reason
            )));
        }
        let meta = std::fs::symlink_metadata(path).map_err(|source| WsgcError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(WsgcError::SafetyViolation(format!(
                "refusing symlink target: {}",
                path.display()
            )));
        }
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_secs: meta.mtime(),
        })
    }
}

/// Summary of a directory tree gathered strictly without following symlinks or crossing devices.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirStats {
    pub total_bytes: u64,
    pub file_count: u64,
    pub newest_mtime_secs: i64,
    pub extension_bytes: BTreeMap<String, u64>,
    pub markers: Vec<String>,
}

impl DirStats {
    /// Merge a child directory's stats into this parent directory without propagating
    /// the child's top-level `markers` into the parent.
    fn merge_child(&mut self, child: &DirStats) {
        self.total_bytes = self.total_bytes.saturating_add(child.total_bytes);
        self.file_count = self.file_count.saturating_add(child.file_count);
        if child.newest_mtime_secs > self.newest_mtime_secs {
            self.newest_mtime_secs = child.newest_mtime_secs;
        }
        for (ext, bytes) in &child.extension_bytes {
            let entry = self.extension_bytes.entry(ext.clone()).or_insert(0);
            *entry = entry.saturating_add(*bytes);
        }
    }

    /// Deduct a duplicate hardlinked file's bytes and file count from this directory's totals.
    fn deduct_duplicate_hardlink(&mut self, bytes: u64, ext: &str) {
        self.total_bytes = self.total_bytes.saturating_sub(bytes);
        self.file_count = self.file_count.saturating_sub(1);
        let remove_key = if let Some(entry) = self.extension_bytes.get_mut(ext) {
            *entry = entry.saturating_sub(bytes);
            *entry == 0
        } else {
            false
        };
        if remove_key {
            self.extension_bytes.remove(ext);
        }
    }
}

#[derive(Debug, Clone)]
struct HardlinkRecord {
    dev: u64,
    ino: u64,
    bytes: u64,
    ext: String,
}

#[derive(Debug, Default)]
struct MeasuredDir {
    stats: DirStats,
    /// True if any regular file inside this measured tree had `nlink > 1`.
    has_hardlinks: bool,
    /// Unique `(dev, ino)` hardlinked files counted in `stats` (empty for 99.9% of dirs).
    hardlinks: Vec<HardlinkRecord>,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct HardlinkDedupInner {
    has_hardlinks: bool,
    seen: HashSet<(u64, u64)>,
    records: Vec<HardlinkRecord>,
}

#[cfg(target_os = "macos")]
struct HardlinkDedup {
    collect_records: bool,
    state: Mutex<HardlinkDedupInner>,
}

#[cfg(target_os = "macos")]
impl HardlinkDedup {
    fn new(collect_records: bool) -> Self {
        Self {
            collect_records,
            state: Mutex::new(HardlinkDedupInner::default()),
        }
    }

    /// Record a file with `nlink > 1`. Returns `true` if this `(dev, ino)` has not been
    /// counted yet in this tree (caller should add its bytes/count), or `false` if duplicate.
    fn claim(&self, dev: u64, ino: u64, bytes: u64, ext: &str) -> bool {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.has_hardlinks = true;
        let key = (dev, ino);
        if inner.seen.contains(&key) {
            return false;
        }
        if inner.seen.len() < MAX_TRACKED_HARDLINKS {
            inner.seen.insert(key);
            if self.collect_records {
                inner.records.push(HardlinkRecord {
                    dev,
                    ino,
                    bytes,
                    ext: ext.to_string(),
                });
            }
        }
        true
    }

    fn into_parts(self) -> (bool, Vec<HardlinkRecord>) {
        let inner = self.state.into_inner().unwrap_or_else(|e| e.into_inner());
        (inner.has_hardlinks, inner.records)
    }
}

/// Returns true if the given path is forbidden as a managed cleanup root.
pub fn is_hard_denied_root(path: &Path) -> bool {
    if is_network_share_path_deep(path) {
        return true;
    }
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    if DENIED_EXACT_ROOTS.contains(&trimmed) {
        return true;
    }
    if DENIED_ROOT_PREFIXES
        .iter()
        .any(|prefix| trimmed == *prefix || s.starts_with(&format!("{}/", prefix)))
    {
        return true;
    }
    // Never allow $HOME itself, ~/Downloads, ~/Documents, ~/Desktop, ~/Pictures, ~/Movies, ~/Music
    if let Ok(home) = std::env::var("HOME") {
        let home_path = Path::new(&home);
        if path == home_path {
            return true;
        }
        for personal in [
            "Downloads",
            "Documents",
            "Desktop",
            "Pictures",
            "Movies",
            "Music",
            "Library",
            ".ssh",
            ".gnupg",
            ".t3/userdata",
        ] {
            let p = home_path.join(personal);
            if path == p || path.starts_with(&p) {
                return true;
            }
        }
        if path == home_path.join(".t3") {
            return true;
        }
    }
    false
}

/// Returns true if a path contains any hard-denied directory/file name or sensitive extension.
pub fn is_hard_denied_path(path: &Path) -> bool {
    let lossy = path.to_string_lossy();
    if lossy.contains("/.t3/userdata") || lossy.ends_with("/.t3/userdata") {
        return true;
    }
    for comp in path.components() {
        let name = comp.as_os_str().to_string_lossy();
        let lower = name.to_ascii_lowercase();
        if DENIED_COMPONENTS.iter().any(|d| lower == *d) {
            return true;
        }
        if lower == ".env" || lower.starts_with(".env.") {
            return true;
        }
        if lower.contains("secret")
            || lower.ends_with(".key")
            || lower.ends_with(".pem")
            || lower.ends_with(".p12")
            || lower.ends_with(".kdbx")
        {
            return true;
        }
    }
    false
}

/// Probe whether the current process (or its responsible `.app` bundle) holds
/// macOS Full Disk Access without EVER triggering a `UserNotificationCenter` prompt.
///
/// Opening `/Library/Application Support/com.apple.TCC/TCC.db` read-only is a
/// standard non-prompting macOS FDA check: it returns an open fd in ~0.05 ms iff
/// Full Disk Access is granted and instant `EPERM` otherwise.
#[cfg(target_os = "macos")]
pub fn macos_has_full_disk_access() -> bool {
    use std::sync::OnceLock;
    static HAS_FDA: OnceLock<bool> = OnceLock::new();
    *HAS_FDA.get_or_init(|| {
        const TCC_DB: &[u8] = b"/Library/Application Support/com.apple.TCC/TCC.db\0";
        let fd = unsafe {
            libc::open(
                TCC_DB.as_ptr() as *const libc::c_char,
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            true
        } else {
            false
        }
    })
}

#[cfg(not(target_os = "macos"))]
pub fn macos_has_full_disk_access() -> bool {
    true
}

/// Returns true when `wsgc` is running non-interactively on macOS WITHOUT Full Disk
/// Access and must skip TCC-protected paths to avoid blocking `sandboxd` behind
/// unanswered headless `UserNotificationCenter` permission dialogs.
#[cfg(target_os = "macos")]
pub fn macos_tcc_guard_active() -> bool {
    if std::env::var_os("WSGC_ALLOW_TCC_PROMPTS")
        .is_some_and(|v| v == "1" || v == "true")
    {
        return false;
    }
    let is_daemon = std::env::var_os("WSGC_DAEMON")
        .is_some_and(|v| v == "1" || v == "true");
    let non_interactive = if cfg!(test) {
        is_daemon
    } else {
        is_daemon || unsafe { libc::isatty(libc::STDIN_FILENO) == 0 }
    };
    non_interactive && !macos_has_full_disk_access()
}

#[cfg(not(target_os = "macos"))]
pub fn macos_tcc_guard_active() -> bool {
    false
}

/// Pure helper classifying macOS paths gated by TCC prompts (`Removable Volumes`,
/// `Downloads`, `Desktop`, `Documents`, `Pictures`, `Movies`, `Music`, `.Trash`,
/// and private `~/Library` stores).
pub fn is_macos_tcc_protected_path_in_home(path: &Path, home: Option<&Path>) -> bool {
    // External / removable volumes mounted under `/Volumes/<name>` (excluding boot root link).
    if let Ok(rel_vol) = path.strip_prefix("/Volumes")
        && let Some(first) = rel_vol.components().next()
    {
        let vol_name = first.as_os_str().to_string_lossy();
        if !vol_name.is_empty() && vol_name != "Macintosh HD" {
            return true;
        }
    }

    if let Some(home_path) = home
        && let Ok(rel) = path.strip_prefix(home_path)
    {
        let mut comps = rel.components();
        if let Some(first) = comps.next() {
            let first_s = first.as_os_str().to_string_lossy();
            if matches!(
                first_s.as_ref(),
                "Downloads"
                    | "Desktop"
                    | "Documents"
                    | "Pictures"
                    | "Movies"
                    | "Music"
                    | ".Trash"
            ) {
                return true;
            }
            if first_s == "Library"
                && let Some(second) = comps.next()
            {
                let second_s = second.as_os_str().to_string_lossy();
                if matches!(
                    second_s.as_ref(),
                    "Mail"
                        | "Messages"
                        | "Safari"
                        | "Cookies"
                        | "Calendars"
                        | "Reminders"
                        | "Contacts"
                        | "HomeKit"
                        | "Metadata"
                        | "Group Containers"
                ) {
                    return true;
                }
                if second_s == "Application Support"
                    && let Some(third) = comps.next()
                {
                    let third_s = third.as_os_str().to_string_lossy();
                    if matches!(
                        third_s.as_ref(),
                        "AddressBook" | "CallHistoryDB" | "com.apple.TCC" | "MobileSync"
                    ) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Returns true if `path` is TCC-protected on macOS relative to the current `$HOME`.
pub fn is_macos_tcc_protected_path(path: &Path) -> bool {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    is_macos_tcc_protected_path_in_home(path, home.as_deref())
}

/// Returns true when `wsgc` should proactively skip opening `path` to prevent a
/// headless macOS TCC prompt from hanging `sandboxd`.
pub fn macos_tcc_skip_path(path: &Path) -> bool {
    macos_tcc_guard_active() && is_macos_tcc_protected_path(path)
}

/// Walk a candidate directory in parallel with `jwalk`, never following symlinks
/// and never crossing filesystem boundaries (`st_dev != root_dev`).
///
/// Automatically falls back to serial `jwalk` traversal when already running inside
/// a Rayon worker thread (e.g. from `radar`'s parallel zone scan) to prevent thread-pool
/// starvation / `busy_timeout` truncation.
pub fn measure_directory(path: &Path, expected_dev: u64) -> Result<DirStats> {
    if macos_tcc_skip_path(path) || is_network_share_path(path) {
        return Ok(DirStats::default());
    }
    let parallelism = if jwalk::rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: std::time::Duration::from_secs(10),
        }
    };
    measure_directory_with_parallelism(path, expected_dev, parallelism)
}

/// Incremental SQLite-backed directory size cache (`<state_dir>/dir_cache.sqlite`) with
/// preloaded in-memory `RwLock` maps and batched deferred SQLite persistence.
///
/// All rows from `dir_sizes`, `kv_cache`, `git_verdicts`, and `fs_bookmarks` are loaded once
/// at `open()` (~2–4 ms for 10k rows) so parallel Rayon lookups execute as ~50ns lock-free
/// memory reads with zero SQLite lock contention. Writes update the in-memory maps immediately
/// and flush to SQLite in a single `BEGIN IMMEDIATE ... COMMIT` transaction via `flush()`
/// (also called automatically in `Drop`; no-op when dirty buffers are empty).
pub struct DirSizeCache {
    conn: Mutex<Connection>,
    dir_map: RwLock<HashMap<PathBuf, CachedDirRow>>,
    kv_map: RwLock<HashMap<String, (String, i64)>>,
    git_map: RwLock<HashMap<String, CachedGitVerdictRow>>,
    bookmarks_map: RwLock<HashMap<String, fsevents::FsBookmark>>,
    pending: Mutex<PendingWrites>,
    last_prune_at: AtomicI64,
    hits: AtomicUsize,
    misses: AtomicUsize,
    child_hits: AtomicUsize,
}

#[derive(Clone)]
struct CachedDirRow {
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    size_bytes: u64,
    file_count: u64,
    newest_mtime: i64,
    cached_at: i64,
    markers_json: String,
    ext_json: String,
    has_hardlinks: bool,
}

#[derive(Clone)]
struct CachedGitVerdictRow {
    top_mtime: i64,
    git_index_mtime: i64,
    git_head_mtime: i64,
    git_packed_refs_mtime: i64,
    cached_at: i64,
    verdict_json: String,
}

#[derive(Default)]
struct PendingWrites {
    dir_upserts: HashMap<PathBuf, CachedDirRow>,
    kv_upserts: HashMap<String, (String, i64)>,
    git_upserts: HashMap<String, CachedGitVerdictRow>,
    bookmark_upserts: HashMap<String, fsevents::FsBookmark>,
}

impl PendingWrites {
    fn is_empty(&self) -> bool {
        self.dir_upserts.is_empty()
            && self.kv_upserts.is_empty()
            && self.git_upserts.is_empty()
            && self.bookmark_upserts.is_empty()
    }
}

impl Drop for DirSizeCache {
    fn drop(&mut self) {
        self.flush();
    }
}

impl CachedDirRow {
    fn into_dir_stats(self) -> DirStats {
        let markers: Vec<String> = serde_json::from_str(&self.markers_json).unwrap_or_default();
        let extension_bytes: BTreeMap<String, u64> =
            serde_json::from_str(&self.ext_json).unwrap_or_default();
        DirStats {
            total_bytes: self.size_bytes,
            file_count: self.file_count,
            newest_mtime_secs: self.newest_mtime,
            extension_bytes,
            markers,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn into_valid_cold(
        self,
        expected_dev: u64,
        top_mtime: i64,
        top_ctime: i64,
        now_ts: i64,
        cold_idle_secs: i64,
        ttl_secs: i64,
    ) -> Option<DirStats> {
        let cache_age = now_ts.saturating_sub(self.cached_at);
        let idle_age = now_ts.saturating_sub(self.newest_mtime);
        if self.dev == expected_dev
            && self.top_mtime == top_mtime
            && self.top_ctime == top_ctime
            && now_ts >= self.cached_at
            && cache_age < ttl_secs
            && idle_age >= cold_idle_secs
        {
            Some(self.into_dir_stats())
        } else {
            None
        }
    }

    /// Serve cached stats for a kernel-proven clean subtree with zero `stat()` calls.
    fn into_valid_delta_clean(
        self,
        expected_dev: u64,
        now_ts: i64,
        ttl_secs: i64,
    ) -> Option<DirStats> {
        let cache_age = now_ts.saturating_sub(self.cached_at);
        if self.dev == expected_dev && now_ts >= self.cached_at && cache_age <= ttl_secs {
            Some(self.into_dir_stats())
        } else {
            None
        }
    }

    /// Serve cached stats for a kernel-proven clean subtree, cross-checked against
    /// `(dev, top_mtime, top_ctime)` (free from `getattrlistbulk` for children).
    fn into_valid_delta_clean_with_meta(
        self,
        expected_dev: u64,
        top_mtime: i64,
        top_ctime: i64,
        now_ts: i64,
        ttl_secs: i64,
    ) -> Option<DirStats> {
        let cache_age = now_ts.saturating_sub(self.cached_at);
        if self.dev == expected_dev
            && self.top_mtime == top_mtime
            && self.top_ctime == top_ctime
            && now_ts >= self.cached_at
            && cache_age <= ttl_secs
        {
            Some(self.into_dir_stats())
        } else {
            None
        }
    }
}

struct CacheUpsertRow {
    path: PathBuf,
    dev: u64,
    top_mtime: i64,
    top_ctime: i64,
    has_hardlinks: bool,
    stats: DirStats,
}

impl DirSizeCache {
    /// Open (or create) `<state_dir>/dir_cache.sqlite` in WAL mode with `busy_timeout=5000`,
    /// and preload all cached rows into in-memory `RwLock` maps for ~50ns lock-free reads.
    pub fn open(state_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(state_dir).map_err(|source| WsgcError::Io {
            path: state_dir.to_path_buf(),
            source,
        })?;
        let db_path = state_dir.join("dir_cache.sqlite");
        let mut conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             CREATE TABLE IF NOT EXISTS dir_sizes (
                 path TEXT PRIMARY KEY,
                 dev INTEGER NOT NULL,
                 top_mtime INTEGER NOT NULL,
                 top_ctime INTEGER NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 file_count INTEGER NOT NULL,
                 newest_mtime INTEGER NOT NULL,
                 cached_at INTEGER NOT NULL,
                 markers_json TEXT NOT NULL DEFAULT '[]',
                 ext_json TEXT NOT NULL DEFAULT '{}',
                 has_hardlinks INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS git_verdicts (
                 path TEXT PRIMARY KEY,
                 top_mtime INTEGER NOT NULL,
                 git_index_mtime INTEGER NOT NULL,
                 git_head_mtime INTEGER NOT NULL,
                 git_packed_refs_mtime INTEGER NOT NULL,
                 cached_at INTEGER NOT NULL,
                 verdict_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fs_bookmarks (
                 key TEXT PRIMARY KEY,
                 volume_uuid_or_boot_id TEXT NOT NULL,
                 cursor INTEGER NOT NULL,
                 overflow_epoch INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 full_reconcile_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS kv_cache (
                 key TEXT PRIMARY KEY,
                 value_json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );",
        )?;
        // Forward-compatible migrations if an earlier table schema already existed.
        let _ = conn.execute(
            "ALTER TABLE dir_sizes ADD COLUMN markers_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE dir_sizes ADD COLUMN ext_json TEXT NOT NULL DEFAULT '{}'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE dir_sizes ADD COLUMN has_hardlinks INTEGER NOT NULL DEFAULT 0",
            [],
        );

        // One-time schema v2 migration: clear stale pre-hardlink-accurate `dir_sizes` rows
        // and persist `fs_bookmarks["wsgc:dir_cache_schema"] = 2`.
        let current_schema: u64 = conn
            .query_row(
                "SELECT cursor FROM fs_bookmarks WHERE key = ?1",
                params![DIR_CACHE_SCHEMA_KEY],
                |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(0);
        if current_schema < DIR_CACHE_SCHEMA_VERSION {
            let now_ts = chrono::Utc::now().timestamp();
            if let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                let _ = tx.execute("DELETE FROM dir_sizes", []);
                let _ = tx.execute(
                    "INSERT INTO fs_bookmarks (
                         key, volume_uuid_or_boot_id, cursor, overflow_epoch, updated_at, full_reconcile_at
                     )
                     VALUES (?1, '', ?2, 0, ?3, ?3)
                     ON CONFLICT(key) DO UPDATE SET
                         cursor = excluded.cursor,
                         updated_at = excluded.updated_at,
                         full_reconcile_at = excluded.full_reconcile_at",
                    params![
                        DIR_CACHE_SCHEMA_KEY,
                        DIR_CACHE_SCHEMA_VERSION as i64,
                        now_ts
                    ],
                );
                let _ = tx.commit();
            }
        }

        let (dir_map, kv_map, git_map, bookmarks_map) = Self::preload_all(&conn);
        let last_prune_at = bookmarks_map
            .get(DIR_CACHE_LAST_PRUNE_KEY)
            .map(|b| b.updated_at)
            .unwrap_or(0);

        Ok(Self {
            conn: Mutex::new(conn),
            dir_map: RwLock::new(dir_map),
            kv_map: RwLock::new(kv_map),
            git_map: RwLock::new(git_map),
            bookmarks_map: RwLock::new(bookmarks_map),
            pending: Mutex::new(PendingWrites::default()),
            last_prune_at: AtomicI64::new(last_prune_at),
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
            child_hits: AtomicUsize::new(0),
        })
    }

    #[allow(clippy::type_complexity)]
    fn preload_all(
        conn: &Connection,
    ) -> (
        HashMap<PathBuf, CachedDirRow>,
        HashMap<String, (String, i64)>,
        HashMap<String, CachedGitVerdictRow>,
        HashMap<String, fsevents::FsBookmark>,
    ) {
        let mut dir_map = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT path, dev, top_mtime, top_ctime, size_bytes, file_count, newest_mtime, cached_at, markers_json, ext_json, has_hardlinks
             FROM dir_sizes",
        ) && let Ok(rows) = stmt.query_map([], |row| {
            let path: String = row.get(0)?;
            Ok((
                PathBuf::from(path),
                CachedDirRow {
                    dev: row.get::<_, i64>(1)? as u64,
                    top_mtime: row.get(2)?,
                    top_ctime: row.get(3)?,
                    size_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                    file_count: row.get::<_, i64>(5)?.max(0) as u64,
                    newest_mtime: row.get(6)?,
                    cached_at: row.get(7)?,
                    markers_json: row.get(8)?,
                    ext_json: row.get(9)?,
                    has_hardlinks: row.get::<_, i64>(10)? != 0,
                },
            ))
        }) {
            for (k, v) in rows.flatten() {
                dir_map.insert(k, v);
            }
        }

        let mut kv_map = HashMap::new();
        if let Ok(mut stmt) =
            conn.prepare("SELECT key, value_json, updated_at FROM kv_cache")
            && let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    (row.get::<_, String>(1)?, row.get::<_, i64>(2)?),
                ))
            })
        {
            for (k, v) in rows.flatten() {
                kv_map.insert(k, v);
            }
        }

        let mut git_map = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT path, top_mtime, git_index_mtime, git_head_mtime, git_packed_refs_mtime, cached_at, verdict_json
             FROM git_verdicts",
        ) && let Ok(rows) = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                CachedGitVerdictRow {
                    top_mtime: row.get(1)?,
                    git_index_mtime: row.get(2)?,
                    git_head_mtime: row.get(3)?,
                    git_packed_refs_mtime: row.get(4)?,
                    cached_at: row.get(5)?,
                    verdict_json: row.get(6)?,
                },
            ))
        }) {
            for (k, v) in rows.flatten() {
                git_map.insert(k, v);
            }
        }

        let mut bookmarks_map = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT key, volume_uuid_or_boot_id, cursor, overflow_epoch, updated_at, full_reconcile_at
             FROM fs_bookmarks",
        ) && let Ok(rows) = stmt.query_map([], |row| {
            let key: String = row.get(0)?;
            Ok((
                key.clone(),
                fsevents::FsBookmark {
                    key,
                    volume_uuid_or_boot_id: row.get(1)?,
                    cursor: row.get::<_, i64>(2)? as u64,
                    overflow_epoch: row.get::<_, i64>(3)? as u64,
                    updated_at: row.get(4)?,
                    full_reconcile_at: row.get(5)?,
                },
            ))
        }) {
            for (k, v) in rows.flatten() {
                bookmarks_map.insert(k, v);
            }
        }

        (dir_map, kv_map, git_map, bookmarks_map)
    }

    #[cfg(test)]
    fn reload_from_db(&self) {
        self.flush();
        let (dir_map, kv_map, git_map, bookmarks_map) = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            Self::preload_all(&conn)
        };
        *self.dir_map.write().unwrap_or_else(|e| e.into_inner()) = dir_map;
        *self.kv_map.write().unwrap_or_else(|e| e.into_inner()) = kv_map;
        *self.git_map.write().unwrap_or_else(|e| e.into_inner()) = git_map;
        *self
            .bookmarks_map
            .write()
            .unwrap_or_else(|e| e.into_inner()) = bookmarks_map;
    }

    /// Best-effort open for read-only callers that should degrade gracefully if `state_dir` is unwritable.
    pub fn open_optional(state_dir: &Path) -> Option<Self> {
        Self::open(state_dir).ok()
    }

    /// Flush all buffered `dir_sizes`, `kv_cache`, `git_verdicts`, and `fs_bookmarks` writes
    /// to SQLite in a single `BEGIN IMMEDIATE ... COMMIT` transaction.
    ///
    /// Idempotent and a zero-I/O no-op when no writes are pending. Also invoked automatically
    /// in `Drop` so callers that do not explicitly call `flush()` still persist cleanly.
    pub fn flush(&self) {
        {
            let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.is_empty() {
                return;
            }
        }

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let batch = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.is_empty() {
                return;
            }
            std::mem::take(&mut *pending)
        };

        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return;
        };

        if !batch.dir_upserts.is_empty()
            && let Ok(mut stmt) = tx.prepare_cached(
                "INSERT INTO dir_sizes (
                     path, dev, top_mtime, top_ctime, size_bytes, file_count, newest_mtime, cached_at, markers_json, ext_json, has_hardlinks
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(path) DO UPDATE SET
                     dev = excluded.dev,
                     top_mtime = excluded.top_mtime,
                     top_ctime = excluded.top_ctime,
                     size_bytes = excluded.size_bytes,
                     file_count = excluded.file_count,
                     newest_mtime = excluded.newest_mtime,
                     cached_at = excluded.cached_at,
                     markers_json = excluded.markers_json,
                     ext_json = excluded.ext_json,
                     has_hardlinks = excluded.has_hardlinks",
            )
        {
            for (path, row) in &batch.dir_upserts {
                let path_key = path.to_string_lossy();
                let _ = stmt.execute(params![
                    path_key.as_ref(),
                    row.dev as i64,
                    row.top_mtime,
                    row.top_ctime,
                    row.size_bytes as i64,
                    row.file_count as i64,
                    row.newest_mtime,
                    row.cached_at,
                    row.markers_json,
                    row.ext_json,
                    if row.has_hardlinks { 1i64 } else { 0i64 },
                ]);
            }
        }

        if !batch.kv_upserts.is_empty()
            && let Ok(mut stmt) = tx.prepare_cached(
                "INSERT INTO kv_cache (key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                     value_json = excluded.value_json,
                     updated_at = excluded.updated_at",
            )
        {
            for (key, (value_json, updated_at)) in &batch.kv_upserts {
                let _ = stmt.execute(params![key, value_json, updated_at]);
            }
        }

        if !batch.git_upserts.is_empty()
            && let Ok(mut stmt) = tx.prepare_cached(
                "INSERT INTO git_verdicts (
                     path, top_mtime, git_index_mtime, git_head_mtime, git_packed_refs_mtime, cached_at, verdict_json
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(path) DO UPDATE SET
                     top_mtime = excluded.top_mtime,
                     git_index_mtime = excluded.git_index_mtime,
                     git_head_mtime = excluded.git_head_mtime,
                     git_packed_refs_mtime = excluded.git_packed_refs_mtime,
                     cached_at = excluded.cached_at,
                     verdict_json = excluded.verdict_json",
            )
        {
            for (path_key, row) in &batch.git_upserts {
                let _ = stmt.execute(params![
                    path_key,
                    row.top_mtime,
                    row.git_index_mtime,
                    row.git_head_mtime,
                    row.git_packed_refs_mtime,
                    row.cached_at,
                    row.verdict_json,
                ]);
            }
        }

        if !batch.bookmark_upserts.is_empty()
            && let Ok(mut stmt) = tx.prepare_cached(
                "INSERT INTO fs_bookmarks (
                     key, volume_uuid_or_boot_id, cursor, overflow_epoch, updated_at, full_reconcile_at
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(key) DO UPDATE SET
                     volume_uuid_or_boot_id = excluded.volume_uuid_or_boot_id,
                     cursor = excluded.cursor,
                     overflow_epoch = excluded.overflow_epoch,
                     updated_at = excluded.updated_at,
                     full_reconcile_at = excluded.full_reconcile_at",
            )
        {
            for bm in batch.bookmark_upserts.values() {
                let _ = stmt.execute(params![
                    bm.key,
                    bm.volume_uuid_or_boot_id,
                    bm.cursor as i64,
                    bm.overflow_epoch as i64,
                    bm.updated_at,
                    bm.full_reconcile_at,
                ]);
            }
        }

        let _ = tx.commit();
    }

    /// Look up a cached JSON payload from the preloaded in-memory `kv_cache` map (~50ns).
    /// Returns `Some(value_json)` only when `0 <= now_ts - updated_at <= max_age_secs`.
    pub fn get_kv(&self, key: &str, max_age_secs: i64, now_ts: i64) -> Option<String> {
        if max_age_secs < 0 {
            return None;
        }
        let map = self.kv_map.read().unwrap_or_else(|e| e.into_inner());
        let (val, updated_at) = map.get(key)?;
        if now_ts >= *updated_at && now_ts.saturating_sub(*updated_at) <= max_age_secs {
            Some(val.clone())
        } else {
            None
        }
    }

    /// Return the most recently cached `DirStats` for `path` on `expected_dev` if cached within
    /// `max_age_secs` regardless of `top_mtime`/`top_ctime`.
    ///
    /// SAFETY: ONLY for directories ALREADY proven `ActivityState::Active` (vetoed) by a live
    /// process/queue/T3 detector, to avoid spending seconds walking 100k churning compiler files
    /// inside an actively building `target/` directory that cannot be cleaned anyway.
    pub fn get_recent_any(
        &self,
        path: &Path,
        expected_dev: u64,
        now_ts: i64,
        max_age_secs: i64,
    ) -> Option<DirStats> {
        if max_age_secs < 0 {
            return None;
        }
        let map = self.dir_map.read().unwrap_or_else(|e| e.into_inner());
        let row = map.get(path)?;
        if row.dev == expected_dev
            && now_ts >= row.cached_at
            && now_ts.saturating_sub(row.cached_at) <= max_age_secs
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(row.clone().into_dir_stats())
        } else {
            None
        }
    }

    /// Insert or update a cached JSON payload in the in-memory `kv_cache` map immediately and
    /// queue it for batched persistence on `flush()` / `Drop`.
    pub fn put_kv(&self, key: &str, value_json: String, now_ts: i64) {
        {
            let mut map = self.kv_map.write().unwrap_or_else(|e| e.into_inner());
            map.insert(key.to_string(), (value_json.clone(), now_ts));
        }
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending
                .kv_upserts
                .insert(key.to_string(), (value_json, now_ts));
        }
    }

    /// Return `(hits, misses)` recorded for top-level lookups on this cache handle.
    pub fn stats(&self) -> (usize, usize) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// Return hierarchical depth-1..6 child directory cache hits recorded on this handle.
    pub fn child_hits(&self) -> usize {
        self.child_hits.load(Ordering::Relaxed)
    }

    /// Drop cached directory, kv, and git-verdict entries older than 30 days relative to `now_ts`.
    ///
    /// Throttled to at most once per hour via `fs_bookmarks["wsgc:dir_cache_last_prune"]`
    /// so warm scans execute zero SQLite write transactions.
    pub fn prune_stale(&self, now_ts: i64) -> usize {
        let last_local = self.last_prune_at.load(Ordering::Relaxed);
        if last_local > 0 && now_ts.saturating_sub(last_local) < DIR_CACHE_PRUNE_INTERVAL_SECS {
            return 0;
        }

        // Persist any buffered writes before deleting stale rows so SQLite and in-memory maps agree.
        self.flush();

        let cutoff = now_ts - 30 * 86_400;
        let deleted = {
            let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let last_prune: Option<i64> = conn
                .query_row(
                    "SELECT updated_at FROM fs_bookmarks WHERE key = ?1",
                    params![DIR_CACHE_LAST_PRUNE_KEY],
                    |row| row.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if let Some(updated_at) = last_prune
                && updated_at > 0
                && now_ts.saturating_sub(updated_at) < DIR_CACHE_PRUNE_INTERVAL_SECS
            {
                self.last_prune_at.store(updated_at, Ordering::Relaxed);
                return 0;
            }

            let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
                return 0;
            };
            let _ = tx.execute(
                "DELETE FROM git_verdicts WHERE cached_at < ?1",
                params![cutoff],
            );
            let _ = tx.execute(
                "DELETE FROM kv_cache WHERE updated_at < ?1",
                params![cutoff],
            );
            let deleted = tx
                .execute("DELETE FROM dir_sizes WHERE cached_at < ?1", params![cutoff])
                .unwrap_or(0);
            let _ = tx.execute(
                "INSERT INTO fs_bookmarks (
                     key, volume_uuid_or_boot_id, cursor, overflow_epoch, updated_at, full_reconcile_at
                 )
                 VALUES (?1, '', 0, 0, ?2, ?2)
                 ON CONFLICT(key) DO UPDATE SET
                     updated_at = excluded.updated_at,
                     full_reconcile_at = excluded.full_reconcile_at",
                params![DIR_CACHE_LAST_PRUNE_KEY, now_ts],
            );
            let _ = tx.commit();
            deleted
        };

        self.last_prune_at.store(now_ts, Ordering::Relaxed);
        {
            let mut dir_map = self.dir_map.write().unwrap_or_else(|e| e.into_inner());
            dir_map.retain(|_, row| row.cached_at >= cutoff);
        }
        {
            let mut git_map = self.git_map.write().unwrap_or_else(|e| e.into_inner());
            git_map.retain(|_, row| row.cached_at >= cutoff);
        }
        {
            let mut kv_map = self.kv_map.write().unwrap_or_else(|e| e.into_inner());
            kv_map.retain(|_, (_, ts)| *ts >= cutoff);
        }
        {
            let mut bm_map = self
                .bookmarks_map
                .write()
                .unwrap_or_else(|e| e.into_inner());
            bm_map.insert(
                DIR_CACHE_LAST_PRUNE_KEY.to_string(),
                fsevents::FsBookmark {
                    key: DIR_CACHE_LAST_PRUNE_KEY.to_string(),
                    volume_uuid_or_boot_id: String::new(),
                    cursor: 0,
                    overflow_epoch: 0,
                    updated_at: now_ts,
                    full_reconcile_at: now_ts,
                },
            );
        }
        deleted
    }

    /// Fetch a persisted kernel filesystem change bookmark (`fs_bookmarks` table, preloaded).
    pub fn get_fs_bookmark(&self, key: &str) -> Option<fsevents::FsBookmark> {
        let map = self
            .bookmarks_map
            .read()
            .unwrap_or_else(|e| e.into_inner());
        map.get(key).cloned()
    }

    /// Persist (upsert) a kernel filesystem change bookmark in memory and queue for `flush()`.
    pub fn put_fs_bookmark(&self, bm: &fsevents::FsBookmark) {
        {
            let mut map = self
                .bookmarks_map
                .write()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(bm.key.clone(), bm.clone());
        }
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.bookmark_upserts.insert(bm.key.clone(), bm.clone());
        }
    }

    /// Return cached `DirStats` ONLY if the stored entry is genuinely cold, within TTL,
    /// and matches `(expected_dev, top_mtime, top_ctime)`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_cold_valid(
        &self,
        path: &Path,
        expected_dev: u64,
        top_mtime: i64,
        top_ctime: i64,
        now_ts: i64,
        cold_idle_secs: i64,
        ttl_secs: i64,
    ) -> Option<DirStats> {
        let row = self.lookup(path)?;
        row.into_valid_cold(
            expected_dev,
            top_mtime,
            top_ctime,
            now_ts,
            cold_idle_secs,
            ttl_secs,
        )
    }

    /// Look up a cached git safety verdict for a genuinely cold worktree (preloaded ~50ns).
    ///
    /// Served ONLY when `is_cold` is true, all 4 mtimes match exactly, and entry age < `ttl_secs`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_git_verdict(
        &self,
        path: &Path,
        top_mtime: i64,
        git_index_mtime: i64,
        git_head_mtime: i64,
        git_packed_refs_mtime: i64,
        now_ts: i64,
        ttl_secs: i64,
        is_cold: bool,
    ) -> Option<crate::detectors::DetectorVerdict> {
        if !is_cold {
            return None;
        }
        let path_key = path.to_string_lossy();
        let map = self.git_map.read().unwrap_or_else(|e| e.into_inner());
        let row = map.get(path_key.as_ref())?;
        if row.top_mtime == top_mtime
            && row.git_index_mtime == git_index_mtime
            && row.git_head_mtime == git_head_mtime
            && row.git_packed_refs_mtime == git_packed_refs_mtime
            && now_ts >= row.cached_at
            && now_ts.saturating_sub(row.cached_at) < ttl_secs
        {
            serde_json::from_str(&row.verdict_json).ok()
        } else {
            None
        }
    }

    /// Upsert a git safety verdict into memory and queue for batched persistence on `flush()`.
    #[allow(clippy::too_many_arguments)]
    pub fn put_git_verdict(
        &self,
        path: &Path,
        top_mtime: i64,
        git_index_mtime: i64,
        git_head_mtime: i64,
        git_packed_refs_mtime: i64,
        now_ts: i64,
        verdict: &crate::detectors::DetectorVerdict,
    ) {
        let Ok(verdict_json) = serde_json::to_string(verdict) else {
            return;
        };
        let path_key = path.to_string_lossy().into_owned();
        let row = CachedGitVerdictRow {
            top_mtime,
            git_index_mtime,
            git_head_mtime,
            git_packed_refs_mtime,
            cached_at: now_ts,
            verdict_json,
        };
        {
            let mut map = self.git_map.write().unwrap_or_else(|e| e.into_inner());
            map.insert(path_key.clone(), row.clone());
        }
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.git_upserts.insert(path_key, row);
        }
    }

    fn lookup(&self, path: impl AsRef<Path>) -> Option<CachedDirRow> {
        let map = self.dir_map.read().unwrap_or_else(|e| e.into_inner());
        map.get(path.as_ref()).cloned()
    }

    fn lookup_batch(&self, paths: &[PathBuf]) -> Vec<Option<CachedDirRow>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let map = self.dir_map.read().unwrap_or_else(|e| e.into_inner());
        paths.iter().map(|p| map.get(p).cloned()).collect()
    }

    fn upsert_batch(&self, rows: &[CacheUpsertRow], cached_at: i64) {
        if rows.is_empty() {
            return;
        }
        let prepared: Vec<(PathBuf, CachedDirRow)> = rows
            .iter()
            .map(|r| {
                let markers_json =
                    serde_json::to_string(&r.stats.markers).unwrap_or_else(|_| "[]".into());
                let ext_json = serde_json::to_string(&r.stats.extension_bytes)
                    .unwrap_or_else(|_| "{}".into());
                (
                    r.path.clone(),
                    CachedDirRow {
                        dev: r.dev,
                        top_mtime: r.top_mtime,
                        top_ctime: r.top_ctime,
                        size_bytes: r.stats.total_bytes,
                        file_count: r.stats.file_count,
                        newest_mtime: r.stats.newest_mtime_secs,
                        cached_at,
                        markers_json,
                        ext_json,
                        has_hardlinks: r.has_hardlinks,
                    },
                )
            })
            .collect();

        {
            let mut map = self.dir_map.write().unwrap_or_else(|e| e.into_inner());
            for (p, row) in &prepared {
                map.insert(p.clone(), row.clone());
            }
        }
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            for (p, row) in prepared {
                pending.dir_upserts.insert(p, row);
            }
        }
    }
}

/// Inspect `(top_mtime, git_index_mtime, git_head_mtime, git_packed_refs_mtime)` for a
/// git repository or linked worktree using pure filesystem metadata (zero subprocesses).
///
/// Returns `None` if `.git` is missing/unreadable or if any git lockfile (`index.lock`,
/// `HEAD.lock`) or in-progress git operation (`MERGE_HEAD`, `REBASE_HEAD`, etc.) exists,
/// forcing callers to run a live `git` inspection.
pub fn git_worktree_mtimes(worktree_dir: &Path) -> Option<(i64, i64, i64, i64)> {
    let top_meta = std::fs::symlink_metadata(worktree_dir).ok()?;
    if top_meta.file_type().is_symlink() || !top_meta.is_dir() {
        return None;
    }
    let top_mtime = top_meta.mtime();

    let dot_git = worktree_dir.join(".git");
    let dot_git_meta = std::fs::symlink_metadata(&dot_git).ok()?;
    let (gitdir, commondir) = if dot_git_meta.is_file() {
        let content = std::fs::read_to_string(&dot_git).ok()?;
        let raw_dir = content
            .lines()
            .find_map(|line| line.strip_prefix("gitdir:"))?
            .trim();
        let gd_path = Path::new(raw_dir);
        let gitdir = if gd_path.is_absolute() {
            gd_path.to_path_buf()
        } else {
            worktree_dir.join(gd_path)
        };
        let commondir = match std::fs::read_to_string(gitdir.join("commondir")) {
            Ok(rel) => {
                let r = rel.trim();
                let rp = Path::new(r);
                if rp.is_absolute() {
                    rp.to_path_buf()
                } else {
                    gitdir.join(rp)
                }
            }
            Err(_) => gitdir.clone(),
        };
        (gitdir, commondir)
    } else if dot_git_meta.is_dir() {
        (dot_git.clone(), dot_git)
    } else {
        return None;
    };

    // Never serve cached verdicts while any git lock or in-progress operation is present.
    for volatile in [
        "index.lock",
        "HEAD.lock",
        "MERGE_HEAD",
        "REBASE_HEAD",
        "BISECT_START",
        "CHERRY_PICK_HEAD",
        "rebase-merge",
        "rebase-apply",
    ] {
        if gitdir.join(volatile).exists() {
            return None;
        }
    }

    let git_index_mtime = std::fs::symlink_metadata(gitdir.join("index"))
        .ok()?
        .mtime();
    let git_head_mtime = std::fs::symlink_metadata(gitdir.join("HEAD"))
        .ok()?
        .mtime();

    let mut git_packed_refs_mtime = 0i64;
    for ref_probe in [
        commondir.join("packed-refs"),
        commondir.join("refs/remotes"),
        commondir.join("refs/remotes/origin"),
        commondir.join("refs/stash"),
        commondir.join("logs/refs/stash"),
    ] {
        if let Ok(m) = std::fs::symlink_metadata(&ref_probe) {
            git_packed_refs_mtime = git_packed_refs_mtime.max(m.mtime());
        }
    }

    Some((
        top_mtime,
        git_index_mtime,
        git_head_mtime,
        git_packed_refs_mtime,
    ))
}

/// Measure a directory using `DirSizeCache` when it is genuinely cold and unchanged,
/// with multi-level hierarchical depth-1..3 caching on depth-0 misses.
///
/// Serves the cached depth-0 `DirStats` without touching disk ONLY when ALL of the following hold:
/// 1. `symlink_metadata(path)` matches cached `(dev, top_mtime, top_ctime)`
/// 2. `0 <= now_ts - cached_at < ttl_secs` (cache entry is within TTL)
/// 3. `now_ts - newest_mtime >= cold_idle_secs` (genuinely stable directory; active/hot
///    directories are ALWAYS measured live!)
///
/// On a depth-0 miss (when `cache` is `Some`), recursively walks up to `max_cache_depth = 3`
/// levels, reusing cold, unchanged depth-1..3 subdirectories from SQLite in O(1), measuring
/// missed subdirectories in parallel via Rayon, and committing all substantial subdirectories
/// plus depth 0 in a single batched `BEGIN IMMEDIATE ... COMMIT` transaction.
pub fn measure_directory_cached(
    cache: Option<&DirSizeCache>,
    path: &Path,
    expected_dev: u64,
    now_ts: i64,
    cold_idle_secs: i64,
    ttl_secs: i64,
) -> Result<DirStats> {
    measure_directory_cached_with_delta(
        cache,
        path,
        expected_dev,
        now_ts,
        cold_idle_secs,
        ttl_secs,
        None,
    )
}

/// Delta-aware cached directory measurement leveraging kernel filesystem change journals
/// (macOS `FSEvents` / Linux `fanotify`).
///
/// When `delta` is `Some(d)` and `d.is_subtree_clean(path)`:
/// - Serves a cached SQLite row in O(1) within `ttl_secs` EVEN for hot/recently-active
///   directories (bypassing `cold_idle_secs` and skipping the top-level `stat()` syscall
///   whenever the immediate parent directory is also kernel-clean).
///
/// When `delta` is `Some(d)` and `d.available` but `!d.is_subtree_clean(path)`:
/// - Invalidates depth 0 immediately (never serving a stale cold row) and descends
///   recursively up to `max_cache_depth = 3`, serving every kernel-clean child subtree
///   from SQLite in O(1) and walking ONLY the specific dirty branch(es).
#[allow(clippy::too_many_arguments)]
pub fn measure_directory_cached_with_delta(
    cache: Option<&DirSizeCache>,
    path: &Path,
    expected_dev: u64,
    now_ts: i64,
    cold_idle_secs: i64,
    ttl_secs: i64,
    delta: Option<&fsevents::FsChangeDelta>,
) -> Result<DirStats> {
    if macos_tcc_skip_path(path) || is_network_share_path(path) {
        return Ok(DirStats::default());
    }
    let active_delta = delta.filter(|d| d.available && !d.is_untracked_subtree(path));

    // Zero-syscall O(1) fast path: kernel proves neither `path`'s subtree nor its immediate
    // parent entry changed since the last scan, and SQLite holds a fresh row on `expected_dev`.
    // (Symlinks are never cached in `dir_sizes`, so uncached/symlink paths always fall through.)
    if let (Some(c), Some(d)) = (cache, active_delta)
        && d.is_subtree_clean(path)
        && !d.requires_meta_check_for(path)
        && path.parent().is_none_or(|p| d.is_dir_itself_clean(p))
        && let Some(row) = c.lookup(path)
        && let Some(stats) = row.into_valid_delta_clean(expected_dev, now_ts, ttl_secs)
    {
        c.hits.fetch_add(1, Ordering::Relaxed);
        return Ok(stats);
    }

    let root_meta = std::fs::symlink_metadata(path).map_err(|source| WsgcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to measure symlink: {}",
            path.display()
        )));
    }
    if root_meta.dev() != expected_dev {
        return Err(WsgcError::SafetyViolation(format!(
            "cross-device boundary encountered at {} (expected dev {}, got {})",
            path.display(),
            expected_dev,
            root_meta.dev()
        )));
    }

    let Some(c) = cache else {
        return measure_directory(path, expected_dev);
    };

    let top_mtime = root_meta.mtime();
    let top_ctime = root_meta.ctime();

    if let Some(d) = active_delta {
        if d.is_subtree_clean(path)
            && let Some(row) = c.lookup(path)
            && let Some(stats) = row.into_valid_delta_clean_with_meta(
                expected_dev,
                top_mtime,
                top_ctime,
                now_ts,
                ttl_secs,
            )
        {
            c.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(stats);
        }
        // If `d.available && !d.is_subtree_clean(path)`, kernel explicitly flagged a change
        // inside this subtree (potentially deep without bumping `top_mtime`) -> MUST miss!
    } else if let Some(stats) = c.get_cold_valid(
        path,
        expected_dev,
        top_mtime,
        top_ctime,
        now_ts,
        cold_idle_secs,
        ttl_secs,
    ) {
        c.hits.fetch_add(1, Ordering::Relaxed);
        return Ok(stats);
    }
    c.misses.fetch_add(1, Ordering::Relaxed);

    if root_meta.is_file() {
        let stats = measure_single_file(path, &root_meta);
        c.upsert_batch(
            &[CacheUpsertRow {
                path: path.to_path_buf(),
                dev: expected_dev,
                top_mtime,
                top_ctime,
                has_hardlinks: root_meta.nlink() > 1,
                stats: stats.clone(),
            }],
            now_ts,
        );
        return Ok(stats);
    }

    let max_cache_depth = if active_delta.is_some() {
        MAX_DIRTY_CACHE_DEPTH
    } else {
        DEFAULT_MAX_CACHE_DEPTH
    };
    let mut batch_writes: Vec<CacheUpsertRow> = Vec::new();
    let measured = measure_dir_cached_recursive(
        c,
        path,
        expected_dev,
        top_mtime,
        now_ts,
        cold_idle_secs,
        ttl_secs,
        0,
        max_cache_depth,
        active_delta,
        &mut batch_writes,
    )?;

    batch_writes.push(CacheUpsertRow {
        path: path.to_path_buf(),
        dev: expected_dev,
        top_mtime,
        top_ctime,
        has_hardlinks: measured.has_hardlinks,
        stats: measured.stats.clone(),
    });
    c.upsert_batch(&batch_writes, now_ts);

    Ok(measured.stats)
}

#[allow(clippy::too_many_arguments)]
fn measure_dir_cached_recursive(
    dc: &DirSizeCache,
    path: &Path,
    expected_dev: u64,
    dir_mtime: i64,
    now_ts: i64,
    cold_idle_secs: i64,
    ttl_secs: i64,
    depth: usize,
    max_cache_depth: usize,
    delta: Option<&fsevents::FsChangeDelta>,
    batch_writes: &mut Vec<CacheUpsertRow>,
) -> Result<MeasuredDir> {
    if depth >= max_cache_depth {
        return measure_directory_measured(path, expected_dev, depth > 0);
    }

    let collect_records = depth > 0;
    let mut stats = DirStats {
        newest_mtime_secs: dir_mtime,
        ..Default::default()
    };
    let mut has_hardlinks = false;
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut hardlinks: Vec<HardlinkRecord> = Vec::new();
    let mut child_dirs: Vec<(PathBuf, i64, i64)> = Vec::new();
    let mut found_markers = [false; DIR_MARKERS.len()];

    #[cfg(target_os = "macos")]
    {
        match fast_list_dir_entries(path) {
            Ok(entries) => {
                for entry in entries {
                    if entry.file_type == FastFileType::Symlink || entry.is_mountpoint {
                        continue;
                    }
                    if let Some(dev) = entry.dev {
                        if dev != expected_dev {
                            continue;
                        }
                    } else {
                        let cp = path.join(&entry.name);
                        match std::fs::symlink_metadata(&cp) {
                            Ok(m) if !m.file_type().is_symlink() && m.dev() == expected_dev => {}
                            _ => continue,
                        }
                    }

                    if let Some(idx) = DIR_MARKERS.iter().position(|&m| m == entry.name) {
                        found_markers[idx] = true;
                    }
                    if entry.mtime_secs > stats.newest_mtime_secs {
                        stats.newest_mtime_secs = entry.mtime_secs;
                    }

                    match entry.file_type {
                        FastFileType::File => {
                            if let Some((bytes, ino, nlink)) =
                                fast_entry_file_info(path, &entry, expected_dev)
                            {
                                let ext = if nlink > 1 {
                                    has_hardlinks = true;
                                    let key = (expected_dev, ino);
                                    if seen_hardlinks.contains(&key) {
                                        continue;
                                    }
                                    let ext = normalized_extension(Path::new(&entry.name));
                                    if seen_hardlinks.len() < MAX_TRACKED_HARDLINKS {
                                        seen_hardlinks.insert(key);
                                        if collect_records {
                                            hardlinks.push(HardlinkRecord {
                                                dev: expected_dev,
                                                ino,
                                                bytes,
                                                ext: ext.clone(),
                                            });
                                        }
                                    }
                                    ext
                                } else {
                                    normalized_extension(Path::new(&entry.name))
                                };
                                stats.total_bytes = stats.total_bytes.saturating_add(bytes);
                                stats.file_count = stats.file_count.saturating_add(1);
                                let e = stats.extension_bytes.entry(ext).or_insert(0);
                                *e = e.saturating_add(bytes);
                            }
                        }
                        FastFileType::Dir => {
                            // Empty APFS directories need zero open/stat/cache lookups!
                            if entry.dir_entry_count != Some(0) {
                                let cp = path.join(&entry.name);
                                if let Some(ctime) = entry.ctime_secs {
                                    child_dirs.push((cp, entry.mtime_secs, ctime));
                                } else if let Ok(cm) = std::fs::symlink_metadata(&cp)
                                    && cm.is_dir()
                                    && !cm.file_type().is_symlink()
                                    && cm.dev() == expected_dev
                                {
                                    child_dirs.push((cp, cm.mtime(), cm.ctime()));
                                }
                            }
                        }
                        FastFileType::Other | FastFileType::Symlink => {}
                    }
                }
            }
            Err(_) => {
                // Fallback if getattrlistbulk is unsupported on this mount.
                return measure_directory_measured(path, expected_dev, collect_records);
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let Ok(rd) = std::fs::read_dir(path) else {
            return Ok(MeasuredDir {
                stats,
                has_hardlinks,
                hardlinks,
            });
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let cp = entry.path();
            let Ok(cm) = std::fs::symlink_metadata(&cp) else {
                continue;
            };
            if cm.file_type().is_symlink() || cm.dev() != expected_dev {
                continue;
            }
            let fname = entry.file_name();
            if let Some(name) = fname.to_str()
                && let Some(idx) = DIR_MARKERS.iter().position(|&m| m == name)
            {
                found_markers[idx] = true;
            }
            if cm.mtime() > stats.newest_mtime_secs {
                stats.newest_mtime_secs = cm.mtime();
            }
            if cm.is_file() {
                let bytes = file_logical_or_sparse_bytes(&cm);
                let ext = if cm.nlink() > 1 {
                    has_hardlinks = true;
                    let key = (cm.dev(), cm.ino());
                    if seen_hardlinks.contains(&key) {
                        continue;
                    }
                    let ext = normalized_extension(&cp);
                    if seen_hardlinks.len() < MAX_TRACKED_HARDLINKS {
                        seen_hardlinks.insert(key);
                        if collect_records {
                            hardlinks.push(HardlinkRecord {
                                dev: cm.dev(),
                                ino: cm.ino(),
                                bytes,
                                ext: ext.clone(),
                            });
                        }
                    }
                    ext
                } else {
                    normalized_extension(&cp)
                };
                stats.total_bytes = stats.total_bytes.saturating_add(bytes);
                stats.file_count = stats.file_count.saturating_add(1);
                let e = stats.extension_bytes.entry(ext).or_insert(0);
                *e = e.saturating_add(bytes);
            } else if cm.is_dir() {
                child_dirs.push((cp, cm.mtime(), cm.ctime()));
            }
        }
    }

    for (idx, present) in found_markers.into_iter().enumerate() {
        if present {
            stats.markers.push(DIR_MARKERS[idx].to_string());
        }
    }

    if child_dirs.is_empty() {
        return Ok(MeasuredDir {
            stats,
            has_hardlinks,
            hardlinks,
        });
    }

    // Batch-lookup ALL immediate non-empty child directories in SQLite under ONE lock.
    let child_paths: Vec<PathBuf> = child_dirs.iter().map(|(p, _, _)| p.clone()).collect();
    let cached_rows = dc.lookup_batch(&child_paths);

    let mut hit_children: Vec<(PathBuf, i64, i64, u64, DirStats)> = Vec::new();
    let mut missed_children: Vec<(PathBuf, i64, i64, u64)> = Vec::new();
    for ((child_path, child_mtime, child_ctime), cached_row) in
        child_dirs.into_iter().zip(cached_rows.into_iter())
    {
        if let Some(row) = cached_row {
            let prev_files = row.file_count;
            // Child directories containing hardlinked files (`has_hardlinks == true`) may share
            // inodes with sibling subdirectories, so skip child-cache serving and walk them to
            // preserve exact cross-sibling hardlink deduplication. (They can still hit at depth 0!)
            let hit_stats = if row.has_hardlinks {
                None
            } else if let Some(d) = delta {
                if d.is_subtree_clean(&child_path) {
                    row.into_valid_delta_clean_with_meta(
                        expected_dev,
                        child_mtime,
                        child_ctime,
                        now_ts,
                        ttl_secs,
                    )
                } else {
                    None
                }
            } else {
                row.into_valid_cold(
                    expected_dev,
                    child_mtime,
                    child_ctime,
                    now_ts,
                    cold_idle_secs,
                    ttl_secs,
                )
            };
            if let Some(valid_stats) = hit_stats {
                hit_children.push((child_path, child_mtime, child_ctime, prev_files, valid_stats));
                continue;
            }
            missed_children.push((child_path, child_mtime, child_ctime, prev_files));
        } else {
            missed_children.push((child_path, child_mtime, child_ctime, 0));
        }
    }

    let delta_active = delta.is_some();
    let measure_child = |(child_path, child_mtime, child_ctime, prev_files): (
        PathBuf,
        i64,
        i64,
        u64,
    )|
     -> Option<(PathBuf, i64, i64, MeasuredDir, Vec<CacheUpsertRow>)> {
        let standard_recurse = depth + 1 < DEFAULT_MAX_CACHE_DEPTH
            && (depth == 0
                || prev_files >= HIERARCHICAL_RECURSE_MIN_FILES
                || (delta_active && prev_files >= CHILD_CACHE_MIN_FILES));
        // Targeted deep dirty-branch descent: when a kernel delta proves only a deeper
        // descendant changed (e.g. `target/debug/deps/...`), recurse ONLY down that dirty
        // branch up to `MAX_DIRTY_CACHE_DEPTH` (6) while serving every clean sibling in ~50ns.
        let dirty_branch_recurse = depth + 1 < max_cache_depth
            && delta.is_some_and(|d| d.is_dirty_ancestor(&child_path));
        let should_recurse = standard_recurse || dirty_branch_recurse;
        if should_recurse {
            let mut local_writes = Vec::new();
            let cs = measure_dir_cached_recursive(
                dc,
                &child_path,
                expected_dev,
                child_mtime,
                now_ts,
                cold_idle_secs,
                ttl_secs,
                depth + 1,
                max_cache_depth,
                delta,
                &mut local_writes,
            )
            .ok()?;
            Some((child_path, child_mtime, child_ctime, cs, local_writes))
        } else {
            let cs = measure_directory_measured(&child_path, expected_dev, true).ok()?;
            Some((child_path, child_mtime, child_ctime, cs, Vec::new()))
        }
    };

    let mut measured: Vec<(PathBuf, i64, i64, MeasuredDir, Vec<CacheUpsertRow>)> =
        if missed_children.len() > 1 {
            missed_children
                .into_par_iter()
                .filter_map(measure_child)
                .collect()
        } else {
            missed_children
                .into_iter()
                .filter_map(measure_child)
                .collect()
        };

    // Check if any direct file or newly measured sibling contains hardlinked files (`nlink > 1`).
    // If so, a previously cached sibling (`has_hardlinks = false`) might have been newly hardlinked
    // from outside (e.g. `cp -al day1 day2`, which increments file `nlink` from 1->2 without
    // bumping `day1`'s directory mtime/ctime!). Re-measure `hit_children` ONLY in that rare case
    // so cross-sibling hardlinks never double-count; normal non-hardlinked trees keep O(1) hits!
    let any_child_hardlinks =
        has_hardlinks || measured.iter().any(|(_, _, _, cm, _)| cm.has_hardlinks);
    if any_child_hardlinks && !hit_children.is_empty() {
        let recheck_inputs: Vec<(PathBuf, i64, i64, u64)> = hit_children
            .into_iter()
            .map(|(p, m, c, prev, _)| (p, m, c, prev))
            .collect();
        let remeasured: Vec<(PathBuf, i64, i64, MeasuredDir, Vec<CacheUpsertRow>)> =
            if recheck_inputs.len() > 1 {
                recheck_inputs
                    .into_par_iter()
                    .filter_map(measure_child)
                    .collect()
            } else {
                recheck_inputs
                    .into_iter()
                    .filter_map(measure_child)
                    .collect()
            };
        measured.extend(remeasured);
    } else if !hit_children.is_empty() {
        dc.child_hits
            .fetch_add(hit_children.len(), Ordering::Relaxed);
        for (_, _, _, _, valid_stats) in hit_children {
            stats.merge_child(&valid_stats);
        }
    }

    let (min_files, min_bytes) = if depth == 0 {
        (CHILD_CACHE_MIN_FILES, CHILD_CACHE_MIN_BYTES)
    } else {
        (DEEP_CHILD_CACHE_MIN_FILES, DEEP_CHILD_CACHE_MIN_BYTES)
    };

    for (child_path, child_mtime, child_ctime, child_measured, extra_writes) in measured {
        stats.merge_child(&child_measured.stats);
        if child_measured.has_hardlinks {
            has_hardlinks = true;
            for rec in child_measured.hardlinks {
                let key = (rec.dev, rec.ino);
                if seen_hardlinks.contains(&key) {
                    stats.deduct_duplicate_hardlink(rec.bytes, &rec.ext);
                } else if seen_hardlinks.len() < MAX_TRACKED_HARDLINKS {
                    seen_hardlinks.insert(key);
                    if collect_records {
                        hardlinks.push(rec);
                    }
                }
            }
        }
        if child_measured.stats.file_count >= min_files
            || child_measured.stats.total_bytes >= min_bytes
        {
            batch_writes.push(CacheUpsertRow {
                path: child_path,
                dev: expected_dev,
                top_mtime: child_mtime,
                top_ctime: child_ctime,
                has_hardlinks: child_measured.has_hardlinks,
                stats: child_measured.stats,
            });
        }
        batch_writes.extend(extra_writes);
    }

    Ok(MeasuredDir {
        stats,
        has_hardlinks,
        hardlinks,
    })
}

/// File type reported by fast flat directory enumeration (`fast_list_dir_entries`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastFileType {
    File,
    Dir,
    Symlink,
    Other,
}

/// Single directory entry returned by macOS `getattrlistbulk(2)` bulk enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastDirEntry {
    pub name: String,
    pub file_type: FastFileType,
    pub dev: Option<u64>,
    pub mtime_secs: i64,
    /// Inode metadata change time (`ATTR_CMN_CHGTIME` on macOS, matches `st_ctime`).
    pub ctime_secs: Option<i64>,
    pub uid: u32,
    pub file_id: u64,
    /// Hard-link count for regular files (`ATTR_FILE_LINKCOUNT` on macOS, matches `st_nlink`).
    pub nlink: Option<u32>,
    /// Number of immediate items inside a directory (`ATTR_DIR_ENTRYCOUNT` on macOS).
    /// On APFS, `Some(0)` guarantees an empty directory without any `open()`/`lstat()`/`readdir()`.
    pub dir_entry_count: Option<u32>,
    /// True if this directory is a filesystem mountpoint or automount trigger.
    /// Defaults to `false` because `fast_list_dir_entries` omits `ATTR_DIR_MOUNTSTATUS`
    /// (callers detect cross-mount boundaries via `ATTR_CMN_DEVID` at zero vnode cost).
    pub is_mountpoint: bool,
    /// Physical allocated bytes on disk for regular files (`ATTR_FILE_ALLOCSIZE`).
    pub alloc_size: Option<u64>,
    /// Logical byte length for regular files (`ATTR_FILE_DATALENGTH`).
    pub data_length: Option<u64>,
}

/// High-throughput flat directory listing on macOS using `getattrlistbulk(2)`.
///
/// Fetches name, device ID, object type, mtime, ctime, owner UID, file ID (inode),
/// directory entry count (`ATTR_DIR_ENTRYCOUNT`), and file allocated/logical sizes
/// in bulk 64 KiB batches — eliminating per-entry `lstat()` and `open()`/`readdir()`
/// calls on empty directories (e.g. hundreds of thousands of empty `.tmp*` dirs in
/// `$TMPDIR`). Intentionally omits `ATTR_DIR_MOUNTSTATUS` (which forces XNU to
/// instantiate full vnodes and inspect the mount table for every directory, causing
/// an ~8x slowdown on large APFS directories); `ATTR_CMN_DEVID` already detects
/// cross-mount boundaries at zero cost.
///
/// Never follows symlinks (opens `dir` with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`,
/// and `getattrlistbulk` always returns link metadata for symlinks).
#[cfg(target_os = "macos")]
pub fn fast_list_dir_entries(dir: &Path) -> std::io::Result<Vec<FastDirEntry>> {
    if is_network_share_path(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "skipped network/non-local filesystem directory",
        ));
    }
    if macos_tcc_skip_path(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "skipped macOS TCC-protected directory (Full Disk Access not granted)",
        ));
    }
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    const ATTR_CMN_CHGTIME: libc::attrgroup_t = 0x0000_0800;
    const ATTR_CMN_ERROR: libc::attrgroup_t = 0x2000_0000;
    const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;
    const DIR_MNTSTATUS_TRIGGER: u32 = 0x0000_0002;
    const VREG: u32 = 1;
    const VDIR: u32 = 2;
    const VLNK: u32 = 5;

    const INITIAL_BUF_SIZE: usize = 64 * 1024;
    const MAX_BUF_SIZE: usize = 1024 * 1024;

    // Compile-time ABI sanity checks for Darwin types parsed from the 4-byte-packed buffer.
    const _: () = assert!(std::mem::size_of::<libc::dev_t>() == 4);
    const _: () = assert!(std::mem::size_of::<libc::uid_t>() == 4);
    const _: () = assert!(std::mem::size_of::<libc::off_t>() == 8);
    const _: () = assert!(std::mem::size_of::<libc::attribute_set_t>() == 20);
    const _: () = assert!(std::mem::size_of::<libc::attrreference_t>() == 8);
    const _: () = assert!(
        libc::ATTR_FILE_LINKCOUNT < libc::ATTR_FILE_ALLOCSIZE
            && libc::ATTR_FILE_ALLOCSIZE < libc::ATTR_FILE_DATALENGTH
    );

    let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "directory path contains interior NUL byte",
        )
    })?;

    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut attr_list: libc::attrlist = unsafe { std::mem::zeroed() };
    attr_list.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    attr_list.commonattr = libc::ATTR_CMN_RETURNED_ATTRS
        | libc::ATTR_CMN_NAME
        | libc::ATTR_CMN_DEVID
        | libc::ATTR_CMN_OBJTYPE
        | libc::ATTR_CMN_MODTIME
        | ATTR_CMN_CHGTIME
        | libc::ATTR_CMN_OWNERID
        | libc::ATTR_CMN_FILEID
        | ATTR_CMN_ERROR;
    // Intentionally omit `ATTR_DIR_MOUNTSTATUS`: requesting it forces XNU to instantiate
    // full vnodes and check the mount table for every directory (~8x slowdown on large
    // APFS directories). `ATTR_CMN_DEVID` already detects cross-mount boundaries at zero cost.
    attr_list.dirattr = libc::ATTR_DIR_ENTRYCOUNT;
    attr_list.fileattr =
        libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_ALLOCSIZE | libc::ATTR_FILE_DATALENGTH;

    let mut buf = vec![0u8; INITIAL_BUF_SIZE];
    let mut out = Vec::new();

    loop {
        let count = unsafe {
            libc::getattrlistbulk(
                dir_fd.as_raw_fd(),
                (&mut attr_list as *mut libc::attrlist).cast::<libc::c_void>(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if count < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ERANGE) if buf.len() < MAX_BUF_SIZE => {
                    let new_len = (buf.len() * 2).min(MAX_BUF_SIZE);
                    buf.resize(new_len, 0);
                    continue;
                }
                _ => return Err(err),
            }
        }
        if count == 0 {
            break;
        }

        let mut offset = 0usize;
        for _ in 0..count {
            if offset + 4 > buf.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "getattrlistbulk buffer truncated before entry length",
                ));
            }
            let entry_len = u32::from_ne_bytes(
                buf[offset..offset + 4]
                    .try_into()
                    .expect("4-byte length slice"),
            ) as usize;
            if entry_len < 24 || offset.checked_add(entry_len).is_none_or(|e| e > buf.len()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("getattrlistbulk invalid entry length {}", entry_len),
                ));
            }
            let entry_slice = &buf[offset..offset + entry_len];
            offset += entry_len;

            if let Some(parsed) = parse_getattrlistbulk_entry(
                entry_slice,
                ATTR_CMN_CHGTIME,
                ATTR_CMN_ERROR,
                DIR_MNTSTATUS_MNTPOINT | DIR_MNTSTATUS_TRIGGER,
                VREG,
                VDIR,
                VLNK,
            )? {
                out.push(parsed);
            }
        }
    }

    Ok(out)
}

#[cfg(target_os = "macos")]
fn parse_getattrlistbulk_entry(
    entry: &[u8],
    attr_cmn_chgtime: libc::attrgroup_t,
    attr_cmn_error: libc::attrgroup_t,
    mnt_flags_mask: u32,
    vreg: u32,
    vdir: u32,
    vlnk: u32,
) -> std::io::Result<Option<FastDirEntry>> {
    fn trunc_err() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "getattrlistbulk entry truncated while parsing attributes",
        )
    }
    fn read_u32(slice: &[u8], cur: &mut usize) -> std::io::Result<u32> {
        let end = cur.checked_add(4).ok_or_else(trunc_err)?;
        let bytes: [u8; 4] = slice
            .get(*cur..end)
            .ok_or_else(trunc_err)?
            .try_into()
            .map_err(|_| trunc_err())?;
        *cur = end;
        Ok(u32::from_ne_bytes(bytes))
    }
    fn read_i32(slice: &[u8], cur: &mut usize) -> std::io::Result<i32> {
        let end = cur.checked_add(4).ok_or_else(trunc_err)?;
        let bytes: [u8; 4] = slice
            .get(*cur..end)
            .ok_or_else(trunc_err)?
            .try_into()
            .map_err(|_| trunc_err())?;
        *cur = end;
        Ok(i32::from_ne_bytes(bytes))
    }
    fn read_u64(slice: &[u8], cur: &mut usize) -> std::io::Result<u64> {
        let end = cur.checked_add(8).ok_or_else(trunc_err)?;
        let bytes: [u8; 8] = slice
            .get(*cur..end)
            .ok_or_else(trunc_err)?
            .try_into()
            .map_err(|_| trunc_err())?;
        *cur = end;
        Ok(u64::from_ne_bytes(bytes))
    }
    fn read_i64(slice: &[u8], cur: &mut usize) -> std::io::Result<i64> {
        let end = cur.checked_add(8).ok_or_else(trunc_err)?;
        let bytes: [u8; 8] = slice
            .get(*cur..end)
            .ok_or_else(trunc_err)?
            .try_into()
            .map_err(|_| trunc_err())?;
        *cur = end;
        Ok(i64::from_ne_bytes(bytes))
    }
    fn read_timespec_secs(slice: &[u8], cur: &mut usize) -> std::io::Result<i64> {
        let ts_size = std::mem::size_of::<libc::timespec>();
        let end = cur.checked_add(ts_size).ok_or_else(trunc_err)?;
        let ts_bytes = slice.get(*cur..end).ok_or_else(trunc_err)?;
        let secs = if std::mem::size_of::<libc::time_t>() == 8 {
            let b: [u8; 8] = ts_bytes[..8].try_into().map_err(|_| trunc_err())?;
            i64::from_ne_bytes(b)
        } else {
            let b: [u8; 4] = ts_bytes[..4].try_into().map_err(|_| trunc_err())?;
            i32::from_ne_bytes(b) as i64
        };
        *cur = end;
        Ok(secs)
    }

    // Offset 0..4 is the u32 entry_len already validated by the caller.
    let mut cur = 4usize;

    // ATTR_CMN_RETURNED_ATTRS (attribute_set_t: 5 x u32) is ALWAYS first.
    let ret_common = read_u32(entry, &mut cur)?;
    let _ret_vol = read_u32(entry, &mut cur)?;
    let ret_dir = read_u32(entry, &mut cur)?;
    let ret_file = read_u32(entry, &mut cur)?;
    let _ret_fork = read_u32(entry, &mut cur)?;

    // ATTR_CMN_ERROR immediately follows ATTR_CMN_RETURNED_ATTRS when present.
    if (ret_common & attr_cmn_error) != 0 {
        let entry_err = read_u32(entry, &mut cur)?;
        if entry_err != 0 {
            return Ok(None);
        }
    }

    // Common attributes in strictly ascending bit order (4-byte packed).
    let mut name: Option<String> = None;
    if (ret_common & libc::ATTR_CMN_NAME) != 0 {
        let ref_start = cur;
        let data_offset = read_i32(entry, &mut cur)?;
        let data_len = read_u32(entry, &mut cur)? as usize;
        let name_start = usize::try_from(ref_start as isize + data_offset as isize)
            .map_err(|_| trunc_err())?;
        let name_end = name_start.checked_add(data_len).ok_or_else(trunc_err)?;
        let raw = entry.get(name_start..name_end).ok_or_else(trunc_err)?;
        let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        name = Some(String::from_utf8_lossy(&raw[..nul_pos]).into_owned());
    }

    let mut dev: Option<u64> = None;
    if (ret_common & libc::ATTR_CMN_DEVID) != 0 {
        let raw_dev = read_i32(entry, &mut cur)?;
        dev = Some(raw_dev as u64);
    }

    let mut file_type = FastFileType::Other;
    if (ret_common & libc::ATTR_CMN_OBJTYPE) != 0 {
        let obj_type = read_u32(entry, &mut cur)?;
        file_type = if obj_type == vreg {
            FastFileType::File
        } else if obj_type == vdir {
            FastFileType::Dir
        } else if obj_type == vlnk {
            FastFileType::Symlink
        } else {
            FastFileType::Other
        };
    }

    let mut mtime_secs = 0i64;
    if (ret_common & libc::ATTR_CMN_MODTIME) != 0 {
        mtime_secs = read_timespec_secs(entry, &mut cur)?;
    }

    let mut ctime_secs: Option<i64> = None;
    if (ret_common & attr_cmn_chgtime) != 0 {
        ctime_secs = Some(read_timespec_secs(entry, &mut cur)?);
    }

    let mut uid = u32::MAX;
    if (ret_common & libc::ATTR_CMN_OWNERID) != 0 {
        uid = read_u32(entry, &mut cur)?;
    }

    let mut file_id = 0u64;
    if (ret_common & libc::ATTR_CMN_FILEID) != 0 {
        file_id = read_u64(entry, &mut cur)?;
    }

    // Directory attributes in strictly ascending bit order.
    let mut dir_entry_count: Option<u32> = None;
    if (ret_dir & libc::ATTR_DIR_ENTRYCOUNT) != 0 {
        dir_entry_count = Some(read_u32(entry, &mut cur)?);
    }

    let mut is_mountpoint = false;
    if (ret_dir & libc::ATTR_DIR_MOUNTSTATUS) != 0 {
        let mnt_status = read_u32(entry, &mut cur)?;
        is_mountpoint = (mnt_status & mnt_flags_mask) != 0;
    }

    // File attributes in strictly ascending bit order:
    // ATTR_FILE_LINKCOUNT (0x0001) < ATTR_FILE_ALLOCSIZE (0x0004) < ATTR_FILE_DATALENGTH (0x0200).
    let mut nlink: Option<u32> = None;
    if (ret_file & libc::ATTR_FILE_LINKCOUNT) != 0 {
        nlink = Some(read_u32(entry, &mut cur)?);
    }

    let mut alloc_size: Option<u64> = None;
    if (ret_file & libc::ATTR_FILE_ALLOCSIZE) != 0 {
        alloc_size = Some(read_i64(entry, &mut cur)?.max(0) as u64);
    }

    let mut data_length: Option<u64> = None;
    if (ret_file & libc::ATTR_FILE_DATALENGTH) != 0 {
        data_length = Some(read_i64(entry, &mut cur)?.max(0) as u64);
    }

    let Some(name) = name else {
        return Ok(None);
    };
    if name.is_empty() || name == "." || name == ".." {
        return Ok(None);
    }

    Ok(Some(FastDirEntry {
        name,
        file_type,
        dev,
        mtime_secs,
        ctime_secs,
        uid,
        file_id,
        nlink,
        dir_entry_count,
        is_mountpoint,
        alloc_size,
        data_length,
    }))
}

/// Zero-pool, lightweight iterative serial directory walk designed for directories
/// with hundreds of thousands of tiny subdirectories (e.g. macOS `$TMPDIR`).
/// Never follows symlinks, never crosses filesystem boundaries, and avoids `jwalk`
/// allocations and extra marker `stat()` calls.
pub fn measure_directory_serial(path: &Path, expected_dev: u64) -> Result<DirStats> {
    if macos_tcc_skip_path(path) || is_network_share_path(path) {
        return Ok(DirStats::default());
    }
    let root_meta = std::fs::symlink_metadata(path).map_err(|source| WsgcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to measure symlink: {}",
            path.display()
        )));
    }
    if root_meta.dev() != expected_dev {
        return Err(WsgcError::SafetyViolation(format!(
            "cross-device boundary encountered at {} (expected dev {}, got {})",
            path.display(),
            expected_dev,
            root_meta.dev()
        )));
    }

    let mut stats = DirStats {
        newest_mtime_secs: root_meta.mtime(),
        ..Default::default()
    };
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    let mut stack: Vec<(std::path::PathBuf, bool)> = vec![(path.to_path_buf(), true)];
    while let Some((cur, is_top)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if is_top {
                let fname = entry.file_name();
                if let Some(name) = fname.to_str()
                    && matches!(
                        name,
                        "CACHEDIR.TAG"
                            | ".rustc_info.json"
                            | "Cargo.toml"
                            | "package.json"
                            | "pyproject.toml"
                            | ".git"
                            | ".wsgc.toml"
                            | ".keep"
                            | ".fs-commit"
                    )
                {
                    stats.markers.push(name.to_string());
                }
            }
            let ep = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&ep) else {
                continue;
            };
            if meta.dev() != expected_dev {
                continue;
            }
            if meta.mtime() > stats.newest_mtime_secs {
                stats.newest_mtime_secs = meta.mtime();
            }
            if ft.is_dir() {
                stack.push((ep, false));
            } else if ft.is_file() {
                if meta.nlink() > 1 {
                    let key = (meta.dev(), meta.ino());
                    if seen_hardlinks.contains(&key) {
                        continue;
                    }
                    if seen_hardlinks.len() < MAX_TRACKED_HARDLINKS {
                        seen_hardlinks.insert(key);
                    }
                }
                let allocated = meta.blocks().saturating_mul(512);
                let bytes = if allocated > 0 && allocated < meta.len() {
                    allocated
                } else {
                    meta.len()
                };
                stats.total_bytes = stats.total_bytes.saturating_add(bytes);
                stats.file_count = stats.file_count.saturating_add(1);
            }
        }
    }

    Ok(stats)
}

#[derive(Debug, Clone, Copy)]
struct EntryMetaSnap {
    mtime: i64,
    bytes: u64,
    is_file: bool,
    dev: u64,
    ino: u64,
    nlink: u64,
}

fn file_logical_or_sparse_bytes(meta: &std::fs::Metadata) -> u64 {
    let allocated = meta.blocks().saturating_mul(512);
    if allocated > 0 && allocated < meta.len() {
        allocated
    } else {
        meta.len()
    }
}

fn measure_single_file(path: &Path, meta: &std::fs::Metadata) -> DirStats {
    let bytes = file_logical_or_sparse_bytes(meta);
    let mut extension_bytes = BTreeMap::new();
    extension_bytes.insert(normalized_extension(path), bytes);
    DirStats {
        total_bytes: bytes,
        file_count: 1,
        newest_mtime_secs: meta.mtime(),
        extension_bytes,
        markers: Vec::new(),
    }
}

/// Return `(bytes, ino, nlink)` for a regular file entry returned by `getattrlistbulk(2)`,
/// falling back to `symlink_metadata` only on mounts that omit file size, link count, or inode.
#[cfg(target_os = "macos")]
fn fast_entry_file_info(
    dir: &Path,
    entry: &FastDirEntry,
    expected_dev: u64,
) -> Option<(u64, u64, u64)> {
    let bytes = match (entry.data_length, entry.alloc_size) {
        (Some(data_len), Some(alloc)) => Some(if alloc > 0 && alloc < data_len {
            alloc
        } else {
            data_len
        }),
        (Some(data_len), None) => Some(data_len),
        (None, _) => None,
    };
    if let (Some(bytes), Some(nlink)) = (bytes, entry.nlink) {
        if nlink <= 1 {
            return Some((bytes, entry.file_id, nlink as u64));
        }
        if entry.file_id != 0 {
            return Some((bytes, entry.file_id, nlink as u64));
        }
    }
    let cp = dir.join(&entry.name);
    let m = std::fs::symlink_metadata(&cp).ok()?;
    if m.file_type().is_symlink() || m.dev() != expected_dev {
        return None;
    }
    Some((file_logical_or_sparse_bytes(&m), m.ino(), m.nlink()))
}

/// Fast recursive parallel directory measurement on macOS using `getattrlistbulk(2)`.
///
/// Eliminates per-file `lstat(2)` calls and skips empty directories (`ATTR_DIR_ENTRYCOUNT == 0`)
/// with zero `open()`/`readdir()` syscalls while preserving exact hardlink-deduplicated `DirStats`.
/// Uses Rayon work-stealing `par_iter` (deadlock-free even when nested inside Rayon workers)
/// and switches to an iterative heap stack at depth >= 64 to prevent stack overflow.
#[cfg(target_os = "macos")]
fn measure_directory_macos_bulk(
    path: &Path,
    expected_dev: u64,
    root_mtime: i64,
    allow_parallel: bool,
    collect_records: bool,
) -> std::io::Result<MeasuredDir> {
    let root_entries = fast_list_dir_entries(path)?;
    let dedup = HardlinkDedup::new(collect_records);
    let mut stats = DirStats {
        newest_mtime_secs: root_mtime,
        ..Default::default()
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut found_markers = [false; DIR_MARKERS.len()];

    for entry in root_entries {
        if entry.file_type == FastFileType::Symlink || entry.is_mountpoint {
            continue;
        }
        if let Some(dev) = entry.dev {
            if dev != expected_dev {
                continue;
            }
        } else {
            let cp = path.join(&entry.name);
            match std::fs::symlink_metadata(&cp) {
                Ok(m) if !m.file_type().is_symlink() && m.dev() == expected_dev => {}
                _ => continue,
            }
        }

        if let Some(idx) = DIR_MARKERS.iter().position(|&m| m == entry.name) {
            found_markers[idx] = true;
        }
        if entry.mtime_secs > stats.newest_mtime_secs {
            stats.newest_mtime_secs = entry.mtime_secs;
        }

        match entry.file_type {
            FastFileType::File => {
                if let Some((bytes, ino, nlink)) = fast_entry_file_info(path, &entry, expected_dev)
                {
                    let ext = normalized_extension(Path::new(&entry.name));
                    if nlink > 1 && !dedup.claim(expected_dev, ino, bytes, &ext) {
                        continue;
                    }
                    stats.total_bytes = stats.total_bytes.saturating_add(bytes);
                    stats.file_count = stats.file_count.saturating_add(1);
                    let e = stats.extension_bytes.entry(ext).or_insert(0);
                    *e = e.saturating_add(bytes);
                }
            }
            FastFileType::Dir => {
                if entry.dir_entry_count != Some(0) {
                    subdirs.push(path.join(&entry.name));
                }
            }
            FastFileType::Other | FastFileType::Symlink => {}
        }
    }

    for (idx, present) in found_markers.into_iter().enumerate() {
        if present {
            stats.markers.push(DIR_MARKERS[idx].to_string());
        }
    }

    if !subdirs.is_empty() {
        let child_stats = walk_macos_subdirs(&subdirs, expected_dev, 1, allow_parallel, &dedup);
        stats.merge_child(&child_stats);
    }

    let (has_hardlinks, hardlinks) = dedup.into_parts();
    Ok(MeasuredDir {
        stats,
        has_hardlinks,
        hardlinks,
    })
}

#[cfg(target_os = "macos")]
fn walk_macos_subdirs(
    dirs: &[PathBuf],
    expected_dev: u64,
    depth: usize,
    allow_parallel: bool,
    dedup: &HardlinkDedup,
) -> DirStats {
    if allow_parallel && dirs.len() > 1 && depth < 64 {
        dirs.par_iter()
            .map(|dir| walk_macos_single_dir(dir, expected_dev, depth, allow_parallel, dedup))
            .reduce(
                || DirStats {
                    newest_mtime_secs: i64::MIN,
                    ..Default::default()
                },
                |mut acc, item| {
                    acc.merge_child(&item);
                    acc
                },
            )
    } else {
        let mut acc = DirStats {
            newest_mtime_secs: i64::MIN,
            ..Default::default()
        };
        for dir in dirs {
            let item = walk_macos_single_dir(dir, expected_dev, depth, allow_parallel, dedup);
            acc.merge_child(&item);
        }
        acc
    }
}

#[cfg(target_os = "macos")]
fn walk_macos_single_dir(
    dir: &Path,
    expected_dev: u64,
    depth: usize,
    allow_parallel: bool,
    dedup: &HardlinkDedup,
) -> DirStats {
    let mut stats = DirStats {
        newest_mtime_secs: i64::MIN,
        ..Default::default()
    };

    if depth >= 64 {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let Ok(entries) = fast_list_dir_entries(&cur) else {
                continue;
            };
            for entry in entries {
                if entry.file_type == FastFileType::Symlink || entry.is_mountpoint {
                    continue;
                }
                if let Some(dev) = entry.dev {
                    if dev != expected_dev {
                        continue;
                    }
                } else {
                    let cp = cur.join(&entry.name);
                    match std::fs::symlink_metadata(&cp) {
                        Ok(m) if !m.file_type().is_symlink() && m.dev() == expected_dev => {}
                        _ => continue,
                    }
                }
                if entry.mtime_secs > stats.newest_mtime_secs {
                    stats.newest_mtime_secs = entry.mtime_secs;
                }
                match entry.file_type {
                    FastFileType::File => {
                        if let Some((bytes, ino, nlink)) =
                            fast_entry_file_info(&cur, &entry, expected_dev)
                        {
                            let ext = normalized_extension(Path::new(&entry.name));
                            if nlink > 1 && !dedup.claim(expected_dev, ino, bytes, &ext) {
                                continue;
                            }
                            stats.total_bytes = stats.total_bytes.saturating_add(bytes);
                            stats.file_count = stats.file_count.saturating_add(1);
                            let e = stats.extension_bytes.entry(ext).or_insert(0);
                            *e = e.saturating_add(bytes);
                        }
                    }
                    FastFileType::Dir => {
                        if entry.dir_entry_count != Some(0) {
                            stack.push(cur.join(&entry.name));
                        }
                    }
                    FastFileType::Other | FastFileType::Symlink => {}
                }
            }
        }
        return stats;
    }

    let Ok(entries) = fast_list_dir_entries(dir) else {
        return stats;
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    for entry in entries {
        if entry.file_type == FastFileType::Symlink || entry.is_mountpoint {
            continue;
        }
        if let Some(dev) = entry.dev {
            if dev != expected_dev {
                continue;
            }
        } else {
            let cp = dir.join(&entry.name);
            match std::fs::symlink_metadata(&cp) {
                Ok(m) if !m.file_type().is_symlink() && m.dev() == expected_dev => {}
                _ => continue,
            }
        }
        if entry.mtime_secs > stats.newest_mtime_secs {
            stats.newest_mtime_secs = entry.mtime_secs;
        }
        match entry.file_type {
            FastFileType::File => {
                if let Some((bytes, ino, nlink)) =
                    fast_entry_file_info(dir, &entry, expected_dev)
                {
                    let ext = normalized_extension(Path::new(&entry.name));
                    if nlink > 1 && !dedup.claim(expected_dev, ino, bytes, &ext) {
                        continue;
                    }
                    stats.total_bytes = stats.total_bytes.saturating_add(bytes);
                    stats.file_count = stats.file_count.saturating_add(1);
                    let e = stats.extension_bytes.entry(ext).or_insert(0);
                    *e = e.saturating_add(bytes);
                }
            }
            FastFileType::Dir => {
                if entry.dir_entry_count != Some(0) {
                    subdirs.push(dir.join(&entry.name));
                }
            }
            FastFileType::Other | FastFileType::Symlink => {}
        }
    }

    if !subdirs.is_empty() {
        let sub_stats =
            walk_macos_subdirs(&subdirs, expected_dev, depth + 1, allow_parallel, dedup);
        stats.merge_child(&sub_stats);
    }

    stats
}

/// Reference `jwalk`-based directory measurement (used on non-macOS platforms, as a fallback
/// if macOS `getattrlistbulk(2)` is unsupported on a mount, and for equivalence testing).
pub fn measure_directory_jwalk(path: &Path, expected_dev: u64) -> Result<DirStats> {
    if macos_tcc_skip_path(path) || is_network_share_path(path) {
        return Ok(DirStats::default());
    }
    let parallelism = if jwalk::rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: std::time::Duration::from_secs(10),
        }
    };
    let root_meta = std::fs::symlink_metadata(path).map_err(|source| WsgcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to measure symlink: {}",
            path.display()
        )));
    }
    if root_meta.dev() != expected_dev {
        return Err(WsgcError::SafetyViolation(format!(
            "cross-device boundary encountered at {} (expected dev {}, got {})",
            path.display(),
            expected_dev,
            root_meta.dev()
        )));
    }
    if root_meta.is_file() {
        return Ok(measure_single_file(path, &root_meta));
    }
    Ok(measure_directory_jwalk_inner(path, expected_dev, &root_meta, parallelism, false)?.stats)
}

fn measure_directory_measured(
    path: &Path,
    expected_dev: u64,
    collect_records: bool,
) -> Result<MeasuredDir> {
    if macos_tcc_skip_path(path) || is_network_share_path(path) {
        return Ok(MeasuredDir::default());
    }
    let parallelism = if jwalk::rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: std::time::Duration::from_secs(10),
        }
    };
    measure_directory_with_parallelism_inner(path, expected_dev, parallelism, collect_records)
}

fn measure_directory_with_parallelism(
    path: &Path,
    expected_dev: u64,
    parallelism: jwalk::Parallelism,
) -> Result<DirStats> {
    Ok(
        measure_directory_with_parallelism_inner(path, expected_dev, parallelism, false)?
            .stats,
    )
}

fn measure_directory_with_parallelism_inner(
    path: &Path,
    expected_dev: u64,
    parallelism: jwalk::Parallelism,
    collect_records: bool,
) -> Result<MeasuredDir> {
    let root_meta = std::fs::symlink_metadata(path).map_err(|source| WsgcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to measure symlink: {}",
            path.display()
        )));
    }
    if root_meta.dev() != expected_dev {
        return Err(WsgcError::SafetyViolation(format!(
            "cross-device boundary encountered at {} (expected dev {}, got {})",
            path.display(),
            expected_dev,
            root_meta.dev()
        )));
    }

    if root_meta.is_file() {
        let stats = measure_single_file(path, &root_meta);
        let has_hardlinks = root_meta.nlink() > 1;
        let hardlinks = if has_hardlinks && collect_records {
            vec![HardlinkRecord {
                dev: root_meta.dev(),
                ino: root_meta.ino(),
                bytes: stats.total_bytes,
                ext: normalized_extension(path),
            }]
        } else {
            Vec::new()
        };
        return Ok(MeasuredDir {
            stats,
            has_hardlinks,
            hardlinks,
        });
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(measured) = measure_directory_macos_bulk(
            path,
            expected_dev,
            root_meta.mtime(),
            true,
            collect_records,
        ) {
            return Ok(measured);
        }
    }

    measure_directory_jwalk_inner(path, expected_dev, &root_meta, parallelism, collect_records)
}

fn measure_directory_jwalk_inner(
    path: &Path,
    expected_dev: u64,
    root_meta: &std::fs::Metadata,
    parallelism: jwalk::Parallelism,
    collect_records: bool,
) -> Result<MeasuredDir> {
    let mut stats = DirStats {
        newest_mtime_secs: root_meta.mtime(),
        ..Default::default()
    };
    let mut has_hardlinks = false;
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut hardlinks: Vec<HardlinkRecord> = Vec::new();

    // Detect immediate marker files at candidate top level.
    for marker in DIR_MARKERS {
        let mp = path.join(marker);
        if let Ok(m) = std::fs::symlink_metadata(&mp)
            && !m.file_type().is_symlink()
            && m.dev() == expected_dev
        {
            stats.markers.push((*marker).to_string());
        }
    }

    for entry in WalkDirGeneric::<((), Option<EntryMetaSnap>)>::new(path)
        .parallelism(parallelism)
        .follow_links(false)
        .skip_hidden(false)
        .process_read_dir(move |_depth, _path, _state, children| {
            // Capture symlink_metadata ONCE per child in parallel on worker threads,
            // pruning symlinks and cross-device mountpoints before descending.
            children.retain_mut(|res| match res {
                Ok(e) => {
                    if e.file_type.is_symlink() {
                        return false;
                    }
                    let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                        return false;
                    };
                    if m.file_type().is_symlink() || m.dev() != expected_dev {
                        return false;
                    }
                    let is_file = m.is_file();
                    let bytes = if is_file {
                        file_logical_or_sparse_bytes(&m)
                    } else {
                        0
                    };
                    e.client_state = Some(EntryMetaSnap {
                        mtime: m.mtime(),
                        bytes,
                        is_file,
                        dev: m.dev(),
                        ino: m.ino(),
                        nlink: m.nlink(),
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
        let Some(snap) = entry.client_state else {
            continue;
        };
        if snap.mtime > stats.newest_mtime_secs {
            stats.newest_mtime_secs = snap.mtime;
        }
        if snap.is_file {
            let ext = if snap.nlink > 1 {
                has_hardlinks = true;
                let key = (snap.dev, snap.ino);
                if seen_hardlinks.contains(&key) {
                    continue;
                }
                let ext = normalized_extension(&entry.path());
                if seen_hardlinks.len() < MAX_TRACKED_HARDLINKS {
                    seen_hardlinks.insert(key);
                    if collect_records {
                        hardlinks.push(HardlinkRecord {
                            dev: snap.dev,
                            ino: snap.ino,
                            bytes: snap.bytes,
                            ext: ext.clone(),
                        });
                    }
                }
                ext
            } else {
                normalized_extension(&entry.path())
            };
            stats.total_bytes = stats.total_bytes.saturating_add(snap.bytes);
            stats.file_count = stats.file_count.saturating_add(1);
            *stats.extension_bytes.entry(ext).or_insert(0) += snap.bytes;
        }
    }

    Ok(MeasuredDir {
        stats,
        has_hardlinks,
        hardlinks,
    })
}

fn normalized_extension(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| {
            let clean: String = s
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(12)
                .collect();
            if clean.is_empty() {
                "(none)".to_string()
            } else {
                format!(".{}", clean.to_ascii_lowercase())
            }
        })
        .unwrap_or_else(|| "(none)".to_string())
}

/// Sanitize a directory/file name before ever showing it to an AI advisor:
/// strip control characters, bidi overrides, newlines, and truncate to 64 ASCII chars.
pub fn sanitize_basename(path: &Path) -> String {
    let raw = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "<root>".to_string());
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && c.is_ascii_graphic())
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "<sanitized>".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use tempfile::TempDir;

    fn set_path_mtime(path: &Path, mtime_secs: i64) {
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

    #[test]
    fn multilevel_depth2_and_depth3_child_cache_hits_and_exact_invalidation() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let root = tmp.path().join("cutter_ci");
        let l1 = root.join("runs");
        let l2_cold = l1.join("archived_batch");
        let l2_hot = l1.join("active_batch");
        let l3_cold = l2_hot.join("old_shard");
        let l3_hot = l2_hot.join("live_shard");
        let l3_empty = l2_hot.join("empty_shard");
        std::fs::create_dir_all(&l2_cold).unwrap();
        std::fs::create_dir_all(&l3_cold).unwrap();
        std::fs::create_dir_all(&l3_hot).unwrap();
        std::fs::create_dir_all(&l3_empty).unwrap();

        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"ci\"\n").unwrap();

        // Depth-2 cold child: 80 files (>= DEEP_CHILD_CACHE_MIN_FILES)
        for i in 0..80usize {
            std::fs::write(l2_cold.join(format!("a_{:03}.o", i)), vec![1u8; 2048]).unwrap();
        }
        // Depth-3 cold child inside l2_hot: 520 files (>= HIERARCHICAL_RECURSE_MIN_FILES)
        for i in 0..520usize {
            std::fs::write(l3_cold.join(format!("s_{:04}.bin", i)), vec![2u8; 1024]).unwrap();
        }
        // Depth-3 hot sibling leaf: 5 active files
        for i in 0..5usize {
            std::fs::write(l3_hot.join(format!("live_{}.log", i)), vec![3u8; 512]).unwrap();
        }

        let now_ts = Utc::now().timestamp();
        let stable_ts = now_ts - 3 * 3_600; // 3 hours idle (>= 1h radar, < 24h cache)
        let hot_ts = now_ts - 120; // 2 minutes idle (always hot!)

        set_tree_mtime(&root, stable_ts);
        set_tree_mtime(&l3_hot, hot_ts);
        set_path_mtime(&l2_hot, hot_ts);
        set_path_mtime(&l1, hot_ts);
        set_path_mtime(&root, hot_ts);

        let dev = std::fs::symlink_metadata(&root).unwrap().dev();
        let cache = DirSizeCache::open(&state_dir).unwrap();

        // Run 1: primes depth 0, depth 1 (`runs`), and depth 2 (`archived_batch`, `active_batch`).
        let s1 = measure_directory_cached(
            Some(&cache),
            &root,
            dev,
            now_ts,
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        let live1 = measure_directory(&root, dev).unwrap();
        assert_eq!(s1.total_bytes, live1.total_bytes);
        assert_eq!(s1.file_count, live1.file_count);
        assert_eq!(s1.extension_bytes, live1.extension_bytes);
        assert_eq!(s1.markers, vec!["Cargo.toml"]);
        assert_eq!(cache.stats(), (0, 1));
        assert_eq!(cache.child_hits(), 0);

        // Run 2: depth 0 & depth 1 miss (hot), depth-2 `archived_batch` HITS in O(1),
        // and `active_batch` (prev_files = 525 >= 500) drills down to depth 2 to prime depth-3 `old_shard`!
        let s2 = measure_directory_cached(
            Some(&cache),
            &root,
            dev,
            now_ts + 30,
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        assert_eq!(s2.total_bytes, live1.total_bytes);
        assert_eq!(s2.file_count, live1.file_count);
        assert_eq!(
            cache.child_hits(),
            1,
            "expected depth-2 archived_batch cache hit on Run 2"
        );

        // Inject SQLite sentinels into BOTH depth-2 `archived_batch` and depth-3 `old_shard`
        // to prove Run 3 serves BOTH from SQLite without touching disk!
        cache.flush();
        let d2_sentinel: i64 = 50_000_000;
        let d3_sentinel: i64 = 70_000_000;
        {
            let conn = Connection::open(state_dir.join("dir_cache.sqlite")).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![d2_sentinel, l2_cold.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1,
                "depth-2 archived_batch must be persisted"
            );
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![d3_sentinel, l3_cold.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1,
                "depth-3 old_shard must be persisted"
            );
        }
        cache.reload_from_db();

        // Run 3: BOTH depth-2 (`archived_batch`) AND depth-3 (`old_shard`) HIT SQLite (+2 child_hits)!
        let s3 = measure_directory_cached(
            Some(&cache),
            &root,
            dev,
            now_ts + 60,
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        assert_eq!(
            cache.child_hits(),
            3,
            "expected both depth-2 and depth-3 child cache hits on Run 3"
        );
        assert!(
            s3.total_bytes >= (d2_sentinel + d3_sentinel) as u64,
            "expected both depth-2 and depth-3 sentinels to be served from SQLite, got {}",
            s3.total_bytes
        );

        // With stricter 24h stability (`CACHE_DIR_STABLE_SECS`), 3h-idle subdirs MUST MISS
        // and measure live (dropping both sentinels)!
        let s_strict = measure_directory_cached(
            Some(&cache),
            &root,
            dev,
            now_ts + 90,
            CACHE_DIR_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        assert_eq!(
            cache.child_hits(),
            3,
            "3h-idle subdirs must NOT hit under 24h stability threshold"
        );
        assert_eq!(s_strict.total_bytes, live1.total_bytes);
        assert_eq!(s_strict.file_count, live1.file_count);

        // Re-inject depth-2 sentinel, then modify depth-2 `archived_batch` on disk ->
        // MUST invalidate depth-2 immediately while depth-3 `old_shard` STILL hits!
        cache.flush();
        {
            let conn = Connection::open(state_dir.join("dir_cache.sqlite")).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![d2_sentinel, l2_cold.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1
            );
        }
        cache.reload_from_db();
        std::fs::write(l2_cold.join("added_file.o"), vec![9u8; 4096]).unwrap();
        set_path_mtime(&l2_cold.join("added_file.o"), now_ts - 60);
        set_path_mtime(&l2_cold, now_ts - 60);

        let s4 = measure_directory_cached(
            Some(&cache),
            &root,
            dev,
            now_ts + 120,
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        let live4 = measure_directory(&root, dev).unwrap();
        assert_eq!(
            cache.child_hits(),
            4,
            "modified depth-2 child must miss while untouched depth-3 old_shard still hits (+1)"
        );
        assert_eq!(s4.total_bytes, live4.total_bytes);
        assert_eq!(s4.file_count, live4.file_count);
        assert_eq!(s4.extension_bytes, live4.extension_bytes);

        // Advance past RADAR_DIR_CACHE_TTL_SECS -> cached depth-3 entry MUST expire!
        let hits_before_ttl = cache.child_hits();
        let s_ttl = measure_directory_cached(
            Some(&cache),
            &root,
            dev,
            now_ts + 120 + RADAR_DIR_CACHE_TTL_SECS + 1,
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
        )
        .unwrap();
        assert_eq!(
            cache.child_hits(),
            hits_before_ttl,
            "expired TTL must force live re-measurement of all children"
        );
        assert_eq!(s_ttl.total_bytes, live4.total_bytes);
        assert_eq!(s_ttl.file_count, live4.file_count);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_fast_list_dir_entries_chgtime_matches_symlink_metadata_ctime() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("chgtime_test");
        let sub = root.join("child_dir");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(root.join("file.bin"), vec![42u8; 4096]).unwrap();
        std::fs::write(sub.join("inner.txt"), b"hello").unwrap();

        let entries = fast_list_dir_entries(&root).unwrap();
        assert_eq!(entries.len(), 2);
        for fe in entries {
            let meta = std::fs::symlink_metadata(root.join(&fe.name)).unwrap();
            assert_eq!(
                fe.ctime_secs,
                Some(meta.ctime()),
                "ATTR_CMN_CHGTIME mismatch for {}",
                fe.name
            );
            assert_eq!(
                fe.mtime_secs,
                meta.mtime(),
                "ATTR_CMN_MODTIME mismatch for {}",
                fe.name
            );
            assert_eq!(
                fe.dev,
                Some(meta.dev()),
                "ATTR_CMN_DEVID mismatch for {}",
                fe.name
            );
            assert!(!fe.is_mountpoint);
        }
    }

    #[test]
    fn fs_bookmarks_roundtrip_and_upsert() {
        let tmp = TempDir::new().unwrap();
        let cache = DirSizeCache::open(tmp.path()).unwrap();
        assert!(cache.get_fs_bookmark("macos:fsevents").is_none());

        let bm1 = fsevents::FsBookmark {
            key: "macos:fsevents".into(),
            volume_uuid_or_boot_id: "UUID-AAA".into(),
            cursor: 123_456_789,
            overflow_epoch: 0,
            updated_at: 1_700_000_000,
            full_reconcile_at: 1_700_000_000,
        };
        cache.put_fs_bookmark(&bm1);
        assert_eq!(cache.get_fs_bookmark("macos:fsevents"), Some(bm1.clone()));

        let bm2 = fsevents::FsBookmark {
            cursor: u64::MAX - 7,
            overflow_epoch: 3,
            updated_at: 1_700_000_120,
            ..bm1
        };
        cache.put_fs_bookmark(&bm2);
        assert_eq!(cache.get_fs_bookmark("macos:fsevents"), Some(bm2));
    }

    #[test]
    fn measure_directory_cached_with_delta_hits_hot_clean_dir_and_rewalks_dirty_branch() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let root = tmp.path().join("hot_project");
        let clean_child = root.join("clean_crate");
        let dirty_child = root.join("dirty_crate");
        std::fs::create_dir_all(&clean_child).unwrap();
        std::fs::create_dir_all(&dirty_child).unwrap();

        // Both children have >= CHILD_CACHE_MIN_FILES (32) so depth-1 caching persists both.
        for i in 0..40usize {
            std::fs::write(clean_child.join(format!("c_{:02}.o", i)), vec![1u8; 2048]).unwrap();
            std::fs::write(dirty_child.join(format!("d_{:02}.o", i)), vec![2u8; 2048]).unwrap();
        }

        let dev = std::fs::symlink_metadata(&root).unwrap().dev();
        let now_ts = Utc::now().timestamp();
        // Brand-new HOT directory (modified 10s ago << 7-day cold_idle_secs!).
        set_tree_mtime(&root, now_ts - 10);

        let cache = DirSizeCache::open(&state_dir).unwrap();

        // 1. Prime cache without delta (cold miss -> walks disk and persists root + both children).
        let s1 = measure_directory_cached_with_delta(
            Some(&cache),
            &root,
            dev,
            now_ts,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            None,
        )
        .unwrap();
        let live1 = measure_directory(&root, dev).unwrap();
        assert_eq!(s1.total_bytes, live1.total_bytes);
        assert_eq!(s1.file_count, 80);
        assert_eq!(cache.stats(), (0, 1));

        // Inject sentinel into root row in SQLite to prove O(1) cache hit without touching disk!
        cache.flush();
        let root_sentinel: i64 = 99_000_000;
        let clean_child_sentinel: i64 = 44_000_000;
        {
            let conn = Connection::open(state_dir.join("dir_cache.sqlite")).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![root_sentinel, root.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1
            );
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![clean_child_sentinel, clean_child.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1
            );
        }
        cache.reload_from_db();

        // 2. With kernel-clean delta: HOT dir hits in O(1) (returns sentinel)!
        let clean_delta = fsevents::FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let s_hit = measure_directory_cached_with_delta(
            Some(&cache),
            &root,
            dev,
            now_ts + 15,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            Some(&clean_delta),
        )
        .unwrap();
        assert_eq!(cache.stats(), (1, 1), "hot kernel-clean dir MUST hit in O(1)");
        assert_eq!(s_hit.total_bytes, root_sentinel as u64);

        // 3. Mutate `dirty_crate` and pass a delta flagging ONLY `dirty_crate`:
        //    - Depth 0 (`root`) MUST miss & re-walk (dropping root_sentinel),
        //    - `clean_crate` (still HOT, still kernel-clean!) MUST hit SQLite in O(1) (keeping clean_child_sentinel),
        //    - `dirty_crate` MUST re-walk live and pick up the newly written file!
        std::fs::write(dirty_child.join("new_artifact.o"), vec![7u8; 8192]).unwrap();
        let mut dirty_delta = fsevents::FsChangeDelta {
            available: true,
            source: "test:dirty".into(),
            ..Default::default()
        };
        dirty_delta.record_dirty_dir(&dirty_child);

        let s_dirty = measure_directory_cached_with_delta(
            Some(&cache),
            &root,
            dev,
            now_ts + 30,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            Some(&dirty_delta),
        )
        .unwrap();
        assert_eq!(cache.stats(), (1, 2), "kernel-dirty root must miss depth 0");
        assert_eq!(
            cache.child_hits(),
            1,
            "untouched hot sibling clean_crate must hit in O(1) via delta"
        );
        assert_eq!(s_dirty.file_count, 81);
        assert!(
            s_dirty.total_bytes >= clean_child_sentinel as u64 + 8192,
            "expected clean_child sentinel + live dirty_child bytes, got {}",
            s_dirty.total_bytes
        );
    }

    #[test]
    fn prune_stale_is_throttled_to_once_per_hour() {
        let tmp = TempDir::new().unwrap();
        let cache = DirSizeCache::open(tmp.path()).unwrap();
        let base_ts: i64 = 1_800_000_000;

        let insert_row = |path: &str, cached_at: i64| {
            cache.upsert_batch(
                &[CacheUpsertRow {
                    path: PathBuf::from(path),
                    dev: 1,
                    top_mtime: cached_at,
                    top_ctime: cached_at,
                    has_hardlinks: false,
                    stats: DirStats {
                        total_bytes: 4096,
                        file_count: 1,
                        newest_mtime_secs: cached_at,
                        ..Default::default()
                    },
                }],
                cached_at,
            );
        };

        // Insert a stale row (> 30 days old) and a fresh row.
        insert_row("/tmp/stale_1", base_ts - 35 * 86_400);
        insert_row("/tmp/fresh_1", base_ts - 60);

        // First prune has no recorded timestamp -> runs immediately and deletes stale_1.
        assert_eq!(cache.prune_stale(base_ts), 1);
        assert!(cache.lookup("/tmp/stale_1").is_none());
        assert!(cache.lookup("/tmp/fresh_1").is_some());
        let bm = cache.get_fs_bookmark(DIR_CACHE_LAST_PRUNE_KEY).unwrap();
        assert_eq!(bm.updated_at, base_ts);

        // Insert another stale row and call prune_stale 5 minutes later (< 3600s) -> skipped!
        insert_row("/tmp/stale_2", base_ts - 35 * 86_400);
        assert_eq!(cache.prune_stale(base_ts + 300), 0);
        assert!(
            cache.lookup("/tmp/stale_2").is_some(),
            "throttled prune_stale within 1h must not execute DELETE"
        );

        // Call prune_stale at +3600s -> runs and deletes stale_2!
        assert_eq!(cache.prune_stale(base_ts + 3_600), 1);
        assert!(cache.lookup("/tmp/stale_2").is_none());
        assert!(cache.lookup("/tmp/fresh_1").is_some());
        let bm2 = cache.get_fs_bookmark(DIR_CACHE_LAST_PRUNE_KEY).unwrap();
        assert_eq!(bm2.updated_at, base_ts + 3_600);
    }

    #[test]
    fn dir_size_cache_kv_flush_and_preload_across_reopen() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let base_ts: i64 = 1_800_000_000;

        {
            let cache = DirSizeCache::open(&state_dir).unwrap();
            // Empty flush is an idempotent no-op.
            cache.flush();
            assert!(cache.get_kv("collector:nix", 300, base_ts).is_none());

            cache.put_kv("collector:nix", r#"{"dead_bytes":12345}"#.into(), base_ts);
            // Immediate lock-free memory hit BEFORE flush().
            assert_eq!(
                cache.get_kv("collector:nix", 300, base_ts + 120).as_deref(),
                Some(r#"{"dead_bytes":12345}"#)
            );
            // Expired max_age -> miss.
            assert!(cache.get_kv("collector:nix", 60, base_ts + 120).is_none());
            // Clock skew (now_ts < updated_at) -> miss.
            assert!(cache.get_kv("collector:nix", 300, base_ts - 1).is_none());

            // Also test dir_sizes + bookmark buffered persistence via explicit flush() + Drop.
            cache.upsert_batch(
                &[CacheUpsertRow {
                    path: PathBuf::from("/tmp/preloaded_dir"),
                    dev: 42,
                    top_mtime: base_ts - 500,
                    top_ctime: base_ts - 500,
                    has_hardlinks: false,
                    stats: DirStats {
                        total_bytes: 987_654,
                        file_count: 77,
                        newest_mtime_secs: base_ts - 500,
                        ..Default::default()
                    },
                }],
                base_ts,
            );
            cache.flush();
            // Update again without explicit flush -> Drop safety net must persist!
            cache.put_kv("collector:brew", r#"{"reclaimable":42}"#.into(), base_ts + 5);
        }

        // Reopen fresh handle: both flushed AND drop-flushed rows must be preloaded in memory!
        let reopened = DirSizeCache::open(&state_dir).unwrap();
        assert_eq!(
            reopened.get_kv("collector:nix", 300, base_ts + 100).as_deref(),
            Some(r#"{"dead_bytes":12345}"#)
        );
        assert_eq!(
            reopened.get_kv("collector:brew", 300, base_ts + 100).as_deref(),
            Some(r#"{"reclaimable":42}"#)
        );
        let dir_row = reopened
            .lookup("/tmp/preloaded_dir")
            .expect("preloaded dir_sizes row must survive reopen");
        assert_eq!(dir_row.size_bytes, 987_654);
        assert_eq!(dir_row.file_count, 77);
    }

    #[test]
    fn targeted_deep_dirty_branch_descent_caches_depth4_to_6_clean_siblings() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        // Simulate workspace/repo/target/debug/{build,incremental,deps}/{clean,dirty}
        // Depth 0: workspace
        // Depth 1: repo
        // Depth 2: target
        // Depth 3: debug
        // Depth 4: build (clean sibling) vs incremental (dirty ancestor)
        // Depth 5: clean_crate (clean sibling) vs active_crate (dirty leaf)
        let workspace = tmp.path().join("workspace");
        let debug_dir = workspace.join("repo/target/debug");
        let d4_clean_build = debug_dir.join("build");
        let d4_dirty_inc = debug_dir.join("incremental");
        let d5_clean_crate = d4_dirty_inc.join("clean_crate");
        let d5_dirty_crate = d4_dirty_inc.join("active_crate");
        std::fs::create_dir_all(&d4_clean_build).unwrap();
        std::fs::create_dir_all(&d5_clean_crate).unwrap();
        std::fs::create_dir_all(&d5_dirty_crate).unwrap();

        // Populate >= DEEP_CHILD_CACHE_MIN_FILES (64) in clean siblings so they qualify for caching.
        for i in 0..70usize {
            std::fs::write(d4_clean_build.join(format!("b_{:03}.o", i)), vec![1u8; 1024]).unwrap();
            std::fs::write(d5_clean_crate.join(format!("c_{:03}.o", i)), vec![2u8; 1024]).unwrap();
        }
        for i in 0..5usize {
            std::fs::write(d5_dirty_crate.join(format!("live_{}.o", i)), vec![3u8; 512]).unwrap();
        }

        let dev = std::fs::symlink_metadata(&workspace).unwrap().dev();
        let now_ts = Utc::now().timestamp();
        set_tree_mtime(&workspace, now_ts - 5);

        let cache = DirSizeCache::open(&state_dir).unwrap();

        // Scan 1 (mid-build): delta flags ONLY depth-5 `active_crate`.
        // Targeted dirty-branch descent must recurse depth 0 -> 1 -> 2 -> 3 -> 4 (`incremental`)
        // and persist clean depth-4 `build` and clean depth-5 `clean_crate`!
        let mut delta1 = fsevents::FsChangeDelta {
            available: true,
            source: "test:cargo_build".into(),
            ..Default::default()
        };
        delta1.record_dirty_dir(&d5_dirty_crate);

        let s1 = measure_directory_cached_with_delta(
            Some(&cache),
            &workspace,
            dev,
            now_ts,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            Some(&delta1),
        )
        .unwrap();
        let live1 = measure_directory(&workspace, dev).unwrap();
        assert_eq!(s1.total_bytes, live1.total_bytes);
        assert_eq!(s1.file_count, 145);

        // Flush and inject sentinels into depth-4 `build` and depth-5 `clean_crate`
        // to prove Scan 2 serves BOTH from cache without re-walking disk!
        cache.flush();
        let d4_sentinel: i64 = 11_000_000;
        let d5_sentinel: i64 = 22_000_000;
        {
            let conn = Connection::open(state_dir.join("dir_cache.sqlite")).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![d4_sentinel, d4_clean_build.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1,
                "depth-4 clean sibling `build` must be cached"
            );
            assert_eq!(
                conn.execute(
                    "UPDATE dir_sizes SET size_bytes = ?1 WHERE path = ?2",
                    params![d5_sentinel, d5_clean_crate.to_string_lossy().as_ref()],
                )
                .unwrap(),
                1,
                "depth-5 clean sibling `clean_crate` must be cached"
            );
        }
        cache.reload_from_db();

        // Scan 2: `active_crate` mutates again while `build` and `clean_crate` stay clean.
        std::fs::write(d5_dirty_crate.join("live_extra.o"), vec![9u8; 4096]).unwrap();
        let hits_before = cache.child_hits();
        let s2 = measure_directory_cached_with_delta(
            Some(&cache),
            &workspace,
            dev,
            now_ts + 10,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            Some(&delta1),
        )
        .unwrap();
        assert_eq!(
            cache.child_hits() - hits_before,
            2,
            "both depth-4 `build` and depth-5 `clean_crate` must hit cache during mid-build scan"
        );
        assert_eq!(s2.file_count, 146);
        assert!(
            s2.total_bytes >= (d4_sentinel + d5_sentinel) as u64 + 4096,
            "expected both deep sibling sentinels + live active_crate bytes, got {}",
            s2.total_bytes
        );
    }

    #[test]
    fn dir_size_cache_enables_wal_normal_sync_and_memory_temp_store() {
        let tmp = TempDir::new().unwrap();
        let cache = DirSizeCache::open(&tmp.path().join("state")).unwrap();
        let conn = cache.conn.lock().unwrap();
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        let temp_store: i64 = conn
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
        assert_eq!(synchronous, 1, "expected PRAGMA synchronous = NORMAL (1)");
        assert_eq!(temp_store, 2, "expected PRAGMA temp_store = MEMORY (2)");
    }

    #[test]
    fn macos_tcc_protected_path_classification_matches_external_volumes_and_user_folders() {
        let home = Path::new("/Users/moritz");
        assert!(is_macos_tcc_protected_path_in_home(
            Path::new("/Volumes/Dev"),
            Some(home)
        ));
        assert!(is_macos_tcc_protected_path_in_home(
            Path::new("/Volumes/Dev/projects/spice-work.noindex"),
            Some(home)
        ));
        assert!(!is_macos_tcc_protected_path_in_home(
            Path::new("/Volumes/Macintosh HD"),
            Some(home)
        ));
        for p in [
            "/Users/moritz/Downloads",
            "/Users/moritz/Downloads/archive.zip",
            "/Users/moritz/Desktop",
            "/Users/moritz/Documents/notes",
            "/Users/moritz/Pictures",
            "/Users/moritz/.Trash",
            "/Users/moritz/Library/Mail/V10",
            "/Users/moritz/Library/Application Support/AddressBook",
        ] {
            assert!(
                is_macos_tcc_protected_path_in_home(Path::new(p), Some(home)),
                "expected {} to be TCC-protected",
                p
            );
        }
        for p in [
            "/Users/moritz",
            "/Users/moritz/.cache/nix",
            "/Users/moritz/Library/Caches/Homebrew",
            "/tmp/pytest-of-moritz",
            "/var/tmp",
        ] {
            assert!(
                !is_macos_tcc_protected_path_in_home(Path::new(p), Some(home)),
                "expected {} NOT to be TCC-protected",
                p
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_fast_list_dir_entries_nlink_and_sizes_match_symlink_metadata() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("nlink_test");
        std::fs::create_dir_all(&root).unwrap();

        let single = root.join("single.bin");
        let linked_a = root.join("linked_a.bin");
        let linked_b = root.join("linked_b.bin");
        std::fs::write(&single, vec![1u8; 8192]).unwrap();
        std::fs::write(&linked_a, vec![2u8; 16384]).unwrap();
        std::fs::hard_link(&linked_a, &linked_b).unwrap();

        let entries = fast_list_dir_entries(&root).unwrap();
        assert_eq!(entries.len(), 3);
        for fe in entries {
            let meta = std::fs::symlink_metadata(root.join(&fe.name)).unwrap();
            assert_eq!(
                fe.nlink,
                Some(meta.nlink() as u32),
                "ATTR_FILE_LINKCOUNT mismatch for {}",
                fe.name
            );
            assert_eq!(
                fe.file_id,
                meta.ino(),
                "ATTR_CMN_FILEID mismatch for {}",
                fe.name
            );
            assert_eq!(
                fe.data_length,
                Some(meta.len()),
                "ATTR_FILE_DATALENGTH mismatch for {} (check XNU bit ordering!)",
                fe.name
            );
            assert!(
                fe.alloc_size.is_some_and(|a| a > 0),
                "ATTR_FILE_ALLOCSIZE missing for {}",
                fe.name
            );
        }
    }

    #[test]
    fn hardlink_deduplication_flat_cross_sibling_and_cached_with_schema_v2() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");

        // 1. Flat directory with 3 hardlinks to the same 64 KiB file (including different ext).
        let flat = tmp.path().join("flat");
        std::fs::create_dir_all(&flat).unwrap();
        let payload_len = 64 * 1024usize;
        std::fs::write(flat.join("orig.bin"), vec![0xAB; payload_len]).unwrap();
        std::fs::hard_link(flat.join("orig.bin"), flat.join("copy1.bin")).unwrap();
        std::fs::hard_link(flat.join("orig.bin"), flat.join("copy2.bak")).unwrap();

        let dev = std::fs::symlink_metadata(&flat).unwrap().dev();
        let expected_flat_bytes =
            file_logical_or_sparse_bytes(&std::fs::symlink_metadata(flat.join("orig.bin")).unwrap());

        let m_flat = measure_directory(&flat, dev).unwrap();
        let j_flat = measure_directory_jwalk(&flat, dev).unwrap();
        let s_flat = measure_directory_serial(&flat, dev).unwrap();
        assert_eq!(m_flat.total_bytes, expected_flat_bytes);
        assert_eq!(j_flat.total_bytes, expected_flat_bytes);
        assert_eq!(s_flat.total_bytes, expected_flat_bytes);
        assert_eq!(m_flat.file_count, 1);
        assert_eq!(j_flat.file_count, 1);
        assert_eq!(s_flat.file_count, 1);
        assert_eq!(
            m_flat.extension_bytes.values().sum::<u64>(),
            expected_flat_bytes
        );
        assert_eq!(
            j_flat.extension_bytes.values().sum::<u64>(),
            expected_flat_bytes
        );

        // 2. Cross-sibling hardlinks under `parent/{dir_a,dir_b}` + normal non-hardlinked `dir_plain`.
        // Make each child >= CHILD_CACHE_MIN_FILES (32) or >= 1 MiB so child caching applies!
        let parent = tmp.path().join("trash_sim");
        let dir_a = parent.join("nightly_a");
        let dir_b = parent.join("nightly_b");
        let dir_plain = parent.join("plain_dir");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_plain).unwrap();

        let big_size = 128 * 1024usize;
        std::fs::write(dir_a.join("big.bin"), vec![0xCD; big_size]).unwrap();
        std::fs::hard_link(dir_a.join("big.bin"), dir_b.join("big.bin")).unwrap();

        // Add 35 unique 1 KiB files in each child so every child exceeds CHILD_CACHE_MIN_FILES.
        for i in 0..35usize {
            std::fs::write(dir_a.join(format!("ua_{:02}.txt", i)), vec![1u8; 1024]).unwrap();
            std::fs::write(dir_b.join(format!("ub_{:02}.txt", i)), vec![2u8; 1024]).unwrap();
            std::fs::write(dir_plain.join(format!("up_{:02}.txt", i)), vec![3u8; 1024]).unwrap();
        }

        let big_bytes =
            file_logical_or_sparse_bytes(&std::fs::symlink_metadata(dir_a.join("big.bin")).unwrap());
        let unit_bytes = file_logical_or_sparse_bytes(
            &std::fs::symlink_metadata(dir_a.join("ua_00.txt")).unwrap(),
        );
        let expected_parent_bytes = big_bytes + (35 * 3) as u64 * unit_bytes;
        let expected_parent_files = 1 + 35 * 3;

        let now_ts = Utc::now().timestamp();
        let cold_ts = now_ts - 10 * 86_400;
        set_tree_mtime(&parent, cold_ts);

        // Verify uncached measurers report exact 1x (NOT 2x!).
        let m_parent = measure_directory(&parent, dev).unwrap();
        let j_parent = measure_directory_jwalk(&parent, dev).unwrap();
        let s_parent = measure_directory_serial(&parent, dev).unwrap();
        assert_eq!(m_parent.total_bytes, expected_parent_bytes);
        assert_eq!(j_parent.total_bytes, expected_parent_bytes);
        assert_eq!(s_parent.total_bytes, expected_parent_bytes);
        assert_eq!(m_parent.file_count, expected_parent_files);
        assert_eq!(j_parent.file_count, expected_parent_files);
        assert_eq!(s_parent.file_count, expected_parent_files);
        assert_eq!(
            m_parent.extension_bytes.values().sum::<u64>(),
            expected_parent_bytes
        );

        // Verify schema v2 one-time migration clears stale pre-v2 `dir_sizes` rows!
        {
            std::fs::create_dir_all(&state_dir).unwrap();
            let conn = Connection::open(state_dir.join("dir_cache.sqlite")).unwrap();
            conn.execute_batch(
                "CREATE TABLE dir_sizes (
                     path TEXT PRIMARY KEY,
                     dev INTEGER NOT NULL,
                     top_mtime INTEGER NOT NULL,
                     top_ctime INTEGER NOT NULL,
                     size_bytes INTEGER NOT NULL,
                     file_count INTEGER NOT NULL,
                     newest_mtime INTEGER NOT NULL,
                     cached_at INTEGER NOT NULL,
                     markers_json TEXT NOT NULL DEFAULT '[]',
                     ext_json TEXT NOT NULL DEFAULT '{}'
                 );
                 INSERT INTO dir_sizes VALUES (
                     '/stale/v1/row', 1, 100, 100, 999999, 10, 100, 100, '[]', '{}'
                 );",
            )
            .unwrap();
        }
        let cache = DirSizeCache::open(&state_dir).unwrap();
        assert!(
            cache.lookup("/stale/v1/row").is_none(),
            "schema v2 migration must clear stale pre-v2 dir_sizes rows"
        );
        assert_eq!(
            cache
                .get_fs_bookmark(DIR_CACHE_SCHEMA_KEY)
                .map(|b| b.cursor),
            Some(DIR_CACHE_SCHEMA_VERSION)
        );

        // Prime `dir_a` directly at depth 0 first (so `dir_a` is already cached with `has_hardlinks = true`).
        let a_only = measure_directory_cached_with_delta(
            Some(&cache),
            &dir_a,
            dev,
            now_ts,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            None,
        )
        .unwrap();
        assert_eq!(a_only.total_bytes, big_bytes + 35 * unit_bytes);
        assert!(cache.lookup(&dir_a).unwrap().has_hardlinks);

        // Now measure `parent` via `measure_directory_cached_with_delta` (must NOT double-count `big.bin`!).
        let c1 = measure_directory_cached_with_delta(
            Some(&cache),
            &parent,
            dev,
            now_ts,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            None,
        )
        .unwrap();
        assert_eq!(c1.total_bytes, expected_parent_bytes);
        assert_eq!(c1.file_count, expected_parent_files);
        assert_eq!(c1.extension_bytes.values().sum::<u64>(), expected_parent_bytes);
        assert!(cache.lookup(&parent).unwrap().has_hardlinks);
        assert!(cache.lookup(&dir_b).unwrap().has_hardlinks);
        assert!(!cache.lookup(&dir_plain).unwrap().has_hardlinks);

        // Depth-0 hit on clean delta serves exact 1x deduplicated size in O(1)!
        let clean_delta = fsevents::FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let hits_before = cache.stats().0;
        let c2 = measure_directory_cached_with_delta(
            Some(&cache),
            &parent,
            dev,
            now_ts + 10,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            Some(&clean_delta),
        )
        .unwrap();
        assert_eq!(cache.stats().0, hits_before + 1);
        assert_eq!(c2.total_bytes, expected_parent_bytes);

        // Add a 3rd hardlinked sibling `dir_c/big.bin` AND test the `cp -al` Day-1 -> Day-2 case:
        // hardlink a file from previously non-hardlinked cached `dir_plain/up_00.txt` into `dir_c`
        // WITHOUT modifying `dir_plain`'s directory mtime/ctime! Both `big.bin` (3 links) and
        // `up_00.txt` (2 links) must deduplicate to EXACTLY 1x!
        let dir_c = parent.join("nightly_c");
        std::fs::create_dir_all(&dir_c).unwrap();
        std::fs::hard_link(dir_a.join("big.bin"), dir_c.join("big.bin")).unwrap();
        std::fs::hard_link(dir_plain.join("up_00.txt"), dir_c.join("up_00_linked.txt")).unwrap();
        std::fs::write(dir_c.join("uc_00.txt"), vec![4u8; 1024]).unwrap();

        let mut dirty_delta = fsevents::FsChangeDelta {
            available: true,
            source: "test:dirty_c".into(),
            ..Default::default()
        };
        dirty_delta.record_dirty_dir(&dir_c);
        let c3 = measure_directory_cached_with_delta(
            Some(&cache),
            &parent,
            dev,
            now_ts + 20,
            DEFAULT_DIR_CACHE_COLD_IDLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            Some(&dirty_delta),
        )
        .unwrap();
        assert_eq!(c3.total_bytes, expected_parent_bytes + unit_bytes);
        assert_eq!(c3.file_count, expected_parent_files + 1);
        assert_eq!(
            c3.extension_bytes.values().sum::<u64>(),
            expected_parent_bytes + unit_bytes
        );
        // `dir_plain` is now marked `has_hardlinks = true` after the cp -al re-measurement!
        assert!(cache.lookup(&dir_plain).unwrap().has_hardlinks);

        // Flush and reopen: v2 schema is already 2, so cached rows survive reopen!
        cache.flush();
        let reopened = DirSizeCache::open(&state_dir).unwrap();
        let persisted_parent = reopened
            .lookup(&parent)
            .expect("v2 dir_sizes rows must survive subsequent reopen");
        assert_eq!(persisted_parent.size_bytes, expected_parent_bytes + unit_bytes);
        assert!(persisted_parent.has_hardlinks);
    }
}

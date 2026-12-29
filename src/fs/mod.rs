pub mod volume;

use crate::error::{Result, WsgcError};
use jwalk::WalkDirGeneric;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Default cold-idle threshold (7 days) before `DirSizeCache` will serve a cached directory size.
/// Directories with any file modified more recently than this are ALWAYS measured live.
pub const DEFAULT_DIR_CACHE_COLD_IDLE_SECS: i64 = 7 * 86_400;

/// Default TTL (12 hours) for cached cold directory measurements.
pub const DEFAULT_DIR_CACHE_TTL_SECS: i64 = 12 * 3_600;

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

/// Returns true if the given path is forbidden as a managed cleanup root.
pub fn is_hard_denied_root(path: &Path) -> bool {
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

/// Walk a candidate directory in parallel with `jwalk`, never following symlinks
/// and never crossing filesystem boundaries (`st_dev != root_dev`).
///
/// Automatically falls back to serial `jwalk` traversal when already running inside
/// a Rayon worker thread (e.g. from `radar`'s parallel zone scan) to prevent thread-pool
/// starvation / `busy_timeout` truncation.
pub fn measure_directory(path: &Path, expected_dev: u64) -> Result<DirStats> {
    let parallelism = if jwalk::rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: std::time::Duration::from_secs(10),
        }
    };
    measure_directory_with_parallelism(path, expected_dev, parallelism)
}

/// Incremental SQLite-backed directory size cache (`<state_dir>/dir_cache.sqlite`).
///
/// Thread-safe (`Send + Sync`) so parallel scanners (like `radar`) can share a single
/// cache instance while disk walks run lock-free across worker threads.
pub struct DirSizeCache {
    conn: Mutex<Connection>,
    hits: AtomicUsize,
    misses: AtomicUsize,
}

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
}

impl DirSizeCache {
    /// Open (or create) `<state_dir>/dir_cache.sqlite` in WAL mode with `busy_timeout=3000`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(state_dir).map_err(|source| WsgcError::Io {
            path: state_dir.to_path_buf(),
            source,
        })?;
        let db_path = state_dir.join("dir_cache.sqlite");
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 3000;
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
                 ext_json TEXT NOT NULL DEFAULT '{}'
             );",
        )?;
        // Forward-compatible migration if a minimal 8-column table already existed.
        let _ = conn.execute(
            "ALTER TABLE dir_sizes ADD COLUMN markers_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE dir_sizes ADD COLUMN ext_json TEXT NOT NULL DEFAULT '{}'",
            [],
        );
        Ok(Self {
            conn: Mutex::new(conn),
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
        })
    }

    /// Best-effort open for read-only callers that should degrade gracefully if `state_dir` is unwritable.
    pub fn open_optional(state_dir: &Path) -> Option<Self> {
        Self::open(state_dir).ok()
    }

    /// Return `(hits, misses)` recorded on this cache handle.
    pub fn stats(&self) -> (usize, usize) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// Drop cached directory entries older than 30 days relative to `now_ts`.
    pub fn prune_stale(&self, now_ts: i64) -> usize {
        let cutoff = now_ts - 30 * 86_400;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM dir_sizes WHERE cached_at < ?1", params![cutoff])
            .unwrap_or(0)
    }

    fn lookup(&self, path_key: &str) -> Option<CachedDirRow> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT dev, top_mtime, top_ctime, size_bytes, file_count, newest_mtime, cached_at, markers_json, ext_json
             FROM dir_sizes WHERE path = ?1",
            params![path_key],
            |row| {
                Ok(CachedDirRow {
                    dev: row.get::<_, i64>(0)? as u64,
                    top_mtime: row.get(1)?,
                    top_ctime: row.get(2)?,
                    size_bytes: row.get::<_, i64>(3)?.max(0) as u64,
                    file_count: row.get::<_, i64>(4)?.max(0) as u64,
                    newest_mtime: row.get(5)?,
                    cached_at: row.get(6)?,
                    markers_json: row.get(7)?,
                    ext_json: row.get(8)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert(
        &self,
        path_key: &str,
        dev: u64,
        top_mtime: i64,
        top_ctime: i64,
        stats: &DirStats,
        cached_at: i64,
    ) {
        let markers_json = serde_json::to_string(&stats.markers).unwrap_or_else(|_| "[]".into());
        let ext_json =
            serde_json::to_string(&stats.extension_bytes).unwrap_or_else(|_| "{}".into());
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let _ = conn.execute(
            "INSERT INTO dir_sizes (
                 path, dev, top_mtime, top_ctime, size_bytes, file_count, newest_mtime, cached_at, markers_json, ext_json
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(path) DO UPDATE SET
                 dev = excluded.dev,
                 top_mtime = excluded.top_mtime,
                 top_ctime = excluded.top_ctime,
                 size_bytes = excluded.size_bytes,
                 file_count = excluded.file_count,
                 newest_mtime = excluded.newest_mtime,
                 cached_at = excluded.cached_at,
                 markers_json = excluded.markers_json,
                 ext_json = excluded.ext_json",
            params![
                path_key,
                dev as i64,
                top_mtime,
                top_ctime,
                stats.total_bytes as i64,
                stats.file_count as i64,
                stats.newest_mtime_secs,
                cached_at,
                markers_json,
                ext_json,
            ],
        );
    }
}

/// Measure a directory using `DirSizeCache` when it is genuinely cold and unchanged.
///
/// Serves the cached `DirStats` without walking disk ONLY when ALL of the following hold:
/// 1. `symlink_metadata(path)` matches cached `(dev, top_mtime, top_ctime)`
/// 2. `0 <= now_ts - cached_at < ttl_secs` (cache entry is within TTL)
/// 3. `now_ts - newest_mtime >= cold_idle_secs` (genuinely cold directory; active/warm
///    directories are ALWAYS measured live!)
///
/// Otherwise walks the directory live via `measure_directory(path, expected_dev)` and
/// upserts the fresh result into `dir_sizes`.
pub fn measure_directory_cached(
    cache: Option<&DirSizeCache>,
    path: &Path,
    expected_dev: u64,
    now_ts: i64,
    cold_idle_secs: i64,
    ttl_secs: i64,
) -> Result<DirStats> {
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

    let top_mtime = root_meta.mtime();
    let top_ctime = root_meta.ctime();
    let path_key = path.to_string_lossy();

    if let Some(c) = cache {
        if let Some(row) = c.lookup(path_key.as_ref()) {
            let cache_age = now_ts.saturating_sub(row.cached_at);
            let idle_age = now_ts.saturating_sub(row.newest_mtime);
            if row.dev == expected_dev
                && row.top_mtime == top_mtime
                && row.top_ctime == top_ctime
                && now_ts >= row.cached_at
                && cache_age < ttl_secs
                && idle_age >= cold_idle_secs
            {
                c.hits.fetch_add(1, Ordering::Relaxed);
                let markers: Vec<String> =
                    serde_json::from_str(&row.markers_json).unwrap_or_default();
                let extension_bytes: BTreeMap<String, u64> =
                    serde_json::from_str(&row.ext_json).unwrap_or_default();
                return Ok(DirStats {
                    total_bytes: row.size_bytes,
                    file_count: row.file_count,
                    newest_mtime_secs: row.newest_mtime,
                    extension_bytes,
                    markers,
                });
            }
        }
        c.misses.fetch_add(1, Ordering::Relaxed);
    }

    let stats = measure_directory(path, expected_dev)?;
    if let Some(c) = cache {
        c.upsert(
            path_key.as_ref(),
            expected_dev,
            top_mtime,
            top_ctime,
            &stats,
            now_ts,
        );
    }
    Ok(stats)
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
    pub uid: u32,
    pub file_id: u64,
    /// Number of immediate items inside a directory (`ATTR_DIR_ENTRYCOUNT` on macOS).
    /// On APFS, `Some(0)` guarantees an empty directory without any `open()`/`lstat()`/`readdir()`.
    pub dir_entry_count: Option<u32>,
    /// True if this directory is a filesystem mountpoint or automount trigger.
    pub is_mountpoint: bool,
    /// Physical allocated bytes on disk for regular files (`ATTR_FILE_ALLOCSIZE`).
    pub alloc_size: Option<u64>,
    /// Logical byte length for regular files (`ATTR_FILE_DATALENGTH`).
    pub data_length: Option<u64>,
}

/// High-throughput flat directory listing on macOS using `getattrlistbulk(2)`.
///
/// Fetches name, device ID, object type, mtime, owner UID, file ID (inode),
/// directory entry count (`ATTR_DIR_ENTRYCOUNT`), mountpoint status, and file
/// allocated/logical sizes in bulk 64 KiB batches — eliminating per-entry `lstat()`
/// and `open()`/`readdir()` calls on empty directories (e.g. hundreds of thousands of
/// empty `.tmp*` dirs in `$TMPDIR`).
///
/// Never follows symlinks (opens `dir` with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`,
/// and `getattrlistbulk` always returns link metadata for symlinks).
#[cfg(target_os = "macos")]
pub fn fast_list_dir_entries(dir: &Path) -> std::io::Result<Vec<FastDirEntry>> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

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
        | libc::ATTR_CMN_OWNERID
        | libc::ATTR_CMN_FILEID
        | ATTR_CMN_ERROR;
    attr_list.dirattr = libc::ATTR_DIR_ENTRYCOUNT | libc::ATTR_DIR_MOUNTSTATUS;
    attr_list.fileattr = libc::ATTR_FILE_ALLOCSIZE | libc::ATTR_FILE_DATALENGTH;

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

    // File attributes in strictly ascending bit order.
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
        uid,
        file_id,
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
}

fn measure_directory_with_parallelism(
    path: &Path,
    expected_dev: u64,
    parallelism: jwalk::Parallelism,
) -> Result<DirStats> {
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

    if root_meta.is_file() {
        let allocated = root_meta.blocks().saturating_mul(512);
        let bytes = if allocated > 0 && allocated < root_meta.len() {
            allocated
        } else {
            root_meta.len()
        };
        stats.total_bytes = bytes;
        stats.file_count = 1;
        let ext = normalized_extension(path);
        *stats.extension_bytes.entry(ext).or_insert(0) += bytes;
        return Ok(stats);
    }

    // Detect immediate marker files at candidate top level.
    for marker in [
        "CACHEDIR.TAG",
        ".rustc_info.json",
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        ".git",
        ".wsgc.toml",
        ".keep",
        ".fs-commit",
    ] {
        if path.join(marker).exists() {
            stats.markers.push(marker.to_string());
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
                        let allocated = m.blocks().saturating_mul(512);
                        if allocated > 0 && allocated < m.len() {
                            allocated
                        } else {
                            m.len()
                        }
                    } else {
                        0
                    };
                    e.client_state = Some(EntryMetaSnap {
                        mtime: m.mtime(),
                        bytes,
                        is_file,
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
            stats.total_bytes = stats.total_bytes.saturating_add(snap.bytes);
            stats.file_count = stats.file_count.saturating_add(1);
            let ext = normalized_extension(&entry.path());
            *stats.extension_bytes.entry(ext).or_insert(0) += snap.bytes;
        }
    }

    Ok(stats)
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

use crate::fs::DirSizeCache;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
#[cfg(target_os = "macos")]
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Periodic full-reconciliation interval (6 hours) even when kernel deltas are healthy.
pub const FULL_RECONCILE_INTERVAL_SECS: i64 = 6 * 3_600;

/// Default Linux root-telemetry fanotify dirty-directory journal path.
pub const DEFAULT_LINUX_FANOTIFY_JOURNAL_PATH: &str = "/run/wsgc-root-telemetry/dirty-dirs.json";

/// Maximum age (10 minutes) of the Linux fanotify journal before failing safe to full scan.
pub const LINUX_FANOTIFY_MAX_STALE_SECS: i64 = 600;

/// Maximum Linux fanotify journal file size we will read into memory (64 MiB defensive cap).
const MAX_FANOTIFY_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

/// SQLite `fs_bookmarks.key` for macOS one-shot FSEvents replay.
pub const MACOS_FSEVENTS_BOOKMARK_KEY: &str = "macos:fsevents";

/// SQLite `fs_bookmarks.key` for macOS live `wsgc fs-journal` daemon (`dirty-dirs.json`).
pub const MACOS_FSEVENTS_LIVE_BOOKMARK_KEY: &str = "macos:fsevents_live";

/// SQLite `fs_bookmarks.key` for Linux fanotify journal.
pub const LINUX_FANOTIFY_BOOKMARK_KEY: &str = "linux:fanotify";

/// SQLite `fs_bookmarks.key` for persisted Linux Btrfs subvolume generations.
pub const LINUX_FANOTIFY_BTRFS_GENS_BOOKMARK_KEY: &str = "linux:fanotify:btrfs_gens";

/// Kernel-proven filesystem change delta captured since the previous persisted `FsBookmark`.
#[derive(Debug, Clone, Default)]
pub struct FsChangeDelta {
    pub available: bool,
    pub source: String,
    pub dirty_dirs: HashSet<PathBuf>,
    pub dirty_ancestors: HashSet<PathBuf>,
    pub must_rescan_subtrees: HashSet<PathBuf>,
    pub untracked_subtrees: HashSet<PathBuf>,
    pub fd_write_only_mounts: Vec<PathBuf>,
    pub clean_btrfs_subvols: HashSet<PathBuf>,
    pub next_bookmark: Option<FsBookmark>,
    pub extra_bookmarks: Vec<FsBookmark>,
    pub event_count: usize,
}

/// Persisted cursor stored in `dir_cache.sqlite` (`fs_bookmarks` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsBookmark {
    pub key: String, // e.g. "macos:fsevents" or "linux:fanotify"
    pub volume_uuid_or_boot_id: String,
    pub cursor: u64, // FSEventStreamEventId or fanotify seq
    pub overflow_epoch: u64,
    pub updated_at: i64,
    pub full_reconcile_at: i64,
}

/// Zero-syscall path normalization aligning event paths and query paths across
/// trailing slashes and macOS `/tmp`, `/var`, `/etc` -> `/private/...` firmlinks/symlinks.
pub fn normalize_event_path(p: &Path) -> PathBuf {
    let mut bytes = p.as_os_str().as_bytes();
    while bytes.len() > 1 && bytes.ends_with(b"/") {
        bytes = &bytes[..bytes.len() - 1];
    }

    #[cfg(target_os = "macos")]
    {
        for prefix in [b"/tmp".as_slice(), b"/var".as_slice(), b"/etc".as_slice()] {
            if bytes == prefix
                || (bytes.len() > prefix.len()
                    && bytes.starts_with(prefix)
                    && bytes[prefix.len()] == b'/')
            {
                let mut out = Vec::with_capacity(b"/private".len() + bytes.len());
                out.extend_from_slice(b"/private");
                out.extend_from_slice(bytes);
                return PathBuf::from(std::ffi::OsStr::from_bytes(&out));
            }
        }
    }

    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

/// Deduplicate and collapse redundant descendant paths: sorts shallowest-first and drops
/// any path that already `starts_with` an earlier kept ancestor, returning a sorted list.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn collapse_watch_paths(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.as_os_str().len().cmp(&b.as_os_str().len()))
            .then_with(|| a.cmp(b))
    });
    let mut kept: Vec<PathBuf> = Vec::with_capacity(paths.len());
    for p in paths {
        if p.as_os_str().is_empty() {
            continue;
        }
        if kept.iter().any(|existing| p.starts_with(existing)) {
            continue;
        }
        kept.push(p);
    }
    kept.sort();
    kept
}

/// Compact deterministic hash of a sorted canonical `paths_to_watch` list so any change
/// to configured `watch_roots` automatically invalidates the saved FSEvents bookmark.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn hash_watch_paths(sorted_paths: &[PathBuf]) -> String {
    let mut hasher = blake3::Hasher::new();
    for p in sorted_paths {
        hasher.update(p.as_os_str().as_bytes());
        hasher.update(b"\0");
    }
    let hex = hasher.finalize().to_hex();
    hex.as_str()[..16].to_string()
}

impl FsChangeDelta {
    /// Record a normal dirty directory event and mark all strict ancestors dirty.
    pub fn record_dirty_dir(&mut self, dir: &Path) {
        if dir.as_os_str().is_empty() {
            return;
        }
        let norm = normalize_event_path(dir);
        if norm.as_os_str().is_empty() {
            return;
        }
        for anc in norm.ancestors().skip(1) {
            self.dirty_ancestors.insert(anc.to_path_buf());
        }
        self.dirty_dirs.insert(norm);
        self.event_count = self.event_count.saturating_add(1);
    }

    /// Record a `MustScanSubDirs` / `RootChanged` / `Mount` / `Unmount` subtree invalidation.
    pub fn record_must_rescan_subtree(&mut self, dir: &Path) {
        if dir.as_os_str().is_empty() {
            return;
        }
        let norm = normalize_event_path(dir);
        if norm.as_os_str().is_empty() {
            return;
        }
        for anc in norm.ancestors().skip(1) {
            self.dirty_ancestors.insert(anc.to_path_buf());
        }
        self.must_rescan_subtrees.insert(norm);
        self.event_count = self.event_count.saturating_add(1);
    }

    /// Record a subtree whose underlying volume lacks kernel FSEvents tracking (e.g. SMB/NFS
    /// or sandboxed `/nix`). Unlike `record_must_rescan_subtree`, callers may still fall back
    /// to standard cold `(dev, top_mtime, top_ctime)` caching rather than treating the subtree
    /// as actively mutated.
    pub fn record_untracked_subtree(&mut self, dir: &Path) {
        if dir.as_os_str().is_empty() {
            return;
        }
        let norm = normalize_event_path(dir);
        if !norm.as_os_str().is_empty() {
            self.untracked_subtrees.insert(norm);
        }
    }

    /// Returns `true` when `dir` lies under a volume/subtree with no kernel event coverage.
    pub fn is_untracked_subtree(&self, dir: &Path) -> bool {
        if self.untracked_subtrees.is_empty() {
            return false;
        }
        let norm = normalize_event_path(dir);
        norm.ancestors()
            .any(|anc| self.untracked_subtrees.contains(anc))
    }

    /// Returns `true` ONLY when kernel telemetry proves that NOTHING inside `dir`
    /// (at any depth) has changed since the last persisted bookmark.
    pub fn is_subtree_clean(&self, dir: &Path) -> bool {
        if !self.available || self.is_untracked_subtree(dir) {
            return false;
        }
        let norm = normalize_event_path(dir);
        if self.dirty_dirs.contains(&norm) || self.dirty_ancestors.contains(&norm) {
            return false;
        }
        if !self.must_rescan_subtrees.is_empty()
            && norm
                .ancestors()
                .any(|anc| self.must_rescan_subtrees.contains(anc))
        {
            return false;
        }
        true
    }

    /// Returns `true` ONLY when kernel telemetry proves that the immediate directory
    /// listing of `dir` itself did not change (even if a deeper subdirectory changed).
    pub fn is_dir_itself_clean(&self, dir: &Path) -> bool {
        if !self.available || self.is_untracked_subtree(dir) {
            return false;
        }
        let norm = normalize_event_path(dir);
        if self.dirty_dirs.contains(&norm) {
            return false;
        }
        if !self.must_rescan_subtrees.is_empty()
            && norm
                .ancestors()
                .any(|anc| self.must_rescan_subtrees.contains(anc))
        {
            return false;
        }
        true
    }

    /// Returns `true` when `self.available`, `dir` is tracked, a strict descendant inside
    /// `dir` changed (`dirty_ancestors`), and `dir` does NOT fall under a `must_rescan_subtree`
    /// (allowing callers to descend down ONLY this dirty branch while skipping clean siblings).
    pub fn is_dirty_ancestor(&self, dir: &Path) -> bool {
        if !self.available || self.is_untracked_subtree(dir) {
            return false;
        }
        let norm = normalize_event_path(dir);
        if !self.dirty_ancestors.contains(&norm) {
            return false;
        }
        if !self.must_rescan_subtrees.is_empty()
            && norm
                .ancestors()
                .any(|anc| self.must_rescan_subtrees.contains(anc))
        {
            return false;
        }
        true
    }

    /// Returns `true` ONLY when `self.available` AND `path` falls under an `fd_write_only`
    /// mount (which captures writes/close-writes but not pure unlink/rename events) AND is
    /// NOT covered by an unchanged Btrfs subvolume in `clean_btrfs_subvols` (resolved using
    /// the longest matching mount/subvolume prefix).
    ///
    /// On macOS `FSEvents` and Linux `fid_full`, `fd_write_only_mounts` is empty so this
    /// always returns `false`.
    pub fn requires_meta_check_for(&self, path: &Path) -> bool {
        if !self.available || self.fd_write_only_mounts.is_empty() {
            return false;
        }
        let norm = normalize_event_path(path);

        let best_fd_mount = self
            .fd_write_only_mounts
            .iter()
            .map(|m| normalize_event_path(m))
            .filter(|m| norm.starts_with(m))
            .max_by_key(|m| m.as_os_str().len());

        let Some(fd_mount) = best_fd_mount else {
            return false;
        };

        let best_clean_subvol = self
            .clean_btrfs_subvols
            .iter()
            .map(|s| normalize_event_path(s))
            .filter(|s| norm.starts_with(s))
            .max_by_key(|s| s.as_os_str().len());

        !matches!(
            best_clean_subvol,
            Some(clean_sv) if clean_sv.as_os_str().len() >= fd_mount.as_os_str().len()
        )
    }

    /// Return deduplicated, sorted immediate child paths strictly inside `parent` that
    /// contain at least one entry in `dirty_dirs` or `must_rescan_subtrees`.
    pub fn dirty_children_of(&self, parent: &Path) -> Vec<PathBuf> {
        let norm = normalize_event_path(parent);
        if norm.as_os_str().is_empty() {
            return Vec::new();
        }
        let mut children: HashSet<PathBuf> = HashSet::new();
        for p in self
            .dirty_dirs
            .iter()
            .chain(self.must_rescan_subtrees.iter())
        {
            let p_norm = normalize_event_path(p);
            if p_norm != norm
                && let Ok(rel) = p_norm.strip_prefix(&norm)
                && let Some(first_comp) = rel.components().next()
            {
                children.insert(norm.join(first_comp));
            }
        }
        let mut out: Vec<PathBuf> = children.into_iter().collect();
        out.sort();
        out
    }
}

/// Return macOS `kern.bootsessionuuid` (stable per-boot UUID string) for live FSEvents journals.
#[cfg(target_os = "macos")]
pub(crate) fn macos_boot_session_uuid() -> Option<String> {
    macos::macos_boot_session_uuid_impl()
}

/// Capture the kernel filesystem change delta since the last saved `FsBookmark`.
///
/// - On macOS: performs a fast one-shot `FSEvents` historical replay (or <1ms zero-event
///   short-circuit when `saved.cursor == FSEventsGetCurrentEventId()`).
/// - On Linux: reads the root-telemetry `fanotify` dirty-directory journal JSON.
/// - Fail-safe everywhere: any gap, overflow, UUID/boot-id change, stale journal, or
///   6-hour periodic reconciliation returns `available = false` while populating
///   `next_bookmark` so the following scan can use the fast path.
pub fn capture_fs_delta(
    dir_cache: Option<&DirSizeCache>,
    watch_roots: &[PathBuf],
    fanotify_journal_path: Option<&Path>,
    now_ts: i64,
) -> FsChangeDelta {
    #[cfg(target_os = "macos")]
    {
        // On macOS, default to zero-FSEvents stat-cache mode (`DirSizeCache` preloaded in-memory
        // + active-build skip-walk) so `wsgc` NEVER pokes `fseventsd` or triggers historical
        // `.fseventsd` disk-log replays (which can spin up `fseventsd` CPU/RAM on large volumes).
        //
        // Opt-in live journal: if the user explicitly runs `wsgc fs-journal`, read its ring
        // buffer directly in ~0.1ms (still zero `.fseventsd` replay).
        if let Some(jp) = fanotify_journal_path
            && let Some(live) = macos::try_capture_macos_live_journal(dir_cache, jp, now_ts)
        {
            return live;
        }
        // Opt-in legacy historical replay ONLY when `WSGC_MACOS_FSEVENTS_REPLAY=1` is set.
        let replay_opt_in = std::env::var("WSGC_MACOS_FSEVENTS_REPLAY")
            .ok()
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            });
        if replay_opt_in {
            return macos::capture_macos_fsevents_delta(dir_cache, watch_roots, now_ts);
        }
        let _ = watch_roots;
        FsChangeDelta {
            available: false,
            source: "macos:stat-cache (fsevents disabled)".into(),
            ..Default::default()
        }
    }

    #[cfg(target_os = "linux")]
    {
        let _ = watch_roots;
        capture_linux_fanotify_delta(dir_cache, fanotify_journal_path, now_ts)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (dir_cache, watch_roots, fanotify_journal_path, now_ts);
        FsChangeDelta {
            available: false,
            source: "unsupported".into(),
            ..Default::default()
        }
    }
}

/// Persist `delta.next_bookmark` and any `delta.extra_bookmarks` into `dir_cache.sqlite`
/// AFTER a scan finishes.
pub fn commit_fs_bookmark(dir_cache: Option<&DirSizeCache>, delta: &FsChangeDelta) {
    if let Some(cache) = dir_cache {
        if let Some(bm) = delta.next_bookmark.as_ref() {
            cache.put_fs_bookmark(bm);
        }
        for extra in &delta.extra_bookmarks {
            cache.put_fs_bookmark(extra);
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct FanotifyJournal {
    boot_id: String,
    mount_point: String,
    #[serde(default)]
    mode: String,
    overflow_epoch: u64,
    seq: u64,
    min_seq: u64,
    updated_at: i64,
    #[serde(default)]
    btrfs_subvol_gens: BTreeMap<String, u64>,
    events: Vec<FanotifyEvent>,
}

#[derive(Debug, Clone, Deserialize)]
struct FanotifyEvent {
    seq: u64,
    dir: String,
}

/// Read and validate the Linux `fanotify` dirty-directory journal JSON.
/// Compiled on all Unix platforms so cross-platform unit tests verify every fallback edge case.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn capture_linux_fanotify_delta(
    dir_cache: Option<&DirSizeCache>,
    fanotify_journal_path: Option<&Path>,
    now_ts: i64,
) -> FsChangeDelta {
    let journal_path =
        fanotify_journal_path.unwrap_or(Path::new(DEFAULT_LINUX_FANOTIFY_JOURNAL_PATH));

    let Ok(meta) = std::fs::symlink_metadata(journal_path) else {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (missing)".into(),
            ..Default::default()
        };
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (rejected non-regular/symlink)".into(),
            ..Default::default()
        };
    }
    if meta.len() > MAX_FANOTIFY_JOURNAL_BYTES {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (oversized journal)".into(),
            ..Default::default()
        };
    }
    if now_ts.saturating_sub(meta.mtime()) > LINUX_FANOTIFY_MAX_STALE_SECS {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (stale mtime)".into(),
            ..Default::default()
        };
    }

    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(journal_path)
    else {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (open failed)".into(),
            ..Default::default()
        };
    };
    let mut raw = String::new();
    if file.read_to_string(&mut raw).is_err() {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (read failed)".into(),
            ..Default::default()
        };
    }

    #[allow(unused_mut)]
    let Ok(mut journal) = serde_json::from_str::<FanotifyJournal>(&raw) else {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (invalid json)".into(),
            ..Default::default()
        };
    };
    if journal.boot_id.trim().is_empty() {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (empty boot_id)".into(),
            ..Default::default()
        };
    }
    if journal.updated_at > 0
        && now_ts.saturating_sub(journal.updated_at) > LINUX_FANOTIFY_MAX_STALE_SECS
    {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (stale updated_at)".into(),
            ..Default::default()
        };
    }

    // Unprivileged fallback: on Linux Btrfs hosts where `wsgc-fs-journal` runs inside a
    // restricted mount namespace and reports empty `btrfs_subvol_gens`, read subvolume
    // generations directly via unprivileged `BTRFS_IOC_GET_SUBVOL_INFO` (~0.05ms)!
    #[cfg(target_os = "linux")]
    if journal.btrfs_subvol_gens.is_empty() && journal.mode == "fd_write_only" {
        journal.btrfs_subvol_gens = crate::fs::fanotify_daemon::collect_btrfs_subvol_gens();
    }

    let extra_bookmarks: Vec<FsBookmark> = if journal.btrfs_subvol_gens.is_empty() {
        Vec::new()
    } else {
        let gens_json =
            serde_json::to_string(&journal.btrfs_subvol_gens).unwrap_or_else(|_| "{}".into());
        vec![FsBookmark {
            key: LINUX_FANOTIFY_BTRFS_GENS_BOOKMARK_KEY.into(),
            volume_uuid_or_boot_id: gens_json,
            cursor: journal.seq,
            overflow_epoch: journal.overflow_epoch,
            updated_at: now_ts,
            full_reconcile_at: now_ts,
        }]
    };

    let reconcile_bm = FsBookmark {
        key: LINUX_FANOTIFY_BOOKMARK_KEY.into(),
        volume_uuid_or_boot_id: journal.boot_id.clone(),
        cursor: journal.seq,
        overflow_epoch: journal.overflow_epoch,
        updated_at: now_ts,
        full_reconcile_at: now_ts,
    };

    let Some(saved) = dir_cache.and_then(|c| c.get_fs_bookmark(LINUX_FANOTIFY_BOOKMARK_KEY)) else {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (initial bookmark)".into(),
            next_bookmark: Some(reconcile_bm),
            extra_bookmarks,
            ..Default::default()
        };
    };

    if saved.volume_uuid_or_boot_id != journal.boot_id {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (boot_id changed)".into(),
            next_bookmark: Some(reconcile_bm),
            extra_bookmarks,
            ..Default::default()
        };
    }
    if saved.overflow_epoch != journal.overflow_epoch {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (overflow_epoch changed)".into(),
            next_bookmark: Some(reconcile_bm),
            extra_bookmarks,
            ..Default::default()
        };
    }
    if journal.seq < saved.cursor {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (seq regressed)".into(),
            next_bookmark: Some(reconcile_bm),
            extra_bookmarks,
            ..Default::default()
        };
    }
    if now_ts < saved.full_reconcile_at
        || now_ts.saturating_sub(saved.full_reconcile_at) > FULL_RECONCILE_INTERVAL_SECS
    {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (periodic full reconcile)".into(),
            next_bookmark: Some(reconcile_bm),
            extra_bookmarks,
            ..Default::default()
        };
    }

    let next_bm = FsBookmark {
        key: LINUX_FANOTIFY_BOOKMARK_KEY.into(),
        volume_uuid_or_boot_id: journal.boot_id,
        cursor: journal.seq,
        overflow_epoch: journal.overflow_epoch,
        updated_at: now_ts,
        full_reconcile_at: saved.full_reconcile_at,
    };

    let is_fd_write_only = journal.mode == "fd_write_only";
    let (fd_write_only_mounts, clean_btrfs_subvols) = if is_fd_write_only {
        let mut mounts_set: HashSet<PathBuf> = HashSet::new();
        if !journal.mount_point.is_empty() {
            mounts_set.insert(normalize_event_path(Path::new(&journal.mount_point)));
        }
        for mount_str in journal.btrfs_subvol_gens.keys() {
            if !mount_str.is_empty() {
                mounts_set.insert(normalize_event_path(Path::new(mount_str)));
            }
        }
        let mut mounts: Vec<PathBuf> = mounts_set.into_iter().collect();
        mounts.sort();

        let prev_gens: BTreeMap<String, u64> = dir_cache
            .and_then(|c| c.get_fs_bookmark(LINUX_FANOTIFY_BTRFS_GENS_BOOKMARK_KEY))
            .and_then(|bm| serde_json::from_str(&bm.volume_uuid_or_boot_id).ok())
            .unwrap_or_default();

        let mut clean_subvols = HashSet::new();
        for (mount_str, &cur_gen) in &journal.btrfs_subvol_gens {
            if cur_gen > 0 && prev_gens.get(mount_str) == Some(&cur_gen) {
                clean_subvols.insert(normalize_event_path(Path::new(mount_str)));
            }
        }
        (mounts, clean_subvols)
    } else {
        (Vec::new(), HashSet::new())
    };

    if journal.seq == saved.cursor {
        return FsChangeDelta {
            available: true,
            source: if is_fd_write_only {
                "linux:fanotify:fd_write_only (0 events)".into()
            } else {
                "linux:fanotify (0 events)".into()
            },
            fd_write_only_mounts,
            clean_btrfs_subvols,
            next_bookmark: Some(next_bm),
            extra_bookmarks,
            ..Default::default()
        };
    }

    // Ring buffer wrapped past our cursor (`min_seq > saved.cursor + 1`), or events missing.
    if journal.events.is_empty() || journal.min_seq > saved.cursor.saturating_add(1) {
        return FsChangeDelta {
            available: false,
            source: "linux:fanotify (ring wrapped)".into(),
            next_bookmark: Some(reconcile_bm),
            extra_bookmarks,
            ..Default::default()
        };
    }

    let mut delta = FsChangeDelta {
        available: true,
        source: if is_fd_write_only {
            "linux:fanotify:fd_write_only".into()
        } else {
            "linux:fanotify".into()
        },
        fd_write_only_mounts,
        clean_btrfs_subvols,
        next_bookmark: Some(next_bm),
        extra_bookmarks,
        ..Default::default()
    };
    for ev in &journal.events {
        if ev.seq > saved.cursor && !ev.dir.is_empty() {
            delta.record_dirty_dir(Path::new(&ev.dir));
        }
    }
    delta
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::ffi::{CStr, CString, OsStr, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::ptr;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    type CFAllocatorRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFUUIDRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFIndex = isize;
    type CFStringEncoding = u32;
    type CFTimeInterval = f64;
    type FSEventStreamRef = *mut c_void;
    type ConstFSEventStreamRef = *const c_void;
    type FSEventStreamEventId = u64;
    type FSEventStreamCreateFlags = u32;
    type FSEventStreamEventFlags = u32;
    type DispatchQueueT = *mut c_void;
    type DispatchQueueAttrT = *const c_void;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: FSEventStreamCreateFlags = 0x0000_0002;
    const K_FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF: FSEventStreamCreateFlags = 0x0000_0008;

    const K_FS_EVENT_STREAM_EVENT_FLAG_MUST_SCAN_SUB_DIRS: FSEventStreamEventFlags = 0x0000_0001;
    const K_FS_EVENT_STREAM_EVENT_FLAG_USER_DROPPED: FSEventStreamEventFlags = 0x0000_0002;
    const K_FS_EVENT_STREAM_EVENT_FLAG_KERNEL_DROPPED: FSEventStreamEventFlags = 0x0000_0004;
    const K_FS_EVENT_STREAM_EVENT_FLAG_EVENT_IDS_WRAPPED: FSEventStreamEventFlags = 0x0000_0008;
    const K_FS_EVENT_STREAM_EVENT_FLAG_HISTORY_DONE: FSEventStreamEventFlags = 0x0000_0010;
    const K_FS_EVENT_STREAM_EVENT_FLAG_ROOT_CHANGED: FSEventStreamEventFlags = 0x0000_0020;
    const K_FS_EVENT_STREAM_EVENT_FLAG_MOUNT: FSEventStreamEventFlags = 0x0000_0040;
    const K_FS_EVENT_STREAM_EVENT_FLAG_UNMOUNT: FSEventStreamEventFlags = 0x0000_0080;

    const REPLAY_TIMEOUT: Duration = Duration::from_millis(1500);

    pub(crate) fn macos_boot_session_uuid_impl() -> Option<String> {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let nul = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
        let s = std::str::from_utf8(&buf[..nul]).ok()?.trim();
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    }

    /// Read the unprivileged macOS live `wsgc fs-journal` JSON ring buffer (`dirty-dirs.json`)
    /// in ~0.1ms. Returns `None` if the journal file does not exist or is stale/mismatched
    /// (allowing transparent fallback to one-shot `FSEvents` historical replay).
    pub(super) fn try_capture_macos_live_journal(
        dir_cache: Option<&DirSizeCache>,
        journal_path: &Path,
        now_ts: i64,
    ) -> Option<FsChangeDelta> {
        let meta = std::fs::symlink_metadata(journal_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_FANOTIFY_JOURNAL_BYTES
        {
            return None;
        }
        if now_ts.saturating_sub(meta.mtime()) > LINUX_FANOTIFY_MAX_STALE_SECS {
            return None;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(journal_path)
            .ok()?;
        let mut raw = String::new();
        file.read_to_string(&mut raw).ok()?;
        let journal: FanotifyJournal = serde_json::from_str(&raw).ok()?;
        if journal.mode != "macos_fsevents_live" || journal.boot_id.trim().is_empty() {
            return None;
        }
        if journal.updated_at > 0
            && now_ts.saturating_sub(journal.updated_at) > LINUX_FANOTIFY_MAX_STALE_SECS
        {
            return None;
        }
        if let Some(cur_boot) = macos_boot_session_uuid_impl()
            && journal.boot_id != cur_boot
        {
            return None;
        }

        let reconcile_bm = FsBookmark {
            key: MACOS_FSEVENTS_LIVE_BOOKMARK_KEY.into(),
            volume_uuid_or_boot_id: journal.boot_id.clone(),
            cursor: journal.seq,
            overflow_epoch: journal.overflow_epoch,
            updated_at: now_ts,
            full_reconcile_at: now_ts,
        };

        let Some(saved) = dir_cache.and_then(|c| c.get_fs_bookmark(MACOS_FSEVENTS_LIVE_BOOKMARK_KEY))
        else {
            return Some(FsChangeDelta {
                available: false,
                source: "macos:fsevents_live (initial bookmark)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            });
        };

        if saved.volume_uuid_or_boot_id != journal.boot_id {
            return Some(FsChangeDelta {
                available: false,
                source: "macos:fsevents_live (boot_id changed)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            });
        }
        if saved.overflow_epoch != journal.overflow_epoch {
            return Some(FsChangeDelta {
                available: false,
                source: "macos:fsevents_live (overflow_epoch changed)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            });
        }
        if journal.seq < saved.cursor {
            return Some(FsChangeDelta {
                available: false,
                source: "macos:fsevents_live (seq regressed)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            });
        }
        if now_ts < saved.full_reconcile_at
            || now_ts.saturating_sub(saved.full_reconcile_at) > FULL_RECONCILE_INTERVAL_SECS
        {
            return Some(FsChangeDelta {
                available: false,
                source: "macos:fsevents_live (periodic full reconcile)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            });
        }

        let next_bm = FsBookmark {
            key: MACOS_FSEVENTS_LIVE_BOOKMARK_KEY.into(),
            volume_uuid_or_boot_id: journal.boot_id,
            cursor: journal.seq,
            overflow_epoch: journal.overflow_epoch,
            updated_at: now_ts,
            full_reconcile_at: saved.full_reconcile_at,
        };

        if journal.seq == saved.cursor {
            return Some(FsChangeDelta {
                available: true,
                source: "macos:fsevents_live (0 events)".into(),
                next_bookmark: Some(next_bm),
                ..Default::default()
            });
        }

        if journal.min_seq > saved.cursor.saturating_add(1) {
            return Some(FsChangeDelta {
                available: false,
                source: "macos:fsevents_live (ring buffer gap)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            });
        }

        let mut delta = FsChangeDelta {
            available: true,
            source: "macos:fsevents_live".into(),
            next_bookmark: Some(next_bm),
            ..Default::default()
        };
        for ev in &journal.events {
            if ev.seq > saved.cursor && !ev.dir.is_empty() {
                delta.record_dirty_dir(Path::new(&ev.dir));
            }
        }
        Some(delta)
    }

    type FSEventStreamCallback = unsafe extern "C" fn(
        stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        event_ids: *const FSEventStreamEventId,
    );

    #[repr(C)]
    struct FSEventStreamContext {
        version: CFIndex,
        info: *mut c_void,
        retain: *const c_void,
        release: *const c_void,
        copy_description: *const c_void,
    }

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn FSEventsGetCurrentEventId() -> FSEventStreamEventId;
        fn FSEventsCopyUUIDForDevice(dev: libc::dev_t) -> CFUUIDRef;
        fn FSEventStreamCreate(
            allocator: CFAllocatorRef,
            callback: FSEventStreamCallback,
            context: *mut FSEventStreamContext,
            paths_to_watch: CFArrayRef,
            since_when: FSEventStreamEventId,
            latency: CFTimeInterval,
            flags: FSEventStreamCreateFlags,
        ) -> FSEventStreamRef;
        fn FSEventStreamSetDispatchQueue(stream_ref: FSEventStreamRef, q: DispatchQueueT);
        fn FSEventStreamStart(stream_ref: FSEventStreamRef) -> u8;
        fn FSEventStreamFlushAsync(stream_ref: FSEventStreamRef) -> FSEventStreamEventId;
        fn FSEventStreamStop(stream_ref: FSEventStreamRef);
        fn FSEventStreamInvalidate(stream_ref: FSEventStreamRef);
        fn FSEventStreamRelease(stream_ref: FSEventStreamRef);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeArrayCallBacks: c_void;
        fn CFArrayCreate(
            allocator: CFAllocatorRef,
            values: *const *const c_void,
            num_values: CFIndex,
            call_backs: *const c_void,
        ) -> CFArrayRef;
        fn CFStringCreateWithCString(
            allocator: CFAllocatorRef,
            c_str: *const c_char,
            encoding: CFStringEncoding,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: CFStringEncoding,
        ) -> u8;
        fn CFUUIDCreateString(allocator: CFAllocatorRef, uuid: CFUUIDRef) -> CFStringRef;
        fn CFRelease(cf: CFTypeRef);
    }

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const c_char,
            attr: DispatchQueueAttrT,
        ) -> DispatchQueueT;
        fn dispatch_sync_f(
            queue: DispatchQueueT,
            context: *mut c_void,
            work: unsafe extern "C" fn(*mut c_void),
        );
        fn dispatch_release(object: DispatchQueueT);
    }

    unsafe extern "C" fn noop_queue_barrier(_ctx: *mut c_void) {}

    struct CallbackBatch {
        events: Vec<(PathBuf, FSEventStreamEventFlags)>,
        saw_history_done: bool,
    }

    struct CallbackState {
        tx: Option<mpsc::Sender<CallbackBatch>>,
        done_sent: bool,
    }

    unsafe extern "C" fn fsevents_callback(
        _stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        _event_ids: *const FSEventStreamEventId,
    ) {
        if client_callback_info.is_null() {
            return;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let state = unsafe { &mut *(client_callback_info as *mut CallbackState) };
            if state.done_sent {
                return;
            }
            let paths_ptr = event_paths as *const *const c_char;
            let mut events = Vec::with_capacity(num_events);
            let mut saw_history_done = false;
            for i in 0..num_events {
                let flags = if event_flags.is_null() {
                    0
                } else {
                    unsafe { *event_flags.add(i) }
                };
                if (flags & K_FS_EVENT_STREAM_EVENT_FLAG_HISTORY_DONE) != 0 {
                    saw_history_done = true;
                    continue;
                }
                let path = if paths_ptr.is_null() {
                    PathBuf::new()
                } else {
                    let c_ptr = unsafe { *paths_ptr.add(i) };
                    if c_ptr.is_null() {
                        PathBuf::new()
                    } else {
                        let bytes = unsafe { CStr::from_ptr(c_ptr).to_bytes() };
                        PathBuf::from(OsStr::from_bytes(bytes))
                    }
                };
                events.push((path, flags));
            }
            if let Some(ref tx) = state.tx {
                let _ = tx.send(CallbackBatch {
                    events,
                    saw_history_done,
                });
            }
            if saw_history_done {
                state.done_sent = true;
                state.tx = None;
            }
        }));
    }

    pub(super) fn current_event_id() -> u64 {
        unsafe { FSEventsGetCurrentEventId() }
    }

    fn uuid_for_device(dev: libc::dev_t) -> Option<String> {
        let uuid_ref = unsafe { FSEventsCopyUUIDForDevice(dev) };
        if uuid_ref.is_null() {
            return None;
        }
        let str_ref = unsafe { CFUUIDCreateString(ptr::null(), uuid_ref) };
        unsafe { CFRelease(uuid_ref) };
        if str_ref.is_null() {
            return None;
        }
        let mut buf = [0i8; 128];
        let ok = unsafe {
            CFStringGetCString(
                str_ref,
                buf.as_mut_ptr(),
                buf.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        unsafe { CFRelease(str_ref) };
        if ok == 0 {
            return None;
        }
        let s = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        if s.is_empty() { None } else { Some(s) }
    }

    fn uuid_for_root_volume() -> Option<(u64, String)> {
        for probe in ["/", "/System/Volumes/Data", "/Users"] {
            if let Ok(meta) = std::fs::metadata(probe)
                && let Some(uuid) = uuid_for_device(meta.dev() as libc::dev_t)
            {
                return Some((meta.dev(), uuid));
            }
        }
        None
    }

    /// Normalize, deduplicate, and collapse `watch_roots` to the minimal set of existing
    /// directories to pass directly to `FSEventStreamCreate` (never prepending `"/"` unless
    /// `"/"` is explicitly requested or `watch_roots` yields zero existing directories).
    ///
    /// Returns `(paths_to_watch, combined_uuid, untracked_mounts)` where `combined_uuid`
    /// combines the sorted distinct FSEvents device UUIDs with a compact hash of the
    /// canonical sorted `paths_to_watch` list so any `watch_roots` change triggers a clean
    /// re-bookmark.
    pub(super) fn resolve_watch_volumes(
        watch_roots: &[PathBuf],
    ) -> Option<(Vec<PathBuf>, String, Vec<PathBuf>)> {
        let mut existing_dirs: Vec<PathBuf> = Vec::with_capacity(watch_roots.len());
        for root in watch_roots {
            if crate::fs::is_network_share_path_deep(root) {
                continue;
            }
            // Resolve symlinks (e.g. `/tmp` -> `/private/tmp`, `~/dev` -> `/Volumes/Dev`)
            // so `fseventsd` receives real filesystem paths; fall back to `normalize_event_path`.
            let norm = match std::fs::canonicalize(root) {
                Ok(c) => normalize_event_path(&c),
                Err(_) => normalize_event_path(root),
            };
            if crate::fs::is_network_share_path_deep(&norm) {
                continue;
            }
            if std::fs::metadata(&norm).is_ok_and(|m| m.is_dir()) {
                existing_dirs.push(norm);
            }
        }

        let candidate_paths = if existing_dirs.is_empty() {
            vec![PathBuf::from("/")]
        } else {
            collapse_watch_paths(existing_dirs)
        };

        let mut dev_uuid_cache: BTreeMap<u64, Option<String>> = BTreeMap::new();
        let mut tracked_uuids: BTreeSet<String> = BTreeSet::new();
        let mut paths_to_watch: Vec<PathBuf> = Vec::with_capacity(candidate_paths.len());
        let mut untracked_mounts: Vec<PathBuf> = Vec::new();

        for path in candidate_paths {
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let dev = meta.dev();
            let uuid_opt = if path == Path::new("/") {
                dev_uuid_cache
                    .entry(dev)
                    .or_insert_with(|| {
                        uuid_for_device(dev as libc::dev_t)
                            .or_else(|| uuid_for_root_volume().map(|(_, u)| u))
                    })
                    .clone()
            } else {
                dev_uuid_cache
                    .entry(dev)
                    .or_insert_with(|| uuid_for_device(dev as libc::dev_t))
                    .clone()
            };

            match uuid_opt {
                Some(vol_uuid) => {
                    tracked_uuids.insert(vol_uuid);
                    paths_to_watch.push(path);
                }
                None => {
                    // Read-only or non-FSEvents volume (e.g. SMB/NFS): force rescan of that
                    // subtree while still accelerating all other tracked watch roots.
                    untracked_mounts.push(path);
                }
            }
        }

        if paths_to_watch.is_empty() {
            return None;
        }

        paths_to_watch.sort();
        untracked_mounts.sort();

        let uuid_part = tracked_uuids.into_iter().collect::<Vec<_>>().join("|");
        let paths_hash = hash_watch_paths(&paths_to_watch);
        let combined_uuid = format!("{}#paths={}", uuid_part, paths_hash);

        Some((paths_to_watch, combined_uuid, untracked_mounts))
    }

    pub(super) fn capture_macos_fsevents_delta(
        dir_cache: Option<&DirSizeCache>,
        watch_roots: &[PathBuf],
        now_ts: i64,
    ) -> FsChangeDelta {
        let Some((paths_to_watch, volume_uuid, untracked_mounts)) =
            resolve_watch_volumes(watch_roots)
        else {
            return FsChangeDelta {
                available: false,
                source: "macos:fsevents (no volume uuid)".into(),
                ..Default::default()
            };
        };

        let current_id = current_event_id();
        let reconcile_bm = FsBookmark {
            key: MACOS_FSEVENTS_BOOKMARK_KEY.into(),
            volume_uuid_or_boot_id: volume_uuid.clone(),
            cursor: current_id,
            overflow_epoch: 0,
            updated_at: now_ts,
            full_reconcile_at: now_ts,
        };

        let Some(saved) = dir_cache.and_then(|c| c.get_fs_bookmark(MACOS_FSEVENTS_BOOKMARK_KEY))
        else {
            return FsChangeDelta {
                available: false,
                source: "macos:fsevents (initial bookmark)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            };
        };

        if saved.volume_uuid_or_boot_id != volume_uuid {
            return FsChangeDelta {
                available: false,
                source: "macos:fsevents (volume uuid changed)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            };
        }
        if saved.cursor > current_id {
            return FsChangeDelta {
                available: false,
                source: "macos:fsevents (cursor regressed)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            };
        }
        if now_ts < saved.full_reconcile_at
            || now_ts.saturating_sub(saved.full_reconcile_at) > FULL_RECONCILE_INTERVAL_SECS
        {
            return FsChangeDelta {
                available: false,
                source: "macos:fsevents (periodic full reconcile)".into(),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            };
        }

        let next_bm = FsBookmark {
            key: MACOS_FSEVENTS_BOOKMARK_KEY.into(),
            volume_uuid_or_boot_id: volume_uuid,
            cursor: current_id,
            overflow_epoch: 0,
            updated_at: now_ts,
            full_reconcile_at: saved.full_reconcile_at,
        };

        // Zero-event fast path (<1ms): no FSEvents stream needed!
        if saved.cursor == current_id {
            let mut delta = FsChangeDelta {
                available: true,
                source: "macos:fsevents (0 events)".into(),
                next_bookmark: Some(next_bm),
                ..Default::default()
            };
            for m in &untracked_mounts {
                delta.record_untracked_subtree(m);
            }
            return delta;
        }

        // One-shot historical replay from `saved.cursor` until `HistoryDone`.
        match replay_fsevents(&paths_to_watch, saved.cursor) {
            ReplayOutcome::Complete(batches) => {
                let mut delta = FsChangeDelta {
                    available: true,
                    source: "macos:fsevents".into(),
                    next_bookmark: Some(next_bm),
                    ..Default::default()
                };
                for m in &untracked_mounts {
                    delta.record_untracked_subtree(m);
                }
                for (path, flags) in batches {
                    if (flags
                        & (K_FS_EVENT_STREAM_EVENT_FLAG_EVENT_IDS_WRAPPED
                            | K_FS_EVENT_STREAM_EVENT_FLAG_KERNEL_DROPPED
                            | K_FS_EVENT_STREAM_EVENT_FLAG_USER_DROPPED))
                        != 0
                    {
                        return FsChangeDelta {
                            available: false,
                            source: "macos:fsevents (dropped/wrapped)".into(),
                            next_bookmark: Some(reconcile_bm),
                            ..Default::default()
                        };
                    }
                    if (flags
                        & (K_FS_EVENT_STREAM_EVENT_FLAG_MUST_SCAN_SUB_DIRS
                            | K_FS_EVENT_STREAM_EVENT_FLAG_ROOT_CHANGED
                            | K_FS_EVENT_STREAM_EVENT_FLAG_MOUNT
                            | K_FS_EVENT_STREAM_EVENT_FLAG_UNMOUNT))
                        != 0
                    {
                        if path.as_os_str().is_empty() {
                            delta.record_must_rescan_subtree(Path::new("/"));
                        } else {
                            delta.record_must_rescan_subtree(&path);
                        }
                    } else if !path.as_os_str().is_empty() {
                        delta.record_dirty_dir(&path);
                    }
                }
                delta
            }
            ReplayOutcome::Failed(reason) => FsChangeDelta {
                available: false,
                source: format!("macos:fsevents ({})", reason),
                next_bookmark: Some(reconcile_bm),
                ..Default::default()
            },
        }
    }

    enum ReplayOutcome {
        Complete(Vec<(PathBuf, FSEventStreamEventFlags)>),
        Failed(&'static str),
    }

    fn replay_fsevents(paths_to_watch: &[PathBuf], since_when: u64) -> ReplayOutcome {
        let mut cf_strings: Vec<CFStringRef> = Vec::with_capacity(paths_to_watch.len());
        for p in paths_to_watch {
            let Ok(c_path) = CString::new(p.as_os_str().as_bytes()) else {
                continue;
            };
            let cf_str = unsafe {
                CFStringCreateWithCString(ptr::null(), c_path.as_ptr(), K_CF_STRING_ENCODING_UTF8)
            };
            if !cf_str.is_null() {
                cf_strings.push(cf_str);
            }
        }
        if cf_strings.is_empty() {
            return ReplayOutcome::Failed("no watch paths");
        }

        let cf_array = unsafe {
            CFArrayCreate(
                ptr::null(),
                cf_strings.as_ptr(),
                cf_strings.len() as CFIndex,
                &kCFTypeArrayCallBacks as *const c_void,
            )
        };
        // CFArrayCreate retains each CFString; release our local references immediately.
        for s in cf_strings {
            unsafe { CFRelease(s) };
        }
        if cf_array.is_null() {
            return ReplayOutcome::Failed("CFArrayCreate failed");
        }

        let (tx, rx) = mpsc::channel::<CallbackBatch>();
        let state_ptr = Box::into_raw(Box::new(CallbackState {
            tx: Some(tx),
            done_sent: false,
        }));

        let mut context = FSEventStreamContext {
            version: 0,
            info: state_ptr as *mut c_void,
            retain: ptr::null(),
            release: ptr::null(),
            copy_description: ptr::null(),
        };

        let flags =
            K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER | K_FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF;
        let stream = unsafe {
            FSEventStreamCreate(
                ptr::null(),
                fsevents_callback,
                &mut context,
                cf_array,
                since_when,
                0.0,
                flags,
            )
        };
        unsafe { CFRelease(cf_array) };

        if stream.is_null() {
            unsafe { drop(Box::from_raw(state_ptr)) };
            return ReplayOutcome::Failed("FSEventStreamCreate failed");
        }

        let queue_label = c"io.github.xuio.wsgc.fsevents";
        let queue = unsafe { dispatch_queue_create(queue_label.as_ptr(), ptr::null()) };
        if queue.is_null() {
            unsafe {
                FSEventStreamRelease(stream);
                drop(Box::from_raw(state_ptr));
            }
            return ReplayOutcome::Failed("dispatch_queue_create failed");
        }

        unsafe { FSEventStreamSetDispatchQueue(stream, queue) };
        let started = unsafe { FSEventStreamStart(stream) } != 0;
        if started {
            unsafe {
                let _ = FSEventStreamFlushAsync(stream);
            }
        }

        let outcome = if !started {
            ReplayOutcome::Failed("FSEventStreamStart failed")
        } else {
            let mut collected = Vec::new();
            let deadline = Instant::now() + REPLAY_TIMEOUT;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break ReplayOutcome::Failed("timeout");
                }
                match rx.recv_timeout(remaining) {
                    Ok(batch) => {
                        collected.extend(batch.events);
                        if batch.saw_history_done {
                            break ReplayOutcome::Complete(collected);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        break ReplayOutcome::Failed("timeout");
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        break ReplayOutcome::Failed("channel disconnected");
                    }
                }
            }
        };

        // Strict Apple FSEvents teardown order + serial dispatch queue barrier so NO
        // in-flight callback can touch `state_ptr` after we drop it.
        unsafe {
            if started {
                FSEventStreamStop(stream);
            }
            FSEventStreamInvalidate(stream);
            dispatch_sync_f(queue, ptr::null_mut(), noop_queue_barrier);
            FSEventStreamRelease(stream);
            dispatch_release(queue);
            drop(Box::from_raw(state_ptr));
        }

        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn delta_is_subtree_clean_and_must_rescan_subtrees() {
        let mut delta = FsChangeDelta::default();
        assert!(!delta.is_subtree_clean(Path::new("/a/b")));
        assert!(!delta.is_dir_itself_clean(Path::new("/a/b")));

        delta.available = true;
        delta.record_dirty_dir(Path::new("/work/proj/target/debug/"));

        assert!(!delta.is_subtree_clean(Path::new("/work/proj/target/debug")));
        assert!(!delta.is_subtree_clean(Path::new("/work/proj/target")));
        assert!(!delta.is_subtree_clean(Path::new("/work/proj")));
        assert!(!delta.is_subtree_clean(Path::new("/work")));
        assert!(!delta.is_subtree_clean(Path::new("/")));

        // Untouched sibling subtrees are kernel-proven clean!
        assert!(delta.is_subtree_clean(Path::new("/work/proj/target/release")));
        assert!(delta.is_subtree_clean(Path::new("/work/other")));

        // Immediate parent listing itself was NOT modified, only a deep child was!
        assert!(!delta.is_dir_itself_clean(Path::new("/work/proj/target/debug")));
        assert!(delta.is_dir_itself_clean(Path::new("/work/proj/target")));
        assert!(delta.is_dir_itself_clean(Path::new("/work/proj")));

        // MustScanSubDirs invalidates the target dir, all descendants, and all ancestors' subtrees.
        delta.record_must_rescan_subtree(Path::new("/work/rescan_zone"));
        assert!(!delta.is_subtree_clean(Path::new("/work/rescan_zone")));
        assert!(!delta.is_subtree_clean(Path::new("/work/rescan_zone/deep/leaf")));
        assert!(!delta.is_dir_itself_clean(Path::new("/work/rescan_zone")));
        assert!(!delta.is_dir_itself_clean(Path::new("/work/rescan_zone/deep/leaf")));
        assert!(!delta.is_subtree_clean(Path::new("/work")));
        assert!(delta.is_subtree_clean(Path::new("/work/other")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_path_normalization_matches_private_aliases() {
        let mut delta = FsChangeDelta {
            available: true,
            ..Default::default()
        };
        delta.record_dirty_dir(Path::new("/private/var/folders/aa/bb/T/demo/sub"));
        assert!(!delta.is_subtree_clean(Path::new("/var/folders/aa/bb/T/demo")));
        assert!(!delta.is_subtree_clean(Path::new("/private/var/folders/aa/bb/T/demo")));
        assert!(!delta.is_subtree_clean(Path::new("/var/folders/aa/bb/T/demo/sub")));
        assert!(delta.is_subtree_clean(Path::new("/var/folders/aa/bb/T/other")));

        delta.record_dirty_dir(Path::new("/tmp/foo"));
        assert!(!delta.is_subtree_clean(Path::new("/private/tmp/foo")));
        assert!(!delta.is_subtree_clean(Path::new("/tmp/foo")));
    }

    #[test]
    fn linux_fanotify_journal_parsing_and_fallback_guards() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let journal_path = tmp.path().join("dirty-dirs.json");
        let now_ts = Utc::now().timestamp();

        let write_journal = |body: &serde_json::Value| {
            std::fs::write(&journal_path, body.to_string()).unwrap();
        };

        // 1. Initial run (no bookmark yet): fail-safe unavailable, but yields next_bookmark.
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-1",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 100,
            "min_seq": 1,
            "updated_at": now_ts,
            "events": [
                { "seq": 99, "dir": "/home/operator/old" },
                { "seq": 100, "dir": "/home/operator/init" }
            ]
        }));
        let d0 = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts);
        assert!(!d0.available);
        assert_eq!(d0.next_bookmark.as_ref().unwrap().cursor, 100);
        commit_fs_bookmark(Some(&cache), &d0);

        // 2. Zero new events (`seq == saved.cursor`): available = true, 0 dirty dirs!
        let d_zero = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 5);
        assert!(d_zero.available);
        assert_eq!(d_zero.event_count, 0);
        assert!(d_zero.is_subtree_clean(Path::new("/home/operator/dev/proj")));

        // 3. New events 101..102: ONLY events with seq > 100 are included!
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-1",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 102,
            "min_seq": 99,
            "updated_at": now_ts + 10,
            "events": [
                { "seq": 100, "dir": "/home/operator/already_seen" },
                { "seq": 101, "dir": "/tmp/foo" },
                { "seq": 102, "dir": "/home/operator/dev/proj/target" }
            ]
        }));
        let d1 = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 10);
        assert!(d1.available);
        assert_eq!(d1.event_count, 2);
        assert!(d1.is_subtree_clean(Path::new("/home/operator/already_seen")));
        assert!(!d1.is_subtree_clean(Path::new("/tmp/foo")));
        assert!(!d1.is_subtree_clean(Path::new("/home/operator/dev/proj/target")));
        assert!(!d1.is_subtree_clean(Path::new("/home/operator/dev/proj")));
        assert!(d1.is_subtree_clean(Path::new("/home/operator/dev/other")));
        assert_eq!(d1.next_bookmark.as_ref().unwrap().cursor, 102);
        assert_eq!(d1.next_bookmark.as_ref().unwrap().full_reconcile_at, now_ts);
        commit_fs_bookmark(Some(&cache), &d1);

        // 4. boot_id mismatch -> fail-safe unavailable, resets bookmark!
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-2",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 105,
            "min_seq": 103,
            "updated_at": now_ts + 20,
            "events": [{ "seq": 105, "dir": "/tmp/a" }]
        }));
        let d_boot = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 20);
        assert!(!d_boot.available);
        assert!(d_boot.source.contains("boot_id"));
        assert_eq!(
            d_boot.next_bookmark.as_ref().unwrap().volume_uuid_or_boot_id,
            "boot-uuid-2"
        );

        // 5. overflow_epoch changed -> fail-safe unavailable!
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-1",
            "mount_point": "/",
            "overflow_epoch": 1,
            "seq": 105,
            "min_seq": 103,
            "updated_at": now_ts + 20,
            "events": [{ "seq": 105, "dir": "/tmp/a" }]
        }));
        let d_ovf = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 20);
        assert!(!d_ovf.available);
        assert!(d_ovf.source.contains("overflow_epoch"));

        // 6. Ring wrapped past cursor (`min_seq = 105 > saved.cursor + 1 = 103`) -> fail-safe!
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-1",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 200,
            "min_seq": 105,
            "updated_at": now_ts + 20,
            "events": [{ "seq": 200, "dir": "/tmp/b" }]
        }));
        let d_wrap = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 20);
        assert!(!d_wrap.available);
        assert!(d_wrap.source.contains("ring wrapped"));

        // 7. Sequence regressed (`seq < saved.cursor`) -> fail-safe!
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-1",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 50,
            "min_seq": 1,
            "updated_at": now_ts + 20,
            "events": [{ "seq": 50, "dir": "/tmp/c" }]
        }));
        let d_reg = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 20);
        assert!(!d_reg.available);
        assert!(d_reg.source.contains("regressed"));

        // 8. Periodic 6-hour full reconciliation -> fail-safe!
        write_journal(&serde_json::json!({
            "boot_id": "boot-uuid-1",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 102,
            "min_seq": 100,
            "updated_at": now_ts + FULL_RECONCILE_INTERVAL_SECS + 10,
            "events": []
        }));
        // Touch mtime to match the future now_ts by checking updated_at / mtime guard:
        let future_now = now_ts + FULL_RECONCILE_INTERVAL_SECS + 10;
        let cpath = std::ffi::CString::new(journal_path.as_os_str().as_bytes()).unwrap();
        let tv = [
            libc::timeval {
                tv_sec: future_now as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: future_now as libc::time_t,
                tv_usec: 0,
            },
        ];
        assert_eq!(unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) }, 0);
        let d_reconcile =
            capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), future_now);
        assert!(!d_reconcile.available);
        assert!(d_reconcile.source.contains("reconcile"));

        // 9. Stale journal (>600s old) -> rejected!
        let d_stale = capture_linux_fanotify_delta(
            Some(&cache),
            Some(&journal_path),
            future_now + LINUX_FANOTIFY_MAX_STALE_SECS + 5,
        );
        assert!(!d_stale.available);
        assert!(d_stale.source.contains("stale"));

        // 10. Symlink journal -> rejected!
        let link_path = tmp.path().join("dirty-dirs-link.json");
        symlink(&journal_path, &link_path).unwrap();
        let d_sym = capture_linux_fanotify_delta(Some(&cache), Some(&link_path), future_now);
        assert!(!d_sym.available);
        assert!(d_sym.source.contains("symlink"));
    }

    #[test]
    fn dirty_children_of_extracts_deduped_sorted_immediate_children() {
        let mut delta = FsChangeDelta {
            available: true,
            ..Default::default()
        };
        delta.record_dirty_dir(Path::new("/scratch"));
        delta.record_dirty_dir(Path::new("/scratch/build-b/sub/deep"));
        delta.record_dirty_dir(Path::new("/scratch/build-b/other"));
        delta.record_dirty_dir(Path::new("/scratch/build-a"));
        delta.record_must_rescan_subtree(Path::new("/scratch/build-c/nested"));
        delta.record_dirty_dir(Path::new("/scratch2/unrelated"));

        let children = delta.dirty_children_of(Path::new("/scratch/"));
        assert_eq!(
            children,
            vec![
                PathBuf::from("/scratch/build-a"),
                PathBuf::from("/scratch/build-b"),
                PathBuf::from("/scratch/build-c"),
            ]
        );
        assert!(delta.dirty_children_of(Path::new("/other")).is_empty());
    }

    #[test]
    fn fd_write_only_btrfs_subvol_gens_tracks_clean_and_changed_subvols_by_longest_prefix() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let journal_path = tmp.path().join("dirty-dirs.json");
        let now_ts = Utc::now().timestamp();

        let write_journal = |body: &serde_json::Value| {
            std::fs::write(&journal_path, body.to_string()).unwrap();
        };

        // Initial run: saves both main fanotify bookmark and btrfs_subvol_gens bookmark.
        write_journal(&serde_json::json!({
            "boot_id": "boot-btrfs-1",
            "mount_point": "/",
            "mode": "fd_write_only",
            "overflow_epoch": 0,
            "seq": 10,
            "min_seq": 1,
            "updated_at": now_ts,
            "btrfs_subvol_gens": {
                "/": 1000,
                "/srv/share": 500,
                "/var/lib/ads": 200
            },
            "events": []
        }));
        let d0 = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts);
        assert!(!d0.available);
        assert_eq!(d0.extra_bookmarks.len(), 1);
        assert_eq!(d0.extra_bookmarks[0].key, LINUX_FANOTIFY_BTRFS_GENS_BOOKMARK_KEY);
        commit_fs_bookmark(Some(&cache), &d0);

        // Next scan: `/` generation changed (1000 -> 1001), while `/srv/share` (500) and
        // `/var/lib/ads` (200) are UNCHANGED!
        write_journal(&serde_json::json!({
            "boot_id": "boot-btrfs-1",
            "mount_point": "/",
            "mode": "fd_write_only",
            "overflow_epoch": 0,
            "seq": 11,
            "min_seq": 10,
            "updated_at": now_ts + 10,
            "btrfs_subvol_gens": {
                "/": 1001,
                "/srv/share": 500,
                "/var/lib/ads": 200
            },
            "events": [
                { "seq": 11, "dir": "/home/operator/active" }
            ]
        }));
        let d1 = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 10);
        assert!(d1.available);
        assert!(d1.requires_meta_check_for(Path::new("/")));
        assert!(d1.requires_meta_check_for(Path::new("/home/operator/proj")));
        assert!(!d1.requires_meta_check_for(Path::new("/srv/share")));
        assert!(!d1.requires_meta_check_for(Path::new("/srv/share/models/llm")));
        assert!(!d1.requires_meta_check_for(Path::new("/var/lib/ads/cache")));
        // Prefix collision check: `/srv/share2` is under `/`, NOT `/srv/share`!
        assert!(d1.requires_meta_check_for(Path::new("/srv/share2/foo")));
        commit_fs_bookmark(Some(&cache), &d1);

        // Reverse case: `/` is UNCHANGED (1001 == 1001), while `/srv/share` CHANGED (500 -> 501)!
        // Longest matching prefix must return `true` for `/srv/share/*` and `false` for `/home/*`!
        write_journal(&serde_json::json!({
            "boot_id": "boot-btrfs-1",
            "mount_point": "/",
            "mode": "fd_write_only",
            "overflow_epoch": 0,
            "seq": 11,
            "min_seq": 10,
            "updated_at": now_ts + 20,
            "btrfs_subvol_gens": {
                "/": 1001,
                "/srv/share": 501,
                "/var/lib/ads": 200
            },
            "events": []
        }));
        let d2 = capture_linux_fanotify_delta(Some(&cache), Some(&journal_path), now_ts + 20);
        assert!(d2.available);
        assert!(!d2.requires_meta_check_for(Path::new("/")));
        assert!(!d2.requires_meta_check_for(Path::new("/home/operator/proj")));
        assert!(d2.requires_meta_check_for(Path::new("/srv/share")));
        assert!(d2.requires_meta_check_for(Path::new("/srv/share/models/llm")));
        assert!(!d2.requires_meta_check_for(Path::new("/var/lib/ads/cache")));

        // On `fid_full` mode, `requires_meta_check_for` is always `false`.
        let fid_delta = FsChangeDelta {
            available: true,
            source: "linux:fanotify".into(),
            ..Default::default()
        };
        assert!(!fid_delta.requires_meta_check_for(Path::new("/")));
        assert!(!fid_delta.requires_meta_check_for(Path::new("/srv/share")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_live_fsevents_replay_detects_created_temp_file() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let dirty_dir = tmp.path().join("dirty_sub");
        let clean_dir = tmp.path().join("clean_sub");
        std::fs::create_dir_all(&dirty_dir).unwrap();
        std::fs::create_dir_all(&clean_dir).unwrap();

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now_ts = Utc::now().timestamp();

        // Wait briefly so the initial mkdir events flush before we snapshot the starting cursor.
        std::thread::sleep(std::time::Duration::from_millis(150));

        // First call creates initial bookmark (available = false).
        // Inside the Darwin Nix sandbox, TMPDIR lives on `/nix` where FSEventsCopyUUIDForDevice
        // returns NULL; fail-safe `no volume uuid` is expected there, so skip the live replay.
        let d0 = macos::capture_macos_fsevents_delta(Some(&cache), &[tmp.path().to_path_buf()], now_ts);
        assert!(!d0.available, "first call must create initial bookmark");
        let Some(start_cursor) = d0.next_bookmark.as_ref().map(|bm| bm.cursor) else {
            assert!(
                d0.source.contains("no volume uuid"),
                "unexpected empty bookmark source: {}",
                d0.source
            );
            return;
        };
        commit_fs_bookmark(Some(&cache), &d0);

        // Mutate ONLY `dirty_dir` by creating and syncing a new file.
        let created = dirty_dir.join("fsevents_probe.txt");
        {
            let f = std::fs::File::create(&created).unwrap();
            use std::io::Write;
            let mut f = f;
            f.write_all(b"hello fsevents").unwrap();
            f.sync_all().unwrap();
        }

        // Wait up to 2s for fseventsd to advance its global event ID past `start_cursor`.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while macos::current_event_id() <= start_cursor
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        // Small grace for fseventsd to finish committing the path to its journal.
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Second call replays live FSEvents since `start_cursor`!
        let d1 = macos::capture_macos_fsevents_delta(Some(&cache), &[tmp.path().to_path_buf()], now_ts + 1);
        assert!(
            d1.available,
            "expected live macOS FSEvents delta to be available, got source={}",
            d1.source
        );
        assert!(
            !d1.is_subtree_clean(&dirty_dir),
            "expected dirty_dir ({}) to be flagged dirty by FSEvents (dirty_dirs count={})",
            dirty_dir.display(),
            d1.dirty_dirs.len()
        );
        assert!(
            !d1.is_subtree_clean(tmp.path()),
            "parent of dirty_dir must also be flagged as dirty ancestor"
        );
        assert!(
            d1.is_subtree_clean(&clean_dir),
            "untouched sibling clean_dir ({}) must be kernel-proven clean",
            clean_dir.display()
        );
        commit_fs_bookmark(Some(&cache), &d1);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_capture_fs_delta_defaults_to_zero_fsevents_stat_cache() {
        let tmp = TempDir::new().unwrap();
        let d = capture_fs_delta(None, &[tmp.path().to_path_buf()], None, Utc::now().timestamp());
        assert!(!d.available);
        assert!(
            d.source.contains("fsevents disabled"),
            "expected zero-FSEvents default on macOS, got: {}",
            d.source
        );
    }

    #[test]
    fn collapse_watch_paths_dedups_descendants_without_prefix_false_positives() {
        let collapsed = collapse_watch_paths(vec![
            PathBuf::from("/Users/moritz/dev/projects/wsgc"),
            PathBuf::from("/Users/moritz/dev"),
            PathBuf::from("/Users/moritz/dev"),
            PathBuf::from("/Users/moritz/dev2"),
            PathBuf::from("/Users/moritz/dev/projects"),
        ]);
        assert_eq!(
            collapsed,
            vec![
                PathBuf::from("/Users/moritz/dev"),
                PathBuf::from("/Users/moritz/dev2"),
            ]
        );

        let with_root = collapse_watch_paths(vec![
            PathBuf::from("/Users/moritz/dev"),
            PathBuf::from("/"),
        ]);
        assert_eq!(with_root, vec![PathBuf::from("/")]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_resolve_watch_volumes_filters_paths_and_hashes_watch_set() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("alpha");
        let a_child = a.join("nested");
        let b = tmp.path().join("beta");
        let missing = tmp.path().join("does_not_exist");
        std::fs::create_dir_all(&a_child).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        let Some((paths_ab, uuid_ab, untracked_ab)) = macos::resolve_watch_volumes(&[
            a_child.clone(),
            a.clone(),
            b.clone(),
            missing.clone(),
        ]) else {
            // Inside the Darwin Nix sandbox, TMPDIR is on `/nix` without an FSEvents UUID;
            // still verify empty/missing watch_roots fall back to ["/"].
            if let Some((paths_fallback, _, _)) = macos::resolve_watch_volumes(&[missing]) {
                assert_eq!(paths_fallback, vec![PathBuf::from("/")]);
            }
            return;
        };

        let canon_a = normalize_event_path(&std::fs::canonicalize(&a).unwrap());
        let canon_b = normalize_event_path(&std::fs::canonicalize(&b).unwrap());
        assert_eq!(paths_ab, vec![canon_a.clone(), canon_b]);
        assert!(!paths_ab.contains(&PathBuf::from("/")));
        assert!(untracked_ab.is_empty());
        assert!(uuid_ab.contains("#paths="));

        // Changing watch_roots must change `combined_uuid` to force a clean re-bookmark.
        let (paths_a, uuid_a, _) = macos::resolve_watch_volumes(std::slice::from_ref(&a)).unwrap();
        assert_eq!(paths_a, vec![canon_a]);
        assert_ne!(uuid_ab, uuid_a);

        // No existing dirs -> fallback to ["/"].
        let (paths_fallback, _, _) = macos::resolve_watch_volumes(&[missing]).unwrap();
        assert_eq!(paths_fallback, vec![PathBuf::from("/")]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_live_journal_reads_events_in_o1_and_guards_boot_id_and_overflow() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let journal_path = state_dir.join("dirty-dirs.json");
        std::fs::create_dir_all(&state_dir).unwrap();
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now_ts = Utc::now().timestamp();
        let boot_id = macos_boot_session_uuid().unwrap_or_else(|| "test-boot".into());

        let write_j = |seq: u64, min_seq: u64, epoch: u64, evs: &[(&str, u64)]| {
            let items: Vec<String> = evs
                .iter()
                .map(|(d, s)| format!(r#"{{"seq":{},"dir":"{}"}}"#, s, d))
                .collect();
            let json = format!(
                r#"{{"boot_id":"{}","mount_point":"/","mode":"macos_fsevents_live","overflow_epoch":{},"seq":{},"min_seq":{},"updated_at":{},"events":[{}]}}"#,
                boot_id,
                epoch,
                seq,
                min_seq,
                now_ts,
                items.join(",")
            );
            std::fs::write(&journal_path, json).unwrap();
        };

        // 1. Initial bookmark (available = false, saves cursor = 5).
        write_j(5, 1, 0, &[("/Users/moritz/dev/a", 5)]);
        let d0 = macos::try_capture_macos_live_journal(Some(&cache), &journal_path, now_ts)
            .expect("live journal should be recognized");
        assert!(!d0.available);
        assert!(d0.source.contains("initial bookmark"));
        commit_fs_bookmark(Some(&cache), &d0);

        // 2. Zero new events -> available = true in O(1).
        let d1 = macos::try_capture_macos_live_journal(Some(&cache), &journal_path, now_ts + 1)
            .expect("live journal should hit 0-event fast path");
        assert!(d1.available);
        assert!(d1.is_subtree_clean(Path::new("/Users/moritz/dev/clean")));
        commit_fs_bookmark(Some(&cache), &d1);

        // 3. One new event -> marks dirty_dir + ancestor, sibling stays clean.
        write_j(
            6,
            1,
            0,
            &[
                ("/Users/moritz/dev/a", 5),
                ("/Users/moritz/dev/dirty/sub", 6),
            ],
        );
        let d2 = macos::try_capture_macos_live_journal(Some(&cache), &journal_path, now_ts + 2)
            .expect("live journal should parse new event");
        assert!(d2.available);
        assert!(!d2.is_subtree_clean(Path::new("/Users/moritz/dev/dirty/sub")));
        assert!(!d2.is_subtree_clean(Path::new("/Users/moritz/dev/dirty")));
        assert!(d2.is_subtree_clean(Path::new("/Users/moritz/dev/clean")));
        commit_fs_bookmark(Some(&cache), &d2);

        // 4. Overflow epoch bump -> fails safe (available = false) with updated bookmark.
        write_j(7, 7, 1, &[("/Users/moritz/dev/x", 7)]);
        let d3 = macos::try_capture_macos_live_journal(Some(&cache), &journal_path, now_ts + 3)
            .expect("overflow should return fail-safe delta");
        assert!(!d3.available);
        assert!(d3.source.contains("overflow_epoch"));
    }
}

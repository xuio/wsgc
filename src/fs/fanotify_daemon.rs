use crate::error::{Result, WsgcError};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Default ring-buffer capacity for dirty directory events persisted in `dirty-dirs.json`.
pub const DEFAULT_MAX_EVENTS: usize = 8192;

/// Default poll/flush coalescing interval in milliseconds.
pub const DEFAULT_FLUSH_INTERVAL_MS: u64 = 500;

/// Maximum interval between heartbeat rewrites of `dirty-dirs.json` when idle (60 seconds).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const HEARTBEAT_INTERVAL_SECS: u64 = 60;

// Linux `linux/fanotify.h` ABI constants (x86_64 / aarch64, Linux 5.1+, verified for 6.18.x).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_CLOEXEC: u32 = 0x0000_0001;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_NONBLOCK: u32 = 0x0000_0002;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_REPORT_FID: u32 = 0x0000_0200;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_REPORT_DIR_FID: u32 = 0x0000_0400;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_REPORT_NAME: u32 = 0x0000_0800;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_REPORT_DFID_NAME: u32 = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_MARK_ADD: u32 = 0x0000_0001;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_MARK_FILESYSTEM: u32 = 0x0000_0100;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_MOVED_FROM: u64 = 0x0000_0040;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_MOVED_TO: u64 = 0x0000_0080;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_CREATE: u64 = 0x0000_0100;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_DELETE: u64 = 0x0000_0200;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_ONDIR: u64 = 0x4000_0000;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FANOTIFY_METADATA_VERSION: u8 = 3;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FANOTIFY_METADATA_MIN_LEN: usize = 24;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_EVENT_INFO_TYPE_FID: u8 = 1;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const FAN_EVENT_INFO_TYPE_DFID: u8 = 3;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_HANDLE_SZ: usize = 128;

#[cfg(target_os = "linux")]
const _: () = {
    assert!(std::mem::size_of::<libc::fanotify_event_metadata>() == FANOTIFY_METADATA_MIN_LEN);
    assert!(std::mem::size_of::<libc::fanotify_event_info_header>() == 4);
    assert!(std::mem::offset_of!(libc::fanotify_event_info_fid, fsid) == 4);
    assert!(std::mem::offset_of!(libc::fanotify_event_info_fid, handle) == 12);
};

/// Single dirty-directory journal entry persisted in `/run/wsgc-root-telemetry/dirty-dirs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanotifyJournalEvent {
    pub seq: u64,
    pub dir: String,
}

/// Shared Linux fanotify dirty-directory journal persisted atomically as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanotifyJournal {
    pub boot_id: String,
    pub mount_point: String,
    pub overflow_epoch: u64,
    pub seq: u64,
    pub min_seq: u64,
    pub updated_at: i64,
    pub events: Vec<FanotifyJournalEvent>,
}

/// In-memory bounded ring buffer + flush-window coalescer for `FanotifyJournal`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
struct JournalState {
    boot_id: String,
    mount_point: String,
    ignore_prefixes: Vec<PathBuf>,
    max_events: usize,
    overflow_epoch: u64,
    seq: u64,
    min_seq: u64,
    events: VecDeque<FanotifyJournalEvent>,
    window_seen: HashSet<String>,
    dirty: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl JournalState {
    fn new(boot_id: String, mount_point: &Path, output_path: &Path, max_events: usize) -> Self {
        let cap = if max_events == 0 {
            DEFAULT_MAX_EVENTS
        } else {
            max_events
        };
        let mut ignore_prefixes = Vec::new();
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
            && parent != Path::new("/")
        {
            ignore_prefixes.push(parent.to_path_buf());
            if let Ok(canon) = std::fs::canonicalize(parent)
                && canon != parent
                && canon != Path::new("/")
            {
                ignore_prefixes.push(canon);
            }
        }

        Self {
            boot_id,
            mount_point: mount_point.to_string_lossy().into_owned(),
            ignore_prefixes,
            max_events: cap,
            overflow_epoch: 0,
            seq: 0,
            min_seq: 1,
            events: VecDeque::with_capacity(cap.min(1024)),
            window_seen: HashSet::new(),
            dirty: false,
        }
    }

    fn is_ignored_dir(&self, dir: &str) -> bool {
        let p = Path::new(dir);
        self.ignore_prefixes.iter().any(|pref| p.starts_with(pref))
    }

    /// Record a dirty directory path, ignoring self-output directories and coalescing
    /// duplicates within the current flush window.
    fn record_dir(&mut self, dir: String) -> bool {
        if dir.is_empty() || self.is_ignored_dir(&dir) {
            return false;
        }
        if !self.window_seen.insert(dir.clone()) {
            return false;
        }

        self.seq = self.seq.saturating_add(1);
        self.events.push_back(FanotifyJournalEvent {
            seq: self.seq,
            dir,
        });
        while self.events.len() > self.max_events {
            self.events.pop_front();
        }
        self.min_seq = self
            .events
            .front()
            .map(|e| e.seq)
            .unwrap_or_else(|| self.seq.saturating_add(1));
        self.dirty = true;
        true
    }

    /// Handle kernel `FAN_Q_OVERFLOW`: bump `overflow_epoch` and clear the ring buffer so
    /// downstream consumers detect the epoch discontinuity and perform a full rescan.
    fn record_overflow(&mut self) {
        self.overflow_epoch = self.overflow_epoch.saturating_add(1);
        self.events.clear();
        self.window_seen.clear();
        self.min_seq = self.seq.saturating_add(1);
        self.dirty = true;
    }

    /// Snapshot the current journal state for atomic serialization.
    fn snapshot(&self, now_ts: i64) -> FanotifyJournal {
        FanotifyJournal {
            boot_id: self.boot_id.clone(),
            mount_point: self.mount_point.clone(),
            overflow_epoch: self.overflow_epoch,
            seq: self.seq,
            min_seq: self.min_seq,
            updated_at: now_ts,
            events: self.events.iter().cloned().collect(),
        }
    }

    /// Clear flush-window deduplication state after successfully flushing to disk.
    fn mark_flushed(&mut self) {
        self.window_seen.clear();
        self.dirty = false;
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedFanotifyEvent<'a> {
    Overflow {
        fd: i32,
    },
    Fid {
        fd: i32,
        mask: u64,
        info_type: u8,
        raw_file_handle: &'a [u8],
    },
}

/// Safely decode raw Linux `fanotify_event_metadata` + trailing `fanotify_event_info_fid`
/// records from a `read(2)` buffer without unaligned pointer casts.
///
/// Prefers `FAN_EVENT_INFO_TYPE_DFID` (3) and `FAN_EVENT_INFO_TYPE_DFID_NAME` (2) over
/// `FAN_EVENT_INFO_TYPE_FID` (1) whenever multiple info records are attached to one event.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_fanotify_event_records(buf: &[u8]) -> Vec<ParsedFanotifyEvent<'_>> {
    let mut out = Vec::new();
    let mut offset = 0usize;

    while offset + FANOTIFY_METADATA_MIN_LEN <= buf.len() {
        let hdr = &buf[offset..offset + FANOTIFY_METADATA_MIN_LEN];
        let event_len = u32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let vers = hdr[4];
        let metadata_len = u16::from_ne_bytes([hdr[6], hdr[7]]) as usize;
        let mask = u64::from_ne_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        let fd = i32::from_ne_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);

        if vers != FANOTIFY_METADATA_VERSION
            || metadata_len < FANOTIFY_METADATA_MIN_LEN
            || event_len < metadata_len
            || offset + event_len > buf.len()
        {
            break;
        }

        let event_end = offset + event_len;
        if (mask & FAN_Q_OVERFLOW) != 0 {
            out.push(ParsedFanotifyEvent::Overflow { fd });
            offset = event_end;
            continue;
        }

        let mut best_info: Option<(u8, &[u8])> = None;
        let mut info_off = offset + metadata_len;
        while info_off + 4 <= event_end {
            let info_type = buf[info_off];
            let info_len = u16::from_ne_bytes([buf[info_off + 2], buf[info_off + 3]]) as usize;
            if info_len < 4 || info_off + info_len > event_end {
                break;
            }

            if matches!(
                info_type,
                FAN_EVENT_INFO_TYPE_FID | FAN_EVENT_INFO_TYPE_DFID_NAME | FAN_EVENT_INFO_TYPE_DFID
            ) && info_len >= 20
            {
                let rec = &buf[info_off..info_off + info_len];
                let handle_bytes =
                    u32::from_ne_bytes([rec[12], rec[13], rec[14], rec[15]]) as usize;
                if handle_bytes <= MAX_HANDLE_SZ && 20 + handle_bytes <= info_len {
                    let raw_handle = &rec[12..20 + handle_bytes];
                    let is_dir_fid = matches!(
                        info_type,
                        FAN_EVENT_INFO_TYPE_DFID | FAN_EVENT_INFO_TYPE_DFID_NAME
                    );
                    let should_replace = match best_info {
                        None => true,
                        Some((prev_type, _)) => {
                            is_dir_fid && prev_type == FAN_EVENT_INFO_TYPE_FID
                        }
                    };
                    if should_replace {
                        best_info = Some((info_type, raw_handle));
                    }
                }
            }

            info_off += info_len;
        }

        if let Some((info_type, raw_file_handle)) = best_info {
            out.push(ParsedFanotifyEvent::Fid {
                fd,
                mask,
                info_type,
                raw_file_handle,
            });
        } else if fd >= 0 {
            // Preserve fd so caller can close it even if no FID record matched.
            out.push(ParsedFanotifyEvent::Fid {
                fd,
                mask,
                info_type: 0,
                raw_file_handle: &[],
            });
        }

        offset = event_end;
    }

    out
}

/// Normalize a `/proc/self/fd/<N>` symlink target to a clean absolute directory path.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn normalize_resolved_event_dir(resolved: &Path, is_dir: bool) -> Option<String> {
    let raw = resolved.to_string_lossy();
    if !raw.starts_with('/') {
        return None;
    }

    if let Some(stripped) = raw.strip_suffix(" (deleted)") {
        let p = Path::new(stripped);
        let dir = p.parent().unwrap_or_else(|| Path::new("/"));
        return Some(clean_dir_string(dir));
    }

    if is_dir {
        Some(clean_dir_string(resolved))
    } else {
        let parent = resolved.parent().unwrap_or_else(|| Path::new("/"));
        Some(clean_dir_string(parent))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn clean_dir_string(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s == "/" || s.is_empty() {
        "/".to_string()
    } else {
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

/// Atomically serialize `journal` to `output_path` via a sibling temp file, `chmod 0644`,
/// and `rename(2)` so unprivileged readers never observe a partial write.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn write_journal_atomic(output_path: &Path, journal: &FanotifyJournal) -> Result<()> {
    let parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|source| WsgcError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let file_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "dirty-dirs.json".to_string());
    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, std::process::id()));

    let bytes = serde_json::to_vec(journal)?;
    if let Err(source) = std::fs::write(&tmp_path, bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(WsgcError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644))
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(WsgcError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = std::fs::rename(&tmp_path, output_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(WsgcError::Io {
            path: output_path.to_path_buf(),
            source,
        });
    }

    Ok(())
}

/// Run the hardened read-only Linux `fanotify` dirty-directory journal daemon on `mount_point`,
/// atomically updating `output_path` (e.g. `/run/wsgc-root-telemetry/dirty-dirs.json`).
///
/// Handles `SIGTERM` and `SIGINT` gracefully and exits with `Ok(())`.
#[cfg(target_os = "linux")]
pub fn run_fs_journal(
    mount_point: &Path,
    output_path: &Path,
    max_events: usize,
    flush_interval_ms: u64,
) -> Result<()> {
    use chrono::Utc;
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // Deliberately omit SA_RESTART so poll(2) wakes immediately with EINTR.
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }

    let c_mount = CString::new(mount_point.as_os_str().as_bytes()).map_err(|_| {
        WsgcError::Config(format!(
            "mount point contains NUL byte: {}",
            mount_point.display()
        ))
    })?;

    let mount_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(mount_point)
        .map_err(|source| WsgcError::Io {
            path: mount_point.to_path_buf(),
            source,
        })?;

    let fan_fd = init_fanotify_group(mount_point)?;
    let mark_flags = FAN_MARK_ADD | FAN_MARK_FILESYSTEM;
    let event_mask: u64 =
        FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_CLOSE_WRITE | FAN_ONDIR;
    #[allow(clippy::unnecessary_cast)]
    let mark_rc = unsafe {
        libc::fanotify_mark(
            fan_fd.as_raw_fd(),
            mark_flags,
            event_mask as _,
            libc::AT_FDCWD,
            c_mount.as_ptr(),
        )
    };
    if mark_rc != 0 {
        return Err(WsgcError::Io {
            path: mount_point.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }

    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let mut state = JournalState::new(boot_id, mount_point, output_path, max_events);
    let flush_interval = Duration::from_millis(flush_interval_ms.clamp(50, 60_000));
    let heartbeat_interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);

    // Publish initial empty journal immediately so readers observe a valid boot_id/seq at startup.
    write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))?;
    state.mark_flushed();
    let mut last_flush = Instant::now();

    #[repr(C, align(8))]
    struct AlignedReadBuf([u8; 65_536]);
    let mut read_buf = AlignedReadBuf([0u8; 65_536]);

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        let elapsed = last_flush.elapsed();
        let wait_dur = if state.dirty {
            flush_interval.saturating_sub(elapsed)
        } else {
            flush_interval.min(heartbeat_interval.saturating_sub(elapsed))
        };
        let timeout_ms = wait_dur.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;

        let mut pfd = libc::pollfd {
            fd: fan_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if poll_rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(WsgcError::Io {
                path: mount_point.to_path_buf(),
                source: err,
            });
        }

        if poll_rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            for _ in 0..64 {
                if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                    break;
                }
                let n = unsafe {
                    libc::read(
                        fan_fd.as_raw_fd(),
                        read_buf.0.as_mut_ptr().cast::<libc::c_void>(),
                        read_buf.0.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    let raw = err.raw_os_error();
                    if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                        break;
                    }
                    if raw == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(WsgcError::Io {
                        path: mount_point.to_path_buf(),
                        source: err,
                    });
                }
                if n == 0 {
                    break;
                }

                let events = parse_fanotify_event_records(&read_buf.0[..n as usize]);
                for ev in events {
                    match ev {
                        ParsedFanotifyEvent::Overflow { fd } => {
                            if fd >= 0 {
                                unsafe {
                                    libc::close(fd);
                                }
                            }
                            state.record_overflow();
                        }
                        ParsedFanotifyEvent::Fid {
                            fd,
                            mask,
                            info_type,
                            raw_file_handle,
                        } => {
                            if fd >= 0 {
                                unsafe {
                                    libc::close(fd);
                                }
                            }
                            if !raw_file_handle.is_empty()
                                && let Some(dir) = resolve_handle_to_dir(
                                    mount_file.as_raw_fd(),
                                    raw_file_handle,
                                    info_type,
                                    mask,
                                )
                            {
                                state.record_dir(dir);
                            }
                        }
                    }
                }

                if state.dirty && last_flush.elapsed() >= flush_interval {
                    break;
                }
            }
        }

        let now_elapsed = last_flush.elapsed();
        if (state.dirty && now_elapsed >= flush_interval) || now_elapsed >= heartbeat_interval {
            write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))?;
            state.mark_flushed();
            last_flush = Instant::now();
        }
    }

    if state.dirty {
        write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))?;
        state.mark_flushed();
    }

    return Ok(());

    fn init_fanotify_group(mount_point: &Path) -> Result<OwnedFd> {
        let base_flags = FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF;
        let candidates = [
            base_flags | FAN_REPORT_FID | FAN_REPORT_DIR_FID,
            base_flags | FAN_REPORT_FID | FAN_REPORT_DFID_NAME,
            base_flags | FAN_REPORT_FID,
        ];
        let mut last_err = None;
        for flags in candidates {
            let fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as libc::c_uint) };
            if fd >= 0 {
                return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error();
            last_err = Some(err);
            if raw != Some(libc::EINVAL) {
                break;
            }
        }
        Err(WsgcError::Io {
            path: mount_point.to_path_buf(),
            source: last_err.unwrap_or_else(|| std::io::Error::other("fanotify_init failed")),
        })
    }

    fn resolve_handle_to_dir(
        mount_fd: libc::c_int,
        raw_file_handle: &[u8],
        info_type: u8,
        mask: u64,
    ) -> Option<String> {
        if raw_file_handle.len() < 8 || raw_file_handle.len() > 8 + MAX_HANDLE_SZ {
            return None;
        }
        #[repr(C, align(8))]
        struct AlignedHandle([u8; 8 + MAX_HANDLE_SZ]);

        let mut handle_buf = AlignedHandle([0u8; 8 + MAX_HANDLE_SZ]);
        handle_buf.0[..raw_file_handle.len()].copy_from_slice(raw_file_handle);

        let hfd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                mount_fd as libc::c_long,
                handle_buf.0.as_ptr(),
                (libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC) as libc::c_long,
            )
        };
        if hfd < 0 {
            return None;
        }
        let owned_hfd = unsafe { OwnedFd::from_raw_fd(hfd as libc::c_int) };

        let is_dir = {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(owned_hfd.as_raw_fd(), &mut st) } == 0 {
                (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            } else {
                matches!(
                    info_type,
                    FAN_EVENT_INFO_TYPE_DFID | FAN_EVENT_INFO_TYPE_DFID_NAME
                ) || (mask & FAN_ONDIR) != 0
            }
        };

        let proc_fd_path = format!("/proc/self/fd/{}", owned_hfd.as_raw_fd());
        let resolved = std::fs::read_link(proc_fd_path).ok()?;
        normalize_resolved_event_dir(&resolved, is_dir)
    }
}

/// Non-Linux stub: macOS uses built-in zero-daemon FSEvents instead of fanotify.
#[cfg(not(target_os = "linux"))]
pub fn run_fs_journal(
    _mount_point: &Path,
    _output_path: &Path,
    _max_events: usize,
    _flush_interval_ms: u64,
) -> Result<()> {
    Err(WsgcError::Config(
        "fs-journal (fanotify) is Linux-only; macOS uses built-in zero-daemon FSEvents".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_at_max_events_and_advances_min_seq() {
        let mut st = JournalState::new(
            "boot-uuid-1".into(),
            Path::new("/"),
            Path::new("/run/wsgc-root-telemetry/dirty-dirs.json"),
            3,
        );

        assert_eq!(st.seq, 0);
        assert_eq!(st.min_seq, 1);

        assert!(st.record_dir("/tmp/a".into()));
        assert!(st.record_dir("/tmp/b".into()));
        assert!(st.record_dir("/tmp/c".into()));
        assert_eq!(st.seq, 3);
        assert_eq!(st.min_seq, 1);
        assert_eq!(st.events.len(), 3);

        // 4th distinct event evicts seq 1 and advances min_seq to 2.
        assert!(st.record_dir("/tmp/d".into()));
        assert_eq!(st.seq, 4);
        assert_eq!(st.min_seq, 2);
        assert_eq!(st.events.len(), 3);
        assert_eq!(st.events[0], FanotifyJournalEvent { seq: 2, dir: "/tmp/b".into() });
        assert_eq!(st.events[1], FanotifyJournalEvent { seq: 3, dir: "/tmp/c".into() });
        assert_eq!(st.events[2], FanotifyJournalEvent { seq: 4, dir: "/tmp/d".into() });
    }

    #[test]
    fn coalesces_duplicates_within_flush_window_and_reemits_after_flush() {
        let mut st = JournalState::new(
            "boot-uuid-2".into(),
            Path::new("/"),
            Path::new("/run/wsgc-root-telemetry/dirty-dirs.json"),
            16,
        );

        assert!(st.record_dir("/tmp/foo".into()));
        assert!(!st.record_dir("/tmp/foo".into())); // duplicate in same window
        assert!(st.record_dir("/tmp/bar".into()));
        assert!(!st.record_dir("/tmp/foo".into())); // still in same flush window
        assert_eq!(st.seq, 2);
        assert_eq!(st.events.len(), 2);

        // After flush, a new modification in /tmp/foo MUST get a fresh seq.
        st.mark_flushed();
        assert!(!st.dirty);
        assert!(st.record_dir("/tmp/foo".into()));
        assert_eq!(st.seq, 3);
        assert_eq!(st.events.len(), 3);
        assert_eq!(
            st.events.back(),
            Some(&FanotifyJournalEvent {
                seq: 3,
                dir: "/tmp/foo".into()
            })
        );
    }

    #[test]
    fn overflow_bumps_epoch_clears_ring_and_advances_min_seq() {
        let mut st = JournalState::new(
            "boot-uuid-3".into(),
            Path::new("/"),
            Path::new("/run/wsgc-root-telemetry/dirty-dirs.json"),
            8,
        );

        st.record_dir("/tmp/one".into());
        st.record_dir("/tmp/two".into());
        assert_eq!(st.overflow_epoch, 0);
        assert_eq!(st.seq, 2);

        st.record_overflow();
        assert_eq!(st.overflow_epoch, 1);
        assert!(st.events.is_empty());
        assert_eq!(st.seq, 2);
        assert_eq!(st.min_seq, 3);
        assert!(st.dirty);

        // Next event after overflow starts cleanly at seq 3 with min_seq 3.
        assert!(st.record_dir("/tmp/one".into()));
        assert_eq!(st.seq, 3);
        assert_eq!(st.min_seq, 3);
        assert_eq!(st.events.len(), 1);
    }

    #[test]
    fn self_output_dir_filtering_prevents_feedback_loops() {
        let mut st = JournalState::new(
            "boot-uuid-4".into(),
            Path::new("/"),
            Path::new("/run/wsgc-root-telemetry/dirty-dirs.json"),
            16,
        );

        assert!(!st.record_dir("/run/wsgc-root-telemetry".into()));
        assert!(!st.record_dir("/run/wsgc-root-telemetry/subdir".into()));
        assert!(st.events.is_empty());

        // Sibling directory sharing a string prefix MUST NOT be ignored!
        assert!(st.record_dir("/run/wsgc-root-telemetry2".into()));
        assert!(st.record_dir("/tmp/foo".into()));
        assert_eq!(st.events.len(), 2);
    }

    #[test]
    fn journal_json_matches_shared_schema_verbatim() {
        let mut st = JournalState::new(
            "uuid-string".into(),
            Path::new("/"),
            Path::new("/run/wsgc-root-telemetry/dirty-dirs.json"),
            8192,
        );
        st.record_dir("/tmp/foo".into());
        st.record_dir("/home/operator/dev/proj/target".into());

        let snap = st.snapshot(1_798_560_000);
        let raw_json = serde_json::to_string(&snap).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw_json).unwrap();

        assert_eq!(val["boot_id"], "uuid-string");
        assert_eq!(val["mount_point"], "/");
        assert_eq!(val["overflow_epoch"], 0);
        assert_eq!(val["seq"], 2);
        assert_eq!(val["min_seq"], 1);
        assert_eq!(val["updated_at"], 1_798_560_000);
        assert_eq!(val["events"][0]["seq"], 1);
        assert_eq!(val["events"][0]["dir"], "/tmp/foo");
        assert_eq!(val["events"][1]["seq"], 2);
        assert_eq!(val["events"][1]["dir"], "/home/operator/dev/proj/target");

        // Verify exact schema round-trip from the shared specification JSON.
        let spec_json = r#"{
          "boot_id": "uuid-string",
          "mount_point": "/",
          "overflow_epoch": 0,
          "seq": 142,
          "min_seq": 1,
          "updated_at": 1798560000,
          "events": [
            { "seq": 140, "dir": "/tmp/foo" },
            { "seq": 141, "dir": "/home/operator/dev/proj/target" }
          ]
        }"#;
        let parsed: FanotifyJournal = serde_json::from_str(spec_json).unwrap();
        assert_eq!(parsed.boot_id, "uuid-string");
        assert_eq!(parsed.mount_point, "/");
        assert_eq!(parsed.overflow_epoch, 0);
        assert_eq!(parsed.seq, 142);
        assert_eq!(parsed.min_seq, 1);
        assert_eq!(parsed.updated_at, 1_798_560_000);
        assert_eq!(parsed.events.len(), 2);
        assert_eq!(parsed.events[0].seq, 140);
        assert_eq!(parsed.events[0].dir, "/tmp/foo");
    }

    #[test]
    fn binary_fanotify_record_parser_handles_dfid_fid_preference_and_overflow() {
        let mut buf = Vec::new();

        // Record 1: event containing BOTH FID (1) and DFID (3); parser must prefer DFID (3).
        let fid_rec = {
            let mut r = Vec::new();
            r.push(FAN_EVENT_INFO_TYPE_FID);
            r.push(0); // pad
            r.extend_from_slice(&28u16.to_ne_bytes()); // len = 20 + 8 bytes handle
            r.extend_from_slice(&[0u8; 8]); // fsid
            r.extend_from_slice(&8u32.to_ne_bytes()); // handle_bytes
            r.extend_from_slice(&1i32.to_ne_bytes()); // handle_type
            r.extend_from_slice(&[0xAA; 8]); // f_handle
            r
        };
        let dfid_rec = {
            let mut r = Vec::new();
            r.push(FAN_EVENT_INFO_TYPE_DFID);
            r.push(0);
            r.extend_from_slice(&28u16.to_ne_bytes());
            r.extend_from_slice(&[0u8; 8]);
            r.extend_from_slice(&8u32.to_ne_bytes());
            r.extend_from_slice(&2i32.to_ne_bytes());
            r.extend_from_slice(&[0xBB; 8]);
            r
        };
        let ev1_len = (24 + fid_rec.len() + dfid_rec.len()) as u32;
        buf.extend_from_slice(&ev1_len.to_ne_bytes());
        buf.push(FANOTIFY_METADATA_VERSION);
        buf.push(0);
        buf.extend_from_slice(&24u16.to_ne_bytes());
        buf.extend_from_slice(&FAN_CLOSE_WRITE.to_ne_bytes());
        buf.extend_from_slice(&(-1i32).to_ne_bytes());
        buf.extend_from_slice(&1234i32.to_ne_bytes());
        buf.extend_from_slice(&fid_rec);
        buf.extend_from_slice(&dfid_rec);

        // Record 2: FAN_Q_OVERFLOW.
        buf.extend_from_slice(&24u32.to_ne_bytes());
        buf.push(FANOTIFY_METADATA_VERSION);
        buf.push(0);
        buf.extend_from_slice(&24u16.to_ne_bytes());
        buf.extend_from_slice(&FAN_Q_OVERFLOW.to_ne_bytes());
        buf.extend_from_slice(&(-1i32).to_ne_bytes());
        buf.extend_from_slice(&0i32.to_ne_bytes());

        let parsed = parse_fanotify_event_records(&buf);
        assert_eq!(parsed.len(), 2);
        match &parsed[0] {
            ParsedFanotifyEvent::Fid {
                fd,
                mask,
                info_type,
                raw_file_handle,
            } => {
                assert_eq!(*fd, -1);
                assert_eq!(*mask, FAN_CLOSE_WRITE);
                assert_eq!(*info_type, FAN_EVENT_INFO_TYPE_DFID);
                assert_eq!(&raw_file_handle[8..], &[0xBB; 8]);
            }
            other => panic!("expected Fid event, got {:?}", other),
        }
        assert_eq!(parsed[1], ParsedFanotifyEvent::Overflow { fd: -1 });
    }

    #[test]
    fn normalizes_resolved_paths_and_deleted_suffix() {
        assert_eq!(
            normalize_resolved_event_dir(Path::new("/tmp/foo"), true),
            Some("/tmp/foo".into())
        );
        assert_eq!(
            normalize_resolved_event_dir(Path::new("/tmp/foo/file.o"), false),
            Some("/tmp/foo".into())
        );
        assert_eq!(
            normalize_resolved_event_dir(Path::new("/tmp/foo/gone (deleted)"), true),
            Some("/tmp/foo".into())
        );
        assert_eq!(
            normalize_resolved_event_dir(Path::new("/"), true),
            Some("/".into())
        );
        assert_eq!(
            normalize_resolved_event_dir(Path::new("relative/path"), true),
            None
        );
    }

    #[test]
    fn atomic_journal_write_sets_0644_and_leaves_no_tmp_files() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out_path = tmp.path().join("telemetry/dirty-dirs.json");
        let journal = FanotifyJournal {
            boot_id: "b1".into(),
            mount_point: "/".into(),
            overflow_epoch: 0,
            seq: 1,
            min_seq: 1,
            updated_at: 1_798_560_000,
            events: vec![FanotifyJournalEvent {
                seq: 1,
                dir: "/tmp/foo".into(),
            }],
        };

        write_journal_atomic(&out_path, &journal).unwrap();
        let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let roundtrip: FanotifyJournal =
            serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
        assert_eq!(roundtrip, journal);

        let entries: Vec<_> = std::fs::read_dir(out_path.parent().unwrap())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);
    }
}

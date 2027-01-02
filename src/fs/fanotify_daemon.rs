use crate::error::{Result, WsgcError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Default ring-buffer capacity for dirty directory events persisted in `dirty-dirs.json`.
pub const DEFAULT_MAX_EVENTS: usize = 8192;

/// Default poll/flush coalescing interval in milliseconds.
pub const DEFAULT_FLUSH_INTERVAL_MS: u64 = 500;

/// Fanotify journal operating mode when full `FAN_REPORT_FID | FAN_REPORT_DIR_FID` is active.
pub const FANOTIFY_MODE_FID_FULL: &str = "fid_full";

/// Fanotify journal operating mode when classic FD-mode fallback is active (e.g. Linux Btrfs
/// multi-subvolume filesystems where `FAN_REPORT_FID` + `FAN_MARK_FILESYSTEM` returns `EXDEV`).
pub const FANOTIFY_MODE_FD_WRITE_ONLY: &str = "fd_write_only";

fn default_journal_mode() -> String {
    FANOTIFY_MODE_FID_FULL.to_string()
}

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
const FAN_MODIFY: u64 = 0x0000_0002;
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

/// Linux UAPI `struct btrfs_ioctl_timespec` (`<linux/btrfs.h>`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[repr(C)]
#[derive(Clone, Copy)]
struct BtrfsIoctlTimespec {
    sec: u64,
    nsec: u32,
}

/// Linux UAPI `struct btrfs_ioctl_get_subvol_info_args` (`<linux/btrfs.h>`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[repr(C)]
#[derive(Clone, Copy)]
struct BtrfsIoctlGetSubvolInfoArgs {
    treeid: u64,
    name: [u8; 256],
    parent_id: u64,
    dirid: u64,
    generation: u64,
    flags: u64,
    uuid: [u8; 16],
    parent_uuid: [u8; 16],
    received_uuid: [u8; 16],
    ctransid: u64,
    otransid: u64,
    stransid: u64,
    rtransid: u64,
    ctime: BtrfsIoctlTimespec,
    otime: BtrfsIoctlTimespec,
    stime: BtrfsIoctlTimespec,
    rtime: BtrfsIoctlTimespec,
    reserved: [u64; 8],
}

/// Linux UAPI `_IOR(0x94, 60, struct btrfs_ioctl_get_subvol_info_args)` = `0x81f8_943c`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BTRFS_IOC_GET_SUBVOL_INFO: u32 = 0x8000_0000
    | ((std::mem::size_of::<BtrfsIoctlGetSubvolInfoArgs>() as u32) << 16)
    | (0x94 << 8)
    | 60;

const _: () = {
    assert!(std::mem::size_of::<BtrfsIoctlTimespec>() == 16);
    assert!(std::mem::size_of::<BtrfsIoctlGetSubvolInfoArgs>() == 504);
    assert!(std::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, generation) == 280);
    assert!(std::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, ctransid) == 344);
    assert!(std::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, reserved) == 440);
    assert!(BTRFS_IOC_GET_SUBVOL_INFO == 0x81f8_943c);
};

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
    #[serde(default = "default_journal_mode")]
    pub mode: String,
    pub overflow_epoch: u64,
    pub seq: u64,
    pub min_seq: u64,
    pub updated_at: i64,
    #[serde(default)]
    pub btrfs_subvol_gens: BTreeMap<String, u64>,
    pub events: Vec<FanotifyJournalEvent>,
}

/// In-memory bounded ring buffer + flush-window coalescer for `FanotifyJournal`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
struct JournalState {
    boot_id: String,
    mount_point: String,
    mode: String,
    btrfs_subvol_gens: BTreeMap<String, u64>,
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
            mode: FANOTIFY_MODE_FID_FULL.to_string(),
            btrfs_subvol_gens: BTreeMap::new(),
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

    fn set_mode(&mut self, mode: String) {
        self.mode = mode;
    }

    fn set_btrfs_subvol_gens(&mut self, gens: BTreeMap<String, u64>) {
        self.btrfs_subvol_gens = gens;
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
            mode: self.mode.clone(),
            overflow_epoch: self.overflow_epoch,
            seq: self.seq,
            min_seq: self.min_seq,
            updated_at: now_ts,
            btrfs_subvol_gens: self.btrfs_subvol_gens.clone(),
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
    Fd {
        fd: i32,
        mask: u64,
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
            out.push(ParsedFanotifyEvent::Fd { fd, mask });
        }

        offset = event_end;
    }

    out
}

/// Returns `true` when a Tier-1 `FAN_REPORT_FID` `fanotify_mark(2)` errno indicates that
/// the target filesystem (e.g. multi-subvolume Btrfs returning `EXDEV`) does not support
/// FID filesystem marks and should fall back cleanly to classic FD-mode `FAN_MARK_FILESYSTEM`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_fid_mark_fallback_errno(raw_os_error: Option<i32>) -> bool {
    matches!(
        raw_os_error,
        Some(libc::EXDEV | libc::ENODEV | libc::EOPNOTSUPP | libc::EINVAL)
    )
}

/// Decode octal escape sequences used by Linux `/proc/self/mountinfo` (e.g. `\040` -> `' '`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse writable Btrfs mountpoints from `/proc/self/mountinfo`, skipping genuinely
/// read-only superblocks, `/nix/store`, and container overlay mounts.
///
/// NOTE: Under systemd `ProtectSystem=strict`, per-mount options (`tokens[5]`) are
/// remounted `ro` inside the service's mount namespace even though the underlying host
/// Btrfs superblock (`tokens[sep_idx + 3]`) is `rw`. Check ONLY `!super_ro` so all
/// writable host Btrfs subvolumes are tracked.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_writable_btrfs_mountpoints(mountinfo: &str) -> Vec<String> {
    let mut mounts = BTreeSet::new();
    for line in mountinfo.lines() {
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
        let Some(sep_idx) = tokens.iter().position(|&t| t == "-") else {
            continue;
        };
        if sep_idx < 6 || sep_idx + 3 >= tokens.len() {
            continue;
        }
        let fstype = tokens[sep_idx + 1];
        if fstype != "btrfs" {
            continue;
        }
        let super_opts = tokens[sep_idx + 3];
        let super_ro = super_opts.split(',').any(|o| o == "ro");
        if super_ro {
            continue;
        }
        let decoded = unescape_mountinfo_path(tokens[4]);
        let clean = clean_dir_string(Path::new(&decoded));
        if clean == "/nix/store"
            || clean.starts_with("/nix/store/")
            || clean == "/var/lib/containers/storage/overlay"
            || clean.starts_with("/var/lib/containers/storage/overlay/")
            || clean == "/proc"
            || clean.starts_with("/proc/")
            || clean == "/sys"
            || clean.starts_with("/sys/")
        {
            continue;
        }
        mounts.insert(clean);
    }
    mounts.into_iter().collect()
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

/// Query every writable Btrfs mountpoint's current subvolume generation via the
/// read-only `BTRFS_IOC_GET_SUBVOL_INFO` ioctl. Works even as an unprivileged user
/// on readable Btrfs mountpoints (e.g. `/`, `/srv/share`, `/var/lib/ads`).
#[cfg(target_os = "linux")]
pub(crate) fn collect_btrfs_subvol_gens() -> BTreeMap<String, u64> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let Ok(raw) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return BTreeMap::new();
    };
    let mounts = parse_writable_btrfs_mountpoints(&raw);
    let mut gens = BTreeMap::new();
    for mp in mounts {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&mp)
        else {
            continue;
        };
        let mut args: BtrfsIoctlGetSubvolInfoArgs = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                BTRFS_IOC_GET_SUBVOL_INFO as _,
                &mut args,
            )
        };
        // Linux 6.18+ Btrfs `btrfs_ioctl_get_subvol_info()` returns `+1` (not `0`)
        // on top-level child subvolumes (e.g. `/@root`, `/@share`, `/@ads`, `/@nix`)
        // while cleanly populating `args.generation` and `args.ctransid`, because
        // the kernel's internal parent-ref `btrfs_search_slot()` miss return value
        // leaks out as positive `1` on success. Only negative values indicate an
        // ioctl error (`-1` with `errno`).
        if rc >= 0 {
            let subvol_gen = args.generation.max(args.ctransid);
            if subvol_gen > 0 {
                gens.insert(mp, subvol_gen);
            }
        }
    }
    gens
}

/// Compute macOS live `FSEventStreamCreate` coalescing latency (seconds) from `flush_interval_ms`.
/// Clamped to `[1.0, 5.0]` seconds (without `kFSEventStreamCreateFlagNoDefer`) so macOS
/// coalesces write bursts inside `fseventsd` instead of waking continuously during heavy builds.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_fsevents_latency_secs(flush_interval_ms: u64) -> f64 {
    (flush_interval_ms as f64 / 1000.0).clamp(1.0, 5.0)
}

/// Deduplicate and collapse redundant descendant watch paths (shallowest-first) while
/// preserving distinct sibling roots (e.g. `/Volumes/Dev` and `/Volumes/Dev2`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn collapse_journal_watch_paths(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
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
    run_fs_journal_with_watch_paths(
        mount_point,
        &[],
        output_path,
        max_events,
        flush_interval_ms,
    )
}

/// Run the hardened read-only Linux `fanotify` dirty-directory journal daemon on `mount_point`.
/// (`watch_paths_override` is ignored on Linux where `FAN_MARK_FILESYSTEM` monitors the filesystem.)
#[cfg(target_os = "linux")]
pub fn run_fs_journal_with_watch_paths(
    mount_point: &Path,
    _watch_paths_override: &[PathBuf],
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

    if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(mount_point) {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing fanotify journal on network/non-local mount {}: {}",
            mount_point.display(),
            reason
        )));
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

    let (fan_fd, mode) = init_and_mark_fanotify(mount_point, &c_mount)?;

    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let mut state = JournalState::new(boot_id, mount_point, output_path, max_events);
    state.set_mode(mode);
    state.set_btrfs_subvol_gens(collect_btrfs_subvol_gens());

    let flush_interval = Duration::from_millis(flush_interval_ms.clamp(50, 60_000));
    let heartbeat_interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);

    // Publish initial empty journal immediately so readers observe a valid boot_id/seq/mode at startup.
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
                        ParsedFanotifyEvent::Fd { fd, mask } => {
                            if let Some(dir) = resolve_fd_to_dir(fd, mask) {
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
            state.set_btrfs_subvol_gens(collect_btrfs_subvol_gens());
            write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))?;
            state.mark_flushed();
            last_flush = Instant::now();
        }
    }

    if state.dirty {
        state.set_btrfs_subvol_gens(collect_btrfs_subvol_gens());
        write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))?;
        state.mark_flushed();
    }

    return Ok(());

    /// Two-tier fanotify initialization:
    /// - Tier 1 (`fid_full`): `FAN_REPORT_FID | FAN_REPORT_DIR_FID` + `FAN_MARK_FILESYSTEM`.
    /// - Tier 2 (`fd_write_only`): automatic fallback when `fanotify_mark` returns `EXDEV`
    ///   (multi-subvolume Btrfs) or `ENODEV`/`EOPNOTSUPP`, using classic FD-mode
    ///   `FAN_MARK_FILESYSTEM` with `FAN_CLOSE_WRITE | FAN_MODIFY | FAN_ONDIR`.
    fn init_and_mark_fanotify(mount_point: &Path, c_mount: &CString) -> Result<(OwnedFd, String)> {
        let mark_flags = FAN_MARK_ADD | FAN_MARK_FILESYSTEM;

        // Tier 1: FID mode (captures creates, deletes, renames, and close-writes).
        match init_fanotify_fid_group() {
            Ok(fid_fd) => {
                let fid_mask: u64 = FAN_CREATE
                    | FAN_DELETE
                    | FAN_MOVED_FROM
                    | FAN_MOVED_TO
                    | FAN_CLOSE_WRITE
                    | FAN_ONDIR;
                #[allow(clippy::unnecessary_cast)]
                let mark_rc = unsafe {
                    libc::fanotify_mark(
                        fid_fd.as_raw_fd(),
                        mark_flags,
                        fid_mask as _,
                        libc::AT_FDCWD,
                        c_mount.as_ptr(),
                    )
                };
                if mark_rc == 0 {
                    return Ok((fid_fd, FANOTIFY_MODE_FID_FULL.to_string()));
                }
                let err = std::io::Error::last_os_error();
                if !is_fid_mark_fallback_errno(err.raw_os_error()) {
                    return Err(WsgcError::Io {
                        path: mount_point.to_path_buf(),
                        source: err,
                    });
                }
                // Drop Tier-1 `fid_fd` and fall through to Tier-2 FD mode.
            }
            Err(err) => {
                if !matches!(
                    err.raw_os_error(),
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                ) {
                    return Err(WsgcError::Io {
                        path: mount_point.to_path_buf(),
                        source: err,
                    });
                }
            }
        }

        // Tier 2: Classic FD-mode fallback (monitors all subvolumes on Btrfs without EXDEV).
        let raw_fd = unsafe {
            libc::fanotify_init(
                FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            return Err(WsgcError::Io {
                path: mount_point.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        let fd_group = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let fd_mask: u64 = FAN_CLOSE_WRITE | FAN_MODIFY | FAN_ONDIR;
        #[allow(clippy::unnecessary_cast)]
        let mark_rc = unsafe {
            libc::fanotify_mark(
                fd_group.as_raw_fd(),
                mark_flags,
                fd_mask as _,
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

        Ok((fd_group, FANOTIFY_MODE_FD_WRITE_ONLY.to_string()))
    }

    fn init_fanotify_fid_group() -> std::io::Result<OwnedFd> {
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
        Err(last_err.unwrap_or_else(|| std::io::Error::other("fanotify_init failed")))
    }

    /// Resolve a classic FD-mode fanotify event descriptor via `/proc/self/fd/<N>` and
    /// IMMEDIATELY close `fd` on every path (never leaking kernel descriptors).
    fn resolve_fd_to_dir(fd: libc::c_int, mask: u64) -> Option<String> {
        if fd < 0 {
            return None;
        }
        let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let proc_fd_path = format!("/proc/self/fd/{}", owned_fd.as_raw_fd());
        let resolved = std::fs::read_link(&proc_fd_path).ok()?;
        let is_dir = if (mask & FAN_ONDIR) != 0 {
            true
        } else {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let fstat_rc = unsafe { libc::fstat(owned_fd.as_raw_fd(), &mut st) };
            fstat_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        };
        drop(owned_fd);
        normalize_resolved_event_dir(&resolved, is_dir)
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

/// Unprivileged macOS live `FSEvents` dirty-directory journal daemon (`kFSEventStreamEventIdSinceNow`).
///
/// Streams live kernel directory modification events from `fseventsd` RAM (zero `.fseventsd`
/// gzipped disk log replay, ~2 MB RAM, ~0% CPU) and atomically persists the bounded ring buffer
/// to `output_path` (e.g. `~/.local/state/wsgc/dirty-dirs.json`) so `wsgc scan` reads deltas in ~0.1ms.
#[cfg(target_os = "macos")]
pub fn run_fs_journal(
    mount_point: &Path,
    output_path: &Path,
    max_events: usize,
    flush_interval_ms: u64,
) -> Result<()> {
    run_fs_journal_with_watch_paths(
        mount_point,
        &[],
        output_path,
        max_events,
        flush_interval_ms,
    )
}

/// Unprivileged macOS live `FSEvents` dirty-directory journal daemon (`kFSEventStreamEventIdSinceNow`)
/// with optional `watch_paths_override` to restrict monitoring to specific configured non-root
/// directories (e.g. `/Volumes/Dev` and configured roots/caches) instead of `"/"`.
///
/// Deliberately omits `kFSEventStreamCreateFlagNoDefer` and uses coalesced callback latency
/// (`(flush_interval_ms / 1000.0).clamp(1.0, 5.0)` seconds) so heavy builds coalesce inside
/// `fseventsd` with near-zero CPU wakeup overhead.
#[cfg(target_os = "macos")]
pub fn run_fs_journal_with_watch_paths(
    mount_point: &Path,
    watch_paths_override: &[PathBuf],
    output_path: &Path,
    max_events: usize,
    flush_interval_ms: u64,
) -> Result<()> {
    use chrono::Utc;
    use std::ffi::{CStr, CString, OsStr, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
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
    const K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW: FSEventStreamEventId = u64::MAX;
    // Deliberately omit `K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER` (0x02) so macOS `fseventsd`
    // coalesces rapid write bursts cleanly across the latency window instead of waking continuously.
    const K_FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF: FSEventStreamCreateFlags = 0x0000_0008;

    const K_FS_EVENT_STREAM_EVENT_FLAG_MUST_SCAN_SUB_DIRS: FSEventStreamEventFlags = 0x0000_0001;
    const K_FS_EVENT_STREAM_EVENT_FLAG_USER_DROPPED: FSEventStreamEventFlags = 0x0000_0002;
    const K_FS_EVENT_STREAM_EVENT_FLAG_KERNEL_DROPPED: FSEventStreamEventFlags = 0x0000_0004;
    const K_FS_EVENT_STREAM_EVENT_FLAG_EVENT_IDS_WRAPPED: FSEventStreamEventFlags = 0x0000_0008;
    const K_FS_EVENT_STREAM_EVENT_FLAG_ROOT_CHANGED: FSEventStreamEventFlags = 0x0000_0020;
    const K_FS_EVENT_STREAM_EVENT_FLAG_MOUNT: FSEventStreamEventFlags = 0x0000_0040;
    const K_FS_EVENT_STREAM_EVENT_FLAG_UNMOUNT: FSEventStreamEventFlags = 0x0000_0080;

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

    struct LiveCallbackState {
        tx: mpsc::SyncSender<Vec<(PathBuf, FSEventStreamEventFlags)>>,
        overflowed: AtomicBool,
    }

    unsafe extern "C" fn live_fsevents_callback(
        _stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        _event_ids: *const FSEventStreamEventId,
    ) {
        if client_callback_info.is_null() || event_paths.is_null() || event_flags.is_null() {
            return;
        }
        let state = unsafe { &*(client_callback_info as *const LiveCallbackState) };
        let path_ptrs = event_paths as *const *const c_char;
        let mut batch = Vec::with_capacity(num_events.min(1024));

        for i in 0..num_events {
            let p_ptr = unsafe { *path_ptrs.add(i) };
            let flags = unsafe { *event_flags.add(i) };
            let path = if p_ptr.is_null() {
                PathBuf::new()
            } else {
                let bytes = unsafe { CStr::from_ptr(p_ptr) }.to_bytes();
                PathBuf::from(OsStr::from_bytes(bytes))
            };
            batch.push((path, flags));
        }

        if state.tx.try_send(batch).is_err() {
            state.overflowed.store(true, Ordering::SeqCst);
        }
    }

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, ptr::null_mut());
    }

    // Build watch paths: if `watch_paths_override` is provided, watch ONLY those existing
    // FSEvents-capable directories (deduplicated & collapsed) instead of `"/"`; otherwise watch
    // `mount_point` plus any locally mounted FSEvents-capable `/Volumes/*` when `mount_point == "/"`.
    let mut watch_paths: Vec<PathBuf> = if !watch_paths_override.is_empty() {
        let mut resolved = Vec::with_capacity(watch_paths_override.len());
        for raw in watch_paths_override {
            if crate::fs::is_network_share_path_deep(raw) {
                continue;
            }
            let norm = match std::fs::canonicalize(raw) {
                Ok(c) => crate::fs::fsevents::normalize_event_path(&c),
                Err(_) => crate::fs::fsevents::normalize_event_path(raw),
            };
            if crate::fs::is_network_share_path_deep(&norm) {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&norm)
                && meta.is_dir()
            {
                let uuid_ref = unsafe { FSEventsCopyUUIDForDevice(meta.dev() as libc::dev_t) };
                if !uuid_ref.is_null() {
                    unsafe { CFRelease(uuid_ref) };
                    resolved.push(norm);
                }
            }
        }
        let collapsed = collapse_journal_watch_paths(resolved);
        if collapsed.is_empty() {
            if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(mount_point) {
                return Err(WsgcError::SafetyViolation(format!(
                    "refusing FSEvents journal on network/non-local mount {}: {}",
                    mount_point.display(),
                    reason
                )));
            }
            vec![mount_point.to_path_buf()]
        } else {
            collapsed
        }
    } else {
        if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(mount_point) {
            return Err(WsgcError::SafetyViolation(format!(
                "refusing FSEvents journal on network/non-local mount {}: {}",
                mount_point.display(),
                reason
            )));
        }
        let mut paths = vec![mount_point.to_path_buf()];
        if mount_point == Path::new("/")
            && let Ok(root_meta) = std::fs::metadata("/")
            && let Ok(entries) = std::fs::read_dir("/Volumes")
        {
            let mut seen_devs: HashSet<u64> = HashSet::from([root_meta.dev()]);
            for entry in entries.flatten() {
                let p = entry.path();
                if crate::fs::is_network_share_path(&p) {
                    continue;
                }
                if let Ok(sm) = std::fs::symlink_metadata(&p)
                    && !sm.file_type().is_symlink()
                    && sm.is_dir()
                    && seen_devs.insert(sm.dev())
                {
                    let uuid_ref = unsafe { FSEventsCopyUUIDForDevice(sm.dev() as libc::dev_t) };
                    if !uuid_ref.is_null() {
                        unsafe { CFRelease(uuid_ref) };
                        paths.push(p);
                    }
                }
            }
        }
        paths
    };
    watch_paths.sort();
    watch_paths.dedup();

    let mut cf_strings: Vec<CFStringRef> = Vec::with_capacity(watch_paths.len());
    for p in &watch_paths {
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
        return Err(WsgcError::Config("no valid macOS FSEvents watch paths".into()));
    }

    let cf_array = unsafe {
        CFArrayCreate(
            ptr::null(),
            cf_strings.as_ptr(),
            cf_strings.len() as CFIndex,
            &kCFTypeArrayCallBacks as *const c_void,
        )
    };
    for s in cf_strings {
        unsafe { CFRelease(s) };
    }
    if cf_array.is_null() {
        return Err(WsgcError::Config("CFArrayCreate failed".into()));
    }

    let (tx, rx) = mpsc::sync_channel::<Vec<(PathBuf, FSEventStreamEventFlags)>>(256);
    let cb_state_ptr = Box::into_raw(Box::new(LiveCallbackState {
        tx,
        overflowed: AtomicBool::new(false),
    }));
    let mut context = FSEventStreamContext {
        version: 0,
        info: cb_state_ptr as *mut c_void,
        retain: ptr::null(),
        release: ptr::null(),
        copy_description: ptr::null(),
    };

    let flags = K_FS_EVENT_STREAM_CREATE_FLAG_IGNORE_SELF;
    let latency_secs: CFTimeInterval = macos_fsevents_latency_secs(flush_interval_ms);
    let stream = unsafe {
        FSEventStreamCreate(
            ptr::null(),
            live_fsevents_callback,
            &mut context,
            cf_array,
            K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW,
            latency_secs,
            flags,
        )
    };
    unsafe { CFRelease(cf_array) };
    if stream.is_null() {
        unsafe { drop(Box::from_raw(cb_state_ptr)) };
        return Err(WsgcError::Config("FSEventStreamCreate failed".into()));
    }

    let queue = unsafe { dispatch_queue_create(c"io.github.xuio.wsgc.fs_journal".as_ptr(), ptr::null()) };
    if queue.is_null() {
        unsafe {
            FSEventStreamRelease(stream);
            drop(Box::from_raw(cb_state_ptr));
        }
        return Err(WsgcError::Config("dispatch_queue_create failed".into()));
    }

    unsafe { FSEventStreamSetDispatchQueue(stream, queue) };
    if unsafe { FSEventStreamStart(stream) } == 0 {
        unsafe {
            FSEventStreamInvalidate(stream);
            dispatch_sync_f(queue, ptr::null_mut(), noop_queue_barrier);
            FSEventStreamRelease(stream);
            dispatch_release(queue);
            drop(Box::from_raw(cb_state_ptr));
        }
        return Err(WsgcError::Config("FSEventStreamStart failed".into()));
    }

    let boot_id = crate::fs::fsevents::macos_boot_session_uuid()
        .unwrap_or_else(|| "macos-unknown".to_string());
    let mut state = JournalState::new(boot_id, mount_point, output_path, max_events);
    state.set_mode("macos_fsevents_live".to_string());

    let flush_interval = Duration::from_millis(flush_interval_ms.clamp(50, 60_000));
    let heartbeat_interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);
    let signal_poll = Duration::from_millis(250);

    // Publish initial clean journal immediately on startup.
    let write_res = write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()));
    state.mark_flushed();
    let mut last_flush = Instant::now();

    let overflow_mask = K_FS_EVENT_STREAM_EVENT_FLAG_MUST_SCAN_SUB_DIRS
        | K_FS_EVENT_STREAM_EVENT_FLAG_USER_DROPPED
        | K_FS_EVENT_STREAM_EVENT_FLAG_KERNEL_DROPPED
        | K_FS_EVENT_STREAM_EVENT_FLAG_EVENT_IDS_WRAPPED
        | K_FS_EVENT_STREAM_EVENT_FLAG_ROOT_CHANGED
        | K_FS_EVENT_STREAM_EVENT_FLAG_MOUNT
        | K_FS_EVENT_STREAM_EVENT_FLAG_UNMOUNT;

    let mut loop_err = write_res.err();
    while loop_err.is_none() && !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        let elapsed = last_flush.elapsed();
        let wait_dur = if state.dirty {
            flush_interval.saturating_sub(elapsed).min(signal_poll)
        } else {
            heartbeat_interval.saturating_sub(elapsed).min(signal_poll)
        };

        match rx.recv_timeout(wait_dur) {
            Ok(batch) => {
                for (path, ev_flags) in batch {
                    if (ev_flags & overflow_mask) != 0 {
                        state.record_overflow();
                    } else if !path.as_os_str().is_empty() {
                        let norm = crate::fs::fsevents::normalize_event_path(&path);
                        let s = clean_dir_string(&norm);
                        if !s.is_empty() {
                            state.record_dir(s);
                        }
                    }
                }
                // Drain any immediately queued batches before checking flush interval.
                while let Ok(more) = rx.try_recv() {
                    for (path, ev_flags) in more {
                        if (ev_flags & overflow_mask) != 0 {
                            state.record_overflow();
                        } else if !path.as_os_str().is_empty() {
                            let norm = crate::fs::fsevents::normalize_event_path(&path);
                            let s = clean_dir_string(&norm);
                            if !s.is_empty() {
                                state.record_dir(s);
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        if unsafe { &*cb_state_ptr }
            .overflowed
            .swap(false, Ordering::SeqCst)
        {
            state.record_overflow();
        }

        let now_elapsed = last_flush.elapsed();
        if (state.dirty && now_elapsed >= flush_interval) || now_elapsed >= heartbeat_interval {
            if let Err(e) =
                write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))
            {
                loop_err = Some(e);
                break;
            }
            state.mark_flushed();
            last_flush = Instant::now();
        }
    }

    // Strict Apple FSEvents teardown order with dispatch barrier before freeing `cb_state_ptr`.
    unsafe {
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        dispatch_sync_f(queue, ptr::null_mut(), noop_queue_barrier);
        FSEventStreamRelease(stream);
        dispatch_release(queue);
        drop(Box::from_raw(cb_state_ptr));
    }

    if loop_err.is_none() && state.dirty {
        write_journal_atomic(output_path, &state.snapshot(Utc::now().timestamp()))?;
    }

    match loop_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Unsupported-OS stub.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn run_fs_journal(
    mount_point: &Path,
    output_path: &Path,
    max_events: usize,
    flush_interval_ms: u64,
) -> Result<()> {
    run_fs_journal_with_watch_paths(
        mount_point,
        &[],
        output_path,
        max_events,
        flush_interval_ms,
    )
}

/// Unsupported-OS stub.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn run_fs_journal_with_watch_paths(
    _mount_point: &Path,
    _watch_paths_override: &[PathBuf],
    _output_path: &Path,
    _max_events: usize,
    _flush_interval_ms: u64,
) -> Result<()> {
    Err(WsgcError::Config(
        "fs-journal is supported only on Linux (fanotify) and macOS (FSEvents)".into(),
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
            mode: FANOTIFY_MODE_FID_FULL.into(),
            overflow_epoch: 0,
            seq: 1,
            min_seq: 1,
            updated_at: 1_798_560_000,
            btrfs_subvol_gens: BTreeMap::new(),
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

    #[test]
    fn binary_fanotify_parser_decodes_fd_mode_close_write_and_modify_events() {
        let mut buf = Vec::new();

        // Event 1: FD-mode FAN_CLOSE_WRITE on regular file (fd = 17).
        buf.extend_from_slice(&24u32.to_ne_bytes());
        buf.push(FANOTIFY_METADATA_VERSION);
        buf.push(0);
        buf.extend_from_slice(&24u16.to_ne_bytes());
        buf.extend_from_slice(&FAN_CLOSE_WRITE.to_ne_bytes());
        buf.extend_from_slice(&17i32.to_ne_bytes());
        buf.extend_from_slice(&4242i32.to_ne_bytes());

        // Event 2: FD-mode FAN_MODIFY | FAN_ONDIR on directory (fd = 19).
        buf.extend_from_slice(&24u32.to_ne_bytes());
        buf.push(FANOTIFY_METADATA_VERSION);
        buf.push(0);
        buf.extend_from_slice(&24u16.to_ne_bytes());
        buf.extend_from_slice(&(FAN_MODIFY | FAN_ONDIR).to_ne_bytes());
        buf.extend_from_slice(&19i32.to_ne_bytes());
        buf.extend_from_slice(&4243i32.to_ne_bytes());

        let parsed = parse_fanotify_event_records(&buf);
        assert_eq!(
            parsed,
            vec![
                ParsedFanotifyEvent::Fd {
                    fd: 17,
                    mask: FAN_CLOSE_WRITE,
                },
                ParsedFanotifyEvent::Fd {
                    fd: 19,
                    mask: FAN_MODIFY | FAN_ONDIR,
                },
            ]
        );
    }

    #[test]
    fn mode_and_btrfs_subvol_gens_json_roundtrip_and_backward_compat() {
        let mut gens = BTreeMap::new();
        gens.insert("/".into(), 145_201);
        gens.insert("/srv/share".into(), 88_412);
        gens.insert("/var/lib/ads".into(), 51_009);
        gens.insert("/var/lib/basement/snapshots".into(), 9_334);

        let mut st = JournalState::new(
            "boot-btrfs-1".into(),
            Path::new("/"),
            Path::new("/run/wsgc-root-telemetry/dirty-dirs.json"),
            1024,
        );
        st.set_mode(FANOTIFY_MODE_FD_WRITE_ONLY.into());
        st.set_btrfs_subvol_gens(gens.clone());
        st.record_dir("/home/operator/work".into());

        let snap = st.snapshot(1_800_000_000);
        let raw = serde_json::to_string(&snap).unwrap();
        let decoded: FanotifyJournal = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded.mode, FANOTIFY_MODE_FD_WRITE_ONLY);
        assert_eq!(decoded.btrfs_subvol_gens, gens);
        assert_eq!(decoded, snap);

        // Legacy journal without `mode` or `btrfs_subvol_gens` defaults cleanly to `fid_full` + empty map.
        let legacy = r#"{
            "boot_id": "legacy-boot",
            "mount_point": "/",
            "overflow_epoch": 0,
            "seq": 5,
            "min_seq": 1,
            "updated_at": 1800000000,
            "events": []
        }"#;
        let parsed_legacy: FanotifyJournal = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed_legacy.mode, FANOTIFY_MODE_FID_FULL);
        assert!(parsed_legacy.btrfs_subvol_gens.is_empty());
    }

    #[test]
    fn parses_writable_btrfs_mountpoints_and_skips_ro_nix_store_and_overlay() {
        let sample = "\
25 1 0:23 /@root / ro,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,compress=zstd:3,subvol=/@root
70 25 0:23 /@share /srv/share ro,relatime shared:30 - btrfs /dev/nvme0n1p2 rw,subvol=/@share
71 25 0:23 /@ads /var/lib/ads ro,relatime shared:31 - btrfs /dev/nvme0n1p2 rw,subvol=/@ads
72 25 0:23 /@snapshots /var/lib/basement/snapshots ro,relatime shared:32 - btrfs /dev/nvme0n1p2 rw,subvol=/@snapshots
73 25 0:23 /@nix /nix ro,noatime shared:33 - btrfs /dev/nvme0n1p2 rw,subvol=/@nix
74 73 0:23 /@nix/store /nix/store ro,relatime shared:34 - btrfs /dev/nvme0n1p2 rw,subvol=/@nix
75 25 0:23 /@nix/store /nix/store rw,relatime shared:35 - btrfs /dev/nvme0n1p2 rw,subvol=/@nix
76 25 0:23 /@ovl /var/lib/containers/storage/overlay/abc rw,relatime - btrfs /dev/nvme0n1p2 rw
77 25 0:23 /@ns_ro /mnt/protect_system_ro ro,relatime - btrfs /dev/nvme0n1p2 rw,compress=zstd:3
78 25 0:23 /@ro_super /mnt/ro_super rw,relatime - btrfs /dev/nvme0n1p2 ro
79 25 0:23 /@ro_both /mnt/ro_both ro,relatime - btrfs /dev/nvme0n1p2 ro,compress=zstd:3
80 25 0:30 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw
81 25 0:23 /@sp /mnt/my\\040share rw,relatime - btrfs /dev/nvme0n1p2 rw
";
        let mounts = parse_writable_btrfs_mountpoints(sample);
        assert_eq!(
            mounts,
            vec![
                "/".to_string(),
                "/mnt/my share".to_string(),
                "/mnt/protect_system_ro".to_string(),
                "/nix".to_string(),
                "/srv/share".to_string(),
                "/var/lib/ads".to_string(),
                "/var/lib/basement/snapshots".to_string(),
            ]
        );
        assert!(is_fid_mark_fallback_errno(Some(libc::EXDEV)));
        assert!(is_fid_mark_fallback_errno(Some(libc::ENODEV)));
        assert!(is_fid_mark_fallback_errno(Some(libc::EOPNOTSUPP)));
        assert!(!is_fid_mark_fallback_errno(Some(libc::EPERM)));
    }

    #[test]
    fn macos_fsevents_latency_clamps_to_safe_coalescing_window_and_collapses_watch_paths() {
        assert_eq!(macos_fsevents_latency_secs(250), 1.0);
        assert_eq!(macos_fsevents_latency_secs(500), 1.0);
        assert_eq!(macos_fsevents_latency_secs(2000), 2.0);
        assert_eq!(macos_fsevents_latency_secs(4500), 4.5);
        assert_eq!(macos_fsevents_latency_secs(30_000), 5.0);

        let collapsed = collapse_journal_watch_paths(vec![
            PathBuf::from("/Volumes/Dev/projects/wsgc"),
            PathBuf::from("/Volumes/Dev"),
            PathBuf::from("/Volumes/Dev2"),
            PathBuf::from("/Users/moritz/.cache"),
            PathBuf::from("/Users/moritz/.cache/uv"),
        ]);
        assert_eq!(
            collapsed,
            vec![
                PathBuf::from("/Users/moritz/.cache"),
                PathBuf::from("/Volumes/Dev"),
                PathBuf::from("/Volumes/Dev2"),
            ]
        );
    }
}

//! Zero-I/O kernel mount-table inspection for excluding network shares and
//! non-local / automounter filesystems across macOS and Linux.
//!
//! SECURITY & TCC INVARIANT:
//! - On macOS, queries `getfsstat(2)` with `MNT_NOWAIT` (pure in-kernel table read):
//!   ZERO filesystem I/O, ZERO `stat()`/`open()` on mount points, ZERO automount
//!   triggers, and ZERO `kTCCServiceSystemPolicyNetworkVolumes` prompts.
//! - On Linux, parses `/proc/self/mountinfo` (pure procfs read): ZERO network I/O
//!   and ZERO automount triggers.
//! - Never calls `std::fs::canonicalize()` or `std::fs::metadata()` when checking
//!   whether a path or symlink points into a network share: uses lexical mount-table
//!   matching plus non-following `read_link(2)` hops so network shares are NEVER
//!   contacted even through local symlinks.

use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Short in-memory TTL for the kernel mount table snapshot.
/// Reading `getfsstat(MNT_NOWAIT)` (~10 µs) or `/proc/self/mountinfo` (~50 µs)
/// once every 2 seconds keeps hot-loop `is_network_share_path()` checks ~15 ns
/// while still reacting promptly when a share is mounted or unmounted.
const MOUNT_TABLE_CACHE_TTL: Duration = Duration::from_secs(2);

/// Maximum symlink hops followed lexically via `read_link(2)` when checking
/// whether a local symlink points into a network share.
const MAX_SYMLINK_HOPS: usize = 8;

/// Static network / automounter path prefixes that `wsgc` must NEVER touch even
/// before a share is mounted (touching `/net/<host>` can trigger `autofs`).
const STATIC_NETWORK_PREFIXES: &[&str] = &["/net", "/Network"];

/// Normalized description of a single mounted filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: PathBuf,
    pub fstype: String,
    pub source: String,
    pub is_local: bool,
    pub is_network: bool,
}

/// Snapshot of mounted filesystems used for O(N) longest-prefix classification.
#[derive(Debug, Clone, Default)]
pub struct MountTable {
    entries: Vec<MountEntry>,
    has_network_mounts: bool,
}

/// Returns `true` if `fstype` is a known network, remote FUSE, or automounter filesystem.
pub fn is_network_fstype(fstype: &str) -> bool {
    let lower = fstype.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "smbfs"
            | "cifs"
            | "smb"
            | "smb2"
            | "smb3"
            | "afpfs"
            | "afp"
            | "nfs"
            | "nfs2"
            | "nfs3"
            | "nfs4"
            | "webdav"
            | "davfs"
            | "davfs2"
            | "ftp"
            | "ftpfs"
            | "curlftpfs"
            | "sshfs"
            | "fuse.sshfs"
            | "fuse.sftp"
            | "rclone"
            | "fuse.rclone"
            | "s3fs"
            | "fuse.s3fs"
            | "gcsfuse"
            | "fuse.gcsfuse"
            | "fuse.cifs"
            | "fuse.smb"
            | "fuse.smbfs"
            | "fuse.nfs"
            | "fuse.davfs"
            | "fuse.gvfsd-fuse"
            | "gvfsd-fuse"
            | "fuse.kio-fuse"
            | "kio-fuse"
            | "ceph"
            | "fuse.ceph"
            | "glusterfs"
            | "fuse.glusterfs"
            | "lustre"
            | "ncpfs"
            | "ocfs2"
            | "gfs2"
            | "afs"
            | "openafs"
            | "coda"
            | "9p"
            | "vmhgfs"
            | "fuse.vmhgfs-fuse"
            | "autofs"
            | "autofs4"
    )
}

/// Returns `true` if a mount's source string clearly identifies a remote/network share
/// (e.g. `//server/share`, `smb://...`, `nfs://...`, or `host:/export` on FUSE/NFS).
pub fn is_network_mount_source(fstype: &str, source: &str) -> bool {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("//")
        || lower.starts_with("smb://")
        || lower.starts_with("cifs://")
        || lower.starts_with("afp://")
        || lower.starts_with("nfs://")
        || lower.starts_with("dav://")
        || lower.starts_with("davs://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ftps://")
        || lower.starts_with("sftp://")
        || lower.starts_with("sshfs://")
    {
        return true;
    }

    // Catch NFS / SSHFS `host:/export` or `user@host:/path` mount sources on FUSE/remote types
    // while ignoring local devices (`/dev/...`) and macOS `devices -- file:///...` sources.
    let fs_lower = fstype.trim().to_ascii_lowercase();
    if (fs_lower.starts_with("fuse")
        || fs_lower.contains("fuse")
        || fs_lower.starts_with("nfs")
        || fs_lower == "lifs")
        && !trimmed.starts_with('/')
        && !trimmed.contains("://")
        && let Some((host_part, _export)) = trimmed.split_once(":/")
        && !host_part.is_empty()
        && !host_part.chars().any(char::is_whitespace)
        && !host_part.contains('/')
    {
        return true;
    }

    false
}

/// Returns `true` if `path` matches a static network or automounter prefix (`/net`, `/Network`).
pub fn is_static_network_prefix(path: &Path) -> bool {
    for prefix in STATIC_NETWORK_PREFIXES {
        let p = Path::new(prefix);
        if path == p || path.starts_with(p) {
            return true;
        }
    }
    false
}

/// Lexically normalize `.` and `..` components without performing any filesystem syscalls.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && path.is_absolute() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Decode octal escape sequences used by Linux `/proc/self/mountinfo` (e.g. `\040` -> `' '`).
fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl MountTable {
    /// Build a `MountTable` from normalized entries (also used directly in unit tests).
    pub fn from_entries(entries: Vec<MountEntry>) -> Self {
        let has_network_mounts = entries.iter().any(|e| e.is_network);
        Self {
            entries,
            has_network_mounts,
        }
    }

    /// Parse Linux `/proc/self/mountinfo` text into a `MountTable`.
    pub fn parse_linux_mountinfo(mountinfo: &str) -> Self {
        let mut entries = Vec::new();
        for line in mountinfo.lines() {
            let Some((pre_str, post_str)) = line.split_once(" - ") else {
                continue;
            };
            let pre: Vec<&str> = pre_str.split_whitespace().collect();
            let post: Vec<&str> = post_str.split_whitespace().collect();
            if pre.len() < 5 || post.len() < 2 {
                continue;
            }
            let mount_point = lexical_normalize(Path::new(&unescape_mountinfo_path(pre[4])));
            let fstype = post[0].to_string();
            let source = unescape_mountinfo_path(post[1]);
            let is_net_fs = is_network_fstype(&fstype);
            let is_net_src = is_network_mount_source(&fstype, &source);
            // Defensive guard: never mark `/` itself as a network mount unless its fstype
            // is explicitly a network filesystem.
            let is_network = if mount_point == Path::new("/") {
                is_net_fs
            } else {
                is_net_fs || is_net_src
            };
            entries.push(MountEntry {
                mount_point,
                fstype,
                source,
                is_local: !is_network,
                is_network,
            });
        }
        Self::from_entries(entries)
    }

    /// Returns `true` if any active mount in the table is classified as a network/non-local mount.
    pub fn has_network_mounts(&self) -> bool {
        self.has_network_mounts
    }

    /// Returns a human-readable exclusion reason if `path` falls under a static network prefix
    /// or a mounted network/non-local filesystem (using longest-prefix mount matching).
    /// Performs ZERO filesystem syscalls.
    pub fn network_reason(&self, path: &Path) -> Option<String> {
        let norm = lexical_normalize(path);
        if is_static_network_prefix(&norm) {
            return Some(format!(
                "network/automount path '{}' is excluded",
                norm.display()
            ));
        }
        if !self.has_network_mounts {
            return None;
        }

        // Longest-prefix match (by component count, then byte length).
        // If two entries share the exact same mount point (e.g. autofs + mounted share on top),
        // prefer the last entry (later mount in kernel table shadows earlier mount).
        let mut best: Option<(usize, usize, &MountEntry)> = None;
        for entry in &self.entries {
            if norm == entry.mount_point || norm.starts_with(&entry.mount_point) {
                let depth = entry.mount_point.components().count();
                let len = entry.mount_point.as_os_str().len();
                let replace = match best {
                    None => true,
                    Some((bd, bl, _)) => depth > bd || (depth == bd && len >= bl),
                };
                if replace {
                    best = Some((depth, len, entry));
                }
            }
        }

        let (_, _, matched) = best?;
        if matched.is_network {
            Some(format!(
                "network/non-local mount '{}' (fstype={}, source={})",
                matched.mount_point.display(),
                matched.fstype,
                matched.source
            ))
        } else {
            None
        }
    }

    /// Returns `true` if `path` resides on a static network prefix or network/non-local mount.
    pub fn is_network_path(&self, path: &Path) -> bool {
        self.network_reason(path).is_some()
    }

    /// Resolve local symlinks lexically via `read_link(2)` (up to `MAX_SYMLINK_HOPS`), checking
    /// this `MountTable` BEFORE every hop so a symlink pointing to a network share or `/net/...`
    /// is detected WITHOUT ever calling `stat()`, `open()`, or `canonicalize()` on the remote target.
    pub fn network_reason_resolving_local_symlinks(&self, path: &Path) -> Option<String> {
        let mut current = lexical_normalize(path);
        if let Some(reason) = self.network_reason(&current) {
            return Some(reason);
        }

        // Fast check: inspect prefix components for symlinks pointing to a network share.
        // We only call `read_link` (which fails cleanly with EINVAL on regular directories
        // without crossing into any target) and immediately re-check `self.network_reason`
        // after any redirect.
        let mut hops = 0usize;
        loop {
            let mut rebuilt = PathBuf::new();
            let mut redirected: Option<PathBuf> = None;
            let comps: Vec<Component<'_>> = current.components().collect();
            for (idx, comp) in comps.iter().enumerate() {
                rebuilt.push(comp.as_os_str());
                if matches!(comp, Component::RootDir | Component::Prefix(_)) {
                    continue;
                }
                if let Some(reason) = self.network_reason(&rebuilt) {
                    return Some(reason);
                }
                if let Ok(target) = std::fs::read_link(&rebuilt) {
                    let resolved_prefix = if target.is_absolute() {
                        target
                    } else {
                        rebuilt
                            .parent()
                            .unwrap_or_else(|| Path::new("/"))
                            .join(target)
                    };
                    let mut next = resolved_prefix;
                    for rem in &comps[idx + 1..] {
                        next.push(rem.as_os_str());
                    }
                    redirected = Some(lexical_normalize(&next));
                    break;
                }
            }

            match redirected {
                Some(next) => {
                    if let Some(reason) = self.network_reason(&next) {
                        return Some(format!(
                            "symlink '{}' points into {}",
                            path.display(),
                            reason
                        ));
                    }
                    hops += 1;
                    if hops >= MAX_SYMLINK_HOPS || next == current {
                        return None;
                    }
                    current = next;
                }
                None => return None,
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn read_kernel_mount_table() -> MountTable {
    use std::ffi::CStr;

    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return MountTable::default();
    }

    let cap = (count as usize).saturating_add(16);
    let mut buf: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; cap];
    let buf_bytes = match (cap * std::mem::size_of::<libc::statfs>()).try_into() {
        Ok(b) => b,
        Err(_) => return MountTable::default(),
    };
    let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), buf_bytes, libc::MNT_NOWAIT) };
    if got <= 0 {
        return MountTable::default();
    }

    let mut entries = Vec::with_capacity(got as usize);
    for st in &buf[..(got as usize).min(buf.len())] {
        let mount_point_str = unsafe { CStr::from_ptr(st.f_mntonname.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        if mount_point_str.is_empty() {
            continue;
        }
        let fstype = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let source = unsafe { CStr::from_ptr(st.f_mntfromname.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let is_local = (st.f_flags & (libc::MNT_LOCAL as u32)) != 0;
        let is_net_fs = is_network_fstype(&fstype);
        let is_net_src = is_network_mount_source(&fstype, &source);
        let mount_point = lexical_normalize(Path::new(&mount_point_str));
        let is_network = if mount_point == Path::new("/") {
            is_net_fs
        } else {
            !is_local || is_net_fs || is_net_src
        };

        // On macOS, firmlinks under `/System/Volumes/Data/<top>` (such as `autofs` at
        // `/System/Volumes/Data/home`) are also reachable at `/<top>` (`/home`).
        // Mirror non-local/autofs mounts under `/System/Volumes/Data/...` at their root alias
        // so both spellings are blocked without any syscalls.
        if is_network
            && let Ok(rel) = mount_point.strip_prefix("/System/Volumes/Data")
            && !rel.as_os_str().is_empty()
        {
            entries.push(MountEntry {
                mount_point: Path::new("/").join(rel),
                fstype: fstype.clone(),
                source: source.clone(),
                is_local,
                is_network: true,
            });
        }

        entries.push(MountEntry {
            mount_point,
            fstype,
            source,
            is_local,
            is_network,
        });
    }
    MountTable::from_entries(entries)
}

#[cfg(target_os = "linux")]
fn read_kernel_mount_table() -> MountTable {
    match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(raw) => MountTable::parse_linux_mountinfo(&raw),
        Err(_) => MountTable::default(),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_kernel_mount_table() -> MountTable {
    MountTable::default()
}

fn cached_mount_table() -> MountTable {
    static CACHE: OnceLock<Mutex<(Instant, MountTable)>> = OnceLock::new();
    let mutex = CACHE.get_or_init(|| Mutex::new((Instant::now(), read_kernel_mount_table())));
    let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
    if guard.0.elapsed() >= MOUNT_TABLE_CACHE_TTL {
        *guard = (Instant::now(), read_kernel_mount_table());
    }
    guard.1.clone()
}

/// Fast, zero-I/O check (uses cached kernel mount table): returns `Some(reason)` if `path`
/// lies on a network share, non-local filesystem, or automounter mount/prefix.
pub fn network_share_reason(path: &Path) -> Option<String> {
    cached_mount_table().network_reason(path)
}

/// Entry-point check that additionally inspects local symlink components via `read_link(2)`
/// (never touching any remote target) to reject symlinks pointing into network shares.
pub fn network_share_reason_resolving_symlinks(path: &Path) -> Option<String> {
    cached_mount_table().network_reason_resolving_local_symlinks(path)
}

/// Fast boolean predicate: returns `true` if `path` lies on a network share / non-local mount.
pub fn is_network_share_path(path: &Path) -> bool {
    let table = cached_mount_table();
    if table.is_network_path(path) {
        return true;
    }
    // Single-hop check if `path` itself is a local symlink pointing to a network share.
    if let Ok(target) = std::fs::read_link(path) {
        let resolved = if target.is_absolute() {
            lexical_normalize(&target)
        } else {
            lexical_normalize(&path.parent().unwrap_or_else(|| Path::new("/")).join(target))
        };
        if table.is_network_path(&resolved) {
            return true;
        }
    }
    false
}

/// Strict boolean predicate checking both lexical path and any symlink ancestor via `read_link(2)`.
pub fn is_network_share_path_deep(path: &Path) -> bool {
    network_share_reason_resolving_symlinks(path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_macos_mount_table() -> MountTable {
        MountTable::from_entries(vec![
            MountEntry {
                mount_point: PathBuf::from("/"),
                fstype: "apfs".into(),
                source: "/dev/disk3s1s1".into(),
                is_local: true,
                is_network: false,
            },
            MountEntry {
                mount_point: PathBuf::from("/System/Volumes/Data"),
                fstype: "apfs".into(),
                source: "/dev/disk3s5".into(),
                is_local: true,
                is_network: false,
            },
            MountEntry {
                mount_point: PathBuf::from("/Volumes/Dev"),
                fstype: "apfs".into(),
                source: "/dev/disk5s1".into(),
                is_local: true,
                is_network: false,
            },
            MountEntry {
                mount_point: PathBuf::from("/Volumes/share"),
                fstype: "smbfs".into(),
                source: "//operator@Basement%20Share._smb._tcp.local/share".into(),
                is_local: false,
                is_network: true,
            },
            MountEntry {
                mount_point: PathBuf::from("/System/Volumes/Data/home"),
                fstype: "autofs".into(),
                source: "map auto_home".into(),
                is_local: false,
                is_network: true,
            },
            MountEntry {
                mount_point: PathBuf::from("/home"),
                fstype: "autofs".into(),
                source: "map auto_home".into(),
                is_local: false,
                is_network: true,
            },
            MountEntry {
                mount_point: PathBuf::from("/Users/moritz/mnt/nas"),
                fstype: "nfs".into(),
                source: "192.168.10.5:/srv/nas".into(),
                is_local: false,
                is_network: true,
            },
        ])
    }

    #[test]
    fn macos_table_excludes_smb_nfs_autofs_and_allows_local_apfs_and_external_nvme() {
        let tbl = sample_macos_mount_table();

        // Local internal + external Thunderbolt NVMe are NOT network shares.
        assert!(!tbl.is_network_path(Path::new("/")));
        assert!(!tbl.is_network_path(Path::new("/Users/moritz/dev/projects")));
        assert!(!tbl.is_network_path(Path::new("/Volumes/Dev")));
        assert!(!tbl.is_network_path(Path::new("/Volumes/Dev/projects/fastspice")));
        assert!(!tbl.is_network_path(Path::new("/Volumes/share-local-copy")));

        // Mounted SMB share, nested NFS mount, autofs, and static /net + /Network ARE excluded.
        assert!(tbl.is_network_path(Path::new("/Volumes/share")));
        assert!(tbl.is_network_path(Path::new("/Volumes/share/movies/foo.mkv")));
        assert!(tbl.is_network_path(Path::new("/Users/moritz/mnt/nas")));
        assert!(tbl.is_network_path(Path::new("/Users/moritz/mnt/nas/backup")));
        assert!(tbl.is_network_path(Path::new("/System/Volumes/Data/home/alice")));
        assert!(tbl.is_network_path(Path::new("/home/alice")));
        assert!(tbl.is_network_path(Path::new("/net")));
        assert!(tbl.is_network_path(Path::new("/net/nas.local/export")));
        assert!(tbl.is_network_path(Path::new("/Network/Servers")));

        let reason = tbl
            .network_reason(Path::new("/Volumes/share/sub"))
            .expect("expected exclusion reason");
        assert!(reason.contains("smbfs"));
        assert!(reason.contains("/Volumes/share"));
    }

    #[test]
    fn linux_mountinfo_excludes_nfs_cifs_sshfs_rclone_autofs_and_allows_local_fs() {
        let sample = "\
22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,compress=zstd:3
31 22 0:25 / /srv/share rw,relatime shared:2 - btrfs /dev/sda1 rw,space_cache=v2
44 22 0:40 / /mnt/nas\\040media rw,relatime - cifs //192.168.10.50/media rw,vers=3.1.1
45 22 0:41 / /mnt/nfs-export rw,relatime - nfs4 192.168.10.50:/export rw
46 22 0:42 / /home/moritz/remote-box rw,nosuid,nodev - fuse.sshfs moritz@box.local:/data rw
47 22 0:43 / /mnt/cloud rw,nosuid,nodev - fuse.rclone gdrive:backup rw
48 22 0:44 / /mnt/fuse-nfs rw,nosuid,nodev - fuse 10.0.0.9:/exports/data rw
49 22 0:45 / /mnt/auto rw,relatime - autofs systemd-1 rw
";
        let tbl = MountTable::parse_linux_mountinfo(sample);

        assert!(!tbl.is_network_path(Path::new("/")));
        assert!(!tbl.is_network_path(Path::new("/srv/share/projects")));
        assert!(!tbl.is_network_path(Path::new("/home/moritz/dev")));

        assert!(tbl.is_network_path(Path::new("/mnt/nas media")));
        assert!(tbl.is_network_path(Path::new("/mnt/nas media/video.mp4")));
        assert!(tbl.is_network_path(Path::new("/mnt/nfs-export/dir")));
        assert!(tbl.is_network_path(Path::new("/home/moritz/remote-box/file")));
        assert!(tbl.is_network_path(Path::new("/mnt/cloud/archive.tar")));
        assert!(tbl.is_network_path(Path::new("/mnt/fuse-nfs/subdir")));
        assert!(tbl.is_network_path(Path::new("/mnt/auto/anything")));
    }

    #[test]
    fn symlink_pointing_into_network_share_is_rejected_without_touching_remote() {
        let tmp = tempfile::TempDir::new().unwrap();
        let link = tmp.path().join("nas-link");
        std::os::unix::fs::symlink("/Volumes/share", &link).unwrap();

        let tbl = sample_macos_mount_table();
        let reason = tbl
            .network_reason_resolving_local_symlinks(&link)
            .expect("symlink to /Volumes/share must be rejected");
        assert!(reason.contains("smbfs"));

        // Subpath through a local symlink into a network share must also be rejected!
        let nested = link.join("subdir/file.bin");
        let nested_reason = tbl
            .network_reason_resolving_local_symlinks(&nested)
            .expect("path traversing symlink to /Volumes/share must be rejected");
        assert!(nested_reason.contains("smbfs"));

        // Local symlink pointing to another local dir must still be allowed.
        let local_target = tmp.path().join("real-local");
        std::fs::create_dir(&local_target).unwrap();
        let local_link = tmp.path().join("local-link");
        std::os::unix::fs::symlink(&local_target, &local_link).unwrap();
        assert!(
            tbl.network_reason_resolving_local_symlinks(&local_link)
                .is_none()
        );
    }

    #[test]
    fn host_mount_table_recognizes_root_as_local() {
        let tbl = read_kernel_mount_table();
        assert!(!tbl.is_network_path(Path::new("/")));
        assert!(tbl.is_network_path(Path::new("/net/example")));
        assert!(tbl.is_network_path(Path::new("/Network/Servers")));
    }
}

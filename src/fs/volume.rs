use crate::config::VolumeConfig;
use crate::error::{Result, WsgcError};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureTier {
    Normal = 0,
    Warn = 1,
    Pressure = 2,
    Critical = 3,
}

impl PressureTier {
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeStatus {
    pub name: String,
    pub mount_point: PathBuf,
    pub mounted: bool,
    pub uuid_matched: bool,
    pub detected_uuid: Option<String>,
    pub dev: Option<u64>,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub free_percent: f64,
    pub pressure_tier: PressureTier,
    pub snapshot_count: Option<usize>,
    pub reason: Option<String>,
}

pub fn inspect_volume(name: &str, cfg: &VolumeConfig) -> Result<VolumeStatus> {
    if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(&cfg.mount_point) {
        return Ok(VolumeStatus {
            name: name.to_string(),
            mount_point: cfg.mount_point.clone(),
            mounted: false,
            uuid_matched: false,
            detected_uuid: None,
            dev: None,
            total_bytes: 0,
            available_bytes: 0,
            free_percent: 0.0,
            pressure_tier: PressureTier::Normal,
            snapshot_count: None,
            reason: Some(format!("excluded by network-share policy: {}", reason)),
        });
    }

    if crate::fs::macos_tcc_guard_active()
        && crate::fs::is_macos_tcc_protected_path(&cfg.mount_point)
    {
        return Ok(VolumeStatus {
            name: name.to_string(),
            mount_point: cfg.mount_point.clone(),
            mounted: false,
            uuid_matched: false,
            detected_uuid: None,
            dev: None,
            total_bytes: 0,
            available_bytes: 0,
            free_percent: 0.0,
            pressure_tier: PressureTier::Normal,
            snapshot_count: None,
            reason: Some(
                "macOS TCC guard: Full Disk Access not granted for external volume (grant Full Disk Access to /Applications/WSGC.app)"
                    .to_string(),
            ),
        });
    }

    if !cfg.mount_point.exists() {
        return Ok(VolumeStatus {
            name: name.to_string(),
            mount_point: cfg.mount_point.clone(),
            mounted: false,
            uuid_matched: false,
            detected_uuid: None,
            dev: None,
            total_bytes: 0,
            available_bytes: 0,
            free_percent: 0.0,
            pressure_tier: PressureTier::Normal,
            snapshot_count: None,
            reason: Some(if cfg.optional {
                "optional volume is currently unmounted".to_string()
            } else {
                "required volume mount_point does not exist".to_string()
            }),
        });
    }

    let meta = std::fs::symlink_metadata(&cfg.mount_point).map_err(|source| WsgcError::Io {
        path: cfg.mount_point.clone(),
        source,
    })?;
    let dev = meta.dev();

    let detected_uuid = detect_volume_uuid(&cfg.mount_point);
    let uuid_matched = match (&cfg.uuid, &detected_uuid) {
        (None, _) => true,
        (Some(expected), Some(actual)) => expected.eq_ignore_ascii_case(actual),
        (Some(_), None) => false,
    };

    let (total_bytes, available_bytes) = statvfs_bytes(&cfg.mount_point)?;
    let free_percent = if total_bytes > 0 {
        (available_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };

    let free_gib = available_bytes / (1024 * 1024 * 1024);
    let pressure_tier =
        if free_percent < cfg.critical_free_percent || free_gib < cfg.critical_free_gib {
            PressureTier::Critical
        } else if free_percent < cfg.pressure_free_percent || free_gib < cfg.pressure_free_gib {
            PressureTier::Pressure
        } else if free_percent < cfg.warn_free_percent || free_gib < cfg.warn_free_gib {
            PressureTier::Warn
        } else {
            PressureTier::Normal
        };

    let snapshot_count = count_local_snapshots(&cfg.mount_point);

    let reason = if !uuid_matched {
        Some(format!(
            "volume UUID mismatch: expected {:?}, detected {:?}",
            cfg.uuid, detected_uuid
        ))
    } else {
        None
    };

    Ok(VolumeStatus {
        name: name.to_string(),
        mount_point: cfg.mount_point.clone(),
        mounted: true,
        uuid_matched,
        detected_uuid,
        dev: Some(dev),
        total_bytes,
        available_bytes,
        free_percent,
        pressure_tier,
        snapshot_count,
        reason,
    })
}

pub fn statvfs_bytes(path: &Path) -> Result<(u64, u64)> {
    if let Some(reason) = crate::fs::network_share_reason_resolving_symlinks(path) {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing statvfs on network/non-local path {}: {}",
            path.display(),
            reason
        )));
    }
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| WsgcError::Config(format!("invalid path with NUL: {}", path.display())))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(WsgcError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let avail = (stat.f_bavail as u64).saturating_mul(frsize);
    Ok((total, avail))
}

#[cfg(target_os = "macos")]
pub fn macos_volume_uuid(mount_point: &Path) -> Option<String> {
    #[repr(C, align(8))]
    struct VolUuidBuf {
        length: u32,
        uuid: [u8; 16],
        _pad: [u8; 44],
    }

    const _: () = assert!(std::mem::size_of::<VolUuidBuf>() == 64);

    let cpath = CString::new(mount_point.as_os_str().as_bytes()).ok()?;
    let mut attr_list: libc::attrlist = unsafe { std::mem::zeroed() };
    attr_list.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    attr_list.volattr = libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID;

    let mut buf: VolUuidBuf = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::getattrlist(
            cpath.as_ptr(),
            (&mut attr_list as *mut libc::attrlist).cast(),
            (&mut buf as *mut VolUuidBuf).cast(),
            std::mem::size_of::<VolUuidBuf>(),
            libc::FSOPT_NOFOLLOW,
        )
    };
    if rc != 0 || (buf.length as usize) < 20 {
        return None;
    }
    if buf.uuid.iter().all(|&b| b == 0) {
        return None;
    }
    Some(format_uuid_upper(&buf.uuid))
}

#[cfg(any(target_os = "macos", test))]
fn format_uuid_upper(u: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[0],
        u[1],
        u[2],
        u[3],
        u[4],
        u[5],
        u[6],
        u[7],
        u[8],
        u[9],
        u[10],
        u[11],
        u[12],
        u[13],
        u[14],
        u[15]
    )
}

#[cfg(any(target_os = "macos", test))]
fn parse_diskutil_plist_volume_uuid(plist: &str) -> Option<String> {
    let mut saw_key = false;
    for line in plist.lines() {
        let trimmed = line.trim();
        if saw_key {
            if let Some(rest) = trimmed.strip_prefix("<string>")
                && let Some(uuid) = rest.strip_suffix("</string>")
            {
                let uuid = uuid.trim();
                if !uuid.is_empty() {
                    return Some(uuid.to_string());
                }
            }
            saw_key = false;
        } else if trimmed == "<key>VolumeUUID</key>" {
            saw_key = true;
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn diskutil_volume_uuid(mount_point: &Path) -> Option<String> {
    if crate::fs::is_network_share_path_deep(mount_point) {
        return None;
    }
    if crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(mount_point) {
        return None;
    }
    let out = Command::new("diskutil")
        .args(["info", "-plist"])
        .arg(mount_point)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_diskutil_plist_volume_uuid(&text)
}

#[cfg(target_os = "macos")]
fn detect_volume_uuid(mount_point: &Path) -> Option<String> {
    if crate::fs::is_network_share_path_deep(mount_point) {
        return None;
    }
    if crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(mount_point) {
        return None;
    }
    if let Some(uuid) = macos_volume_uuid(mount_point) {
        return Some(uuid);
    }
    diskutil_volume_uuid(mount_point)
}

#[cfg(target_os = "linux")]
fn detect_volume_uuid(mount_point: &Path) -> Option<String> {
    if crate::fs::is_network_share_path_deep(mount_point) {
        return None;
    }
    let out = Command::new("findmnt")
        .args(["-no", "UUID", "--target"])
        .arg(mount_point)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let uuid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uuid.is_empty() { None } else { Some(uuid) }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn detect_volume_uuid(_mount_point: &Path) -> Option<String> {
    None
}

/// Native macOS APFS local snapshot listing via `fs_snapshot_list(2)` (`<sys/snapshot.h>`).
///
/// Queries ONLY the target local APFS volume (plus `/System/Volumes/Data` when `mount_point == "/"`
/// because modern sealed-root macOS stores user/Time Machine local snapshots on the Data volume).
///
/// NEVER spawns `/usr/bin/tmutil`, which enumerates all mounted volumes system-wide and triggers
/// macOS `kTCCServiceSystemPolicyNetworkVolumes` dialogs whenever any SMB/AFP/NFS share is mounted.
/// Skips sealed OS update snapshots (`com.apple.os.update-*`) just like `tmutil listlocalsnapshots`.
#[cfg(target_os = "macos")]
pub fn macos_list_local_snapshots(mount_point: &Path) -> Option<Vec<String>> {
    use std::collections::BTreeSet;

    if crate::fs::is_network_share_path_deep(mount_point) {
        return None;
    }
    if crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(mount_point) {
        return None;
    }

    let mut targets: Vec<&Path> = Vec::with_capacity(2);
    if mount_point == Path::new("/") {
        let data_vol = Path::new("/System/Volumes/Data");
        if data_vol.is_dir() && !crate::fs::is_network_share_path(data_vol) {
            targets.push(data_vol);
        }
        targets.push(mount_point);
    } else {
        targets.push(mount_point);
    }

    let mut found = BTreeSet::new();
    let mut any_ok = false;
    for target in targets {
        if let Some(names) = fs_snapshot_list_single_apfs_volume(target) {
            any_ok = true;
            for name in names {
                if !name.is_empty() && !name.starts_with("com.apple.os.update-") {
                    found.insert(name);
                }
            }
        }
    }

    if any_ok {
        Some(found.into_iter().collect())
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn is_local_apfs_mount(path: &Path) -> bool {
    use std::ffi::CStr;

    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } != 0 {
        return false;
    }
    if (st.f_flags & (libc::MNT_LOCAL as u32)) == 0 {
        return false;
    }
    let fstype = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }.to_string_lossy();
    fstype.eq_ignore_ascii_case("apfs")
}

#[cfg(target_os = "macos")]
fn fs_snapshot_list_single_apfs_volume(mount_point: &Path) -> Option<Vec<String>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    unsafe extern "C" {
        fn fs_snapshot_list(
            dirfd: libc::c_int,
            attrlist: *mut libc::attrlist,
            attrbuf: *mut libc::c_void,
            bufsize: libc::size_t,
            flags: u32,
        ) -> libc::c_int;
    }

    const INITIAL_BUF_SIZE: usize = 64 * 1024;
    const MAX_BUF_SIZE: usize = 1024 * 1024;

    if !is_local_apfs_mount(mount_point) {
        return None;
    }
    let cpath = CString::new(mount_point.as_os_str().as_bytes()).ok()?;
    let raw_fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut attr_list: libc::attrlist = unsafe { std::mem::zeroed() };
    attr_list.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    attr_list.commonattr = libc::ATTR_CMN_RETURNED_ATTRS | libc::ATTR_CMN_NAME;

    let mut buf = vec![0u8; INITIAL_BUF_SIZE];
    let mut names = Vec::new();

    loop {
        let rc = unsafe {
            fs_snapshot_list(
                dir_fd.as_raw_fd(),
                &mut attr_list as *mut libc::attrlist,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if rc == 0 {
            break;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ERANGE) if buf.len() < MAX_BUF_SIZE => {
                    let new_len = (buf.len() * 2).min(MAX_BUF_SIZE);
                    buf.resize(new_len, 0);
                    continue;
                }
                _ => return None,
            }
        }

        let mut offset = 0usize;
        let attr_set_size = std::mem::size_of::<libc::attribute_set_t>();
        let attr_ref_size = std::mem::size_of::<libc::attrreference_t>();
        for _ in 0..rc {
            if offset + 4 > buf.len() {
                break;
            }
            let rec_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
            if rec_len < 4 + attr_set_size || offset + rec_len > buf.len() {
                break;
            }
            let returned: libc::attribute_set_t = unsafe {
                std::ptr::read_unaligned(
                    buf[offset + 4..].as_ptr().cast::<libc::attribute_set_t>(),
                )
            };
            let name_ref_off = offset + 4 + attr_set_size;
            if (returned.commonattr & libc::ATTR_CMN_NAME) != 0
                && name_ref_off + attr_ref_size <= offset + rec_len
            {
                let name_ref: libc::attrreference_t = unsafe {
                    std::ptr::read_unaligned(
                        buf[name_ref_off..]
                            .as_ptr()
                            .cast::<libc::attrreference_t>(),
                    )
                };
                if name_ref.attr_dataoffset >= 0 && name_ref.attr_length > 0 {
                    let start = name_ref_off.saturating_add(name_ref.attr_dataoffset as usize);
                    let end = start.saturating_add(name_ref.attr_length as usize);
                    if end <= offset + rec_len {
                        let raw = &buf[start..end];
                        let trimmed = raw
                            .iter()
                            .position(|&b| b == 0)
                            .map(|i| &raw[..i])
                            .unwrap_or(raw);
                        if !trimmed.is_empty() {
                            names.push(String::from_utf8_lossy(trimmed).into_owned());
                        }
                    }
                }
            }
            offset += rec_len;
        }
    }

    Some(names)
}

#[cfg(target_os = "macos")]
fn count_local_snapshots(mount_point: &Path) -> Option<usize> {
    macos_list_local_snapshots(mount_point).map(|v| v.len())
}

#[cfg(target_os = "linux")]
fn count_local_snapshots(_mount_point: &Path) -> Option<usize> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn count_local_snapshots(_mount_point: &Path) -> Option<usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_uuid_uppercase_and_parses_diskutil_plist() {
        let raw = [
            0x03, 0x16, 0xde, 0xf8, 0x0b, 0x03, 0x41, 0x16, 0xbd, 0x8b, 0x60, 0x8e, 0xf3, 0x61,
            0xe0, 0x36,
        ];
        assert_eq!(
            format_uuid_upper(&raw),
            "0316DEF8-0B03-4116-BD8B-608EF361E036"
        );

        let sample_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>VolumeName</key>
	<string>Macintosh HD</string>
	<key>VolumeUUID</key>
	<string>0316DEF8-0B03-4116-BD8B-608EF361E036</string>
</dict>
</plist>"#;
        assert_eq!(
            parse_diskutil_plist_volume_uuid(sample_plist).as_deref(),
            Some("0316DEF8-0B03-4116-BD8B-608EF361E036")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_getattrlist_volume_uuid_matches_diskutil_plist_root() {
        let native_uuid = macos_volume_uuid(Path::new("/"))
            .expect("macos_volume_uuid(\"/\") should return Some(uuid)");
        assert_eq!(native_uuid.len(), 36);
        assert_eq!(native_uuid, native_uuid.to_ascii_uppercase());

        // Cross-check against `diskutil` when available (Darwin Nix sandbox hides /usr/sbin/diskutil).
        if let Ok(out) = Command::new("/usr/sbin/diskutil")
            .args(["info", "-plist", "/"])
            .output()
            && out.status.success()
        {
            let plist = String::from_utf8_lossy(&out.stdout);
            let diskutil_uuid = parse_diskutil_plist_volume_uuid(&plist)
                .expect("diskutil info -plist / should contain VolumeUUID");

            assert!(
                native_uuid.eq_ignore_ascii_case(&diskutil_uuid),
                "native getattrlist UUID {} != diskutil VolumeUUID {}",
                native_uuid,
                diskutil_uuid
            );
        }

        let (total, _avail) = statvfs_bytes(Path::new("/")).expect("statvfs / should succeed");
        assert!(total > 0);
    }

    #[test]
    fn inspect_volume_and_statvfs_exclude_network_share_paths() {
        let cfg = VolumeConfig {
            mount_point: PathBuf::from("/net/nas.local/share"),
            uuid: None,
            quarantine_dir: None,
            optional: true,
            warn_free_percent: 15.0,
            warn_free_gib: 50,
            pressure_free_percent: 10.0,
            pressure_free_gib: 20,
            critical_free_percent: 5.0,
            critical_free_gib: 10,
        };
        let status = inspect_volume("nas", &cfg).expect("inspect_volume should return skipped status");
        assert!(!status.mounted);
        assert!(
            status
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("network-share policy")),
            "unexpected reason: {:?}",
            status.reason
        );
        assert!(statvfs_bytes(Path::new("/net/nas.local/share")).is_err());
        assert!(crate::fs::FileIdentity::capture(Path::new("/net/nas.local/share")).is_err());
        assert!(crate::fs::is_hard_denied_root(Path::new("/net/nas.local/share")));
        assert!(crate::fs::is_hard_denied_root(Path::new("/Network/Servers")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_native_fs_snapshot_list_works_without_tmutil_and_skips_os_update() {
        let snaps = macos_list_local_snapshots(Path::new("/"))
            .expect("native fs_snapshot_list on / should succeed on APFS");
        assert!(
            snaps.iter().all(|s| !s.starts_with("com.apple.os.update-")),
            "sealed OS update snapshots must be filtered out: {:?}",
            snaps
        );
        assert!(macos_list_local_snapshots(Path::new("/net/nas.local/share")).is_none());
    }
}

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

#[cfg(target_os = "macos")]
fn count_local_snapshots(mount_point: &Path) -> Option<usize> {
    if crate::fs::macos_tcc_guard_active() && crate::fs::is_macos_tcc_protected_path(mount_point) {
        return None;
    }
    let out = Command::new("tmutil")
        .arg("listlocalsnapshots")
        .arg(mount_point)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let count = text
        .lines()
        .filter(|l| l.trim().starts_with("com.apple."))
        .count();
    Some(count)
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
}

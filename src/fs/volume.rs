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
fn detect_volume_uuid(mount_point: &Path) -> Option<String> {
    let out = Command::new("diskutil")
        .arg("info")
        .arg(mount_point)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Volume UUID:") {
            let uuid = rest.trim();
            if !uuid.is_empty() {
                return Some(uuid.to_string());
            }
        }
    }
    None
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

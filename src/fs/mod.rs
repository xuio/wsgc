pub mod volume;

use crate::error::{Result, WsgcError};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Hard-coded non-overridable path components that wsgc will NEVER delete or quarantine.
const DENIED_COMPONENTS: &[&str] = &[".git", ".ssh", ".gnupg", ".aws", ".kube", "secrets", "sops"];

/// Hard-coded prefixes that can never be declared as a managed cleanup root.
const DENIED_ROOT_PREFIXES: &[&str] = &[
    "/nix",
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var/db",
    "/Library",
    "/Applications",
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
    if DENIED_ROOT_PREFIXES
        .iter()
        .any(|prefix| s == *prefix || s.starts_with(&format!("{}/", prefix)))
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
pub fn measure_directory(path: &Path, expected_dev: u64) -> Result<DirStats> {
    measure_directory_with_parallelism(
        path,
        expected_dev,
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: std::time::Duration::from_secs(1),
        },
    )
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

    for entry in WalkDir::new(path)
        .parallelism(parallelism)
        .follow_links(false)
        .skip_hidden(false)
        .process_read_dir(move |_depth, _path, _state, children| {
            // Prune symlinks and cross-device mountpoints before descending.
            children.retain(|res| match res {
                Ok(e) => {
                    if e.file_type.is_symlink() {
                        return false;
                    }
                    if e.file_type.is_dir()
                        && let Ok(m) = std::fs::symlink_metadata(e.path())
                    {
                        return m.dev() == expected_dev;
                    }
                    true
                }
                Err(_) => false,
            });
        })
    {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_type.is_symlink() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.dev() != expected_dev {
            continue;
        }
        if meta.mtime() > stats.newest_mtime_secs {
            stats.newest_mtime_secs = meta.mtime();
        }
        if meta.is_file() {
            // Use actual allocated blocks (blocks * 512) when non-zero to handle sparse files accurately,
            // falling back to len() for tiny inline files.
            let allocated = meta.blocks().saturating_mul(512);
            let bytes = if allocated > 0 && allocated < meta.len() {
                allocated
            } else {
                meta.len()
            };
            stats.total_bytes = stats.total_bytes.saturating_add(bytes);
            stats.file_count = stats.file_count.saturating_add(1);

            let ext = entry
                .path()
                .extension()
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
                .unwrap_or_else(|| "(none)".to_string());
            *stats.extension_bytes.entry(ext).or_insert(0) += bytes;
        }
    }

    Ok(stats)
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

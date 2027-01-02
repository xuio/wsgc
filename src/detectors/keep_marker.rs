use crate::detectors::{ActivityState, DetectorVerdict};
use crate::error::{Result, WsgcError};
use crate::fs::{
    is_hard_denied_path, is_hard_denied_root, is_macos_tcc_protected_path, macos_tcc_guard_active,
};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const KEEP_MARKER_FILENAME: &str = ".wsgc-keep";

const MAX_MARKER_READ_BYTES: usize = 4096;
const MAX_REASON_CHARS: usize = 120;
const LIST_MAX_DEPTH: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepPin {
    pub dir: PathBuf,
    pub marker_path: PathBuf,
    pub reason: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub malformed_expires: bool,
    pub symlinked: bool,
}

enum MarkerCheck {
    Absent,
    Expired,
    Active(KeepPin),
}

struct ParsedMarker {
    reason: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    malformed_expires: bool,
}

/// Walk upward from `path` on the same filesystem device looking for an active `.wsgc-keep`
/// marker. Never follows symlinks, never crosses device boundaries, and never scans `/`.
///
/// Stops after checking `stop_at` (when provided and reached during the upward walk) or
/// after checking `$HOME`, and always stops before `/`.
pub fn find_active_keep_pin(
    path: &Path,
    stop_at: Option<&Path>,
    now: DateTime<Utc>,
) -> Option<KeepPin> {
    let clean_path = strip_trailing_slashes(path);
    let clean_stop = stop_at.map(strip_trailing_slashes);
    let (start_dir, expected_dev) = resolve_start_dir_and_dev(&clean_path)?;

    let stop_identity = clean_stop.as_deref().and_then(dir_dev_ino_for_boundary);
    let home_path = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(|p| strip_trailing_slashes(&p));
    let home_identity = home_path.as_deref().and_then(dir_dev_ino_for_boundary);

    let mut cur: Option<&Path> = Some(start_dir.as_path());
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || dir == Path::new("/") {
            break;
        }
        let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
            break;
        };
        if !dir_meta.is_dir()
            || dir_meta.file_type().is_symlink()
            || dir_meta.dev() != expected_dev
        {
            break;
        }

        match inspect_marker_file(dir, now) {
            MarkerCheck::Active(pin) => return Some(pin),
            MarkerCheck::Absent | MarkerCheck::Expired => {}
        }

        let cur_id = (dir_meta.dev(), dir_meta.ino());
        if clean_stop.as_deref().is_some_and(|s| dir == s)
            || stop_identity.is_some_and(|sid| sid == cur_id)
        {
            break;
        }
        if home_path.as_deref().is_some_and(|h| dir == h)
            || home_identity.is_some_and(|hid| hid == cur_id)
        {
            break;
        }

        cur = dir.parent();
    }

    None
}

/// Format a concise, human-readable explanation of an active `.wsgc-keep` pin.
pub fn format_keep_pin_reason(pin: &KeepPin) -> String {
    let mut details: Vec<String> = Vec::new();

    if pin.symlinked {
        if let Some(ref reason) = pin.reason
            && !reason.is_empty()
        {
            details.push(reason.clone());
        } else {
            details.push("symlinked .wsgc-keep (fail-closed)".to_string());
        }
    } else if let Some(ref reason) = pin.reason
        && !reason.is_empty()
    {
        details.push(format!("reason: {}", reason));
    }

    if pin.malformed_expires {
        details.push("malformed expires (fail-closed)".to_string());
    } else if let Some(exp) = pin.expires_at {
        let formatted = if exp.format("%H:%M:%S").to_string() == "23:59:59" {
            exp.format("%Y-%m-%d").to_string()
        } else {
            exp.to_rfc3339_opts(SecondsFormat::Secs, true)
        };
        details.push(format!("expires {}", formatted));
    }

    if details.is_empty() {
        format!("pinned by .wsgc-keep at {}", pin.dir.display())
    } else {
        format!(
            "pinned by .wsgc-keep at {} ({})",
            pin.dir.display(),
            details.join("; ")
        )
    }
}

pub fn verdict_for_keep_pin(
    path: &Path,
    stop_at: Option<&Path>,
    now: DateTime<Utc>,
) -> DetectorVerdict {
    if let Some(pin) = find_active_keep_pin(path, stop_at, now) {
        DetectorVerdict {
            detector: "keep_marker".into(),
            state: ActivityState::Active,
            reason: format_keep_pin_reason(&pin),
        }
    } else {
        DetectorVerdict {
            detector: "keep_marker".into(),
            state: ActivityState::Idle,
            reason: "no active .wsgc-keep pin".into(),
        }
    }
}

/// Create or update `<dir>/.wsgc-keep` after validating the target directory, optional
/// expiry date, and refusing symlinks or system/root paths.
pub fn create_keep_marker(
    dir: &Path,
    reason: Option<&str>,
    expires: Option<&str>,
    now: DateTime<Utc>,
) -> Result<KeepPin> {
    let dir = strip_trailing_slashes(dir);
    let dir = dir.as_path();
    if dir.as_os_str().is_empty() || dir == Path::new("/") {
        return Err(WsgcError::SafetyViolation(
            "refusing to create .wsgc-keep at filesystem root '/'".into(),
        ));
    }
    if is_hard_denied_root(dir) || is_hard_denied_path(dir) || is_system_only_path(dir) {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to create .wsgc-keep in protected system or denied path: {}",
            dir.display()
        )));
    }

    let meta = std::fs::symlink_metadata(dir).map_err(|source| WsgcError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to create .wsgc-keep in symlinked directory: {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(WsgcError::SafetyViolation(format!(
            "target path is not a directory: {}",
            dir.display()
        )));
    }

    if let Ok(canon) = std::fs::canonicalize(dir)
        && (canon == Path::new("/")
            || is_hard_denied_root(&canon)
            || is_hard_denied_path(&canon)
            || is_system_only_path(&canon))
    {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to create .wsgc-keep in protected system or denied path: {}",
            dir.display()
        )));
    }

    let normalized_expires = if let Some(raw_exp) = expires {
        let trimmed = raw_exp.trim();
        if trimmed.is_empty() {
            return Err(WsgcError::Config(
                "expires value cannot be empty; omit --expires for a permanent pin".into(),
            ));
        }
        let Some(parsed_dt) = parse_expires_value(trimmed) else {
            return Err(WsgcError::Config(format!(
                "invalid expires value '{}': expected YYYY-MM-DD or RFC3339 timestamp",
                trimmed
            )));
        };
        if parsed_dt <= now {
            return Err(WsgcError::Config(format!(
                "expires value '{}' is already in the past",
                trimmed
            )));
        }
        Some(trimmed.to_string())
    } else {
        None
    };

    let marker_path = dir.join(KEEP_MARKER_FILENAME);
    match std::fs::symlink_metadata(&marker_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(WsgcError::SafetyViolation(format!(
                "refusing to overwrite symlinked keep marker: {}",
                marker_path.display()
            )));
        }
        Ok(m) if !m.is_file() => {
            return Err(WsgcError::SafetyViolation(format!(
                "refusing to overwrite non-file keep marker: {}",
                marker_path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(WsgcError::Io {
                path: marker_path,
                source,
            });
        }
    }

    let clean_reason = reason.and_then(sanitize_reason);
    let mut content = String::new();
    if let Some(ref r) = clean_reason {
        let escaped = escape_quoted_value(r);
        content.push_str(&format!("reason = \"{}\"\n", escaped));
    }
    if let Some(ref exp) = normalized_expires {
        content.push_str(&format!("expires = {}\n", exp));
    }
    if content.is_empty() {
        content.push_str("# Pinned via wsgc keep\n");
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&marker_path)
        .map_err(|source| WsgcError::Io {
            path: marker_path.clone(),
            source,
        })?;
    file.write_all(content.as_bytes())
        .map_err(|source| WsgcError::Io {
            path: marker_path.clone(),
            source,
        })?;
    drop(file);

    let parsed = parse_keep_marker_content(&content);
    Ok(KeepPin {
        dir: dir.to_path_buf(),
        marker_path,
        reason: parsed.reason,
        expires_at: parsed.expires_at,
        malformed_expires: parsed.malformed_expires,
        symlinked: false,
    })
}

/// Remove ONLY `<dir>/.wsgc-keep` after verifying `dir` is a real non-symlink directory.
/// Returns `Ok(true)` if removed, `Ok(false)` if `.wsgc-keep` did not exist.
pub fn remove_keep_marker(dir: &Path) -> Result<bool> {
    let dir = strip_trailing_slashes(dir);
    let dir = dir.as_path();
    let meta = std::fs::symlink_metadata(dir).map_err(|source| WsgcError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(WsgcError::SafetyViolation(format!(
            "refusing to unpin symlinked directory: {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(WsgcError::SafetyViolation(format!(
            "target path is not a directory: {}",
            dir.display()
        )));
    }

    let marker_path = dir.join(KEEP_MARKER_FILENAME);
    match std::fs::symlink_metadata(&marker_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(WsgcError::Io {
            path: marker_path,
            source,
        }),
        Ok(m) => {
            if m.is_dir() {
                return Err(WsgcError::SafetyViolation(format!(
                    "refusing to remove directory named {}: {}",
                    KEEP_MARKER_FILENAME,
                    marker_path.display()
                )));
            }
            std::fs::remove_file(&marker_path).map_err(|source| WsgcError::Io {
                path: marker_path,
                source,
            })?;
            Ok(true)
        }
    }
}

/// Bounded BFS up to depth 4 under each root (same device, never follows symlinks, skips
/// `.git`, `node_modules`, and `target/debug/deps`, respects macOS TCC guard), returning
/// all active `.wsgc-keep` pins sorted by `marker_path`.
pub fn list_keep_markers(roots: &[PathBuf], now: DateTime<Utc>) -> Vec<KeepPin> {
    let tcc_guard = macos_tcc_guard_active();
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut pins: Vec<KeepPin> = Vec::new();

    for raw_root in roots {
        let root = strip_trailing_slashes(raw_root);
        if crate::fs::is_network_share_path_deep(&root) {
            continue;
        }
        if tcc_guard && is_macos_tcc_protected_path(&root) {
            continue;
        }
        let Ok(root_meta) = std::fs::symlink_metadata(&root) else {
            continue;
        };
        if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
            continue;
        }
        let root_dev = root_meta.dev();
        if !visited_dirs.insert((root_dev, root_meta.ino())) {
            continue;
        }

        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        queue.push_back((root, 0));

        while let Some((cur_dir, depth)) = queue.pop_front() {
            if tcc_guard && is_macos_tcc_protected_path(&cur_dir) {
                continue;
            }
            if let MarkerCheck::Active(pin) = inspect_marker_file(&cur_dir, now) {
                pins.push(pin);
            }
            if depth >= LIST_MAX_DEPTH {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&cur_dir) else {
                continue;
            };
            let mut child_dirs: Vec<PathBuf> = Vec::new();
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if !ft.is_dir() || ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if matches!(name_str.as_ref(), ".git" | "node_modules" | ".wsgc-quarantine") {
                    continue;
                }
                let child_path = entry.path();
                if child_path.ends_with(Path::new("target/debug/deps")) {
                    continue;
                }
                if crate::fs::is_network_share_path(&child_path) {
                    continue;
                }
                if tcc_guard && is_macos_tcc_protected_path(&child_path) {
                    continue;
                }
                let Ok(cm) = std::fs::symlink_metadata(&child_path) else {
                    continue;
                };
                if !cm.is_dir() || cm.file_type().is_symlink() || cm.dev() != root_dev {
                    continue;
                }
                if visited_dirs.insert((cm.dev(), cm.ino())) {
                    child_dirs.push(child_path);
                }
            }
            child_dirs.sort();
            for child in child_dirs {
                queue.push_back((child, depth + 1));
            }
        }
    }

    pins.sort_by(|a, b| a.marker_path.cmp(&b.marker_path));
    pins
}

fn strip_trailing_slashes(path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() <= 1 || !bytes.ends_with(b"/") {
        return path.to_path_buf();
    }
    let trimmed = bytes
        .iter()
        .rposition(|&b| b != b'/')
        .map(|idx| &bytes[..=idx])
        .unwrap_or(b"/");
    PathBuf::from(std::ffi::OsStr::from_bytes(trimmed))
}

fn resolve_start_dir_and_dev(path: &Path) -> Option<(PathBuf, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        let parent = non_empty_parent(path)?;
        let pmeta = std::fs::symlink_metadata(parent).ok()?;
        if !pmeta.is_dir() || pmeta.file_type().is_symlink() {
            return None;
        }
        Some((parent.to_path_buf(), pmeta.dev()))
    } else if meta.is_dir() {
        Some((path.to_path_buf(), meta.dev()))
    } else {
        let parent = non_empty_parent(path)?;
        let pmeta = std::fs::symlink_metadata(parent).ok()?;
        if !pmeta.is_dir() || pmeta.file_type().is_symlink() || pmeta.dev() != meta.dev() {
            return None;
        }
        Some((parent.to_path_buf(), meta.dev()))
    }
}

fn non_empty_parent(path: &Path) -> Option<&Path> {
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        Some(Path::new("."))
    } else {
        Some(parent)
    }
}

fn dir_dev_ino_for_boundary(path: &Path) -> Option<(u64, u64)> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => m,
        Ok(m) if m.file_type().is_symlink() => {
            // Only used to match a caller-supplied stop boundary (e.g., `/tmp` -> `/private/tmp`),
            // never to open or read files through a symlink.
            let target = std::fs::metadata(path).ok()?;
            if !target.is_dir() {
                return None;
            }
            target
        }
        _ => return None,
    };
    Some((meta.dev(), meta.ino()))
}

fn is_system_only_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    const EXTRA_SYSTEM_PREFIXES: &[&str] = &["/private/etc", "/proc", "/sys", "/dev"];
    EXTRA_SYSTEM_PREFIXES
        .iter()
        .any(|prefix| trimmed == *prefix || s.starts_with(&format!("{}/", prefix)))
}

fn inspect_marker_file(dir: &Path, now: DateTime<Utc>) -> MarkerCheck {
    let marker_path = dir.join(KEEP_MARKER_FILENAME);
    let meta = match std::fs::symlink_metadata(&marker_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return MarkerCheck::Absent,
        Err(_) => {
            return MarkerCheck::Active(KeepPin {
                dir: dir.to_path_buf(),
                marker_path,
                reason: Some("unreadable .wsgc-keep (fail-closed)".into()),
                expires_at: None,
                malformed_expires: false,
                symlinked: false,
            });
        }
    };

    if meta.file_type().is_symlink() {
        return MarkerCheck::Active(KeepPin {
            dir: dir.to_path_buf(),
            marker_path,
            reason: Some("symlinked .wsgc-keep (fail-closed)".into()),
            expires_at: None,
            malformed_expires: false,
            symlinked: true,
        });
    }

    if !meta.is_file() {
        return MarkerCheck::Active(KeepPin {
            dir: dir.to_path_buf(),
            marker_path,
            reason: Some("unreadable .wsgc-keep (fail-closed)".into()),
            expires_at: None,
            malformed_expires: false,
            symlinked: false,
        });
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&marker_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return MarkerCheck::Absent,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return MarkerCheck::Active(KeepPin {
                dir: dir.to_path_buf(),
                marker_path,
                reason: Some("symlinked .wsgc-keep (fail-closed)".into()),
                expires_at: None,
                malformed_expires: false,
                symlinked: true,
            });
        }
        Err(_) => {
            return MarkerCheck::Active(KeepPin {
                dir: dir.to_path_buf(),
                marker_path,
                reason: Some("unreadable .wsgc-keep (fail-closed)".into()),
                expires_at: None,
                malformed_expires: false,
                symlinked: false,
            });
        }
    };

    let mut buf = Vec::new();
    if file
        .take(MAX_MARKER_READ_BYTES as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return MarkerCheck::Active(KeepPin {
            dir: dir.to_path_buf(),
            marker_path,
            reason: Some("unreadable .wsgc-keep (fail-closed)".into()),
            expires_at: None,
            malformed_expires: false,
            symlinked: false,
        });
    }

    let text = String::from_utf8_lossy(&buf);
    let parsed = parse_keep_marker_content(&text);

    if !parsed.malformed_expires
        && let Some(exp) = parsed.expires_at
        && now > exp
    {
        return MarkerCheck::Expired;
    }

    MarkerCheck::Active(KeepPin {
        dir: dir.to_path_buf(),
        marker_path,
        reason: parsed.reason,
        expires_at: parsed.expires_at,
        malformed_expires: parsed.malformed_expires,
        symlinked: false,
    })
}

fn parse_keep_marker_content(text: &str) -> ParsedMarker {
    let mut explicit_reason: Option<Option<String>> = None;
    let mut fallback_reason: Option<String> = None;
    let mut expires_at: Option<DateTime<Utc>> = None;
    let mut malformed_expires = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if key == "reason" {
                let unquoted = strip_matching_quotes(v);
                explicit_reason = Some(sanitize_reason(&unquoted));
                continue;
            }
            if key == "expires" {
                let unquoted = strip_matching_quotes(v);
                let val = unquoted.trim();
                if !val.is_empty() {
                    if let Some(dt) = parse_expires_value(val) {
                        expires_at = Some(match expires_at {
                            Some(prev) => prev.max(dt),
                            None => dt,
                        });
                    } else {
                        malformed_expires = true;
                    }
                }
                continue;
            }
        }

        if fallback_reason.is_none() {
            fallback_reason = sanitize_reason(line);
        }
    }

    let reason = match explicit_reason {
        Some(r) => r,
        None => fallback_reason,
    };

    ParsedMarker {
        reason,
        expires_at,
        malformed_expires,
    }
}

fn strip_matching_quotes(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    match next {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                } else {
                    out.push('\\');
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn escape_quoted_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_reason(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let truncated: String = trimmed.chars().take(MAX_REASON_CHARS).collect();
    let final_trimmed = truncated.trim_end();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed.to_string())
    }
}

fn parse_expires_value(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    let bytes = s.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && let Ok(date) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        && let Some(eod) = date.and_hms_opt(23, 59, 59)
    {
        return Some(eod.and_utc());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn dt(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
    }

    #[test]
    fn empty_and_comment_only_marker_is_permanent_pin() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();

        std::fs::write(proj.join(KEEP_MARKER_FILENAME), "").unwrap();
        let pin = find_active_keep_pin(&proj, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
            .expect("empty .wsgc-keep must be active");
        assert_eq!(pin.dir, proj);
        assert_eq!(pin.marker_path, proj.join(KEEP_MARKER_FILENAME));
        assert_eq!(pin.reason, None);
        assert_eq!(pin.expires_at, None);
        assert!(!pin.malformed_expires);
        assert!(!pin.symlinked);

        std::fs::write(
            proj.join(KEEP_MARKER_FILENAME),
            "   \n# just a comment\n  # another comment\n",
        )
        .unwrap();
        let pin2 = find_active_keep_pin(&proj, Some(tmp.path()), dt(2030, 1, 1, 0, 0, 0))
            .expect("comment-only .wsgc-keep must be active");
        assert_eq!(pin2.reason, None);
        assert_eq!(pin2.expires_at, None);
        assert!(!pin2.malformed_expires);
    }

    #[test]
    fn plain_text_reason_and_sanitization() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();

        let long_unicode = format!(
            "# header comment\n  \x1b[31mkeep\x07 for paper \u{1F680} {}\nsecond line ignored",
            "é".repeat(140)
        );
        std::fs::write(proj.join(KEEP_MARKER_FILENAME), long_unicode).unwrap();

        let pin = find_active_keep_pin(&proj, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
            .expect("plain-text .wsgc-keep must be active");
        let reason = pin.reason.as_deref().expect("reason should be parsed");
        assert!(reason.starts_with("[31mkeep for paper \u{1F680} "));
        assert!(!reason.chars().any(char::is_control));
        assert!(reason.chars().count() <= MAX_REASON_CHARS);
        assert_eq!(pin.expires_at, None);
    }

    #[test]
    fn reason_and_expires_yyyy_mm_dd_and_rfc3339() {
        let tmp = TempDir::new().unwrap();
        let proj_date = tmp.path().join("proj_date");
        let proj_rfc = tmp.path().join("proj_rfc");
        std::fs::create_dir_all(&proj_date).unwrap();
        std::fs::create_dir_all(&proj_rfc).unwrap();

        std::fs::write(
            proj_date.join(KEEP_MARKER_FILENAME),
            "reason = \"benchmark artifact\"\nexpires = 2026-12-31\n",
        )
        .unwrap();
        // Active throughout Dec 31, 2026 up to 23:59:59Z
        let active = find_active_keep_pin(&proj_date, Some(tmp.path()), dt(2026, 12, 31, 23, 59, 59))
            .expect("YYYY-MM-DD expiry must stay active through end of day UTC");
        assert_eq!(active.reason.as_deref(), Some("benchmark artifact"));
        assert_eq!(active.expires_at, Some(dt(2026, 12, 31, 23, 59, 59)));
        assert!(!active.malformed_expires);
        let formatted = format_keep_pin_reason(&active);
        assert!(formatted.contains("benchmark artifact"));
        assert!(formatted.contains("2026-12-31"));

        // Expired at 2027-01-01T00:00:00Z
        assert!(
            find_active_keep_pin(&proj_date, Some(tmp.path()), dt(2027, 1, 1, 0, 0, 0)).is_none(),
            "expired YYYY-MM-DD pin must be ignored"
        );

        std::fs::write(
            proj_rfc.join(KEEP_MARKER_FILENAME),
            "reason = 'release freeze'\nexpires = '2027-01-15T12:00:00Z'\n",
        )
        .unwrap();
        let rfc_active =
            find_active_keep_pin(&proj_rfc, Some(tmp.path()), dt(2027, 1, 15, 11, 59, 59))
                .expect("RFC3339 pin before expiry must be active");
        assert_eq!(rfc_active.reason.as_deref(), Some("release freeze"));
        assert_eq!(rfc_active.expires_at, Some(dt(2027, 1, 15, 12, 0, 0)));
        assert!(
            find_active_keep_pin(&proj_rfc, Some(tmp.path()), dt(2027, 1, 15, 12, 0, 1)).is_none(),
            "expired RFC3339 pin must be ignored"
        );
    }

    #[test]
    fn expired_child_pin_falls_through_to_active_ancestor_pin() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        let target = proj.join("target");
        std::fs::create_dir_all(&target).unwrap();

        std::fs::write(
            proj.join(KEEP_MARKER_FILENAME),
            "reason = \"project-wide pin\"\n",
        )
        .unwrap();
        std::fs::write(
            target.join(KEEP_MARKER_FILENAME),
            "reason = \"old temp pin\"\nexpires = 2025-01-01\n",
        )
        .unwrap();

        let pin = find_active_keep_pin(&target, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
            .expect("expired child pin must continue checking ancestors");
        assert_eq!(pin.dir, proj);
        assert_eq!(pin.reason.as_deref(), Some("project-wide pin"));
    }

    #[test]
    fn malformed_expires_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();

        std::fs::write(
            proj.join(KEEP_MARKER_FILENAME),
            "reason = \"typo date\"\nexpires = 2027-02-30\n",
        )
        .unwrap();

        let pin = find_active_keep_pin(&proj, Some(tmp.path()), dt(2099, 1, 1, 0, 0, 0))
            .expect("malformed expires must fail closed as active pin");
        assert!(pin.malformed_expires);
        assert_eq!(pin.expires_at, None);
        assert_eq!(pin.reason.as_deref(), Some("typo date"));

        let verdict = verdict_for_keep_pin(&proj, Some(tmp.path()), dt(2099, 1, 1, 0, 0, 0));
        assert_eq!(verdict.state, ActivityState::Active);
        assert!(verdict.reason.contains("malformed expires"));
    }

    #[test]
    fn ancestor_propagation_blocks_deep_subdirs_and_files() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        let deps = proj.join("target/release/deps");
        std::fs::create_dir_all(&deps).unwrap();
        let artifact = deps.join("libfoo.rlib");
        std::fs::write(&artifact, b"binary").unwrap();

        std::fs::write(
            proj.join(KEEP_MARKER_FILENAME),
            "reason = \"active bisect\"\n",
        )
        .unwrap();

        let pin_dir = find_active_keep_pin(&deps, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
            .expect("proj/.wsgc-keep must protect proj/target/release/deps");
        assert_eq!(pin_dir.dir, proj);

        let pin_file =
            find_active_keep_pin(&artifact, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
                .expect("proj/.wsgc-keep must protect files under proj/target/release/deps");
        assert_eq!(pin_file.dir, proj);
    }

    #[test]
    fn symlinked_keep_marker_fails_closed_without_reading_target() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();

        // Point symlink to an EXPIRED target file — if it were opened/read, it would look expired!
        let expired_target = tmp.path().join("expired.txt");
        std::fs::write(&expired_target, "expires = 2000-01-01\n").unwrap();
        symlink(&expired_target, proj.join(KEEP_MARKER_FILENAME)).unwrap();

        let pin = find_active_keep_pin(&proj, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
            .expect("symlinked .wsgc-keep must fail closed without reading target");
        assert!(pin.symlinked);
        assert_eq!(pin.expires_at, None);
        assert_eq!(
            pin.reason.as_deref(),
            Some("symlinked .wsgc-keep (fail-closed)")
        );
        assert!(format_keep_pin_reason(&pin).contains("symlinked"));

        // Also verify dangling symlink fails closed.
        let proj2 = tmp.path().join("proj2");
        std::fs::create_dir_all(&proj2).unwrap();
        symlink(
            tmp.path().join("does-not-exist"),
            proj2.join(KEEP_MARKER_FILENAME),
        )
        .unwrap();
        let pin2 = find_active_keep_pin(&proj2, Some(tmp.path()), dt(2026, 12, 31, 12, 0, 0))
            .expect("dangling symlinked .wsgc-keep must fail closed");
        assert!(pin2.symlinked);
    }

    #[test]
    fn stop_at_boundary_prevents_climbing_past_root() {
        let tmp = TempDir::new().unwrap();
        let outer = tmp.path().join("outer");
        let root = outer.join("root");
        let proj = root.join("proj/target");
        std::fs::create_dir_all(&proj).unwrap();

        // Marker above `stop_at` must NOT be seen when stopping at `root`.
        std::fs::write(outer.join(KEEP_MARKER_FILENAME), "outer pin\n").unwrap();
        assert!(
            find_active_keep_pin(&proj, Some(&root), dt(2026, 12, 31, 12, 0, 0)).is_none(),
            "walk must stop after checking stop_at and never inspect stop_at's parent"
        );

        // Marker AT `stop_at` itself MUST be seen.
        std::fs::write(root.join(KEEP_MARKER_FILENAME), "root pin\n").unwrap();
        let pin = find_active_keep_pin(&proj, Some(&root), dt(2026, 12, 31, 12, 0, 0))
            .expect("marker on stop_at itself must be checked");
        assert_eq!(pin.dir, root);
        assert_eq!(pin.reason.as_deref(), Some("root pin"));
    }

    #[test]
    fn create_remove_and_list_keep_markers_roundtrip_and_guards() {
        let tmp = TempDir::new().unwrap();
        let now = dt(2026, 12, 31, 10, 0, 0);
        let root = tmp.path().join("workspace");
        let proj_a = root.join("proj_a");
        let proj_b = root.join("sub/proj_b");
        let deep_5 = root.join("d1/d2/d3/d4/d5");
        let git_dir = root.join("proj_a/.git/hooks");
        let deps_dir = root.join("proj_a/target/debug/deps");
        for d in [&proj_a, &proj_b, &deep_5, &git_dir, &deps_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        // Reject root `/`, malformed expires, and past expires.
        assert!(create_keep_marker(Path::new("/"), None, None, now).is_err());
        assert!(create_keep_marker(&proj_a, None, Some("not-a-date"), now).is_err());
        assert!(create_keep_marker(&proj_a, None, Some("2026-12-30"), now).is_err());

        // Reject symlinked directory (including with trailing slash).
        let sym_dir = root.join("sym_proj");
        symlink(&proj_a, &sym_dir).unwrap();
        assert!(create_keep_marker(&sym_dir, None, None, now).is_err());
        let sym_with_slash = PathBuf::from(format!("{}/", sym_dir.display()));
        assert!(create_keep_marker(&sym_with_slash, None, None, now).is_err());
        assert!(remove_keep_marker(&sym_with_slash).is_err());

        // Create valid pins.
        let pin_a = create_keep_marker(
            &proj_a,
            Some("keep \"quoted\" artifacts"),
            Some("2027-02-01"),
            now,
        )
        .unwrap();
        assert_eq!(pin_a.reason.as_deref(), Some("keep \"quoted\" artifacts"));
        assert_eq!(pin_a.expires_at, Some(dt(2027, 2, 1, 23, 59, 59)));

        let pin_b = create_keep_marker(&proj_b, None, None, now).unwrap();
        assert_eq!(pin_b.reason, None);
        assert_eq!(pin_b.expires_at, None);

        // Place markers inside skipped/too-deep/expired dirs that list_keep_markers must ignore.
        std::fs::write(deep_5.join(KEEP_MARKER_FILENAME), "depth 5\n").unwrap();
        std::fs::write(git_dir.join(KEEP_MARKER_FILENAME), "inside git\n").unwrap();
        std::fs::write(deps_dir.join(KEEP_MARKER_FILENAME), "inside deps\n").unwrap();
        let expired_dir = root.join("expired_proj");
        std::fs::create_dir_all(&expired_dir).unwrap();
        std::fs::write(
            expired_dir.join(KEEP_MARKER_FILENAME),
            "expires = 2026-01-01\n",
        )
        .unwrap();

        let listed = list_keep_markers(std::slice::from_ref(&root), now);
        let listed_dirs: Vec<&Path> = listed.iter().map(|p| p.dir.as_path()).collect();
        assert_eq!(listed_dirs, vec![proj_a.as_path(), proj_b.as_path()]);

        // Remove roundtrip.
        assert!(remove_keep_marker(&proj_a).unwrap());
        assert!(!remove_keep_marker(&proj_a).unwrap());
        assert!(find_active_keep_pin(&proj_a, Some(&root), now).is_none());

        // Refuse overwriting a symlinked .wsgc-keep.
        symlink(
            tmp.path().join("outside"),
            proj_a.join(KEEP_MARKER_FILENAME),
        )
        .unwrap();
        assert!(create_keep_marker(&proj_a, Some("nope"), None, now).is_err());
    }
}

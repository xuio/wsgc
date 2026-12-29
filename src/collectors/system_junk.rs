use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::{CollectorAction, SystemJunkCollectorConfig};
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Strictly read-only collector for OS-level junk & forgotten accumulations:
/// - User Trash (`~/.Trash` on macOS, `~/.local/share/Trash/files` on Linux)
/// - Linux systemd coredumps (`/var/lib/systemd/coredump`)
/// - Linux systemd journal (`journalctl --disk-usage`)
/// - macOS DiagnosticReports crash logs (`~/Library/Logs/DiagnosticReports`)
///
/// SECURITY INVARIANT: Always emits `eligible = false` and `CollectorPruneOp::None`
/// (`action = Report`). Never empties user Trash or modifies root-owned system logs
/// automatically; surfaces exact reclaimable headroom for explicit human action.
pub fn collect(
    cfg: &SystemJunkCollectorConfig,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let mut items = Vec::new();
    let mut details: Vec<String> = Vec::new();

    // 1. User Trash (strictly report-only!)
    if cfg.scan_trash {
        let trash_candidates: &[&str] = if cfg!(target_os = "macos") {
            &["~/.Trash"]
        } else {
            &["~/.local/share/Trash/files"]
        };
        for raw in trash_candidates {
            let p = crate::config::expand_tilde(&PathBuf::from(raw));
            if let Some((bytes, idle_h)) = measure_dir_safe(&p, now)
                && bytes >= min_bytes
            {
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "system_junk".into(),
                    kind: "user_trash".into(),
                    label: format!("User Trash ({})", raw),
                    path: Some(p),
                    size_bytes: bytes,
                    reclaimable_bytes: bytes,
                    idle_hours: Some(idle_h),
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![
                        "Trash is strictly report-only; review and empty explicitly when ready"
                            .into(),
                    ],
                });
                details.push("trash".into());
            }
        }
    }

    // 2. Linux systemd coredumps (/var/lib/systemd/coredump)
    if cfg.scan_coredumps && cfg!(target_os = "linux") {
        let p = Path::new("/var/lib/systemd/coredump");
        if let Some((bytes, idle_h)) = measure_dir_safe(p, now)
            && bytes >= min_bytes
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: "systemd_coredumps".into(),
                label: "systemd coredumps (/var/lib/systemd/coredump)".into(),
                path: Some(p.to_path_buf()),
                size_bytes: bytes,
                reclaimable_bytes: bytes,
                idle_hours: Some(idle_h),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: root-owned crash dumps (prune with sudo rm /var/lib/systemd/coredump/* or systemd-coredump config)"
                        .into(),
                ],
            });
            details.push("coredumps".into());
        }
    }

    // 3. Linux systemd journal disk usage (`journalctl --disk-usage`)
    if cfg.scan_systemd_journal && cfg!(target_os = "linux")
        && let Some(bytes) = inspect_systemd_journal_bytes()
        && bytes >= min_bytes
    {
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "system_junk".into(),
            kind: "systemd_journal".into(),
            label: "systemd journal logs (/var/log/journal)".into(),
            path: Some(PathBuf::from("/var/log/journal")),
            size_bytes: bytes,
            reclaimable_bytes: bytes.saturating_sub(256 * 1024 * 1024),
            idle_hours: None,
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: vacuum explicitly with `sudo journalctl --vacuum-size=256M`"
                    .into(),
            ],
        });
        details.push("journal".into());
    }

    // 4. macOS DiagnosticReports crash logs
    if cfg.scan_crash_reports && cfg!(target_os = "macos") {
        for (raw, label) in [
            (
                "~/Library/Logs/DiagnosticReports",
                "User DiagnosticReports crash logs",
            ),
            (
                "/Library/Logs/DiagnosticReports",
                "System DiagnosticReports crash logs",
            ),
        ] {
            let p = crate::config::expand_tilde(&PathBuf::from(raw));
            if let Some((bytes, idle_h)) = measure_dir_safe(&p, now)
                && bytes >= min_bytes
            {
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "system_junk".into(),
                    kind: "crash_reports".into(),
                    label: label.into(),
                    path: Some(p),
                    size_bytes: bytes,
                    reclaimable_bytes: bytes,
                    idle_hours: Some(idle_h),
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec!["report-only: review crash logs before removing".into()],
                });
                details.push("crash_reports".into());
            }
        }
    }

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();

    CollectorReport {
        name: "system_junk".into(),
        enabled: true,
        ok: true,
        detail: if details.is_empty() {
            format!("no system junk >= {} MiB", cfg.min_size_mib)
        } else {
            details.join(", ")
        },
        total_bytes,
        reclaimable_bytes: 0,
        items,
    }
}

fn measure_dir_safe(path: &Path, now: DateTime<Utc>) -> Option<(u64, f64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    let stats = measure_directory(path, meta.dev()).ok()?;
    let idle_h = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    Some((stats.total_bytes, idle_h))
}

fn inspect_systemd_journal_bytes() -> Option<u64> {
    let out = run_cmd_with_timeout("journalctl", &["--disk-usage"], Duration::from_secs(5)).ok()?;
    if !out.success {
        return None;
    }
    parse_journalctl_disk_usage(&out.stdout)
}

pub fn parse_journalctl_disk_usage(raw: &str) -> Option<u64> {
    // e.g. "Archived and active journals take up 992.8M in the file system."
    let idx = raw.find("take up ")?;
    let rest = &raw[idx + "take up ".len()..];
    let token = rest.split_whitespace().next()?;
    parse_systemd_size(token)
}

fn parse_systemd_size(token: &str) -> Option<u64> {
    let s = token.trim();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split].parse().ok()?;
    let unit = s[split..].trim().to_ascii_uppercase();
    let mult: f64 = match unit.as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((num * mult).max(0.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_journalctl_disk_usage_output() {
        let s = "Archived and active journals take up 992.8M in the file system.\n";
        let b = parse_journalctl_disk_usage(s).unwrap();
        assert!(b > 990 * 1024 * 1024 && b < 1000 * 1024 * 1024);

        let s2 = "Archived and active journals take up 1.5G in the file system.\n";
        let b2 = parse_journalctl_disk_usage(s2).unwrap();
        assert_eq!(b2, (1.5 * 1024.0 * 1024.0 * 1024.0) as u64);
    }
}

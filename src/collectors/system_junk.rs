use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::{CollectorAction, SystemJunkCollectorConfig};
use crate::detectors::ActivityState;
use crate::detectors::keep_marker::{find_active_keep_pin, format_keep_pin_reason};
use crate::detectors::process::ProcessSnapshot;
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path,
    macos_tcc_skip_path, measure_directory_cached_with_delta, sanitize_basename,
};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TRASH_AGED_ENTRY_MIN_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
const TRASH_PATTERN_ENTRY_MIN_BYTES: u64 = 1024 * 1024; // 1 MiB

const JOURNAL_USAGE_CACHE_FILENAME: &str = "journal_usage_cache.json";
const JOURNAL_USAGE_CACHE_TTL_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JournalUsageFingerprint {
    journal_dir_mtime: Option<i64>,
    machine_dir_mtimes: Vec<(String, i64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JournalUsageCache {
    cached_at: i64,
    fingerprint: JournalUsageFingerprint,
    bytes: u64,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn capture_journal_usage_fingerprint_in(journal_root: &Path) -> JournalUsageFingerprint {
    let journal_dir_mtime = std::fs::symlink_metadata(journal_root)
        .ok()
        .map(|m| m.mtime());
    let mut machine_dir_mtimes = Vec::new();
    if let Ok(entries) = std::fs::read_dir(journal_root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
                let name = entry.file_name().to_string_lossy().into_owned();
                machine_dir_mtimes.push((name, meta.mtime()));
            }
        }
    }
    machine_dir_mtimes.sort_by(|a, b| a.0.cmp(&b.0));
    JournalUsageFingerprint {
        journal_dir_mtime,
        machine_dir_mtimes,
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn load_cached_journal_usage(
    state_dir: &Path,
    expected_fp: &JournalUsageFingerprint,
    now_ts: i64,
) -> Option<u64> {
    let cache_path = state_dir.join(JOURNAL_USAGE_CACHE_FILENAME);
    let raw = std::fs::read_to_string(cache_path).ok()?;
    let parsed: JournalUsageCache = serde_json::from_str(&raw).ok()?;
    if parsed.fingerprint != *expected_fp {
        return None;
    }
    let age = now_ts.checked_sub(parsed.cached_at)?;
    if !(0..=JOURNAL_USAGE_CACHE_TTL_SECS).contains(&age) {
        return None;
    }
    Some(parsed.bytes)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn save_cached_journal_usage(
    state_dir: &Path,
    fingerprint: &JournalUsageFingerprint,
    now_ts: i64,
    bytes: u64,
) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let payload = JournalUsageCache {
        cached_at: now_ts,
        fingerprint: fingerprint.clone(),
        bytes,
    };
    let Ok(json) = serde_json::to_string(&payload) else {
        return;
    };
    let target = state_dir.join(JOURNAL_USAGE_CACHE_FILENAME);
    let tmp = state_dir.join(format!(
        ".{}.tmp.{}",
        JOURNAL_USAGE_CACHE_FILENAME,
        std::process::id()
    ));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Collector for OS-level junk & forgotten accumulations:
/// - User Trash (`~/.Trash` on macOS, `~/.local/share/Trash/files` on Linux) — strictly
///   report-only by default, with opt-in age/pattern-gated pruning when `trash_action = "prune"`
/// - Linux systemd coredumps (`/var/lib/systemd/coredump`)
/// - Linux systemd journal (`journalctl --disk-usage`)
/// - macOS DiagnosticReports crash logs (`~/Library/Logs/DiagnosticReports`)
///
/// SECURITY INVARIANT: All non-Trash OS junk items are strictly report-only (`eligible = false`,
/// `CollectorPruneOp::None`). User Trash is also strictly report-only unless explicitly opted
/// in via `trash_action = "prune"`, where every eligible entry still requires idle age/pattern
/// qualification, no `.wsgc-keep` pin, idle process snapshot, and non-hard-denied path.
pub fn collect(
    cfg: &SystemJunkCollectorConfig,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, None, now, None, None, next_id)
}

/// Same as `collect`, leveraging `dir_cache` + kernel `FsChangeDelta` for O(1) measurement of
/// untouched Trash/coredump/crash-report/log/backup directories and caching Linux `journalctl --disk-usage`
/// in `<state_dir>/journal_usage_cache.json` (5m TTL, fingerprinted on `/var/log/journal` mtimes).
pub fn collect_with_delta(
    cfg: &SystemJunkCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta_and_procs(cfg, state_dir, now, None, dir_cache, delta, next_id)
}

/// Same as `collect_with_delta`, additionally accepting an optional live `ProcessSnapshot`
/// required to evaluate opt-in age/pattern-gated user Trash pruning fail-closed.
pub fn collect_with_delta_and_procs(
    cfg: &SystemJunkCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: Option<&ProcessSnapshot>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta_in_home_and_procs(
        cfg, None, state_dir, now, proc_snap, dir_cache, delta, next_id,
    )
}

/// Hermetic variant of `collect_with_delta` resolving `~/` paths relative to `home_override`
/// (and skipping host-global `/Library/...` or `/var/...` paths when `home_override` is set).
pub fn collect_with_delta_in_home(
    cfg: &SystemJunkCollectorConfig,
    home_override: Option<&Path>,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta_in_home_and_procs(
        cfg,
        home_override,
        state_dir,
        now,
        None,
        dir_cache,
        delta,
        next_id,
    )
}

/// Hermetic variant of `collect_with_delta_and_procs` resolving `~/` paths relative to
/// `home_override` (and skipping host-global `/Library/...` or `/var/...` paths when set).
#[allow(clippy::too_many_arguments)]
pub fn collect_with_delta_in_home_and_procs(
    cfg: &SystemJunkCollectorConfig,
    home_override: Option<&Path>,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: Option<&ProcessSnapshot>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let mut items = Vec::new();
    let mut details: Vec<String> = Vec::new();
    let is_macos_or_test = cfg!(target_os = "macos") || home_override.is_some();

    // 1. User Trash (strictly report-only by default; opt-in age/pattern-gated pruning).
    if cfg.scan_trash {
        let trash_candidates: &[&str] = if cfg!(target_os = "macos") {
            &["~/.Trash"]
        } else {
            &["~/.local/share/Trash/files"]
        };
        let inspect_individual_trash =
            cfg.trash_action == CollectorAction::Prune || !cfg.trash_prune_patterns.is_empty();
        for raw in trash_candidates {
            let p = resolve_home_path(raw, home_override);
            if macos_tcc_skip_path(&p) {
                continue;
            }
            if !inspect_individual_trash {
                if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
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
                    push_detail(&mut details, "trash");
                }
            } else {
                collect_trash_entries(
                    cfg,
                    raw,
                    &p,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    delta,
                    next_id,
                    &mut items,
                    &mut details,
                );
            }
        }
    }

    // 2. Linux systemd coredumps (/var/lib/systemd/coredump)
    if cfg.scan_coredumps && cfg!(target_os = "linux") && home_override.is_none() {
        let p = Path::new("/var/lib/systemd/coredump");
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(p, now, dir_cache, delta)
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
            push_detail(&mut details, "coredumps");
        }
    }

    // 3. Linux systemd journal disk usage (`journalctl --disk-usage`)
    if cfg.scan_systemd_journal
        && cfg!(target_os = "linux")
        && home_override.is_none()
        && let Some(bytes) = inspect_systemd_journal_bytes_cached(state_dir, now.timestamp())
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
        push_detail(&mut details, "journal");
    }

    // 4. macOS DiagnosticReports crash logs
    if cfg.scan_crash_reports && is_macos_or_test {
        let mut crash_paths: Vec<(PathBuf, &str)> = vec![(
            resolve_home_path("~/Library/Logs/DiagnosticReports", home_override),
            "User DiagnosticReports crash logs",
        )];
        if cfg!(target_os = "macos") && home_override.is_none() {
            crash_paths.push((
                PathBuf::from("/Library/Logs/DiagnosticReports"),
                "System DiagnosticReports crash logs",
            ));
        }
        for (p, label) in crash_paths {
            if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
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
                push_detail(&mut details, "crash_reports");
            }
        }
    }

    // 5. macOS stale system update downloads (/Library/Updates)
    if cfg.scan_macos_updates && cfg!(target_os = "macos") && home_override.is_none() {
        let p = Path::new("/Library/Updates");
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(p, now, dir_cache, delta)
            && bytes >= min_bytes
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: "macos_updates".into(),
                label: "Stale macOS update downloads (/Library/Updates) (report-only)".into(),
                path: Some(p.to_path_buf()),
                size_bytes: bytes,
                reclaimable_bytes: bytes,
                idle_hours: Some(idle_h),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: macOS update staging under /Library/Updates; verify no pending OS update before pruning"
                        .into(),
                ],
            });
            push_detail(&mut details, "macos_updates");
        }
    }

    // 6. macOS user app logs (~/Library/Logs)
    if cfg.scan_app_logs && is_macos_or_test {
        let p = resolve_home_path("~/Library/Logs", home_override);
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
            && bytes >= min_bytes
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: "macos_user_logs".into(),
                label: "User application logs (~/Library/Logs) (report-only)".into(),
                path: Some(p),
                size_bytes: bytes,
                reclaimable_bytes: bytes,
                idle_hours: Some(idle_h),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: review oversized app logs in ~/Library/Logs before removing"
                        .into(),
                ],
            });
            push_detail(&mut details, "app_logs");
        }
    }

    // 7. macOS old iOS device backups (~/Library/Application Support/MobileSync/Backup)
    if cfg.scan_ios_backups && is_macos_or_test {
        let p = resolve_home_path(
            "~/Library/Application Support/MobileSync/Backup",
            home_override,
        );
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
            && bytes >= min_bytes
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: "ios_backups".into(),
                label: "iOS device backups (MobileSync/Backup) (report-only)".into(),
                path: Some(p),
                size_bytes: bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_h),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: iOS device backups may contain irreplaceable data; manage via Finder or System Settings"
                        .into(),
                ],
            });
            push_detail(&mut details, "ios_backups");
        }
    }

    // 8. macOS CoreSimulator cached .dmg images & volumes
    if cfg.scan_simulator_images && is_macos_or_test {
        if cfg!(target_os = "macos") && home_override.is_none() {
            let p = Path::new("/Library/Developer/CoreSimulator/Images");
            if let Some((bytes, idle_h)) = measure_dir_safe_cached(p, now, dir_cache, delta)
                && bytes >= min_bytes
            {
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "system_junk".into(),
                    kind: "simulator_images".into(),
                    label: "CoreSimulator runtime disk images (/Library/Developer/CoreSimulator/Images) (report-only)".into(),
                    path: Some(p.to_path_buf()),
                    size_bytes: bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_h),
                    eligible: false,
                    action: CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![
                        "report-only: manage simulator runtime images via `xcrun simctl runtime list`"
                            .into(),
                    ],
                });
                push_detail(&mut details, "simulator_images");
            }
        }
        let user_vols = resolve_home_path(
            "~/Library/Developer/CoreSimulator/Volumes",
            home_override,
        );
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(&user_vols, now, dir_cache, delta)
            && bytes >= min_bytes
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: "simulator_volumes".into(),
                label: "CoreSimulator volumes (~/Library/Developer/CoreSimulator/Volumes) (report-only)".into(),
                path: Some(user_vols),
                size_bytes: bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_h),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: manage simulator volumes via `xcrun simctl runtime list`".into(),
                ],
            });
            push_detail(&mut details, "simulator_volumes");
        }
    }

    // 9. macOS aerial video wallpapers (~/Library/Application Support/com.apple.wallpaper >= 512 MiB)
    if cfg.scan_wallpapers && is_macos_or_test {
        let p = resolve_home_path(
            "~/Library/Application Support/com.apple.wallpaper",
            home_override,
        );
        let wallpaper_min = min_bytes.max(512 * 1024 * 1024);
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
            && bytes >= wallpaper_min
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: "macos_wallpapers".into(),
                label: "macOS aerial video wallpapers (com.apple.wallpaper) (report-only)".into(),
                path: Some(p),
                size_bytes: bytes,
                reclaimable_bytes: bytes,
                idle_hours: Some(idle_h),
                eligible: false,
                action: CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: macOS downloaded aerial video wallpapers; prune unused videos in System Settings > Wallpaper"
                        .into(),
                ],
            });
            push_detail(&mut details, "wallpapers");
        }
    }

    // 10. Linux /var/cache large stale subdirs if readable (report-only)
    if cfg.scan_linux_var_cache && cfg!(target_os = "linux") && home_override.is_none() {
        let var_cache = Path::new("/var/cache");
        if let Ok(entries) = std::fs::read_dir(var_cache) {
            let mut subdirs: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name();
                    if name.to_string_lossy().starts_with('.') {
                        return None;
                    }
                    let p = e.path();
                    let meta = std::fs::symlink_metadata(&p).ok()?;
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        Some(p)
                    } else {
                        None
                    }
                })
                .collect();
            subdirs.sort();
            for p in subdirs {
                if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
                    && bytes >= min_bytes
                {
                    items.push(CollectorItem {
                        id: next_collector_id(next_id),
                        collector: "system_junk".into(),
                        kind: "linux_var_cache".into(),
                        label: format!(
                            "System cache /var/cache/{} (report-only)",
                            sanitize_basename(&p)
                        ),
                        path: Some(p),
                        size_bytes: bytes,
                        reclaimable_bytes: 0,
                        idle_hours: Some(idle_h),
                        eligible: false,
                        action: CollectorAction::Report,
                        prune_op: CollectorPruneOp::None,
                        block_reasons: vec![
                            "report-only: system package/service cache under /var/cache; prune via host package manager"
                                .into(),
                        ],
                    });
                    push_detail(&mut details, "var_cache");
                }
            }
        }
    }

    // 11. Large stale log/capture files (>= 256 MiB, idle >= 14d) directly under ~/Library/Logs or /var/log
    if cfg.scan_large_stale_logs {
        let mut log_roots: Vec<PathBuf> = Vec::new();
        if is_macos_or_test {
            log_roots.push(resolve_home_path("~/Library/Logs", home_override));
        }
        if cfg!(target_os = "linux") && home_override.is_none() {
            log_roots.push(PathBuf::from("/var/log"));
        }
        let stale_min_bytes: u64 = 256 * 1024 * 1024;
        let stale_min_secs: i64 = 14 * 86_400;
        let mut found_stale_logs = 0usize;
        for root in log_roots {
            found_stale_logs += scan_large_stale_log_files(
                &root,
                stale_min_bytes,
                stale_min_secs,
                now.timestamp(),
                next_id,
                &mut items,
            );
        }
        if found_stale_logs > 0 {
            push_detail(&mut details, "stale_logs");
        }
    }

    // 12. Optional report-only macOS preinstalled media/office apps & sound libraries (>= 1 GiB combined)
    //     Strictly skipped when `home_override` is set so hermetic tests never inspect host `/Applications`!
    if cfg!(target_os = "macos")
        && home_override.is_none()
        && let Some(item) = inspect_macos_preinstalled_media_apps(
            Path::new("/Applications"),
            Path::new("/Library/Audio"),
            now,
            dir_cache,
            delta,
            next_id,
        )
    {
        items.push(item);
        push_detail(&mut details, "preinstalled_media_apps");
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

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
        reclaimable_bytes,
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_trash_entries(
    cfg: &SystemJunkCollectorConfig,
    raw_label: &str,
    trash_dir: &Path,
    summary_min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: Option<&ProcessSnapshot>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
    items: &mut Vec<CollectorItem>,
    details: &mut Vec<String>,
) {
    if macos_tcc_skip_path(trash_dir) {
        return;
    }
    let Ok(trash_meta) = std::fs::symlink_metadata(trash_dir) else {
        return;
    };
    if !trash_meta.is_dir() || trash_meta.file_type().is_symlink() {
        return;
    }
    let trash_dev = trash_meta.dev();

    let mut glob_builder = GlobSetBuilder::new();
    for pat in &cfg.trash_prune_patterns {
        let trimmed = pat.trim();
        if !trimmed.is_empty()
            && let Ok(g) = Glob::new(trimmed)
        {
            glob_builder.add(g);
        }
    }
    let pattern_set = glob_builder.build().unwrap_or_else(|_| GlobSet::empty());

    let Ok(rd) = std::fs::read_dir(trash_dir) else {
        return;
    };
    let mut children: Vec<(String, PathBuf)> = rd
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    children.sort_by(|a, b| a.1.cmp(&b.1));

    let mut remaining_bytes: u64 = 0;
    let mut remaining_min_idle: Option<f64> = None;

    for (name, child) in children {
        if name == ".DS_Store" || name == "." || name == ".." {
            continue;
        }
        let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if child_meta.file_type().is_symlink()
            || child_meta.dev() != trash_dev
            || is_hard_denied_path(&child)
        {
            continue;
        }

        let (size_bytes, idle_hours) = if child_meta.is_dir() {
            let Some((b, h)) = measure_dir_safe_cached(&child, now, dir_cache, delta) else {
                continue;
            };
            (b, h)
        } else if child_meta.is_file() {
            let alloc = child_meta.blocks().saturating_mul(512);
            let b = if alloc > 0 && alloc < child_meta.len() {
                alloc
            } else {
                child_meta.len()
            };
            let h = (now.timestamp().saturating_sub(child_meta.mtime()).max(0) as f64) / 3600.0;
            (b, h)
        } else {
            continue;
        };

        let matched_pattern =
            !cfg.trash_prune_patterns.is_empty() && pattern_set.is_match(&name);
        let qualified_by_pattern = matched_pattern
            && idle_hours >= cfg.trash_pattern_idle_hours as f64
            && size_bytes >= TRASH_PATTERN_ENTRY_MIN_BYTES;
        let qualified_by_age = cfg.trash_prune_general
            && idle_hours >= cfg.trash_idle_hours as f64
            && size_bytes >= TRASH_AGED_ENTRY_MIN_BYTES;

        if qualified_by_pattern || qualified_by_age {
            let mut block_reasons = Vec::new();
            if is_hard_denied_path(&child) {
                block_reasons.push("hard-denied path".into());
            }
            if let Some(pin) = find_active_keep_pin(&child, Some(trash_dir), now) {
                block_reasons.push(format_keep_pin_reason(&pin));
            }
            match proc_snap {
                Some(ps) => {
                    let pv = ps.check_path(&child);
                    if pv.state != ActivityState::Idle {
                        block_reasons.push(format!("os_process: {}", pv.reason));
                    }
                }
                None => {
                    block_reasons.push("os_process: snapshot unavailable (fail-closed)".into());
                }
            }
            if cfg.trash_action != CollectorAction::Prune {
                block_reasons.push(
                    "trash_action is report-only; set trash_action = \"prune\" to allow age/pattern-gated Trash pruning"
                        .into(),
                );
            }

            let kind = if matched_pattern {
                "trash_ci_entry"
            } else {
                "trash_aged_entry"
            };
            let eligible =
                block_reasons.is_empty() && cfg.trash_action == CollectorAction::Prune;
            let (action, prune_op) = if eligible {
                (
                    CollectorAction::Prune,
                    CollectorPruneOp::RemoveDirChecked {
                        path: child.clone(),
                        expected_dev: trash_dev,
                    },
                )
            } else {
                (cfg.trash_action, CollectorPruneOp::None)
            };
            let label = if matched_pattern {
                format!(
                    "Aged CI/pattern Trash entry '{}' (idle {:.1}h >= {}h)",
                    sanitize_basename(&child),
                    idle_hours,
                    cfg.trash_pattern_idle_hours
                )
            } else {
                format!(
                    "Aged user Trash entry '{}' (idle {:.1}h >= {}h)",
                    sanitize_basename(&child),
                    idle_hours,
                    cfg.trash_idle_hours
                )
            };

            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "system_junk".into(),
                kind: kind.into(),
                label,
                path: Some(child),
                size_bytes,
                reclaimable_bytes: size_bytes,
                idle_hours: Some(idle_hours),
                eligible,
                action,
                prune_op,
                block_reasons,
            });
            push_detail(details, "trash");
        } else {
            remaining_bytes = remaining_bytes.saturating_add(size_bytes);
            remaining_min_idle = Some(
                remaining_min_idle.map_or(idle_hours, |cur| cur.min(idle_hours)),
            );
        }
    }

    if remaining_bytes >= summary_min_bytes {
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "system_junk".into(),
            kind: "user_trash".into(),
            label: format!("User Trash ({})", raw_label),
            path: Some(trash_dir.to_path_buf()),
            size_bytes: remaining_bytes,
            reclaimable_bytes: remaining_bytes,
            idle_hours: remaining_min_idle,
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "Trash is strictly report-only for younger/unmatched entries; review and empty explicitly when ready"
                    .into(),
            ],
        });
        push_detail(details, "trash");
    }
}

fn resolve_home_path(raw: &str, home_override: Option<&Path>) -> PathBuf {
    if let Some(home) = home_override {
        if let Some(rest) = raw.strip_prefix("~/") {
            home.join(rest)
        } else if raw == "~" {
            home.to_path_buf()
        } else {
            PathBuf::from(raw)
        }
    } else {
        crate::config::expand_tilde(&PathBuf::from(raw))
    }
}

fn push_detail(details: &mut Vec<String>, tag: &str) {
    if !details.iter().any(|d| d == tag) {
        details.push(tag.to_string());
    }
}

const PREINSTALLED_MEDIA_MIN_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB

fn matches_preinstalled_apple_app(name: &str) -> bool {
    name == "iMovie.app"
        || name == "GarageBand.app"
        || (name.starts_with("Keynote") && name.ends_with(".app"))
        || (name.starts_with("Pages") && name.ends_with(".app"))
        || (name.starts_with("Numbers") && name.ends_with(".app"))
}

fn format_media_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 100 * 1024 * 1024 {
        format!("{:.1} GiB", (bytes as f64) / GIB)
    } else {
        format!("{} MiB", ((bytes as f64) / MIB).round() as u64)
    }
}

/// Hermetic inspector for preinstalled macOS media/office bundles & Apple sound libraries:
/// - `<apps_dir>/{iMovie,GarageBand,Keynote*,Pages*,Numbers*}.app`
/// - `<audio_dir>/Apple Loops` (or `<audio_dir>` when pointing directly to `Apple Loops`)
/// - `<lib>/Application Support/{GarageBand,Logic}` when `<audio_dir>` resides under `<lib>`
///
/// Strictly read-only (`eligible = false`, `CollectorAction::Report`, `CollectorPruneOp::None`)
/// and emits a single summary item only when combined size is `>= 1 GiB`.
pub fn inspect_macos_preinstalled_media_apps(
    apps_dir: &Path,
    audio_dir: &Path,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> Option<CollectorItem> {
    let mut targets: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    let mut push_target = |label: String, p: PathBuf| {
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen_paths.insert(canon) {
                targets.push((label, p));
            }
        }
    };

    // 1. Preinstalled Apple media/office app bundles in `apps_dir`.
    if let Ok(entries) = std::fs::read_dir(apps_dir) {
        let mut app_entries: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                if matches_preinstalled_apple_app(&name) {
                    let display = name.strip_suffix(".app").unwrap_or(&name).to_string();
                    Some((display, entry.path()))
                } else {
                    None
                }
            })
            .collect();
        app_entries.sort_by(|a, b| a.1.cmp(&b.1));
        for (display, p) in app_entries {
            push_target(display, p);
        }
    }

    // 2. Apple Loops / GarageBand / Logic sound libraries.
    let apple_loops = audio_dir.join("Apple Loops");
    if apple_loops.is_dir() {
        push_target("Apple Loops".into(), apple_loops);
    } else if audio_dir
        .file_name()
        .is_some_and(|n| n.to_string_lossy() == "Apple Loops")
    {
        push_target("Apple Loops".into(), audio_dir.to_path_buf());
    }
    let audio_gb = audio_dir.join("GarageBand");
    if audio_gb.is_dir() {
        push_target("GarageBand Audio".into(), audio_gb);
    }

    if let Some(lib_dir) = audio_dir.parent() {
        let app_support = lib_dir.join("Application Support");
        push_target("GarageBand Support".into(), app_support.join("GarageBand"));
        push_target("Logic Support".into(), app_support.join("Logic"));
    }

    if targets.is_empty() {
        return None;
    }

    let mut measured: Vec<(String, u64, f64)> = Vec::new();
    for (name, p) in targets {
        if let Some((bytes, idle_h)) = measure_dir_safe_cached(&p, now, dir_cache, delta)
            && bytes > 0
        {
            measured.push((name, bytes, idle_h));
        }
    }

    let total_bytes: u64 = measured.iter().map(|(_, b, _)| *b).sum();
    if total_bytes < PREINSTALLED_MEDIA_MIN_BYTES {
        return None;
    }

    measured.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let min_idle_hours = measured
        .iter()
        .map(|(_, _, h)| *h)
        .reduce(f64::min);

    const MAX_SHOWN: usize = 5;
    let shown: Vec<String> = measured
        .iter()
        .take(MAX_SHOWN)
        .map(|(name, bytes, _)| format!("{} {}", name, format_media_size(*bytes)))
        .collect();
    let summary = if measured.len() > MAX_SHOWN {
        format!("{}, ...", shown.join(", "))
    } else {
        shown.join(", ")
    };

    Some(CollectorItem {
        id: next_collector_id(next_id),
        collector: "system_junk".into(),
        kind: "macos_preinstalled_media_apps".into(),
        label: format!(
            "Preinstalled macOS media/office apps ({}) — optional removal on headless workstation (report-only)",
            summary
        ),
        path: Some(PathBuf::from("/Applications")),
        size_bytes: total_bytes,
        reclaimable_bytes: 0,
        idle_hours: min_idle_hours,
        eligible: false,
        action: CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: preinstalled Apple media/office apps & sound libraries; remove manually via Finder/App Store if unused on a headless workstation"
                .into(),
        ],
    })
}

/// Shallow O(entries) scan for large stale log/capture files (`>= min_bytes`, idle `>= min_idle_secs`)
/// directly inside `root` (depth 1). Strictly report-only, never follows symlinks.
fn scan_large_stale_log_files(
    root: &Path,
    min_bytes: u64,
    min_idle_secs: i64,
    now_ts: i64,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Ok(rd) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut found = 0usize;
    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();

    for p in paths {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let alloc = meta.blocks().saturating_mul(512);
        let size_bytes = if alloc > 0 && alloc < meta.len() {
            alloc
        } else {
            meta.len()
        };
        if size_bytes < min_bytes {
            continue;
        }
        let idle_secs = now_ts.saturating_sub(meta.mtime());
        if idle_secs < min_idle_secs {
            continue;
        }
        let idle_hours = (idle_secs as f64) / 3600.0;
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "system_junk".into(),
            kind: "stale_large_log".into(),
            label: format!(
                "Large stale log/capture file ({}) (report-only)",
                sanitize_basename(&p)
            ),
            path: Some(p),
            size_bytes,
            reclaimable_bytes: size_bytes,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: large log/capture file idle >= 14d; inspect or truncate/remove manually"
                    .into(),
            ],
        });
        found += 1;
    }
    found
}

fn measure_dir_safe_cached(
    path: &Path,
    now: DateTime<Utc>,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
) -> Option<(u64, f64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    let stats = measure_directory_cached_with_delta(
        dir_cache,
        path,
        meta.dev(),
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        delta,
    )
    .ok()?;
    let idle_h = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    Some((stats.total_bytes, idle_h))
}

fn inspect_systemd_journal_bytes_cached(state_dir: Option<&Path>, now_ts: i64) -> Option<u64> {
    let fp = state_dir.map(|_| capture_journal_usage_fingerprint_in(Path::new("/var/log/journal")));
    if let (Some(sd), Some(expected_fp)) = (state_dir, fp.as_ref())
        && let Some(cached_bytes) = load_cached_journal_usage(sd, expected_fp, now_ts)
    {
        return Some(cached_bytes);
    }

    let out = run_cmd_with_timeout("journalctl", &["--disk-usage"], Duration::from_secs(5)).ok()?;
    if !out.success {
        return None;
    }
    let bytes = parse_journalctl_disk_usage(&out.stdout)?;
    if let (Some(sd), Some(expected_fp)) = (state_dir, fp.as_ref()) {
        save_cached_journal_usage(sd, expected_fp, now_ts, bytes);
    }
    Some(bytes)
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

    #[test]
    fn measure_dir_safe_cached_hits_dir_cache_with_clean_delta() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let trash_dir = tmp.path().join("trash");
        std::fs::create_dir_all(&trash_dir).unwrap();
        std::fs::write(trash_dir.join("big.bin"), vec![1u8; 65_536]).unwrap();

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let now = Utc::now();

        // First scan populates cache (miss).
        let (bytes1, _) = measure_dir_safe_cached(&trash_dir, now, Some(&cache), None).unwrap();
        assert!(bytes1 > 0);
        assert_eq!(cache.stats(), (0, 1));

        // Second scan with clean kernel delta hits cache in O(1)!
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let (bytes2, _) =
            measure_dir_safe_cached(&trash_dir, now, Some(&cache), Some(&clean_delta)).unwrap();
        assert_eq!(bytes2, bytes1);
        assert_eq!(cache.stats(), (1, 1));
    }

    #[test]
    fn journal_usage_cache_hits_expires_and_invalidates_on_machine_dir_mtime() {
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let journal_root = tmp.path().join("journal");
        let machine_dir = journal_root.join("deadbeef0123456789");
        std::fs::create_dir_all(&machine_dir).unwrap();

        let fp0 = capture_journal_usage_fingerprint_in(&journal_root);
        assert_eq!(fp0.machine_dir_mtimes.len(), 1);
        let t0 = 1_800_000_000i64;
        save_cached_journal_usage(&state_dir, &fp0, t0, 992_000_000);

        // Hit within 300s TTL.
        assert_eq!(
            load_cached_journal_usage(&state_dir, &fp0, t0 + 200),
            Some(992_000_000)
        );
        // Miss after TTL (> 300s).
        assert!(load_cached_journal_usage(&state_dir, &fp0, t0 + 301).is_none());

        // Bump child machine-id dir mtime -> fingerprint changes -> cache miss!
        let new_mtime = fp0.machine_dir_mtimes[0].1 + 60;
        let cpath = std::ffi::CString::new(machine_dir.as_os_str().as_bytes()).unwrap();
        let tv = [
            libc::timeval {
                tv_sec: new_mtime as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: new_mtime as libc::time_t,
                tv_usec: 0,
            },
        ];
        assert_eq!(unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) }, 0);

        let fp1 = capture_journal_usage_fingerprint_in(&journal_root);
        assert_ne!(fp0, fp1);
        assert!(load_cached_journal_usage(&state_dir, &fp1, t0 + 10).is_none());
    }

    #[test]
    fn system_junk_discovers_ios_backups_wallpapers_logs_sim_volumes_and_stale_large_logs() {
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");

        let make_sparse = |rel: &str, mib: u64| -> PathBuf {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(mib * 1024 * 1024).unwrap();
            p
        };

        // MobileSync iOS backup, macOS aerial wallpapers (>= 512 MiB), CoreSimulator Volumes,
        // and ~/Library/Logs containing a 300 MiB stale log file (>= 14d old) + a fresh 300 MiB log.
        make_sparse(
            "Library/Application Support/MobileSync/Backup/device1/Manifest.db",
            20,
        );
        make_sparse(
            "Library/Application Support/com.apple.wallpaper/aerials/vid.mov",
            600,
        );
        make_sparse(
            "Library/Developer/CoreSimulator/Volumes/iOS_27/image.dmg",
            20,
        );
        let stale_log = make_sparse("Library/Logs/old_capture.log", 300);
        let fresh_log = make_sparse("Library/Logs/active.log", 300);

        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(20)).timestamp();
        let set_mtime = |p: &Path, ts: i64| {
            let cp = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            let tv = [
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
            ];
            assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
        };
        set_mtime(&stale_log, old_ts);
        let _ = fresh_log;

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let cfg = SystemJunkCollectorConfig {
            enabled: true,
            min_size_mib: 10,
            ..Default::default()
        };

        let mut next_id = 1usize;
        let rep = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            Some(&state_dir),
            now,
            Some(&cache),
            None,
            &mut next_id,
        );
        assert!(rep.ok);
        for kind in [
            "ios_backups",
            "macos_wallpapers",
            "simulator_volumes",
            "macos_user_logs",
            "stale_large_log",
        ] {
            let item = rep
                .items
                .iter()
                .find(|i| i.kind == kind)
                .unwrap_or_else(|| panic!("missing expected system_junk kind {}", kind));
            assert!(!item.eligible, "{} must be strictly report-only", kind);
            assert_eq!(item.action, CollectorAction::Report);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }
        // Only the 20-day-old log (NOT the fresh 300 MiB log) should emit as stale_large_log!
        let stale_logs: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "stale_large_log")
            .collect();
        assert_eq!(stale_logs.len(), 1);
        assert!(stale_logs[0].label.contains("old_capture.log"));
        // Hermetic temp-home scan MUST NEVER pick up host `/Applications`!
        assert!(
            !rep.items
                .iter()
                .any(|i| i.kind == "macos_preinstalled_media_apps")
        );
    }

    #[test]
    fn preinstalled_media_apps_emits_summary_above_1gib_and_silent_below_1gib() {
        let tmp = tempfile::TempDir::new().unwrap();
        let apps_dir = tmp.path().join("Applications");
        let lib_dir = tmp.path().join("Library");
        let audio_dir = lib_dir.join("Audio");
        let state_dir = tmp.path().join("state");

        let make_sparse = |p: PathBuf, mib: u64| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(mib * 1024 * 1024).unwrap();
        };

        // Unrelated user app MUST NEVER be counted even if huge!
        make_sparse(apps_dir.join("Xcode.app/Contents/big.bin"), 4_096);
        // Start below 1 GiB combined (iMovie 400 MiB + Keynote Creator Studio 300 MiB = 700 MiB).
        make_sparse(apps_dir.join("iMovie.app/Contents/MacOS/iMovie"), 400);
        make_sparse(
            apps_dir.join("Keynote Creator Studio.app/Contents/MacOS/Keynote"),
            300,
        );
        // Third-party Audio Plug-Ins MUST NEVER be counted!
        make_sparse(audio_dir.join("Plug-Ins/VST3/synth.vst3"), 2_048);

        let now = Utc::now();
        let cache = DirSizeCache::open(&state_dir).unwrap();
        let mut next_id = 1usize;
        assert!(
            inspect_macos_preinstalled_media_apps(
                &apps_dir,
                &audio_dir,
                now,
                Some(&cache),
                None,
                &mut next_id,
            )
            .is_none(),
            "below 1 GiB combined must remain silent"
        );

        // Push combined size above 1 GiB via GarageBand + Apple Loops + GarageBand Support + Pages!
        make_sparse(
            apps_dir.join("GarageBand.app/Contents/MacOS/GarageBand"),
            500,
        );
        make_sparse(apps_dir.join("Pages.app/Contents/MacOS/Pages"), 200);
        make_sparse(audio_dir.join("Apple Loops/loop.caf"), 300);
        make_sparse(
            lib_dir.join("Application Support/GarageBand/sound.bin"),
            200,
        );

        let mut next_id = 1usize;
        let item = inspect_macos_preinstalled_media_apps(
            &apps_dir,
            &audio_dir,
            now,
            Some(&cache),
            None,
            &mut next_id,
        )
        .expect("expected macos_preinstalled_media_apps item >= 1 GiB");

        assert_eq!(item.kind, "macos_preinstalled_media_apps");
        assert_eq!(item.path, Some(PathBuf::from("/Applications")));
        assert!(!item.eligible);
        assert_eq!(item.action, CollectorAction::Report);
        assert!(matches!(item.prune_op, CollectorPruneOp::None));
        assert_eq!(item.reclaimable_bytes, 0);
        // Exact sum: 400 + 300 + 500 + 200 + 300 + 200 = 1900 MiB (Xcode & Plug-Ins excluded!).
        assert_eq!(item.size_bytes, 1_900 * 1024 * 1024);
        assert!(item.label.contains("GarageBand"));
        assert!(item.label.contains("iMovie"));
        assert!(item.label.contains("Keynote Creator Studio"));
        assert!(item.label.contains("Apple Loops"));
        assert!(item.label.contains("report-only"));

        // Warm re-scan with clean FsChangeDelta hits DirSizeCache in O(1) (zero new misses)!
        let (_, misses_before) = cache.stats();
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut next_id = 1usize;
        let warm = inspect_macos_preinstalled_media_apps(
            &apps_dir,
            &audio_dir,
            now,
            Some(&cache),
            Some(&clean_delta),
            &mut next_id,
        )
        .expect("expected warm cache hit item");
        assert_eq!(warm.size_bytes, item.size_bytes);
        let (hits_after, misses_after) = cache.stats();
        assert_eq!(misses_after, misses_before);
        assert!(hits_after >= 6, "expected >= 6 cache hits, got {}", hits_after);
    }

    #[test]
    fn trash_pattern_and_age_gated_pruning_enforces_keep_proc_and_safety_gates() {
        use std::collections::HashSet;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let trash_rel = if cfg!(target_os = "macos") {
            ".Trash"
        } else {
            ".local/share/Trash/files"
        };
        let trash_dir = home.join(trash_rel);
        std::fs::create_dir_all(&trash_dir).unwrap();

        let now = Utc::now();
        let set_mtime = |p: &Path, ts: i64| {
            let cp = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            let tv = [
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: ts as libc::time_t,
                    tv_usec: 0,
                },
            ];
            assert_eq!(unsafe { libc::utimes(cp.as_ptr(), tv.as_ptr()) }, 0);
        };
        let make_file = |p: PathBuf, mib: u64, age_hours: i64| -> PathBuf {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(mib * 1024 * 1024).unwrap();
            drop(f);
            let ts = (now - chrono::Duration::hours(age_hours)).timestamp();
            set_mtime(&p, ts);
            p
        };

        // 1. Pattern-matched CI entry (2 MiB, idle 80h >= 72h) -> eligible trash_ci_entry!
        let ci_old = trash_dir.join("nightly-edwork-01");
        make_file(ci_old.join("out.bin"), 2, 80);
        set_mtime(&ci_old, (now - chrono::Duration::hours(80)).timestamp());

        // 2. Pattern-matched CI entry but too young (5 MiB, idle 10h < 72h) -> report-only summary!
        let ci_young = trash_dir.join("nightly-edwork-fresh");
        make_file(ci_young.join("out.bin"), 5, 10);
        set_mtime(&ci_young, (now - chrono::Duration::hours(10)).timestamp());

        // 3. Aged regular file (20 MiB, idle 400h >= 336h) -> eligible trash_aged_entry!
        let aged_file = make_file(trash_dir.join("old-archive.tar"), 20, 400);

        // 4. Aged dir pinned by `.wsgc-keep` (20 MiB, idle 400h) -> vetoed!
        let pinned_dir = trash_dir.join("old-pinned");
        make_file(pinned_dir.join("data.bin"), 20, 400);
        std::fs::write(pinned_dir.join(".wsgc-keep"), "reason = \"hold\"\n").unwrap();
        set_mtime(
            &pinned_dir.join(".wsgc-keep"),
            (now - chrono::Duration::hours(400)).timestamp(),
        );
        set_mtime(&pinned_dir, (now - chrono::Duration::hours(400)).timestamp());

        // 5. Aged dir held open by an active process (20 MiB, idle 400h) -> vetoed!
        let active_dir = trash_dir.join("old-active");
        make_file(active_dir.join("data.bin"), 20, 400);
        set_mtime(&active_dir, (now - chrono::Duration::hours(400)).timestamp());

        // 6. Hard-denied path (`secrets`, 20 MiB, idle 400h) & symlink -> skipped completely!
        let secret_dir = trash_dir.join("secrets");
        make_file(secret_dir.join("vault.bin"), 20, 400);
        set_mtime(&secret_dir, (now - chrono::Duration::hours(400)).timestamp());
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, trash_dir.join("sym-entry")).unwrap();

        // 7. Younger unmatched file (15 MiB, idle 2h) -> combined with ci_young (5 MiB) = 20 MiB >= min_size_mib(10).
        make_file(trash_dir.join("young-movie.mkv"), 15, 2);

        let active_canon = std::fs::canonicalize(&active_dir).unwrap();
        let proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: vec![active_canon.join("data.bin")],
            proc_path_comms: vec![(active_canon.join("data.bin"), "finder".into())],
            running_comms: HashSet::new(),
        };

        let mut cfg = SystemJunkCollectorConfig {
            enabled: true,
            min_size_mib: 10,
            scan_crash_reports: false,
            scan_app_logs: false,
            scan_ios_backups: false,
            scan_simulator_images: false,
            scan_wallpapers: false,
            scan_large_stale_logs: false,
            trash_action: CollectorAction::Report,
            trash_idle_hours: 336,
            trash_prune_patterns: Vec::new(),
            trash_pattern_idle_hours: 72,
            ..Default::default()
        };

        // Default behavior (trash_action = Report, empty patterns): single report-only `user_trash`.
        let mut id0 = 1usize;
        let rep_default = collect_with_delta_in_home_and_procs(
            &cfg,
            Some(&home),
            Some(&state_dir),
            now,
            Some(&proc_snap),
            None,
            None,
            &mut id0,
        );
        assert_eq!(rep_default.items.len(), 1);
        assert_eq!(rep_default.items[0].kind, "user_trash");
        assert!(!rep_default.items[0].eligible);
        assert_eq!(rep_default.reclaimable_bytes, 0);

        // Opt-in prune + pattern mode:
        cfg.trash_action = CollectorAction::Prune;
        cfg.trash_prune_patterns = vec!["nightly-edwork-*".into()];
        let mut id1 = 1usize;
        let rep = collect_with_delta_in_home_and_procs(
            &cfg,
            Some(&home),
            Some(&state_dir),
            now,
            Some(&proc_snap),
            None,
            None,
            &mut id1,
        );
        assert!(rep.ok);

        // Hard-denied `secrets` and symlink `sym-entry` must NEVER appear as prune items!
        assert!(
            !rep.items
                .iter()
                .any(|i| i.path.as_deref() == Some(secret_dir.as_path()))
        );
        assert!(
            !rep.items
                .iter()
                .any(|i| i.path.as_deref() == Some(trash_dir.join("sym-entry").as_path()))
        );

        let ci_item = rep
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(ci_old.as_path()))
            .expect("expected trash_ci_entry for nightly-edwork-01");
        assert_eq!(ci_item.kind, "trash_ci_entry");
        assert!(ci_item.eligible);
        assert_eq!(ci_item.action, CollectorAction::Prune);
        assert!(matches!(
            ci_item.prune_op,
            CollectorPruneOp::RemoveDirChecked { .. }
        ));

        let aged_item = rep
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(aged_file.as_path()))
            .expect("expected trash_aged_entry for old-archive.tar");
        assert_eq!(aged_item.kind, "trash_aged_entry");
        assert!(aged_item.eligible);
        assert_eq!(aged_item.action, CollectorAction::Prune);
        assert!(matches!(
            aged_item.prune_op,
            CollectorPruneOp::RemoveDirChecked { .. }
        ));

        let pinned_item = rep
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(pinned_dir.as_path()))
            .expect("expected blocked entry for old-pinned");
        assert!(!pinned_item.eligible);
        assert!(matches!(pinned_item.prune_op, CollectorPruneOp::None));
        assert!(
            pinned_item
                .block_reasons
                .iter()
                .any(|r| r.contains(".wsgc-keep"))
        );

        let active_item = rep
            .items
            .iter()
            .find(|i| i.path.as_deref() == Some(active_dir.as_path()))
            .expect("expected blocked entry for old-active");
        assert!(!active_item.eligible);
        assert!(matches!(active_item.prune_op, CollectorPruneOp::None));
        assert!(
            active_item
                .block_reasons
                .iter()
                .any(|r| r.contains("os_process"))
        );

        // Remaining younger/unmatched bytes (ci_young 5 MiB + young-movie 15 MiB = 20 MiB) aggregated into report-only `user_trash`.
        let summary = rep
            .items
            .iter()
            .find(|i| i.kind == "user_trash")
            .expect("expected report-only user_trash summary for remaining bytes");
        assert!(!summary.eligible);
        assert_eq!(summary.action, CollectorAction::Report);
        assert!(matches!(summary.prune_op, CollectorPruneOp::None));
        assert_eq!(summary.size_bytes, 20 * 1024 * 1024);

        // Report-level reclaimable_bytes must sum ONLY the eligible items!
        assert_eq!(
            rep.reclaimable_bytes,
            ci_item.reclaimable_bytes + aged_item.reclaimable_bytes
        );

        // Without ProcessSnapshot (`None`), opt-in Trash pruning MUST fail closed!
        let mut id2 = 1usize;
        let rep_no_proc = collect_with_delta_in_home(
            &cfg,
            Some(&home),
            Some(&state_dir),
            now,
            None,
            None,
            &mut id2,
        );
        assert!(rep_no_proc.items.iter().all(|i| !i.eligible));
        assert_eq!(rep_no_proc.reclaimable_bytes, 0);

        // With `trash_action = Report` and non-empty patterns, qualified entries are surfaced report-only!
        cfg.trash_action = CollectorAction::Report;
        let mut id3 = 1usize;
        let rep_dry = collect_with_delta_in_home_and_procs(
            &cfg,
            Some(&home),
            Some(&state_dir),
            now,
            Some(&proc_snap),
            None,
            None,
            &mut id3,
        );
        assert!(rep_dry.items.iter().any(|i| i.kind == "trash_ci_entry"));
        assert!(rep_dry.items.iter().all(|i| !i.eligible));
        assert_eq!(rep_dry.reclaimable_bytes, 0);

        // With `trash_prune_general = false`, ONLY pattern matches become eligible while old general Trash stays report-only!
        cfg.trash_action = CollectorAction::Prune;
        cfg.trash_prune_general = false;
        let mut id4 = 1usize;
        let rep_pat_only = collect_with_delta_in_home_and_procs(
            &cfg,
            Some(&home),
            Some(&state_dir),
            now,
            Some(&proc_snap),
            None,
            None,
            &mut id4,
        );
        assert!(rep_pat_only
            .items
            .iter()
            .any(|i| i.kind == "trash_ci_entry" && i.eligible));
        assert!(
            !rep_pat_only.items.iter().any(|i| i.kind == "trash_aged_entry"),
            "trash_prune_general=false must never emit trash_aged_entry"
        );
        assert_eq!(rep_pat_only.reclaimable_bytes, ci_item.reclaimable_bytes);
    }
}

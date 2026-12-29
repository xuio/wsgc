use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::PackageCachesCollectorConfig;
use crate::detectors::ActivityState;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::measure_directory;
use chrono::{DateTime, Utc};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Inspect globally shared developer & AI tool caches.
///
/// SECURITY INVARIANT:
/// - Never touches `~/.cargo/bin`, `~/.cargo/config.toml`, `~/.cargo/credentials*`,
///   `sccache` (self-capped by `SCCACHE_CACHE_SIZE`), or personal documents/downloads.
/// - Prefers native maintenance commands (`uv cache prune --ci`, `brew cleanup`,
///   `pnpm store prune`, `go clean -cache`) when available.
pub fn collect(
    cfg: &PackageCachesCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    let mut items = Vec::new();
    let mut matched_targets = 0usize;
    let min_bytes = cfg.min_size_mib * 1024 * 1024;

    for target in &cfg.targets {
        match target.as_str() {
            "uv" => {
                for p in ["~/.cache/uv", "/Volumes/Dev/caches/uv"] {
                    if inspect_cache_dir(
                        p,
                        "uv_cache",
                        "uv Python package cache",
                        &["uv"],
                        CollectorPruneOp::UvCachePrune,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "homebrew" => {
                if inspect_cache_dir(
                    "~/Library/Caches/Homebrew",
                    "homebrew_cache",
                    "Homebrew download cache",
                    &["brew"],
                    CollectorPruneOp::BrewCleanup {
                        prune_days: (cfg.idle_hours / 24).max(1),
                    },
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "swiftpm" => {
                for (p, label) in [
                    ("~/Library/Caches/org.swift.swiftpm", "SwiftPM cache"),
                    (
                        "~/Library/Caches/swiftpm-testing-helper",
                        "SwiftPM testing helper cache",
                    ),
                ] {
                    if inspect_removable_cache_dir(
                        p,
                        "swiftpm_cache",
                        label,
                        &["swift", "swift-package", "swift-build", "xcodebuild"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "esphome" => {
                for p in ["~/Library/Caches/esphome", "~/.cache/esphome"] {
                    if inspect_removable_cache_dir(
                        p,
                        "esphome_cache",
                        "ESPHome build cache",
                        &["esphome", "platformio"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "go_build" => {
                for p in ["~/Library/Caches/go-build", "~/.cache/go-build"] {
                    if inspect_cache_dir(
                        p,
                        "go_build_cache",
                        "Go build cache",
                        &["go", "compile", "link"],
                        CollectorPruneOp::GoCleanCache,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "pnpm" => {
                for p in ["~/.pnpm-store", "~/Library/pnpm/store", "/Volumes/Dev/caches/pnpm"] {
                    if inspect_cache_dir(
                        p,
                        "pnpm_store",
                        "pnpm content-addressable store",
                        &["pnpm", "node"],
                        CollectorPruneOp::PnpmStorePrune,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "npm" => {
                for p in ["~/.npm/_cacache", "/Volumes/Dev/caches/npm/_cacache"] {
                    if inspect_removable_cache_dir(
                        p,
                        "npm_cache",
                        "npm HTTP cache (_cacache)",
                        &["npm", "npx"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "pip" => {
                for p in ["~/.cache/pip", "~/Library/Caches/pip"] {
                    if inspect_removable_cache_dir(
                        p,
                        "pip_cache",
                        "pip wheel/HTTP download cache",
                        &["pip", "pip3", "python", "python3"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "playwright" => {
                for p in ["~/Library/Caches/ms-playwright", "~/.cache/ms-playwright"] {
                    if inspect_removable_cache_dir(
                        p,
                        "playwright_browsers",
                        "Playwright browser cache",
                        &["playwright", "chrome", "chromium", "firefox", "webkit"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "camoufox" => {
                for p in ["~/Library/Caches/camoufox", "~/.cache/camoufox"] {
                    if inspect_removable_cache_dir(
                        p,
                        "camoufox_cache",
                        "Camoufox browser cache",
                        &["camoufox", "firefox"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "rattler" => {
                for p in ["~/Library/Caches/rattler", "~/.cache/rattler"] {
                    if inspect_removable_cache_dir(
                        p,
                        "rattler_cache",
                        "Rattler/Pixi package cache",
                        &["pixi", "rattler"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "torch" => {
                if inspect_removable_cache_dir(
                    "~/.cache/torch",
                    "torch_cache",
                    "PyTorch inductor/hub cache",
                    &["python", "python3"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "huggingface" => {
                if inspect_removable_cache_dir(
                    "~/.cache/huggingface/hub",
                    "huggingface_cache",
                    "HuggingFace Hub model cache",
                    &["python", "python3", "vllm", "mlx"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "codex_runtimes" => {
                if inspect_removable_cache_dir(
                    "~/.cache/codex-runtimes",
                    "codex_runtimes_cache",
                    "Codex cached runtimes",
                    &["codex"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "codex_app_cache" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/com.openai.codex",
                    "codex_app_cache",
                    "Codex app download/runtime cache",
                    &["codex", "Codex"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "claude_app_cache" => {
                // Strictly ONLY Chromium HTTP/Code/GPU cache subdirs — NEVER sessions, settings, or vm_bundles.
                for (p, label) in [
                    (
                        "~/Library/Application Support/Claude/Cache",
                        "Claude Desktop HTTP cache",
                    ),
                    (
                        "~/Library/Application Support/Claude/Code Cache",
                        "Claude Desktop JS code cache",
                    ),
                    (
                        "~/Library/Application Support/Claude/GPUCache",
                        "Claude Desktop GPU shader cache",
                    ),
                ] {
                    if inspect_removable_cache_dir(
                        p,
                        "claude_app_cache",
                        label,
                        &["Claude"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "lima_cache" => {
                for p in ["~/Library/Caches/lima", "~/.cache/lima"] {
                    if inspect_removable_cache_dir(
                        p,
                        "lima_image_cache",
                        "Lima downloaded VM image cache",
                        &["limactl", "qemu-system-aarch64", "vz"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "spotify_cache" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/com.spotify.client",
                    "spotify_cache",
                    "Spotify audio streaming cache",
                    &["Spotify"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "arc_cache" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/Arc",
                    "browser_cache",
                    "Arc browser HTTP/media cache",
                    &["Arc"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "platformio" => {
                // Report-only: PlatformIO toolchains/packages can be large & slow to re-download.
                if inspect_report_only_cache_dir(
                    "~/.platformio",
                    "platformio_toolchains",
                    "PlatformIO toolchains & caches (report-only)",
                    min_bytes,
                    now,
                    next_id,
                    &mut items,
                ) {
                    matched_targets += 1;
                }
            }
            "xdg_cache_untracked" => {
                matched_targets += inspect_untracked_xdg_caches(
                    min_bytes.max(512 * 1024 * 1024),
                    now,
                    next_id,
                    &mut items,
                );
            }
            "cargo_cache" => {
                // Strictly ONLY registry/cache and git/checkouts — NEVER ~/.cargo/bin or credentials!
                for (p, label) in [
                    ("~/.cargo/registry/cache", "Cargo crate tarball cache"),
                    ("~/.cargo/git/checkouts", "Cargo git checkouts cache"),
                ] {
                    if inspect_removable_cache_dir(
                        p,
                        "cargo_registry_cache",
                        label,
                        &["cargo", "rustc", "rustup"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        next_id,
                        &mut items,
                    ) {
                        matched_targets += 1;
                    }
                }
            }
            "shipit_updaters" => {
                matched_targets += inspect_shipit_updaters(
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    next_id,
                    &mut items,
                );
            }
            _ => {}
        }
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    CollectorReport {
        name: "package_caches".into(),
        enabled: true,
        ok: true,
        detail: format!("{} cache location(s) >={} MiB", matched_targets, cfg.min_size_mib),
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_removable_cache_dir(
    raw_path: &str,
    kind: &str,
    label: &str,
    active_procs: &[&str],
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let path = crate::config::expand_tilde(&PathBuf::from(raw_path));
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let op = CollectorPruneOp::RemoveDirChecked {
        path: path.clone(),
        expected_dev: meta.dev(),
    };
    inspect_cache_dir(
        raw_path,
        kind,
        label,
        active_procs,
        op,
        cfg,
        min_bytes,
        now,
        proc_snap,
        next_id,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_cache_dir(
    raw_path: &str,
    kind: &str,
    label: &str,
    active_procs: &[&str],
    prune_op: CollectorPruneOp,
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let path = crate::config::expand_tilde(&PathBuf::from(raw_path));
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(stats) = measure_directory(&path, meta.dev()) else {
        return false;
    };
    if stats.total_bytes < min_bytes {
        return false;
    }

    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    // Tool-native self-pruning caches (`uv cache prune --ci`, `pnpm store prune`,
    // `brew cleanup --prune=N`) preserve active/recent packages internally; they only
    // need a short cooldown + no active tool process rather than 7 days of zero touches.
    let is_native_self_pruner = matches!(
        prune_op,
        CollectorPruneOp::UvCachePrune
            | CollectorPruneOp::PnpmStorePrune
            | CollectorPruneOp::BrewCleanup { .. }
    );
    let required_idle = if is_native_self_pruner {
        cfg.native_prune_cooldown_hours
    } else {
        cfg.idle_hours
    };

    let mut blocks = Vec::new();
    if proc_snap.any_process_named(active_procs) {
        blocks.push(format!("active tool process ({:?}) detected", active_procs));
    }
    if idle_hours < required_idle as f64 {
        blocks.push(format!(
            "idle {:.1}h < required {}h",
            idle_hours, required_idle
        ));
    }
    let pv = proc_snap.check_path(&path);
    if pv.state != ActivityState::Idle {
        blocks.push(format!("os_process: {}", pv.reason));
    }

    let eligible = blocks.is_empty();
    out.push(CollectorItem {
        id: next_collector_id(next_id),
        collector: "package_caches".into(),
        kind: kind.into(),
        label: label.into(),
        path: Some(path),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: stats.total_bytes,
        idle_hours: Some(idle_hours),
        eligible,
        action: cfg.action,
        prune_op,
        block_reasons: blocks,
    });
    true
}

fn inspect_shipit_updaters(
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let caches_dir = crate::config::expand_tilde(&PathBuf::from("~/Library/Caches"));
    let Ok(entries) = std::fs::read_dir(&caches_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.ends_with(".ShipIt") || name.ends_with("-updater")) {
            continue;
        }
        let p = entry.path();
        if is_valid_shipit_dir(&p)
            && let Ok(meta) = std::fs::symlink_metadata(&p)
            && let Ok(stats) = measure_directory(&p, meta.dev())
            && stats.total_bytes >= min_bytes
        {
            let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
            let mut blocks = Vec::new();
            if idle_hours < cfg.idle_hours as f64 {
                blocks.push(format!(
                    "idle {:.1}h < required {}h",
                    idle_hours, cfg.idle_hours
                ));
            }
            let pv = proc_snap.check_path(&p);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {}", pv.reason));
            }
            let eligible = blocks.is_empty();
            out.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "package_caches".into(),
                kind: "app_updater_cache".into(),
                label: format!("App updater download cache ({})", name),
                path: Some(p.clone()),
                size_bytes: stats.total_bytes,
                reclaimable_bytes: stats.total_bytes,
                idle_hours: Some(idle_hours),
                eligible,
                action: cfg.action,
                prune_op: CollectorPruneOp::RemoveDirChecked {
                    path: p,
                    expected_dev: meta.dev(),
                },
                block_reasons: blocks,
            });
            count += 1;
        }
    }
    count
}

fn is_valid_shipit_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn inspect_report_only_cache_dir(
    raw_path: &str,
    kind: &str,
    label: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let path = crate::config::expand_tilde(&PathBuf::from(raw_path));
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(stats) = measure_directory(&path, meta.dev()) else {
        return false;
    };
    if stats.total_bytes < min_bytes {
        return false;
    }
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    out.push(CollectorItem {
        id: next_collector_id(next_id),
        collector: "package_caches".into(),
        kind: kind.into(),
        label: label.into(),
        path: Some(path),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec!["report-only cache/toolchain directory".into()],
    });
    true
}

/// Discover any other large (`>= min_bytes`) directories under `~/.cache/*` not covered
/// by named targets (e.g. `spice-ccache`, `fw4b-g1`, `bazel`, etc.) strictly report-only.
fn inspect_untracked_xdg_caches(
    min_bytes: u64,
    now: DateTime<Utc>,
    next_id: &mut usize,
    out: &mut Vec<CollectorItem>,
) -> usize {
    const NAMED_XDG_CACHES: &[&str] = &[
        "uv",
        "esphome",
        "go-build",
        "pip",
        "ms-playwright",
        "camoufox",
        "rattler",
        "torch",
        "huggingface",
        "codex-runtimes",
        "lima",
        "nix",
    ];
    let base = crate::config::expand_tilde(&PathBuf::from("~/.cache"));
    let Ok(entries) = std::fs::read_dir(&base) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || NAMED_XDG_CACHES.contains(&name.as_str()) {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let Ok(stats) = measure_directory(&p, meta.dev()) else {
            continue;
        };
        if stats.total_bytes < min_bytes {
            continue;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        out.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "package_caches".into(),
            kind: "xdg_cache_untracked".into(),
            label: format!(
                "Untracked ~/.cache/{} (report-only)",
                crate::fs::sanitize_basename(&p)
            ),
            path: Some(p),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec!["unclassified ~/.cache subdir (report-only)".into()],
        });
        count += 1;
    }
    count
}

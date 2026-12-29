use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::PackageCachesCollectorConfig;
use crate::detectors::process::{ProcessSnapshot, is_uv_cache_locked, is_uv_mutator_active};
use crate::detectors::{ActivityState, canonical_or_raw, paths_overlap};
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    CACHE_DIR_STABLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS,
    RADAR_DIR_CACHE_TTL_SECS, measure_directory_cached_with_delta,
};
use chrono::{DateTime, Utc};
use jwalk::rayon::prelude::*;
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
    collect_with_cache(cfg, now, proc_snap, None, next_id)
}

#[derive(Clone, Copy)]
struct DirCacheView<'a> {
    cache: Option<&'a DirSizeCache>,
    delta: Option<&'a FsChangeDelta>,
}

/// Inspect globally shared developer & AI tool caches in parallel across `cfg.targets`,
/// optionally reusing `DirSizeCache` for cold untouched cache directories while always
/// measuring active/warm caches live.
pub fn collect_with_cache(
    cfg: &PackageCachesCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_delta(cfg, now, proc_snap, dir_cache, None, next_id)
}

/// Same as `collect_with_cache`, also leveraging an optional kernel `FsChangeDelta`
/// (`FSEvents` / `fanotify`) to serve kernel-clean package cache dirs from SQLite in O(1).
pub fn collect_with_delta(
    cfg: &PackageCachesCollectorConfig,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_inner(
        cfg,
        None,
        now,
        proc_snap,
        DirCacheView {
            cache: dir_cache,
            delta,
        },
        None,
        next_id,
    )
}

/// Hermetic variant of `collect_with_cache` that expands `~/` targets relative to
/// `home_dir` (and skips host-global `/Volumes/...` paths) for deterministic testing.
pub fn collect_with_cache_in_home(
    cfg: &PackageCachesCollectorConfig,
    home_dir: &Path,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_inner(
        cfg,
        Some(home_dir),
        now,
        proc_snap,
        DirCacheView {
            cache: dir_cache,
            delta: None,
        },
        None,
        next_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_inner(
    cfg: &PackageCachesCollectorConfig,
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: DirCacheView<'_>,
    uv_mutator_override: Option<bool>,
    next_id: &mut usize,
) -> CollectorReport {
    let min_bytes = cfg.min_size_mib * 1024 * 1024;
    let uv_mutator_active = uv_mutator_override.unwrap_or_else(|| {
        if cfg.targets.iter().any(|t| t == "uv") {
            is_uv_mutator_active()
        } else {
            false
        }
    });

    let scan_target = |target: &String| -> (usize, Vec<CollectorItem>) {
        let mut local_items = Vec::new();
        let mut local_matched = 0usize;

        match target.as_str() {
            "uv" => {
                for p in ["~/.cache/uv", "/Volumes/Dev/caches/uv"] {
                    if inspect_cache_dir(
                        p,
                        home_override,
                        "uv_cache",
                        "uv Python package cache",
                        &["uv"],
                        CollectorPruneOp::UvCachePrune,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        uv_mutator_active,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "homebrew" => {
                if inspect_cache_dir(
                    "~/Library/Caches/Homebrew",
                    home_override,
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
                    dir_cache,
                    uv_mutator_active,
                    &mut local_items,
                ) {
                    local_matched += 1;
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
                        home_override,
                        "swiftpm_cache",
                        label,
                        &["swift", "swift-package", "swift-build", "xcodebuild"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "esphome" => {
                for p in ["~/Library/Caches/esphome", "~/.cache/esphome"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "esphome_cache",
                        "ESPHome build cache",
                        &["esphome", "platformio"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "go_build" => {
                for p in ["~/Library/Caches/go-build", "~/.cache/go-build"] {
                    if inspect_cache_dir(
                        p,
                        home_override,
                        "go_build_cache",
                        "Go build cache",
                        &["go", "compile", "link"],
                        CollectorPruneOp::GoCleanCache,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        uv_mutator_active,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "pnpm" => {
                for p in ["~/.pnpm-store", "~/Library/pnpm/store", "/Volumes/Dev/caches/pnpm"] {
                    if inspect_cache_dir(
                        p,
                        home_override,
                        "pnpm_store",
                        "pnpm content-addressable store",
                        &["pnpm", "node"],
                        CollectorPruneOp::PnpmStorePrune,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        uv_mutator_active,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "npm" => {
                for p in ["~/.npm/_cacache", "/Volumes/Dev/caches/npm/_cacache"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "npm_cache",
                        "npm HTTP cache (_cacache)",
                        &["npm", "npx"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "pip" => {
                for p in ["~/.cache/pip", "~/Library/Caches/pip"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "pip_cache",
                        "pip wheel/HTTP download cache",
                        &["pip", "pip3", "python", "python3"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "playwright" => {
                for p in ["~/Library/Caches/ms-playwright", "~/.cache/ms-playwright"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "playwright_browsers",
                        "Playwright browser cache",
                        &["playwright", "chrome", "chromium", "firefox", "webkit"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "camoufox" => {
                for p in ["~/Library/Caches/camoufox", "~/.cache/camoufox"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "camoufox_cache",
                        "Camoufox browser cache",
                        &["camoufox", "firefox"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "rattler" => {
                for p in ["~/Library/Caches/rattler", "~/.cache/rattler"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "rattler_cache",
                        "Rattler/Pixi package cache",
                        &["pixi", "rattler"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "torch" => {
                if inspect_removable_cache_dir(
                    "~/.cache/torch",
                    home_override,
                    "torch_cache",
                    "PyTorch inductor/hub cache",
                    &["python", "python3"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "huggingface" => {
                if inspect_removable_cache_dir(
                    "~/.cache/huggingface/hub",
                    home_override,
                    "huggingface_cache",
                    "HuggingFace Hub model cache",
                    &["python", "python3", "vllm", "mlx"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "codex_runtimes" => {
                if inspect_removable_cache_dir(
                    "~/.cache/codex-runtimes",
                    home_override,
                    "codex_runtimes_cache",
                    "Codex cached runtimes",
                    &["codex"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "codex_app_cache" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/com.openai.codex",
                    home_override,
                    "codex_app_cache",
                    "Codex app download/runtime cache",
                    &["codex", "Codex"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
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
                        home_override,
                        "claude_app_cache",
                        label,
                        &["Claude"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "lima_cache" => {
                for p in ["~/Library/Caches/lima", "~/.cache/lima"] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "lima_image_cache",
                        "Lima downloaded VM image cache",
                        &["limactl", "qemu-system-aarch64", "vz"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "spotify_cache" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/com.spotify.client",
                    home_override,
                    "spotify_cache",
                    "Spotify audio streaming cache",
                    &["Spotify"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "arc_cache" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/Arc",
                    home_override,
                    "browser_cache",
                    "Arc browser HTTP/media cache",
                    &["Arc"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "platformio" => {
                // Report-only: PlatformIO toolchains/packages can be large & slow to re-download.
                if inspect_report_only_cache_dir(
                    "~/.platformio",
                    home_override,
                    "platformio_toolchains",
                    "PlatformIO toolchains & caches (report-only)",
                    min_bytes,
                    now,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "xdg_cache_untracked" => {
                local_matched += inspect_untracked_xdg_caches(
                    home_override,
                    min_bytes.max(512 * 1024 * 1024),
                    now,
                    dir_cache,
                    &mut local_items,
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
                        home_override,
                        "cargo_registry_cache",
                        label,
                        &["cargo", "rustc", "rustup"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "shipit_updaters" => {
                local_matched += inspect_shipit_updaters(
                    home_override,
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                );
            }
            "rustup_cache" => {
                for (p, label) in [
                    ("~/.rustup/tmp", "Rustup temporary download staging"),
                    ("~/.rustup/downloads", "Rustup archive downloads cache"),
                ] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "rustup_cache",
                        label,
                        &["rustup", "rustc", "cargo"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
                if count_non_hidden_subdirs("~/.rustup/toolchains", home_override) >= 2
                    && inspect_report_only_cache_dir(
                        "~/.rustup/toolchains",
                        home_override,
                        "rustup_toolchains",
                        "Rustup installed toolchains (report-only; prune unused with `rustup toolchain list`)",
                        min_bytes,
                        now,
                        dir_cache,
                        &mut local_items,
                    )
                {
                    local_matched += 1;
                }
            }
            "gradle_maven" => {
                if inspect_removable_cache_dir(
                    "~/.gradle/caches",
                    home_override,
                    "gradle_cache",
                    "Gradle dependency & build cache",
                    &["java", "gradle", "mvn"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
                if inspect_report_only_cache_dir(
                    "~/.m2/repository",
                    home_override,
                    "maven_repository",
                    "Maven local repository cache (report-only)",
                    min_bytes,
                    now,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "conda_mamba" => {
                for (p, label) in [
                    ("~/.conda/pkgs", "Conda package cache (~/.conda/pkgs)"),
                    ("~/miniforge3/pkgs", "Miniforge3 package cache"),
                    ("~/miniconda3/pkgs", "Miniconda3 package cache"),
                    (
                        "~/.local/share/mamba/pkgs",
                        "Mamba/Micromamba package cache",
                    ),
                ] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "conda_pkgs_cache",
                        label,
                        &["conda", "mamba", "micromamba"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "bun_yarn_deno" => {
                for (p, kind, label) in [
                    (
                        "~/.bun/install/cache",
                        "bun_cache",
                        "Bun package install cache",
                    ),
                    (
                        "~/Library/Caches/Yarn",
                        "yarn_cache",
                        "Yarn package cache (macOS)",
                    ),
                    ("~/.cache/yarn", "yarn_cache", "Yarn package cache"),
                    (
                        "~/.cache/deno",
                        "deno_cache",
                        "Deno module & compile cache",
                    ),
                ] {
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        kind,
                        label,
                        &["bun", "yarn", "deno", "node"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    ) {
                        local_matched += 1;
                    }
                }
            }
            "cocoapods" => {
                if inspect_removable_cache_dir(
                    "~/Library/Caches/CocoaPods",
                    home_override,
                    "cocoapods_cache",
                    "CocoaPods spec & pod cache",
                    &["pod", "xcodebuild"],
                    cfg,
                    min_bytes,
                    now,
                    proc_snap,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "coredevice" => {
                if (cfg!(target_os = "macos") || home_override.is_some())
                    && inspect_removable_cache_dir(
                        "~/Library/Containers/com.apple.CoreDevice.CoreDeviceService/Data/Library/Caches",
                        home_override,
                        "coredevice_cache",
                        "Apple CoreDevice service cache",
                        &["CoreDeviceService", "Xcode", "devicectl"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    )
                {
                    local_matched += 1;
                }
            }
            "xcode_caches" => {
                if (cfg!(target_os = "macos") || home_override.is_some())
                    && inspect_removable_cache_dir(
                        "~/Library/Caches/com.apple.dt.Xcode",
                        home_override,
                        "xcode_caches",
                        "Xcode IDE cache (com.apple.dt.Xcode)",
                        &["Xcode", "xcodebuild", "swift-frontend"],
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    )
                {
                    local_matched += 1;
                }
            }
            "macos_library_caches_untracked" => {
                if cfg!(target_os = "macos") || home_override.is_some() {
                    local_matched += inspect_untracked_macos_library_caches(
                        home_override,
                        min_bytes.max(512 * 1024 * 1024),
                        now,
                        dir_cache,
                        &mut local_items,
                    );
                }
            }
            "homebrew_old_versions" => {
                if cfg!(target_os = "macos") || home_override.is_some() {
                    local_matched += inspect_homebrew_old_versions(
                        home_override,
                        cfg,
                        min_bytes,
                        now,
                        proc_snap,
                        dir_cache,
                        &mut local_items,
                    );
                }
            }
            _ => {}
        }

        (local_matched, local_items)
    };

    // Rayon's `par_iter().map(...).collect::<Vec<_>>()` strictly preserves `cfg.targets` order!
    let target_results: Vec<(usize, Vec<CollectorItem>)> = if cfg.targets.len() > 1 {
        cfg.targets.par_iter().map(scan_target).collect()
    } else {
        cfg.targets.iter().map(scan_target).collect()
    };

    let mut matched_targets = 0usize;
    let mut items = Vec::new();
    for (m, mut target_items) in target_results {
        matched_targets += m;
        for item in &mut target_items {
            item.id = next_collector_id(next_id);
        }
        items.extend(target_items);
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

fn resolve_cache_path(raw: &str, home_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(home) = home_override {
        if let Some(rest) = raw.strip_prefix("~/") {
            Some(home.join(rest))
        } else if raw == "~" {
            Some(home.to_path_buf())
        } else {
            // Hermetic home-override mode ignores host-global paths (e.g. /Volumes/Dev/caches/*).
            None
        }
    } else {
        Some(crate::config::expand_tilde(&PathBuf::from(raw)))
    }
}

/// Check `ProcessSnapshot` blocks for `CollectorPruneOp::UvCachePrune`:
/// - Always fail-closed if `!proc_snap.healthy`
/// - Blocks on overlapping tmux pane CWDs or container bind mounts
/// - Ignores open files inside `<cache_dir>/archive-v0/` (live read-only `uvx` MCP
///   servers that `uv cache prune --ci` preserves via hardlink/lock awareness),
///   while still blocking open files elsewhere inside `<cache_dir>`.
fn check_uv_cache_path_blocks(proc_snap: &ProcessSnapshot, path: &Path) -> Option<String> {
    if !proc_snap.healthy {
        return Some("os_process: process inspection unhealthy (fail-closed)".into());
    }
    let canon = canonical_or_raw(path);
    let archive_v0 = canon.join("archive-v0");

    for p in &proc_snap.tmux_paths {
        if p.starts_with(&canon) {
            return Some(format!("os_process: tmux pane CWD inside {}", p.display()));
        }
    }
    for m in &proc_snap.docker_mounts {
        if m != Path::new("/") && paths_overlap(&canon, m) {
            return Some(format!(
                "os_process: active container bind mount overlaps {}",
                m.display()
            ));
        }
    }

    #[cfg(target_os = "linux")]
    {
        for p in &proc_snap.proc_active_paths {
            if p.starts_with(&canon) && !p.starts_with(&archive_v0) {
                return Some(format!(
                    "os_process: Linux /proc CWD/FD open at {}",
                    p.display()
                ));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        for (p, comm) in &proc_snap.proc_path_comms {
            if p.starts_with(&canon) && !p.starts_with(&archive_v0) {
                return Some(format!(
                    "os_process: open file/CWD by {} at {}",
                    comm,
                    p.display()
                ));
            }
        }
    }

    let _ = archive_v0;
    None
}

#[allow(clippy::too_many_arguments)]
fn inspect_removable_cache_dir(
    raw_path: &str,
    home_override: Option<&Path>,
    kind: &str,
    label: &str,
    active_procs: &[&str],
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some(path) = resolve_cache_path(raw_path, home_override) else {
        return false;
    };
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
        home_override,
        kind,
        label,
        active_procs,
        op,
        cfg,
        min_bytes,
        now,
        proc_snap,
        dir_cache,
        false,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_cache_dir(
    raw_path: &str,
    home_override: Option<&Path>,
    kind: &str,
    label: &str,
    active_procs: &[&str],
    prune_op: CollectorPruneOp,
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: DirCacheView<'_>,
    uv_mutator_active: bool,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some(path) = resolve_cache_path(raw_path, home_override) else {
        return false;
    };
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(stats) = measure_directory_cached_with_delta(
        dir_cache.cache,
        &path,
        meta.dev(),
        now.timestamp(),
        CACHE_DIR_STABLE_SECS,
        DEFAULT_DIR_CACHE_TTL_SECS,
        dir_cache.delta,
    ) else {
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
    if matches!(prune_op, CollectorPruneOp::UvCachePrune) {
        if uv_mutator_active {
            blocks.push("active mutating uv process detected".into());
        }
        if is_uv_cache_locked(&path) {
            blocks.push(format!(
                "held uv cache flock at {}",
                path.join(".lock").display()
            ));
        }
        if idle_hours < required_idle as f64 {
            blocks.push(format!(
                "idle {:.1}h < required {}h",
                idle_hours, required_idle
            ));
        }
        if let Some(reason) = check_uv_cache_path_blocks(proc_snap, &path) {
            blocks.push(reason);
        }
    } else {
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
    }

    let eligible = blocks.is_empty();
    out.push(CollectorItem {
        id: String::new(),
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

#[allow(clippy::too_many_arguments)]
fn inspect_shipit_updaters(
    home_override: Option<&Path>,
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(caches_dir) = resolve_cache_path("~/Library/Caches", home_override) else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&caches_dir) else {
        return 0;
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".ShipIt") || name.ends_with("-updater") {
            let p = entry.path();
            if is_valid_shipit_dir(&p) {
                candidates.push((name, p));
            }
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let eval_one = |(name, p): &(String, PathBuf)| -> Option<CollectorItem> {
        let meta = std::fs::symlink_metadata(p).ok()?;
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            p,
            meta.dev(),
            now.timestamp(),
            CACHE_DIR_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        if stats.total_bytes < min_bytes {
            return None;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        let mut blocks = Vec::new();
        if idle_hours < cfg.idle_hours as f64 {
            blocks.push(format!(
                "idle {:.1}h < required {}h",
                idle_hours, cfg.idle_hours
            ));
        }
        let pv = proc_snap.check_path(p);
        if pv.state != ActivityState::Idle {
            blocks.push(format!("os_process: {}", pv.reason));
        }
        let eligible = blocks.is_empty();
        Some(CollectorItem {
            id: String::new(),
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
                path: p.clone(),
                expected_dev: meta.dev(),
            },
            block_reasons: blocks,
        })
    };

    let found: Vec<CollectorItem> = if candidates.len() > 1 {
        candidates.par_iter().filter_map(eval_one).collect()
    } else {
        candidates.iter().filter_map(eval_one).collect()
    };
    let count = found.len();
    out.extend(found);
    count
}

fn is_valid_shipit_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn inspect_report_only_cache_dir(
    raw_path: &str,
    home_override: Option<&Path>,
    kind: &str,
    label: &str,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some(path) = resolve_cache_path(raw_path, home_override) else {
        return false;
    };
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(stats) = measure_directory_cached_with_delta(
        dir_cache.cache,
        &path,
        meta.dev(),
        now.timestamp(),
        RADAR_DIR_CACHE_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        dir_cache.delta,
    ) else {
        return false;
    };
    if stats.total_bytes < min_bytes {
        return false;
    }
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    out.push(CollectorItem {
        id: String::new(),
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
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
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
        "yarn",
        "deno",
    ];
    let Some(base) = resolve_cache_path("~/.cache", home_override) else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&base) else {
        return 0;
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || NAMED_XDG_CACHES.contains(&name.as_str()) {
            continue;
        }
        let p = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            candidates.push(p);
        }
    }
    candidates.sort();

    let eval_one = |p: &PathBuf| -> Option<CollectorItem> {
        let meta = std::fs::symlink_metadata(p).ok()?;
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            p,
            meta.dev(),
            now.timestamp(),
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        if stats.total_bytes < min_bytes {
            return None;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        Some(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "xdg_cache_untracked".into(),
            label: format!(
                "Untracked ~/.cache/{} (report-only)",
                crate::fs::sanitize_basename(p)
            ),
            path: Some(p.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec!["unclassified ~/.cache subdir (report-only)".into()],
        })
    };

    let found: Vec<CollectorItem> = if candidates.len() > 1 {
        candidates.par_iter().filter_map(eval_one).collect()
    } else {
        candidates.iter().filter_map(eval_one).collect()
    };
    let count = found.len();
    out.extend(found);
    count
}

fn count_non_hidden_subdirs(raw_path: &str, home_override: Option<&Path>) -> usize {
    let Some(base) = resolve_cache_path(raw_path, home_override) else {
        return 0;
    };
    let Ok(meta) = std::fs::symlink_metadata(&base) else {
        return 0;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(&base) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                return false;
            }
            std::fs::symlink_metadata(entry.path())
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
        })
        .count()
}

/// macOS-only: discover large (`>= min_bytes`) subdirectories under `~/Library/Caches/*`
/// not already covered by named targets or sensitive Apple system daemons, strictly report-only.
fn inspect_untracked_macos_library_caches(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    const NAMED_MACOS_LIBRARY_CACHES: &[&str] = &[
        "Homebrew",
        "org.swift.swiftpm",
        "swiftpm-testing-helper",
        "esphome",
        "go-build",
        "pip",
        "ms-playwright",
        "camoufox",
        "rattler",
        "com.openai.codex",
        "lima",
        "com.spotify.client",
        "Arc",
        "Yarn",
        "CocoaPods",
        "com.apple.dt.Xcode",
    ];
    const APPLE_SYSTEM_DAEMON_CACHES: &[&str] = &[
        "CloudKit",
        "GeoServices",
        "PassKit",
        "com.apple.bird",
        "com.apple.nsurlsessiond",
        "com.apple.Safari",
        "com.apple.iCloudHelper",
        "FamilyCircle",
        "com.apple.helpd",
    ];

    let Some(base) = resolve_cache_path("~/Library/Caches", home_override) else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&base) else {
        return 0;
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.')
            || name.ends_with(".ShipIt")
            || name.ends_with("-updater")
            || NAMED_MACOS_LIBRARY_CACHES.contains(&name.as_str())
            || APPLE_SYSTEM_DAEMON_CACHES.contains(&name.as_str())
        {
            continue;
        }
        let p = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            candidates.push(p);
        }
    }
    candidates.sort();

    let eval_one = |p: &PathBuf| -> Option<CollectorItem> {
        let meta = std::fs::symlink_metadata(p).ok()?;
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            p,
            meta.dev(),
            now.timestamp(),
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        if stats.total_bytes < min_bytes {
            return None;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        Some(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "macos_library_cache_untracked".into(),
            label: format!(
                "Untracked ~/Library/Caches/{} (report-only)",
                crate::fs::sanitize_basename(p)
            ),
            path: Some(p.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec!["unclassified ~/Library/Caches subdir (report-only)".into()],
        })
    };

    let found: Vec<CollectorItem> = if candidates.len() > 1 {
        candidates.par_iter().filter_map(eval_one).collect()
    } else {
        candidates.iter().filter_map(eval_one).collect()
    };
    let count = found.len();
    out.extend(found);
    count
}

/// macOS-only: inspect Homebrew Cellar directories directly via `read_dir` (zero subprocess!)
/// to measure superseded formula versions when a formula has >= 2 installed versions.
#[allow(clippy::too_many_arguments)]
fn inspect_homebrew_old_versions(
    home_override: Option<&Path>,
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let cellar_roots: [PathBuf; 2] = if let Some(home) = home_override {
        [
            home.join("opt/homebrew/Cellar"),
            home.join("usr/local/Cellar"),
        ]
    } else {
        [
            PathBuf::from("/opt/homebrew/Cellar"),
            PathBuf::from("/usr/local/Cellar"),
        ]
    };

    let mut superseded_dirs: Vec<(PathBuf, u64)> = Vec::new();
    let mut formula_count = 0usize;
    let mut primary_cellar: Option<PathBuf> = None;

    for cellar in cellar_roots {
        let Ok(cmeta) = std::fs::symlink_metadata(&cellar) else {
            continue;
        };
        if !cmeta.is_dir() || cmeta.file_type().is_symlink() {
            continue;
        }
        let Ok(formulae) = std::fs::read_dir(&cellar) else {
            continue;
        };
        for formula_entry in formulae.flatten() {
            let fname = formula_entry.file_name();
            if fname.to_string_lossy().starts_with('.') {
                continue;
            }
            let formula_path = formula_entry.path();
            let Ok(fmeta) = std::fs::symlink_metadata(&formula_path) else {
                continue;
            };
            if !fmeta.is_dir() || fmeta.file_type().is_symlink() {
                continue;
            }
            let Ok(ver_entries) = std::fs::read_dir(&formula_path) else {
                continue;
            };
            let mut versions: Vec<(i64, PathBuf, u64)> = Vec::new();
            for ver_entry in ver_entries.flatten() {
                let vname = ver_entry.file_name();
                if vname.to_string_lossy().starts_with('.') {
                    continue;
                }
                let ver_path = ver_entry.path();
                if let Ok(vmeta) = std::fs::symlink_metadata(&ver_path)
                    && vmeta.is_dir()
                    && !vmeta.file_type().is_symlink()
                {
                    versions.push((vmeta.mtime(), ver_path, vmeta.dev()));
                }
            }
            if versions.len() < 2 {
                continue;
            }
            versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            formula_count += 1;
            if primary_cellar.is_none() {
                primary_cellar = Some(cellar.clone());
            }
            for (_, old_path, old_dev) in versions.into_iter().skip(1) {
                superseded_dirs.push((old_path, old_dev));
            }
        }
    }

    if superseded_dirs.is_empty() {
        return 0;
    }

    let measure_one = |(path, dev): &(PathBuf, u64)| -> Option<(u64, i64)> {
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            path,
            *dev,
            now.timestamp(),
            CACHE_DIR_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        Some((stats.total_bytes, stats.newest_mtime_secs))
    };

    let measured: Vec<(u64, i64)> = if superseded_dirs.len() > 1 {
        superseded_dirs.par_iter().filter_map(measure_one).collect()
    } else {
        superseded_dirs.iter().filter_map(measure_one).collect()
    };

    let total_bytes: u64 = measured.iter().map(|(b, _)| *b).sum();
    if total_bytes < min_bytes {
        return 0;
    }

    let newest_mtime = measured
        .iter()
        .map(|(_, m)| *m)
        .max()
        .unwrap_or_else(|| now.timestamp());
    let idle_hours = ((now.timestamp() - newest_mtime).max(0) as f64) / 3600.0;

    let mut blocks = Vec::new();
    if proc_snap.any_process_named(&["brew"]) {
        blocks.push(format!("active tool process ({:?}) detected", ["brew"]));
    }
    if idle_hours < cfg.native_prune_cooldown_hours as f64 {
        blocks.push(format!(
            "idle {:.1}h < required {}h",
            idle_hours, cfg.native_prune_cooldown_hours
        ));
    }
    if !proc_snap.healthy {
        blocks.push("os_process: process inspection unhealthy (fail-closed)".into());
    } else {
        for (old_path, _) in &superseded_dirs {
            let pv = proc_snap.check_path(old_path);
            if pv.state != ActivityState::Idle {
                blocks.push(format!("os_process: {}", pv.reason));
                break;
            }
        }
    }

    let eligible = blocks.is_empty();
    out.push(CollectorItem {
        id: String::new(),
        collector: "package_caches".into(),
        kind: "homebrew_superseded_cellar".into(),
        label: format!(
            "Homebrew superseded Cellar versions ({} old version(s) across {} formula(e))",
            superseded_dirs.len(),
            formula_count
        ),
        path: primary_cellar,
        size_bytes: total_bytes,
        reclaimable_bytes: total_bytes,
        idle_hours: Some(idle_hours),
        eligible,
        action: cfg.action,
        prune_op: CollectorPruneOp::BrewCleanup { prune_days: 1 },
        block_reasons: blocks,
    });
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CollectorAction;
    use std::collections::HashSet;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn uv_prune_allows_uvx_archive_v0_open_fd_but_blocks_mutator_and_flock() {
        let tmp = tempfile::TempDir::new().unwrap();
        let uv_cache = tmp.path().join(".cache/uv");
        let archive_dir = uv_cache.join("archive-v0/mcp_hash/bin");
        let wheels_dir = uv_cache.join("wheels-v3");
        std::fs::create_dir_all(&archive_dir).unwrap();
        std::fs::create_dir_all(&wheels_dir).unwrap();
        std::fs::write(archive_dir.join("server.py"), vec![1u8; 2 * 1024 * 1024]).unwrap();

        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["uv".into()],
        };
        let cold_now = Utc::now() + chrono::Duration::hours(5);

        // Simulate a long-lived `uvx` MCP server: `"uv"` in running_comms AND open FD inside archive-v0!
        let mut proc_snap = ProcessSnapshot {
            healthy: true,
            detail: "synthetic uvx mcp".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: vec![canonical_or_raw(&archive_dir).join("server.py")],
            proc_path_comms: vec![(
                canonical_or_raw(&archive_dir).join("server.py"),
                "python3".into(),
            )],
            running_comms: HashSet::from(["uv".to_string()]),
        };

        let empty_cache = DirCacheView {
            cache: None,
            delta: None,
        };

        // 1. With uv_mutator_override = Some(false): eligible despite "uv" in running_comms & archive-v0 FD!
        let mut next_id = 1;
        let rep = collect_inner(
            &cfg,
            Some(tmp.path()),
            cold_now,
            &proc_snap,
            empty_cache,
            Some(false),
            &mut next_id,
        );
        assert_eq!(rep.items.len(), 1);
        assert!(
            rep.items[0].eligible,
            "uv cache prune should ignore archive-v0 uvx FD, got blocks: {:?}",
            rep.items[0].block_reasons
        );

        // 2. With uv_mutator_override = Some(true): MUST block!
        let mut next_id = 1;
        let rep_mut = collect_inner(
            &cfg,
            Some(tmp.path()),
            cold_now,
            &proc_snap,
            empty_cache,
            Some(true),
            &mut next_id,
        );
        assert!(!rep_mut.items[0].eligible);
        assert!(
            rep_mut.items[0]
                .block_reasons
                .iter()
                .any(|b| b.contains("mutating uv"))
        );

        // 3. With held flock on .lock: MUST block even when uv_mutator_override = Some(false)!
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(uv_cache.join(".lock"))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let mut next_id = 1;
        let rep_lock = collect_inner(
            &cfg,
            Some(tmp.path()),
            cold_now,
            &proc_snap,
            empty_cache,
            Some(false),
            &mut next_id,
        );
        assert!(!rep_lock.items[0].eligible);
        assert!(
            rep_lock.items[0]
                .block_reasons
                .iter()
                .any(|b| b.contains("flock"))
        );
        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }

        // 4. Open FD OUTSIDE archive-v0 (e.g. wheels-v3) MUST STILL block!
        let wheel_file = canonical_or_raw(&wheels_dir).join("pkg.whl");
        proc_snap.proc_active_paths.push(wheel_file.clone());
        proc_snap
            .proc_path_comms
            .push((wheel_file, "uv".into()));
        let mut next_id = 1;
        let rep_wheel = collect_inner(
            &cfg,
            Some(tmp.path()),
            cold_now,
            &proc_snap,
            empty_cache,
            Some(false),
            &mut next_id,
        );
        assert!(!rep_wheel.items[0].eligible);
        assert!(
            rep_wheel.items[0]
                .block_reasons
                .iter()
                .any(|b| b.contains("os_process"))
        );
    }

    fn idle_proc_snap() -> ProcessSnapshot {
        ProcessSnapshot {
            healthy: true,
            detail: "synthetic idle".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        }
    }

    fn set_mtime_secs(path: &Path, secs: i64) {
        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let tv = [
            libc::timeval {
                tv_sec: secs as libc::time_t,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: secs as libc::time_t,
                tv_usec: 0,
            },
        ];
        assert_eq!(unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) }, 0);
    }

    #[test]
    fn rustup_cache_surfaces_removable_tmp_downloads_and_multi_toolchains_report_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        let rustup_tmp = home.join(".rustup/tmp");
        let rustup_dl = home.join(".rustup/downloads");
        let tc1 = home.join(".rustup/toolchains/stable-aarch64-apple-darwin");
        std::fs::create_dir_all(&rustup_tmp).unwrap();
        std::fs::create_dir_all(&rustup_dl).unwrap();
        std::fs::create_dir_all(&tc1).unwrap();
        std::fs::write(rustup_tmp.join("part.tar.xz"), vec![1u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(rustup_dl.join("rust.tar.xz"), vec![2u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(tc1.join("rustc"), vec![3u8; 2 * 1024 * 1024]).unwrap();

        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 24,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["rustup_cache".into()],
        };
        let cold_now = Utc::now() + chrono::Duration::hours(48);

        // With only 1 toolchain, toolchains MUST NOT be emitted.
        let mut next_id = 1;
        let rep1 = collect_with_cache_in_home(&cfg, home, cold_now, &idle_proc_snap(), None, &mut next_id);
        assert_eq!(rep1.items.len(), 2);
        assert!(rep1.items.iter().all(|i| i.kind == "rustup_cache" && i.eligible));

        // Add a second toolchain -> ~/.rustup/toolchains MUST now be emitted strictly report-only!
        let tc2 = home.join(".rustup/toolchains/nightly-aarch64-apple-darwin");
        std::fs::create_dir_all(&tc2).unwrap();
        std::fs::write(tc2.join("rustc"), vec![4u8; 2 * 1024 * 1024]).unwrap();

        let mut next_id = 1;
        let rep2 = collect_with_cache_in_home(&cfg, home, cold_now, &idle_proc_snap(), None, &mut next_id);
        assert_eq!(rep2.items.len(), 3);
        let tc_item = rep2
            .items
            .iter()
            .find(|i| i.kind == "rustup_toolchains")
            .expect("expected rustup_toolchains item when >= 2 toolchains");
        assert!(!tc_item.eligible);
        assert_eq!(tc_item.action, CollectorAction::Report);
        assert!(matches!(tc_item.prune_op, CollectorPruneOp::None));
        assert!(tc_item.label.contains("rustup toolchain list"));

        // Active `cargo` process blocks removable tmp/downloads!
        let mut busy = idle_proc_snap();
        busy.running_comms.insert("cargo".into());
        let mut next_id = 1;
        let rep_busy = collect_with_cache_in_home(&cfg, home, cold_now, &busy, None, &mut next_id);
        for item in rep_busy.items.iter().filter(|i| i.kind == "rustup_cache") {
            assert!(!item.eligible);
            assert!(item.block_reasons.iter().any(|r| r.contains("active tool")));
        }
    }

    #[test]
    fn bun_yarn_deno_caches_respect_process_and_idle_gates() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        for rel in [
            ".bun/install/cache/pkg.tgz",
            "Library/Caches/Yarn/v6/pkg.tgz",
            ".cache/yarn/v6/pkg.tgz",
            ".cache/deno/deps/mod.js",
        ] {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, vec![7u8; 2 * 1024 * 1024]).unwrap();
        }

        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 24,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["bun_yarn_deno".into()],
        };
        let cold_now = Utc::now() + chrono::Duration::hours(48);

        let mut next_id = 1;
        let rep = collect_with_cache_in_home(&cfg, home, cold_now, &idle_proc_snap(), None, &mut next_id);
        assert_eq!(rep.items.len(), 4);
        assert!(rep.items.iter().all(|i| i.eligible));
        assert!(rep.items.iter().all(|i| matches!(i.prune_op, CollectorPruneOp::RemoveDirChecked { .. })));

        let mut busy = idle_proc_snap();
        busy.running_comms.insert("deno".into());
        let mut next_id = 1;
        let rep_busy = collect_with_cache_in_home(&cfg, home, cold_now, &busy, None, &mut next_id);
        assert_eq!(rep_busy.items.len(), 4);
        assert!(rep_busy.items.iter().all(|i| !i.eligible));
    }

    #[test]
    fn macos_library_caches_untracked_excludes_named_and_apple_daemons() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let lib_caches = home.join("Library/Caches");

        let make_sparse_cache = |dir_name: &str, mib: u64| {
            let dir = lib_caches.join(dir_name);
            std::fs::create_dir_all(&dir).unwrap();
            let f = std::fs::File::create(dir.join("blob.bin")).unwrap();
            f.set_len(mib * 1024 * 1024).unwrap();
        };

        // Named targets, ShipIt/updater, and sensitive Apple system daemons MUST be skipped.
        make_sparse_cache("Homebrew", 600);
        make_sparse_cache("Yarn", 600);
        make_sparse_cache("CocoaPods", 600);
        make_sparse_cache("com.apple.dt.Xcode", 600);
        make_sparse_cache("com.example.App.ShipIt", 600);
        make_sparse_cache("foo-updater", 600);
        make_sparse_cache("CloudKit", 600);
        make_sparse_cache("com.apple.bird", 600);
        make_sparse_cache("com.apple.Safari", 600);
        // Below 512 MiB floor MUST be skipped even when cfg.min_size_mib = 1.
        make_sparse_cache("com.example.SmallApp", 100);
        // Large untracked app cache >= 512 MiB MUST be emitted strictly report-only!
        make_sparse_cache("com.jetbrains.IntelliJ", 600);

        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 24,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["macos_library_caches_untracked".into()],
        };
        let mut next_id = 1;
        let rep = collect_with_cache_in_home(
            &cfg,
            home,
            Utc::now() + chrono::Duration::hours(48),
            &idle_proc_snap(),
            None,
            &mut next_id,
        );
        assert_eq!(rep.items.len(), 1);
        let item = &rep.items[0];
        assert_eq!(item.kind, "macos_library_cache_untracked");
        assert!(item.label.contains("com.jetbrains.IntelliJ"));
        assert!(!item.eligible);
        assert_eq!(item.action, CollectorAction::Report);
        assert!(matches!(item.prune_op, CollectorPruneOp::None));
        assert_eq!(item.reclaimable_bytes, 0);
    }

    #[test]
    fn homebrew_old_versions_measures_only_superseded_versions_and_blocks_on_brew() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let cellar = home.join("opt/homebrew/Cellar");

        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(30)).timestamp();
        let mid_ts = (now - chrono::Duration::days(10)).timestamp();
        let new_ts = (now - chrono::Duration::hours(2)).timestamp();

        // Single-version formula -> MUST NOT contribute.
        let single = cellar.join("ripgrep/14.1.0");
        std::fs::create_dir_all(&single).unwrap();
        std::fs::write(single.join("rg"), vec![1u8; 5 * 1024 * 1024]).unwrap();
        set_mtime_secs(&single, old_ts);

        // Multi-version formula -> keep newest (3.12.5, 4 MiB), count old (3.12.1, 2 MiB) + mid (3.12.3, 3 MiB) = 5 MiB!
        let py_old = cellar.join("python@3.12/3.12.1");
        let py_mid = cellar.join("python@3.12/3.12.3");
        let py_new = cellar.join("python@3.12/3.12.5");
        for (dir, mb, ts) in [
            (&py_old, 2usize, old_ts),
            (&py_mid, 3usize, mid_ts),
            (&py_new, 4usize, new_ts),
        ] {
            std::fs::create_dir_all(dir).unwrap();
            let bin = dir.join("python3");
            std::fs::write(&bin, vec![2u8; mb * 1024 * 1024]).unwrap();
            set_mtime_secs(&bin, ts);
            set_mtime_secs(dir, ts);
        }

        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["homebrew_old_versions".into()],
        };

        let mut next_id = 1;
        let rep = collect_with_cache_in_home(&cfg, home, now, &idle_proc_snap(), None, &mut next_id);
        assert_eq!(rep.items.len(), 1);
        let item = &rep.items[0];
        assert_eq!(item.kind, "homebrew_superseded_cellar");
        assert!(matches!(
            item.prune_op,
            CollectorPruneOp::BrewCleanup { prune_days: 1 }
        ));
        // Only the two older versions (2 MiB + 3 MiB = 5 MiB) are counted, NOT newest (4 MiB) or ripgrep (5 MiB)!
        assert_eq!(item.size_bytes, 5 * 1024 * 1024);
        assert!(item.eligible, "expected eligible, got {:?}", item.block_reasons);

        // Active `brew` process MUST block!
        let mut busy_brew = idle_proc_snap();
        busy_brew.running_comms.insert("brew".into());
        let mut next_id = 1;
        let rep_busy = collect_with_cache_in_home(&cfg, home, now, &busy_brew, None, &mut next_id);
        assert_eq!(rep_busy.items.len(), 1);
        assert!(!rep_busy.items[0].eligible);
        assert!(
            rep_busy.items[0]
                .block_reasons
                .iter()
                .any(|r| r.contains("brew"))
        );
    }
}

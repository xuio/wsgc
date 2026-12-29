use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::PackageCachesCollectorConfig;
use crate::detectors::process::{ProcessSnapshot, is_uv_cache_locked, is_uv_mutator_active};
use crate::detectors::{ActivityState, canonical_or_raw, paths_overlap};
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    CACHE_DIR_STABLE_SECS, DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS,
    RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path, measure_directory_cached_with_delta,
    sanitize_basename,
};
use chrono::{DateTime, Utc};
use jwalk::rayon::prelude::*;
use std::collections::HashSet;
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

    let scan_target = |target: &String| -> (usize, Vec<CollectorItem>, Vec<PathBuf>) {
        let mut local_items = Vec::new();
        let mut local_matched = 0usize;
        let mut local_visited = Vec::new();

        let mut record_visited = |raw: &str| {
            if let Some(p) = resolve_cache_path(raw, home_override) {
                local_visited.push(p);
            }
        };

        match target.as_str() {
            "uv" => {
                for p in ["~/.cache/uv", "/Volumes/Dev/caches/uv"] {
                    record_visited(p);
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
                record_visited("~/Library/Caches/Homebrew");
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
                    record_visited(p);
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
                    record_visited(p);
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
                    record_visited(p);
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
                    record_visited(p);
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
                    record_visited(p);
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
                    record_visited(p);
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
                    record_visited(p);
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
            "puppeteer" => {
                record_visited("~/.cache/puppeteer");
                if inspect_removable_cache_dir(
                    "~/.cache/puppeteer",
                    home_override,
                    "puppeteer_cache",
                    "Puppeteer browser cache",
                    &["node", "chrome", "chromium"],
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
            "cypress" => {
                for p in ["~/.cache/Cypress", "~/Library/Caches/Cypress"] {
                    record_visited(p);
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "cypress_cache",
                        "Cypress binary cache",
                        &["Cypress", "cypress", "node"],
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
            "electron" => {
                for p in ["~/.cache/electron", "~/Library/Caches/electron"] {
                    record_visited(p);
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "electron_cache",
                        "Electron binary download cache",
                        &["Electron", "electron", "node"],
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
                    record_visited(p);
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
                    record_visited(p);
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
                record_visited("~/.cache/torch");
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
                record_visited("~/.cache/huggingface");
                if inspect_removable_cache_dir(
                    "~/.cache/huggingface",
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
            "ollama" => {
                record_visited("~/.ollama/models");
                if inspect_report_only_cache_dir(
                    "~/.ollama/models",
                    home_override,
                    "ollama_models",
                    "Ollama local LLM models (report-only)",
                    min_bytes,
                    now,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "lm_studio" => {
                record_visited("~/.cache/lm-studio");
                if inspect_report_only_cache_dir(
                    "~/.cache/lm-studio",
                    home_override,
                    "lm_studio_models",
                    "LM Studio cached models (report-only)",
                    min_bytes,
                    now,
                    dir_cache,
                    &mut local_items,
                ) {
                    local_matched += 1;
                }
            }
            "whisper" => {
                record_visited("~/.cache/whisper");
                if inspect_removable_cache_dir(
                    "~/.cache/whisper",
                    home_override,
                    "whisper_cache",
                    "Whisper speech model cache",
                    &["whisper", "python", "python3"],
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
            "vllm" => {
                record_visited("~/.cache/vllm");
                if inspect_removable_cache_dir(
                    "~/.cache/vllm",
                    home_override,
                    "vllm_cache",
                    "vLLM compile/kernel cache",
                    &["vllm", "python", "python3"],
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
            "keras" => {
                record_visited("~/.cache/keras");
                if inspect_removable_cache_dir(
                    "~/.cache/keras",
                    home_override,
                    "keras_cache",
                    "Keras model/dataset cache",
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
            "wandb" => {
                record_visited("~/.cache/wandb");
                if inspect_removable_cache_dir(
                    "~/.cache/wandb",
                    home_override,
                    "wandb_cache",
                    "Weights & Biases artifact cache",
                    &["wandb", "python", "python3"],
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
                record_visited("~/.cache/codex-runtimes");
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
                record_visited("~/Library/Caches/com.openai.codex");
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
                    record_visited(p);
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
                    record_visited(p);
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
                record_visited("~/Library/Caches/com.spotify.client");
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
                record_visited("~/Library/Caches/Arc");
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
                record_visited("~/.platformio");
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
                    record_visited(p);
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
                    record_visited(p);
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
                let has_rustup_default = parse_rustup_default_toolchain(home_override).is_some();
                let old_toolchains_disabled = cfg.targets.iter().any(|t| t == "!old_toolchains");
                if (!has_rustup_default || old_toolchains_disabled)
                    && count_non_hidden_subdirs("~/.rustup/toolchains", home_override) >= 2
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
                record_visited("~/.gradle/caches");
                record_visited("~/.m2/repository");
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
                    record_visited(p);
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
                    record_visited(p);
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
                record_visited("~/Library/Caches/CocoaPods");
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
                record_visited("~/Library/Containers/com.apple.CoreDevice.CoreDeviceService/Data/Library/Caches");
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
                record_visited("~/Library/Caches/com.apple.dt.Xcode");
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
            "jetbrains" => {
                for p in ["~/Library/Caches/JetBrains", "~/.cache/JetBrains"] {
                    record_visited(p);
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "jetbrains_cache",
                        "JetBrains IDE caches",
                        &[
                            "idea", "clion", "pycharm", "goland", "webstorm", "rustrover",
                            "rider",
                        ],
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
            "nix_cache" => {
                record_visited("~/.cache/nix");
                if inspect_removable_cache_dir(
                    "~/.cache/nix",
                    home_override,
                    "nix_user_cache",
                    "Nix user evaluation/tarball cache",
                    &["nix", "nix-build", "nix-shell", "nix-daemon"],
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
            "bazel" => {
                record_visited("~/.cache/bazel");
                if inspect_removable_cache_dir(
                    "~/.cache/bazel",
                    home_override,
                    "bazel_cache",
                    "Bazel build & repository cache",
                    &["bazel", "java"],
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
            "ccache" => {
                record_visited("~/.cache/ccache");
                if inspect_removable_cache_dir(
                    "~/.cache/ccache",
                    home_override,
                    "ccache_cache",
                    "ccache C/C++ compiler cache",
                    &["ccache", "gcc", "g++", "clang", "clang++"],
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
            "pre_commit" => {
                record_visited("~/.cache/pre-commit");
                if inspect_removable_cache_dir(
                    "~/.cache/pre-commit",
                    home_override,
                    "pre_commit_cache",
                    "pre-commit hook environment cache",
                    &["pre-commit", "git"],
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
            "zig" => {
                record_visited("~/.cache/zig");
                if inspect_removable_cache_dir(
                    "~/.cache/zig",
                    home_override,
                    "zig_cache",
                    "Zig global build cache",
                    &["zig"],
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
            "typescript" => {
                for p in ["~/.cache/typescript", "~/Library/Caches/typescript"] {
                    record_visited(p);
                    if inspect_removable_cache_dir(
                        p,
                        home_override,
                        "typescript_cache",
                        "TypeScript automatic type acquisition cache",
                        &["node", "tsc", "tsserver"],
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
            "spice_ccache" => {
                record_visited("~/.cache/spice-ccache");
                if inspect_removable_cache_dir(
                    "~/.cache/spice-ccache",
                    home_override,
                    "spice_ccache",
                    "FastSpice ccache compiler cache",
                    &["ccache", "gcc", "g++", "clang", "clang++"],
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
            "docker_installer" => {
                record_visited("~/Library/Application Support/com.docker.install/in_progress");
                if (cfg!(target_os = "macos") || home_override.is_some())
                    && inspect_abandoned_docker_installer(
                        home_override,
                        min_bytes,
                        now,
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

        for item in &local_items {
            if let Some(ref p) = item.path {
                local_visited.push(p.clone());
            }
        }

        (local_matched, local_items, local_visited)
    };

    // Rayon's `par_iter().map(...).collect::<Vec<_>>()` strictly preserves `cfg.targets` order!
    let target_results: Vec<(usize, Vec<CollectorItem>, Vec<PathBuf>)> = if cfg.targets.len() > 1 {
        cfg.targets.par_iter().map(scan_target).collect()
    } else {
        cfg.targets.iter().map(scan_target).collect()
    };

    let mut matched_targets = 0usize;
    let mut items = Vec::new();
    let mut visited_paths: HashSet<PathBuf> = HashSet::new();
    let mut emitted_paths: HashSet<PathBuf> = HashSet::new();
    for (m, target_items, visited) in target_results {
        let mut added = 0usize;
        for item in target_items {
            if let Some(ref p) = item.path
                && !emitted_paths.insert(p.clone())
            {
                continue;
            }
            items.push(item);
            added += 1;
        }
        matched_targets += added.min(m);
        visited_paths.extend(visited);
    }

    // Automatic discovery passes (enabled by default even when `policy.toml` specifies an
    // explicit legacy `targets = [...]` list; opt out via `"!unlisted_caches"`,
    // `"!oversized_local_state"`, or `"!old_toolchains"` in `targets`).
    let scan_unlisted = !cfg.targets.iter().any(|t| t == "!unlisted_caches");
    let scan_local_state = !cfg.targets.iter().any(|t| t == "!oversized_local_state");
    let scan_old_toolchains = !cfg.targets.iter().any(|t| t == "!old_toolchains");

    if scan_unlisted {
        // Abandoned Docker installer staging (catches multi-GiB stalled updates automatically).
        if (cfg!(target_os = "macos") || home_override.is_some())
            && !cfg.targets.iter().any(|t| t == "docker_installer")
            && inspect_abandoned_docker_installer(
                home_override,
                min_bytes,
                now,
                dir_cache,
                &mut items,
            )
        {
            matched_targets += 1;
        }

        // Generic catch-all scanner for unlisted ~/.cache/* and ~/Library/Caches/* dirs.
        matched_targets += inspect_unlisted_caches(
            home_override,
            &visited_paths,
            cfg,
            min_bytes,
            now,
            proc_snap,
            dir_cache,
            &mut items,
        );
    }

    if scan_local_state {
        matched_targets += inspect_oversized_local_state(
            home_override,
            min_bytes.max(512 * 1024 * 1024),
            now,
            dir_cache,
            &mut items,
        );
    }

    if scan_old_toolchains {
        let already_reported_rustup_parent = items.iter().any(|i| i.kind == "rustup_toolchains");
        matched_targets += inspect_old_rustup_toolchains(
            home_override,
            already_reported_rustup_parent,
            cfg,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );

        let already_ran_homebrew_old = cfg.targets.iter().any(|t| t == "homebrew_old_versions");
        if !already_ran_homebrew_old && (cfg!(target_os = "macos") || home_override.is_some()) {
            matched_targets += inspect_homebrew_old_versions_report_only(
                home_override,
                min_bytes,
                now,
                dir_cache,
                &mut items,
            );
        }
    }

    for item in &mut items {
        item.id = next_collector_id(next_id);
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
        "puppeteer",
        "Cypress",
        "electron",
        "camoufox",
        "rattler",
        "torch",
        "huggingface",
        "lm-studio",
        "whisper",
        "vllm",
        "keras",
        "wandb",
        "codex-runtimes",
        "lima",
        "nix",
        "yarn",
        "deno",
        "JetBrains",
        "bazel",
        "ccache",
        "pre-commit",
        "zig",
        "typescript",
        "spice-ccache",
        "wsgc",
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
        if p.join("CACHEDIR.TAG").is_file() {
            // Let `inspect_unlisted_caches` classify `CACHEDIR.TAG` caches with idle/process eligibility.
            continue;
        }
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
        "Cypress",
        "electron",
        "camoufox",
        "rattler",
        "com.openai.codex",
        "lima",
        "com.spotify.client",
        "Arc",
        "Yarn",
        "CocoaPods",
        "com.apple.dt.Xcode",
        "JetBrains",
        "typescript",
        "wsgc",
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

/// Inspect abandoned Docker installer staging (`~/Library/Application Support/com.docker.install/in_progress`)
/// strictly report-only, delta-cached.
fn inspect_abandoned_docker_installer(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some(path) = resolve_cache_path(
        "~/Library/Application Support/com.docker.install/in_progress",
        home_override,
    ) else {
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
        kind: "abandoned_installer_staging".into(),
        label: "Abandoned Docker installer staging (com.docker.install/in_progress) (report-only)"
            .into(),
        path: Some(path),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: abandoned Docker Desktop installer staging; verify Docker is not updating before removing"
                .into(),
        ],
    });
    true
}

/// Generic catch-all scanner for immediate subdirectories of `~/.cache/` and (on macOS)
/// `~/Library/Caches/` not already visited by explicit `cfg.targets`.
///
/// - Directories carrying `CACHEDIR.TAG` that pass `cfg.idle_hours` and `proc_snap.check_path`
///   are marked eligible (`RemoveDirChecked`, still respecting `cfg.action`).
/// - All other unlisted cache directories are strictly report-only (`eligible = false`,
///   `CollectorAction::Report`, `CollectorPruneOp::None`).
#[allow(clippy::too_many_arguments)]
fn inspect_unlisted_caches(
    home_override: Option<&Path>,
    visited_paths: &HashSet<PathBuf>,
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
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

    let mut roots: Vec<(&str, PathBuf, bool)> = Vec::new();
    if let Some(xdg) = resolve_cache_path("~/.cache", home_override) {
        roots.push(("~/.cache", xdg, false));
    }
    if (cfg!(target_os = "macos") || home_override.is_some())
        && let Some(mac) = resolve_cache_path("~/Library/Caches", home_override)
    {
        roots.push(("~/Library/Caches", mac, true));
    }

    let mut candidates: Vec<(&str, PathBuf)> = Vec::new();
    for (prefix, base, is_macos_lib) in roots {
        let Ok(entries) = std::fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name == "wsgc" {
                continue;
            }
            if is_macos_lib && APPLE_SYSTEM_DAEMON_CACHES.contains(&name.as_str()) {
                continue;
            }
            let p = entry.path();
            if is_hard_denied_path(&p) || visited_paths.contains(&p) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
                candidates.push((prefix, p));
            }
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let eval_one = |(prefix, p): &(&str, PathBuf)| -> Option<CollectorItem> {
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
        let has_cachedir_tag = stats.markers.iter().any(|m| m == "CACHEDIR.TAG")
            || p.join("CACHEDIR.TAG").is_file();

        if has_cachedir_tag {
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
                kind: "unlisted_cache".into(),
                label: format!(
                    "Unlisted cache {}/{} (CACHEDIR.TAG)",
                    prefix,
                    sanitize_basename(p)
                ),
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
        } else {
            Some(CollectorItem {
                id: String::new(),
                collector: "package_caches".into(),
                kind: "unlisted_cache".into(),
                label: format!(
                    "Unlisted cache {}/{} (report-only)",
                    prefix,
                    sanitize_basename(p)
                ),
                path: Some(p.clone()),
                size_bytes: stats.total_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![
                    "report-only: unlisted cache directory (review or add CACHEDIR.TAG)".into(),
                ],
            })
        }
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

/// Catch-all scanner for oversized (`>= 512 MiB`) immediate subdirectories of `~/.local/state/`,
/// skipping `wsgc` and hard-denied paths. Strictly report-only.
fn inspect_oversized_local_state(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(base) = resolve_cache_path("~/.local/state", home_override) else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&base) else {
        return 0;
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "wsgc" {
            continue;
        }
        let p = entry.path();
        if is_hard_denied_path(&p) {
            continue;
        }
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
            kind: "oversized_local_state".into(),
            label: format!(
                "Oversized ~/.local/state/{} (report-only)",
                sanitize_basename(p)
            ),
            path: Some(p.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: oversized application state under ~/.local/state; inspect manually before pruning"
                    .into(),
            ],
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

fn parse_rustup_default_toolchain(home_override: Option<&Path>) -> Option<String> {
    let settings_path = resolve_cache_path("~/.rustup/settings.toml", home_override)?;
    let raw = std::fs::read_to_string(settings_path).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    val.get("default_toolchain")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Inspect `~/.rustup/toolchains/*` against `~/.rustup/settings.toml` (`default_toolchain`).
/// Reports non-default toolchains `>= min_bytes` and idle `>= cfg.idle_hours` strictly report-only.
#[allow(clippy::too_many_arguments)]
fn inspect_old_rustup_toolchains(
    home_override: Option<&Path>,
    already_reported_rustup_parent: bool,
    cfg: &PackageCachesCollectorConfig,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let default_tc = parse_rustup_default_toolchain(home_override);
    if already_reported_rustup_parent && default_tc.is_none() {
        return 0;
    }

    let Some(base) = resolve_cache_path("~/.rustup/toolchains", home_override) else {
        return 0;
    };
    let Ok(base_meta) = std::fs::symlink_metadata(&base) else {
        return 0;
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(&base) else {
        return 0;
    };

    let mut toolchains: Vec<(String, PathBuf, i64, u64)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            toolchains.push((name, p, meta.mtime(), meta.dev()));
        }
    }
    if toolchains.len() < 2 && default_tc.is_none() {
        return 0;
    }

    // Fallback safety belt when settings.toml lacks default_toolchain: preserve newest-mtime toolchain.
    let newest_name = toolchains
        .iter()
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)))
        .map(|t| t.0.clone());

    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    for (name, p, _mtime, dev) in toolchains {
        let is_default = if let Some(ref def) = default_tc {
            name == *def || name.starts_with(&format!("{}-", def))
        } else {
            newest_name.as_deref() == Some(name.as_str())
        };
        if is_default {
            continue;
        }
        candidates.push((name, p, dev));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    let default_desc = default_tc.as_deref().unwrap_or("newest");
    let eval_one = |(name, p, dev): &(String, PathBuf, u64)| -> Option<CollectorItem> {
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            p,
            *dev,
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
        if idle_hours < cfg.idle_hours as f64 {
            return None;
        }
        Some(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "rustup_old_toolchain".into(),
            label: format!(
                "Old rustup toolchain '{}' (preserving default: {}) (report-only)",
                name, default_desc
            ),
            path: Some(p.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: non-default rustup toolchain; uninstall explicitly with `rustup toolchain uninstall {}`",
                name
            )],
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

/// Report-only multi-version Homebrew Cellar summary (used automatically when `"homebrew_old_versions"`
/// is not explicitly listed in `cfg.targets`). Preserves the newest-mtime version per formula.
fn inspect_homebrew_old_versions_report_only(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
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
            if formula_entry.file_name().to_string_lossy().starts_with('.') {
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
                if ver_entry.file_name().to_string_lossy().starts_with('.') {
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
            RADAR_DIR_CACHE_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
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

    out.push(CollectorItem {
        id: String::new(),
        collector: "package_caches".into(),
        kind: "homebrew_old_versions".into(),
        label: format!(
            "Homebrew multi-version Cellar ({} old version(s) across {} formula(e); report-only)",
            superseded_dirs.len(),
            formula_count
        ),
        path: primary_cellar,
        size_bytes: total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: superseded Homebrew Cellar versions; run `brew cleanup` to reclaim"
                .into(),
        ],
    });
    1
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
            targets: vec![
                "macos_library_caches_untracked".into(),
                "!unlisted_caches".into(),
            ],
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

    #[test]
    fn generic_catchall_discovers_unlisted_caches_cachedir_tag_local_state_rustup_and_docker_installer()
    {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::hours(240)).timestamp();

        let make_file = |rel: &str, size_mib: u64, mtime: i64| {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(size_mib * 1024 * 1024).unwrap();
            set_mtime_secs(&p, mtime);
            set_mtime_secs(p.parent().unwrap(), mtime);
        };

        // 1. Named target ~/.cache/pip -> must NOT be double-counted as unlisted_cache!
        make_file(".cache/pip/wheel.whl", 2, old_ts);

        // 2. Unlisted ~/.cache/fw4b-g1 WITHOUT CACHEDIR.TAG -> strictly report-only!
        make_file(".cache/fw4b-g1/data.bin", 3, old_ts);

        // 3. Unlisted ~/.cache/tagged-tool WITH CACHEDIR.TAG -> eligible when idle!
        make_file(".cache/tagged-tool/blob.bin", 2, old_ts);
        let tag = home.join(".cache/tagged-tool/CACHEDIR.TAG");
        std::fs::write(&tag, b"Signature: 8a477f597d28d172789f06886806bc55\n").unwrap();
        set_mtime_secs(&tag, old_ts);
        set_mtime_secs(&home.join(".cache/tagged-tool"), old_ts);

        // 4. ~/.cache/wsgc -> MUST always be skipped!
        make_file(".cache/wsgc/internal.db", 10, old_ts);

        // 5. Oversized ~/.local/state/cpf128-a126 (>= 512 MiB) -> report-only!
        //    Small ~/.local/state/small-app (10 MiB) and ~/.local/state/wsgc (600 MiB) -> skipped!
        make_file(".local/state/cpf128-a126/state.bin", 600, old_ts);
        make_file(".local/state/small-app/small.bin", 10, old_ts);
        make_file(".local/state/wsgc/journal.sqlite", 600, old_ts);

        // 6. Abandoned Docker installer staging -> report-only!
        make_file(
            "Library/Application Support/com.docker.install/in_progress/Docker.dmg",
            20,
            old_ts,
        );

        // 7. Old rustup toolchain preserving default_toolchain from settings.toml -> report-only!
        std::fs::create_dir_all(home.join(".rustup")).unwrap();
        std::fs::write(
            home.join(".rustup/settings.toml"),
            "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
        )
        .unwrap();
        make_file(
            ".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc",
            5,
            old_ts,
        );
        set_mtime_secs(
            &home.join(".rustup/toolchains/stable-aarch64-apple-darwin"),
            old_ts,
        );
        make_file(
            ".rustup/toolchains/1.78.0-aarch64-apple-darwin/bin/rustc",
            4,
            old_ts,
        );
        set_mtime_secs(
            &home.join(".rustup/toolchains/1.78.0-aarch64-apple-darwin"),
            old_ts,
        );
        // Fresh non-default toolchain (< idle_hours) must NOT be flagged yet!
        make_file(
            ".rustup/toolchains/nightly-aarch64-apple-darwin/bin/rustc",
            4,
            now.timestamp(),
        );

        // 8. Multi-version Homebrew Cellar (automatically discovered report-only even when
        //    `homebrew_old_versions` is NOT in `cfg.targets`!).
        let new_ts = (now - chrono::Duration::hours(2)).timestamp();
        make_file("opt/homebrew/Cellar/llvm/18.1.0/lib.a", 3, old_ts);
        make_file("opt/homebrew/Cellar/llvm/19.1.0/lib.a", 5, new_ts);

        // Existing legacy host policy with ONLY `targets = ["pip"]` MUST still discover ALL of these!
        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["pip".into()],
        };

        let mut next_id = 1;
        let rep =
            collect_with_cache_in_home(&cfg, home, now, &idle_proc_snap(), None, &mut next_id);
        assert!(rep.ok);

        // pip appears ONCE (not duplicated as unlisted_cache).
        assert_eq!(rep.items.iter().filter(|i| i.kind == "pip_cache").count(), 1);
        assert!(
            !rep.items
                .iter()
                .any(|i| i.kind == "unlisted_cache" && i.label.contains("/pip"))
        );
        // wsgc is never surfaced in either unlisted_cache or oversized_local_state.
        assert!(!rep.items.iter().any(|i| i.label.contains("wsgc")));

        // fw4b-g1 (no CACHEDIR.TAG) -> strictly report-only!
        let fw4b = rep
            .items
            .iter()
            .find(|i| i.kind == "unlisted_cache" && i.label.contains("fw4b-g1"))
            .expect("missing unlisted_cache fw4b-g1");
        assert!(!fw4b.eligible);
        assert_eq!(fw4b.action, CollectorAction::Report);
        assert!(matches!(fw4b.prune_op, CollectorPruneOp::None));
        assert!(fw4b.block_reasons[0].contains("CACHEDIR.TAG"));

        // tagged-tool (with CACHEDIR.TAG, idle >= 168h) -> eligible!
        let tagged = rep
            .items
            .iter()
            .find(|i| i.kind == "unlisted_cache" && i.label.contains("tagged-tool"))
            .expect("missing unlisted_cache tagged-tool");
        assert!(tagged.eligible, "got blocks: {:?}", tagged.block_reasons);
        assert!(matches!(
            tagged.prune_op,
            CollectorPruneOp::RemoveDirChecked { .. }
        ));

        // oversized_local_state surfaces cpf128-a126 ONLY (report-only)!
        let state_items: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "oversized_local_state")
            .collect();
        assert_eq!(state_items.len(), 1);
        assert!(state_items[0].label.contains("cpf128-a126"));
        assert!(!state_items[0].eligible);
        assert_eq!(state_items[0].action, CollectorAction::Report);

        // Abandoned Docker installer staging -> report-only!
        let docker_inst = rep
            .items
            .iter()
            .find(|i| i.kind == "abandoned_installer_staging")
            .expect("missing abandoned_installer_staging");
        assert!(!docker_inst.eligible);
        assert_eq!(docker_inst.action, CollectorAction::Report);
        assert!(matches!(docker_inst.prune_op, CollectorPruneOp::None));

        // Old rustup toolchain -> reports ONLY 1.78.0, preserving default stable!
        let old_tcs: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "rustup_old_toolchain")
            .collect();
        assert_eq!(old_tcs.len(), 1);
        assert!(old_tcs[0].label.contains("1.78.0-aarch64-apple-darwin"));
        assert!(!old_tcs[0].eligible);
        assert_eq!(old_tcs[0].action, CollectorAction::Report);
        assert!(matches!(old_tcs[0].prune_op, CollectorPruneOp::None));

        // Homebrew multi-version Cellar -> report-only summary counting ONLY old 18.1.0 (3 MiB)!
        let brew_old = rep
            .items
            .iter()
            .find(|i| i.kind == "homebrew_old_versions")
            .expect("missing homebrew_old_versions");
        assert!(!brew_old.eligible);
        assert_eq!(brew_old.action, CollectorAction::Report);
        assert!(matches!(brew_old.prune_op, CollectorPruneOp::None));
        assert_eq!(brew_old.size_bytes, 3 * 1024 * 1024);
        assert!(brew_old.block_reasons[0].contains("brew cleanup"));
    }
}

use crate::collectors::{CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id};
use crate::config::PackageCachesCollectorConfig;
use crate::detectors::process::{ProcessSnapshot, is_uv_cache_locked, is_uv_mutator_active};
use crate::detectors::{ActivityState, canonical_or_raw, paths_overlap};
use crate::fs::fsevents::FsChangeDelta;
use crate::fs::{
    DEFAULT_DIR_CACHE_TTL_SECS, DirSizeCache, RADAR_DIR_CACHE_TTL_SECS, is_hard_denied_path,
    measure_directory_cached_with_delta, sanitize_basename,
};
use chrono::{DateTime, Utc};
use jwalk::rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Minimum bytes a native self-pruning cache command (`brew cleanup`, `uv cache prune`,
/// `pnpm store prune`, `go clean -cache`) must actually free to be counted as a real
/// reclamation. Reclaiming less than this arms a 24h no-op cooldown so scheduled runs
/// do not spin repeatedly on caches whose retained contents are newer than the tool's
/// internal prune window (e.g. `brew cleanup --prune=7`).
pub const NATIVE_PRUNE_NOOP_MIN_BYTES: u64 = 1024 * 1024;

/// Cooldown window (24h) after a native cache prune reclaims `< NATIVE_PRUNE_NOOP_MIN_BYTES`.
pub const NATIVE_PRUNE_COOLDOWN_SECS: i64 = 24 * 3600;

/// If a cooled-down cache grows by at least this much (`64 MiB`), invalidate the cooldown
/// early so newly accumulated bloat can be pruned promptly.
pub const NATIVE_PRUNE_GROWTH_RESET_BYTES: u64 = 64 * 1024 * 1024;

const CACHE_PRUNE_COOLDOWNS_FILE: &str = "cache_prune_cooldowns.json";
const COOLDOWN_RETENTION_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachePruneCooldownEntry {
    pub last_noop_unix: i64,
    pub observed_bytes: u64,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CachePruneCooldowns {
    #[serde(default)]
    pub entries: BTreeMap<String, CachePruneCooldownEntry>,
}

/// Returns `true` for collector operations backed by a tool-native cache pruner whose
/// actual space savings may be smaller than the directory's total size.
pub fn is_native_cache_prune_op(op: &CollectorPruneOp) -> bool {
    matches!(
        op,
        CollectorPruneOp::UvCachePrune
            | CollectorPruneOp::BrewCleanup { .. }
            | CollectorPruneOp::PnpmStorePrune
            | CollectorPruneOp::GoCleanCache
    )
}

fn cooldown_key(path: &Path) -> String {
    canonical_or_raw(path).to_string_lossy().into_owned()
}

pub fn load_prune_cooldowns(state_dir: &Path) -> CachePruneCooldowns {
    let path = state_dir.join(CACHE_PRUNE_COOLDOWNS_FILE);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return CachePruneCooldowns::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_prune_cooldowns(state_dir: &Path, cooldowns: &CachePruneCooldowns) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let path = state_dir.join(CACHE_PRUNE_COOLDOWNS_FILE);
    let tmp = state_dir.join(format!(
        ".{}.tmp.{}",
        CACHE_PRUNE_COOLDOWNS_FILE,
        std::process::id()
    ));
    let Ok(raw) = serde_json::to_string_pretty(cooldowns) else {
        return;
    };
    if std::fs::write(&tmp, raw).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub fn record_prune_noop(
    state_dir: &Path,
    path: &Path,
    now_unix: i64,
    observed_bytes: u64,
    reclaimed_bytes: u64,
) {
    let mut cooldowns = load_prune_cooldowns(state_dir);
    cooldowns
        .entries
        .retain(|_, e| now_unix.saturating_sub(e.last_noop_unix) <= COOLDOWN_RETENTION_SECS);
    cooldowns.entries.insert(
        cooldown_key(path),
        CachePruneCooldownEntry {
            last_noop_unix: now_unix,
            observed_bytes,
            reclaimed_bytes,
        },
    );
    save_prune_cooldowns(state_dir, &cooldowns);
}

pub fn clear_prune_cooldown(state_dir: &Path, path: &Path) {
    let mut cooldowns = load_prune_cooldowns(state_dir);
    let k1 = cooldown_key(path);
    let k2 = path.to_string_lossy().into_owned();
    let removed = cooldowns.entries.remove(&k1).is_some()
        || (k2 != k1 && cooldowns.entries.remove(&k2).is_some());
    if removed {
        save_prune_cooldowns(state_dir, &cooldowns);
    }
}

impl CachePruneCooldowns {
    pub fn active_block(&self, path: &Path, current_bytes: u64, now_unix: i64) -> Option<String> {
        let k1 = cooldown_key(path);
        let entry = self
            .entries
            .get(&k1)
            .or_else(|| self.entries.get(path.to_string_lossy().as_ref()))?;
        let elapsed = now_unix.saturating_sub(entry.last_noop_unix);
        if !(0..NATIVE_PRUNE_COOLDOWN_SECS).contains(&elapsed) {
            return None;
        }
        if current_bytes
            >= entry
                .observed_bytes
                .saturating_add(NATIVE_PRUNE_GROWTH_RESET_BYTES)
        {
            return None;
        }
        let remaining_hours = ((NATIVE_PRUNE_COOLDOWN_SECS - elapsed) as f64) / 3600.0;
        Some(format!(
            "recent native prune reclaimed {} (24h cooldown, {:.1}h remaining)",
            crate::planner::explain::format_bytes(entry.reclaimed_bytes),
            remaining_hours
        ))
    }
}

/// Stat-stability tier (10 minutes) for package cache directory measurements.
/// Any write still invalidates immediately via `(dev, top_mtime, top_ctime)`, and
/// `execute_collector_prune` always runs live pre-delete FD/mtime/process checks.
const PKG_SCAN_STABLE_SECS: i64 = 600;

/// Minimum size (50 MiB) for flagging leftover `.old`/`.bak` auto-updater binaries in `~/.local/bin`.
const STALE_UPDATER_BINARY_MIN_BYTES: u64 = 50 * 1024 * 1024;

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
    collect_with_state_dir(cfg, None, now, proc_snap, dir_cache, delta, next_id)
}

/// Full collector entry point that also honors persisted 24h no-op cooldowns in `state_dir`
/// for native cache pruners (`brew cleanup`, `uv cache prune`, `pnpm store prune`, `go clean`).
pub fn collect_with_state_dir(
    cfg: &PackageCachesCollectorConfig,
    state_dir: Option<&Path>,
    now: DateTime<Utc>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    delta: Option<&FsChangeDelta>,
    next_id: &mut usize,
) -> CollectorReport {
    let cooldowns = state_dir.map(load_prune_cooldowns);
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
        cooldowns.as_ref(),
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
    cooldowns: Option<&CachePruneCooldowns>,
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
                        cooldowns,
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
                    cooldowns,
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
                        cooldowns,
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
                        cooldowns,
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
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut emitted_paths: HashSet<PathBuf> = HashSet::new();
    for (m, target_items, visited) in target_results {
        let mut added = 0usize;
        for item in target_items {
            if let Some(ref p) = item.path {
                if !emitted_paths.insert(p.clone()) {
                    continue;
                }
                insert_seen_path(&mut seen_paths, p);
            }
            items.push(item);
            added += 1;
        }
        matched_targets += added.min(m);
        for p in visited {
            insert_seen_path(&mut seen_paths, &p);
        }
    }

    // Automatic discovery passes (enabled by default even when `policy.toml` specifies an
    // explicit legacy `targets = [...]` list; opt out via `"!unlisted_caches"`,
    // `"!oversized_local_state"`, `"!container_caches"`, `"!browser_caches"`, or
    // `"!old_toolchains"` in `targets`).
    let scan_unlisted = !cfg.targets.iter().any(|t| t == "!unlisted_caches");
    let scan_local_state = !cfg.targets.iter().any(|t| t == "!oversized_local_state");
    let scan_container_caches = !cfg.targets.iter().any(|t| t == "!container_caches");
    let scan_browser_caches = !cfg.targets.iter().any(|t| t == "!browser_caches");
    let scan_old_toolchains = !cfg.targets.iter().any(|t| t == "!old_toolchains");

    if scan_container_caches && (cfg!(target_os = "macos") || home_override.is_some()) {
        matched_targets += inspect_macos_container_caches(
            home_override,
            &mut seen_paths,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
    }

    if scan_browser_caches {
        matched_targets += inspect_browser_profile_caches(
            home_override,
            &mut seen_paths,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
    }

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
            if let Some(p) = items.last().and_then(|i| i.path.as_ref()) {
                insert_seen_path(&mut seen_paths, p);
            }
            matched_targets += 1;
        }

        // Generic catch-all scanner for unlisted ~/.cache/* and ~/Library/Caches/* dirs
        // (including Squirrel.Mac `*.ShipIt`, `com.openai.codex`, and `swiftpm-testing-helper`).
        matched_targets += inspect_unlisted_caches(
            home_override,
            &mut seen_paths,
            cfg,
            min_bytes,
            now,
            proc_snap,
            dir_cache,
            &mut items,
        );

        // Stale `.old`/`.bak` auto-updater binaries in `~/.local/bin` (>= 50 MiB, report-only).
        matched_targets += inspect_stale_local_bin_updaters(home_override, now, &mut items);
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

        matched_targets += inspect_old_nvm_versions(
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_old_fnm_versions(
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_old_mise_or_asdf_versions(
            "mise",
            "~/.local/share/mise/installs",
            "mise uninstall <tool>@<version>",
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_old_mise_or_asdf_versions(
            "asdf",
            "~/.asdf/installs",
            "asdf uninstall <tool> <version>",
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_old_pyenv_versions(
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_old_uv_pythons(
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_idle_conda_mamba_envs(
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        matched_targets += inspect_old_sdkman_candidates(
            home_override,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        );
        if inspect_go_mod_download_cache(
            home_override,
            &mut seen_paths,
            min_bytes,
            now,
            dir_cache,
            &mut items,
        ) {
            matched_targets += 1;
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
        None,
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
    cooldowns: Option<&CachePruneCooldowns>,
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
        PKG_SCAN_STABLE_SECS,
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

    if is_native_cache_prune_op(&prune_op)
        && let Some(cd) = cooldowns
        && let Some(reason) = cd.active_block(&path, stats.total_bytes, now.timestamp())
    {
        blocks.push(reason);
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
            PKG_SCAN_STABLE_SECS,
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
        PKG_SCAN_STABLE_SECS,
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
            PKG_SCAN_STABLE_SECS,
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
            PKG_SCAN_STABLE_SECS,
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
        PKG_SCAN_STABLE_SECS,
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

fn insert_seen_path(seen: &mut HashSet<PathBuf>, p: &Path) {
    seen.insert(p.to_path_buf());
    let canon = canonical_or_raw(p);
    if canon != p {
        seen.insert(canon);
    }
}

fn is_path_seen_or_overlapping(seen: &HashSet<PathBuf>, p: &Path) -> bool {
    if seen.contains(p) {
        return true;
    }
    let canon = canonical_or_raw(p);
    if seen.contains(&canon) {
        return true;
    }
    seen.iter()
        .any(|s| paths_overlap(s, p) || paths_overlap(s, &canon))
}

fn is_skipped_apple_container(bundle_id: &str) -> bool {
    const SKIPPED_EXACT: &[&str] = &[
        "com.apple.bird",
        "com.apple.CloudKit",
        "com.apple.cloudd",
        "com.apple.mediaanalysisd",
        "com.apple.photoanalysisd",
    ];
    let stripped = bundle_id.strip_prefix("group.").unwrap_or(bundle_id);
    if SKIPPED_EXACT.contains(&stripped) {
        return true;
    }
    stripped.to_ascii_lowercase().starts_with("com.apple.siri")
}

/// macOS sandboxed app container & group container cache scanner:
/// - `~/Library/Containers/*/Data/Library/Caches`
/// - `~/Library/Group Containers/*/Library/Caches`
///
/// Strictly report-only, skipping Apple system daemon containers, hard-denied paths,
/// and anything already covered by `seen_paths` (e.g., `com.apple.CoreDevice.CoreDeviceService`
/// when `coredevice` target ran).
fn inspect_macos_container_caches(
    home_override: Option<&Path>,
    seen_paths: &mut HashSet<PathBuf>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let container_roots: [(&str, &str); 2] = [
        ("~/Library/Containers", "Data/Library/Caches"),
        ("~/Library/Group Containers", "Library/Caches"),
    ];

    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut local_seen: HashSet<PathBuf> = HashSet::new();

    for (root_raw, rel_caches) in container_roots {
        let Some(root) = resolve_cache_path(root_raw, home_override) else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let bundle_id = entry.file_name().to_string_lossy().into_owned();
            if bundle_id.starts_with('.') || is_skipped_apple_container(&bundle_id) {
                continue;
            }
            let container_dir = entry.path();
            if is_hard_denied_path(&container_dir) {
                continue;
            }
            let Ok(cmeta) = std::fs::symlink_metadata(&container_dir) else {
                continue;
            };
            if !cmeta.is_dir() || cmeta.file_type().is_symlink() {
                continue;
            }

            let caches_dir = container_dir.join(rel_caches);
            if is_hard_denied_path(&caches_dir)
                || is_path_seen_or_overlapping(seen_paths, &caches_dir)
                || is_path_seen_or_overlapping(&local_seen, &caches_dir)
            {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&caches_dir) else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }

            insert_seen_path(&mut local_seen, &caches_dir);
            candidates.push((sanitize_basename(&container_dir), caches_dir, meta.dev()));
        }
    }

    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let eval_one = |(bundle_id, caches_dir, dev): &(String, PathBuf, u64)| -> Option<CollectorItem> {
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            caches_dir,
            *dev,
            now.timestamp(),
            PKG_SCAN_STABLE_SECS,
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
            kind: "macos_container_cache".into(),
            label: format!("macOS container cache ({}) (report-only)", bundle_id),
            path: Some(caches_dir.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: macOS sandboxed app container cache; clear via the app or when app is closed"
                    .into(),
            ],
        })
    };

    let found: Vec<CollectorItem> = if candidates.len() > 1 {
        candidates.par_iter().filter_map(eval_one).collect()
    } else {
        candidates.iter().filter_map(eval_one).collect()
    };

    for item in &found {
        if let Some(ref p) = item.path {
            insert_seen_path(seen_paths, p);
        }
    }
    let count = found.len();
    out.extend(found);
    count
}

fn try_add_browser_cache_dir(
    seen_paths: &HashSet<PathBuf>,
    local_seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<(String, PathBuf, u64)>,
    label: String,
    p: PathBuf,
) {
    if is_hard_denied_path(&p)
        || is_path_seen_or_overlapping(seen_paths, &p)
        || is_path_seen_or_overlapping(local_seen, &p)
    {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(&p) else {
        return;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return;
    }
    insert_seen_path(local_seen, &p);
    candidates.push((label, p, meta.dev()));
}

/// Scan Chromium multi-profile dirs (`<base>/<profile>/Service Worker/CacheStorage`
/// and `<base>/(Default|Profile *)/Code Cache`).
fn collect_chromium_profile_cache_dirs(
    app_name: &str,
    base_raw: &str,
    home_override: Option<&Path>,
    seen_paths: &HashSet<PathBuf>,
    local_seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<(String, PathBuf, u64)>,
) {
    let Some(base) = resolve_cache_path(base_raw, home_override) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&base) else {
        return;
    };
    let mut profiles: Vec<(String, PathBuf)> = Vec::new();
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
            profiles.push((name, p));
        }
    }
    profiles.sort_by(|a, b| a.0.cmp(&b.0));

    for (profile_name, profile_dir) in profiles {
        let sw_cache = profile_dir.join("Service Worker").join("CacheStorage");
        try_add_browser_cache_dir(
            seen_paths,
            local_seen,
            candidates,
            format!(
                "{} ({}) Service Worker CacheStorage",
                app_name,
                sanitize_basename(&profile_dir)
            ),
            sw_cache,
        );
        if profile_name == "Default" || profile_name.starts_with("Profile ") {
            let code_cache = profile_dir.join("Code Cache");
            try_add_browser_cache_dir(
                seen_paths,
                local_seen,
                candidates,
                format!(
                    "{} ({}) Code Cache",
                    app_name,
                    sanitize_basename(&profile_dir)
                ),
                code_cache,
            );
        }
    }
}

/// Scan Electron single-profile app dirs (`Service Worker/CacheStorage`,
/// `Code Cache`, `Cache`, plus any profile-nested `*/Service Worker/CacheStorage`).
fn collect_electron_app_cache_dirs(
    app_name: &str,
    base_raw: &str,
    home_override: Option<&Path>,
    seen_paths: &HashSet<PathBuf>,
    local_seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<(String, PathBuf, u64)>,
) {
    let Some(base) = resolve_cache_path(base_raw, home_override) else {
        return;
    };
    for (rel, subtype) in [
        ("Service Worker/CacheStorage", "Service Worker CacheStorage"),
        ("Code Cache", "Code Cache"),
        ("Cache", "HTTP cache"),
    ] {
        try_add_browser_cache_dir(
            seen_paths,
            local_seen,
            candidates,
            format!("{} {}", app_name, subtype),
            base.join(rel),
        );
    }
    if let Ok(entries) = std::fs::read_dir(&base) {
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
        for sub in subdirs {
            let sw = sub.join("Service Worker").join("CacheStorage");
            try_add_browser_cache_dir(
                seen_paths,
                local_seen,
                candidates,
                format!(
                    "{} ({}) Service Worker CacheStorage",
                    app_name,
                    sanitize_basename(&sub)
                ),
                sw,
            );
            let sub_name = sub
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if sub_name == "Default" || sub_name.starts_with("Profile ") {
                try_add_browser_cache_dir(
                    seen_paths,
                    local_seen,
                    candidates,
                    format!("{} ({}) Code Cache", app_name, sanitize_basename(&sub)),
                    sub.join("Code Cache"),
                );
            }
        }
    }
}

/// Cross-platform browser & Electron disposable cache scanner (strictly report-only).
///
/// SECURITY INVARIANT: ONLY inspects disposable cache subdirectories (`~/Library/Caches/*`,
/// `~/.cache/*`, `Service Worker/CacheStorage`, `Code Cache`, Electron `Cache`) — NEVER
/// cookies, history, logins, bookmarks, local storage, or extensions!
fn inspect_browser_profile_caches(
    home_override: Option<&Path>,
    seen_paths: &mut HashSet<PathBuf>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut local_seen: HashSet<PathBuf> = HashSet::new();

    if cfg!(target_os = "macos") || home_override.is_some() {
        for (raw, label) in [
            ("~/Library/Caches/Google/Chrome", "Google Chrome cache"),
            ("~/Library/Caches/BraveSoftware", "Brave browser cache"),
            ("~/Library/Caches/Firefox", "Firefox cache"),
            (
                "~/Library/Caches/com.microsoft.edgemac",
                "Microsoft Edge cache",
            ),
            ("~/Library/Caches/Arc", "Arc browser cache"),
            (
                "~/Library/Caches/company.thebrowser.Browser",
                "Arc browser cache",
            ),
        ] {
            if let Some(p) = resolve_cache_path(raw, home_override) {
                try_add_browser_cache_dir(
                    seen_paths,
                    &mut local_seen,
                    &mut candidates,
                    label.to_string(),
                    p,
                );
            }
        }

        for (app, base) in [
            ("Google Chrome", "~/Library/Application Support/Google/Chrome"),
            (
                "Brave",
                "~/Library/Application Support/BraveSoftware/Brave-Browser",
            ),
            ("Arc", "~/Library/Application Support/Arc/User Data"),
            (
                "Microsoft Edge",
                "~/Library/Application Support/Microsoft Edge",
            ),
        ] {
            collect_chromium_profile_cache_dirs(
                app,
                base,
                home_override,
                seen_paths,
                &mut local_seen,
                &mut candidates,
            );
        }

        for (app, base) in [
            ("Slack", "~/Library/Application Support/Slack"),
            ("Discord", "~/Library/Application Support/Discord"),
        ] {
            collect_electron_app_cache_dirs(
                app,
                base,
                home_override,
                seen_paths,
                &mut local_seen,
                &mut candidates,
            );
        }
    }

    if cfg!(target_os = "linux") || home_override.is_some() {
        for (raw, label) in [
            ("~/.cache/google-chrome", "Google Chrome cache"),
            ("~/.cache/chromium", "Chromium cache"),
            ("~/.cache/BraveSoftware", "Brave browser cache"),
            ("~/.cache/mozilla/firefox", "Firefox cache"),
        ] {
            if let Some(p) = resolve_cache_path(raw, home_override) {
                try_add_browser_cache_dir(
                    seen_paths,
                    &mut local_seen,
                    &mut candidates,
                    label.to_string(),
                    p,
                );
            }
        }

        for (app, base) in [
            ("Google Chrome", "~/.config/google-chrome"),
            ("Chromium", "~/.config/chromium"),
            ("Brave", "~/.config/BraveSoftware/Brave-Browser"),
        ] {
            collect_chromium_profile_cache_dirs(
                app,
                base,
                home_override,
                seen_paths,
                &mut local_seen,
                &mut candidates,
            );
        }

        for (app, base) in [
            ("Slack", "~/.config/Slack"),
            ("Discord", "~/.config/discord"),
        ] {
            collect_electron_app_cache_dirs(
                app,
                base,
                home_override,
                seen_paths,
                &mut local_seen,
                &mut candidates,
            );
        }
    }

    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let eval_one = |(label, p, dev): &(String, PathBuf, u64)| -> Option<CollectorItem> {
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            p,
            *dev,
            now.timestamp(),
            PKG_SCAN_STABLE_SECS,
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
            kind: "browser_profile_cache".into(),
            label: format!("{} (report-only)", label),
            path: Some(p.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: disposable browser/Electron cache subdir; clear via app settings or when app is closed"
                    .into(),
            ],
        })
    };

    let found: Vec<CollectorItem> = if candidates.len() > 1 {
        candidates.par_iter().filter_map(eval_one).collect()
    } else {
        candidates.iter().filter_map(eval_one).collect()
    };

    for item in &found {
        if let Some(ref p) = item.path {
            insert_seen_path(seen_paths, p);
        }
    }
    let count = found.len();
    out.extend(found);
    count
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
    seen_paths: &mut HashSet<PathBuf>,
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

    let mut candidates: Vec<(&str, PathBuf, bool)> = Vec::new();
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
            if is_hard_denied_path(&p) || is_path_seen_or_overlapping(seen_paths, &p) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
                candidates.push((prefix, p, is_macos_lib));
            }
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let eval_one = |(prefix, p, is_macos_lib): &(&str, PathBuf, bool)| -> Option<CollectorItem> {
        let meta = std::fs::symlink_metadata(p).ok()?;
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            p,
            meta.dev(),
            now.timestamp(),
            PKG_SCAN_STABLE_SECS,
            DEFAULT_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        if stats.total_bytes < min_bytes {
            return None;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        let dir_name = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        if *is_macos_lib {
            if dir_name.ends_with(".ShipIt") {
                return Some(CollectorItem {
                    id: String::new(),
                    collector: "package_caches".into(),
                    kind: "electron_shipit_cache".into(),
                    label: format!(
                        "Electron/Squirrel auto-updater staging ({}) (report-only)",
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
                        "report-only: Squirrel.Mac/Electron auto-updater staging cache; safe to remove when app is not updating"
                            .into(),
                    ],
                });
            }
            if dir_name == "com.openai.codex" {
                return Some(CollectorItem {
                    id: String::new(),
                    collector: "package_caches".into(),
                    kind: "codex_app_cache".into(),
                    label: "OpenAI Codex app cache (~/Library/Caches/com.openai.codex) (report-only)"
                        .into(),
                    path: Some(p.clone()),
                    size_bytes: stats.total_bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_hours),
                    eligible: false,
                    action: crate::config::CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![
                        "report-only: OpenAI Codex desktop app download/runtime cache; clear when Codex is closed"
                            .into(),
                    ],
                });
            }
            if dir_name == "swiftpm-testing-helper" {
                return Some(CollectorItem {
                    id: String::new(),
                    collector: "package_caches".into(),
                    kind: "swiftpm_testing_cache".into(),
                    label: "SwiftPM testing helper cache (~/Library/Caches/swiftpm-testing-helper) (report-only)"
                        .into(),
                    path: Some(p.clone()),
                    size_bytes: stats.total_bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_hours),
                    eligible: false,
                    action: crate::config::CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![
                        "report-only: SwiftPM testing helper cache; safe to clear when swift/xcodebuild is idle"
                            .into(),
                    ],
                });
            }
            if dir_name == "Arc" {
                return Some(CollectorItem {
                    id: String::new(),
                    collector: "package_caches".into(),
                    kind: "browser_profile_cache".into(),
                    label: "Arc browser cache (~/Library/Caches/Arc) (report-only)".into(),
                    path: Some(p.clone()),
                    size_bytes: stats.total_bytes,
                    reclaimable_bytes: 0,
                    idle_hours: Some(idle_hours),
                    eligible: false,
                    action: crate::config::CollectorAction::Report,
                    prune_op: CollectorPruneOp::None,
                    block_reasons: vec![
                        "report-only: disposable browser cache subdir; clear via Arc settings or when Arc is closed"
                            .into(),
                    ],
                });
            }
        }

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
    for item in &found {
        if let Some(ref p) = item.path {
            insert_seen_path(seen_paths, p);
        }
    }
    let count = found.len();
    out.extend(found);
    count
}

/// Scan immediate regular files in `~/.local/bin` matching `*.old` or `*.bak` `>= 50 MiB`
/// (catches leftover auto-updater binaries like `agy.<ts>.old`), strictly report-only.
fn inspect_stale_local_bin_updaters(
    home_override: Option<&Path>,
    now: DateTime<Utc>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(bin_dir) = resolve_cache_path("~/.local/bin", home_override) else {
        return 0;
    };
    let Ok(base_meta) = std::fs::symlink_metadata(&bin_dir) else {
        return 0;
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(&bin_dir) else {
        return 0;
    };

    let mut found: Vec<CollectorItem> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".old") && !lower.ends_with(".bak") {
            continue;
        }
        let p = entry.path();
        if is_hard_denied_path(&p) {
            continue;
        }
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
        if size_bytes < STALE_UPDATER_BINARY_MIN_BYTES {
            continue;
        }
        let idle_hours = ((now.timestamp() - meta.mtime()).max(0) as f64) / 3600.0;
        found.push(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "stale_updater_binary".into(),
            label: format!(
                "Stale auto-updater binary ~/.local/bin/{} (report-only)",
                sanitize_basename(&p)
            ),
            path: Some(p),
            size_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: leftover .old/.bak binary from an auto-updater; verify active binary works and remove manually"
                    .into(),
            ],
        });
    }

    found.sort_by(|a, b| a.path.cmp(&b.path));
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
            PKG_SCAN_STABLE_SECS,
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
            PKG_SCAN_STABLE_SECS,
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
            PKG_SCAN_STABLE_SECS,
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
            PKG_SCAN_STABLE_SECS,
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

/// Immediate non-hidden, non-symlink version subdirectories `(name, path, mtime_secs, dev)`.
fn list_non_symlink_version_dirs(base: &Path) -> Vec<(String, PathBuf, i64, u64)> {
    let Ok(base_meta) = std::fs::symlink_metadata(base) else {
        return Vec::new();
    };
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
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
            dirs.push((name, p, meta.mtime(), meta.dev()));
        }
    }
    dirs
}

fn strip_leading_v(s: &str) -> &str {
    s.strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or(s)
}

/// Natural numeric-aware version comparison (e.g. `v20.10.0 > v20.2.0`, `3.12.10 > 3.12.2`).
fn compare_version_names(a: &str, b: &str) -> Ordering {
    let segs_a: Vec<&str> = strip_leading_v(a).split(['.', '-', '_']).collect();
    let segs_b: Vec<&str> = strip_leading_v(b).split(['.', '-', '_']).collect();
    for (sa, sb) in segs_a.iter().zip(segs_b.iter()) {
        let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            _ => sa.cmp(sb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    segs_a.len().cmp(&segs_b.len()).then_with(|| a.cmp(b))
}

fn format_version_list(names: &[String], max_shown: usize) -> String {
    if names.len() <= max_shown {
        names.join(", ")
    } else {
        let head = names[..max_shown].join(", ");
        format!("{}, +{} more", head, names.len() - max_shown)
    }
}

fn measure_superseded_dirs(
    dirs: &[(String, PathBuf, u64)],
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
) -> (u64, f64, Vec<String>) {
    let measure_one = |(name, path, dev): &(String, PathBuf, u64)| -> Option<(String, u64, i64)> {
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            path,
            *dev,
            now.timestamp(),
            PKG_SCAN_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        Some((name.clone(), stats.total_bytes, stats.newest_mtime_secs))
    };

    let measured: Vec<(String, u64, i64)> = if dirs.len() > 1 {
        dirs.par_iter().filter_map(measure_one).collect()
    } else {
        dirs.iter().filter_map(measure_one).collect()
    };

    let total_bytes: u64 = measured.iter().map(|(_, b, _)| *b).sum();
    let newest_mtime = measured
        .iter()
        .map(|(_, _, m)| *m)
        .max()
        .unwrap_or_else(|| now.timestamp());
    let idle_hours = ((now.timestamp() - newest_mtime).max(0) as f64) / 3600.0;
    let names = measured.into_iter().map(|(n, _, _)| n).collect();
    (total_bytes, idle_hours, names)
}

/// Resolve an nvm alias chain (starting at `~/.nvm/alias/default`) to a version token.
fn resolve_nvm_default_alias(home_override: Option<&Path>) -> Option<String> {
    let alias_root = resolve_cache_path("~/.nvm/alias", home_override)?;
    let mut current = std::fs::read_to_string(alias_root.join("default"))
        .ok()?
        .trim()
        .to_string();
    if current.is_empty() {
        return None;
    }

    for _ in 0..4 {
        // Only follow safe relative alias filenames (no `..` or absolute paths).
        let rel = Path::new(&current);
        let safe_rel = !rel.is_absolute()
            && rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)));
        if !safe_rel {
            break;
        }
        let next_path = alias_root.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&next_path) else {
            break;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4096 {
            break;
        }
        let Ok(next_raw) = std::fs::read_to_string(&next_path) else {
            break;
        };
        let next = next_raw.trim().to_string();
        if next.is_empty() || next == current {
            break;
        }
        current = next;
    }

    Some(current)
}

fn match_version_alias<'a>(alias: &str, versions: &'a [(String, PathBuf, i64, u64)]) -> Option<&'a str> {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "node" {
        return versions
            .iter()
            .max_by(|a, b| compare_version_names(&a.0, &b.0).then_with(|| a.2.cmp(&b.2)))
            .map(|(name, _, _, _)| name.as_str());
    }
    let no_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let with_v = format!("v{}", no_v);

    // 1. Exact match (with or without leading `v`).
    if let Some(exact) = versions
        .iter()
        .find(|(name, _, _, _)| name == trimmed || name == no_v || name == &with_v)
    {
        return Some(exact.0.as_str());
    }

    // 2. Prefix match (e.g. `20` or `v20` or `20.11` -> newest matching `v20.11.*`).
    let prefix_with_v = format!("{}.", with_v);
    let prefix_no_v = format!("{}.", no_v);
    versions
        .iter()
        .filter(|(name, _, _, _)| {
            name.starts_with(&prefix_with_v) || name.starts_with(&prefix_no_v)
        })
        .max_by(|a, b| compare_version_names(&a.0, &b.0).then_with(|| a.2.cmp(&b.2)))
        .map(|(name, _, _, _)| name.as_str())
}

/// Detector #8a: `nvm` (`~/.nvm/versions/node/*`), preserving `~/.nvm/alias/default` AND newest mtime.
fn inspect_old_nvm_versions(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(base) = resolve_cache_path("~/.nvm/versions/node", home_override) else {
        return 0;
    };
    let versions = list_non_symlink_version_dirs(&base);
    if versions.len() < 2 {
        return 0;
    }

    let mut preserve: HashSet<String> = HashSet::new();
    if let Some(newest) = versions
        .iter()
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| compare_version_names(&a.0, &b.0)))
    {
        preserve.insert(newest.0.clone());
    }
    if let Some(default_alias) = resolve_nvm_default_alias(home_override)
        && let Some(matched) = match_version_alias(&default_alias, &versions)
    {
        preserve.insert(matched.to_string());
    }

    let mut superseded: Vec<(String, PathBuf, u64)> = versions
        .into_iter()
        .filter(|(name, _, _, _)| !preserve.contains(name))
        .map(|(name, p, _, dev)| (name, p, dev))
        .collect();
    if superseded.is_empty() {
        return 0;
    }
    superseded.sort_by(|a, b| compare_version_names(&a.0, &b.0));

    let (total_bytes, idle_hours, old_names) = measure_superseded_dirs(&superseded, now, dir_cache);
    if total_bytes < min_bytes || old_names.is_empty() {
        return 0;
    }

    let mut preserved_list: Vec<String> = preserve.into_iter().collect();
    preserved_list.sort_by(|a, b| compare_version_names(b, a));

    out.push(CollectorItem {
        id: String::new(),
        collector: "package_caches".into(),
        kind: "old_runtime_versions".into(),
        label: format!(
            "nvm superseded Node versions [{}] (preserving: {}) (report-only)",
            format_version_list(&old_names, 5),
            format_version_list(&preserved_list, 3),
        ),
        path: Some(base),
        size_bytes: total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: superseded nvm Node versions; remove unused versions with `nvm uninstall <version>`"
                .into(),
        ],
    });
    1
}

/// Resolve fnm's `<fnm_root>/aliases/default` symlink or file to an installed version dir name.
fn resolve_fnm_default_version(
    fnm_root: &Path,
    versions_dir: &Path,
    versions: &[(String, PathBuf, i64, u64)],
) -> Option<String> {
    let default_alias = fnm_root.join("aliases").join("default");
    let meta = std::fs::symlink_metadata(&default_alias).ok()?;
    if meta.file_type().is_symlink() {
        let raw_target = std::fs::read_link(&default_alias).ok()?;
        let resolved = if raw_target.is_absolute() {
            raw_target
        } else {
            default_alias
                .parent()
                .map(|p| p.join(&raw_target))
                .unwrap_or(raw_target)
        };
        let canon_target = canonical_or_raw(&resolved);
        let canon_versions = canonical_or_raw(versions_dir);
        if let Ok(rel) = canon_target.strip_prefix(&canon_versions)
            && let Some(std::path::Component::Normal(ver)) = rel.components().next()
        {
            let name = ver.to_string_lossy().into_owned();
            if versions.iter().any(|(v, _, _, _)| v == &name) {
                return Some(name);
            }
        }
        // Fallback: match against raw path suffix after `node-versions/`.
        let lossy = resolved.to_string_lossy();
        if let Some(after) = lossy.split("node-versions/").nth(1)
            && let Some(ver) = after.split('/').next()
            && versions.iter().any(|(v, _, _, _)| v == ver)
        {
            return Some(ver.to_string());
        }
        None
    } else if meta.is_file() && meta.len() <= 4096 {
        let raw = std::fs::read_to_string(&default_alias).ok()?;
        match_version_alias(raw.trim(), versions).map(ToString::to_string)
    } else {
        None
    }
}

/// Detector #8a: `fnm` (`~/.local/share/fnm/node-versions/*` & `~/Library/Application Support/fnm/node-versions/*`).
fn inspect_old_fnm_versions(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let mut emitted = 0usize;
    let mut seen_roots: HashSet<PathBuf> = HashSet::new();

    let fnm_roots: &[&str] = if cfg!(target_os = "macos") || home_override.is_some() {
        &["~/.local/share/fnm", "~/Library/Application Support/fnm"]
    } else {
        &["~/.local/share/fnm"]
    };

    for root_raw in fnm_roots {
        let Some(fnm_root) = resolve_cache_path(root_raw, home_override) else {
            continue;
        };
        let versions_dir = fnm_root.join("node-versions");
        let canon = canonical_or_raw(&versions_dir);
        if !seen_roots.insert(canon) {
            continue;
        }
        let versions = list_non_symlink_version_dirs(&versions_dir);
        if versions.len() < 2 {
            continue;
        }

        let mut preserve: HashSet<String> = HashSet::new();
        if let Some(newest) = versions
            .iter()
            .max_by(|a, b| a.2.cmp(&b.2).then_with(|| compare_version_names(&a.0, &b.0)))
        {
            preserve.insert(newest.0.clone());
        }
        if let Some(def) = resolve_fnm_default_version(&fnm_root, &versions_dir, &versions) {
            preserve.insert(def);
        }

        let mut superseded: Vec<(String, PathBuf, u64)> = versions
            .into_iter()
            .filter(|(name, _, _, _)| !preserve.contains(name))
            .map(|(name, p, _, dev)| (name, p, dev))
            .collect();
        if superseded.is_empty() {
            continue;
        }
        superseded.sort_by(|a, b| compare_version_names(&a.0, &b.0));

        let (total_bytes, idle_hours, old_names) =
            measure_superseded_dirs(&superseded, now, dir_cache);
        if total_bytes < min_bytes || old_names.is_empty() {
            continue;
        }

        let mut preserved_list: Vec<String> = preserve.into_iter().collect();
        preserved_list.sort_by(|a, b| compare_version_names(b, a));

        out.push(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "old_runtime_versions".into(),
            label: format!(
                "fnm superseded Node versions [{}] (preserving: {}) (report-only)",
                format_version_list(&old_names, 5),
                format_version_list(&preserved_list, 3),
            ),
            path: Some(versions_dir),
            size_bytes: total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: superseded fnm Node versions; remove unused versions with `fnm uninstall <version>`"
                    .into(),
            ],
        });
        emitted += 1;
    }

    emitted
}

/// Detector #8a: `mise` (`~/.local/share/mise/installs/<tool>/*`) & `asdf` (`~/.asdf/installs/<tool>/*`).
#[allow(clippy::too_many_arguments)]
fn inspect_old_mise_or_asdf_versions(
    manager: &str,
    installs_raw: &str,
    uninstall_hint: &str,
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(installs_dir) = resolve_cache_path(installs_raw, home_override) else {
        return 0;
    };
    let mut tools = list_non_symlink_version_dirs(&installs_dir);
    if tools.is_empty() {
        return 0;
    }
    tools.sort_by(|a, b| a.0.cmp(&b.0));

    let mut emitted = 0usize;
    let mut small_tools_bytes = 0u64;
    let mut small_tools_newest_mtime = 0i64;
    let mut small_tools_desc: Vec<String> = Vec::new();

    for (tool_name, tool_dir, _, _) in tools {
        let versions = list_non_symlink_version_dirs(&tool_dir);
        if versions.len() < 2 {
            continue;
        }
        let Some(newest) = versions
            .iter()
            .max_by(|a, b| a.2.cmp(&b.2).then_with(|| compare_version_names(&a.0, &b.0)))
            .map(|(n, _, _, _)| n.clone())
        else {
            continue;
        };

        let mut superseded: Vec<(String, PathBuf, u64)> = versions
            .into_iter()
            .filter(|(name, _, _, _)| name != &newest)
            .map(|(name, p, _, dev)| (name, p, dev))
            .collect();
        if superseded.is_empty() {
            continue;
        }
        superseded.sort_by(|a, b| compare_version_names(&a.0, &b.0));

        let (tool_bytes, idle_hours, old_names) =
            measure_superseded_dirs(&superseded, now, dir_cache);
        if old_names.is_empty() || tool_bytes == 0 {
            continue;
        }

        if tool_bytes >= min_bytes {
            out.push(CollectorItem {
                id: String::new(),
                collector: "package_caches".into(),
                kind: "old_runtime_versions".into(),
                label: format!(
                    "{} superseded {} versions [{}] (preserving: {}) (report-only)",
                    manager,
                    tool_name,
                    format_version_list(&old_names, 5),
                    newest,
                ),
                path: Some(tool_dir),
                size_bytes: tool_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![format!(
                    "report-only: superseded {} runtime versions; prune explicitly with `{}`",
                    manager, uninstall_hint
                )],
            });
            emitted += 1;
        } else {
            small_tools_bytes = small_tools_bytes.saturating_add(tool_bytes);
            let approx_mtime = now.timestamp() - (idle_hours * 3600.0) as i64;
            small_tools_newest_mtime = small_tools_newest_mtime.max(approx_mtime);
            small_tools_desc.push(format!(
                "{}: [{}]",
                tool_name,
                format_version_list(&old_names, 3)
            ));
        }
    }

    if small_tools_bytes >= min_bytes && !small_tools_desc.is_empty() {
        let idle_hours = ((now.timestamp() - small_tools_newest_mtime).max(0) as f64) / 3600.0;
        out.push(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "old_runtime_versions".into(),
            label: format!(
                "{} superseded tool versions ({}) (preserving newest per tool) (report-only)",
                manager,
                format_version_list(&small_tools_desc, 5),
            ),
            path: Some(installs_dir),
            size_bytes: small_tools_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: superseded {} runtime versions; prune explicitly with `{}`",
                manager, uninstall_hint
            )],
        });
        emitted += 1;
    }

    emitted
}

/// Detector #8a: `pyenv` (`~/.pyenv/versions/*`), preserving `~/.pyenv/version` + newest mtime (skipping symlinks).
fn inspect_old_pyenv_versions(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(versions_dir) = resolve_cache_path("~/.pyenv/versions", home_override) else {
        return 0;
    };
    let versions = list_non_symlink_version_dirs(&versions_dir);
    if versions.len() < 2 {
        return 0;
    }

    let mut preserve: HashSet<String> = HashSet::new();
    if let Some(newest) = versions
        .iter()
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| compare_version_names(&a.0, &b.0)))
    {
        preserve.insert(newest.0.clone());
    }

    if let Some(ver_file) = resolve_cache_path("~/.pyenv/version", home_override)
        && let Ok(raw) = std::fs::read_to_string(ver_file)
    {
        let canon_versions = canonical_or_raw(&versions_dir);
        for tok in raw.split_whitespace() {
            let trimmed = tok.trim();
            if trimmed.is_empty() || trimmed == "system" {
                continue;
            }
            if versions.iter().any(|(v, _, _, _)| v == trimmed) {
                preserve.insert(trimmed.to_string());
            } else {
                // If `~/.pyenv/version` references a pyenv-virtualenv symlink (`~/.pyenv/versions/<venv>`
                // -> `~/.pyenv/versions/<ver>/envs/<venv>`), preserve the backing `<ver>` directory!
                let candidate = versions_dir.join(trimmed);
                if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                    && meta.file_type().is_symlink()
                {
                    let canon = canonical_or_raw(&candidate);
                    if let Ok(rel) = canon.strip_prefix(&canon_versions)
                        && let Some(std::path::Component::Normal(parent_ver)) =
                            rel.components().next()
                    {
                        let parent_name = parent_ver.to_string_lossy().into_owned();
                        if versions.iter().any(|(v, _, _, _)| v == &parent_name) {
                            preserve.insert(parent_name);
                        }
                    }
                }
            }
        }
    }

    let mut superseded: Vec<(String, PathBuf, u64)> = versions
        .into_iter()
        .filter(|(name, _, _, _)| !preserve.contains(name))
        .map(|(name, p, _, dev)| (name, p, dev))
        .collect();
    if superseded.is_empty() {
        return 0;
    }
    superseded.sort_by(|a, b| compare_version_names(&a.0, &b.0));

    let (total_bytes, idle_hours, old_names) = measure_superseded_dirs(&superseded, now, dir_cache);
    if total_bytes < min_bytes || old_names.is_empty() {
        return 0;
    }

    let mut preserved_list: Vec<String> = preserve.into_iter().collect();
    preserved_list.sort_by(|a, b| compare_version_names(b, a));

    out.push(CollectorItem {
        id: String::new(),
        collector: "package_caches".into(),
        kind: "old_runtime_versions".into(),
        label: format!(
            "pyenv superseded Python versions [{}] (preserving: {}) (report-only)",
            format_version_list(&old_names, 5),
            format_version_list(&preserved_list, 3),
        ),
        path: Some(versions_dir),
        size_bytes: total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: superseded pyenv Python versions; remove unused versions with `pyenv uninstall <version>`"
                .into(),
        ],
    });
    1
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUvCpython {
    major: u64,
    minor: u64,
    patch: u64,
    is_final: bool,
    pre_suffix: String,
    flavor: String,
    short_version: String,
}

fn parse_uv_cpython_version(dir_name: &str) -> Option<ParsedUvCpython> {
    let rest = dir_name.strip_prefix("cpython-")?;
    let ver_raw = rest.split('-').next()?;
    let (ver_core, flavor) = match ver_raw.split_once('+') {
        Some((core, flav)) => (core, flav.to_string()),
        None => (ver_raw, String::new()),
    };
    let mut parts = ver_core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let (patch, pre_suffix) = match parts.next() {
        Some(p_str) => {
            let digits_end = p_str
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(p_str.len());
            if digits_end == 0 {
                return None;
            }
            let patch: u64 = p_str[..digits_end].parse().ok()?;
            (patch, p_str[digits_end..].to_string())
        }
        None => (0, String::new()),
    };
    let is_final = pre_suffix.is_empty();
    Some(ParsedUvCpython {
        major,
        minor,
        patch,
        is_final,
        pre_suffix,
        flavor,
        short_version: ver_raw.to_string(),
    })
}

struct UvCpythonEntry {
    parsed: ParsedUvCpython,
    name: String,
    path: PathBuf,
    mtime: i64,
    dev: u64,
}

/// Detector #8a: `uv` managed Pythons (`~/.local/share/uv/python/*`).
/// Preserves the newest patch release per `(major, minor, flavor)` and reports superseded patches.
fn inspect_old_uv_pythons(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(base) = resolve_cache_path("~/.local/share/uv/python", home_override) else {
        return 0;
    };
    let dirs = list_non_symlink_version_dirs(&base);
    let mut groups: BTreeMap<(u64, u64, String), Vec<UvCpythonEntry>> = BTreeMap::new();
    let mut cpython_total = 0usize;

    for (name, path, mtime, dev) in dirs {
        if let Some(parsed) = parse_uv_cpython_version(&name) {
            cpython_total += 1;
            let key = (parsed.major, parsed.minor, parsed.flavor.clone());
            groups.entry(key).or_default().push(UvCpythonEntry {
                parsed,
                name,
                path,
                mtime,
                dev,
            });
        }
    }

    if cpython_total < 2 {
        return 0;
    }

    let mut superseded: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut preserved: Vec<String> = Vec::new();

    for (_key, mut entries) in groups {
        if entries.len() < 2 {
            continue;
        }
        entries.sort_by(|a, b| {
            b.parsed
                .patch
                .cmp(&a.parsed.patch)
                .then_with(|| b.parsed.is_final.cmp(&a.parsed.is_final))
                .then_with(|| b.parsed.pre_suffix.cmp(&a.parsed.pre_suffix))
                .then_with(|| b.mtime.cmp(&a.mtime))
                .then_with(|| b.name.cmp(&a.name))
        });
        preserved.push(entries[0].parsed.short_version.clone());
        for entry in entries.into_iter().skip(1) {
            superseded.push((entry.parsed.short_version, entry.path, entry.dev));
        }
    }

    if superseded.is_empty() {
        return 0;
    }
    superseded.sort_by(|a, b| compare_version_names(&a.0, &b.0));

    let (total_bytes, idle_hours, old_names) = measure_superseded_dirs(&superseded, now, dir_cache);
    if total_bytes < min_bytes || old_names.is_empty() {
        return 0;
    }

    preserved.sort_by(|a, b| compare_version_names(b, a));
    out.push(CollectorItem {
        id: String::new(),
        collector: "package_caches".into(),
        kind: "old_runtime_versions".into(),
        label: format!(
            "uv superseded Python versions [{}] (preserving: {}) (report-only)",
            format_version_list(&old_names, 5),
            format_version_list(&preserved, 4),
        ),
        path: Some(base),
        size_bytes: total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: superseded uv-managed Python patch versions; remove unused versions with `uv python uninstall <version>`"
                .into(),
        ],
    });
    1
}

/// Detector #8a: `conda` / `mamba` idle environments (`>= 30d`, `>= min_bytes`), strictly report-only.
fn inspect_idle_conda_mamba_envs(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    const CONDA_ENV_IDLE_HOURS: f64 = 30.0 * 24.0;

    let env_roots: [(&str, &str); 4] = [
        ("miniconda3", "~/miniconda3/envs"),
        ("miniforge3", "~/miniforge3/envs"),
        ("conda", "~/.conda/envs"),
        ("mamba", "~/.local/share/mamba/envs"),
    ];

    let mut candidates: Vec<(&str, String, PathBuf, u64)> = Vec::new();
    let mut local_seen: HashSet<PathBuf> = HashSet::new();

    for (manager, raw_root) in env_roots {
        let Some(root) = resolve_cache_path(raw_root, home_override) else {
            continue;
        };
        for (env_name, env_dir, _, dev) in list_non_symlink_version_dirs(&root) {
            let canon = canonical_or_raw(&env_dir);
            if !local_seen.insert(canon) {
                continue;
            }
            candidates.push((manager, env_name, env_dir, dev));
        }
    }
    candidates.sort_by(|a, b| a.2.cmp(&b.2));

    let eval_one = |(manager, env_name, env_dir, dev): &(&str, String, PathBuf, u64)| -> Option<CollectorItem> {
        let stats = measure_directory_cached_with_delta(
            dir_cache.cache,
            env_dir,
            *dev,
            now.timestamp(),
            PKG_SCAN_STABLE_SECS,
            RADAR_DIR_CACHE_TTL_SECS,
            dir_cache.delta,
        )
        .ok()?;
        if stats.total_bytes < min_bytes {
            return None;
        }
        let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
        if idle_hours < CONDA_ENV_IDLE_HOURS {
            return None;
        }
        let idle_days = (idle_hours / 24.0).floor() as u64;
        Some(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "old_runtime_versions".into(),
            label: format!(
                "Idle {} environment '{}' (idle {}d) (report-only)",
                manager, env_name, idle_days
            ),
            path: Some(env_dir.clone()),
            size_bytes: stats.total_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![format!(
                "report-only: conda/mamba environment idle >= 30d; review and remove explicitly with `conda env remove -n {}`",
                env_name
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

/// Detector #8a: `sdkman` (`~/.sdkman/candidates/<tool>/*`), preserving `current` symlink target + newest mtime.
fn inspect_old_sdkman_candidates(
    home_override: Option<&Path>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> usize {
    let Some(candidates_dir) = resolve_cache_path("~/.sdkman/candidates", home_override) else {
        return 0;
    };
    let mut tools = list_non_symlink_version_dirs(&candidates_dir);
    if tools.is_empty() {
        return 0;
    }
    tools.sort_by(|a, b| a.0.cmp(&b.0));

    let mut emitted = 0usize;
    let mut small_tools_bytes = 0u64;
    let mut small_tools_newest_mtime = 0i64;
    let mut small_tools_desc: Vec<String> = Vec::new();

    for (tool_name, tool_dir, _, _) in tools {
        let versions = list_non_symlink_version_dirs(&tool_dir);
        if versions.len() < 2 {
            continue;
        }

        let mut preserve: HashSet<String> = HashSet::new();
        if let Some(newest) = versions
            .iter()
            .max_by(|a, b| a.2.cmp(&b.2).then_with(|| compare_version_names(&a.0, &b.0)))
        {
            preserve.insert(newest.0.clone());
        }

        // Preserve `current` symlink target (relative or absolute).
        let current_link = tool_dir.join("current");
        if let Ok(meta) = std::fs::symlink_metadata(&current_link)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&current_link)
        {
            let resolved = if target.is_absolute() {
                target
            } else {
                tool_dir.join(target)
            };
            if let Some(ver_name) = resolved.file_name().map(|s| s.to_string_lossy().into_owned())
                && versions.iter().any(|(v, _, _, _)| v == &ver_name)
            {
                preserve.insert(ver_name);
            }
        }

        let mut superseded: Vec<(String, PathBuf, u64)> = versions
            .into_iter()
            .filter(|(name, _, _, _)| !preserve.contains(name))
            .map(|(name, p, _, dev)| (name, p, dev))
            .collect();
        if superseded.is_empty() {
            continue;
        }
        superseded.sort_by(|a, b| compare_version_names(&a.0, &b.0));

        let (tool_bytes, idle_hours, old_names) =
            measure_superseded_dirs(&superseded, now, dir_cache);
        if old_names.is_empty() || tool_bytes == 0 {
            continue;
        }

        let mut preserved_list: Vec<String> = preserve.into_iter().collect();
        preserved_list.sort_by(|a, b| compare_version_names(b, a));

        if tool_bytes >= min_bytes {
            out.push(CollectorItem {
                id: String::new(),
                collector: "package_caches".into(),
                kind: "old_runtime_versions".into(),
                label: format!(
                    "sdkman superseded {} versions [{}] (preserving: {}) (report-only)",
                    tool_name,
                    format_version_list(&old_names, 5),
                    format_version_list(&preserved_list, 3),
                ),
                path: Some(tool_dir),
                size_bytes: tool_bytes,
                reclaimable_bytes: 0,
                idle_hours: Some(idle_hours),
                eligible: false,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec![format!(
                    "report-only: superseded sdkman {} versions; remove unused versions with `sdk uninstall {} <version>`",
                    tool_name, tool_name
                )],
            });
            emitted += 1;
        } else {
            small_tools_bytes = small_tools_bytes.saturating_add(tool_bytes);
            let approx_mtime = now.timestamp() - (idle_hours * 3600.0) as i64;
            small_tools_newest_mtime = small_tools_newest_mtime.max(approx_mtime);
            small_tools_desc.push(format!(
                "{}: [{}]",
                tool_name,
                format_version_list(&old_names, 3)
            ));
        }
    }

    if small_tools_bytes >= min_bytes && !small_tools_desc.is_empty() {
        let idle_hours = ((now.timestamp() - small_tools_newest_mtime).max(0) as f64) / 3600.0;
        out.push(CollectorItem {
            id: String::new(),
            collector: "package_caches".into(),
            kind: "old_runtime_versions".into(),
            label: format!(
                "sdkman superseded candidate versions ({}) (preserving current + newest) (report-only)",
                format_version_list(&small_tools_desc, 5),
            ),
            path: Some(candidates_dir),
            size_bytes: small_tools_bytes,
            reclaimable_bytes: 0,
            idle_hours: Some(idle_hours),
            eligible: false,
            action: crate::config::CollectorAction::Report,
            prune_op: CollectorPruneOp::None,
            block_reasons: vec![
                "report-only: superseded sdkman candidate versions; remove unused versions with `sdk uninstall <candidate> <version>`"
                    .into(),
            ],
        });
        emitted += 1;
    }

    emitted
}

/// Detector #8a: Go module download cache (`~/go/pkg/mod/cache/download`), strictly report-only.
fn inspect_go_mod_download_cache(
    home_override: Option<&Path>,
    seen_paths: &mut HashSet<PathBuf>,
    min_bytes: u64,
    now: DateTime<Utc>,
    dir_cache: DirCacheView<'_>,
    out: &mut Vec<CollectorItem>,
) -> bool {
    let Some(path) = resolve_cache_path("~/go/pkg/mod/cache/download", home_override) else {
        return false;
    };
    if is_hard_denied_path(&path) || is_path_seen_or_overlapping(seen_paths, &path) {
        return false;
    }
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
        PKG_SCAN_STABLE_SECS,
        RADAR_DIR_CACHE_TTL_SECS,
        dir_cache.delta,
    ) else {
        return false;
    };
    if stats.total_bytes < min_bytes {
        return false;
    }
    insert_seen_path(seen_paths, &path);
    let idle_hours = ((now.timestamp() - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
    out.push(CollectorItem {
        id: String::new(),
        collector: "package_caches".into(),
        kind: "go_mod_download_cache".into(),
        label: "Go module download cache (~/go/pkg/mod/cache/download) (report-only)".into(),
        path: Some(path),
        size_bytes: stats.total_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(idle_hours),
        eligible: false,
        action: crate::config::CollectorAction::Report,
        prune_op: CollectorPruneOp::None,
        block_reasons: vec![
            "report-only: Go module zip download cache; prune explicitly with `go clean -modcache`"
                .into(),
        ],
    });
    true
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
            None,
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
            None,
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
            None,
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
            None,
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

    #[test]
    fn detector_7a_discovers_macos_container_and_browser_caches_with_seen_paths_dedup() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let state_dir = tmp.path().join("state");
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::hours(240)).timestamp();

        let make_file = |rel: &str, size_mib: u64| {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(size_mib * 1024 * 1024).unwrap();
            set_mtime_secs(&p, old_ts);
            set_mtime_secs(p.parent().unwrap(), old_ts);
        };

        // 1. macOS sandboxed app container + group container caches (report-only!)
        make_file(
            "Library/Containers/com.example.DesignApp/Data/Library/Caches/thumbs.bin",
            4,
        );
        make_file(
            "Library/Group Containers/group.com.example.Suite/Library/Caches/shared.bin",
            3,
        );
        // Apple system daemon containers MUST be skipped!
        for daemon in [
            "com.apple.bird",
            "com.apple.CloudKit",
            "com.apple.cloudd",
            "com.apple.mediaanalysisd",
            "com.apple.photoanalysisd",
            "com.apple.siriknowledged",
        ] {
            make_file(
                &format!("Library/Containers/{}/Data/Library/Caches/sys.bin", daemon),
                5,
            );
        }
        // CoreDevice container: already covered when `"coredevice"` is in `cfg.targets` -> must NOT double-count!
        make_file(
            "Library/Containers/com.apple.CoreDevice.CoreDeviceService/Data/Library/Caches/dev.bin",
            4,
        );

        // 2. Browser & Electron disposable caches (macOS + Linux layouts)
        make_file("Library/Caches/Google/Chrome/cache.bin", 6);
        make_file(
            "Library/Application Support/Google/Chrome/Default/Service Worker/CacheStorage/sw.bin",
            5,
        );
        make_file(
            "Library/Application Support/Google/Chrome/Profile 1/Code Cache/js.bin",
            3,
        );
        // Cookies/History MUST NEVER be scanned or reported!
        make_file("Library/Application Support/Google/Chrome/Default/Cookies", 20);
        make_file(
            "Library/Application Support/Slack/Service Worker/CacheStorage/slack.bin",
            4,
        );
        make_file(".cache/google-chrome/linux_cache.bin", 7);
        make_file(".config/discord/Cache/disc.bin", 3);
        make_file(
            ".config/chromium/Default/Service Worker/CacheStorage/cr.bin",
            2,
        );

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["coredevice".into()],
        };

        let mut next_id = 1;
        let rep = collect_with_cache_in_home(
            &cfg,
            home,
            now,
            &idle_proc_snap(),
            Some(&cache),
            &mut next_id,
        );
        assert!(rep.ok);

        // Container caches: ONLY DesignApp + group.com.example.Suite (no Apple daemons, no double-counted CoreDevice).
        let containers: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "macos_container_cache")
            .collect();
        assert_eq!(containers.len(), 2, "got containers: {:?}", containers);
        assert!(
            containers
                .iter()
                .any(|i| i.label.contains("com.example.DesignApp"))
        );
        assert!(
            containers
                .iter()
                .any(|i| i.label.contains("group.com.example.Suite"))
        );
        for c in &containers {
            assert!(!c.eligible);
            assert_eq!(c.action, CollectorAction::Report);
            assert!(matches!(c.prune_op, CollectorPruneOp::None));
        }
        assert_eq!(
            rep.items
                .iter()
                .filter(|i| i.kind == "coredevice_cache")
                .count(),
            1
        );

        // Browser/Electron caches: all 7 disposable caches found, strictly report-only, NO Cookies!
        let browsers: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "browser_profile_cache")
            .collect();
        assert_eq!(browsers.len(), 7, "got browsers: {:?}", browsers);
        for b in &browsers {
            assert!(!b.eligible);
            assert_eq!(b.action, CollectorAction::Report);
            assert!(matches!(b.prune_op, CollectorPruneOp::None));
            assert!(!b.label.contains("Cookies"));
        }

        // Deduplication check: neither `~/Library/Caches/Google` nor `~/.cache/google-chrome`
        // should be double-counted as `unlisted_cache`!
        assert!(
            !rep.items.iter().any(|i| i.kind == "unlisted_cache"
                && (i.label.contains("Google") || i.label.contains("google-chrome"))),
            "browser cache was double-counted as unlisted_cache: {:?}",
            rep.items
        );

        // Also test reverse dedup: when `xdg_cache_untracked` / `macos_library_caches_untracked`
        // ALREADY measured a >= 512 MiB `~/Library/Caches/Google` or `~/.cache/google-chrome`,
        // `browser_profile_cache` MUST NOT double-count them!
        make_file("Library/Caches/Google/Chrome/huge.bin", 550);
        make_file(".cache/google-chrome/huge.bin", 550);
        let cfg_untracked = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec![
                "coredevice".into(),
                "macos_library_caches_untracked".into(),
                "xdg_cache_untracked".into(),
            ],
        };
        let mut next_id = 1;
        let rep_dedup = collect_with_cache_in_home(
            &cfg_untracked,
            home,
            now,
            &idle_proc_snap(),
            None,
            &mut next_id,
        );
        let chrome_cache_hits = rep_dedup
            .items
            .iter()
            .filter(|i| {
                i.path.as_ref().is_some_and(|p| {
                    p.ends_with("Library/Caches/Google")
                        || p.ends_with("Library/Caches/Google/Chrome")
                })
            })
            .count();
        assert_eq!(
            chrome_cache_hits, 1,
            "Library/Caches/Google(/Chrome) must appear once, got: {:?}",
            rep_dedup.items
        );
        let linux_chrome_hits = rep_dedup
            .items
            .iter()
            .filter(|i| {
                i.path
                    .as_ref()
                    .is_some_and(|p| p.ends_with(".cache/google-chrome"))
            })
            .count();
        assert_eq!(
            linux_chrome_hits, 1,
            ".cache/google-chrome must appear once, got: {:?}",
            rep_dedup.items
        );

        // Opt-out flags `!container_caches` and `!browser_caches` MUST suppress both passes.
        let cfg_optout = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec![
                "!container_caches".into(),
                "!browser_caches".into(),
                "!unlisted_caches".into(),
            ],
        };
        let mut next_id = 1;
        let rep_optout = collect_with_cache_in_home(
            &cfg_optout,
            home,
            now,
            &idle_proc_snap(),
            None,
            &mut next_id,
        );
        assert!(
            !rep_optout
                .items
                .iter()
                .any(|i| i.kind == "macos_container_cache" || i.kind == "browser_profile_cache")
        );
    }

    #[test]
    fn detector_8a_discovers_superseded_runtime_managers_and_go_mod_cache_preserving_active() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let state_dir = tmp.path().join("state");
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).timestamp();
        let mid_ts = (now - chrono::Duration::days(15)).timestamp();
        let new_ts = (now - chrono::Duration::hours(2)).timestamp();

        let make_dir_file = |dir_rel: &str, file: &str, size_mib: u64, mtime: i64| {
            let dir = home.join(dir_rel);
            std::fs::create_dir_all(&dir).unwrap();
            let p = dir.join(file);
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(size_mib * 1024 * 1024).unwrap();
            set_mtime_secs(&p, mtime);
            set_mtime_secs(&dir, mtime);
        };

        // 1. nvm: v18.19.0 (old, 2 MiB), v20.11.1 (default alias, mid, 3 MiB), v22.1.0 (newest, 4 MiB)
        //    -> MUST preserve v20.11.1 (default) AND v22.1.0 (newest), counting ONLY v18.19.0 (2 MiB)!
        make_dir_file(".nvm/versions/node/v18.19.0", "node", 2, old_ts);
        make_dir_file(".nvm/versions/node/v20.11.1", "node", 3, mid_ts);
        make_dir_file(".nvm/versions/node/v22.1.0", "node", 4, new_ts);
        std::fs::create_dir_all(home.join(".nvm/alias")).unwrap();
        std::fs::write(home.join(".nvm/alias/default"), "20\n").unwrap();

        // 2. fnm: v16.20.0 (old, 3 MiB), v20.10.0 (default symlink, mid, 4 MiB), v22.0.0 (newest, 5 MiB)
        //    -> MUST count ONLY v16.20.0 (3 MiB)!
        make_dir_file(".local/share/fnm/node-versions/v16.20.0", "bin", 3, old_ts);
        make_dir_file(".local/share/fnm/node-versions/v20.10.0", "bin", 4, mid_ts);
        make_dir_file(".local/share/fnm/node-versions/v22.0.0", "bin", 5, new_ts);
        std::fs::create_dir_all(home.join(".local/share/fnm/aliases")).unwrap();
        symlink(
            home.join(".local/share/fnm/node-versions/v20.10.0/installation"),
            home.join(".local/share/fnm/aliases/default"),
        )
        .unwrap();

        // 3. mise: node has 18.0.0 (old, 3 MiB) + 20.0.0 (new, 5 MiB) + symlink `latest` (skipped!)
        //    Single-version tool `zig/0.13.0` MUST NOT be reported!
        make_dir_file(".local/share/mise/installs/node/18.0.0", "node", 3, old_ts);
        make_dir_file(".local/share/mise/installs/node/20.0.0", "node", 5, new_ts);
        symlink(
            "20.0.0",
            home.join(".local/share/mise/installs/node/latest"),
        )
        .unwrap();
        make_dir_file(".local/share/mise/installs/zig/0.13.0", "zig", 10, old_ts);

        // 4. pyenv: 3.10.12 (old, 4 MiB), 3.11.9 (in ~/.pyenv/version, mid, 5 MiB), 3.12.5 (newest, 6 MiB)
        //    plus virtualenv symlink `myenv` MUST be skipped!
        make_dir_file(".pyenv/versions/3.10.12", "python", 4, old_ts);
        make_dir_file(".pyenv/versions/3.11.9", "python", 5, mid_ts);
        make_dir_file(".pyenv/versions/3.12.5", "python", 6, new_ts);
        symlink(
            home.join(".pyenv/versions/3.11.9"),
            home.join(".pyenv/versions/myenv"),
        )
        .unwrap();
        std::fs::write(home.join(".pyenv/version"), "3.11.9\n").unwrap();

        // 5. uv managed Pythons:
        //    - cpython-3.11.10 (only 3.11 -> preserved!)
        //    - cpython-3.12.4 (superseded patch, 3 MiB) + cpython-3.12.9 (newest 3.12 -> preserved!)
        make_dir_file(
            ".local/share/uv/python/cpython-3.11.10-macos-aarch64-none",
            "python3",
            5,
            old_ts,
        );
        make_dir_file(
            ".local/share/uv/python/cpython-3.12.4-macos-aarch64-none",
            "python3",
            3,
            old_ts,
        );
        make_dir_file(
            ".local/share/uv/python/cpython-3.12.9-macos-aarch64-none",
            "python3",
            6,
            new_ts,
        );

        // 6. conda/mamba idle envs: `legacy_ml` (45d idle, 4 MiB -> reported!) vs `active_ml` (15d idle -> NOT reported!)
        make_dir_file("miniforge3/envs/legacy_ml", "lib.so", 4, old_ts);
        make_dir_file("miniforge3/envs/active_ml", "lib.so", 4, mid_ts);

        // 7. sdkman: java has 11.0.22-tem (old, 5 MiB), 17.0.9-tem (`current` symlink, mid, 6 MiB), 21.0.2-tem (newest, 7 MiB)
        make_dir_file(".sdkman/candidates/java/11.0.22-tem", "java", 5, old_ts);
        make_dir_file(".sdkman/candidates/java/17.0.9-tem", "java", 6, mid_ts);
        make_dir_file(".sdkman/candidates/java/21.0.2-tem", "java", 7, new_ts);
        symlink("17.0.9-tem", home.join(".sdkman/candidates/java/current")).unwrap();

        // 8. Go module download cache (`~/go/pkg/mod/cache/download`, 6 MiB) -> `go_mod_download_cache`!
        make_dir_file("go/pkg/mod/cache/download", "mod.zip", 6, old_ts);

        let cache = DirSizeCache::open(&state_dir).unwrap();
        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec![],
        };

        let mut next_id = 1;
        let rep = collect_with_cache_in_home(
            &cfg,
            home,
            now,
            &idle_proc_snap(),
            Some(&cache),
            &mut next_id,
        );
        assert!(rep.ok);

        let find_runtime = |needle: &str| -> &CollectorItem {
            rep.items
                .iter()
                .find(|i| i.kind == "old_runtime_versions" && i.label.contains(needle))
                .unwrap_or_else(|| {
                    panic!(
                        "missing old_runtime_versions matching '{}'; items: {:?}",
                        needle, rep.items
                    )
                })
        };

        let nvm = find_runtime("nvm superseded Node versions");
        assert_eq!(nvm.size_bytes, 2 * 1024 * 1024);
        assert!(nvm.label.contains("v18.19.0"));
        assert!(nvm.label.contains("v20.11.1"));
        assert!(nvm.label.contains("v22.1.0"));

        let fnm = find_runtime("fnm superseded Node versions");
        assert_eq!(fnm.size_bytes, 3 * 1024 * 1024);
        assert!(fnm.label.contains("v16.20.0"));
        assert!(fnm.label.contains("v20.10.0"));

        let mise = find_runtime("mise superseded node versions");
        assert_eq!(mise.size_bytes, 3 * 1024 * 1024);
        assert!(mise.label.contains("18.0.0"));
        assert!(mise.label.contains("20.0.0"));
        assert!(!rep.items.iter().any(|i| i.label.contains("zig")));

        let pyenv = find_runtime("pyenv superseded Python versions");
        assert_eq!(pyenv.size_bytes, 4 * 1024 * 1024);
        assert!(pyenv.label.contains("3.10.12"));
        assert!(pyenv.label.contains("3.11.9"));
        assert!(pyenv.label.contains("3.12.5"));

        let uv_py = find_runtime("uv superseded Python versions");
        assert_eq!(uv_py.size_bytes, 3 * 1024 * 1024);
        assert!(uv_py.label.contains("3.12.4"));
        assert!(uv_py.label.contains("3.12.9"));
        assert!(!uv_py.label.contains("3.11.10"));

        let conda = find_runtime("Idle miniforge3 environment 'legacy_ml'");
        assert_eq!(conda.size_bytes, 4 * 1024 * 1024);
        assert!(!rep.items.iter().any(|i| i.label.contains("active_ml")));

        let sdkman = find_runtime("sdkman superseded java versions");
        assert_eq!(sdkman.size_bytes, 5 * 1024 * 1024);
        assert!(sdkman.label.contains("11.0.22-tem"));
        assert!(sdkman.label.contains("17.0.9-tem"));
        assert!(sdkman.label.contains("21.0.2-tem"));

        let go_mod = rep
            .items
            .iter()
            .find(|i| i.kind == "go_mod_download_cache")
            .expect("missing go_mod_download_cache");
        assert_eq!(go_mod.size_bytes, 6 * 1024 * 1024);
        assert!(go_mod.block_reasons[0].contains("go clean -modcache"));

        // EVERY SINGLE Detector #8a item MUST be strictly report-only!
        for item in &rep.items {
            assert!(!item.eligible, "{} must not be eligible", item.label);
            assert_eq!(item.action, CollectorAction::Report);
            assert!(matches!(item.prune_op, CollectorPruneOp::None));
        }

        // Second scan with clean FsChangeDelta MUST hit DirSizeCache (0 new misses)!
        let (_, misses_before) = cache.stats();
        let clean_delta = FsChangeDelta {
            available: true,
            source: "test:clean".into(),
            ..Default::default()
        };
        let mut next_id = 1;
        let rep_warm = collect_inner(
            &cfg,
            Some(home),
            now,
            &idle_proc_snap(),
            DirCacheView {
                cache: Some(&cache),
                delta: Some(&clean_delta),
            },
            None,
            None,
            &mut next_id,
        );
        assert_eq!(rep_warm.items.len(), rep.items.len());
        let (hits_after, misses_after) = cache.stats();
        assert_eq!(misses_after, misses_before);
        assert!(hits_after >= 8, "expected warm cache hits, got {}", hits_after);

        // `"!old_toolchains"` MUST opt out of ALL #8a runtime detectors!
        let cfg_optout = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["!old_toolchains".into()],
        };
        let mut next_id = 1;
        let rep_optout = collect_with_cache_in_home(
            &cfg_optout,
            home,
            now,
            &idle_proc_snap(),
            None,
            &mut next_id,
        );
        assert!(
            !rep_optout
                .items
                .iter()
                .any(|i| i.kind == "old_runtime_versions" || i.kind == "go_mod_download_cache")
        );
    }

    #[test]
    fn detector_5_surfaces_shipit_named_app_caches_stale_local_bin_and_uses_10m_stability() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let state_dir = tmp.path().join("state");
        let now = Utc::now();
        // 15 minutes idle (900s >= 600s PKG_SCAN_STABLE_SECS, < 24h CACHE_DIR_STABLE_SECS)
        let idle_15m_ts = (now - chrono::Duration::minutes(15)).timestamp();

        let make_sparse = |rel: &str, size_mib: u64, mtime: i64| {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_len(size_mib * 1024 * 1024).unwrap();
            set_mtime_secs(&p, mtime);
            set_mtime_secs(p.parent().unwrap(), mtime);
        };

        // 1. Squirrel.Mac *.ShipIt cache
        make_sparse("Library/Caches/com.t3code.app.ShipIt/update.zip", 5, idle_15m_ts);
        // 2. Named macOS app caches: Arc, com.openai.codex, swiftpm-testing-helper
        make_sparse("Library/Caches/Arc/cache.bin", 4, idle_15m_ts);
        make_sparse("Library/Caches/com.openai.codex/runtime.bin", 6, idle_15m_ts);
        make_sparse("Library/Caches/swiftpm-testing-helper/test.bin", 3, idle_15m_ts);
        // 3. Stale .old/.bak binaries in ~/.local/bin (>= 50 MiB reported; < 50 MiB or normal skipped!)
        make_sparse(".local/bin/agy.1798182821512017400.old", 80, idle_15m_ts);
        make_sparse(".local/bin/cli.bak", 60, idle_15m_ts);
        make_sparse(".local/bin/small.old", 10, idle_15m_ts);
        make_sparse(".local/bin/agy", 80, idle_15m_ts);

        let cache = DirSizeCache::open(&state_dir).unwrap();
        // Legacy host policy without explicit shipit_updaters/arc_cache/codex_app_cache/swiftpm targets:
        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec![],
        };

        let mut next_id = 1;
        let rep = collect_with_cache_in_home(
            &cfg,
            home,
            now,
            &idle_proc_snap(),
            Some(&cache),
            &mut next_id,
        );
        assert!(rep.ok);

        // Verify exact kinds, labels, strictly report-only invariants, and ZERO double-counting in `unlisted_cache`!
        let shipit = rep
            .items
            .iter()
            .find(|i| i.kind == "electron_shipit_cache")
            .expect("missing electron_shipit_cache");
        assert!(shipit.label.contains("Electron/Squirrel auto-updater staging (com.t3code.app.ShipIt) (report-only)"));
        assert!(!shipit.eligible);
        assert_eq!(shipit.action, CollectorAction::Report);
        assert!(matches!(shipit.prune_op, CollectorPruneOp::None));

        let arc = rep
            .items
            .iter()
            .find(|i| i.kind == "browser_profile_cache" && i.path.as_ref().is_some_and(|p| p.ends_with("Library/Caches/Arc")))
            .expect("missing Arc browser_profile_cache");
        assert!(!arc.eligible);
        assert_eq!(arc.action, CollectorAction::Report);

        let codex = rep
            .items
            .iter()
            .find(|i| i.kind == "codex_app_cache")
            .expect("missing codex_app_cache");
        assert!(!codex.eligible);
        assert_eq!(codex.action, CollectorAction::Report);
        assert!(matches!(codex.prune_op, CollectorPruneOp::None));

        let swiftpm = rep
            .items
            .iter()
            .find(|i| i.kind == "swiftpm_testing_cache")
            .expect("missing swiftpm_testing_cache");
        assert!(!swiftpm.eligible);
        assert_eq!(swiftpm.action, CollectorAction::Report);
        assert!(matches!(swiftpm.prune_op, CollectorPruneOp::None));

        // NONE of those 4 should be double-counted as `unlisted_cache`!
        assert!(
            !rep.items.iter().any(|i| i.kind == "unlisted_cache"),
            "named/ShipIt caches must never double-count as unlisted_cache: {:?}",
            rep.items
        );

        // Exactly 2 stale updater binaries (>= 50 MiB .old & .bak ONLY)!
        let stale_bins: Vec<_> = rep
            .items
            .iter()
            .filter(|i| i.kind == "stale_updater_binary")
            .collect();
        assert_eq!(stale_bins.len(), 2, "got stale_bins: {:?}", stale_bins);
        assert!(stale_bins.iter().any(|i| i.label.contains("agy.1798182821512017400.old")));
        assert!(stale_bins.iter().any(|i| i.label.contains("cli.bak")));
        for b in &stale_bins {
            assert!(!b.eligible);
            assert_eq!(b.action, CollectorAction::Report);
            assert!(matches!(b.prune_op, CollectorPruneOp::None));
            assert_eq!(b.reclaimable_bytes, 0);
        }

        // Speedup #5 verification: even WITHOUT FsChangeDelta, a second scan 15 minutes after mtime
        // hits DirSizeCache for ALL 4 cache dirs thanks to PKG_SCAN_STABLE_SECS (600s)!
        let (hits_before, misses_before) = cache.stats();
        let mut next_id2 = 1;
        let rep_warm = collect_with_cache_in_home(
            &cfg,
            home,
            now + chrono::Duration::seconds(30),
            &idle_proc_snap(),
            Some(&cache),
            &mut next_id2,
        );
        let (hits_after, misses_after) = cache.stats();
        assert_eq!(rep_warm.items.len(), rep.items.len());
        assert_eq!(
            hits_after - hits_before,
            4,
            "all 4 dirs idle 15m (>= 10m PKG_SCAN_STABLE_SECS) must hit DirSizeCache without delta"
        );
        assert_eq!(misses_after, misses_before);
    }

    #[test]
    fn native_cache_noop_cooldown_blocks_within_24h_and_resets_on_expiry_or_growth() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let state_dir = tmp.path().join("state");
        let brew_dir = home.join("Library/Caches/Homebrew");
        std::fs::create_dir_all(&brew_dir).unwrap();
        let f = std::fs::File::create(brew_dir.join("pkg.bottle.tar.gz")).unwrap();
        let initial_bytes = 5 * 1024 * 1024;
        f.set_len(initial_bytes).unwrap();

        let now = Utc::now();
        let cold_ts = (now - chrono::Duration::hours(48)).timestamp();
        set_mtime_secs(&brew_dir.join("pkg.bottle.tar.gz"), cold_ts);
        set_mtime_secs(&brew_dir, cold_ts);

        let cfg = PackageCachesCollectorConfig {
            enabled: true,
            action: CollectorAction::Prune,
            idle_hours: 168,
            native_prune_cooldown_hours: 1,
            min_size_mib: 1,
            targets: vec!["homebrew".into()],
        };

        // 1. Before any cooldown: eligible and reclaimable.
        let mut next_id = 1;
        let rep_before = collect_inner(
            &cfg,
            Some(home),
            now,
            &idle_proc_snap(),
            DirCacheView {
                cache: None,
                delta: None,
            },
            None,
            None,
            &mut next_id,
        );
        assert_eq!(rep_before.items.len(), 1);
        assert!(rep_before.items[0].eligible);
        assert!(rep_before.reclaimable_bytes >= initial_bytes);

        // 2. Arm 24h cooldown after a 0-byte no-op prune: MUST block 1h later and report 0 reclaimable!
        record_prune_noop(&state_dir, &brew_dir, now.timestamp(), initial_bytes, 0);
        let loaded = load_prune_cooldowns(&state_dir);
        let mut next_id = 1;
        let rep_cooled = collect_inner(
            &cfg,
            Some(home),
            now + chrono::Duration::hours(1),
            &idle_proc_snap(),
            DirCacheView {
                cache: None,
                delta: None,
            },
            None,
            Some(&loaded),
            &mut next_id,
        );
        assert_eq!(rep_cooled.items.len(), 1);
        assert!(!rep_cooled.items[0].eligible);
        assert_eq!(rep_cooled.reclaimable_bytes, 0);
        assert!(
            rep_cooled.items[0]
                .block_reasons
                .iter()
                .any(|b| b.contains("24h cooldown"))
        );

        // 3. After 24h expiry: becomes eligible again.
        let mut next_id = 1;
        let rep_expired = collect_inner(
            &cfg,
            Some(home),
            now + chrono::Duration::hours(25),
            &idle_proc_snap(),
            DirCacheView {
                cache: None,
                delta: None,
            },
            None,
            Some(&loaded),
            &mut next_id,
        );
        assert!(rep_expired.items[0].eligible);

        // 4. Growth >= 64 MiB invalidates cooldown early!
        assert!(
            loaded
                .active_block(
                    &brew_dir,
                    initial_bytes + NATIVE_PRUNE_GROWTH_RESET_BYTES,
                    (now + chrono::Duration::hours(1)).timestamp()
                )
                .is_none()
        );

        // 5. Explicit clear removes cooldown immediately.
        clear_prune_cooldown(&state_dir, &brew_dir);
        let cleared = load_prune_cooldowns(&state_dir);
        assert!(
            cleared
                .active_block(&brew_dir, initial_bytes, (now + chrono::Duration::hours(1)).timestamp())
                .is_none()
        );
    }
}

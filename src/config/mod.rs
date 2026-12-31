pub mod project;

use crate::error::{Result, WsgcError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Report,
    Quarantine,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactClass {
    BuildCache,
    WorktreeDehydrate,
    SimOutput,
    ExperimentRuns,
    WorktreePrune,
    UnknownLarge,
}

impl ArtifactClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BuildCache => "build_cache",
            Self::WorktreeDehydrate => "worktree_dehydrate",
            Self::SimOutput => "sim_output",
            Self::ExperimentRuns => "experiment_runs",
            Self::WorktreePrune => "worktree_prune",
            Self::UnknownLarge => "unknown_large",
        }
    }

    pub fn is_regenerable_cache(&self) -> bool {
        matches!(self, Self::BuildCache | Self::WorktreeDehydrate)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClassAction {
    #[default]
    Report,
    Quarantine,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RootKind {
    #[default]
    Projects,
    Worktrees,
    WorkerPool,
    Caches,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CollectorAction {
    #[default]
    Report,
    Prune,
}

pub use crate::collectors::fs_health::FsHealthCollectorConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CollectorsConfig {
    #[serde(default)]
    pub nix_store: NixStoreCollectorConfig,
    #[serde(default)]
    pub containers: ContainersCollectorConfig,
    #[serde(default)]
    pub xcode_simulators: XcodeSimulatorsCollectorConfig,
    #[serde(default)]
    pub package_caches: PackageCachesCollectorConfig,
    #[serde(default)]
    pub tmp_scratch: TmpScratchCollectorConfig,
    #[serde(default)]
    pub vm_storage: VmStorageCollectorConfig,
    #[serde(default)]
    pub dedup: DedupCollectorConfig,
    #[serde(default)]
    pub system_junk: SystemJunkCollectorConfig,
    #[serde(default)]
    pub fs_health: FsHealthCollectorConfig,
    #[serde(default)]
    pub ai_sessions: AiSessionsCollectorConfig,
    #[serde(default = "MlModelsCollectorConfig::default_enabled")]
    pub ml_models: MlModelsCollectorConfig,
    #[serde(default = "SqliteBloatCollectorConfig::default_enabled")]
    pub sqlite_bloat: SqliteBloatCollectorConfig,
    #[serde(default = "RedundantArchivesCollectorConfig::default_enabled")]
    pub redundant_archives: RedundantArchivesCollectorConfig,
    #[serde(default = "GitLfsCollectorConfig::default_enabled")]
    pub git_lfs: GitLfsCollectorConfig,
}

fn default_collectors_for_toml() -> CollectorsConfig {
    CollectorsConfig {
        ml_models: MlModelsCollectorConfig::default_enabled(),
        sqlite_bloat: SqliteBloatCollectorConfig::default_enabled(),
        redundant_archives: RedundantArchivesCollectorConfig::default_enabled(),
        git_lfs: GitLfsCollectorConfig::default_enabled(),
        ..CollectorsConfig::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NixStoreCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_true")]
    pub scan_dead_paths: bool,
    #[serde(default = "default_true")]
    pub scan_old_generations: bool,
    #[serde(default = "default_true")]
    pub scan_stale_gcroots: bool,
    #[serde(default = "default_keep_generations")]
    pub keep_generations: usize,
    #[serde(default = "default_generation_min_age_days")]
    pub generation_min_age_days: u64,
    #[serde(default = "default_true")]
    pub scan_user_nix_cache: bool,
    #[serde(default = "default_collector_cache_idle_hours")]
    pub cache_idle_hours: u64,
    #[serde(default = "default_nix_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Opt-in: allow pruning old user Nix profile generations (`nix-env --delete-generations +<keep>`).
    #[serde(default)]
    pub prune_old_user_generations: bool,
    /// Opt-in: allow removing user-owned stale `result` / `/tmp` Nix gcroot symlinks older than
    /// `stale_gcroot_min_age_days` followed by `nix-store --gc`.
    #[serde(default)]
    pub prune_stale_gcroots: bool,
    #[serde(default = "default_stale_gcroot_min_age_days")]
    pub stale_gcroot_min_age_days: u64,
}

impl Default for NixStoreCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            scan_dead_paths: true,
            scan_old_generations: true,
            scan_stale_gcroots: true,
            keep_generations: default_keep_generations(),
            generation_min_age_days: default_generation_min_age_days(),
            scan_user_nix_cache: true,
            cache_idle_hours: default_collector_cache_idle_hours(),
            timeout_seconds: default_nix_timeout_seconds(),
            prune_old_user_generations: false,
            prune_stale_gcroots: false,
            stale_gcroot_min_age_days: default_stale_gcroot_min_age_days(),
        }
    }
}

fn default_stale_gcroot_min_age_days() -> u64 {
    30
}

fn default_keep_generations() -> usize {
    5
}

fn default_generation_min_age_days() -> u64 {
    14
}

fn default_collector_cache_idle_hours() -> u64 {
    168
}

fn default_nix_timeout_seconds() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainersCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_container_engines")]
    pub engines: Vec<String>,
    #[serde(default = "default_collector_cache_idle_hours")]
    pub idle_hours: u64,
    #[serde(default = "default_true")]
    pub prune_images: bool,
    #[serde(default = "default_true")]
    pub prune_build_cache: bool,
    #[serde(default = "default_true")]
    pub prune_containers: bool,
    #[serde(default)]
    pub prune_volumes: bool,
    /// Optional read-only JSON file containing pre-captured `podman system df --format json`
    /// output from a root-owned telemetry timer (lets unprivileged `NoNewPrivileges` wsgc
    /// inspect root Podman storage without sudo).
    #[serde(default)]
    pub root_df_json_path: Option<PathBuf>,
}

impl Default for ContainersCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            engines: default_container_engines(),
            idle_hours: default_collector_cache_idle_hours(),
            prune_images: true,
            prune_build_cache: true,
            prune_containers: true,
            prune_volumes: false,
            root_df_json_path: None,
        }
    }
}

fn default_container_engines() -> Vec<String> {
    vec!["podman".into(), "docker".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XcodeSimulatorsCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_keep_latest_runtimes")]
    pub keep_latest_runtimes: usize,
    #[serde(default = "default_runtime_idle_days")]
    pub runtime_idle_days: u64,
    #[serde(default = "default_collector_cache_idle_hours")]
    pub derived_data_idle_hours: u64,
    #[serde(default = "default_runtime_idle_days")]
    pub device_support_idle_days: u64,
    #[serde(default = "default_runtime_idle_days")]
    pub device_idle_days: u64,
    #[serde(default = "default_true")]
    pub prune_unavailable_devices: bool,
    #[serde(default)]
    pub erase_stale_devices: bool,
}

impl Default for XcodeSimulatorsCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            keep_latest_runtimes: default_keep_latest_runtimes(),
            runtime_idle_days: default_runtime_idle_days(),
            derived_data_idle_hours: default_collector_cache_idle_hours(),
            device_support_idle_days: default_runtime_idle_days(),
            device_idle_days: default_runtime_idle_days(),
            prune_unavailable_devices: true,
            erase_stale_devices: false,
        }
    }
}

fn default_keep_latest_runtimes() -> usize {
    1
}

fn default_runtime_idle_days() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageCachesCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_collector_cache_idle_hours")]
    pub idle_hours: u64,
    /// Cooldown in hours for tool-native self-pruning caches (`uv cache prune --ci`,
    /// `pnpm store prune`, `brew cleanup --prune=<N>`), which preserve hot/active items
    /// internally and do not require 7 days of total directory inactivity.
    #[serde(default = "default_native_prune_cooldown_hours")]
    pub native_prune_cooldown_hours: u64,
    #[serde(default = "default_cache_min_mib")]
    pub min_size_mib: u64,
    #[serde(default = "default_package_cache_targets")]
    pub targets: Vec<String>,
}

impl Default for PackageCachesCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            idle_hours: default_collector_cache_idle_hours(),
            native_prune_cooldown_hours: default_native_prune_cooldown_hours(),
            min_size_mib: default_cache_min_mib(),
            targets: default_package_cache_targets(),
        }
    }
}

fn default_native_prune_cooldown_hours() -> u64 {
    1
}

fn default_cache_min_mib() -> u64 {
    128
}

fn default_package_cache_targets() -> Vec<String> {
    vec![
        "uv".into(),
        "homebrew".into(),
        "swiftpm".into(),
        "esphome".into(),
        "go_build".into(),
        "pnpm".into(),
        "npm".into(),
        "pip".into(),
        "playwright".into(),
        "puppeteer".into(),
        "cypress".into(),
        "electron".into(),
        "camoufox".into(),
        "rattler".into(),
        "torch".into(),
        "huggingface".into(),
        "ollama".into(),
        "lm_studio".into(),
        "whisper".into(),
        "vllm".into(),
        "keras".into(),
        "wandb".into(),
        "codex_runtimes".into(),
        "codex_app_cache".into(),
        "claude_app_cache".into(),
        "lima_cache".into(),
        "spotify_cache".into(),
        "arc_cache".into(),
        "platformio".into(),
        "cargo_cache".into(),
        "shipit_updaters".into(),
        "xdg_cache_untracked".into(),
        "rustup_cache".into(),
        "gradle_maven".into(),
        "conda_mamba".into(),
        "bun_yarn_deno".into(),
        "cocoapods".into(),
        "coredevice".into(),
        "xcode_caches".into(),
        "jetbrains".into(),
        "nix_cache".into(),
        "bazel".into(),
        "ccache".into(),
        "pre_commit".into(),
        "zig".into(),
        "typescript".into(),
        "spice_ccache".into(),
        "docker_installer".into(),
        "macos_library_caches_untracked".into(),
        "homebrew_old_versions".into(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TmpScratchCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_tmp_dirs")]
    pub dirs: Vec<PathBuf>,
    #[serde(default)]
    pub include_user_tmpdir: bool,
    #[serde(default = "default_tmp_idle_hours")]
    pub idle_hours: u64,
    #[serde(default = "default_tmp_min_mib")]
    pub min_size_mib: u64,
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Default for TmpScratchCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            dirs: default_tmp_dirs(),
            include_user_tmpdir: false,
            idle_hours: default_tmp_idle_hours(),
            min_size_mib: default_tmp_min_mib(),
            exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmStorageCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_vm_min_mib")]
    pub min_size_mib: u64,
    #[serde(default = "default_true")]
    pub scan_lima: bool,
    #[serde(default = "default_true")]
    pub scan_parallels: bool,
    #[serde(default = "default_true")]
    pub scan_utm: bool,
    #[serde(default = "default_true")]
    pub scan_claude_vm: bool,
    /// Optional override for Docker Desktop VM disk scanning (`~/Library/Containers/com.docker.docker/Data/vms`).
    /// When `None`, enabled whenever default home VM scanning is active.
    #[serde(default)]
    pub scan_docker_vms: Option<bool>,
    /// Optional override for OrbStack storage scanning (`~/OrbStack`).
    /// When `None`, enabled whenever default home VM scanning is active.
    #[serde(default)]
    pub scan_orbstack: Option<bool>,
    /// Optional override for Colima storage scanning (`~/.colima`).
    /// When `None`, enabled whenever default home VM scanning is active.
    #[serde(default)]
    pub scan_colima: Option<bool>,
    /// Optional override for user-owned libvirt images (`~/.local/share/libvirt/images`).
    /// When `None`, enabled whenever default home VM scanning is active.
    #[serde(default)]
    pub scan_user_libvirt: Option<bool>,
    #[serde(default)]
    pub extra_vm_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub snapshot_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub readonly_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub allow_sudo_readonly: bool,
    /// Optional read-only JSON manifest produced by a host root-telemetry timer
    /// (exposes root-owned VM images/snapshots/staging dirs without giving wsgc sudo).
    #[serde(default)]
    pub root_manifest_path: Option<PathBuf>,
}

impl Default for VmStorageCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_size_mib: default_vm_min_mib(),
            scan_lima: true,
            scan_parallels: true,
            scan_utm: true,
            scan_claude_vm: true,
            scan_docker_vms: None,
            scan_orbstack: None,
            scan_colima: None,
            scan_user_libvirt: None,
            extra_vm_dirs: Vec::new(),
            snapshot_dirs: Vec::new(),
            readonly_dirs: Vec::new(),
            allow_sudo_readonly: false,
            root_manifest_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemJunkCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub scan_trash: bool,
    #[serde(default = "default_true")]
    pub scan_coredumps: bool,
    #[serde(default = "default_true")]
    pub scan_systemd_journal: bool,
    #[serde(default = "default_true")]
    pub scan_crash_reports: bool,
    #[serde(default = "default_true")]
    pub scan_macos_updates: bool,
    #[serde(default = "default_true")]
    pub scan_app_logs: bool,
    #[serde(default = "default_true")]
    pub scan_ios_backups: bool,
    #[serde(default = "default_true")]
    pub scan_simulator_images: bool,
    #[serde(default = "default_true")]
    pub scan_wallpapers: bool,
    #[serde(default = "default_true")]
    pub scan_linux_var_cache: bool,
    #[serde(default = "default_true")]
    pub scan_large_stale_logs: bool,
    #[serde(default = "default_system_junk_min_mib")]
    pub min_size_mib: u64,
    /// Opt-in action for aged/pattern-matched user Trash entries (defaults to strictly `report`).
    #[serde(default)]
    pub trash_action: CollectorAction,
    /// When `trash_action = "prune"`, allow pruning general Trash entries older than
    /// `trash_idle_hours` (set `false` to prune ONLY entries matching `trash_prune_patterns`).
    #[serde(default = "default_true")]
    pub trash_prune_general: bool,
    /// Minimum idle hours before general user Trash entries are eligible when `trash_action = "prune"`.
    #[serde(default = "default_trash_idle_hours")]
    pub trash_idle_hours: u64,
    /// Optional glob patterns matching automated CI/build Trash entries (e.g. `nightly-edwork-*`)
    /// eligible after `trash_pattern_idle_hours` when `trash_action = "prune"`.
    #[serde(default)]
    pub trash_prune_patterns: Vec<String>,
    /// Minimum idle hours before pattern-matched Trash entries become eligible (default 72h).
    #[serde(default = "default_trash_pattern_idle_hours")]
    pub trash_pattern_idle_hours: u64,
}

impl Default for SystemJunkCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scan_trash: true,
            scan_coredumps: true,
            scan_systemd_journal: true,
            scan_crash_reports: true,
            scan_macos_updates: true,
            scan_app_logs: true,
            scan_ios_backups: true,
            scan_simulator_images: true,
            scan_wallpapers: true,
            scan_linux_var_cache: true,
            scan_large_stale_logs: true,
            min_size_mib: default_system_junk_min_mib(),
            trash_action: CollectorAction::Report,
            trash_prune_general: true,
            trash_idle_hours: default_trash_idle_hours(),
            trash_prune_patterns: Vec::new(),
            trash_pattern_idle_hours: default_trash_pattern_idle_hours(),
        }
    }
}

fn default_trash_idle_hours() -> u64 {
    336
}

fn default_trash_pattern_idle_hours() -> u64 {
    72
}

fn default_system_junk_min_mib() -> u64 {
    256
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSessionsCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_ai_sessions_min_mib")]
    pub min_size_mib: u64,
    #[serde(default = "default_collector_cache_idle_hours")]
    pub idle_hours: u64,
    #[serde(default = "default_true")]
    pub scan_claude: bool,
    #[serde(default = "default_true")]
    pub scan_codex: bool,
    #[serde(default = "default_true")]
    pub scan_t3: bool,
    #[serde(default = "default_true")]
    pub scan_antigravity: bool,
    #[serde(default = "default_true")]
    pub scan_cursor: bool,
    #[serde(default)]
    pub extra_dirs: Vec<PathBuf>,
    /// Opt-in: allow pruning superseded older Claude Code & T3 Code runtime versions
    /// (strictly preserving active/current versions) when `action = "prune"`.
    #[serde(default)]
    pub prune_superseded_versions: bool,
    /// Scan well-known AI agent workspace folders inside `~/Documents` (`Codex`, `kimi`,
    /// `Claude`, `Cursor`, `Antigravity`), strictly report-only.
    #[serde(default = "default_true")]
    pub scan_documents_ai_dirs: bool,
}

impl Default for AiSessionsCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            min_size_mib: default_ai_sessions_min_mib(),
            idle_hours: default_collector_cache_idle_hours(),
            scan_claude: true,
            scan_codex: true,
            scan_t3: true,
            scan_antigravity: true,
            scan_cursor: true,
            extra_dirs: Vec::new(),
            prune_superseded_versions: false,
            scan_documents_ai_dirs: true,
        }
    }
}

fn default_ai_sessions_min_mib() -> u64 {
    256
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlModelsCollectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_ml_models_min_file_mib")]
    pub min_file_mib: u64,
    #[serde(default = "default_ml_models_scattered_min_mib")]
    pub scattered_min_mib: u64,
    #[serde(default = "default_ml_models_scattered_idle_days")]
    pub scattered_idle_days: u64,
    #[serde(default = "default_ml_models_max_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
}

impl Default for MlModelsCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            min_file_mib: default_ml_models_min_file_mib(),
            scattered_min_mib: default_ml_models_scattered_min_mib(),
            scattered_idle_days: default_ml_models_scattered_idle_days(),
            max_depth: default_ml_models_max_depth(),
            dirs: Vec::new(),
        }
    }
}

impl MlModelsCollectorConfig {
    /// Default configuration when deserializing TOML policy files (enabled by default, strictly read-only).
    pub fn default_enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

fn default_ml_models_min_file_mib() -> u64 {
    100
}

fn default_ml_models_scattered_min_mib() -> u64 {
    1024
}

fn default_ml_models_scattered_idle_days() -> u64 {
    30
}

fn default_ml_models_max_depth() -> usize {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteBloatCollectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_sqlite_bloat_min_db_mib")]
    pub min_db_mib: u64,
    #[serde(default = "default_sqlite_bloat_min_reclaim_mib")]
    pub min_reclaim_mib: u64,
    #[serde(default = "default_sqlite_bloat_max_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
}

impl Default for SqliteBloatCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            min_db_mib: default_sqlite_bloat_min_db_mib(),
            min_reclaim_mib: default_sqlite_bloat_min_reclaim_mib(),
            max_depth: default_sqlite_bloat_max_depth(),
            dirs: Vec::new(),
        }
    }
}

impl SqliteBloatCollectorConfig {
    /// Default configuration when deserializing TOML policy files (enabled by default, strictly read-only).
    pub fn default_enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

fn default_sqlite_bloat_min_db_mib() -> u64 {
    256
}

fn default_sqlite_bloat_min_reclaim_mib() -> u64 {
    64
}

fn default_sqlite_bloat_max_depth() -> usize {
    4
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedundantArchivesCollectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_redundant_archives_min_archive_mib")]
    pub min_archive_mib: u64,
    #[serde(default = "default_redundant_archives_stale_shard_min_mib")]
    pub stale_shard_min_mib: u64,
    #[serde(default = "default_redundant_archives_stale_shard_idle_days")]
    pub stale_shard_idle_days: u64,
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
}

impl Default for RedundantArchivesCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            min_archive_mib: default_redundant_archives_min_archive_mib(),
            stale_shard_min_mib: default_redundant_archives_stale_shard_min_mib(),
            stale_shard_idle_days: default_redundant_archives_stale_shard_idle_days(),
            dirs: Vec::new(),
        }
    }
}

impl RedundantArchivesCollectorConfig {
    /// Default configuration when deserializing TOML policy files (enabled by default, strictly read-only).
    pub fn default_enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

fn default_redundant_archives_min_archive_mib() -> u64 {
    256
}

fn default_redundant_archives_stale_shard_min_mib() -> u64 {
    1024
}

fn default_redundant_archives_stale_shard_idle_days() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLfsCollectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default = "default_git_lfs_min_reclaim_mib")]
    pub min_reclaim_mib: u64,
    #[serde(default = "default_git_lfs_idle_hours")]
    pub idle_hours: u64,
    /// Pass `--verify-remote` to `git lfs prune` (requires network; default `false` so offline
    /// hosts like laptops work safely while still keeping HEAD, recent, and unpushed refs).
    #[serde(default)]
    pub verify_remote: bool,
    #[serde(default)]
    pub extra_repos: Vec<PathBuf>,
}

impl Default for GitLfsCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            min_reclaim_mib: default_git_lfs_min_reclaim_mib(),
            idle_hours: default_git_lfs_idle_hours(),
            verify_remote: false,
            extra_repos: Vec::new(),
        }
    }
}

impl GitLfsCollectorConfig {
    pub fn default_enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

fn default_git_lfs_min_reclaim_mib() -> u64 {
    256
}

fn default_git_lfs_idle_hours() -> u64 {
    48
}

fn default_vm_min_mib() -> u64 {
    512
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupCollectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: CollectorAction,
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
    #[serde(default = "default_dedup_min_mib")]
    pub min_file_mib: u64,
    #[serde(default = "default_dedup_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_dedup_max_files")]
    pub max_files_hashed: usize,
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Default for DedupCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: CollectorAction::Report,
            dirs: Vec::new(),
            min_file_mib: default_dedup_min_mib(),
            max_depth: default_dedup_max_depth(),
            max_files_hashed: default_dedup_max_files(),
            exclude: Vec::new(),
        }
    }
}

fn default_dedup_min_mib() -> u64 {
    32
}

fn default_dedup_max_depth() -> usize {
    5
}

fn default_dedup_max_files() -> usize {
    2000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_radar_min_gib")]
    pub min_size_gib: u64,
    #[serde(default)]
    pub zones: Vec<RadarZoneConfig>,
}

impl Default for RadarConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_size_gib: default_radar_min_gib(),
            zones: Vec::new(),
        }
    }
}

fn default_radar_min_gib() -> u64 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarZoneConfig {
    pub name: String,
    pub path: PathBuf,
    #[serde(default = "default_radar_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub exclude: Vec<String>,
}

fn default_radar_depth() -> usize {
    1
}

fn default_tmp_dirs() -> Vec<PathBuf> {
    vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
}

fn default_tmp_idle_hours() -> u64 {
    72
}

fn default_tmp_min_mib() -> u64 {
    64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NudgeMode {
    Off,
    #[default]
    DryRun,
    Notify,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_snapshots")]
    pub max_snapshots: usize,
    #[serde(default = "default_growth_alert_mib")]
    pub growth_alert_mib: u64,
    #[serde(default = "default_thread_soft_quota_gib")]
    pub thread_soft_quota_gib: u64,
    #[serde(default = "default_settled_leftover_gib")]
    pub settled_leftover_gib: u64,
    #[serde(default)]
    pub nudge_mode: NudgeMode,
    #[serde(default = "default_nudge_cooldown_hours")]
    pub nudge_cooldown_hours: u64,
    /// Alert responsible agents when rolling volume burn rate projects exhaustion within this many hours.
    #[serde(default = "default_exhaustion_alert_hours")]
    pub exhaustion_alert_hours: f64,
    /// Alert when a single directory gains >= this many new files between snapshots (file-count storm).
    #[serde(default = "default_file_storm_delta")]
    pub file_storm_delta: u64,
    /// Alert when an AI/scratch directory accumulates >= this many total files (inode bomb).
    #[serde(default = "default_file_storm_total")]
    pub file_storm_total: u64,
    /// Alert when a live process tree writes >= this many MiB between samples (`watch-writers` / `run`).
    #[serde(default = "default_live_write_alert_mib")]
    pub live_write_alert_mib: u64,
}

impl Default for ProvenanceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_snapshots: default_max_snapshots(),
            growth_alert_mib: default_growth_alert_mib(),
            thread_soft_quota_gib: default_thread_soft_quota_gib(),
            settled_leftover_gib: default_settled_leftover_gib(),
            nudge_mode: NudgeMode::DryRun,
            nudge_cooldown_hours: default_nudge_cooldown_hours(),
            exhaustion_alert_hours: default_exhaustion_alert_hours(),
            file_storm_delta: default_file_storm_delta(),
            file_storm_total: default_file_storm_total(),
            live_write_alert_mib: default_live_write_alert_mib(),
        }
    }
}

fn default_exhaustion_alert_hours() -> f64 {
    6.0
}

fn default_file_storm_delta() -> u64 {
    5000
}

fn default_file_storm_total() -> u64 {
    50000
}

fn default_live_write_alert_mib() -> u64 {
    1024
}

fn default_max_snapshots() -> usize {
    200
}

fn default_growth_alert_mib() -> u64 {
    1024
}

fn default_thread_soft_quota_gib() -> u64 {
    10
}

fn default_settled_leftover_gib() -> u64 {
    2
}

fn default_nudge_cooldown_hours() -> u64 {
    12
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub ups_sentinels: Vec<PathBuf>,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default)]
    pub t3: T3Config,
    #[serde(default)]
    pub quarantine: QuarantineConfig,
    #[serde(default)]
    pub volumes: BTreeMap<String, VolumeConfig>,
    #[serde(default)]
    pub roots: BTreeMap<String, RootConfig>,
    #[serde(default)]
    pub external_queues: BTreeMap<String, ExternalQueueConfig>,
    #[serde(default = "default_collectors_for_toml")]
    pub collectors: CollectorsConfig,
    #[serde(default)]
    pub radar: RadarConfig,
    #[serde(default)]
    pub provenance: ProvenanceConfig,
    #[serde(default = "default_unknown_large_mib")]
    pub unknown_large_mib: u64,
}

fn default_version() -> u32 {
    1
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("~/.local/state/wsgc")
}

fn default_unknown_large_mib() -> u64 {
    512
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3Config {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_t3_db")]
    pub db_path: PathBuf,
    #[serde(default = "default_t3_worktrees")]
    pub worktrees_dir: PathBuf,
    #[serde(default = "default_t3_cli")]
    pub cli_bin: String,
    #[serde(default = "default_true")]
    pub require_worktree_canary: bool,
}

impl Default for T3Config {
    fn default() -> Self {
        Self {
            enabled: true,
            db_path: default_t3_db(),
            worktrees_dir: default_t3_worktrees(),
            cli_bin: default_t3_cli(),
            require_worktree_canary: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_t3_db() -> PathBuf {
    PathBuf::from("~/.t3/userdata/statev2.sqlite")
}

fn default_t3_worktrees() -> PathBuf {
    PathBuf::from("~/.t3/worktrees")
}

fn default_t3_cli() -> String {
    "t3".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineConfig {
    #[serde(default = "default_quarantine_dir_name")]
    pub dir_name: String,
    #[serde(default = "default_grace_hours")]
    pub grace_hours: u64,
    #[serde(default = "default_max_bytes_per_run")]
    pub max_bytes_per_run: u64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            dir_name: default_quarantine_dir_name(),
            grace_hours: default_grace_hours(),
            max_bytes_per_run: default_max_bytes_per_run(),
        }
    }
}

fn default_quarantine_dir_name() -> String {
    ".wsgc-quarantine".to_string()
}

fn default_grace_hours() -> u64 {
    168
}

fn default_max_bytes_per_run() -> u64 {
    20 * 1024 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeConfig {
    pub mount_point: PathBuf,
    #[serde(default)]
    pub uuid: Option<String>,
    /// Optional explicit writable same-device quarantine directory for this volume
    /// (required when `mount_point = "/"` on read-only/unprivileged roots).
    #[serde(default)]
    pub quarantine_dir: Option<PathBuf>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default = "default_warn_pct")]
    pub warn_free_percent: f64,
    #[serde(default = "default_warn_gib")]
    pub warn_free_gib: u64,
    #[serde(default = "default_pressure_pct")]
    pub pressure_free_percent: f64,
    #[serde(default = "default_pressure_gib")]
    pub pressure_free_gib: u64,
    #[serde(default = "default_critical_pct")]
    pub critical_free_percent: f64,
    #[serde(default = "default_critical_gib")]
    pub critical_free_gib: u64,
}

fn default_warn_pct() -> f64 {
    15.0
}
fn default_warn_gib() -> u64 {
    50
}
fn default_pressure_pct() -> f64 {
    10.0
}
fn default_pressure_gib() -> u64 {
    25
}
fn default_critical_pct() -> f64 {
    5.0
}
fn default_critical_gib() -> u64 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootConfig {
    pub volume: String,
    pub path: PathBuf,
    #[serde(default)]
    pub kind: RootKind,
    /// Optional explicit writable same-device quarantine directory for this root
    /// (overrides volume quarantine dir; essential for separate subvolume mounts like `/srv/share`).
    #[serde(default)]
    pub quarantine_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub allow_project_config: bool,
    #[serde(default)]
    pub budget_gib: Option<u64>,
    #[serde(default)]
    pub require_lease: bool,
    #[serde(default)]
    pub protect: Vec<String>,
    #[serde(default)]
    pub opt_in_subdirs: Vec<String>,
    #[serde(default)]
    pub classes: BTreeMap<ArtifactClass, ClassPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_idle_hours")]
    pub idle_hours: u64,
    #[serde(default)]
    pub action: ClassAction,
    #[serde(default)]
    pub keep_last: usize,
    #[serde(default)]
    pub require_collected: bool,
    #[serde(default)]
    pub require_lease_done: bool,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub pin_markers: Vec<String>,
    /// For Cargo `target/` caches: target only intermediate cache subdirectories
    /// (`deps`, `incremental`, `build`, `.fingerprint`, `examples`, `doc`, `tmp`, `flycheck*`, `criterion`)
    /// so top-level compiled binaries (`target/<profile>/<bin>`) stay intact.
    #[serde(default)]
    pub preserve_release_binaries: bool,
}

fn default_idle_hours() -> u64 {
    48
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalQueueConfig {
    pub kind: String, // e.g. "fsq"
    pub host_alias: String,
    #[serde(default)]
    pub jobs_dir: Option<PathBuf>,
    /// Optional local `done/` directory (auto-derived as sibling `done` of `jobs_dir` when omitted).
    #[serde(default)]
    pub done_dir: Option<PathBuf>,
    #[serde(default)]
    pub ssh_host: Option<String>,
    #[serde(default)]
    pub remote_jobs_dir: Option<String>,
    /// Optional remote `done/` directory (auto-derived as sibling `done` of `remote_jobs_dir` when omitted).
    #[serde(default)]
    pub remote_done_dir: Option<String>,
    #[serde(default)]
    pub timing_status_cmd: Vec<String>,
    #[serde(default)]
    pub protected_roots: Vec<String>,
    #[serde(default = "default_queue_idle")]
    pub min_idle_hours_between_jobs: u64,
    /// Extended cooldown (hours) for workspaces recently used with `--no-sync` (default: 168h / 7d).
    #[serde(default = "default_queue_no_sync_idle")]
    pub no_sync_idle_hours: u64,
    /// Protect sibling worker dirs sharing an active lane prefix (e.g. `fs-rustapi130-*`)
    /// while any job in that lane is active/queued.
    #[serde(default = "default_true")]
    pub protect_lane_siblings: bool,
    /// Optional originating coordinator T3 thread ID for routing disk-exhaustion / runaway-write alerts
    /// from remote queue jobs back to the owning thread (only used when `nudge_mode = "notify"`).
    #[serde(default)]
    pub notify_thread_id: Option<String>,
}

fn default_queue_idle() -> u64 {
    48
}

fn default_queue_no_sync_idle() -> u64 {
    168
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|source| WsgcError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut policy: Policy = toml::from_str(&raw)?;
        policy.expand_paths();
        policy.validate()?;
        Ok(policy)
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        let mut policy: Policy = toml::from_str(raw)?;
        policy.expand_paths();
        policy.validate()?;
        Ok(policy)
    }

    fn expand_paths(&mut self) {
        self.state_dir = expand_tilde(&self.state_dir);
        self.t3.db_path = expand_tilde(&self.t3.db_path);
        self.t3.worktrees_dir = expand_tilde(&self.t3.worktrees_dir);
        for s in &mut self.ups_sentinels {
            *s = expand_tilde(s);
        }
        for v in self.volumes.values_mut() {
            v.mount_point = expand_tilde(&v.mount_point);
            if let Some(ref mut q) = v.quarantine_dir {
                *q = expand_tilde(q);
            }
        }
        for r in self.roots.values_mut() {
            r.path = expand_tilde(&r.path);
            if let Some(ref mut q) = r.quarantine_dir {
                *q = expand_tilde(q);
            }
        }
        for q in self.external_queues.values_mut() {
            if let Some(ref mut d) = q.jobs_dir {
                *d = expand_tilde(d);
            }
            if let Some(ref mut d) = q.done_dir {
                *d = expand_tilde(d);
            }
        }
        for d in &mut self.collectors.tmp_scratch.dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.vm_storage.extra_vm_dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.vm_storage.snapshot_dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.vm_storage.readonly_dirs {
            *d = expand_tilde(d);
        }
        if let Some(ref mut p) = self.collectors.vm_storage.root_manifest_path {
            *p = expand_tilde(p);
        }
        if let Some(ref mut p) = self.collectors.containers.root_df_json_path {
            *p = expand_tilde(p);
        }
        if let Some(ref mut p) = self.collectors.fs_health.btrfs_health_json_path {
            *p = expand_tilde(p);
        }
        for d in &mut self.collectors.dedup.dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.ai_sessions.extra_dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.ml_models.dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.sqlite_bloat.dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.redundant_archives.dirs {
            *d = expand_tilde(d);
        }
        for d in &mut self.collectors.git_lfs.extra_repos {
            *d = expand_tilde(d);
        }
        for z in &mut self.radar.zones {
            z.path = expand_tilde(&z.path);
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(WsgcError::Config(format!(
                "unsupported policy version {} (expected 1)",
                self.version
            )));
        }
        if self.quarantine.dir_name.contains('/') || self.quarantine.dir_name.is_empty() {
            return Err(WsgcError::Config(
                "quarantine.dir_name must be a single directory name".into(),
            ));
        }
        for (vname, vol) in &self.volumes {
            if let Some(ref qdir) = vol.quarantine_dir {
                if !qdir.is_absolute() {
                    return Err(WsgcError::Config(format!(
                        "volume '{}' quarantine_dir must be absolute: {}",
                        vname,
                        qdir.display()
                    )));
                }
                if qdir == Path::new("/") || crate::fs::is_hard_denied_root(qdir) {
                    return Err(WsgcError::SafetyViolation(format!(
                        "volume '{}' quarantine_dir points to hard-denied path: {}",
                        vname,
                        qdir.display()
                    )));
                }
            }
        }
        for (name, root) in &self.roots {
            if let Some(ref qdir) = root.quarantine_dir {
                if !qdir.is_absolute() {
                    return Err(WsgcError::Config(format!(
                        "root '{}' quarantine_dir must be absolute: {}",
                        name,
                        qdir.display()
                    )));
                }
                if qdir == Path::new("/") || crate::fs::is_hard_denied_root(qdir) {
                    return Err(WsgcError::SafetyViolation(format!(
                        "root '{}' quarantine_dir points to hard-denied path: {}",
                        name,
                        qdir.display()
                    )));
                }
            }
            if !self.volumes.contains_key(&root.volume) {
                return Err(WsgcError::Config(format!(
                    "root '{}' references unknown volume '{}'",
                    name, root.volume
                )));
            }
            if !root.path.is_absolute() {
                return Err(WsgcError::Config(format!(
                    "root '{}' path must be absolute: {}",
                    name,
                    root.path.display()
                )));
            }
            if root.path == Path::new("/") || crate::fs::is_hard_denied_root(&root.path) {
                return Err(WsgcError::SafetyViolation(format!(
                    "root '{}' points to a hard-denied system/user-critical path: {}",
                    name,
                    root.path.display()
                )));
            }
            // Non-cache classes must NEVER use direct Delete without quarantine.
            for (class, cp) in &root.classes {
                if !class.is_regenerable_cache() && cp.action == ClassAction::Delete {
                    return Err(WsgcError::SafetyViolation(format!(
                        "root '{}' class '{}' cannot use direct 'delete'; use 'quarantine' or 'report'",
                        name,
                        class.as_str()
                    )));
                }
            }
        }
        for d in &self.collectors.tmp_scratch.dirs {
            if !d.is_absolute() {
                return Err(WsgcError::Config(format!(
                    "collectors.tmp_scratch dir must be absolute: {}",
                    d.display()
                )));
            }
            if d == Path::new("/") || crate::fs::is_hard_denied_root(d) {
                return Err(WsgcError::SafetyViolation(format!(
                    "collectors.tmp_scratch dir points to hard-denied path: {}",
                    d.display()
                )));
            }
        }
        Ok(())
    }
}

pub fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if s == "~"
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home);
    }
    path.to_path_buf()
}

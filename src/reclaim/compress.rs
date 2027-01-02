use crate::config::{ArtifactClass, Policy};
use crate::detectors::ActivityState;
use crate::detectors::canonical_or_raw;
use crate::detectors::external_queue::ExternalQueuesSnapshot;
use crate::detectors::keep_marker::{
    KEEP_MARKER_FILENAME, find_active_keep_pin, format_keep_pin_reason,
};
use crate::detectors::lease::LeaseStore;
use crate::detectors::process::{ProcessSnapshot, has_open_files_now};
use crate::detectors::t3::T3Snapshot;
use crate::error::{Result, WsgcError};
use crate::fs::{
    DirSizeCache, FileIdentity, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS,
    is_hard_denied_path, is_hard_denied_root, measure_directory, measure_directory_cached,
    sanitize_basename,
};
use crate::planner::Plan;
use crate::planner::explain::format_bytes;
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MIN_COMPRESSIBLE_RATIO: f64 = 0.25;
const MAX_INCOMPRESSIBLE_RATIO: f64 = 0.80;
const MAX_ALREADY_COMPRESSED_RATIO: f64 = 0.85;
const MAX_DESCENT_DEPTH: usize = 3;
const MIN_COMPRESSION_SAMPLE_FILE_BYTES: u64 = 64 * 1024; // 64 KiB
const MAX_COMPRESSION_SAMPLE_FILES: usize = 256;
const MAX_COMPRESSION_SAMPLE_VISITED: usize = 50_000;
const GIB: u64 = 1024 * 1024 * 1024;

/// Linux ext2/btrfs inode flag for `chattr +m` (do not compress).
pub const FS_NOCOMP_FL: u64 = 0x0000_0400;
/// Linux ext2/btrfs inode flag for `chattr +C` (no copy-on-write / NOCOW).
pub const FS_NOCOW_FL: u64 = 0x0080_0000;

/// Explicitly compressible uncompressed scientific, ML tensor, waveform, and structured
/// text formats where transparent filesystem compression achieves strong lossless ratios.
pub const COMPRESSIBLE_EXTENSIONS: &[&str] = &[
    ".npy", ".f16", ".f32", ".f64", ".u16", ".u32", ".u64", ".u64le", ".i16", ".i32", ".pcm",
    ".raw", ".vcd", ".fst", ".tsv", ".ndjson", ".jsonl",
];

/// File extensions that are already compressed or high-entropy binary formats
/// where transparent filesystem compression wastes CPU for negligible savings.
/// Note: `.fq.gz` has final extension `.gz` (and is also listed explicitly alongside `.fq`).
const INCOMPRESSIBLE_EXTENSIONS: &[&str] = &[
    ".zip", ".gz", ".fq.gz", ".tgz", ".zst", ".zstd", ".xz", ".bz2", ".7z", ".lz4", ".br", ".rar",
    ".npz", ".mp4", ".mkv", ".mov", ".avi", ".webm", ".m4v", ".jpg", ".jpeg", ".png", ".webp",
    ".gif", ".heic", ".avif", ".mp3", ".aac", ".m4a", ".flac", ".ogg", ".opus", ".pdf", ".dmg",
    ".iso", ".qcow2", ".vmdk", ".vdi", ".img", ".pkg", ".whl", ".jar", ".war", ".apk", ".ipa",
    ".deb", ".rpm", ".squashfs", ".parquet", ".fq",
];

/// Database extensions that must NEVER undergo cold-tier compression/rewrite.
const DATABASE_EXTENSIONS: &[&str] = &[
    ".sqlite",
    ".sqlite3",
    ".sqlite-wal",
    ".sqlite-shm",
    ".db",
    ".db-wal",
    ".db-shm",
    ".mdb",
    ".lmdb",
    ".duckdb",
    ".rdb",
    ".ibd",
];

/// Database marker filenames that block cold-tier compression.
const DATABASE_FILENAMES: &[&str] = &["pg_version", "ibdata1", "data.mdb", "lock.mdb"];

/// Credential / key extensions (checked in addition to `is_hard_denied_path`).
const CREDENTIAL_EXTENSIONS: &[&str] = &[".key", ".pem", ".p12", ".kdbx"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionCandidate {
    pub path: PathBuf,
    pub zone_or_root: String,
    pub size_bytes: u64,
    pub idle_days: f64,
    pub compressible_ratio: f64,
    #[serde(default)]
    pub already_compressed_ratio: f64,
    #[serde(default)]
    pub estimated_uncompressed_bytes: u64,
    pub backend: String,
    pub eligible: bool,
    pub block_reasons: Vec<String>,
    pub suggested_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColdCompressionReport {
    pub backend: String,
    pub dry_run: bool,
    pub candidates: Vec<CompressionCandidate>,
    pub total_candidate_bytes: u64,
    pub applied_count: usize,
    pub reclaimed_bytes: u64,
}

struct RawCandidate {
    path: PathBuf,
    root_path: Option<PathBuf>,
    zone_or_root: String,
    size_bytes: u64,
    file_count: u64,
    idle_hours: f64,
    extension_bytes: BTreeMap<String, u64>,
    is_git_hint: bool,
    t3_state_hint: Option<String>,
    exclude_patterns: Vec<String>,
}

struct HotParentCandidate {
    path: PathBuf,
    root_path: Option<PathBuf>,
    zone_or_root: String,
    is_git_hint: bool,
    t3_state_hint: Option<String>,
    exclude_patterns: Vec<String>,
}

fn is_protected_vm_path(path: &Path) -> bool {
    let libvirt = Path::new("/var/lib/libvirt/images");
    if path == libvirt || path.starts_with(libvirt) {
        return true;
    }
    let canon = canonical_or_raw(path);
    canon == libvirt || canon.starts_with(libvirt)
}

fn cold_child_min_bytes(min_size_gib: u64) -> u64 {
    if min_size_gib == 0 {
        0
    } else {
        (min_size_gib / 2).max(2).saturating_mul(GIB)
    }
}

fn build_exclude_globset(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(g) = Glob::new(pat) {
            builder.add(g);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

/// Strictly read-only planner for zero-data-loss transparent cold-tier compression.
///
/// Evaluates `plan.radar.entries` and `ArtifactClass::UnknownLarge` `plan.candidates`
/// that meet `min_idle_days` and `min_size_gib`, computing `compressible_ratio` and
/// enforcing hard safety blocks (`.git`, credentials, databases, `/var/lib/libvirt/images`,
/// active T3/process/lease, UPS sentinel, timing-lease veto, and filesystem support).
///
/// When a massive outer directory (`>= min_size_gib`) is rejected because of mixed active,
/// NOCOW/database, or incompressible media subdirs (while the outer directory itself has no
/// ancestor-level hard-deny, `.git`, NOCOW/NOCOMP/mount veto, or active T3/process/lease lock),
/// recursively descends up to `MAX_DESCENT_DEPTH` (3) levels into non-symlink same-device
/// child subdirectories to surface genuine cold, high-compression targets.
pub fn plan_cold_compression(
    policy: &Policy,
    plan: &Plan,
    min_idle_days: u64,
    min_size_gib: u64,
) -> ColdCompressionReport {
    plan_cold_compression_inner(policy, plan, min_idle_days, min_size_gib, None)
}

type ExtraVetoFn<'a> = dyn Fn(&Path) -> Option<String> + 'a;

struct CompressEvalContext<'a> {
    min_idle_hours: f64,
    min_child_bytes: u64,
    now: DateTime<Utc>,
    now_ts: i64,
    ups_blocked: bool,
    timing_veto: Option<String>,
    t3_snap: &'a T3Snapshot,
    proc_snap: &'a ProcessSnapshot,
    lease_store: &'a LeaseStore,
    dir_cache: Option<&'a DirSizeCache>,
    extra_veto: Option<&'a ExtraVetoFn<'a>>,
}

impl<'a> CompressEvalContext<'a> {
    fn parent_allows_descent(
        &self,
        path: &Path,
        root_path: Option<&Path>,
        is_git_hint: bool,
        t3_state_hint: Option<&str>,
    ) -> Option<u64> {
        if is_hard_denied_path(path)
            || is_hard_denied_root(path)
            || is_protected_vm_path(path)
        {
            return None;
        }
        if is_git_hint || path.join(".git").exists() {
            return None;
        }
        if find_active_keep_pin(path, root_path, self.now).is_some() {
            return None;
        }
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        if !check_btrfs_compression_safety(path).is_empty()
            || self.extra_veto.is_some_and(|f| f(path).is_some())
        {
            return None;
        }
        if let Some(hint) = t3_state_hint
            && hint != "idle"
        {
            return None;
        }
        if self.t3_snap.check_path(path, true).state != ActivityState::Idle
            || self.proc_snap.check_path(path).state != ActivityState::Idle
            || self.lease_store.check_path(path, false, false).state != ActivityState::Idle
        {
            return None;
        }
        Some(meta.dev())
    }

    /// Evaluate a single cold candidate directory and return `(candidate, descendable_if_blocked)`.
    fn evaluate_candidate(&self, raw: RawCandidate) -> (CompressionCandidate, bool) {
        let mut block_reasons = Vec::new();
        let mut ext_map = raw.extension_bytes;

        let hard_denied = is_hard_denied_path(&raw.path)
            || is_hard_denied_root(&raw.path)
            || is_protected_vm_path(&raw.path);
        if hard_denied {
            if is_protected_vm_path(&raw.path) {
                block_reasons.push(
                    "hard-denied VM disk image path (/var/lib/libvirt/images; never compress)".into(),
                );
            } else {
                block_reasons.push("hard-denied system, personal, or credential path".into());
            }
        }

        let meta_opt = std::fs::symlink_metadata(&raw.path).ok();
        let is_valid_dir = match &meta_opt {
            Some(m) if m.file_type().is_symlink() => {
                block_reasons.push("path is a symlink (refused)".into());
                false
            }
            Some(m) if m.is_dir() => true,
            Some(_) => {
                block_reasons.push("path is not a directory".into());
                false
            }
            None => {
                block_reasons.push("directory no longer exists or is unreadable".into());
                false
            }
        };

        // Ensure accurate extension distribution when radar truncated `top_extensions` or map is empty.
        let ext_sum: u64 = ext_map.values().copied().sum();
        if is_valid_dir
            && !hard_denied
            && (ext_map.is_empty() || (raw.size_bytes > 0 && ext_sum * 10 < raw.size_bytes * 9))
            && let Some(ref m) = meta_opt
            && let Ok(stats) = measure_directory(&raw.path, m.dev())
        {
            ext_map.clear();
            for (ext, bytes) in stats.extension_bytes {
                *ext_map.entry(normalize_ext(&ext)).or_insert(0) += bytes;
            }
        }

        // Check for `.git`, credentials, and databases.
        let self_is_git = raw.is_git_hint || raw.path.join(".git").exists();
        if self_is_git {
            block_reasons.push("contains .git repository (never compress git internals)".into());
        }
        let mut has_descendant_or_mixed_block = false;
        for ext in ext_map.keys() {
            if DATABASE_EXTENSIONS.contains(&ext.as_str()) {
                block_reasons.push(format!("contains database files ({})", ext));
                has_descendant_or_mixed_block = true;
                break;
            }
        }
        for ext in ext_map.keys() {
            if CREDENTIAL_EXTENSIONS.contains(&ext.as_str()) {
                block_reasons.push(format!("contains credential/key files ({})", ext));
                break;
            }
        }
        let mut self_keep_pin_veto = false;
        if let Some(pin) = find_active_keep_pin(&raw.path, raw.root_path.as_deref(), self.now) {
            self_keep_pin_veto = true;
            push_unique(&mut block_reasons, &format_keep_pin_reason(&pin));
        }

        if is_valid_dir
            && !hard_denied
            && let Some(ref m) = meta_opt
        {
            let full_walk = raw.size_bytes < 512 * 1024 * 1024 && raw.file_count <= 10_000;
            for reason in inspect_protected_content(&raw.path, m.dev(), full_walk, self.now) {
                if !block_reasons.contains(&reason) {
                    if reason.contains("database")
                        || reason.contains(".git")
                        || reason.contains(KEEP_MARKER_FILENAME)
                    {
                        has_descendant_or_mixed_block = true;
                    }
                    block_reasons.push(reason);
                }
            }
        }

        // Incompressible-extension pre-filter (>= 80% already-compressed media/archives).
        let compressible_ratio = compute_compressible_ratio(&ext_map);
        let incompressible_ratio = compute_incompressible_ratio(&ext_map);
        let vetoed_incompressible_prefilter = !ext_map.is_empty()
            && incompressible_ratio >= MAX_INCOMPRESSIBLE_RATIO;
        if vetoed_incompressible_prefilter {
            has_descendant_or_mixed_block = true;
            block_reasons.push(format!(
                "already-compressed media/archives (>80% incompressible extensions) [compressible_ratio {:.2} < {:.2}]",
                compressible_ratio, MIN_COMPRESSIBLE_RATIO
            ));
        } else if compressible_ratio < MIN_COMPRESSIBLE_RATIO {
            has_descendant_or_mixed_block = true;
            block_reasons.push(format!(
                "compressible_ratio {:.2} < {:.2} (mostly already-compressed media/archives)",
                compressible_ratio, MIN_COMPRESSIBLE_RATIO
            ));
        }

        let mut self_btrfs_veto = false;
        let (already_compressed_ratio, btrfs_sample_veto) = if is_valid_dir
            && !hard_denied
            && let Some(ref m) = meta_opt
        {
            let ancestor_vetoes = check_btrfs_compression_safety(&raw.path);
            if !ancestor_vetoes.is_empty() {
                self_btrfs_veto = true;
                for reason in ancestor_vetoes {
                    push_unique(&mut block_reasons, &reason);
                }
            }
            if let Some(reason) = self.extra_veto.and_then(|f| f(&raw.path)) {
                self_btrfs_veto = true;
                push_unique(&mut block_reasons, &reason);
            }
            // Skip expensive on-disk extent sampling when already vetoed by the >=80% extension pre-filter.
            if vetoed_incompressible_prefilter || self_btrfs_veto {
                (0.0, None)
            } else {
                sample_already_compressed_ratio(&raw.path, m.dev())
            }
        } else {
            (0.0, None)
        };
        if let Some(veto) = btrfs_sample_veto {
            has_descendant_or_mixed_block = true;
            push_unique(&mut block_reasons, &veto);
        }
        let estimated_uncompressed_bytes = ((raw.size_bytes as f64)
            * (1.0 - already_compressed_ratio).clamp(0.0, 1.0))
        .round() as u64;
        if already_compressed_ratio >= MAX_ALREADY_COMPRESSED_RATIO {
            block_reasons.push(format!(
                "already compressed on disk ({:.0}% encoded/UF_COMPRESSED); skipping redundant re-compression",
                already_compressed_ratio * 100.0
            ));
        }

        // Live safety checks: T3, open FDs/processes, leases, UPS, timing lease.
        let mut live_or_host_veto = false;
        if let Some(ref hint) = raw.t3_state_hint
            && hint != "idle"
        {
            live_or_host_veto = true;
            block_reasons.push(format!("t3_code: radar reported state '{}'", hint));
        }
        let tv = self.t3_snap.check_path(&raw.path, true);
        if tv.state != ActivityState::Idle {
            live_or_host_veto = true;
            block_reasons.push(format!("t3_code: {}", tv.reason));
        }
        let pv = self.proc_snap.check_path(&raw.path);
        if pv.state != ActivityState::Idle {
            live_or_host_veto = true;
            block_reasons.push(format!("os_process: {}", pv.reason));
        }
        let lv = self.lease_store.check_path(&raw.path, false, false);
        if lv.state != ActivityState::Idle {
            live_or_host_veto = true;
            block_reasons.push(format!("cooperative_leases: {}", lv.reason));
        }
        if self.ups_blocked {
            live_or_host_veto = true;
            block_reasons.push("UPS workload-block sentinel active".into());
        }
        if let Some(ref veto) = self.timing_veto {
            live_or_host_veto = true;
            block_reasons.push(format!("timing_lease_veto: {}", veto));
        }

        let backend = if is_valid_dir {
            detect_fs_backend(&raw.path).to_string()
        } else {
            "unsupported".to_string()
        };
        if backend == "unsupported" {
            block_reasons.push(
                "filesystem does not support transparent cold compression (requires Linux btrfs or macOS APFS)".into(),
            );
        }

        let suggested_command = build_suggested_command(&backend, &raw.path);
        let eligible = block_reasons.is_empty();

        // Allow descending into this blocked cold directory ONLY when it has no ancestor-level
        // safety veto on itself and the block comes from mixed/descendant content (incompressible
        // media sibling, descendant NOCOW/NOCOMP, or descendant DB/`.git` subdir).
        let descendable = !eligible
            && has_descendant_or_mixed_block
            && is_valid_dir
            && !hard_denied
            && !self_is_git
            && !self_keep_pin_veto
            && !self_btrfs_veto
            && !live_or_host_veto
            && already_compressed_ratio < MAX_ALREADY_COMPRESSED_RATIO
            && backend != "unsupported";

        (
            CompressionCandidate {
                path: raw.path,
                zone_or_root: raw.zone_or_root,
                size_bytes: raw.size_bytes,
                idle_days: raw.idle_hours / 24.0,
                compressible_ratio,
                already_compressed_ratio,
                estimated_uncompressed_bytes,
                backend,
                eligible,
                block_reasons,
                suggested_command,
            },
            descendable,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn descend_cold_children(
        &self,
        parent_path: &Path,
        root_path: Option<&Path>,
        zone_or_root: &str,
        is_git_hint: bool,
        t3_state_hint: Option<&str>,
        excludes: &GlobSet,
        depth: usize,
        seen: &mut HashSet<PathBuf>,
        out: &mut Vec<CompressionCandidate>,
    ) {
        if depth >= MAX_DESCENT_DEPTH {
            return;
        }
        let Some(parent_dev) =
            self.parent_allows_descent(parent_path, root_path, is_git_hint, t3_state_hint)
        else {
            return;
        };

        let Ok(rd) = std::fs::read_dir(parent_path) else {
            return;
        };
        let mut child_dirs: Vec<PathBuf> = Vec::new();
        for entry in rd.flatten() {
            let child_path = entry.path();
            let child_name = entry.file_name().to_string_lossy().into_owned();
            if child_name == ".git"
                || excludes.is_match(&child_name)
                || excludes.is_match(&child_path)
            {
                continue;
            }
            if is_hard_denied_path(&child_path)
                || is_hard_denied_root(&child_path)
                || is_protected_vm_path(&child_path)
            {
                continue;
            }
            let Ok(child_meta) = std::fs::symlink_metadata(&child_path) else {
                continue;
            };
            if child_meta.file_type().is_symlink()
                || !child_meta.is_dir()
                || child_meta.dev() != parent_dev
            {
                continue;
            }
            if child_path.join(".git").exists() {
                continue;
            }
            if find_active_keep_pin(&child_path, root_path, self.now).is_some() {
                continue;
            }
            if !check_btrfs_compression_safety(&child_path).is_empty()
                || self.extra_veto.is_some_and(|f| f(&child_path).is_some())
            {
                continue;
            }
            child_dirs.push(child_path);
        }
        child_dirs.sort();

        for child_path in child_dirs {
            let canon_child = canonical_or_raw(&child_path);
            if seen.contains(&canon_child) {
                continue;
            }
            let Ok(stats) = measure_directory_cached(
                self.dir_cache,
                &child_path,
                parent_dev,
                self.now_ts,
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
            ) else {
                continue;
            };
            if stats.total_bytes == 0 || stats.total_bytes < self.min_child_bytes {
                continue;
            }
            let child_idle_hours =
                ((self.now_ts - stats.newest_mtime_secs).max(0) as f64) / 3600.0;
            let child_git_hint = stats.markers.iter().any(|m| m == ".git");

            if child_idle_hours < self.min_idle_hours {
                // Child is still hot/mixed active: recurse deeper (up to MAX_DESCENT_DEPTH = 3).
                if depth + 1 < MAX_DESCENT_DEPTH {
                    self.descend_cold_children(
                        &child_path,
                        root_path,
                        zone_or_root,
                        child_git_hint,
                        None,
                        excludes,
                        depth + 1,
                        seen,
                        out,
                    );
                }
                continue;
            }

            let mut ext_map = BTreeMap::new();
            for (ext, bytes) in stats.extension_bytes {
                *ext_map.entry(normalize_ext(&ext)).or_insert(0) += bytes;
            }
            let (cand, descendable) = self.evaluate_candidate(RawCandidate {
                path: child_path.clone(),
                root_path: root_path.map(Path::to_path_buf),
                zone_or_root: zone_or_root.to_string(),
                size_bytes: stats.total_bytes,
                file_count: stats.file_count,
                idle_hours: child_idle_hours,
                extension_bytes: ext_map,
                is_git_hint: child_git_hint,
                t3_state_hint: None,
                exclude_patterns: Vec::new(),
            });

            if cand.eligible {
                if seen.insert(canon_child) {
                    out.push(cand);
                }
            } else if descendable && depth + 1 < MAX_DESCENT_DEPTH {
                self.descend_cold_children(
                    &child_path,
                    root_path,
                    zone_or_root,
                    child_git_hint,
                    None,
                    excludes,
                    depth + 1,
                    seen,
                    out,
                );
            } else if cand.backend == "unsupported"
                && !cand
                    .block_reasons
                    .iter()
                    .any(|r| r != "filesystem does not support transparent cold compression (requires Linux btrfs or macOS APFS)")
            {
                // Preserve dry-run reporting on unsupported FS (e.g. Linux ext4 / CI) for
                // otherwise-clean cold children, matching existing unit tests!
                if seen.insert(canon_child) {
                    out.push(cand);
                }
            }
        }
    }
}

fn plan_cold_compression_inner(
    policy: &Policy,
    plan: &Plan,
    min_idle_days: u64,
    min_size_gib: u64,
    extra_veto: Option<&ExtraVetoFn<'_>>,
) -> ColdCompressionReport {
    let min_idle_hours = (min_idle_days as f64) * 24.0;
    let min_bytes = min_size_gib.saturating_mul(GIB);
    let min_child_bytes = cold_child_min_bytes(min_size_gib);
    let now_ts = plan.created_at.timestamp();

    let ups_blocked = plan.ups_blocked || policy.ups_sentinels.iter().any(|p| p.exists());
    let timing_veto = plan.timing_lease_veto.clone();

    let t3_snap = T3Snapshot::load(&policy.t3);
    let proc_snap = ProcessSnapshot::capture();
    let lease_store = LeaseStore::load(&policy.state_dir);
    let dir_cache = DirSizeCache::open_optional(&policy.state_dir);

    let mut raw_list: Vec<RawCandidate> = Vec::new();
    let mut hot_parents: Vec<HotParentCandidate> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut seen_hot_parents: HashSet<PathBuf> = HashSet::new();

    for entry in &plan.radar.entries {
        if entry.size_bytes == 0 || entry.size_bytes < min_bytes {
            continue;
        }
        let canon = canonical_or_raw(&entry.path);
        let is_git_hint = entry.is_git_repo
            || entry.has_worktrees
            || entry.markers.iter().any(|m| m == ".git");
        let zone_cfg = policy.radar.zones.iter().find(|z| z.name == entry.zone);
        let root_path = zone_cfg.map(|z| z.path.clone());
        let exclude_patterns = zone_cfg.map(|z| z.exclude.clone()).unwrap_or_default();
        if entry.idle_hours < min_idle_hours {
            if seen_hot_parents.insert(canon) {
                hot_parents.push(HotParentCandidate {
                    path: entry.path.clone(),
                    root_path,
                    zone_or_root: format!("radar:{}", entry.zone),
                    is_git_hint,
                    t3_state_hint: Some(entry.t3_state.clone()),
                    exclude_patterns,
                });
            }
            continue;
        }
        if !seen.insert(canon) {
            continue;
        }
        let mut ext_map = BTreeMap::new();
        for (ext, bytes) in &entry.top_extensions {
            *ext_map.entry(normalize_ext(ext)).or_insert(0) += *bytes;
        }
        raw_list.push(RawCandidate {
            path: entry.path.clone(),
            root_path,
            zone_or_root: format!("radar:{}", entry.zone),
            size_bytes: entry.size_bytes,
            file_count: entry.file_count,
            idle_hours: entry.idle_hours,
            extension_bytes: ext_map,
            is_git_hint,
            t3_state_hint: Some(entry.t3_state.clone()),
            exclude_patterns,
        });
    }

    for cand in &plan.candidates {
        if cand.class != ArtifactClass::UnknownLarge {
            continue;
        }
        if cand.stats.total_bytes == 0 || cand.stats.total_bytes < min_bytes {
            continue;
        }
        let canon = canonical_or_raw(&cand.path);
        let is_git_hint = cand.stats.markers.iter().any(|m| m == ".git");
        let root_cfg = policy.roots.get(&cand.root);
        let root_path = root_cfg.map(|r| r.path.clone());
        let exclude_patterns = root_cfg.map(|r| r.protect.clone()).unwrap_or_default();
        if cand.idle_hours < min_idle_hours {
            if seen_hot_parents.insert(canon) {
                hot_parents.push(HotParentCandidate {
                    path: cand.path.clone(),
                    root_path,
                    zone_or_root: format!("root:{}", cand.root),
                    is_git_hint,
                    t3_state_hint: None,
                    exclude_patterns,
                });
            }
            continue;
        }
        if !seen.insert(canon) {
            continue;
        }
        let mut ext_map = BTreeMap::new();
        for (ext, bytes) in &cand.stats.extension_bytes {
            *ext_map.entry(normalize_ext(ext)).or_insert(0) += *bytes;
        }
        raw_list.push(RawCandidate {
            path: cand.path.clone(),
            root_path,
            zone_or_root: format!("root:{}", cand.root),
            size_bytes: cand.stats.total_bytes,
            file_count: cand.stats.file_count,
            idle_hours: cand.idle_hours,
            extension_bytes: ext_map,
            is_git_hint,
            t3_state_hint: None,
            exclude_patterns,
        });
    }

    let ctx = CompressEvalContext {
        min_idle_hours,
        min_child_bytes,
        now: plan.created_at,
        now_ts,
        ups_blocked,
        timing_veto,
        t3_snap: &t3_snap,
        proc_snap: &proc_snap,
        lease_store: &lease_store,
        dir_cache: dir_cache.as_ref(),
        extra_veto,
    };

    let mut candidates = Vec::with_capacity(raw_list.len());

    // 1. Multi-level cold subdir descent (up to MAX_DESCENT_DEPTH = 3) for massive partially-active
    // top-level directories rejected ONLY due to `idle_hours < min_idle_hours`.
    for parent in hot_parents {
        let excludes = build_exclude_globset(&parent.exclude_patterns);
        ctx.descend_cold_children(
            &parent.path,
            parent.root_path.as_deref(),
            &parent.zone_or_root,
            parent.is_git_hint,
            parent.t3_state_hint.as_deref(),
            &excludes,
            0,
            &mut seen,
            &mut candidates,
        );
    }

    // 2. Evaluate cold top-level candidates; if an outer cold directory is blocked ONLY by mixed
    // subdirs (incompressible media, descendant NOCOW/NOCOMP, descendant DB/`.git`), descend
    // up to MAX_DESCENT_DEPTH = 3 to surface clean compressible subdirs instead!
    for raw in raw_list {
        let parent_path = raw.path.clone();
        let parent_root_path = raw.root_path.clone();
        let zone_or_root = raw.zone_or_root.clone();
        let is_git_hint = raw.is_git_hint;
        let t3_state_hint = raw.t3_state_hint.clone();
        let exclude_patterns = raw.exclude_patterns.clone();

        let (cand, descendable) = ctx.evaluate_candidate(raw);
        if descendable {
            let excludes = build_exclude_globset(&exclude_patterns);
            let before_len = candidates.len();
            ctx.descend_cold_children(
                &parent_path,
                parent_root_path.as_deref(),
                &zone_or_root,
                is_git_hint,
                t3_state_hint.as_deref(),
                &excludes,
                0,
                &mut seen,
                &mut candidates,
            );
            // If descending surfaced >= 1 clean descendant target, prefer those targets;
            // otherwise keep the top-level blocked candidate for diagnostic visibility.
            if candidates.len() == before_len {
                candidates.push(cand);
            }
        } else {
            candidates.push(cand);
        }
    }

    let est_savings = |c: &CompressionCandidate| -> u64 {
        ((c.estimated_uncompressed_bytes as f64) * c.compressible_ratio.clamp(0.0, 1.0)).round()
            as u64
    };
    candidates.sort_by(|a, b| {
        b.eligible
            .cmp(&a.eligible)
            .then_with(|| est_savings(b).cmp(&est_savings(a)))
            .then_with(|| {
                b.estimated_uncompressed_bytes
                    .cmp(&a.estimated_uncompressed_bytes)
            })
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_candidate_bytes: u64 = candidates
        .iter()
        .filter(|c| c.eligible)
        .map(|c| c.size_bytes)
        .sum();

    let report_backend = candidates
        .iter()
        .find(|c| c.backend != "unsupported")
        .map(|c| c.backend.clone())
        .unwrap_or_else(|| detect_default_host_backend(policy));

    ColdCompressionReport {
        backend: report_backend,
        dry_run: true,
        candidates,
        total_candidate_bytes,
        applied_count: 0,
        reclaimed_bytes: 0,
    }
}

/// Apply transparent cold-tier compression to up to `max_dirs` eligible candidates.
///
/// SAFETY INVARIANTS:
/// - Refuses to run as root (UID 0), during UPS protection, or during a benchmark timing lease.
/// - Re-verifies hard-denied paths, `.git`/credentials/databases, T3, cooperative leases,
///   and live open FDs immediately before touching each directory.
/// - On Linux btrfs: runs in-place, lossless `btrfs filesystem defragment -r -czstd`.
/// - On macOS APFS: runs `ditto --hfsCompression` to a fresh same-device sibling temp dir,
///   verifies exit code 0 AND exact file/directory counts AND unchanged source identity & zero
///   open FDs, swaps via backup sibling, rechecks backup open FDs, and only then removes backup.
pub fn apply_cold_compression(
    policy: &Policy,
    report: &ColdCompressionReport,
    max_dirs: usize,
) -> Result<ColdCompressionReport> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(WsgcError::SafetyViolation(
            "wsgc refuses to run cold compression as root (UID 0)".into(),
        ));
    }
    if policy.ups_sentinels.iter().any(|p| p.exists()) {
        return Err(WsgcError::SafetyViolation(
            "UPS workload-block sentinel is active; aborting cold compression".into(),
        ));
    }
    let ext_queues = ExternalQueuesSnapshot::load_all(&policy.external_queues);
    if let Some(veto) = ext_queues.timing_lease_veto() {
        return Err(WsgcError::SafetyViolation(veto));
    }

    let t3_snap = T3Snapshot::load(&policy.t3);
    let lease_store = LeaseStore::load(&policy.state_dir);

    let mut out = report.clone();
    out.dry_run = false;
    out.applied_count = 0;
    out.reclaimed_bytes = 0;

    for cand in &mut out.candidates {
        if out.applied_count >= max_dirs {
            break;
        }
        if !cand.eligible {
            continue;
        }

        if is_hard_denied_path(&cand.path)
            || is_hard_denied_root(&cand.path)
            || is_protected_vm_path(&cand.path)
        {
            cand.eligible = false;
            cand.block_reasons
                .push("recheck: hard-denied path refused".into());
            continue;
        }

        let now = Utc::now();
        if let Some(pin) = find_active_keep_pin(&cand.path, None, now) {
            cand.eligible = false;
            cand.block_reasons
                .push(format!("recheck: {}", format_keep_pin_reason(&pin)));
            continue;
        }

        let before_id = match FileIdentity::capture(&cand.path) {
            Ok(id) => id,
            Err(e) => {
                cand.eligible = false;
                cand.block_reasons
                    .push(format!("recheck: identity capture failed: {}", e));
                continue;
            }
        };

        let protected = inspect_protected_content(&cand.path, before_id.dev, true, now);
        if !protected.is_empty() {
            cand.eligible = false;
            cand.block_reasons.extend(protected);
            continue;
        }

        let btrfs_vetoes = check_btrfs_compression_safety(&cand.path);
        if !btrfs_vetoes.is_empty() {
            cand.eligible = false;
            for reason in btrfs_vetoes {
                push_unique(&mut cand.block_reasons, &format!("recheck: {}", reason));
            }
            continue;
        }

        let tv = t3_snap.check_path(&cand.path, true);
        if tv.state != ActivityState::Idle {
            cand.eligible = false;
            cand.block_reasons
                .push(format!("recheck t3_code: {}", tv.reason));
            continue;
        }
        let lv = lease_store.check_path(&cand.path, false, false);
        if lv.state != ActivityState::Idle {
            cand.eligible = false;
            cand.block_reasons
                .push(format!("recheck cooperative_leases: {}", lv.reason));
            continue;
        }
        match has_open_files_now(&cand.path) {
            Ok(false) => {}
            Ok(true) => {
                cand.eligible = false;
                cand.block_reasons
                    .push("recheck: open file descriptor detected".into());
                continue;
            }
            Err(e) => {
                cand.eligible = false;
                cand.block_reasons
                    .push(format!("recheck: open-FD check failed (fail-closed): {}", e));
                continue;
            }
        }

        match cand.backend.as_str() {
            "btrfs_zstd" => match apply_btrfs_zstd(&cand.path, before_id.dev) {
                Ok(saved) => {
                    out.applied_count += 1;
                    out.reclaimed_bytes = out.reclaimed_bytes.saturating_add(saved);
                }
                Err(msg) => {
                    cand.eligible = false;
                    cand.block_reasons.push(msg);
                }
            },
            "apfs_ditto_hfs" => match apply_apfs_ditto_hfs(&cand.path, &before_id) {
                Ok(saved) => {
                    out.applied_count += 1;
                    out.reclaimed_bytes = out.reclaimed_bytes.saturating_add(saved);
                }
                Err(msg) => {
                    cand.eligible = false;
                    cand.block_reasons.push(msg);
                }
            },
            _ => {
                cand.eligible = false;
                cand.block_reasons
                    .push(format!("unsupported compression backend '{}'", cand.backend));
            }
        }
    }

    Ok(out)
}

fn apply_btrfs_zstd(path: &Path, expected_dev: u64) -> std::result::Result<u64, String> {
    if detect_fs_backend(path) != "btrfs_zstd" {
        return Err("recheck: filesystem is no longer btrfs".into());
    }
    let btrfs_vetoes = check_btrfs_compression_safety(path);
    if !btrfs_vetoes.is_empty() {
        return Err(format!("recheck: {}", btrfs_vetoes.join("; ")));
    }
    if let Some(tree_veto) = check_btrfs_tree_inode_safety(path, expected_dev) {
        return Err(format!("recheck: {}", tree_veto));
    }
    let before = tree_inventory(path, expected_dev)?;
    let out = Command::new("btrfs")
        .args(["filesystem", "defragment", "-r", "-czstd"])
        .arg(path)
        .output()
        .map_err(|e| format!("failed to run btrfs defragment: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "btrfs filesystem defragment failed (code {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let after = tree_inventory(path, expected_dev)?;
    Ok(before.allocated_bytes.saturating_sub(after.allocated_bytes))
}

fn apply_apfs_ditto_hfs(
    path: &Path,
    before_id: &FileIdentity,
) -> std::result::Result<u64, String> {
    if detect_fs_backend(path) != "apfs_ditto_hfs" {
        return Err("recheck: filesystem is not APFS".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "refusing to compress path without parent directory".to_string())?;
    let parent_meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("stat parent {}: {}", parent.display(), e))?;
    if parent_meta.file_type().is_symlink() || parent_meta.dev() != before_id.dev {
        return Err("parent directory is a symlink or on a different device".into());
    }

    let src_inv = tree_inventory(path, before_id.dev)?;

    let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let base = sanitize_basename(path);
    let dst_tmp = parent.join(format!(".wsgc-hfs-dst-{}-{}-{}", std::process::id(), ts, base));
    let bak_tmp = parent.join(format!(".wsgc-hfs-bak-{}-{}-{}", std::process::id(), ts, base));

    // Refuse if either staging or backup sibling already exists (including dangling symlinks).
    if std::fs::symlink_metadata(&dst_tmp).is_ok() {
        return Err(format!(
            "refusing to overwrite existing staging path {}",
            dst_tmp.display()
        ));
    }
    if std::fs::symlink_metadata(&bak_tmp).is_ok() {
        return Err(format!(
            "refusing to overwrite existing backup path {}",
            bak_tmp.display()
        ));
    }

    let ditto_bin = if Path::new("/usr/bin/ditto").is_file() {
        "/usr/bin/ditto"
    } else {
        "ditto"
    };
    let out = Command::new(ditto_bin)
        .args(["--hfsCompression", "--noclone"])
        .arg(path)
        .arg(&dst_tmp)
        .output()
        .map_err(|e| format!("failed to run ditto: {}", e))?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err(format!(
            "ditto --hfsCompression failed (code {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Verify destination exists, is a real directory, and is strictly on the same device.
    let dst_meta = match std::fs::symlink_metadata(&dst_tmp) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => m,
        _ => {
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err("ditto output missing or not a directory".into());
        }
    };
    if dst_meta.dev() != before_id.dev {
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err("ditto output crossed filesystem device boundary".into());
    }

    // Verify destination entry counts match source BEFORE touching the original.
    let dst_inv = match tree_inventory(&dst_tmp, before_id.dev) {
        Ok(inv) => inv,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err(format!("failed to verify compressed copy: {}", e));
        }
    };
    if dst_inv.file_count != src_inv.file_count || dst_inv.dir_count != src_inv.dir_count {
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err(format!(
            "file/dir count mismatch after ditto (src files={} dirs={}, dst files={} dirs={}); original preserved untouched",
            src_inv.file_count, src_inv.dir_count, dst_inv.file_count, dst_inv.dir_count
        ));
    }

    // Anti-TOCTOU check: verify source was not modified or opened while `ditto` ran.
    let cur_id = match FileIdentity::capture(path) {
        Ok(id) => id,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err(format!("source changed during ditto: {}", e));
        }
    };
    if cur_id != *before_id {
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err("source directory identity changed during ditto; aborted safely".into());
    }
    let cur_inv = match tree_inventory(path, before_id.dev) {
        Ok(inv) => inv,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err(format!("source verification failed during ditto: {}", e));
        }
    };
    if cur_inv.newest_mtime_secs != src_inv.newest_mtime_secs
        || cur_inv.file_count != src_inv.file_count
    {
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err("source contents modified during ditto; aborted safely".into());
    }
    match has_open_files_now(path) {
        Ok(false) => {}
        Ok(true) => {
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err("open file detected before swap; aborted safely".into());
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err(format!(
                "pre-swap open-FD check failed ({}); aborted safely",
                e
            ));
        }
    }

    // Two-step atomic sibling swap: move original aside -> move compressed copy into place.
    if let Err(e) = std::fs::rename(path, &bak_tmp) {
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err(format!("failed to stage original for swap: {}", e));
    }
    if let Err(e) = std::fs::rename(&dst_tmp, path) {
        let _ = std::fs::rename(&bak_tmp, path);
        let _ = std::fs::remove_dir_all(&dst_tmp);
        return Err(format!(
            "failed to move compressed copy into place (restored original): {}",
            e
        ));
    }

    // Post-swap open-FD race check on the staged original: rollback if anything opened it!
    match has_open_files_now(&bak_tmp) {
        Ok(false) => {}
        Ok(true) | Err(_) => {
            let _ = std::fs::rename(path, &dst_tmp);
            let _ = std::fs::rename(&bak_tmp, path);
            let _ = std::fs::remove_dir_all(&dst_tmp);
            return Err(
                "open file race detected on staged original after swap; restored original".into(),
            );
        }
    }

    // Only now remove the staged backup copy.
    if let Err(e) = std::fs::remove_dir_all(&bak_tmp) {
        return Err(format!(
            "compressed copy installed at {}, but cleanup of backup {} failed: {}",
            path.display(),
            bak_tmp.display(),
            e
        ));
    }

    Ok(src_inv.allocated_bytes.saturating_sub(dst_inv.allocated_bytes))
}

pub fn render_cold_compression(rep: &ColdCompressionReport) -> String {
    let mut out = String::new();
    let eligible_count = rep.candidates.iter().filter(|c| c.eligible).count();
    out.push_str(&format!(
        "Cold-Tier Transparent Compression (backend={}, mode={}):\n",
        rep.backend,
        if rep.dry_run { "dry-run" } else { "applied" }
    ));
    out.push_str(&format!(
        "  candidates:      {} total ({} eligible, {} eligible bytes)\n",
        rep.candidates.len(),
        eligible_count,
        format_bytes(rep.total_candidate_bytes)
    ));
    if !rep.dry_run {
        out.push_str(&format!(
            "  applied:         {} dir(s), reclaimed {}\n",
            rep.applied_count,
            format_bytes(rep.reclaimed_bytes)
        ));
    }

    if !rep.candidates.is_empty() {
        out.push_str("\nCandidates:\n");
        for c in &rep.candidates {
            out.push_str(&format!(
                "  {:>10}  {:8}  idle={:>5.1}d  comp={:>5.1}%  already_comp={:>5.1}%  uncomp={:>10}  {:16}  {}\n",
                format_bytes(c.size_bytes),
                if c.eligible { "ELIGIBLE" } else { "BLOCKED" },
                c.idle_days,
                c.compressible_ratio * 100.0,
                c.already_compressed_ratio * 100.0,
                format_bytes(c.estimated_uncompressed_bytes),
                c.zone_or_root,
                c.path.display()
            ));
            if c.eligible {
                out.push_str(&format!("      cmd: {}\n", c.suggested_command));
            } else {
                for r in &c.block_reasons {
                    out.push_str(&format!("      block: {}\n", r));
                }
            }
        }
    }

    out
}

#[derive(Debug, Default)]
struct TreeInventory {
    file_count: u64,
    dir_count: u64,
    allocated_bytes: u64,
    newest_mtime_secs: i64,
}

fn tree_inventory(root: &Path, expected_dev: u64) -> std::result::Result<TreeInventory, String> {
    let root_meta =
        std::fs::symlink_metadata(root).map_err(|e| format!("stat {}: {}", root.display(), e))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(format!("{} is not a regular directory", root.display()));
    }
    if root_meta.dev() != expected_dev {
        return Err(format!("device mismatch at {}", root.display()));
    }

    let mut inv = TreeInventory {
        dir_count: 1,
        newest_mtime_secs: root_meta.mtime(),
        ..Default::default()
    };

    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let rd =
            std::fs::read_dir(&cur).map_err(|e| format!("read_dir {}: {}", cur.display(), e))?;
        for entry in rd.flatten() {
            let ep = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&ep) else {
                continue;
            };
            if meta.dev() != expected_dev {
                return Err(format!(
                    "cross-device entry encountered at {}",
                    ep.display()
                ));
            }
            if meta.mtime() > inv.newest_mtime_secs {
                inv.newest_mtime_secs = meta.mtime();
            }
            if meta.file_type().is_symlink() {
                inv.file_count = inv.file_count.saturating_add(1);
            } else if meta.is_dir() {
                inv.dir_count = inv.dir_count.saturating_add(1);
                stack.push(ep);
            } else if meta.is_file() {
                inv.file_count = inv.file_count.saturating_add(1);
                inv.allocated_bytes = inv
                    .allocated_bytes
                    .saturating_add(meta.blocks().saturating_mul(512));
            }
        }
    }

    Ok(inv)
}

/// Inspect a candidate directory for `.git`, credentials, or database files.
/// When `recursive` is false, inspects immediate children only (used alongside full
/// `extension_bytes` for very large dirs during read-only planning; `apply_cold_compression`
/// always passes `recursive = true`).
fn inspect_protected_content(
    root: &Path,
    expected_dev: u64,
    recursive: bool,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut reasons: Vec<String> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let max_depth = if recursive { usize::MAX } else { 1 };

    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let ep = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            let lower = fname.to_ascii_lowercase();

            if fname == KEEP_MARKER_FILENAME
                && cur != root
                && let Some(pin) = find_active_keep_pin(&cur, Some(&cur), now)
            {
                push_unique(&mut reasons, &format_keep_pin_reason(&pin));
            }
            if lower == ".git" {
                push_unique(
                    &mut reasons,
                    "contains .git repository (never compress git internals)",
                );
            }
            if is_hard_denied_path(&ep) {
                push_unique(
                    &mut reasons,
                    "contains hard-denied credential or protected path",
                );
            }
            if DATABASE_FILENAMES.contains(&lower.as_str())
                || ep
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| {
                        let dot_ext = format!(".{}", e.to_ascii_lowercase());
                        DATABASE_EXTENSIONS.contains(&dot_ext.as_str())
                    })
                    .unwrap_or(false)
            {
                push_unique(&mut reasons, "contains database files");
            }

            if depth < max_depth
                && let Ok(meta) = std::fs::symlink_metadata(&ep)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
                && meta.dev() == expected_dev
            {
                stack.push((ep, depth + 1));
            }
        }
    }

    reasons
}

fn push_unique(vec: &mut Vec<String>, msg: &str) {
    if !vec.iter().any(|s| s == msg) {
        vec.push(msg.to_string());
    }
}

fn is_incompressible_extension(norm_ext: &str) -> bool {
    if COMPRESSIBLE_EXTENSIONS.contains(&norm_ext) {
        return false;
    }
    INCOMPRESSIBLE_EXTENSIONS.contains(&norm_ext)
}

pub fn compute_compressible_ratio(extension_bytes: &BTreeMap<String, u64>) -> f64 {
    let mut total = 0u64;
    let mut incompressible = 0u64;
    for (ext, bytes) in extension_bytes {
        let norm = normalize_ext(ext);
        total = total.saturating_add(*bytes);
        if is_incompressible_extension(&norm) {
            incompressible = incompressible.saturating_add(*bytes);
        }
    }
    if total == 0 {
        return 0.0;
    }
    let compressible = total.saturating_sub(incompressible);
    (compressible as f64) / (total as f64)
}

pub fn compute_incompressible_ratio(extension_bytes: &BTreeMap<String, u64>) -> f64 {
    let mut total = 0u64;
    let mut incompressible = 0u64;
    for (ext, bytes) in extension_bytes {
        let norm = normalize_ext(ext);
        total = total.saturating_add(*bytes);
        if is_incompressible_extension(&norm) {
            incompressible = incompressible.saturating_add(*bytes);
        }
    }
    if total == 0 {
        return 0.0;
    }
    (incompressible as f64) / (total as f64)
}

/// Pure helper: check Linux ext2/btrfs inode flags (`FS_IOC_GETFLAGS`) for attributes that
/// strictly forbid transparent compression (`+C` NOCOW or `+m` NOCOMP).
pub fn inode_flags_disallow_compression(flags: u64) -> Option<&'static str> {
    if (flags & FS_NOCOW_FL) != 0 {
        Some(
            "btrfs NOCOW (+C / FS_NOCOW_FL) attribute set; refusing compression to preserve VM/database I/O",
        )
    } else if (flags & FS_NOCOMP_FL) != 0 {
        Some("btrfs NOCOMP (+m / FS_NOCOMP_FL) attribute set; compression explicitly disabled")
    } else {
        None
    }
}

/// Pure helper: check raw `btrfs.compression` xattr bytes for explicit `"no"` / `"none"`.
pub fn btrfs_compression_xattr_disallows(raw: &[u8]) -> bool {
    let trimmed = std::str::from_utf8(raw)
        .map(|s| s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0'))
        .unwrap_or("");
    matches!(trimmed.to_ascii_lowercase().as_str(), "no" | "none")
}

/// Pure helper: parse `/proc/self/mountinfo` to find the longest-prefix mountpoint matching
/// `target` (handling octal `\040` escapes in mount paths) and verify neither its mount options
/// (field 5, 0-indexed) nor its superblock options (3rd field after `" - "`) disable compression
/// via `nodatacow`, `compress=no`, or `compress=none`.
pub fn parse_mountinfo_disallows_compression(mountinfo: &str, target: &Path) -> Option<String> {
    let mut best_match: Option<(usize, usize, String, String, String)> = None;

    for line in mountinfo.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((before_sep, after_sep)) = line.split_once(" - ") else {
            continue;
        };
        let pre: Vec<&str> = before_sep.split_whitespace().collect();
        if pre.len() < 6 {
            continue;
        }
        let post: Vec<&str> = after_sep.split_whitespace().collect();
        if post.len() < 3 {
            continue;
        }

        let mount_point_str = unescape_mountinfo_path(pre[4]);
        let mount_point = Path::new(&mount_point_str);
        if !target.starts_with(mount_point) {
            continue;
        }

        let depth = mount_point.components().count();
        let len = mount_point_str.len();
        let is_better = match &best_match {
            None => true,
            Some((best_depth, best_len, _, _, _)) => (depth, len) >= (*best_depth, *best_len),
        };
        if is_better {
            best_match = Some((
                depth,
                len,
                mount_point_str,
                pre[5].to_string(),
                post[2].to_string(),
            ));
        }
    }

    let (_, _, mount_point, mount_opts, super_opts) = best_match?;
    if let Some(opt) = option_list_disallows_compression(&mount_opts)
        .or_else(|| option_list_disallows_compression(&super_opts))
    {
        return Some(format!(
            "mount '{}' has '{}' option set; refusing compression to preserve mount policy",
            mount_point, opt
        ));
    }

    None
}

fn option_list_disallows_compression(opts: &str) -> Option<&'static str> {
    for raw_opt in opts.split(',') {
        match raw_opt.trim().to_ascii_lowercase().as_str() {
            "nodatacow" => return Some("nodatacow"),
            "compress=no" => return Some("compress=no"),
            "compress=none" => return Some("compress=none"),
            _ => {}
        }
    }
    None
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let decoded = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(decoded);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
fn query_inode_flags_from_fd(fd: libc::c_int) -> Option<u64> {
    #[cfg(target_pointer_width = "64")]
    const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
    #[cfg(target_pointer_width = "32")]
    const FS_IOC_GETFLAGS: libc::c_ulong = 0x8004_6601;

    let mut flags: libc::c_long = 0;
    #[allow(clippy::unnecessary_cast)]
    let rc = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &mut flags) };
    if rc == 0 {
        Some((flags as libc::c_ulong) as u64)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn query_inode_flags(path: &Path) -> Option<u64> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    query_inode_flags_from_fd(f.as_raw_fd())
}

#[cfg(target_os = "linux")]
fn query_btrfs_compression_xattr_disallows(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let n = unsafe {
        libc::lgetxattr(
            cpath.as_ptr(),
            c"btrfs.compression".as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if n <= 0 {
        return false;
    }
    let len = (n as usize).min(buf.len());
    btrfs_compression_xattr_disallows(&buf[..len])
}

#[cfg(target_os = "linux")]
fn check_single_path_btrfs_attr_veto(path: &Path) -> Option<String> {
    if let Some(flags) = query_inode_flags(path)
        && let Some(reason) = inode_flags_disallow_compression(flags)
    {
        return Some(format!("{} (at {})", reason, path.display()));
    }
    if query_btrfs_compression_xattr_disallows(path) {
        return Some(format!(
            "btrfs.compression xattr set to no/none at {}; compression explicitly disabled",
            path.display()
        ));
    }
    None
}

#[cfg(target_os = "linux")]
fn check_btrfs_compression_safety(path: &Path) -> Vec<String> {
    let mut reasons = Vec::new();
    let canon = canonical_or_raw(path);

    if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") {
        if let Some(reason) = parse_mountinfo_disallows_compression(&mountinfo, &canon) {
            push_unique(&mut reasons, &reason);
        } else if canon != path
            && let Some(reason) = parse_mountinfo_disallows_compression(&mountinfo, path)
        {
            push_unique(&mut reasons, &reason);
        }
    }

    let mut checked: HashSet<PathBuf> = HashSet::new();
    for start in [path, canon.as_path()] {
        for anc in start.ancestors() {
            if anc.as_os_str().is_empty() || !checked.insert(anc.to_path_buf()) {
                continue;
            }
            if let Some(reason) = check_single_path_btrfs_attr_veto(anc) {
                push_unique(&mut reasons, &reason);
            }
        }
    }

    reasons
}

#[cfg(not(target_os = "linux"))]
fn check_btrfs_compression_safety(_path: &Path) -> Vec<String> {
    Vec::new()
}

/// Full recursive pre-mutation check on Linux btrfs: verifies the candidate root itself can be
/// queried via `FS_IOC_GETFLAGS` (fail-closed) and that NO descendant directory or regular file
/// carries `+C` (`FS_NOCOW_FL`), `+m` (`FS_NOCOMP_FL`), or `btrfs.compression = no/none`.
#[cfg(target_os = "linux")]
fn check_btrfs_tree_inode_safety(root: &Path, expected_dev: u64) -> Option<String> {
    match query_inode_flags(root) {
        Some(flags) => {
            if let Some(reason) = inode_flags_disallow_compression(flags) {
                return Some(format!("{} (at {})", reason, root.display()));
            }
        }
        None => {
            return Some(format!(
                "failed to query FS_IOC_GETFLAGS on {} (fail-closed)",
                root.display()
            ));
        }
    }
    if query_btrfs_compression_xattr_disallows(root) {
        return Some(format!(
            "btrfs.compression xattr set to no/none at {}; compression explicitly disabled",
            root.display()
        ));
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            return Some(format!(
                "failed to read directory {} during NOCOW/NOCOMP verification (fail-closed)",
                cur.display()
            ));
        };
        for entry in rd.flatten() {
            let ep = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&ep) else {
                continue;
            };
            if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                continue;
            }
            if meta.is_dir() || meta.is_file() {
                if let Some(veto) = check_single_path_btrfs_attr_veto(&ep) {
                    return Some(veto);
                }
                if meta.is_dir() {
                    stack.push(ep);
                }
            }
        }
    }

    None
}

#[cfg(not(target_os = "linux"))]
fn check_btrfs_tree_inode_safety(_root: &Path, _expected_dev: u64) -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn sample_entry_btrfs_veto(path: &Path) -> Option<String> {
    check_single_path_btrfs_attr_veto(path)
}

#[cfg(not(target_os = "linux"))]
fn sample_entry_btrfs_veto(_path: &Path) -> Option<String> {
    None
}

/// Compute the fraction of sampled regular-file bytes that are already transparently
/// compressed on disk (`FIEMAP_EXTENT_ENCODED` on Linux btrfs or `UF_COMPRESSED` on macOS APFS).
pub fn evaluate_already_compressed_ratio(already_comp_bytes: u64, sampled_bytes: u64) -> f64 {
    if sampled_bytes == 0 {
        return 0.0;
    }
    ((already_comp_bytes as f64) / (sampled_bytes as f64)).clamp(0.0, 1.0)
}

/// Sample up to 256 regular files `>= 64 KiB` (never following symlinks, staying on `expected_dev`)
/// to detect whether a candidate directory is already transparently compressed on disk, and on
/// Linux simultaneously check sampled files/subdirs for `+C` (NOCOW), `+m` (NOCOMP), or
/// `btrfs.compression=no/none` attributes.
fn sample_already_compressed_ratio(root: &Path, expected_dev: u64) -> (f64, Option<String>) {
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    let mut sampled_files = 0usize;
    let mut attr_checked = 0usize;
    let mut sampled_bytes = 0u64;
    let mut already_compressed_sampled_bytes = 0u64;
    let mut veto_reason: Option<String> = None;

    while let Some(cur) = stack.pop() {
        if sampled_files >= MAX_COMPRESSION_SAMPLE_FILES
            || visited >= MAX_COMPRESSION_SAMPLE_VISITED
        {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            if sampled_files >= MAX_COMPRESSION_SAMPLE_FILES
                || visited >= MAX_COMPRESSION_SAMPLE_VISITED
            {
                break;
            }
            visited += 1;
            let ep = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&ep) else {
                continue;
            };
            if meta.file_type().is_symlink() || meta.dev() != expected_dev {
                continue;
            }
            if meta.is_dir() {
                if veto_reason.is_none() && attr_checked < MAX_COMPRESSION_SAMPLE_FILES {
                    attr_checked += 1;
                    veto_reason = sample_entry_btrfs_veto(&ep);
                }
                stack.push(ep);
            } else if meta.is_file() {
                if meta.len() >= MIN_COMPRESSION_SAMPLE_FILE_BYTES {
                    let (comp_opt, file_veto) = inspect_file_on_disk_compression(&ep, &meta);
                    if veto_reason.is_none() {
                        veto_reason = file_veto;
                    }
                    if let Some((comp_bytes, total_bytes)) = comp_opt {
                        sampled_files += 1;
                        sampled_bytes = sampled_bytes.saturating_add(total_bytes);
                        already_compressed_sampled_bytes =
                            already_compressed_sampled_bytes.saturating_add(comp_bytes);
                    }
                } else if veto_reason.is_none() && attr_checked < MAX_COMPRESSION_SAMPLE_FILES {
                    attr_checked += 1;
                    veto_reason = sample_entry_btrfs_veto(&ep);
                }
            }
        }
    }

    (
        evaluate_already_compressed_ratio(already_compressed_sampled_bytes, sampled_bytes),
        veto_reason,
    )
}

#[cfg(target_os = "macos")]
fn inspect_file_on_disk_compression(
    _path: &Path,
    meta: &std::fs::Metadata,
) -> (Option<(u64, u64)>, Option<String>) {
    const UF_COMPRESSED: u32 = 0x0000_0020;
    let len = meta.len();
    if len == 0 {
        return (None, None);
    }
    let flags = std::os::macos::fs::MetadataExt::st_flags(meta);
    let comp = if (flags & UF_COMPRESSED) != 0 { len } else { 0 };
    (Some((comp, len)), None)
}

#[cfg(target_os = "linux")]
fn inspect_file_on_disk_compression(
    path: &Path,
    meta: &std::fs::Metadata,
) -> (Option<(u64, u64)>, Option<String>) {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
    const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
    const FIEMAP_EXTENT_ENCODED: u32 = 0x0000_0008;
    const EXTENTS_PER_BATCH: usize = 32;
    const MAX_BATCHES: usize = 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct FiemapExtent {
        fe_logical: u64,
        fe_physical: u64,
        fe_length: u64,
        fe_reserved64: [u64; 2],
        fe_flags: u32,
        fe_reserved: [u32; 3],
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct FiemapBatch {
        fm_start: u64,
        fm_length: u64,
        fm_flags: u32,
        fm_mapped_extents: u32,
        fm_extent_count: u32,
        fm_reserved: u32,
        fm_extents: [FiemapExtent; EXTENTS_PER_BATCH],
    }

    const _: () = assert!(std::mem::size_of::<FiemapExtent>() == 56);
    const _: () = assert!(std::mem::offset_of!(FiemapBatch, fm_extents) == 32);

    let file_len = meta.len();
    if file_len == 0 {
        return (None, None);
    }

    let Ok(f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    else {
        return (None, None);
    };

    let mut veto: Option<String> = None;
    if let Some(flags) = query_inode_flags_from_fd(f.as_raw_fd())
        && let Some(reason) = inode_flags_disallow_compression(flags)
    {
        veto = Some(format!("{} (at {})", reason, path.display()));
    } else if query_btrfs_compression_xattr_disallows(path) {
        veto = Some(format!(
            "btrfs.compression xattr set to no/none at {}; compression explicitly disabled",
            path.display()
        ));
    }

    let mut start = 0u64;
    let mut mapped_bytes = 0u64;
    let mut encoded_bytes = 0u64;

    for _ in 0..MAX_BATCHES {
        let mut fm = FiemapBatch {
            fm_start: start,
            fm_length: u64::MAX.saturating_sub(start),
            fm_flags: 0,
            fm_mapped_extents: 0,
            fm_extent_count: EXTENTS_PER_BATCH as u32,
            fm_reserved: 0,
            fm_extents: [FiemapExtent::default(); EXTENTS_PER_BATCH],
        };
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP as _, &mut fm) };
        if rc != 0 {
            return (None, veto);
        }
        let n = (fm.fm_mapped_extents as usize).min(EXTENTS_PER_BATCH);
        if n == 0 {
            break;
        }
        let mut saw_last = false;
        let mut next_start = start;
        for ext in &fm.fm_extents[..n] {
            mapped_bytes = mapped_bytes.saturating_add(ext.fe_length);
            if (ext.fe_flags & FIEMAP_EXTENT_ENCODED) != 0 {
                encoded_bytes = encoded_bytes.saturating_add(ext.fe_length);
            }
            if (ext.fe_flags & FIEMAP_EXTENT_LAST) != 0 {
                saw_last = true;
            }
            next_start = next_start.max(ext.fe_logical.saturating_add(ext.fe_length));
        }
        if saw_last || next_start <= start || next_start >= file_len {
            break;
        }
        start = next_start;
    }

    if mapped_bytes == 0 {
        return (None, veto);
    }

    // Weight by file length so large files with >128 extents are weighted accurately against smaller files.
    let frac = (encoded_bytes as f64 / mapped_bytes as f64).clamp(0.0, 1.0);
    let weighted_encoded = ((file_len as f64) * frac).round() as u64;
    (Some((weighted_encoded, file_len)), veto)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn inspect_file_on_disk_compression(
    _path: &Path,
    _meta: &std::fs::Metadata,
) -> (Option<(u64, u64)>, Option<String>) {
    (None, None)
}

fn normalize_ext(ext: &str) -> String {
    let lower = ext.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "(none)" {
        "(none)".to_string()
    } else if lower.starts_with('.') {
        lower
    } else {
        format!(".{}", lower)
    }
}

fn build_suggested_command(backend: &str, path: &Path) -> String {
    let q = shell_quote(&path.to_string_lossy());
    match backend {
        "btrfs_zstd" => format!("btrfs filesystem defragment -r -czstd {}", q),
        "apfs_ditto_hfs" => {
            let tmp_dst = format!("{}.wsgc-hfs", path.display());
            format!(
                "ditto --hfsCompression --noclone {} {}",
                q,
                shell_quote(&tmp_dst)
            )
        }
        _ => "# unsupported filesystem (requires Linux btrfs or macOS APFS)".to_string(),
    }
}

fn detect_default_host_backend(policy: &Policy) -> String {
    for vol in policy.volumes.values() {
        if vol.mount_point.exists() {
            let b = detect_fs_backend(&vol.mount_point);
            if b != "unsupported" {
                return b.to_string();
            }
        }
    }
    if policy.state_dir.exists() {
        return detect_fs_backend(&policy.state_dir).to_string();
    }
    detect_fs_backend(Path::new("/")).to_string()
}

#[cfg(target_os = "linux")]
fn detect_fs_backend(path: &Path) -> &'static str {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;

    if crate::fs::is_network_share_path_deep(path) {
        return "unsupported";
    }

    if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } == 0
            && ((st.f_type as u64) & 0xFFFF_FFFF) == BTRFS_SUPER_MAGIC
        {
            return "btrfs_zstd";
        }
    }

    if let Ok(out) = Command::new("findmnt")
        .args(["-no", "FSTYPE", "-T"])
        .arg(path)
        .output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .trim()
            .eq_ignore_ascii_case("btrfs")
    {
        return "btrfs_zstd";
    }

    "unsupported"
}

#[cfg(target_os = "macos")]
fn detect_fs_backend(path: &Path) -> &'static str {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    if crate::fs::is_network_share_path_deep(path) {
        return "unsupported";
    }

    if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } == 0 {
            if (st.f_flags & (libc::MNT_LOCAL as u32)) == 0 {
                return "unsupported";
            }
            let fs_type = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }.to_string_lossy();
            if fs_type.eq_ignore_ascii_case("apfs") {
                return "apfs_ditto_hfs";
            }
            return "unsupported";
        }
    }

    if let Ok(out) = Command::new("diskutil").arg("info").arg(path).output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let t = line.trim();
            if (t.starts_with("File System Personality:") || t.starts_with("Type (Bundle):"))
                && t.to_ascii_lowercase().contains("apfs")
            {
                return "apfs_ditto_hfs";
            }
        }
    }

    "unsupported"
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_fs_backend(_path: &Path) -> &'static str {
    "unsupported"
}

fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '@' | '+' | '='))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Mode, RadarConfig, RadarZoneConfig, T3Config};
    use crate::radar::{RadarEntry, RadarReport};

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

    fn make_test_policy(base: &Path) -> Policy {
        Policy {
            version: 1,
            mode: Mode::Report,
            ups_sentinels: Vec::new(),
            state_dir: base.join("state"),
            t3: T3Config {
                enabled: false,
                ..Default::default()
            },
            quarantine: Default::default(),
            volumes: BTreeMap::new(),
            roots: BTreeMap::new(),
            external_queues: BTreeMap::new(),
            collectors: Default::default(),
            radar: RadarConfig {
                enabled: true,
                min_size_gib: 0,
                zones: vec![RadarZoneConfig {
                    name: "share".into(),
                    path: base.to_path_buf(),
                    max_depth: 1,
                    exclude: vec!["excluded-*".into()],
                }],
            },
            provenance: Default::default(),
            unknown_large_mib: 512,
        }
    }

    #[test]
    fn cold_child_threshold_formula() {
        assert_eq!(cold_child_min_bytes(0), 0);
        assert_eq!(cold_child_min_bytes(1), 2 * GIB);
        assert_eq!(cold_child_min_bytes(4), 2 * GIB);
        assert_eq!(cold_child_min_bytes(10), 5 * GIB);
        assert_eq!(cold_child_min_bytes(20), 10 * GIB);
    }

    #[test]
    fn hot_parent_descends_one_level_surfaces_only_cold_uncompressed_child_and_vetoes_nocow() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path();
        let parent = base.join("corpus-work");
        let hot_child = parent.join("run-active");
        let cold_child = parent.join("run-archived-big");
        let cold_small_child = parent.join("run-archived-small");
        let cold_nocow_child = parent.join("run-nocow-vm");
        let cold_git_child = parent.join("run-git-repo");
        let cold_excluded_child = parent.join("excluded-archive");

        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).timestamp();
        let hot_ts = (now - chrono::Duration::days(2)).timestamp();

        let big_payload = "compressible simulation trace line 0123456789\n".repeat(4000);
        let small_payload = "compressible simulation trace line 0123456789\n".repeat(2000);

        // Hot child (2 days old -> must NOT surface).
        std::fs::create_dir_all(&hot_child).unwrap();
        let hot_file = hot_child.join("latest.log");
        std::fs::write(&hot_file, &big_payload).unwrap();
        set_mtime_secs(&hot_file, hot_ts);
        set_mtime_secs(&hot_child, hot_ts);

        // Cold uncompressed large child (45 days old -> MUST surface first!).
        std::fs::create_dir_all(&cold_child).unwrap();
        let cold_file = cold_child.join("trace.log");
        std::fs::write(&cold_file, &big_payload).unwrap();
        set_mtime_secs(&cold_file, old_ts);
        set_mtime_secs(&cold_child, old_ts);

        // Cold uncompressed smaller child (45 days old -> MUST surface second!).
        std::fs::create_dir_all(&cold_small_child).unwrap();
        let cold_small_file = cold_small_child.join("trace.log");
        std::fs::write(&cold_small_file, &small_payload).unwrap();
        set_mtime_secs(&cold_small_file, old_ts);
        set_mtime_secs(&cold_small_child, old_ts);

        // Cold child marked NOCOW/NOCOMP -> MUST be strictly vetoed!
        std::fs::create_dir_all(&cold_nocow_child).unwrap();
        let nocow_file = cold_nocow_child.join("trace.log");
        std::fs::write(&nocow_file, &big_payload).unwrap();
        set_mtime_secs(&nocow_file, old_ts);
        set_mtime_secs(&cold_nocow_child, old_ts);

        // Cold child containing .git -> MUST be skipped!
        std::fs::create_dir_all(cold_git_child.join(".git")).unwrap();
        let git_file = cold_git_child.join("trace.log");
        std::fs::write(&git_file, &big_payload).unwrap();
        set_mtime_secs(&git_file, old_ts);
        set_mtime_secs(&cold_git_child.join(".git"), old_ts);
        set_mtime_secs(&cold_git_child, old_ts);

        // Cold child matching zone exclude -> MUST be skipped!
        std::fs::create_dir_all(&cold_excluded_child).unwrap();
        let excl_file = cold_excluded_child.join("trace.log");
        std::fs::write(&excl_file, &big_payload).unwrap();
        set_mtime_secs(&excl_file, old_ts);
        set_mtime_secs(&cold_excluded_child, old_ts);

        set_mtime_secs(&parent, hot_ts);

        let total_parent_bytes = (big_payload.len() * 5 + small_payload.len()) as u64;
        let plan = Plan {
            schema: 1,
            plan_id: "plan-hot-parent-descent".into(),
            created_at: now,
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: RadarReport {
                enabled: true,
                min_size_gib: 0,
                zones: Vec::new(),
                clusters: Vec::new(),
                entries: vec![RadarEntry {
                    id: "rad_corpus".into(),
                    zone: "share".into(),
                    path: parent.clone(),
                    sanitized_name: sanitize_basename(&parent),
                    size_bytes: total_parent_bytes,
                    file_count: 6,
                    idle_hours: 48.0, // 2 days < 30 days min_idle_days!
                    is_git_repo: false,
                    has_worktrees: false,
                    has_cachedir_tag: false,
                    t3_state: "idle".into(),
                    t3_detail: "idle".into(),
                    markers: Vec::new(),
                    top_extensions: vec![(".log".into(), total_parent_bytes)],
                    is_dated_backup: false,
                    regenerable_hint_bytes: 0,
                }],
            },
            provenance: Default::default(),
        };

        let policy = make_test_policy(base);
        let nocow_target = cold_nocow_child.clone();
        let veto_hook = move |p: &Path| -> Option<String> {
            if p == nocow_target {
                inode_flags_disallow_compression(FS_NOCOW_FL).map(str::to_string)
            } else {
                None
            }
        };

        let report = plan_cold_compression_inner(&policy, &plan, 30, 0, Some(&veto_hook));
        let paths: Vec<&Path> = report.candidates.iter().map(|c| c.path.as_path()).collect();

        // Parent, hot child, NOCOW child, .git child, and excluded child MUST NOT surface!
        assert!(!paths.contains(&parent.as_path()));
        assert!(!paths.contains(&hot_child.as_path()));
        assert!(!paths.contains(&cold_nocow_child.as_path()));
        assert!(!paths.contains(&cold_git_child.as_path()));
        assert!(!paths.contains(&cold_excluded_child.as_path()));

        // ONLY the two cold uncompressed children surface, sorted largest uncompressed first!
        assert_eq!(paths, vec![cold_child.as_path(), cold_small_child.as_path()]);
        assert!(report.candidates[0].idle_days >= 30.0);
        if report.backend != "unsupported" {
            assert!(
                report.candidates[0].eligible,
                "expected cold child eligible on {}, got blocks: {:?}",
                report.backend, report.candidates[0].block_reasons
            );
        }

        // If the hot parent ITSELF has a NOCOW/NOCOMP veto, descent MUST NOT happen at all!
        let parent_veto_target = parent.clone();
        let parent_veto_hook = move |p: &Path| -> Option<String> {
            if p == parent_veto_target {
                inode_flags_disallow_compression(FS_NOCOMP_FL).map(str::to_string)
            } else {
                None
            }
        };
        let blocked_rep =
            plan_cold_compression_inner(&policy, &plan, 30, 0, Some(&parent_veto_hook));
        assert!(
            blocked_rep.candidates.is_empty(),
            "hot parent with NOCOMP veto must never descend into children"
        );
    }

    #[test]
    fn incompressible_extension_prefilter_vetoes_fq_gz_mp4_zip_parquet() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path();
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).timestamp();

        let seq_dir = base.join("genomics-reads");
        let media_dir = base.join("videos-archive");
        let zip_dir = base.join("zips-archive");
        let parquet_dir = base.join("lakehouse-parquet");
        for d in [&seq_dir, &media_dir, &zip_dir, &parquet_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(seq_dir.join("sample_R1.fq.gz"), vec![0x1fu8; 90_000]).unwrap();
        std::fs::write(seq_dir.join("sample_R2.fq"), vec![b'A'; 5_000]).unwrap();
        std::fs::write(seq_dir.join("meta.txt"), vec![b'x'; 5_000]).unwrap();
        std::fs::write(media_dir.join("clip.mp4"), vec![0x42u8; 95_000]).unwrap();
        std::fs::write(media_dir.join("notes.txt"), vec![b'n'; 5_000]).unwrap();
        std::fs::write(zip_dir.join("bundle.zip"), vec![0x50u8; 85_000]).unwrap();
        std::fs::write(zip_dir.join("readme.md"), vec![b'r'; 15_000]).unwrap();
        std::fs::write(parquet_dir.join("part-0.parquet"), vec![0x77u8; 92_000]).unwrap();
        std::fs::write(parquet_dir.join("schema.json"), vec![b's'; 8_000]).unwrap();
        for d in [&seq_dir, &media_dir, &zip_dir, &parquet_dir] {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                set_mtime_secs(&e.path(), old_ts);
            }
            set_mtime_secs(d, old_ts);
        }

        let mk = |id: &str, p: &Path, exts: Vec<(&str, u64)>| RadarEntry {
            id: id.into(),
            zone: "share".into(),
            path: p.to_path_buf(),
            sanitized_name: sanitize_basename(p),
            size_bytes: exts.iter().map(|(_, b)| *b).sum(),
            file_count: exts.len() as u64,
            idle_hours: 45.0 * 24.0,
            is_git_repo: false,
            has_worktrees: false,
            has_cachedir_tag: false,
            t3_state: "idle".into(),
            t3_detail: "idle".into(),
            markers: Vec::new(),
            top_extensions: exts.into_iter().map(|(k, v)| (k.into(), v)).collect(),
            is_dated_backup: false,
            regenerable_hint_bytes: 0,
        };

        let plan = Plan {
            schema: 1,
            plan_id: "plan-incomp-prefilter".into(),
            created_at: now,
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: RadarReport {
                enabled: true,
                min_size_gib: 0,
                zones: Vec::new(),
                clusters: Vec::new(),
                entries: vec![
                    mk("r1", &seq_dir, vec![(".gz", 90_000), (".fq", 5_000), (".txt", 5_000)]),
                    mk("r2", &media_dir, vec![(".mp4", 95_000), (".txt", 5_000)]),
                    mk("r3", &zip_dir, vec![(".zip", 85_000), (".md", 15_000)]),
                    mk("r4", &parquet_dir, vec![(".parquet", 92_000), (".json", 8_000)]),
                ],
            },
            provenance: Default::default(),
        };

        let policy = make_test_policy(base);
        let rep = plan_cold_compression(&policy, &plan, 30, 0);
        assert_eq!(rep.candidates.len(), 4);
        for c in &rep.candidates {
            assert!(!c.eligible, "{} should be vetoed", c.path.display());
            assert!(
                c.block_reasons
                    .iter()
                    .any(|r| r.contains("already-compressed media/archives (>80% incompressible extensions)")),
                "missing >80% prefilter veto on {}: {:?}",
                c.path.display(),
                c.block_reasons
            );
        }
        assert!(is_protected_vm_path(Path::new("/var/lib/libvirt/images/win11")));
    }

    #[test]
    fn multi_level_depth_3_descent_surfaces_cold_compressible_target_past_mixed_siblings() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path();
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).timestamp();
        let hot_ts = (now - chrono::Duration::days(2)).timestamp();

        // Depth 0 (cold outer dir blocked by mixed incompressible media + duckdb + NOCOW):
        //   outer/
        //     media_bulk/        (depth 1: 95% .mp4 -> blocked, no eligible children)
        //     project_a/         (depth 1: cold, mixed subdirs -> descends to depth 2!)
        //       analytics_db/    (depth 2: contains .duckdb -> blocked!)
        //       fpga_suite/      (depth 2: mixed active + NOCOW + cold compressible -> descends to depth 3!)
        //         active_run/    (depth 3: 2d old -> skipped!)
        //         nocow_run/     (depth 3: NOCOW -> vetoed!)
        //         cold_waveforms/ (depth 3: 45d old, .vcd/.log -> SURFACES ELIGIBLE!)
        let outer = base.join("outer");
        let media_bulk = outer.join("media_bulk");
        let project_a = outer.join("project_a");
        let analytics_db = project_a.join("analytics_db");
        let fpga_suite = project_a.join("fpga_suite");
        let active_run = fpga_suite.join("active_run");
        let nocow_run = fpga_suite.join("nocow_run");
        let cold_waveforms = fpga_suite.join("cold_waveforms");

        for d in [
            &media_bulk,
            &analytics_db,
            &active_run,
            &nocow_run,
            &cold_waveforms,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let log_payload = "waveform signal clk=1 val=0xdeadbeef\n".repeat(4000);
        std::fs::write(media_bulk.join("huge.mp4"), vec![0x99u8; 2_000_000]).unwrap();
        std::fs::write(analytics_db.join("metrics.duckdb"), vec![0u8; 100_000]).unwrap();
        std::fs::write(active_run.join("live.log"), &log_payload).unwrap();
        std::fs::write(nocow_run.join("sim.log"), &log_payload).unwrap();
        std::fs::write(cold_waveforms.join("trace.vcd"), &log_payload).unwrap();

        for p in [
            media_bulk.join("huge.mp4"),
            media_bulk.clone(),
            analytics_db.join("metrics.duckdb"),
            analytics_db.clone(),
            nocow_run.join("sim.log"),
            nocow_run.clone(),
            cold_waveforms.join("trace.vcd"),
            cold_waveforms.clone(),
            project_a.clone(),
            outer.clone(),
        ] {
            set_mtime_secs(&p, old_ts);
        }
        set_mtime_secs(&active_run.join("live.log"), hot_ts);
        set_mtime_secs(&active_run, hot_ts);
        set_mtime_secs(&fpga_suite, hot_ts);

        let plan = Plan {
            schema: 1,
            plan_id: "plan-depth3".into(),
            created_at: now,
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: RadarReport {
                enabled: true,
                min_size_gib: 0,
                zones: Vec::new(),
                clusters: Vec::new(),
                entries: vec![RadarEntry {
                    id: "rad_outer".into(),
                    zone: "share".into(),
                    path: outer.clone(),
                    sanitized_name: sanitize_basename(&outer),
                    size_bytes: 2_500_000,
                    file_count: 5,
                    idle_hours: 45.0 * 24.0, // outer reported cold, blocked by 95% .mp4 + .duckdb!
                    is_git_repo: false,
                    has_worktrees: false,
                    has_cachedir_tag: false,
                    t3_state: "idle".into(),
                    t3_detail: "idle".into(),
                    markers: Vec::new(),
                    top_extensions: vec![(".mp4".into(), 2_000_000), (".vcd".into(), 148_000)],
                    is_dated_backup: false,
                    regenerable_hint_bytes: 0,
                }],
            },
            provenance: Default::default(),
        };

        let policy = make_test_policy(base);
        let nocow_target = nocow_run.clone();
        let veto_hook = move |p: &Path| -> Option<String> {
            if p == nocow_target {
                inode_flags_disallow_compression(FS_NOCOW_FL).map(str::to_string)
            } else {
                None
            }
        };

        let rep = plan_cold_compression_inner(&policy, &plan, 30, 0, Some(&veto_hook));
        let paths: Vec<&Path> = rep.candidates.iter().map(|c| c.path.as_path()).collect();
        assert_eq!(
            paths,
            vec![cold_waveforms.as_path()],
            "depth-3 descent must surface ONLY cold_waveforms while skipping media/duckdb/active/NOCOW: {:?}",
            rep.candidates
        );
        if rep.backend != "unsupported" {
            assert!(
                rep.candidates[0].eligible,
                "expected depth-3 cold_waveforms eligible, got {:?}",
                rep.candidates[0].block_reasons
            );
        }
    }

    #[test]
    fn numerical_tensor_and_waveform_extensions_are_compressible_while_npz_is_incompressible() {
        let compressible_exts = [
            ".npy", ".f16", ".f32", ".f64", ".u16", ".u32", ".u64", ".u64le", ".i16", ".i32",
            ".pcm", ".raw", ".vcd", ".fst", ".tsv", ".ndjson", ".jsonl",
        ];
        for ext in compressible_exts {
            let mut m = BTreeMap::new();
            m.insert(ext.to_string(), 10_000);
            assert!(
                (compute_compressible_ratio(&m) - 1.0).abs() < f64::EPSILON,
                "expected {} to be recognized as compressible",
                ext
            );
            assert!(
                compute_incompressible_ratio(&m).abs() < f64::EPSILON,
                "expected {} to have 0.0 incompressible ratio",
                ext
            );
        }

        let incompressible_exts = [
            ".npz", ".parquet", ".gz", ".fq.gz", ".zst", ".zip", ".mp4", ".mkv", ".jpg", ".png",
            ".mp3", ".flac",
        ];
        for ext in incompressible_exts {
            let mut m = BTreeMap::new();
            m.insert(ext.to_string(), 10_000);
            assert!(
                compute_compressible_ratio(&m).abs() < f64::EPSILON,
                "expected {} to remain strictly incompressible",
                ext
            );
            assert!(
                (compute_incompressible_ratio(&m) - 1.0).abs() < f64::EPSILON,
                "expected {} to have 1.0 incompressible ratio",
                ext
            );
        }

        // End-to-end check: cold dir with `.npy`/`.f32`/`.raw` passes extension filter,
        // while cold dir with `.npz` is vetoed by >80% incompressible prefilter.
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path();
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).timestamp();

        let tensors_dir = base.join("raw-tensors");
        let npz_dir = base.join("compressed-npz");
        std::fs::create_dir_all(&tensors_dir).unwrap();
        std::fs::create_dir_all(&npz_dir).unwrap();
        std::fs::write(tensors_dir.join("weights.npy"), vec![0u8; 80_000]).unwrap();
        std::fs::write(tensors_dir.join("iq.f32"), vec![0u8; 40_000]).unwrap();
        std::fs::write(tensors_dir.join("adc.raw"), vec![0u8; 40_000]).unwrap();
        std::fs::write(npz_dir.join("archive.npz"), vec![0x50u8; 95_000]).unwrap();
        std::fs::write(npz_dir.join("meta.json"), vec![b'a'; 5_000]).unwrap();
        for d in [&tensors_dir, &npz_dir] {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                set_mtime_secs(&e.path(), old_ts);
            }
            set_mtime_secs(d, old_ts);
        }

        let plan = Plan {
            schema: 1,
            plan_id: "plan-num-tensors".into(),
            created_at: now,
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: RadarReport {
                enabled: true,
                min_size_gib: 0,
                zones: Vec::new(),
                clusters: Vec::new(),
                entries: vec![
                    RadarEntry {
                        id: "r_tensors".into(),
                        zone: "share".into(),
                        path: tensors_dir.clone(),
                        sanitized_name: sanitize_basename(&tensors_dir),
                        size_bytes: 160_000,
                        file_count: 3,
                        idle_hours: 45.0 * 24.0,
                        is_git_repo: false,
                        has_worktrees: false,
                        has_cachedir_tag: false,
                        t3_state: "idle".into(),
                        t3_detail: "idle".into(),
                        markers: Vec::new(),
                        top_extensions: vec![
                            (".npy".into(), 80_000),
                            (".f32".into(), 40_000),
                            (".raw".into(), 40_000),
                        ],
                        is_dated_backup: false,
                        regenerable_hint_bytes: 0,
                    },
                    RadarEntry {
                        id: "r_npz".into(),
                        zone: "share".into(),
                        path: npz_dir.clone(),
                        sanitized_name: sanitize_basename(&npz_dir),
                        size_bytes: 100_000,
                        file_count: 2,
                        idle_hours: 45.0 * 24.0,
                        is_git_repo: false,
                        has_worktrees: false,
                        has_cachedir_tag: false,
                        t3_state: "idle".into(),
                        t3_detail: "idle".into(),
                        markers: Vec::new(),
                        top_extensions: vec![(".npz".into(), 95_000), (".json".into(), 5_000)],
                        is_dated_backup: false,
                        regenerable_hint_bytes: 0,
                    },
                ],
            },
            provenance: Default::default(),
        };

        let policy = make_test_policy(base);
        let rep = plan_cold_compression(&policy, &plan, 30, 0);
        let t_cand = rep
            .candidates
            .iter()
            .find(|c| c.path == tensors_dir)
            .expect("raw-tensors candidate must be present");
        assert!((t_cand.compressible_ratio - 1.0).abs() < f64::EPSILON);
        if rep.backend != "unsupported" {
            assert!(
                t_cand.eligible,
                "expected raw-tensors eligible on {}, got {:?}",
                rep.backend, t_cand.block_reasons
            );
        }

        let npz_cand = rep
            .candidates
            .iter()
            .find(|c| c.path == npz_dir)
            .expect("compressed-npz candidate must be present");
        assert!(!npz_cand.eligible);
        assert!(
            npz_cand
                .block_reasons
                .iter()
                .any(|r| r.contains("already-compressed media/archives (>80% incompressible extensions)")),
            "expected >80% prefilter veto on .npz, got {:?}",
            npz_cand.block_reasons
        );
    }

    #[test]
    fn wsgc_keep_marker_vetoes_cold_compression_candidate_and_descent() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path();
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).timestamp();

        let pinned_dir = base.join("pinned-waveforms");
        let pinned_child = pinned_dir.join("child-traces");
        std::fs::create_dir_all(&pinned_child).unwrap();
        let payload = "waveform signal clk=1 val=0xdeadbeef\n".repeat(4000);
        std::fs::write(pinned_child.join("trace.vcd"), &payload).unwrap();
        std::fs::write(
            pinned_dir.join(KEEP_MARKER_FILENAME),
            "reason = \"do not recompress\"\n",
        )
        .unwrap();
        for p in [
            pinned_child.join("trace.vcd"),
            pinned_child.clone(),
            pinned_dir.join(KEEP_MARKER_FILENAME),
            pinned_dir.clone(),
        ] {
            set_mtime_secs(&p, old_ts);
        }

        let plan = Plan {
            schema: 1,
            plan_id: "plan-keep-veto".into(),
            created_at: now,
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: RadarReport {
                enabled: true,
                min_size_gib: 0,
                zones: Vec::new(),
                clusters: Vec::new(),
                entries: vec![RadarEntry {
                    id: "rad_pinned".into(),
                    zone: "share".into(),
                    path: pinned_dir.clone(),
                    sanitized_name: sanitize_basename(&pinned_dir),
                    size_bytes: payload.len() as u64,
                    file_count: 2,
                    idle_hours: 45.0 * 24.0,
                    is_git_repo: false,
                    has_worktrees: false,
                    has_cachedir_tag: false,
                    t3_state: "idle".into(),
                    t3_detail: "idle".into(),
                    markers: Vec::new(),
                    top_extensions: vec![(".vcd".into(), payload.len() as u64)],
                    is_dated_backup: false,
                    regenerable_hint_bytes: 0,
                }],
            },
            provenance: Default::default(),
        };

        let policy = make_test_policy(base);
        let rep = plan_cold_compression(&policy, &plan, 30, 0);
        assert_eq!(rep.candidates.len(), 1);
        assert!(!rep.candidates[0].eligible);
        assert!(
            rep.candidates[0]
                .block_reasons
                .iter()
                .any(|r| r.contains(".wsgc-keep") && r.contains("do not recompress")),
            "expected .wsgc-keep block reason, got: {:?}",
            rep.candidates[0].block_reasons
        );
    }
}

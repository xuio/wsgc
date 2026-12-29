use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::ContainersCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS, measure_directory_cached,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PODMAN_DF_CACHE_FILENAME: &str = "podman_df_cache.json";
const PODMAN_DF_CACHE_TTL_SECS: i64 = 600;
const ACTIVE_PODMAN_PROCS: &[&str] = &["podman", "buildah", "skopeo"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodmanDfRow {
    #[serde(rename = "Type")]
    pub row_type: String,
    #[serde(rename = "Total", default)]
    pub total: u64,
    #[serde(rename = "Active", default)]
    pub active: u64,
    #[serde(rename = "RawSize", default)]
    pub raw_size: u64,
    #[serde(rename = "RawReclaimable", default)]
    pub raw_reclaimable: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PodmanDfFingerprint {
    storage_dir_mtime: Option<i64>,
    images_json_mtime: Option<i64>,
    containers_json_mtime: Option<i64>,
    bolt_state_mtime: Option<i64>,
    bolt_state_size: Option<u64>,
    run_libpod_mtime: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PodmanDfCache {
    cached_at: i64,
    fingerprint: PodmanDfFingerprint,
    rows: Vec<PodmanDfRow>,
}

fn stat_mtime(path: &Path) -> Option<i64> {
    std::fs::symlink_metadata(path).ok().map(|m| m.mtime())
}

fn stat_mtime_and_size(path: &Path) -> (Option<i64>, Option<u64>) {
    std::fs::symlink_metadata(path)
        .map(|m| (Some(m.mtime()), Some(m.len())))
        .unwrap_or((None, None))
}

fn capture_podman_df_fingerprint_in(storage_dir: &Path, run_libpod_dir: &Path) -> PodmanDfFingerprint {
    let (bolt_state_mtime, bolt_state_size) =
        stat_mtime_and_size(&storage_dir.join("libpod/bolt_state.db"));
    PodmanDfFingerprint {
        storage_dir_mtime: stat_mtime(storage_dir),
        images_json_mtime: stat_mtime(&storage_dir.join("overlay-images/images.json")),
        containers_json_mtime: stat_mtime(&storage_dir.join("overlay-containers/containers.json")),
        bolt_state_mtime,
        bolt_state_size,
        run_libpod_mtime: stat_mtime(run_libpod_dir),
    }
}

fn capture_podman_df_fingerprint() -> PodmanDfFingerprint {
    let storage_dir = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("containers/storage"))
        .unwrap_or_else(|| {
            crate::config::expand_tilde(&PathBuf::from("~/.local/share/containers/storage"))
        });
    let uid = unsafe { libc::geteuid() };
    let run_libpod_dir = PathBuf::from(format!("/run/user/{}/libpod", uid));
    capture_podman_df_fingerprint_in(&storage_dir, &run_libpod_dir)
}

fn load_valid_podman_df_cache(
    state_dir: &Path,
    expected_fp: &PodmanDfFingerprint,
    now_ts: i64,
    bypass_active: bool,
) -> Option<Vec<PodmanDfRow>> {
    if bypass_active {
        return None;
    }
    let cache_path = state_dir.join(PODMAN_DF_CACHE_FILENAME);
    let raw = std::fs::read_to_string(cache_path).ok()?;
    let parsed: PodmanDfCache = serde_json::from_str(&raw).ok()?;
    if parsed.fingerprint != *expected_fp {
        return None;
    }
    let age = now_ts.checked_sub(parsed.cached_at)?;
    if !(0..=PODMAN_DF_CACHE_TTL_SECS).contains(&age) {
        return None;
    }
    Some(parsed.rows)
}

fn save_podman_df_cache(
    state_dir: &Path,
    fingerprint: &PodmanDfFingerprint,
    now_ts: i64,
    rows: &[PodmanDfRow],
) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let payload = PodmanDfCache {
        cached_at: now_ts,
        fingerprint: fingerprint.clone(),
        rows: rows.to_vec(),
    };
    let Ok(json) = serde_json::to_string(&payload) else {
        return;
    };
    let target = state_dir.join(PODMAN_DF_CACHE_FILENAME);
    let tmp = state_dir.join(format!(
        ".{}.tmp.{}",
        PODMAN_DF_CACHE_FILENAME,
        std::process::id()
    ));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[derive(Debug, Deserialize)]
pub struct DockerDfRow {
    #[serde(rename = "Type")]
    pub row_type: String,
    #[serde(rename = "TotalCount", default)]
    pub total_count: String,
    #[serde(rename = "Active", default)]
    pub active: String,
    #[serde(rename = "Size", default)]
    pub size: String,
    #[serde(rename = "Reclaimable", default)]
    pub reclaimable: String,
}

pub fn collect(
    cfg: &ContainersCollectorConfig,
    proc_snap: &ProcessSnapshot,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_cache(cfg, proc_snap, None, Utc::now(), next_id)
}

/// Same as `collect`, using `dir_cache` (1h stability, 6h TTL) when measuring offline
/// Docker Desktop directories (`com.docker.docker` / `com.docker.install`) and checking
/// Docker daemon socket existence before spawning `docker system df`.
pub fn collect_with_cache(
    cfg: &ContainersCollectorConfig,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> CollectorReport {
    collect_with_state_dir(cfg, None, proc_snap, dir_cache, now, next_id)
}

/// Same as `collect_with_cache`, additionally caching rootless `podman system df --format json`
/// in `<state_dir>/podman_df_cache.json` (10m TTL, fingerprinted on rootless podman storage
/// mtimes and bypassed whenever `podman`/`buildah`/`skopeo` is running).
pub fn collect_with_state_dir(
    cfg: &ContainersCollectorConfig,
    state_dir: Option<&Path>,
    proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> CollectorReport {
    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut ok = true;

    for engine in &cfg.engines {
        match engine.as_str() {
            "podman" => match collect_podman(cfg, false, state_dir, proc_snap, now, next_id) {
                Ok((mut found, msg)) => {
                    details.push(msg);
                    items.append(&mut found);
                }
                Err(msg) => details.push(msg),
            },
            "podman_root_readonly" => {
                match collect_podman(cfg, true, state_dir, proc_snap, now, next_id) {
                    Ok((mut found, msg)) => {
                        details.push(msg);
                        items.append(&mut found);
                    }
                    Err(msg) => details.push(msg),
                }
            }
            "docker" => match collect_docker(cfg, dir_cache, now, next_id) {
                Ok((mut found, msg)) => {
                    details.push(msg);
                    items.append(&mut found);
                }
                Err(msg) => details.push(msg),
            },
            other => {
                ok = false;
                details.push(format!("unknown container engine '{}'", other));
            }
        }
    }

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let reclaimable_bytes = items
        .iter()
        .filter(|i| i.eligible)
        .map(|i| i.reclaimable_bytes)
        .sum();

    CollectorReport {
        name: "containers".into(),
        enabled: true,
        ok,
        detail: if details.is_empty() {
            "no engines configured".into()
        } else {
            details.join("; ")
        },
        total_bytes,
        reclaimable_bytes,
        items,
    }
}

fn collect_podman(
    cfg: &ContainersCollectorConfig,
    via_sudo_readonly: bool,
    state_dir: Option<&Path>,
    proc_snap: &ProcessSnapshot,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> std::result::Result<(Vec<CollectorItem>, String), String> {
    let scope = if via_sudo_readonly {
        "podman (root, read-only)"
    } else {
        "podman (rootless)"
    };
    let mut cache_hit = false;

    let rows = if via_sudo_readonly {
        // Prefer pre-captured root-telemetry JSON file (works cleanly under `NoNewPrivileges = true`
        // without granting wsgc sudo!). Fall back to `sudo -n podman` only if no fresh file exists.
        let raw_json = if let Some(ref p) = cfg.root_df_json_path
            && let Ok(meta) = std::fs::symlink_metadata(p)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && (now.timestamp() - meta.mtime()).abs() <= 6 * 3600
            && let Ok(text) = std::fs::read_to_string(p)
            && !text.trim().is_empty()
        {
            text
        } else {
            let out = run_cmd_with_timeout(
                "sudo",
                &["-n", "podman", "system", "df", "--format", "json"],
                Duration::from_secs(20),
            )?;
            if !out.success {
                return Err("podman(root) unavailable".into());
            }
            out.stdout
        };
        parse_podman_df_json(&raw_json)?
    } else {
        let bypass_active = proc_snap.any_process_named(ACTIVE_PODMAN_PROCS);
        let fp = state_dir.map(|_| capture_podman_df_fingerprint());
        if let (Some(sd), Some(expected_fp)) = (state_dir, fp.as_ref())
            && let Some(cached_rows) =
                load_valid_podman_df_cache(sd, expected_fp, now.timestamp(), bypass_active)
        {
            cache_hit = true;
            cached_rows
        } else {
            let out = run_cmd_with_timeout(
                "podman",
                &["system", "df", "--format", "json"],
                Duration::from_secs(20),
            )?;
            if !out.success {
                return Err("podman unavailable".into());
            }
            let parsed_rows = parse_podman_df_json(&out.stdout)?;
            if let (Some(sd), Some(expected_fp)) = (state_dir, fp.as_ref())
                && !bypass_active
            {
                save_podman_df_cache(sd, expected_fp, now.timestamp(), &parsed_rows);
            }
            parsed_rows
        }
    };

    let mut items = Vec::new();

    for row in rows {
        if row.raw_size == 0 && row.raw_reclaimable == 0 {
            continue;
        }
        let kind_lower = row.row_type.to_ascii_lowercase();
        let (kind, enabled_for_prune, prune_op) = if kind_lower.contains("image") {
            (
                "podman_images",
                cfg.prune_images && !via_sudo_readonly,
                if via_sudo_readonly {
                    CollectorPruneOp::None
                } else {
                    CollectorPruneOp::PodmanImagePrune {
                        idle_hours: cfg.idle_hours,
                    }
                },
            )
        } else if kind_lower.contains("container") {
            (
                "podman_containers",
                cfg.prune_containers && !via_sudo_readonly,
                if via_sudo_readonly {
                    CollectorPruneOp::None
                } else {
                    CollectorPruneOp::PodmanContainerPrune {
                        idle_hours: cfg.idle_hours,
                    }
                },
            )
        } else if kind_lower.contains("volume") {
            (
                "podman_volumes",
                cfg.prune_volumes && !via_sudo_readonly,
                if via_sudo_readonly {
                    CollectorPruneOp::None
                } else {
                    CollectorPruneOp::PodmanVolumePrune
                },
            )
        } else {
            ("podman_other", false, CollectorPruneOp::None)
        };

        let mut blocks = Vec::new();
        if via_sudo_readonly {
            blocks.push("root podman store is report-only (wsgc never mutates as root)".into());
        } else if !enabled_for_prune {
            blocks.push(format!("pruning {} disabled by policy", kind));
        }
        if row.raw_reclaimable == 0 {
            blocks.push("no reclaimable objects".into());
        }

        let eligible = row.raw_reclaimable > 0 && blocks.is_empty();
        items.push(CollectorItem {
            id: next_collector_id(next_id),
            collector: "containers".into(),
            kind: kind.into(),
            label: format!(
                "{} {} ({}/{} active)",
                scope, row.row_type, row.active, row.total
            ),
            path: None,
            size_bytes: row.raw_size,
            reclaimable_bytes: row.raw_reclaimable,
            idle_hours: None,
            eligible,
            action: if via_sudo_readonly {
                crate::config::CollectorAction::Report
            } else {
                cfg.action
            },
            prune_op,
            block_reasons: blocks,
        });
    }

    let detail = if cache_hit {
        format!("{}: ok (cache=hit)", scope)
    } else {
        format!("{}: ok", scope)
    };
    Ok((items, detail))
}

fn has_docker_socket() -> bool {
    let docker_host = std::env::var("DOCKER_HOST").ok();
    let home = std::env::var("HOME").ok().map(PathBuf::from);
    has_docker_socket_in(
        docker_host.as_deref(),
        home.as_deref(),
        &[Path::new("/var/run/docker.sock")],
    )
}

fn has_docker_socket_in(
    docker_host: Option<&str>,
    home: Option<&Path>,
    system_sockets: &[&Path],
) -> bool {
    if let Some(raw) = docker_host {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if let Some(sock) = trimmed.strip_prefix("unix://") {
                if Path::new(sock).exists() {
                    return true;
                }
            } else if trimmed.starts_with('/') {
                if Path::new(trimmed).exists() {
                    return true;
                }
            } else {
                // Non-Unix scheme (e.g. tcp://, ssh://, https://): defer to `docker system df`.
                return true;
            }
        }
    }

    // Note: `Path::exists()` follows symlinks, so a dangling `/var/run/docker.sock ->
    // ~/.docker/run/docker.sock` symlink when Docker Desktop is stopped cleanly returns `false`.
    if system_sockets.iter().any(|p| p.exists()) {
        return true;
    }

    if let Some(h) = home {
        for rel in [
            ".docker/run/docker.sock",
            ".colima/default/docker.sock",
            ".orbstack/run/docker.sock",
        ] {
            if h.join(rel).exists() {
                return true;
            }
        }
    }

    false
}

fn collect_docker_offline(
    dir_cache: Option<&DirSizeCache>,
    now: DateTime<Utc>,
    next_id: &mut usize,
    detail: &str,
) -> std::result::Result<(Vec<CollectorItem>, String), String> {
    // On macOS, report offline Docker Desktop VM disk + installer payload purely for visibility.
    let mut items = Vec::new();
    for (raw_dir, kind, label) in [
        (
            "~/Library/Containers/com.docker.docker",
            "docker_desktop_offline",
            "Docker Desktop disk image (daemon stopped)",
        ),
        (
            "~/Library/Application Support/com.docker.install",
            "docker_installer_cache",
            "Docker Desktop cached installer payload",
        ),
    ] {
        let desktop_dir = crate::config::expand_tilde(&PathBuf::from(raw_dir));
        if desktop_dir.is_dir()
            && let Ok(meta) = std::fs::symlink_metadata(&desktop_dir)
            && !meta.file_type().is_symlink()
            && let Ok(stats) = measure_directory_cached(
                dir_cache,
                &desktop_dir,
                meta.dev(),
                now.timestamp(),
                RADAR_DIR_CACHE_STABLE_SECS,
                RADAR_DIR_CACHE_TTL_SECS,
            )
            && stats.total_bytes >= 256 * 1024 * 1024
        {
            items.push(CollectorItem {
                id: next_collector_id(next_id),
                collector: "containers".into(),
                kind: kind.into(),
                label: label.into(),
                path: Some(desktop_dir),
                size_bytes: stats.total_bytes,
                reclaimable_bytes: 0,
                idle_hours: None,
                eligible: false,
                action: crate::config::CollectorAction::Report,
                prune_op: CollectorPruneOp::None,
                block_reasons: vec!["Docker daemon not running; inspect or prune explicitly".into()],
            });
        }
    }
    Ok((items, detail.into()))
}

fn collect_docker(
    cfg: &ContainersCollectorConfig,
    dir_cache: Option<&DirSizeCache>,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> std::result::Result<(Vec<CollectorItem>, String), String> {
    if !has_docker_socket() {
        return collect_docker_offline(
            dir_cache,
            now,
            next_id,
            "docker: daemon not running (no socket)",
        );
    }

    let out = run_cmd_with_timeout(
        "docker",
        &["system", "df", "--format", "{{json .}}"],
        Duration::from_secs(15),
    );

    match out {
        Ok(res) if res.success => {
            let rows = parse_docker_df_ndjson(&res.stdout)?;
            let mut items = Vec::new();
            for row in rows {
                let size_bytes = parse_human_bytes(&row.size).unwrap_or(0);
                let reclaimable_bytes = parse_human_bytes(
                    row.reclaimable
                        .split_whitespace()
                        .next()
                        .unwrap_or(&row.reclaimable),
                )
                .unwrap_or(0);
                if size_bytes == 0 && reclaimable_bytes == 0 {
                    continue;
                }
                let lower = row.row_type.to_ascii_lowercase();
                let (kind, enabled_for_prune, prune_op) = if lower.contains("image") {
                    (
                        "docker_images",
                        cfg.prune_images,
                        CollectorPruneOp::DockerImagePrune {
                            idle_hours: cfg.idle_hours,
                        },
                    )
                } else if lower.contains("build") {
                    (
                        "docker_build_cache",
                        cfg.prune_build_cache,
                        CollectorPruneOp::DockerBuildCachePrune {
                            idle_hours: cfg.idle_hours,
                        },
                    )
                } else if lower.contains("container") {
                    (
                        "docker_containers",
                        cfg.prune_containers,
                        CollectorPruneOp::DockerContainerPrune {
                            idle_hours: cfg.idle_hours,
                        },
                    )
                } else if lower.contains("volume") {
                    (
                        "docker_volumes",
                        cfg.prune_volumes,
                        CollectorPruneOp::DockerVolumePrune,
                    )
                } else {
                    ("docker_other", false, CollectorPruneOp::None)
                };

                let mut blocks = Vec::new();
                if !enabled_for_prune {
                    blocks.push(format!("pruning {} disabled by policy", kind));
                }
                if reclaimable_bytes == 0 {
                    blocks.push("no reclaimable objects".into());
                }
                let eligible = reclaimable_bytes > 0 && blocks.is_empty();
                items.push(CollectorItem {
                    id: next_collector_id(next_id),
                    collector: "containers".into(),
                    kind: kind.into(),
                    label: format!(
                        "docker {} ({}/{} active)",
                        row.row_type, row.active, row.total_count
                    ),
                    path: None,
                    size_bytes,
                    reclaimable_bytes,
                    idle_hours: None,
                    eligible,
                    action: cfg.action,
                    prune_op,
                    block_reasons: blocks,
                });
            }
            Ok((items, "docker: ok".into()))
        }
        _ => collect_docker_offline(dir_cache, now, next_id, "docker: daemon not running"),
    }
}

pub fn parse_podman_df_json(raw: &str) -> std::result::Result<Vec<PodmanDfRow>, String> {
    serde_json::from_str::<Vec<PodmanDfRow>>(raw.trim())
        .map_err(|e| format!("failed to parse podman df json: {}", e))
}

pub fn parse_docker_df_ndjson(raw: &str) -> std::result::Result<Vec<DockerDfRow>, String> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: DockerDfRow = serde_json::from_str(trimmed)
            .map_err(|e| format!("failed to parse docker df line: {}", e))?;
        rows.push(row);
    }
    Ok(rows)
}

/// Parse Docker human-readable sizes like `20.64GB`, `47.55MB`, `812kB`, `0B`, `2.5GiB`.
pub fn parse_human_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split_idx].parse().ok()?;
    let unit = s[split_idx..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1_024.0,
        "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => return None,
    };
    Some((num * mult).max(0.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_podman_and_docker_df_outputs() {
        let podman = r#"[
          {"Type":"Images","Total":36,"Active":0,"RawSize":20642501187,"RawReclaimable":20642501187},
          {"Type":"Local Volumes","Total":1,"Active":0,"RawSize":2783657076,"RawReclaimable":2783657076}
        ]"#;
        let rows = parse_podman_df_json(podman).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].raw_reclaimable, 20_642_501_187);

        let docker = "{\"Type\":\"Images\",\"TotalCount\":\"5\",\"Active\":\"1\",\"Size\":\"4.2GB\",\"Reclaimable\":\"3.1GB (73%)\"}\n{\"Type\":\"Build Cache\",\"TotalCount\":\"12\",\"Active\":\"0\",\"Size\":\"850MB\",\"Reclaimable\":\"850MB\"}";
        let drows = parse_docker_df_ndjson(docker).unwrap();
        assert_eq!(drows.len(), 2);
        assert_eq!(parse_human_bytes("4.2GB"), Some(4_200_000_000));
        assert_eq!(parse_human_bytes("850MB"), Some(850_000_000));
        assert_eq!(parse_human_bytes("0B"), Some(0));
    }

    #[test]
    fn docker_socket_check_detects_live_sockets_and_ignores_dangling_symlinks() {
        let tmp = tempfile::TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        std::fs::create_dir_all(&fake_home).unwrap();
        let sys_sock = tmp.path().join("docker.sock");

        // No sockets present -> false.
        assert!(!has_docker_socket_in(None, Some(&fake_home), &[&sys_sock]));

        // Dangling symlink (like macOS `/var/run/docker.sock -> ~/.docker/run/docker.sock`
        // when Docker Desktop is stopped) -> false!
        std::os::unix::fs::symlink(
            fake_home.join(".docker/run/docker.sock"),
            &sys_sock,
        )
        .unwrap();
        assert!(!has_docker_socket_in(None, Some(&fake_home), &[&sys_sock]));

        // Non-Unix DOCKER_HOST (remote tcp/ssh) -> true.
        assert!(has_docker_socket_in(
            Some("tcp://127.0.0.1:2375"),
            Some(&fake_home),
            &[&sys_sock]
        ));

        // Missing unix:// DOCKER_HOST -> false.
        let missing_host = format!("unix://{}", tmp.path().join("missing.sock").display());
        assert!(!has_docker_socket_in(
            Some(&missing_host),
            Some(&fake_home),
            &[&sys_sock]
        ));

        // Creating OrbStack socket under fake_home -> true!
        let orb_dir = fake_home.join(".orbstack/run");
        std::fs::create_dir_all(&orb_dir).unwrap();
        std::fs::write(orb_dir.join("docker.sock"), b"").unwrap();
        assert!(has_docker_socket_in(None, Some(&fake_home), &[&sys_sock]));
    }

    #[test]
    fn podman_df_cache_hits_invalidates_on_mtime_and_bypasses_active_procs() {
        use std::collections::HashSet;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let storage_dir = tmp.path().join("storage");
        let run_libpod = tmp.path().join("run_libpod");
        std::fs::create_dir_all(storage_dir.join("overlay-images")).unwrap();
        std::fs::create_dir_all(storage_dir.join("overlay-containers")).unwrap();
        std::fs::create_dir_all(storage_dir.join("libpod")).unwrap();
        std::fs::create_dir_all(&run_libpod).unwrap();

        let images_json = storage_dir.join("overlay-images/images.json");
        let containers_json = storage_dir.join("overlay-containers/containers.json");
        let bolt_db = storage_dir.join("libpod/bolt_state.db");
        std::fs::write(&images_json, b"[]").unwrap();
        std::fs::write(&containers_json, b"[]").unwrap();
        std::fs::write(&bolt_db, b"bolt-v1").unwrap();

        let fp0 = capture_podman_df_fingerprint_in(&storage_dir, &run_libpod);
        let rows = vec![PodmanDfRow {
            row_type: "Images".into(),
            total: 4,
            active: 1,
            raw_size: 4_000_000_000,
            raw_reclaimable: 2_500_000_000,
        }];
        let t0 = 1_800_000_000i64;
        save_podman_df_cache(&state_dir, &fp0, t0, &rows);

        // 1. Idle host within 600s TTL -> cache hit!
        let idle_snap = ProcessSnapshot {
            healthy: true,
            detail: "idle".into(),
            tmux_paths: Vec::new(),
            docker_mounts: Vec::new(),
            proc_active_paths: Vec::new(),
            proc_path_comms: Vec::new(),
            running_comms: HashSet::new(),
        };
        let hit = load_valid_podman_df_cache(
            &state_dir,
            &fp0,
            t0 + 300,
            idle_snap.any_process_named(ACTIVE_PODMAN_PROCS),
        );
        assert_eq!(hit.as_ref(), Some(&rows));

        // 2. Expired TTL (> 600s) -> miss!
        assert!(load_valid_podman_df_cache(&state_dir, &fp0, t0 + 601, false).is_none());

        // 3. Active `podman` / `buildah` / `skopeo` process -> bypass (miss)!
        for proc_name in ACTIVE_PODMAN_PROCS {
            let mut comms = HashSet::new();
            comms.insert((*proc_name).to_string());
            let busy_snap = ProcessSnapshot {
                running_comms: comms,
                ..idle_snap.clone()
            };
            assert!(busy_snap.any_process_named(ACTIVE_PODMAN_PROCS));
            assert!(
                load_valid_podman_df_cache(
                    &state_dir,
                    &fp0,
                    t0 + 10,
                    busy_snap.any_process_named(ACTIVE_PODMAN_PROCS),
                )
                .is_none(),
                "expected active {} to bypass podman df cache",
                proc_name
            );
        }

        // 4. Mutation to bolt_state.db or images.json invalidates fingerprint -> miss!
        std::fs::write(&bolt_db, b"bolt-v2-updated-payload").unwrap();
        let fp1 = capture_podman_df_fingerprint_in(&storage_dir, &run_libpod);
        assert_ne!(fp0, fp1);
        assert!(load_valid_podman_df_cache(&state_dir, &fp1, t0 + 10, false).is_none());
    }
}

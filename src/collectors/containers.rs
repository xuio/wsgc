use crate::collectors::{
    CollectorItem, CollectorPruneOp, CollectorReport, next_collector_id, run_cmd_with_timeout,
};
use crate::config::ContainersCollectorConfig;
use crate::detectors::process::ProcessSnapshot;
use crate::fs::{
    DirSizeCache, RADAR_DIR_CACHE_STABLE_SECS, RADAR_DIR_CACHE_TTL_SECS, measure_directory_cached,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Deserialize)]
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
    _proc_snap: &ProcessSnapshot,
    dir_cache: Option<&DirSizeCache>,
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> CollectorReport {
    let mut items = Vec::new();
    let mut details = Vec::new();
    let mut ok = true;

    for engine in &cfg.engines {
        match engine.as_str() {
            "podman" => match collect_podman(cfg, false, now, next_id) {
                Ok((mut found, msg)) => {
                    details.push(msg);
                    items.append(&mut found);
                }
                Err(msg) => details.push(msg),
            },
            "podman_root_readonly" => match collect_podman(cfg, true, now, next_id) {
                Ok((mut found, msg)) => {
                    details.push(msg);
                    items.append(&mut found);
                }
                Err(msg) => details.push(msg),
            },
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
    now: DateTime<Utc>,
    next_id: &mut usize,
) -> std::result::Result<(Vec<CollectorItem>, String), String> {
    let raw_json = if via_sudo_readonly {
        // Prefer pre-captured root-telemetry JSON file (works cleanly under `NoNewPrivileges = true`
        // without granting wsgc sudo!). Fall back to `sudo -n podman` only if no fresh file exists.
        if let Some(ref p) = cfg.root_df_json_path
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
        }
    } else {
        let out = run_cmd_with_timeout(
            "podman",
            &["system", "df", "--format", "json"],
            Duration::from_secs(20),
        )?;
        if !out.success {
            return Err("podman unavailable".into());
        }
        out.stdout
    };

    let rows = parse_podman_df_json(&raw_json)?;
    let scope = if via_sudo_readonly {
        "podman (root, read-only)"
    } else {
        "podman (rootless)"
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

    Ok((items, format!("{}: ok", scope)))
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
}

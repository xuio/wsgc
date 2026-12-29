use crate::config::{ArtifactClass, ClassPolicy};
use crate::error::{Result, WsgcError};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Repo-local `.wsgc.toml` configuration.
///
/// SECURITY INVARIANT: Because AI agents and build scripts can edit files inside
/// repositories, a repo-local `.wsgc.toml` may ONLY TIGHTEN host policy (add
/// protections, lengthen idle thresholds, narrow artifact globs). It can never
/// add roots, enable a disabled class, shorten idle times, or weaken safety gates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub protect: Vec<String>,
    #[serde(default)]
    pub build_cache: Option<ProjectBuildCacheTightening>,
    #[serde(default)]
    pub sim_output: Vec<ProjectSimOutputRule>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectBuildCacheTightening {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub min_idle_hours: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSimOutputRule {
    pub r#match: Vec<String>,
    #[serde(default)]
    pub keep_last: usize,
    #[serde(default)]
    pub min_idle_hours: Option<u64>,
    #[serde(default)]
    pub pin_markers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EffectiveProjectPolicy {
    pub protect_globs: GlobSet,
    pub build_cache_disabled: bool,
    pub build_cache_idle_hours: u64,
    pub sim_rules: Vec<ProjectSimOutputRule>,
}

impl ProjectConfig {
    pub fn load_optional(project_dir: &Path) -> Result<Option<Self>> {
        let path = project_dir.join(".wsgc.toml");
        if !path.is_file() {
            return Ok(None);
        }
        // Never follow a symlink for repo-local config.
        let meta = std::fs::symlink_metadata(&path).map_err(|source| WsgcError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(WsgcError::SafetyViolation(format!(
                "refusing symlinked project config: {}",
                path.display()
            )));
        }
        let raw = std::fs::read_to_string(&path).map_err(|source| WsgcError::Io {
            path: path.clone(),
            source,
        })?;
        let cfg: ProjectConfig = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(Some(cfg))
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(WsgcError::Config(format!(
                "unsupported .wsgc.toml version {}",
                self.version
            )));
        }
        for pat in &self.protect {
            validate_relative_glob(pat)?;
        }
        for sim in &self.sim_output {
            for pat in &sim.r#match {
                validate_relative_glob(pat)?;
                if pat.trim() == "*" || pat.trim() == "**" || pat.trim() == "**/*" {
                    return Err(WsgcError::SafetyViolation(format!(
                        "overly broad sim_output glob '{}' rejected in .wsgc.toml",
                        pat
                    )));
                }
            }
        }
        Ok(())
    }

    /// Merge this repo-local config with host policy, strictly enforcing one-way tightening.
    pub fn tighten(
        project: Option<&Self>,
        host_protect: &[String],
        host_classes: &std::collections::BTreeMap<ArtifactClass, ClassPolicy>,
    ) -> Result<EffectiveProjectPolicy> {
        let mut builder = GlobSetBuilder::new();
        for pat in host_protect {
            builder.add(
                Glob::new(pat).map_err(|e| {
                    WsgcError::Config(format!("invalid host glob '{}': {}", pat, e))
                })?,
            );
        }
        if let Some(p) = project {
            for pat in &p.protect {
                builder.add(Glob::new(pat).map_err(|e| {
                    WsgcError::Config(format!("invalid project glob '{}': {}", pat, e))
                })?);
            }
        }
        let protect_globs = builder
            .build()
            .map_err(|e| WsgcError::Config(format!("failed to compile protect globs: {}", e)))?;

        let host_bc = host_classes.get(&ArtifactClass::BuildCache);
        let host_bc_enabled = host_bc.map(|c| c.enabled).unwrap_or(false);
        let host_bc_idle = host_bc.map(|c| c.idle_hours).unwrap_or(48);

        let (bc_disabled, bc_idle) = match project.and_then(|p| p.build_cache.as_ref()) {
            Some(pbc) => (
                !host_bc_enabled || pbc.disabled,
                // Tighten-only: take the MAXIMUM idle window.
                host_bc_idle.max(pbc.min_idle_hours.unwrap_or(0)),
            ),
            None => (!host_bc_enabled, host_bc_idle),
        };

        // Simulation output rules are only active if the HOST policy enabled `sim_output`.
        let host_sim = host_classes.get(&ArtifactClass::SimOutput);
        let sim_rules = if host_sim.map(|c| c.enabled).unwrap_or(false) {
            let host_idle = host_sim.map(|c| c.idle_hours).unwrap_or(168);
            let host_keep = host_sim.map(|c| c.keep_last).unwrap_or(5);
            match project {
                Some(p) => p
                    .sim_output
                    .iter()
                    .map(|r| ProjectSimOutputRule {
                        r#match: r.r#match.clone(),
                        keep_last: r.keep_last.max(host_keep),
                        min_idle_hours: Some(r.min_idle_hours.unwrap_or(0).max(host_idle)),
                        pin_markers: r.pin_markers.clone(),
                    })
                    .collect(),
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };

        Ok(EffectiveProjectPolicy {
            protect_globs,
            build_cache_disabled: bc_disabled,
            build_cache_idle_hours: bc_idle,
            sim_rules,
        })
    }
}

pub fn validate_relative_glob(pat: &str) -> Result<()> {
    if pat.is_empty() {
        return Err(WsgcError::SafetyViolation("empty glob pattern".into()));
    }
    if pat.starts_with('/') || pat.starts_with('~') {
        return Err(WsgcError::SafetyViolation(format!(
            "absolute glob '{}' forbidden in repo-local config",
            pat
        )));
    }
    if pat.split('/').any(|seg| seg == "..") {
        return Err(WsgcError::SafetyViolation(format!(
            "parent traversal '..' forbidden in glob '{}'",
            pat
        )));
    }
    Ok(())
}

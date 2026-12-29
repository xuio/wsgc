use crate::config::ArtifactClass;
use crate::config::project::ProjectConfig;
use crate::error::{Result, WsgcError};
use crate::planner::Plan;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Sanitized metadata-only export fed to a tool-less LLM advisor.
/// SECURITY INVARIANT: Contains ZERO raw file paths, ZERO file contents,
/// and sanitized/truncated basenames with opaque `cand_*` IDs only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdviseExportV1 {
    pub schema: u32,
    pub plan_id: String,
    pub candidates: Vec<SanitizedCandidate>,
    #[serde(default)]
    pub collectors: Vec<SanitizedCollectorSummary>,
    #[serde(default)]
    pub radar: Vec<SanitizedRadarSummary>,
    #[serde(default)]
    pub provenance: Option<SanitizedProvenanceTotals>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedProvenanceTotals {
    pub ai_total_bytes: u64,
    pub human_total_bytes: u64,
    pub ai_growth_bytes: u64,
    pub human_growth_bytes: u64,
    pub settled_leftover_bytes: u64,
    pub pending_nudges: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedRadarSummary {
    pub id: String,
    pub zone: String,
    pub sanitized_basename: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub idle_hours: f64,
    pub is_git_repo: bool,
    pub has_worktrees: bool,
    pub has_cachedir_tag: bool,
    pub t3_state: String,
    pub top_extensions: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedCollectorSummary {
    pub name: String,
    pub ok: bool,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub item_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedCandidate {
    pub id: String,
    pub root: String,
    pub sanitized_basename: String,
    pub current_class: ArtifactClass,
    pub size_bytes: u64,
    pub file_count: u64,
    pub idle_hours: f64,
    pub markers: Vec<String>,
    pub top_extensions: Vec<(String, u64)>,
    pub eligible: bool,
    pub block_reasons: Vec<String>,
}

/// Strict schema for AI advisor recommendations.
/// ONE-WAY AUTHORITY: The AI may ONLY classify unknown directories, place an extra
/// safety hold, explain disk growth, or draft a reviewable `.wsgc.toml` tightening diff.
/// It can NEVER emit delete commands, raw paths, or weaken any safety gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdviceProposalV1 {
    pub schema: u32,
    pub plan_id: String,
    pub summary: String,
    #[serde(default)]
    pub recommendations: Vec<AdviceRecommendation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdviceRecommendation {
    /// Add an extra conservative hold on a candidate (one-way caution).
    Hold {
        candidate_id: String,
        reason: String,
    },
    /// Suggest what an `unknown_large` candidate appears to be (informational only).
    ClassifyUnknown {
        candidate_id: String,
        suggested_class: String,
        confidence: String,
        rationale: String,
    },
    /// Propose a tighten-only `.wsgc.toml` draft for human review (never auto-written).
    DraftProjectConfig {
        candidate_id: String,
        toml_body: String,
        rationale: String,
    },
}

pub fn export_sanitized(plan: &Plan) -> AdviseExportV1 {
    let mut candidates = Vec::new();
    for c in &plan.candidates {
        let mut exts: Vec<(String, u64)> = c
            .stats
            .extension_bytes
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        exts.sort_by(|a, b| b.1.cmp(&a.1));
        exts.truncate(8);

        // Strip absolute paths from block reasons before exporting.
        let sanitized_blocks: Vec<String> = c
            .block_reasons
            .iter()
            .map(|r| r.chars().filter(|ch| !ch.is_control()).take(160).collect())
            .collect();

        candidates.push(SanitizedCandidate {
            id: c.id.clone(),
            root: c.root.clone(),
            sanitized_basename: c.sanitized_name.clone(),
            current_class: c.class,
            size_bytes: c.stats.total_bytes,
            file_count: c.stats.file_count,
            idle_hours: (c.idle_hours * 10.0).round() / 10.0,
            markers: c.stats.markers.clone(),
            top_extensions: exts,
            eligible: c.eligible,
            block_reasons: sanitized_blocks,
        });
    }

    let collectors = plan
        .collectors
        .iter()
        .map(|c| SanitizedCollectorSummary {
            name: c.name.clone(),
            ok: c.ok,
            total_bytes: c.total_bytes,
            reclaimable_bytes: c.reclaimable_bytes,
            item_count: c.items.len(),
        })
        .collect();

    let radar = plan
        .radar
        .entries
        .iter()
        .map(|e| SanitizedRadarSummary {
            id: e.id.clone(),
            zone: e.zone.clone(),
            sanitized_basename: e.sanitized_name.clone(),
            size_bytes: e.size_bytes,
            file_count: e.file_count,
            idle_hours: (e.idle_hours * 10.0).round() / 10.0,
            is_git_repo: e.is_git_repo,
            has_worktrees: e.has_worktrees,
            has_cachedir_tag: e.has_cachedir_tag,
            t3_state: e.t3_state.clone(),
            top_extensions: e.top_extensions.clone(),
        })
        .collect();

    let provenance = if plan.provenance.enabled {
        Some(SanitizedProvenanceTotals {
            ai_total_bytes: plan.provenance.ai_total_bytes,
            human_total_bytes: plan.provenance.human_total_bytes,
            ai_growth_bytes: plan.provenance.ai_growth_bytes,
            human_growth_bytes: plan.provenance.human_growth_bytes,
            settled_leftover_bytes: plan.provenance.settled_leftover_bytes,
            pending_nudges: plan.provenance.nudges.len(),
        })
    } else {
        None
    };

    AdviseExportV1 {
        schema: 1,
        plan_id: plan.plan_id.clone(),
        candidates,
        collectors,
        radar,
        provenance,
    }
}

/// Deterministically validate an untrusted AI JSON response against a real `Plan`.
/// Rejects unknown candidate IDs, mismatched plan IDs, unknown fields, and invalid `.wsgc.toml` drafts.
pub fn validate_proposal(plan: &Plan, raw_json: &str) -> Result<AdviceProposalV1> {
    let proposal: AdviceProposalV1 = serde_json::from_str(raw_json)
        .map_err(|e| WsgcError::Advice(format!("schema validation failed: {}", e)))?;

    if proposal.schema != 1 {
        return Err(WsgcError::Advice(format!(
            "unsupported advice schema {}",
            proposal.schema
        )));
    }
    if proposal.plan_id != plan.plan_id {
        return Err(WsgcError::Advice(format!(
            "plan_id mismatch: proposal '{}' != current '{}'",
            proposal.plan_id, plan.plan_id
        )));
    }

    let valid_ids: HashSet<&str> = plan.candidates.iter().map(|c| c.id.as_str()).collect();
    let by_id: BTreeMap<&str, ArtifactClass> = plan
        .candidates
        .iter()
        .map(|c| (c.id.as_str(), c.class))
        .collect();

    for rec in &proposal.recommendations {
        match rec {
            AdviceRecommendation::Hold { candidate_id, .. } => {
                if !valid_ids.contains(candidate_id.as_str()) {
                    return Err(WsgcError::Advice(format!(
                        "hallucinated candidate_id '{}' in hold",
                        candidate_id
                    )));
                }
            }
            AdviceRecommendation::ClassifyUnknown { candidate_id, .. } => {
                match by_id.get(candidate_id.as_str()) {
                    None => {
                        return Err(WsgcError::Advice(format!(
                            "hallucinated candidate_id '{}' in classify_unknown",
                            candidate_id
                        )));
                    }
                    Some(cls) if *cls != ArtifactClass::UnknownLarge => {
                        return Err(WsgcError::Advice(format!(
                            "candidate '{}' is already deterministically classified as '{}'",
                            candidate_id,
                            cls.as_str()
                        )));
                    }
                    _ => {}
                }
            }
            AdviceRecommendation::DraftProjectConfig {
                candidate_id,
                toml_body,
                ..
            } => {
                if !valid_ids.contains(candidate_id.as_str()) {
                    return Err(WsgcError::Advice(format!(
                        "hallucinated candidate_id '{}' in draft_project_config",
                        candidate_id
                    )));
                }
                // Parse and validate drafted `.wsgc.toml` through our strict tighten-only validator!
                let drafted: ProjectConfig = toml::from_str(toml_body).map_err(|e| {
                    WsgcError::Advice(format!(
                        "drafted .wsgc.toml for {} failed TOML parse: {}",
                        candidate_id, e
                    ))
                })?;
                drafted.validate().map_err(|e| {
                    WsgcError::Advice(format!(
                        "drafted .wsgc.toml for {} violated safety rules: {}",
                        candidate_id, e
                    ))
                })?;
            }
        }
    }

    Ok(proposal)
}

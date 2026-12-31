use crate::collectors::{CollectorItem, CollectorReport};
use crate::config::{ArtifactClass, ClassAction, Mode, Policy};
use crate::detectors::ActivityState;
use crate::error::{Result, WsgcError};
use crate::planner::explain::format_bytes;
use crate::planner::{Candidate, Plan};
use crate::radar::{RadarCluster, RadarEntry};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};

/// Coarse storage triage bucket for ranking multi-GB opportunities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageCategory {
    AutoEligible,
    VmAndBuilders,
    ExperimentAndCi,
    Worktrees,
    AiWorkspaces,
    ArchivesAndInstallers,
    TrashAndJunk,
    NixAndSnapshots,
    UnmanagedLarge,
}

impl TriageCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AutoEligible => "auto_eligible",
            Self::VmAndBuilders => "vm_and_builders",
            Self::ExperimentAndCi => "experiment_and_ci",
            Self::Worktrees => "worktrees",
            Self::AiWorkspaces => "ai_workspaces",
            Self::ArchivesAndInstallers => "archives_and_installers",
            Self::TrashAndJunk => "trash_and_junk",
            Self::NixAndSnapshots => "nix_and_snapshots",
            Self::UnmanagedLarge => "unmanaged_large",
        }
    }
}

/// A single deduplicated storage opportunity surfaced by the triage synthesizer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageItem {
    pub id: String,
    pub source_id: String,
    pub category: TriageCategory,
    pub auto_eligible: bool,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub idle_hours: Option<f64>,
    pub path: Option<PathBuf>,
    pub label: String,
    pub why_not_auto: String,
    pub recommended_action: String,
}

/// Unified, deduplicated summary of auto-eligible and manual-triage storage opportunities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub plan_id: String,
    pub mode: Mode,
    pub min_bytes: u64,
    pub auto_eligible_roots_bytes: u64,
    pub auto_eligible_collectors_bytes: u64,
    pub auto_eligible_total_bytes: u64,
    pub triage_review_total_bytes: u64,
    pub combined_potential_bytes: u64,
    pub category_totals: BTreeMap<String, u64>,
    pub items: Vec<TriageItem>,
}

/// Internal candidate item paired with source specificity metadata for overlap resolution.
#[derive(Debug, Clone)]
struct RawTriageEntry {
    item: TriageItem,
    norm_path: Option<PathBuf>,
    specificity: u8,
    collector_kind: Option<String>,
}

/// Synthesize a unified, deduplicated multi-GB triage report from a read-only `Plan`.
///
/// - `auto_eligible_roots_bytes` sums `c.stats.total_bytes` across all eligible root candidates.
/// - `auto_eligible_collectors_bytes` sums `col.reclaimable_bytes` across all collectors
///   (including `dedup`, since CoW reflink deduplication genuinely reclaims disk space).
/// - Non-auto items are deduplicated across exact and ancestor/descendant overlapping paths so
///   `triage_review_total_bytes` and `combined_potential_bytes` never double-count.
pub fn build_triage_report(plan: &Plan, min_bytes: u64) -> TriageReport {
    let auto_eligible_roots_bytes = plan
        .candidates
        .iter()
        .filter(|c| c.eligible)
        .map(|c| c.stats.total_bytes)
        .fold(0u64, u64::saturating_add);

    let auto_eligible_collectors_bytes = plan
        .collectors
        .iter()
        .map(|col| col.reclaimable_bytes)
        .fold(0u64, u64::saturating_add);

    let auto_eligible_total_bytes =
        auto_eligible_roots_bytes.saturating_add(auto_eligible_collectors_bytes);

    // Track all auto-eligible paths (even below `min_bytes`) so non-auto ancestor directories
    // never double-count already-counted auto-eligible subdirectories.
    let mut auto_paths: Vec<(PathBuf, u64)> = Vec::new();
    for c in &plan.candidates {
        if c.eligible && c.stats.total_bytes > 0 {
            let norm = normalize_path(&c.path);
            if norm != Path::new("/") {
                auto_paths.push((norm, c.stats.total_bytes));
            }
        }
    }
    for col in &plan.collectors {
        if col.name == "dedup" || col.name == "fs_health" {
            continue;
        }
        for item in &col.items {
            if item.eligible
                && item.reclaimable_bytes > 0
                && let Some(ref p) = item.path
            {
                let norm = normalize_path(p);
                if norm != Path::new("/") {
                    auto_paths.push((norm, item.reclaimable_bytes));
                }
            }
        }
    }
    let auto_paths = deduplicate_auto_paths(auto_paths);

    let mut auto_items: Vec<TriageItem> = Vec::new();
    let mut raw_non_auto: Vec<RawTriageEntry> = Vec::new();

    // 1. Gather from `plan.candidates`
    for cand in &plan.candidates {
        if cand.stats.total_bytes < min_bytes {
            continue;
        }
        let norm = normalize_path(&cand.path);
        if cand.eligible {
            auto_items.push(candidate_to_triage_item(cand));
        } else {
            let specificity = match cand.class {
                ArtifactClass::UnknownLarge => 2,
                _ => 3,
            };
            raw_non_auto.push(RawTriageEntry {
                item: candidate_to_triage_item(cand),
                norm_path: (norm != Path::new("/")).then_some(norm),
                specificity,
                collector_kind: None,
            });
        }
    }

    // 2. Gather from `plan.collectors`
    for col in &plan.collectors {
        if col.name == "dedup" {
            if col.reclaimable_bytes >= min_bytes {
                auto_items.push(dedup_summary_item(col));
            }
            continue;
        }

        for item in &col.items {
            // `btrfs_chunk_pressure` reports data-chunk allocation slack, not deletable files.
            if item.kind == "btrfs_chunk_pressure" {
                continue;
            }
            // Active-only container rows with 0 reclaimable bytes are not reclaim opportunities.
            if item.collector == "containers" && item.reclaimable_bytes == 0 {
                continue;
            }

            let passes_threshold = if item.collector == "containers" {
                item.reclaimable_bytes >= min_bytes
            } else if item.eligible {
                item.reclaimable_bytes >= min_bytes
                    || (item.reclaimable_bytes == 0 && item.size_bytes >= min_bytes)
            } else {
                item.size_bytes >= min_bytes || item.reclaimable_bytes >= min_bytes
            };
            if !passes_threshold {
                continue;
            }

            let triage_item = collector_item_to_triage_item(item);
            if triage_item.auto_eligible {
                auto_items.push(triage_item);
            } else {
                let norm = item
                    .path
                    .as_deref()
                    .map(normalize_path)
                    .filter(|p| p != Path::new("/"));
                let specificity = collector_specificity(&item.collector, &item.kind);
                raw_non_auto.push(RawTriageEntry {
                    item: triage_item,
                    norm_path: norm,
                    specificity,
                    collector_kind: Some(item.kind.clone()),
                });
            }
        }
    }

    // 3. Gather from `plan.radar.entries`
    for entry in &plan.radar.entries {
        if entry.size_bytes < min_bytes {
            continue;
        }
        let norm = normalize_path(&entry.path);
        raw_non_auto.push(RawTriageEntry {
            item: radar_entry_to_triage_item(entry),
            norm_path: (norm != Path::new("/")).then_some(norm),
            specificity: 1,
            collector_kind: None,
        });
    }

    // 4. Deduplicate non-auto items across exact and ancestor/descendant paths.
    let mut kept_non_auto = deduplicate_non_auto_entries(raw_non_auto, &auto_paths, min_bytes);

    // 5. Gather uncovered `plan.radar.clusters` (e.g. sibling clones below radar entry threshold)
    //    without double-counting any cluster members already represented above.
    for cluster in &plan.radar.clusters {
        if let Some(cluster_item) =
            radar_cluster_to_triage_item(cluster, &kept_non_auto, &auto_paths, min_bytes)
        {
            kept_non_auto.push(RawTriageEntry {
                item: cluster_item,
                norm_path: None,
                specificity: 0,
                collector_kind: None,
            });
        }
    }

    // 6. Compute honest non-overlapping triage review totals & category breakdown.
    let mut triage_review_total_bytes = 0u64;
    let mut category_totals: BTreeMap<String, u64> = BTreeMap::new();
    if auto_eligible_total_bytes > 0 {
        category_totals.insert(
            TriageCategory::AutoEligible.as_str().to_string(),
            auto_eligible_total_bytes,
        );
    }

    let mut items: Vec<TriageItem> = auto_items;
    for entry in kept_non_auto {
        let contrib = effective_triage_bytes(&entry.item);
        triage_review_total_bytes = triage_review_total_bytes.saturating_add(contrib);
        *category_totals
            .entry(entry.item.category.as_str().to_string())
            .or_insert(0) += contrib;
        items.push(entry.item);
    }

    // 7. Sort by `reclaimable_bytes.max(size_bytes)` desc, then `label` asc, and number `tri_0001..`.
    items.sort_by(|a, b| {
        b.reclaimable_bytes
            .max(b.size_bytes)
            .cmp(&a.reclaimable_bytes.max(a.size_bytes))
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.source_id.cmp(&b.source_id))
    });
    for (idx, item) in items.iter_mut().enumerate() {
        item.id = format!("tri_{:04}", idx + 1);
    }

    let combined_potential_bytes =
        auto_eligible_total_bytes.saturating_add(triage_review_total_bytes);

    TriageReport {
        plan_id: plan.plan_id.clone(),
        mode: plan.mode,
        min_bytes,
        auto_eligible_roots_bytes,
        auto_eligible_collectors_bytes,
        auto_eligible_total_bytes,
        triage_review_total_bytes,
        combined_potential_bytes,
        category_totals,
        items,
    }
}

/// Render a crisp, scannable human-readable summary of a `TriageReport`.
pub fn render_triage_summary(report: &TriageReport, limit: Option<usize>) -> String {
    let mut out = String::new();
    let min_str = format_bytes(report.min_bytes);
    let non_auto_count = report.items.iter().filter(|i| !i.auto_eligible).count();

    out.push_str(&format!(
        "Storage Triage for {} (mode={:?}, min={}):\n",
        report.plan_id, report.mode, min_str
    ));
    out.push_str(&format!(
        "  Auto-Eligible:            {:>10}  (roots={}, collectors={})\n",
        format_bytes(report.auto_eligible_total_bytes),
        format_bytes(report.auto_eligible_roots_bytes),
        format_bytes(report.auto_eligible_collectors_bytes),
    ));
    out.push_str(&format!(
        "  Manual Triage (>= {}): {:>10}  ({} item(s))\n",
        min_str,
        format_bytes(report.triage_review_total_bytes),
        non_auto_count,
    ));
    out.push_str(&format!(
        "  Combined Potential:       {:>10}\n",
        format_bytes(report.combined_potential_bytes),
    ));

    if !report.category_totals.is_empty() {
        out.push_str("\nCategory Breakdown:\n");
        let mut cats: Vec<(&String, u64)> = report
            .category_totals
            .iter()
            .map(|(k, v)| (k, *v))
            .collect();
        cats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        for (cat, bytes) in cats {
            out.push_str(&format!("  {:<24}  {:>10}\n", cat, format_bytes(bytes)));
        }
    }

    let total_items = report.items.len();
    let display_count = limit.map_or(total_items, |n| n.min(total_items));

    out.push_str(&format!(
        "\nTop Storage Opportunities (showing {} of {}, >= {}):\n",
        display_count, total_items, min_str
    ));

    if total_items == 0 {
        out.push_str(&format!("  No items >= {} found.\n", min_str));
        return out;
    }

    for item in report.items.iter().take(display_count) {
        let status = if item.auto_eligible { "AUTO" } else { "TRIAGE" };
        let idle = item
            .idle_hours
            .map(|h| format!("idle={:>6.1}h", h))
            .unwrap_or_else(|| "idle=     - ".to_string());
        let display_bytes = effective_triage_bytes(item);
        let loc = match &item.path {
            Some(p) => {
                let p_str = p.display().to_string();
                if item.label.contains(&p_str) {
                    item.label.clone()
                } else {
                    format!("{}  ({})", p_str, item.label)
                }
            }
            None => item.label.clone(),
        };
        out.push_str(&format!(
            "  {}  {:>10}  {:<6}  {:<23}  {}  {}  [{}]\n",
            item.id,
            format_bytes(display_bytes),
            status,
            item.category.as_str(),
            idle,
            loc,
            item.source_id,
        ));
        if !item.why_not_auto.is_empty() {
            out.push_str(&format!("      why: {}\n", item.why_not_auto));
        }
        out.push_str(&format!("      -> {}\n", item.recommended_action));
    }

    if total_items > display_count {
        out.push_str(&format!(
            "  ... {} more item(s) omitted (pass --limit {} to view all)\n",
            total_items - display_count,
            total_items
        ));
    }

    out
}

/// Step through non-auto directory items (up to `limit`) and allow the user to pin keepers
/// with `.wsgc-keep`. Strictly read-only with respect to user data: NEVER deletes files.
/// Returns the count of newly pinned paths.
pub fn run_interactive_triage(
    policy: &Policy,
    report: &TriageReport,
    limit: usize,
) -> Result<usize> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    run_interactive_triage_io(policy, report, limit, &mut reader, &mut writer)
}

fn run_interactive_triage_io<R: BufRead, W: Write>(
    _policy: &Policy,
    report: &TriageReport,
    limit: usize,
    reader: &mut R,
    writer: &mut W,
) -> Result<usize> {
    let reviewable: Vec<(&TriageItem, &Path)> = report
        .items
        .iter()
        .filter(|item| !item.auto_eligible)
        .filter_map(|item| {
            let p = item.path.as_deref()?;
            let meta = std::fs::symlink_metadata(p).ok()?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                Some((item, p))
            } else {
                None
            }
        })
        .take(limit)
        .collect();

    if reviewable.is_empty() {
        write_io(
            writer,
            "\nNo non-auto directory items available for interactive triage.\n",
        )?;
        return Ok(0);
    }

    write_io(
        writer,
        &format!(
            "\nInteractive Triage ({} directory item(s); strictly safe — only writes .wsgc-keep, never deletes):\n",
            reviewable.len()
        ),
    )?;

    let mut pinned_count = 0usize;
    let total = reviewable.len();

    for (idx, (item, path)) in reviewable.iter().enumerate() {
        let now = Utc::now();
        let existing_pin = crate::detectors::keep_marker::find_active_keep_pin(path, None, now);
        write_io(
            writer,
            &format!(
                "\n[{}/{}] {}  {}  [{}]  {}\n  path:   {}\n",
                idx + 1,
                total,
                item.id,
                format_bytes(effective_triage_bytes(item)),
                item.category.as_str(),
                item.label,
                path.display(),
            ),
        )?;
        if !item.why_not_auto.is_empty() {
            write_io(writer, &format!("  why:    {}\n", item.why_not_auto))?;
        }
        write_io(writer, &format!("  action: {}\n", item.recommended_action))?;
        if let Some(ref pin) = existing_pin {
            write_io(
                writer,
                &format!(
                    "  status: {}\n",
                    crate::detectors::keep_marker::format_keep_pin_reason(pin)
                ),
            )?;
        }

        loop {
            write_io(writer, "[k] pin with .wsgc-keep  [s] skip  [q] quit: ")?;
            writer.flush().map_err(|source| WsgcError::Io {
                path: PathBuf::from("<stdout>"),
                source,
            })?;

            let mut choice = String::new();
            let read_n = reader.read_line(&mut choice).map_err(|source| WsgcError::Io {
                path: PathBuf::from("<stdin>"),
                source,
            })?;
            if read_n == 0 {
                return Ok(pinned_count);
            }

            match choice.trim().to_ascii_lowercase().as_str() {
                "q" | "quit" => return Ok(pinned_count),
                "s" | "skip" | "" => break,
                "k" | "keep" => {
                    write_io(writer, "Reason [default: pinned via wsgc triage]: ")?;
                    writer.flush().map_err(|source| WsgcError::Io {
                        path: PathBuf::from("<stdout>"),
                        source,
                    })?;

                    let mut reason_buf = String::new();
                    let _ = reader
                        .read_line(&mut reason_buf)
                        .map_err(|source| WsgcError::Io {
                            path: PathBuf::from("<stdin>"),
                            source,
                        })?;
                    let trimmed_reason = reason_buf.trim();
                    let reason = if trimmed_reason.is_empty() {
                        "pinned via wsgc triage"
                    } else {
                        trimmed_reason
                    };

                    match crate::detectors::keep_marker::create_keep_marker(
                        path,
                        Some(reason),
                        None,
                        Utc::now(),
                    ) {
                        Ok(pin) => {
                            pinned_count += 1;
                            write_io(
                                writer,
                                &format!(
                                    "  Pinned {} ({})\n",
                                    pin.marker_path.display(),
                                    crate::detectors::keep_marker::format_keep_pin_reason(&pin)
                                ),
                            )?;
                        }
                        Err(err) => {
                            write_io(
                                writer,
                                &format!("  Could not pin {}: {}\n", path.display(), err),
                            )?;
                        }
                    }
                    break;
                }
                _ => {
                    write_io(writer, "  Please enter k (pin), s (skip), or q (quit).\n")?;
                }
            }
        }
    }

    Ok(pinned_count)
}

fn write_io<W: Write>(writer: &mut W, text: &str) -> Result<()> {
    writer.write_all(text.as_bytes()).map_err(|source| WsgcError::Io {
        path: PathBuf::from("<stdout>"),
        source,
    })
}

fn effective_triage_bytes(item: &TriageItem) -> u64 {
    if item.reclaimable_bytes > 0 {
        item.reclaimable_bytes
    } else {
        item.size_bytes
    }
}

fn collector_specificity(collector: &str, kind: &str) -> u8 {
    match collector {
        "vm_storage" | "ai_sessions" | "redundant_archives" | "nix_store" | "fs_health"
        | "system_junk" | "git_lfs" | "containers" | "xcode_simulators" => 4,
        "package_caches" | "tmp_scratch" | "ml_models" => 4,
        "sqlite_bloat" => {
            // Let `ai_sessions`'s `t3_sqlite_bloat` take precedence on identical T3 DB paths.
            if kind == "sqlite_vacuum_bloat" {
                3
            } else {
                4
            }
        }
        _ => 3,
    }
}

fn dedup_summary_item(col: &CollectorReport) -> TriageItem {
    let eligible_items: Vec<&CollectorItem> = col.items.iter().filter(|i| i.eligible).collect();
    let source_id = if eligible_items.len() == 1 {
        eligible_items[0].id.clone()
    } else {
        "col_dedup".to_string()
    };
    let group_count = eligible_items.len();
    let label = if group_count > 0 && col.total_bytes > col.reclaimable_bytes {
        format!(
            "CoW deduplication ({} eligible group(s), {} total across duplicate copies)",
            group_count,
            format_bytes(col.total_bytes)
        )
    } else if group_count > 0 {
        format!("CoW deduplication ({} eligible group(s))", group_count)
    } else {
        "CoW deduplication (zero-loss reflink savings)".to_string()
    };
    TriageItem {
        id: String::new(),
        source_id,
        category: TriageCategory::AutoEligible,
        auto_eligible: true,
        size_bytes: col.reclaimable_bytes,
        reclaimable_bytes: col.reclaimable_bytes,
        idle_hours: None,
        path: None,
        label,
        why_not_auto: String::new(),
        recommended_action: "wsgc run (auto-eligible; zero-loss CoW reflink dedup)".into(),
    }
}

fn candidate_to_triage_item(cand: &Candidate) -> TriageItem {
    let category = if cand.eligible {
        TriageCategory::AutoEligible
    } else {
        match cand.class {
            ArtifactClass::WorktreePrune | ArtifactClass::WorktreeDehydrate => {
                TriageCategory::Worktrees
            }
            ArtifactClass::ExperimentRuns | ArtifactClass::SimOutput => {
                TriageCategory::ExperimentAndCi
            }
            ArtifactClass::UnknownLarge => {
                if is_experiment_or_ci_hint(&cand.root) || is_experiment_or_ci_path(&cand.path) {
                    TriageCategory::ExperimentAndCi
                } else {
                    TriageCategory::UnmanagedLarge
                }
            }
            ArtifactClass::BuildCache => {
                if is_worktree_path(&cand.path) {
                    TriageCategory::Worktrees
                } else if is_experiment_or_ci_hint(&cand.root) {
                    TriageCategory::ExperimentAndCi
                } else {
                    TriageCategory::UnmanagedLarge
                }
            }
        }
    };

    let why_not_auto = if cand.eligible {
        String::new()
    } else if !cand.block_reasons.is_empty() {
        concise_join(&cand.block_reasons, 2)
    } else if cand.intended_action == ClassAction::Report {
        format!("class '{}' is report-only in policy", cand.class.as_str())
    } else if let Some(v) = cand
        .verdicts
        .iter()
        .find(|v| v.state != ActivityState::Idle)
    {
        format!("{}: {}", v.detector, v.reason)
    } else if cand.idle_hours < cand.required_idle_hours as f64 {
        format!(
            "idle {:.1}h < required {}h",
            cand.idle_hours, cand.required_idle_hours
        )
    } else {
        "blocked by policy safety checks".to_string()
    };

    let recommended_action = if cand.eligible {
        "wsgc run (auto-eligible)".to_string()
    } else if cand
        .block_reasons
        .iter()
        .any(|r| r.contains(".wsgc-keep"))
    {
        format!(
            "pinned with .wsgc-keep; unpin if unneeded: wsgc keep --remove {}",
            cand.path.display()
        )
    } else {
        match cand.class {
            ArtifactClass::WorktreePrune => format!(
                "enable worktree_prune on root or: git worktree remove {}",
                cand.path.display()
            ),
            ArtifactClass::WorktreeDehydrate => format!(
                "enable worktree_dehydrate on root or clean caches in {}",
                cand.path.display()
            ),
            ArtifactClass::ExperimentRuns => format!(
                "enable experiment_runs quarantine or pin with: wsgc keep {}",
                cand.path.display()
            ),
            ArtifactClass::SimOutput => format!(
                "enable sim_output quarantine or pin with: wsgc keep {}",
                cand.path.display()
            ),
            ArtifactClass::UnknownLarge => {
                if cand.path.file_name().is_some_and(|n| n == ".git")
                    || cand.sanitized_name.to_ascii_lowercase().contains(".git")
                {
                    let repo = cand.path.parent().unwrap_or(&cand.path);
                    format!(
                        "inspect bloated .git or compact with: git -C {} gc --aggressive",
                        repo.display()
                    )
                } else {
                    format!(
                        "review large directory or pin with: wsgc keep {}",
                        cand.path.display()
                    )
                }
            }
            ArtifactClass::BuildCache => {
                if cand.intended_action == ClassAction::Report {
                    format!(
                        "enable build_cache quarantine/delete on root '{}'",
                        cand.root
                    )
                } else {
                    format!(
                        "wait for activity/idle threshold ({}h) to clear, or clean manually",
                        cand.required_idle_hours
                    )
                }
            }
        }
    };

    let display_name = if cand.sanitized_name.is_empty() {
        cand.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| cand.path.display().to_string())
    } else {
        cand.sanitized_name.clone()
    };

    TriageItem {
        id: String::new(),
        source_id: cand.id.clone(),
        category,
        auto_eligible: cand.eligible,
        size_bytes: cand.stats.total_bytes,
        reclaimable_bytes: if cand.eligible {
            cand.stats.total_bytes
        } else {
            0
        },
        idle_hours: Some(cand.idle_hours),
        path: Some(cand.path.clone()),
        label: format!("{} ({} in root '{}')", display_name, cand.class.as_str(), cand.root),
        why_not_auto,
        recommended_action,
    }
}

fn collector_item_to_triage_item(item: &CollectorItem) -> TriageItem {
    let category = categorize_collector_item(item);
    let why_not_auto = if item.eligible {
        String::new()
    } else if !item.block_reasons.is_empty() {
        concise_join(&item.block_reasons, 2)
    } else {
        format!("collector '{}' item is report-only", item.collector)
    };
    let recommended_action = recommend_for_collector_item(item);

    // For container items, active images/volumes are NOT reclaimable; rank and size by
    // the reclaimable portion while preserving total size in the label.
    let (size_bytes, reclaimable_bytes, label) = if item.collector == "containers" {
        let lbl = if item.size_bytes > item.reclaimable_bytes {
            format!(
                "{} (reclaimable of {} total)",
                item.label,
                format_bytes(item.size_bytes)
            )
        } else {
            item.label.clone()
        };
        (item.reclaimable_bytes, item.reclaimable_bytes, lbl)
    } else {
        (item.size_bytes, item.reclaimable_bytes, item.label.clone())
    };

    TriageItem {
        id: String::new(),
        source_id: item.id.clone(),
        category,
        auto_eligible: item.eligible,
        size_bytes,
        reclaimable_bytes,
        idle_hours: item.idle_hours,
        path: item.path.clone(),
        label,
        why_not_auto,
        recommended_action,
    }
}

fn categorize_collector_item(item: &CollectorItem) -> TriageCategory {
    if item.eligible {
        return TriageCategory::AutoEligible;
    }
    match item.collector.as_str() {
        "vm_storage" => {
            if item.kind == "btrfs_old_snapshot" || item.kind == "btrfs_snapshot" {
                TriageCategory::NixAndSnapshots
            } else {
                TriageCategory::VmAndBuilders
            }
        }
        "redundant_archives" => TriageCategory::ArchivesAndInstallers,
        "ai_sessions" => TriageCategory::AiWorkspaces,
        "system_junk" => TriageCategory::TrashAndJunk,
        "nix_store" | "fs_health" => TriageCategory::NixAndSnapshots,
        "git_lfs" => TriageCategory::Worktrees,
        "containers" => TriageCategory::VmAndBuilders,
        "xcode_simulators" => {
            if item.kind.contains("simulator") || item.kind.contains("runtime") {
                TriageCategory::VmAndBuilders
            } else {
                TriageCategory::TrashAndJunk
            }
        }
        "package_caches" => {
            if matches!(
                item.kind.as_str(),
                "abandoned_installer_staging"
                    | "docker_installer"
                    | "stale_updater_binary"
                    | "electron_shipit_cache"
                    | "app_updater_cache"
            ) {
                TriageCategory::ArchivesAndInstallers
            } else if item.kind.contains("claude") || item.kind.contains("codex") {
                TriageCategory::AiWorkspaces
            } else {
                TriageCategory::TrashAndJunk
            }
        }
        "tmp_scratch" | "sqlite_bloat" => TriageCategory::TrashAndJunk,
        "ml_models" => TriageCategory::UnmanagedLarge,
        _ => TriageCategory::UnmanagedLarge,
    }
}

fn recommend_for_collector_item(item: &CollectorItem) -> String {
    if item.eligible {
        return "wsgc run (auto-eligible)".to_string();
    }

    let path_str = item.path.as_deref().map(|p| p.display().to_string());
    let base_name = item
        .path
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned());
    let lower_label = item.label.to_ascii_lowercase();

    match item.collector.as_str() {
        "vm_storage" => match item.kind.as_str() {
            "lima_vm" => {
                let name = base_name.as_deref().unwrap_or("<name>");
                if lower_label.contains("running") || lower_label.contains("active") {
                    format!(
                        "inspect running Lima VM '{}' or stop and delete with: limactl delete {}",
                        name, name
                    )
                } else {
                    format!("review stopped Lima VM; delete with: limactl delete {}", name)
                }
            }
            "vm_builder_store" => {
                if lower_label.contains("linux-builder")
                    || path_str
                        .as_deref()
                        .is_some_and(|s| s.contains("linux-builder"))
                {
                    "GC Linux builder Nix store: sudo ssh linux-builder nix-collect-garbage -d"
                        .to_string()
                } else {
                    "GC Linux builder Nix store: sudo ssh rosetta-builder nix-collect-garbage -d"
                        .to_string()
                }
            }
            "vm_snapshot" | "btrfs_snapshot" | "btrfs_old_snapshot" => {
                if let Some(ref p) = path_str {
                    format!(
                        "prune old btrfs snapshot with: sudo btrfs subvolume delete {}",
                        p
                    )
                } else {
                    "prune old VM snapshot with: sudo btrfs subvolume delete <path>".to_string()
                }
            }
            "vm_suspended_ram" => {
                "shut down VM cleanly instead of suspending to reclaim suspended RAM dump"
                    .to_string()
            }
            "parallels_vm" => {
                "review Parallels VM; compact disk or remove unused VM bundle".to_string()
            }
            "utm_vm" => "review UTM VM; compact qcow2 or remove unused VM bundle".to_string(),
            "docker_vm" => {
                "prune unused Docker images/volumes or compact Docker.raw in Docker Desktop"
                    .to_string()
            }
            "orbstack_vm" => {
                "prune unused OrbStack machines (`orbctl delete`) or container cache".to_string()
            }
            "colima_vm" => {
                let name = base_name.as_deref().unwrap_or("default");
                format!("review Colima VM; delete unused profile with: colima delete {}", name)
            }
            _ => {
                if lower_label.contains("rosetta-builder") {
                    "GC Linux builder Nix store: sudo ssh rosetta-builder nix-collect-garbage -d"
                        .to_string()
                } else if lower_label.contains("snapshot")
                    && let Some(ref p) = path_str
                {
                    format!(
                        "prune old btrfs snapshot with: sudo btrfs subvolume delete {}",
                        p
                    )
                } else {
                    "review VM storage; compact disk image or remove unused VM".to_string()
                }
            }
        },
        "redundant_archives" => match item.kind.as_str() {
            "stale_archive_shard" => {
                "verify archive shard is backed up/unneeded then remove archive".to_string()
            }
            _ => "verify extraction then remove archive".to_string(),
        },
        "ai_sessions" => match item.kind.as_str() {
            "t3_old_runtime_versions" | "claude_old_versions" => {
                "enable ai_sessions.prune_superseded_versions = true or remove superseded versions when app is stopped"
                    .to_string()
            }
            "t3_sqlite_bloat" => {
                "stop T3 Code and run offline sqlite3 VACUUM / prune old threads".to_string()
            }
            "t3_runtime" | "t3_tools" | "t3_providers" | "t3_logs" | "t3_attachments" => {
                "review T3 Code storage and prune old threads/runtimes when T3 is stopped"
                    .to_string()
            }
            "cursor_workspace_storage" => {
                "prune stale Cursor workspaceStorage folders when Cursor is closed".to_string()
            }
            "claude_transcripts"
            | "claude_file_history"
            | "codex_sessions"
            | "antigravity_brain"
            | "antigravity_conversations" => {
                "review old AI transcripts/brain artifacts and archive or prune manually"
                    .to_string()
            }
            _ => {
                if let Some(ref p) = path_str {
                    format!("review AI workspace storage or pin with: wsgc keep {}", p)
                } else {
                    "review AI workspace storage manually".to_string()
                }
            }
        },
        "system_junk" => match item.kind.as_str() {
            k if k.contains("trash") => {
                "review and empty Trash or enable system_junk.trash_action = \"prune\"".to_string()
            }
            "systemd_journal" => {
                "vacuum systemd journal: sudo journalctl --vacuum-size=256M".to_string()
            }
            "systemd_coredumps" => {
                "prune old coredumps: sudo rm -f /var/lib/systemd/coredump/*".to_string()
            }
            "crash_reports" => {
                "review and prune old crash logs in DiagnosticReports".to_string()
            }
            "macos_updates" => {
                "verify no pending macOS update, then remove stale downloads in /Library/Updates"
                    .to_string()
            }
            "macos_user_logs" | "large_stale_log" => {
                "review and remove/truncate oversized stale application logs".to_string()
            }
            "ios_backups" => {
                "manage old iOS device backups in Finder or System Settings".to_string()
            }
            "simulator_images" | "simulator_volumes" => {
                "prune unused simulator runtimes via: xcrun simctl runtime list".to_string()
            }
            "macos_wallpapers" => {
                "prune unused aerial wallpapers in System Settings > Wallpaper".to_string()
            }
            "linux_var_cache" => {
                "prune system cache via host package manager".to_string()
            }
            _ => "review and clean system junk manually".to_string(),
        },
        "nix_store" => match item.kind.as_str() {
            "nix_dead_store" => "run: nix-store --gc".to_string(),
            "nix_old_generations" => {
                "prune old system generations: sudo nix-env -p /nix/var/nix/profiles/system --delete-generations +5 && sudo nix-store --gc"
                    .to_string()
            }
            "nix_old_user_generations" => {
                "enable nix_store.prune_old_user_generations = true or run: nix-env --delete-generations +5 && nix-store --gc"
                    .to_string()
            }
            "nix_stale_gcroot" => {
                "enable nix_store.prune_stale_gcroots = true or remove stale gcroot symlink and run: nix-store --gc"
                    .to_string()
            }
            "nix_user_cache" => {
                "clear stale ~/.cache/nix when no nix builds are running".to_string()
            }
            _ => "review Nix store gcroots/generations then run: nix-store --gc".to_string(),
        },
        "fs_health" => match item.kind.as_str() {
            "btrfs_old_snapshot" => {
                if let Some(ref p) = path_str {
                    format!(
                        "prune old btrfs snapshot with: sudo btrfs subvolume delete {}",
                        p
                    )
                } else {
                    "prune old btrfs snapshot with: sudo btrfs subvolume delete <path>".to_string()
                }
            }
            "apfs_local_snapshot" => {
                "prune APFS local snapshot with: tmutil deletelocalsnapshots <date>".to_string()
            }
            _ => "review filesystem health advisory manually".to_string(),
        },
        "git_lfs" => {
            if let Some(ref p) = path_str {
                format!(
                    "enable git_lfs collector prune or run: git -C {} lfs prune",
                    p
                )
            } else {
                "enable git_lfs collector prune or run: git lfs prune".to_string()
            }
        }
        "containers" => {
            if lower_label.contains("root") && item.kind.contains("podman") {
                "prune root podman storage: sudo podman system prune -a --filter until=168h"
                    .to_string()
            } else if item.kind.contains("podman") {
                "enable containers prune or run: podman system prune -a --filter until=168h"
                    .to_string()
            } else if item.kind.contains("docker") {
                "enable containers prune or run: docker system prune -a --filter until=168h"
                    .to_string()
            } else {
                "prune unused container images and build cache manually".to_string()
            }
        }
        "xcode_simulators" => {
            if item.kind.contains("runtime") {
                "prune unused simulator runtimes: xcrun simctl runtime list".to_string()
            } else if item.kind.contains("device") {
                "prune unavailable simulator devices: xcrun simctl delete unavailable".to_string()
            } else {
                "enable xcode_simulators.action = \"prune\" or clean DerivedData manually"
                    .to_string()
            }
        }
        "package_caches" => match item.kind.as_str() {
            "abandoned_installer_staging" | "docker_installer" | "stale_updater_binary" => {
                "verify installation completed then remove abandoned installer/updater cache"
                    .to_string()
            }
            "rustup_old_toolchain" => {
                "remove unused Rust toolchains: rustup toolchain list && rustup toolchain uninstall <name>"
                    .to_string()
            }
            "homebrew_old_versions" | "homebrew_superseded_cellar" => {
                "run: brew cleanup --prune=all".to_string()
            }
            _ => "enable package_caches.action = \"prune\" or clean cache manually".to_string(),
        },
        "tmp_scratch" => {
            "review scratch entry or enable tmp_scratch.action = \"prune\"".to_string()
        }
        "ml_models" => match item.kind.as_str() {
            "ml_model_duplicate" => {
                "consolidate duplicate ML weights into ~/.cache/huggingface or enable CoW dedup"
                    .to_string()
            }
            _ => "move idle ML weights into shared cache or archive/remove manually".to_string(),
        },
        "sqlite_bloat" => {
            if let Some(ref p) = path_str {
                format!("close owning app and run: sqlite3 '{}' 'VACUUM;'", p)
            } else {
                "close owning app and run offline sqlite3 VACUUM".to_string()
            }
        }
        _ => {
            if let Some(ref p) = path_str {
                format!("review item or pin with: wsgc keep {}", p)
            } else {
                "review collector item manually".to_string()
            }
        }
    }
}

fn radar_entry_to_triage_item(entry: &RadarEntry) -> TriageItem {
    let base_name = entry
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| entry.sanitized_name.clone());

    let category = if is_experiment_or_ci_hint(&entry.sanitized_name)
        || is_experiment_or_ci_hint(&base_name)
    {
        TriageCategory::ExperimentAndCi
    } else {
        TriageCategory::UnmanagedLarge
    };

    let mut flags = Vec::new();
    if entry.is_git_repo {
        flags.push("git");
    }
    if entry.has_worktrees {
        flags.push("worktrees");
    }
    if entry.is_dated_backup {
        flags.push("dated-backup");
    }
    if entry.has_cachedir_tag {
        flags.push("CACHEDIR.TAG");
    }
    let label = if flags.is_empty() {
        format!("{} (radar zone '{}')", entry.sanitized_name, entry.zone)
    } else {
        format!(
            "{} (radar zone '{}', [{}])",
            entry.sanitized_name,
            entry.zone,
            flags.join(",")
        )
    };

    let why_not_auto = format!(
        "unmanaged directory outside configured roots (radar zone '{}', t3={})",
        entry.zone, entry.t3_state
    );

    let recommended_action = if category == TriageCategory::ExperimentAndCi {
        format!(
            "enable experiment_runs quarantine or pin with: wsgc keep {}",
            entry.path.display()
        )
    } else if entry.is_dated_backup {
        format!(
            "review dated backup and archive/remove, or pin with: wsgc keep {}",
            entry.path.display()
        )
    } else {
        format!("pin with: wsgc keep {}", entry.path.display())
    };

    TriageItem {
        id: String::new(),
        source_id: entry.id.clone(),
        category,
        auto_eligible: false,
        size_bytes: entry.size_bytes,
        reclaimable_bytes: 0,
        idle_hours: Some(entry.idle_hours),
        path: Some(entry.path.clone()),
        label,
        why_not_auto,
        recommended_action,
    }
}

fn radar_cluster_to_triage_item(
    cluster: &RadarCluster,
    kept_non_auto: &[RawTriageEntry],
    auto_paths: &[(PathBuf, u64)],
    min_bytes: u64,
) -> Option<TriageItem> {
    let base_reclaim = if cluster.older_reclaimable_hint_bytes > 0 {
        cluster.older_reclaimable_hint_bytes
    } else {
        cluster.total_bytes
    };
    if base_reclaim < min_bytes {
        return None;
    }

    // Subtract any bytes of cluster members already accounted for by kept non-auto or auto items.
    let member_norms: Vec<PathBuf> = std::iter::once(&cluster.newest_member)
        .chain(cluster.older_members.iter())
        .map(|p| normalize_path(p))
        .filter(|p| p != Path::new("/"))
        .collect();

    let mut covered_older_bytes = 0u64;
    let mut covered_total_bytes = 0u64;
    let older_norms: Vec<PathBuf> = cluster
        .older_members
        .iter()
        .map(|p| normalize_path(p))
        .filter(|p| p != Path::new("/"))
        .collect();

    for entry in kept_non_auto {
        let Some(ref ep) = entry.norm_path else {
            continue;
        };
        let b = effective_triage_bytes(&entry.item);
        if older_norms.iter().any(|m| paths_overlap(ep, m)) {
            covered_older_bytes = covered_older_bytes.saturating_add(b);
            covered_total_bytes = covered_total_bytes.saturating_add(b);
        } else if member_norms.iter().any(|m| paths_overlap(ep, m)) {
            covered_total_bytes = covered_total_bytes.saturating_add(b);
        }
    }
    for (ap, bytes) in auto_paths {
        if older_norms.iter().any(|m| paths_overlap(ap, m)) {
            covered_older_bytes = covered_older_bytes.saturating_add(*bytes);
            covered_total_bytes = covered_total_bytes.saturating_add(*bytes);
        } else if member_norms.iter().any(|m| paths_overlap(ap, m)) {
            covered_total_bytes = covered_total_bytes.saturating_add(*bytes);
        }
    }

    let remaining_reclaim = base_reclaim.saturating_sub(covered_older_bytes);
    if remaining_reclaim < min_bytes {
        return None;
    }
    let remaining_total = cluster
        .total_bytes
        .saturating_sub(covered_total_bytes)
        .max(remaining_reclaim);

    let category = if is_experiment_or_ci_hint(&cluster.cluster_key) {
        TriageCategory::ExperimentAndCi
    } else {
        TriageCategory::UnmanagedLarge
    };

    Some(TriageItem {
        id: String::new(),
        source_id: cluster.id.clone(),
        category,
        auto_eligible: false,
        size_bytes: remaining_total,
        reclaimable_bytes: remaining_reclaim,
        idle_hours: None,
        path: None,
        label: format!(
            "Sibling cluster '{}' ({} dirs under {}, keep latest {})",
            cluster.cluster_key,
            cluster.member_count,
            cluster.parent_dir.display(),
            cluster.keep_latest
        ),
        why_not_auto: format!(
            "report-only: sibling clone/experiment cluster in radar zone '{}'",
            cluster.zone
        ),
        recommended_action: cluster.recommendation.clone(),
    })
}

/// Deduplicate auto-eligible paths so nested auto entries don't get subtracted twice.
fn deduplicate_auto_paths(mut paths: Vec<(PathBuf, u64)>) -> Vec<(PathBuf, u64)> {
    paths.sort_by(|a, b| {
        path_depth(&a.0)
            .cmp(&path_depth(&b.0))
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut kept: Vec<(PathBuf, u64)> = Vec::new();
    for (p, bytes) in paths {
        if kept.iter().any(|(kp, _)| p == *kp || is_strict_descendant(&p, kp)) {
            continue;
        }
        kept.push((p, bytes));
    }
    kept
}

/// Deduplicate non-auto items across exact matches and ancestor/descendant relationships.
///
/// Rules:
/// 1. Exact same normalized path: keep ONLY the highest-specificity entry (or drop entirely if
///    already covered by an auto-eligible path at the exact same or ancestor path).
/// 2. Explicit `t3_old_runtime_versions` vs `t3_runtime`: if `t3_runtime` covers an ancestor
///    path of `t3_old_runtime_versions`, `t3_runtime` absorbs it (and enriches its action hint).
/// 3. General ancestor vs descendant (processed deepest-first):
///    - If `parent.specificity >= child.specificity` (e.g. `vm_storage` bundle covering its
///      `vm_suspended_ram` file, `system_junk` `~/Library/Logs` covering `DiagnosticReports`,
///      `ai_sessions` `~/.t3/runtime` covering `~/.t3/runtime/versions`), the parent absorbs
///      the child so totals stay exact without double-counting.
///    - If `child.specificity > parent.specificity` (e.g. generic `radar` dir covering a
///      specific `vm_storage` or `candidate` item), keep the more specific child and subtract
///      its accounted bytes from the parent; drop the parent if the remainder falls below
///      `min_bytes`.
/// 4. Also subtract any already-counted auto-eligible descendants from non-auto ancestor items.
fn deduplicate_non_auto_entries(
    raw: Vec<RawTriageEntry>,
    auto_paths: &[(PathBuf, u64)],
    min_bytes: u64,
) -> Vec<RawTriageEntry> {
    let mut pathless: Vec<RawTriageEntry> = Vec::new();
    let mut exact_by_path: HashMap<PathBuf, RawTriageEntry> = HashMap::new();

    for entry in raw {
        let Some(ref norm) = entry.norm_path else {
            pathless.push(entry);
            continue;
        };

        // If an auto-eligible entry already covers this exact path or an ancestor of it, skip.
        if auto_paths
            .iter()
            .any(|(ap, _)| norm == ap || is_strict_descendant(norm, ap))
        {
            continue;
        }

        match exact_by_path.get(norm) {
            None => {
                exact_by_path.insert(norm.clone(), entry);
            }
            Some(existing) => {
                if prefers_over(&entry, existing) {
                    exact_by_path.insert(norm.clone(), entry);
                }
            }
        }
    }

    // Sort remaining path-bearing items from deepest path to shallowest path.
    let mut by_depth: Vec<RawTriageEntry> = exact_by_path.into_values().collect();
    by_depth.sort_by(|a, b| {
        let da = a.norm_path.as_deref().map_or(0, path_depth);
        let db = b.norm_path.as_deref().map_or(0, path_depth);
        db.cmp(&da)
            .then_with(|| b.specificity.cmp(&a.specificity))
            .then_with(|| a.norm_path.cmp(&b.norm_path))
            .then_with(|| a.item.source_id.cmp(&b.item.source_id))
    });

    let mut kept: Vec<RawTriageEntry> = Vec::with_capacity(by_depth.len());

    for mut parent in by_depth {
        let Some(parent_path) = parent.norm_path.clone() else {
            kept.push(parent);
            continue;
        };

        // Check kept descendants inside `parent_path`.
        let mut absorb_indices: Vec<usize> = Vec::new();
        let mut higher_spec_descendant_bytes = 0u64;
        let mut absorbed_t3_old_bytes = 0u64;

        for (idx, child) in kept.iter().enumerate() {
            let Some(ref child_path) = child.norm_path else {
                continue;
            };
            if !is_strict_descendant(child_path, &parent_path) {
                continue;
            }
            let is_t3_pair = parent.collector_kind.as_deref() == Some("t3_runtime")
                && child.collector_kind.as_deref() == Some("t3_old_runtime_versions");
            if is_t3_pair || parent.specificity >= child.specificity {
                if is_t3_pair {
                    absorbed_t3_old_bytes =
                        absorbed_t3_old_bytes.saturating_add(effective_triage_bytes(&child.item));
                }
                absorb_indices.push(idx);
            } else {
                higher_spec_descendant_bytes = higher_spec_descendant_bytes
                    .saturating_add(effective_triage_bytes(&child.item));
            }
        }

        // Remove absorbed same-or-lower-specificity descendants in reverse index order.
        for idx in absorb_indices.into_iter().rev() {
            kept.remove(idx);
        }

        if absorbed_t3_old_bytes > 0 {
            parent.item.recommended_action = format!(
                "enable ai_sessions.prune_superseded_versions = true to prune {} of old T3 runtime versions, or clean manually when T3 is stopped",
                format_bytes(absorbed_t3_old_bytes)
            );
        }

        // Subtract auto-eligible descendants NOT already inside a kept higher-spec descendant.
        let mut auto_descendant_bytes = 0u64;
        for (ap, abytes) in auto_paths {
            if !is_strict_descendant(ap, &parent_path) {
                continue;
            }
            let covered_by_kept_child = kept.iter().any(|c| {
                c.norm_path.as_deref().is_some_and(|cp| {
                    is_strict_descendant(cp, &parent_path)
                        && (ap == cp || is_strict_descendant(ap, cp))
                })
            });
            if !covered_by_kept_child {
                auto_descendant_bytes = auto_descendant_bytes.saturating_add(*abytes);
            }
        }

        let subtract_bytes = higher_spec_descendant_bytes.saturating_add(auto_descendant_bytes);
        if subtract_bytes > 0 {
            let orig = effective_triage_bytes(&parent.item);
            let remaining = orig.saturating_sub(subtract_bytes);
            if remaining < min_bytes {
                // Specific nested items already account for this ancestor; drop to avoid inflation.
                continue;
            }
            parent.item.size_bytes = remaining;
            if parent.item.reclaimable_bytes > 0 {
                parent.item.reclaimable_bytes = parent.item.reclaimable_bytes.min(remaining);
            }
            if !parent.item.label.contains("excl. nested") {
                parent.item.label.push_str(" (excl. nested items)");
            }
        }

        kept.push(parent);
    }

    kept.extend(pathless);
    kept
}

fn prefers_over(candidate: &RawTriageEntry, existing: &RawTriageEntry) -> bool {
    if candidate.specificity != existing.specificity {
        return candidate.specificity > existing.specificity;
    }
    let cb = effective_triage_bytes(&candidate.item);
    let eb = effective_triage_bytes(&existing.item);
    if cb != eb {
        return cb > eb;
    }
    candidate.item.source_id < existing.item.source_id
}

fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    // Canonicalize the longest existing ancestor (handles macOS /tmp -> /private/tmp),
    // then re-append remaining lexical path components.
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur {
        if let Ok(canon) = std::fs::canonicalize(p) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        if let Some(name) = p.file_name() {
            tail.push(name.to_os_string());
            cur = p.parent();
        } else {
            break;
        }
    }

    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp.as_os_str());
        }
    }
    out
}

fn path_depth(path: &Path) -> usize {
    path.components().count()
}

fn is_strict_descendant(child: &Path, ancestor: &Path) -> bool {
    child != ancestor && child.starts_with(ancestor)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn concise_join(reasons: &[String], max_items: usize) -> String {
    let joined: Vec<&str> = reasons
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .take(max_items)
        .collect();
    joined.join("; ")
}

fn is_experiment_or_ci_hint(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        let alpha_prefix = token.trim_end_matches(|c: char| c.is_ascii_digit());
        if matches!(
            alpha_prefix,
            "ci" | "runs" | "run" | "verify" | "work" | "bisect" | "experiment" | "experiments"
        ) {
            return true;
        }
    }
    false
}

fn is_experiment_or_ci_path(path: &Path) -> bool {
    path.components().any(|c| {
        if let Component::Normal(s) = c {
            is_experiment_or_ci_hint(&s.to_string_lossy())
        } else {
            false
        }
    })
}

fn is_worktree_path(path: &Path) -> bool {
    path.components().any(|c| {
        if let Component::Normal(s) = c {
            let lower = s.to_string_lossy().to_ascii_lowercase();
            lower.contains("worktree")
        } else {
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorPruneOp;
    use crate::config::CollectorAction;
    use crate::fs::{DirStats, FileIdentity};
    use crate::radar::{RadarReport, RadarZoneSummary};
    use tempfile::TempDir;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn empty_plan() -> Plan {
        Plan {
            schema: 1,
            plan_id: "plan-test-triage".into(),
            created_at: Utc::now(),
            mode: Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar: RadarReport::default(),
            provenance: Default::default(),
        }
    }

    fn mk_candidate(
        id: &str,
        root: &str,
        path: &str,
        class: ArtifactClass,
        bytes: u64,
        eligible: bool,
    ) -> Candidate {
        Candidate {
            id: id.into(),
            root: root.into(),
            volume: "root".into(),
            path: PathBuf::from(path),
            sanitized_name: Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.into()),
            class,
            identity: FileIdentity {
                dev: 1,
                ino: 1,
                mtime_secs: 0,
            },
            stats: DirStats {
                total_bytes: bytes,
                file_count: 100,
                newest_mtime_secs: 0,
                extension_bytes: BTreeMap::new(),
                markers: Vec::new(),
            },
            idle_hours: 200.0,
            required_idle_hours: 168,
            intended_action: if eligible {
                ClassAction::Quarantine
            } else {
                ClassAction::Report
            },
            eligible,
            verdicts: Vec::new(),
            block_reasons: if eligible {
                Vec::new()
            } else {
                vec!["report-only in policy".into()]
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_collector_item(
        id: &str,
        collector: &str,
        kind: &str,
        label: &str,
        path: Option<&str>,
        size_bytes: u64,
        reclaimable_bytes: u64,
        eligible: bool,
    ) -> CollectorItem {
        CollectorItem {
            id: id.into(),
            collector: collector.into(),
            kind: kind.into(),
            label: label.into(),
            path: path.map(PathBuf::from),
            size_bytes,
            reclaimable_bytes,
            idle_hours: Some(120.0),
            eligible,
            action: if eligible {
                CollectorAction::Prune
            } else {
                CollectorAction::Report
            },
            prune_op: CollectorPruneOp::None,
            block_reasons: if eligible {
                Vec::new()
            } else {
                vec!["report-only".into()]
            },
        }
    }

    fn mk_radar_entry(id: &str, zone: &str, path: &str, bytes: u64) -> RadarEntry {
        RadarEntry {
            id: id.into(),
            zone: zone.into(),
            path: PathBuf::from(path),
            sanitized_name: Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.into()),
            size_bytes: bytes,
            file_count: 50,
            idle_hours: 300.0,
            is_git_repo: false,
            has_worktrees: false,
            has_cachedir_tag: false,
            t3_state: "idle".into(),
            t3_detail: "no matching thread".into(),
            markers: Vec::new(),
            top_extensions: Vec::new(),
            is_dated_backup: false,
            regenerable_hint_bytes: 0,
        }
    }

    #[test]
    fn deduplicates_exact_and_ancestor_overlapping_paths_and_t3_runtimes() {
        let mut plan = empty_plan();

        // 1. Exact overlap: `radar` AND `vm_storage` point to the same Lima VM path (30 GiB).
        plan.collectors.push(CollectorReport {
            name: "vm_storage".into(),
            enabled: true,
            ok: true,
            detail: "lima=1".into(),
            total_bytes: 30 * GIB,
            reclaimable_bytes: 0,
            items: vec![mk_collector_item(
                "col_0001",
                "vm_storage",
                "lima_vm",
                "Lima VM: default (stopped)",
                Some("/synthetic/home/.lima/default"),
                30 * GIB,
                0,
                false,
            )],
        });

        // 2. Direct ancestor overlap: `t3_runtime` (12 GiB) covers `t3_old_runtime_versions` (8 GiB).
        plan.collectors.push(CollectorReport {
            name: "ai_sessions".into(),
            enabled: true,
            ok: true,
            detail: "t3".into(),
            total_bytes: 20 * GIB,
            reclaimable_bytes: 0,
            items: vec![
                mk_collector_item(
                    "col_0002",
                    "ai_sessions",
                    "t3_runtime",
                    "T3 Code managed runtimes (report-only)",
                    Some("/synthetic/home/.t3/runtime"),
                    12 * GIB,
                    0,
                    false,
                ),
                mk_collector_item(
                    "col_0003",
                    "ai_sessions",
                    "t3_old_runtime_versions",
                    "T3 Code superseded runtime versions [0.1] (report-only)",
                    Some("/synthetic/home/.t3/runtime/versions"),
                    8 * GIB,
                    0,
                    false,
                ),
            ],
        });

        // 3. Parent radar (50 GiB) containing a more specific blocked candidate (20 GiB).
        plan.candidates.push(mk_candidate(
            "cand_0001",
            "ci",
            "/synthetic/work/run-2026",
            ArtifactClass::ExperimentRuns,
            20 * GIB,
            false,
        ));

        plan.radar = RadarReport {
            enabled: true,
            min_size_gib: 5,
            zones: vec![RadarZoneSummary {
                name: "home".into(),
                path: PathBuf::from("/synthetic/home"),
                total_unmanaged_bytes: 80 * GIB,
                item_count: 2,
                skipped_reason: None,
            }],
            entries: vec![
                // Exact overlap with `vm_storage` col_0001: must be dropped!
                mk_radar_entry("rad_0001", "home", "/synthetic/home/.lima/default", 30 * GIB),
                // Ancestor of `cand_0001` (20 GiB): remainder 30 GiB must be kept without double-counting!
                mk_radar_entry("rad_0002", "home", "/synthetic/work", 50 * GIB),
            ],
            clusters: Vec::new(),
        };

        let report = build_triage_report(&plan, 5 * GIB);

        // Exact overlap dropped -> only col_0001 kept, NOT rad_0001.
        assert!(report.items.iter().any(|i| i.source_id == "col_0001"));
        assert!(!report.items.iter().any(|i| i.source_id == "rad_0001"));

        // `t3_old_runtime_versions` absorbed into `t3_runtime` -> no 20 GiB inflation.
        assert!(report.items.iter().any(|i| i.source_id == "col_0002"));
        assert!(!report.items.iter().any(|i| i.source_id == "col_0003"));
        let t3_item = report
            .items
            .iter()
            .find(|i| i.source_id == "col_0002")
            .unwrap();
        assert_eq!(t3_item.size_bytes, 12 * GIB);
        assert!(t3_item.recommended_action.contains("prune_superseded_versions"));

        // Parent radar `/synthetic/work` adjusted from 50 GiB -> 30 GiB (excluding 20 GiB child).
        let rad_parent = report
            .items
            .iter()
            .find(|i| i.source_id == "rad_0002")
            .unwrap();
        assert_eq!(rad_parent.size_bytes, 30 * GIB);
        assert!(rad_parent.label.contains("excl. nested"));
        assert_eq!(rad_parent.category, TriageCategory::ExperimentAndCi);

        // Total triage review = 30 (lima) + 12 (t3_runtime) + 20 (cand_0001) + 30 (rad_0002 remainder) = 92 GiB.
        assert_eq!(report.triage_review_total_bytes, 92 * GIB);
        assert_eq!(report.combined_potential_bytes, 92 * GIB);
        assert_eq!(
            report.category_totals.get("vm_and_builders").copied(),
            Some(30 * GIB)
        );
        assert_eq!(
            report.category_totals.get("ai_workspaces").copied(),
            Some(12 * GIB)
        );
        assert_eq!(
            report.category_totals.get("experiment_and_ci").copied(),
            Some(50 * GIB)
        );
    }

    #[test]
    fn skips_btrfs_chunk_pressure_and_summarizes_dedup_with_honest_totals() {
        let mut plan = empty_plan();

        // Eligible root candidate (6 GiB) + small eligible root candidate (2 GiB, below 5 GiB table min).
        plan.candidates.push(mk_candidate(
            "cand_0001",
            "dev",
            "/synthetic/dev/app/target",
            ArtifactClass::BuildCache,
            6 * GIB,
            true,
        ));
        plan.candidates.push(mk_candidate(
            "cand_0002",
            "dev",
            "/synthetic/dev/small/target",
            ArtifactClass::BuildCache,
            2 * GIB,
            true,
        ));

        // `fs_health` with `btrfs_chunk_pressure` (90 GiB slack — MUST be excluded!)
        // and a real `btrfs_old_snapshot` (15 GiB — included under `nix_and_snapshots`).
        plan.collectors.push(CollectorReport {
            name: "fs_health".into(),
            enabled: true,
            ok: true,
            detail: "btrfs".into(),
            total_bytes: 105 * GIB,
            reclaimable_bytes: 0,
            items: vec![
                mk_collector_item(
                    "col_0001",
                    "fs_health",
                    "btrfs_chunk_pressure",
                    "Btrfs low unallocated space (90 GiB data chunk slack)",
                    Some("/"),
                    90 * GIB,
                    0,
                    false,
                ),
                mk_collector_item(
                    "col_0002",
                    "fs_health",
                    "btrfs_old_snapshot",
                    "Old btrfs snapshot /snapshots/2025-01",
                    Some("/snapshots/2025-01"),
                    15 * GIB,
                    0,
                    false,
                ),
            ],
        });

        // `dedup` with three 3 GiB eligible duplicate groups (total reclaimable = 9 GiB >= 5 GiB).
        plan.collectors.push(CollectorReport {
            name: "dedup".into(),
            enabled: true,
            ok: true,
            detail: "3 groups".into(),
            total_bytes: 18 * GIB,
            reclaimable_bytes: 9 * GIB,
            items: vec![
                mk_collector_item(
                    "col_0003",
                    "dedup",
                    "duplicate_files",
                    "2x 3 GiB dup A",
                    Some("/synthetic/a.bin"),
                    6 * GIB,
                    3 * GIB,
                    true,
                ),
                mk_collector_item(
                    "col_0004",
                    "dedup",
                    "duplicate_files",
                    "2x 3 GiB dup B",
                    Some("/synthetic/b.bin"),
                    6 * GIB,
                    3 * GIB,
                    true,
                ),
                mk_collector_item(
                    "col_0005",
                    "dedup",
                    "duplicate_files",
                    "2x 3 GiB dup C",
                    Some("/synthetic/c.bin"),
                    6 * GIB,
                    3 * GIB,
                    true,
                ),
            ],
        });

        // `system_junk` Trash (10 GiB) and `redundant_archives` (7 GiB) and `WorktreePrune` (11 GiB).
        plan.collectors.push(CollectorReport {
            name: "system_junk".into(),
            enabled: true,
            ok: true,
            detail: "trash".into(),
            total_bytes: 10 * GIB,
            reclaimable_bytes: 0,
            items: vec![mk_collector_item(
                "col_0006",
                "system_junk",
                "user_trash",
                "User Trash (~/.Trash)",
                Some("/synthetic/home/.Trash"),
                10 * GIB,
                10 * GIB,
                false,
            )],
        });
        plan.collectors.push(CollectorReport {
            name: "redundant_archives".into(),
            enabled: true,
            ok: true,
            detail: "extracted=1".into(),
            total_bytes: 7 * GIB,
            reclaimable_bytes: 0,
            items: vec![mk_collector_item(
                "col_0007",
                "redundant_archives",
                "redundant_archive_extracted",
                "Extracted archive dataset.tar.gz",
                Some("/synthetic/home/dataset.tar.gz"),
                7 * GIB,
                0,
                false,
            )],
        });
        plan.candidates.push(mk_candidate(
            "cand_0003",
            "worktrees",
            "/synthetic/wt/old-branch",
            ArtifactClass::WorktreePrune,
            11 * GIB,
            false,
        ));

        let report = build_triage_report(&plan, 5 * GIB);

        // `btrfs_chunk_pressure` MUST NOT appear.
        assert!(!report.items.iter().any(|i| i.source_id == "col_0001"));

        // Individual `dedup` items skipped; summarized into ONE `AutoEligible` line of 9 GiB.
        let dedup_items: Vec<&TriageItem> = report
            .items
            .iter()
            .filter(|i| i.source_id == "col_dedup")
            .collect();
        assert_eq!(dedup_items.len(), 1);
        assert!(dedup_items[0].auto_eligible);
        assert_eq!(dedup_items[0].category, TriageCategory::AutoEligible);
        assert_eq!(dedup_items[0].reclaimable_bytes, 9 * GIB);
        assert!(!report.items.iter().any(|i| i.source_id == "col_0003"));

        // Auto-eligible totals include ALL eligible roots (6 + 2 = 8 GiB) + collectors (9 GiB) = 17 GiB.
        assert_eq!(report.auto_eligible_roots_bytes, 8 * GIB);
        assert_eq!(report.auto_eligible_collectors_bytes, 9 * GIB);
        assert_eq!(report.auto_eligible_total_bytes, 17 * GIB);

        // Triage review = 15 (btrfs_old_snapshot) + 11 (worktree) + 10 (trash) + 7 (archive) = 43 GiB.
        assert_eq!(report.triage_review_total_bytes, 43 * GIB);
        assert_eq!(report.combined_potential_bytes, 60 * GIB);

        // Category totals add up cleanly to `combined_potential_bytes`.
        let cat_sum: u64 = report.category_totals.values().copied().sum();
        assert_eq!(cat_sum, report.combined_potential_bytes);
        assert_eq!(
            report.category_totals.get("auto_eligible").copied(),
            Some(17 * GIB)
        );
        assert_eq!(
            report.category_totals.get("nix_and_snapshots").copied(),
            Some(15 * GIB)
        );
        assert_eq!(
            report.category_totals.get("worktrees").copied(),
            Some(11 * GIB)
        );
        assert_eq!(
            report.category_totals.get("trash_and_junk").copied(),
            Some(10 * GIB)
        );
        assert_eq!(
            report
                .category_totals
                .get("archives_and_installers")
                .copied(),
            Some(7 * GIB)
        );

        // Sequential IDs sorted descending by size: 15, 11, 10, 9, 7, 6.
        assert_eq!(report.items.len(), 6);
        assert_eq!(report.items[0].id, "tri_0001");
        assert_eq!(report.items[0].source_id, "col_0002");
        assert!(report.items[0]
            .recommended_action
            .contains("sudo btrfs subvolume delete /snapshots/2025-01"));
        assert_eq!(report.items[1].id, "tri_0002");
        assert_eq!(report.items[1].source_id, "cand_0003");
        assert!(report.items[1]
            .recommended_action
            .contains("git worktree remove /synthetic/wt/old-branch"));
        assert_eq!(report.items[2].id, "tri_0003");
        assert_eq!(report.items[2].source_id, "col_0006");
        assert!(report.items[2]
            .recommended_action
            .contains("system_junk.trash_action"));
        assert_eq!(report.items[3].id, "tri_0004");
        assert_eq!(report.items[3].source_id, "col_dedup");
        assert_eq!(report.items[4].id, "tri_0005");
        assert_eq!(report.items[4].source_id, "col_0007");
        assert_eq!(
            report.items[4].recommended_action,
            "verify extraction then remove archive"
        );
        assert_eq!(report.items[5].id, "tri_0006");
        assert_eq!(report.items[5].source_id, "cand_0001");
        assert_eq!(report.items[5].recommended_action, "wsgc run (auto-eligible)");

        // JSON serialization round-trip preserves exact schema and enum snake_case names.
        let json = serde_json::to_string_pretty(&report).expect("serialize TriageReport");
        assert!(json.contains("\"auto_eligible\""));
        assert!(json.contains("\"nix_and_snapshots\""));
        assert!(json.contains("\"archives_and_installers\""));
        let decoded: TriageReport = serde_json::from_str(&json).expect("deserialize TriageReport");
        assert_eq!(decoded.combined_potential_bytes, report.combined_potential_bytes);
        assert_eq!(decoded.items.len(), report.items.len());

        // Summary rendering includes header, category table, items, and limit truncation.
        let rendered = render_triage_summary(&report, Some(3));
        assert!(rendered.contains("Storage Triage for plan-test-triage"));
        assert!(rendered.contains("Auto-Eligible:"));
        assert!(rendered.contains("Manual Triage (>= 5.00 GiB):"));
        assert!(rendered.contains("Combined Potential:"));
        assert!(rendered.contains("Category Breakdown:"));
        assert!(rendered.contains("tri_0001"));
        assert!(rendered.contains("TRIAGE"));
        assert!(rendered.contains("-> prune old btrfs snapshot with:"));
        assert!(rendered.contains("3 more item(s) omitted"));
    }

    #[test]
    fn radar_clusters_included_only_for_uncovered_members() {
        let mut plan = empty_plan();
        let cluster = RadarCluster {
            id: "clu_0001".into(),
            zone: "home".into(),
            parent_dir: PathBuf::from("/synthetic/home"),
            cluster_key: "ci-runs".into(),
            member_count: 4,
            total_bytes: 12 * GIB,
            older_reclaimable_hint_bytes: 9 * GIB,
            keep_latest: 1,
            newest_member: PathBuf::from("/synthetic/home/ci-runs-4"),
            older_members: vec![
                PathBuf::from("/synthetic/home/ci-runs-3"),
                PathBuf::from("/synthetic/home/ci-runs-2"),
                PathBuf::from("/synthetic/home/ci-runs-1"),
            ],
            cow_dedup_hint: None,
            recommendation: "keep latest 1; archive 3 older sibling dirs".into(),
        };
        plan.radar = RadarReport {
            enabled: true,
            min_size_gib: 5,
            zones: Vec::new(),
            entries: Vec::new(),
            clusters: vec![cluster.clone()],
        };

        // When members are below radar entry threshold (not in `entries`), cluster appears!
        let rep1 = build_triage_report(&plan, 5 * GIB);
        assert_eq!(rep1.items.len(), 1);
        assert_eq!(rep1.items[0].source_id, "clu_0001");
        assert_eq!(rep1.items[0].category, TriageCategory::ExperimentAndCi);
        assert_eq!(rep1.triage_review_total_bytes, 9 * GIB);

        // When all older members ARE already in `entries`, cluster is NOT double-counted!
        plan.radar.entries = vec![
            mk_radar_entry("rad_0001", "home", "/synthetic/home/ci-runs-3", 3 * GIB),
            mk_radar_entry("rad_0002", "home", "/synthetic/home/ci-runs-2", 3 * GIB),
            mk_radar_entry("rad_0003", "home", "/synthetic/home/ci-runs-1", 3 * GIB),
        ];
        let rep2 = build_triage_report(&plan, 2 * GIB);
        assert!(!rep2.items.iter().any(|i| i.source_id == "clu_0001"));
        assert_eq!(rep2.triage_review_total_bytes, 9 * GIB);
    }

    #[test]
    fn interactive_triage_pins_keep_marker_without_deleting_files() {
        let tmp = TempDir::new().unwrap();
        let dir1 = tmp.path().join("exp-run-1");
        let dir2 = tmp.path().join("exp-run-2");
        let file_only = tmp.path().join("archive.tar.gz");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir1.join("important.dat"), b"keep me").unwrap();
        std::fs::write(&file_only, b"archive bytes").unwrap();

        let mut plan = empty_plan();
        plan.candidates.push(mk_candidate(
            "cand_0001",
            "ci",
            dir1.to_str().unwrap(),
            ArtifactClass::ExperimentRuns,
            10 * GIB,
            false,
        ));
        plan.candidates.push(mk_candidate(
            "cand_0002",
            "ci",
            dir2.to_str().unwrap(),
            ArtifactClass::ExperimentRuns,
            8 * GIB,
            false,
        ));
        plan.collectors.push(CollectorReport {
            name: "redundant_archives".into(),
            enabled: true,
            ok: true,
            detail: "extracted=1".into(),
            total_bytes: 9 * GIB,
            reclaimable_bytes: 0,
            items: vec![mk_collector_item(
                "col_0001",
                "redundant_archives",
                "redundant_archive_extracted",
                "archive.tar.gz",
                Some(file_only.to_str().unwrap()),
                9 * GIB,
                0,
                false,
            )],
        });

        let report = build_triage_report(&plan, 5 * GIB);
        let policy = Policy::parse_str("").expect("parse empty default policy");
        // Pin first dir with custom reason, skip second dir (file_only is skipped automatically).
        let input = b"k\npaper artifact\ns\n";
        let mut cursor = io::Cursor::new(&input[..]);
        let mut output = Vec::new();

        let pinned = run_interactive_triage_io(&policy, &report, 10, &mut cursor, &mut output)
            .expect("interactive triage succeeds");
        assert_eq!(pinned, 1);

        // Verify `.wsgc-keep` created on dir1 with reason, NOT on dir2, and data file untouched.
        let pin = crate::detectors::keep_marker::find_active_keep_pin(&dir1, None, Utc::now())
            .expect("dir1 should be pinned");
        assert_eq!(pin.reason.as_deref(), Some("paper artifact"));
        assert!(dir1.join("important.dat").is_file());
        assert!(
            crate::detectors::keep_marker::find_active_keep_pin(&dir2, None, Utc::now()).is_none()
        );
    }

    #[test]
    fn no_double_counting_between_auto_child_and_blocked_parent_or_vm_ram_and_containers() {
        let mut plan = empty_plan();

        // Blocked parent worktree (30 GiB) + auto-eligible child target (20 GiB).
        plan.candidates.push(mk_candidate(
            "cand_0001",
            "worktrees",
            "/synthetic/wt/branch-a",
            ArtifactClass::WorktreePrune,
            30 * GIB,
            false,
        ));
        plan.candidates.push(mk_candidate(
            "cand_0002",
            "worktrees",
            "/synthetic/wt/branch-a/target",
            ArtifactClass::WorktreeDehydrate,
            20 * GIB,
            true,
        ));

        // VM bundle (60 GiB) + suspended RAM dump inside bundle (8 GiB) + rosetta-builder (25 GiB).
        plan.collectors.push(CollectorReport {
            name: "vm_storage".into(),
            enabled: true,
            ok: true,
            detail: "parallels=1, readonly_vm=rosetta-builder".into(),
            total_bytes: 93 * GIB,
            reclaimable_bytes: 0,
            items: vec![
                mk_collector_item(
                    "col_0001",
                    "vm_storage",
                    "parallels_vm",
                    "Parallels VM: Win11.pvm",
                    Some("/synthetic/Parallels/Win11.pvm"),
                    60 * GIB,
                    0,
                    false,
                ),
                mk_collector_item(
                    "col_0002",
                    "vm_storage",
                    "vm_suspended_ram",
                    "Suspended VM RAM dump: ram.mem",
                    Some("/synthetic/Parallels/Win11.pvm/ram.mem"),
                    8 * GIB,
                    0,
                    false,
                ),
                mk_collector_item(
                    "col_0003",
                    "vm_storage",
                    "vm_builder_store",
                    "VM/builder storage: rosetta-builder (report-only)",
                    Some("/private/var/lib/rosetta-builder"),
                    25 * GIB,
                    0,
                    false,
                ),
            ],
        });

        // Containers: active-only (0 reclaimable, skipped) + root podman (30 GiB total, 12 GiB reclaimable).
        plan.collectors.push(CollectorReport {
            name: "containers".into(),
            enabled: true,
            ok: true,
            detail: "podman".into(),
            total_bytes: 50 * GIB,
            reclaimable_bytes: 0,
            items: vec![
                mk_collector_item(
                    "col_0004",
                    "containers",
                    "podman_images",
                    "user podman images (5/5 active)",
                    None,
                    20 * GIB,
                    0,
                    false,
                ),
                mk_collector_item(
                    "col_0005",
                    "containers",
                    "podman_images",
                    "root podman images (2/6 active)",
                    None,
                    30 * GIB,
                    12 * GIB,
                    false,
                ),
            ],
        });

        // `git_lfs`: one eligible (6 GiB -> AutoEligible), one blocked (7 GiB -> Worktrees).
        plan.collectors.push(CollectorReport {
            name: "git_lfs".into(),
            enabled: true,
            ok: true,
            detail: "repos=2".into(),
            total_bytes: 13 * GIB,
            reclaimable_bytes: 6 * GIB,
            items: vec![
                mk_collector_item(
                    "col_0006",
                    "git_lfs",
                    "git_lfs_cache",
                    "Git LFS cache (repo-a)",
                    Some("/synthetic/dev/repo-a"),
                    6 * GIB,
                    6 * GIB,
                    true,
                ),
                mk_collector_item(
                    "col_0007",
                    "git_lfs",
                    "git_lfs_cache",
                    "Git LFS cache (repo-b)",
                    Some("/synthetic/dev/repo-b"),
                    7 * GIB,
                    7 * GIB,
                    false,
                ),
            ],
        });

        let report = build_triage_report(&plan, 5 * GIB);

        // Active-only container col_0004 skipped; vm_suspended_ram col_0002 absorbed by Win11.pvm.
        assert!(!report.items.iter().any(|i| i.source_id == "col_0004"));
        assert!(!report.items.iter().any(|i| i.source_id == "col_0002"));

        // Worktree parent reduced from 30 GiB -> 10 GiB (excluding 20 GiB auto-eligible target/).
        let wt_parent = report
            .items
            .iter()
            .find(|i| i.source_id == "cand_0001")
            .unwrap();
        assert_eq!(wt_parent.size_bytes, 10 * GIB);
        assert_eq!(wt_parent.category, TriageCategory::Worktrees);

        // Rosetta builder recommendation mentions sudo ssh rosetta-builder nix-collect-garbage -d.
        let builder = report
            .items
            .iter()
            .find(|i| i.source_id == "col_0003")
            .unwrap();
        assert_eq!(
            builder.recommended_action,
            "GC Linux builder Nix store: sudo ssh rosetta-builder nix-collect-garbage -d"
        );

        // git_lfs eligible -> AutoEligible, blocked -> Worktrees.
        let lfs_auto = report
            .items
            .iter()
            .find(|i| i.source_id == "col_0006")
            .unwrap();
        assert_eq!(lfs_auto.category, TriageCategory::AutoEligible);
        assert!(lfs_auto.auto_eligible);
        let lfs_blocked = report
            .items
            .iter()
            .find(|i| i.source_id == "col_0007")
            .unwrap();
        assert_eq!(lfs_blocked.category, TriageCategory::Worktrees);
        assert!(!lfs_blocked.auto_eligible);

        // Auto = 20 (cand_0002) + 6 (git_lfs) = 26 GiB.
        assert_eq!(report.auto_eligible_roots_bytes, 20 * GIB);
        assert_eq!(report.auto_eligible_collectors_bytes, 6 * GIB);
        assert_eq!(report.auto_eligible_total_bytes, 26 * GIB);

        // Triage = 60 (Win11) + 25 (rosetta-builder) + 12 (root podman) + 10 (wt remainder) + 7 (git_lfs blocked) = 114 GiB.
        assert_eq!(report.triage_review_total_bytes, 114 * GIB);
        assert_eq!(report.combined_potential_bytes, 140 * GIB);
    }
}

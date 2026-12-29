use crate::config::{ArtifactClass, Policy};
use crate::error::{Result, WsgcError};
use crate::executor::list_quarantine;
use crate::planner::Plan;
use std::collections::BTreeMap;
use std::path::Path;

/// Render Prometheus textfile metrics with ZERO high-cardinality path/thread-ID PII labels.
pub fn render_prometheus(policy: &Policy, plan: &Plan) -> String {
    let mut out = String::new();

    out.push_str("# HELP wsgc_last_scan_timestamp_seconds Unix timestamp of the last wsgc scan.\n");
    out.push_str("# TYPE wsgc_last_scan_timestamp_seconds gauge\n");
    out.push_str(&format!(
        "wsgc_last_scan_timestamp_seconds {}\n",
        plan.created_at.timestamp()
    ));

    out.push_str("# HELP wsgc_ups_blocked 1 when an UPS workload-block sentinel is present.\n");
    out.push_str("# TYPE wsgc_ups_blocked gauge\n");
    out.push_str(&format!(
        "wsgc_ups_blocked {}\n",
        if plan.ups_blocked { 1 } else { 0 }
    ));

    out.push_str(
        "# HELP wsgc_detector_ok 1 when a safety detector succeeded, 0 when fail-closed.\n",
    );
    out.push_str("# TYPE wsgc_detector_ok gauge\n");
    for d in &plan.detectors {
        out.push_str(&format!(
            "wsgc_detector_ok{{detector=\"{}\"}} {}\n",
            escape_label(&d.name),
            if d.ok { 1 } else { 0 }
        ));
    }

    out.push_str("# HELP wsgc_volume_free_bytes Available bytes reported by statvfs.\n");
    out.push_str("# TYPE wsgc_volume_free_bytes gauge\n");
    out.push_str("# HELP wsgc_volume_pressure_tier Disk pressure tier (0=normal,1=warn,2=pressure,3=critical).\n");
    out.push_str("# TYPE wsgc_volume_pressure_tier gauge\n");
    out.push_str("# HELP wsgc_volume_snapshots Local filesystem snapshot count if detectable.\n");
    out.push_str("# TYPE wsgc_volume_snapshots gauge\n");
    for v in plan.volumes.values() {
        let lbl = escape_label(&v.name);
        out.push_str(&format!(
            "wsgc_volume_free_bytes{{volume=\"{}\"}} {}\n",
            lbl, v.available_bytes
        ));
        out.push_str(&format!(
            "wsgc_volume_pressure_tier{{volume=\"{}\"}} {}\n",
            lbl,
            v.pressure_tier.as_u8()
        ));
        if let Some(snaps) = v.snapshot_count {
            out.push_str(&format!(
                "wsgc_volume_snapshots{{volume=\"{}\"}} {}\n",
                lbl, snaps
            ));
        }
    }

    // Aggregate bytes by (root, class).
    let mut root_class_bytes: BTreeMap<(String, ArtifactClass), u64> = BTreeMap::new();
    let mut root_class_reclaim: BTreeMap<(String, ArtifactClass), u64> = BTreeMap::new();
    let mut blocked_counts: BTreeMap<String, usize> = BTreeMap::new();

    for c in &plan.candidates {
        *root_class_bytes
            .entry((c.root.clone(), c.class))
            .or_insert(0) += c.stats.total_bytes;
        if c.eligible {
            *root_class_reclaim
                .entry((c.root.clone(), c.class))
                .or_insert(0) += c.stats.total_bytes;
        } else {
            for v in &c.verdicts {
                if v.state != crate::detectors::ActivityState::Idle {
                    *blocked_counts.entry(v.detector.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    out.push_str("# HELP wsgc_root_bytes Total bytes discovered by root and artifact class.\n");
    out.push_str("# TYPE wsgc_root_bytes gauge\n");
    for ((root, class), bytes) in &root_class_bytes {
        out.push_str(&format!(
            "wsgc_root_bytes{{root=\"{}\",class=\"{}\"}} {}\n",
            escape_label(root),
            class.as_str(),
            bytes
        ));
    }

    out.push_str(
        "# HELP wsgc_reclaimable_bytes Eligible reclaimable bytes by root and artifact class.\n",
    );
    out.push_str("# TYPE wsgc_reclaimable_bytes gauge\n");
    for ((root, class), bytes) in &root_class_reclaim {
        out.push_str(&format!(
            "wsgc_reclaimable_bytes{{root=\"{}\",class=\"{}\"}} {}\n",
            escape_label(root),
            class.as_str(),
            bytes
        ));
    }

    out.push_str("# HELP wsgc_blocked_candidates Number of candidates vetoed by detector.\n");
    out.push_str("# TYPE wsgc_blocked_candidates gauge\n");
    for (reason, count) in &blocked_counts {
        out.push_str(&format!(
            "wsgc_blocked_candidates{{detector=\"{}\"}} {}\n",
            escape_label(reason),
            count
        ));
    }

    let quarantine_bytes: u64 = list_quarantine(policy)
        .map(|items| items.iter().map(|m| m.size_bytes).sum())
        .unwrap_or(0);
    out.push_str(
        "# HELP wsgc_quarantine_bytes Total bytes currently held in recoverable quarantine.\n",
    );
    out.push_str("# TYPE wsgc_quarantine_bytes gauge\n");
    out.push_str(&format!("wsgc_quarantine_bytes {}\n", quarantine_bytes));

    if !plan.collectors.is_empty() {
        out.push_str(
            "# HELP wsgc_collector_ok 1 when a system-level collector succeeded, 0 on error.\n",
        );
        out.push_str("# TYPE wsgc_collector_ok gauge\n");
        out.push_str(
            "# HELP wsgc_collector_total_bytes Total bytes discovered by each system collector.\n",
        );
        out.push_str("# TYPE wsgc_collector_total_bytes gauge\n");
        out.push_str("# HELP wsgc_collector_reclaimable_bytes Eligible reclaimable bytes reported by each system collector.\n");
        out.push_str("# TYPE wsgc_collector_reclaimable_bytes gauge\n");
        for col in &plan.collectors {
            let lbl = escape_label(&col.name);
            out.push_str(&format!(
                "wsgc_collector_ok{{collector=\"{}\"}} {}\n",
                lbl,
                if col.ok { 1 } else { 0 }
            ));
            out.push_str(&format!(
                "wsgc_collector_total_bytes{{collector=\"{}\"}} {}\n",
                lbl, col.total_bytes
            ));
            out.push_str(&format!(
                "wsgc_collector_reclaimable_bytes{{collector=\"{}\"}} {}\n",
                lbl, col.reclaimable_bytes
            ));
        }
    }

    if plan.radar.enabled && !plan.radar.zones.is_empty() {
        out.push_str(
            "# HELP wsgc_radar_unmanaged_bytes Total bytes in unmanaged large directories by radar watch zone.\n",
        );
        out.push_str("# TYPE wsgc_radar_unmanaged_bytes gauge\n");
        out.push_str(
            "# HELP wsgc_radar_unmanaged_count Number of unmanaged large directories discovered by radar watch zone.\n",
        );
        out.push_str("# TYPE wsgc_radar_unmanaged_count gauge\n");
        for z in &plan.radar.zones {
            let lbl = escape_label(&z.name);
            out.push_str(&format!(
                "wsgc_radar_unmanaged_bytes{{zone=\"{}\"}} {}\n",
                lbl, z.total_unmanaged_bytes
            ));
            out.push_str(&format!(
                "wsgc_radar_unmanaged_count{{zone=\"{}\"}} {}\n",
                lbl, z.item_count
            ));
        }
    }

    if plan.provenance.enabled {
        let p = &plan.provenance;
        out.push_str(
            "# HELP wsgc_provenance_bytes Total tracked artifact bytes split by deterministic origin (ai_agent vs human_or_unknown).\n",
        );
        out.push_str("# TYPE wsgc_provenance_bytes gauge\n");
        out.push_str(&format!(
            "wsgc_provenance_bytes{{origin=\"ai_agent\"}} {}\n",
            p.ai_total_bytes
        ));
        out.push_str(&format!(
            "wsgc_provenance_bytes{{origin=\"human_or_unknown\"}} {}\n",
            p.human_total_bytes
        ));

        out.push_str(
            "# HELP wsgc_provenance_growth_bytes Positive disk growth since the previous wsgc snapshot by origin.\n",
        );
        out.push_str("# TYPE wsgc_provenance_growth_bytes gauge\n");
        out.push_str(&format!(
            "wsgc_provenance_growth_bytes{{origin=\"ai_agent\"}} {}\n",
            p.ai_growth_bytes
        ));
        out.push_str(&format!(
            "wsgc_provenance_growth_bytes{{origin=\"human_or_unknown\"}} {}\n",
            p.human_growth_bytes
        ));

        out.push_str(
            "# HELP wsgc_provenance_settled_leftover_bytes AI-attributed artifact bytes remaining after their T3 thread settled.\n",
        );
        out.push_str("# TYPE wsgc_provenance_settled_leftover_bytes gauge\n");
        out.push_str(&format!(
            "wsgc_provenance_settled_leftover_bytes {}\n",
            p.settled_leftover_bytes
        ));

        out.push_str(
            "# HELP wsgc_provenance_pending_nudges Active or dry-run agent cleanup nudges evaluated on the latest scan.\n",
        );
        out.push_str("# TYPE wsgc_provenance_pending_nudges gauge\n");
        out.push_str(&format!(
            "wsgc_provenance_pending_nudges {}\n",
            p.nudges.len()
        ));

        out.push_str(
            "# HELP wsgc_volume_burn_bytes_per_hour Rolling disk free-space burn rate in bytes per hour.\n",
        );
        out.push_str("# TYPE wsgc_volume_burn_bytes_per_hour gauge\n");
        out.push_str(&format!(
            "wsgc_volume_burn_bytes_per_hour {:.0}\n",
            p.volume_burn_bytes_per_hour.max(0.0)
        ));

        if let Some(htf) = p.projected_hours_to_full {
            out.push_str(
                "# HELP wsgc_projected_hours_to_full Projected hours until disk exhaustion at the rolling burn rate.\n",
            );
            out.push_str("# TYPE wsgc_projected_hours_to_full gauge\n");
            out.push_str(&format!("wsgc_projected_hours_to_full {:.2}\n", htf.max(0.0)));
        }

        out.push_str(
            "# HELP wsgc_provenance_file_storms Number of directories triggering file-count storm alerts.\n",
        );
        out.push_str("# TYPE wsgc_provenance_file_storms gauge\n");
        out.push_str(&format!(
            "wsgc_provenance_file_storms {}\n",
            p.file_storms.len()
        ));

        out.push_str(
            "# HELP wsgc_live_writer_alerts Number of live heavy disk-writing process trees traced to agents.\n",
        );
        out.push_str("# TYPE wsgc_live_writer_alerts gauge\n");
        out.push_str(&format!(
            "wsgc_live_writer_alerts {}\n",
            p.live_writers.len()
        ));
    }

    out
}

pub fn write_prometheus_atomic(policy: &Policy, plan: &Plan, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| WsgcError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let tmp = path.with_extension("prom.tmp");
    let content = render_prometheus(policy, plan);
    std::fs::write(&tmp, content).map_err(|source| WsgcError::Io {
        path: tmp.clone(),
        source,
    })?;
    std::fs::rename(&tmp, path).map_err(|source| WsgcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

use crate::collectors::{CollectorItem, CollectorPruneOp};
use crate::planner::{Candidate, Plan};
use crate::radar::{RadarEntry, RadarReport};

pub fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn render_plan_summary(plan: &Plan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Plan {} (mode={:?}, ups_blocked={}, timing_veto={})\n",
        plan.plan_id,
        plan.mode,
        plan.ups_blocked,
        plan.timing_lease_veto.as_deref().unwrap_or("none")
    ));

    out.push_str("\nDetectors:\n");
    for d in &plan.detectors {
        out.push_str(&format!(
            "  [{}] {}: {}\n",
            if d.ok { "OK" } else { "FAIL-CLOSED" },
            d.name,
            d.detail
        ));
    }

    out.push_str("\nVolumes:\n");
    for v in plan.volumes.values() {
        if !v.mounted {
            out.push_str(&format!(
                "  {} ({}): UNMOUNTED ({})\n",
                v.name,
                v.mount_point.display(),
                v.reason.as_deref().unwrap_or("missing")
            ));
        } else {
            out.push_str(&format!(
                "  {} ({}): {} free ({:.1}%) tier={:?} uuid_ok={} snapshots={:?}\n",
                v.name,
                v.mount_point.display(),
                format_bytes(v.available_bytes),
                v.free_percent,
                v.pressure_tier,
                v.uuid_matched,
                v.snapshot_count
            ));
        }
    }

    out.push_str("\nRoots:\n");
    for r in &plan.roots {
        if let Some(ref reason) = r.skipped_reason {
            out.push_str(&format!(
                "  {} ({}): SKIPPED ({})\n",
                r.name,
                r.path.display(),
                reason
            ));
        } else {
            out.push_str(&format!(
                "  {} ({}): candidates={}, reclaimable={}, unknown_large={}, over_budget={}\n",
                r.name,
                r.path.display(),
                format_bytes(r.total_candidate_bytes),
                format_bytes(r.reclaimable_bytes),
                format_bytes(r.unknown_large_bytes),
                r.over_budget
            ));
        }
    }

    out.push_str(&format!("\nCandidates ({}):\n", plan.candidates.len()));
    for c in &plan.candidates {
        out.push_str(&format!(
            "  {}  {:>10}  {:18}  {:8}  idle={:>5.1}h  {}\n",
            c.id,
            format_bytes(c.stats.total_bytes),
            c.class.as_str(),
            if c.eligible { "ELIGIBLE" } else { "BLOCKED" },
            c.idle_hours,
            c.path.display()
        ));
    }

    if !plan.collectors.is_empty() {
        out.push_str(&format!("\nSystem Collectors ({}):\n", plan.collectors.len()));
        for col in &plan.collectors {
            out.push_str(&format!(
                "  [{}] {}: total={}, reclaimable={} ({})\n",
                if col.ok { "OK" } else { "ERR" },
                col.name,
                format_bytes(col.total_bytes),
                format_bytes(col.reclaimable_bytes),
                col.detail
            ));
            for item in &col.items {
                let idle = item
                    .idle_hours
                    .map(|h| format!("{:>5.1}h", h))
                    .unwrap_or_else(|| "    - ".into());
                out.push_str(&format!(
                    "    {}  {:>10}  {:26}  {:8}  idle={}  {}\n",
                    item.id,
                    format_bytes(item.size_bytes),
                    item.kind,
                    if item.eligible { "ELIGIBLE" } else { "BLOCKED" },
                    idle,
                    item.label
                ));
            }
        }
    }

    if plan.radar.enabled
        && (!plan.radar.zones.is_empty()
            || !plan.radar.entries.is_empty()
            || !plan.radar.clusters.is_empty())
    {
        out.push_str(&render_radar_summary(&plan.radar));
    }

    if plan.provenance.enabled {
        let p = &plan.provenance;
        out.push_str(&format!(
            "\nProvenance & Growth (snapshots={}):\n",
            p.snapshot_count
        ));
        out.push_str(&format!(
            "  ai_agent:         total={}, recent_growth=+{}\n",
            format_bytes(p.ai_total_bytes),
            format_bytes(p.ai_growth_bytes)
        ));
        out.push_str(&format!(
            "  human_or_unknown: total={}, recent_growth=+{}\n",
            format_bytes(p.human_total_bytes),
            format_bytes(p.human_growth_bytes)
        ));
        out.push_str(&format!(
            "  settled_leftover: {}, agent_tagged_disposable: {}\n",
            format_bytes(p.settled_leftover_bytes),
            format_bytes(p.agent_tagged_bytes)
        ));
        if p.volume_burn_bytes_per_hour > 0.0 {
            let eta = p
                .projected_hours_to_full
                .map(|h| format!("{:.1}h to full", h))
                .unwrap_or_else(|| "n/a".into());
            out.push_str(&format!(
                "  volume_burn_rate: {}/h ({})\n",
                format_bytes(p.volume_burn_bytes_per_hour as u64),
                eta
            ));
        }
        if !p.growth_spikes.is_empty() {
            out.push_str(&format!("  Growth Spikes ({}):\n", p.growth_spikes.len()));
            for g in p.growth_spikes.iter().take(10) {
                out.push_str(&format!(
                    "    +{:>9}  {:16}  {:14}  {}\n",
                    format_bytes(g.delta_bytes.max(0) as u64),
                    g.origin.as_str(),
                    g.agent.as_deref().unwrap_or("-"),
                    g.path.display()
                ));
            }
        }
        if !p.file_storms.is_empty() {
            out.push_str(&format!("  File-Count Storms ({}):\n", p.file_storms.len()));
            for fs in p.file_storms.iter().take(10) {
                out.push_str(&format!(
                    "    +{:>7} files ({:>7} total)  {:14}  {}\n",
                    fs.delta_files.max(0),
                    fs.latest_files,
                    fs.agent.as_deref().unwrap_or("-"),
                    fs.path.display()
                ));
            }
        }
        if !p.live_writers.is_empty() {
            out.push_str(&format!("  Traced Live Heavy Writers ({}):\n", p.live_writers.len()));
            for lw in p.live_writers.iter().take(10) {
                out.push_str(&format!(
                    "    +{:>9} ({}/h)  agent={:<15}  chain=[{}]  {}\n",
                    format_bytes(lw.delta_write_bytes),
                    format_bytes(lw.write_bytes_per_hour as u64),
                    lw.agent,
                    lw.ancestor_chain.join("<-"),
                    lw.target_path.display()
                ));
            }
        }
        if !p.nudges.is_empty() {
            out.push_str(&format!("  Agent Nudges ({}):\n", p.nudges.len()));
            for n in p.nudges.iter().take(10) {
                out.push_str(&format!(
                    "    [{}|{}] {:24}  {:>10}  agent={:<14}  {}\n",
                    n.status,
                    n.urgency,
                    n.trigger,
                    format_bytes(n.size_bytes),
                    n.agent.as_deref().unwrap_or("-"),
                    n.path.display()
                ));
            }
        }
    }

    let triage_totals = crate::triage::build_triage_report(plan, 1024 * 1024 * 1024);
    out.push_str("\nTotals:\n");
    out.push_str(&format!(
        "  auto_eligible:   {} (roots={}, collectors={})\n",
        format_bytes(triage_totals.auto_eligible_total_bytes),
        format_bytes(triage_totals.auto_eligible_roots_bytes),
        format_bytes(triage_totals.auto_eligible_collectors_bytes),
    ));
    out.push_str(&format!(
        "  triage_review:   {} (run `wsgc triage` for ranked breakdown & safe actions)\n",
        format_bytes(triage_totals.triage_review_total_bytes),
    ));
    out.push_str(&format!(
        "  combined:        {}\n",
        format_bytes(triage_totals.combined_potential_bytes),
    ));

    out
}

pub fn render_radar_summary(radar: &RadarReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\nBloat Radar (unmanaged dirs >={} GiB, read-only):\n",
        radar.min_size_gib
    ));
    for z in &radar.zones {
        if let Some(ref reason) = z.skipped_reason {
            out.push_str(&format!(
                "  zone '{}' ({}): SKIPPED ({})\n",
                z.name,
                z.path.display(),
                reason
            ));
        } else {
            out.push_str(&format!(
                "  zone '{}' ({}): {} unmanaged across {} dir(s)\n",
                z.name,
                z.path.display(),
                format_bytes(z.total_unmanaged_bytes),
                z.item_count
            ));
        }
    }
    for e in &radar.entries {
        let mut flags = Vec::new();
        if e.is_git_repo {
            flags.push("git");
        }
        if e.has_worktrees {
            flags.push("worktrees");
        }
        if e.has_cachedir_tag {
            flags.push("CACHEDIR.TAG");
        }
        out.push_str(&format!(
            "    {}  {:>10}  {:12}  t3={:7}  idle={:>6.1}h  {} {}\n",
            e.id,
            format_bytes(e.size_bytes),
            e.zone,
            e.t3_state,
            e.idle_hours,
            e.path.display(),
            if flags.is_empty() {
                String::new()
            } else {
                format!("[{}]", flags.join(","))
            }
        ));
    }
    if !radar.clusters.is_empty() {
        out.push_str(&format!(
            "  Sibling Clone & Experiment-Run Clusters ({}, read-only):\n",
            radar.clusters.len()
        ));
        for c in &radar.clusters {
            out.push_str(&format!(
                "    {}  {:>10} total ({:>10} older, keep_latest={})  {:12}  {} dirs  key={}  {}\n",
                c.id,
                format_bytes(c.total_bytes),
                format_bytes(c.older_reclaimable_hint_bytes),
                c.keep_latest,
                c.zone,
                c.member_count,
                c.cluster_key,
                c.parent_dir.display()
            ));
            out.push_str(&format!(
                "      newest: {}\n      hint:   {}\n",
                c.newest_member.display(),
                c.recommendation
            ));
            if let Some(ref cow) = c.cow_dedup_hint {
                out.push_str(&format!("      dedup:  {}\n", cow));
            }
        }
    }
    out
}

pub fn render_radar_entry_explanation(e: &RadarEntry) -> String {
    let mut out = String::new();
    out.push_str(&format!("Radar Entry: {}\n", e.id));
    out.push_str(&format!("Zone:        {}\n", e.zone));
    out.push_str(&format!("Path:        {}\n", e.path.display()));
    out.push_str(&format!(
        "Size:        {} ({} files)\n",
        format_bytes(e.size_bytes),
        e.file_count
    ));
    out.push_str(&format!("Idle:        {:.1}h\n", e.idle_hours));
    out.push_str(&format!("Git Repo:    {}\n", e.is_git_repo));
    out.push_str(&format!("Worktrees:   {}\n", e.has_worktrees));
    out.push_str(&format!("CACHEDIR:    {}\n", e.has_cachedir_tag));
    out.push_str(&format!("T3 Status:   {} ({})\n", e.t3_state, e.t3_detail));
    out.push_str(&format!("Markers:     {:?}\n", e.markers));
    out.push_str("Top Extensions:\n");
    for (ext, bytes) in &e.top_extensions {
        out.push_str(&format!("  * {:12} {}\n", ext, format_bytes(*bytes)));
    }
    out
}

pub fn render_collector_item_explanation(item: &CollectorItem) -> String {
    let mut out = String::new();
    out.push_str(&format!("Collector Item: {}\n", item.id));
    out.push_str(&format!("Collector:      {}\n", item.collector));
    out.push_str(&format!("Kind:           {}\n", item.kind));
    out.push_str(&format!("Label:          {}\n", item.label));
    if let Some(ref p) = item.path {
        out.push_str(&format!("Path:           {}\n", p.display()));
    }
    out.push_str(&format!(
        "Size:           {} (reclaimable: {})\n",
        format_bytes(item.size_bytes),
        format_bytes(item.reclaimable_bytes)
    ));
    if let Some(h) = item.idle_hours {
        out.push_str(&format!("Idle:           {:.1}h\n", h));
    }
    out.push_str(&format!("Action:         {:?}\n", item.action));
    out.push_str(&format!("Eligible:       {}\n", item.eligible));
    out.push_str(&format!("Prune Op:       {:?}\n", item.prune_op));
    if let CollectorPruneOp::CowDeduplicate {
        canonical,
        duplicates,
        ..
    } = &item.prune_op
    {
        out.push_str("\nIdentical Copies:\n");
        out.push_str(&format!("  [canonical] {}\n", canonical.display()));
        for d in duplicates {
            out.push_str(&format!("  [duplicate] {}\n", d.display()));
        }
    }
    if !item.block_reasons.is_empty() {
        out.push_str("\nBlock Reasons:\n");
        for b in &item.block_reasons {
            out.push_str(&format!("  * {}\n", b));
        }
    }
    out
}

pub fn render_candidate_explanation(c: &Candidate) -> String {
    let mut out = String::new();
    out.push_str(&format!("Candidate: {}\n", c.id));
    out.push_str(&format!("Path:      {}\n", c.path.display()));
    out.push_str(&format!("Root/Vol:  {} / {}\n", c.root, c.volume));
    out.push_str(&format!("Class:     {}\n", c.class.as_str()));
    out.push_str(&format!(
        "Size:      {} ({} files)\n",
        format_bytes(c.stats.total_bytes),
        c.stats.file_count
    ));
    out.push_str(&format!(
        "Idle:      {:.1}h (required: {}h)\n",
        c.idle_hours, c.required_idle_hours
    ));
    out.push_str(&format!("Action:    {:?}\n", c.intended_action));
    out.push_str(&format!("Eligible:  {}\n", c.eligible));
    out.push_str(&format!(
        "Identity:  dev={} ino={} mtime={}\n",
        c.identity.dev, c.identity.ino, c.identity.mtime_secs
    ));
    out.push_str(&format!("Markers:   {:?}\n", c.stats.markers));

    out.push_str("\nDetector Verdicts:\n");
    for v in &c.verdicts {
        out.push_str(&format!(
            "  - {} [{:?}]: {}\n",
            v.detector, v.state, v.reason
        ));
    }
    if !c.block_reasons.is_empty() {
        out.push_str("\nBlock Reasons:\n");
        for b in &c.block_reasons {
            out.push_str(&format!("  * {}\n", b));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radar::{RadarCluster, RadarZoneSummary};
    use chrono::Utc;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[test]
    fn render_radar_and_plan_summary_include_clusters_and_cow_hint() {
        let cluster = RadarCluster {
            id: "clu_0001".into(),
            zone: "home".into(),
            parent_dir: PathBuf::from("/Users/test"),
            cluster_key: "gardenbus".into(),
            member_count: 4,
            total_bytes: 8 * 1024 * 1024 * 1024,
            older_reclaimable_hint_bytes: 6 * 1024 * 1024 * 1024,
            keep_latest: 1,
            newest_member: PathBuf::from("/Users/test/gardenbus-live-demo"),
            older_members: vec![
                PathBuf::from("/Users/test/gardenbus-live-stability"),
                PathBuf::from("/Users/test/gardenbus-live-acceptance"),
                PathBuf::from("/Users/test/gardenbus-nat66"),
            ],
            cow_dedup_hint: Some(
                "contains 4.0 GiB of .img files — add /Users/test to dedup.dirs for zero-loss CoW dedup"
                    .into(),
            ),
            recommendation: "keep latest 1 (gardenbus-live-demo); review/archive 3 older sibling dir(s) (~6.0 GiB) under /Users/test".into(),
        };
        let radar = RadarReport {
            enabled: true,
            min_size_gib: 1,
            zones: vec![RadarZoneSummary {
                name: "home".into(),
                path: PathBuf::from("/Users/test"),
                total_unmanaged_bytes: 8 * 1024 * 1024 * 1024,
                item_count: 4,
                skipped_reason: None,
            }],
            entries: Vec::new(),
            clusters: vec![cluster],
        };

        let radar_txt = render_radar_summary(&radar);
        assert!(radar_txt.contains("Sibling Clone & Experiment-Run Clusters (1, read-only):"));
        assert!(radar_txt.contains("clu_0001"));
        assert!(radar_txt.contains("key=gardenbus"));
        assert!(radar_txt.contains("dedup.dirs"));

        let plan = Plan {
            schema: 1,
            plan_id: "plan-test".into(),
            created_at: Utc::now(),
            mode: crate::config::Mode::Report,
            ups_blocked: false,
            timing_lease_veto: None,
            detectors: Vec::new(),
            volumes: BTreeMap::new(),
            roots: Vec::new(),
            candidates: Vec::new(),
            collectors: Vec::new(),
            radar,
            provenance: Default::default(),
        };
        let plan_txt = render_plan_summary(&plan);
        assert!(plan_txt.contains("clu_0001"));
        assert!(plan_txt.contains("gardenbus-live-demo"));
        assert!(plan_txt.contains("Totals:"));
        assert!(plan_txt.contains("auto_eligible:   0 B (roots=0 B, collectors=0 B)"));
        assert!(plan_txt.contains(
            "triage_review:   6.00 GiB (run `wsgc triage` for ranked breakdown & safe actions)"
        ));
        assert!(plan_txt.contains("combined:        6.00 GiB"));
    }
}

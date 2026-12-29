use crate::planner::{Candidate, Plan};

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

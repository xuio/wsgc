use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use wsgc::advise;
use wsgc::collectors::ScanProfile;
use wsgc::config::Policy;
use wsgc::detectors::external_queue::ExternalQueuesSnapshot;
use wsgc::detectors::keep_marker;
use wsgc::detectors::lease;
use wsgc::detectors::process::ProcessSnapshot;
use wsgc::executor;
use wsgc::planner;
use wsgc::planner::explain;
use wsgc::provenance;
use wsgc::reclaim;
use wsgc::telemetry;
use wsgc::triage;

#[derive(Debug, Parser)]
#[command(
    name = "wsgc",
    version,
    about = "Deterministic, AI-aware workspace garbage collector for build caches, worktrees, and simulation outputs"
)]
struct Cli {
    /// Path to host TOML policy file
    #[arg(long, short, global = true, default_value = "/etc/wsgc/policy.toml")]
    config: PathBuf,

    /// Print per-phase millisecond profiling timings to stderr (also enabled via WSGC_TIMINGS=1)
    #[arg(long, global = true)]
    timings: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan declared roots and print a read-only human or JSON summary
    Scan {
        /// Scan profile: `full` (all collectors + radar) or `fast` (active roots, tmp, caches, containers, nix)
        #[arg(long, default_value = "full")]
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Build a deterministic cleanup plan (read-only)
    Plan {
        /// Scan profile: `full` or `fast`
        #[arg(long, default_value = "full")]
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Run top-down unmanaged bloat radar across configured watch zones (read-only)
    Radar {
        #[arg(long)]
        json: bool,
    },
    /// Rank all multi-GB auto-eligible and report-only storage opportunities (deduplicated)
    Triage {
        /// Minimum item size in GiB to include in the triage table (default 5 GiB)
        #[arg(long, default_value_t = 5)]
        min_gib: u64,
        /// Maximum number of triage items to display
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Interactively pin keepers with `.wsgc-keep` (never deletes files)
        #[arg(long)]
        interactive: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect stored AI-vs-human provenance, growth spikes, and settled leftovers (instant SQLite query)
    Provenance {
        #[arg(long, default_value = "all")]
        origin: String,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Pin, unpin, or list `.wsgc-keep` protection markers on directories
    Keep {
        /// Target directory to pin or unpin (omit when using --list)
        path: Option<PathBuf>,
        /// Optional human/agent reason stored in `.wsgc-keep`
        #[arg(long)]
        reason: Option<String>,
        /// Optional expiry date (`YYYY-MM-DD` or RFC3339); omit for permanent pin
        #[arg(long)]
        expires: Option<String>,
        /// Remove `.wsgc-keep` from the target directory
        #[arg(long)]
        remove: bool,
        /// List active `.wsgc-keep` markers across configured roots (or under `path` if provided)
        #[arg(long)]
        list: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely mark a scratch directory inside a managed root/tmp dir as disposable (no deletion)
    SelfTag {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value = "agent scratch")]
        reason: String,
        #[arg(long)]
        write_cachedir_tag: bool,
    },
    /// Ultra-fast (<5ms) check for Claude/Codex/shell hooks to surface disk/growth nudges for --cwd
    HookCheck {
        #[arg(long)]
        cwd: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect agent hook status or print ready-to-enable Claude/Codex/shell hook snippets (read-only)
    Hooks {
        #[command(subcommand)]
        action: HooksCmd,
    },
    /// Fast (<1s, zero disk walk) runaway-writer watchdog: traces live heavy disk writers back to the responsible agent/thread
    WatchWriters {
        /// Skip immediately (<1ms) if a local external queue (e.g. fsq) holds an active timing lease
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        respect_timing_lease: bool,
        /// Bypass the fast local timing-lease early exit
        #[arg(long)]
        ignore_timing_lease: bool,
        #[arg(long)]
        json: bool,
    },
    /// Audit Git worktrees (T3 & repo-local AI pools) and bloated .git directories (strictly read-only)
    Worktrees {
        #[command(subcommand)]
        action: WorktreesCmd,
    },
    /// Plan or apply lossless filesystem-native transparent compression (btrfs zstd / APFS ditto) on cold directories
    CompressCold {
        #[arg(long, default_value_t = 30)]
        min_idle_days: u64,
        #[arg(long, default_value_t = 5)]
        min_size_gib: u64,
        #[arg(long, default_value_t = 5)]
        max_dirs: usize,
        /// Actually execute compression (default is read-only dry-run plan)
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely plan or prune stale small entries in temp inode-bomb directories (e.g. macOS $TMPDIR)
    PruneTmpInodes {
        /// Target temp directory (defaults to macOS $TMPDIR if set, else /tmp)
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value_t = 72)]
        idle_hours: u64,
        #[arg(long, default_value_t = 1024)]
        max_entry_kib: u64,
        #[arg(long, default_value_t = 50000)]
        max_delete: usize,
        /// Actually remove eligible aged small entries (default is dry-run)
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Explain every safety verdict and block reason for a candidate, collector, or radar ID
    Explain {
        candidate_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Execute a scheduled scan + policy action (strictly read-only in mode="report")
    Run {
        /// Scan profile: `full` or `fast`
        #[arg(long, default_value = "full")]
        profile: String,
        #[arg(long)]
        prometheus_out: Option<PathBuf>,
        /// Skip immediately (<1ms) if a local external queue (e.g. fsq) holds an active timing lease
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        respect_timing_lease: bool,
        /// Bypass the fast local timing-lease early exit
        #[arg(long)]
        ignore_timing_lease: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or purge expired items in same-volume quarantine
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Atomically restore a quarantined item back to its original path
    Restore { quarantine_id: String },
    /// Manage cooperative workspace leases for remote/SSH worker queues
    Lease {
        #[command(subcommand)]
        action: LeaseCmd,
    },
    /// Export sanitized metadata for a tool-less AI advisor or validate its JSON response
    Advise {
        #[command(subcommand)]
        action: AdviseCmd,
    },
    /// Render or atomically write Prometheus textfile metrics
    Metrics {
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run the hardened read-only Linux fanotify dirty-directory journal daemon
    FsJournal {
        #[arg(long, default_value = "/")]
        mount: PathBuf,
        #[arg(long, default_value = "/run/wsgc-root-telemetry/dirty-dirs.json")]
        output: PathBuf,
        #[arg(long, default_value_t = 8192)]
        max_events: usize,
        #[arg(long, default_value_t = 500)]
        flush_ms: u64,
    },
}

#[derive(Debug, Subcommand)]
enum QuarantineCmd {
    List {
        #[arg(long)]
        json: bool,
    },
    PurgeExpired,
}

#[derive(Debug, Subcommand)]
enum LeaseCmd {
    /// Hold a cooperative lease for the lifetime of a child command
    Run {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        owner: String,
        #[arg(long, default_value_t = 21600)]
        ttl_seconds: i64,
        #[arg(long)]
        collected_on_success: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Hold a lease between jobs for a bounded TTL
    Hold {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        owner: String,
        #[arg(long, default_value_t = 21600)]
        ttl_seconds: i64,
    },
    /// Mark active leases on a directory as explicitly finished
    Done {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        collected: bool,
    },
    /// List recorded leases
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AdviseCmd {
    /// Export sanitized, content-free metadata with opaque candidate IDs
    Export,
    /// Deterministically validate an AI advisor JSON proposal against a fresh plan
    Validate { proposal_file: PathBuf },
}

#[derive(Debug, Subcommand)]
enum HooksCmd {
    /// Check whether Claude Code / Codex hooks and helper scripts are installed (read-only)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print ready-to-enable Claude Code, shell/Codex, and CLAUDE.md/AGENTS.md hook snippets
    Print,
}

#[derive(Debug, Subcommand)]
enum WorktreesCmd {
    /// Classify every linked worktree (clean+pushed, clean local-only, active, dirty) and bloated .git dirs
    Audit {
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("wsgc error: {}", err);
            ExitCode::from(2)
        }
    }
}

fn dispatch(cli: Cli) -> wsgc::error::Result<ExitCode> {
    match cli.command {
        Commands::FsJournal {
            mount,
            output,
            max_events,
            flush_ms,
        } => {
            wsgc::fs::fanotify_daemon::run_fs_journal(&mount, &output, max_events, flush_ms)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Lease { action } => handle_lease(&cli.config, action),
        Commands::Keep {
            path,
            reason,
            expires,
            remove,
            list,
            json,
        } => handle_keep(&cli.config, path, reason, expires, remove, list, json),
        Commands::HookCheck { cwd, json } => {
            let sd = resolve_state_dir(&cli.config, None);
            let matches = provenance::hook_check(&sd, &cwd);
            if json {
                println!("{}", serde_json::to_string_pretty(&matches)?);
            } else {
                for n in matches {
                    println!("{}", n.message);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        other => {
            let show_timings = should_print_timings(cli.timings);
            let policy = Policy::load(&cli.config)?;
            match other {
                Commands::Scan { profile, json } | Commands::Plan { profile, json } => {
                    let sp = parse_profile(&profile);
                    let (plan, timings) = planner::build_plan_with_profile_and_timings(&policy, sp)?;
                    if show_timings {
                        eprint!("{}", timings.render_stderr());
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&plan)?);
                    } else {
                        print!("{}", explain::render_plan_summary(&plan));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Radar { json } => {
                    let (plan, timings) =
                        planner::build_plan_with_profile_and_timings(&policy, ScanProfile::Full)?;
                    if show_timings {
                        eprint!("{}", timings.render_stderr());
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&plan.radar)?);
                    } else {
                        print!("{}", explain::render_radar_summary(&plan.radar));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Triage {
                    min_gib,
                    limit,
                    interactive,
                    json,
                } => {
                    let (plan, timings) =
                        planner::build_plan_with_profile_and_timings(&policy, ScanProfile::Full)?;
                    if show_timings {
                        eprint!("{}", timings.render_stderr());
                    }
                    let min_bytes = min_gib.saturating_mul(1024 * 1024 * 1024);
                    let report = triage::build_triage_report(&plan, min_bytes);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        print!("{}", triage::render_triage_summary(&report, Some(limit)));
                        if interactive {
                            let pinned = triage::run_interactive_triage(&policy, &report, limit)?;
                            println!(
                                "\nInteractive triage complete: pinned {} path(s).",
                                pinned
                            );
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Provenance {
                    origin,
                    limit,
                    json,
                } => {
                    let filter = match origin.to_ascii_lowercase().as_str() {
                        "ai" | "ai_agent" => Some(provenance::ArtifactOrigin::AiAgent),
                        "human" | "human_or_unknown" => {
                            Some(provenance::ArtifactOrigin::HumanOrUnknown)
                        }
                        _ => None,
                    };
                    let mut recs = provenance::list_records(&policy.state_dir, filter)?;
                    if let Some(n) = limit {
                        recs.truncate(n);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&recs)?);
                    } else if recs.is_empty() {
                        println!("No provenance records yet in {}. Run `wsgc scan` or `wsgc run` first.", policy.state_dir.display());
                    } else {
                        for r in recs {
                            println!(
                                "{:>10}  {:>+10}  {:16}  {:14}  {}{}",
                                explain::format_bytes(r.latest_bytes),
                                if r.delta_bytes >= 0 {
                                    format!("+{}", explain::format_bytes(r.delta_bytes as u64))
                                } else {
                                    format!("-{}", explain::format_bytes((-r.delta_bytes) as u64))
                                },
                                r.origin.as_str(),
                                r.agent.as_deref().unwrap_or("-"),
                                r.path.display(),
                                if r.agent_tagged_disposable {
                                    " [self-tagged]"
                                } else if r.settled_thread {
                                    " [settled-thread]"
                                } else {
                                    ""
                                }
                            );
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Hooks { action } => match action {
                    HooksCmd::Status { json } => {
                        let st = provenance::inspect_hooks_status(&policy);
                        if json {
                            println!("{}", serde_json::to_string_pretty(&st)?);
                        } else {
                            println!("wsgc agent hooks status (read-only):");
                            println!("  nudge_mode:           {}", st.nudge_mode);
                            println!("  active_nudges:        {}", st.active_nudges_count);
                            println!(
                                "  helper_script:        {} ({})",
                                st.helper_script_path.display(),
                                if st.helper_script_present { "installed" } else { "not installed" }
                            );
                            println!(
                                "  claude_code hook:     {} ({})",
                                if st.claude_hook_wired { "ENABLED" } else { "disabled (not wired)" },
                                st.claude_settings_path.display()
                            );
                            println!(
                                "  codex hook:           {} ({})",
                                if st.codex_hook_wired { "ENABLED" } else { "disabled (not wired)" },
                                st.codex_config_path.display()
                            );
                        }
                        Ok(ExitCode::SUCCESS)
                    }
                    HooksCmd::Print => {
                        let bin = std::env::current_exe()
                            .unwrap_or_else(|_| PathBuf::from("wsgc"));
                        print!("{}", provenance::render_hooks_snippets(&cli.config, &bin));
                        Ok(ExitCode::SUCCESS)
                    }
                },
                Commands::WatchWriters {
                    respect_timing_lease,
                    ignore_timing_lease,
                    json,
                } => {
                    if respect_timing_lease
                        && !ignore_timing_lease
                        && let Some(reason) = check_local_timing_lease(&policy)
                    {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "skipped": true,
                                    "timing_lease_veto": reason,
                                    "live_writers": [],
                                    "nudges": [],
                                }))?
                            );
                        } else {
                            println!("Skipping wsgc watch-writers: {}", reason);
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    let rep = provenance::watch_live_writers(&policy)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        let eta = rep
                            .projected_hours_to_full
                            .map(|h| format!("{:.1}h to full at {}/h", h, explain::format_bytes(rep.volume_burn_bytes_per_hour as u64)))
                            .unwrap_or_else(|| "steady".into());
                        println!(
                            "wsgc watch-writers on {} (free={}, burn={})",
                            rep.host,
                            explain::format_bytes(rep.min_free_bytes),
                            eta
                        );
                        if rep.live_writers.is_empty() {
                            println!("  No runaway live disk writers detected above threshold.");
                        } else {
                            for lw in &rep.live_writers {
                                println!(
                                    "  +{:>9} ({}/h)  agent={:<15}  thread={}  chain=[{}]  {}",
                                    explain::format_bytes(lw.delta_write_bytes),
                                    explain::format_bytes(lw.write_bytes_per_hour as u64),
                                    lw.agent,
                                    lw.thread_id.as_deref().unwrap_or("-"),
                                    lw.ancestor_chain.join("<-"),
                                    lw.target_path.display()
                                );
                            }
                        }
                        if !rep.nudges.is_empty() {
                            println!("  Evaluated Nudges ({}):", rep.nudges.len());
                            for n in &rep.nudges {
                                println!("    [{}|{}] {}", n.status, n.urgency, n.message);
                            }
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Worktrees { action } => match action {
                    WorktreesCmd::Audit { json } => {
                        let rep = reclaim::worktrees::audit_worktrees(&policy)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&rep)?);
                        } else {
                            print!("{}", reclaim::worktrees::render_worktrees_audit(&rep));
                        }
                        Ok(ExitCode::SUCCESS)
                    }
                },
                Commands::CompressCold {
                    min_idle_days,
                    min_size_gib,
                    max_dirs,
                    apply,
                    json,
                } => {
                    let plan = planner::build_plan(&policy)?;
                    let planned = reclaim::compress::plan_cold_compression(
                        &policy,
                        &plan,
                        min_idle_days,
                        min_size_gib,
                    );
                    let final_rep = if apply {
                        reclaim::compress::apply_cold_compression(&policy, &planned, max_dirs)?
                    } else {
                        planned
                    };
                    if json {
                        println!("{}", serde_json::to_string_pretty(&final_rep)?);
                    } else {
                        print!("{}", reclaim::compress::render_cold_compression(&final_rep));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::PruneTmpInodes {
                    dir,
                    idle_hours,
                    max_entry_kib,
                    max_delete,
                    apply,
                    json,
                } => {
                    let target = dir.unwrap_or_else(|| {
                        std::env::var("TMPDIR")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("/tmp"))
                    });
                    let proc_snap = ProcessSnapshot::capture();
                    let rep = reclaim::inode_prune::prune_stale_tmp_entries(
                        &target,
                        idle_hours,
                        max_entry_kib.saturating_mul(1024),
                        max_delete,
                        !apply,
                        &proc_snap,
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        print!("{}", reclaim::inode_prune::render_inode_prune(&rep));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::SelfTag {
                    path,
                    reason,
                    write_cachedir_tag,
                } => {
                    let tagged = provenance::self_tag_disposable(
                        &policy,
                        &path,
                        &reason,
                        write_cachedir_tag,
                    )?;
                    println!(
                        "Tagged {} as disposable (cachedir_tag={}, reason={:?}).",
                        tagged.display(),
                        write_cachedir_tag,
                        reason
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Explain { candidate_id, json } => {
                    let plan = planner::build_plan(&policy)?;
                    if let Some(cand) = plan.candidates.iter().find(|c| c.id == candidate_id) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(cand)?);
                        } else {
                            print!("{}", explain::render_candidate_explanation(cand));
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    if let Some(item) = plan
                        .collectors
                        .iter()
                        .flat_map(|col| col.items.iter())
                        .find(|i| i.id == candidate_id)
                    {
                        if json {
                            println!("{}", serde_json::to_string_pretty(item)?);
                        } else {
                            print!("{}", explain::render_collector_item_explanation(item));
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    if let Some(entry) = plan.radar.entries.iter().find(|e| e.id == candidate_id) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(entry)?);
                        } else {
                            print!("{}", explain::render_radar_entry_explanation(entry));
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    eprintln!("candidate '{}' not found in current scan", candidate_id);
                    Ok(ExitCode::from(1))
                }
                Commands::Run {
                    profile,
                    prometheus_out,
                    respect_timing_lease,
                    ignore_timing_lease,
                    json,
                } => {
                    if respect_timing_lease
                        && !ignore_timing_lease
                        && let Some(reason) = check_local_timing_lease(&policy)
                    {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "skipped": true,
                                    "timing_lease_veto": reason,
                                }))?
                            );
                        } else {
                            println!("Skipping wsgc run: {}", reason);
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    let sp = parse_profile(&profile);
                    let (plan, timings) = planner::build_plan_with_profile_and_timings(&policy, sp)?;
                    if show_timings {
                        eprint!("{}", timings.render_stderr());
                    }
                    let report = executor::apply_plan(&policy, &plan)?;
                    if let Some(ref prom_path) = prometheus_out {
                        telemetry::write_prometheus_atomic(&policy, &plan, prom_path)?;
                    }
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "plan": plan,
                                "apply": report,
                            }))?
                        );
                    } else {
                        print!("{}", explain::render_plan_summary(&plan));
                        println!(
                            "\nApply summary (mode={:?}): applied={}, quarantined={}, deleted={}, purged_expired={} ({}), skipped={}, race_aborted={}",
                            report.mode,
                            report.applied_count,
                            explain::format_bytes(report.quarantined_bytes),
                            explain::format_bytes(report.deleted_bytes),
                            report.purged_quarantine_count,
                            explain::format_bytes(report.purged_quarantine_bytes),
                            report.skipped_count,
                            report.race_aborted_count,
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Quarantine { action } => match action {
                    QuarantineCmd::List { json } => {
                        let items = executor::list_quarantine(&policy)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&items)?);
                        } else if items.is_empty() {
                            println!("Quarantine is empty.");
                        } else {
                            for m in items {
                                println!(
                                    "{}  {:>10}  purge_after={}  {}",
                                    m.quarantine_id,
                                    explain::format_bytes(m.size_bytes),
                                    m.purge_after,
                                    m.original_path.display()
                                );
                            }
                        }
                        Ok(ExitCode::SUCCESS)
                    }
                    QuarantineCmd::PurgeExpired => {
                        let (count, bytes) = executor::purge_expired_quarantine(&policy)?;
                        println!(
                            "Purged {} expired quarantine item(s) ({}).",
                            count,
                            explain::format_bytes(bytes)
                        );
                        Ok(ExitCode::SUCCESS)
                    }
                },
                Commands::Restore { quarantine_id } => {
                    let restored = executor::restore_quarantine(&policy, &quarantine_id)?;
                    println!("Restored {} to {}", quarantine_id, restored.display());
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Advise { action } => match action {
                    AdviseCmd::Export => {
                        let plan = planner::build_plan(&policy)?;
                        let exported = advise::export_sanitized(&plan);
                        println!("{}", serde_json::to_string_pretty(&exported)?);
                        Ok(ExitCode::SUCCESS)
                    }
                    AdviseCmd::Validate { proposal_file } => {
                        let plan = planner::build_plan(&policy)?;
                        let raw = std::fs::read_to_string(&proposal_file).map_err(|source| {
                            wsgc::error::WsgcError::Io {
                                path: proposal_file,
                                source,
                            }
                        })?;
                        let validated = advise::validate_proposal(&plan, &raw)?;
                        println!("{}", serde_json::to_string_pretty(&validated)?);
                        Ok(ExitCode::SUCCESS)
                    }
                },
                Commands::Metrics { output } => {
                    let plan = planner::build_plan(&policy)?;
                    if let Some(out_path) = output {
                        telemetry::write_prometheus_atomic(&policy, &plan, &out_path)?;
                    } else {
                        print!("{}", telemetry::render_prometheus(&policy, &plan));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Commands::Lease { .. }
                | Commands::Keep { .. }
                | Commands::HookCheck { .. }
                | Commands::FsJournal { .. } => unreachable!(),
            }
        }
    }
}

fn should_print_timings(cli_flag: bool) -> bool {
    if cli_flag {
        return true;
    }
    match std::env::var("WSGC_TIMINGS") {
        Ok(val) => matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

fn check_local_timing_lease(policy: &Policy) -> Option<String> {
    if policy.external_queues.is_empty() {
        return None;
    }
    let queues: Vec<_> = policy.external_queues.values().cloned().collect();
    ExternalQueuesSnapshot::has_local_active_timing_lease(&queues)
}

fn parse_profile(raw: &str) -> ScanProfile {
    match raw.to_ascii_lowercase().as_str() {
        "fast" => ScanProfile::Fast,
        _ => ScanProfile::Full,
    }
}

fn resolve_state_dir(config: &Path, override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(d) = override_dir {
        return wsgc::config::expand_tilde(&d);
    }
    if let Ok(p) = Policy::load(config) {
        return p.state_dir;
    }
    wsgc::config::expand_tilde(&PathBuf::from("~/.local/state/wsgc"))
}

fn handle_lease(config: &Path, action: LeaseCmd) -> wsgc::error::Result<ExitCode> {
    match action {
        LeaseCmd::Run {
            state_dir,
            dir,
            owner,
            ttl_seconds,
            collected_on_success,
            command,
        } => {
            let sd = resolve_state_dir(config, state_dir);
            let code = lease::run_with_lease(
                &sd,
                &dir,
                &owner,
                ttl_seconds,
                collected_on_success,
                &command,
            )?;
            Ok(ExitCode::from((code & 0xff) as u8))
        }
        LeaseCmd::Hold {
            state_dir,
            dir,
            owner,
            ttl_seconds,
        } => {
            let sd = resolve_state_dir(config, state_dir);
            let rec = lease::create_hold_lease(&sd, &dir, &owner, ttl_seconds, None)?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
            Ok(ExitCode::SUCCESS)
        }
        LeaseCmd::Done {
            state_dir,
            dir,
            collected,
        } => {
            let sd = resolve_state_dir(config, state_dir);
            let n = lease::mark_lease_done(&sd, &dir, collected)?;
            println!("Marked {} lease(s) done (collected={}).", n, collected);
            Ok(ExitCode::SUCCESS)
        }
        LeaseCmd::List { state_dir, json } => {
            let sd = resolve_state_dir(config, state_dir);
            let store = lease::LeaseStore::load(&sd);
            if json {
                println!("{}", serde_json::to_string_pretty(&store.leases)?);
            } else if store.leases.is_empty() {
                println!("No leases recorded in {}", store.dir.display());
            } else {
                for l in store.leases {
                    println!(
                        "{}  owner={}  done={}  collected={}  expires={}  {}",
                        l.id,
                        l.owner,
                        l.done,
                        l.collected,
                        l.expires_at,
                        l.path.display()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn handle_keep(
    config: &Path,
    path: Option<PathBuf>,
    reason: Option<String>,
    expires: Option<String>,
    remove: bool,
    list: bool,
    json: bool,
) -> wsgc::error::Result<ExitCode> {
    if list && remove {
        return Err(wsgc::error::WsgcError::Config(
            "cannot combine --list and --remove".into(),
        ));
    }

    let now = chrono::Utc::now();

    if list {
        let roots: Vec<PathBuf> = if let Some(p) = path {
            vec![wsgc::config::expand_tilde(&p)]
        } else {
            let policy = Policy::load(config)?;
            policy.roots.values().map(|r| r.path.clone()).collect()
        };
        let pins = keep_marker::list_keep_markers(&roots, now);
        if json {
            println!("{}", serde_json::to_string_pretty(&pins)?);
        } else if pins.is_empty() {
            println!("No active {} markers found.", keep_marker::KEEP_MARKER_FILENAME);
        } else {
            for pin in &pins {
                let exp = if pin.malformed_expires {
                    "malformed-expires".to_string()
                } else if let Some(dt) = pin.expires_at {
                    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                } else {
                    "permanent".to_string()
                };
                let reason_part = pin
                    .reason
                    .as_deref()
                    .map(|r| format!("  reason={:?}", r))
                    .unwrap_or_default();
                let sym_part = if pin.symlinked { "  [symlinked]" } else { "" };
                println!(
                    "{}  expires={}{}{}",
                    pin.dir.display(),
                    exp,
                    reason_part,
                    sym_part
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let Some(raw_path) = path else {
        return Err(wsgc::error::WsgcError::Config(
            "target directory <PATH> is required unless --list is specified".into(),
        ));
    };
    let target = wsgc::config::expand_tilde(&raw_path);

    if remove {
        let removed = keep_marker::remove_keep_marker(&target)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "action": "remove",
                    "dir": target,
                    "marker_path": target.join(keep_marker::KEEP_MARKER_FILENAME),
                    "removed": removed,
                }))?
            );
        } else if removed {
            println!(
                "Removed {}",
                target.join(keep_marker::KEEP_MARKER_FILENAME).display()
            );
        } else {
            println!(
                "No {} found in {}",
                keep_marker::KEEP_MARKER_FILENAME,
                target.display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    let pin =
        keep_marker::create_keep_marker(&target, reason.as_deref(), expires.as_deref(), now)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&pin)?);
    } else {
        println!(
            "Created {} ({})",
            pin.marker_path.display(),
            keep_marker::format_keep_pin_reason(&pin)
        );
    }
    Ok(ExitCode::SUCCESS)
}

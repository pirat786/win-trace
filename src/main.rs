mod advisor;
mod aggregator;
mod autostart;
mod db;
mod etw;
mod menu;
mod model;
mod perfetto;
mod report;
mod sampler;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use crossbeam_channel::{bounded, RecvTimeoutError};

use crate::aggregator::{basename, Aggregator, AggregatorConfig};
use crate::db::{default_db_path, TraceDb};
use crate::etw::{is_elevated, EtwSession};
use crate::model::{RawKernelEvent, TopSort};
use crate::perfetto::build_perfetto_json;
use crate::sampler::ProcessSampler;

static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn shared_stop_flag() -> Result<Arc<AtomicBool>> {
    if let Some(flag) = STOP_FLAG.get() {
        flag.store(false, Ordering::SeqCst);
        return Ok(Arc::clone(flag));
    }

    let flag = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&flag);
    ctrlc::set_handler(move || {
        handler_flag.store(true, Ordering::SeqCst);
    })
    .context("failed to register Ctrl+C handler")?;

    let _ = STOP_FLAG.set(Arc::clone(&flag));
    Ok(flag)
}

#[derive(Parser)]
#[command(
    name = "win-trace",
    version,
    about = "Kernel-level Windows ETW profiler, 24/7 background daemon, and SQLite analyzer"
)]
struct Cli {
    /// Path to SQLite database (defaults to %LOCALAPPDATA%\\win-trace\\trace.db)
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run 24/7 background kernel ETW collector + Flight Recorder (requires Administrator)
    Daemon {
        /// Flush interval to SQLite in seconds
        #[arg(long, default_value_t = 10)]
        flush_sec: u64,
        /// Trigger slow_launch spike above this startup burst (ms)
        #[arg(long, default_value_t = 500)]
        slow_launch_ms: u64,
        /// Trigger slow_io spike above this single file/disk operation latency (ms)
        #[arg(long, default_value_t = 100)]
        slow_io_ms: u64,
        /// Delete stored rows older than N days at startup
        #[arg(long, default_value_t = 14)]
        retention_days: u32,
        /// Maximum SQLite database size in GB (oldest rows pruned when exceeded; 0 = unlimited)
        #[arg(long, default_value_t = 20)]
        max_db_gb: u64,
        /// Optional tag attached to captured launches
        #[arg(long)]
        tag: Option<String>,
        /// Stop automatically after N seconds (optional)
        #[arg(long)]
        duration_sec: Option<u64>,
    },
    /// Trace a specific executable launch or running process (requires Administrator)
    Trace {
        /// Executable name or path (e.g. explorer.exe or C:\\Windows\\notepad.exe)
        target: String,
        /// Spawn the target immediately instead of waiting for manual launch
        #[arg(long)]
        launch: bool,
        /// Also attach to already-running instances of the target via ETW rundown
        #[arg(long)]
        include_existing: bool,
        /// Arguments passed to the target when --launch is set
        #[arg(long, num_args = 0..)]
        args: Vec<String>,
        /// How many seconds to collect events
        #[arg(long, default_value_t = 8)]
        duration_sec: u64,
        /// Optional A/B tag stored in SQLite (used by `win-trace diff`)
        #[arg(long)]
        tag: Option<String>,
    },
    /// Show summary of slowest launches, top I/O consumers, and captured spikes
    Report {
        /// Lookback window in hours
        #[arg(long, default_value_t = 24)]
        hours: u32,
        /// Maximum rows per section
        #[arg(long, default_value_t = 15)]
        limit: usize,
    },
    /// Show top processes by I/O wait, bytes transferred, I/O ops, or launch count
    Top {
        /// Lookback window in hours
        #[arg(long, default_value_t = 24)]
        hours: u32,
        /// Sort column
        #[arg(long, value_enum, default_value_t = SortArg::IoWait)]
        sort: SortArg,
        /// Maximum rows
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// List captured Flight Recorder latency spikes
    Spikes {
        /// Lookback window in hours
        #[arg(long, default_value_t = 24)]
        hours: u32,
        /// Maximum rows
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Compare average startup and I/O wait between two `--tag` sessions
    Diff {
        tag_a: String,
        tag_b: String,
    },
    /// Export a captured spike snapshot to Chrome Trace / Perfetto JSON (ui.perfetto.dev)
    Export {
        /// Spike ID from `win-trace spikes`
        spike_id: i64,
        /// Output JSON file path
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Install Windows Task Scheduler logon task with highest privileges
    InstallTask,
    /// Remove the Windows Task Scheduler logon task
    UninstallTask,
    /// Checkpoint WAL and VACUUM the SQLite database to reclaim disk space
    Compact,
    /// Analyze collected telemetry and print actionable optimization advice
    Advise {
        /// Lookback window in hours
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum SortArg {
    IoWait,
    Bytes,
    Ops,
    Launches,
    RegOps,
    Network,
    Cpu,
    Ram,
    Handles,
    HardFaults,
    Dns,
    Gpu,
    Vram,
}

impl From<SortArg> for TopSort {
    fn from(value: SortArg) -> Self {
        match value {
            SortArg::IoWait => TopSort::IoWait,
            SortArg::Bytes => TopSort::Bytes,
            SortArg::Ops => TopSort::Ops,
            SortArg::Launches => TopSort::Launches,
            SortArg::RegOps => TopSort::RegOps,
            SortArg::Network => TopSort::Network,
            SortArg::Cpu => TopSort::Cpu,
            SortArg::Ram => TopSort::Ram,
            SortArg::Handles => TopSort::Handles,
            SortArg::HardFaults => TopSort::HardFaults,
            SortArg::Dns => TopSort::Dns,
            SortArg::Gpu => TopSort::Gpu,
            SortArg::Vram => TopSort::Vram,
        }
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let db_path = cli.db.unwrap_or_else(default_db_path);

    let Some(command) = cli.command else {
        return menu::run_interactive_menu(&db_path);
    };

    match command {
        Commands::Daemon {
            flush_sec,
            slow_launch_ms,
            slow_io_ms,
            retention_days,
            max_db_gb,
            tag,
            duration_sec,
        } => cmd_daemon(
            &db_path,
            flush_sec,
            slow_launch_ms,
            slow_io_ms,
            retention_days,
            max_db_gb,
            tag,
            duration_sec,
        ),
        Commands::Trace {
            target,
            launch,
            include_existing,
            args,
            duration_sec,
            tag,
        } => cmd_trace(
            &db_path,
            &target,
            launch,
            include_existing,
            &args,
            duration_sec,
            tag,
        ),
        Commands::Report { hours, limit } => {
            let db = TraceDb::open(&db_path)?;
            let since_ms = Utc::now().timestamp_millis() - (hours as i64) * 3_600_000;
            let since_hour = since_ms / 3_600_000;
            let overview = db.db_overview(since_ms)?;
            let launches = db.query_slowest_launches(since_ms, limit)?;
            let top = db.query_top_processes(since_hour, TopSort::IoWait, limit)?;
            let spikes = db.query_spikes(since_ms, limit)?;
            let drivers = db.query_top_drivers(since_hour, limit)?;
            let tasks = db.query_scheduled_tasks(since_hour, limit)?;
            report::print_report(&overview, hours, &launches, &top, &spikes, &drivers, &tasks);
            Ok(())
        }
        Commands::Top { hours, sort, limit } => {
            let db = TraceDb::open(&db_path)?;
            let since_hour = (Utc::now().timestamp_millis() / 3_600_000) - hours as i64;
            let rows = db.query_top_processes(since_hour, sort.into(), limit)?;
            report::print_top(&rows, hours);
            Ok(())
        }
        Commands::Spikes { hours, limit } => {
            let db = TraceDb::open(&db_path)?;
            let since_ms = Utc::now().timestamp_millis() - (hours as i64) * 3_600_000;
            let spikes = db.query_spikes(since_ms, limit)?;
            report::print_spikes(&spikes);
            Ok(())
        }
        Commands::Diff { tag_a, tag_b } => {
            let db = TraceDb::open(&db_path)?;
            let rows = db.query_diff(&tag_a, &tag_b)?;
            report::print_diff(&tag_a, &tag_b, &rows);
            Ok(())
        }
        Commands::Export { spike_id, out } => {
            let db = TraceDb::open(&db_path)?;
            let spike = db
                .get_spike_by_id(spike_id)?
                .with_context(|| format!("spike id {spike_id} not found"))?;
            let json = build_perfetto_json(&spike)?;
            fs::write(&out, json)
                .with_context(|| format!("failed to write {}", out.display()))?;
            println!(
                "Exported spike #{spike_id} ({}) to {}. Open at https://ui.perfetto.dev",
                spike.process_name,
                out.display()
            );
            Ok(())
        }
        Commands::InstallTask => autostart::install_task(Some(&db_path)),
        Commands::UninstallTask => autostart::uninstall_task(),
        Commands::Compact => {
            let db = TraceDb::open(&db_path)?;
            let (before, after) = db.compact_db()?;
            println!(
                "Compacted {}: {} -> {}",
                db.path().display(),
                report::format_bytes(before),
                report::format_bytes(after)
            );
            Ok(())
        }
        Commands::Advise { hours } => {
            let db = TraceDb::open(&db_path)?;
            let items = advisor::analyze(&db, hours)?;
            advisor::print_advice(&items, hours);
            Ok(())
        }
    }
}

fn require_elevation(cmd_name: &str) -> Result<()> {
    if is_elevated() {
        return Ok(());
    }
    bail!(
        "'{cmd_name}' requires Administrator privileges to read Windows kernel ETW events.\n\
         Run this terminal as Administrator (or use `win-trace install-task` from an elevated prompt)."
    );
}

pub(crate) fn cmd_daemon(
    db_path: &Path,
    flush_sec: u64,
    slow_launch_ms: u64,
    slow_io_ms: u64,
    retention_days: u32,
    max_db_gb: u64,
    tag: Option<String>,
    duration_sec: Option<u64>,
) -> Result<()> {
    require_elevation("daemon")?;

    let mut db = TraceDb::open(db_path)?;
    let pruned = db.prune_older_than(retention_days)?;
    if pruned > 0 {
        println!("Pruned {pruned} rows older than {retention_days} days.");
    }
    let max_db_bytes = max_db_gb.saturating_mul(1_073_741_824);
    let capped = db.enforce_size_limit(max_db_bytes)?;
    if capped > 0 {
        println!("Pruned {capped} oldest rows to enforce {max_db_gb} GB DB cap.");
    }

    let stop_flag = shared_stop_flag()?;

    let (tx, rx) = bounded::<RawKernelEvent>(65_536);
    let mut etw = EtwSession::start(tx)?;
    let mut agg = Aggregator::new(AggregatorConfig {
        slow_launch_ms,
        slow_io_ms,
        session_tag: tag,
        ..Default::default()
    });

    if let Some(secs) = duration_sec {
        println!(
            "win-trace daemon started for {}s (DB: {}, flush every {}s). Press Ctrl+C to stop early.",
            secs,
            db.path().display(),
            flush_sec
        );
    } else {
        println!(
            "win-trace daemon started (DB: {}, flush every {}s). Press Ctrl+C to stop.",
            db.path().display(),
            flush_sec
        );
    }

    let start_instant = Instant::now();
    let max_duration = duration_sec.map(Duration::from_secs);
    let flush_interval = Duration::from_secs(flush_sec.max(1));
    let sample_interval = Duration::from_secs(5);
    let cap_check_interval = Duration::from_secs(60);
    let mut last_flush = Instant::now();
    let mut last_sample = Instant::now() - sample_interval;
    let mut last_cap_check = Instant::now();
    let mut sampler = ProcessSampler::new();

    while !stop_flag.load(Ordering::SeqCst) {
        if let Some(limit) = max_duration {
            if start_instant.elapsed() >= limit {
                break;
            }
        }
        if etw.is_finished() {
            break;
        }

        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(ev) => {
                agg.ingest(ev);
                // Drain queued events quickly without sleeping between them.
                while let Ok(more) = rx.try_recv() {
                    agg.ingest(more);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if last_sample.elapsed() >= sample_interval {
            let now_us = Utc::now().timestamp_micros();
            for sample_ev in sampler.sample_all(now_us) {
                agg.ingest(sample_ev);
            }
            last_sample = Instant::now();
        }

        if last_flush.elapsed() >= flush_interval {
            let now_ms = Utc::now().timestamp_millis();
            let batch = agg.drain_ready(now_ms, false);
            if !batch.is_empty() {
                db.flush_batch(
                    &batch.launches,
                    &batch.hourly,
                    &batch.spikes,
                    &batch.drivers,
                    &batch.tasks,
                )?;
            }
            last_flush = Instant::now();
        }

        if last_cap_check.elapsed() >= cap_check_interval {
            let _ = db.enforce_size_limit(max_db_bytes);
            last_cap_check = Instant::now();
        }
    }

    println!("Stopping ETW session and flushing final batch...");
    etw.stop();
    while let Ok(ev) = rx.try_recv() {
        agg.ingest(ev);
    }
    let final_batch = agg.drain_ready(Utc::now().timestamp_millis(), true);
    db.flush_batch(
        &final_batch.launches,
        &final_batch.hourly,
        &final_batch.spikes,
        &final_batch.drivers,
        &final_batch.tasks,
    )?;
    println!(
        "Daemon stopped cleanly (raw: {}, parsed: {}, dropped: {}).",
        etw.raw_events(),
        etw.parsed_events(),
        etw.dropped_events()
    );
    Ok(())
}

pub(crate) fn cmd_trace(
    db_path: &Path,
    target: &str,
    launch: bool,
    include_existing: bool,
    args: &[String],
    duration_sec: u64,
    tag: Option<String>,
) -> Result<()> {
    require_elevation("trace")?;

    let mut db = TraceDb::open(db_path)?;
    let target_base = basename(target).to_ascii_lowercase();
    let (tx, rx) = bounded::<RawKernelEvent>(65_536);
    let mut etw = EtwSession::start(tx)?;
    std::thread::sleep(Duration::from_millis(150));
    let mut agg = Aggregator::new(AggregatorConfig {
        startup_window_ms: duration_sec.saturating_mul(1_000).max(1_000),
        session_tag: tag,
        ..Default::default()
    });

    let mut watched_pids: HashSet<u32> = HashSet::new();
    let mut spawned_child = None;

    if launch {
        let child = Command::new(target)
            .args(args)
            .spawn()
            .with_context(|| format!("failed to launch '{target}'"))?;
        watched_pids.insert(child.id());
        spawned_child = Some(child);
        println!("Launched '{target}' (PID {}), tracing for {duration_sec}s...", watched_pids.iter().next().copied().unwrap_or(0));
    } else {
        println!("Waiting for '{target_base}' events for {duration_sec}s...");
    }

    let deadline = Instant::now() + Duration::from_secs(duration_sec.max(1));
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = remaining.min(Duration::from_millis(100));
        match rx.recv_timeout(wait) {
            Ok(ev) => {
                ingest_filtered(&mut agg, &target_base, &mut watched_pids, include_existing, ev)
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        while let Ok(ev) = rx.try_recv() {
            ingest_filtered(&mut agg, &target_base, &mut watched_pids, include_existing, ev);
        }
    }

    etw.stop();
    while let Ok(ev) = rx.try_recv() {
        ingest_filtered(&mut agg, &target_base, &mut watched_pids, include_existing, ev);
    }

    if let Some(mut child) = spawned_child {
        let _ = child.try_wait();
    }

    let batch = agg.drain_ready(Utc::now().timestamp_millis(), true);
    db.flush_batch(
        &batch.launches,
        &batch.hourly,
        &batch.spikes,
        &batch.drivers,
        &batch.tasks,
    )?;

    println!(
        "Captured {} kernel events ({} parsed, {} dropped).",
        etw.raw_events(),
        etw.parsed_events(),
        etw.dropped_events()
    );

    if batch.launches.is_empty() {
        println!(
            "No ProcessStart events captured for '{target_base}' (if already running, try `--launch`)."
        );
    } else {
        for l in &batch.launches {
            report::print_single_launch(l);
            println!();
        }
    }
    Ok(())
}

fn ingest_filtered(
    agg: &mut Aggregator,
    target_base_lower: &str,
    watched_pids: &mut HashSet<u32>,
    include_existing: bool,
    ev: RawKernelEvent,
) {
    match &ev {
        RawKernelEvent::ProcessRundown { pid, image_name } => {
            let name_match = basename(image_name).to_ascii_lowercase() == target_base_lower;
            if include_existing && name_match {
                watched_pids.insert(*pid);
                agg.track_existing_process(
                    *pid,
                    image_name,
                    Utc::now().timestamp_micros(),
                );
            }
            agg.ingest(ev);
            return;
        }
        _ => {}
    }

    let keep = match &ev {
        RawKernelEvent::ProcessStart {
            pid,
            parent_pid,
            image_name,
            ..
        } => {
            let name_match = basename(image_name).to_ascii_lowercase() == target_base_lower;
            let parent_match = watched_pids.contains(parent_pid);
            if name_match || parent_match {
                watched_pids.insert(*pid);
                true
            } else {
                false
            }
        }
        RawKernelEvent::ProcessRundown { .. } => false,
        RawKernelEvent::ProcessEnd { pid, .. }
        | RawKernelEvent::ImageLoad { pid, .. }
        | RawKernelEvent::FileIo { pid, .. }
        | RawKernelEvent::DiskIo { pid, .. }
        | RawKernelEvent::Registry { pid, .. }
        | RawKernelEvent::Network { pid, .. }
        | RawKernelEvent::HardPageFault { pid, .. }
        | RawKernelEvent::DnsQuery { pid, .. }
        | RawKernelEvent::ProcessSample { pid, .. }
        | RawKernelEvent::PowerWake { pid, .. } => watched_pids.contains(pid),
        RawKernelEvent::DriverLatency { .. } | RawKernelEvent::ScheduledTask { .. } => false,
    };

    if keep {
        agg.ingest(ev);
    }
}

use chrono::{DateTime, Local, TimeZone};

use crate::model::{
    DbOverview, DriverLatencyStat, HourlyProcessStat, LaunchSummary, ProcessDiffRow,
    ProcessInspect, ScheduledTaskStat, SpikeSnapshot, StartupItem, SystemEventRow,
    SystemHealthSample,
};

/// Formats a byte count into human-readable IEC-like units.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats milliseconds into ms or seconds for readable columns.
pub fn format_ms(ms: i64) -> String {
    if ms >= 10_000 {
        format!("{:.2} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn format_ts_ms(ts_ms: i64) -> String {
    match DateTime::from_timestamp_millis(ts_ms) {
        Some(utc) => utc.with_timezone(&Local).format("%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Prints the main telemetry overview: slowest launches, top I/O consumers, and recent spikes.
pub fn print_report(
    overview: &DbOverview,
    hours: u32,
    launches: &[LaunchSummary],
    top: &[HourlyProcessStat],
    spikes: &[SpikeSnapshot],
    drivers: &[DriverLatencyStat],
    tasks: &[ScheduledTaskStat],
    health: &[SystemHealthSample],
    events: &[SystemEventRow],
) {
    println!("=== win-trace report (last {hours}h) ===");
    println!(
        "Launches: {} | Spikes: {} | Processes: {} | DB size: {}",
        overview.total_launches,
        overview.total_spikes,
        overview.distinct_processes,
        format_bytes(overview.db_size_bytes)
    );
    println!();

    println!("--- Slowest Launches ---");
    if launches.is_empty() {
        println!("(no launches recorded in this window)");
    } else {
        println!(
            "{:<14} {:<20} {:>8} {:>5} {:>9} {:>9} {:>7} {:>6} {}",
            "Time", "Process", "Startup", "DLLs", "I/O Wait", "I/O", "Reg", "Denied", "Slowest DLL Gap"
        );
        for l in launches {
            let dll_info = match &l.slowest_dll {
                Some(d) => format!("{} ({})", truncate(d, 20), format_ms(l.slowest_dll_gap_ms)),
                None => "-".to_string(),
            };
            let io_total = format_bytes(l.io_read_bytes + l.io_write_bytes);
            println!(
                "{:<14} {:<20} {:>8} {:>5} {:>9} {:>9} {:>7} {:>6} {}",
                format_ts_ms(l.started_at_ms),
                truncate(&l.process_name, 20),
                format_ms(l.startup_window_ms),
                l.dll_count,
                format_ms(l.total_io_wait_ms),
                io_total,
                l.reg_ops,
                l.access_denied,
                dll_info
            );
        }
    }
    println!();

    print_top(top, hours);
    println!();
    print_spikes(spikes);
    if !drivers.is_empty() {
        println!();
        print_drivers(drivers, hours);
    }
    if !tasks.is_empty() {
        println!();
        print_tasks(tasks, hours);
    }
    if !health.is_empty() {
        println!();
        print_system_health(health);
    }
    if !events.is_empty() {
        println!();
        print_system_events(events);
    }
}

/// Prints the top processes aggregated from `hourly_stats`.
pub fn print_top(rows: &[HourlyProcessStat], hours: u32) {
    println!("--- Top Background / I/O Processes (last {hours}h) ---");
    if rows.is_empty() {
        println!("(no process telemetry recorded in this window)");
        return;
    }
    println!(
        "{:<26} {:>6} {:>8} {:>8} {:>8} {:>7} {:>7} {:>6} {:>7} {:>7} {:>6} {:>5} {:>5} {:>4}",
        "Process",
        "Launch",
        "Read",
        "Write",
        "I/O Wait",
        "CPU",
        "PeakRAM",
        "GPU%",
        "VRAM",
        "RegOps",
        "Net",
        "DNS",
        "Fault",
        "Fail"
    );
    for r in rows {
        let ram_str = if r.peak_ram_bytes > 0 {
            format_bytes(r.peak_ram_bytes)
        } else {
            "-".to_string()
        };
        let cpu_str = if r.cpu_ms > 0 {
            format_ms(r.cpu_ms as i64)
        } else {
            "-".to_string()
        };
        let gpu_str = if r.peak_gpu_pct_x10 > 0 {
            format!("{:.1}%", r.peak_gpu_pct_x10 as f64 / 10.0)
        } else {
            "-".to_string()
        };
        let vram_str = if r.peak_vram_bytes > 0 {
            format_bytes(r.peak_vram_bytes)
        } else {
            "-".to_string()
        };
        println!(
            "{:<26} {:>6} {:>8} {:>8} {:>8} {:>7} {:>7} {:>6} {:>7} {:>7} {:>6} {:>5} {:>5} {:>4}",
            truncate(&r.process_name, 26),
            r.launch_count,
            format_bytes(r.read_bytes),
            format_bytes(r.write_bytes),
            format_ms(r.io_wait_ms),
            cpu_str,
            ram_str,
            gpu_str,
            vram_str,
            r.reg_ops,
            format_bytes(r.net_bytes),
            r.dns_queries,
            r.hard_faults,
            r.crash_count
        );
    }
}

/// Prints top kernel drivers by DPC/ISR latency spikes (>= 500 us).
pub fn print_drivers(drivers: &[DriverLatencyStat], hours: u32) {
    println!("--- Kernel Driver Latency Spikes >= 0.5 ms (last {hours}h) ---");
    println!(
        "{:<24} {:<5} {:>8} {:>10} {:>11}",
        "Driver", "Kind", "Spikes", "MaxLat", "TotalLat"
    );
    for d in drivers {
        println!(
            "{:<24} {:<5} {:>8} {:>9.2}ms {:>10.1}ms",
            truncate(&d.driver_name, 24),
            truncate(&d.kind, 5),
            d.spike_count,
            d.max_us as f64 / 1000.0,
            d.total_us as f64 / 1000.0
        );
    }
}

/// Prints frequent Windows Task Scheduler activations in the reporting window.
pub fn print_tasks(tasks: &[ScheduledTaskStat], hours: u32) {
    println!("--- Scheduled Task Runs (last {hours}h) ---");
    println!(
        "{:<38} {:<26} {:>6} {:<14}",
        "Task", "Action", "Runs", "Last Run"
    );
    for t in tasks {
        println!(
            "{:<38} {:<26} {:>6} {:<14}",
            truncate(&t.task_name, 38),
            truncate(&t.action_name, 26),
            t.run_count,
            format_ts_ms(t.last_run_ms)
        );
    }
}

/// Prints captured Flight Recorder spike snapshots.
pub fn print_spikes(spikes: &[SpikeSnapshot]) {
    println!("--- Captured Latency Spikes (Flight Recorder) ---");
    if spikes.is_empty() {
        println!("(no spikes captured)");
        return;
    }
    println!(
        "{:>5} {:<14} {:<14} {:<20} {:>9} {}",
        "ID", "Detected", "Kind", "Process", "Severity", "Summary"
    );
    for s in spikes {
        println!(
            "{:>5} {:<14} {:<14} {:<20} {:>9} {}",
            s.id,
            format_ts_ms(s.detected_at_ms),
            truncate(&s.kind, 14),
            truncate(&s.process_name, 20),
            format_ms(s.severity_ms),
            s.summary
        );
    }
    println!("Tip: export any spike for Perfetto (ui.perfetto.dev): win-trace export <ID> -o spike.json");
}

/// Prints A/B startup comparison between two `session_tag` runs.
pub fn print_diff(tag_a: &str, tag_b: &str, rows: &[ProcessDiffRow]) {
    println!("=== win-trace diff: '{tag_a}' vs '{tag_b}' ===");
    if rows.is_empty() {
        println!("(no common processes found between tags '{tag_a}' and '{tag_b}')");
        return;
    }
    println!(
        "{:<24} {:>7} {:>10} {:>10} {:>10} {:>8} {:>11}",
        "Process", "N(A/B)", "Avg A", "Avg B", "Delta", "Change", "I/O Wait A->B"
    );
    for r in rows {
        let sign = if r.delta_ms >= 0.0 { "+" } else { "" };
        println!(
            "{:<24} {:>3}/{:<3} {:>8.1}ms {:>8.1}ms {:>+8.1}ms {:>+6.1}% {:>4.0}->{:<4.0}ms",
            truncate(&r.process_name, 24),
            r.count_a,
            r.count_b,
            r.avg_ms_a,
            r.avg_ms_b,
            r.delta_ms,
            r.delta_pct,
            r.io_wait_a,
            r.io_wait_b
        );
        let _ = sign;
    }
}

/// Prints detailed tree breakdown for a single traced launch (`win-trace trace`).
pub fn print_single_launch(l: &LaunchSummary) {
    let ts = Local
        .timestamp_millis_opt(l.started_at_ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| l.started_at_ms.to_string());

    let parent_desc = if l.parent_name.is_empty() {
        format!("parent {}", l.parent_pid)
    } else {
        format!("parent {} ({})", l.parent_name, l.parent_pid)
    };

    println!(
        "{} (PID {}, {parent_desc}) started at {} — startup burst: {}",
        l.process_name,
        l.pid,
        ts,
        format_ms(l.startup_window_ms)
    );
    if !l.command_line.is_empty() {
        println!("├─ Command line : {}", l.command_line);
    }
    println!("├─ DLLs loaded  : {}", l.dll_count);
    if let Some(dll) = &l.slowest_dll {
        println!(
            "├─ Slowest gap  : {} ({})",
            dll,
            format_ms(l.slowest_dll_gap_ms)
        );
    }
    println!(
        "├─ Disk/File IO : read {}, write {} ({} ops, wait {})",
        format_bytes(l.io_read_bytes),
        format_bytes(l.io_write_bytes),
        l.io_ops,
        format_ms(l.total_io_wait_ms)
    );
    if !l.top_files.is_empty() {
        println!("├─ Top files    : {}", l.top_files);
    }
    println!(
        "├─ Registry     : {} ops (access denied: {})",
        l.reg_ops, l.access_denied
    );
    if !l.top_reg_keys.is_empty() {
        println!("├─ Top reg keys : {}", l.top_reg_keys);
    }
    if l.net_bytes > 0 || !l.net_hosts.is_empty() {
        let hosts = if l.net_hosts.is_empty() {
            "-".to_string()
        } else {
            l.net_hosts.clone()
        };
        println!("├─ Network      : {} ({hosts})", format_bytes(l.net_bytes));
    } else {
        println!("├─ Network      : 0 B");
    }
    if l.dns_queries > 0 || !l.dns_domains.is_empty() {
        println!(
            "├─ DNS queries  : {} (max {}, domains: {})",
            l.dns_queries,
            format_ms(l.dns_max_ms),
            l.dns_domains
        );
    }
    if l.hard_faults > 0 {
        println!("├─ Hard faults  : {}", l.hard_faults);
    }
    if let Some(code) = l.exit_status {
        println!("├─ Exit code    : {code}");
    }
    if !l.child_procs.is_empty() {
        println!("├─ Spawned child: {}", l.child_procs);
    }
    println!("└─ Total IO wait: {}", format_ms(l.total_io_wait_ms));
}

/// Prints CPU clock performance and thermal zone summary.
pub fn print_system_health(health: &[SystemHealthSample]) {
    if health.is_empty() {
        return;
    }
    let min_perf = health.iter().map(|h| h.cpu_perf_pct_x10).min().unwrap_or(0);
    let max_perf = health.iter().map(|h| h.cpu_perf_pct_x10).max().unwrap_or(0);
    let avg_perf = (health.iter().map(|h| h.cpu_perf_pct_x10 as u64).sum::<u64>()
        / health.len() as u64) as u32;
    let max_temp = health.iter().map(|h| h.max_temp_c_x10).max().unwrap_or(0);
    println!("--- CPU Clock & Thermal Health ({} samples) ---", health.len());
    println!(
        "CPU Perf: min {:.1}%, avg {:.1}%, max {:.1}% | Max Thermal Zone: {:.1} C",
        min_perf as f64 / 10.0,
        avg_perf as f64 / 10.0,
        max_perf as f64 / 10.0,
        max_temp as f64 / 10.0
    );
}

/// Prints captured critical/error Windows Event Log records.
pub fn print_system_events(events: &[SystemEventRow]) {
    println!("--- Windows Event Log Errors ---");
    for e in events {
        println!(
            "{:<14} {:<11} {:<24} ID:{:<5} {}",
            format_ts_ms(e.ts_ms),
            truncate(&e.channel, 11),
            truncate(&e.provider, 24),
            e.event_id,
            truncate(&e.summary, 90)
        );
    }
}

/// Prints a deep per-process timeline and breakdown (`win-trace inspect`).
pub fn print_process_inspect(data: &ProcessInspect) {
    println!(
        "=== win-trace inspect: '{}' (last {}h) ===",
        data.process_name, data.hours
    );
    if data.hourly.is_empty() && data.recent_launches.is_empty() && data.recent_spikes.is_empty() {
        println!("(no recorded activity matching '{}')", data.process_name);
        return;
    }

    if !data.hourly.is_empty() {
        println!(
            "\n{:<22} {:<14} {:>6} {:>8} {:>8} {:>8} {:>7} {:>7} {:>8} {:>6}",
            "Process", "Hour", "Launch", "Read", "Write", "Wait", "CPU", "PeakRAM", "RegOps", "Fault"
        );
        for h in &data.hourly {
            println!(
                "{:<22} {:<14} {:>6} {:>8} {:>8} {:>8} {:>7} {:>7} {:>8} {:>6}",
                truncate(&h.process_name, 22),
                format_ts_ms(h.bucket_hour * 3_600_000),
                h.launch_count,
                format_bytes(h.read_bytes),
                format_bytes(h.write_bytes),
                format_ms(h.io_wait_ms),
                format_ms(h.cpu_ms as i64),
                format_bytes(h.peak_ram_bytes),
                h.reg_ops,
                h.hard_faults
            );
            if !h.top_reg_keys.is_empty() {
                println!("   Top reg  : {}", h.top_reg_keys);
            }
            if !h.top_files.is_empty() {
                println!("   Top files: {}", h.top_files);
            }
            if !h.dns_domains.is_empty() {
                println!("   DNS      : {}", h.dns_domains);
            }
        }
    }

    if !data.recent_launches.is_empty() {
        println!("\n--- Recent Launches ---");
        for l in &data.recent_launches {
            println!(
                "{} PID:{} startup={} DLLs={} IOwait={} reg={} | {}",
                format_ts_ms(l.started_at_ms),
                l.pid,
                format_ms(l.startup_window_ms),
                l.dll_count,
                format_ms(l.total_io_wait_ms),
                l.reg_ops,
                truncate(&l.command_line, 90)
            );
        }
    }

    if !data.recent_spikes.is_empty() {
        println!("\n--- Recent Spikes ---");
        for s in &data.recent_spikes {
            println!(
                "#{} {} [{}] {} — {}",
                s.id,
                format_ts_ms(s.detected_at_ms),
                s.kind,
                format_ms(s.severity_ms),
                s.summary
            );
        }
    }
}

/// Prints Windows autostart entries joined with observed telemetry cost (`win-trace startup-audit`).
pub fn print_startup_audit(items: &[StartupItem], hours: u32) {
    println!("=== win-trace startup-audit (telemetry cost last {hours}h) ===");
    if items.is_empty() {
        println!("(no startup entries found)");
        return;
    }
    println!(
        "{:<14} {:<26} {:<20} {:>6} {:>9} {:>9} {:>9}",
        "Source", "Name", "Exe", "Runs", "CPU", "Disk IO", "RegOps"
    );
    for it in items {
        println!(
            "{:<14} {:<26} {:<20} {:>6} {:>9} {:>9} {:>9}",
            truncate(&it.source, 14),
            truncate(&it.name, 26),
            truncate(&it.exe_name, 20),
            it.launch_count,
            format_ms(it.total_cpu_ms as i64),
            format_bytes(it.total_io_bytes),
            it.total_reg_ops
        );
    }
}

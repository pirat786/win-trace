use std::collections::{HashMap, HashSet, VecDeque};

use crate::model::{
    CompactEvent, DriverLatencyStat, FileIoOp, HourlyProcessStat, LaunchSummary, RawKernelEvent,
    ScheduledTaskStat, SpikeSnapshot, SystemHealthSample,
};

const SPIKE_COOLDOWN_MS: i64 = 15_000;
const MAX_SPIKE_EVENTS: usize = 500;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

/// Tuning knobs for in-memory aggregation and Flight Recorder spike capture.
#[derive(Debug, Clone)]
pub struct AggregatorConfig {
    pub slow_launch_ms: u64,
    pub slow_io_ms: u64,
    pub startup_window_ms: u64,
    pub ring_window_secs: i64,
    pub ring_max_events: usize,
    pub session_tag: Option<String>,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        Self {
            slow_launch_ms: 500,
            slow_io_ms: 100,
            startup_window_ms: 5_000,
            ring_window_secs: 30,
            ring_max_events: 20_000,
            session_tag: None,
        }
    }
}

/// Ready-to-flush batch produced by `Aggregator::drain_ready`.
#[derive(Debug, Default)]
pub struct FlushBatch {
    pub launches: Vec<LaunchSummary>,
    pub hourly: Vec<HourlyProcessStat>,
    pub spikes: Vec<SpikeSnapshot>,
    pub drivers: Vec<DriverLatencyStat>,
    pub tasks: Vec<ScheduledTaskStat>,
    pub health: Vec<SystemHealthSample>,
}

impl FlushBatch {
    pub fn is_empty(&self) -> bool {
        self.launches.is_empty()
            && self.hourly.is_empty()
            && self.spikes.is_empty()
            && self.drivers.is_empty()
            && self.tasks.is_empty()
            && self.health.is_empty()
    }
}

#[derive(Debug, Clone)]
struct ActiveProcess {
    pid: u32,
    parent_pid: u32,
    parent_name: String,
    process_name: String,
    command_line: String,
    started_at_us: i64,
    last_startup_activity_us: i64,
    last_dll_ts_us: i64,
    prev_dll_name: Option<String>,
    dll_count: u32,
    slowest_dll: Option<String>,
    slowest_dll_gap_us: i64,
    io_read_bytes: u64,
    io_write_bytes: u64,
    io_ops: u64,
    total_io_wait_us: u64,
    exit_at_us: Option<i64>,
    reg_ops: u64,
    access_denied: u32,
    net_bytes: u64,
    file_hits: HashMap<String, u32>,
    reg_hits: HashMap<String, u32>,
    net_hosts: HashSet<String>,
    child_procs: Vec<String>,
    exit_status: Option<i32>,
    hard_faults: u64,
    dns_queries: u32,
    dns_max_us: u64,
    dns_domains: HashSet<String>,
}

impl ActiveProcess {
    fn new(
        pid: u32,
        parent_pid: u32,
        parent_name: String,
        process_name: String,
        command_line: String,
        started_at_us: i64,
    ) -> Self {
        Self {
            pid,
            parent_pid,
            parent_name,
            process_name,
            command_line,
            started_at_us,
            last_startup_activity_us: started_at_us,
            last_dll_ts_us: started_at_us,
            prev_dll_name: None,
            dll_count: 0,
            slowest_dll: None,
            slowest_dll_gap_us: 0,
            io_read_bytes: 0,
            io_write_bytes: 0,
            io_ops: 0,
            total_io_wait_us: 0,
            exit_at_us: None,
            reg_ops: 0,
            access_denied: 0,
            net_bytes: 0,
            file_hits: HashMap::new(),
            reg_hits: HashMap::new(),
            net_hosts: HashSet::new(),
            child_procs: Vec::new(),
            exit_status: None,
            hard_faults: 0,
            dns_queries: 0,
            dns_max_us: 0,
            dns_domains: HashSet::new(),
        }
    }

    fn startup_duration_ms(&self) -> i64 {
        let end_us = match self.exit_at_us {
            Some(exit_us) if exit_us >= self.started_at_us => {
                exit_us.min(self.last_startup_activity_us.max(exit_us))
            }
            _ => self.last_startup_activity_us,
        };
        ((end_us - self.started_at_us).max(0)) / 1_000
    }

    fn record_file_hit(&mut self, path: &str) {
        if path.is_empty() {
            return;
        }
        let key = basename(path);
        if key.is_empty() {
            return;
        }
        if self.file_hits.contains_key(&key) || self.file_hits.len() < 256 {
            *self.file_hits.entry(key).or_insert(0) += 1;
        }
    }

    fn record_reg_hit(&mut self, key_name: &str) {
        if key_name.is_empty() {
            return;
        }
        let short = short_reg_key(key_name);
        if short.is_empty() {
            return;
        }
        if self.reg_hits.contains_key(&short) || self.reg_hits.len() < 256 {
            *self.reg_hits.entry(short).or_insert(0) += 1;
        }
    }

    fn record_net_host(&mut self, remote_addr: &str) {
        if !remote_addr.is_empty() && self.net_hosts.len() < 32 {
            self.net_hosts.insert(remote_addr.to_string());
        }
    }

    fn record_dns_domain(&mut self, domain: &str) {
        if !domain.is_empty() && self.dns_domains.len() < 16 {
            self.dns_domains.insert(domain.to_string());
        }
    }

    fn to_summary(&self, session_tag: Option<String>) -> LaunchSummary {
        let mut hosts: Vec<&str> = self.net_hosts.iter().map(String::as_str).collect();
        hosts.sort_unstable();
        let mut domains: Vec<&str> = self.dns_domains.iter().map(String::as_str).collect();
        domains.sort_unstable();

        LaunchSummary {
            id: 0,
            session_tag,
            pid: self.pid,
            parent_pid: self.parent_pid,
            parent_name: self.parent_name.clone(),
            process_name: self.process_name.clone(),
            command_line: self.command_line.clone(),
            started_at_ms: self.started_at_us / 1_000,
            startup_window_ms: self.startup_duration_ms(),
            dll_count: self.dll_count,
            slowest_dll: self.slowest_dll.clone(),
            slowest_dll_gap_ms: self.slowest_dll_gap_us / 1_000,
            io_read_bytes: self.io_read_bytes,
            io_write_bytes: self.io_write_bytes,
            io_ops: self.io_ops,
            total_io_wait_ms: (self.total_io_wait_us / 1_000) as i64,
            exit_at_ms: self.exit_at_us.map(|us| us / 1_000),
            reg_ops: self.reg_ops,
            access_denied: self.access_denied,
            net_bytes: self.net_bytes,
            net_hosts: hosts.join(", "),
            top_files: format_top_counts(&self.file_hits, 5),
            top_reg_keys: format_top_counts(&self.reg_hits, 5),
            child_procs: self.child_procs.join(", "),
            exit_status: self.exit_status,
            hard_faults: self.hard_faults,
            dns_queries: self.dns_queries,
            dns_max_ms: (self.dns_max_us / 1_000) as i64,
            dns_domains: domains.join(", "),
        }
    }
}

/// Stateful in-memory kernel event aggregator and 30s Flight Recorder.
pub struct Aggregator {
    config: AggregatorConfig,
    pid_names: HashMap<u32, String>,
    active_processes: HashMap<u32, ActiveProcess>,
    hourly_stats: HashMap<(i64, String), HourlyProcessStat>,
    hourly_dns_domains: HashMap<(i64, String), HashSet<String>>,
    hourly_top_files: HashMap<(i64, String), HashMap<String, u64>>,
    hourly_top_reg_keys: HashMap<(i64, String), HashMap<String, u64>>,
    driver_latency: HashMap<(i64, String, String), DriverLatencyStat>,
    scheduled_tasks: HashMap<(i64, String, String), ScheduledTaskStat>,
    pending_health: Vec<SystemHealthSample>,
    flight_recorder: VecDeque<CompactEvent>,
    pending_spikes: Vec<SpikeSnapshot>,
    last_spike_at_ms: HashMap<(u32, String), i64>,
}

impl Aggregator {
    pub fn new(config: AggregatorConfig) -> Self {
        Self {
            config,
            pid_names: HashMap::new(),
            active_processes: HashMap::new(),
            hourly_stats: HashMap::new(),
            hourly_dns_domains: HashMap::new(),
            hourly_top_files: HashMap::new(),
            hourly_top_reg_keys: HashMap::new(),
            driver_latency: HashMap::new(),
            scheduled_tasks: HashMap::new(),
            pending_health: Vec::new(),
            flight_recorder: VecDeque::with_capacity(1024),
            pending_spikes: Vec::new(),
            last_spike_at_ms: HashMap::new(),
        }
    }

    /// Registers an already-running process for targeted activity tracing (`--include-existing`).
    pub fn track_existing_process(&mut self, pid: u32, image_name: &str, now_us: i64) {
        let proc_name = normalize_proc_name(image_name, pid);
        self.pid_names.insert(pid, proc_name.clone());
        self.active_processes.entry(pid).or_insert_with(|| {
            ActiveProcess::new(
                pid,
                0,
                String::new(),
                proc_name,
                "[existing process]".to_string(),
                now_us,
            )
        });
    }

    /// Ingests one normalized kernel event into active trackers, hourly rollups, and ring buffer.
    pub fn ingest(&mut self, ev: RawKernelEvent) {
        match ev {
            RawKernelEvent::ProcessStart {
                ts_us,
                pid,
                parent_pid,
                image_name,
                command_line,
            } => {
                let proc_name = normalize_proc_name(&image_name, pid);
                let parent_name = if parent_pid != 0 {
                    self.resolve_proc_name(parent_pid)
                } else {
                    String::new()
                };
                self.pid_names.insert(pid, proc_name.clone());

                if let Some(parent) = self.active_processes.get_mut(&parent_pid) {
                    if parent.child_procs.len() < 16 {
                        parent.child_procs.push(format!("{proc_name}({pid})"));
                    }
                }

                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us: 1_000,
                    pid,
                    cat: "process".to_string(),
                    name: format!("start:{proc_name}"),
                    bytes: 0,
                });

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.launch_count += 1;

                self.active_processes.insert(
                    pid,
                    ActiveProcess::new(
                        pid,
                        parent_pid,
                        parent_name,
                        proc_name,
                        command_line,
                        ts_us,
                    ),
                );
            }
            RawKernelEvent::ProcessRundown { pid, image_name } => {
                let proc_name = normalize_proc_name(&image_name, pid);
                self.pid_names.insert(pid, proc_name);
            }
            RawKernelEvent::ProcessEnd {
                ts_us,
                pid,
                exit_status,
            } => {
                let proc_name = self.resolve_proc_name(pid);
                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us: 500,
                    pid,
                    cat: "process".to_string(),
                    name: format!("exit:{proc_name}({exit_status})"),
                    bytes: 0,
                });

                if exit_status != 0 {
                    let entry = self.hourly_entry(ts_us, &proc_name);
                    entry.crash_count += 1;
                }

                if let Some(active) = self.active_processes.get_mut(&pid) {
                    active.exit_at_us = Some(ts_us);
                    active.exit_status = Some(exit_status);
                }
            }
            RawKernelEvent::ImageLoad {
                ts_us,
                pid,
                image_path,
                image_size,
            } => {
                let base = basename(&image_path);
                if base.to_ascii_lowercase().ends_with(".exe") {
                    self.pid_names.entry(pid).or_insert_with(|| base.clone());
                }
                let proc_name = self.resolve_proc_name(pid);

                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us: 200,
                    pid,
                    cat: "image_load".to_string(),
                    name: base.clone(),
                    bytes: image_size,
                });

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.dll_loads += 1;

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.dll_count += 1;
                        let gap_us = ts_us - active.last_dll_ts_us;
                        if gap_us > active.slowest_dll_gap_us {
                            active.slowest_dll_gap_us = gap_us;
                            active.slowest_dll = Some(
                                active
                                    .prev_dll_name
                                    .clone()
                                    .unwrap_or_else(|| base.clone()),
                            );
                        }
                        active.last_dll_ts_us = ts_us;
                        active.prev_dll_name = Some(base);
                        if ts_us > active.last_startup_activity_us {
                            active.last_startup_activity_us = ts_us;
                        }
                    }
                }
            }
            RawKernelEvent::FileIo {
                ts_us,
                dur_us,
                pid,
                op,
                bytes,
                nt_status,
                path,
            } => {
                let proc_name = self.resolve_proc_name(pid);
                let denied = nt_status == STATUS_ACCESS_DENIED;
                let label = if path.is_empty() {
                    format!("file:{}", op.as_str())
                } else {
                    format!("{}:{}", op.as_str(), basename(&path))
                };

                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us,
                    pid,
                    cat: if denied {
                        "access_denied".to_string()
                    } else {
                        "file_io".to_string()
                    },
                    name: label,
                    bytes,
                });

                let is_write = matches!(op, FileIoOp::Write | FileIoOp::Delete);
                let dur_ms = (dur_us / 1_000) as i64;

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.io_ops += 1;
                entry.io_wait_ms += dur_ms;
                if is_write {
                    entry.write_bytes += bytes;
                } else {
                    entry.read_bytes += bytes;
                }
                if denied {
                    entry.access_denied += 1;
                }
                if !path.is_empty() {
                    let bucket_hour = ts_us / 3_600_000_000;
                    let key_name = compact_file_path(&path);
                    let map = self
                        .hourly_top_files
                        .entry((bucket_hour, proc_name.clone()))
                        .or_default();
                    if map.contains_key(&key_name) || map.len() < 64 {
                        *map.entry(key_name).or_insert(0) += 1;
                    }
                }

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.io_ops += 1;
                        active.total_io_wait_us += dur_us;
                        if is_write {
                            active.io_write_bytes += bytes;
                        } else {
                            active.io_read_bytes += bytes;
                        }
                        if denied {
                            active.access_denied += 1;
                        }
                        active.record_file_hit(&path);
                        if ts_us > active.last_startup_activity_us {
                            active.last_startup_activity_us = ts_us;
                        }
                    }
                }

                if dur_us >= self.config.slow_io_ms * 1_000 {
                    let target = if path.is_empty() {
                        op.as_str().to_string()
                    } else {
                        path
                    };
                    self.maybe_capture_spike(
                        ts_us / 1_000,
                        "slow_file_io",
                        pid,
                        &proc_name,
                        dur_ms,
                        format!("{proc_name} file {} took {dur_ms} ms ({target})", op.as_str()),
                    );
                }
            }
            RawKernelEvent::DiskIo {
                ts_us,
                dur_us,
                pid,
                is_write,
                bytes,
                disk_number,
                path,
            } => {
                let proc_name = self.resolve_proc_name(pid);
                let kind_label = if is_write { "write" } else { "read" };
                let ring_name = if path.is_empty() {
                    format!("disk{disk_number}:{kind_label}")
                } else {
                    format!("disk{disk_number}:{kind_label}:{}", compact_file_path(&path))
                };

                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us,
                    pid,
                    cat: "disk_io".to_string(),
                    name: ring_name,
                    bytes,
                });

                let dur_ms = (dur_us / 1_000) as i64;
                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.io_ops += 1;
                entry.io_wait_ms += dur_ms;
                if is_write {
                    entry.write_bytes += bytes;
                } else {
                    entry.read_bytes += bytes;
                }
                if !path.is_empty() {
                    let bucket_hour = ts_us / 3_600_000_000;
                    let key_name = compact_file_path(&path);
                    let map = self
                        .hourly_top_files
                        .entry((bucket_hour, proc_name.clone()))
                        .or_default();
                    if map.contains_key(&key_name) || map.len() < 64 {
                        *map.entry(key_name).or_insert(0) += 1;
                    }
                }

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.io_ops += 1;
                        active.total_io_wait_us += dur_us;
                        if is_write {
                            active.io_write_bytes += bytes;
                        } else {
                            active.io_read_bytes += bytes;
                        }
                        if !path.is_empty() {
                            active.record_file_hit(&path);
                        }
                        if ts_us > active.last_startup_activity_us {
                            active.last_startup_activity_us = ts_us;
                        }
                    }
                }

                if dur_us >= self.config.slow_io_ms * 1_000 {
                    let path_hint = if path.is_empty() {
                        String::new()
                    } else {
                        format!(" ({path})")
                    };
                    self.maybe_capture_spike(
                        ts_us / 1_000,
                        "slow_disk_io",
                        pid,
                        &proc_name,
                        dur_ms,
                        format!(
                            "{proc_name} disk{disk_number} {kind_label} took {dur_ms} ms ({bytes} B){path_hint}"
                        ),
                    );
                }
            }
            RawKernelEvent::Registry {
                ts_us,
                pid,
                opcode: _,
                status,
                key_name,
            } => {
                let proc_name = self.resolve_proc_name(pid);
                let denied = status == STATUS_ACCESS_DENIED;

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.reg_ops += 1;
                if denied {
                    entry.access_denied += 1;
                }
                if !key_name.is_empty() {
                    let bucket_hour = ts_us / 3_600_000_000;
                    let short_key = short_reg_key(&key_name);
                    let map = self
                        .hourly_top_reg_keys
                        .entry((bucket_hour, proc_name.clone()))
                        .or_default();
                    if map.contains_key(&short_key) || map.len() < 64 {
                        *map.entry(short_key).or_insert(0) += 1;
                    }
                }

                if denied {
                    self.push_ring(CompactEvent {
                        ts_us,
                        dur_us: 100,
                        pid,
                        cat: "access_denied".to_string(),
                        name: format!("reg:{}", short_reg_key(&key_name)),
                        bytes: 0,
                    });
                }

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.reg_ops += 1;
                        if denied {
                            active.access_denied += 1;
                        }
                        active.record_reg_hit(&key_name);
                        if ts_us > active.last_startup_activity_us {
                            active.last_startup_activity_us = ts_us;
                        }
                    }
                }
            }
            RawKernelEvent::Network {
                ts_us,
                pid,
                is_send,
                is_connect,
                remote_addr,
                bytes,
            } => {
                let proc_name = self.resolve_proc_name(pid);
                let action = if is_connect {
                    "connect"
                } else if is_send {
                    "send"
                } else {
                    "recv"
                };

                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us: 200,
                    pid,
                    cat: "network".to_string(),
                    name: format!("{action}:{remote_addr}"),
                    bytes,
                });

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.net_bytes += bytes;

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.net_bytes += bytes;
                        active.record_net_host(&remote_addr);
                        if ts_us > active.last_startup_activity_us {
                            active.last_startup_activity_us = ts_us;
                        }
                    }
                }
            }
            RawKernelEvent::HardPageFault { ts_us, pid, bytes } => {
                let proc_name = self.resolve_proc_name(pid);
                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us: 500,
                    pid,
                    cat: "page_fault".to_string(),
                    name: format!("hard_fault:{proc_name}"),
                    bytes,
                });

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.hard_faults += 1;

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.hard_faults += 1;
                    }
                }
            }
            RawKernelEvent::DnsQuery {
                ts_us,
                dur_us,
                pid,
                domain,
                status,
            } => {
                let proc_name = self.resolve_proc_name(pid);
                let dur_ms = (dur_us / 1_000) as i64;
                self.push_ring(CompactEvent {
                    ts_us,
                    dur_us,
                    pid,
                    cat: "dns".to_string(),
                    name: if status == 0 {
                        domain.clone()
                    } else {
                        format!("{domain} (err:{status})")
                    },
                    bytes: 0,
                });

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.dns_queries += 1;
                if status != 0 {
                    entry.dns_failures += 1;
                }
                if dur_ms > entry.dns_max_ms {
                    entry.dns_max_ms = dur_ms;
                }

                let bucket_hour = ts_us / 3_600_000_000;
                let dom_set = self
                    .hourly_dns_domains
                    .entry((bucket_hour, proc_name.clone()))
                    .or_default();
                if dom_set.len() < 16 {
                    dom_set.insert(domain.clone());
                }

                let window_us = (self.config.startup_window_ms as i64) * 1_000;
                if let Some(active) = self.active_processes.get_mut(&pid) {
                    if ts_us >= active.started_at_us
                        && ts_us - active.started_at_us <= window_us
                    {
                        active.dns_queries += 1;
                        if dur_us > active.dns_max_us {
                            active.dns_max_us = dur_us;
                        }
                        active.record_dns_domain(&domain);
                        if ts_us > active.last_startup_activity_us {
                            active.last_startup_activity_us = ts_us;
                        }
                    }
                }

                if dur_us >= 200_000 {
                    self.maybe_capture_spike(
                        ts_us / 1_000,
                        "slow_dns",
                        pid,
                        &proc_name,
                        dur_ms,
                        format!("{proc_name} DNS query '{domain}' took {dur_ms} ms (status {status})"),
                    );
                }
            }
            RawKernelEvent::ProcessSample {
                ts_us,
                pid,
                process_name,
                cpu_ms,
                ram_bytes,
                handle_count,
                thread_count,
                gpu_pct_x10,
                vram_bytes,
            } => {
                let proc_name = normalize_proc_name(&process_name, pid);
                if proc_name.contains('[') {
                    self.pid_names.insert(pid, proc_name.clone());
                } else {
                    self.pid_names.entry(pid).or_insert_with(|| proc_name.clone());
                }

                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.cpu_ms += cpu_ms;
                entry.peak_ram_bytes = entry.peak_ram_bytes.max(ram_bytes);
                entry.max_handles = entry.max_handles.max(handle_count);
                entry.max_threads = entry.max_threads.max(thread_count);
                entry.peak_gpu_pct_x10 = entry.peak_gpu_pct_x10.max(gpu_pct_x10);
                entry.peak_vram_bytes = entry.peak_vram_bytes.max(vram_bytes);
            }
            RawKernelEvent::DriverLatency {
                ts_us,
                driver_name,
                kind,
                dur_us,
            } => {
                let bucket_hour = ts_us / 3_600_000_000;
                let key = (bucket_hour, driver_name.clone(), kind.clone());
                let entry = self
                    .driver_latency
                    .entry(key)
                    .or_insert_with(|| DriverLatencyStat {
                        bucket_hour,
                        driver_name: driver_name.clone(),
                        kind: kind.clone(),
                        spike_count: 0,
                        max_us: 0,
                        total_us: 0,
                    });
                entry.spike_count += 1;
                entry.max_us = entry.max_us.max(dur_us);
                entry.total_us += dur_us;

                if dur_us >= 2_000 {
                    self.push_ring(CompactEvent {
                        ts_us,
                        dur_us,
                        pid: 4,
                        cat: kind,
                        name: driver_name,
                        bytes: 0,
                    });
                }
            }
            RawKernelEvent::ScheduledTask {
                ts_us,
                task_name,
                action_name,
            } => {
                let bucket_hour = ts_us / 3_600_000_000;
                let key = (bucket_hour, task_name.clone(), action_name.clone());
                let entry = self
                    .scheduled_tasks
                    .entry(key)
                    .or_insert_with(|| ScheduledTaskStat {
                        bucket_hour,
                        task_name,
                        action_name,
                        run_count: 0,
                        last_run_ms: 0,
                    });
                entry.run_count += 1;
                entry.last_run_ms = entry.last_run_ms.max(ts_us / 1_000);
            }
            RawKernelEvent::PowerWake { ts_us, pid } => {
                let proc_name = self.resolve_proc_name(pid);
                let entry = self.hourly_entry(ts_us, &proc_name);
                entry.wakeups += 1;
            }
            RawKernelEvent::SystemHealth {
                ts_us,
                cpu_perf_pct_x10,
                max_temp_c_x10,
            } => {
                self.pending_health.push(SystemHealthSample {
                    ts_ms: ts_us / 1_000,
                    cpu_perf_pct_x10,
                    max_temp_c_x10,
                });
            }
        }
    }

    /// Drains finished launch summaries, hourly stats, and pending spikes ready for DB flush.
    pub fn drain_ready(&mut self, now_ms: i64, force_all: bool) -> FlushBatch {
        let now_us = now_ms * 1_000;
        let window_us = (self.config.startup_window_ms as i64) * 1_000;

        let ready_pids: Vec<u32> = self
            .active_processes
            .iter()
            .filter_map(|(&pid, proc_state)| {
                let expired = now_us - proc_state.started_at_us >= window_us;
                if force_all || proc_state.exit_at_us.is_some() || expired {
                    Some(pid)
                } else {
                    None
                }
            })
            .collect();

        let mut launches = Vec::with_capacity(ready_pids.len());
        for pid in ready_pids {
            if let Some(proc_state) = self.active_processes.remove(&pid) {
                let summary = proc_state.to_summary(self.config.session_tag.clone());
                if summary.startup_window_ms >= self.config.slow_launch_ms as i64 {
                    let dll_hint = summary
                        .slowest_dll
                        .as_deref()
                        .map(|d| {
                            format!(", slowest DLL gap: {d} ({} ms)", summary.slowest_dll_gap_ms)
                        })
                        .unwrap_or_default();
                    let msg = format!(
                        "{} startup burst {} ms ({} DLLs, {} ms I/O wait{dll_hint})",
                        summary.process_name,
                        summary.startup_window_ms,
                        summary.dll_count,
                        summary.total_io_wait_ms
                    );
                    self.maybe_capture_spike(
                        now_ms,
                        "slow_launch",
                        summary.pid,
                        &summary.process_name,
                        summary.startup_window_ms,
                        msg,
                    );
                }
                if proc_state.exit_at_us.is_some() {
                    self.pid_names.remove(&pid);
                }
                launches.push(summary);
            }
        }

        if self.pid_names.len() > 20_000 {
            self.pid_names.clear();
        }

        let mut domain_map = std::mem::take(&mut self.hourly_dns_domains);
        let mut files_map = std::mem::take(&mut self.hourly_top_files);
        let mut reg_map = std::mem::take(&mut self.hourly_top_reg_keys);
        let hourly: Vec<HourlyProcessStat> = self
            .hourly_stats
            .drain()
            .map(|((bucket_hour, proc_name), mut stat)| {
                let key = (bucket_hour, proc_name);
                if let Some(domains) = domain_map.remove(&key) {
                    let mut list: Vec<&str> = domains.iter().map(String::as_str).collect();
                    list.sort_unstable();
                    stat.dns_domains = list.join(", ");
                }
                if let Some(files) = files_map.remove(&key) {
                    stat.top_files = format_top_u64(&files, 3);
                }
                if let Some(regs) = reg_map.remove(&key) {
                    stat.top_reg_keys = format_top_u64(&regs, 3);
                }
                stat
            })
            .collect();
        let spikes = std::mem::take(&mut self.pending_spikes);
        let drivers: Vec<DriverLatencyStat> =
            self.driver_latency.drain().map(|(_, v)| v).collect();
        let tasks: Vec<ScheduledTaskStat> =
            self.scheduled_tasks.drain().map(|(_, v)| v).collect();
        let health = std::mem::take(&mut self.pending_health);

        FlushBatch {
            launches,
            hourly,
            spikes,
            drivers,
            tasks,
            health,
        }
    }

    #[cfg(test)]
    pub fn ring_len(&self) -> usize {
        self.flight_recorder.len()
    }

    fn resolve_proc_name(&self, pid: u32) -> String {
        if pid == 0 {
            return "System Idle".to_string();
        }
        if pid == 4 {
            return "System".to_string();
        }
        self.pid_names
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| format!("pid:{pid}"))
    }

    fn hourly_entry(&mut self, ts_us: i64, process_name: &str) -> &mut HourlyProcessStat {
        let bucket_hour = ts_us / 3_600_000_000;
        let key = (bucket_hour, process_name.to_string());
        self.hourly_stats.entry(key).or_insert_with(|| HourlyProcessStat {
            bucket_hour,
            process_name: process_name.to_string(),
            launch_count: 0,
            read_bytes: 0,
            write_bytes: 0,
            io_ops: 0,
            io_wait_ms: 0,
            dll_loads: 0,
            reg_ops: 0,
            net_bytes: 0,
            access_denied: 0,
            hard_faults: 0,
            dns_queries: 0,
            dns_failures: 0,
            dns_max_ms: 0,
            dns_domains: String::new(),
            cpu_ms: 0,
            peak_ram_bytes: 0,
            max_handles: 0,
            max_threads: 0,
            crash_count: 0,
            peak_gpu_pct_x10: 0,
            peak_vram_bytes: 0,
            wakeups: 0,
            top_files: String::new(),
            top_reg_keys: String::new(),
        })
    }

    fn push_ring(&mut self, ev: CompactEvent) {
        let cutoff_us = ev.ts_us - self.config.ring_window_secs * 1_000_000;
        self.flight_recorder.push_back(ev);

        while self.flight_recorder.len() > self.config.ring_max_events {
            self.flight_recorder.pop_front();
        }
        while let Some(front) = self.flight_recorder.front() {
            if front.ts_us < cutoff_us {
                self.flight_recorder.pop_front();
            } else {
                break;
            }
        }
    }

    fn maybe_capture_spike(
        &mut self,
        detected_at_ms: i64,
        kind: &str,
        pid: u32,
        process_name: &str,
        severity_ms: i64,
        summary: String,
    ) {
        let key = (pid, kind.to_string());
        if let Some(&last_ms) = self.last_spike_at_ms.get(&key) {
            if detected_at_ms - last_ms < SPIKE_COOLDOWN_MS {
                return;
            }
        }
        self.last_spike_at_ms.insert(key, detected_at_ms);

        if self.last_spike_at_ms.len() > 5_000 {
            self.last_spike_at_ms
                .retain(|_, &mut t| detected_at_ms - t < SPIKE_COOLDOWN_MS * 4);
        }

        let detected_at_us = detected_at_ms * 1_000;

        let mut pid_events: Vec<&CompactEvent> = self
            .flight_recorder
            .iter()
            .filter(|ev| ev.pid == pid)
            .collect();

        if pid_events.len() > MAX_SPIKE_EVENTS {
            let start_idx = pid_events.len() - MAX_SPIKE_EVENTS;
            pid_events.drain(..start_idx);
        } else if pid_events.len() < 10 {
            let ctx_start = detected_at_us - 1_000_000;
            let ctx_end = detected_at_us + 1_000_000;
            let mut ctx_events: Vec<&CompactEvent> = self
                .flight_recorder
                .iter()
                .filter(|ev| ev.pid != pid && ev.ts_us >= ctx_start && ev.ts_us <= ctx_end)
                .collect();
            if ctx_events.len() > 100 {
                let start_idx = ctx_events.len() - 100;
                ctx_events.drain(..start_idx);
            }
            pid_events.extend(ctx_events);
            pid_events.sort_by_key(|ev| ev.ts_us);
        }

        let events_json =
            serde_json::to_string(&pid_events).unwrap_or_else(|_| "[]".to_string());

        self.pending_spikes.push(SpikeSnapshot {
            id: 0,
            detected_at_ms,
            kind: kind.to_string(),
            pid,
            process_name: process_name.to_string(),
            severity_ms,
            summary,
            events_json,
        });
    }
}

fn format_top_counts(map: &HashMap<String, u32>, limit: usize) -> String {
    format_top_pairs(map.iter().map(|(k, &v)| (k.as_str(), v as u64)), limit)
}

fn format_top_u64(map: &HashMap<String, u64>, limit: usize) -> String {
    format_top_pairs(map.iter().map(|(k, &v)| (k.as_str(), v)), limit)
}

fn format_top_pairs<'a>(
    pairs_iter: impl Iterator<Item = (&'a str, u64)>,
    limit: usize,
) -> String {
    let mut pairs: Vec<(&str, u64)> = pairs_iter.collect();
    if pairs.is_empty() {
        return String::new();
    }
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    pairs
        .into_iter()
        .take(limit)
        .map(|(k, v)| format!("{k} ({v})"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn compact_file_path(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let parts: Vec<&str> = trimmed.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        trimmed.to_string()
    } else {
        format!(r"{}\{}", parts[parts.len() - 2], parts[parts.len() - 1])
    }
}

fn short_reg_key(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('\\');
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix(r"\REGISTRY\MACHINE\") {
        format!(r"HKLM\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\REGISTRY\USER\") {
        if let Some((_, sub)) = rest.split_once('\\') {
            format!(r"HKCU\{sub}")
        } else {
            r"HKCU".to_string()
        }
    } else {
        trimmed.to_string()
    };

    let parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 4 {
        normalized
    } else {
        format!(r"{}\...\{}", parts[0], parts[parts.len() - 2..].join("\\"))
    }
}

fn normalize_proc_name(image_name: &str, pid: u32) -> String {
    let base = basename(image_name);
    if base.is_empty() {
        format!("pid:{pid}")
    } else {
        base
    }
}

pub(crate) fn basename(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perfetto::build_perfetto_json;
    use serde_json::Value;

    #[test]
    fn startup_window_registry_network_permissions_and_children_are_tracked() {
        let mut agg = Aggregator::new(AggregatorConfig {
            slow_launch_ms: 300,
            slow_io_ms: 100,
            startup_window_ms: 5_000,
            ring_window_secs: 30,
            ring_max_events: 1000,
            session_tag: Some("test-run".to_string()),
        });

        let t0 = 1_700_000_000_000_000i64;
        // Rundown event registers existing PID without creating a launch.
        agg.ingest(RawKernelEvent::ProcessRundown {
            pid: 100,
            image_name: "svchost.exe".to_string(),
        });

        agg.ingest(RawKernelEvent::ProcessStart {
            ts_us: t0,
            pid: 4242,
            parent_pid: 100,
            image_name: r"\Device\HarddiskVolume3\Windows\explorer.exe".to_string(),
            command_line: "explorer.exe".to_string(),
        });
        agg.ingest(RawKernelEvent::ImageLoad {
            ts_us: t0 + 20_000,
            pid: 4242,
            image_path: r"C:\Windows\System32\ntdll.dll".to_string(),
            image_size: 2048,
        });
        agg.ingest(RawKernelEvent::ImageLoad {
            ts_us: t0 + 50_000,
            pid: 4242,
            image_path: r"C:\Program Files\Cloud\SlowShellExt.dll".to_string(),
            image_size: 4096,
        });
        agg.ingest(RawKernelEvent::ImageLoad {
            ts_us: t0 + 470_000,
            pid: 4242,
            image_path: r"C:\Windows\System32\user32.dll".to_string(),
            image_size: 1024,
        });
        agg.ingest(RawKernelEvent::FileIo {
            ts_us: t0 + 480_000,
            dur_us: 15_000,
            pid: 4242,
            op: FileIoOp::Read,
            bytes: 8192,
            nt_status: 0,
            path: r"C:\Users\demo\Desktop\desktop.ini".to_string(),
        });
        agg.ingest(RawKernelEvent::Registry {
            ts_us: t0 + 490_000,
            pid: 4242,
            opcode: 17,
            status: STATUS_ACCESS_DENIED,
            key_name: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"
                .to_string(),
        });
        agg.ingest(RawKernelEvent::Network {
            ts_us: t0 + 500_000,
            pid: 4242,
            is_send: true,
            is_connect: true,
            remote_addr: "20.190.159.0:443".to_string(),
            bytes: 512,
        });
        // Child spawned by PID 4242
        agg.ingest(RawKernelEvent::ProcessStart {
            ts_us: t0 + 510_000,
            pid: 4300,
            parent_pid: 4242,
            image_name: "RuntimeBroker.exe".to_string(),
            command_line: "RuntimeBroker.exe".to_string(),
        });

        let batch = agg.drain_ready((t0 / 1_000) + 6_000, false);
        assert_eq!(batch.launches.len(), 2);

        let exp = batch
            .launches
            .iter()
            .find(|l| l.process_name == "explorer.exe")
            .unwrap();
        assert_eq!(exp.dll_count, 3);
        assert_eq!(exp.parent_name, "svchost.exe");
        assert_eq!(exp.slowest_dll.as_deref(), Some("SlowShellExt.dll"));
        assert_eq!(exp.slowest_dll_gap_ms, 420);
        assert_eq!(exp.startup_window_ms, 500);
        assert_eq!(exp.reg_ops, 1);
        assert_eq!(exp.access_denied, 1);
        assert_eq!(exp.net_bytes, 512);
        assert_eq!(exp.net_hosts, "20.190.159.0:443");
        assert!(exp.top_files.contains("desktop.ini (1)"));
        assert!(exp.top_reg_keys.contains("CurrentVersion\\Policies (1)"));
        assert_eq!(exp.child_procs, "RuntimeBroker.exe(4300)");

        let stat_exp = batch
            .hourly
            .iter()
            .find(|h| h.process_name == "explorer.exe")
            .unwrap();
        assert_eq!(stat_exp.launch_count, 1);
        assert_eq!(stat_exp.reg_ops, 1);
        assert_eq!(stat_exp.net_bytes, 512);
        assert_eq!(stat_exp.access_denied, 1);

        // svchost.exe was rundown-only, so launch_count must be 0 / absent.
        assert!(batch
            .launches
            .iter()
            .all(|l| l.process_name != "svchost.exe"));

        let perfetto = build_perfetto_json(&batch.spikes[0]).unwrap();
        let parsed: Value = serde_json::from_str(&perfetto).unwrap();
        assert!(!parsed["traceEvents"].as_array().unwrap().is_empty());
    }

    #[test]
    fn ring_buffer_evicts_old_events_and_spike_cooldown_works() {
        let mut agg = Aggregator::new(AggregatorConfig {
            slow_io_ms: 50,
            ring_window_secs: 30,
            ring_max_events: 100,
            ..Default::default()
        });

        let t0 = 1_700_000_000_000_000i64;
        agg.ingest(RawKernelEvent::DiskIo {
            ts_us: t0,
            dur_us: 80_000,
            pid: 555,
            is_write: false,
            bytes: 4096,
            disk_number: 0,
            path: String::new(),
        });
        agg.ingest(RawKernelEvent::DiskIo {
            ts_us: t0 + 5_000_000,
            dur_us: 90_000,
            pid: 555,
            is_write: false,
            bytes: 4096,
            disk_number: 0,
            path: String::new(),
        });
        agg.ingest(RawKernelEvent::DiskIo {
            ts_us: t0 + 40_000_000,
            dur_us: 120_000,
            pid: 555,
            is_write: true,
            bytes: 8192,
            disk_number: 0,
            path: String::new(),
        });

        assert_eq!(agg.ring_len(), 1);
        let batch = agg.drain_ready((t0 / 1_000) + 41_000, true);
        assert_eq!(batch.spikes.len(), 2);
    }

    #[test]
    fn spike_snapshot_filters_unrelated_pids_and_caps_at_500() {
        let mut agg = Aggregator::new(AggregatorConfig {
            slow_io_ms: 50,
            ring_window_secs: 30,
            ring_max_events: 5_000,
            ..Default::default()
        });

        let t0 = 1_700_000_000_000_000i64;
        // 700 events for target PID 111, plus 300 noise events for unrelated PID 999.
        for i in 0..700i64 {
            agg.ingest(RawKernelEvent::FileIo {
                ts_us: t0 + i * 1_000,
                dur_us: 1_000,
                pid: 111,
                op: FileIoOp::Read,
                bytes: 512,
                nt_status: 0,
                path: r"C:\test\a.bin".to_string(),
            });
        }
        for i in 0..300i64 {
            agg.ingest(RawKernelEvent::FileIo {
                ts_us: t0 + i * 1_000,
                dur_us: 1_000,
                pid: 999,
                op: FileIoOp::Write,
                bytes: 256,
                nt_status: 0,
                path: r"C:\noise\b.bin".to_string(),
            });
        }

        // Trigger slow I/O spike for PID 111.
        agg.ingest(RawKernelEvent::DiskIo {
            ts_us: t0 + 800_000,
            dur_us: 120_000,
            pid: 111,
            is_write: false,
            bytes: 4096,
            disk_number: 0,
            path: r"C:\test\a.bin".to_string(),
        });

        let batch = agg.drain_ready((t0 / 1_000) + 1_000, true);
        assert_eq!(batch.spikes.len(), 1);
        let stored: Vec<CompactEvent> =
            serde_json::from_str(&batch.spikes[0].events_json).unwrap();
        assert_eq!(stored.len(), MAX_SPIKE_EVENTS);
        assert!(stored.iter().all(|e| e.pid == 111));
    }

    #[test]
    fn hard_faults_dns_samples_and_crashes_are_aggregated() {
        let mut agg = Aggregator::new(AggregatorConfig::default());
        let t0 = 1_700_000_000_000_000i64;

        agg.ingest(RawKernelEvent::ProcessStart {
            ts_us: t0,
            pid: 500,
            parent_pid: 1,
            image_name: "app.exe".to_string(),
            command_line: "app.exe".to_string(),
        });
        agg.ingest(RawKernelEvent::HardPageFault {
            ts_us: t0 + 10_000,
            pid: 500,
            bytes: 4096,
        });
        agg.ingest(RawKernelEvent::DnsQuery {
            ts_us: t0 + 20_000,
            dur_us: 350_000,
            pid: 500,
            domain: "telemetry.example.com".to_string(),
            status: 9003,
        });
        agg.ingest(RawKernelEvent::ProcessSample {
            ts_us: t0 + 30_000,
            pid: 500,
            process_name: "app.exe".to_string(),
            cpu_ms: 420,
            ram_bytes: 256 * 1024 * 1024,
            handle_count: 150,
            thread_count: 12,
            gpu_pct_x10: 155,
            vram_bytes: 128 * 1024 * 1024,
        });
        agg.ingest(RawKernelEvent::ProcessEnd {
            ts_us: t0 + 100_000,
            pid: 500,
            exit_status: -1073741819,
        });

        let batch = agg.drain_ready((t0 / 1_000) + 500, true);
        assert_eq!(batch.launches.len(), 1);
        let l = &batch.launches[0];
        assert_eq!(l.hard_faults, 1);
        assert_eq!(l.dns_queries, 1);
        assert_eq!(l.dns_max_ms, 350);
        assert_eq!(l.dns_domains, "telemetry.example.com");
        assert_eq!(l.exit_status, Some(-1073741819));

        let stat = batch.hourly.iter().find(|h| h.process_name == "app.exe").unwrap();
        assert_eq!(stat.hard_faults, 1);
        assert_eq!(stat.dns_queries, 1);
        assert_eq!(stat.dns_failures, 1);
        assert_eq!(stat.dns_max_ms, 350);
        assert_eq!(stat.cpu_ms, 420);
        assert_eq!(stat.peak_ram_bytes, 256 * 1024 * 1024);
        assert_eq!(stat.max_handles, 150);
        assert_eq!(stat.max_threads, 12);
        assert_eq!(stat.crash_count, 1);
        assert_eq!(stat.dns_domains, "telemetry.example.com");

        assert!(batch.spikes.iter().any(|s| s.kind == "slow_dns"));
    }

    #[test]
    fn svchost_sample_upgrades_rundown_name_for_subsequent_io() {
        let mut agg = Aggregator::new(AggregatorConfig::default());
        let t0 = 1_700_000_000_000_000i64;

        agg.ingest(RawKernelEvent::ProcessRundown {
            pid: 3333,
            image_name: "svchost.exe".to_string(),
        });
        agg.ingest(RawKernelEvent::ProcessSample {
            ts_us: t0,
            pid: 3333,
            process_name: "svchost.exe [SysMain]".to_string(),
            cpu_ms: 100,
            ram_bytes: 120 * 1024 * 1024,
            handle_count: 200,
            thread_count: 10,
            gpu_pct_x10: 0,
            vram_bytes: 0,
        });
        agg.ingest(RawKernelEvent::DiskIo {
            ts_us: t0 + 50_000,
            dur_us: 12_000,
            pid: 3333,
            is_write: false,
            bytes: 1024 * 1024,
            disk_number: 0,
            path: r"C:\Windows\Prefetch\layout.ini".to_string(),
        });

        let batch = agg.drain_ready((t0 / 1_000) + 1_000, true);
        let stat = batch
            .hourly
            .iter()
            .find(|h| h.process_name == "svchost.exe [SysMain]")
            .expect("expected upgraded svchost.exe [SysMain] bucket");
        assert_eq!(stat.read_bytes, 1024 * 1024);
        assert_eq!(stat.io_wait_ms, 12);
        assert!(stat.top_files.contains("Prefetch\\layout.ini (1)"));
    }

    #[test]
    fn driver_latency_tasks_gpu_and_power_wake_are_aggregated() {
        let mut agg = Aggregator::new(AggregatorConfig::default());
        let t0 = 1_700_000_000_000_000i64;

        agg.ingest(RawKernelEvent::ProcessRundown {
            pid: 777,
            image_name: "game.exe".to_string(),
        });
        agg.ingest(RawKernelEvent::ProcessSample {
            ts_us: t0,
            pid: 777,
            process_name: "game.exe".to_string(),
            cpu_ms: 150,
            ram_bytes: 512 * 1024 * 1024,
            handle_count: 400,
            thread_count: 24,
            gpu_pct_x10: 845,
            vram_bytes: 2 * 1024 * 1024 * 1024,
        });
        agg.ingest(RawKernelEvent::PowerWake {
            ts_us: t0 + 10_000,
            pid: 777,
        });
        agg.ingest(RawKernelEvent::DriverLatency {
            ts_us: t0 + 20_000,
            driver_name: "nvlddmkm.sys".to_string(),
            kind: "DPC".to_string(),
            dur_us: 3_200,
        });
        agg.ingest(RawKernelEvent::DriverLatency {
            ts_us: t0 + 30_000,
            driver_name: "nvlddmkm.sys".to_string(),
            kind: "DPC".to_string(),
            dur_us: 900,
        });
        agg.ingest(RawKernelEvent::ScheduledTask {
            ts_us: t0 + 40_000,
            task_name: r"\Microsoft\Windows\Update\Run".to_string(),
            action_name: "updater.exe".to_string(),
        });

        let batch = agg.drain_ready((t0 / 1_000) + 1_000, true);
        let proc_stat = batch
            .hourly
            .iter()
            .find(|h| h.process_name == "game.exe")
            .unwrap();
        assert_eq!(proc_stat.peak_gpu_pct_x10, 845);
        assert_eq!(proc_stat.peak_vram_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(proc_stat.wakeups, 1);

        assert_eq!(batch.drivers.len(), 1);
        assert_eq!(batch.drivers[0].driver_name, "nvlddmkm.sys");
        assert_eq!(batch.drivers[0].spike_count, 2);
        assert_eq!(batch.drivers[0].max_us, 3_200);
        assert_eq!(batch.drivers[0].total_us, 4_100);

        assert_eq!(batch.tasks.len(), 1);
        assert_eq!(batch.tasks[0].task_name, r"\Microsoft\Windows\Update\Run");
        assert_eq!(batch.tasks[0].run_count, 1);
    }

    #[test]
    fn hourly_top_paths_and_system_health_are_recorded() {
        let mut agg = Aggregator::new(AggregatorConfig::default());
        let t0 = 1_700_000_000_000_000i64;

        agg.ingest(RawKernelEvent::ProcessRundown {
            pid: 888,
            image_name: "svchost.exe [camsvc]".to_string(),
        });
        for _ in 0..4 {
            agg.ingest(RawKernelEvent::Registry {
                ts_us: t0,
                pid: 888,
                opcode: 10,
                status: 0,
                key_name: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone".to_string(),
            });
        }
        agg.ingest(RawKernelEvent::FileIo {
            ts_us: t0 + 1000,
            dur_us: 200,
            pid: 888,
            op: FileIoOp::Read,
            bytes: 4096,
            nt_status: 0,
            path: r"C:\Windows\System32\config\SOFTWARE".to_string(),
        });
        agg.ingest(RawKernelEvent::SystemHealth {
            ts_us: t0 + 5000,
            cpu_perf_pct_x10: 1120,
            max_temp_c_x10: 645,
        });

        let batch = agg.drain_ready((t0 / 1_000) + 1_000, true);
        let stat = batch
            .hourly
            .iter()
            .find(|h| h.process_name == "svchost.exe [camsvc]")
            .unwrap();
        assert!(stat.top_reg_keys.contains("ConsentStore\\microphone (4)"));
        assert!(stat.top_files.contains("config\\SOFTWARE (1)"));
        assert_eq!(batch.health.len(), 1);
        assert_eq!(batch.health[0].cpu_perf_pct_x10, 1120);
        assert_eq!(batch.health[0].max_temp_c_x10, 645);
    }
}

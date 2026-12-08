use serde::{Deserialize, Serialize};

/// Classification of Windows File I/O operations captured via ETW.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileIoOp {
    Create,
    Read,
    Write,
    Delete,
    Flush,
    Other,
}

impl FileIoOp {
    /// Returns a short lowercase label used in compact events and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::Flush => "flush",
            Self::Other => "other",
        }
    }
}

/// Raw normalized kernel event emitted by the ETW consumer thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawKernelEvent {
    ProcessStart {
        ts_us: i64,
        pid: u32,
        parent_pid: u32,
        image_name: String,
        command_line: String,
    },
    ProcessRundown {
        pid: u32,
        image_name: String,
    },
    ProcessEnd {
        ts_us: i64,
        pid: u32,
        exit_status: i32,
    },
    ImageLoad {
        ts_us: i64,
        pid: u32,
        image_path: String,
        image_size: u64,
    },
    FileIo {
        ts_us: i64,
        dur_us: u64,
        pid: u32,
        op: FileIoOp,
        bytes: u64,
        nt_status: u32,
        path: String,
    },
    DiskIo {
        ts_us: i64,
        dur_us: u64,
        pid: u32,
        is_write: bool,
        bytes: u64,
        disk_number: u32,
        path: String,
    },
    Registry {
        ts_us: i64,
        pid: u32,
        opcode: u8,
        status: u32,
        key_name: String,
    },
    Network {
        ts_us: i64,
        pid: u32,
        is_send: bool,
        is_connect: bool,
        remote_addr: String,
        bytes: u64,
    },
    HardPageFault {
        ts_us: i64,
        pid: u32,
        bytes: u64,
    },
    DnsQuery {
        ts_us: i64,
        dur_us: u64,
        pid: u32,
        domain: String,
        status: u32,
    },
    ProcessSample {
        ts_us: i64,
        pid: u32,
        process_name: String,
        cpu_ms: u64,
        ram_bytes: u64,
        handle_count: u32,
        thread_count: u32,
        gpu_pct_x10: u32,
        vram_bytes: u64,
    },
    DriverLatency {
        ts_us: i64,
        driver_name: String,
        kind: String,
        dur_us: u64,
    },
    ScheduledTask {
        ts_us: i64,
        task_name: String,
        action_name: String,
    },
    PowerWake {
        ts_us: i64,
        pid: u32,
    },
    SystemHealth {
        ts_us: i64,
        cpu_perf_pct_x10: u32,
        max_temp_c_x10: u32,
    },
}

/// Lightweight serializable event stored in the Flight Recorder ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactEvent {
    pub ts_us: i64,
    pub dur_us: u64,
    pub pid: u32,
    pub cat: String,
    pub name: String,
    pub bytes: u64,
}

/// Aggregated startup telemetry for a single process launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSummary {
    pub id: i64,
    pub session_tag: Option<String>,
    pub pid: u32,
    pub parent_pid: u32,
    pub parent_name: String,
    pub process_name: String,
    pub command_line: String,
    pub started_at_ms: i64,
    pub startup_window_ms: i64,
    pub dll_count: u32,
    pub slowest_dll: Option<String>,
    pub slowest_dll_gap_ms: i64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub io_ops: u64,
    pub total_io_wait_ms: i64,
    pub exit_at_ms: Option<i64>,
    pub reg_ops: u64,
    pub access_denied: u32,
    pub net_bytes: u64,
    pub net_hosts: String,
    pub top_files: String,
    pub top_reg_keys: String,
    pub child_procs: String,
    pub exit_status: Option<i32>,
    pub hard_faults: u64,
    pub dns_queries: u32,
    pub dns_max_ms: i64,
    pub dns_domains: String,
}

/// Hourly rolled-up kernel I/O and launch metrics per process name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyProcessStat {
    pub bucket_hour: i64,
    pub process_name: String,
    pub launch_count: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub io_ops: u64,
    pub io_wait_ms: i64,
    pub dll_loads: u64,
    pub reg_ops: u64,
    pub net_bytes: u64,
    pub access_denied: u64,
    pub hard_faults: u64,
    pub dns_queries: u64,
    pub dns_failures: u64,
    pub dns_max_ms: i64,
    pub dns_domains: String,
    pub cpu_ms: u64,
    pub peak_ram_bytes: u64,
    pub max_handles: u32,
    pub max_threads: u32,
    pub crash_count: u64,
    pub peak_gpu_pct_x10: u32,
    pub peak_vram_bytes: u64,
    pub wakeups: u64,
    pub top_files: String,
    pub top_reg_keys: String,
}

/// Aggregated kernel driver DPC/ISR latency spikes per hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverLatencyStat {
    pub bucket_hour: i64,
    pub driver_name: String,
    pub kind: String,
    pub spike_count: u64,
    pub max_us: u64,
    pub total_us: u64,
}

/// Aggregated Windows Task Scheduler runs per hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskStat {
    pub bucket_hour: i64,
    pub task_name: String,
    pub action_name: String,
    pub run_count: u64,
    pub last_run_ms: i64,
}

/// Captured Flight Recorder snapshot triggered by a latency spike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpikeSnapshot {
    pub id: i64,
    pub detected_at_ms: i64,
    pub kind: String,
    pub pid: u32,
    pub process_name: String,
    pub severity_ms: i64,
    pub summary: String,
    pub events_json: String,
}

/// Comparison row produced by `win-trace diff <tag_a> <tag_b>`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessDiffRow {
    pub process_name: String,
    pub count_a: u64,
    pub count_b: u64,
    pub avg_ms_a: f64,
    pub avg_ms_b: f64,
    pub delta_ms: f64,
    pub delta_pct: f64,
    pub io_wait_a: f64,
    pub io_wait_b: f64,
}

/// High-level summary of stored telemetry in SQLite.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DbOverview {
    pub total_launches: u64,
    pub total_spikes: u64,
    pub distinct_processes: u64,
    pub db_size_bytes: u64,
}

/// Periodic CPU clock performance & thermal zone sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemHealthSample {
    pub ts_ms: i64,
    pub cpu_perf_pct_x10: u32,
    pub max_temp_c_x10: u32,
}

/// Critical/error event captured from Windows Event Log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemEventRow {
    pub ts_ms: i64,
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub level: u8,
    pub summary: String,
}

/// Detected monotonic RAM or handle growth trend across hours.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrendLeakRow {
    pub process_name: String,
    pub hours_seen: u32,
    pub first_ram_bytes: u64,
    pub last_ram_bytes: u64,
    pub first_handles: u32,
    pub last_handles: u32,
}

/// Autostart or scheduled-task entry joined with observed telemetry cost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StartupItem {
    pub source: String,
    pub name: String,
    pub command: String,
    pub exe_name: String,
    pub total_cpu_ms: u64,
    pub total_io_bytes: u64,
    pub total_reg_ops: u64,
    pub launch_count: u64,
}

/// Detailed telemetry view for a single process (`win-trace inspect`).
#[derive(Debug, Clone, Serialize)]
pub struct ProcessInspect {
    pub process_name: String,
    pub hours: u32,
    pub hourly: Vec<HourlyProcessStat>,
    pub recent_launches: Vec<LaunchSummary>,
    pub recent_spikes: Vec<SpikeSnapshot>,
}

/// Row returned by `query_spawn_storms` for automated diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnStormRow {
    pub process_name: String,
    pub parent_pid: u32,
    pub parent_name: String,
    pub command_line: String,
    pub count: u64,
    pub total_reg_ops: u64,
    pub total_write_bytes: u64,
}

/// Sort metric for `win-trace top`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopSort {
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

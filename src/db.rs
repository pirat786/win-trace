use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

use crate::model::{
    DbOverview, DriverLatencyStat, HourlyProcessStat, LaunchSummary, ProcessDiffRow,
    ProcessInspect, ScheduledTaskStat, SpawnStormRow, SpikeSnapshot, SystemEventRow,
    SystemHealthSample, TopSort, TrendLeakRow,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS launches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_tag TEXT,
    pid INTEGER NOT NULL,
    parent_pid INTEGER NOT NULL,
    parent_name TEXT NOT NULL DEFAULT '',
    process_name TEXT NOT NULL,
    command_line TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    startup_window_ms INTEGER NOT NULL,
    dll_count INTEGER NOT NULL,
    slowest_dll TEXT,
    slowest_dll_gap_ms INTEGER NOT NULL,
    io_read_bytes INTEGER NOT NULL,
    io_write_bytes INTEGER NOT NULL,
    io_ops INTEGER NOT NULL,
    total_io_wait_ms INTEGER NOT NULL,
    exit_at_ms INTEGER,
    reg_ops INTEGER NOT NULL DEFAULT 0,
    access_denied INTEGER NOT NULL DEFAULT 0,
    net_bytes INTEGER NOT NULL DEFAULT 0,
    net_hosts TEXT NOT NULL DEFAULT '',
    top_files TEXT NOT NULL DEFAULT '',
    top_reg_keys TEXT NOT NULL DEFAULT '',
    child_procs TEXT NOT NULL DEFAULT '',
    exit_status INTEGER,
    hard_faults INTEGER NOT NULL DEFAULT 0,
    dns_queries INTEGER NOT NULL DEFAULT 0,
    dns_max_ms INTEGER NOT NULL DEFAULT 0,
    dns_domains TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_launches_started ON launches(started_at_ms);
CREATE INDEX IF NOT EXISTS idx_launches_name ON launches(process_name);
CREATE INDEX IF NOT EXISTS idx_launches_tag ON launches(session_tag);

CREATE TABLE IF NOT EXISTS hourly_stats (
    bucket_hour INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    launch_count INTEGER NOT NULL,
    read_bytes INTEGER NOT NULL,
    write_bytes INTEGER NOT NULL,
    io_ops INTEGER NOT NULL,
    io_wait_ms INTEGER NOT NULL,
    dll_loads INTEGER NOT NULL,
    reg_ops INTEGER NOT NULL DEFAULT 0,
    net_bytes INTEGER NOT NULL DEFAULT 0,
    access_denied INTEGER NOT NULL DEFAULT 0,
    hard_faults INTEGER NOT NULL DEFAULT 0,
    dns_queries INTEGER NOT NULL DEFAULT 0,
    dns_failures INTEGER NOT NULL DEFAULT 0,
    dns_max_ms INTEGER NOT NULL DEFAULT 0,
    dns_domains TEXT NOT NULL DEFAULT '',
    cpu_ms INTEGER NOT NULL DEFAULT 0,
    peak_ram_bytes INTEGER NOT NULL DEFAULT 0,
    max_handles INTEGER NOT NULL DEFAULT 0,
    max_threads INTEGER NOT NULL DEFAULT 0,
    crash_count INTEGER NOT NULL DEFAULT 0,
    peak_gpu_pct_x10 INTEGER NOT NULL DEFAULT 0,
    peak_vram_bytes INTEGER NOT NULL DEFAULT 0,
    wakeups INTEGER NOT NULL DEFAULT 0,
    top_files TEXT NOT NULL DEFAULT '',
    top_reg_keys TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (bucket_hour, process_name)
);

CREATE TABLE IF NOT EXISTS driver_latency (
    bucket_hour INTEGER NOT NULL,
    driver_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    spike_count INTEGER NOT NULL,
    max_us INTEGER NOT NULL,
    total_us INTEGER NOT NULL,
    PRIMARY KEY (bucket_hour, driver_name, kind)
);

CREATE TABLE IF NOT EXISTS scheduled_tasks (
    bucket_hour INTEGER NOT NULL,
    task_name TEXT NOT NULL,
    action_name TEXT NOT NULL,
    run_count INTEGER NOT NULL,
    last_run_ms INTEGER NOT NULL,
    PRIMARY KEY (bucket_hour, task_name, action_name)
);

CREATE TABLE IF NOT EXISTS system_health (
    ts_ms INTEGER PRIMARY KEY,
    cpu_perf_pct_x10 INTEGER NOT NULL,
    max_temp_c_x10 INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_events (
    ts_ms INTEGER NOT NULL,
    channel TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    level INTEGER NOT NULL,
    summary TEXT NOT NULL,
    PRIMARY KEY (ts_ms, channel, provider, event_id)
);

CREATE INDEX IF NOT EXISTS idx_system_events_ts ON system_events(ts_ms);

CREATE TABLE IF NOT EXISTS spikes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    severity_ms INTEGER NOT NULL,
    summary TEXT NOT NULL,
    events_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_spikes_detected ON spikes(detected_at_ms);
"#;

/// Returns `%LOCALAPPDATA%\win-trace\trace.db`, falling back to `.\trace.db`.
pub fn default_db_path() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("win-trace").join("trace.db");
        }
    }
    PathBuf::from("trace.db")
}

/// SQLite-backed storage engine configured for high-throughput batched WAL writes.
pub struct TraceDb {
    conn: Connection,
    path: PathBuf,
}

impl TraceDb {
    /// Opens (or creates) the SQLite database at `path`, applying WAL pragmas and schema.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create DB directory {}", parent.display())
                })?;
            }
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite DB at {}", path.display()))?;

        Self::configure_and_migrate(&conn)?;

        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_and_migrate(&conn)?;
        Ok(Self {
            conn,
            path: PathBuf::from(":memory:"),
        })
    }

    fn configure_and_migrate(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA temp_store = MEMORY;
            ",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;

        // Idempotent v1 -> v2 -> v3 -> v4 column upgrades for pre-existing trace.db files.
        ensure_column(conn, "launches", "parent_name", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "launches", "reg_ops", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "launches", "access_denied", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "launches", "net_bytes", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "launches", "net_hosts", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "launches", "top_files", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "launches", "top_reg_keys", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "launches", "child_procs", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "launches", "exit_status", "INTEGER")?;
        ensure_column(conn, "launches", "hard_faults", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "launches", "dns_queries", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "launches", "dns_max_ms", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "launches", "dns_domains", "TEXT NOT NULL DEFAULT ''")?;

        ensure_column(conn, "hourly_stats", "reg_ops", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "net_bytes", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "access_denied", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "hard_faults", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "dns_queries", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "dns_failures", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "dns_max_ms", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "dns_domains", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "hourly_stats", "cpu_ms", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "peak_ram_bytes", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "max_handles", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "max_threads", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "crash_count", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "peak_gpu_pct_x10", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "peak_vram_bytes", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "wakeups", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, "hourly_stats", "top_files", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, "hourly_stats", "top_reg_keys", "TEXT NOT NULL DEFAULT ''")?;

        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a batch of launches, hourly rollups, spike snapshots, driver latency, task stats, and health samples in a single transaction.
    pub fn flush_batch(
        &mut self,
        launches: &[LaunchSummary],
        hourly: &[HourlyProcessStat],
        spikes: &[SpikeSnapshot],
        drivers: &[DriverLatencyStat],
        tasks: &[ScheduledTaskStat],
        health: &[SystemHealthSample],
    ) -> Result<()> {
        if launches.is_empty()
            && hourly.is_empty()
            && spikes.is_empty()
            && drivers.is_empty()
            && tasks.is_empty()
            && health.is_empty()
        {
            return Ok(());
        }

        let tx = self.conn.transaction()?;

        if !launches.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO launches (
                    session_tag, pid, parent_pid, parent_name, process_name, command_line,
                    started_at_ms, startup_window_ms, dll_count, slowest_dll,
                    slowest_dll_gap_ms, io_read_bytes, io_write_bytes, io_ops,
                    total_io_wait_ms, exit_at_ms, reg_ops, access_denied,
                    net_bytes, net_hosts, top_files, top_reg_keys, child_procs,
                    exit_status, hard_faults, dns_queries, dns_max_ms, dns_domains
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                    ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23,
                    ?24, ?25, ?26, ?27, ?28
                )",
            )?;
            for item in launches {
                stmt.execute(params![
                    item.session_tag,
                    item.pid as i64,
                    item.parent_pid as i64,
                    item.parent_name,
                    item.process_name,
                    item.command_line,
                    item.started_at_ms,
                    item.startup_window_ms,
                    item.dll_count as i64,
                    item.slowest_dll,
                    item.slowest_dll_gap_ms,
                    item.io_read_bytes as i64,
                    item.io_write_bytes as i64,
                    item.io_ops as i64,
                    item.total_io_wait_ms,
                    item.exit_at_ms,
                    item.reg_ops as i64,
                    item.access_denied as i64,
                    item.net_bytes as i64,
                    item.net_hosts,
                    item.top_files,
                    item.top_reg_keys,
                    item.child_procs,
                    item.exit_status,
                    item.hard_faults as i64,
                    item.dns_queries as i64,
                    item.dns_max_ms,
                    item.dns_domains,
                ])?;
            }
        }

        if !hourly.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO hourly_stats (
                    bucket_hour, process_name, launch_count, read_bytes,
                    write_bytes, io_ops, io_wait_ms, dll_loads,
                    reg_ops, net_bytes, access_denied, hard_faults,
                    dns_queries, dns_failures, dns_max_ms, dns_domains, cpu_ms,
                    peak_ram_bytes, max_handles, max_threads, crash_count,
                    peak_gpu_pct_x10, peak_vram_bytes, wakeups, top_files, top_reg_keys
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
                ON CONFLICT(bucket_hour, process_name) DO UPDATE SET
                    launch_count = hourly_stats.launch_count + excluded.launch_count,
                    read_bytes = hourly_stats.read_bytes + excluded.read_bytes,
                    write_bytes = hourly_stats.write_bytes + excluded.write_bytes,
                    io_ops = hourly_stats.io_ops + excluded.io_ops,
                    io_wait_ms = hourly_stats.io_wait_ms + excluded.io_wait_ms,
                    dll_loads = hourly_stats.dll_loads + excluded.dll_loads,
                    reg_ops = hourly_stats.reg_ops + excluded.reg_ops,
                    net_bytes = hourly_stats.net_bytes + excluded.net_bytes,
                    access_denied = hourly_stats.access_denied + excluded.access_denied,
                    hard_faults = hourly_stats.hard_faults + excluded.hard_faults,
                    dns_queries = hourly_stats.dns_queries + excluded.dns_queries,
                    dns_failures = hourly_stats.dns_failures + excluded.dns_failures,
                    dns_max_ms = MAX(hourly_stats.dns_max_ms, excluded.dns_max_ms),
                    dns_domains = CASE
                        WHEN excluded.dns_domains = '' THEN hourly_stats.dns_domains
                        WHEN hourly_stats.dns_domains = '' THEN excluded.dns_domains
                        WHEN LENGTH(hourly_stats.dns_domains) >= 200 THEN hourly_stats.dns_domains
                        WHEN INSTR(hourly_stats.dns_domains, excluded.dns_domains) > 0 THEN hourly_stats.dns_domains
                        ELSE SUBSTR(hourly_stats.dns_domains || ', ' || excluded.dns_domains, 1, 256)
                    END,
                    cpu_ms = hourly_stats.cpu_ms + excluded.cpu_ms,
                    peak_ram_bytes = MAX(hourly_stats.peak_ram_bytes, excluded.peak_ram_bytes),
                    max_handles = MAX(hourly_stats.max_handles, excluded.max_handles),
                    max_threads = MAX(hourly_stats.max_threads, excluded.max_threads),
                    crash_count = hourly_stats.crash_count + excluded.crash_count,
                    peak_gpu_pct_x10 = MAX(hourly_stats.peak_gpu_pct_x10, excluded.peak_gpu_pct_x10),
                    peak_vram_bytes = MAX(hourly_stats.peak_vram_bytes, excluded.peak_vram_bytes),
                    wakeups = hourly_stats.wakeups + excluded.wakeups,
                    top_files = CASE
                        WHEN excluded.top_files != '' THEN excluded.top_files
                        ELSE hourly_stats.top_files
                    END,
                    top_reg_keys = CASE
                        WHEN excluded.top_reg_keys != '' THEN excluded.top_reg_keys
                        ELSE hourly_stats.top_reg_keys
                    END",
            )?;
            for item in hourly {
                stmt.execute(params![
                    item.bucket_hour,
                    item.process_name,
                    item.launch_count as i64,
                    item.read_bytes as i64,
                    item.write_bytes as i64,
                    item.io_ops as i64,
                    item.io_wait_ms,
                    item.dll_loads as i64,
                    item.reg_ops as i64,
                    item.net_bytes as i64,
                    item.access_denied as i64,
                    item.hard_faults as i64,
                    item.dns_queries as i64,
                    item.dns_failures as i64,
                    item.dns_max_ms,
                    item.dns_domains,
                    item.cpu_ms as i64,
                    item.peak_ram_bytes as i64,
                    item.max_handles as i64,
                    item.max_threads as i64,
                    item.crash_count as i64,
                    item.peak_gpu_pct_x10 as i64,
                    item.peak_vram_bytes as i64,
                    item.wakeups as i64,
                    item.top_files,
                    item.top_reg_keys,
                ])?;
            }
        }

        if !spikes.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO spikes (
                    detected_at_ms, kind, pid, process_name, severity_ms, summary, events_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for item in spikes {
                stmt.execute(params![
                    item.detected_at_ms,
                    item.kind,
                    item.pid as i64,
                    item.process_name,
                    item.severity_ms,
                    item.summary,
                    item.events_json,
                ])?;
            }
        }

        if !drivers.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO driver_latency (
                    bucket_hour, driver_name, kind, spike_count, max_us, total_us
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT(bucket_hour, driver_name, kind) DO UPDATE SET
                    spike_count = driver_latency.spike_count + excluded.spike_count,
                    max_us = MAX(driver_latency.max_us, excluded.max_us),
                    total_us = driver_latency.total_us + excluded.total_us",
            )?;
            for item in drivers {
                stmt.execute(params![
                    item.bucket_hour,
                    item.driver_name,
                    item.kind,
                    item.spike_count as i64,
                    item.max_us as i64,
                    item.total_us as i64,
                ])?;
            }
        }

        if !tasks.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO scheduled_tasks (
                    bucket_hour, task_name, action_name, run_count, last_run_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT(bucket_hour, task_name, action_name) DO UPDATE SET
                    run_count = scheduled_tasks.run_count + excluded.run_count,
                    last_run_ms = MAX(scheduled_tasks.last_run_ms, excluded.last_run_ms)",
            )?;
            for item in tasks {
                stmt.execute(params![
                    item.bucket_hour,
                    item.task_name,
                    item.action_name,
                    item.run_count as i64,
                    item.last_run_ms,
                ])?;
            }
        }

        if !health.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO system_health (ts_ms, cpu_perf_pct_x10, max_temp_c_x10)
                 VALUES (?1, ?2, ?3)",
            )?;
            for item in health {
                stmt.execute(params![
                    item.ts_ms,
                    item.cpu_perf_pct_x10 as i64,
                    item.max_temp_c_x10 as i64,
                ])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// Inserts collected Windows Event Log entries deduplicated by timestamp/channel/provider/id.
    pub fn flush_system_events(&mut self, events: &[SystemEventRow]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO system_events (
                    ts_ms, channel, provider, event_id, level, summary
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for ev in events {
                stmt.execute(params![
                    ev.ts_ms,
                    ev.channel,
                    ev.provider,
                    ev.event_id as i64,
                    ev.level as i64,
                    ev.summary,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes telemetry rows older than `retention_days` relative to current UTC time.
    pub fn prune_older_than(&self, retention_days: u32) -> Result<usize> {
        let now_ms = Utc::now().timestamp_millis();
        self.prune_older_than_at(now_ms, retention_days)
    }

    pub(crate) fn prune_older_than_at(
        &self,
        now_ms: i64,
        retention_days: u32,
    ) -> Result<usize> {
        let cutoff_ms = now_ms - (retention_days as i64) * 86_400_000;
        let cutoff_hour = cutoff_ms / 3_600_000;

        let mut deleted = 0usize;
        deleted += self
            .conn
            .execute("DELETE FROM launches WHERE started_at_ms < ?1", params![cutoff_ms])?;
        deleted += self
            .conn
            .execute("DELETE FROM spikes WHERE detected_at_ms < ?1", params![cutoff_ms])?;
        deleted += self
            .conn
            .execute("DELETE FROM hourly_stats WHERE bucket_hour < ?1", params![cutoff_hour])?;
        deleted += self
            .conn
            .execute("DELETE FROM driver_latency WHERE bucket_hour < ?1", params![cutoff_hour])?;
        deleted += self
            .conn
            .execute("DELETE FROM scheduled_tasks WHERE bucket_hour < ?1", params![cutoff_hour])?;
        deleted += self
            .conn
            .execute("DELETE FROM system_health WHERE ts_ms < ?1", params![cutoff_ms])?;
        deleted += self
            .conn
            .execute("DELETE FROM system_events WHERE ts_ms < ?1", params![cutoff_ms])?;
        Ok(deleted)
    }

    /// Returns the slowest launches since `since_ms`, ordered by `startup_window_ms` descending.
    pub fn query_slowest_launches(
        &self,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<LaunchSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_tag, pid, parent_pid, parent_name, process_name, command_line,
                    started_at_ms, startup_window_ms, dll_count, slowest_dll,
                    slowest_dll_gap_ms, io_read_bytes, io_write_bytes, io_ops,
                    total_io_wait_ms, exit_at_ms, reg_ops, access_denied,
                    net_bytes, net_hosts, top_files, top_reg_keys, child_procs,
                    exit_status, hard_faults, dns_queries, dns_max_ms, dns_domains
             FROM launches
             WHERE started_at_ms >= ?1
             ORDER BY startup_window_ms DESC, total_io_wait_ms DESC
             LIMIT ?2",
        )?;

        let rows = stmt.query_map(params![since_ms, limit as i64], |row| {
            Ok(LaunchSummary {
                id: row.get(0)?,
                session_tag: row.get(1)?,
                pid: row.get::<_, i64>(2)? as u32,
                parent_pid: row.get::<_, i64>(3)? as u32,
                parent_name: row.get(4)?,
                process_name: row.get(5)?,
                command_line: row.get(6)?,
                started_at_ms: row.get(7)?,
                startup_window_ms: row.get(8)?,
                dll_count: row.get::<_, i64>(9)? as u32,
                slowest_dll: row.get(10)?,
                slowest_dll_gap_ms: row.get(11)?,
                io_read_bytes: row.get::<_, i64>(12)? as u64,
                io_write_bytes: row.get::<_, i64>(13)? as u64,
                io_ops: row.get::<_, i64>(14)? as u64,
                total_io_wait_ms: row.get(15)?,
                exit_at_ms: row.get(16)?,
                reg_ops: row.get::<_, i64>(17)? as u64,
                access_denied: row.get::<_, i64>(18)? as u32,
                net_bytes: row.get::<_, i64>(19)? as u64,
                net_hosts: row.get(20)?,
                top_files: row.get(21)?,
                top_reg_keys: row.get(22)?,
                child_procs: row.get(23)?,
                exit_status: row.get(24)?,
                hard_faults: row.get::<_, i64>(25)? as u64,
                dns_queries: row.get::<_, i64>(26)? as u32,
                dns_max_ms: row.get(27)?,
                dns_domains: row.get(28)?,
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Aggregates hourly stats per process name since `since_hour` (Unix epoch hour).
    pub fn query_top_processes(
        &self,
        since_hour: i64,
        sort_by: TopSort,
        limit: usize,
    ) -> Result<Vec<HourlyProcessStat>> {
        let order_col = match sort_by {
            TopSort::IoWait => "total_wait DESC",
            TopSort::Bytes => "(total_read + total_write) DESC",
            TopSort::Ops => "total_ops DESC",
            TopSort::Launches => "total_launches DESC",
            TopSort::RegOps => "total_reg DESC",
            TopSort::Network => "total_net DESC",
            TopSort::Cpu => "total_cpu DESC",
            TopSort::Ram => "peak_ram DESC",
            TopSort::Handles => "peak_handles DESC",
            TopSort::HardFaults => "total_faults DESC",
            TopSort::Dns => "total_dns DESC, max_dns_ms DESC",
            TopSort::Gpu => "peak_gpu_x10 DESC, peak_vram DESC",
            TopSort::Vram => "peak_vram DESC, peak_gpu_x10 DESC",
        };

        let sql = format!(
            "SELECT
                MIN(bucket_hour) AS first_hour,
                process_name,
                SUM(launch_count) AS total_launches,
                SUM(read_bytes) AS total_read,
                SUM(write_bytes) AS total_write,
                SUM(io_ops) AS total_ops,
                SUM(io_wait_ms) AS total_wait,
                SUM(dll_loads) AS total_dlls,
                SUM(reg_ops) AS total_reg,
                SUM(net_bytes) AS total_net,
                SUM(access_denied) AS total_denied,
                SUM(hard_faults) AS total_faults,
                SUM(dns_queries) AS total_dns,
                SUM(dns_failures) AS total_dns_fail,
                MAX(dns_max_ms) AS max_dns_ms,
                MAX(dns_domains) AS sample_dns_domains,
                SUM(cpu_ms) AS total_cpu,
                MAX(peak_ram_bytes) AS peak_ram,
                MAX(max_handles) AS peak_handles,
                MAX(max_threads) AS peak_threads,
                SUM(crash_count) AS total_crashes,
                MAX(peak_gpu_pct_x10) AS peak_gpu_x10,
                MAX(peak_vram_bytes) AS peak_vram,
                SUM(wakeups) AS total_wakeups,
                MAX(top_files) AS top_files_sample,
                MAX(top_reg_keys) AS top_reg_sample
             FROM hourly_stats
             WHERE bucket_hour >= ?1
             GROUP BY process_name
             ORDER BY {order_col}
             LIMIT ?2"
        );

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![since_hour, limit as i64], |row| {
            Ok(HourlyProcessStat {
                bucket_hour: row.get(0)?,
                process_name: row.get(1)?,
                launch_count: row.get::<_, i64>(2)? as u64,
                read_bytes: row.get::<_, i64>(3)? as u64,
                write_bytes: row.get::<_, i64>(4)? as u64,
                io_ops: row.get::<_, i64>(5)? as u64,
                io_wait_ms: row.get(6)?,
                dll_loads: row.get::<_, i64>(7)? as u64,
                reg_ops: row.get::<_, i64>(8)? as u64,
                net_bytes: row.get::<_, i64>(9)? as u64,
                access_denied: row.get::<_, i64>(10)? as u64,
                hard_faults: row.get::<_, i64>(11)? as u64,
                dns_queries: row.get::<_, i64>(12)? as u64,
                dns_failures: row.get::<_, i64>(13)? as u64,
                dns_max_ms: row.get(14)?,
                dns_domains: row.get(15)?,
                cpu_ms: row.get::<_, i64>(16)? as u64,
                peak_ram_bytes: row.get::<_, i64>(17)? as u64,
                max_handles: row.get::<_, i64>(18)? as u32,
                max_threads: row.get::<_, i64>(19)? as u32,
                crash_count: row.get::<_, i64>(20)? as u64,
                peak_gpu_pct_x10: row.get::<_, i64>(21)? as u32,
                peak_vram_bytes: row.get::<_, i64>(22)? as u64,
                wakeups: row.get::<_, i64>(23)? as u64,
                top_files: row.get(24)?,
                top_reg_keys: row.get(25)?,
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Aggregates top kernel drivers by peak DPC/ISR latency since `since_hour`.
    pub fn query_top_drivers(
        &self,
        since_hour: i64,
        limit: usize,
    ) -> Result<Vec<DriverLatencyStat>> {
        let mut stmt = self.conn.prepare(
            "SELECT
                MIN(bucket_hour) AS first_hour,
                driver_name,
                kind,
                SUM(spike_count) AS total_spikes,
                MAX(max_us) AS peak_us,
                SUM(total_us) AS sum_us
             FROM driver_latency
             WHERE bucket_hour >= ?1
             GROUP BY driver_name, kind
             ORDER BY peak_us DESC, sum_us DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_hour, limit as i64], |row| {
            Ok(DriverLatencyStat {
                bucket_hour: row.get(0)?,
                driver_name: row.get(1)?,
                kind: row.get(2)?,
                spike_count: row.get::<_, i64>(3)? as u64,
                max_us: row.get::<_, i64>(4)? as u64,
                total_us: row.get::<_, i64>(5)? as u64,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Aggregates Task Scheduler activations by task and action since `since_hour`.
    pub fn query_scheduled_tasks(
        &self,
        since_hour: i64,
        limit: usize,
    ) -> Result<Vec<ScheduledTaskStat>> {
        let mut stmt = self.conn.prepare(
            "SELECT
                MIN(bucket_hour) AS first_hour,
                task_name,
                action_name,
                SUM(run_count) AS total_runs,
                MAX(last_run_ms) AS latest_ms
             FROM scheduled_tasks
             WHERE bucket_hour >= ?1
               AND (
                 action_name != ''
                 OR NOT EXISTS (
                   SELECT 1 FROM scheduled_tasks s2
                   WHERE s2.bucket_hour >= ?1
                     AND s2.task_name = scheduled_tasks.task_name
                     AND s2.action_name != ''
                 )
               )
             GROUP BY task_name, action_name
             ORDER BY total_runs DESC, latest_ms DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_hour, limit as i64], |row| {
            Ok(ScheduledTaskStat {
                bucket_hour: row.get(0)?,
                task_name: row.get(1)?,
                action_name: row.get(2)?,
                run_count: row.get::<_, i64>(3)? as u64,
                last_run_ms: row.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Queries per-hour rollup rows, recent launches, and recent spikes matching `name_query`.
    pub fn query_process_inspect(
        &self,
        name_query: &str,
        since_ms: i64,
        since_hour: i64,
    ) -> Result<ProcessInspect> {
        let mut h_stmt = self.conn.prepare(
            "SELECT
                bucket_hour, process_name, launch_count, read_bytes, write_bytes, io_ops,
                io_wait_ms, dll_loads, reg_ops, net_bytes, access_denied, hard_faults,
                dns_queries, dns_failures, dns_max_ms, dns_domains, cpu_ms,
                peak_ram_bytes, max_handles, max_threads, crash_count,
                peak_gpu_pct_x10, peak_vram_bytes, wakeups, top_files, top_reg_keys
             FROM hourly_stats
             WHERE bucket_hour >= ?1 AND INSTR(LOWER(process_name), LOWER(?2)) > 0
             ORDER BY bucket_hour ASC",
        )?;
        let hourly = h_stmt
            .query_map(params![since_hour, name_query], |row| {
                Ok(HourlyProcessStat {
                    bucket_hour: row.get(0)?,
                    process_name: row.get(1)?,
                    launch_count: row.get::<_, i64>(2)? as u64,
                    read_bytes: row.get::<_, i64>(3)? as u64,
                    write_bytes: row.get::<_, i64>(4)? as u64,
                    io_ops: row.get::<_, i64>(5)? as u64,
                    io_wait_ms: row.get(6)?,
                    dll_loads: row.get::<_, i64>(7)? as u64,
                    reg_ops: row.get::<_, i64>(8)? as u64,
                    net_bytes: row.get::<_, i64>(9)? as u64,
                    access_denied: row.get::<_, i64>(10)? as u64,
                    hard_faults: row.get::<_, i64>(11)? as u64,
                    dns_queries: row.get::<_, i64>(12)? as u64,
                    dns_failures: row.get::<_, i64>(13)? as u64,
                    dns_max_ms: row.get(14)?,
                    dns_domains: row.get(15)?,
                    cpu_ms: row.get::<_, i64>(16)? as u64,
                    peak_ram_bytes: row.get::<_, i64>(17)? as u64,
                    max_handles: row.get::<_, i64>(18)? as u32,
                    max_threads: row.get::<_, i64>(19)? as u32,
                    crash_count: row.get::<_, i64>(20)? as u64,
                    peak_gpu_pct_x10: row.get::<_, i64>(21)? as u32,
                    peak_vram_bytes: row.get::<_, i64>(22)? as u64,
                    wakeups: row.get::<_, i64>(23)? as u64,
                    top_files: row.get(24)?,
                    top_reg_keys: row.get(25)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut l_stmt = self.conn.prepare(
            "SELECT id, session_tag, pid, parent_pid, parent_name, process_name, command_line,
                    started_at_ms, startup_window_ms, dll_count, slowest_dll,
                    slowest_dll_gap_ms, io_read_bytes, io_write_bytes, io_ops,
                    total_io_wait_ms, exit_at_ms, reg_ops, access_denied,
                    net_bytes, net_hosts, top_files, top_reg_keys, child_procs,
                    exit_status, hard_faults, dns_queries, dns_max_ms, dns_domains
             FROM launches
             WHERE started_at_ms >= ?1 AND INSTR(LOWER(process_name), LOWER(?2)) > 0
             ORDER BY started_at_ms DESC
             LIMIT 15",
        )?;
        let recent_launches = l_stmt
            .query_map(params![since_ms, name_query], |row| {
                Ok(LaunchSummary {
                    id: row.get(0)?,
                    session_tag: row.get(1)?,
                    pid: row.get::<_, i64>(2)? as u32,
                    parent_pid: row.get::<_, i64>(3)? as u32,
                    parent_name: row.get(4)?,
                    process_name: row.get(5)?,
                    command_line: row.get(6)?,
                    started_at_ms: row.get(7)?,
                    startup_window_ms: row.get(8)?,
                    dll_count: row.get::<_, i64>(9)? as u32,
                    slowest_dll: row.get(10)?,
                    slowest_dll_gap_ms: row.get(11)?,
                    io_read_bytes: row.get::<_, i64>(12)? as u64,
                    io_write_bytes: row.get::<_, i64>(13)? as u64,
                    io_ops: row.get::<_, i64>(14)? as u64,
                    total_io_wait_ms: row.get(15)?,
                    exit_at_ms: row.get(16)?,
                    reg_ops: row.get::<_, i64>(17)? as u64,
                    access_denied: row.get::<_, i64>(18)? as u32,
                    net_bytes: row.get::<_, i64>(19)? as u64,
                    net_hosts: row.get(20)?,
                    top_files: row.get(21)?,
                    top_reg_keys: row.get(22)?,
                    child_procs: row.get(23)?,
                    exit_status: row.get(24)?,
                    hard_faults: row.get::<_, i64>(25)? as u64,
                    dns_queries: row.get::<_, i64>(26)? as u32,
                    dns_max_ms: row.get(27)?,
                    dns_domains: row.get(28)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut s_stmt = self.conn.prepare(
            "SELECT id, detected_at_ms, kind, pid, process_name, severity_ms, summary, events_json
             FROM spikes
             WHERE detected_at_ms >= ?1 AND INSTR(LOWER(process_name), LOWER(?2)) > 0
             ORDER BY detected_at_ms DESC
             LIMIT 15",
        )?;
        let recent_spikes = s_stmt
            .query_map(params![since_ms, name_query], |row| {
                Ok(SpikeSnapshot {
                    id: row.get(0)?,
                    detected_at_ms: row.get(1)?,
                    kind: row.get(2)?,
                    pid: row.get::<_, i64>(3)? as u32,
                    process_name: row.get(4)?,
                    severity_ms: row.get(5)?,
                    summary: row.get(6)?,
                    events_json: row.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let hours = ((Utc::now().timestamp_millis() - since_ms).max(0) / 3_600_000) as u32;
        Ok(ProcessInspect {
            process_name: name_query.to_string(),
            hours: hours.max(1),
            hourly,
            recent_launches,
            recent_spikes,
        })
    }

    /// Detects processes whose peak RAM or handles grew substantially between their earliest and latest hour.
    pub fn query_leak_trends(&self, since_hour: i64) -> Result<Vec<TrendLeakRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT process_name, peak_ram_bytes, max_handles
             FROM hourly_stats
             WHERE bucket_hour >= ?1 AND (peak_ram_bytes > 0 OR max_handles > 0)
             ORDER BY process_name ASC, bucket_hour ASC",
        )?;

        struct Acc {
            hours_seen: u32,
            first_ram: u64,
            last_ram: u64,
            first_handles: u32,
            last_handles: u32,
        }

        let mut current_name: Option<String> = None;
        let mut current: Option<Acc> = None;
        let mut out = Vec::new();

        let flush_acc = |name: String, acc: Acc, out: &mut Vec<TrendLeakRow>| {
            if acc.hours_seen < 3 {
                return;
            }
            let ram_grew = acc.first_ram > 0
                && acc.last_ram >= acc.first_ram.saturating_mul(3) / 2
                && acc.last_ram.saturating_sub(acc.first_ram) >= 100 * 1024 * 1024;
            let handles_grew = acc.first_handles > 0
                && acc.last_handles >= acc.first_handles.saturating_mul(3) / 2
                && acc.last_handles.saturating_sub(acc.first_handles) >= 500;
            if ram_grew || handles_grew {
                out.push(TrendLeakRow {
                    process_name: name,
                    hours_seen: acc.hours_seen,
                    first_ram_bytes: acc.first_ram,
                    last_ram_bytes: acc.last_ram,
                    first_handles: acc.first_handles,
                    last_handles: acc.last_handles,
                });
            }
        };

        let mut rows = stmt.query(params![since_hour])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let ram = row.get::<_, i64>(1)? as u64;
            let handles = row.get::<_, i64>(2)? as u32;
            if current_name.as_deref() != Some(&name) {
                if let (Some(prev_name), Some(prev_acc)) = (current_name.take(), current.take()) {
                    flush_acc(prev_name, prev_acc, &mut out);
                }
                current_name = Some(name);
                current = Some(Acc {
                    hours_seen: 1,
                    first_ram: ram,
                    last_ram: ram,
                    first_handles: handles,
                    last_handles: handles,
                });
            } else if let Some(acc) = current.as_mut() {
                acc.hours_seen += 1;
                if ram > 0 {
                    if acc.first_ram == 0 {
                        acc.first_ram = ram;
                    }
                    acc.last_ram = ram;
                }
                if handles > 0 {
                    if acc.first_handles == 0 {
                        acc.first_handles = handles;
                    }
                    acc.last_handles = handles;
                }
            }
        }
        if let (Some(prev_name), Some(prev_acc)) = (current_name, current) {
            flush_acc(prev_name, prev_acc, &mut out);
        }

        out.sort_by(|a, b| {
            let da = a.last_ram_bytes.saturating_sub(a.first_ram_bytes);
            let db = b.last_ram_bytes.saturating_sub(b.first_ram_bytes);
            db.cmp(&da)
        });
        Ok(out)
    }

    /// Queries periodic CPU clock performance & thermal zone samples since `since_ms`.
    pub fn query_system_health(
        &self,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<SystemHealthSample>> {
        let mut stmt = self.conn.prepare(
            "SELECT ts_ms, cpu_perf_pct_x10, max_temp_c_x10
             FROM system_health
             WHERE ts_ms >= ?1
             ORDER BY ts_ms DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_ms, limit as i64], |row| {
            Ok(SystemHealthSample {
                ts_ms: row.get(0)?,
                cpu_perf_pct_x10: row.get::<_, i64>(1)? as u32,
                max_temp_c_x10: row.get::<_, i64>(2)? as u32,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Queries captured Windows Event Log errors since `since_ms`, newest first.
    pub fn query_system_events(
        &self,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<SystemEventRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT ts_ms, channel, provider, event_id, level, summary
             FROM system_events
             WHERE ts_ms >= ?1
             ORDER BY ts_ms DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_ms, limit as i64], |row| {
            Ok(SystemEventRow {
                ts_ms: row.get(0)?,
                channel: row.get(1)?,
                provider: row.get(2)?,
                event_id: row.get::<_, i64>(3)? as u32,
                level: row.get::<_, i64>(4)? as u8,
                summary: row.get(5)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Finds repeatedly spawned processes (`>= min_count`) grouped by `(process_name, parent_pid, command_line)`.
    pub fn query_spawn_storms(
        &self,
        since_ms: i64,
        min_count: u64,
    ) -> Result<Vec<SpawnStormRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT process_name, parent_pid, MAX(parent_name) AS p_name, command_line,
                    COUNT(*) AS cnt,
                    SUM(reg_ops) AS total_reg,
                    SUM(io_write_bytes) AS total_write
             FROM launches
             WHERE started_at_ms >= ?1
             GROUP BY process_name, parent_pid, command_line
             HAVING cnt >= ?2
             ORDER BY cnt DESC, total_write DESC
             LIMIT 20",
        )?;

        let rows = stmt.query_map(params![since_ms, min_count as i64], |row| {
            Ok(SpawnStormRow {
                process_name: row.get(0)?,
                parent_pid: row.get::<_, i64>(1)? as u32,
                parent_name: row.get(2)?,
                command_line: row.get(3)?,
                count: row.get::<_, i64>(4)? as u64,
                total_reg_ops: row.get::<_, i64>(5)? as u64,
                total_write_bytes: row.get::<_, i64>(6)? as u64,
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Lists recorded latency spike snapshots since `since_ms`, newest first.
    pub fn query_spikes(&self, since_ms: i64, limit: usize) -> Result<Vec<SpikeSnapshot>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, detected_at_ms, kind, pid, process_name, severity_ms, summary, events_json
             FROM spikes
             WHERE detected_at_ms >= ?1
             ORDER BY detected_at_ms DESC
             LIMIT ?2",
        )?;

        let rows = stmt.query_map(params![since_ms, limit as i64], |row| {
            Ok(SpikeSnapshot {
                id: row.get(0)?,
                detected_at_ms: row.get(1)?,
                kind: row.get(2)?,
                pid: row.get::<_, i64>(3)? as u32,
                process_name: row.get(4)?,
                severity_ms: row.get(5)?,
                summary: row.get(6)?,
                events_json: row.get(7)?,
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Fetches a single spike snapshot by its primary key.
    pub fn get_spike_by_id(&self, id: i64) -> Result<Option<SpikeSnapshot>> {
        self.conn
            .query_row(
                "SELECT id, detected_at_ms, kind, pid, process_name, severity_ms, summary, events_json
                 FROM spikes
                 WHERE id = ?1",
                params![id],
                |row| {
                    Ok(SpikeSnapshot {
                        id: row.get(0)?,
                        detected_at_ms: row.get(1)?,
                        kind: row.get(2)?,
                        pid: row.get::<_, i64>(3)? as u32,
                        process_name: row.get(4)?,
                        severity_ms: row.get(5)?,
                        summary: row.get(6)?,
                        events_json: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Compares launch startup durations and I/O wait between two `session_tag` values.
    pub fn query_diff(&self, tag_a: &str, tag_b: &str) -> Result<Vec<ProcessDiffRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT
                a.process_name,
                a.cnt,
                b.cnt,
                a.avg_startup,
                b.avg_startup,
                a.avg_io_wait,
                b.avg_io_wait
             FROM (
                SELECT process_name, COUNT(*) AS cnt,
                       AVG(startup_window_ms) AS avg_startup,
                       AVG(total_io_wait_ms) AS avg_io_wait
                FROM launches
                WHERE session_tag = ?1
                GROUP BY process_name
             ) a
             INNER JOIN (
                SELECT process_name, COUNT(*) AS cnt,
                       AVG(startup_window_ms) AS avg_startup,
                       AVG(total_io_wait_ms) AS avg_io_wait
                FROM launches
                WHERE session_tag = ?2
                GROUP BY process_name
             ) b ON a.process_name = b.process_name
             ORDER BY ABS(b.avg_startup - a.avg_startup) DESC",
        )?;

        let rows = stmt.query_map(params![tag_a, tag_b], |row| {
            let avg_a: f64 = row.get(3)?;
            let avg_b: f64 = row.get(4)?;
            let delta_ms = avg_b - avg_a;
            let delta_pct = if avg_a.abs() > f64::EPSILON {
                (delta_ms / avg_a) * 100.0
            } else {
                0.0
            };

            Ok(ProcessDiffRow {
                process_name: row.get(0)?,
                count_a: row.get::<_, i64>(1)? as u64,
                count_b: row.get::<_, i64>(2)? as u64,
                avg_ms_a: avg_a,
                avg_ms_b: avg_b,
                delta_ms,
                delta_pct,
                io_wait_a: row.get(5)?,
                io_wait_b: row.get(6)?,
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Returns high-level counts and database file size for the report header.
    pub fn db_overview(&self, since_ms: i64) -> Result<DbOverview> {
        let total_launches: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM launches WHERE started_at_ms >= ?1",
            params![since_ms],
            |r| r.get(0),
        )?;
        let total_spikes: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM spikes WHERE detected_at_ms >= ?1",
            params![since_ms],
            |r| r.get(0),
        )?;
        let since_hour = since_ms / 3_600_000;
        let distinct_processes: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT process_name) FROM hourly_stats WHERE bucket_hour >= ?1",
            params![since_hour],
            |r| r.get(0),
        )?;

        let db_size_bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);

        Ok(DbOverview {
            total_launches: total_launches as u64,
            total_spikes: total_spikes as u64,
            distinct_processes: distinct_processes as u64,
            db_size_bytes,
        })
    }

    /// Checkpoints WAL and runs `VACUUM` to reclaim disk space, returning `(before, after)` bytes.
    pub fn compact_db(&self) -> Result<(u64, u64)> {
        let before = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        let after = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        Ok((before, after))
    }

    /// Prunes the oldest 10% of `spikes` and `launches` if `db + wal` exceeds `max_bytes`.
    pub fn enforce_size_limit(&self, max_bytes: u64) -> Result<usize> {
        if max_bytes == 0 {
            return Ok(0);
        }
        let main_bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let wal_path = PathBuf::from(format!("{}-wal", self.path.display()));
        let wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        if main_bytes.saturating_add(wal_bytes) <= max_bytes {
            return Ok(0);
        }

        let mut deleted = 0usize;
        deleted += self.conn.execute(
            "DELETE FROM spikes WHERE id IN (
                SELECT id FROM spikes ORDER BY detected_at_ms ASC
                LIMIT MAX(1, (SELECT COUNT(*) FROM spikes) / 10)
            )",
            [],
        )?;
        deleted += self.conn.execute(
            "DELETE FROM launches WHERE id IN (
                SELECT id FROM launches ORDER BY started_at_ms ASC
                LIMIT MAX(1, (SELECT COUNT(*) FROM launches) / 10)
            )",
            [],
        )?;

        if deleted > 0 {
            self.conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        }
        Ok(deleted)
    }
}

fn ensure_column(conn: &Connection, table: &str, column: &str, ddl: &str) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if !cols.iter().any(|c| c == column) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"), [])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_launch(
        tag: Option<&str>,
        name: &str,
        started_at_ms: i64,
        startup_ms: i64,
    ) -> LaunchSummary {
        LaunchSummary {
            id: 0,
            session_tag: tag.map(str::to_string),
            pid: 1000,
            parent_pid: 400,
            parent_name: "services.exe".to_string(),
            process_name: name.to_string(),
            command_line: format!("{name} --flag"),
            started_at_ms,
            startup_window_ms: startup_ms,
            dll_count: 12,
            slowest_dll: Some("ShellExt.dll".to_string()),
            slowest_dll_gap_ms: 145,
            io_read_bytes: 4096,
            io_write_bytes: 512,
            io_ops: 24,
            total_io_wait_ms: 88,
            exit_at_ms: Some(started_at_ms + startup_ms),
            reg_ops: 42,
            access_denied: 2,
            net_bytes: 1024,
            net_hosts: "1.1.1.1:443".to_string(),
            top_files: "desktop.ini (3)".to_string(),
            top_reg_keys: r"HKLM\...\Policies (5)".to_string(),
            child_procs: "cmd.exe(2000)".to_string(),
            exit_status: Some(0),
            hard_faults: 3,
            dns_queries: 2,
            dns_max_ms: 45,
            dns_domains: "example.com".to_string(),
        }
    }

    #[test]
    fn wal_mode_and_batched_writes_work() {
        let dir = tempfile_path("wal_test.db");
        let mut db = TraceDb::open(&dir).expect("open db");

        let mode: String = db
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        let launches = vec![
            sample_launch(Some("before"), "explorer.exe", 10_000, 420),
            sample_launch(Some("before"), "code.exe", 12_000, 890),
        ];
        let hourly = vec![HourlyProcessStat {
            bucket_hour: 100,
            process_name: "explorer.exe".to_string(),
            launch_count: 1,
            read_bytes: 1024,
            write_bytes: 256,
            io_ops: 5,
            io_wait_ms: 30,
            dll_loads: 10,
            reg_ops: 50,
            net_bytes: 2048,
            access_denied: 3,
            hard_faults: 4,
            dns_queries: 5,
            dns_failures: 1,
            dns_max_ms: 120,
            dns_domains: "example.com".to_string(),
            cpu_ms: 500,
            peak_ram_bytes: 128 * 1024 * 1024,
            max_handles: 300,
            max_threads: 16,
            crash_count: 1,
            peak_gpu_pct_x10: 250,
            peak_vram_bytes: 512 * 1024 * 1024,
            wakeups: 7,
            top_files: "desktop.ini (3)".to_string(),
            top_reg_keys: r"HKLM\...\Policies (5)".to_string(),
        }];
        let spikes = vec![SpikeSnapshot {
            id: 0,
            detected_at_ms: 11_000,
            kind: "slow_launch".to_string(),
            pid: 1000,
            process_name: "code.exe".to_string(),
            severity_ms: 890,
            summary: "code.exe startup took 890 ms".to_string(),
            events_json: "[]".to_string(),
        }];
        let drivers = vec![DriverLatencyStat {
            bucket_hour: 100,
            driver_name: "nvlddmkm.sys".to_string(),
            kind: "DPC".to_string(),
            spike_count: 2,
            max_us: 3500,
            total_us: 5000,
        }];
        let tasks = vec![
            ScheduledTaskStat {
                bucket_hour: 100,
                task_name: r"\Demo\Heartbeat".to_string(),
                action_name: "pwsh.exe".to_string(),
                run_count: 3,
                last_run_ms: 15_000,
            },
            ScheduledTaskStat {
                bucket_hour: 100,
                task_name: r"\Demo\Heartbeat".to_string(),
                action_name: String::new(),
                run_count: 3,
                last_run_ms: 15_000,
            },
        ];
        let health = vec![SystemHealthSample {
            ts_ms: 12_000,
            cpu_perf_pct_x10: 980,
            max_temp_c_x10: 610,
        }];

        db.flush_batch(&launches, &hourly, &spikes, &drivers, &tasks, &health)
            .unwrap();
        db.flush_batch(&[], &hourly, &[], &drivers, &tasks, &[])
            .unwrap();
        db.flush_system_events(&[SystemEventRow {
            ts_ms: 12_500,
            channel: "Application".to_string(),
            provider: "Application Error".to_string(),
            event_id: 1000,
            level: 2,
            summary: "AppName=demo.exe".to_string(),
        }])
        .unwrap();

        let top = db.query_top_processes(0, TopSort::RegOps, 10).unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].launch_count, 2);
        assert_eq!(top[0].read_bytes, 2048);
        assert_eq!(top[0].io_wait_ms, 60);
        assert_eq!(top[0].reg_ops, 100);
        assert_eq!(top[0].net_bytes, 4096);
        assert_eq!(top[0].access_denied, 6);
        assert_eq!(top[0].hard_faults, 8);
        assert_eq!(top[0].dns_queries, 10);
        assert_eq!(top[0].dns_failures, 2);
        assert_eq!(top[0].dns_max_ms, 120);
        assert_eq!(top[0].cpu_ms, 1000);
        assert_eq!(top[0].peak_ram_bytes, 128 * 1024 * 1024);
        assert_eq!(top[0].max_handles, 300);
        assert_eq!(top[0].crash_count, 2);
        assert_eq!(top[0].peak_gpu_pct_x10, 250);
        assert_eq!(top[0].peak_vram_bytes, 512 * 1024 * 1024);
        assert_eq!(top[0].wakeups, 14);

        let top_drivers = db.query_top_drivers(0, 5).unwrap();
        assert_eq!(top_drivers.len(), 1);
        assert_eq!(top_drivers[0].spike_count, 4);
        assert_eq!(top_drivers[0].max_us, 3500);

        let top_tasks = db.query_scheduled_tasks(0, 5).unwrap();
        assert_eq!(top_tasks.len(), 1);
        assert_eq!(top_tasks[0].run_count, 6);
        assert_eq!(top_tasks[0].action_name, "pwsh.exe");

        let health_rows = db.query_system_health(0, 10).unwrap();
        assert_eq!(health_rows.len(), 1);
        assert_eq!(health_rows[0].max_temp_c_x10, 610);

        let ev_rows = db.query_system_events(0, 10).unwrap();
        assert_eq!(ev_rows.len(), 1);
        assert_eq!(ev_rows[0].event_id, 1000);

        let inspected = db.query_process_inspect("explorer", 0, 0).unwrap();
        assert_eq!(inspected.hourly.len(), 1);
        assert_eq!(inspected.recent_launches.len(), 1);

        let slowest = db.query_slowest_launches(0, 5).unwrap();
        assert_eq!(slowest.len(), 2);
        assert_eq!(slowest[0].process_name, "code.exe");
        assert_eq!(slowest[0].reg_ops, 42);
        assert_eq!(slowest[0].access_denied, 2);
        assert_eq!(slowest[0].net_hosts, "1.1.1.1:443");

        let got_spikes = db.query_spikes(0, 5).unwrap();
        assert_eq!(got_spikes.len(), 1);
        assert!(db.get_spike_by_id(got_spikes[0].id).unwrap().is_some());

        drop(db);
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn v1_schema_migrates_cleanly_to_v2() {
        let dir = tempfile_path("v1_migrate.db");
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        {
            let raw = Connection::open(&dir).unwrap();
            raw.execute_batch(
                "
                CREATE TABLE launches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_tag TEXT,
                    pid INTEGER NOT NULL,
                    parent_pid INTEGER NOT NULL,
                    process_name TEXT NOT NULL,
                    command_line TEXT NOT NULL,
                    started_at_ms INTEGER NOT NULL,
                    startup_window_ms INTEGER NOT NULL,
                    dll_count INTEGER NOT NULL,
                    slowest_dll TEXT,
                    slowest_dll_gap_ms INTEGER NOT NULL,
                    io_read_bytes INTEGER NOT NULL,
                    io_write_bytes INTEGER NOT NULL,
                    io_ops INTEGER NOT NULL,
                    total_io_wait_ms INTEGER NOT NULL,
                    exit_at_ms INTEGER
                );
                CREATE TABLE hourly_stats (
                    bucket_hour INTEGER NOT NULL,
                    process_name TEXT NOT NULL,
                    launch_count INTEGER NOT NULL,
                    read_bytes INTEGER NOT NULL,
                    write_bytes INTEGER NOT NULL,
                    io_ops INTEGER NOT NULL,
                    io_wait_ms INTEGER NOT NULL,
                    dll_loads INTEGER NOT NULL,
                    PRIMARY KEY (bucket_hour, process_name)
                );
                INSERT INTO launches (
                    session_tag, pid, parent_pid, process_name, command_line,
                    started_at_ms, startup_window_ms, dll_count, slowest_dll,
                    slowest_dll_gap_ms, io_read_bytes, io_write_bytes, io_ops, total_io_wait_ms
                ) VALUES ('before', 1, 2, 'explorer.exe', 'explorer.exe', 1000, 55, 56, 'edputil.dll', 4, 0, 0, 0, 0);
                ",
            )
            .unwrap();
        }

        let db = TraceDb::open(&dir).expect("migrate v1 -> v3");
        let rows = db.query_slowest_launches(0, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].process_name, "explorer.exe");
        assert_eq!(rows[0].reg_ops, 0);
        assert_eq!(rows[0].net_hosts, "");
        assert_eq!(rows[0].hard_faults, 0);
        assert_eq!(rows[0].dns_queries, 0);

        drop(db);
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn diff_and_prune_queries_work() {
        let mut db = TraceDb::open_in_memory().unwrap();
        let batch = vec![
            sample_launch(Some("before"), "explorer.exe", 10_000_000, 500),
            sample_launch(Some("before"), "explorer.exe", 10_005_000, 300),
            sample_launch(Some("after"), "explorer.exe", 20_000_000, 200),
        ];
        db.flush_batch(&batch, &[], &[], &[], &[], &[]).unwrap();

        let diff = db.query_diff("before", "after").unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].count_a, 2);
        assert_eq!(diff[0].count_b, 1);
        assert!((diff[0].avg_ms_a - 400.0).abs() < 0.01);
        assert!((diff[0].avg_ms_b - 200.0).abs() < 0.01);

        let deleted = db.prune_older_than_at(100_000_000, 1).unwrap();
        assert_eq!(deleted, 2);
        let remaining = db.query_slowest_launches(0, 10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].session_tag.as_deref(), Some("after"));
    }

    #[test]
    fn enforce_size_limit_prunes_oldest_rows_when_over_cap() {
        let dir = tempfile_path("size_limit.db");
        let mut db = TraceDb::open(&dir).unwrap();

        let big_payload = "x".repeat(4096);
        let mut launches = Vec::new();
        let mut spikes = Vec::new();
        for i in 0..20i64 {
            launches.push(sample_launch(None, "app.exe", 1_000 + i * 100, 100));
            spikes.push(SpikeSnapshot {
                id: 0,
                detected_at_ms: 1_000 + i * 100,
                kind: "slow_io".to_string(),
                pid: 1000,
                process_name: "app.exe".to_string(),
                severity_ms: 150,
                summary: "spike".to_string(),
                events_json: big_payload.clone(),
            });
        }
        db.flush_batch(&launches, &[], &spikes, &[], &[], &[]).unwrap();

        let deleted = db.enforce_size_limit(10_240).unwrap();
        assert!(deleted >= 4);
        assert!(db.query_spikes(0, 100).unwrap().len() < 20);
        assert!(db.query_slowest_launches(0, 100).unwrap().len() < 20);

        drop(db);
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn leak_trends_detects_monotonic_ram_and_handle_growth() {
        let mut db = TraceDb::open_in_memory().unwrap();
        let make_row = |hour: i64, ram_mb: u64, handles: u32| HourlyProcessStat {
            bucket_hour: hour,
            process_name: "leaky.exe".to_string(),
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
            peak_ram_bytes: ram_mb * 1024 * 1024,
            max_handles: handles,
            max_threads: 10,
            crash_count: 0,
            peak_gpu_pct_x10: 0,
            peak_vram_bytes: 0,
            wakeups: 0,
            top_files: String::new(),
            top_reg_keys: String::new(),
        };
        let rows = vec![
            make_row(100, 120, 400),
            make_row(101, 220, 750),
            make_row(102, 340, 1250),
        ];
        db.flush_batch(&[], &rows, &[], &[], &[], &[]).unwrap();

        let leaks = db.query_leak_trends(99).unwrap();
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].process_name, "leaky.exe");
        assert_eq!(leaks[0].hours_seen, 3);
        assert_eq!(leaks[0].first_ram_bytes, 120 * 1024 * 1024);
        assert_eq!(leaks[0].last_ram_bytes, 340 * 1024 * 1024);
    }

    fn tempfile_path(name: &str) -> PathBuf {
        let pid = std::process::id();
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(1);
        std::env::temp_dir()
            .join(format!("win_trace_test_{pid}_{nanos}"))
            .join(name)
    }
}

# win-trace

Kernel-level Windows ETW profiler, 24/7 background telemetry daemon, and SQLite analyzer written in Rust.

## Features

- **24/7 Background Daemon (`daemon`)**: Subscribes to Windows kernel ETW (`Process`, `Thread`, `ImageLoad`, `DiskIo`, `FileIo`, `Registry`, `TcpIp`, `HardPageFault`), a companion `Microsoft-Windows-DNS-Client` ETW session (domains + latency), and a 5-second `ProcessSampler` (CPU, RAM, handles, threads). Tracks startup bursts, slowest DLL gaps, top files/registry keys, `STATUS_ACCESS_DENIED`, network endpoints, DNS stalls, non-zero exits, and spawned children, while keeping a 30-second in-memory Flight Recorder ring buffer that saves up to 500 PID-scoped events per spike.
- **Automated Diagnostics (`advise`)**: Scans the collected SQLite database to surface spawn loops, registry spam, slow DLLs, DNS stalls, I/O & hard page-fault pressure, memory/handle bloat, and crashes.
- **Targeted Launch Tracing (`trace`)**: Measures startup timing, loaded DLL count, slowest DLL stall gap, File/Disk I/O wait, top files/registry keys, permission denials, network endpoints, and child processes (use `--include-existing` to attach to already-running instances like the main `explorer.exe` shell).
- **A/B Optimization Diff (`diff`)**: Compare startup times and I/O wait before/after system tweaks using `--tag`.
- **Perfetto Export (`export`)**: Exports any captured spike snapshot to Chrome Trace / Perfetto JSON (`https://ui.perfetto.dev`).
- **Silent Logon Autostart (`install-task`)**: Registers a Windows Task Scheduler logon job with highest privileges (`/RL HIGHEST`) so no UAC prompt appears on boot.

## Requirements

- Windows 10 / 11
- Administrator privileges for `daemon`, `trace`, and `install-task` (read-only `report`, `top`, `spikes`, `diff`, `export` work without elevation).

## Quick Start

Double-click `win-trace.exe` (or run it without arguments) to automatically request Administrator privileges and open the interactive numbered terminal menu.

```powershell
# Build release binary
cargo build --release

# From an Administrator PowerShell:
# 1. Trace Explorer startup or attach to the running Explorer shell for 8 seconds
.\target\release\win-trace.exe trace explorer.exe --launch --include-existing --tag before

# 2. Run continuous 24/7 background telemetry
.\target\release\win-trace.exe daemon

# 3. Install silent background startup on Windows logon
.\target\release\win-trace.exe install-task

# From any normal PowerShell (no Admin needed):
.\target\release\win-trace.exe report --hours 24
.\target\release\win-trace.exe advise --hours 24
.\target\release\win-trace.exe top --sort cpu --hours 24
.\target\release\win-trace.exe top --sort io-wait --hours 24
.\target\release\win-trace.exe spikes --hours 24
.\target\release\win-trace.exe diff before after
.\target\release\win-trace.exe export 1 -o spike-1.json
```

Default database path: `%LOCALAPPDATA%\win-trace\trace.db` (override with `--db <path>`).

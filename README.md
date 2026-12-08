# win-trace

Kernel-level Windows ETW profiler, 24/7 background telemetry daemon, and SQLite analyzer written in Rust.

## Features

- **24/7 Background Daemon (`daemon`)**: Subscribes to Windows kernel ETW (`Process`, `Thread`, `ImageLoad`, `DiskIo`, `FileIo`, `Registry`, `TcpIp` IPv4/IPv6, `UdpIp` IPv4/IPv6, `HardPageFault`, kernel `DPC`/`ISR` driver latency, CPU wakeups), companion `Microsoft-Windows-DNS-Client` and `Microsoft-Windows-TaskScheduler` ETW sessions, a 5-second `ProcessSampler` (CPU, RAM, handles, threads, `svchost.exe [ServiceName]`, PDH per-process GPU% and Dedicated VRAM), 30-second CPU clock/thermal monitoring, and 60-second Windows Event Log polling (`Kernel-Power`, `WHEA-Logger`, `Display`, `Application Error`). Records top files/registry keys per process directly in `hourly_stats` and keeps a 30-second Flight Recorder ring buffer.
- **Automated Diagnostics (`advise`)**: Scans SQLite telemetry to surface spawn loops, registry spam (with top registry keys), slow DLLs, DNS stalls, kernel driver DPC/ISR spikes, frequent Task Scheduler jobs, monotonic RAM/handle leak trends, CPU thermal throttling, Event Log crashes/TDRs, I/O pressure, GPU/VRAM bloat, and crashes.
- **Deep Process Inspection (`inspect`), Startup Audit (`startup-audit`), HTML & JSON Exports**: Inspect per-hour dynamics and top paths for any process, score Windows autostart entries by actual resource cost, export self-contained HTML5 SVG reports (`html`), or pass `--json` to `report`, `top`, `advise`, `inspect`, and `startup-audit`.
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
.\target\release\win-trace.exe advise --hours 24 --json
.\target\release\win-trace.exe inspect camsvc --hours 24
.\target\release\win-trace.exe startup-audit --hours 24
.\target\release\win-trace.exe html -o report.html --hours 24
.\target\release\win-trace.exe top --sort cpu --hours 24
.\target\release\win-trace.exe top --sort vram --hours 24
.\target\release\win-trace.exe top --sort gpu --hours 24
.\target\release\win-trace.exe top --sort io-wait --hours 24
.\target\release\win-trace.exe spikes --hours 24
.\target\release\win-trace.exe diff before after
.\target\release\win-trace.exe export 1 -o spike-1.json
```

Default database path: `%LOCALAPPDATA%\win-trace\trace.db` (override with `--db <path>`). The daemon caps database size at 20 GB by default (`--max-db-gb 20`, `0` for unlimited).

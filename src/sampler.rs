use std::collections::HashMap;

use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{
    GetProcessHandleCount, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::model::RawKernelEvent;

/// Periodic user-mode sampler for CPU time, RAM usage, handle counts, and thread counts.
pub struct ProcessSampler {
    prev_cpu_100ns: HashMap<u32, u64>,
}

impl ProcessSampler {
    pub fn new() -> Self {
        Self {
            prev_cpu_100ns: HashMap::with_capacity(256),
        }
    }

    /// Captures one snapshot of all accessible processes, computing CPU deltas since last call.
    pub fn sample_all(&mut self, now_us: i64) -> Vec<RawKernelEvent> {
        let mut out = Vec::with_capacity(256);
        let mut next_cpu = HashMap::with_capacity(self.prev_cpu_100ns.len().max(128));

        let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
            Ok(h) => h,
            Err(_) => return out,
        };

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 {
                    let proc_name = utf16_array_to_string(&entry.szExeFile);
                    let thread_count = entry.cntThreads;

                    if let Some((cpu_ms, total_100ns, ram_bytes, handle_count)) =
                        self.read_process_metrics(pid)
                    {
                        next_cpu.insert(pid, total_100ns);
                        out.push(RawKernelEvent::ProcessSample {
                            ts_us: now_us,
                            pid,
                            process_name: proc_name,
                            cpu_ms,
                            ram_bytes,
                            handle_count,
                            thread_count,
                        });
                    }
                }

                if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        let _ = unsafe { CloseHandle(snapshot) };
        self.prev_cpu_100ns = next_cpu;
        out
    }

    fn read_process_metrics(&self, pid: u32) -> Option<(u64, u64, u64, u32)> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();

        let total_100ns =
            if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
                .is_ok()
            {
                filetime_to_u64(kernel).saturating_add(filetime_to_u64(user))
            } else {
                0
            };

        let cpu_ms = match self.prev_cpu_100ns.get(&pid) {
            Some(&prev) if total_100ns >= prev => (total_100ns - prev) / 10_000,
            _ => 0,
        };

        let mut mem_ex = PROCESS_MEMORY_COUNTERS_EX {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            ..Default::default()
        };
        let ram_bytes = if unsafe {
            GetProcessMemoryInfo(
                handle,
                (&mut mem_ex as *mut PROCESS_MEMORY_COUNTERS_EX)
                    .cast::<PROCESS_MEMORY_COUNTERS>(),
                mem_ex.cb,
            )
        }
        .is_ok()
        {
            mem_ex.PrivateUsage.max(mem_ex.WorkingSetSize) as u64
        } else {
            0
        };

        let mut handle_count = 0u32;
        let _ = unsafe { GetProcessHandleCount(handle, &mut handle_count) };
        let _ = unsafe { CloseHandle(handle) };

        Some((cpu_ms, total_100ns, ram_bytes, handle_count))
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn utf16_array_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampler_captures_current_process_metrics() {
        let mut sampler = ProcessSampler::new();
        let samples = sampler.sample_all(1_700_000_000_000_000);
        let my_pid = std::process::id();

        let mine = samples.into_iter().find_map(|ev| match ev {
            RawKernelEvent::ProcessSample {
                pid,
                process_name,
                ram_bytes,
                handle_count,
                thread_count,
                ..
            } if pid == my_pid => Some((process_name, ram_bytes, handle_count, thread_count)),
            _ => None,
        });

        let (name, ram, handles, threads) = mine.expect("current process must be sampled");
        assert!(!name.is_empty());
        assert!(ram > 0);
        assert!(handles > 0);
        assert!(threads > 0);
    }
}

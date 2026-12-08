use std::collections::HashMap;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_MORE_DATA,
};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    GetProcessHandleCount, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::model::RawKernelEvent;

/// Periodic user-mode sampler for CPU time, RAM usage, GPU/VRAM, handle counts, and thread counts.
pub struct ProcessSampler {
    prev_cpu_100ns: HashMap<u32, u64>,
    gpu: GpuSampler,
}

impl ProcessSampler {
    pub fn new() -> Self {
        Self {
            prev_cpu_100ns: HashMap::with_capacity(256),
            gpu: GpuSampler::new(),
        }
    }

    /// Captures one snapshot of all accessible processes, computing CPU and GPU deltas since last call.
    pub fn sample_all(&mut self, now_us: i64) -> Vec<RawKernelEvent> {
        let mut out = Vec::with_capacity(256);
        let mut next_cpu = HashMap::with_capacity(self.prev_cpu_100ns.len().max(128));
        let svc_map = snapshot_service_pids();
        let gpu_map = self.gpu.sample();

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
                    let raw_name = utf16_array_to_string(&entry.szExeFile);
                    let proc_name = if raw_name.eq_ignore_ascii_case("svchost.exe") {
                        match svc_map.get(&pid) {
                            Some(label) => format!("svchost.exe [{label}]"),
                            None => raw_name,
                        }
                    } else {
                        raw_name
                    };
                    let thread_count = entry.cntThreads;

                    if let Some((cpu_ms, total_100ns, ram_bytes, handle_count)) =
                        self.read_process_metrics(pid)
                    {
                        next_cpu.insert(pid, total_100ns);
                        let (gpu_pct_x10, vram_bytes) =
                            gpu_map.get(&pid).copied().unwrap_or((0, 0));
                        out.push(RawKernelEvent::ProcessSample {
                            ts_us: now_us,
                            pid,
                            process_name: proc_name,
                            cpu_ms,
                            ram_bytes,
                            handle_count,
                            thread_count,
                            gpu_pct_x10,
                            vram_bytes,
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

/// Enumerates active Win32 services and maps each hosting `dwProcessId` to a compact service label.
pub fn snapshot_service_pids() -> HashMap<u32, String> {
    let mut by_pid: HashMap<u32, Vec<String>> = HashMap::new();
    let scm = match unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)
    } {
        Ok(h) => h,
        Err(_) => return HashMap::new(),
    };

    let mut bytes_needed = 0u32;
    let mut count = 0u32;
    let _ = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut count,
            None,
            PCWSTR::null(),
        )
    };

    if bytes_needed > 0 {
        let mut buf = vec![0u8; bytes_needed as usize + 1024];
        let mut returned = 0u32;
        if unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(&mut buf),
                &mut bytes_needed,
                &mut returned,
                None,
                PCWSTR::null(),
            )
        }
        .is_ok()
            && returned > 0
        {
            let slice = unsafe {
                std::slice::from_raw_parts(
                    buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                    returned as usize,
                )
            };
            for svc in slice {
                let pid = svc.ServiceStatusProcess.dwProcessId;
                if pid > 0 && !svc.lpServiceName.is_null() {
                    if let Ok(name) = unsafe { svc.lpServiceName.to_string() } {
                        if !name.is_empty() {
                            by_pid.entry(pid).or_default().push(name);
                        }
                    }
                }
            }
        }
    }

    let _ = unsafe { CloseServiceHandle(scm) };

    by_pid
        .into_iter()
        .map(|(pid, mut names)| {
            names.sort_unstable();
            names.dedup();
            (pid, format_service_label(&names))
        })
        .collect()
}

pub(crate) fn format_service_label(names: &[String]) -> String {
    match names.len() {
        0 => String::new(),
        1 => names[0].clone(),
        2 => format!("{}, {}", names[0], names[1]),
        n => format!("{}, {} +{}", names[0], names[1], n - 2),
    }
}

/// Returns current AC/Battery power summary via `GetSystemPowerStatus`.
pub fn read_power_summary() -> Option<String> {
    let mut status = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut status) }.is_err() {
        return None;
    }
    let source = match status.ACLineStatus {
        1 => "AC",
        0 => "Battery",
        _ => "Power",
    };
    let no_battery = (status.BatteryFlag & 128) != 0;
    if no_battery || status.BatteryLifePercent > 100 {
        Some(source.to_string())
    } else {
        Some(format!("{source} ({}%)", status.BatteryLifePercent))
    }
}

struct GpuSampler {
    query: isize,
    vram_counter: isize,
    util_counter: isize,
}

impl GpuSampler {
    fn new() -> Self {
        let mut query = 0isize;
        let open_err = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        if open_err != 0 || query == 0 {
            return Self {
                query: 0,
                vram_counter: 0,
                util_counter: 0,
            };
        }

        let vram_path: Vec<u16> = r"\GPU Process Memory(*)\Dedicated Usage"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let util_path: Vec<u16> = r"\GPU Engine(*)\Utilization Percentage"
            .encode_utf16()
            .chain(Some(0))
            .collect();

        let mut vram_counter = 0isize;
        let mut util_counter = 0isize;
        let _ = unsafe {
            PdhAddEnglishCounterW(query, PCWSTR(vram_path.as_ptr()), 0, &mut vram_counter)
        };
        let _ = unsafe {
            PdhAddEnglishCounterW(query, PCWSTR(util_path.as_ptr()), 0, &mut util_counter)
        };
        let _ = unsafe { PdhCollectQueryData(query) };

        Self {
            query,
            vram_counter,
            util_counter,
        }
    }

    /// Returns `pid -> (gpu_pct_x10, dedicated_vram_bytes)`.
    fn sample(&self) -> HashMap<u32, (u32, u64)> {
        let mut out: HashMap<u32, (f64, u64)> = HashMap::new();
        if self.query == 0 {
            return HashMap::new();
        }
        if unsafe { PdhCollectQueryData(self.query) } != 0 {
            return HashMap::new();
        }

        if self.vram_counter != 0 {
            for (name, val) in read_pdh_double_array(self.vram_counter) {
                if let Some(pid) = parse_pdh_gpu_pid(&name) {
                    let bytes = val.max(0.0) as u64;
                    out.entry(pid).or_insert((0.0, 0)).1 += bytes;
                }
            }
        }
        if self.util_counter != 0 {
            for (name, val) in read_pdh_double_array(self.util_counter) {
                if let Some(pid) = parse_pdh_gpu_pid(&name) {
                    out.entry(pid).or_insert((0.0, 0)).0 += val.max(0.0);
                }
            }
        }

        out.into_iter()
            .map(|(pid, (pct, vram))| {
                let clamped = pct.clamp(0.0, 100.0);
                let x10 = (clamped * 10.0).round() as u32;
                (pid, (x10, vram))
            })
            .collect()
    }
}

impl Drop for GpuSampler {
    fn drop(&mut self) {
        if self.query != 0 {
            let _ = unsafe { PdhCloseQuery(self.query) };
        }
    }
}

fn read_pdh_double_array(counter: isize) -> Vec<(String, f64)> {
    let mut buf_size = 0u32;
    let mut item_count = 0u32;
    let err = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            None,
        )
    };
    if err != PDH_MORE_DATA || buf_size == 0 {
        return Vec::new();
    }

    let mut raw = vec![0u8; buf_size as usize];
    let items_ptr = raw.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let err2 = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            Some(items_ptr),
        )
    };
    if err2 != 0 || item_count == 0 {
        return Vec::new();
    }

    let slice = unsafe { std::slice::from_raw_parts(items_ptr, item_count as usize) };
    let mut result = Vec::with_capacity(slice.len());
    for item in slice {
        if item.FmtValue.CStatus != 0 || item.szName.is_null() {
            continue;
        }
        if let Ok(name) = unsafe { item.szName.to_string() } {
            let val = unsafe { item.FmtValue.Anonymous.doubleValue };
            result.push((name, val));
        }
    }
    result
}

pub(crate) fn parse_pdh_gpu_pid(instance_name: &str) -> Option<u32> {
    let rest = instance_name.strip_prefix("pid_")?;
    let pid_part = rest.split('_').next()?;
    pid_part.parse::<u32>().ok()
}

/// Converts a PDH Thermal Zone Kelvin reading into tenths of degrees Celsius.
pub(crate) fn kelvin_to_celsius_x10(kelvin: f64) -> Option<u32> {
    if !(200.0..=450.0).contains(&kelvin) {
        return None;
    }
    let c = (kelvin - 273.15).max(0.0);
    Some((c * 10.0).round() as u32)
}

/// Periodic PDH sampler for CPU performance (% nominal clock) and thermal zone temperature.
pub struct SystemHealthSampler {
    query: isize,
    perf_counter: isize,
    temp_counter: isize,
}

impl SystemHealthSampler {
    pub fn new() -> Self {
        let mut query = 0isize;
        let open_err = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        if open_err != 0 || query == 0 {
            return Self {
                query: 0,
                perf_counter: 0,
                temp_counter: 0,
            };
        }

        let perf_path: Vec<u16> = r"\Processor Information(*)\% Processor Performance"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let temp_path: Vec<u16> = r"\Thermal Zone Information(*)\Temperature"
            .encode_utf16()
            .chain(Some(0))
            .collect();

        let mut perf_counter = 0isize;
        let mut temp_counter = 0isize;
        let _ = unsafe {
            PdhAddEnglishCounterW(query, PCWSTR(perf_path.as_ptr()), 0, &mut perf_counter)
        };
        let _ = unsafe {
            PdhAddEnglishCounterW(query, PCWSTR(temp_path.as_ptr()), 0, &mut temp_counter)
        };
        let _ = unsafe { PdhCollectQueryData(query) };

        Self {
            query,
            perf_counter,
            temp_counter,
        }
    }

    /// Samples `(cpu_perf_pct_x10, max_temp_c_x10)`.
    pub fn sample(&self) -> Option<(u32, u32)> {
        if self.query == 0 || unsafe { PdhCollectQueryData(self.query) } != 0 {
            return None;
        }

        let mut cpu_perf_x10 = 0u32;
        if self.perf_counter != 0 {
            for (inst, val) in read_pdh_double_array(self.perf_counter) {
                if inst.eq_ignore_ascii_case("_Total") {
                    cpu_perf_x10 = (val.clamp(0.0, 500.0) * 10.0).round() as u32;
                    break;
                }
            }
        }

        let mut max_temp_x10 = 0u32;
        if self.temp_counter != 0 {
            for (_, val) in read_pdh_double_array(self.temp_counter) {
                if let Some(c_x10) = kelvin_to_celsius_x10(val) {
                    max_temp_x10 = max_temp_x10.max(c_x10);
                }
            }
        }

        if cpu_perf_x10 == 0 && max_temp_x10 == 0 {
            None
        } else {
            Some((cpu_perf_x10, max_temp_x10))
        }
    }
}

impl Drop for SystemHealthSampler {
    fn drop(&mut self) {
        if self.query != 0 {
            let _ = unsafe { PdhCloseQuery(self.query) };
        }
    }
}

/// Returns the PID of another running `win-trace.exe` instance if found.
pub fn detect_running_daemon_pid() -> Option<u32> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let my_pid = std::process::id();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut found = None;
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            if entry.th32ProcessID != 0 && entry.th32ProcessID != my_pid {
                let exe = utf16_array_to_string(&entry.szExeFile);
                if exe.eq_ignore_ascii_case("win-trace.exe")
                    || exe.eq_ignore_ascii_case("win-trace.old.exe")
                {
                    found = Some(entry.th32ProcessID);
                    break;
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    let _ = unsafe { CloseHandle(snap) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdh_gpu_pid_instances() {
        assert_eq!(
            parse_pdh_gpu_pid("pid_1234_luid_0x00000000_0x00010A4B_phys_0"),
            Some(1234)
        );
        assert_eq!(
            parse_pdh_gpu_pid("pid_9528_luid_0x00000000_0x0001_eng_0_engtype_3D"),
            Some(9528)
        );
        assert_eq!(parse_pdh_gpu_pid("total"), None);
    }

    #[test]
    fn converts_kelvin_to_celsius_safely() {
        assert_eq!(kelvin_to_celsius_x10(325.15), Some(520));
        assert_eq!(kelvin_to_celsius_x10(0.0), None);
        assert_eq!(kelvin_to_celsius_x10(999.0), None);
    }

    #[test]
    fn formats_service_labels_compactly() {
        assert_eq!(format_service_label(&["SysMain".to_string()]), "SysMain");
        assert_eq!(
            format_service_label(&["Dnscache".to_string(), "NlaSvc".to_string()]),
            "Dnscache, NlaSvc"
        );
        assert_eq!(
            format_service_label(&[
                "A".to_string(),
                "B".to_string(),
                "C".to_string(),
                "D".to_string()
            ]),
            "A, B +2"
        );
    }

    #[test]
    fn snapshot_service_pids_returns_running_services() {
        let map = snapshot_service_pids();
        assert!(!map.is_empty(), "expected at least one running Win32 service");
    }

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

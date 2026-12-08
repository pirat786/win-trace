mod etw_parsers;
mod etw_tdh;

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use anyhow::{bail, Context, Result};
use crossbeam_channel::Sender;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, HANDLE,
    HWND, WIN32_ERROR,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_32_BIT_HEADER,
    EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, SYSTEM_INTERRUPT_KW_DPC, SYSTEM_INTERRUPT_KW_GENERAL,
    SYSTEM_IO_KW_DISK, SYSTEM_IO_KW_FILE, SYSTEM_IO_KW_FILENAME, SYSTEM_IO_KW_NETWORK,
    SYSTEM_MEMORY_KW_HARD_FAULTS, SYSTEM_PROCESS_KW_GENERAL, SYSTEM_PROCESS_KW_LOADER,
    SYSTEM_PROCESS_KW_THREAD, SYSTEM_PROCESS_KW_WAKE_EVENT, SYSTEM_REGISTRY_KW_GENERAL,
    SystemInterruptProviderGuid, SystemIoProviderGuid, SystemMemoryProviderGuid,
    SystemProcessProviderGuid, SystemRegistryProviderGuid, TRACE_LEVEL_INFORMATION,
    WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Performance::QueryPerformanceFrequency;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::model::RawKernelEvent;

use self::etw_parsers::{
    filetime_to_unix_us, parse_disk_io_event, parse_dpc_isr_event, parse_file_io_end_event,
    parse_file_io_init_event, parse_file_name_event, parse_hard_fault_event,
    parse_image_load_with_base, parse_process_event, parse_registry_event, parse_tcpip_event,
    parse_thread_event, parse_udpip_event, resolve_pid_from_map, PendingFileIo,
};
use self::etw_tdh::{parse_process_event_tdh, tdh_get_string, tdh_get_u32};

const SESSION_NAME: &str = "WinTraceKernelSession";
const DNS_SESSION_NAME: &str = "WinTraceDnsSession";
const DNS_SESSION_GUID: GUID = GUID::from_u128(0x7f3b9a10_4c1d_4e2b_9f1a_001122334455);

// Kernel ETW provider GUIDs (NT Kernel Logger / SystemTraceProvider).
const GUID_PROCESS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_THREAD: GUID = GUID::from_u128(0x3d6fa8d1_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_PAGE_FAULT: GUID = GUID::from_u128(0x3d6fa8d3_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_IMAGE_LOAD: GUID = GUID::from_u128(0x2cb15d1d_5fc1_11d2_abe1_00a0c911f518);
const GUID_DISK_IO: GUID = GUID::from_u128(0x3d6fa8d4_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_FILE_IO: GUID = GUID::from_u128(0x90cbdc39_4a3e_11d1_84f4_0000f80464e3);
const GUID_REGISTRY: GUID = GUID::from_u128(0xae53722e_c863_11d2_8659_00c04fa321a1);
const GUID_TCPIP: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
const GUID_UDPIP: GUID = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);
const GUID_PERF_INFO: GUID = GUID::from_u128(0xce1dbfb4_137e_4da6_87b0_3f59aa102cbc);
const GUID_DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const GUID_TASK_SCHEDULER: GUID = GUID::from_u128(0xde7b24ea_73c8_4a09_985d_5bdadcfa9017);

/// Checks whether the current process has Administrator privileges required for kernel ETW.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Relaunches the current executable with UAC elevation (`runas`).
pub fn relaunch_as_admin() -> Result<()> {
    let exe = std::env::current_exe().context("failed to locate current win-trace.exe")?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let verb_w: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    let empty_w: Vec<u16> = [0u16].to_vec();

    let res = unsafe {
        ShellExecuteW(
            HWND::default(),
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(empty_w.as_ptr()),
            PCWSTR(empty_w.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        bail!(
            "ShellExecuteW(runas) failed or was cancelled (code {})",
            res.0 as isize
        );
    }
    Ok(())
}

/// Stops any active `WinTraceKernelSession` and `WinTraceDnsSession`.
pub fn stop_background_session() -> bool {
    let kernel_stopped = stop_named_session(SESSION_NAME, true) == ERROR_SUCCESS;
    let dns_stopped = stop_named_session(DNS_SESSION_NAME, false) == ERROR_SUCCESS;
    kernel_stopped || dns_stopped
}

struct CallbackContext {
    tx: Sender<RawKernelEvent>,
    raw_events: Arc<AtomicU64>,
    parsed_events: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    qpc_freq: i64,
    tid_to_pid: HashMap<u32, u32>,
    file_names: HashMap<u64, String>,
    pending_file_io: HashMap<u64, PendingFileIo>,
    pending_dns: HashMap<(u32, String), i64>,
    kernel_drivers: Vec<(u64, u64, String)>,
}

impl CallbackContext {
    fn emit(&self, ev: RawKernelEvent) {
        self.parsed_events.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(ev).is_err() {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn resolve_pid(&self, header_pid: u32, tid: u32) -> u32 {
        resolve_pid_from_map(header_pid, tid, &self.tid_to_pid)
    }

    fn bound_caches(&mut self) {
        if self.tid_to_pid.len() > 100_000 {
            self.tid_to_pid.clear();
        }
        if self.file_names.len() > 50_000 {
            self.file_names.clear();
        }
        if self.pending_file_io.len() > 20_000 {
            self.pending_file_io.clear();
        }
        if self.pending_dns.len() > 4_096 {
            self.pending_dns.clear();
        }
    }
}

/// Active real-time kernel ETW session and optional DNS companion session.
pub struct EtwSession {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    dns_session_handle: Option<CONTROLTRACE_HANDLE>,
    dns_trace_handle: Option<PROCESSTRACE_HANDLE>,
    stopped: AtomicBool,
    consumer_exited: Arc<AtomicBool>,
    raw_events: Arc<AtomicU64>,
    parsed_events: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    consumer_thread: Option<JoinHandle<()>>,
    dns_thread: Option<JoinHandle<()>>,
    _context: Box<CallbackContext>,
    _dns_context: Option<Box<CallbackContext>>,
}

impl EtwSession {
    /// Starts `WinTraceKernelSession` (`EVENT_TRACE_SYSTEM_LOGGER_MODE`) and streams events into `tx`.
    pub fn start(tx: Sender<RawKernelEvent>) -> Result<Self> {
        if !is_elevated() {
            bail!("Administrator privileges are required to start a kernel ETW session");
        }

        let mut qpc_freq = 0i64;
        unsafe {
            QueryPerformanceFrequency(&mut qpc_freq)
                .context("QueryPerformanceFrequency failed")?;
        }
        if qpc_freq <= 0 {
            qpc_freq = 10_000_000;
        }

        // Stop any stale session left over from a crash or previous run.
        let _ = stop_named_session(SESSION_NAME, true);

        let mut props_buf = build_trace_properties_buf(SESSION_NAME, true);
        let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        let session_name_w: Vec<u16> = SESSION_NAME.encode_utf16().chain(Some(0)).collect();

        let mut session_handle = CONTROLTRACE_HANDLE::default();
        let err = unsafe {
            StartTraceW(
                &mut session_handle,
                PWSTR(session_name_w.as_ptr() as *mut u16),
                props_ptr,
            )
        };
        if err == ERROR_ALREADY_EXISTS {
            let _ = stop_named_session(SESSION_NAME, true);
            let retry = unsafe {
                StartTraceW(
                    &mut session_handle,
                    PWSTR(session_name_w.as_ptr() as *mut u16),
                    props_ptr,
                )
            };
            if retry != ERROR_SUCCESS {
                bail!("StartTraceW failed after retry with Win32 error {}", retry.0);
            }
        } else if err != ERROR_SUCCESS {
            bail!("StartTraceW failed with Win32 error {}", err.0);
        }

        enable_system_provider(
            session_handle,
            &SystemProcessProviderGuid,
            SYSTEM_PROCESS_KW_GENERAL
                | SYSTEM_PROCESS_KW_LOADER
                | SYSTEM_PROCESS_KW_THREAD
                | SYSTEM_PROCESS_KW_WAKE_EVENT,
            "SystemProcessProviderGuid",
        )?;
        enable_system_provider(
            session_handle,
            &SystemIoProviderGuid,
            SYSTEM_IO_KW_DISK | SYSTEM_IO_KW_FILENAME | SYSTEM_IO_KW_FILE | SYSTEM_IO_KW_NETWORK,
            "SystemIoProviderGuid",
        )?;
        enable_system_provider(
            session_handle,
            &SystemRegistryProviderGuid,
            SYSTEM_REGISTRY_KW_GENERAL,
            "SystemRegistryProviderGuid",
        )?;
        enable_system_provider(
            session_handle,
            &SystemMemoryProviderGuid,
            SYSTEM_MEMORY_KW_HARD_FAULTS,
            "SystemMemoryProviderGuid",
        )?;
        if let Err(err) = enable_system_provider_soft(
            session_handle,
            &SystemInterruptProviderGuid,
            SYSTEM_INTERRUPT_KW_DPC | SYSTEM_INTERRUPT_KW_GENERAL,
            "SystemInterruptProviderGuid",
        ) {
            eprintln!("Warning: DPC/ISR latency telemetry disabled ({err:#}).");
        }

        let raw_events = Arc::new(AtomicU64::new(0));
        let parsed_events = Arc::new(AtomicU64::new(0));
        let dropped_events = Arc::new(AtomicU64::new(0));
        let mut context = Box::new(CallbackContext {
            tx: tx.clone(),
            raw_events: Arc::clone(&raw_events),
            parsed_events: Arc::clone(&parsed_events),
            dropped_events: Arc::clone(&dropped_events),
            qpc_freq,
            tid_to_pid: HashMap::with_capacity(8192),
            file_names: HashMap::with_capacity(4096),
            pending_file_io: HashMap::with_capacity(1024),
            pending_dns: HashMap::new(),
            kernel_drivers: Vec::with_capacity(256),
        });
        let ctx_ptr: *mut CallbackContext = &mut *context;

        let mut logger_name_buf: Vec<u16> = SESSION_NAME.encode_utf16().chain(Some(0)).collect();
        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        logfile.LoggerName = PWSTR(logger_name_buf.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);
        logfile.Context = ctx_ptr.cast::<c_void>();

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == u64::MAX {
            let _ = stop_handle_session(session_handle, SESSION_NAME, true);
            bail!("OpenTraceW failed (invalid trace handle)");
        }

        let raw_handle_val = trace_handle.Value;
        let consumer_exited = Arc::new(AtomicBool::new(false));
        let exited_flag = Arc::clone(&consumer_exited);
        let consumer_thread = thread::Builder::new()
            .name("win-trace-etw".to_string())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE {
                    Value: raw_handle_val,
                }];
                let _ = unsafe { ProcessTrace(&handles, None, None) };
                exited_flag.store(true, Ordering::SeqCst);
            })
            .context("failed to spawn ETW consumer thread")?;

        let (dns_session_handle, dns_trace_handle, dns_thread, dns_context) =
            match start_dns_companion(
                tx,
                Arc::clone(&raw_events),
                Arc::clone(&parsed_events),
                Arc::clone(&dropped_events),
                qpc_freq,
            ) {
                Ok((sh, th, jh, ctx)) => (Some(sh), Some(th), Some(jh), Some(ctx)),
                Err(err) => {
                    eprintln!("Warning: DNS ETW telemetry disabled ({err:#}).");
                    (None, None, None, None)
                }
            };

        Ok(Self {
            session_handle,
            trace_handle,
            dns_session_handle,
            dns_trace_handle,
            stopped: AtomicBool::new(false),
            consumer_exited,
            raw_events,
            parsed_events,
            dropped_events,
            consumer_thread: Some(consumer_thread),
            dns_thread,
            _context: context,
            _dns_context: dns_context,
        })
    }

    pub fn is_finished(&self) -> bool {
        self.consumer_exited.load(Ordering::SeqCst)
    }

    pub fn raw_events(&self) -> u64 {
        self.raw_events.load(Ordering::Relaxed)
    }

    pub fn parsed_events(&self) -> u64 {
        self.parsed_events.load(Ordering::Relaxed)
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Stops both the kernel and DNS ETW trace sessions and joins consumer threads.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = stop_handle_session(self.session_handle, SESSION_NAME, true);
        let _ = unsafe { CloseTrace(self.trace_handle) };
        if let Some(handle) = self.consumer_thread.take() {
            let _ = handle.join();
        }
        if let Some(dns_sh) = self.dns_session_handle.take() {
            let _ = stop_handle_session(dns_sh, DNS_SESSION_NAME, false);
        }
        if let Some(dns_th) = self.dns_trace_handle.take() {
            let _ = unsafe { CloseTrace(dns_th) };
        }
        if let Some(handle) = self.dns_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_dns_companion(
    tx: Sender<RawKernelEvent>,
    raw_events: Arc<AtomicU64>,
    parsed_events: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    qpc_freq: i64,
) -> Result<(
    CONTROLTRACE_HANDLE,
    PROCESSTRACE_HANDLE,
    JoinHandle<()>,
    Box<CallbackContext>,
)> {
    let _ = stop_named_session(DNS_SESSION_NAME, false);

    let mut props_buf = build_trace_properties_buf(DNS_SESSION_NAME, false);
    let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    let name_w: Vec<u16> = DNS_SESSION_NAME.encode_utf16().chain(Some(0)).collect();

    let mut session_handle = CONTROLTRACE_HANDLE::default();
    let err = unsafe {
        StartTraceW(
            &mut session_handle,
            PWSTR(name_w.as_ptr() as *mut u16),
            props_ptr,
        )
    };
    if err != ERROR_SUCCESS {
        bail!("StartTraceW(DNS) failed with Win32 error {}", err.0);
    }

    let enable_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &GUID_DNS_CLIENT,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            u64::MAX,
            0,
            0,
            None,
        )
    };
    if enable_err != ERROR_SUCCESS {
        let _ = stop_handle_session(session_handle, DNS_SESSION_NAME, false);
        bail!(
            "EnableTraceEx2(DNS-Client) failed with Win32 error {}",
            enable_err.0
        );
    }

    let task_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &GUID_TASK_SCHEDULER,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            u64::MAX,
            0,
            0,
            None,
        )
    };
    if task_err != ERROR_SUCCESS {
        eprintln!(
            "Warning: TaskScheduler ETW telemetry disabled (Win32 {}).",
            task_err.0
        );
    }

    let mut context = Box::new(CallbackContext {
        tx,
        raw_events,
        parsed_events,
        dropped_events,
        qpc_freq,
        tid_to_pid: HashMap::new(),
        file_names: HashMap::new(),
        pending_file_io: HashMap::new(),
        pending_dns: HashMap::with_capacity(256),
        kernel_drivers: Vec::new(),
    });
    let ctx_ptr: *mut CallbackContext = &mut *context;

    let mut logger_name_buf: Vec<u16> = DNS_SESSION_NAME.encode_utf16().chain(Some(0)).collect();
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = PWSTR(logger_name_buf.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(dns_record_callback);
    logfile.Context = ctx_ptr.cast::<c_void>();

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        let _ = stop_handle_session(session_handle, DNS_SESSION_NAME, false);
        bail!("OpenTraceW(DNS) failed");
    }

    let raw_handle_val = trace_handle.Value;
    let thread = thread::Builder::new()
        .name("win-trace-dns".to_string())
        .spawn(move || {
            let handles = [PROCESSTRACE_HANDLE {
                Value: raw_handle_val,
            }];
            let _ = unsafe { ProcessTrace(&handles, None, None) };
        })
        .context("failed to spawn DNS ETW consumer thread")?;

    Ok((session_handle, trace_handle, thread, context))
}

fn enable_system_provider(
    session_handle: CONTROLTRACE_HANDLE,
    guid: &GUID,
    keywords: u64,
    label: &str,
) -> Result<()> {
    let err = unsafe {
        EnableTraceEx2(
            session_handle,
            guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            keywords,
            0,
            0,
            None,
        )
    };
    if err != ERROR_SUCCESS {
        let _ = stop_handle_session(session_handle, SESSION_NAME, true);
        bail!("EnableTraceEx2({label}) failed with Win32 error {}", err.0);
    }
    Ok(())
}

fn enable_system_provider_soft(
    session_handle: CONTROLTRACE_HANDLE,
    guid: &GUID,
    keywords: u64,
    label: &str,
) -> Result<()> {
    let err = unsafe {
        EnableTraceEx2(
            session_handle,
            guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            keywords,
            0,
            0,
            None,
        )
    };
    if err != ERROR_SUCCESS {
        bail!("EnableTraceEx2({label}) failed with Win32 error {}", err.0);
    }
    Ok(())
}

fn build_trace_properties_buf(session_name: &str, system_logger: bool) -> Vec<u8> {
    let struct_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = (session_name.encode_utf16().count() + 1) * 2;
    let total_size = struct_size + name_bytes + 64;
    let mut buf = vec![0u8; total_size];

    let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
    props.Wnode.BufferSize = total_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 2; // SystemTime (FILETIME 100ns)
    if !system_logger {
        props.Wnode.Guid = DNS_SESSION_GUID;
    }
    props.BufferSize = 64;
    props.MinimumBuffers = if system_logger { 8 } else { 4 };
    props.MaximumBuffers = if system_logger { 64 } else { 16 };
    props.FlushTimer = 1;
    props.LogFileMode = if system_logger {
        EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE
    } else {
        EVENT_TRACE_REAL_TIME_MODE
    };
    props.EnableFlags = EVENT_TRACE_FLAG(0);
    props.LoggerNameOffset = struct_size as u32;

    let name_utf16: Vec<u16> = session_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_utf16.as_ptr().cast::<u8>(),
            buf.as_mut_ptr().add(struct_size),
            name_utf16.len() * 2,
        );
    }

    buf
}

fn stop_named_session(session_name: &str, system_logger: bool) -> WIN32_ERROR {
    let mut buf = build_trace_properties_buf(session_name, system_logger);
    let props_ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    let name_w: Vec<u16> = session_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PWSTR(name_w.as_ptr() as *mut u16),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    }
}

fn stop_handle_session(
    handle: CONTROLTRACE_HANDLE,
    session_name: &str,
    system_logger: bool,
) -> WIN32_ERROR {
    let mut buf = build_trace_properties_buf(session_name, system_logger);
    let props_ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    let err = unsafe { ControlTraceW(handle, PWSTR::null(), props_ptr, EVENT_TRACE_CONTROL_STOP) };
    if err == ERROR_WMI_INSTANCE_NOT_FOUND {
        ERROR_SUCCESS
    } else {
        err
    }
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let rec = &*record;
        if rec.UserContext.is_null() {
            return;
        }
        let ctx = &mut *rec.UserContext.cast::<CallbackContext>();
        ctx.raw_events.fetch_add(1, Ordering::Relaxed);

        let ptr_size = if (rec.EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER as u16) != 0 {
            8usize
        } else if (rec.EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER as u16) != 0 {
            4usize
        } else {
            std::mem::size_of::<usize>()
        };

        let data: &[u8] = if rec.UserData.is_null() || rec.UserDataLength == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize)
        };

        let ts_us = filetime_to_unix_us(rec.EventHeader.TimeStamp);
        let provider = rec.EventHeader.ProviderId;
        let opcode = rec.EventHeader.EventDescriptor.Opcode;
        let version = rec.EventHeader.EventDescriptor.Version;
        let header_pid = rec.EventHeader.ProcessId;
        let header_tid = rec.EventHeader.ThreadId;

        if provider == GUID_PROCESS {
            if opcode == 50 {
                let pid = ctx.resolve_pid(header_pid, header_tid);
                if pid != 0 {
                    ctx.emit(RawKernelEvent::PowerWake { ts_us, pid });
                }
            } else {
                let ev = parse_process_event_tdh(rec, ts_us, opcode)
                    .or_else(|| parse_process_event(ts_us, opcode, version, ptr_size, data));
                if let Some(ev) = ev {
                    ctx.emit(ev);
                }
            }
        } else if provider == GUID_THREAD {
            if let Some((pid, tid, is_end)) = parse_thread_event(opcode, data) {
                if is_end {
                    ctx.tid_to_pid.remove(&tid);
                } else if pid != 0 && pid != u32::MAX {
                    ctx.tid_to_pid.insert(tid, pid);
                }
            }
        } else if provider == GUID_IMAGE_LOAD {
            let pid = ctx.resolve_pid(header_pid, header_tid);
            if let Some((image_base, ev)) =
                parse_image_load_with_base(ts_us, opcode, pid, ptr_size, data)
            {
                if image_base >= 0xFFFF_8000_0000_0000 && ctx.kernel_drivers.len() < 1024 {
                    if let RawKernelEvent::ImageLoad {
                        ref image_path,
                        image_size,
                        ..
                    } = ev
                    {
                        let base_name = image_path
                            .trim_end_matches(['\\', '/'])
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(image_path)
                            .to_string();
                        if !ctx.kernel_drivers.iter().any(|(b, _, _)| *b == image_base) {
                            ctx.kernel_drivers.push((
                                image_base,
                                image_base.saturating_add(image_size.max(4096)),
                                base_name,
                            ));
                        }
                    }
                }
                ctx.emit(ev);
            }
        } else if provider == GUID_DISK_IO {
            if let Some(ev) = parse_disk_io_event(
                ts_us,
                opcode,
                header_pid,
                header_tid,
                ptr_size,
                ctx.qpc_freq,
                data,
                &ctx.tid_to_pid,
                &ctx.file_names,
            ) {
                ctx.emit(ev);
            }
        } else if provider == GUID_FILE_IO {
            handle_file_io_event(ctx, ts_us, opcode, header_pid, header_tid, ptr_size, data);
        } else if provider == GUID_REGISTRY {
            if let Some(ev) = parse_registry_event(
                ts_us,
                opcode,
                header_pid,
                header_tid,
                ptr_size,
                data,
                &ctx.tid_to_pid,
            ) {
                ctx.emit(ev);
            }
        } else if provider == GUID_TCPIP {
            if let Some(ev) = parse_tcpip_event(ts_us, opcode, data) {
                ctx.emit(ev);
            }
        } else if provider == GUID_UDPIP {
            if let Some(ev) = parse_udpip_event(ts_us, opcode, data) {
                ctx.emit(ev);
            }
        } else if provider == GUID_PERF_INFO {
            if let Some(ev) = parse_dpc_isr_event(
                ts_us,
                rec.EventHeader.TimeStamp,
                opcode,
                ptr_size,
                data,
                &ctx.kernel_drivers,
            ) {
                ctx.emit(ev);
            }
        } else if provider == GUID_PAGE_FAULT {
            if let Some(ev) = parse_hard_fault_event(
                ts_us,
                opcode,
                header_pid,
                header_tid,
                ptr_size,
                data,
                &ctx.tid_to_pid,
            ) {
                ctx.emit(ev);
            }
        }

        ctx.bound_caches();
    }));
}

unsafe extern "system" fn dns_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let rec = &*record;
        if rec.UserContext.is_null() {
            return;
        }
        let ctx = &mut *rec.UserContext.cast::<CallbackContext>();
        let provider = rec.EventHeader.ProviderId;
        let ts_us = filetime_to_unix_us(rec.EventHeader.TimeStamp);
        let pid = rec.EventHeader.ProcessId;
        let event_id = rec.EventHeader.EventDescriptor.Id;

        if provider == GUID_DNS_CLIENT {
            ctx.raw_events.fetch_add(1, Ordering::Relaxed);
            match event_id {
                3006 => {
                    if let Some(domain) = tdh_get_string(rec, "QueryName") {
                        if !domain.is_empty() {
                            ctx.pending_dns
                                .insert((pid, domain.to_ascii_lowercase()), ts_us);
                        }
                    }
                }
                3008 => {
                    if let Some(domain) = tdh_get_string(rec, "QueryName") {
                        if !domain.is_empty() {
                            let key = (pid, domain.to_ascii_lowercase());
                            let dur_us = ctx
                                .pending_dns
                                .remove(&key)
                                .map(|start_us| (ts_us - start_us).max(0) as u64)
                                .unwrap_or(0);
                            let status = tdh_get_u32(rec, "QueryStatus").unwrap_or(0);
                            ctx.emit(RawKernelEvent::DnsQuery {
                                ts_us,
                                dur_us,
                                pid,
                                domain,
                                status,
                            });
                        }
                    }
                }
                _ => {}
            }
        } else if provider == GUID_TASK_SCHEDULER && event_id == 200 {
            ctx.raw_events.fetch_add(1, Ordering::Relaxed);
            if let Some(task_name) = tdh_get_string(rec, "TaskName") {
                if !task_name.is_empty() {
                    let action_name = tdh_get_string(rec, "ActionName").unwrap_or_default();
                    ctx.emit(RawKernelEvent::ScheduledTask {
                        ts_us,
                        task_name,
                        action_name,
                    });
                }
            }
        }

        ctx.bound_caches();
    }));
}

fn handle_file_io_event(
    ctx: &mut CallbackContext,
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    header_tid: u32,
    ptr_size: usize,
    data: &[u8],
) {
    match opcode {
        0 | 32 | 35 | 36 => {
            if let Some((file_object, name)) = parse_file_name_event(ptr_size, data) {
                ctx.file_names.insert(file_object, name);
            }
        }
        64 | 67 | 68 | 70 | 71 | 73 => {
            if let Some((irp, mut pending, ttid)) = parse_file_io_init_event(
                ts_us,
                opcode,
                header_pid,
                header_tid,
                ptr_size,
                data,
                &ctx.file_names,
            ) {
                if opcode == 64 && !pending.path_hint.is_empty() {
                    ctx.file_names
                        .insert(pending.file_object, pending.path_hint.clone());
                }
                pending.pid = ctx.resolve_pid(header_pid, ttid);
                ctx.pending_file_io.insert(irp, pending);
            }
        }
        76 => {
            if let Some((irp, extra_info, nt_status)) = parse_file_io_end_event(ptr_size, data) {
                if let Some(pending) = ctx.pending_file_io.remove(&irp) {
                    let dur_us = (ts_us - pending.ts_us).max(0) as u64;
                    let bytes = if pending.bytes > 0 {
                        pending.bytes
                    } else {
                        extra_info
                    };
                    let path = if !pending.path_hint.is_empty() {
                        pending.path_hint
                    } else {
                        ctx.file_names
                            .get(&pending.file_key)
                            .or_else(|| ctx.file_names.get(&pending.file_object))
                            .cloned()
                            .unwrap_or_default()
                    };
                    let pid = if pending.pid != 0 {
                        pending.pid
                    } else {
                        ctx.resolve_pid(header_pid, header_tid)
                    };
                    ctx.emit(RawKernelEvent::FileIo {
                        ts_us: pending.ts_us,
                        dur_us,
                        pid,
                        op: pending.op,
                        bytes,
                        nt_status,
                        path,
                    });
                }
            }
        }
        _ => {}
    }
}

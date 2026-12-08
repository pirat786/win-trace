use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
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
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
    SYSTEM_IO_KW_DISK, SYSTEM_IO_KW_FILE, SYSTEM_IO_KW_FILENAME, SYSTEM_IO_KW_NETWORK,
    SYSTEM_PROCESS_KW_GENERAL, SYSTEM_PROCESS_KW_LOADER, SYSTEM_PROCESS_KW_THREAD,
    SYSTEM_REGISTRY_KW_GENERAL, SystemIoProviderGuid, SystemProcessProviderGuid,
    SystemRegistryProviderGuid, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Performance::QueryPerformanceFrequency;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::model::{FileIoOp, RawKernelEvent};

const SESSION_NAME: &str = "WinTraceKernelSession";
const FILETIME_UNIX_EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;

// Kernel ETW provider GUIDs (NT Kernel Logger / SystemTraceProvider).
const GUID_PROCESS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_THREAD: GUID = GUID::from_u128(0x3d6fa8d1_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_IMAGE_LOAD: GUID = GUID::from_u128(0x2cb15d1d_5fc1_11d2_abe1_00a0c911f518);
const GUID_DISK_IO: GUID = GUID::from_u128(0x3d6fa8d4_fe05_11d0_9dda_00c04fd7ba7c);
const GUID_FILE_IO: GUID = GUID::from_u128(0x90cbdc39_4a3e_11d1_84f4_0000f80464e3);
const GUID_REGISTRY: GUID = GUID::from_u128(0xae53722e_c863_11d2_8659_00c04fa321a1);
const GUID_TCPIP: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);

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
    let exe_w: Vec<u16> = exe.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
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
        bail!("ShellExecuteW(runas) failed or was cancelled (code {})", res.0 as isize);
    }
    Ok(())
}

/// Stops any active `WinTraceKernelSession` (used to shut down a background daemon).
pub fn stop_background_session() -> bool {
    stop_named_session(SESSION_NAME) == ERROR_SUCCESS
}

/// Converts a Windows FILETIME (100ns intervals since 1601-01-01 UTC) to Unix microseconds.
#[inline]
pub(crate) fn filetime_to_unix_us(ft_100ns: i64) -> i64 {
    (ft_100ns - FILETIME_UNIX_EPOCH_DIFF_100NS) / 10
}

#[derive(Debug, Clone)]
struct PendingFileIo {
    ts_us: i64,
    pid: u32,
    op: FileIoOp,
    file_object: u64,
    bytes: u64,
    path_hint: String,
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
    }
}

#[inline]
pub(crate) fn resolve_pid_from_map(
    header_pid: u32,
    tid: u32,
    tid_to_pid: &HashMap<u32, u32>,
) -> u32 {
    if header_pid != 0 && header_pid != u32::MAX {
        header_pid
    } else {
        tid_to_pid.get(&tid).copied().unwrap_or(0)
    }
}

/// Active real-time kernel ETW session and consumer thread.
pub struct EtwSession {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    stopped: AtomicBool,
    consumer_exited: Arc<AtomicBool>,
    raw_events: Arc<AtomicU64>,
    parsed_events: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    consumer_thread: Option<JoinHandle<()>>,
    _context: Box<CallbackContext>,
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
        let _ = stop_named_session(SESSION_NAME);

        let mut props_buf = build_trace_properties_buf(SESSION_NAME);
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
            let _ = stop_named_session(SESSION_NAME);
            let retry = unsafe {
                StartTraceW(
                    &mut session_handle,
                    PWSTR(session_name_w.as_ptr() as *mut u16),
                    props_ptr,
                )
            };
            if retry != ERROR_SUCCESS {
                bail!(
                    "StartTraceW failed after retry with Win32 error {}",
                    retry.0
                );
            }
        } else if err != ERROR_SUCCESS {
            bail!("StartTraceW failed with Win32 error {}", err.0);
        }

        enable_system_provider(
            session_handle,
            &SystemProcessProviderGuid,
            SYSTEM_PROCESS_KW_GENERAL | SYSTEM_PROCESS_KW_LOADER | SYSTEM_PROCESS_KW_THREAD,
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

        let raw_events = Arc::new(AtomicU64::new(0));
        let parsed_events = Arc::new(AtomicU64::new(0));
        let dropped_events = Arc::new(AtomicU64::new(0));
        let mut context = Box::new(CallbackContext {
            tx,
            raw_events: Arc::clone(&raw_events),
            parsed_events: Arc::clone(&parsed_events),
            dropped_events: Arc::clone(&dropped_events),
            qpc_freq,
            tid_to_pid: HashMap::with_capacity(8192),
            file_names: HashMap::with_capacity(4096),
            pending_file_io: HashMap::with_capacity(1024),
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
            let _ = stop_handle_session(session_handle, SESSION_NAME);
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

        Ok(Self {
            session_handle,
            trace_handle,
            stopped: AtomicBool::new(false),
            consumer_exited,
            raw_events,
            parsed_events,
            dropped_events,
            consumer_thread: Some(consumer_thread),
            _context: context,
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

    /// Stops the ETW kernel trace session and joins the consumer thread.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = stop_handle_session(self.session_handle, SESSION_NAME);
        let _ = unsafe { CloseTrace(self.trace_handle) };
        if let Some(handle) = self.consumer_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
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
        let _ = stop_handle_session(session_handle, SESSION_NAME);
        bail!("EnableTraceEx2({label}) failed with Win32 error {}", err.0);
    }
    Ok(())
}

fn build_trace_properties_buf(session_name: &str) -> Vec<u8> {
    let struct_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = (session_name.encode_utf16().count() + 1) * 2;
    let total_size = struct_size + name_bytes + 64;
    let mut buf = vec![0u8; total_size];

    let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
    props.Wnode.BufferSize = total_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 2; // SystemTime (FILETIME 100ns)
    props.BufferSize = 64; // 64 KB per ETW buffer
    props.MinimumBuffers = 8;
    props.MaximumBuffers = 64;
    props.FlushTimer = 1; // Flush every 1s for responsive daemon updates
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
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

fn stop_named_session(session_name: &str) -> WIN32_ERROR {
    let mut buf = build_trace_properties_buf(session_name);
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

fn stop_handle_session(handle: CONTROLTRACE_HANDLE, session_name: &str) -> WIN32_ERROR {
    let mut buf = build_trace_properties_buf(session_name);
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
            let ev = parse_process_event_tdh(rec, ts_us, opcode)
                .or_else(|| parse_process_event(ts_us, opcode, version, ptr_size, data));
            if let Some(ev) = ev {
                ctx.emit(ev);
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
            if let Some(ev) = parse_image_load_event(ts_us, opcode, pid, ptr_size, data) {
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
        // Name / FileCreate / FileDelete / FileRundown
        0 | 32 | 35 | 36 => {
            if let Some((file_object, name)) = parse_file_name_event(ptr_size, data) {
                ctx.file_names.insert(file_object, name);
            }
        }
        // FileIo Create (64), Read (67), Write (68), SetInfo/Delete (70/71), Flush (73)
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
                pending.pid = ctx.resolve_pid(header_pid, ttid);
                ctx.pending_file_io.insert(irp, pending);
            }
        }
        // FileIo OpEnd (76)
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
                            .get(&pending.file_object)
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

/// Uses Windows TDH (`TdhGetProperty`) to extract `Process_V4_TypeGroup1` fields reliably.
unsafe fn parse_process_event_tdh(
    rec: &EVENT_RECORD,
    ts_us: i64,
    opcode: u8,
) -> Option<RawKernelEvent> {
    match opcode {
        1 => {
            let pid = tdh_get_u32(rec, "ProcessId")?;
            let parent_pid = tdh_get_u32(rec, "ParentId").unwrap_or(0);
            let image_name = tdh_get_string(rec, "ImageFileName")?;
            let command_line = tdh_get_string(rec, "CommandLine").unwrap_or_default();
            Some(RawKernelEvent::ProcessStart {
                ts_us,
                pid,
                parent_pid,
                image_name,
                command_line,
            })
        }
        3 => {
            let pid = tdh_get_u32(rec, "ProcessId")?;
            let image_name = tdh_get_string(rec, "ImageFileName")?;
            Some(RawKernelEvent::ProcessRundown { pid, image_name })
        }
        2 => {
            let pid = tdh_get_u32(rec, "ProcessId")?;
            let exit_status = tdh_get_i32(rec, "ExitStatus").unwrap_or(0);
            Some(RawKernelEvent::ProcessEnd {
                ts_us,
                pid,
                exit_status,
            })
        }
        _ => None,
    }
}

unsafe fn tdh_get_property_bytes(rec: &EVENT_RECORD, prop_name: &str) -> Option<Vec<u8>> {
    let name_w: Vec<u16> = prop_name.encode_utf16().chain(Some(0)).collect();
    let desc = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name_w.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    }];
    let mut size = 0u32;
    let err = TdhGetPropertySize(rec, None, &desc, &mut size);
    if err != 0 || size == 0 || size > 65_536 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let err2 = TdhGetProperty(rec, None, &desc, &mut buf);
    if err2 != 0 {
        return None;
    }
    Some(buf)
}

unsafe fn tdh_get_u32(rec: &EVENT_RECORD, prop_name: &str) -> Option<u32> {
    let buf = tdh_get_property_bytes(rec, prop_name)?;
    let arr: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

unsafe fn tdh_get_i32(rec: &EVENT_RECORD, prop_name: &str) -> Option<i32> {
    let buf = tdh_get_property_bytes(rec, prop_name)?;
    let arr: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

unsafe fn tdh_get_string(rec: &EVENT_RECORD, prop_name: &str) -> Option<String> {
    let buf = tdh_get_property_bytes(rec, prop_name)?;
    if buf.is_empty() {
        return Some(String::new());
    }
    let looks_utf16 = buf.len() >= 2
        && buf.len() % 2 == 0
        && (buf[1] == 0 || (buf.len() >= 4 && buf[1] == 0 && buf[3] == 0));
    if looks_utf16 {
        let mut units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(String::from_utf16_lossy(&units))
    } else {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    }
}

/// Parses Kernel Process Start (1), End (2), and DCStart (3) events.
pub(crate) fn parse_process_event(
    ts_us: i64,
    opcode: u8,
    version: u8,
    ptr_size: usize,
    data: &[u8],
) -> Option<RawKernelEvent> {
    match opcode {
        1 | 3 => {
            // Layout: UniqueProcessKey(ptr), ProcessId(u32), ParentId(u32), SessionId(u32),
            // ExitStatus(i32), [DirectoryTableBase(ptr) if version >= 3], UserSID, ImageFileName(ANSI), CommandLine(UTF-16)
            let mut cur = ptr_size;
            let pid = read_u32(data, &mut cur)?;
            let parent_pid = read_u32(data, &mut cur)?;
            let _session_id = read_u32(data, &mut cur)?;
            let _exit_status = read_i32(data, &mut cur)?;
            if version >= 3 {
                cur = cur.checked_add(ptr_size)?;
            }
            let sid_probe = read_u32_peek(data, cur)?;
            if sid_probe == 0 {
                cur = cur.checked_add(4)?;
            } else {
                cur = cur.checked_add(ptr_size * 2)?;
                let sub_auth_count = *data.get(cur.checked_add(1)?)? as usize;
                let sid_len = 8usize.checked_add(sub_auth_count.checked_mul(4)?)?;
                cur = cur.checked_add(sid_len)?;
            }

            let image_name = read_ansi_z(data, &mut cur)?;
            if opcode == 3 {
                return Some(RawKernelEvent::ProcessRundown { pid, image_name });
            }
            let command_line = read_utf16_z(data, &mut cur).unwrap_or_default();

            Some(RawKernelEvent::ProcessStart {
                ts_us,
                pid,
                parent_pid,
                image_name,
                command_line,
            })
        }
        2 => {
            let mut cur = ptr_size;
            let pid = read_u32(data, &mut cur)?;
            let _parent_pid = read_u32(data, &mut cur)?;
            let _session_id = read_u32(data, &mut cur)?;
            let exit_status = read_i32(data, &mut cur)?;
            Some(RawKernelEvent::ProcessEnd {
                ts_us,
                pid,
                exit_status,
            })
        }
        _ => None,
    }
}

/// Parses Kernel Thread Start (1), End (2), and DCStart (3) returning `(pid, tid, is_end)`.
pub(crate) fn parse_thread_event(opcode: u8, data: &[u8]) -> Option<(u32, u32, bool)> {
    let is_end = match opcode {
        1 | 3 => false,
        2 => true,
        _ => return None,
    };
    let mut cur = 0usize;
    let pid = read_u32(data, &mut cur)?;
    let tid = read_u32(data, &mut cur)?;
    Some((pid, tid, is_end))
}

/// Parses Kernel ImageLoad (10 / 3 DCStart) events.
pub(crate) fn parse_image_load_event(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    ptr_size: usize,
    data: &[u8],
) -> Option<RawKernelEvent> {
    if opcode != 10 && opcode != 3 {
        return None;
    }
    let mut cur = ptr_size;
    let image_size = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let pid = read_u32(data, &mut cur).unwrap_or(header_pid);
    let skip = 12usize.checked_add(ptr_size)?.checked_add(16)?;
    cur = cur.checked_add(skip)?;
    let image_path = read_utf16_z(data, &mut cur)?;
    if image_path.is_empty() {
        return None;
    }

    Some(RawKernelEvent::ImageLoad {
        ts_us,
        pid: if pid == 0 { header_pid } else { pid },
        image_path,
        image_size,
    })
}

/// Parses Kernel DiskIo Read (10) / Write (11) events, resolving DPC PIDs via `IssuingThreadId`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_disk_io_event(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    header_tid: u32,
    ptr_size: usize,
    qpc_freq: i64,
    data: &[u8],
    tid_to_pid: &HashMap<u32, u32>,
) -> Option<RawKernelEvent> {
    if opcode != 10 && opcode != 11 {
        return None;
    }
    let mut cur = 0usize;
    let disk_number = read_u32(data, &mut cur)?;
    let _irp_flags = read_u32(data, &mut cur)?;
    let bytes = read_u32(data, &mut cur)? as u64;
    let _reserved = read_u32(data, &mut cur)?;
    let _byte_offset = read_u64(data, &mut cur)?;
    let _file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let _irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let resp_ticks = read_u64(data, &mut cur)?;
    let issuing_tid = read_u32(data, &mut cur).unwrap_or(header_tid);
    let pid = resolve_pid_from_map(header_pid, issuing_tid, tid_to_pid);

    let dur_us = if qpc_freq > 0 {
        ((resp_ticks as u128) * 1_000_000 / (qpc_freq as u128)) as u64
    } else {
        0
    };

    Some(RawKernelEvent::DiskIo {
        ts_us,
        dur_us,
        pid,
        is_write: opcode == 11,
        bytes,
        disk_number,
    })
}

/// Parses FileIo Name / Create / Rundown events mapping `FileObject` -> path.
pub(crate) fn parse_file_name_event(ptr_size: usize, data: &[u8]) -> Option<(u64, String)> {
    let mut cur = 0usize;
    let file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let name = read_utf16_z(data, &mut cur)?;
    if name.is_empty() {
        return None;
    }
    Some((file_object, name))
}

fn parse_file_io_init_event(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    header_tid: u32,
    ptr_size: usize,
    data: &[u8],
    file_names: &HashMap<u64, String>,
) -> Option<(u64, PendingFileIo, u32)> {
    let mut cur = 0usize;
    match opcode {
        // Create (64): IrpPtr(ptr), FileObject(ptr), TTID(u32), CreateOptions(u32),
        // FileAttributes(u32), ShareAccess(u32), OpenPath(UTF-16)
        64 => {
            let irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let ttid = read_u32(data, &mut cur)?;
            cur = cur.checked_add(12)?;
            let open_path = read_utf16_z(data, &mut cur).unwrap_or_default();
            Some((
                irp,
                PendingFileIo {
                    ts_us,
                    pid: header_pid,
                    op: FileIoOp::Create,
                    file_object,
                    bytes: 0,
                    path_hint: open_path,
                },
                ttid,
            ))
        }
        // Read (67) / Write (68): Offset(u64), IrpPtr(ptr), FileObject(ptr), FileKey(ptr), TTID(u32), IoSize(u32)
        67 | 68 => {
            let _offset = read_u64(data, &mut cur)?;
            let irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let _file_key = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let ttid = read_u32(data, &mut cur)?;
            let io_size = read_u32(data, &mut cur).unwrap_or(0) as u64;
            let op = if opcode == 68 {
                FileIoOp::Write
            } else {
                FileIoOp::Read
            };
            Some((
                irp,
                PendingFileIo {
                    ts_us,
                    pid: header_pid,
                    op,
                    file_object,
                    bytes: io_size,
                    path_hint: file_names.get(&file_object).cloned().unwrap_or_default(),
                },
                ttid,
            ))
        }
        // SetInfo/Delete (70/71) or Flush (73): IrpPtr(ptr), FileObject(ptr), TTID(u32)
        70 | 71 | 73 => {
            let irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let ttid = read_u32(data, &mut cur).unwrap_or(header_tid);
            let op = if opcode == 73 {
                FileIoOp::Flush
            } else {
                FileIoOp::Delete
            };
            Some((
                irp,
                PendingFileIo {
                    ts_us,
                    pid: header_pid,
                    op,
                    file_object,
                    bytes: 0,
                    path_hint: file_names.get(&file_object).cloned().unwrap_or_default(),
                },
                ttid,
            ))
        }
        _ => None,
    }
}

/// Parses FileIo OpEnd (opcode 76): `IrpPtr(ptr), ExtraInfo(ptr), NtStatus(u32)`.
pub(crate) fn parse_file_io_end_event(ptr_size: usize, data: &[u8]) -> Option<(u64, u64, u32)> {
    let mut cur = 0usize;
    let irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let extra_info = read_ptr_as_u64(data, &mut cur, ptr_size).unwrap_or(0);
    let nt_status = read_u32(data, &mut cur).unwrap_or(0);
    Some((irp, extra_info, nt_status))
}

/// Parses Registry operations (opcodes 10..=27): `InitialTime(i64), Status(u32), Index(u32), KeyHandle(ptr), KeyName(UTF-16)`.
pub(crate) fn parse_registry_event(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    header_tid: u32,
    ptr_size: usize,
    data: &[u8],
    tid_to_pid: &HashMap<u32, u32>,
) -> Option<RawKernelEvent> {
    if !(10..=27).contains(&opcode) {
        return None;
    }
    let mut cur = 0usize;
    let _initial_time = read_u64(data, &mut cur)?;
    let status = read_u32(data, &mut cur)?;
    let _index = read_u32(data, &mut cur)?;
    let _key_handle = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let key_name = read_utf16_z(data, &mut cur).unwrap_or_default();
    let pid = resolve_pid_from_map(header_pid, header_tid, tid_to_pid);

    Some(RawKernelEvent::Registry {
        ts_us,
        pid,
        opcode,
        status,
        key_name,
    })
}

/// Parses IPv4 TcpIp events (opcodes 10..=15): `PID(u32), size(u32), daddr(4), saddr(4), dport(u16 BE), sport(u16 BE)`.
pub(crate) fn parse_tcpip_event(
    ts_us: i64,
    opcode: u8,
    data: &[u8],
) -> Option<RawKernelEvent> {
    if !(10..=15).contains(&opcode) {
        return None;
    }
    let mut cur = 0usize;
    let pid = read_u32(data, &mut cur)?;
    let bytes = read_u32(data, &mut cur)? as u64;
    let daddr_bytes = data.get(cur..cur.checked_add(4)?)?;
    cur += 4;
    let _saddr_bytes = data.get(cur..cur.checked_add(4)?)?;
    cur += 4;
    let dport_be = data.get(cur..cur.checked_add(2)?)?;
    let dport = u16::from_be_bytes([dport_be[0], dport_be[1]]);

    let ip = Ipv4Addr::new(
        daddr_bytes[0],
        daddr_bytes[1],
        daddr_bytes[2],
        daddr_bytes[3],
    );
    let remote_addr = format!("{ip}:{dport}");
    let is_send = matches!(opcode, 10 | 12 | 14);
    let is_connect = opcode == 12;

    Some(RawKernelEvent::Network {
        ts_us,
        pid,
        is_send,
        is_connect,
        remote_addr,
        bytes,
    })
}

fn read_u32_peek(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u32(data: &[u8], cur: &mut usize) -> Option<u32> {
    let val = read_u32_peek(data, *cur)?;
    *cur += 4;
    Some(val)
}

fn read_i32(data: &[u8], cur: &mut usize) -> Option<i32> {
    let slice = data.get(*cur..cur.checked_add(4)?)?;
    *cur += 4;
    Some(i32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64(data: &[u8], cur: &mut usize) -> Option<u64> {
    let slice = data.get(*cur..cur.checked_add(8)?)?;
    *cur += 8;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_ptr_as_u64(data: &[u8], cur: &mut usize, ptr_size: usize) -> Option<u64> {
    if ptr_size == 8 {
        read_u64(data, cur)
    } else {
        read_u32(data, cur).map(u64::from)
    }
}

fn read_ansi_z(data: &[u8], cur: &mut usize) -> Option<String> {
    let rest = data.get(*cur..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&rest[..end]).into_owned();
    *cur += end + 1;
    Some(s)
}

fn read_utf16_z(data: &[u8], cur: &mut usize) -> Option<String> {
    let rest = data.get(*cur..)?;
    let mut units = Vec::new();
    let mut idx = 0usize;
    while idx + 1 < rest.len() {
        let code = u16::from_le_bytes([rest[idx], rest[idx + 1]]);
        idx += 2;
        if code == 0 {
            *cur += idx;
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(code);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_utf16_z(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16().chain(Some(0)) {
            buf.extend_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn parses_process_start_rundown_and_thread_events() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        buf.extend_from_slice(&4242u32.to_le_bytes());
        buf.extend_from_slice(&100u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0xCAFE_BABEu64.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(b"explorer.exe\0");
        push_utf16_z(&mut buf, r"C:\Windows\explorer.exe /root");

        match parse_process_event(123_456, 1, 3, 8, &buf).unwrap() {
            RawKernelEvent::ProcessStart {
                pid,
                parent_pid,
                image_name,
                command_line,
                ..
            } => {
                assert_eq!(pid, 4242);
                assert_eq!(parent_pid, 100);
                assert_eq!(image_name, "explorer.exe");
                assert_eq!(command_line, r"C:\Windows\explorer.exe /root");
            }
            _ => panic!("expected ProcessStart"),
        }

        // Opcode 3 (DCStart) must emit ProcessRundown rather than ProcessStart.
        match parse_process_event(123_456, 3, 3, 8, &buf).unwrap() {
            RawKernelEvent::ProcessRundown { pid, image_name } => {
                assert_eq!(pid, 4242);
                assert_eq!(image_name, "explorer.exe");
            }
            _ => panic!("expected ProcessRundown"),
        }

        // Thread start & end
        let mut th = Vec::new();
        th.extend_from_slice(&4242u32.to_le_bytes());
        th.extend_from_slice(&9001u32.to_le_bytes());
        assert_eq!(parse_thread_event(1, &th), Some((4242, 9001, false)));
        assert_eq!(parse_thread_event(2, &th), Some((4242, 9001, true)));
    }

    #[test]
    fn parses_disk_io_with_dpc_tid_resolution_and_file_end_status() {
        let mut tid_to_pid = HashMap::new();
        tid_to_pid.insert(9001, 777);

        let mut disk = Vec::new();
        disk.extend_from_slice(&0u32.to_le_bytes()); // DiskNumber
        disk.extend_from_slice(&0u32.to_le_bytes()); // IrpFlags
        disk.extend_from_slice(&16_384u32.to_le_bytes()); // TransferSize
        disk.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        disk.extend_from_slice(&4096u64.to_le_bytes()); // ByteOffset
        disk.extend_from_slice(&0x111u64.to_le_bytes()); // FileObject
        disk.extend_from_slice(&0x222u64.to_le_bytes()); // Irp
        disk.extend_from_slice(&500_000u64.to_le_bytes()); // HighResResponseTime
        disk.extend_from_slice(&9001u32.to_le_bytes()); // IssuingThreadId

        // Header PID is 0xFFFFFFFF (DPC context) -> must resolve via IssuingThreadId 9001 -> 777.
        match parse_disk_io_event(1000, 11, u32::MAX, 0, 8, 10_000_000, &disk, &tid_to_pid).unwrap() {
            RawKernelEvent::DiskIo {
                dur_us,
                pid,
                is_write,
                bytes,
                ..
            } => {
                assert_eq!(dur_us, 50_000);
                assert_eq!(pid, 777);
                assert!(is_write);
                assert_eq!(bytes, 16_384);
            }
            _ => panic!("expected DiskIo"),
        }

        let mut end_buf = Vec::new();
        end_buf.extend_from_slice(&0xBEEFu64.to_le_bytes());
        end_buf.extend_from_slice(&4096u64.to_le_bytes());
        end_buf.extend_from_slice(&0xC000_0022u32.to_le_bytes()); // STATUS_ACCESS_DENIED
        assert_eq!(
            parse_file_io_end_event(8, &end_buf),
            Some((0xBEEF, 4096, 0xC000_0022))
        );
    }

    #[test]
    fn parses_registry_and_tcpip_events_safely() {
        let tid_to_pid = HashMap::new();

        // Registry QueryValue (opcode 17) with STATUS_ACCESS_DENIED
        let mut reg = Vec::new();
        reg.extend_from_slice(&100u64.to_le_bytes()); // InitialTime
        reg.extend_from_slice(&0xC000_0022u32.to_le_bytes()); // Status
        reg.extend_from_slice(&0u32.to_le_bytes()); // Index
        reg.extend_from_slice(&0x1234u64.to_le_bytes()); // KeyHandle
        push_utf16_z(&mut reg, r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion");

        match parse_registry_event(5000, 17, 333, 1, 8, &reg, &tid_to_pid).unwrap() {
            RawKernelEvent::Registry {
                pid,
                opcode,
                status,
                key_name,
                ..
            } => {
                assert_eq!(pid, 333);
                assert_eq!(opcode, 17);
                assert_eq!(status, 0xC000_0022);
                assert!(key_name.contains("CurrentVersion"));
            }
            _ => panic!("expected Registry"),
        }

        // TcpIp Connect (opcode 12) to 142.250.74.46:443
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&888u32.to_le_bytes()); // PID
        tcp.extend_from_slice(&128u32.to_le_bytes()); // size
        tcp.extend_from_slice(&[142, 250, 74, 46]); // daddr
        tcp.extend_from_slice(&[192, 168, 1, 10]); // saddr
        tcp.extend_from_slice(&443u16.to_be_bytes()); // dport (big-endian)
        tcp.extend_from_slice(&54321u16.to_be_bytes()); // sport (big-endian)

        match parse_tcpip_event(7000, 12, &tcp).unwrap() {
            RawKernelEvent::Network {
                pid,
                is_send,
                is_connect,
                remote_addr,
                bytes,
                ..
            } => {
                assert_eq!(pid, 888);
                assert!(is_send);
                assert!(is_connect);
                assert_eq!(remote_addr, "142.250.74.46:443");
                assert_eq!(bytes, 128);
            }
            _ => panic!("expected Network"),
        }

        // Truncated buffers must return None without panicking.
        assert!(parse_process_event(0, 1, 3, 8, &[1, 2, 3]).is_none());
        assert!(parse_thread_event(1, &[0; 4]).is_none());
        assert!(parse_registry_event(0, 17, 1, 1, 8, &[0; 8], &tid_to_pid).is_none());
        assert!(parse_tcpip_event(0, 12, &[0; 10]).is_none());
    }
}

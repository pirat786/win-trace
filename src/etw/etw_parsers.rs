use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{FileIoOp, RawKernelEvent};

const FILETIME_UNIX_EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;

#[derive(Debug, Clone)]
pub(super) struct PendingFileIo {
    pub ts_us: i64,
    pub pid: u32,
    pub op: FileIoOp,
    pub file_object: u64,
    pub file_key: u64,
    pub bytes: u64,
    pub path_hint: String,
}

/// Converts a Windows FILETIME (100ns intervals since 1601-01-01 UTC) to Unix microseconds.
#[inline]
pub(super) fn filetime_to_unix_us(ft_100ns: i64) -> i64 {
    (ft_100ns - FILETIME_UNIX_EPOCH_DIFF_100NS) / 10
}

#[inline]
pub(super) fn resolve_pid_from_map(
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

/// Parses Kernel Process Start (1), End (2), and DCStart (3) events.
pub(super) fn parse_process_event(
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
pub(super) fn parse_thread_event(opcode: u8, data: &[u8]) -> Option<(u32, u32, bool)> {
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

/// Parses Kernel ImageLoad (10 / 3 DCStart) events, returning `(image_base, RawKernelEvent)`.
pub(super) fn parse_image_load_with_base(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    ptr_size: usize,
    data: &[u8],
) -> Option<(u64, RawKernelEvent)> {
    if opcode != 10 && opcode != 3 {
        return None;
    }
    let mut cur = 0usize;
    let image_base = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let image_size = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let pid = read_u32(data, &mut cur).unwrap_or(header_pid);
    let skip = 12usize.checked_add(ptr_size)?.checked_add(16)?;
    cur = cur.checked_add(skip)?;
    let image_path = read_utf16_z(data, &mut cur)?;
    if image_path.is_empty() {
        return None;
    }

    Some((
        image_base,
        RawKernelEvent::ImageLoad {
            ts_us,
            pid: if pid == 0 { header_pid } else { pid },
            image_path,
            image_size,
        },
    ))
}

/// Parses Kernel DiskIo Read (10) / Write (11) events, resolving DPC PIDs via `IssuingThreadId`.
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_disk_io_event(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    header_tid: u32,
    ptr_size: usize,
    qpc_freq: i64,
    data: &[u8],
    tid_to_pid: &HashMap<u32, u32>,
    file_names: &HashMap<u64, String>,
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
    let file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let _irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let resp_ticks = read_u64(data, &mut cur)?;
    let issuing_tid = read_u32(data, &mut cur).unwrap_or(header_tid);
    let pid = resolve_pid_from_map(header_pid, issuing_tid, tid_to_pid);
    let path = file_names.get(&file_object).cloned().unwrap_or_default();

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
        path,
    })
}

/// Parses FileIo Name / Create / Rundown events mapping `FileObject` -> path.
pub(super) fn parse_file_name_event(ptr_size: usize, data: &[u8]) -> Option<(u64, String)> {
    let mut cur = 0usize;
    let file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let name = read_utf16_z(data, &mut cur)?;
    if name.is_empty() {
        return None;
    }
    Some((file_object, name))
}

pub(super) fn parse_file_io_init_event(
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
                    file_key: 0,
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
            let file_key = read_ptr_as_u64(data, &mut cur, ptr_size)?;
            let ttid = read_u32(data, &mut cur)?;
            let io_size = read_u32(data, &mut cur).unwrap_or(0) as u64;
            let op = if opcode == 68 {
                FileIoOp::Write
            } else {
                FileIoOp::Read
            };
            let path_hint = file_names
                .get(&file_key)
                .or_else(|| file_names.get(&file_object))
                .cloned()
                .unwrap_or_default();
            Some((
                irp,
                PendingFileIo {
                    ts_us,
                    pid: header_pid,
                    op,
                    file_object,
                    file_key,
                    bytes: io_size,
                    path_hint,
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
                    file_key: 0,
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
pub(super) fn parse_file_io_end_event(
    ptr_size: usize,
    data: &[u8],
) -> Option<(u64, u64, u32)> {
    let mut cur = 0usize;
    let irp = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let extra_info = read_ptr_as_u64(data, &mut cur, ptr_size).unwrap_or(0);
    let nt_status = read_u32(data, &mut cur).unwrap_or(0);
    Some((irp, extra_info, nt_status))
}

/// Parses Registry operations (opcodes 10..=27): `InitialTime(i64), Status(u32), Index(u32), KeyHandle(ptr), KeyName(UTF-16)`.
pub(super) fn parse_registry_event(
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

/// Parses Kernel Hard Page Fault (opcode 32):
/// `InitialTime(i64), ReadOffset(u64), VirtualAddress(ptr), FileObject(ptr), TThreadId(u32), ByteCount(u32)`.
pub(super) fn parse_hard_fault_event(
    ts_us: i64,
    opcode: u8,
    header_pid: u32,
    header_tid: u32,
    ptr_size: usize,
    data: &[u8],
    tid_to_pid: &HashMap<u32, u32>,
) -> Option<RawKernelEvent> {
    if opcode != 32 {
        return None;
    }
    let mut cur = 0usize;
    let _initial_time = read_u64(data, &mut cur)?;
    let _read_offset = read_u64(data, &mut cur)?;
    let _virtual_address = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let _file_object = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let ttid = read_u32(data, &mut cur)?;
    let bytes = read_u32(data, &mut cur)? as u64;
    let pid = resolve_pid_from_map(header_pid, ttid.max(header_tid.min(ttid)), tid_to_pid);

    Some(RawKernelEvent::HardPageFault { ts_us, pid, bytes })
}

/// Parses IPv4 (`10..=15`) and IPv6 (`26..=31`) TcpIp events.
pub(super) fn parse_tcpip_event(
    ts_us: i64,
    opcode: u8,
    data: &[u8],
) -> Option<RawKernelEvent> {
    if (10..=15).contains(&opcode) {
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

        return Some(RawKernelEvent::Network {
            ts_us,
            pid,
            is_send,
            is_connect,
            remote_addr,
            bytes,
        });
    }

    if (26..=31).contains(&opcode) {
        let mut cur = 0usize;
        let pid = read_u32(data, &mut cur)?;
        let bytes = read_u32(data, &mut cur)? as u64;
        let daddr: [u8; 16] = data.get(cur..cur.checked_add(16)?)?.try_into().ok()?;
        cur += 16;
        cur = cur.checked_add(16)?; // skip saddr
        let dport_be = data.get(cur..cur.checked_add(2)?)?;
        let dport = u16::from_be_bytes([dport_be[0], dport_be[1]]);

        let ip = Ipv6Addr::from(daddr);
        let remote_addr = format!("[{ip}]:{dport}");
        let is_send = matches!(opcode, 26 | 28 | 30);
        let is_connect = opcode == 28;

        return Some(RawKernelEvent::Network {
            ts_us,
            pid,
            is_send,
            is_connect,
            remote_addr,
            bytes,
        });
    }

    None
}

/// Parses IPv4 (`10`/`11`) and IPv6 (`26`/`27`) UdpIp events.
pub(super) fn parse_udpip_event(
    ts_us: i64,
    opcode: u8,
    data: &[u8],
) -> Option<RawKernelEvent> {
    if opcode == 10 || opcode == 11 {
        let mut cur = 0usize;
        let pid = read_u32(data, &mut cur)?;
        let bytes = read_u32(data, &mut cur)? as u64;
        let daddr_bytes = data.get(cur..cur.checked_add(4)?)?;
        cur += 4;
        cur = cur.checked_add(4)?;
        let dport_be = data.get(cur..cur.checked_add(2)?)?;
        let dport = u16::from_be_bytes([dport_be[0], dport_be[1]]);

        let ip = Ipv4Addr::new(
            daddr_bytes[0],
            daddr_bytes[1],
            daddr_bytes[2],
            daddr_bytes[3],
        );
        return Some(RawKernelEvent::Network {
            ts_us,
            pid,
            is_send: opcode == 10,
            is_connect: false,
            remote_addr: format!("udp:{ip}:{dport}"),
            bytes,
        });
    }

    if opcode == 26 || opcode == 27 {
        let mut cur = 0usize;
        let pid = read_u32(data, &mut cur)?;
        let bytes = read_u32(data, &mut cur)? as u64;
        let daddr: [u8; 16] = data.get(cur..cur.checked_add(16)?)?.try_into().ok()?;
        cur += 16;
        cur = cur.checked_add(16)?;
        let dport_be = data.get(cur..cur.checked_add(2)?)?;
        let dport = u16::from_be_bytes([dport_be[0], dport_be[1]]);

        let ip = Ipv6Addr::from(daddr);
        return Some(RawKernelEvent::Network {
            ts_us,
            pid,
            is_send: opcode == 26,
            is_connect: false,
            remote_addr: format!("udp:[{ip}]:{dport}"),
            bytes,
        });
    }

    None
}

/// Parses Kernel DPC (`66`, `68`, `69`) and ISR (`67`) latency events >= 500 us.
pub(super) fn parse_dpc_isr_event(
    ts_us: i64,
    raw_ts_100ns: i64,
    opcode: u8,
    ptr_size: usize,
    data: &[u8],
    kernel_drivers: &[(u64, u64, String)],
) -> Option<RawKernelEvent> {
    let kind = match opcode {
        66 | 68 | 69 => "DPC",
        67 => "ISR",
        _ => return None,
    };
    let mut cur = 0usize;
    let initial_time = read_u64(data, &mut cur)? as i64;
    let routine = read_ptr_as_u64(data, &mut cur, ptr_size)?;
    let dur_us = ((raw_ts_100ns.saturating_sub(initial_time)).max(0) / 10) as u64;
    if dur_us < 500 {
        return None;
    }

    let driver_name = kernel_drivers
        .iter()
        .find(|(start, end, _)| routine >= *start && routine < *end)
        .map(|(_, _, name)| name.clone())
        .unwrap_or_else(|| format!("0x{routine:x}"));

    Some(RawKernelEvent::DriverLatency {
        ts_us,
        driver_name,
        kind: kind.to_string(),
        dur_us,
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
        let mut file_names = HashMap::new();
        file_names.insert(0x111u64, r"C:\Windows\System32\ntoskrnl.exe".to_string());
        match parse_disk_io_event(
            1000,
            11,
            u32::MAX,
            0,
            8,
            10_000_000,
            &disk,
            &tid_to_pid,
            &file_names,
        )
        .unwrap()
        {
            RawKernelEvent::DiskIo {
                dur_us,
                pid,
                is_write,
                bytes,
                path,
                ..
            } => {
                assert_eq!(dur_us, 50_000);
                assert_eq!(pid, 777);
                assert!(is_write);
                assert_eq!(bytes, 16_384);
                assert_eq!(path, r"C:\Windows\System32\ntoskrnl.exe");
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
        push_utf16_z(
            &mut reg,
            r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion",
        );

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
        assert!(parse_hard_fault_event(0, 32, 1, 1, 8, &[0; 8], &tid_to_pid).is_none());
    }

    #[test]
    fn parses_hard_page_fault_with_tid_resolution() {
        let mut tid_to_pid = HashMap::new();
        tid_to_pid.insert(4567, 1234);

        let mut hf = Vec::new();
        hf.extend_from_slice(&1000u64.to_le_bytes()); // InitialTime
        hf.extend_from_slice(&8192u64.to_le_bytes()); // ReadOffset
        hf.extend_from_slice(&0x7FF0_0000_0000u64.to_le_bytes()); // VirtualAddress
        hf.extend_from_slice(&0xABCDu64.to_le_bytes()); // FileObject
        hf.extend_from_slice(&4567u32.to_le_bytes()); // TThreadId
        hf.extend_from_slice(&65_536u32.to_le_bytes()); // ByteCount

        match parse_hard_fault_event(9000, 32, u32::MAX, 0, 8, &hf, &tid_to_pid).unwrap() {
            RawKernelEvent::HardPageFault { ts_us, pid, bytes } => {
                assert_eq!(ts_us, 9000);
                assert_eq!(pid, 1234);
                assert_eq!(bytes, 65_536);
            }
            _ => panic!("expected HardPageFault"),
        }
    }

    #[test]
    fn parses_tcp_ipv6_udp_and_dpc_driver_resolution() {
        // TCP IPv6 Recv (opcode 27)
        let mut tcp6 = Vec::new();
        tcp6.extend_from_slice(&444u32.to_le_bytes()); // PID
        tcp6.extend_from_slice(&2048u32.to_le_bytes()); // size
        let mut daddr6 = [0u8; 16];
        daddr6[0] = 0x20;
        daddr6[1] = 0x01;
        daddr6[15] = 0x01;
        tcp6.extend_from_slice(&daddr6);
        tcp6.extend_from_slice(&[0u8; 16]); // saddr
        tcp6.extend_from_slice(&443u16.to_be_bytes());
        tcp6.extend_from_slice(&50000u16.to_be_bytes());
        match parse_tcpip_event(100, 27, &tcp6).unwrap() {
            RawKernelEvent::Network {
                pid,
                is_send,
                remote_addr,
                bytes,
                ..
            } => {
                assert_eq!(pid, 444);
                assert!(!is_send);
                assert_eq!(remote_addr, "[2001::1]:443");
                assert_eq!(bytes, 2048);
            }
            _ => panic!("expected IPv6 TCP Network"),
        }

        // UDP IPv4 Send (opcode 10)
        let mut udp4 = Vec::new();
        udp4.extend_from_slice(&555u32.to_le_bytes());
        udp4.extend_from_slice(&1200u32.to_le_bytes());
        udp4.extend_from_slice(&[8, 8, 8, 8]);
        udp4.extend_from_slice(&[192, 168, 1, 2]);
        udp4.extend_from_slice(&443u16.to_be_bytes());
        udp4.extend_from_slice(&55000u16.to_be_bytes());
        match parse_udpip_event(200, 10, &udp4).unwrap() {
            RawKernelEvent::Network {
                pid,
                is_send,
                remote_addr,
                bytes,
                ..
            } => {
                assert_eq!(pid, 555);
                assert!(is_send);
                assert_eq!(remote_addr, "udp:8.8.8.8:443");
                assert_eq!(bytes, 1200);
            }
            _ => panic!("expected UDP IPv4 Network"),
        }

        // DPC latency >= 500 us resolved to kernel driver
        let drivers = vec![(0xFFFF_F800_1000_0000, 0xFFFF_F800_1010_0000, "nvlddmkm.sys".to_string())];
        let mut dpc = Vec::new();
        dpc.extend_from_slice(&1_000_000u64.to_le_bytes()); // InitialTime (100ns)
        dpc.extend_from_slice(&0xFFFF_F800_1000_1234u64.to_le_bytes()); // Routine
        // raw_ts_100ns = 1_015_000 => delta = 15_000 * 100ns = 1500 us
        match parse_dpc_isr_event(500, 1_015_000, 68, 8, &dpc, &drivers).unwrap() {
            RawKernelEvent::DriverLatency {
                driver_name,
                kind,
                dur_us,
                ..
            } => {
                assert_eq!(driver_name, "nvlddmkm.sys");
                assert_eq!(kind, "DPC");
                assert_eq!(dur_us, 1500);
            }
            _ => panic!("expected DriverLatency"),
        }
        // Below 500 us threshold must be filtered out.
        assert!(parse_dpc_isr_event(500, 1_002_000, 68, 8, &dpc, &drivers).is_none());
    }
}

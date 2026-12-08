use windows::Win32::System::Diagnostics::Etw::{
    TdhGetProperty, TdhGetPropertySize, EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR,
};

use crate::model::RawKernelEvent;

/// Uses Windows TDH (`TdhGetProperty`) to extract `Process_V4_TypeGroup1` fields reliably.
pub(super) unsafe fn parse_process_event_tdh(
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

pub(super) unsafe fn tdh_get_u32(rec: &EVENT_RECORD, prop_name: &str) -> Option<u32> {
    let buf = tdh_get_property_bytes(rec, prop_name)?;
    let arr: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

pub(super) unsafe fn tdh_get_i32(rec: &EVENT_RECORD, prop_name: &str) -> Option<i32> {
    let buf = tdh_get_property_bytes(rec, prop_name)?;
    let arr: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

pub(super) unsafe fn tdh_get_string(rec: &EVENT_RECORD, prop_name: &str) -> Option<String> {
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

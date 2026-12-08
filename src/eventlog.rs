use chrono::DateTime;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE,
};

use crate::model::SystemEventRow;

/// Collects recent critical/error Windows Event Log entries since `since_ms` (best-effort).
pub fn collect_recent_events(since_ms: i64, max_per_channel: usize) -> Vec<SystemEventRow> {
    let mut out = Vec::new();

    let system_xpath = "*[System[(Provider[@Name='Microsoft-Windows-Kernel-Power' or @Name='Microsoft-Windows-WHEA-Logger' or @Name='Display']) and (Level<=3)]]";
    out.extend(query_channel("System", system_xpath, since_ms, max_per_channel));

    let app_xpath = "*[System[(Provider[@Name='Application Error']) and (EventID=1000)]]";
    out.extend(query_channel("Application", app_xpath, since_ms, max_per_channel));

    out.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms));
    out
}

fn query_channel(
    channel: &str,
    xpath: &str,
    since_ms: i64,
    max_events: usize,
) -> Vec<SystemEventRow> {
    let channel_w: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
    let query_w: Vec<u16> = xpath.encode_utf16().chain(std::iter::once(0)).collect();

    let Ok(query_handle) = (unsafe {
        EvtQuery(
            EVT_HANDLE::default(),
            PCWSTR(channel_w.as_ptr()),
            PCWSTR(query_w.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }) else {
        return Vec::new();
    };

    let mut rows = Vec::new();
    let mut handles = [0isize; 16];

    loop {
        if rows.len() >= max_events {
            break;
        }
        let mut returned = 0u32;
        let next_res = unsafe { EvtNext(query_handle, &mut handles, 1_000, 0, &mut returned) };
        if let Err(err) = next_res {
            if err.code().0 as u32 == ERROR_NO_MORE_ITEMS.0 {
                break;
            }
            break;
        }
        if returned == 0 {
            break;
        }

        let mut stop_older = false;
        for &raw in &handles[..returned as usize] {
            let ev_handle = EVT_HANDLE(raw);
            if rows.len() < max_events {
                if let Some(xml) = render_event_xml(ev_handle) {
                    if let Some(row) = parse_event_xml(channel, &xml) {
                        if row.ts_ms < since_ms {
                            stop_older = true;
                        } else {
                            rows.push(row);
                        }
                    }
                }
            }
            unsafe {
                let _ = EvtClose(ev_handle);
            }
        }
        if stop_older {
            break;
        }
    }

    unsafe {
        let _ = EvtClose(query_handle);
    }
    rows
}

fn render_event_xml(ev: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut props = 0u32;
    let _ = unsafe {
        EvtRender(
            EVT_HANDLE::default(),
            ev,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut props,
        )
    };
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || used < 2 {
        return None;
    }

    let mut buf: Vec<u16> = vec![0u16; (used as usize / 2) + 2];
    let byte_cap = (buf.len() * 2) as u32;
    if unsafe {
        EvtRender(
            EVT_HANDLE::default(),
            ev,
            EvtRenderEventXml.0,
            byte_cap,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            &mut used,
            &mut props,
        )
    }
    .is_err()
    {
        return None;
    }

    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Parses rendered Windows Event Log XML into a normalized `SystemEventRow`.
pub(crate) fn parse_event_xml(channel: &str, xml: &str) -> Option<SystemEventRow> {
    let ts_str = extract_attr(xml, "SystemTime")?;
    let ts_ms = DateTime::parse_from_rfc3339(&ts_str)
        .ok()?
        .timestamp_millis();

    let provider = extract_tag_attr(xml, "Provider", "Name").unwrap_or_else(|| channel.to_string());
    let event_id = extract_tag_text(xml, "EventID")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let level = extract_tag_text(xml, "Level")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(2);

    let data_parts = extract_data_items(xml, 5);
    let summary = if data_parts.is_empty() {
        format!("{provider} EventID {event_id}")
    } else {
        data_parts.join(" | ")
    };

    Some(SystemEventRow {
        ts_ms,
        channel: channel.to_string(),
        provider,
        event_id,
        level,
        summary,
    })
}

fn extract_tag_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let rest = &xml[start..];
    let end = rest.find('>')?;
    extract_attr(&rest[..end], attr)
}

fn extract_attr(snippet: &str, attr: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("{attr}={quote}");
        if let Some(pos) = snippet.find(&needle) {
            let val_start = pos + needle.len();
            if let Some(val_end) = snippet[val_start..].find(quote) {
                return Some(snippet[val_start..val_start + val_end].to_string());
            }
        }
    }
    None
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after_open = &xml[start + open.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    Some(body[..end].to_string())
}

fn extract_data_items(xml: &str, max_items: usize) -> Vec<String> {
    let mut items = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Data") {
        let after_tag = &rest[pos + 5..];
        let Some(gt) = after_tag.find('>') else {
            break;
        };
        if after_tag[..gt].ends_with('/') {
            rest = &after_tag[gt + 1..];
            continue;
        }
        let header = &after_tag[..gt];
        let body = &after_tag[gt + 1..];
        let Some(end) = body.find("</Data>") else {
            break;
        };
        let val = body[..end].trim();
        if !val.is_empty() && val != "-" && items.len() < max_items {
            let compact = val.split_whitespace().collect::<Vec<_>>().join(" ");
            if let Some(name) = extract_attr(header, "Name") {
                items.push(format!("{name}={compact}"));
            } else {
                items.push(compact);
            }
        }
        rest = &body[end + 7..];
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_event_xml_for_app_error_and_system_event() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
          <System>
            <Provider Name='Application Error'/>
            <EventID>1000</EventID>
            <Level>2</Level>
            <TimeCreated SystemTime='2026-12-08T20:21:58.500Z'/>
          </System>
          <EventData>
            <Data Name='AppName'>HnTrustCircleService.exe</Data>
            <Data Name='AppVersion'>1.0.0.1</Data>
            <Data Name='ModuleName'>KERNELBASE.dll</Data>
            <Data Name='ExceptionCode'>0xe0434352</Data>
          </EventData>
        </Event>"#;

        let parsed = parse_event_xml("Application", xml).expect("event parsed");
        assert_eq!(parsed.channel, "Application");
        assert_eq!(parsed.provider, "Application Error");
        assert_eq!(parsed.event_id, 1000);
        assert_eq!(parsed.level, 2);
        assert!(parsed.summary.contains("HnTrustCircleService.exe"));
        assert!(parsed.summary.contains("KERNELBASE.dll"));
        assert!(parsed.summary.contains("0xe0434352"));
    }
}

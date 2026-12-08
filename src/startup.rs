use std::collections::HashMap;

use anyhow::Result;
use chrono::Utc;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ,
};

use crate::aggregator::basename;
use crate::db::TraceDb;
use crate::model::{StartupItem, TopSort};

/// Collects Windows autostart registry entries and scheduled tasks, enriched with telemetry cost.
pub fn collect_startup_audit(db: &TraceDb, hours: u32) -> Result<Vec<StartupItem>> {
    let since_hour = (Utc::now().timestamp_millis() / 3_600_000) - hours as i64;
    let procs = db.query_top_processes(since_hour, TopSort::IoWait, 500)?;

    let mut stats_by_exe: HashMap<String, (u64, u64, u64, u64)> = HashMap::new();
    for p in procs {
        let base_key = p
            .process_name
            .split(" [")
            .next()
            .unwrap_or(&p.process_name)
            .to_ascii_lowercase();
        let entry = stats_by_exe.entry(base_key).or_insert((0, 0, 0, 0));
        entry.0 += p.cpu_ms;
        entry.1 += p.read_bytes + p.write_bytes;
        entry.2 += p.reg_ops;
        entry.3 += p.launch_count;
    }

    let mut items = Vec::new();
    let roots = [
        (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKLM Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM32 Run",
        ),
    ];

    for (hive, subkey, label) in roots {
        for (name, command) in read_run_values(hive, subkey) {
            let exe_name = extract_exe_name(&command);
            let cost = stats_by_exe
                .get(&exe_name.to_ascii_lowercase())
                .copied()
                .unwrap_or((0, 0, 0, 0));
            items.push(StartupItem {
                source: label.to_string(),
                name,
                command,
                exe_name,
                total_cpu_ms: cost.0,
                total_io_bytes: cost.1,
                total_reg_ops: cost.2,
                launch_count: cost.3,
            });
        }
    }

    for task in db.query_scheduled_tasks(since_hour, 50)? {
        let exe_name = extract_exe_name(&task.action_name);
        let cost = stats_by_exe
            .get(&exe_name.to_ascii_lowercase())
            .copied()
            .unwrap_or((0, 0, 0, 0));
        items.push(StartupItem {
            source: "TaskScheduler".to_string(),
            name: task.task_name,
            command: task.action_name,
            exe_name,
            total_cpu_ms: cost.0,
            total_io_bytes: cost.1,
            total_reg_ops: cost.2,
            launch_count: task.run_count.max(cost.3),
        });
    }

    items.sort_by(|a, b| {
        let score_a = a.total_io_bytes + a.total_reg_ops * 64 + a.total_cpu_ms * 1024;
        let score_b = b.total_io_bytes + b.total_reg_ops * 64 + b.total_cpu_ms * 1024;
        score_b.cmp(&score_a).then_with(|| a.name.cmp(&b.name))
    });

    Ok(items)
}

fn read_run_values(hive: HKEY, subkey: &str) -> Vec<(String, String)> {
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let status = unsafe { RegOpenKeyExW(hive, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut entries = Vec::new();
    let mut index = 0u32;
    let mut name_buf = [0u16; 512];
    let mut data_buf = [0u8; 4096];

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut val_type = 0u32;

        let err = unsafe {
            RegEnumValueW(
                hkey,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        index += 1;
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if err != ERROR_SUCCESS {
            continue;
        }
        if val_type != REG_SZ.0 && val_type != REG_EXPAND_SZ.0 {
            continue;
        }

        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let byte_slice = &data_buf[..data_len as usize];
        let u16_slice: Vec<u16> = byte_slice
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&w| w != 0)
            .collect();
        let command = String::from_utf16_lossy(&u16_slice);
        entries.push((name, command));
    }

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    entries
}

/// Extracts the executable basename from a Windows registry `Run` command string.
pub(crate) fn extract_exe_name(command: &str) -> String {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let path_part = if let Some(after_quote) = trimmed.strip_prefix('"') {
        after_quote.split('"').next().unwrap_or(after_quote)
    } else if let Some(pos) = trimmed.to_ascii_lowercase().find(".exe") {
        &trimmed[..pos + 4]
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    };
    basename(path_part)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_exe_basename_from_registry_command_lines() {
        assert_eq!(
            extract_exe_name(r#""C:\Program Files\Steam\steam.exe" -silent"#),
            "steam.exe"
        );
        assert_eq!(
            extract_exe_name(r#"C:\Windows\system32\SecurityHealthSystray.exe"#),
            "SecurityHealthSystray.exe"
        );
        assert_eq!(
            extract_exe_name(r#"%LOCALAPPDATA%\App\updater.exe --background"#),
            "updater.exe"
        );
    }
}

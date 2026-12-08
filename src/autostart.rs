use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

const TASK_NAME: &str = "WinTraceDaemon";

/// Registers a Windows Task Scheduler logon task running `win-trace daemon` with highest privileges.
pub fn install_task(db_path: Option<&Path>) -> Result<()> {
    let exe = std::env::current_exe().context("failed to locate current win-trace.exe")?;
    let exe_str = exe.display().to_string();

    let tr_cmd = match db_path {
        Some(p) => format!("\"{exe_str}\" --db \"{}\" daemon", p.display()),
        None => format!("\"{exe_str}\" daemon"),
    };

    let output = Command::new("schtasks.exe")
        .args([
            "/Create",
            "/TN",
            TASK_NAME,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/F",
            "/TR",
            &tr_cmd,
        ])
        .output()
        .context("failed to execute schtasks.exe")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "schtasks.exe /Create failed (exit {:?}): {} {}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }

    println!("Scheduled task '{TASK_NAME}' installed (ONLOGON, highest privileges).");
    println!("Command: {tr_cmd}");
    Ok(())
}

/// Removes the `WinTraceDaemon` scheduled task.
pub fn uninstall_task() -> Result<()> {
    let output = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .output()
        .context("failed to execute schtasks.exe")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "schtasks.exe /Delete failed (exit {:?}): {} {}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }

    println!("Scheduled task '{TASK_NAME}' removed.");
    Ok(())
}

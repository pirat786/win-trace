use std::fs;
use std::io::{self, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use chrono::Utc;

use crate::advisor;
use crate::autostart;
use crate::db::TraceDb;
use crate::etw;
use crate::html_report;
use crate::model::TopSort;
use crate::perfetto::build_perfetto_json;
use crate::report;
use crate::sampler;
use crate::startup;
use crate::{cmd_daemon, cmd_trace};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

/// Runs the interactive numbered terminal menu, elevating to Administrator if needed.
pub fn run_interactive_menu(db_path: &Path) -> Result<()> {
    if !etw::is_elevated() {
        println!("Запрос прав Администратора для доступа к ядерному ETW...");
        etw::relaunch_as_admin()?;
        return Ok(());
    }

    loop {
        println!();
        println!("====================================================");
        println!("  win-trace — ядерный профайлер и телеметрия Windows");
        println!("====================================================");
        println!("База данных : {}", db_path.display());
        println!("Статус      : Администратор (ETW доступен)");
        let daemon_status = match sampler::detect_running_daemon_pid() {
            Some(pid) => format!("Запущен (PID {pid})"),
            None => "Остановлен".to_string(),
        };
        println!("Демон       : {daemon_status}");
        println!(
            "Питание     : {}",
            sampler::read_power_summary().unwrap_or_else(|| "н/д".to_string())
        );
        println!();
        println!("  1) Сбор логов на 1 час (в этом окне)");
        println!("  2) Сбор логов до остановки (Ctrl+C)");
        println!("  3) Запустить сбор в фоне (тихо, без окна)");
        println!("  4) Поставить в автозапуск Windows (тихо при входе)");
        println!("  5) Замерить конкретную программу (например explorer.exe)");
        println!("  6) Показать отчёт за 24 часа");
        println!("  7) Показать топ процессов (I/O, реестр, сеть)");
        println!("  8) Показать пойманные фризы (spikes)");
        println!("  9) Остановить фоновый сборщик и убрать автозапуск");
        println!(" 10) Авто-диагноз проблем и советы (advise)");
        println!(" 11) Детали по процессу (inspect)");
        println!(" 12) Аудит автозагрузки (startup-audit)");
        println!(" 13) Сгенерировать HTML-отчёт (report.html)");
        println!("  0) Выход");
        println!();

        let choice = prompt_line("Выберите пункт [0-13]: ")?;
        match choice.as_str() {
            "0" => {
                println!("Выход.");
                return Ok(());
            }
            "1" => {
                if let Err(err) = cmd_daemon(db_path, 10, 500, 100, 14, 20, None, Some(3600)) {
                    eprintln!("Ошибка сбора: {err:#}");
                }
            }
            "2" => {
                if let Err(err) = cmd_daemon(db_path, 10, 500, 100, 14, 20, None, None) {
                    eprintln!("Ошибка сбора: {err:#}");
                }
            }
            "3" => {
                if let Err(err) = spawn_background_daemon(db_path) {
                    eprintln!("Не удалось запустить в фоне: {err:#}");
                }
            }
            "4" => {
                if let Err(err) = autostart::install_task(Some(db_path)) {
                    eprintln!("Ошибка установки задачи: {err:#}");
                }
            }
            "5" => {
                if let Err(err) = run_target_trace_prompt(db_path) {
                    eprintln!("Ошибка замера: {err:#}");
                }
            }
            "6" => {
                if let Err(err) = show_report_24h(db_path) {
                    eprintln!("Ошибка чтения отчёта: {err:#}");
                }
            }
            "7" => {
                if let Err(err) = show_top_menu(db_path) {
                    eprintln!("Ошибка чтения топа: {err:#}");
                }
            }
            "8" => {
                if let Err(err) = show_spikes_and_export(db_path) {
                    eprintln!("Ошибка чтения фризов: {err:#}");
                }
            }
            "9" => stop_background_and_autostart(),
            "10" => {
                if let Err(err) = show_advice_24h(db_path) {
                    eprintln!("Ошибка анализа: {err:#}");
                }
            }
            "11" => {
                if let Err(err) = show_inspect_prompt(db_path) {
                    eprintln!("Ошибка inspect: {err:#}");
                }
            }
            "12" => {
                if let Err(err) = show_startup_audit(db_path) {
                    eprintln!("Ошибка аудита автозагрузки: {err:#}");
                }
            }
            "13" => {
                if let Err(err) = export_html_prompt(db_path) {
                    eprintln!("Ошибка генерации HTML: {err:#}");
                }
            }
            "" => continue,
            _ => {
                println!("Неизвестный пункт: '{choice}'. Введите цифру от 0 до 13.");
                continue;
            }
        }

        wait_for_enter()?;
    }
}

fn spawn_background_daemon(db_path: &Path) -> Result<()> {
    let exe = std::env::current_exe().context("failed to locate win-trace.exe")?;
    let child = Command::new(exe)
        .arg("--db")
        .arg(db_path)
        .arg("daemon")
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .context("failed to spawn detached background daemon")?;

    println!("Фоновый сборщик запущен без окна (PID {}).", child.id());
    println!("Остановить его можно пунктом 9 этого меню.");
    Ok(())
}

fn run_target_trace_prompt(db_path: &Path) -> Result<()> {
    let target_raw = prompt_line("Имя или путь к программе [explorer.exe]: ")?;
    let target = if target_raw.is_empty() {
        "explorer.exe".to_string()
    } else {
        target_raw
    };

    let dur_raw = prompt_line("Длительность замера в секундах [8]: ")?;
    let duration_sec = if dur_raw.is_empty() {
        8
    } else {
        dur_raw
            .parse::<u64>()
            .context("введите корректное число секунд")?
    };

    let existing_raw = prompt_line("Подключаться к уже запущенным копиям? [Д/н]: ")?;
    let include_existing = !matches!(
        existing_raw.to_ascii_lowercase().as_str(),
        "н" | "нет" | "n" | "no"
    );

    cmd_trace(db_path, &target, true, include_existing, &[], duration_sec, None)
}

fn show_report_24h(db_path: &Path) -> Result<()> {
    let db = TraceDb::open(db_path)?;
    let hours = 24u32;
    let since_ms = Utc::now().timestamp_millis() - (hours as i64) * 3_600_000;
    let since_hour = since_ms / 3_600_000;
    let overview = db.db_overview(since_ms)?;
    let launches = db.query_slowest_launches(since_ms, 15)?;
    let top = db.query_top_processes(since_hour, TopSort::IoWait, 15)?;
    let spikes = db.query_spikes(since_ms, 15)?;
    let drivers = db.query_top_drivers(since_hour, 10)?;
    let tasks = db.query_scheduled_tasks(since_hour, 10)?;
    let health = db.query_system_health(since_ms, 2_000)?;
    let events = db.query_system_events(since_ms, 20)?;
    report::print_report(
        &overview,
        hours,
        &launches,
        &top,
        &spikes,
        &drivers,
        &tasks,
        &health,
        &events,
    );
    Ok(())
}

fn show_advice_24h(db_path: &Path) -> Result<()> {
    let db = TraceDb::open(db_path)?;
    let items = advisor::analyze(&db, 24)?;
    advisor::print_advice(&items, 24);
    Ok(())
}

fn show_inspect_prompt(db_path: &Path) -> Result<()> {
    let name = prompt_line("Имя процесса (или его часть, например camsvc или chrome): ")?;
    if name.is_empty() {
        return Ok(());
    }
    let db = TraceDb::open(db_path)?;
    let since_ms = Utc::now().timestamp_millis() - 24 * 3_600_000;
    let since_hour = since_ms / 3_600_000;
    let data = db.query_process_inspect(&name, since_ms, since_hour)?;
    report::print_process_inspect(&data);
    Ok(())
}

fn show_startup_audit(db_path: &Path) -> Result<()> {
    let db = TraceDb::open(db_path)?;
    let items = startup::collect_startup_audit(&db, 24)?;
    report::print_startup_audit(&items, 24);
    Ok(())
}

fn export_html_prompt(db_path: &Path) -> Result<()> {
    let raw = prompt_line("Путь к HTML-файлу [win-trace-report.html]: ")?;
    let out_path = if raw.is_empty() {
        "win-trace-report.html".to_string()
    } else {
        raw
    };
    let db = TraceDb::open(db_path)?;
    let hours = 24u32;
    let since_ms = Utc::now().timestamp_millis() - (hours as i64) * 3_600_000;
    let since_hour = since_ms / 3_600_000;
    let overview = db.db_overview(since_ms)?;
    let launches = db.query_slowest_launches(since_ms, 25)?;
    let top = db.query_top_processes(since_hour, TopSort::IoWait, 30)?;
    let top_reg = db.query_top_processes(since_hour, TopSort::RegOps, 10)?;
    let drivers = db.query_top_drivers(since_hour, 20)?;
    let tasks = db.query_scheduled_tasks(since_hour, 20)?;
    let health = db.query_system_health(since_ms, 2_000)?;
    let events = db.query_system_events(since_ms, 30)?;
    let advice = advisor::analyze(&db, hours)?;
    let html = html_report::build_html_report(
        &overview, hours, &launches, &top, &top_reg, &drivers, &tasks, &health, &events, &advice,
    );
    fs::write(&out_path, html).with_context(|| format!("не удалось записать {out_path}"))?;
    println!("HTML-отчёт сохранён: {out_path}");
    Ok(())
}

fn show_top_menu(db_path: &Path) -> Result<()> {
    println!(
        "Сортировка: 1=I/O wait, 2=Диск, 3=Реестр, 4=Сеть, 5=CPU, 6=RAM, 7=Хендлы, 8=PageFaults, 9=DNS, 10=GPU, 11=VRAM"
    );
    let sort_raw = prompt_line("Выберите сортировку [1]: ")?;
    let sort = match sort_raw.as_str() {
        "" | "1" => TopSort::IoWait,
        "2" => TopSort::Bytes,
        "3" => TopSort::RegOps,
        "4" => TopSort::Network,
        "5" => TopSort::Cpu,
        "6" => TopSort::Ram,
        "7" => TopSort::Handles,
        "8" => TopSort::HardFaults,
        "9" => TopSort::Dns,
        "10" => TopSort::Gpu,
        "11" => TopSort::Vram,
        _ => {
            println!("Использую сортировку по умолчанию (I/O wait).");
            TopSort::IoWait
        }
    };

    let db = TraceDb::open(db_path)?;
    let hours = 24u32;
    let since_hour = (Utc::now().timestamp_millis() / 3_600_000) - hours as i64;
    let rows = db.query_top_processes(since_hour, sort, 20)?;
    report::print_top(&rows, hours);
    Ok(())
}

fn show_spikes_and_export(db_path: &Path) -> Result<()> {
    let db = TraceDb::open(db_path)?;
    let since_ms = Utc::now().timestamp_millis() - 24 * 3_600_000;
    let spikes = db.query_spikes(since_ms, 20)?;
    report::print_spikes(&spikes);

    if spikes.is_empty() {
        return Ok(());
    }

    let id_raw = prompt_line("Введите ID фриза для экспорта в JSON (или Enter для пропуска): ")?;
    if id_raw.is_empty() {
        return Ok(());
    }

    let spike_id: i64 = id_raw.parse().context("некорректный ID")?;
    let Some(spike) = db.get_spike_by_id(spike_id)? else {
        println!("Фриз #{spike_id} не найден.");
        return Ok(());
    };
    let json = build_perfetto_json(&spike)?;
    let out_name = format!("spike-{spike_id}.json");
    fs::write(&out_name, json).with_context(|| format!("не удалось записать {out_name}"))?;
    println!("Сохранено в {out_name}. Откройте на https://ui.perfetto.dev");
    Ok(())
}

fn stop_background_and_autostart() {
    let stopped = etw::stop_background_session();
    if stopped {
        println!("Фоновая ETW-сессия (WinTraceKernelSession) остановлена.");
    } else {
        println!("Активная фоновая ETW-сессия не найдена.");
    }

    match autostart::uninstall_task() {
        Ok(()) => {}
        Err(err) => println!("Автозапуск не удалён (возможно, не был установлен): {err}"),
    }
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    let bytes = io::stdin().read_line(&mut line)?;
    if bytes == 0 {
        return Ok("0".to_string());
    }
    Ok(line.trim().to_string())
}

fn wait_for_enter() -> Result<()> {
    print!("\nНажмите Enter, чтобы вернуться в меню...");
    io::stdout().flush()?;
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf)?;
    Ok(())
}

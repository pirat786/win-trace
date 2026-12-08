use std::collections::HashSet;

use anyhow::Result;
use chrono::Utc;

use crate::db::TraceDb;
use crate::model::TopSort;
use crate::report::{format_bytes, format_ms};

/// Severity of an automated diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MED",
            Self::Info => "INFO",
        }
    }
}

/// Actionable diagnostic item derived from collected SQLite telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdviceItem {
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub action: String,
}

/// Analyzes collected telemetry over the last `hours` and returns prioritized findings.
pub fn analyze(db: &TraceDb, hours: u32) -> Result<Vec<AdviceItem>> {
    let now_ms = Utc::now().timestamp_millis();
    analyze_at(db, now_ms, hours)
}

pub(crate) fn analyze_at(db: &TraceDb, now_ms: i64, hours: u32) -> Result<Vec<AdviceItem>> {
    let since_ms = now_ms - (hours as i64) * 3_600_000;
    let since_hour = since_ms / 3_600_000;

    let mut items = Vec::new();

    // 1. Spawn loops (repeated launches >= 25)
    let storms = db.query_spawn_storms(since_ms, 25)?;
    for s in storms {
        let cmd_hint = if s.command_line.is_empty() {
            String::new()
        } else {
            format!(" | cmd: {}", s.command_line)
        };
        let parent_label = if s.parent_name.is_empty() {
            format!("PID {}", s.parent_pid)
        } else {
            format!("{} (PID {})", s.parent_name, s.parent_pid)
        };
        items.push(AdviceItem {
            severity: Severity::High,
            category: "Цикл перезапусков".to_string(),
            title: format!("{parent_label} -> {} запущен {} раз", s.process_name, s.count),
            detail: format!(
                "Запись на диск: {}, реестр: {} ops{cmd_hint}",
                format_bytes(s.total_write_bytes),
                s.total_reg_ops
            ),
            action: format!(
                "Проверьте родительский процесс ({parent_label}) — отключите его службу/автоперезапуск или устраните ошибку, вызывающую цикл."
            ),
        });
    }

    // Pull broader process stats (up to 100 rows sorted by I/O wait) for multi-metric checks.
    let top_io = db.query_top_processes(since_hour, TopSort::IoWait, 100)?;

    // 2. Registry spam (>= 50_000 reg_ops) — keep all processes/noise visible
    for r in &top_io {
        if r.reg_ops >= 50_000 {
            items.push(AdviceItem {
                severity: Severity::Medium,
                category: "Спам реестра".to_string(),
                title: format!("{} сделал {} обращений к реестру", r.process_name, r.reg_ops),
                detail: format!(
                    "Отказов прав: {}, запусков: {}, запись: {}",
                    r.access_denied,
                    r.launch_count,
                    format_bytes(r.write_bytes)
                ),
                action: "Проверьте, не крутится ли у программы фоновый поллинг настроек или повреждённый профиль/ключи.".to_string(),
            });
        }
    }

    // 3. Slow DLL / AMSI / Shell / Network stalls during startup (>= 150 ms)
    let launches = db.query_slowest_launches(since_ms, 40)?;
    let mut seen_dll_hints: HashSet<(String, String)> = HashSet::new();
    for l in &launches {
        if l.slowest_dll_gap_ms >= 150 {
            if let Some(dll) = &l.slowest_dll {
                let key = (l.process_name.to_ascii_lowercase(), dll.to_ascii_lowercase());
                if seen_dll_hints.insert(key) {
                    let hint = dll_advice_hint(dll);
                    items.push(AdviceItem {
                        severity: if l.slowest_dll_gap_ms >= 500 {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        category: "Медленная DLL / старт".to_string(),
                        title: format!(
                            "{} задержался на {} ({})",
                            l.process_name,
                            dll,
                            format_ms(l.slowest_dll_gap_ms)
                        ),
                        detail: format!(
                            "Старт: {}, всего DLL: {}, I/O wait: {}",
                            format_ms(l.startup_window_ms),
                            l.dll_count,
                            format_ms(l.total_io_wait_ms)
                        ),
                        action: hint.to_string(),
                    });
                }
            }
        }
    }

    // 4. Heavy I/O wait (>= 5_000 ms) or Hard Page Faults (>= 500)
    for r in &top_io {
        if r.io_wait_ms >= 5_000 || r.hard_faults >= 500 {
            items.push(AdviceItem {
                severity: if r.hard_faults >= 500 || r.io_wait_ms >= 20_000 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                category: "Диск / Page Faults".to_string(),
                title: format!(
                    "{}: ожидание I/O {}, hard page faults: {}",
                    r.process_name,
                    format_ms(r.io_wait_ms),
                    r.hard_faults
                ),
                detail: format!(
                    "Чтение: {}, запись: {}, пик RAM: {}",
                    format_bytes(r.read_bytes),
                    format_bytes(r.write_bytes),
                    format_bytes(r.peak_ram_bytes)
                ),
                action: if r.hard_faults >= 500 {
                    "Много обращений к файлу подкачки — закройте лишние тяжёлые вкладки/приложения или увеличьте RAM.".to_string()
                } else {
                    "Проверьте, не сканирует ли Defender рабочие папки этого процесса; добавьте исключения для папок сборки/кэша.".to_string()
                },
            });
        }
    }

    // 5. Slow or failing DNS (>= 200 ms or >= 10 failures)
    let top_dns = db.query_top_processes(since_hour, TopSort::Dns, 40)?;
    for r in &top_dns {
        if r.dns_max_ms >= 200 || r.dns_failures >= 10 {
            let domains_hint = if r.dns_domains.is_empty() {
                String::new()
            } else {
                format!(" | Домены: {}", r.dns_domains)
            };
            items.push(AdviceItem {
                severity: if r.dns_max_ms >= 1_000 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                category: "Медленный / битый DNS".to_string(),
                title: format!(
                    "{}: пик DNS {}, ошибок: {} (всего запросов: {})",
                    r.process_name,
                    format_ms(r.dns_max_ms),
                    r.dns_failures,
                    r.dns_queries
                ),
                detail: format!("Сетевой трафик: {}{domains_hint}", format_bytes(r.net_bytes)),
                action: "Проверьте быстрый локальный DNS (1.1.1.1 / DoH) или заблокированные телеметрические домены, на которых виснет программа.".to_string(),
            });
        }
    }

    // 6. High CPU / RAM / Handle count (from ProcessSampler)
    let top_ram = db.query_top_processes(since_hour, TopSort::Ram, 30)?;
    for r in &top_ram {
        let high_ram = r.peak_ram_bytes >= 1_073_741_824;
        let high_handles = r.max_handles >= 2_000;
        let high_cpu = r.cpu_ms >= 60_000;
        if high_ram || high_handles || high_cpu {
            items.push(AdviceItem {
                severity: if high_handles || r.peak_ram_bytes >= 4 * 1_073_741_824 {
                    Severity::Medium
                } else {
                    Severity::Info
                },
                category: "CPU / RAM / Хендлы".to_string(),
                title: format!(
                    "{}: пик RAM {}, CPU {}, хендлов до {}",
                    r.process_name,
                    format_bytes(r.peak_ram_bytes),
                    format_ms(r.cpu_ms as i64),
                    r.max_handles
                ),
                detail: format!("Макс. потоков: {}", r.max_threads),
                action: if high_handles {
                    "Высокое число хендлов (>= 2000) — возможна утечка ресурсов, следите за ростом.".to_string()
                } else {
                    "Крупный потребитель памяти/CPU за период.".to_string()
                },
            });
        }
    }

    // 7. Frequent non-zero exits / crashes (>= 5)
    for r in &top_io {
        if r.crash_count >= 5 {
            items.push(AdviceItem {
                severity: Severity::High,
                category: "Падения / коды != 0".to_string(),
                title: format!("{} завершился с ошибкой {} раз", r.process_name, r.crash_count),
                detail: format!("Всего запусков: {}", r.launch_count),
                action: "Проверьте стабильность процесса или отключите сломанный фоновый агент/задачу.".to_string(),
            });
        }
    }

    // 8. Slow kernel driver DPC / ISR latency (>= 1000 us; HIGH if >= 4000 us)
    let drivers = db.query_top_drivers(since_hour, 20)?;
    for d in drivers {
        if d.max_us >= 1_000 {
            let sev = if d.max_us >= 4_000 {
                Severity::High
            } else {
                Severity::Medium
            };
            items.push(AdviceItem {
                severity: sev,
                category: "Задержки драйвера (DPC/ISR)".to_string(),
                title: format!(
                    "{} ({}) — пик {:.2} мс ({} спайков >= 0.5 мс)",
                    d.driver_name,
                    d.kind,
                    d.max_us as f64 / 1000.0,
                    d.spike_count
                ),
                detail: format!("Суммарная задержка в спайках: {:.1} мс", d.total_us as f64 / 1000.0),
                action: "Обновите/переустановите драйвер или проверьте энергосбережение/конфликты устройства (микрофризы звука, сети, мыши).".to_string(),
            });
        }
    }

    // 9. Frequent Task Scheduler activations (>= 10 runs)
    let tasks = db.query_scheduled_tasks(since_hour, 20)?;
    for t in tasks {
        if t.run_count >= 10 {
            let sev = if t.run_count >= 30 {
                Severity::Medium
            } else {
                Severity::Info
            };
            items.push(AdviceItem {
                severity: sev,
                category: "Планировщик заданий".to_string(),
                title: format!("{} запускалась {} раз", t.task_name, t.run_count),
                detail: format!("Действие: {}", t.action_name),
                action: "Проверьте расписание и необходимость этой задачи в Планировщике заданий (taskschd.msc).".to_string(),
            });
        }
    }

    // 10. Heavy GPU / VRAM usage (VRAM >= 512 MB or GPU >= 50%)
    let top_vram = db.query_top_processes(since_hour, TopSort::Vram, 20)?;
    for r in top_vram {
        if r.peak_vram_bytes >= 536_870_912 || r.peak_gpu_pct_x10 >= 500 {
            let sev = if r.peak_gpu_pct_x10 >= 850 || r.peak_vram_bytes >= 2_147_483_648 {
                Severity::Medium
            } else {
                Severity::Info
            };
            items.push(AdviceItem {
                severity: sev,
                category: "Нагрузка GPU / VRAM".to_string(),
                title: format!(
                    "{}: пик GPU {:.1}%, VRAM {}",
                    r.process_name,
                    r.peak_gpu_pct_x10 as f64 / 10.0,
                    format_bytes(r.peak_vram_bytes)
                ),
                detail: format!("RAM пик: {}, CPU: {}", format_bytes(r.peak_ram_bytes), format_ms(r.cpu_ms as i64)),
                action: "Крупный потребитель видеопамяти/GPU за период; закройте при нехватке VRAM.".to_string(),
            });
        }
    }

    items.sort_by(|a, b| a.severity.cmp(&b.severity));
    Ok(items)
}

/// Prints diagnostic advice items in a readable terminal layout.
pub fn print_advice(items: &[AdviceItem], hours: u32) {
    println!("=== win-trace advise (last {hours}h) ===");
    if items.is_empty() {
        println!("Явных аномалий за последние {hours} ч не найдено.");
        return;
    }

    for (idx, item) in items.iter().enumerate() {
        println!(
            "\n{}. [{}] [{}] {}",
            idx + 1,
            item.severity.label(),
            item.category,
            item.title
        );
        println!("   Детали : {}", item.detail);
        println!("   Совет  : {}", item.action);
    }
    println!();
}

fn dll_advice_hint(dll: &str) -> &'static str {
    let lower = dll.to_ascii_lowercase();
    if lower.contains("mfmp4srcsnk") || lower.contains("mfplat") {
        "Парсер видео-превью Media Foundation. Отключите эскизы видео/эскизы в Проводнике для ускорения открытия папок."
    } else if lower.contains("mpclient") || lower.contains("amsi") {
        "Антивирусная проверка Windows Defender / AMSI при запуске скриптов. Для доверенных рабочих папок можно добавить исключение Defender."
    } else if lower.contains("rasadhlp") || lower.contains("dnsapi") || lower.contains("schannel") {
        "Задержка сетевой/TLS/DNS-инициализации при старте (часто апдейтеры и телеметрия)."
    } else {
        "Проверьте, не является ли эта DLL сторонним Shell-расширением или плагином автозапуска."
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HourlyProcessStat, LaunchSummary};

    #[test]
    fn detects_spawn_loop_registry_spam_and_slow_dll() {
        let mut db = TraceDb::open_in_memory().unwrap();
        let now_ms = 1_700_000_000_000i64;

        let mut launches = Vec::new();
        for i in 0..30 {
            launches.push(LaunchSummary {
                id: 0,
                session_tag: None,
                pid: 2000 + i,
                parent_pid: 7208,
                parent_name: "HnPerformanceCenter.exe".to_string(),
                process_name: "lodctr.exe".to_string(),
                command_line: "lodctr /r".to_string(),
                started_at_ms: now_ms - 60_000 + (i as i64) * 100,
                startup_window_ms: 170,
                dll_count: 12,
                slowest_dll: None,
                slowest_dll_gap_ms: 10,
                io_read_bytes: 1024,
                io_write_bytes: 2_000_000,
                io_ops: 20,
                total_io_wait_ms: 15,
                exit_at_ms: Some(now_ms - 59_800),
                reg_ops: 9_000,
                access_denied: 0,
                net_bytes: 0,
                net_hosts: String::new(),
                top_files: String::new(),
                top_reg_keys: String::new(),
                child_procs: String::new(),
                exit_status: Some(0),
                hard_faults: 0,
                dns_queries: 0,
                dns_max_ms: 0,
                dns_domains: String::new(),
            });
        }
        launches.push(LaunchSummary {
            id: 0,
            session_tag: None,
            pid: 9528,
            parent_pid: 100,
            parent_name: "svchost.exe".to_string(),
            process_name: "explorer.exe".to_string(),
            command_line: "explorer.exe".to_string(),
            started_at_ms: now_ms - 30_000,
            startup_window_ms: 1500,
            dll_count: 1,
            slowest_dll: Some("mfmp4srcsnk.dll".to_string()),
            slowest_dll_gap_ms: 1097,
            io_read_bytes: 168_000,
            io_write_bytes: 0,
            io_ops: 8,
            total_io_wait_ms: 2,
            exit_at_ms: None,
            reg_ops: 14_000,
            access_denied: 0,
            net_bytes: 0,
            net_hosts: String::new(),
            top_files: String::new(),
            top_reg_keys: String::new(),
            child_procs: String::new(),
            exit_status: None,
            hard_faults: 0,
            dns_queries: 0,
            dns_max_ms: 0,
            dns_domains: String::new(),
        });

        let hourly = vec![HourlyProcessStat {
            bucket_hour: (now_ms - 30_000) / 3_600_000,
            process_name: "lodctr.exe".to_string(),
            launch_count: 30,
            read_bytes: 30_000,
            write_bytes: 60_000_000,
            io_ops: 600,
            io_wait_ms: 450,
            dll_loads: 360,
            reg_ops: 270_000,
            net_bytes: 0,
            access_denied: 0,
            hard_faults: 0,
            dns_queries: 0,
            dns_failures: 0,
            dns_max_ms: 0,
            dns_domains: String::new(),
            cpu_ms: 5000,
            peak_ram_bytes: 20_000_000,
            max_handles: 100,
            max_threads: 2,
            crash_count: 6,
            peak_gpu_pct_x10: 0,
            peak_vram_bytes: 0,
            wakeups: 0,
        }];

        db.flush_batch(&launches, &hourly, &[], &[], &[]).unwrap();

        let advice = analyze_at(&db, now_ms, 24).unwrap();
        assert!(advice
            .iter()
            .any(|a| a.title.contains("HnPerformanceCenter.exe")
                && a.title.contains("lodctr.exe")
                && a.category.contains("Цикл")));
        assert!(advice.iter().any(|a| a.title.contains("lodctr.exe") && a.category.contains("Спам реестра")));
        assert!(advice.iter().any(|a| a.title.contains("mfmp4srcsnk.dll")));
        assert!(advice.iter().any(|a| a.category.contains("Падения")));
    }

    #[test]
    fn detects_driver_latency_tasks_and_heavy_gpu() {
        use crate::model::{DriverLatencyStat, ScheduledTaskStat};

        let mut db = TraceDb::open_in_memory().unwrap();
        let now_ms = 1_700_000_000_000i64;
        let bucket_hour = (now_ms - 60_000) / 3_600_000;

        let hourly = vec![HourlyProcessStat {
            bucket_hour,
            process_name: "render.exe".to_string(),
            launch_count: 1,
            read_bytes: 0,
            write_bytes: 0,
            io_ops: 0,
            io_wait_ms: 0,
            dll_loads: 0,
            reg_ops: 0,
            net_bytes: 0,
            access_denied: 0,
            hard_faults: 0,
            dns_queries: 0,
            dns_failures: 0,
            dns_max_ms: 0,
            dns_domains: String::new(),
            cpu_ms: 1_000,
            peak_ram_bytes: 500_000_000,
            max_handles: 100,
            max_threads: 8,
            crash_count: 0,
            peak_gpu_pct_x10: 920,
            peak_vram_bytes: 3 * 1024 * 1024 * 1024,
            wakeups: 5,
        }];
        let drivers = vec![DriverLatencyStat {
            bucket_hour,
            driver_name: "nvlddmkm.sys".to_string(),
            kind: "DPC".to_string(),
            spike_count: 4,
            max_us: 4_500,
            total_us: 10_000,
        }];
        let tasks = vec![ScheduledTaskStat {
            bucket_hour,
            task_name: r"\Demo\Frequent".to_string(),
            action_name: "pwsh.exe".to_string(),
            run_count: 15,
            last_run_ms: now_ms - 10_000,
        }];

        db.flush_batch(&[], &hourly, &[], &drivers, &tasks).unwrap();

        let advice = analyze_at(&db, now_ms, 24).unwrap();
        assert!(advice
            .iter()
            .any(|a| a.severity == Severity::High && a.title.contains("nvlddmkm.sys")));
        assert!(advice.iter().any(|a| a.title.contains(r"\Demo\Frequent")));
        assert!(advice.iter().any(|a| a.title.contains("render.exe")));
    }
}

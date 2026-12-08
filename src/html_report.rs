use std::fmt::Write as _;

use chrono::{DateTime, Local};

use crate::advisor::AdviceItem;
use crate::model::{
    DbOverview, DriverLatencyStat, HourlyProcessStat, LaunchSummary, ScheduledTaskStat,
    SystemEventRow, SystemHealthSample,
};
use crate::report::{format_bytes, format_ms};

/// Builds a self-contained dark-mode HTML5 report with inline SVG charts and diagnostic tables.
#[allow(clippy::too_many_arguments)]
pub fn build_html_report(
    overview: &DbOverview,
    hours: u32,
    launches: &[LaunchSummary],
    top: &[HourlyProcessStat],
    drivers: &[DriverLatencyStat],
    tasks: &[ScheduledTaskStat],
    health: &[SystemHealthSample],
    events: &[SystemEventRow],
    advice: &[AdviceItem],
) -> String {
    let mut html = String::with_capacity(32 * 1024);

    let max_io_wait = top
        .iter()
        .map(|r| r.io_wait_ms.max(0) as u64)
        .max()
        .unwrap_or(1)
        .max(1);
    let max_reg = top
        .iter()
        .map(|r| r.reg_ops)
        .max()
        .unwrap_or(1)
        .max(1);

    let _ = writeln!(
        html,
        r#"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>win-trace report ({hours}h)</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --line:#334155; --txt:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --high:#f87171; --med:#fbbf24; --info:#60a5fa; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--txt); font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; }}
  h1,h2 {{ margin:0 0 12px; font-weight:600; }}
  h1 {{ font-size:22px; }}
  h2 {{ font-size:16px; margin-top:24px; color:var(--accent); }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px; }}
  .kpi-val {{ font-size:20px; font-weight:700; margin-top:4px; }}
  .muted {{ color:var(--muted); font-size:12px; }}
  .charts {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(380px,1fr)); gap:16px; margin-bottom:20px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:8px; overflow:hidden; font-size:13px; }}
  th,td {{ padding:8px 10px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
  th {{ background:#0b1220; color:var(--muted); font-weight:600; white-space:nowrap; }}
  tr:hover td {{ background:rgba(56,189,248,0.06); }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; font-weight:700; }}
  .HIGH {{ background:rgba(248,113,113,0.18); color:var(--high); }}
  .MED {{ background:rgba(251,191,36,0.18); color:var(--med); }}
  .INFO {{ background:rgba(96,165,250,0.18); color:var(--info); }}
  code {{ font-family:Consolas,monospace; font-size:12px; color:#cbd5e1; word-break:break-word; }}
</style>
</head>
<body>
<h1>win-trace — отчёт телеметрии за {hours} ч</h1>
<div class="grid">
  <div class="card"><div class="muted">Запусков</div><div class="kpi-val">{launches_cnt}</div></div>
  <div class="card"><div class="muted">Фризов (spikes)</div><div class="kpi-val">{spikes_cnt}</div></div>
  <div class="card"><div class="muted">Процессов</div><div class="kpi-val">{procs_cnt}</div></div>
  <div class="card"><div class="muted">Размер БД</div><div class="kpi-val">{db_size}</div></div>
</div>"#,
        hours = hours,
        launches_cnt = overview.total_launches,
        spikes_cnt = overview.total_spikes,
        procs_cnt = overview.distinct_processes,
        db_size = html_escape(&format_bytes(overview.db_size_bytes))
    );

    html.push_str("<div class=\"charts\">");
    html.push_str("<div class=\"card\"><h2>Топ-8 по I/O Wait</h2>");
    html.push_str(&render_bar_svg(
        &top.iter()
            .take(8)
            .map(|r| {
                (
                    r.process_name.clone(),
                    r.io_wait_ms.max(0) as u64,
                    format_ms(r.io_wait_ms),
                )
            })
            .collect::<Vec<_>>(),
        max_io_wait,
        "#38bdf8",
    ));
    html.push_str("</div>");

    let mut reg_sorted = top.to_vec();
    reg_sorted.sort_by(|a, b| b.reg_ops.cmp(&a.reg_ops));
    html.push_str("<div class=\"card\"><h2>Топ-8 по операциям реестра</h2>");
    html.push_str(&render_bar_svg(
        &reg_sorted
            .iter()
            .take(8)
            .map(|r| {
                (
                    r.process_name.clone(),
                    r.reg_ops,
                    r.reg_ops.to_string(),
                )
            })
            .collect::<Vec<_>>(),
        max_reg,
        "#fbbf24",
    ));
    html.push_str("</div></div>");

    if !health.is_empty() {
        let min_perf = health.iter().map(|s| s.cpu_perf_pct_x10).min().unwrap_or(0);
        let avg_perf = (health.iter().map(|s| s.cpu_perf_pct_x10 as u64).sum::<u64>()
            / health.len() as u64) as u32;
        let max_temp = health.iter().map(|s| s.max_temp_c_x10).max().unwrap_or(0);
        let _ = writeln!(
            html,
            "<div class=\"card\"><h2>CPU Perf и температура ({cnt} сэмплов)</h2><p>CPU Perf: мин <b>{:.1}%</b>, средн <b>{:.1}%</b> | Макс. температура Thermal Zone: <b>{:.1}°C</b></p></div>",
            min_perf as f64 / 10.0,
            avg_perf as f64 / 10.0,
            max_temp as f64 / 10.0,
            cnt = health.len()
        );
    }

    html.push_str("<h2>Диагностика и рекомендации (advise)</h2><table><thead><tr><th>Уровень</th><th>Категория</th><th>Проблема</th><th>Детали и совет</th></tr></thead><tbody>");
    if advice.is_empty() {
        html.push_str("<tr><td colspan=\"4\" class=\"muted\">Аномалий не обнаружено.</td></tr>");
    } else {
        for a in advice {
            let sev = a.severity.label();
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {sev}\">{sev}</span></td><td>{}</td><td><b>{}</b></td><td><div>{}</div><div class=\"muted\">{}</div></td></tr>",
                html_escape(&a.category),
                html_escape(&a.title),
                html_escape(&a.detail),
                html_escape(&a.action)
            );
        }
    }
    html.push_str("</tbody></table>");

    html.push_str("<h2>Топ процессов</h2><table><thead><tr><th>Процесс</th><th class=\"num\">Запуски</th><th class=\"num\">Чтение</th><th class=\"num\">Запись</th><th class=\"num\">I/O Wait</th><th class=\"num\">CPU</th><th class=\"num\">Peak RAM</th><th class=\"num\">GPU%</th><th class=\"num\">VRAM</th><th class=\"num\">Реестр</th><th class=\"num\">Сеть</th><th class=\"num\">Ошибки</th><th>Топ ключи / файлы</th></tr></thead><tbody>");
    for r in top {
        let gpu = if r.peak_gpu_pct_x10 > 0 {
            format!("{:.1}%", r.peak_gpu_pct_x10 as f64 / 10.0)
        } else {
            "-".to_string()
        };
        let vram = if r.peak_vram_bytes > 0 {
            format_bytes(r.peak_vram_bytes)
        } else {
            "-".to_string()
        };
        let mut hints = String::new();
        if !r.top_reg_keys.is_empty() {
            let _ = write!(hints, "Reg: {} ", r.top_reg_keys);
        }
        if !r.top_files.is_empty() {
            let _ = write!(hints, "Files: {}", r.top_files);
        }
        let _ = writeln!(
            html,
            "<tr><td><b>{}</b></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td><code>{}</code></td></tr>",
            html_escape(&r.process_name),
            r.launch_count,
            html_escape(&format_bytes(r.read_bytes)),
            html_escape(&format_bytes(r.write_bytes)),
            html_escape(&format_ms(r.io_wait_ms)),
            html_escape(&format_ms(r.cpu_ms as i64)),
            html_escape(&format_bytes(r.peak_ram_bytes)),
            html_escape(&gpu),
            html_escape(&vram),
            r.reg_ops,
            html_escape(&format_bytes(r.net_bytes)),
            r.crash_count,
            html_escape(hints.trim())
        );
    }
    html.push_str("</tbody></table>");

    html.push_str("<h2>Самые долгие запуски</h2><table><thead><tr><th>Время</th><th>Процесс</th><th class=\"num\">Старт</th><th class=\"num\">DLL</th><th class=\"num\">I/O Wait</th><th>Медленная DLL</th></tr></thead><tbody>");
    for l in launches {
        let dll = l
            .slowest_dll
            .as_deref()
            .map(|d| format!("{d} ({})", format_ms(l.slowest_dll_gap_ms)))
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            html,
            "<tr><td>{}</td><td><b>{}</b></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td><code>{}</code></td></tr>",
            html_escape(&fmt_ts(l.started_at_ms)),
            html_escape(&l.process_name),
            html_escape(&format_ms(l.startup_window_ms)),
            l.dll_count,
            html_escape(&format_ms(l.total_io_wait_ms)),
            html_escape(&dll)
        );
    }
    html.push_str("</tbody></table>");

    if !drivers.is_empty() {
        html.push_str("<h2>Задержки драйверов (DPC/ISR)</h2><table><thead><tr><th>Драйвер</th><th>Тип</th><th class=\"num\">Спайков</th><th class=\"num\">Пик</th><th class=\"num\">Сумма</th></tr></thead><tbody>");
        for d in drivers {
            let _ = writeln!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{:.2} ms</td><td class=\"num\">{:.1} ms</td></tr>",
                html_escape(&d.driver_name),
                html_escape(&d.kind),
                d.spike_count,
                d.max_us as f64 / 1000.0,
                d.total_us as f64 / 1000.0
            );
        }
        html.push_str("</tbody></table>");
    }

    if !tasks.is_empty() {
        html.push_str("<h2>Планировщик заданий</h2><table><thead><tr><th>Задача</th><th>Действие</th><th class=\"num\">Запусков</th><th>Последний</th></tr></thead><tbody>");
        for t in tasks {
            let _ = writeln!(
                html,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td class=\"num\">{}</td><td>{}</td></tr>",
                html_escape(&t.task_name),
                html_escape(&t.action_name),
                t.run_count,
                html_escape(&fmt_ts(t.last_run_ms))
            );
        }
        html.push_str("</tbody></table>");
    }

    if !events.is_empty() {
        html.push_str("<h2>События Windows Event Log</h2><table><thead><tr><th>Время</th><th>Журнал</th><th>Источник</th><th class=\"num\">ID</th><th>Детали</th></tr></thead><tbody>");
        for e in events {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td><code>{}</code></td></tr>",
                html_escape(&fmt_ts(e.ts_ms)),
                html_escape(&e.channel),
                html_escape(&e.provider),
                e.event_id,
                html_escape(&e.summary)
            );
        }
        html.push_str("</tbody></table>");
    }

    html.push_str("</body></html>");
    html
}

fn render_bar_svg(items: &[(String, u64, String)], max_val: u64, color: &str) -> String {
    if items.is_empty() {
        return "<div class=\"muted\">Нет данных</div>".to_string();
    }
    let height = items.len() * 26 + 8;
    let mut svg = format!(
        "<svg viewBox=\"0 0 520 {height}\" width=\"100%\" height=\"{height}\" xmlns=\"http://www.w3.org/2000/svg\">"
    );
    for (idx, (label, val, txt)) in items.iter().enumerate() {
        let y = idx * 26 + 4;
        let bar_w = ((*val as f64 / max_val.max(1) as f64) * 230.0)
            .clamp(2.0, 230.0);
        let short = if label.chars().count() > 24 {
            let mut s: String = label.chars().take(23).collect();
            s.push('…');
            s
        } else {
            label.clone()
        };
        let _ = writeln!(
            svg,
            "<text x=\"2\" y=\"{ty}\" fill=\"#cbd5e1\" font-size=\"12\" font-family=\"Consolas,monospace\">{}</text><rect x=\"195\" y=\"{y}\" width=\"{bar_w:.1}\" height=\"16\" rx=\"3\" fill=\"{color}\"/><text x=\"{lx:.1}\" y=\"{ty}\" fill=\"#e2e8f0\" font-size=\"12\">{}</text>",
            html_escape(&short),
            html_escape(txt),
            ty = y + 12,
            lx = 195.0 + bar_w + 6.0
        );
    }
    svg.push_str("</svg>");
    svg
}

fn fmt_ts(ts_ms: i64) -> String {
    match DateTime::from_timestamp_millis(ts_ms) {
        Some(utc) => utc.with_timezone(&Local).format("%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_escaped_html_report() {
        let overview = DbOverview {
            total_launches: 12,
            total_spikes: 3,
            distinct_processes: 5,
            db_size_bytes: 1024 * 1024,
        };
        let top = vec![HourlyProcessStat {
            bucket_hour: 100,
            process_name: "app<test>.exe".to_string(),
            launch_count: 2,
            read_bytes: 4096,
            write_bytes: 2048,
            io_ops: 10,
            io_wait_ms: 150,
            dll_loads: 20,
            reg_ops: 99,
            net_bytes: 512,
            access_denied: 0,
            hard_faults: 1,
            dns_queries: 2,
            dns_failures: 0,
            dns_max_ms: 40,
            dns_domains: "example.com".to_string(),
            cpu_ms: 500,
            peak_ram_bytes: 64 * 1024 * 1024,
            max_handles: 120,
            max_threads: 8,
            crash_count: 0,
            peak_gpu_pct_x10: 125,
            peak_vram_bytes: 128 * 1024 * 1024,
            wakeups: 3,
            top_files: r"C:\test.log (5)".to_string(),
            top_reg_keys: r"HKLM\...\Run (9)".to_string(),
        }];
        let html = build_html_report(&overview, 24, &[], &top, &[], &[], &[], &[], &[]);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("app&lt;test&gt;.exe"));
        assert!(html.contains("12.5%"));
        assert!(html.contains("<svg"));
    }
}

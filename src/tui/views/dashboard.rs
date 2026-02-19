//! Dashboard view — main overview with sparklines, gauges, and tables

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Row, Table, Sparkline},
};
use crate::tui::App;
use crate::bench_integration::BenchSnapshot;

pub fn render(frame: &mut Frame, app: &App, snapshot: &BenchSnapshot) {
    let area = frame.area();

    // Top bar: view tabs + title
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(0)])
        .split(area);

    render_tab_bar(frame, app, outer[0]);
    render_body(frame, app, snapshot, outer[1]);
}

/// Public wrapper for the tab bar — used by other views
pub fn render_tab_bar_pub(frame: &mut Frame, app: &App, area: Rect) {
    render_tab_bar(frame, app, area);
}

fn render_tab_bar(frame: &mut Frame, app: &App, area: Rect) {
    let tabs: Vec<Span> = crate::tui::View::all()
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let style = if *v == app.current_view {
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Span::styled(format!(" [{}] {} ", i + 1, v.title()), style)
        })
        .collect();

    let line = Line::from(tabs);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_body(frame: &mut Frame, app: &App, snapshot: &BenchSnapshot, area: Rect) {
    // 3-row layout: top metrics | middle details | bottom hot functions
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),   // CPU + Memory + IPC sparklines
            Constraint::Length(6),   // Cache + Pipeline detail
            Constraint::Min(6),      // Hot functions / threads
        ])
        .split(area);

    render_top_sparklines(frame, app, snapshot, rows[0]);
    render_middle_detail(frame, snapshot, rows[1]);
    render_bottom_tables(frame, snapshot, rows[2]);
}

fn render_top_sparklines(frame: &mut Frame, app: &App, snapshot: &BenchSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(area);

    // CPU sparkline
    {
        let cpu_pct = snapshot.cpu_metrics.as_ref()
            .map(|c| c.total_usage_percent)
            .unwrap_or(0.0);

        let data: Vec<u64> = app.cpu_history.iter()
            .map(|v| (*v).max(0.0).min(100.0) as u64)
            .collect();

        let block = Block::default()
            .title(format!(" CPU: {:.1}% ", cpu_pct))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(cpu_color(cpu_pct)));

        let sparkline = Sparkline::default()
            .block(block)
            .data(&data)
            .max(100)
            .style(Style::default().fg(cpu_color(cpu_pct)));

        frame.render_widget(sparkline, cols[0]);
    }

    // Memory
    {
        let rss_mb = snapshot.memory_metrics.as_ref()
            .map(|m| m.rss_bytes as f64 / (1024.0 * 1024.0))
            .unwrap_or(0.0);

        let data: Vec<u64> = app.mem_history.iter()
            .map(|v| *v as u64)
            .collect();
        let max_val = data.iter().copied().max().unwrap_or(1).max(1);

        let block = Block::default()
            .title(format!(" Memory: {:.0} MB ", rss_mb))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue));

        let sparkline = Sparkline::default()
            .block(block)
            .data(&data)
            .max(max_val)
            .style(Style::default().fg(Color::Blue));

        frame.render_widget(sparkline, cols[1]);
    }

    // IPC sparkline
    {
        let ipc = snapshot.pipeline_metrics.as_ref()
            .map(|p| p.ipc)
            .unwrap_or(0.0);

        let data: Vec<u64> = app.ipc_history.iter()
            .map(|v| (v * 100.0) as u64) // scale IPC to integer
            .collect();

        let block = Block::default()
            .title(format!(" IPC: {:.2} ", ipc))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green));

        let sparkline = Sparkline::default()
            .block(block)
            .data(&data)
            .max(400) // IPC rarely exceeds 4.0
            .style(Style::default().fg(Color::Green));

        frame.render_widget(sparkline, cols[2]);
    }
}

fn render_middle_detail(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Cache miss rates
    {
        let block = Block::default()
            .title(" Cache Miss Rates ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan));

        let lines = if let Some(cache) = &snapshot.cache_metrics {
            vec![
                cache_line("L1D", cache.l1d_miss_rate),
                cache_line("L2 ", cache.l2_miss_rate),
                cache_line("L3 ", cache.l3_miss_rate),
                cache_line("TLB", cache.dtlb_miss_rate),
            ]
        } else {
            vec![Line::from(Span::styled("  No cache data (enable pmu feature)", Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[0]);
    }

    // Pipeline stats
    {
        let block = Block::default()
            .title(" Pipeline ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let lines = if let Some(pipe) = &snapshot.pipeline_metrics {
            vec![
                Line::from(vec![
                    Span::raw("  IPC: "),
                    Span::styled(format!("{:.2}", pipe.ipc), Style::default().fg(ipc_color(pipe.ipc)).add_modifier(Modifier::BOLD)),
                    Span::raw(format!("  Branch miss: {:.3}%", pipe.branch_miss_rate * 100.0)),
                ]),
                Line::from(format!("  Frontend stall: {:.1}%  Backend: {:.1}%",
                    pipe.frontend_stalls_percent, pipe.backend_stalls_percent)),
                Line::from(format!("  Instructions: {}  Cycles: {}",
                    crate::display::format_number(pipe.instructions),
                    crate::display::format_number(pipe.cycles))),
            ]
        } else {
            vec![Line::from(Span::styled("  No pipeline data (enable pmu feature)", Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[1]);
    }
}

fn render_bottom_tables(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);

    // Thread table
    {
        let block = Block::default()
            .title(" Threads ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow));

        let rows: Vec<Row> = snapshot.thread_metrics.as_ref()
            .map(|t| {
                t.threads.iter().take(8).map(|thread| {
                    let bar_width = 10;
                    let filled = ((thread.work_percent / 100.0) * bar_width as f64) as usize;
                    let bar = format!("{}{}",
                        "█".repeat(filled.min(bar_width)),
                        "░".repeat(bar_width.saturating_sub(filled)));
                    Row::new(vec![
                        thread.name.clone(),
                        bar,
                        format!("{:.0}%", thread.work_percent),
                        thread.cpu.map(|c| format!("C{}", c)).unwrap_or_default(),
                    ])
                }).collect()
            })
            .unwrap_or_default();

        let header = Row::new(vec!["Name", "Usage", "%", "Core"])
            .style(Style::default().add_modifier(Modifier::BOLD));

        let table = Table::new(rows, [
            Constraint::Min(12),
            Constraint::Length(10),
            Constraint::Length(5),
            Constraint::Length(4),
        ])
            .header(header)
            .block(block);

        frame.render_widget(table, cols[0]);
    }

    // Summary gauges
    {
        let block = Block::default()
            .title(" System Summary ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::White));

        let mut lines = Vec::new();

        if let Some(cpu) = &snapshot.cpu_metrics {
            let cores = cpu.per_core_usage.len();
            lines.push(Line::from(format!(
                "  CPU: {:.1}% across {} cores  (user: {:.1}% sys: {:.1}%)",
                cpu.total_usage_percent, cores, cpu.user_percent, cpu.system_percent
            )));
        }
        if let Some(mem) = &snapshot.memory_metrics {
            lines.push(Line::from(format!(
                "  Mem: {} RSS  {} Virtual  {} Peak  Faults: {}/s",
                crate::display::format_bytes(mem.rss_bytes),
                crate::display::format_bytes(mem.virtual_bytes),
                crate::display::format_bytes(mem.peak_rss_bytes),
                mem.page_faults_per_sec
            )));
        }
        if let Some(simd) = &snapshot.simd_metrics {
            let x86_total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops;
            let arm_total = simd.neon_ops + simd.sve_ops;
            let fmt = crate::display::format_number;
            if x86_total > 0 {
                lines.push(Line::from(format!(
                    "  SIMD: {:.1}% vectorized  (SSE: {}  AVX2: {}  AVX512: {})",
                    simd.packed_ratio, fmt(simd.sse_ops), fmt(simd.avx2_ops), fmt(simd.avx512_ops),
                )));
            } else if arm_total > 0 {
                lines.push(Line::from(format!(
                    "  SIMD: {:.1}% vectorized  (NEON: {}  SVE: {})",
                    simd.packed_ratio, fmt(simd.neon_ops), fmt(simd.sve_ops),
                )));
            }
        }

        lines.push(Line::from(Span::styled(
            "  [q] Quit  [1-5] Views  [Tab] Cycle",
            Style::default().fg(Color::DarkGray),
        )));

        frame.render_widget(Paragraph::new(lines).block(block), cols[1]);
    }
}

// --- Helper functions ---

fn cache_line(label: &str, miss_rate: f64) -> Line<'static> {
    let color = if miss_rate < 1.0 { Color::Green }
        else if miss_rate < 10.0 { Color::Yellow }
        else { Color::Red };

    let bar_width: usize = 20;
    let filled = ((miss_rate / 100.0) * bar_width as f64).min(bar_width as f64) as usize;
    let bar = format!("{}{}",
        "█".repeat(filled),
        "░".repeat(bar_width.saturating_sub(filled)));

    Line::from(vec![
        Span::raw(format!("  {}: ", label)),
        Span::styled(bar, Style::default().fg(color)),
        Span::styled(format!(" {:.2}%", miss_rate), Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

fn cpu_color(pct: f64) -> Color {
    if pct > 80.0 { Color::Red }
    else if pct > 50.0 { Color::Yellow }
    else { Color::Green }
}

fn ipc_color(ipc: f64) -> Color {
    if ipc > 2.0 { Color::Green }
    else if ipc > 1.0 { Color::Yellow }
    else { Color::Red }
}

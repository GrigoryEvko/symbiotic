//! CPU detail view — per-core utilization, frequency, user/sys breakdown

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

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(0)])
        .split(area);

    super::dashboard::render_tab_bar_pub(frame, app, outer[0]);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),   // CPU sparkline + summary
            Constraint::Min(6),      // Per-core bars + breakdown
        ])
        .split(outer[1]);

    render_cpu_sparkline(frame, app, snapshot, rows[0]);
    render_core_detail(frame, snapshot, rows[1]);
}

fn render_cpu_sparkline(frame: &mut Frame, app: &App, snapshot: &BenchSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    // CPU history sparkline
    {
        let cpu_pct = snapshot.cpu_metrics.as_ref()
            .map(|c| c.total_usage_percent).unwrap_or(0.0);

        let data: Vec<u64> = app.cpu_history.iter()
            .map(|v| (*v).max(0.0).min(100.0) as u64).collect();

        let block = Block::default()
            .title(format!(" CPU: {:.1}% ", cpu_pct))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(cpu_color(cpu_pct)));

        let sparkline = Sparkline::default()
            .block(block).data(&data).max(100)
            .style(Style::default().fg(cpu_color(cpu_pct)));

        frame.render_widget(sparkline, cols[0]);
    }

    // Summary stats
    {
        let block = Block::default()
            .title(" Summary ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan));

        let lines = if let Some(cpu) = &snapshot.cpu_metrics {
            let cores = cpu.per_core_usage.len();
            vec![
                Line::from(format!("  Cores: {}  Freq: {:.1}/{:.1} GHz",
                    cores, cpu.frequency_ghz, cpu.max_frequency_ghz)),
                Line::from(format!("  User: {:.1}%  Sys: {:.1}%  IO: {:.1}%",
                    cpu.user_percent, cpu.system_percent, cpu.iowait_percent)),
                Line::from(format!("  Throttle: {:.0}%  Steal: {:.1}%",
                    cpu.throttle_percent, cpu.steal_percent)),
            ]
        } else {
            vec![Line::from(Span::styled("  No CPU data", Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[1]);
    }
}

fn render_core_detail(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let block = Block::default()
        .title(" Per-Core Utilization ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));

    let rows: Vec<Row> = if let Some(cpu) = &snapshot.cpu_metrics {
        cpu.per_core_usage.iter().enumerate().map(|(i, usage)| {
            let bar_width = 30;
            let filled = ((*usage / 100.0) * bar_width as f64) as usize;
            let bar = format!("{}{}",
                "\u{2588}".repeat(filled.min(bar_width)),
                "\u{2591}".repeat(bar_width.saturating_sub(filled)));
            let color = cpu_color(*usage);
            Row::new(vec![
                format!("C{:02}", i),
                bar,
                format!("{:>5.1}%", usage),
            ]).style(Style::default().fg(color))
        }).collect()
    } else {
        vec![Row::new(vec!["No core data".to_string()])]
    };

    let header = Row::new(vec!["Core", "Utilization", "%"])
        .style(Style::default().add_modifier(Modifier::BOLD));

    let table = Table::new(rows, [
        Constraint::Length(4),
        Constraint::Min(30),
        Constraint::Length(7),
    ]).header(header).block(block);

    frame.render_widget(table, area);
}

fn cpu_color(pct: f64) -> Color {
    if pct > 80.0 { Color::Red }
    else if pct > 50.0 { Color::Yellow }
    else { Color::Green }
}

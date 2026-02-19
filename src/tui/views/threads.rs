//! Threads detail view — per-thread table with state, core, CPU%, context switches

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Row, Table},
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
            Constraint::Length(4),   // Summary
            Constraint::Min(8),      // Thread table
        ])
        .split(outer[1]);

    render_thread_summary(frame, snapshot, rows[0]);
    render_thread_table(frame, snapshot, rows[1]);
}

fn render_thread_summary(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let block = Block::default()
        .title(" Thread Summary ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));

    let lines = if let Some(threads) = &snapshot.thread_metrics {
        vec![
            Line::from(format!("  Active: {}  Total: {}  Queue: {}",
                threads.active_threads, threads.total_threads, threads.queue_depth)),
            Line::from(format!("  Context switches: {}/s (voluntary: {:.0}%)  Migrations: {}/s",
                threads.context_switches_per_sec, threads.voluntary_switches_percent,
                threads.migrations_per_sec)),
        ]
    } else {
        vec![Line::from(Span::styled("  No thread data",
            Style::default().fg(Color::DarkGray)))]
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_thread_table(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let block = Block::default()
        .title(" Per-Thread Detail ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));

    let rows: Vec<Row> = snapshot.thread_metrics.as_ref()
        .map(|t| {
            t.threads.iter().map(|thread| {
                let bar_width = 20;
                let filled = ((thread.work_percent / 100.0) * bar_width as f64) as usize;
                let bar = format!("{}{}",
                    "\u{2588}".repeat(filled.min(bar_width)),
                    "\u{2591}".repeat(bar_width.saturating_sub(filled)));

                let name = if thread.name.len() > 18 {
                    format!("{}...", &thread.name[..15])
                } else {
                    thread.name.clone()
                };

                let cpu_str = thread.cpu.map(|c| format!("C{:02}", c)).unwrap_or("--".into());

                let color = if thread.work_percent > 80.0 { Color::Red }
                    else if thread.work_percent > 30.0 { Color::Yellow }
                    else { Color::Green };

                Row::new(vec![
                    thread.id.clone(),
                    name,
                    bar,
                    format!("{:>5.1}%", thread.work_percent),
                    cpu_str,
                ]).style(Style::default().fg(color))
            }).collect()
        })
        .unwrap_or_default();

    let header = Row::new(vec!["TID", "Name", "CPU Usage", "%", "Core"])
        .style(Style::default().add_modifier(Modifier::BOLD).fg(Color::White));

    let table = Table::new(rows, [
        Constraint::Length(8),
        Constraint::Length(18),
        Constraint::Min(20),
        Constraint::Length(7),
        Constraint::Length(4),
    ]).header(header).block(block);

    frame.render_widget(table, area);
}

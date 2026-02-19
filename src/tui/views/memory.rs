//! Memory detail view — RSS/heap timeline, page faults, breakdown bars

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Sparkline},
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
            Constraint::Length(5),   // Memory sparkline
            Constraint::Min(8),      // Breakdown + page faults
        ])
        .split(outer[1]);

    render_memory_sparkline(frame, app, snapshot, rows[0]);
    render_memory_detail(frame, snapshot, rows[1]);
}

fn render_memory_sparkline(frame: &mut Frame, app: &App, snapshot: &BenchSnapshot, area: Rect) {
    let rss_mb = snapshot.memory_metrics.as_ref()
        .map(|m| m.rss_bytes as f64 / (1024.0 * 1024.0)).unwrap_or(0.0);

    let data: Vec<u64> = app.mem_history.iter().map(|v| *v as u64).collect();
    let max_val = data.iter().copied().max().unwrap_or(1).max(1);

    let block = Block::default()
        .title(format!(" RSS: {:.1} MB ", rss_mb))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue));

    let sparkline = Sparkline::default()
        .block(block).data(&data).max(max_val)
        .style(Style::default().fg(Color::Blue));

    frame.render_widget(sparkline, area);
}

fn render_memory_detail(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Memory breakdown
    {
        let block = Block::default()
            .title(" Memory Breakdown ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue));

        let fmt = crate::display::format_bytes;
        let lines = if let Some(mem) = &snapshot.memory_metrics {
            let total = crate::collectors::memory::total_memory_bytes();
            let rss_pct = if total > 0 {
                (mem.rss_bytes as f64 / total as f64) * 100.0
            } else { 0.0 };

            vec![
                Line::from(format!("  RSS:       {:>8}  ({:.1}% of system)",
                    fmt(mem.rss_bytes), rss_pct)),
                Line::from(format!("  Peak RSS:  {:>8}", fmt(mem.peak_rss_bytes))),
                Line::from(format!("  Virtual:   {:>8}", fmt(mem.virtual_bytes))),
                Line::from(format!("  Heap:      {:>8}", fmt(mem.heap_bytes))),
                Line::from(format!("  Stack:     {:>8}", fmt(mem.stack_bytes))),
                Line::from(format!("  Shared:    {:>8}", fmt(mem.shared_bytes))),
                Line::from(format!("  Swap:      {:>8}", fmt(mem.swap_bytes))),
            ]
        } else {
            vec![Line::from(Span::styled("  No memory data",
                Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[0]);
    }

    // Page faults
    {
        let block = Block::default()
            .title(" Page Faults & Activity ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let lines = if let Some(mem) = &snapshot.memory_metrics {
            let fault_severity = if mem.page_faults_per_sec > 1000 { Color::Red }
                else if mem.page_faults_per_sec > 100 { Color::Yellow }
                else { Color::Green };

            vec![
                Line::from(vec![
                    Span::raw("  Minor faults: "),
                    Span::styled(format!("{}/s", crate::display::format_number(mem.page_faults_per_sec)),
                        Style::default().fg(fault_severity).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(vec![
                    Span::raw("  Major faults: "),
                    Span::styled(format!("{}/s", mem.major_faults_per_sec),
                        Style::default().fg(if mem.major_faults_per_sec > 0 { Color::Red } else { Color::Green })),
                ]),
                Line::from(format!("  Dirty:       {:>8}",
                    crate::display::format_bytes(mem.dirty_bytes))),
                Line::from(""),
                Line::from(Span::styled(
                    if mem.major_faults_per_sec > 10 { "  !! Heavy swapping detected" }
                    else if mem.page_faults_per_sec > 1000 { "  ! High fault rate — check working set" }
                    else { "  OK — page fault rate normal" },
                    Style::default().fg(fault_severity),
                )),
            ]
        } else {
            vec![Line::from(Span::styled("  No page fault data",
                Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[1]);
    }
}

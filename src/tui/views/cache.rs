//! Cache detail view — hierarchy visualization, miss rate bars, TLB stats

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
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
            Constraint::Length(12),  // Cache hierarchy
            Constraint::Min(6),      // TLB + pipeline stats
        ])
        .split(outer[1]);

    render_cache_hierarchy(frame, snapshot, rows[0]);
    render_tlb_and_pipeline(frame, snapshot, rows[1]);
}

fn render_cache_hierarchy(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let block = Block::default()
        .title(" Cache Hierarchy (L1D → L2 → L3 → DRAM) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));

    let lines = if let Some(cache) = &snapshot.cache_metrics {
        let fmt = crate::display::format_number;
        vec![
            Line::from(""),
            cache_level_line("L1D", cache.l1d_refs, cache.l1d_misses, cache.l1d_miss_rate),
            Line::from(format!("       │ {:>10} misses out of {:>10} refs",
                fmt(cache.l1d_misses), fmt(cache.l1d_refs))),
            Line::from("       ↓"),
            cache_level_line("L2 ", cache.l2_refs, cache.l2_misses, cache.l2_miss_rate),
            Line::from(format!("       │ {:>10} misses out of {:>10} refs",
                fmt(cache.l2_misses), fmt(cache.l2_refs))),
            Line::from("       ↓"),
            cache_level_line("L3 ", cache.l3_refs, cache.l3_misses, cache.l3_miss_rate),
            Line::from(format!("       │ {:>10} misses out of {:>10} refs → DRAM",
                fmt(cache.l3_misses), fmt(cache.l3_refs))),
        ]
    } else {
        vec![
            Line::from(""),
            Line::from(Span::styled("  No cache data — enable 'pmu' feature",
                Style::default().fg(Color::DarkGray))),
        ]
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_tlb_and_pipeline(frame: &mut Frame, snapshot: &BenchSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // TLB stats
    {
        let block = Block::default()
            .title(" TLB ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let lines = if let Some(cache) = &snapshot.cache_metrics {
            let fmt = crate::display::format_number;
            vec![
                cache_level_line("DTLB", cache.dtlb_refs, cache.dtlb_misses, cache.dtlb_miss_rate),
                Line::from(format!("  Refs: {}  Misses: {}",
                    fmt(cache.dtlb_refs), fmt(cache.dtlb_misses))),
                Line::from(""),
                cache_level_line("ITLB", cache.itlb_refs, cache.itlb_misses, cache.itlb_miss_rate),
                Line::from(format!("  Refs: {}  Misses: {}",
                    fmt(cache.itlb_refs), fmt(cache.itlb_misses))),
            ]
        } else {
            vec![Line::from(Span::styled("  No TLB data", Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[0]);
    }

    // Pipeline metrics
    {
        let block = Block::default()
            .title(" Pipeline ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green));

        let lines = if let Some(pipe) = &snapshot.pipeline_metrics {
            let fmt = crate::display::format_number;
            vec![
                Line::from(vec![
                    Span::raw("  IPC: "),
                    Span::styled(format!("{:.2}", pipe.ipc),
                        Style::default().fg(ipc_color(pipe.ipc)).add_modifier(Modifier::BOLD)),
                    Span::raw(format!("  CPI: {:.2}", pipe.cpi)),
                ]),
                Line::from(format!("  Branches: {}  Miss: {} ({:.3}%)",
                    fmt(pipe.branches), fmt(pipe.branch_misses),
                    pipe.branch_miss_rate * 100.0)),
                Line::from(format!("  Frontend stall: {:.1}%", pipe.frontend_stalls_percent)),
                Line::from(format!("  Backend stall:  {:.1}%", pipe.backend_stalls_percent)),
                Line::from(format!("  Instructions: {}  Cycles: {}",
                    fmt(pipe.instructions), fmt(pipe.cycles))),
            ]
        } else {
            vec![Line::from(Span::styled("  No pipeline data", Style::default().fg(Color::DarkGray)))]
        };

        frame.render_widget(Paragraph::new(lines).block(block), cols[1]);
    }
}

fn cache_level_line(label: &str, refs: u64, _misses: u64, miss_rate: f64) -> Line<'static> {
    let color = if miss_rate < 1.0 { Color::Green }
        else if miss_rate < 10.0 { Color::Yellow }
        else { Color::Red };

    let bar_width: usize = 25;
    let filled = ((miss_rate / 100.0) * bar_width as f64).min(bar_width as f64) as usize;
    let bar = format!("{}{}",
        "\u{2588}".repeat(filled),
        "\u{2591}".repeat(bar_width.saturating_sub(filled)));

    let indicator = if refs == 0 { "–" }
        else if miss_rate < 1.0 { "OK" }
        else if miss_rate < 5.0 { "!!" }
        else { "XX" };

    Line::from(vec![
        Span::raw(format!("  {}: ", label)),
        Span::styled(bar, Style::default().fg(color)),
        Span::styled(format!(" {:>5.2}% {}", miss_rate, indicator),
            Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

fn ipc_color(ipc: f64) -> Color {
    if ipc > 2.0 { Color::Green }
    else if ipc > 1.0 { Color::Yellow }
    else { Color::Red }
}

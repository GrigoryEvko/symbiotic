//! Threads tab — per-thread table with work bars.

use ratatui::text::{Line, Span};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(50);

    if let Some(threads) = data.snapshot.thread_metrics.as_ref() {
        lines.push(Line::styled("  THREAD POOL", header_style()));
        lines.push(Line::raw(""));

        lines.push(Line::raw(format!("  Active/Total: {}/{} threads    Queue Depth: {} tasks",
            threads.active_threads, threads.total_threads, threads.queue_depth)));
        lines.push(Line::raw(""));

        for (idx, thread) in threads.threads.iter().enumerate() {
            let cpu_str = thread.cpu.map_or("--".to_string(), |c| format!("C{:02}", c));
            let bar = if thread.work_percent > 0.0 {
                pct_bar(thread.work_percent, 16)
            } else {
                "[░░░░░░░░░░░░░░░░]".to_string()
            };

            let thread_name = if thread.name.len() > 20 {
                format!("{}...", &thread.name[..17])
            } else {
                thread.name.clone()
            };

            let bar_style = if thread.work_percent > 60.0 {
                good_style()
            } else if thread.work_percent > 20.0 {
                warn_style()
            } else {
                dim_style()
            };

            lines.push(Line::from(vec![
                Span::raw(format!("  T{:02}: ", idx)),
                Span::styled(bar, bar_style),
                Span::raw(format!(" {:<20} CPU: {}  Work: {:>3.0}%", thread_name, cpu_str, thread.work_percent)),
            ]));
        }

        if threads.work_stealing_per_sec > 0 || threads.context_switches_per_sec > 0 {
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Work Stealing: {}/s   Migrations: {}/s   Context Switches: {}/s ({:.0}% voluntary)",
                threads.work_stealing_per_sec, threads.migrations_per_sec,
                threads.context_switches_per_sec, threads.voluntary_switches_percent)));
        }
        lines.push(Line::raw(""));
    } else {
        lines.push(Line::styled("  No thread pool data available.", dim_style()));
    }

    lines
}

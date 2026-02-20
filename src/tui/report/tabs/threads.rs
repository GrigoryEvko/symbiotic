//! Threads tab -- per-thread table with work bars, core affinity,
//! scheduling stats, and per-core utilization aggregation.

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

/// Truncate a string to `max_chars` characters, appending "..." if truncated.
/// Safe for multi-byte UTF-8 (never splits a codepoint).
fn truncate_name(name: &str, max_chars: usize) -> String {
    let char_count = name.chars().count();
    if char_count <= max_chars {
        return name.to_string();
    }
    let truncated: String = name.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{}...", truncated)
}

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(80);

    if let Some(threads) = data.snapshot.thread_metrics.as_ref() {
        // ── Summary ──────────────────────────────────────────────────
        lines.push(Line::styled("  THREAD POOL", header_style()));
        lines.push(Line::raw(""));

        let idle_count = threads.threads.iter()
            .filter(|t| t.work_percent < 0.1)
            .count();
        lines.push(Line::from(vec![
            Span::raw(format!("  Active: {}  Idle: {}  Total: {}",
                threads.active_threads, idle_count, threads.total_threads)),
            Span::raw(format!("    Queue Depth: {} tasks", threads.queue_depth)),
        ]));
        lines.push(Line::raw(""));

        // ── Table header ─────────────────────────────────────────────
        lines.push(Line::styled(
            format!("  {:<7} {:<20} {:18} {:>6} {:>5} {:>8}",
                "TID", "Name", "Work", "%", "Core", "State"),
            Style::default().fg(Color::White)));
        lines.push(Line::styled(
            format!("  {:<7} {:<20} {:18} {:>6} {:>5} {:>8}",
                "───────", "────────────────────", "──────────────────",
                "──────", "─────", "────────"),
            dim_style()));

        // Sort threads by work% descending for display
        let mut sorted_threads: Vec<_> = threads.threads.iter().collect();
        sorted_threads.sort_by(|a, b| {
            b.work_percent.partial_cmp(&a.work_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        for thread in &sorted_threads {
            let cpu_str = thread.cpu.map_or("  --".to_string(), |c| format!("C{:02}", c));
            let bar = if thread.work_percent > 0.0 {
                pct_bar(thread.work_percent, 16)
            } else {
                "[░░░░░░░░░░░░░░░░]".to_string()
            };

            let thread_name = truncate_name(&thread.name, 20);

            // Color: high work = green, moderate = yellow, idle = dim
            let bar_style = if thread.work_percent > 60.0 {
                good_style()
            } else if thread.work_percent > 20.0 {
                warn_style()
            } else {
                dim_style()
            };

            // Thread state heuristic from name + work%
            let state = if thread.work_percent > 0.1 {
                "running"
            } else if thread.name.contains("idle") || thread.name.contains("wait") {
                "idle"
            } else {
                "parked"
            };

            let tid_display = if thread.id.len() > 7 {
                truncate_name(&thread.id, 7)
            } else {
                thread.id.clone()
            };

            lines.push(Line::from(vec![
                Span::raw(format!("  {:<7} ", tid_display)),
                Span::raw(format!("{:<20} ", thread_name)),
                Span::styled(bar, bar_style),
                Span::raw(format!(" {:>5.1}%", thread.work_percent)),
                Span::raw(format!("  {:>4}", cpu_str)),
                Span::styled(format!("  {:>7}", state),
                    if state == "running" { good_style() } else { dim_style() }),
            ]));
        }
        lines.push(Line::raw(""));

        // ── Scheduling stats ─────────────────────────────────────────
        if threads.context_switches_per_sec > 0
            || threads.work_stealing_per_sec > 0
            || threads.migrations_per_sec > 0
        {
            lines.push(Line::styled("  SCHEDULING", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Context Switches: {}/s ({:.0}% voluntary)   Migrations: {}/s   Work Stealing: {}/s",
                threads.context_switches_per_sec,
                threads.voluntary_switches_percent,
                threads.migrations_per_sec,
                threads.work_stealing_per_sec)));
            lines.push(Line::raw(""));
        }

        // ── Per-core utilization aggregation ──────────────────────────
        let core_metrics = threads.aggregate_by_core();
        if !core_metrics.core_usage.is_empty() {
            lines.push(Line::styled("  PER-CORE UTILIZATION", header_style()));
            lines.push(Line::raw(""));

            lines.push(Line::from(vec![
                Span::raw(format!("  Total CPU: {:.1}%  Cores utilized: {:.1}",
                    core_metrics.total_process_cpu, core_metrics.cores_utilized)),
            ]));
            lines.push(Line::raw(""));

            for core in &core_metrics.core_usage {
                let bar = pct_bar(core.total_usage.min(100.0), 12);
                let bar_sty = if core.total_usage > 90.0 {
                    bad_style()
                } else if core.total_usage > 50.0 {
                    warn_style()
                } else {
                    good_style()
                };
                let thread_list: String = core.threads.iter()
                    .take(3)
                    .map(|(name, pct)| format!("{}({:.0}%)", truncate_name(name, 12), pct))
                    .collect::<Vec<_>>()
                    .join(", ");
                let extra = if core.threads.len() > 3 {
                    format!(" +{} more", core.threads.len() - 3)
                } else {
                    String::new()
                };
                lines.push(Line::from(vec![
                    Span::raw(format!("  C{:02} ", core.core_id)),
                    Span::styled(bar, bar_sty),
                    Span::raw(format!(" {:>5.1}%  {}{}", core.total_usage, thread_list, extra)),
                ]));
            }
            lines.push(Line::raw(""));
        }
    } else {
        lines.push(Line::styled("  THREAD POOL", header_style()));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "  No thread data collected. Thread monitoring may be disabled or",
            dim_style()));
        lines.push(Line::styled(
            "  the workload completed before the first sample was taken.",
            dim_style()));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "  Hint: ensure the profiled region runs long enough for at least",
            dim_style()));
        lines.push(Line::styled(
            "  one sampling interval (~100ms).",
            dim_style()));
    }

    lines
}

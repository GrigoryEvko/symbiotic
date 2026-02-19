//! Analysis tab — bottlenecks (TMA), contentions, insights.

use ratatui::text::{Line, Span};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(40);

    // ── Bottleneck Analysis (TMA) ────────────────────────────────────
    lines.push(Line::styled("  ANALYSIS (TMA + heuristics)", header_style()));
    lines.push(Line::raw(""));

    if data.bottlenecks.is_empty() {
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled("✓", good_style()),
            Span::raw(" No significant bottlenecks detected"),
        ]));
    } else {
        for b in data.bottlenecks.iter().take(5) {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(bottleneck_icon(&b.type_), bottleneck_style(&b.type_)),
                Span::raw(format!(" {} ({:.1}% impact)", b.location, b.impact_percent)),
            ]));
        }
    }
    lines.push(Line::raw(""));

    // ── Contentions ──────────────────────────────────────────────────
    if !data.contentions.is_empty() {
        lines.push(Line::styled("  RESOURCE CONTENTION", header_style()));
        lines.push(Line::raw(""));
        for c in data.contentions.iter().take(3) {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled("⚡", bottleneck_style(&crate::analysis::BottleneckType::LockContention)),
                Span::raw(format!(" {}", c.resource)),
            ]));
        }
        lines.push(Line::raw(""));
    }

    // ── Insights ─────────────────────────────────────────────────────
    if !data.insights.is_empty() {
        lines.push(Line::styled("  INSIGHTS", header_style()));
        lines.push(Line::raw(""));

        for insight in data.insights.iter().take(8) {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(severity_icon(&insight.severity), severity_style(&insight.severity)),
                Span::raw(format!(" {}", insight.message)),
            ]));
            lines.push(Line::styled(
                format!("    → {}", insight.suggestion),
                dim_style()));
        }
        lines.push(Line::raw(""));
    }

    // ── Page fault heuristic ─────────────────────────────────────────
    if let Some(mem) = data.snapshot.memory_metrics.as_ref() {
        if mem.page_faults_per_sec > 1000 {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled("⚠", warn_style()),
                Span::raw(format!(" High page fault rate ({}/s) — consider huge pages",
                    mem.page_faults_per_sec)),
            ]));
            lines.push(Line::raw(""));
        }
    }

    lines
}

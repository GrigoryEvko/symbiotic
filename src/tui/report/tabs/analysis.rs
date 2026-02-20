//! Analysis tab -- bottlenecks (TMA), contentions, insights, hot-function attribution.
//!
//! Displays all analysis results with severity-based color coding, category labels,
//! region attribution, and actionable recommendations. Insights are sorted by severity
//! (Critical first). Long messages are wrapped to the terminal width.

use ratatui::text::{Line, Span};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

/// Maximum usable line width (2-char left margin subtracted from terminal width).
fn usable_width(terminal_width: u16) -> usize {
    (terminal_width as usize).saturating_sub(4).max(40)
}

/// Wrap a long string into multiple lines, each at most `max_len` characters.
/// Breaks at word boundaries when possible, otherwise hard-breaks.
fn wrap_text(text: &str, max_len: usize) -> Vec<String> {
    if text.len() <= max_len {
        return vec![text.to_string()];
    }

    let mut result = Vec::new();
    let mut remaining = text;

    while !remaining.is_empty() {
        if remaining.len() <= max_len {
            result.push(remaining.to_string());
            break;
        }

        // Find a word boundary to break at (search backwards from max_len)
        let break_at = remaining[..max_len]
            .rfind(|c: char| c == ' ' || c == ',' || c == ';')
            .map(|pos| pos + 1)
            .unwrap_or(max_len);

        result.push(remaining[..break_at].trim_end().to_string());
        remaining = remaining[break_at..].trim_start();
    }

    result
}

/// Category label string for display.
fn category_label(cat: &crate::analysis::Category) -> &'static str {
    match cat {
        crate::analysis::Category::Cpu => "CPU",
        crate::analysis::Category::Memory => "MEM",
        crate::analysis::Category::Cache => "CACHE",
        crate::analysis::Category::Io => "I/O",
        crate::analysis::Category::Threading => "THREAD",
    }
}

/// Sort insights by severity (Critical > Warning > Info).
fn severity_ord(s: &crate::analysis::Severity) -> u8 {
    match s {
        crate::analysis::Severity::Critical => 2,
        crate::analysis::Severity::Warning => 1,
        crate::analysis::Severity::Info => 0,
    }
}

pub fn build(data: &ReportData, width: u16) -> Vec<Line<'static>> {
    let max_w = usable_width(width);
    let mut lines = Vec::with_capacity(80);

    let has_bottlenecks = !data.bottlenecks.is_empty();
    let has_contentions = !data.contentions.is_empty();
    let has_insights = !data.insights.is_empty();
    let has_ebpf_locks = data.snapshot.ebpf_snapshot.as_ref()
        .is_some_and(|e| !e.lock_contentions.is_empty());
    let has_page_faults = data.snapshot.memory_metrics.as_ref()
        .is_some_and(|m| m.page_faults_per_sec > 1000);
    let has_high_pressure_fns = data.attributed_fns.iter()
        .any(|f| matches!(f.cache_pressure, crate::correlation::attribution::CachePressure::High));

    let has_any_finding = has_bottlenecks || has_contentions || has_insights
        || has_ebpf_locks || has_page_faults || has_high_pressure_fns;

    // ---- Bottleneck Analysis (TMA) ----------------------------------------
    lines.push(Line::styled("  BOTTLENECK ANALYSIS (TMA + heuristics)", header_style()));
    lines.push(Line::raw(""));

    if !has_bottlenecks {
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled("\u{2713}", good_style()),
            Span::raw(" No significant bottlenecks detected"),
        ]));
    } else {
        for b in &data.bottlenecks {
            let msg = format!(" {} ({:.1}% impact)", b.location, b.impact_percent);
            let first_line_budget = max_w.saturating_sub(4); // icon + space
            let wrapped = wrap_text(&msg, first_line_budget);

            for (i, chunk) in wrapped.iter().enumerate() {
                if i == 0 {
                    lines.push(Line::from(vec![
                        Span::raw("  "),
                        Span::styled(bottleneck_icon(&b.type_), bottleneck_style(&b.type_)),
                        Span::raw(chunk.clone()),
                    ]));
                } else {
                    // Continuation lines indented to align with message text
                    lines.push(Line::raw(format!("    {}", chunk)));
                }
            }
        }
    }
    lines.push(Line::raw(""));

    // ---- Resource Contention ----------------------------------------------
    if has_contentions {
        lines.push(Line::styled("  RESOURCE CONTENTION", header_style()));
        lines.push(Line::raw(""));
        for c in &data.contentions {
            let lock_style = bottleneck_style(&crate::analysis::BottleneckType::LockContention);
            let detail = if c.wait_time_us > 0 {
                format!(" {} (est. {} wait, {} threads)",
                    c.resource, format_us(c.wait_time_us), c.threads.len())
            } else {
                format!(" {}", c.resource)
            };
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled("\u{26A1}", lock_style),
                Span::raw(detail),
            ]));
        }
        lines.push(Line::raw(""));
    }

    // ---- Insights (sorted by severity) ------------------------------------
    if has_insights {
        // Sort: Critical first, then Warning, then Info
        let mut sorted_insights: Vec<_> = data.insights.iter().collect();
        sorted_insights.sort_by(|a, b| severity_ord(&b.severity).cmp(&severity_ord(&a.severity)));

        let count = sorted_insights.len();
        lines.push(Line::styled(
            format!("  INSIGHTS ({} finding{})", count, if count == 1 { "" } else { "s" }),
            header_style(),
        ));
        lines.push(Line::raw(""));

        for insight in &sorted_insights {
            // Build prefix: [CATEGORY] optionally with region
            let region_tag = insight.region.as_ref()
                .map(|r| format!(" in '{}'", r))
                .unwrap_or_default();
            let prefix = format!("[{}{}]", category_label(&insight.category), region_tag);

            let msg = format!(" {} {}", prefix, insight.message);
            let first_line_budget = max_w.saturating_sub(4); // icon + space
            let wrapped = wrap_text(&msg, first_line_budget);

            for (i, chunk) in wrapped.iter().enumerate() {
                if i == 0 {
                    lines.push(Line::from(vec![
                        Span::raw("  "),
                        Span::styled(
                            severity_icon(&insight.severity),
                            severity_style(&insight.severity),
                        ),
                        Span::raw(chunk.clone()),
                    ]));
                } else {
                    lines.push(Line::raw(format!("    {}", chunk)));
                }
            }

            // Actionable recommendation
            let suggestion_text = format!("    \u{2192} {}", insight.suggestion);
            let suggestion_wrapped = wrap_text(&suggestion_text, max_w);
            for chunk in &suggestion_wrapped {
                lines.push(Line::styled(chunk.clone(), dim_style()));
            }
        }
        lines.push(Line::raw(""));
    }

    // ---- Cache-Pressure Hot Functions (attributed) ------------------------
    if has_high_pressure_fns {
        let pressure_fns: Vec<_> = data.attributed_fns.iter()
            .filter(|f| matches!(f.cache_pressure,
                crate::correlation::attribution::CachePressure::High
                | crate::correlation::attribution::CachePressure::Moderate))
            .collect();

        if !pressure_fns.is_empty() {
            lines.push(Line::styled("  CACHE-BOUND FUNCTIONS (attributed)", header_style()));
            lines.push(Line::raw(""));

            for f in &pressure_fns {
                let pressure_str = match f.cache_pressure {
                    crate::correlation::attribution::CachePressure::High => "HIGH",
                    crate::correlation::attribution::CachePressure::Moderate => "MOD",
                    crate::correlation::attribution::CachePressure::Low => "OK",
                };
                let pressure_sty = match f.cache_pressure {
                    crate::correlation::attribution::CachePressure::High => bad_style(),
                    crate::correlation::attribution::CachePressure::Moderate => warn_style(),
                    crate::correlation::attribution::CachePressure::Low => good_style(),
                };

                let name = if f.name.len() > 30 {
                    format!("{}...", &f.name[..27])
                } else {
                    f.name.clone()
                };

                lines.push(Line::from(vec![
                    Span::raw(format!("  {:<30} {:>5.1}% CPU  ", name, f.cpu_percent)),
                    Span::styled(
                        format!("{} pressure", pressure_str),
                        pressure_sty,
                    ),
                    Span::raw(format!("  L3: {}  L1D: {}",
                        crate::display::format_number(f.est_l3_misses),
                        crate::display::format_number(f.est_l1d_misses))),
                ]));
            }

            lines.push(Line::styled(
                "    \u{2192} Disproportionate cache misses vs CPU share; optimize data access patterns",
                dim_style(),
            ));
            lines.push(Line::raw(""));
        }
    }

    // ---- eBPF Lock Contention ---------------------------------------------
    if let Some(ebpf) = data.snapshot.ebpf_snapshot.as_ref() {
        if !ebpf.lock_contentions.is_empty() {
            lines.push(Line::styled("  LOCK CONTENTION (eBPF futex)", header_style()));
            lines.push(Line::raw(""));

            lines.push(Line::raw(format!("  Total: {} lock waits, {:.1} ms blocked",
                crate::display::format_number(ebpf.total_lock_waits),
                ebpf.total_lock_wait_ns as f64 / 1e6)));
            lines.push(Line::raw(""));

            for (i, lock) in ebpf.lock_contentions.iter().take(10).enumerate() {
                let total_str = format_ns(lock.total_wait_ns);
                let max_str = format_ns(lock.max_wait_ns);
                let stack_short = truncate_stack(&lock.stack_folded, max_w.saturating_sub(10));

                lines.push(Line::from(vec![
                    Span::raw(format!("  #{:<2} ", i + 1)),
                    Span::styled("\u{26A1}", bottleneck_style(&crate::analysis::BottleneckType::LockContention)),
                    Span::raw(format!(" @{:#x} \u{00D7}{} total {} max {}",
                        lock.addr, lock.count, total_str, max_str)),
                ]));
                if !stack_short.is_empty() {
                    lines.push(Line::styled(
                        format!("      {}", stack_short),
                        dim_style()));
                }
            }
            lines.push(Line::raw(""));
        }
    }

    // ---- Page fault heuristic ---------------------------------------------
    if has_page_faults {
        if let Some(mem) = data.snapshot.memory_metrics.as_ref() {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled("\u{26A0}", warn_style()),
                Span::raw(format!(" High page fault rate ({}/s)",
                    mem.page_faults_per_sec)),
            ]));
            lines.push(Line::styled(
                "    \u{2192} Consider huge pages (THP or madvise MADV_HUGEPAGE)",
                dim_style(),
            ));
            lines.push(Line::raw(""));
        }
    }

    // ---- Empty state: all systems healthy ---------------------------------
    if !has_any_finding {
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled("\u{2713}", good_style()),
            Span::styled(
                " All systems healthy -- no bottlenecks, contention, or issues detected",
                good_style(),
            ),
        ]));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "  The profiled workload shows no significant performance problems.",
            dim_style(),
        ));
    }

    lines
}

/// Truncate a folded stack string to `max_len`, keeping the leaf (rightmost) frames.
fn truncate_stack(folded: &str, max_len: usize) -> String {
    if folded.len() <= max_len {
        return folded.to_string();
    }
    // Keep leaf frames (rightmost) since they are most informative
    let frames: Vec<&str> = folded.split(';').collect();
    let mut result = String::new();
    for frame in frames.iter().rev() {
        if result.is_empty() {
            result = (*frame).to_string();
        } else {
            let candidate = format!("{};{}", frame, result);
            if candidate.len() + 2 > max_len {
                // Adding this frame would exceed budget; prepend ellipsis
                return format!("\u{2026};{}", result);
            }
            result = candidate;
        }
    }
    result
}

/// Format nanoseconds as human-readable duration.
fn format_ns(ns: u64) -> String {
    if ns >= 1_000_000_000 {
        format!("{:.2}s", ns as f64 / 1e9)
    } else if ns >= 1_000_000 {
        format!("{:.1}ms", ns as f64 / 1e6)
    } else if ns >= 1_000 {
        format!("{:.0}\u{03BC}s", ns as f64 / 1e3)
    } else {
        format!("{}ns", ns)
    }
}

/// Format microseconds as human-readable duration.
fn format_us(us: u64) -> String {
    format_ns(us.saturating_mul(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrap_text_short() {
        let result = wrap_text("hello world", 80);
        assert_eq!(result, vec!["hello world"]);
    }

    #[test]
    fn test_wrap_text_long() {
        let result = wrap_text("this is a long message that needs wrapping at word boundaries", 30);
        assert_eq!(result.len(), 3);
        assert!(result[0].len() <= 30);
        assert!(result[1].len() <= 30);
    }

    #[test]
    fn test_wrap_text_no_spaces() {
        let result = wrap_text("abcdefghijklmnopqrstuvwxyz", 10);
        assert_eq!(result[0], "abcdefghij");
        assert_eq!(result[1], "klmnopqrst");
        assert_eq!(result[2], "uvwxyz");
    }

    #[test]
    fn test_truncate_stack_short() {
        assert_eq!(truncate_stack("a;b;c", 50), "a;b;c");
    }

    #[test]
    fn test_truncate_stack_long() {
        let long = "very_long_frame_name;another_long_frame;leaf_frame";
        let result = truncate_stack(long, 30);
        assert!(result.len() <= 32); // budget + ellipsis prefix
        assert!(result.starts_with('\u{2026}'));
        assert!(result.ends_with("leaf_frame"));
    }

    #[test]
    fn test_truncate_stack_empty() {
        assert_eq!(truncate_stack("", 50), "");
    }

    #[test]
    fn test_format_ns_ranges() {
        assert_eq!(format_ns(500), "500ns");
        assert_eq!(format_ns(5_000), "5\u{03BC}s");
        assert_eq!(format_ns(5_000_000), "5.0ms");
        assert_eq!(format_ns(5_000_000_000), "5.00s");
    }

    #[test]
    fn test_format_us() {
        assert_eq!(format_us(5_000), "5.0ms");
        assert_eq!(format_us(100), "100\u{03BC}s");
    }

    #[test]
    fn test_severity_ordering() {
        use crate::analysis::Severity;
        assert!(severity_ord(&Severity::Critical) > severity_ord(&Severity::Warning));
        assert!(severity_ord(&Severity::Warning) > severity_ord(&Severity::Info));
    }

    #[test]
    fn test_usable_width() {
        assert_eq!(usable_width(80), 76);
        assert_eq!(usable_width(10), 40); // minimum clamp
        assert_eq!(usable_width(44), 40);
    }
}

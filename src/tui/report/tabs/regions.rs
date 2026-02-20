//! Regions tab -- recursive region tree with PMU + sense deltas.
//!
//! Displays hierarchical region profiling data from `region!()` or `#[profile]`
//! instrumented code sections. Each region shows wall time, PMU counters
//! (cycles, instructions, IPC, cache misses, branch misses), and allocation
//! tracking. Children are sorted by wall time descending (hottest first).

use ratatui::text::Line;
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;
#[cfg(feature = "profiling")]
use ratatui::text::Span;
#[cfg(feature = "profiling")]
use crate::display::{format_bytes, format_number};

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(60);

    #[cfg(feature = "profiling")]
    {
        let tree = match data.region_tree.as_ref() {
            Some(t) if !t.children.is_empty() => t,
            _ => {
                lines.push(Line::styled("  No region profiling data available.", dim_style()));
                lines.push(Line::styled("  Use region!(\"name\", { ... }) or #[profile] to instrument code.", dim_style()));
                return lines;
            }
        };

        lines.push(Line::styled("  REGION PROFILING", header_style()));
        lines.push(Line::raw(""));

        // Column layout (all widths include content only, separated by single spaces):
        //   Region(36) Calls(6) Wall(8) Cycles(10) Instns(10) IPC(5) L1Dmiss(7) L3miss(6) BrMiss(6) Alloc(8)
        // Total content width = 36+1+6+1+8+1+10+1+10+1+5+1+7+1+6+1+6+1+8 = 111
        lines.push(Line::styled(
            format!("  {:<36} {:>6} {:>8} {:>10} {:>10} {:>5} {:>7} {:>6} {:>6} {:>8}",
                "Region", "Calls", "Wall", "Cycles", "Instns", "IPC", "L1Dmiss", "L3miss", "BrMiss", "Alloc"),
            value_style()));
        lines.push(Line::styled(
            format!("  {}", "\u{2500}".repeat(111)),
            dim_style()));

        // Sort children by wall_time_ns descending so hottest regions appear first
        let mut sorted = tree.children.clone();
        sorted.sort_by(|a, b| b.counters.wall_time_ns.cmp(&a.counters.wall_time_ns));

        build_tree_nodes(&mut lines, &sorted, "");
    }

    #[cfg(not(feature = "profiling"))]
    {
        let _ = data;
        lines.push(Line::styled("  Region profiling requires the 'profiling' feature.", dim_style()));
    }

    lines
}

/// Format nanoseconds into a human-readable wall time string.
/// Uses adaptive units: s, ms, us, ns depending on magnitude.
#[cfg(feature = "profiling")]
fn format_wall_ns(ns: u64) -> String {
    if ns >= 1_000_000_000 {
        format!("{:.2}s", ns as f64 / 1e9)
    } else if ns >= 1_000_000 {
        format!("{:.1}ms", ns as f64 / 1e6)
    } else if ns >= 1_000 {
        format!("{:.0}us", ns as f64 / 1e3)
    } else {
        format!("{}ns", ns)
    }
}

/// Truncate a string to `max_chars` on a char boundary, appending ".." if truncated.
/// Safe for multi-byte UTF-8 (tree drawing characters like `├`, `└`, `│`).
#[cfg(feature = "profiling")]
fn truncate_chars(s: &str, max_chars: usize) -> String {
    let char_count = s.chars().count();
    if char_count <= max_chars {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max_chars.saturating_sub(2)).collect();
        format!("{}..", truncated)
    }
}

/// Format allocation info: count + bytes, or dash if none.
#[cfg(feature = "profiling")]
fn format_alloc(count: u64, bytes: u64) -> String {
    if count == 0 {
        "\u{2013}".to_string() // en-dash
    } else if bytes > 0 {
        format!("{}({})", count, format_bytes(bytes))
    } else {
        format!("{}", count)
    }
}

#[cfg(feature = "profiling")]
fn build_tree_nodes(lines: &mut Vec<Line<'static>>, children: &[crate::regions::RegionNode], prefix: &str) {
    for (i, node) in children.iter().enumerate() {
        let is_last = i == children.len() - 1;
        let connector = if is_last { "\u{2514}\u{2500}\u{2500} " } else { "\u{251c}\u{2500}\u{2500} " };
        let child_prefix = if is_last { "    " } else { "\u{2502}   " };

        let name_with_tree = format!("{}{}{}", prefix, connector, node.name);
        let ipc = node.counters.ipc();

        // Build call count suffix
        let call_str = if node.call_count > 1 {
            format!("[x{}]", node.call_count)
        } else {
            String::new()
        };

        // Build display name: tree prefix + name + optional call count, truncated to 36 chars
        let max_name = 36usize;
        let display_name = if call_str.is_empty() {
            truncate_chars(&name_with_tree, max_name)
        } else {
            let combined = format!("{} {}", name_with_tree, call_str);
            truncate_chars(&combined, max_name)
        };

        // Wall time formatted with adaptive units
        let wall_str = format_wall_ns(node.counters.wall_time_ns);

        // Allocation: show count with bytes if available
        let alloc_str = format_alloc(node.counters.alloc_count, node.counters.alloc_bytes);

        // IPC styled span -- right-padded to exactly 5 chars for column alignment.
        // Division by zero is already handled by RegionCounters::ipc() returning 0.0.
        let ipc_span = if ipc > 0.0 {
            Span::styled(format!("{:>5.2}", ipc), ipc_style(ipc))
        } else {
            Span::styled("   --", dim_style())
        };

        // Assemble the row from three spans: pre-IPC, IPC (colored), post-IPC.
        // Pre-IPC: Region(36) Calls(6) Wall(8) Cycles(10) Instns(10) + trailing space
        // IPC: exactly 5 chars
        // Post-IPC: L1Dmiss(7) L3miss(6) BrMiss(6) Alloc(8)
        lines.push(Line::from(vec![
            Span::raw(format!("  {:<36} {:>6} {:>8} {:>10} {:>10} ",
                display_name,
                format_number(node.call_count),
                wall_str,
                format_number(node.counters.cycles),
                format_number(node.counters.instructions))),
            ipc_span,
            Span::raw(format!(" {:>7} {:>6} {:>6} {:>8}",
                format_number(node.counters.l1d_misses),
                format_number(node.counters.llc_misses),
                format_number(node.counters.branch_misses),
                alloc_str)),
        ]));

        // Sense deltas sub-line (BPF kernel event counters)
        if !node.counters.senses.is_empty() {
            let s = &node.counters.senses;
            let mut parts = Vec::new();
            if s.page_faults_minor > 0 { parts.push(format!("{}pgflt", s.page_faults_minor)); }
            if s.page_faults_major > 0 { parts.push(format!("{}majflt", s.page_faults_major)); }
            let ctx = s.ctx_voluntary + s.ctx_involuntary;
            if ctx > 0 { parts.push(format!("{}ctxsw", ctx)); }
            if s.futex_wait_ns > 0 {
                if s.futex_wait_ns > 1_000_000 {
                    parts.push(format!("{:.1}ms futex", s.futex_wait_ns as f64 / 1e6));
                } else if s.futex_wait_ns > 1_000 {
                    parts.push(format!("{:.0}us futex", s.futex_wait_ns as f64 / 1e3));
                } else {
                    parts.push(format!("{}ns futex", s.futex_wait_ns));
                }
            }
            let io = s.io_read_bytes + s.io_write_bytes;
            if io > 0 {
                if io > 1_048_576 {
                    parts.push(format!("{:.1}MiB io", io as f64 / 1_048_576.0));
                } else if io > 1024 {
                    parts.push(format!("{:.1}KiB io", io as f64 / 1024.0));
                } else {
                    parts.push(format!("{}B io", io));
                }
            }
            if s.disk_io_latency_ns > 0 {
                if s.disk_io_latency_ns > 1_000_000 {
                    parts.push(format!("{:.1}ms disk", s.disk_io_latency_ns as f64 / 1e6));
                } else {
                    parts.push(format!("{:.0}us disk", s.disk_io_latency_ns as f64 / 1e3));
                }
            }
            if !parts.is_empty() {
                let sense_prefix = format!("{}{}", prefix, child_prefix);
                lines.push(Line::styled(
                    format!("  {}\u{21b3} {}", sense_prefix, parts.join("  ")),
                    dim_style()));
            }
        }

        // Recurse into children, sorted by wall_time_ns descending (hottest first)
        if !node.children.is_empty() {
            let new_prefix = format!("{}{}", prefix, child_prefix);
            let mut sorted = node.children.clone();
            sorted.sort_by(|a, b| b.counters.wall_time_ns.cmp(&a.counters.wall_time_ns));
            build_tree_nodes(lines, &sorted, &new_prefix);
        }
    }
}

#[cfg(test)]
#[cfg(feature = "profiling")]
mod tests {
    use super::*;

    #[test]
    fn test_format_wall_ns_units() {
        assert_eq!(format_wall_ns(500), "500ns");
        assert_eq!(format_wall_ns(1_500), "2us");
        assert_eq!(format_wall_ns(1_500_000), "1.5ms");
        assert_eq!(format_wall_ns(1_500_000_000), "1.50s");
        assert_eq!(format_wall_ns(0), "0ns");
    }

    #[test]
    fn test_truncate_chars_ascii() {
        assert_eq!(truncate_chars("short", 10), "short");
        assert_eq!(truncate_chars("exactly_ten", 11), "exactly_ten");
        assert_eq!(truncate_chars("this is way too long for the column", 10), "this is ..");
    }

    #[test]
    fn test_truncate_chars_utf8_tree_prefix() {
        // Tree prefix contains multi-byte chars: "├── ", "└── ", "│   "
        let name = "\u{251c}\u{2500}\u{2500} some_region_name";
        // 20 chars fits exactly, no truncation
        assert_eq!(truncate_chars(name, 20), name);
        // Truncate to 15 chars: take 13 + ".."
        assert_eq!(truncate_chars(name, 15), "\u{251c}\u{2500}\u{2500} some_regi..");
        // Should not panic on multi-byte boundaries
        assert_eq!(truncate_chars("\u{251c}\u{2500}\u{2500} x", 4), "\u{251c}\u{2500}..");
        assert_eq!(truncate_chars("\u{251c}\u{2500}\u{2500} x", 5), "\u{251c}\u{2500}\u{2500} x");
    }

    #[test]
    fn test_format_alloc_zero() {
        assert_eq!(format_alloc(0, 0), "\u{2013}");
    }

    #[test]
    fn test_format_alloc_count_only() {
        assert_eq!(format_alloc(42, 0), "42");
    }

    #[test]
    fn test_format_alloc_with_bytes() {
        let result = format_alloc(10, 1024);
        assert!(result.starts_with("10("), "expected '10(...)', got '{}'", result);
        assert!(result.contains("KB") || result.contains("B"), "expected bytes suffix in '{}'", result);
    }

    #[test]
    fn test_ipc_column_width() {
        // IPC span must always be exactly 5 chars for column alignment
        let ipc_high = format!("{:>5.2}", 3.45);
        assert_eq!(ipc_high.len(), 5, "IPC '{}' should be 5 chars", ipc_high);
        let ipc_low = format!("{:>5.2}", 0.12);
        assert_eq!(ipc_low.len(), 5, "IPC '{}' should be 5 chars", ipc_low);
        let ipc_zero = "   --";
        assert_eq!(ipc_zero.len(), 5);
    }

    #[test]
    fn test_separator_width_matches_header() {
        // Compute expected header width from format string
        // {:<36} + ' ' + {:>6} + ' ' + {:>8} + ' ' + {:>10} + ' ' + {:>10} + ' ' + {:>5} + ' ' + {:>7} + ' ' + {:>6} + ' ' + {:>6} + ' ' + {:>8}
        // = 36 + 1 + 6 + 1 + 8 + 1 + 10 + 1 + 10 + 1 + 5 + 1 + 7 + 1 + 6 + 1 + 6 + 1 + 8 = 111
        let header = format!("{:<36} {:>6} {:>8} {:>10} {:>10} {:>5} {:>7} {:>6} {:>6} {:>8}",
            "Region", "Calls", "Wall", "Cycles", "Instns", "IPC", "L1Dmiss", "L3miss", "BrMiss", "Alloc");
        assert_eq!(header.len(), 111, "header width should be 111, got {}", header.len());
    }

    #[test]
    fn test_format_alloc_large_bytes() {
        let result = format_alloc(5, 1_048_576);
        assert!(result.contains("MB") || result.contains("1.0"), "expected MB in '{}'", result);
    }
}

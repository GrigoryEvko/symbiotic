//! Regions tab — recursive region tree with PMU + sense deltas.
//!
//! Translates the existing `print_tree_node()` println logic into
//! `Vec<Line<'static>>` for the scrollable viewer.

use ratatui::text::Line;
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;
#[cfg(feature = "profiling")]
use ratatui::text::Span;
#[cfg(feature = "profiling")]
use crate::display::format_number;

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

        // Table header
        lines.push(Line::styled(
            format!("  {:<36} {:>6} {:>10} {:>10} {:>5} {:>7} {:>6} {:>6} {:>5}",
                "Region", "Calls", "Cycles", "Instns", "IPC", "L1Dmiss", "L3miss", "BrMiss", "Alloc"),
            value_style()));
        lines.push(Line::styled(
            format!("  {}", "─".repeat(97)),
            dim_style()));

        build_tree_nodes(&mut lines, &tree.children, "");
    }

    #[cfg(not(feature = "profiling"))]
    {
        let _ = data;
        lines.push(Line::styled("  Region profiling requires the 'profiling' feature.", dim_style()));
    }

    lines
}

#[cfg(feature = "profiling")]
fn build_tree_nodes(lines: &mut Vec<Line<'static>>, children: &[crate::regions::RegionNode], prefix: &str) {
    for (i, node) in children.iter().enumerate() {
        let is_last = i == children.len() - 1;
        let connector = if is_last { "└── " } else { "├── " };
        let child_prefix = if is_last { "    " } else { "│   " };

        let name_str = format!("{}{}{}", prefix, connector, node.name);
        let ipc = node.counters.ipc();

        let call_str = if node.call_count > 1 {
            format!("[x{}]", node.call_count)
        } else {
            String::new()
        };

        // Truncate name to fit
        let max_name = 36;
        let display_name = if name_str.len() + call_str.len() + 1 > max_name {
            let trunc = max_name.saturating_sub(call_str.len() + 3);
            format!("{}.{}", &name_str[..trunc.min(name_str.len())], call_str)
        } else if call_str.is_empty() {
            name_str.clone()
        } else {
            format!("{} {}", name_str, call_str)
        };

        let alloc_str = if node.counters.alloc_count > 0 {
            format!("{}", node.counters.alloc_count)
        } else {
            "–".to_string()
        };

        // IPC gets its own styled span
        let ipc_span = if ipc > 0.0 {
            Span::styled(format!("{:.2}", ipc), ipc_style(ipc))
        } else {
            Span::styled("--", dim_style())
        };

        lines.push(Line::from(vec![
            Span::raw(format!("  {:<36} {:>6} {:>10} {:>10} ",
                display_name,
                format_number(node.call_count),
                format_number(node.counters.cycles),
                format_number(node.counters.instructions))),
            ipc_span,
            Span::raw(format!(" {:>7} {:>6} {:>6} {:>5}",
                format_number(node.counters.l1d_misses),
                format_number(node.counters.llc_misses),
                format_number(node.counters.branch_misses),
                alloc_str)),
        ]));

        // Sense deltas sub-line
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
                    parts.push(format!("{:.0}μs futex", s.futex_wait_ns as f64 / 1e3));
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
                    parts.push(format!("{:.0}μs disk", s.disk_io_latency_ns as f64 / 1e3));
                }
            }
            if !parts.is_empty() {
                let sense_prefix = format!("{}{}", prefix, child_prefix);
                lines.push(Line::styled(
                    format!("  {}↳ {}", sense_prefix, parts.join("  ")),
                    dim_style()));
            }
        }

        // Recurse into children
        if !node.children.is_empty() {
            let new_prefix = format!("{}{}", prefix, child_prefix);
            build_tree_nodes(lines, &node.children, &new_prefix);
        }
    }
}

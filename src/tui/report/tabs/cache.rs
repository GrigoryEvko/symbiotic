//! Cache tab — L1D/L3/DTLB miss rates, memory bandwidth, load latency histogram.

use ratatui::text::{Line, Span};
use crate::display::format_number;
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(40);

    // ── Cache Hierarchy (PMU) ────────────────────────────────────────
    if let Some(cache) = data.snapshot.cache_metrics.as_ref() {
        lines.push(Line::styled("  CACHE HIERARCHY (PMU)", header_style()));
        lines.push(Line::raw(""));

        let l1d_ind = if cache.l1d_miss_rate < 1.0 { ("✓", good_style()) } else { ("⚠", warn_style()) };
        lines.push(Line::from(vec![
            Span::raw(format!("  L1D: {} refs / {} misses ({:.2}% miss) ",
                format_number(cache.l1d_refs), format_number(cache.l1d_misses), cache.l1d_miss_rate)),
            Span::styled(l1d_ind.0, l1d_ind.1),
        ]));

        if cache.l2_refs > 0 {
            lines.push(Line::raw(format!("  L2:  {} refs / {} misses ({:.2}% miss)",
                format_number(cache.l2_refs), format_number(cache.l2_misses), cache.l2_miss_rate)));
        }

        let l3_ind = if cache.l3_miss_rate < 5.0 { ("✓", good_style()) } else { ("✗", bad_style()) };
        lines.push(Line::from(vec![
            Span::raw(format!("  L3:  {} refs / {} misses ({:.2}% miss) ",
                format_number(cache.l3_refs), format_number(cache.l3_misses), cache.l3_miss_rate)),
            Span::styled(l3_ind.0, l3_ind.1),
        ]));

        if cache.dtlb_refs > 0 {
            lines.push(Line::raw(format!("  DTLB: {} refs / {} misses ({:.4}% miss)",
                format_number(cache.dtlb_refs), format_number(cache.dtlb_misses), cache.dtlb_miss_rate)));
        }
        lines.push(Line::raw(""));
    }

    // ── Memory Bandwidth ─────────────────────────────────────────────
    if let Some(bw) = data.snapshot.bandwidth_metrics.as_ref() {
        let total_bw = bw.read_gb_per_sec + bw.write_gb_per_sec;
        if total_bw > 0.0 {
            lines.push(Line::styled("  MEMORY BANDWIDTH", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!("  Read: {:.1} GB/s   Write: {:.1} GB/s   Total: {:.1} GB/s",
                bw.read_gb_per_sec, bw.write_gb_per_sec, total_bw)));
            lines.push(Line::raw(""));
        }
    }

    // ── Memory Load Latency (IBS/PEBS) ───────────────────────────────
    if let Some(ml) = data.snapshot.mem_latency_metrics.as_ref() {
        if ml.total_samples > 0 {
            lines.push(Line::styled("  MEMORY LOAD LATENCY (IBS/PEBS)", header_style()));
            lines.push(Line::raw(""));

            lines.push(Line::raw(format!(
                "  Avg: {:.0} cyc   P50: {} cyc   P99: {} cyc   Max: {} cyc   Samples: {}",
                ml.avg_latency_cycles,
                format_number(ml.p50_latency_cycles),
                format_number(ml.p99_latency_cycles),
                format_number(ml.max_latency_cycles),
                format_number(ml.total_samples))));

            let total_src = ml.loads_from_l1 + ml.loads_from_l2 + ml.loads_from_l3
                + ml.loads_from_dram + ml.loads_from_other;
            if total_src > 0 {
                let pct = |v: u64| v as f64 / total_src as f64 * 100.0;
                lines.push(Line::raw(format!(
                    "  Data source: L1 {:.0}%  L2 {:.0}%  L3 {:.0}%  DRAM {:.0}%  Other {:.0}%",
                    pct(ml.loads_from_l1), pct(ml.loads_from_l2),
                    pct(ml.loads_from_l3), pct(ml.loads_from_dram),
                    pct(ml.loads_from_other))));
            }

            // Histogram: [0-10), [10-50), [50-200), [200-500), [500+)
            let hist_labels = ["<10", "10-50", "50-200", "200-500", "500+"];
            let hist_total: u64 = ml.histogram.iter().sum();
            if hist_total > 0 {
                let parts: Vec<String> = hist_labels.iter().enumerate()
                    .map(|(i, label)| {
                        let pct = ml.histogram[i] as f64 / hist_total as f64 * 100.0;
                        format!("{}: {:.0}%", label, pct)
                    })
                    .collect();
                lines.push(Line::raw(format!("  Histogram: {}", parts.join("  "))));
            }
            lines.push(Line::raw(""));
        }
    }

    if lines.is_empty() {
        lines.push(Line::styled("  No cache hierarchy data available.", dim_style()));
    }

    lines
}

//! Cache tab — full cache hierarchy, TLB, bandwidth, NUMA, load latency,
//! per-region cache breakdown, and actionable guidance.

use ratatui::text::{Line, Span};
use crate::display::format_number;
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

/// Three-tier color indicator for cache miss rates.
///
/// Thresholds are per-level: L1D and L2 are latency-sensitive so even 1-5%
/// is concerning. L3 and TLB have different acceptable ranges tuned here.
fn miss_rate_indicator(rate: f64, green_max: f64, yellow_max: f64) -> (&'static str, ratatui::style::Style) {
    if rate < green_max {
        ("OK", good_style())
    } else if rate < yellow_max {
        ("!!", warn_style())
    } else {
        ("XX", bad_style())
    }
}

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(80);

    // ── Cache Hierarchy (PMU) ────────────────────────────────────────
    if let Some(cache) = data.snapshot.cache_metrics.as_ref() {
        lines.push(Line::styled("  CACHE HIERARCHY (PMU)", header_style()));
        lines.push(Line::styled(
            "  Miss rate = misses / refs. Lower is better.",
            dim_style(),
        ));
        lines.push(Line::raw(""));

        // -- L1 Data cache --
        let l1d_ind = miss_rate_indicator(cache.l1d_miss_rate, 1.0, 5.0);
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  L1D:  {} refs / {} misses ({:.2}% miss) ",
                format_number(cache.l1d_refs),
                format_number(cache.l1d_misses),
                cache.l1d_miss_rate,
            )),
            Span::styled(l1d_ind.0, l1d_ind.1),
        ]));

        // -- L1 Instruction cache --
        if cache.l1i_refs > 0 {
            let l1i_ind = miss_rate_indicator(cache.l1i_miss_rate, 0.5, 2.0);
            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  L1I:  {} refs / {} misses ({:.2}% miss) ",
                    format_number(cache.l1i_refs),
                    format_number(cache.l1i_misses),
                    cache.l1i_miss_rate,
                )),
                Span::styled(l1i_ind.0, l1i_ind.1),
            ]));
        }

        // -- L2 cache --
        if cache.l2_refs > 0 {
            let l2_ind = miss_rate_indicator(cache.l2_miss_rate, 2.0, 10.0);
            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  L2:   {} refs / {} misses ({:.2}% miss) ",
                    format_number(cache.l2_refs),
                    format_number(cache.l2_misses),
                    cache.l2_miss_rate,
                )),
                Span::styled(l2_ind.0, l2_ind.1),
            ]));
        }

        // -- L3 (LLC) cache --
        let l3_ind = miss_rate_indicator(cache.l3_miss_rate, 1.0, 5.0);
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  L3:   {} refs / {} misses ({:.2}% miss) ",
                format_number(cache.l3_refs),
                format_number(cache.l3_misses),
                cache.l3_miss_rate,
            )),
            Span::styled(l3_ind.0, l3_ind.1),
        ]));
        lines.push(Line::raw(""));

        // -- TLB section --
        if cache.dtlb_refs > 0 || cache.itlb_refs > 0 {
            lines.push(Line::styled(
                "  TRANSLATION LOOKASIDE BUFFER (TLB)",
                header_style(),
            ));
            lines.push(Line::styled(
                "  TLB translates virtual to physical addresses. Misses trigger page-table walks.",
                dim_style(),
            ));
            lines.push(Line::raw(""));

            if cache.dtlb_refs > 0 {
                // DTLB rates are typically very small; use .4f for precision
                let dtlb_ind = miss_rate_indicator(cache.dtlb_miss_rate, 0.1, 1.0);
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "  DTLB: {} refs / {} misses ({:.4}% miss) ",
                        format_number(cache.dtlb_refs),
                        format_number(cache.dtlb_misses),
                        cache.dtlb_miss_rate,
                    )),
                    Span::styled(dtlb_ind.0, dtlb_ind.1),
                ]));
            }

            if cache.itlb_refs > 0 {
                let itlb_ind = miss_rate_indicator(cache.itlb_miss_rate, 0.1, 1.0);
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "  ITLB: {} refs / {} misses ({:.4}% miss) ",
                        format_number(cache.itlb_refs),
                        format_number(cache.itlb_misses),
                        cache.itlb_miss_rate,
                    )),
                    Span::styled(itlb_ind.0, itlb_ind.1),
                ]));
            }
            lines.push(Line::raw(""));
        }

        // -- Prefetch accuracy / coverage --
        if cache.prefetch_accuracy > 0.0 || cache.prefetch_coverage > 0.0 {
            lines.push(Line::styled("  HW PREFETCH", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Accuracy: {:.1}%   Coverage: {:.1}%",
                cache.prefetch_accuracy, cache.prefetch_coverage,
            )));
            lines.push(Line::raw(""));
        }

        // -- Actionable guidance when miss rates are concerning --
        let mut tips: Vec<&str> = Vec::new();
        if cache.l1d_miss_rate >= 5.0 {
            tips.push("L1D miss rate is high. Check data layout, struct packing, and hot-loop working set size.");
        }
        if cache.l3_miss_rate >= 5.0 {
            tips.push("L3 (LLC) miss rate is high. Data is streaming from DRAM. Consider prefetching or reducing working set.");
        }
        if cache.dtlb_refs > 0 && cache.dtlb_miss_rate >= 1.0 {
            tips.push("DTLB miss rate is elevated. Consider huge pages (madvise MADV_HUGEPAGE) to reduce page-table walks.");
        }
        if !tips.is_empty() {
            lines.push(Line::styled("  RECOMMENDATIONS", header_style()));
            lines.push(Line::raw(""));
            for tip in tips {
                lines.push(Line::styled(format!("  > {}", tip), warn_style()));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Memory Bandwidth ─────────────────────────────────────────────
    if let Some(bw) = data.snapshot.bandwidth_metrics.as_ref() {
        let total_bw = bw.read_gb_per_sec + bw.write_gb_per_sec;
        if total_bw > 0.0 {
            lines.push(Line::styled("  MEMORY BANDWIDTH", header_style()));
            lines.push(Line::styled(
                "  Measured via AMD DF / Intel IMC uncore counters or vmstat fallback.",
                dim_style(),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Read: {:.1} GB/s   Write: {:.1} GB/s   Total: {:.1} GB/s",
                bw.read_gb_per_sec, bw.write_gb_per_sec, total_bw,
            )));
            if bw.peak_bandwidth_gb_per_sec > 0.0 {
                let utilization = total_bw / bw.peak_bandwidth_gb_per_sec * 100.0;
                let bw_ind = if utilization < 50.0 {
                    ("OK", good_style())
                } else if utilization < 80.0 {
                    ("!!", warn_style())
                } else {
                    ("SATURATED", bad_style())
                };
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "  Peak: {:.1} GB/s   Utilization: {:.1}% ",
                        bw.peak_bandwidth_gb_per_sec, utilization,
                    )),
                    Span::styled(bw_ind.0, bw_ind.1),
                ]));
            }

            // NUMA locality
            if bw.numa_local_percent > 0.0 {
                let numa_ind = if bw.numa_local_percent >= 95.0 {
                    ("OK", good_style())
                } else if bw.numa_local_percent >= 80.0 {
                    ("!!", warn_style())
                } else {
                    ("XX", bad_style())
                };
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "  NUMA local: {:.1}%   Remote: {:.1} MB/s ",
                        bw.numa_local_percent, bw.numa_remote_mb_per_sec,
                    )),
                    Span::styled(numa_ind.0, numa_ind.1),
                ]));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Memory Load Latency (IBS/PEBS) ───────────────────────────────
    if let Some(ml) = data.snapshot.mem_latency_metrics.as_ref() {
        if ml.total_samples > 0 {
            lines.push(Line::styled("  MEMORY LOAD LATENCY (IBS/PEBS)", header_style()));
            lines.push(Line::styled(
                "  Hardware-sampled load latency showing where data was served from.",
                dim_style(),
            ));
            lines.push(Line::raw(""));

            let avg_ind = if ml.avg_latency_cycles < 20.0 {
                ("L1-speed", good_style())
            } else if ml.avg_latency_cycles < 100.0 {
                ("L2/L3", warn_style())
            } else {
                ("DRAM-bound", bad_style())
            };
            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  Avg: {:.0} cyc   P50: {} cyc   P99: {} cyc   Max: {} cyc ",
                    ml.avg_latency_cycles,
                    format_number(ml.p50_latency_cycles),
                    format_number(ml.p99_latency_cycles),
                    format_number(ml.max_latency_cycles),
                )),
                Span::styled(avg_ind.0, avg_ind.1),
            ]));
            lines.push(Line::raw(format!(
                "  Samples: {}",
                format_number(ml.total_samples),
            )));

            let total_src = ml.loads_from_l1 + ml.loads_from_l2 + ml.loads_from_l3
                + ml.loads_from_dram + ml.loads_from_other;
            if total_src > 0 {
                let pct = |v: u64| v as f64 / total_src as f64 * 100.0;
                lines.push(Line::raw(format!(
                    "  Data source: L1 {:.1}%  L2 {:.1}%  L3 {:.1}%  DRAM {:.1}%  Other {:.1}%",
                    pct(ml.loads_from_l1),
                    pct(ml.loads_from_l2),
                    pct(ml.loads_from_l3),
                    pct(ml.loads_from_dram),
                    pct(ml.loads_from_other),
                )));
            }

            // Histogram: [0-10), [10-50), [50-200), [200-500), [500+)
            let hist_labels = ["<10", "10-50", "50-200", "200-500", "500+"];
            let hist_total: u64 = ml.histogram.iter().sum();
            if hist_total > 0 {
                let parts: Vec<String> = hist_labels
                    .iter()
                    .enumerate()
                    .map(|(i, label)| {
                        let pct = ml.histogram[i] as f64 / hist_total as f64 * 100.0;
                        format!("{}: {:.0}%", label, pct)
                    })
                    .collect();
                lines.push(Line::raw(format!(
                    "  Latency histogram (cycles): {}",
                    parts.join("  "),
                )));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Per-Region Cache Breakdown ───────────────────────────────────
    #[cfg(feature = "profiling")]
    {
        if let Some(tree) = data.region_tree.as_ref() {
            let mut rows: Vec<(String, u64, u64, u64, u64)> = Vec::new();
            collect_region_cache_rows(&tree.children, "", &mut rows);

            // Only show regions that actually have cache data
            rows.retain(|r| r.1 > 0 || r.2 > 0);

            if !rows.is_empty() {
                // Sort by L1D misses descending (hottest first)
                rows.sort_by(|a, b| b.2.cmp(&a.2));

                lines.push(Line::styled("  PER-REGION CACHE MISSES", header_style()));
                lines.push(Line::styled(
                    "  Regions with the most L1D and LLC misses (top contributors).",
                    dim_style(),
                ));
                lines.push(Line::raw(""));
                lines.push(Line::styled(
                    format!(
                        "  {:<36} {:>10} {:>10} {:>10} {:>10}",
                        "Region", "Cycles", "L1D Miss", "LLC Miss", "Br Miss",
                    ),
                    value_style(),
                ));
                lines.push(Line::styled(format!("  {}", "\u{2500}".repeat(78)), dim_style()));

                for (name, cycles, l1d, llc, br) in rows.iter().take(12) {
                    lines.push(Line::raw(format!(
                        "  {:<36} {:>10} {:>10} {:>10} {:>10}",
                        if name.len() > 36 {
                            format!("{}...", &name[..33])
                        } else {
                            name.clone()
                        },
                        format_number(*cycles),
                        format_number(*l1d),
                        format_number(*llc),
                        format_number(*br),
                    )));
                }
                lines.push(Line::raw(""));
            }
        }
    }

    if lines.is_empty() {
        lines.push(Line::styled(
            "  No cache hierarchy data available.",
            dim_style(),
        ));
        lines.push(Line::styled(
            "  Enable the 'pmu' feature and run as root (or set perf_event_paranoid=-1).",
            dim_style(),
        ));
    }

    lines
}

/// Recursively collect region cache data into flat rows for display.
#[cfg(feature = "profiling")]
fn collect_region_cache_rows(
    children: &[crate::regions::RegionNode],
    prefix: &str,
    rows: &mut Vec<(String, u64, u64, u64, u64)>,
) {
    for node in children {
        let name = if prefix.is_empty() {
            node.name.clone()
        } else {
            format!("{}/{}", prefix, node.name)
        };
        rows.push((
            name.clone(),
            node.counters.cycles,
            node.counters.l1d_misses,
            node.counters.llc_misses,
            node.counters.branch_misses,
        ));
        collect_region_cache_rows(&node.children, &name, rows);
    }
}

//! Overview tab -- instant health check of the application's performance.
//!
//! Merges: CPU utilization, memory, process-wide PMU, cache hierarchy,
//! threads, energy, bandwidth, allocator, eBPF kernel metrics, line profiler
//! summary, top insights, and utilization timeline into a single scrollable view.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use crate::display::{format_bytes, format_number, format_duration};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

/// Format nanoseconds as human-readable duration.
fn format_ns(ns: u64) -> String {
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

pub fn build(data: &ReportData, width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(120);

    // ── Header summary ───────────────────────────────────────────────
    lines.push(Line::from(vec![
        Span::styled("  Duration: ", label_style()),
        Span::styled(
            format_duration(data.duration),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        ),
    ]));
    lines.push(Line::raw(""));

    // ── CPU Utilization ──────────────────────────────────────────────
    if let Some(cpu) = data.snapshot.cpu_metrics.as_ref() {
        lines.push(Line::styled("  CPU UTILIZATION", header_style()));
        lines.push(Line::raw(""));

        let (total_cores, user_pct, sys_pct) =
            if let Some(ps) = data.snapshot.process_snapshot.as_ref() {
                if ps.cores_utilized > 0.001 {
                    (ps.cores_utilized, ps.user_percent * 100.0, ps.system_percent * 100.0)
                } else {
                    (cpu.total_usage_percent / 100.0, cpu.user_percent, cpu.system_percent)
                }
            } else {
                (cpu.total_usage_percent / 100.0, cpu.user_percent, cpu.system_percent)
            };

        let num_logical = cpu.per_core_usage.len().max(1);
        let (indicator, ind_style) = cores_indicator(total_cores);
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(format!("{:.2}", total_cores), value_style()),
            Span::raw(format!(" / {} cores ", num_logical)),
            Span::styled(indicator, ind_style),
            Span::raw(format!(
                "   Freq: {:.1}/{:.1} GHz   Throttle: {:.0}%",
                cpu.frequency_ghz, cpu.max_frequency_ghz, cpu.throttle_percent,
            )),
        ]));

        // Per-core bars (only if polling captured real data)
        let has_real = cpu.per_core_usage.iter().any(|u| *u > 1.0);
        if has_real && !cpu.per_core_usage.is_empty() {
            lines.push(Line::raw(""));
            for (chunk_idx, chunk) in cpu.per_core_usage.chunks(2).enumerate() {
                let mut spans = vec![Span::raw("  ")];
                for (i, &usage) in chunk.iter().enumerate() {
                    let core_id = chunk_idx * 2 + i;
                    let bar = pct_bar(usage, 16);
                    spans.push(Span::styled(bar, pct_bar_style(usage)));
                    spans.push(Span::raw(format!(" C{:02}:{:>3.0}%  ", core_id, usage)));
                }
                lines.push(Line::from(spans));
            }
        }

        lines.push(Line::from(vec![Span::raw(format!(
            "  User: {:>5.1}%  System: {:>5.1}%  IOWait: {:.1}%  Steal: {:.1}%",
            user_pct, sys_pct, cpu.iowait_percent, cpu.steal_percent,
        ))]));
        lines.push(Line::raw(""));
    }

    // ── Memory ───────────────────────────────────────────────────────
    if let Some(mem) = data.snapshot.memory_metrics.as_ref() {
        lines.push(Line::styled("  MEMORY", header_style()));
        lines.push(Line::raw(""));

        let total_memory = crate::collectors::memory::total_memory_bytes();
        let rss_percent = if total_memory > 0 {
            (mem.rss_bytes as f64 / total_memory as f64) * 100.0
        } else {
            0.0
        };

        lines.push(Line::raw(format!(
            "  RSS:      {:>6} / {} ({:.1}%)   Virtual: {:>6}",
            format_bytes(mem.rss_bytes),
            format_bytes(total_memory),
            rss_percent,
            format_bytes(mem.virtual_bytes),
        )));
        lines.push(Line::raw(format!(
            "  Peak RSS: {:>6}                     Shared:  {:>6}",
            format_bytes(mem.peak_rss_bytes),
            format_bytes(mem.shared_bytes),
        )));
        lines.push(Line::raw(format!(
            "  Heap:     {:>6}   Stack: {:>6}     Dirty:   {:>6}",
            format_bytes(mem.heap_bytes),
            format_bytes(mem.stack_bytes),
            format_bytes(mem.dirty_bytes),
        )));

        // Page fault indicator
        let pf_style = if mem.page_faults_per_sec > 1000 { warn_style() } else { dim_style() };
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  Page Faults: {} minor/s   {} major/s     Swap: {}",
                format_number(mem.page_faults_per_sec),
                format_number(mem.major_faults_per_sec),
                format_bytes(mem.swap_bytes),
            )),
            if mem.page_faults_per_sec > 1000 {
                Span::styled("  HIGH", pf_style)
            } else {
                Span::raw("")
            },
        ]));
        lines.push(Line::raw(""));
    }

    // ── Process-wide PMU ─────────────────────────────────────────────
    if let Some(ps) = data.snapshot.process_snapshot.as_ref() {
        if ps.process_ipc.is_some() || ps.total_cycles.is_some() {
            lines.push(Line::styled(
                "  PROCESS-WIDE PMU (all threads, inherit mode)",
                header_style(),
            ));
            lines.push(Line::raw(""));

            if let Some(ipc) = ps.process_ipc {
                let cycles_str = ps
                    .total_cycles
                    .map_or(String::new(), |c| format!("  Cycles: {}", format_number(c)));
                let instr_str = ps
                    .total_instructions
                    .map_or(String::new(), |i| format!("  Instr: {}", format_number(i)));
                lines.push(Line::from(vec![
                    Span::raw("  IPC: "),
                    Span::styled(format!("{:.2}", ipc), ipc_style(ipc)),
                    Span::raw(format!("{}{}", cycles_str, instr_str)),
                ]));
            }

            if let Some(bmr) = ps.branch_miss_rate {
                let bmr_pct = bmr * 100.0;
                let (ind, sty) = if bmr_pct < 1.0 {
                    ("GOOD", good_style())
                } else if bmr_pct < 5.0 {
                    ("OK", warn_style())
                } else {
                    ("HIGH", bad_style())
                };
                lines.push(Line::from(vec![
                    Span::raw(format!("  Branch miss rate: {:.3}% ", bmr_pct)),
                    Span::styled(ind, sty),
                    ps.total_branches.map_or(Span::raw(""), |b| {
                        Span::raw(format!(
                            "  ({} branches, {} misses)",
                            format_number(b),
                            ps.total_branch_misses
                                .map_or("--".to_string(), |m| format_number(m)),
                        ))
                    }),
                ]));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Pipeline (sampled PMU) ───────────────────────────────────────
    if let Some(perf) = data.snapshot.pipeline_metrics.as_ref() {
        // Only show if process-wide IPC is not available (avoid duplicate)
        let process_ipc_shown = data
            .snapshot
            .process_snapshot
            .as_ref()
            .and_then(|ps| ps.process_ipc)
            .is_some();

        if !process_ipc_shown && perf.cycles > 0 {
            lines.push(Line::styled("  PIPELINE (sampled PMU)", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::from(vec![
                Span::raw("  IPC: "),
                Span::styled(format!("{:.2}", perf.ipc), ipc_style(perf.ipc)),
                Span::raw(format!(
                    "  CPI: {:.2}  Cycles: {}  Instr: {}",
                    perf.cpi,
                    format_number(perf.cycles),
                    format_number(perf.instructions),
                )),
            ]));
            lines.push(Line::raw(format!(
                "  Frontend stalls: {:.1}%   Backend stalls: {:.1}%",
                perf.frontend_stalls_percent, perf.backend_stalls_percent,
            )));
            lines.push(Line::raw(""));
        } else if process_ipc_shown
            && (perf.frontend_stalls_percent > 0.1 || perf.backend_stalls_percent > 0.1)
        {
            // Still show stall breakdown even when process-wide IPC is shown
            lines.push(Line::raw(format!(
                "  Frontend stalls: {:.1}%   Backend stalls: {:.1}%",
                perf.frontend_stalls_percent, perf.backend_stalls_percent,
            )));
            lines.push(Line::raw(""));
        }
    }

    // ── Cache Hierarchy ──────────────────────────────────────────────
    if let Some(cache) = data.snapshot.cache_metrics.as_ref() {
        lines.push(Line::styled("  CACHE HIERARCHY", header_style()));
        lines.push(Line::raw(""));

        // L1D
        let l1d_ind = if cache.l1d_miss_rate < 1.0 {
            ("OK", good_style())
        } else if cache.l1d_miss_rate < 5.0 {
            ("WARN", warn_style())
        } else {
            ("HIGH", bad_style())
        };
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  L1D:  {:.2}% miss ({} refs, {} misses) ",
                cache.l1d_miss_rate,
                format_number(cache.l1d_refs),
                format_number(cache.l1d_misses),
            )),
            Span::styled(l1d_ind.0, l1d_ind.1),
        ]));

        // L3
        let l3_ind = if cache.l3_miss_rate < 5.0 {
            ("OK", good_style())
        } else if cache.l3_miss_rate < 20.0 {
            ("WARN", warn_style())
        } else {
            ("HIGH", bad_style())
        };
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  L3:   {:.2}% miss ({} refs, {} misses) ",
                cache.l3_miss_rate,
                format_number(cache.l3_refs),
                format_number(cache.l3_misses),
            )),
            Span::styled(l3_ind.0, l3_ind.1),
        ]));

        // DTLB (only if data collected)
        if cache.dtlb_refs > 0 {
            let dtlb_ind = if cache.dtlb_miss_rate < 0.1 {
                ("OK", good_style())
            } else if cache.dtlb_miss_rate < 1.0 {
                ("WARN", warn_style())
            } else {
                ("HIGH", bad_style())
            };
            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  DTLB: {:.4}% miss ({} refs, {} misses) ",
                    cache.dtlb_miss_rate,
                    format_number(cache.dtlb_refs),
                    format_number(cache.dtlb_misses),
                )),
                Span::styled(dtlb_ind.0, dtlb_ind.1),
            ]));
        }
        lines.push(Line::raw(""));
    }

    // ── Threads ──────────────────────────────────────────────────────
    if let Some(threads) = data.snapshot.thread_metrics.as_ref() {
        lines.push(Line::styled("  THREADS", header_style()));
        lines.push(Line::raw(""));

        lines.push(Line::from(vec![
            Span::raw(format!(
                "  Active: {}/{}   Context switches: {}/s   Migrations: {}/s",
                threads.active_threads,
                threads.total_threads,
                format_number(threads.context_switches_per_sec),
                format_number(threads.migrations_per_sec),
            )),
        ]));

        if threads.voluntary_switches_percent > 0.0 {
            lines.push(Line::raw(format!(
                "  Voluntary switches: {:.1}%   Work stealing: {}/s",
                threads.voluntary_switches_percent,
                format_number(threads.work_stealing_per_sec),
            )));
        }
        lines.push(Line::raw(""));
    }

    // ── Energy (RAPL) ────────────────────────────────────────────────
    if let Some(energy) = data.snapshot.energy_metrics.as_ref() {
        lines.push(Line::styled("  ENERGY (RAPL)", header_style()));
        lines.push(Line::raw(""));

        lines.push(Line::raw(format!(
            "  Package: {:.1} W   DRAM: {:.1} W   Cumulative: {:.3} J",
            energy.package_watts, energy.dram_watts, energy.cumulative_package_joules,
        )));
        if energy.energy_per_instruction_nj > 0.0 {
            let (eff_label, eff_style) = if energy.energy_per_instruction_nj < 10.0 {
                ("EFFICIENT", good_style())
            } else if energy.energy_per_instruction_nj < 30.0 {
                ("MODERATE", warn_style())
            } else {
                ("HIGH", bad_style())
            };
            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  Energy/instruction: {:.1} nJ ",
                    energy.energy_per_instruction_nj,
                )),
                Span::styled(eff_label, eff_style),
            ]));
        }
        lines.push(Line::raw(""));
    }

    // ── Memory Bandwidth ─────────────────────────────────────────────
    if let Some(bw) = data.snapshot.bandwidth_metrics.as_ref() {
        let total_bw = bw.read_gb_per_sec + bw.write_gb_per_sec;
        if total_bw > 0.0 {
            lines.push(Line::styled("  MEMORY BANDWIDTH", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Read: {:.1} GB/s   Write: {:.1} GB/s   Total: {:.1} GB/s",
                bw.read_gb_per_sec, bw.write_gb_per_sec, total_bw,
            )));
            lines.push(Line::raw(""));
        }
    }

    // ── Memory Load Latency (IBS/PEBS) ───────────────────────────────
    if let Some(ml) = data.snapshot.mem_latency_metrics.as_ref() {
        if ml.total_samples > 0 {
            lines.push(Line::styled("  MEMORY LOAD LATENCY", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Avg: {:.0} cyc   P50: {} cyc   P99: {} cyc   ({} samples)",
                ml.avg_latency_cycles,
                format_number(ml.p50_latency_cycles),
                format_number(ml.p99_latency_cycles),
                format_number(ml.total_samples),
            )));
            lines.push(Line::raw(""));
        }
    }

    // ── Off-CPU ──────────────────────────────────────────────────────
    if let Some(offcpu) = data.snapshot.offcpu_metrics.as_ref() {
        if offcpu.total_context_switches > 0 || offcpu.estimated_offcpu_percent > 0.1 {
            lines.push(Line::styled("  OFF-CPU", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  Off-CPU: {:.1}%   Context switches: {}/s   Run delay: {}",
                offcpu.estimated_offcpu_percent,
                format_number(offcpu.context_switches_per_sec),
                format_ns(offcpu.run_delay_ns),
            )));
            if !offcpu.wait_channel.is_empty() && offcpu.wait_channel != "0" {
                lines.push(Line::raw(format!(
                    "  Wait channel: {}",
                    offcpu.wait_channel,
                )));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── eBPF Kernel Metrics ──────────────────────────────────────────
    if let Some(ebpf) = data.snapshot.ebpf_snapshot.as_ref() {
        let has_data = ebpf.total_syscalls > 0
            || ebpf.total_lock_waits > 0
            || ebpf.total_context_switches > 0;

        if has_data {
            lines.push(Line::styled("  KERNEL (eBPF)", header_style()));
            lines.push(Line::raw(""));

            if ebpf.total_context_switches > 0 {
                lines.push(Line::raw(format!(
                    "  Context switches: {}   Off-CPU time: {}",
                    format_number(ebpf.total_context_switches),
                    format_ns(ebpf.total_offcpu_ns),
                )));
            }

            if ebpf.total_syscalls > 0 {
                let avg_syscall_ns = if ebpf.total_syscalls > 0 {
                    ebpf.total_syscall_ns / ebpf.total_syscalls
                } else {
                    0
                };
                lines.push(Line::raw(format!(
                    "  Syscalls: {}   Total latency: {}   Avg: {}",
                    format_number(ebpf.total_syscalls),
                    format_ns(ebpf.total_syscall_ns),
                    format_ns(avg_syscall_ns),
                )));

                // Top 3 syscalls by total time
                if !ebpf.syscall_stats.is_empty() {
                    let mut sorted = ebpf.syscall_stats.clone();
                    sorted.sort_by(|a, b| b.total_ns.cmp(&a.total_ns));
                    let top: Vec<String> = sorted
                        .iter()
                        .take(3)
                        .map(|s| format!("{}(x{}, {})", s.name, s.count, format_ns(s.total_ns)))
                        .collect();
                    lines.push(Line::styled(
                        format!("    Top: {}", top.join("  ")),
                        dim_style(),
                    ));
                }
            }

            if ebpf.total_lock_waits > 0 {
                let lock_ind = if ebpf.total_lock_wait_ns > 10_000_000 {
                    // > 10ms total
                    ("HIGH", bad_style())
                } else if ebpf.total_lock_wait_ns > 1_000_000 {
                    ("MODERATE", warn_style())
                } else {
                    ("LOW", good_style())
                };
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "  Lock contention: {} waits, {} blocked ",
                        format_number(ebpf.total_lock_waits),
                        format_ns(ebpf.total_lock_wait_ns),
                    )),
                    Span::styled(lock_ind.0, lock_ind.1),
                ]));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── SIMD Vectorization ───────────────────────────────────────────
    if let Some(simd) = data.snapshot.simd_metrics.as_ref() {
        let total_ops = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops
            + simd.neon_ops + simd.sve_ops;
        if total_ops > 0 {
            lines.push(Line::styled("  SIMD VECTORIZATION", header_style()));
            lines.push(Line::raw(""));

            let (vec_ind, vec_sty) = if simd.vector_efficiency > 70.0 {
                ("GOOD", good_style())
            } else if simd.vector_efficiency > 30.0 {
                ("MODERATE", warn_style())
            } else {
                ("LOW", bad_style())
            };
            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  Efficiency: {:.1}%   Packed ratio: {:.1}% ",
                    simd.vector_efficiency, simd.packed_ratio,
                )),
                Span::styled(vec_ind, vec_sty),
            ]));

            // Show non-zero tier breakdown
            let mut tiers = Vec::new();
            if simd.scalar_ops > 0 { tiers.push(format!("Scalar: {}", format_number(simd.scalar_ops))); }
            if simd.sse_ops > 0 { tiers.push(format!("SSE: {}", format_number(simd.sse_ops))); }
            if simd.avx2_ops > 0 { tiers.push(format!("AVX2: {}", format_number(simd.avx2_ops))); }
            if simd.avx512_ops > 0 { tiers.push(format!("AVX-512: {}", format_number(simd.avx512_ops))); }
            if simd.neon_ops > 0 { tiers.push(format!("NEON: {}", format_number(simd.neon_ops))); }
            if simd.sve_ops > 0 { tiers.push(format!("SVE: {}", format_number(simd.sve_ops))); }
            if !tiers.is_empty() {
                lines.push(Line::styled(format!("    {}", tiers.join("  ")), dim_style()));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Allocator (jemalloc) ─────────────────────────────────────────
    if let Some(jemalloc) = data.snapshot.jemalloc_metrics.as_ref() {
        lines.push(Line::styled("  ALLOCATOR (jemalloc)", header_style()));
        lines.push(Line::raw(""));
        lines.push(Line::raw(format!(
            "  Allocated: {:>7}     Active: {:>7}     Resident: {:>7}",
            format_bytes(jemalloc.allocated_bytes as u64),
            format_bytes(jemalloc.active_bytes as u64),
            format_bytes(jemalloc.resident_bytes as u64),
        )));

        let (frag_label, frag_style) = if jemalloc.fragmentation_percent < 10.0 {
            ("GOOD", good_style())
        } else if jemalloc.fragmentation_percent < 20.0 {
            ("OK", warn_style())
        } else {
            ("HIGH", bad_style())
        };
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  Fragmentation: {:.1}% ",
                jemalloc.fragmentation_percent,
            )),
            Span::styled(frag_label, frag_style),
        ]));
        lines.push(Line::raw(""));
    }

    // ── Line Profiler Summary ────────────────────────────────────────
    #[cfg(feature = "line-profiler")]
    if let Some(trace) = data.line_trace.as_ref() {
        lines.push(Line::styled("  LINE PROFILER", header_style()));
        lines.push(Line::raw(""));

        let total = trace.total_samples.total();
        let resolved = if total > 0 {
            let resolved_count = total.saturating_sub(trace.unresolved_samples);
            (resolved_count as f64 / total as f64) * 100.0
        } else {
            0.0
        };

        lines.push(Line::from(vec![
            Span::raw(format!(
                "  Samples: {}   Resolved: {:.1}%   Files: {}   Hot lines: {}",
                format_number(total),
                resolved,
                trace.files.len(),
                trace.hottest_lines.len(),
            )),
        ]));

        // Event breakdown (only non-zero)
        let ts = &trace.total_samples;
        let mut events = Vec::new();
        if ts.cycles > 0 { events.push(format!("Cycles: {}", format_number(ts.cycles))); }
        if ts.l1d_misses > 0 { events.push(format!("L1D: {}", format_number(ts.l1d_misses))); }
        if ts.llc_misses > 0 { events.push(format!("LLC: {}", format_number(ts.llc_misses))); }
        if ts.branch_misses > 0 { events.push(format!("Branch: {}", format_number(ts.branch_misses))); }
        if ts.dtlb_misses > 0 { events.push(format!("DTLB: {}", format_number(ts.dtlb_misses))); }
        if ts.ibs_op > 0 { events.push(format!("IBS-Op: {}", format_number(ts.ibs_op))); }
        if ts.ibs_fetch > 0 { events.push(format!("IBS-Fetch: {}", format_number(ts.ibs_fetch))); }
        if !events.is_empty() {
            lines.push(Line::styled(
                format!("    {}", events.join("  ")),
                dim_style(),
            ));
        }
        lines.push(Line::raw(""));
    }

    // ── Top Insights ─────────────────────────────────────────────────
    if !data.insights.is_empty() {
        lines.push(Line::styled("  TOP INSIGHTS", header_style()));
        lines.push(Line::raw(""));

        for insight in data.insights.iter().take(5) {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(
                    severity_icon(&insight.severity),
                    severity_style(&insight.severity),
                ),
                Span::raw(format!(" {}", insight.message)),
            ]));
        }
        lines.push(Line::styled(
            format!("    ({} total -- see Analysis tab for details)", data.insights.len()),
            dim_style(),
        ));
        lines.push(Line::raw(""));
    }

    // ── Utilization Timeline ─────────────────────────────────────────
    if let Some(ref tl) = data.snapshot.utilization_timeline {
        if tl.samples.len() > 1 {
            lines.push(Line::styled("  UTILIZATION TIMELINE", header_style()));
            lines.push(Line::raw(""));

            let chart_width = (width as usize).saturating_sub(4).max(40);
            let chart = tl.render_ascii(chart_width);
            for line in &chart {
                lines.push(Line::raw(format!("  {}", line)));
            }
            lines.push(Line::raw(""));
        }
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use crate::bench_integration::BenchSnapshot;
    use crate::tui::report::data::ReportData;

    /// Build a minimal ReportData for testing.
    fn minimal_report() -> ReportData {
        ReportData {
            name: "test".to_string(),
            duration: Duration::from_millis(1234),
            snapshot: BenchSnapshot {
                cpu_metrics: None,
                memory_metrics: None,
                thread_metrics: None,
                jemalloc_metrics: None,
                pipeline_metrics: None,
                cache_metrics: None,
                simd_metrics: None,
                hot_functions: None,
                offcpu_metrics: None,
                energy_metrics: None,
                bandwidth_metrics: None,
                mem_latency_metrics: None,
                process_snapshot: None,
                utilization_timeline: None,
                ebpf_snapshot: None,
                sensory_snapshot: None,
            },
            bottlenecks: Vec::new(),
            contentions: Vec::new(),
            insights: Vec::new(),
            attributed_fns: Vec::new(),
            #[cfg(feature = "profiling")]
            region_tree: None,
            #[cfg(feature = "line-profiler")]
            line_trace: None,
        }
    }

    #[test]
    fn test_build_empty_snapshot() {
        let data = minimal_report();
        let lines = build(&data, 120);
        // Should always have at least the duration header
        assert!(!lines.is_empty());
        let all_text: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_text.contains("Duration:"));
        assert!(all_text.contains("01.234s"));
    }

    #[test]
    fn test_build_with_cpu_metrics() {
        let mut data = minimal_report();
        data.snapshot.cpu_metrics = Some(crate::metrics::CpuMetrics {
            total_usage_percent: 325.0,
            per_core_usage: vec![90.0, 80.0, 70.0, 60.0],
            frequency_ghz: 3.8,
            max_frequency_ghz: 4.5,
            user_percent: 80.0,
            system_percent: 12.0,
            iowait_percent: 0.5,
            steal_percent: 0.0,
            throttle_percent: 0.0,
        });
        let lines = build(&data, 120);
        let all_text: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_text.contains("CPU UTILIZATION"));
        assert!(all_text.contains("3.25"));
        assert!(all_text.contains("/ 4 cores"));
        assert!(all_text.contains("3.8/4.5 GHz"));
    }

    #[test]
    fn test_build_with_cache_metrics() {
        let mut data = minimal_report();
        data.snapshot.cache_metrics = Some(crate::metrics::CacheMetrics {
            l1d_refs: 1_000_000,
            l1d_misses: 5_000,
            l1d_miss_rate: 0.5,
            l1i_refs: 0,
            l1i_misses: 0,
            l1i_miss_rate: 0.0,
            l2_refs: 0,
            l2_misses: 0,
            l2_miss_rate: 0.0,
            l3_refs: 500_000,
            l3_misses: 10_000,
            l3_miss_rate: 2.0,
            dtlb_refs: 100_000,
            dtlb_misses: 50,
            dtlb_miss_rate: 0.05,
            itlb_refs: 0,
            itlb_misses: 0,
            itlb_miss_rate: 0.0,
            prefetch_accuracy: 0.0,
            prefetch_coverage: 0.0,
        });
        let lines = build(&data, 120);
        let all_text: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_text.contains("CACHE HIERARCHY"));
        assert!(all_text.contains("L1D:"));
        assert!(all_text.contains("L3:"));
        assert!(all_text.contains("DTLB:"));
    }

    #[test]
    fn test_build_with_thread_metrics() {
        let mut data = minimal_report();
        data.snapshot.thread_metrics = Some(crate::metrics::ThreadMetrics {
            active_threads: 8,
            total_threads: 16,
            queue_depth: 0,
            work_stealing_per_sec: 100,
            migrations_per_sec: 5,
            context_switches_per_sec: 2000,
            voluntary_switches_percent: 45.0,
            threads: Vec::new(),
        });
        let lines = build(&data, 120);
        let all_text: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_text.contains("THREADS"));
        assert!(all_text.contains("Active: 8/16"));
    }

    #[test]
    fn test_build_with_insights() {
        let mut data = minimal_report();
        data.insights = vec![
            crate::analysis::insights::Insight {
                severity: crate::analysis::Severity::Critical,
                category: crate::analysis::Category::Cpu,
                region: None,
                message: "IPC very low".to_string(),
                suggestion: "Check memory stalls".to_string(),
            },
        ];
        let lines = build(&data, 120);
        let all_text: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_text.contains("TOP INSIGHTS"));
        assert!(all_text.contains("IPC very low"));
    }

    #[test]
    fn test_format_ns() {
        assert_eq!(format_ns(500), "500ns");
        assert_eq!(format_ns(5_000), "5us");
        assert_eq!(format_ns(1_500_000), "1.5ms");
        assert_eq!(format_ns(2_500_000_000), "2.50s");
    }
}

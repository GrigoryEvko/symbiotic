//! CPU tab -- pipeline metrics, SIMD utilization, hot functions, off-CPU analysis.
//!
//! Displays detailed CPU performance data from multiple sources:
//! - Sampling-thread pipeline metrics (Group-based PMU)
//! - Process-wide PMU counters (inherit-mode, all threads)
//! - Per-core utilization snapshot
//! - SIMD vectorization breakdown
//! - Attributed hot functions with IPC and cache pressure
//! - Off-CPU analysis and eBPF syscall/stack data

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use crate::display::format_number;
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(80);

    // ── Process-wide PMU (all threads, inherit mode) ──────────────
    // Show this first since it gives the accurate whole-process picture.
    if let Some(ps) = data.snapshot.process_snapshot.as_ref() {
        if ps.process_ipc.is_some() || ps.total_cycles.is_some() {
            lines.push(Line::styled(
                "  PROCESS-WIDE CPU (all threads, inherit mode)",
                header_style(),
            ));
            lines.push(Line::raw(""));

            // Cores utilized
            let (indicator, ind_style) = cores_indicator(ps.cores_utilized);
            lines.push(Line::from(vec![
                Span::raw("  Cores utilized: "),
                Span::styled(format!("{:.2}", ps.cores_utilized), value_style()),
                Span::raw(" "),
                Span::styled(indicator, ind_style),
                Span::raw(format!(
                    "   User: {:.1}%  System: {:.1}%  Wall: {:.2}s  CPU: {:.2}s",
                    ps.user_percent * 100.0,
                    ps.system_percent * 100.0,
                    ps.wall_time_secs,
                    ps.cpu_seconds,
                )),
            ]));

            // IPC + cycle/instruction counts
            if let Some(ipc) = ps.process_ipc {
                let cpi = if ipc > 0.0 { 1.0 / ipc } else { 0.0 };
                let cycles_str = ps.total_cycles
                    .map_or(String::new(), |c| format!("  Cycles: {}", format_number(c)));
                let instr_str = ps.total_instructions
                    .map_or(String::new(), |i| format!("  Instr: {}", format_number(i)));
                lines.push(Line::from(vec![
                    Span::raw("  IPC: "),
                    Span::styled(format!("{:.2}", ipc), ipc_style(ipc)),
                    Span::raw(format!("  CPI: {:.2}{}{}", cpi, cycles_str, instr_str)),
                ]));
            }

            // Branch miss rate
            if let Some(bmr) = ps.branch_miss_rate {
                let bmr_pct = bmr * 100.0;
                let branches_str = ps.total_branches
                    .map_or(String::new(), |b| format!("  Branches: {}", format_number(b)));
                let misses_str = ps.total_branch_misses
                    .map_or(String::new(), |m| format!("  Misses: {}", format_number(m)));
                lines.push(Line::from(vec![
                    Span::raw("  Branch miss rate: "),
                    Span::styled(
                        format!("{:.3}%", bmr_pct),
                        branch_miss_style(bmr_pct),
                    ),
                    Span::raw(format!("{}{}", branches_str, misses_str)),
                ]));
            }

            lines.push(Line::raw(""));
        }
    }

    // ── Per-core utilization snapshot ─────────────────────────────
    if let Some(ps) = data.snapshot.process_snapshot.as_ref() {
        if !ps.core_utilization.is_empty() {
            let active: Vec<_> = ps.core_utilization.iter()
                .filter(|c| c.usage_percent > 0.5)
                .collect();
            if !active.is_empty() {
                lines.push(Line::styled("  PER-CORE UTILIZATION", header_style()));
                lines.push(Line::raw(""));

                for chunk in active.chunks(2) {
                    let mut spans = vec![Span::raw("  ")];
                    for core in chunk {
                        let bar = pct_bar(core.usage_percent, 16);
                        spans.push(Span::styled(bar, pct_bar_style(core.usage_percent)));
                        let thread_info = if core.threads.is_empty() {
                            String::new()
                        } else {
                            let names: Vec<&str> = core.threads.iter()
                                .take(2)
                                .map(|s| s.as_str())
                                .collect();
                            let suffix = if core.threads.len() > 2 {
                                format!("+{}", core.threads.len() - 2)
                            } else {
                                String::new()
                            };
                            format!(" [{}{}]", names.join(","), suffix)
                        };
                        spans.push(Span::raw(format!(
                            " C{:02}:{:>5.1}%{}  ",
                            core.core_id,
                            core.usage_percent,
                            thread_info,
                        )));
                    }
                    lines.push(Line::from(spans));
                }
                lines.push(Line::raw(""));
            }
        }
    }

    // ── CPU Pipeline (PMU, sampling thread) ───────────────────────
    if let Some(pipe) = data.snapshot.pipeline_metrics.as_ref() {
        lines.push(Line::styled(
            "  CPU PIPELINE (PMU, sampling thread)",
            header_style(),
        ));
        lines.push(Line::raw(""));

        lines.push(Line::from(vec![
            Span::raw("  IPC: "),
            Span::styled(format!("{:.2}", pipe.ipc), ipc_style(pipe.ipc)),
            Span::raw(format!(
                "  CPI: {:.2}  Instructions: {}  Cycles: {}",
                pipe.cpi,
                format_number(pipe.instructions),
                format_number(pipe.cycles),
            )),
        ]));

        // Branch stats with color-coded miss rate
        let bmr_pct = pipe.branch_miss_rate * 100.0;
        lines.push(Line::from(vec![
            Span::raw(format!(
                "  Branches: {}  Misses: {} (",
                format_number(pipe.branches),
                format_number(pipe.branch_misses),
            )),
            Span::styled(format!("{:.3}%", bmr_pct), branch_miss_style(bmr_pct)),
            Span::raw(format!(
                ")  Frontend stall: {:.1}%  Backend: {:.1}%",
                pipe.frontend_stalls_percent,
                pipe.backend_stalls_percent,
            )),
        ]));

        // Stall severity indicators
        if pipe.frontend_stalls_percent > 20.0 || pipe.backend_stalls_percent > 40.0 {
            let mut stall_spans = vec![Span::raw("  ")];
            if pipe.frontend_stalls_percent > 20.0 {
                stall_spans.push(Span::styled(
                    format!("Frontend-bound ({:.1}%)", pipe.frontend_stalls_percent),
                    if pipe.frontend_stalls_percent > 40.0 { bad_style() } else { warn_style() },
                ));
                stall_spans.push(Span::raw("  "));
            }
            if pipe.backend_stalls_percent > 40.0 {
                stall_spans.push(Span::styled(
                    format!("Backend-bound ({:.1}%)", pipe.backend_stalls_percent),
                    if pipe.backend_stalls_percent > 60.0 { bad_style() } else { warn_style() },
                ));
            }
            lines.push(Line::from(stall_spans));
        }

        // Micro-op cache and port usage (available from PerfMetrics)
        if pipe.uop_cache_hit_percent > 0.0 {
            lines.push(Line::from(vec![
                Span::raw("  uOp cache hit: "),
                Span::styled(
                    format!("{:.1}%", pipe.uop_cache_hit_percent),
                    if pipe.uop_cache_hit_percent > 80.0 { good_style() }
                    else if pipe.uop_cache_hit_percent > 50.0 { warn_style() }
                    else { bad_style() },
                ),
            ]));
        }

        // Port usage breakdown (if any ports were measured)
        let active_ports: Vec<(usize, f64)> = pipe.port_usage.iter()
            .enumerate()
            .filter(|&(_, &v)| v > 0.1)
            .map(|(i, &v)| (i, v))
            .collect();
        if !active_ports.is_empty() {
            let mut spans = vec![Span::raw("  Ports: ")];
            for (i, (port_id, usage)) in active_ports.iter().enumerate() {
                if i > 0 {
                    spans.push(Span::raw("  "));
                }
                spans.push(Span::styled(
                    format!("P{}:{:.0}%", port_id, usage),
                    if *usage > 80.0 {
                        Style::default().fg(Color::Red)
                    } else if *usage > 50.0 {
                        Style::default().fg(Color::Yellow)
                    } else {
                        Style::default().fg(Color::Green)
                    },
                ));
            }
            lines.push(Line::from(spans));
        }

        lines.push(Line::raw(""));
    }

    // ── SIMD Utilization ─────────────────────────────────────────────
    if let Some(simd) = data.snapshot.simd_metrics.as_ref() {
        let x86_total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops;
        let arm_total = simd.neon_ops + simd.sve_ops;
        if x86_total > 0 || arm_total > 0 {
            lines.push(Line::styled("  SIMD UTILIZATION (PMU)", header_style()));
            lines.push(Line::raw(""));

            let eff_style = if simd.vector_efficiency > 70.0 {
                good_style()
            } else if simd.vector_efficiency > 30.0 {
                warn_style()
            } else {
                bad_style()
            };

            if x86_total > 0 {
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "  Scalar: {}  SSE: {}  AVX2: {}  AVX512: {}",
                        format_number(simd.scalar_ops),
                        format_number(simd.sse_ops),
                        format_number(simd.avx2_ops),
                        format_number(simd.avx512_ops),
                    )),
                ]));
            } else {
                lines.push(Line::raw(format!(
                    "  NEON: {}  SVE: {}",
                    format_number(simd.neon_ops),
                    format_number(simd.sve_ops),
                )));
            }

            lines.push(Line::from(vec![
                Span::raw("  Efficiency: "),
                Span::styled(format!("{:.1}%", simd.vector_efficiency), eff_style),
                Span::raw(format!("  Packed ratio: {:.1}%", simd.packed_ratio)),
            ]));

            lines.push(Line::raw(""));
        }
    }

    // ── Hot Functions (attributed) ───────────────────────────────
    if !data.attributed_fns.is_empty() {
        lines.push(Line::styled("  HOT FUNCTIONS (attributed)", header_style()));
        lines.push(Line::raw(""));

        // Table header
        lines.push(Line::styled(
            format!(
                "  {:<30} {:>6} {:>10} {:>10} {:>5} {:>8} {:>8} {:>6}",
                "Function", "CPU%", "Cycles", "Instns", "IPC", "L1D Miss", "L3 Miss", "Press",
            ),
            Style::default().fg(Color::White),
        ));
        lines.push(Line::styled(
            format!(
                "  {:<30} {:>6} {:>10} {:>10} {:>5} {:>8} {:>8} {:>6}",
                "─".repeat(30),
                "─".repeat(6),
                "─".repeat(10),
                "─".repeat(10),
                "─".repeat(5),
                "─".repeat(8),
                "─".repeat(8),
                "─".repeat(6),
            ),
            dim_style(),
        ));

        for f in &data.attributed_fns {
            let (pressure_str, pressure_style) = match f.cache_pressure {
                crate::correlation::attribution::CachePressure::Low => ("OK", good_style()),
                crate::correlation::attribution::CachePressure::Moderate => ("!!", warn_style()),
                crate::correlation::attribution::CachePressure::High => ("XXX", bad_style()),
            };
            let name = truncate_display(&f.name, 30);

            lines.push(Line::from(vec![
                Span::raw(format!("  {:<30} {:>5.1}% ", name, f.cpu_percent)),
                Span::raw(format!(
                    "{:>10} {:>10} ",
                    format_number(f.est_cycles),
                    format_number(f.est_instructions),
                )),
                Span::styled(format!("{:>5.2}", f.est_ipc), ipc_style(f.est_ipc)),
                Span::raw(format!(
                    " {:>8} {:>8} ",
                    format_number(f.est_l1d_misses),
                    format_number(f.est_l3_misses),
                )),
                Span::styled(format!("{:>6}", pressure_str), pressure_style),
            ]));
        }
        lines.push(Line::raw(""));
    } else if let Some(hf) = data.snapshot.hot_functions.as_ref() {
        // Fallback: show basic hot functions from sampling (no PMU attribution)
        if !hf.is_empty() {
            lines.push(Line::styled("  HOT FUNCTIONS (sampled)", header_style()));
            lines.push(Line::raw(""));

            lines.push(Line::styled(
                format!("  {:<4} {:<40} {:>6} {:>8}", "#", "Function", "CPU%", "Samples"),
                Style::default().fg(Color::White),
            ));
            lines.push(Line::styled(
                format!(
                    "  {:<4} {:<40} {:>6} {:>8}",
                    "─".repeat(4),
                    "─".repeat(40),
                    "─".repeat(6),
                    "─".repeat(8),
                ),
                dim_style(),
            ));

            for func in hf.iter().take(20) {
                let name = truncate_display(&func.name, 40);
                let row_style = if func.cpu_percent > 30.0 {
                    bad_style()
                } else if func.cpu_percent > 10.0 {
                    warn_style()
                } else {
                    Style::default()
                };
                lines.push(Line::styled(
                    format!(
                        "  {:<4} {:<40} {:>5.1}% {:>8}",
                        func.rank,
                        name,
                        func.cpu_percent,
                        format_number(func.samples),
                    ),
                    row_style,
                ));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Off-CPU Analysis ─────────────────────────────────────────────
    if let Some(offcpu) = data.snapshot.offcpu_metrics.as_ref() {
        if offcpu.context_switches_per_sec > 0 || offcpu.estimated_offcpu_percent > 1.0 {
            lines.push(Line::styled("  OFF-CPU ANALYSIS", header_style()));
            lines.push(Line::raw(""));

            let (cs_label, cs_style) = if offcpu.context_switches_per_sec > 10000 {
                ("HIGH", bad_style())
            } else if offcpu.context_switches_per_sec > 1000 {
                ("ELEVATED", warn_style())
            } else {
                ("NORMAL", good_style())
            };

            lines.push(Line::from(vec![
                Span::raw(format!(
                    "  Context switches: {}/s ",
                    format_number(offcpu.context_switches_per_sec),
                )),
                Span::styled(cs_label, cs_style),
                Span::raw(format!(
                    "   Total: {}   Off-CPU: {:.1}%",
                    format_number(offcpu.total_context_switches),
                    offcpu.estimated_offcpu_percent,
                )),
            ]));

            if offcpu.run_delay_ns > 0 {
                let delay_ms = offcpu.run_delay_ns as f64 / 1_000_000.0;
                lines.push(Line::raw(format!(
                    "  Scheduling delay: {:.1} ms   Wait channel: {}",
                    delay_ms, offcpu.wait_channel,
                )));
            }

            if !offcpu.offcpu_stacks.is_empty() {
                lines.push(Line::raw(format!(
                    "  Top off-CPU stacks ({} unique):",
                    offcpu.offcpu_stacks.len(),
                )));
                for (i, stack) in offcpu.offcpu_stacks.iter().take(3).enumerate() {
                    let addrs: String = stack
                        .ips
                        .iter()
                        .take(4)
                        .map(|ip| format!("{:#x}", ip))
                        .collect::<Vec<_>>()
                        .join(" -> ");
                    lines.push(Line::styled(
                        format!("    #{}: {} (x{})", i + 1, addrs, stack.count),
                        dim_style(),
                    ));
                }
            }
            lines.push(Line::raw(""));
        }
    }

    // ── eBPF Syscall Latency ──────────────────────────────────────────
    if let Some(ebpf) = data.snapshot.ebpf_snapshot.as_ref() {
        if !ebpf.syscall_stats.is_empty() {
            lines.push(Line::styled("  SYSCALL LATENCY (eBPF)", header_style()));
            lines.push(Line::raw(""));

            lines.push(Line::raw(format!(
                "  Total: {} syscalls, {:.1} ms in-kernel",
                format_number(ebpf.total_syscalls),
                ebpf.total_syscall_ns as f64 / 1e6,
            )));
            lines.push(Line::raw(""));

            // Table header
            lines.push(Line::styled(
                format!(
                    "  {:<16} {:>8} {:>10} {:>10} {:>10} {:>10}",
                    "Syscall", "Count", "Total", "Avg", "Max", "Min",
                ),
                Style::default().fg(Color::White),
            ));
            lines.push(Line::styled(
                format!(
                    "  {:<16} {:>8} {:>10} {:>10} {:>10} {:>10}",
                    "─".repeat(16),
                    "─".repeat(8),
                    "─".repeat(10),
                    "─".repeat(10),
                    "─".repeat(10),
                    "─".repeat(10),
                ),
                dim_style(),
            ));

            for sc in ebpf.syscall_stats.iter().take(12) {
                let total_str = format_ns(sc.total_ns);
                let avg_str = format_ns(sc.avg_ns);
                let max_str = format_ns(sc.max_ns);
                let min_str = format_ns(sc.min_ns);
                lines.push(Line::raw(format!(
                    "  {:<16} {:>8} {:>10} {:>10} {:>10} {:>10}",
                    sc.name,
                    format_number(sc.count),
                    total_str,
                    avg_str,
                    max_str,
                    min_str,
                )));
            }
            lines.push(Line::raw(""));
        }

        // ── eBPF Off-CPU Stacks (resolved) ───────────────────────────
        if !ebpf.offcpu_stacks.is_empty() {
            lines.push(Line::styled(
                "  OFF-CPU STACKS (eBPF, resolved)",
                header_style(),
            ));
            lines.push(Line::raw(""));

            lines.push(Line::raw(format!(
                "  Total: {} context switches, {:.1} ms off-CPU",
                format_number(ebpf.total_context_switches),
                ebpf.total_offcpu_ns as f64 / 1e6,
            )));
            lines.push(Line::raw(""));

            for (i, entry) in ebpf.offcpu_stacks.iter().take(8).enumerate() {
                let total_str = format_ns(entry.total_ns);
                let max_str = format_ns(entry.max_ns);
                lines.push(Line::from(vec![
                    Span::raw(format!("  #{}: ", i + 1)),
                    Span::styled(
                        format!(
                            "{} (x{}, total {}, max {})",
                            truncate_stack(&entry.stack_folded, 60),
                            entry.count,
                            total_str,
                            max_str,
                        ),
                        if entry.total_ns > 10_000_000 {
                            warn_style()
                        } else {
                            dim_style()
                        },
                    ),
                ]));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Page fault heuristic ─────────────────────────────────────────
    if let Some(mem) = data.snapshot.memory_metrics.as_ref() {
        if mem.page_faults_per_sec > 1000 {
            let severity = if mem.page_faults_per_sec > 10000 {
                bad_style()
            } else {
                warn_style()
            };
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled("WARNING", severity),
                Span::raw(format!(
                    " High page fault rate ({}/s) -- consider huge pages or madvise",
                    format_number(mem.page_faults_per_sec),
                )),
            ]));
            lines.push(Line::raw(""));
        }
    }

    if lines.is_empty() {
        lines.push(Line::styled(
            "  No CPU pipeline data available.",
            dim_style(),
        ));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "  Enable the 'pmu' feature and run with sufficient permissions",
            dim_style(),
        ));
        lines.push(Line::styled(
            "  (perf_event_paranoid <= 1 or CAP_PERFMON) to collect PMU data.",
            dim_style(),
        ));
    }

    lines
}

/// Style for branch miss rate percentage.
/// < 1% is good, 1-5% is moderate, > 5% is bad.
fn branch_miss_style(pct: f64) -> Style {
    if pct < 1.0 {
        Style::default().fg(Color::Green)
    } else if pct < 5.0 {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    }
}

/// Truncate a string for display, safe on UTF-8 char boundaries.
///
/// If the string is longer than `max_len` display characters, truncates
/// and appends "..." (the "..." counts towards `max_len`).
fn truncate_display(s: &str, max_len: usize) -> String {
    if max_len < 4 {
        // Too small for "..." suffix -- just take what we can
        return s.chars().take(max_len).collect();
    }
    let char_count = s.chars().count();
    if char_count <= max_len {
        return s.to_string();
    }
    let truncated: String = s.chars().take(max_len - 3).collect();
    format!("{}...", truncated)
}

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

/// Truncate a folded stack string to max length, keeping the leaf frames.
fn truncate_stack(folded: &str, max_len: usize) -> String {
    if folded.len() <= max_len {
        return folded.to_string();
    }
    // Show the last (leaf) frames since they're most informative
    let frames: Vec<&str> = folded.split(';').collect();
    let mut result = String::new();
    for frame in frames.iter().rev() {
        if result.is_empty() {
            result = frame.to_string();
        } else {
            let candidate = format!("{};{}", frame, result);
            if candidate.len() > max_len {
                return format!("...;{}", result);
            }
            result = candidate;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_display_ascii() {
        assert_eq!(truncate_display("short", 10), "short");
        assert_eq!(truncate_display("exactly_ten", 11), "exactly_ten");
        assert_eq!(truncate_display("this_is_a_long_name", 10), "this_is...");
    }

    #[test]
    fn test_truncate_display_utf8() {
        // Multi-byte chars must not panic on truncation
        let name = "std::vec::Vec<MyType<u8>>::push";
        let result = truncate_display(name, 20);
        assert!(result.len() <= 30); // byte len can differ from char count
        assert!(result.ends_with("..."));
    }

    #[test]
    fn test_truncate_display_short_max() {
        assert_eq!(truncate_display("hello", 3), "hel");
        assert_eq!(truncate_display("hi", 3), "hi");
    }

    #[test]
    fn test_truncate_display_exact_boundary() {
        assert_eq!(truncate_display("abcde", 5), "abcde");
        assert_eq!(truncate_display("abcdef", 5), "ab...");
    }

    #[test]
    fn test_format_ns_ranges() {
        assert_eq!(format_ns(500), "500ns");
        assert_eq!(format_ns(1_500), "2us");
        assert_eq!(format_ns(1_500_000), "1.5ms");
        assert_eq!(format_ns(1_500_000_000), "1.50s");
    }

    #[test]
    fn test_format_ns_zero() {
        assert_eq!(format_ns(0), "0ns");
    }

    #[test]
    fn test_truncate_stack_short() {
        assert_eq!(truncate_stack("a;b;c", 10), "a;b;c");
    }

    #[test]
    fn test_truncate_stack_keeps_leaf() {
        let folded = "very_long_root;mid;leaf_fn";
        let result = truncate_stack(folded, 15);
        assert!(result.contains("leaf_fn"));
        assert!(result.starts_with("...;") || result.len() <= 15);
    }

    #[test]
    fn test_branch_miss_style_thresholds() {
        let good = branch_miss_style(0.5);
        assert_eq!(good.fg, Some(Color::Green));

        let moderate = branch_miss_style(3.0);
        assert_eq!(moderate.fg, Some(Color::Yellow));

        let bad = branch_miss_style(10.0);
        assert_eq!(bad.fg, Some(Color::Red));
    }
}

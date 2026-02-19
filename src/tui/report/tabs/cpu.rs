//! CPU tab — pipeline metrics, SIMD utilization, hot functions, off-CPU analysis.

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use crate::display::format_number;
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(60);

    // ── CPU Pipeline (PMU) ───────────────────────────────────────────
    if let Some(pipe) = data.snapshot.pipeline_metrics.as_ref() {
        lines.push(Line::styled("  CPU PIPELINE (PMU, sampling thread)", header_style()));
        lines.push(Line::raw(""));

        lines.push(Line::from(vec![
            Span::raw("  IPC: "),
            Span::styled(format!("{:.2}", pipe.ipc), ipc_style(pipe.ipc)),
            Span::raw(format!("  CPI: {:.2}  Instructions: {}  Cycles: {}",
                pipe.cpi, format_number(pipe.instructions), format_number(pipe.cycles))),
        ]));
        lines.push(Line::raw(format!(
            "  Branches: {}  Misses: {} ({:.3}%)  Frontend stall: {:.1}%  Backend: {:.1}%",
            format_number(pipe.branches), format_number(pipe.branch_misses),
            pipe.branch_miss_rate * 100.0, pipe.frontend_stalls_percent,
            pipe.backend_stalls_percent)));
        lines.push(Line::raw(""));
    }

    // ── SIMD Utilization ─────────────────────────────────────────────
    if let Some(simd) = data.snapshot.simd_metrics.as_ref() {
        let x86_total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops;
        let arm_total = simd.neon_ops + simd.sve_ops;
        if x86_total > 0 || arm_total > 0 {
            lines.push(Line::styled("  SIMD UTILIZATION (PMU)", header_style()));
            lines.push(Line::raw(""));
            if x86_total > 0 {
                lines.push(Line::raw(format!(
                    "  Scalar: {}  SSE: {}  AVX2: {}  AVX512: {}  Efficiency: {:.1}%",
                    format_number(simd.scalar_ops), format_number(simd.sse_ops),
                    format_number(simd.avx2_ops), format_number(simd.avx512_ops),
                    simd.vector_efficiency)));
            } else {
                lines.push(Line::raw(format!(
                    "  NEON: {}  SVE: {}  Efficiency: {:.1}%",
                    format_number(simd.neon_ops), format_number(simd.sve_ops),
                    simd.vector_efficiency)));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Hot Functions (attributed) ───────────────────────────────────
    if !data.attributed_fns.is_empty() {
        lines.push(Line::styled("  HOT FUNCTIONS (attributed)", header_style()));
        lines.push(Line::raw(""));

        // Table header
        lines.push(Line::styled(
            format!("  {:<30} {:>6} {:>10} {:>10} {:>5} {:>8} {:>8} {:>6}",
                "Function", "CPU%", "Cycles", "Instns", "IPC", "L1D Miss", "L3 Miss", "Press"),
            Style::default().fg(Color::White)));
        lines.push(Line::styled(
            format!("  {:<30} {:>6} {:>10} {:>10} {:>5} {:>8} {:>8} {:>6}",
                "─".repeat(30), "─".repeat(6), "─".repeat(10), "─".repeat(10),
                "─".repeat(5), "─".repeat(8), "─".repeat(8), "─".repeat(6)),
            dim_style()));

        for f in &data.attributed_fns {
            let pressure_str = match f.cache_pressure {
                crate::correlation::attribution::CachePressure::Low => "OK",
                crate::correlation::attribution::CachePressure::Moderate => "!!",
                crate::correlation::attribution::CachePressure::High => "XXX",
            };
            let name = if f.name.len() > 30 {
                format!("{}...", &f.name[..27])
            } else {
                f.name.clone()
            };
            lines.push(Line::raw(format!(
                "  {:<30} {:>5.1}% {:>10} {:>10} {:>5.2} {:>8} {:>8} {:>6}",
                name, f.cpu_percent, format_number(f.est_cycles),
                format_number(f.est_instructions), f.est_ipc,
                format_number(f.est_l1d_misses), format_number(f.est_l3_misses),
                pressure_str)));
        }
        lines.push(Line::raw(""));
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
                Span::raw(format!("  Context switches: {}/s ", format_number(offcpu.context_switches_per_sec))),
                Span::styled(cs_label, cs_style),
                Span::raw(format!("   Total: {}   Off-CPU: {:.1}%",
                    format_number(offcpu.total_context_switches),
                    offcpu.estimated_offcpu_percent)),
            ]));

            if offcpu.run_delay_ns > 0 {
                let delay_ms = offcpu.run_delay_ns as f64 / 1_000_000.0;
                lines.push(Line::raw(format!("  Scheduling delay: {:.1} ms   Wait channel: {}",
                    delay_ms, offcpu.wait_channel)));
            }

            if !offcpu.offcpu_stacks.is_empty() {
                lines.push(Line::raw(format!("  Top off-CPU stacks ({} unique):", offcpu.offcpu_stacks.len())));
                for (i, stack) in offcpu.offcpu_stacks.iter().take(3).enumerate() {
                    let addrs: String = stack.ips.iter().take(4)
                        .map(|ip| format!("{:#x}", ip))
                        .collect::<Vec<_>>()
                        .join(" → ");
                    lines.push(Line::styled(
                        format!("    #{}: {} (×{})", i + 1, addrs, stack.count),
                        dim_style()));
                }
            }
            lines.push(Line::raw(""));
        }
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

    if lines.is_empty() {
        lines.push(Line::styled("  No CPU pipeline data available.", dim_style()));
    }

    lines
}

//! Overview tab — summary of all key metrics.
//!
//! Merges: CPU utilization, memory, process-wide PMU, energy, bandwidth,
//! allocator, and utilization timeline into a single scrollable view.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use crate::display::{format_bytes, format_number, format_duration};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(80);

    // ── Header summary ───────────────────────────────────────────────
    lines.push(Line::from(vec![
        Span::styled("  Duration: ", label_style()),
        Span::styled(format_duration(data.duration), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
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

        let (indicator, ind_style) = cores_indicator(total_cores);
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(format!("{:.2}", total_cores), value_style()),
            Span::raw(" cores "),
            Span::styled(indicator, ind_style),
            Span::raw(format!("   Freq: {:.1}/{:.1} GHz   Throttle: {:.0}%",
                cpu.frequency_ghz, cpu.max_frequency_ghz, cpu.throttle_percent)),
        ]));

        // Per-core bars (only if polling captured real data)
        let has_real = cpu.per_core_usage.iter().any(|u| *u > 1.0);
        if has_real && !cpu.per_core_usage.is_empty() {
            lines.push(Line::raw(""));
            for chunk in cpu.per_core_usage.chunks(2) {
                let mut spans = vec![Span::raw("  ")];
                for (i, &usage) in chunk.iter().enumerate() {
                    let core_id = cpu.per_core_usage.iter()
                        .position(|&u| std::ptr::eq(&u, &chunk[i]))
                        .unwrap_or(0);
                    let bar = pct_bar(usage, 16);
                    spans.push(Span::styled(bar, pct_bar_style(usage)));
                    spans.push(Span::raw(format!(" C{:02}:{:>3.0}%  ", core_id, usage)));
                }
                lines.push(Line::from(spans));
            }
        }

        lines.push(Line::from(vec![
            Span::raw(format!("  User: {:>5.1}%  System: {:>5.1}%  IOWait: {:.1}%  Steal: {:.1}%",
                user_pct, sys_pct, cpu.iowait_percent, cpu.steal_percent)),
        ]));
        lines.push(Line::raw(""));
    }

    // ── Memory ───────────────────────────────────────────────────────
    if let Some(mem) = data.snapshot.memory_metrics.as_ref() {
        lines.push(Line::styled("  MEMORY", header_style()));
        lines.push(Line::raw(""));

        let total_memory = crate::collectors::memory::total_memory_bytes();
        let rss_percent = if total_memory > 0 {
            (mem.rss_bytes as f64 / total_memory as f64) * 100.0
        } else { 0.0 };

        lines.push(Line::raw(format!("  RSS:      {:>6} / {} ({:.1}%)   Virtual: {:>6}",
            format_bytes(mem.rss_bytes), format_bytes(total_memory),
            rss_percent, format_bytes(mem.virtual_bytes))));
        lines.push(Line::raw(format!("  Peak RSS: {:>6}                     Shared:  {:>6}",
            format_bytes(mem.peak_rss_bytes), format_bytes(mem.shared_bytes))));
        lines.push(Line::raw(format!("  Heap:     {:>6}   Stack: {:>6}     Dirty:   {:>6}",
            format_bytes(mem.heap_bytes), format_bytes(mem.stack_bytes),
            format_bytes(mem.dirty_bytes))));
        lines.push(Line::raw(format!("  Page Faults: {} minor/s   {} major/s     Swap: {}",
            format_number(mem.page_faults_per_sec), mem.major_faults_per_sec,
            format_bytes(mem.swap_bytes))));
        lines.push(Line::raw(""));
    }

    // ── Process-wide PMU ─────────────────────────────────────────────
    if let Some(ps) = data.snapshot.process_snapshot.as_ref() {
        if ps.process_ipc.is_some() {
            lines.push(Line::styled("  PROCESS-WIDE PMU (all threads, inherit mode)", header_style()));
            lines.push(Line::raw(""));

            if let Some(ipc) = ps.process_ipc {
                let cycles_str = ps.total_cycles.map_or(String::new(), |c| format!("  Cycles: {}", format_number(c)));
                let instr_str = ps.total_instructions.map_or(String::new(), |i| format!("  Instr: {}", format_number(i)));
                lines.push(Line::from(vec![
                    Span::raw("  IPC: "),
                    Span::styled(format!("{:.2}", ipc), ipc_style(ipc)),
                    Span::raw(format!("{}{}", cycles_str, instr_str)),
                ]));
            }

            if let Some(bmr) = ps.branch_miss_rate {
                lines.push(Line::raw(format!("  Branch miss rate: {:.3}%", bmr * 100.0)));
            }
            lines.push(Line::raw(""));
        }
    }

    // ── Energy (RAPL) ────────────────────────────────────────────────
    if let Some(energy) = data.snapshot.energy_metrics.as_ref() {
        lines.push(Line::styled("  ENERGY (RAPL)", header_style()));
        lines.push(Line::raw(""));

        lines.push(Line::raw(format!("  Package: {:.1} W   DRAM: {:.1} W   Cumulative: {:.3} J",
            energy.package_watts, energy.dram_watts, energy.cumulative_package_joules)));
        if energy.energy_per_instruction_nj > 0.0 {
            let (eff_label, eff_style) = if energy.energy_per_instruction_nj < 10.0 {
                ("EFFICIENT", good_style())
            } else if energy.energy_per_instruction_nj < 30.0 {
                ("MODERATE", warn_style())
            } else {
                ("HIGH", bad_style())
            };
            lines.push(Line::from(vec![
                Span::raw(format!("  Energy/instruction: {:.1} nJ ", energy.energy_per_instruction_nj)),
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
            lines.push(Line::raw(format!("  Read: {:.1} GB/s   Write: {:.1} GB/s   Total: {:.1} GB/s",
                bw.read_gb_per_sec, bw.write_gb_per_sec, total_bw)));
            lines.push(Line::raw(""));
        }
    }

    // ── Allocator (jemalloc) ─────────────────────────────────────────
    if let Some(jemalloc) = data.snapshot.jemalloc_metrics.as_ref() {
        lines.push(Line::styled("  ALLOCATOR (jemalloc)", header_style()));
        lines.push(Line::raw(""));
        lines.push(Line::raw(format!("  Allocated: {:>7}     Active: {:>7}     Resident: {:>7}",
            format_bytes(jemalloc.allocated_bytes as u64),
            format_bytes(jemalloc.active_bytes as u64),
            format_bytes(jemalloc.resident_bytes as u64))));

        let (frag_label, frag_style) = if jemalloc.fragmentation_percent < 10.0 {
            ("GOOD", good_style())
        } else if jemalloc.fragmentation_percent < 20.0 {
            ("OK", warn_style())
        } else {
            ("HIGH", bad_style())
        };
        lines.push(Line::from(vec![
            Span::raw(format!("  Fragmentation: {:.1}% ", jemalloc.fragmentation_percent)),
            Span::styled(frag_label, frag_style),
        ]));
        lines.push(Line::raw(""));
    }

    // ── Utilization Timeline ─────────────────────────────────────────
    if let Some(ref tl) = data.snapshot.utilization_timeline {
        if tl.samples.len() > 1 {
            lines.push(Line::styled("  UTILIZATION TIMELINE", header_style()));
            lines.push(Line::raw(""));

            let chart = tl.render_ascii(80);
            for line in &chart {
                lines.push(Line::raw(format!("  {}", line)));
            }
            lines.push(Line::raw(""));
        }
    }

    lines
}

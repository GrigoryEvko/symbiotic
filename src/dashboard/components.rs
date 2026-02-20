//! Panel tab content renderers — 8 profiling tabs as HTML strings.
//!
//! Each `tab_*()` function returns an HTML fragment (not a full page) that
//! gets embedded inside the corresponding `<div class="tab-pane">` in the shell.
//!
//! These mirror the TUI report tabs but output HTML instead of ratatui `Line`s.

use crate::bench_integration::BenchSnapshot;
use crate::display::{format_bytes, format_number};
use super::shell::escape_html;

/// Maximum recursion depth for rendering region trees.
/// Prevents stack overflow and unreadable nesting in pathological inputs.
#[cfg(feature = "profiling")]
const MAX_REGION_DEPTH: u32 = 16;

/// Render all 8 profiling panel tabs from a snapshot + analysis data.
///
/// Returns `Vec<(&str, String)>` — tab ID and HTML fragment for each.
pub fn render_all_panels(
    snapshot: &BenchSnapshot,
    bottlenecks: &[crate::analysis::Bottleneck],
    insights: &[crate::analysis::insights::Insight],
    attributed_fns: &[crate::correlation::attribution::AttributedFunction],
    #[cfg(feature = "profiling")]
    region_tree: Option<&crate::regions::RegionNode>,
    #[cfg(feature = "line-profiler")]
    hot_lines: &[crate::line_profiler::symbiot::HotLine],
) -> Vec<(&'static str, String)> {
    vec![
        ("overview", tab_overview(snapshot)),
        ("cpu", tab_cpu(
            snapshot,
            attributed_fns,
            #[cfg(feature = "line-profiler")]
            hot_lines,
        )),
        ("cache", tab_cache(snapshot)),
        ("threads", tab_threads(snapshot)),
        ("analysis", tab_analysis(bottlenecks, insights)),
        ("senses", tab_senses(snapshot)),
        ("regions", tab_regions(
            #[cfg(feature = "profiling")]
            region_tree,
        )),
        ("ebpf", tab_ebpf(snapshot)),
        ("timeline", tab_timeline()),
        ("assembly", tab_assembly()),
    ]
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn metric_card(label: &str, value: &str, class: &str) -> String {
    format!(
        "<div class=\"metric-card\"><div class=\"mc-label\">{}</div><div class=\"mc-value {}\">{}</div></div>",
        escape_html(label), class, escape_html(value)
    )
}

fn section(title: &str) -> String {
    format!("<div class=\"section-hdr\">{}</div>", escape_html(title))
}

fn ipc_class(ipc: f64) -> &'static str {
    if ipc >= 2.0 { "good" } else if ipc >= 1.0 { "info" } else if ipc >= 0.5 { "warn" } else { "bad" }
}

fn format_ns(ns: u64) -> String {
    if ns >= 1_000_000_000 {
        format!("{:.2}s", ns as f64 / 1e9)
    } else if ns >= 1_000_000 {
        format!("{:.1}ms", ns as f64 / 1e6)
    } else if ns >= 1_000 {
        format!("{:.0}\u{00B5}s", ns as f64 / 1e3)
    } else {
        format!("{}ns", ns)
    }
}

fn pct_bar(pct: f64, max_width: u32, color: &str) -> String {
    let w = ((pct / 100.0) * max_width as f64).max(0.0).min(max_width as f64) as u32;
    format!(
        "<span class=\"pct-bar\" style=\"width:{}px;background:{}\"></span>",
        w, color
    )
}

fn severity_class(sev: &crate::analysis::Severity) -> &'static str {
    match sev {
        crate::analysis::Severity::Critical => "critical",
        crate::analysis::Severity::Warning => "warning",
        crate::analysis::Severity::Info => "info",
    }
}

fn severity_ord(sev: &crate::analysis::Severity) -> u8 {
    match sev {
        crate::analysis::Severity::Critical => 2,
        crate::analysis::Severity::Warning => 1,
        crate::analysis::Severity::Info => 0,
    }
}

/// Truncate a string to `max_chars` on a character boundary, appending "..."
/// if the string was shortened. Safe for multi-byte UTF-8.
fn truncate_safe(s: &str, max_chars: usize) -> String {
    let char_count = s.chars().count();
    if char_count <= max_chars {
        return s.to_string();
    }
    // Find the byte offset at (max_chars - 3) characters
    let trunc_at = max_chars.saturating_sub(3);
    let byte_offset = s.char_indices()
        .nth(trunc_at)
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    format!("{}...", &s[..byte_offset])
}

/// Truncate a folded stack trace, keeping the leaf (rightmost) function.
/// Splits on ';' delimiter and drops callers from the left until it fits.
fn truncate_stack_keep_leaf(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    // Split on ';', keep frames from the right until budget exhausted
    let frames: Vec<&str> = s.split(';').collect();
    let mut kept = Vec::new();
    let mut budget = max_chars.saturating_sub(4); // room for "...;"
    for frame in frames.iter().rev() {
        let frame_len = frame.chars().count();
        let needed = if kept.is_empty() { frame_len } else { frame_len + 1 }; // +1 for ';'
        if needed > budget {
            break;
        }
        budget -= needed;
        kept.push(*frame);
    }
    kept.reverse();
    if kept.len() < frames.len() {
        format!("...;{}", kept.join(";"))
    } else {
        kept.join(";")
    }
}

/// Render an empty state message with an icon and explanation.
fn empty_state(icon: &str, title: &str, detail: &str) -> String {
    format!(
        "<div class=\"empty-state\"><div class=\"es-icon\">{}</div><div class=\"es-title\">{}</div><div class=\"es-detail\">{}</div></div>",
        icon, escape_html(title), detail
    )
}

// ─── Tab: Overview ────────────────────────────────────────────────────────────

fn tab_overview(snap: &BenchSnapshot) -> String {
    let mut h = String::with_capacity(4096);

    // Metric cards grid
    h.push_str("<div class=\"metric-grid\">");

    // CPU utilization
    if let Some(ps) = snap.process_snapshot.as_ref() {
        h.push_str(&metric_card("Cores Used", &format!("{:.2}", ps.cores_utilized), "info"));
        if let Some(ipc) = ps.process_ipc {
            h.push_str(&metric_card("IPC", &format!("{:.2}", ipc), ipc_class(ipc)));
        }
        if let Some(bmr) = ps.branch_miss_rate {
            let cls = if bmr > 0.05 { "bad" } else if bmr > 0.02 { "warn" } else { "good" };
            h.push_str(&metric_card("Branch Miss", &format!("{:.2}%", bmr * 100.0), cls));
        }
    }

    // Off-CPU percentage (FIX #8: show off-CPU in overview when available)
    if let Some(offcpu) = snap.offcpu_metrics.as_ref() {
        if offcpu.estimated_offcpu_percent > 0.0 {
            let cls = if offcpu.estimated_offcpu_percent > 30.0 { "bad" }
                else if offcpu.estimated_offcpu_percent > 10.0 { "warn" }
                else { "good" };
            h.push_str(&metric_card("Off-CPU", &format!("{:.1}%", offcpu.estimated_offcpu_percent), cls));
        }
    }

    // Memory
    if let Some(mem) = snap.memory_metrics.as_ref() {
        h.push_str(&metric_card("RSS", &format_bytes(mem.rss_bytes), "info"));
        h.push_str(&metric_card("Page Faults/s", &format_number(mem.page_faults_per_sec), ""));
    }

    // Energy
    if let Some(energy) = snap.energy_metrics.as_ref() {
        h.push_str(&metric_card("Package Power", &format!("{:.1} W", energy.package_watts), "info"));
    }

    // Bandwidth
    if let Some(bw) = snap.bandwidth_metrics.as_ref() {
        let total = bw.read_gb_per_sec + bw.write_gb_per_sec;
        if total > 0.0 {
            h.push_str(&metric_card("Mem Bandwidth", &format!("{:.1} GB/s", total), "info"));
        }
    }

    // Jemalloc
    if let Some(je) = snap.jemalloc_metrics.as_ref() {
        let cls = if je.fragmentation_percent > 20.0 { "bad" } else if je.fragmentation_percent > 10.0 { "warn" } else { "good" };
        h.push_str(&metric_card("Alloc Frag", &format!("{:.1}%", je.fragmentation_percent), cls));
    }

    h.push_str("</div>");

    // CPU section
    if let Some(cpu) = snap.cpu_metrics.as_ref() {
        h.push_str(&section("CPU Utilization"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("Frequency", &format!("{:.1} GHz", cpu.frequency_ghz), ""));
        h.push_str(&metric_card("Max Freq", &format!("{:.1} GHz", cpu.max_frequency_ghz), ""));
        h.push_str(&metric_card("User", &format!("{:.1}%", cpu.user_percent), ""));
        h.push_str(&metric_card("System", &format!("{:.1}%", cpu.system_percent), ""));
        h.push_str("</div>");
    }

    // Memory detail
    if let Some(mem) = snap.memory_metrics.as_ref() {
        h.push_str(&section("Memory"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("RSS", &format_bytes(mem.rss_bytes), ""));
        h.push_str(&metric_card("Virtual", &format_bytes(mem.virtual_bytes), ""));
        h.push_str(&metric_card("Peak RSS", &format_bytes(mem.peak_rss_bytes), ""));
        h.push_str(&metric_card("Heap", &format_bytes(mem.heap_bytes), ""));
        h.push_str(&metric_card("Stack", &format_bytes(mem.stack_bytes), ""));
        h.push_str(&metric_card("Swap", &format_bytes(mem.swap_bytes), ""));
        h.push_str("</div>");
    }

    // Process-wide PMU detail
    if let Some(ps) = snap.process_snapshot.as_ref() {
        if ps.total_cycles.is_some() {
            h.push_str(&section("Process-Wide PMU"));
            h.push_str("<div class=\"metric-grid\">");
            if let Some(c) = ps.total_cycles {
                h.push_str(&metric_card("Cycles", &format_number(c), ""));
            }
            if let Some(i) = ps.total_instructions {
                h.push_str(&metric_card("Instructions", &format_number(i), ""));
            }
            if let Some(b) = ps.total_branches {
                h.push_str(&metric_card("Branches", &format_number(b), ""));
            }
            if let Some(bm) = ps.total_branch_misses {
                h.push_str(&metric_card("Branch Misses", &format_number(bm), ""));
            }
            if let Some(bmr) = ps.branch_miss_rate {
                let cls = if bmr > 0.05 { "bad" } else if bmr > 0.02 { "warn" } else { "good" };
                h.push_str(&metric_card("Branch Miss Rate", &format!("{:.3}%", bmr * 100.0), cls));
            }
            h.push_str("</div>");
        }
    }

    // Energy detail
    if let Some(energy) = snap.energy_metrics.as_ref() {
        h.push_str(&section("Energy (RAPL)"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("Package", &format!("{:.1} W", energy.package_watts), ""));
        h.push_str(&metric_card("DRAM", &format!("{:.1} W", energy.dram_watts), ""));
        h.push_str(&metric_card("Cumulative", &format!("{:.3} J", energy.cumulative_package_joules), ""));
        if energy.energy_per_instruction_nj > 0.0 {
            let cls = if energy.energy_per_instruction_nj < 10.0 { "good" } else if energy.energy_per_instruction_nj < 30.0 { "warn" } else { "bad" };
            h.push_str(&metric_card("Energy/Instr", &format!("{:.1} nJ", energy.energy_per_instruction_nj), cls));
        }
        h.push_str("</div>");
    }

    h
}

// ─── Tab: CPU ─────────────────────────────────────────────────────────────────

fn tab_cpu(
    snap: &BenchSnapshot,
    attributed_fns: &[crate::correlation::attribution::AttributedFunction],
    #[cfg(feature = "line-profiler")]
    hot_lines: &[crate::line_profiler::symbiot::HotLine],
) -> String {
    let mut h = String::with_capacity(4096);

    // Pipeline
    if let Some(pipe) = snap.pipeline_metrics.as_ref() {
        h.push_str(&section("CPU Pipeline (PMU, sampling thread)"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("IPC", &format!("{:.2}", pipe.ipc), ipc_class(pipe.ipc)));
        h.push_str(&metric_card("CPI", &format!("{:.2}", pipe.cpi), ""));
        h.push_str(&metric_card("Instructions", &format_number(pipe.instructions), ""));
        h.push_str(&metric_card("Cycles", &format_number(pipe.cycles), ""));
        h.push_str(&metric_card("Branches", &format_number(pipe.branches), ""));
        let bmr_cls = if pipe.branch_miss_rate > 0.05 { "bad" } else if pipe.branch_miss_rate > 0.02 { "warn" } else { "good" };
        h.push_str(&metric_card("Branch Miss", &format!("{:.3}%", pipe.branch_miss_rate * 100.0), bmr_cls));
        h.push_str(&metric_card("Frontend Stall", &format!("{:.1}%", pipe.frontend_stalls_percent), ""));
        h.push_str(&metric_card("Backend Stall", &format!("{:.1}%", pipe.backend_stalls_percent), ""));
        h.push_str("</div>");
    }

    // SIMD
    if let Some(simd) = snap.simd_metrics.as_ref() {
        let total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops + simd.neon_ops + simd.sve_ops;
        if total > 0 {
            h.push_str(&section("SIMD Utilization"));
            h.push_str("<div class=\"metric-grid\">");
            if simd.scalar_ops > 0 || simd.sse_ops > 0 {
                h.push_str(&metric_card("Scalar", &format_number(simd.scalar_ops), ""));
                h.push_str(&metric_card("SSE", &format_number(simd.sse_ops), ""));
                h.push_str(&metric_card("AVX2", &format_number(simd.avx2_ops), ""));
                h.push_str(&metric_card("AVX-512", &format_number(simd.avx512_ops), ""));
            } else {
                h.push_str(&metric_card("NEON", &format_number(simd.neon_ops), ""));
                h.push_str(&metric_card("SVE", &format_number(simd.sve_ops), ""));
            }
            let eff_cls = if simd.vector_efficiency > 70.0 { "good" } else if simd.vector_efficiency > 30.0 { "warn" } else { "bad" };
            h.push_str(&metric_card("Efficiency", &format!("{:.1}%", simd.vector_efficiency), eff_cls));
            h.push_str("</div>");
        }
    }

    // Attributed hot functions (FIX #4: unicode-safe truncation)
    if !attributed_fns.is_empty() {
        h.push_str(&section("Hot Functions (attributed)"));
        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>Function</th><th class=\"r\">CPU%</th><th class=\"r\">Cycles</th>");
        h.push_str("<th class=\"r\">IPC</th><th class=\"r\">BrMiss%</th><th class=\"r\">L1D Miss</th><th class=\"r\">L3 Miss</th><th class=\"r\">Pressure</th>");
        h.push_str("</tr></thead><tbody>");
        for f in attributed_fns {
            let name = truncate_safe(&f.name, 40);
            let press = match f.cache_pressure {
                crate::correlation::attribution::CachePressure::Low => "<span class=\"mc-value good\">OK</span>",
                crate::correlation::attribution::CachePressure::Moderate => "<span class=\"mc-value warn\">!!</span>",
                crate::correlation::attribution::CachePressure::High => "<span class=\"mc-value bad\">XXX</span>",
            };
            let bmr_cls = if f.est_branch_miss_rate > 0.05 { "bad" } else if f.est_branch_miss_rate > 0.02 { "warn" } else { "" };
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td class=\"r\">{:.1}%</td><td class=\"r\">{}</td><td class=\"r\">{:.2}</td><td class=\"r mc-value {}\">{:.2}%</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td></tr>",
                escape_html(&name), f.cpu_percent, format_number(f.est_cycles),
                f.est_ipc, bmr_cls, f.est_branch_miss_rate * 100.0,
                format_number(f.est_l1d_misses), format_number(f.est_l3_misses), press
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Hot Lines (FIX #11: show top 10 hottest lines from line profiler)
    #[cfg(feature = "line-profiler")]
    if !hot_lines.is_empty() {
        let top_n = 10;
        let displayed = &hot_lines[..hot_lines.len().min(top_n)];
        // Determine which extra event columns have data (only for displayed rows)
        let has_dtlb = displayed.iter().any(|hl| hl.metrics.dtlb_misses > 0);
        let has_ibs = displayed.iter().any(|hl| hl.metrics.ibs_op + hl.metrics.ibs_fetch > 0);
        let has_pgf = displayed.iter().any(|hl| hl.metrics.page_fault_maj > 0);
        let has_mig = displayed.iter().any(|hl| hl.metrics.cpu_migration > 0);
        let has_aln = displayed.iter().any(|hl| hl.metrics.alignment_fault > 0);

        h.push_str(&section("Hot Lines (line profiler)"));
        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>File:Line</th><th>Function</th><th class=\"r\">Cycles%</th>");
        h.push_str("<th class=\"r\">Cycles</th><th class=\"r\">L1D</th><th class=\"r\">LLC</th><th class=\"r\">BrMiss</th>");
        if has_dtlb { h.push_str("<th class=\"r\">DTLB</th>"); }
        if has_ibs  { h.push_str("<th class=\"r\">IBS</th>"); }
        if has_pgf  { h.push_str("<th class=\"r\">PgF</th>"); }
        if has_mig  { h.push_str("<th class=\"r\">Mig</th>"); }
        if has_aln  { h.push_str("<th class=\"r\">Aln</th>"); }
        h.push_str("</tr></thead><tbody>");
        for hl in hot_lines.iter().take(top_n) {
            let filename = std::path::Path::new(&hl.file)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| hl.file.clone());
            let loc = format!("{}:{}", filename, hl.line);
            let func_name = truncate_safe(&hl.function, 30);
            let pct_cls = if hl.cycle_pct > 10.0 { "bad" } else if hl.cycle_pct > 3.0 { "warn" } else { "" };
            h.push_str(&format!(
                "<tr><td class=\"mono\"><a href=\"#\" data-file=\"{}\" data-line=\"{}\" class=\"hot-line-link\">{}</a></td>\
                 <td class=\"mono\">{}</td><td class=\"r mc-value {}\">{:.1}%</td>\
                 <td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td>",
                escape_html(&hl.file), hl.line,
                escape_html(&loc), escape_html(&func_name),
                pct_cls, hl.cycle_pct,
                format_number(hl.metrics.cycles),
                format_number(hl.metrics.l1d_misses),
                format_number(hl.metrics.llc_misses),
                format_number(hl.metrics.branch_misses),
            ));
            if has_dtlb { h.push_str(&format!("<td class=\"r\">{}</td>", format_number(hl.metrics.dtlb_misses))); }
            if has_ibs  { h.push_str(&format!("<td class=\"r\">{}</td>", format_number(hl.metrics.ibs_op + hl.metrics.ibs_fetch))); }
            if has_pgf  { h.push_str(&format!("<td class=\"r\">{}</td>", format_number(hl.metrics.page_fault_maj))); }
            if has_mig  { h.push_str(&format!("<td class=\"r\">{}</td>", format_number(hl.metrics.cpu_migration))); }
            if has_aln  { h.push_str(&format!("<td class=\"r\">{}</td>", format_number(hl.metrics.alignment_fault))); }
            h.push_str("</tr>");
        }
        h.push_str("</tbody></table>");
    }

    // Off-CPU
    if let Some(offcpu) = snap.offcpu_metrics.as_ref() {
        if offcpu.context_switches_per_sec > 0 {
            h.push_str(&section("Off-CPU Analysis"));
            h.push_str("<div class=\"metric-grid\">");
            let cs_cls = if offcpu.context_switches_per_sec > 10000 { "bad" } else if offcpu.context_switches_per_sec > 1000 { "warn" } else { "good" };
            h.push_str(&metric_card("Context Switches/s", &format_number(offcpu.context_switches_per_sec), cs_cls));
            h.push_str(&metric_card("Off-CPU", &format!("{:.1}%", offcpu.estimated_offcpu_percent), ""));
            h.push_str("</div>");
        }
    }

    if h.is_empty() {
        h.push_str(&empty_state(
            "&#128202;",
            "No CPU pipeline data",
            "Enable the <code>pmu</code> feature for hardware counter profiling. \
             PMU data requires <code>perf_event_paranoid &lt;= 1</code> or root.",
        ));
    }
    h
}

// ─── Tab: Cache ───────────────────────────────────────────────────────────────

fn tab_cache(snap: &BenchSnapshot) -> String {
    let mut h = String::with_capacity(2048);

    if let Some(cache) = snap.cache_metrics.as_ref() {
        h.push_str(&section("Cache Hierarchy"));
        h.push_str("<div class=\"metric-grid\">");

        let l1d_cls = if cache.l1d_miss_rate > 5.0 { "bad" } else if cache.l1d_miss_rate > 2.0 { "warn" } else { "good" };
        h.push_str(&metric_card("L1D Miss Rate", &format!("{:.2}%", cache.l1d_miss_rate), l1d_cls));

        let l3_cls = if cache.l3_miss_rate > 10.0 { "bad" } else if cache.l3_miss_rate > 3.0 { "warn" } else { "good" };
        h.push_str(&metric_card("L3 Miss Rate", &format!("{:.2}%", cache.l3_miss_rate), l3_cls));

        let dtlb_cls = if cache.dtlb_miss_rate > 1.0 { "bad" } else if cache.dtlb_miss_rate > 0.3 { "warn" } else { "good" };
        h.push_str(&metric_card("DTLB Miss Rate", &format!("{:.3}%", cache.dtlb_miss_rate), dtlb_cls));

        h.push_str("</div>");

        // Detailed table (FIX #10: add cycle cost estimation column)
        // Typical cycle penalties: L1D=4cy, L1I=4cy, L2=12cy, L3=40cy, DTLB=7cy, ITLB=7cy
        // L1D/L1I miss penalty goes to L2 (12cy), L2 miss → L3 (40cy), L3 miss → DRAM (200cy)
        // For each level we show misses * next-level penalty to estimate wasted cycles.
        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>Level</th><th class=\"r\">Refs</th><th class=\"r\">Misses</th><th class=\"r\">Miss Rate</th><th class=\"r\">Est. Penalty</th><th>Bar</th>");
        h.push_str("</tr></thead><tbody>");

        // (name, refs, misses, rate, miss_penalty_cycles)
        let rows: [(&str, u64, u64, f64, u64); 6] = [
            ("L1D", cache.l1d_refs, cache.l1d_misses, cache.l1d_miss_rate, 12),   // miss → L2
            ("L1I", cache.l1i_refs, cache.l1i_misses, cache.l1i_miss_rate, 12),   // miss → L2
            ("L2",  cache.l2_refs,  cache.l2_misses,  cache.l2_miss_rate,  40),    // miss → L3
            ("L3",  cache.l3_refs,  cache.l3_misses,  cache.l3_miss_rate,  200),   // miss → DRAM
            ("DTLB", cache.dtlb_refs, cache.dtlb_misses, cache.dtlb_miss_rate, 7),// TLB walk
            ("ITLB", cache.itlb_refs, cache.itlb_misses, cache.itlb_miss_rate, 7),// TLB walk
        ];
        for (name, refs, misses, rate, penalty) in rows {
            let color = if rate > 5.0 { "var(--critical)" } else if rate > 1.0 { "var(--warning)" } else { "var(--good)" };
            let cost_cycles = misses.saturating_mul(penalty);
            let cost_str = format!("{} cy ({}cy x {})", format_number(cost_cycles), penalty, format_number(misses));
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{:.3}%</td><td class=\"r\" style=\"font-size:0.85em;color:var(--comment)\">{}</td><td>{}</td></tr>",
                name, format_number(refs), format_number(misses), rate, cost_str, pct_bar(rate, 80, color)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Memory load latency
    if let Some(ml) = snap.mem_latency_metrics.as_ref() {
        if ml.total_samples > 0 {
            h.push_str(&section("Memory Load Latency (IBS/PEBS)"));
            h.push_str("<div class=\"metric-grid\">");
            let lat_cls = if ml.avg_latency_cycles > 200.0 { "bad" } else if ml.avg_latency_cycles > 100.0 { "warn" } else { "good" };
            h.push_str(&metric_card("Avg Latency", &format!("{:.0} cycles", ml.avg_latency_cycles), lat_cls));
            h.push_str(&metric_card("P50", &format!("{} cy", ml.p50_latency_cycles), ""));
            h.push_str(&metric_card("P99", &format!("{} cy", ml.p99_latency_cycles), ""));
            h.push_str(&metric_card("Max", &format!("{} cy", ml.max_latency_cycles), ""));
            h.push_str(&metric_card("Samples", &format_number(ml.total_samples), ""));
            h.push_str("</div>");

            // Source breakdown
            let total = ml.loads_from_l1 + ml.loads_from_l2 + ml.loads_from_l3 + ml.loads_from_dram + ml.loads_from_other;
            if total > 0 {
                h.push_str("<table class=\"data-tbl\"><thead><tr><th>Source</th><th class=\"r\">Loads</th><th class=\"r\">%</th><th>Bar</th></tr></thead><tbody>");
                let sources = [
                    ("L1", ml.loads_from_l1),
                    ("L2", ml.loads_from_l2),
                    ("L3", ml.loads_from_l3),
                    ("DRAM", ml.loads_from_dram),
                    ("Other", ml.loads_from_other),
                ];
                for (name, count) in sources {
                    let pct = count as f64 / total as f64 * 100.0;
                    let color = if name == "DRAM" { "var(--critical)" } else { "var(--info)" };
                    h.push_str(&format!(
                        "<tr><td>{}</td><td class=\"r\">{}</td><td class=\"r\">{:.1}%</td><td>{}</td></tr>",
                        name, format_number(count), pct, pct_bar(pct, 100, color)
                    ));
                }
                h.push_str("</tbody></table>");
            }
        }
    }

    if h.is_empty() {
        h.push_str(&empty_state(
            "&#128451;",
            "No cache data",
            "Enable the <code>pmu</code> feature for cache hierarchy profiling. \
             Requires hardware performance counters (L1, L2, L3, TLB).",
        ));
    }
    h
}

// ─── Tab: Threads ─────────────────────────────────────────────────────────────

fn tab_threads(snap: &BenchSnapshot) -> String {
    let mut h = String::with_capacity(2048);

    if let Some(tm) = snap.thread_metrics.as_ref() {
        h.push_str(&section("Thread Pool"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("Total", &tm.total_threads.to_string(), ""));
        h.push_str(&metric_card("Active", &tm.active_threads.to_string(), "info"));
        h.push_str("</div>");

        // Thread table (FIX #3: wrap pct_bar and percentage in proper nested elements)
        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>ID</th><th>Name</th><th class=\"r\">Work%</th><th>Function</th><th class=\"r\">Core</th>");
        h.push_str("</tr></thead><tbody>");

        let mut threads: Vec<_> = tm.threads.iter().collect();
        threads.sort_by(|a, b| b.work_percent.partial_cmp(&a.work_percent).unwrap_or(std::cmp::Ordering::Equal));

        for t in &threads {
            let work_cls = if t.work_percent > 80.0 { "good" } else if t.work_percent > 20.0 { "info" } else { "" };
            let core_str = t.cpu.map_or("--".to_string(), |c| c.to_string());
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"r\"><div style=\"display:flex;align-items:center;justify-content:flex-end;gap:4px\">{}<span class=\"mc-value {}\">{:.1}%</span></div></td><td class=\"mono\">{}</td><td class=\"r\">{}</td></tr>",
                escape_html(&t.id), escape_html(&t.name),
                pct_bar(t.work_percent, 60, "var(--good)"), work_cls, t.work_percent,
                escape_html(&t.function), core_str
            ));
        }
        h.push_str("</tbody></table>");
    } else {
        h.push_str(&empty_state(
            "&#129525;",
            "No thread data",
            "Enable the <code>threads</code> option in <code>ProfilerConfig</code> to monitor thread activity. \
             Reads from <code>/proc/self/task</code>.",
        ));
    }
    h
}

// ─── Tab: Analysis ────────────────────────────────────────────────────────────

fn tab_analysis(
    bottlenecks: &[crate::analysis::Bottleneck],
    insights: &[crate::analysis::insights::Insight],
) -> String {
    let mut h = String::with_capacity(2048);

    // Bottlenecks
    if !bottlenecks.is_empty() {
        h.push_str(&section("Bottlenecks (TMA)"));
        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>Type</th><th>Location</th><th class=\"r\">Impact</th><th>Bar</th>");
        h.push_str("</tr></thead><tbody>");
        for b in bottlenecks {
            let type_str = format!("{:?}", b.type_);
            let color = if b.impact_percent > 30.0 { "var(--critical)" } else { "var(--warning)" };
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"r\">{:.1}%</td><td>{}</td></tr>",
                escape_html(&type_str), escape_html(&b.location), b.impact_percent,
                pct_bar(b.impact_percent, 80, color)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Insights (FIX #7: sort by severity — Critical first, then Warning, then Info)
    if !insights.is_empty() {
        let mut sorted_insights: Vec<_> = insights.iter().collect();
        sorted_insights.sort_by(|a, b| severity_ord(&b.severity).cmp(&severity_ord(&a.severity)));

        h.push_str(&section("Insights"));
        for ins in sorted_insights {
            let cls = severity_class(&ins.severity);
            let sev_label = match ins.severity {
                crate::analysis::Severity::Critical => "CRITICAL",
                crate::analysis::Severity::Warning => "WARNING",
                crate::analysis::Severity::Info => "INFO",
            };
            h.push_str(&format!(
                "<div class=\"insight-card {}\"><span class=\"ic-sev {}\">{}</span><div class=\"ic-msg\">{}</div><div class=\"ic-sug\">{}</div></div>",
                cls, cls, sev_label, escape_html(&ins.message), escape_html(&ins.suggestion)
            ));
        }
    }

    if bottlenecks.is_empty() && insights.is_empty() {
        h.push_str(&empty_state(
            "&#128269;",
            "No analysis data",
            "Analysis requires PMU pipeline and cache metrics. Enable the <code>pmu</code> feature \
             and ensure hardware counters are accessible (<code>perf_event_paranoid &lt;= 1</code>).",
        ));
    }
    h
}

// ─── Tab: Senses ──────────────────────────────────────────────────────────────

fn tab_senses(snap: &BenchSnapshot) -> String {
    let mut h = String::with_capacity(4096);

    let senses = match snap.sensory_snapshot.as_ref() {
        Some(s) => s,
        None => {
            h.push_str(&empty_state(
                "&#129504;",
                "No sensory data",
                "The sensory system reads from <code>/proc/self</code> (identity, memory maps, FDs, \
                 network, scheduler). It activates automatically when the profiler starts. \
                 Requires Linux.",
            ));
            return h;
        }
    };

    // Identity
    let id = &senses.identity;
    h.push_str(&section("Identity"));
    h.push_str("<div class=\"metric-grid\">");
    h.push_str(&metric_card("PID", &id.pid.to_string(), ""));
    h.push_str(&metric_card("Threads", &id.threads.to_string(), ""));
    h.push_str(&metric_card("Executable", &id.exe, ""));
    h.push_str("</div>");

    // Memory
    let mem = &senses.memory;
    h.push_str(&section("Memory Map"));
    h.push_str("<div class=\"metric-grid\">");
    h.push_str(&metric_card("RSS", &format_bytes(mem.aggregate.rss_bytes), ""));
    h.push_str(&metric_card("PSS", &format_bytes(mem.aggregate.pss_bytes), ""));
    h.push_str(&metric_card("Anonymous", &format_bytes(mem.aggregate.anonymous_bytes), ""));
    h.push_str(&metric_card("Regions", &mem.regions.len().to_string(), ""));
    h.push_str(&metric_card("Page Faults (minor)", &format_number(mem.page_faults_minor), ""));
    h.push_str(&metric_card("Page Faults (major)", &format_number(mem.page_faults_major), ""));
    h.push_str("</div>");

    // Files
    let files = &senses.files;
    h.push_str(&section("File Descriptors"));
    h.push_str("<div class=\"metric-grid\">");
    h.push_str(&metric_card("Open FDs", &files.open_fds.len().to_string(), ""));
    {
        let io = &files.io_counters;
        h.push_str(&metric_card("Disk Read", &format_bytes(io.disk_read_bytes), ""));
        h.push_str(&metric_card("Disk Write", &format_bytes(io.disk_write_bytes), ""));
    }
    h.push_str("</div>");

    if !files.open_fds.is_empty() {
        h.push_str("<table class=\"data-tbl\"><thead><tr><th>FD</th><th>Type</th><th>Path/Target</th></tr></thead><tbody>");
        for fd in files.open_fds.iter().take(30) {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                fd.fd, escape_html(&fd.fd_type.to_string()), escape_html(&fd.path)
            ));
        }
        if files.open_fds.len() > 30 {
            h.push_str(&format!("<tr><td colspan=\"3\" style=\"color:var(--comment)\">... and {} more</td></tr>", files.open_fds.len() - 30));
        }
        h.push_str("</tbody></table>");
    }

    // Network
    let net = &senses.network;
    h.push_str(&section("Network"));
    h.push_str("<div class=\"metric-grid\">");
    h.push_str(&metric_card("TCP Conns", &net.summary.tcp_established.to_string(), ""));
    h.push_str(&metric_card("TX Bytes", &format_bytes(net.summary.tx_bytes), ""));
    h.push_str(&metric_card("RX Bytes", &format_bytes(net.summary.rx_bytes), ""));
    if net.summary.tcp_retransmit_count > 0 {
        h.push_str(&metric_card("Retransmits", &net.summary.tcp_retransmit_count.to_string(), "warn"));
    }
    h.push_str("</div>");

    // Scheduler
    let sched = &senses.scheduler;
    h.push_str(&section("Scheduler"));
    h.push_str("<div class=\"metric-grid\">");
    h.push_str(&metric_card("Vol CS", &format_number(sched.process.voluntary_switches), ""));
    h.push_str(&metric_card("Invol CS", &format_number(sched.process.involuntary_switches), ""));
    h.push_str(&metric_card("Run Time", &format!("{:.1}ms", sched.process.run_time_ns as f64 / 1e6), ""));
    h.push_str(&metric_card("Wait Time", &format!("{:.1}ms", sched.process.wait_time_ns as f64 / 1e6), ""));
    h.push_str("</div>");

    // Health
    let health = &senses.health;
    h.push_str(&section("Health"));
    h.push_str("<div class=\"metric-grid\">");
    let oom_cls = if health.oom_kill_us > 0 { "bad" } else { "good" };
    h.push_str(&metric_card("OOM Kill", &health.oom_kill_us.to_string(), oom_cls));
    h.push_str(&metric_card("Fatal Signals", &health.signal_fatal_count.to_string(), if health.signal_fatal_count > 0 { "bad" } else { "good" }));
    h.push_str("</div>");

    h
}

// ─── Tab: Regions ─────────────────────────────────────────────────────────────

fn tab_regions(
    #[cfg(feature = "profiling")]
    region_tree: Option<&crate::regions::RegionNode>,
) -> String {
    let mut h = String::with_capacity(2048);

    #[cfg(feature = "profiling")]
    {
        match region_tree {
            Some(root) if !root.children.is_empty() => {
                h.push_str(&section("Region Tree"));
                h.push_str("<div class=\"region-tree\">");
                for child in &root.children {
                    render_region_node(&mut h, child, root.counters.cycles, 0);
                }
                h.push_str("</div>");
            }
            _ => {
                h.push_str(&empty_state(
                    "&#127795;",
                    "No region data",
                    "Use <code>region!(\"name\", { ... })</code> or <code>#[profile]</code> to \
                     instrument code regions. Regions track per-block PMU counters, wall time, \
                     and allocation counts.",
                ));
            }
        }
    }

    #[cfg(not(feature = "profiling"))]
    {
        h.push_str(&empty_state(
            "&#127795;",
            "Region profiling disabled",
            "Compile with the <code>profiling</code> feature to enable region instrumentation.",
        ));
    }

    h
}

/// Render a single region tree node recursively, with a depth limit (FIX #5).
#[cfg(feature = "profiling")]
fn render_region_node(h: &mut String, node: &crate::regions::RegionNode, total_cycles: u64, depth: u32) {
    if depth >= MAX_REGION_DEPTH {
        h.push_str(&format!(
            "<div class=\"region-node\" style=\"margin-left:{}px\"><div class=\"region-detail\" style=\"color:var(--warning)\">... tree truncated at depth {} ...</div></div>",
            depth * 16, MAX_REGION_DEPTH
        ));
        return;
    }

    let ipc = node.counters.ipc();
    let ipc_cls = ipc_class(ipc);
    let cycle_pct = if total_cycles > 0 {
        node.counters.cycles as f64 / total_cycles as f64 * 100.0
    } else { 0.0 };
    let has_children = !node.children.is_empty();
    let collapse_cls = if has_children { "" } else { " collapsed" };

    h.push_str(&format!("<div class=\"region-node\" style=\"margin-left:{}px\">", depth * 16));
    h.push_str(&format!("<div class=\"region-hdr{}\">", collapse_cls));
    if has_children {
        h.push_str("<span class=\"region-arrow\">&#9660;</span>");
    } else {
        h.push_str("<span class=\"region-arrow\" style=\"visibility:hidden\">&#9660;</span>");
    }
    h.push_str(&format!(
        "<span class=\"region-name\">{}</span> ",
        escape_html(&node.name)
    ));
    h.push_str(&format!(
        "<span class=\"region-ipc mc-value {}\">{:.2} IPC</span>",
        ipc_cls, ipc
    ));
    h.push_str(&format!(
        " <span style=\"color:var(--comment)\">{:.1}% &bull; {} cy &bull; {} calls</span>",
        cycle_pct, format_number(node.counters.cycles), format_number(node.call_count)
    ));
    h.push_str("</div>");

    // Details — each metric is a separate <span> for correct flex wrapping
    h.push_str("<div class=\"region-detail\">");
    h.push_str(&format!("<span>Wall: {}</span>", format_ns(node.counters.wall_time_ns)));
    h.push_str(&format!("<span>Instr: {}</span>", format_number(node.counters.instructions)));
    if node.counters.branches > 0 {
        h.push_str(&format!("<span>Br: {}</span>", format_number(node.counters.branches)));
    }
    if node.counters.branch_misses > 0 {
        let miss_rate = node.counters.branch_miss_rate();
        h.push_str(&format!("<span>BrMiss: {} ({:.2}%)</span>", format_number(node.counters.branch_misses), miss_rate * 100.0));
    }
    if node.counters.l1d_misses > 0 {
        h.push_str(&format!("<span>L1D miss: {}</span>", format_number(node.counters.l1d_misses)));
    }
    if node.counters.llc_misses > 0 {
        h.push_str(&format!("<span>LLC miss: {}</span>", format_number(node.counters.llc_misses)));
    }
    if node.counters.alloc_count > 0 {
        h.push_str(&format!("<span>Allocs: {} ({})</span>", format_number(node.counters.alloc_count), format_bytes(node.counters.alloc_bytes)));
    }
    if node.counters.dealloc_count > 0 && node.counters.dealloc_count != node.counters.alloc_count {
        h.push_str(&format!("<span>Deallocs: {}</span>", format_number(node.counters.dealloc_count)));
    }
    // Kernel-side SenseDelta (page faults, context switches, futex, IO)
    let sd = &node.counters.senses;
    if !sd.is_empty() {
        if sd.page_faults_major > 0 {
            h.push_str(&format!("<span>MajPF: {}</span>", format_number(sd.page_faults_major)));
        }
        if sd.page_faults_minor > 0 {
            h.push_str(&format!("<span>MinPF: {}</span>", format_number(sd.page_faults_minor)));
        }
        if sd.ctx_voluntary > 0 {
            h.push_str(&format!("<span>VolCS: {}</span>", format_number(sd.ctx_voluntary)));
        }
        if sd.ctx_involuntary > 0 {
            h.push_str(&format!("<span>InvCS: {}</span>", format_number(sd.ctx_involuntary)));
        }
        if sd.futex_wait_ns > 0 {
            h.push_str(&format!("<span>Futex: {}</span>", format_ns(sd.futex_wait_ns)));
        }
        if sd.io_read_bytes > 0 {
            h.push_str(&format!("<span>IOrd: {}</span>", format_bytes(sd.io_read_bytes)));
        }
        if sd.io_write_bytes > 0 {
            h.push_str(&format!("<span>IOwr: {}</span>", format_bytes(sd.io_write_bytes)));
        }
        if sd.disk_io_latency_ns > 0 {
            h.push_str(&format!("<span>Disk IO: {}</span>", format_ns(sd.disk_io_latency_ns)));
        }
    }
    h.push_str("</div>");

    // Children
    if has_children {
        h.push_str("<div class=\"region-children\">");
        for child in &node.children {
            render_region_node(h, child, total_cycles, depth + 1);
        }
        h.push_str("</div>");
    }
    h.push_str("</div>");
}

// ─── Tab: eBPF ────────────────────────────────────────────────────────────────

fn tab_ebpf(snap: &BenchSnapshot) -> String {
    let mut h = String::with_capacity(4096);

    let ebpf = match snap.ebpf_snapshot.as_ref() {
        Some(e) => e,
        None => {
            h.push_str(&empty_state(
                "&#128029;",
                "No eBPF data",
                "Enable the <code>ebpf</code> feature and run as root. \
                 eBPF captures syscall latency, off-CPU stacks, and lock contention \
                 from kernel-side tracepoints.",
            ));
            return h;
        }
    };

    // Syscall stats (FIX #9: sort by total_ns descending)
    if !ebpf.syscall_stats.is_empty() {
        let mut sorted_syscalls: Vec<_> = ebpf.syscall_stats.iter().collect();
        sorted_syscalls.sort_by(|a, b| b.total_ns.cmp(&a.total_ns));

        h.push_str(&section("Syscall Latency"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("Total Syscalls", &format_number(ebpf.total_syscalls), ""));
        h.push_str(&metric_card("In-Kernel Time", &format!("{:.1}ms", ebpf.total_syscall_ns as f64 / 1e6), ""));
        h.push_str("</div>");

        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>Syscall</th><th class=\"r\">Count</th><th class=\"r\">Total &#9660;</th><th class=\"r\">Avg</th><th class=\"r\">Max</th>");
        h.push_str("</tr></thead><tbody>");
        for sc in sorted_syscalls.iter().take(20) {
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td></tr>",
                escape_html(&sc.name), format_number(sc.count),
                format_ns(sc.total_ns), format_ns(sc.avg_ns), format_ns(sc.max_ns)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Off-CPU stacks (FIX #6: truncate from caller side, keep leaf function)
    if !ebpf.offcpu_stacks.is_empty() {
        h.push_str(&section("Off-CPU Stacks"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("Context Switches", &format_number(ebpf.total_context_switches), ""));
        h.push_str(&metric_card("Off-CPU Time", &format!("{:.1}ms", ebpf.total_offcpu_ns as f64 / 1e6), ""));
        h.push_str("</div>");

        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>Stack</th><th class=\"r\">Count</th><th class=\"r\">Total</th><th class=\"r\">Max</th>");
        h.push_str("</tr></thead><tbody>");
        for entry in ebpf.offcpu_stacks.iter().take(15) {
            let stack = truncate_stack_keep_leaf(&entry.stack_folded, 80);
            let cls = if entry.total_ns > 10_000_000 { " style=\"color:var(--warning)\"" } else { "" };
            h.push_str(&format!(
                "<tr><td class=\"mono\"{}>{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td></tr>",
                cls, escape_html(&stack), format_number(entry.count),
                format_ns(entry.total_ns), format_ns(entry.max_ns)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Lock contentions (also use safe stack truncation)
    if !ebpf.lock_contentions.is_empty() {
        h.push_str(&section("Lock Contentions"));
        h.push_str("<div class=\"metric-grid\">");
        h.push_str(&metric_card("Lock Waits", &format_number(ebpf.total_lock_waits), ""));
        h.push_str(&metric_card("Total Wait", &format!("{:.1}ms", ebpf.total_lock_wait_ns as f64 / 1e6), ""));
        h.push_str("</div>");

        h.push_str("<table class=\"data-tbl\"><thead><tr>");
        h.push_str("<th>Address</th><th>Stack</th><th class=\"r\">Count</th><th class=\"r\">Total Wait</th><th class=\"r\">Max Wait</th>");
        h.push_str("</tr></thead><tbody>");
        for lock in ebpf.lock_contentions.iter().take(10) {
            let stack = truncate_stack_keep_leaf(&lock.stack_folded, 60);
            h.push_str(&format!(
                "<tr><td class=\"mono\">{:#x}</td><td class=\"mono\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td><td class=\"r\">{}</td></tr>",
                lock.addr, escape_html(&stack), format_number(lock.count),
                format_ns(lock.total_wait_ns), format_ns(lock.max_wait_ns)
            ));
        }
        h.push_str("</tbody></table>");
    }

    if ebpf.syscall_stats.is_empty() && ebpf.offcpu_stacks.is_empty() && ebpf.lock_contentions.is_empty() {
        h.push_str(&empty_state(
            "&#128029;",
            "eBPF profiler attached but no events captured",
            "The eBPF probes are loaded but no syscall, scheduling, or lock events \
             were observed during the profiling window. This can happen for short \
             compute-only workloads.",
        ));
    }

    h
}

// ─── Public convenience wrappers for live dashboard tab refresh ───────────────

/// Render overview tab from snapshot only (live mode).
pub fn tab_overview_from_snapshot(snap: &BenchSnapshot) -> String {
    tab_overview(snap)
}

/// Render CPU tab from snapshot only (no attributed functions or hot lines in live mode).
pub fn tab_cpu_from_snapshot(snap: &BenchSnapshot) -> String {
    tab_cpu(
        snap,
        &[],
        #[cfg(feature = "line-profiler")]
        &[],
    )
}

/// Render cache tab from snapshot.
pub fn tab_cache_from_snapshot(snap: &BenchSnapshot) -> String {
    tab_cache(snap)
}

/// Render threads tab from snapshot.
pub fn tab_threads_from_snapshot(snap: &BenchSnapshot) -> String {
    tab_threads(snap)
}

/// Render analysis tab from cached analysis data.
#[cfg(feature = "server")]
pub fn tab_analysis_from_cache(cache: &crate::server::state::AnalysisCache) -> String {
    tab_analysis(&cache.bottlenecks, &cache.insights)
}

/// Render senses tab from snapshot.
pub fn tab_senses_from_snapshot(snap: &BenchSnapshot) -> String {
    tab_senses(snap)
}

/// Render regions tab from live registry (not snapshot).
pub fn tab_regions_live() -> String {
    #[cfg(feature = "profiling")]
    {
        let tree = crate::regions::RegionRegistry::global().merged_tree();
        let tree_ref = if tree.children.is_empty() { None } else { Some(&tree) };
        tab_regions(tree_ref)
    }
    #[cfg(not(feature = "profiling"))]
    {
        tab_regions()
    }
}

/// Render eBPF tab from snapshot.
pub fn tab_ebpf_from_snapshot(snap: &BenchSnapshot) -> String {
    tab_ebpf(snap)
}

/// Render timeline tab (live mode).
pub fn tab_timeline_live() -> String {
    tab_timeline()
}

/// Render assembly tab (live mode).
pub fn tab_assembly_live() -> String {
    tab_assembly()
}

// ─── Timeline tab (T6) ──────────────────────────────────────────────────────

/// nsys-style timeline — canvas swimlane rendered in JS from embedded JSON.
///
/// The HTML here is a container; all rendering is done client-side in JS.
/// Timeline JSON is embedded in a `<script type="application/json">` block
/// and painted on a `<canvas>` element.
fn tab_timeline() -> String {
    let mut h = String::with_capacity(4096);

    h.push_str(&section("Event Timeline"));

    h.push_str(r#"<div class="timeline-container" style="position:relative;height:100%;min-height:400px">"#);

    // Controls bar
    h.push_str(r#"<div class="tl-controls" style="display:flex;gap:8px;padding:4px 0;align-items:center;font-size:12px">"#);
    h.push_str(r#"<button id="tl-zoom-in" class="tl-btn" title="Zoom In">+</button>"#);
    h.push_str(r#"<button id="tl-zoom-out" class="tl-btn" title="Zoom Out">&minus;</button>"#);
    h.push_str(r#"<button id="tl-fit" class="tl-btn" title="Fit All">Fit</button>"#);
    h.push_str(r#"<span id="tl-info" style="color:var(--comment);margin-left:auto"></span>"#);
    h.push_str("</div>");

    // Canvas for swimlane rendering
    h.push_str(r#"<canvas id="tl-canvas" style="width:100%;height:calc(100% - 60px);background:var(--bg-dark);border:1px solid var(--border);cursor:crosshair"></canvas>"#);

    // Tooltip (positioned absolutely)
    h.push_str(r#"<div id="tl-tooltip" style="display:none;position:absolute;background:var(--bg-panel);border:1px solid var(--border);padding:6px 10px;border-radius:4px;font-size:11px;pointer-events:none;z-index:100;max-width:300px;box-shadow:0 2px 8px rgba(0,0,0,0.3)"></div>"#);

    // Overview minimap
    h.push_str(r#"<canvas id="tl-overview" style="width:100%;height:24px;background:var(--bg-darker);margin-top:4px;cursor:pointer"></canvas>"#);

    h.push_str("</div>");

    // Empty state (shown when no timeline data)
    h.push_str(r#"<div id="tl-empty" class="empty-state" style="display:none">"#);
    h.push_str("<div>No timeline data available.</div>");
    h.push_str("<div style=\"font-size:12px;color:var(--comment);margin-top:8px\">Enable <code>profiling</code> + <code>ebpf</code> features for full timeline capture.</div>");
    h.push_str("</div>");

    // Legend
    h.push_str(r#"<div class="tl-legend" style="display:flex;gap:16px;padding:8px 0;font-size:11px;color:var(--comment)">"#);
    for (color, label) in &[
        ("#78dce8", "Regions"),
        ("#7a7a7a", "Off-CPU"),
        ("#ffd866", "Syscalls"),
        ("#ff6188", "Locks"),
        ("#ab9df2", "PMU"),
    ] {
        h.push_str(&format!(
            r#"<span><span style="display:inline-block;width:10px;height:10px;background:{};border-radius:2px;margin-right:4px;vertical-align:middle"></span>{}</span>"#,
            color, label
        ));
    }
    h.push_str("</div>");

    h
}

// ─── Assembly tab (V1) ──────────────────────────────────────────────────────

/// Multi-level code view — 4-pane viewer rendered in JS from embedded bundle.
///
/// Layout: Source | MIR | LLVM IR | x86 ASM, with bidirectional linking.
/// The panes are populated client-side from the multi-level bundle JSON.
fn tab_assembly() -> String {
    let mut h = String::with_capacity(4096);

    h.push_str(&section("Multi-Level Code View"));

    // Function selector
    h.push_str(r#"<div class="ml-controls" style="display:flex;gap:8px;padding:4px 0;align-items:center;font-size:12px">"#);
    h.push_str(r#"<label style="color:var(--comment)">Function:</label>"#);
    h.push_str(r#"<select id="ml-func-select" style="flex:1;max-width:500px;background:var(--bg-dark);color:var(--fg);border:1px solid var(--border);padding:4px 8px;font-family:inherit;font-size:12px">"#);
    h.push_str(r#"<option value="">Loading...</option>"#);
    h.push_str("</select>");

    // Pane toggle buttons
    h.push_str(r#"<div style="display:flex;gap:4px;margin-left:auto">"#);
    for (id, label) in &[("src", "Source"), ("mir", "MIR"), ("ir", "IR"), ("asm", "ASM")] {
        h.push_str(&format!(
            r#"<button class="tl-btn ml-toggle active" data-pane="{}" title="Toggle {}">{}</button>"#,
            id, label, label
        ));
    }
    h.push_str("</div>");
    h.push_str("</div>");

    // 4-pane layout
    h.push_str(r#"<div id="ml-panes" style="display:grid;grid-template-columns:repeat(4,1fr);gap:2px;height:calc(100% - 80px);min-height:400px">"#);

    for (id, title) in &[
        ("src", "Source (.rs)"),
        ("mir", "MIR"),
        ("ir", "LLVM IR"),
        ("asm", "x86 ASM"),
    ] {
        h.push_str(&format!(
            r#"<div class="ml-pane" id="ml-pane-{}" style="display:flex;flex-direction:column;overflow:hidden;border:1px solid var(--border)">"#,
            id
        ));
        h.push_str(&format!(
            r#"<div class="ml-pane-hdr" style="padding:4px 8px;background:var(--bg-dark);font-size:11px;color:var(--comment);border-bottom:1px solid var(--border);flex-shrink:0">{}</div>"#,
            title
        ));
        h.push_str(&format!(
            r#"<div class="ml-pane-body" id="ml-body-{}" style="flex:1;overflow:auto;font-size:12px;line-height:18px;font-family:'JetBrains Mono',Consolas,monospace;padding:0">"#,
            id
        ));
        h.push_str(r#"<div style="padding:16px;color:var(--comment)">No data</div>"#);
        h.push_str("</div></div>");
    }

    h.push_str("</div>");

    // Empty state
    h.push_str(r#"<div id="ml-empty" class="empty-state" style="display:none">"#);
    h.push_str("<div>No multi-level data available.</div>");
    h.push_str("<div style=\"font-size:12px;color:var(--comment);margin-top:8px\">");
    h.push_str("Build with <code>RUSTFLAGS=\"--emit=llvm-ir --emit=asm -C force-frame-pointers=yes\"</code> ");
    h.push_str("(nightly: add <code>-Z debug-info-for-profiling</code> for discriminator-aware correlation) ");
    h.push_str("and enable the <code>disasm</code> feature for the full .rs → MIR → IR → ASM view.");
    h.push_str("</div></div>");

    h
}

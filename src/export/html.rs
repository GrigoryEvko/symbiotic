//! Self-contained HTML report generator.
//!
//! Produces a single `.html` file with embedded CSS, JS, and SVG charts.
//! Templates are compiled into the binary via `include_str!`.
//!
//! Feature-gated behind `html-report`.

use std::fmt::Write;
use std::path::Path;

use crate::bench_integration::BenchSnapshot;
use crate::display::{format_bytes, format_number};

#[cfg(feature = "profiling")]
use crate::regions::RegionNode;

const TEMPLATE_HTML: &str = include_str!("templates/report.html");
const TEMPLATE_CSS: &str = include_str!("templates/style.css");
const TEMPLATE_JS: &str = include_str!("templates/script.js");

/// Maximum recursion depth for region tree rendering.
/// Prevents stack overflow on pathologically deep trees.
const MAX_REGION_DEPTH: usize = 128;

/// Configuration for HTML report generation.
pub struct HtmlReportConfig {
    pub title: String,
    /// Flamegraph SVG bytes (pre-generated). Pass `None` to omit.
    pub flamegraph_svg: Option<Vec<u8>>,
}

impl Default for HtmlReportConfig {
    fn default() -> Self {
        Self {
            title: "Profiling Report".to_string(),
            flamegraph_svg: None,
        }
    }
}

/// Generate a self-contained HTML report string.
pub fn generate_html(
    snapshot: &BenchSnapshot,
    #[cfg(feature = "profiling")] regions: Option<&RegionNode>,
    config: &HtmlReportConfig,
) -> String {
    let summary_html = render_summary(snapshot);
    #[cfg(feature = "profiling")]
    let regions_html = regions.map(render_regions).unwrap_or_default();
    #[cfg(not(feature = "profiling"))]
    let regions_html = String::new();

    let flamegraph_svg = config.flamegraph_svg.as_ref()
        .and_then(|bytes| String::from_utf8(bytes.clone()).ok())
        .unwrap_or_else(|| "<p style=\"color:#8899aa\">No flamegraph data available.</p>".to_string());

    let insights_html = render_insights(snapshot);
    let cache_html = render_cache(snapshot);

    // Build HTML from template. Replace the title in both <title> and subtitle.
    // Escape the title for HTML safety.
    let escaped_title = html_escape(&config.title);

    let mut html = TEMPLATE_HTML.to_string();
    html = html.replace("{{TITLE}}", &escaped_title);
    html = html.replace("{{STYLE_CSS}}", TEMPLATE_CSS);
    html = html.replace("{{SUMMARY_HTML}}", &summary_html);
    html = html.replace("{{REGIONS_HTML}}", &regions_html);
    // Insert flamegraph SVG AFTER all other replacements to avoid corrupting
    // SVG content that might accidentally contain template placeholders.
    html = html.replace("{{INSIGHTS_HTML}}", &insights_html);
    html = html.replace("{{CACHE_HTML}}", &cache_html);
    html = html.replace("{{SCRIPT_JS}}", TEMPLATE_JS);
    html = html.replace("{{FLAMEGRAPH_SVG}}", &flamegraph_svg);
    html
}

/// Write the HTML report to a file.
pub fn write_html(
    path: &Path,
    snapshot: &BenchSnapshot,
    #[cfg(feature = "profiling")] regions: Option<&RegionNode>,
    config: &HtmlReportConfig,
) -> Result<(), String> {
    let html = generate_html(
        snapshot,
        #[cfg(feature = "profiling")]
        regions,
        config,
    );
    std::fs::write(path, html.as_bytes())
        .map_err(|e| format!("Failed to write HTML report to {}: {}", path.display(), e))
}

// ─── Summary section ─────────────────────────────────────────────────────────

fn render_summary(snapshot: &BenchSnapshot) -> String {
    let mut html = String::new();

    // CPU metrics card
    if let Some(cpu) = &snapshot.cpu_metrics {
        metric_card(&mut html, "CPU Usage", &format!("{:.1}%", cpu.total_usage_percent),
            severity_class(cpu.total_usage_percent, 90.0, 70.0));
        metric_card(&mut html, "Frequency", &format!("{:.2} GHz", cpu.frequency_ghz), "");
    }

    // Pipeline metrics card — guard against NaN/Infinity from upstream
    if let Some(pipe) = &snapshot.pipeline_metrics {
        let ipc = if pipe.ipc.is_finite() { pipe.ipc } else { 0.0 };
        let ipc_class = if ipc > 2.0 { "good" } else if ipc > 1.0 { "warn" } else { "bad" };
        let ipc_str = if ipc > 0.0 { format!("{:.2}", ipc) } else { "--".to_string() };
        metric_card(&mut html, "IPC", &ipc_str, ipc_class);
        metric_card(&mut html, "Instructions", &format_number(pipe.instructions), "");
        metric_card(&mut html, "Cycles", &format_number(pipe.cycles), "");

        let miss_pct = pipe.branch_miss_rate * 100.0;
        let miss_pct = if miss_pct.is_finite() { miss_pct } else { 0.0 };
        metric_card(&mut html, "Branch Miss Rate", &format!("{:.2}%", miss_pct),
            severity_class(miss_pct, 10.0, 5.0));

        // Frontend/backend stalls (valuable pipeline insight)
        if pipe.frontend_stalls_percent > 0.0 {
            metric_card(&mut html, "Frontend Stalls",
                &format!("{:.1}%", pipe.frontend_stalls_percent),
                severity_class(pipe.frontend_stalls_percent, 40.0, 20.0));
        }
        if pipe.backend_stalls_percent > 0.0 {
            metric_card(&mut html, "Backend Stalls",
                &format!("{:.1}%", pipe.backend_stalls_percent),
                severity_class(pipe.backend_stalls_percent, 40.0, 20.0));
        }
    }

    // Process-wide metrics (accurate cross-thread IPC)
    if let Some(proc) = &snapshot.process_snapshot {
        metric_card(&mut html, "Cores Utilized",
            &format!("{:.1}", proc.cores_utilized), "");
        metric_card(&mut html, "Wall Time",
            &format!("{:.3}s", proc.wall_time_secs), "");
        if let Some(pipc) = proc.process_ipc {
            let pipc = if pipc.is_finite() { pipc } else { 0.0 };
            let cls = if pipc > 2.0 { "good" } else if pipc > 1.0 { "warn" } else { "bad" };
            metric_card(&mut html, "Process IPC", &format!("{:.2}", pipc), cls);
        }
    }

    // Memory card
    if let Some(mem) = &snapshot.memory_metrics {
        metric_card(&mut html, "RSS", &format_bytes(mem.rss_bytes), "");
        metric_card(&mut html, "Peak RSS", &format_bytes(mem.peak_rss_bytes), "");
    }

    // Thread metrics card
    if let Some(thr) = &snapshot.thread_metrics {
        metric_card(&mut html, "Active Threads", &format!("{}", thr.active_threads), "");
        metric_card(&mut html, "Ctx Switches/s",
            &format_number(thr.context_switches_per_sec), "");
    }

    // Energy card
    if let Some(energy) = &snapshot.energy_metrics {
        metric_card(&mut html, "Package Power", &format!("{:.1} W", energy.package_watts), "");
        let enj = if energy.energy_per_instruction_nj.is_finite() {
            energy.energy_per_instruction_nj
        } else {
            0.0
        };
        metric_card(&mut html, "Energy/Insn", &format!("{:.1} nJ", enj),
            severity_class(enj, 50.0, 20.0));
    }

    // Bandwidth card
    if let Some(bw) = &snapshot.bandwidth_metrics {
        let total = bw.read_gb_per_sec + bw.write_gb_per_sec;
        if total > 0.0 && total.is_finite() {
            metric_card(&mut html, "Mem Bandwidth", &format!("{:.1} GB/s", total), "");
        }
    }

    // Memory latency card
    if let Some(ml) = &snapshot.mem_latency_metrics {
        if ml.total_samples > 0 {
            metric_card(&mut html, "Avg Load Latency", &format!("{:.0} cyc", ml.avg_latency_cycles),
                severity_class(ml.avg_latency_cycles, 200.0, 50.0));
            metric_card(&mut html, "P99 Load Latency",
                &format!("{} cyc", format_number(ml.p99_latency_cycles)), "");
        }
    }

    // Off-CPU card
    if let Some(offcpu) = &snapshot.offcpu_metrics {
        if offcpu.estimated_offcpu_percent > 0.0 {
            metric_card(&mut html, "Off-CPU",
                &format!("{:.1}%", offcpu.estimated_offcpu_percent),
                severity_class(offcpu.estimated_offcpu_percent, 50.0, 20.0));
        }
    }

    // SIMD metrics card
    if let Some(simd) = &snapshot.simd_metrics {
        if simd.vector_efficiency > 0.0 {
            let cls = if simd.vector_efficiency > 70.0 { "good" }
                else if simd.vector_efficiency > 30.0 { "warn" }
                else { "bad" };
            metric_card(&mut html, "Vector Efficiency",
                &format!("{:.0}%", simd.vector_efficiency), cls);
        }
    }

    // Hot functions summary
    if let Some(hotfns) = &snapshot.hot_functions {
        if !hotfns.is_empty() {
            let top = &hotfns[0];
            metric_card(&mut html, "Hottest Function",
                &format!("{:.1}% — {}", top.cpu_percent, html_escape(&top.name)), "bad");
        }
    }

    html
}

fn metric_card(out: &mut String, label: &str, value: &str, class: &str) {
    let _ = write!(out,
        "<div class=\"metric-card\">\
         <div class=\"label\">{}</div>\
         <div class=\"value {}\">{}</div>\
         </div>",
        label, class, value
    );
}

fn severity_class(value: f64, bad_threshold: f64, warn_threshold: f64) -> &'static str {
    if !value.is_finite() { return ""; }
    if value > bad_threshold { "bad" }
    else if value > warn_threshold { "warn" }
    else { "good" }
}

// ─── Region tree section ─────────────────────────────────────────────────────

#[cfg(feature = "profiling")]
fn render_regions(tree: &RegionNode) -> String {
    let mut html = String::new();
    let mut id_counter = 0u32;
    render_region_children(&tree.children, &mut html, &mut id_counter, None, 0);
    html
}

#[cfg(feature = "profiling")]
fn render_region_children(
    children: &[RegionNode],
    html: &mut String,
    id_counter: &mut u32,
    parent_id: Option<u32>,
    depth: usize,
) {
    if depth >= MAX_REGION_DEPTH {
        let _ = write!(html,
            "<div class=\"region-row\"><span class=\"stat\" style=\"color:#ff6188\">\
             ... truncated (depth &gt; {})</span></div>\n",
            MAX_REGION_DEPTH);
        return;
    }

    for node in children {
        let my_id = *id_counter;
        *id_counter += 1;

        let has_children = !node.children.is_empty();
        let indent = "\u{2502}   ".repeat(depth);
        let ipc = node.counters.ipc();

        let ipc_class = if ipc > 2.0 { "ipc-good" }
            else if ipc > 1.0 { "ipc-ok" }
            else if ipc > 0.0 { "ipc-bad" }
            else { "" };

        let ipc_str = if ipc > 0.0 { format!("{:.2}", ipc) } else { "--".to_string() };
        let arrow = if has_children { "\u{25B6} " } else { "" };

        // Opening div
        let _ = write!(html, "<div class=\"region-row\"");
        if has_children {
            let _ = write!(html, " data-children=\"true\" data-id=\"r{}\" data-expanded=\"false\"", my_id);
        }
        if let Some(pid) = parent_id {
            let _ = write!(html, " data-parent=\"r{}\" style=\"display:none\"", pid);
        }
        let _ = write!(html, ">");

        // Core content: name, call count, wall time, cycles, instructions, IPC
        let wall_us = node.counters.wall_time_ns / 1_000;
        let wall_str = if wall_us >= 1_000_000 {
            format!("{:.1}s", wall_us as f64 / 1_000_000.0)
        } else if wall_us >= 1_000 {
            format!("{:.1}ms", wall_us as f64 / 1_000.0)
        } else {
            format!("{}\u{00B5}s", wall_us)
        };

        let _ = write!(html,
            "<span class=\"indent\">{}</span>\
             <span class=\"arrow\">{}</span>\
             <span class=\"name\">{}</span>\
             <span class=\"stat\">{}×</span>\
             <span class=\"stat\">{}</span>\
             <span class=\"stat\">{} cyc</span>\
             <span class=\"stat\">{} ins</span>\
             <span class=\"ipc {}\">{}</span>",
            indent,
            arrow,
            html_escape(&node.name),
            format_number(node.call_count),
            wall_str,
            format_number(node.counters.cycles),
            format_number(node.counters.instructions),
            ipc_class,
            ipc_str,
        );

        // Branches (total) — show when nonzero
        if node.counters.branches > 0 {
            let _ = write!(html,
                "<span class=\"stat\" style=\"color:#a9dc76\">{} br</span>",
                format_number(node.counters.branches));
        }

        // Conditional miss metric spans with Monokai Pro colors
        if node.counters.branch_misses > 0 {
            let rate = node.counters.branch_miss_rate();
            let rate_str = if rate > 0.0 {
                format!(" ({:.1}%)", rate * 100.0)
            } else {
                String::new()
            };
            // Purple for branch misses (ab9df2)
            let _ = write!(html,
                "<span class=\"stat\" style=\"color:#ab9df2\">{} miss{}</span>",
                format_number(node.counters.branch_misses), rate_str);
        }
        if node.counters.l1d_misses > 0 {
            // Orange for L1D misses (fc9867)
            let _ = write!(html,
                "<span class=\"stat\" style=\"color:#fc9867\">{} L1D</span>",
                format_number(node.counters.l1d_misses));
        }
        if node.counters.llc_misses > 0 {
            // Red/pink for LLC misses (ff6188)
            let _ = write!(html,
                "<span class=\"stat\" style=\"color:#ff6188\">{} LLC</span>",
                format_number(node.counters.llc_misses));
        }

        // Allocation stats
        if node.counters.alloc_count > 0 {
            let _ = write!(html,
                "<span class=\"stat\" style=\"color:#ffd866\">{} alloc ({})</span>",
                format_number(node.counters.alloc_count),
                format_bytes(node.counters.alloc_bytes));
        }

        html.push_str("</div>\n");

        // Recurse children
        if has_children {
            render_region_children(&node.children, html, id_counter, Some(my_id), depth + 1);
        }
    }
}

// ─── Insights section ────────────────────────────────────────────────────────

fn render_insights(snapshot: &BenchSnapshot) -> String {
    let engine = crate::analysis::insights::InsightEngine::new();
    let insights = engine.analyze_global(snapshot);

    if insights.is_empty() {
        return "<p style=\"color:#8899aa\">No significant issues detected.</p>".to_string();
    }

    let mut html = String::new();
    for insight in &insights {
        let class = match insight.severity {
            crate::analysis::Severity::Critical => "critical",
            crate::analysis::Severity::Warning => "warning",
            crate::analysis::Severity::Info => "info",
        };

        let region_prefix = insight.region.as_ref()
            .map(|r| format!("[{}] ", html_escape(r)))
            .unwrap_or_default();

        let _ = write!(html,
            "<div class=\"insight-card {}\">\
             <div class=\"msg\">{}{}</div>\
             <div class=\"suggestion\">{}</div>\
             </div>",
            class,
            region_prefix,
            html_escape(&insight.message),
            html_escape(&insight.suggestion),
        );
    }
    html
}

// ─── Cache hierarchy section ─────────────────────────────────────────────────

fn render_cache(snapshot: &BenchSnapshot) -> String {
    let cache = match &snapshot.cache_metrics {
        Some(c) => c,
        None => return "<p style=\"color:#8899aa\">No cache data available.</p>".to_string(),
    };

    let mut html = String::new();

    // Percentage bars for miss rates
    html.push_str(&crate::export::svg_charts::percent_bar("L1D miss rate", cache.l1d_miss_rate, 100.0, 300));
    if cache.l2_refs > 0 {
        html.push_str(&crate::export::svg_charts::percent_bar("L2 miss rate", cache.l2_miss_rate, 100.0, 300));
    }
    html.push_str(&crate::export::svg_charts::percent_bar("L3 miss rate", cache.l3_miss_rate, 100.0, 300));
    if cache.dtlb_refs > 0 {
        html.push_str(&crate::export::svg_charts::percent_bar("DTLB miss rate", cache.dtlb_miss_rate, 100.0, 300));
    }
    if cache.itlb_refs > 0 {
        html.push_str(&crate::export::svg_charts::percent_bar("ITLB miss rate", cache.itlb_miss_rate, 100.0, 300));
    }

    // Bar chart of raw miss counts
    let mut items: Vec<(&str, f64)> = vec![
        ("L1D misses", cache.l1d_misses as f64),
        ("L3 misses", cache.l3_misses as f64),
    ];
    if cache.l2_misses > 0 {
        items.insert(1, ("L2 misses", cache.l2_misses as f64));
    }
    if cache.dtlb_misses > 0 {
        items.push(("DTLB misses", cache.dtlb_misses as f64));
    }
    html.push_str(&crate::export::svg_charts::bar_chart("Cache Misses", &items, 500, 200));

    html
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Escape HTML special characters. Handles `& < > " '` for safe embedding
/// in both element content and attribute values.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_html_escape_basic() {
        assert_eq!(html_escape("hello"), "hello");
        assert_eq!(html_escape("<script>"), "&lt;script&gt;");
        assert_eq!(html_escape("a&b"), "a&amp;b");
        assert_eq!(html_escape("x\"y"), "x&quot;y");
        assert_eq!(html_escape("it's"), "it&#39;s");
    }

    #[test]
    fn test_html_escape_all_special() {
        let input = "<div class=\"a\" onclick='b'>&amp;</div>";
        let escaped = html_escape(input);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('\''));
        // Only the literal & before "amp;" should be escaped, not the entity
        assert!(escaped.contains("&amp;"));
    }

    #[test]
    fn test_html_escape_unicode() {
        // UTF-8 function names should pass through unchanged
        let input = "std::vec::Vec<T>::push";
        let escaped = html_escape(input);
        assert_eq!(escaped, "std::vec::Vec&lt;T&gt;::push");
    }

    #[test]
    fn test_severity_class_normal() {
        assert_eq!(severity_class(95.0, 90.0, 70.0), "bad");
        assert_eq!(severity_class(80.0, 90.0, 70.0), "warn");
        assert_eq!(severity_class(50.0, 90.0, 70.0), "good");
    }

    #[test]
    fn test_severity_class_nan_infinity() {
        assert_eq!(severity_class(f64::NAN, 90.0, 70.0), "");
        assert_eq!(severity_class(f64::INFINITY, 90.0, 70.0), "");
        assert_eq!(severity_class(f64::NEG_INFINITY, 90.0, 70.0), "");
    }

    #[test]
    fn test_metric_card_output() {
        let mut buf = String::new();
        metric_card(&mut buf, "IPC", "2.45", "good");
        assert!(buf.contains("metric-card"));
        assert!(buf.contains("IPC"));
        assert!(buf.contains("2.45"));
        assert!(buf.contains("good"));
    }

    #[test]
    fn test_generate_html_empty_snapshot() {
        let snapshot = BenchSnapshot::default();
        let config = HtmlReportConfig::default();
        let html = generate_html(
            &snapshot,
            #[cfg(feature = "profiling")]
            None,
            &config,
        );
        // Must be a valid self-contained HTML document
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("</html>"));
        // Title should be used
        assert!(html.contains("Profiling Report"));
        // CSS must be inlined
        assert!(html.contains("--bg:"));
        // JS must be inlined
        assert!(html.contains("querySelectorAll"));
        // No external references
        assert!(!html.contains("href=\"http"));
        assert!(!html.contains("src=\"http"));
    }

    #[test]
    fn test_generate_html_custom_title() {
        let snapshot = BenchSnapshot::default();
        let config = HtmlReportConfig {
            title: "My <Custom> Report".to_string(),
            flamegraph_svg: None,
        };
        let html = generate_html(
            &snapshot,
            #[cfg(feature = "profiling")]
            None,
            &config,
        );
        // Title must be HTML-escaped
        assert!(html.contains("My &lt;Custom&gt; Report"));
        // Must NOT contain the raw unescaped title in the body
        assert!(!html.contains("My <Custom> Report"));
    }

    #[test]
    fn test_generate_html_with_flamegraph() {
        let snapshot = BenchSnapshot::default();
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><rect/></svg>".to_vec();
        let config = HtmlReportConfig {
            title: "Flame Test".to_string(),
            flamegraph_svg: Some(svg),
        };
        let html = generate_html(
            &snapshot,
            #[cfg(feature = "profiling")]
            None,
            &config,
        );
        assert!(html.contains("<rect/>"));
        assert!(!html.contains("No flamegraph data"));
    }

    #[test]
    fn test_generate_html_invalid_utf8_flamegraph() {
        let snapshot = BenchSnapshot::default();
        // Invalid UTF-8 bytes
        let config = HtmlReportConfig {
            title: "Bad SVG".to_string(),
            flamegraph_svg: Some(vec![0xFF, 0xFE, 0xFD]),
        };
        let html = generate_html(
            &snapshot,
            #[cfg(feature = "profiling")]
            None,
            &config,
        );
        // Should gracefully show fallback
        assert!(html.contains("No flamegraph data"));
    }

    #[test]
    fn test_flamegraph_template_injection() {
        // SVG that accidentally contains a template placeholder
        let snapshot = BenchSnapshot::default();
        let svg = b"<svg>{{SCRIPT_JS}}</svg>".to_vec();
        let config = HtmlReportConfig {
            title: "Inject Test".to_string(),
            flamegraph_svg: Some(svg),
        };
        let html = generate_html(
            &snapshot,
            #[cfg(feature = "profiling")]
            None,
            &config,
        );
        // The SVG is inserted LAST, so {{SCRIPT_JS}} in the SVG should NOT
        // have been expanded into the actual JS code. Verify the JS template
        // code only appears in the <script> section, not duplicated into the
        // flamegraph container.
        let flamegraph_section_start = html.find("flamegraph-container").unwrap();
        let flamegraph_section_end = html[flamegraph_section_start..].find("</div>").unwrap()
            + flamegraph_section_start;
        let flamegraph_section = &html[flamegraph_section_start..flamegraph_section_end];
        // The flamegraph section should NOT contain "querySelectorAll" (from template JS)
        assert!(!flamegraph_section.contains("querySelectorAll"),
            "flamegraph SVG should not have had {{SCRIPT_JS}} expanded into actual JS code");
    }

    #[test]
    fn test_render_summary_empty() {
        let snapshot = BenchSnapshot::default();
        let html = render_summary(&snapshot);
        assert!(html.is_empty(), "empty snapshot should produce no summary cards");
    }

    #[test]
    fn test_render_cache_none() {
        let snapshot = BenchSnapshot::default();
        let html = render_cache(&snapshot);
        assert!(html.contains("No cache data"));
    }

    #[test]
    fn test_render_insights_empty() {
        let snapshot = BenchSnapshot::default();
        let html = render_insights(&snapshot);
        assert!(html.contains("No significant issues"));
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_render_region_tree_all_counters() {
        use crate::regions::{RegionCounters, RegionNode};

        let node = RegionNode {
            name: "test_region".to_string(),
            call_count: 42,
            counters: RegionCounters {
                wall_time_ns: 5_000_000, // 5ms
                cycles: 10_000_000,
                instructions: 25_000_000,
                branches: 3_000_000,
                branch_misses: 50_000,
                l1d_misses: 12_000,
                llc_misses: 800,
                alloc_count: 100,
                alloc_bytes: 4096,
                dealloc_count: 95,
                dealloc_bytes: 3800,
                ..Default::default()
            },
            children: vec![],
        };

        let root = RegionNode {
            name: "root".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![node],
        };

        let html = render_regions(&root);

        // All fields should be present
        assert!(html.contains("test_region"), "region name missing");
        assert!(html.contains("42"), "call count missing");
        assert!(html.contains("5.0ms"), "wall time missing");
        assert!(html.contains("cyc"), "cycles missing");
        assert!(html.contains("ins"), "instructions missing");
        assert!(html.contains("2.50"), "IPC missing (25M/10M = 2.50)");
        assert!(html.contains("br"), "branches missing");
        assert!(html.contains("L1D"), "L1D misses missing");
        assert!(html.contains("LLC"), "LLC misses missing");
        assert!(html.contains("miss"), "branch misses missing");
        assert!(html.contains("alloc"), "allocation count missing");
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_render_region_tree_zero_counters() {
        use crate::regions::{RegionCounters, RegionNode};

        let node = RegionNode {
            name: "empty_region".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![],
        };

        let root = RegionNode {
            name: "root".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![node],
        };

        let html = render_regions(&root);

        // Zero-value optional metrics should NOT appear
        assert!(!html.contains("L1D"), "L1D should be hidden when zero");
        assert!(!html.contains("LLC"), "LLC should be hidden when zero");
        assert!(!html.contains("alloc"), "alloc should be hidden when zero");
        // IPC should show "--" when cycles=0
        assert!(html.contains("--"), "IPC should show -- when cycles=0");
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_render_region_tree_nested() {
        use crate::regions::{RegionCounters, RegionNode};

        let grandchild = RegionNode {
            name: "gc".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![],
        };
        let child = RegionNode {
            name: "child".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![grandchild],
        };
        let root = RegionNode {
            name: "root".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![child],
        };

        let html = render_regions(&root);

        // Check parent-child linkage.
        // child is id r0 (first processed), grandchild is id r1.
        // child has children so it gets data-id="r0", but no data-parent (top level).
        // grandchild has parent_id=Some(0), so it gets data-parent="r0".
        assert!(html.contains("data-id=\"r0\""), "child should have data-id r0");
        assert!(html.contains("data-parent=\"r0\""), "grandchild should reference parent r0");
        // Verify both names appear
        assert!(html.contains("child"), "child name should appear");
        assert!(html.contains("gc"), "grandchild name should appear");
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_render_region_html_escape_name() {
        use crate::regions::{RegionCounters, RegionNode};

        let node = RegionNode {
            name: "Vec<T>::push".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![],
        };
        let root = RegionNode {
            name: "root".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![node],
        };

        let html = render_regions(&root);
        assert!(html.contains("Vec&lt;T&gt;::push"), "region name should be HTML-escaped");
        assert!(!html.contains("Vec<T>"), "raw angle brackets must not appear");
    }

    #[test]
    fn test_write_html_creates_file() {
        let dir = std::env::temp_dir();
        let path = dir.join("test_html_report.html");

        let snapshot = BenchSnapshot::default();
        let config = HtmlReportConfig::default();
        let result = write_html(
            &path,
            &snapshot,
            #[cfg(feature = "profiling")]
            None,
            &config,
        );
        assert!(result.is_ok());

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("<!DOCTYPE html>"));
        assert!(content.contains("</html>"));

        // Cleanup
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_render_region_depth_limit() {
        use crate::regions::{RegionCounters, RegionNode};

        // Build a chain deeper than MAX_REGION_DEPTH
        let mut node = RegionNode {
            name: "leaf".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![],
        };
        for i in 0..MAX_REGION_DEPTH + 5 {
            node = RegionNode {
                name: format!("level_{}", i),
                call_count: 1,
                counters: RegionCounters::default(),
                children: vec![node],
            };
        }
        let root = RegionNode {
            name: "root".to_string(),
            call_count: 1,
            counters: RegionCounters::default(),
            children: vec![node],
        };

        let html = render_regions(&root);
        assert!(html.contains("truncated"), "deeply nested tree should be truncated");
    }
}

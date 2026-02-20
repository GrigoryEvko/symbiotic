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

    let mut html = TEMPLATE_HTML.to_string();
    html = html.replace("{{TITLE}}", &config.title);
    html = html.replace("{{STYLE_CSS}}", TEMPLATE_CSS);
    html = html.replace("{{SUMMARY_HTML}}", &summary_html);
    html = html.replace("{{REGIONS_HTML}}", &regions_html);
    html = html.replace("{{FLAMEGRAPH_SVG}}", &flamegraph_svg);
    html = html.replace("{{INSIGHTS_HTML}}", &insights_html);
    html = html.replace("{{CACHE_HTML}}", &cache_html);
    html = html.replace("{{SCRIPT_JS}}", TEMPLATE_JS);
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

    // Pipeline metrics card
    if let Some(pipe) = &snapshot.pipeline_metrics {
        let ipc_class = if pipe.ipc > 2.0 { "good" } else if pipe.ipc > 1.0 { "warn" } else { "bad" };
        metric_card(&mut html, "IPC", &format!("{:.2}", pipe.ipc), ipc_class);
        metric_card(&mut html, "Instructions", &format_number(pipe.instructions), "");
        metric_card(&mut html, "Cycles", &format_number(pipe.cycles), "");
        metric_card(&mut html, "Branch Miss Rate", &format!("{:.2}%", pipe.branch_miss_rate * 100.0),
            severity_class(pipe.branch_miss_rate * 100.0, 10.0, 5.0));
    }

    // Memory card
    if let Some(mem) = &snapshot.memory_metrics {
        metric_card(&mut html, "RSS", &format_bytes(mem.rss_bytes), "");
        metric_card(&mut html, "Peak RSS", &format_bytes(mem.peak_rss_bytes), "");
    }

    // Energy card
    if let Some(energy) = &snapshot.energy_metrics {
        metric_card(&mut html, "Package Power", &format!("{:.1} W", energy.package_watts), "");
        metric_card(&mut html, "Energy/Insn", &format!("{:.1} nJ", energy.energy_per_instruction_nj),
            severity_class(energy.energy_per_instruction_nj, 50.0, 20.0));
    }

    // Bandwidth card
    if let Some(bw) = &snapshot.bandwidth_metrics {
        let total = bw.read_gb_per_sec + bw.write_gb_per_sec;
        if total > 0.0 {
            metric_card(&mut html, "Mem Bandwidth", &format!("{:.1} GB/s", total), "");
        }
    }

    // Memory latency card
    if let Some(ml) = &snapshot.mem_latency_metrics {
        if ml.total_samples > 0 {
            metric_card(&mut html, "Avg Load Latency", &format!("{:.0} cyc", ml.avg_latency_cycles),
                severity_class(ml.avg_latency_cycles, 200.0, 50.0));
            metric_card(&mut html, "P99 Load Latency", &format!("{} cyc", format_number(ml.p99_latency_cycles)), "");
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
    for node in children {
        let my_id = *id_counter;
        *id_counter += 1;

        let has_children = !node.children.is_empty();
        let indent = "│   ".repeat(depth);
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

        // Content
        let _ = write!(html,
            "<span class=\"indent\">{}</span>\
             <span class=\"arrow\">{}</span>\
             <span class=\"name\">{}</span>\
             <span class=\"stat\">{}×</span>\
             <span class=\"stat\">{} cyc</span>\
             <span class=\"stat\">{} ins</span>\
             <span class=\"ipc {}\">{}</span>",
            indent,
            arrow,
            html_escape(&node.name),
            format_number(node.call_count),
            format_number(node.counters.cycles),
            format_number(node.counters.instructions),
            ipc_class,
            ipc_str,
        );
        if node.counters.l1d_misses > 0 {
            let _ = write!(html, "<span class=\"stat\" style=\"color:#fc9867\">{} L1D</span>",
                format_number(node.counters.l1d_misses));
        }
        if node.counters.llc_misses > 0 {
            let _ = write!(html, "<span class=\"stat\" style=\"color:#ff6188\">{} LLC</span>",
                format_number(node.counters.llc_misses));
        }
        if node.counters.branch_misses > 0 {
            let _ = write!(html, "<span class=\"stat\" style=\"color:#ab9df2\">{} br</span>",
                format_number(node.counters.branch_misses));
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

    // Bar chart of raw miss counts
    let mut items: Vec<(&str, f64)> = vec![
        ("L1D misses", cache.l1d_misses as f64),
        ("L3 misses", cache.l3_misses as f64),
    ];
    if cache.l2_misses > 0 {
        items.insert(1, ("L2 misses", cache.l2_misses as f64));
    }
    html.push_str(&crate::export::svg_charts::bar_chart("Cache Misses", &items, 500, 200));

    html
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

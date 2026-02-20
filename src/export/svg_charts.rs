//! Inline SVG chart generators for HTML reports.
//!
//! Generates lightweight SVG bar charts and sparklines for embedding
//! directly in HTML reports. No external dependencies — pure string output.

use std::fmt::Write;

/// Generate an SVG horizontal bar chart.
///
/// Each bar is labeled with name and value. Colors are derived from
/// a warm-to-cool gradient based on value/max ratio.
pub fn bar_chart(title: &str, items: &[(&str, f64)], width: u32, height: u32) -> String {
    if items.is_empty() {
        return String::new();
    }

    let max_val = items.iter().map(|(_, v)| *v).fold(0.0f64, f64::max);
    if max_val <= 0.0 {
        return String::new();
    }

    let bar_height = 20u32;
    let gap = 4u32;
    let label_width = 140u32;
    let chart_width = width.saturating_sub(label_width + 60);
    let total_height = (items.len() as u32) * (bar_height + gap) + 30;

    let mut svg = String::new();
    let _ = write!(svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" class=\"chart\">",
        width, total_height.min(height)
    );

    // Title
    let _ = write!(svg,
        "<text x=\"{}\" y=\"16\" text-anchor=\"middle\" font-size=\"13\" font-weight=\"bold\" fill=\"#e0e0e0\">{}</text>",
        width / 2, title
    );

    for (i, (label, value)) in items.iter().enumerate() {
        let y = 26 + i as u32 * (bar_height + gap);
        let bar_w = ((*value / max_val) * chart_width as f64) as u32;
        let color = value_color(*value, max_val);

        // Label
        let _ = write!(svg,
            "<text x=\"{}\" y=\"{}\" text-anchor=\"end\" font-size=\"11\" fill=\"#b0b0b0\">{}</text>",
            label_width - 4, y + bar_height - 5, truncate_label(label, 18)
        );

        // Bar
        let _ = write!(svg,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" rx=\"2\"/>",
            label_width, y, bar_w, bar_height, color
        );

        // Value text
        let _ = write!(svg,
            "<text x=\"{}\" y=\"{}\" font-size=\"10\" fill=\"#e0e0e0\">{:.1}</text>",
            label_width + bar_w + 4, y + bar_height - 5, value
        );
    }

    svg.push_str("</svg>");
    svg
}

/// Generate a simple percentage bar as HTML.
pub fn percent_bar(label: &str, value: f64, max: f64, width: u32) -> String {
    let pct = if max > 0.0 { (value / max * 100.0).min(100.0) } else { 0.0 };
    let bar_w = (pct / 100.0 * width as f64) as u32;
    let color = if pct > 80.0 { "#e74c3c" } else if pct > 50.0 { "#f39c12" } else { "#2ecc71" };

    let mut html = String::new();
    let _ = write!(html,
        "<div class=\"pct-bar\"><span class=\"pct-label\">{}</span>\
         <div class=\"pct-track\" style=\"width:{}px\">\
         <div class=\"pct-fill\" style=\"width:{}px;background:{}\"></div></div>\
         <span class=\"pct-val\">{:.1}%</span></div>",
        label, width, bar_w, color, pct
    );
    html
}

fn value_color(value: f64, max: f64) -> &'static str {
    let ratio = value / max;
    if ratio > 0.8 { "#e74c3c" }
    else if ratio > 0.5 { "#f39c12" }
    else if ratio > 0.2 { "#3498db" }
    else { "#2ecc71" }
}

fn truncate_label(s: &str, max_len: usize) -> String {
    // Use char count for UTF-8 safety (byte-level slicing panics on multi-byte chars)
    let char_count = s.chars().count();
    if char_count > max_len {
        let truncated: String = s.chars().take(max_len.saturating_sub(3)).collect();
        format!("{truncated}...")
    } else {
        s.to_string()
    }
}

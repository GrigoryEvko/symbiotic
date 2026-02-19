//! HTML document shell for the VS Code-like dashboard.
//!
//! Generates the `<!DOCTYPE html>` wrapper, `<head>` with inline CSS,
//! the VS Code grid layout (`#app`), and the `<script>` block with
//! embedded profiling data + dashboard JS.

use super::style::CSS;
use super::script::{JS_BASE, JS_LIVE, JS_TIMELINE, JS_ASSEMBLY};

/// Activity bar SVG icons (inline, no external deps).
const ICON_FILES: &str = r#"<svg class="ab-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#;
const ICON_CHART: &str = r#"<svg class="ab-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M18 20V10M12 20V4M6 20v-6"/></svg>"#;

/// Tab names and their display labels.
pub const PANEL_TABS: &[(&str, &str)] = &[
    ("overview", "Overview"),
    ("cpu", "CPU"),
    ("cache", "Cache"),
    ("threads", "Threads"),
    ("analysis", "Analysis"),
    ("senses", "Senses"),
    ("regions", "Regions"),
    ("ebpf", "eBPF"),
    ("timeline", "Timeline"),
    ("assembly", "Assembly"),
];

/// Build the complete HTML document.
///
/// # Arguments
/// - `title`: Page title (e.g. "benchmark — Symbiot Dashboard")
/// - `sidebar_html`: Pre-rendered file tree for the sidebar
/// - `panel_tabs_html`: Pre-rendered content for each profiling tab (8 strings)
/// - `data_json`: Serialized source files + per-line metrics as JSON
/// - `is_live`: Whether to include auto-refresh JS
pub fn build_page(
    title: &str,
    sidebar_html: &str,
    panel_tabs_html: &[(&str, String)],
    data_json: &str,
    is_live: bool,
) -> String {
    let mut html = String::with_capacity(256 * 1024);

    // DOCTYPE + head
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    html.push_str("<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    html.push_str(&format!("<title>{}</title>\n", escape_html(title)));
    html.push_str(&format!("<meta name=\"description\" content=\"{}\">\n", escape_html(title)));
    html.push_str(&format!("<meta property=\"og:title\" content=\"{}\">\n", escape_html(title)));
    html.push_str("<meta property=\"og:type\" content=\"website\">\n");
    html.push_str("<meta name=\"generator\" content=\"Symbiot\">\n");
    // Inline SVG favicon (flame icon in Monokai pink)
    html.push_str("<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,");
    html.push_str("%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E");
    html.push_str("%3Cpath d='M16 2C14 8 8 12 8 18a8 8 0 0016 0c0-4-2-7-4-9-1 3-3 5-4 5s-2-3 0-12z' fill='%23ff6188'/%3E");
    html.push_str("%3C/svg%3E\">\n");
    html.push_str("<style>\n");
    html.push_str(CSS);
    html.push_str("\n</style>\n");
    html.push_str("</head>\n<body>\n");

    // #app grid
    html.push_str("<div id=\"app\">\n");

    // Activity bar
    html.push_str("<div id=\"activity-bar\">\n");
    html.push_str(&format!(
        "  <button class=\"ab-btn active\" data-panel=\"explorer\" title=\"Explorer\">{}</button>\n",
        ICON_FILES
    ));
    html.push_str(&format!(
        "  <button class=\"ab-btn\" data-panel=\"profiling\" title=\"Profiling\">{}</button>\n",
        ICON_CHART
    ));
    html.push_str("</div>\n");

    // Sidebar
    html.push_str("<div id=\"sidebar\">\n");
    html.push_str("  <div class=\"sidebar-header\">Explorer");
    if is_live {
        html.push_str(" <span class=\"live-badge\" style=\"display:none\"><span class=\"live-dot\"></span>LIVE</span>");
    }
    html.push_str("</div>\n");
    html.push_str("  <div class=\"file-tree\">\n");
    html.push_str(sidebar_html);
    html.push_str("  </div>\n");
    html.push_str("</div>\n");

    // Editor area (split into editor + splitter + panel)
    html.push_str("<div id=\"editor-area\">\n");
    html.push_str("  <div id=\"editor-tabs\"></div>\n");
    html.push_str("  <div id=\"editor-content\">\n");
    html.push_str("    <div class=\"editor-welcome\">\n");
    html.push_str("      <h2>Symbiot Profiling Dashboard</h2>\n");
    html.push_str("      <p>Click a file in the sidebar to inspect per-line performance</p>\n");
    html.push_str("      <p style=\"margin-top:8px;font-size:12px\">Profiling data is available in the panel tabs below</p>\n");
    html.push_str("    </div>\n");
    html.push_str("  </div>\n");

    // Splitter
    html.push_str("  <div id=\"splitter\"></div>\n");

    // Panel
    html.push_str("  <div id=\"panel\">\n");

    // Panel tab bar
    html.push_str("    <div id=\"panel-tabs\">\n");
    for (i, (id, label)) in PANEL_TABS.iter().enumerate() {
        let active = if i == 0 { " active" } else { "" };
        html.push_str(&format!(
            "      <button class=\"pt-btn{}\" data-tab=\"{}\">{}</button>\n",
            active, id, label
        ));
    }
    html.push_str("      <span class=\"pt-spacer\"></span>\n");
    html.push_str("    </div>\n");

    // Panel content (one pane per tab)
    html.push_str("    <div id=\"panel-content\">\n");
    for (i, (id, content)) in panel_tabs_html.iter().enumerate() {
        let active = if i == 0 { " active" } else { "" };
        html.push_str(&format!(
            "      <div id=\"tab-{}\" class=\"tab-pane{}\">\n{}\n      </div>\n",
            id, active, content
        ));
    }
    html.push_str("    </div>\n");

    html.push_str("  </div>\n"); // #panel
    html.push_str("</div>\n"); // #editor-area
    html.push_str("</div>\n"); // #app

    // Embedded data (source files + line metrics).
    // Source code may contain "</script>" which would prematurely close the tag.
    // Replace "</" with "<\/" — JSON parsers treat "\/" as an escaped "/" (RFC 8259),
    // so the parsed values remain correct while the HTML parser stays safe.
    let safe_json = data_json.replace("</", "<\\/");
    html.push_str("<script type=\"application/json\" id=\"profiling-data\">\n");
    html.push_str(&safe_json);
    html.push_str("\n</script>\n");

    // JavaScript
    html.push_str("<script>\n");
    html.push_str(JS_BASE);
    html.push_str("\n");
    html.push_str(JS_TIMELINE);
    html.push_str("\n");
    html.push_str(JS_ASSEMBLY);
    if is_live {
        html.push_str("\n");
        html.push_str(JS_LIVE);
    }
    html.push_str("\n</script>\n");

    html.push_str("</body>\n</html>\n");
    html
}

/// Minimal HTML escaping for attribute values and text content.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

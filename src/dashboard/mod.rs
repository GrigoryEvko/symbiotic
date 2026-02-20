//! VS Code-like profiling dashboard — offline HTML reports + online live UI.
//!
//! ## Architecture
//!
//! - **Offline**: Self-contained `.html` with embedded source code, per-line
//!   profiling annotations, and 8 profiling panel tabs. Opens in any browser.
//! - **Online**: Same layout served from the query server at `/ui`, with
//!   auto-refreshing profiling panels (1s interval).
//!
//! The UI mimics VS Code: file explorer sidebar, tabbed code editor with
//! gutter heat maps, and a bottom panel with profiling analysis tabs.
//! Uses Monokai Pro color theme.

pub mod style;
pub mod script;
pub mod shell;
pub mod components;

use std::collections::BTreeMap;
use std::path::Path;

/// Source file with embedded content and per-line profiling annotations.
///
/// Built at report time by reading source files from disk and merging
/// with `SymbiotTrace` line-level hardware event data.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SourceFile {
    /// Absolute filesystem path.
    pub path: String,
    /// File content (may be empty if source was unreadable).
    pub content: Option<String>,
    /// Sparse per-line metrics (only lines with samples). Key = 1-based line number.
    pub lines: BTreeMap<u32, LineMetrics>,
    /// Total cycle samples in this file.
    pub total_cycles: u64,
    /// Function summaries in this file.
    pub functions: Vec<FunctionSummary>,
}

/// Per-line hardware/software event sample counts (mirrors SymbiotTrace EventCounts).
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct LineMetrics {
    pub cycles: u64,
    pub l1d_misses: u64,
    pub llc_misses: u64,
    pub branch_misses: u64,
    pub dtlb_misses: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub ibs_op: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub ibs_fetch: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub page_fault_maj: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub cpu_migration: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub alignment_fault: u64,
}

fn is_zero(v: &u64) -> bool { *v == 0 }

/// Function summary within a source file.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FunctionSummary {
    pub name: String,
    pub start_line: u32,
    pub cycles: u64,
}

/// Sample periods for converting sample counts → estimated event counts.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SampleConfig {
    pub cycles: u64,
    pub l1d_miss: u64,
    pub llc_miss: u64,
    pub branch_miss: u64,
    pub dtlb_miss: u64,
    pub ibs_op: u64,
    pub ibs_fetch: u64,
}

impl Default for SampleConfig {
    fn default() -> Self {
        Self {
            cycles: 1_000_000,
            l1d_miss: 10_000,
            llc_miss: 1_000,
            branch_miss: 100_000,
            dtlb_miss: 10_000,
            ibs_op: 100_000,
            ibs_fetch: 100_000,
        }
    }
}

/// Pre-rendered dashboard ready for HTML assembly.
///
/// Panel tabs are rendered eagerly at construction time so we don't
/// need to own (or clone) `BenchSnapshot`.
pub struct DashboardData {
    pub name: String,
    /// Pre-rendered HTML for each panel tab: `(tab_id, html_fragment)`.
    pub panel_tabs: Vec<(&'static str, String)>,
    /// Source files with per-line profiling (from SymbiotTrace).
    pub source_files: Vec<SourceFile>,
    /// Sample periods for the line profiler.
    pub sample_config: SampleConfig,
    /// Whether this is a live dashboard (enables auto-refresh JS).
    pub is_live: bool,
    /// Unified timeline (nsys-style swimlane data).
    #[cfg(feature = "profiling")]
    pub timeline: Option<crate::timeline::Timeline>,
    /// Disassembled hot functions (multi-level code view).
    #[cfg(feature = "disasm")]
    pub assembly: Vec<crate::line_profiler::disasm::FunctionAsm>,
    /// Multi-level bundle with cross-level links (Source ↔ MIR ↔ IR ↔ ASM).
    #[cfg(feature = "disasm")]
    pub multi_level: Option<crate::line_profiler::multi_level::MultiLevelBundle>,
}

/// Embedded data JSON structure (source files + sample config + timeline + assembly).
#[derive(serde::Serialize)]
struct EmbeddedData<'a> {
    files: &'a [SourceFile],
    sample_config: &'a SampleConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeline: Option<&'a crate::timeline::Timeline>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assembly: Option<&'a [crate::line_profiler::disasm::FunctionAsm]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multi_level: Option<&'a crate::line_profiler::multi_level::MultiLevelBundle>,
}

impl DashboardData {
    /// Build from the TUI ReportData + optional SymbiotTrace.
    ///
    /// Reads source files from disk, pre-renders all panel tabs.
    #[cfg(feature = "tui")]
    pub fn from_report(data: &crate::tui::report::data::ReportData) -> Self {
        let mut source_files: Vec<SourceFile> = Vec::new();
        let mut sample_config = SampleConfig::default();

        #[cfg(feature = "line-profiler")]
        {
            if let Some(ref trace) = data.line_trace {
                sample_config = SampleConfig {
                    cycles: trace.sample_config.cycles,
                    l1d_miss: trace.sample_config.l1d_miss,
                    llc_miss: trace.sample_config.llc_miss,
                    branch_miss: trace.sample_config.branch_miss,
                    dtlb_miss: trace.sample_config.dtlb_miss,
                    ibs_op: trace.sample_config.ibs_op,
                    ibs_fetch: trace.sample_config.ibs_fetch,
                };

                for ft in &trace.files {
                    // Only read source for files that have profiling samples.
                    // Skipping zero-sample files keeps the embedded JSON small.
                    let has_samples = ft.totals.cycles > 0 || !ft.lines.is_empty();
                    let content = if has_samples {
                        std::fs::read_to_string(&ft.path).ok()
                    } else {
                        None
                    };
                    let lines: BTreeMap<u32, LineMetrics> = ft.lines.iter()
                        .map(|(&line, ec)| (line, LineMetrics {
                            cycles: ec.cycles,
                            l1d_misses: ec.l1d_misses,
                            llc_misses: ec.llc_misses,
                            branch_misses: ec.branch_misses,
                            dtlb_misses: ec.dtlb_misses,
                            ibs_op: ec.ibs_op,
                            ibs_fetch: ec.ibs_fetch,
                            page_fault_maj: ec.page_fault_maj,
                            cpu_migration: ec.cpu_migration,
                            alignment_fault: ec.alignment_fault,
                        }))
                        .collect();
                    let functions = ft.functions.iter()
                        .map(|f| FunctionSummary {
                            name: f.name.clone(),
                            start_line: f.start_line,
                            cycles: f.metrics.cycles,
                        })
                        .collect();

                    source_files.push(SourceFile {
                        path: ft.path.clone(),
                        content,
                        lines,
                        total_cycles: ft.totals.cycles,
                        functions,
                    });
                }
            }
        }

        // Sort files by total cycles descending (hottest first).
        source_files.sort_by(|a, b| b.total_cycles.cmp(&a.total_cycles));

        // Extract hot lines from line trace for the CPU tab
        #[cfg(feature = "line-profiler")]
        let hot_lines: Vec<crate::line_profiler::symbiot::HotLine> = data.line_trace
            .as_ref()
            .map(|t| t.hottest_lines.clone())
            .unwrap_or_default();

        // Pre-render all 8 panel tabs from borrowed snapshot
        let panel_tabs = components::render_all_panels(
            &data.snapshot,
            &data.bottlenecks,
            &data.insights,
            &data.attributed_fns,
            #[cfg(feature = "profiling")]
            data.region_tree.as_ref(),
            #[cfg(feature = "line-profiler")]
            &hot_lines,
        );

        DashboardData {
            name: data.name.clone(),
            panel_tabs,
            source_files,
            sample_config,
            is_live: false,
            #[cfg(feature = "profiling")]
            timeline: None, // Caller sets this if timeline was captured
            #[cfg(feature = "disasm")]
            assembly: Vec::new(), // Caller sets this after disassembly
            #[cfg(feature = "disasm")]
            multi_level: None, // Caller sets this after bundle build
        }
    }

    /// Build from the server's CachedState (for live dashboard).
    #[cfg(feature = "server")]
    pub fn from_cached(
        cache: &crate::server::state::CachedState,
        name: &str,
    ) -> Self {
        // Pre-render panels from cached data
        #[cfg(feature = "profiling")]
        let region_tree = {
            let tree = crate::regions::RegionRegistry::global().merged_tree();
            if tree.children.is_empty() { None } else { Some(tree) }
        };

        let panel_tabs = components::render_all_panels(
            &cache.snapshot,
            &cache.analysis.bottlenecks,
            &cache.analysis.insights,
            &[], // No attributed functions in live mode
            #[cfg(feature = "profiling")]
            region_tree.as_ref(),
            #[cfg(feature = "line-profiler")]
            &[], // No hot lines in live mode
        );

        DashboardData {
            name: name.to_string(),
            panel_tabs,
            source_files: Vec::new(),
            sample_config: SampleConfig::default(),
            is_live: true,
            #[cfg(feature = "profiling")]
            timeline: None,
            #[cfg(feature = "disasm")]
            assembly: Vec::new(),
            #[cfg(feature = "disasm")]
            multi_level: None,
        }
    }
}

/// Render the full dashboard as an HTML string.
pub fn render_html(data: &DashboardData) -> String {
    let title = format!("{} — Symbiot Dashboard", data.name);

    // Build sidebar file tree HTML
    let sidebar_html = build_sidebar(&data.source_files);

    // Serialize source files + sample config + timeline + assembly as JSON for embedding
    let embedded = EmbeddedData {
        files: &data.source_files,
        sample_config: &data.sample_config,
        #[cfg(feature = "profiling")]
        timeline: data.timeline.as_ref(),
        #[cfg(not(feature = "profiling"))]
        timeline: None,
        #[cfg(feature = "disasm")]
        assembly: if data.assembly.is_empty() { None } else { Some(&data.assembly) },
        #[cfg(not(feature = "disasm"))]
        assembly: None,
        #[cfg(feature = "disasm")]
        multi_level: data.multi_level.as_ref(),
        #[cfg(not(feature = "disasm"))]
        multi_level: None,
    };
    let data_json = serde_json::to_string(&embedded).unwrap_or_else(|_| "{}".to_string());

    shell::build_page(&title, &sidebar_html, &data.panel_tabs, &data_json, data.is_live)
}

/// Write the dashboard HTML to a file.
pub fn write_html(data: &DashboardData, path: &Path) -> Result<(), String> {
    let html = render_html(data);
    std::fs::write(path, html.as_bytes())
        .map_err(|e| format!("Failed to write dashboard to {}: {}", path.display(), e))
}

/// Render a single panel tab as HTML fragment (for live dashboard auto-refresh).
#[cfg(feature = "server")]
pub fn render_tab(
    tab_name: &str,
    cache: &crate::server::state::CachedState,
) -> Option<String> {
    let snap = &cache.snapshot;
    match tab_name {
        "overview" => Some(components::tab_overview_from_snapshot(snap)),
        "cpu" => Some(components::tab_cpu_from_snapshot(snap)),
        "cache" => Some(components::tab_cache_from_snapshot(snap)),
        "threads" => Some(components::tab_threads_from_snapshot(snap)),
        "analysis" => Some(components::tab_analysis_from_cache(&cache.analysis)),
        "senses" => Some(components::tab_senses_from_snapshot(snap)),
        "regions" => Some(components::tab_regions_live()),
        "ebpf" => Some(components::tab_ebpf_from_snapshot(snap)),
        "timeline" => Some(components::tab_timeline_live()),
        "assembly" => Some(components::tab_assembly_live()),
        _ => None,
    }
}

// ─── Sidebar Builder ─────────────────────────────────────────────────────────

/// Build the file explorer sidebar HTML.
///
/// Groups files by directory, sorted by total cycle samples (hottest first).
/// Each file entry has a heat indicator badge.
/// Strips the longest common directory prefix so paths are relative and compact.
fn build_sidebar(files: &[SourceFile]) -> String {
    if files.is_empty() {
        return "<div class=\"ft-item\" style=\"color:var(--comment);padding:12px 16px\">No profiled source files.<br>Enable the <code>line-profiler</code> feature for per-line profiling.</div>".to_string();
    }

    let mut h = String::with_capacity(4096);

    // Find max cycles for heat scaling
    let max_cycles = files.iter().map(|f| f.total_cycles).max().unwrap_or(1);
    let total_cycles: u64 = files.iter().map(|f| f.total_cycles).sum::<u64>().max(1);

    // Compute longest common directory prefix to strip absolute paths.
    let common_prefix = {
        let dirs: Vec<&Path> = files.iter()
            .filter_map(|f| Path::new(&f.path).parent())
            .collect();
        if dirs.is_empty() {
            std::path::PathBuf::new()
        } else {
            let mut prefix = dirs[0].to_path_buf();
            for d in &dirs[1..] {
                // Walk prefix components until they diverge
                let common: std::path::PathBuf = prefix.components()
                    .zip(d.components())
                    .take_while(|(a, b)| a == b)
                    .map(|(a, _)| a)
                    .collect();
                prefix = common;
            }
            prefix
        }
    };
    let prefix_str = common_prefix.to_string_lossy();
    let strip_prefix = |path: &str| -> String {
        if prefix_str.is_empty() { return path.to_string(); }
        path.strip_prefix(prefix_str.as_ref())
            .unwrap_or(path)
            .trim_start_matches('/')
            .to_string()
    };

    // Group by parent directory (relative to common prefix)
    let mut dirs: BTreeMap<String, Vec<(usize, &SourceFile)>> = BTreeMap::new();
    for (idx, f) in files.iter().enumerate() {
        let rel = strip_prefix(&f.path);
        let dir = Path::new(&rel)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        dirs.entry(dir).or_default().push((idx, f));
    }

    for (dir, dir_files) in &dirs {
        let dir_name = if dir.is_empty() {
            ".".to_string()
        } else {
            dir.clone()
        };

        h.push_str(&format!(
            "<div class=\"ft-item ft-dir\"><span class=\"ft-arrow\">&#9660;</span><span class=\"ft-icon\">&#128193;</span><span class=\"ft-name\">{}</span></div>\n",
            shell::escape_html(&dir_name)
        ));
        h.push_str("<div class=\"ft-children\">\n");

        for (idx, f) in dir_files {
            let name = Path::new(&f.path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| f.path.clone());
            let heat = heat_level(f.total_cycles, max_cycles);
            let heat_badge = if f.total_cycles > 0 {
                let pct = f.total_cycles as f64 / total_cycles as f64 * 100.0;
                // Use 1 decimal place for small percentages, 0 for larger ones
                if pct < 1.0 {
                    format!("<span class=\"heat-badge h{}\">{:.1}%</span>", heat, pct)
                } else {
                    format!("<span class=\"heat-badge h{}\">{:.0}%</span>", heat, pct)
                }
            } else {
                String::new()
            };

            h.push_str(&format!(
                "  <div class=\"ft-item\" data-file=\"{}\"><span class=\"ft-icon\">&#128196;</span><span class=\"ft-name\">{}</span><span class=\"ft-heat\">{}</span></div>\n",
                idx, shell::escape_html(&name), heat_badge
            ));
        }
        h.push_str("</div>\n");
    }

    h
}

fn heat_level(cycles: u64, max: u64) -> u8 {
    if max == 0 || cycles == 0 { return 0; }
    let ratio = cycles as f64 / max as f64;
    if ratio > 0.50 { 5 }
    else if ratio > 0.25 { 4 }
    else if ratio > 0.10 { 3 }
    else if ratio > 0.03 { 2 }
    else { 1 }
}

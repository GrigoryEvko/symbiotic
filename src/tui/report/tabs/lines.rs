//! Lines tab — per-line hardware profiling with annotated source.
//!
//! Shows the hottest source lines from `.symbiot` trace data, organized by
//! function.  Each line displays cycle% plus adaptive event columns (only
//! events with non-zero totals) alongside the actual source code.
//!
//! Adaptive columns: only event types with non-zero totals are shown.
//! All 10 `EventCounts` fields are covered:
//!   - `cycles`          -> always shown as the cy% column
//!   - `l1d_misses`      -> "L1D"
//!   - `llc_misses`      -> "LLC"
//!   - `branch_misses`   -> "Branch" / "br"
//!   - `dtlb_misses`     -> "DTLB"
//!   - `ibs_op`          -> "IBS op" / "ibsO"
//!   - `ibs_fetch`       -> "IBS fet" / "ibsF"
//!   - `page_fault_maj`  -> "Page faults" / "pgf"
//!   - `cpu_migration`   -> "Migrations" / "mig"
//!   - `alignment_fault` -> "Alignment" / "aln"

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

/// Build the Lines tab content.
///
/// `width` is the terminal width in columns; source lines are truncated
/// to fit, leaving room for the gutter (cy%, event columns, line number).
pub fn build(data: &ReportData, width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(120);

    #[cfg(not(feature = "line-profiler"))]
    {
        let _ = (data, width);
        lines.push(Line::styled(
            "  PER-LINE PROFILING",
            header_style(),
        ));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "  Not available — enable the `line-profiler` feature.",
            dim_style(),
        ));
        return lines;
    }

    #[cfg(feature = "line-profiler")]
    {
        build_inner(data, width, &mut lines);
        lines
    }
}

#[cfg(feature = "line-profiler")]
fn build_inner(data: &ReportData, width: u16, lines: &mut Vec<Line<'static>>) {
    use crate::line_profiler::symbiot::EventCounts;

    let trace = match data.line_trace.as_ref() {
        Some(t) => t,
        None => {
            lines.push(Line::styled("  PER-LINE PROFILING", header_style()));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  No line profiling data — line-profiler may have failed to start.",
                dim_style(),
            ));
            return;
        }
    };

    let total_cy = trace.total_samples.cycles.max(1) as f64;
    let total_all = trace.total_samples.total();

    // Source line truncation adapts to terminal width.
    // Gutter is roughly 30-60 chars depending on active columns.
    let src_max = (width as usize).saturating_sub(40).max(40);

    // ── Adaptive event columns (show only events with non-zero totals) ──
    //
    // IBS op and fetch are separate columns: they measure different AMD IBS
    // sub-events (micro-op sampling vs. fetch sampling) and conflating them
    // hides which one is actually firing.
    struct EvCol {
        label: &'static str,
        short: &'static str,
        color: Color,
        get: fn(&EventCounts) -> u64,
    }

    let all_cols: &[EvCol] = &[
        EvCol { label: "L1D",         short: "L1D",  color: Color::Yellow,       get: |c| c.l1d_misses },
        EvCol { label: "LLC",         short: "LLC",  color: Color::Red,          get: |c| c.llc_misses },
        EvCol { label: "Branch",      short: "br",   color: Color::Magenta,      get: |c| c.branch_misses },
        EvCol { label: "DTLB",        short: "dtlb", color: Color::Cyan,         get: |c| c.dtlb_misses },
        EvCol { label: "IBS op",      short: "ibsO", color: Color::Green,        get: |c| c.ibs_op },
        EvCol { label: "IBS fetch",   short: "ibsF", color: Color::LightGreen,   get: |c| c.ibs_fetch },
        EvCol { label: "Page faults", short: "pgf",  color: Color::LightYellow,  get: |c| c.page_fault_maj },
        EvCol { label: "Migrations",  short: "mig",  color: Color::LightMagenta, get: |c| c.cpu_migration },
        EvCol { label: "Alignment",   short: "aln",  color: Color::White,        get: |c| c.alignment_fault },
    ];

    let active: Vec<&EvCol> = all_cols
        .iter()
        .filter(|col| (col.get)(&trace.total_samples) > 0)
        .collect();

    // Column width for event values: " " + 5 chars right-aligned = 6 total.
    // compact_count() guarantees output fits in 5 chars.
    const EV_COL_W: usize = 6;

    // ── Header ─────────────────────────────────────────────────
    lines.push(Line::styled("  PER-LINE HARDWARE PROFILING", header_style()));
    lines.push(Line::raw(""));

    let mut hdr = vec![
        Span::styled("  Total samples: ", label_style()),
        Span::styled(format_count(total_all), value_style()),
        Span::raw("  "),
        Span::styled("Cycles: ", label_style()),
        Span::styled(format_count(trace.total_samples.cycles), value_style()),
    ];
    for col in &active {
        hdr.push(Span::raw("  "));
        hdr.push(Span::styled(format!("{}: ", col.label), label_style()));
        hdr.push(Span::styled(
            format_count((col.get)(&trace.total_samples)),
            value_style(),
        ));
    }
    lines.push(Line::from(hdr));

    if trace.unresolved_samples > 0 {
        let total = total_all.saturating_add(trace.unresolved_samples);
        let pct = if total > 0 {
            trace.unresolved_samples as f64 / total as f64 * 100.0
        } else {
            0.0
        };
        lines.push(Line::from(vec![
            Span::styled("  Unresolved: ", warn_style()),
            Span::styled(
                format!(
                    "{} ({:.1}%) — compile with debug info",
                    format_count(trace.unresolved_samples),
                    pct
                ),
                warn_style(),
            ),
        ]));
    }

    lines.push(Line::raw(format!(
        "  Files: {}  Functions: {}",
        trace.files.len(),
        trace.files.iter().map(|f| f.functions.len()).sum::<usize>(),
    )));
    lines.push(Line::raw(""));

    // ── Hottest 30 lines ──────────────────────────────────────
    if !trace.hottest_lines.is_empty() {
        lines.push(Line::styled(
            "  HOTTEST SOURCE LINES",
            header_style(),
        ));
        lines.push(Line::raw(""));

        let hdr_sty = Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD);
        let sep_sty = Style::default().fg(Color::DarkGray);

        // Column header: cy%(7) + heat(3) + per-col(6) + " | " + text
        let mut col_hdr = vec![
            Span::styled("   cy% ", hdr_sty),
            Span::styled("   ", hdr_sty), // heat bar slot
        ];
        for col in &active {
            col_hdr.push(Span::styled(format!(" {:>5}", col.short), hdr_sty));
        }
        col_hdr.push(Span::styled(" │ ", sep_sty));
        col_hdr.push(Span::styled("function", hdr_sty));
        col_hdr.push(Span::styled(" @ ", sep_sty));
        col_hdr.push(Span::styled("file:line", hdr_sty));
        lines.push(Line::from(col_hdr));

        for hot in trace.hottest_lines.iter().take(30) {
            let short_file = shorten_path(&hot.file);

            // cy%(7) = "{:6.1}%" then " XX"(3) for heat bar
            let mut row = vec![
                Span::styled(
                    format!("{:6.1}%", hot.cycle_pct),
                    heat_style(hot.cycle_pct),
                ),
                Span::styled(
                    format!(" {}", heat_bar(hot.cycle_pct)),
                    heat_style(hot.cycle_pct),
                ),
            ];
            for col in &active {
                let val = (col.get)(&hot.metrics);
                row.push(Span::styled(
                    format!(" {:>5}", compact_count(val)),
                    if val > 0 {
                        Style::default().fg(col.color)
                    } else {
                        dim_style()
                    },
                ));
            }
            row.push(Span::styled(" │ ", sep_sty));
            row.push(Span::styled(
                truncate_name(&hot.function, 30),
                Style::default().fg(Color::Cyan),
            ));
            row.push(Span::styled(" @ ", dim_style()));
            row.push(Span::styled(
                format!("{}:{}", short_file, hot.line),
                dim_style(),
            ));
            lines.push(Line::from(row));
        }
        lines.push(Line::raw(""));
    }

    // ── Per-file annotated source ────────────────────────────
    for file_trace in trace.files.iter().take(10) {
        if file_trace.lines.is_empty() {
            continue;
        }

        let file_cy_pct = file_trace.totals.cycles as f64 / total_cy * 100.0;
        let short_path = shorten_path(&file_trace.path);

        lines.push(Line::from(vec![
            Span::styled("  ── ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                short_path,
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" ({:.1}% of cycles)", file_cy_pct),
                dim_style(),
            ),
            Span::styled(" ──", Style::default().fg(Color::DarkGray)),
        ]));
        lines.push(Line::raw(""));

        // Try to read source file and annotate
        if let Ok(source) = std::fs::read_to_string(&file_trace.path) {
            let source_lines: Vec<&str> = source.lines().collect();

            // Show function regions with context
            for func in &file_trace.functions {
                let func_cy_pct = func.metrics.cycles as f64 / total_cy * 100.0;
                if func_cy_pct < 0.1 {
                    continue;
                }

                lines.push(Line::from(vec![
                    Span::styled("    fn ", Style::default().fg(Color::DarkGray)),
                    Span::styled(
                        truncate_name(&func.name, 50),
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("  {:.1}% cy", func_cy_pct),
                        heat_style(func_cy_pct),
                    ),
                ]));

                // Find line range: use next function's start_line as upper bound
                // instead of the old arbitrary +100 limit, so long functions are
                // fully covered.
                let func_end = file_trace
                    .functions
                    .iter()
                    .filter(|f| f.start_line > func.start_line)
                    .map(|f| f.start_line)
                    .min()
                    .unwrap_or(u32::MAX);

                let hot_lines: Vec<u32> = file_trace
                    .lines
                    .range(func.start_line..func_end)
                    .filter(|(_, counts)| counts.cycles > 0)
                    .map(|(&line_no, _)| line_no)
                    .collect();

                if hot_lines.is_empty() {
                    lines.push(Line::raw(""));
                    continue;
                }

                // Build set of lines to display (hot lines + 1 line context)
                let mut show_lines: std::collections::BTreeSet<u32> =
                    std::collections::BTreeSet::new();
                for &hl in &hot_lines {
                    if hl > 1 {
                        show_lines.insert(hl - 1);
                    }
                    show_lines.insert(hl);
                    show_lines.insert(hl + 1);
                }

                // Gap indicator: cy%(7) + heat(3) + 6*cols + lineno(7)
                let gap_pad = 7 + 3 + EV_COL_W * active.len() + 7;
                let gap_str: String = format!("{:>w$}...", "", w = gap_pad);

                let mut prev_line: Option<u32> = None;
                for &line_no in &show_lines {
                    let idx = (line_no as usize).saturating_sub(1);
                    if idx >= source_lines.len() {
                        continue;
                    }

                    // Show "..." gap indicator between non-adjacent lines
                    if let Some(prev) = prev_line {
                        if line_no > prev + 1 {
                            lines.push(Line::styled(gap_str.clone(), dim_style()));
                        }
                    }
                    prev_line = Some(line_no);

                    let src_text = source_lines[idx];
                    let counts = file_trace.lines.get(&line_no);

                    if let Some(counts) = counts {
                        let cy_pct = counts.cycles as f64 / total_cy * 100.0;

                        // cy%(7) + heat(3) + per-col(6) + lineno(7) + source
                        let mut row = vec![
                            Span::styled(
                                format!("{:6.1}%", cy_pct),
                                heat_style(cy_pct),
                            ),
                            Span::styled(
                                format!(" {}", heat_bar(cy_pct)),
                                heat_style(cy_pct),
                            ),
                        ];
                        for col in &active {
                            let val = (col.get)(counts);
                            row.push(Span::styled(
                                format!(" {:>5}", compact_count(val)),
                                if val > 0 {
                                    Style::default().fg(col.color)
                                } else {
                                    dim_style()
                                },
                            ));
                        }
                        row.push(Span::styled(
                            format!(" {:>5}│", line_no),
                            Style::default().fg(Color::DarkGray),
                        ));
                        row.push(Span::raw(format!(
                            " {}",
                            truncate_source(src_text, src_max)
                        )));
                        lines.push(Line::from(row));
                    } else {
                        // Context line (no samples) — blank gutter matching widths
                        // cy%(7) + heat(3) + per-col(6) + lineno(7)
                        let mut row = vec![
                            Span::styled("       ", dim_style()),
                            Span::styled("   ", dim_style()),
                        ];
                        for _ in &active {
                            row.push(Span::styled("      ", dim_style()));
                        }
                        row.push(Span::styled(
                            format!(" {:>5}│", line_no),
                            Style::default().fg(Color::DarkGray),
                        ));
                        row.push(Span::styled(
                            format!(" {}", truncate_source(src_text, src_max)),
                            dim_style(),
                        ));
                        lines.push(Line::from(row));
                    }
                }
                lines.push(Line::raw(""));
            }
        } else {
            // Source file not available — show the path so user knows which file
            lines.push(Line::styled(
                format!(
                    "    <source not found: {}>",
                    truncate_name(&file_trace.path, 60)
                ),
                dim_style(),
            ));

            // Show raw line numbers with all active metrics in tabular form
            let sep_sty = Style::default().fg(Color::DarkGray);
            for (&line_no, counts) in file_trace.lines.iter().take(20) {
                let cy_pct = counts.cycles as f64 / total_cy * 100.0;
                let mut row = vec![
                    Span::styled(
                        format!("{:6.1}%", cy_pct),
                        heat_style(cy_pct),
                    ),
                    Span::styled(
                        format!(" {}", heat_bar(cy_pct)),
                        heat_style(cy_pct),
                    ),
                ];
                for col in &active {
                    let val = (col.get)(counts);
                    if val > 0 {
                        row.push(Span::styled(
                            format!(" {}:{}", col.short, compact_count(val)),
                            Style::default().fg(col.color),
                        ));
                    }
                }
                row.push(Span::styled("  │ ", sep_sty));
                row.push(Span::raw(format!("line {}", line_no)));
                lines.push(Line::from(row));
            }
            if file_trace.lines.len() > 20 {
                lines.push(Line::styled(
                    format!("    ... {} more lines", file_trace.lines.len() - 20),
                    dim_style(),
                ));
            }
            lines.push(Line::raw(""));
        }
    }

    if trace.files.len() > 10 {
        lines.push(Line::styled(
            format!(
                "  ... and {} more files (see .symbiot file for full data)",
                trace.files.len() - 10
            ),
            dim_style(),
        ));
    }
}

// ── Helper functions ─────────────────────────────────────────

/// Heat color based on cycle percentage.
fn heat_style(pct: f64) -> Style {
    if pct > 15.0 {
        Style::default()
            .fg(Color::Red)
            .add_modifier(Modifier::BOLD)
    } else if pct > 5.0 {
        Style::default().fg(Color::LightRed)
    } else if pct > 2.0 {
        Style::default().fg(Color::Yellow)
    } else if pct > 0.5 {
        Style::default().fg(Color::Blue)
    } else {
        Style::default().fg(Color::DarkGray)
    }
}

/// Two-char heat bar mapping sample intensity to block characters.
///
/// Uses Unicode block elements for a compact visual intensity indicator
/// next to the cy% number, making hotspots immediately scannable.
fn heat_bar(pct: f64) -> &'static str {
    if pct > 20.0 {
        "\u{2588}\u{2588}" // full block x2
    } else if pct > 10.0 {
        "\u{2588}\u{2593}" // full + dark shade
    } else if pct > 5.0 {
        "\u{2593}\u{2592}" // dark + medium shade
    } else if pct > 2.0 {
        "\u{2592}\u{2591}" // medium + light shade
    } else if pct > 0.5 {
        "\u{2591}\u{2591}" // light shade x2
    } else {
        "\u{00B7}\u{00B7}" // middle dot x2
    }
}

/// Format a count with thousands separators for the header summary.
///
/// 1234567 -> "1,234,567"
fn format_count(n: u64) -> String {
    if n < 1_000 {
        return n.to_string();
    }
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            result.push(',');
        }
        result.push(ch);
    }
    result
}

/// Compact count for fixed-width columns (max 5 chars).
///
/// Prevents column overflow for large values:
///   0-99999    -> as-is   ("42", "99999")
///   100K-999K  -> "123K"
///   1M-9.9M    -> "1.2M"
///   10M-999M   -> "45M"
///   1G+        -> "1.2G"
fn compact_count(n: u64) -> String {
    if n <= 99_999 {
        n.to_string()
    } else if n < 1_000_000 {
        format!("{}K", n / 1_000)
    } else if n < 10_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n < 1_000_000_000 {
        format!("{}M", n / 1_000_000)
    } else {
        format!("{:.1}G", n as f64 / 1_000_000_000.0)
    }
}

/// Shorten a path to last 2 components: /very/long/path/src/main.rs -> src/main.rs
fn shorten_path(path: &str) -> String {
    let parts: Vec<&str> = path.rsplit('/').collect();
    if parts.len() >= 2 {
        format!("{}/{}", parts[1], parts[0])
    } else {
        path.to_string()
    }
}

/// Truncate a function name, keeping the end (most specific part).
///
/// Uses char-based indexing to avoid panics on multi-byte UTF-8 names
/// (Rust mangled names can contain non-ASCII in display form).
fn truncate_name(name: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let char_count = name.chars().count();
    if char_count <= max {
        name.to_string()
    } else {
        // Keep the last (max - 1) characters, prepend ellipsis
        let skip = char_count.saturating_sub(max.saturating_sub(1));
        let tail: String = name.chars().skip(skip).collect();
        format!("\u{2026}{}", tail)
    }
}

/// Truncate source line for display.
///
/// Uses char-based indexing to avoid panics on multi-byte UTF-8 source
/// (non-ASCII comments, string literals, identifiers).
fn truncate_source(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{}\u{2026}", head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heat_style_thresholds() {
        let s_hot = heat_style(20.0);
        let s_warm = heat_style(10.0);
        let s_mid = heat_style(3.0);
        let s_cool = heat_style(1.0);
        let s_cold = heat_style(0.1);

        assert_eq!(s_hot.fg, Some(Color::Red));
        assert_eq!(s_warm.fg, Some(Color::LightRed));
        assert_eq!(s_mid.fg, Some(Color::Yellow));
        assert_eq!(s_cool.fg, Some(Color::Blue));
        assert_eq!(s_cold.fg, Some(Color::DarkGray));
    }

    #[test]
    fn test_heat_bar_thresholds() {
        assert_eq!(heat_bar(25.0), "\u{2588}\u{2588}");
        assert_eq!(heat_bar(12.0), "\u{2588}\u{2593}");
        assert_eq!(heat_bar(7.0), "\u{2593}\u{2592}");
        assert_eq!(heat_bar(3.0), "\u{2592}\u{2591}");
        assert_eq!(heat_bar(1.0), "\u{2591}\u{2591}");
        assert_eq!(heat_bar(0.1), "\u{00B7}\u{00B7}");
    }

    #[test]
    fn test_format_count() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(1_234_567), "1,234,567");
        assert_eq!(format_count(1_000_000_000), "1,000,000,000");
    }

    #[test]
    fn test_compact_count() {
        assert_eq!(compact_count(0), "0");
        assert_eq!(compact_count(42), "42");
        assert_eq!(compact_count(99_999), "99999");
        assert_eq!(compact_count(100_000), "100K");
        assert_eq!(compact_count(999_999), "999K");
        assert_eq!(compact_count(1_500_000), "1.5M");
        assert_eq!(compact_count(10_000_000), "10M");
        assert_eq!(compact_count(999_000_000), "999M");
        assert_eq!(compact_count(1_500_000_000), "1.5G");
    }

    #[test]
    fn test_compact_count_fits_five_chars() {
        let test_values: &[u64] = &[
            0, 1, 99, 999, 9999, 99999,
            100_000, 500_000, 999_999,
            1_000_000, 5_500_000, 9_999_999,
            10_000_000, 100_000_000, 999_000_000,
            1_000_000_000, 5_000_000_000,
        ];
        for &v in test_values {
            let s = compact_count(v);
            assert!(
                s.len() <= 5,
                "compact_count({}) = {:?} ({} chars, max 5)",
                v, s, s.len()
            );
        }
    }

    #[test]
    fn test_shorten_path() {
        assert_eq!(shorten_path("/a/b/c/src/main.rs"), "src/main.rs");
        assert_eq!(shorten_path("main.rs"), "main.rs");
        assert_eq!(shorten_path("/only_file"), "/only_file");
    }

    #[test]
    fn test_truncate_name_ascii() {
        assert_eq!(truncate_name("short", 10), "short");
        assert_eq!(truncate_name("exactly_ten", 11), "exactly_ten");
        let long = "very_long_function_name_here";
        let result = truncate_name(long, 10);
        assert!(result.starts_with('\u{2026}'));
        assert_eq!(result.chars().count(), 10);
    }

    #[test]
    fn test_truncate_name_unicode_no_panic() {
        // Multi-byte characters must not cause byte-boundary panics
        let name = "fn_\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}";
        let result = truncate_name(name, 5);
        assert_eq!(result.chars().count(), 5);
        assert!(result.starts_with('\u{2026}'));
    }

    #[test]
    fn test_truncate_name_zero_max() {
        assert_eq!(truncate_name("anything", 0), "");
    }

    #[test]
    fn test_truncate_source_ascii() {
        assert_eq!(truncate_source("short", 10), "short");
        let long = "this is a really long line of source code";
        let result = truncate_source(long, 10);
        assert!(result.ends_with('\u{2026}'));
        assert_eq!(result.chars().count(), 10);
    }

    #[test]
    fn test_truncate_source_unicode_no_panic() {
        let src = "let x = \"\u{4F60}\u{597D}\u{4E16}\u{754C}\"; // hello";
        let result = truncate_source(src, 15);
        assert_eq!(result.chars().count(), 15);
        assert!(result.ends_with('\u{2026}'));
    }

    #[test]
    fn test_truncate_source_zero_max() {
        assert_eq!(truncate_source("anything", 0), "");
    }

    #[test]
    fn test_truncate_source_max_one() {
        let result = truncate_source("hello", 1);
        assert_eq!(result, "\u{2026}");
    }
}

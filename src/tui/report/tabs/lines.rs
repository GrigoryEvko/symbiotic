//! Lines tab — per-line hardware profiling with annotated source.
//!
//! Shows the hottest source lines from `.symbiot` trace data, organized by
//! function.  Each line displays cycle% plus adaptive event columns (only
//! events with non-zero totals) alongside the actual source code.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(120);

    #[cfg(not(feature = "line-profiler"))]
    {
        let _ = data;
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
        build_inner(data, &mut lines);
        lines
    }
}

#[cfg(feature = "line-profiler")]
fn build_inner(data: &ReportData, lines: &mut Vec<Line<'static>>) {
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

    // ── Adaptive event columns (show only events with non-zero totals) ──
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
        EvCol { label: "IBS",         short: "ibs",  color: Color::Green,        get: |c| c.ibs_op + c.ibs_fetch },
        EvCol { label: "Page faults", short: "pgf",  color: Color::LightYellow,  get: |c| c.page_fault_maj },
        EvCol { label: "Migrations",  short: "mig",  color: Color::LightMagenta, get: |c| c.cpu_migration },
        EvCol { label: "Alignment",   short: "aln",  color: Color::White,        get: |c| c.alignment_fault },
    ];

    let active: Vec<&EvCol> = all_cols
        .iter()
        .filter(|col| (col.get)(&trace.total_samples) > 0)
        .collect();

    // ── Header ─────────────────────────────────────────────────
    lines.push(Line::styled("  PER-LINE HARDWARE PROFILING", header_style()));
    lines.push(Line::raw(""));

    let mut hdr = vec![
        Span::styled("  Total samples: ", label_style()),
        Span::styled(format!("{}", total_all), value_style()),
        Span::raw("  "),
        Span::styled("Cycles: ", label_style()),
        Span::styled(format!("{}", trace.total_samples.cycles), value_style()),
    ];
    for col in &active {
        hdr.push(Span::raw("  "));
        hdr.push(Span::styled(format!("{}: ", col.label), label_style()));
        hdr.push(Span::styled(
            format!("{}", (col.get)(&trace.total_samples)),
            value_style(),
        ));
    }
    lines.push(Line::from(hdr));

    if trace.unresolved_samples > 0 {
        let total = total_all + trace.unresolved_samples;
        let pct = trace.unresolved_samples as f64 / total as f64 * 100.0;
        lines.push(Line::from(vec![
            Span::styled("  Unresolved: ", warn_style()),
            Span::styled(
                format!("{} ({:.1}%) — compile with debug info", trace.unresolved_samples, pct),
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

        let hdr_sty = Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD);
        let sep_sty = Style::default().fg(Color::DarkGray);

        // Column header
        let mut col_hdr = vec![Span::styled("   cy%  ", hdr_sty)];
        for col in &active {
            col_hdr.push(Span::styled(format!(" {:4} ", col.short), hdr_sty));
        }
        col_hdr.push(Span::styled("│ ", sep_sty));
        col_hdr.push(Span::styled("function", hdr_sty));
        col_hdr.push(Span::styled(" @ ", sep_sty));
        col_hdr.push(Span::styled("file:line", hdr_sty));
        lines.push(Line::from(col_hdr));

        for hot in trace.hottest_lines.iter().take(30) {
            let short_file = shorten_path(&hot.file);

            let mut row = vec![
                Span::styled(format!("{:6.1}%", hot.cycle_pct), heat_style(hot.cycle_pct)),
                Span::raw(" "),
            ];
            for col in &active {
                let val = (col.get)(&hot.metrics);
                row.push(Span::styled(
                    format!("{:5}", val),
                    if val > 0 { Style::default().fg(col.color) } else { dim_style() },
                ));
                row.push(Span::raw(" "));
            }
            row.push(Span::styled("│ ", sep_sty));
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
                short_path.clone(),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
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
                        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("  {:.1}% cy", func_cy_pct),
                        heat_style(func_cy_pct),
                    ),
                ]));

                // Find line range: from function start, show lines with data ± context
                let hot_lines: Vec<u32> = file_trace
                    .lines
                    .range(func.start_line..)
                    .take_while(|(&line_no, _)| {
                        line_no < func.start_line + 100
                    })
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

                // Gap indicator width matches gutter: cy%(7) + 5*cols + line_no(6)
                let gap_pad = 7 + 5 * active.len() + 6;
                let gap_str: String = format!("{:>w$}···", "", w = gap_pad);

                let mut prev_line: Option<u32> = None;
                for &line_no in &show_lines {
                    let idx = (line_no as usize).saturating_sub(1);
                    if idx >= source_lines.len() {
                        continue;
                    }

                    // Show "..." gap indicator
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

                        let mut row = vec![
                            Span::styled(format!("{:6.1}%", cy_pct), heat_style(cy_pct)),
                        ];
                        for col in &active {
                            let val = (col.get)(counts);
                            row.push(Span::raw(" "));
                            row.push(Span::styled(
                                format!("{:4}", val),
                                if val > 0 { Style::default().fg(col.color) } else { dim_style() },
                            ));
                        }
                        row.push(Span::styled(
                            format!(" {:4}│", line_no),
                            Style::default().fg(Color::DarkGray),
                        ));
                        row.push(Span::raw(format!(" {}", truncate_source(src_text, 80))));
                        lines.push(Line::from(row));
                    } else {
                        // Context line (no samples) — blank gutter matching column widths
                        let mut row = vec![
                            Span::styled("       ", dim_style()), // 7 spaces for cy%
                        ];
                        for _ in &active {
                            row.push(Span::styled("     ", dim_style())); // 5 spaces per col
                        }
                        row.push(Span::styled(
                            format!(" {:4}│", line_no),
                            Style::default().fg(Color::DarkGray),
                        ));
                        row.push(Span::styled(
                            format!(" {}", truncate_source(src_text, 80)),
                            dim_style(),
                        ));
                        lines.push(Line::from(row));
                    }
                }
                lines.push(Line::raw(""));
            }
        } else {
            lines.push(Line::styled(
                "    <source file not found>",
                dim_style(),
            ));

            // Show raw line numbers with all active metrics
            for (&line_no, counts) in file_trace.lines.iter().take(20) {
                let cy_pct = counts.cycles as f64 / total_cy * 100.0;
                let mut detail = String::new();
                for col in &active {
                    let val = (col.get)(counts);
                    if val > 0 {
                        detail.push_str(&format!("  {}:{}", col.short, val));
                    }
                }
                lines.push(Line::from(vec![
                    Span::styled(format!("{:6.1}%", cy_pct), heat_style(cy_pct)),
                    Span::raw(format!("{}  │ line {}", detail, line_no)),
                ]));
            }
            lines.push(Line::raw(""));
        }
    }

    if trace.files.len() > 10 {
        lines.push(Line::styled(
            format!("  ... and {} more files (see .symbiot file for full data)", trace.files.len() - 10),
            dim_style(),
        ));
    }
}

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

/// Shorten a path to last 2 components: /very/long/path/src/main.rs → src/main.rs
fn shorten_path(path: &str) -> String {
    let parts: Vec<&str> = path.rsplit('/').collect();
    if parts.len() >= 2 {
        format!("{}/{}", parts[1], parts[0])
    } else {
        path.to_string()
    }
}

/// Truncate a function name, keeping the end (most specific part).
fn truncate_name(name: &str, max: usize) -> String {
    if name.len() <= max {
        name.to_string()
    } else {
        format!("…{}", &name[name.len() - max + 1..])
    }
}

/// Truncate source line, preserving leading whitespace.
fn truncate_source(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max - 1])
    }
}

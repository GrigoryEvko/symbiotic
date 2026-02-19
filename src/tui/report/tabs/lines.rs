//! Lines tab — per-line hardware profiling with annotated source.
//!
//! Shows the hottest source lines from `.symbiot` trace data, organized by
//! function. Each line displays cycle%, L1D miss, LLC miss, branch miss counts
//! alongside the actual source code.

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
    let total_samples = trace.total_samples.cycles
        + trace.total_samples.l1d_misses
        + trace.total_samples.llc_misses
        + trace.total_samples.branch_misses
        + trace.total_samples.dtlb_misses;

    // ── Header ─────────────────────────────────────────────────
    lines.push(Line::styled("  PER-LINE HARDWARE PROFILING", header_style()));
    lines.push(Line::raw(""));

    lines.push(Line::from(vec![
        Span::styled("  Total samples: ", label_style()),
        Span::styled(
            format!("{}", total_samples),
            value_style(),
        ),
        Span::raw("  "),
        Span::styled("Cycles: ", label_style()),
        Span::styled(format!("{}", trace.total_samples.cycles), value_style()),
        Span::raw("  "),
        Span::styled("L1D: ", label_style()),
        Span::styled(format!("{}", trace.total_samples.l1d_misses), value_style()),
        Span::raw("  "),
        Span::styled("LLC: ", label_style()),
        Span::styled(format!("{}", trace.total_samples.llc_misses), value_style()),
        Span::raw("  "),
        Span::styled("Branch: ", label_style()),
        Span::styled(
            format!("{}", trace.total_samples.branch_misses),
            value_style(),
        ),
    ]));

    if trace.unresolved_samples > 0 {
        let total = total_samples + trace.unresolved_samples;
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

        // Column header
        lines.push(Line::from(vec![
            Span::styled("   cy%  ", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
            Span::styled(" L1D  ", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
            Span::styled(" LLC  ", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
            Span::styled(" br   ", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
            Span::styled("│ ", Style::default().fg(Color::DarkGray)),
            Span::styled("function", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
            Span::styled(" @ ", Style::default().fg(Color::DarkGray)),
            Span::styled("file:line", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
        ]));

        for hot in trace.hottest_lines.iter().take(30) {
            let cy_style = heat_style(hot.cycle_pct);

            // Shorten file path: show last 2 components
            let short_file = shorten_path(&hot.file);

            lines.push(Line::from(vec![
                Span::styled(format!("{:6.1}%", hot.cycle_pct), cy_style),
                Span::raw(" "),
                Span::styled(
                    format!("{:5}", hot.metrics.l1d_misses),
                    if hot.metrics.l1d_misses > 0 {
                        Style::default().fg(Color::Yellow)
                    } else {
                        dim_style()
                    },
                ),
                Span::raw(" "),
                Span::styled(
                    format!("{:5}", hot.metrics.llc_misses),
                    if hot.metrics.llc_misses > 0 {
                        Style::default().fg(Color::Red)
                    } else {
                        dim_style()
                    },
                ),
                Span::raw(" "),
                Span::styled(
                    format!("{:5}", hot.metrics.branch_misses),
                    if hot.metrics.branch_misses > 0 {
                        Style::default().fg(Color::Magenta)
                    } else {
                        dim_style()
                    },
                ),
                Span::styled(" │ ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    truncate_name(&hot.function, 30),
                    Style::default().fg(Color::Cyan),
                ),
                Span::styled(" @ ", dim_style()),
                Span::styled(
                    format!("{}:{}", short_file, hot.line),
                    dim_style(),
                ),
            ]));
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

                // Find line range: from function start, show lines with data ± 2 context
                let hot_lines: Vec<u32> = file_trace
                    .lines
                    .range(func.start_line..)
                    .take_while(|(&line_no, _)| {
                        // Heuristic: assume function spans ~100 lines max from start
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

                let mut prev_line: Option<u32> = None;
                for &line_no in &show_lines {
                    let idx = (line_no as usize).saturating_sub(1);
                    if idx >= source_lines.len() {
                        continue;
                    }

                    // Show "..." gap indicator
                    if let Some(prev) = prev_line {
                        if line_no > prev + 1 {
                            lines.push(Line::styled(
                                "                          ···",
                                dim_style(),
                            ));
                        }
                    }
                    prev_line = Some(line_no);

                    let src_text = source_lines[idx];
                    let counts = file_trace.lines.get(&line_no);

                    if let Some(counts) = counts {
                        let cy_pct = counts.cycles as f64 / total_cy * 100.0;
                        let cy_style = heat_style(cy_pct);

                        lines.push(Line::from(vec![
                            Span::styled(format!("{:6.1}%", cy_pct), cy_style),
                            Span::raw(" "),
                            Span::styled(
                                format!("{:4}", counts.l1d_misses),
                                if counts.l1d_misses > 0 {
                                    Style::default().fg(Color::Yellow)
                                } else {
                                    dim_style()
                                },
                            ),
                            Span::raw(" "),
                            Span::styled(
                                format!("{:4}", counts.llc_misses),
                                if counts.llc_misses > 0 {
                                    Style::default().fg(Color::Red)
                                } else {
                                    dim_style()
                                },
                            ),
                            Span::styled(
                                format!(" {:4}│", line_no),
                                Style::default().fg(Color::DarkGray),
                            ),
                            Span::raw(format!(" {}", truncate_source(src_text, 80))),
                        ]));
                    } else {
                        // Context line (no samples)
                        lines.push(Line::from(vec![
                            Span::styled("       ", dim_style()),
                            Span::styled("     ", dim_style()),
                            Span::styled("     ", dim_style()),
                            Span::styled(
                                format!(" {:4}│", line_no),
                                Style::default().fg(Color::DarkGray),
                            ),
                            Span::styled(
                                format!(" {}", truncate_source(src_text, 80)),
                                dim_style(),
                            ),
                        ]));
                    }
                }
                lines.push(Line::raw(""));
            }
        } else {
            lines.push(Line::styled(
                "    <source file not found>",
                dim_style(),
            ));

            // Show just the raw line numbers and metrics
            for (&line_no, counts) in file_trace.lines.iter().take(20) {
                let cy_pct = counts.cycles as f64 / total_cy * 100.0;
                lines.push(Line::from(vec![
                    Span::styled(format!("{:6.1}%", cy_pct), heat_style(cy_pct)),
                    Span::raw(format!(
                        "  L1D:{:4}  LLC:{:4}  br:{:4}  │ line {}",
                        counts.l1d_misses,
                        counts.llc_misses,
                        counts.branch_misses,
                        line_no,
                    )),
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

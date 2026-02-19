//! Frame rendering for the post-mortem report viewer.
//!
//! Layout:
//! ┌── title bar (name, duration, cores, IPC) ─────────────────────┐
//! │[1]Overview [2]CPU [3]Cache [4]Threads [5]Analysis [6]Senses [7]Regions│
//! ├───────────────────────────────────────────────────────────────────────┤
//! │                                                                     ▲│
//! │  (scrollable tab content)                                           █│
//! │                                                                     ▼│
//! ├───────────────────────────────────────────────────────────────────────┤
//! │ [1-7] Section  [↑↓/jk] Scroll  [q] Quit                             │
//! └───────────────────────────────────────────────────────────────────────┘

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap};
use super::ReportApp;

pub fn render(frame: &mut Frame, app: &ReportApp) {
    let area = frame.area();

    // Vertical layout: title(1) + tabs(1) + body(fill) + status(1) + border
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),  // title bar
            Constraint::Length(1),  // tab bar
            Constraint::Min(3),    // scrollable body
            Constraint::Length(1),  // status bar
        ])
        .split(area);

    render_title_bar(frame, chunks[0], app);
    render_tab_bar(frame, chunks[1], app);
    render_body(frame, chunks[2], app);
    render_status_bar(frame, chunks[3]);
}

fn render_title_bar(frame: &mut Frame, area: Rect, app: &ReportApp) {
    let duration = crate::display::format_duration(app.duration);

    // Build summary stats for the title
    let mut parts = vec![
        Span::styled(
            format!(" {} ", app.name),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(" ── ", Style::default().fg(Color::DarkGray)),
        Span::styled(duration, Style::default().fg(Color::Green)),
    ];

    // Add cores and IPC if available
    if let Some(ps) = app.process_snapshot.as_ref() {
        if ps.cores_utilized > 0.001 {
            parts.push(Span::styled(" ── ", Style::default().fg(Color::DarkGray)));
            parts.push(Span::styled(
                format!("{:.2} cores", ps.cores_utilized),
                Style::default().fg(Color::Cyan)));
        }
        if let Some(ipc) = ps.process_ipc {
            parts.push(Span::styled(" ── ", Style::default().fg(Color::DarkGray)));
            parts.push(Span::raw("IPC "));
            parts.push(Span::styled(
                format!("{:.2}", ipc),
                crate::tui::report::style::ipc_style(ipc)));
        }
    }

    let title_line = Line::from(parts);
    let title = Paragraph::new(title_line)
        .style(Style::default().bg(Color::DarkGray));
    frame.render_widget(title, area);
}

fn render_tab_bar(frame: &mut Frame, area: Rect, app: &ReportApp) {
    let tabs = super::ReportTab::all();
    let mut spans = Vec::new();

    for (i, tab) in tabs.iter().enumerate() {
        let is_active = i == app.current_tab;
        let label = format!(" [{}]{} ", i + 1, tab.title());
        if is_active {
            spans.push(Span::styled(label,
                Style::default().fg(Color::Black).bg(Color::White).add_modifier(Modifier::BOLD)));
        } else {
            spans.push(Span::styled(label,
                Style::default().fg(Color::Gray)));
        }
    }

    let tab_line = Paragraph::new(Line::from(spans))
        .style(Style::default().bg(Color::Rgb(30, 30, 30)));
    frame.render_widget(tab_line, area);
}

fn render_body(frame: &mut Frame, area: Rect, app: &ReportApp) {
    let content = &app.content[app.current_tab];
    let scroll = app.scroll[app.current_tab];

    let block = Block::default()
        .borders(Borders::LEFT | Borders::RIGHT)
        .border_style(Style::default().fg(Color::DarkGray));

    let inner = block.inner(area);

    let paragraph = Paragraph::new(content.clone())
        .block(block)
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });

    frame.render_widget(paragraph, area);

    // Scrollbar
    let total_lines = content.len();
    let visible_lines = inner.height as usize;

    if total_lines > visible_lines {
        let mut scrollbar_state = ScrollbarState::new(total_lines.saturating_sub(visible_lines))
            .position(scroll as usize);

        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some("▲"))
            .end_symbol(Some("▼"));

        frame.render_stateful_widget(scrollbar, area, &mut scrollbar_state);
    }
}

fn render_status_bar(frame: &mut Frame, area: Rect) {
    let status = Line::from(vec![
        Span::styled(" [1-7]", Style::default().fg(Color::Yellow)),
        Span::raw(" Section  "),
        Span::styled("[↑↓/jk]", Style::default().fg(Color::Yellow)),
        Span::raw(" Scroll  "),
        Span::styled("[d/u]", Style::default().fg(Color::Yellow)),
        Span::raw(" Page  "),
        Span::styled("[g/G]", Style::default().fg(Color::Yellow)),
        Span::raw(" Top/End  "),
        Span::styled("[Tab]", Style::default().fg(Color::Yellow)),
        Span::raw(" Next  "),
        Span::styled("[q]", Style::default().fg(Color::Yellow)),
        Span::raw(" Quit"),
    ]);

    let status_bar = Paragraph::new(status)
        .style(Style::default().bg(Color::DarkGray));
    frame.render_widget(status_bar, area);
}

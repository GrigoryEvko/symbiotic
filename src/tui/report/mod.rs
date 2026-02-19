//! Post-mortem interactive report viewer.
//!
//! A fullscreen, tabbed, scrollable viewer for profiling results.
//! Data is static (captured once at end of profiling), so the event loop
//! uses blocking `event::read()` — zero CPU while idle.
//!
//! # Usage
//!
//! ```rust,ignore
//! let data = ReportData { name, duration, snapshot, ... };
//! tui::report::run(data)?;
//! ```

pub mod data;
pub mod style;
mod render;
mod tabs;

use std::io;
use std::time::Duration;
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyModifiers, KeyEventKind},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    execute,
};
use ratatui::{
    backend::CrosstermBackend,
    text::Line,
    Terminal,
};
use data::ReportData;

/// Number of report tabs.
const TAB_COUNT: usize = 8;

/// The 8 report tabs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportTab {
    Overview,
    Cpu,
    Cache,
    Threads,
    Analysis,
    Senses,
    Regions,
    Lines,
}

impl ReportTab {
    pub fn all() -> &'static [ReportTab] {
        &[
            ReportTab::Overview,
            ReportTab::Cpu,
            ReportTab::Cache,
            ReportTab::Threads,
            ReportTab::Analysis,
            ReportTab::Senses,
            ReportTab::Regions,
            ReportTab::Lines,
        ]
    }

    pub fn title(&self) -> &'static str {
        match self {
            ReportTab::Overview  => "Overview",
            ReportTab::Cpu       => "CPU",
            ReportTab::Cache     => "Cache",
            ReportTab::Threads   => "Threads",
            ReportTab::Analysis  => "Analysis",
            ReportTab::Senses    => "Senses",
            ReportTab::Regions   => "Regions",
            ReportTab::Lines     => "Lines",
        }
    }
}

/// Application state for the post-mortem viewer.
pub struct ReportApp {
    pub running: bool,
    pub current_tab: usize,
    pub scroll: [u16; TAB_COUNT],
    pub content: [Vec<Line<'static>>; TAB_COUNT],
    /// Cached height of visible body area (updated on each render).
    pub visible_height: u16,
    // Summary data for title bar
    pub name: String,
    pub duration: Duration,
    pub process_snapshot: Option<crate::pmu::process_wide::ProcessSnapshot>,
}

impl ReportApp {
    /// Build the app from report data, pre-rendering all tab content.
    pub fn new(data: &ReportData, width: u16) -> Self {
        let content = tabs::build_all(data, width);

        Self {
            running: true,
            current_tab: 0,
            scroll: [0; TAB_COUNT],
            content,
            visible_height: 24,
            name: data.name.clone(),
            duration: data.duration,
            process_snapshot: data.snapshot.process_snapshot.clone(),
        }
    }

    /// Rebuild all tab content (e.g., on terminal resize).
    pub fn rebuild(&mut self, data: &ReportData, width: u16) {
        self.content = tabs::build_all(data, width);
        // Clamp scroll positions
        for (i, content) in self.content.iter().enumerate() {
            let max = content.len().saturating_sub(self.visible_height as usize) as u16;
            self.scroll[i] = self.scroll[i].min(max);
        }
    }

    /// Total lines in the current tab.
    fn current_total(&self) -> usize {
        self.content[self.current_tab].len()
    }

    /// Maximum scroll offset for the current tab.
    fn max_scroll(&self) -> u16 {
        self.current_total()
            .saturating_sub(self.visible_height as usize) as u16
    }

    /// Handle a key event.
    pub fn handle_key(&mut self, key: KeyEvent) {
        // Only handle key press events (not release/repeat)
        if key.kind != KeyEventKind::Press {
            return;
        }

        match key.code {
            // Quit
            KeyCode::Char('q') | KeyCode::Esc => self.running = false,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => self.running = false,

            // Tab selection by number
            KeyCode::Char(c @ '1'..='8') => {
                let idx = (c as usize) - ('1' as usize);
                if idx < TAB_COUNT {
                    self.current_tab = idx;
                }
            }

            // Tab cycling
            KeyCode::Tab => {
                self.current_tab = (self.current_tab + 1) % TAB_COUNT;
            }
            KeyCode::BackTab => {
                self.current_tab = (self.current_tab + TAB_COUNT - 1) % TAB_COUNT;
            }

            // Scroll down
            KeyCode::Char('j') | KeyCode::Down => {
                let max = self.max_scroll();
                self.scroll[self.current_tab] = (self.scroll[self.current_tab] + 1).min(max);
            }

            // Scroll up
            KeyCode::Char('k') | KeyCode::Up => {
                self.scroll[self.current_tab] = self.scroll[self.current_tab].saturating_sub(1);
            }

            // Half-page down
            KeyCode::Char('d') | KeyCode::PageDown => {
                let half = (self.visible_height / 2).max(1);
                let max = self.max_scroll();
                self.scroll[self.current_tab] = (self.scroll[self.current_tab] + half).min(max);
            }

            // Half-page up
            KeyCode::Char('u') | KeyCode::PageUp => {
                let half = (self.visible_height / 2).max(1);
                self.scroll[self.current_tab] = self.scroll[self.current_tab].saturating_sub(half);
            }

            // Top
            KeyCode::Char('g') | KeyCode::Home => {
                self.scroll[self.current_tab] = 0;
            }

            // Bottom
            KeyCode::Char('G') | KeyCode::End => {
                self.scroll[self.current_tab] = self.max_scroll();
            }

            _ => {}
        }
    }
}

/// Check if stdout is a real interactive terminal.
pub fn is_interactive() -> bool {
    use std::io::IsTerminal;
    io::stdout().is_terminal()
}

/// Run the interactive post-mortem report viewer.
///
/// Enters fullscreen alternate screen, renders the tabbed viewer,
/// and blocks on keyboard input. Returns when the user presses `q`.
///
/// If stdout is not a terminal, returns `Ok(false)` so the caller
/// can fall back to compact output.
pub fn run(data: ReportData) -> io::Result<()> {
    if !is_interactive() {
        // Not a real terminal — print compact summary to stderr
        eprintln!("[deep-inspector] Not a terminal; skipping interactive report. Use a TTY for the full viewer.");
        return Ok(());
    }

    // Enter raw mode and alternate screen
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let initial_width = terminal.size()?.width;
    let mut app = ReportApp::new(&data, initial_width);

    while app.running {
        terminal.draw(|frame| {
            // Update visible height from actual frame size
            // (title=1 + tabs=1 + status=1 + border=2 = 5 overhead)
            app.visible_height = frame.area().height.saturating_sub(5);
            render::render(frame, &app);
        })?;

        // Blocking read — zero CPU while idle
        match event::read()? {
            Event::Key(key) => app.handle_key(key),
            Event::Resize(w, _) => {
                app.rebuild(&data, w);
            }
            _ => {}
        }
    }

    // Restore terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(())
}

//! Interactive TUI for live performance monitoring
//!
//! Provides a ratatui-based terminal UI with:
//! - Dashboard overview (CPU, memory, IPC, cache, threads, hot functions)
//! - Dedicated views for CPU, memory, cache, threads detail
//! - Keyboard navigation (q=quit, 1-5=switch views, Tab=cycle)
//! - ~4Hz render loop reading from CollectorManager via Arc<Mutex<>>

#[cfg(feature = "tui")]
pub mod views;

#[cfg(feature = "tui")]
pub mod report;

#[cfg(feature = "tui")]
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    execute,
};
#[cfg(feature = "tui")]
use ratatui::{
    backend::CrosstermBackend,
    Terminal,
};
#[cfg(feature = "tui")]
use std::io;
#[cfg(feature = "tui")]
use std::time::{Duration, Instant};
#[cfg(feature = "tui")]
use std::sync::Arc;
#[cfg(feature = "tui")]
use parking_lot::Mutex;
#[cfg(feature = "tui")]
use crate::collectors::CollectorManager;

/// Which view is currently displayed
#[cfg(feature = "tui")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Dashboard,
    Cpu,
    Memory,
    Cache,
    Threads,
}

#[cfg(feature = "tui")]
impl View {
    fn all() -> &'static [View] {
        &[View::Dashboard, View::Cpu, View::Memory, View::Cache, View::Threads]
    }

    fn title(&self) -> &'static str {
        match self {
            View::Dashboard => "Dashboard",
            View::Cpu => "CPU",
            View::Memory => "Memory",
            View::Cache => "Cache",
            View::Threads => "Threads",
        }
    }

    fn next(&self) -> View {
        let all = Self::all();
        let idx = all.iter().position(|v| v == self).unwrap_or(0);
        all[(idx + 1) % all.len()]
    }
}

/// TUI application state
#[cfg(feature = "tui")]
pub struct App {
    pub current_view: View,
    pub running: bool,
    pub collector: Arc<Mutex<CollectorManager>>,

    /// Ring buffer of last 120 samples for sparklines (~60s at 2Hz)
    pub cpu_history: Vec<f64>,
    pub mem_history: Vec<f64>,
    pub ipc_history: Vec<f64>,
}

#[cfg(feature = "tui")]
impl App {
    pub fn new(collector: Arc<Mutex<CollectorManager>>) -> Self {
        Self {
            current_view: View::Dashboard,
            running: true,
            collector,
            cpu_history: Vec::with_capacity(120),
            mem_history: Vec::with_capacity(120),
            ipc_history: Vec::with_capacity(120),
        }
    }

    /// Push a value into a history ring buffer (max 120 entries)
    fn push_history(buf: &mut Vec<f64>, val: f64) {
        if buf.len() >= 120 {
            buf.remove(0);
        }
        buf.push(val);
    }

    /// Update history from latest collector snapshot
    pub fn update_from_snapshot(&mut self, snapshot: &crate::bench_integration::BenchSnapshot) {
        if let Some(cpu) = &snapshot.cpu_metrics {
            Self::push_history(&mut self.cpu_history, cpu.total_usage_percent);
        }
        if let Some(mem) = &snapshot.memory_metrics {
            Self::push_history(&mut self.mem_history, (mem.rss_bytes as f64) / (1024.0 * 1024.0));
        }
        if let Some(pipe) = &snapshot.pipeline_metrics {
            Self::push_history(&mut self.ipc_history, pipe.ipc);
        }
    }

    /// Handle a keyboard event
    pub fn handle_key(&mut self, key: KeyCode, modifiers: KeyModifiers) {
        match key {
            KeyCode::Char('q') | KeyCode::Esc => self.running = false,
            KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => self.running = false,
            KeyCode::Char('1') => self.current_view = View::Dashboard,
            KeyCode::Char('2') => self.current_view = View::Cpu,
            KeyCode::Char('3') => self.current_view = View::Memory,
            KeyCode::Char('4') => self.current_view = View::Cache,
            KeyCode::Char('5') => self.current_view = View::Threads,
            KeyCode::Tab => self.current_view = self.current_view.next(),
            _ => {}
        }
    }
}

/// Run the TUI event loop.
///
/// Takes ownership of a started CollectorManager.
/// Returns when the user presses 'q' or Ctrl+C.
#[cfg(feature = "tui")]
pub fn run(mut manager: CollectorManager) -> io::Result<()> {
    // Start the collector sampling thread
    manager.start_all().map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    let collector = Arc::new(Mutex::new(manager));
    let mut app = App::new(Arc::clone(&collector));

    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let tick_rate = Duration::from_millis(250); // ~4Hz render
    let mut last_tick = Instant::now();

    while app.running {
        // Collect a fresh snapshot
        let snapshot = collector.lock().snapshot();
        app.update_from_snapshot(&snapshot);

        // Render
        terminal.draw(|frame| {
            views::render(frame, &app, &snapshot);
        })?;

        // Handle input (non-blocking with timeout)
        let timeout = tick_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                app.handle_key(key.code, key.modifiers);
            }
        }

        if last_tick.elapsed() >= tick_rate {
            last_tick = Instant::now();
        }
    }

    // Restore terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    // Stop collectors
    collector.lock().stop_all();

    Ok(())
}

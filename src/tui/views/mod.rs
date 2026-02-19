//! TUI view rendering — dispatches to per-view modules

pub mod dashboard;
mod cpu;
mod cache;
mod memory;
mod threads;

use ratatui::Frame;
use crate::tui::{App, View};
use crate::bench_integration::BenchSnapshot;

/// Dispatch rendering to the appropriate view
pub fn render(frame: &mut Frame, app: &App, snapshot: &BenchSnapshot) {
    match app.current_view {
        View::Dashboard => dashboard::render(frame, app, snapshot),
        View::Cpu => cpu::render(frame, app, snapshot),
        View::Memory => memory::render(frame, app, snapshot),
        View::Cache => cache::render(frame, app, snapshot),
        View::Threads => threads::render(frame, app, snapshot),
    }
}

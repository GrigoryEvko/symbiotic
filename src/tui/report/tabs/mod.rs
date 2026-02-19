//! Tab content builders for the post-mortem report viewer.
//!
//! Each submodule exports `build(data, width) -> Vec<Line<'static>>`.

mod overview;
mod cpu;
mod cache;
mod threads;
mod analysis;
mod senses;
mod regions;
mod lines;

use ratatui::text::Line;
use super::data::ReportData;

/// Build pre-rendered content for all tabs.
pub fn build_all(data: &ReportData, width: u16) -> [Vec<Line<'static>>; 8] {
    [
        overview::build(data, width),
        cpu::build(data, width),
        cache::build(data, width),
        threads::build(data, width),
        analysis::build(data, width),
        senses::build(data, width),
        regions::build(data, width),
        lines::build(data, width),
    ]
}

//! Data container for the post-mortem report viewer.
//!
//! `ReportData` aggregates everything the viewer needs in one struct,
//! built once in `BenchProfiler::report()` before entering the TUI.

use std::time::Duration;
use crate::bench_integration::BenchSnapshot;
use crate::analysis::{Bottleneck, Contention};
use crate::analysis::insights::Insight;
use crate::correlation::attribution::AttributedFunction;

/// All data needed to render the post-mortem report.
///
/// Built once from `BenchProfiler::report()` — the TUI reads this
/// immutably and never mutates it.
pub struct ReportData {
    pub name: String,
    pub duration: Duration,
    pub snapshot: BenchSnapshot,
    pub bottlenecks: Vec<Bottleneck>,
    pub contentions: Vec<Contention>,
    pub insights: Vec<Insight>,
    pub attributed_fns: Vec<AttributedFunction>,
    #[cfg(feature = "profiling")]
    pub region_tree: Option<crate::regions::RegionNode>,
    /// Per-line hardware profiling trace (.symbiot data).
    #[cfg(feature = "line-profiler")]
    pub line_trace: Option<crate::line_profiler::SymbiotTrace>,
}

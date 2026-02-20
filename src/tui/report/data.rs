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

impl Default for ReportData {
    fn default() -> Self {
        Self {
            name: String::new(),
            duration: Duration::ZERO,
            snapshot: BenchSnapshot::default(),
            bottlenecks: Vec::new(),
            contentions: Vec::new(),
            insights: Vec::new(),
            attributed_fns: Vec::new(),
            #[cfg(feature = "profiling")]
            region_tree: None,
            #[cfg(feature = "line-profiler")]
            line_trace: None,
        }
    }
}

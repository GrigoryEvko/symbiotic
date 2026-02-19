//! Correlation engine for combining sampling data with PMU counters
//!
//! The core insight: pprof CPU sampling tells us WHERE time is spent (function weights),
//! and global PMU counters tell us WHAT happened (total cache misses, branch mispredictions).
//! Proportional attribution combines these to estimate per-function hardware metrics.

pub mod aggregator;
pub mod patterns;
pub mod attribution;

pub use aggregator::MetricsAggregator;
pub use patterns::PatternDetector;
pub use attribution::{AttributedFunction, CachePressure, attribute, format_report};

/// Global SpanId type
pub type SpanId = u64;

/// Main correlation coordinator
///
/// Combines sampling-based hot function data with global PMU counters
/// to produce per-function hardware metric estimates.
pub struct CorrelationEngine {
    _aggregator: MetricsAggregator,
    _pattern_detector: PatternDetector,
}

impl CorrelationEngine {
    pub fn new() -> Self {
        Self {
            _aggregator: MetricsAggregator,
            _pattern_detector: PatternDetector::new(),
        }
    }

    /// Proportionally attribute global hardware counters to hot functions.
    ///
    /// This is the primary correlation path: take pprof sampling weights
    /// and distribute PMU counter values proportionally.
    pub fn attribute_functions(
        &self,
        functions: &[crate::metrics::HotFunction],
        pipeline: Option<&crate::metrics::PerfMetrics>,
        cache: Option<&crate::metrics::CacheMetrics>,
    ) -> Vec<AttributedFunction> {
        attribution::attribute(functions, pipeline, cache)
    }
}

/// Profile with correlated metrics
#[derive(Default, Clone, Debug)]
pub struct CorrelatedProfile {
    pub attributed_functions: Vec<AttributedFunction>,
    pub cache_miss_attribution: Vec<CacheMissAttribution>,
    pub phase_transitions: Vec<PhaseTransition>,
}

#[derive(Clone, Debug)]
pub struct CacheMissAttribution {
    pub function: String,
    pub l1d_misses: u64,
    pub l3_misses: u64,
}

#[derive(Clone, Debug)]
pub struct PhaseTransition {
    pub timestamp_ms: u64,
    pub from_phase: Phase,
    pub to_phase: Phase,
}

#[derive(Clone, Debug)]
pub enum Phase {
    Init,
    Compute,
    IO,
    Finalization,
}

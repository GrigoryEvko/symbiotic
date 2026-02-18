//! Correlation engine for combining eBPF and PMU data
//!
//! Links hardware events with application spans and code locations

pub mod aggregator;
pub mod patterns;
pub mod attribution;

pub use aggregator::MetricsAggregator;
pub use patterns::PatternDetector;
pub use attribution::EventAttributor;

use std::sync::Arc;
use parking_lot::RwLock;

/// Global SpanId type
pub type SpanId = u64;

/// Main correlation coordinator
pub struct CorrelationEngine {
    aggregator: MetricsAggregator,
    pattern_detector: PatternDetector,
    event_attributor: EventAttributor,
}

impl CorrelationEngine {
    pub fn new() -> Result<Self, String> {
        // TODO: Initialize correlation engine
        todo!("Initialize correlation engine")
    }

    /// Correlate eBPF samples with PMU counts
    pub fn correlate(
        &mut self,
        ebpf_data: crate::ebpf::ProfileData,
        pmu_data: crate::pmu::GlobalCounters,
    ) -> CorrelatedProfile {
        // TODO: Main correlation logic
        // - Match timestamps
        // - Attribute PMU counts to stacks
        // - Detect patterns
        CorrelatedProfile::default()
    }

    /// Attribute metrics to spans
    pub fn attribute_to_spans(
        &mut self,
        metrics: &CorrelatedProfile,
        spans: &[SpanInfo],
    ) -> Vec<SpanMetrics> {
        // TODO: Span attribution
        // - Map events to active spans
        // - Aggregate per span
        vec![]
    }
}

/// Profile with correlated metrics
#[derive(Default, Clone, Debug)]
pub struct CorrelatedProfile {
    pub hot_functions: Vec<HotFunction>,
    pub cache_miss_attribution: Vec<CacheMissAttribution>,
    pub bandwidth_timeline: Vec<BandwidthPoint>,
    pub phase_transitions: Vec<PhaseTransition>,
}

#[derive(Clone, Debug)]
pub struct HotFunction {
    pub name: String,
    pub cpu_percent: f64,
    pub cache_misses: u64,
    pub bandwidth_gb_s: f64,
}

#[derive(Clone, Debug)]
pub struct CacheMissAttribution {
    pub function: String,
    pub l1d_misses: u64,
    pub l3_misses: u64,
}

#[derive(Clone, Debug)]
pub struct BandwidthPoint {
    pub timestamp_ms: u64,
    pub read_gb_s: f64,
    pub write_gb_s: f64,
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

pub struct SpanInfo {
    pub id: tracing::Id,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
}

pub struct SpanMetrics {
    pub span_id: tracing::Id,
    pub cpu_time_ns: u64,
    pub cache_misses: u64,
    pub memory_bytes: u64,
}
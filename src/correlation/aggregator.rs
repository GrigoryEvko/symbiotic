//! Metrics aggregation — placeholder for future eBPF-based correlation
//!
//! Currently unused: the proportional attribution path in `attribution.rs`
//! handles all correlation via pprof sampling weights + global PMU counters.
//! This module will be needed when eBPF stack sampling is integrated for
//! precise per-sample hardware counter correlation.

/// Aggregates and correlates metrics from multiple sources (future use)
pub struct MetricsAggregator;

/// Time-series data for visualization (placeholder)
pub struct Timeline;

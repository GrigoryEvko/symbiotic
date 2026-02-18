//! Cache metrics collector
//!
//! Returns real cache hierarchy data when the `pmu` feature is enabled.
//! Returns an error when `pmu` is not enabled.

use crate::collectors::Collector;
use crate::metrics::CollectorData;

pub struct CacheCollector;

impl CacheCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for cache hierarchy counters".to_string());

        #[cfg(feature = "pmu")]
        Ok(Self)
    }
}

impl Collector for CacheCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        // TODO: Phase 1 — delegate to pmu::CacheHierarchyCollector for real data
        Err("Cache collection not yet implemented".to_string())
    }

    fn name(&self) -> &'static str {
        "cache"
    }

    fn reset(&mut self) {}
}

//! Hardware performance counter collector
//!
//! Returns real PMU data when the `pmu` feature is enabled.
//! Returns an error when `pmu` is not enabled.

use crate::collectors::Collector;
use crate::metrics::CollectorData;

pub struct PerfCollector;

impl PerfCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for hardware performance counters".to_string());

        #[cfg(feature = "pmu")]
        Ok(Self)
    }
}

impl Collector for PerfCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        // TODO: Phase 1 — delegate to pmu::PipelineCollector for real data
        Err("PMU collection not yet implemented".to_string())
    }

    fn name(&self) -> &'static str {
        "perf"
    }

    fn reset(&mut self) {}
}

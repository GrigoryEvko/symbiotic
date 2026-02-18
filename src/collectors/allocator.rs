//! Allocator metrics collector (jemalloc)

use crate::collectors::Collector;
use crate::metrics::{CollectorData, AllocatorMetrics};

pub struct AllocatorCollector;

impl AllocatorCollector {
    pub fn new() -> Result<Self, String> {
        Ok(Self)
    }
}

impl Collector for AllocatorCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "jemalloc")]
        {
            use tikv_jemalloc_ctl::{stats, epoch};

            // Update jemalloc stats
            let _ = epoch::advance();

            let allocated = stats::allocated::read().unwrap_or(0);
            let active = stats::active::read().unwrap_or(0);
            let resident = stats::resident::read().unwrap_or(0);

            let metrics = AllocatorMetrics {
                allocated_bytes: allocated as u64,
                deallocated_bytes: 0, // Not directly available
                active_bytes: active as u64,
                arenas: 0, // Would need more complex queries
                contention_percent: 0.0,
                small_allocs: 0,
                large_allocs: 0,
                huge_allocs: 0,
                fragmentation_percent: if allocated > 0 {
                    ((active - allocated) as f64 / allocated as f64) * 100.0
                } else { 0.0 },
                dirty_pages_bytes: resident.saturating_sub(active) as u64,
                thread_cache_bytes: 0,
                allocation_rate_per_sec: 0,
                allocation_bandwidth_mb_per_sec: 0.0,
            };
            return Ok(CollectorData::Allocator(metrics));
        }

        #[cfg(not(feature = "jemalloc"))]
        Err("Enable 'jemalloc' feature for allocator metrics".to_string())
    }

    fn name(&self) -> &'static str {
        "allocator"
    }

    fn reset(&mut self) {}
}
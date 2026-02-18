//! Advanced jemalloc metrics and profiling integration

use crate::collectors::Collector;
use crate::metrics::{CollectorData, AllocatorMetrics};
use std::time::Instant;

pub struct JemallocCollector {
    last_allocated: Option<u64>,
    last_time: Option<Instant>,
    #[cfg(feature = "jemalloc")]
    prof_enabled: bool,
}

impl JemallocCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(feature = "jemalloc")]
        {
            // Check if profiling is available
            let prof_enabled = jemalloc_pprof::PROF_CTL.is_some();
            Ok(Self {
                last_allocated: None,
                last_time: None,
                prof_enabled,
            })
        }

        #[cfg(not(feature = "jemalloc"))]
        Ok(Self {
            last_allocated: None,
            last_time: None,
        })
    }

    #[cfg(feature = "jemalloc")]
    pub async fn dump_heap_profile(&self) -> Result<Vec<u8>, String> {
        if !self.prof_enabled {
            return Err("jemalloc profiling not enabled".to_string());
        }

        let prof_ctl = jemalloc_pprof::PROF_CTL
            .as_ref()
            .ok_or("jemalloc profiling not available")?;

        let mut prof_ctl = prof_ctl.lock().await;
        if !prof_ctl.activated() {
            return Err("jemalloc profiling not activated".to_string());
        }

        prof_ctl
            .dump_pprof()
            .map_err(|e| format!("Failed to dump profile: {}", e))
    }

    #[cfg(all(feature = "jemalloc", feature = "flamegraph"))]
    pub async fn dump_flamegraph(&self) -> Result<Vec<u8>, String> {
        if !self.prof_enabled {
            return Err("jemalloc profiling not enabled".to_string());
        }

        let prof_ctl = jemalloc_pprof::PROF_CTL
            .as_ref()
            .ok_or("jemalloc profiling not available")?;

        let mut prof_ctl = prof_ctl.lock().await;
        if !prof_ctl.activated() {
            return Err("jemalloc profiling not activated".to_string());
        }

        prof_ctl
            .dump_flamegraph()
            .map_err(|e| format!("Failed to dump flamegraph: {}", e))
    }
}

impl Collector for JemallocCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "jemalloc")]
        {
            use tikv_jemalloc_ctl::{stats, arenas, epoch};

            // Update jemalloc statistics
            let _ = epoch::advance();

            let current_time = Instant::now();

            // Basic stats
            let allocated = stats::allocated::read().unwrap_or(0) as u64;
            let active = stats::active::read().unwrap_or(0) as u64;
            let resident = stats::resident::read().unwrap_or(0) as u64;
            let _mapped = stats::mapped::read().unwrap_or(0) as u64;
            let _retained = stats::retained::read().unwrap_or(0) as u64;

            // Calculate allocation rate if we have a previous sample
            let (allocation_rate_per_sec, allocation_bandwidth_mb_per_sec) =
                if let (Some(last_allocated), Some(last_time)) = (self.last_allocated, self.last_time) {
                    let elapsed = current_time.duration_since(last_time).as_secs_f64();
                    if elapsed > 0.0 && allocated > last_allocated {
                        let bytes_diff = allocated - last_allocated;
                        let rate = (bytes_diff as f64 / elapsed) as u64;
                        let bandwidth = (bytes_diff as f64 / elapsed) / (1024.0 * 1024.0);
                        (rate, bandwidth)
                    } else {
                        (0, 0.0)
                    }
                } else {
                    (0, 0.0)
                };

            self.last_allocated = Some(allocated);
            self.last_time = Some(current_time);

            // Number of arenas
            let narenas = arenas::narenas::read().unwrap_or(0) as usize;

            // Calculate fragmentation
            let fragmentation_percent = if allocated > 0 {
                ((active as f64 - allocated as f64) / allocated as f64) * 100.0
            } else {
                0.0
            };

            let metrics = AllocatorMetrics {
                allocated_bytes: allocated,
                deallocated_bytes: 0, // Not directly available
                active_bytes: active,
                arenas: narenas,
                contention_percent: 0.0, // Would need mutex stats
                small_allocs: 0, // Would need more detailed stats
                large_allocs: 0,
                huge_allocs: 0,
                fragmentation_percent,
                dirty_pages_bytes: resident.saturating_sub(active),
                thread_cache_bytes: 0, // Would need tcache stats
                allocation_rate_per_sec,
                allocation_bandwidth_mb_per_sec,
            };

            return Ok(CollectorData::Allocator(metrics));
        }

        #[cfg(not(feature = "jemalloc"))]
        {
            // Dummy metrics when jemalloc is not enabled
            let metrics = AllocatorMetrics {
                allocated_bytes: 0,
                deallocated_bytes: 0,
                active_bytes: 0,
                arenas: 0,
                contention_percent: 0.0,
                small_allocs: 0,
                large_allocs: 0,
                huge_allocs: 0,
                fragmentation_percent: 0.0,
                dirty_pages_bytes: 0,
                thread_cache_bytes: 0,
                allocation_rate_per_sec: 0,
                allocation_bandwidth_mb_per_sec: 0.0,
            };
            Ok(CollectorData::Allocator(metrics))
        }
    }

    fn name(&self) -> &'static str {
        "jemalloc"
    }

    fn reset(&mut self) {
        self.last_allocated = None;
        self.last_time = None;
    }
}

/// Get hot allocation functions from heap profile
#[cfg(feature = "jemalloc")]
pub async fn get_allocation_hotspots(_top_n: usize) -> Result<Vec<(String, u64)>, String> {
    // This would parse the pprof data to extract top allocation sites
    // For now, return empty as this requires parsing the protobuf
    Ok(vec![])
}

/// Enable jemalloc profiling at runtime
#[cfg(feature = "jemalloc")]
pub async fn enable_heap_profiling() -> Result<(), String> {
    jemalloc_pprof::activate_jemalloc_profiling().await;
    Ok(())
}

/// Disable jemalloc profiling at runtime
#[cfg(feature = "jemalloc")]
pub async fn disable_heap_profiling() -> Result<(), String> {
    jemalloc_pprof::deactivate_jemalloc_profiling().await;
    Ok(())
}
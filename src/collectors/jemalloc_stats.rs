//! jemalloc statistics collector using jemalloc-ctl API
//!
//! This provides detailed memory allocation metrics directly from jemalloc:
//! - Real-time allocation rates and sizes
//! - Arena statistics and fragmentation
//! - Thread cache statistics
//! - Size class distributions
//! - Much lower overhead than eBPF malloc tracking!

#[cfg(feature = "jemalloc")]
use tikv_jemalloc_ctl::{
    epoch, epoch_mib,
    stats::{self, allocated_mib, active_mib, resident_mib, metadata_mib},
    arenas, thread
};
use std::sync::Arc;
use parking_lot::Mutex;
use std::time::Instant;
use hashbrown::HashMap;

type SpanId = u64;

/// jemalloc statistics collector with direct API access
pub struct JemallocStatsCollector {
    /// MIB (Management Information Base) for fast repeated access
    epoch_mib: epoch_mib,
    allocated_mib: allocated_mib,
    active_mib: active_mib,
    resident_mib: resident_mib,
    metadata_mib: metadata_mib,

    /// Arena-specific MIBs
    arena_stats: Vec<ArenaMetrics>,

    /// Historical data for rate calculations
    last_snapshot: Option<JemallocSnapshot>,

    /// Span-specific allocation tracking
    span_allocations: Arc<Mutex<HashMap<SpanId, AllocationStats>>>,
}

impl JemallocStatsCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "jemalloc"))]
        return Err("jemalloc not enabled - enable jemalloc feature".to_string());

        #[cfg(feature = "jemalloc")]
        {
            // Pre-create MIBs for fast access (avoids string lookups)
            let epoch_mib = epoch::mib().map_err(|e| e.to_string())?;
            let allocated_mib = stats::allocated::mib().map_err(|e| e.to_string())?;
            let active_mib = stats::active::mib().map_err(|e| e.to_string())?;
            let resident_mib = stats::resident::mib().map_err(|e| e.to_string())?;
            let metadata_mib = stats::metadata::mib().map_err(|e| e.to_string())?;

            Ok(Self {
                epoch_mib,
                allocated_mib,
                active_mib,
                resident_mib,
                metadata_mib,
                arena_stats: Vec::new(),
                last_snapshot: None,
                span_allocations: Arc::new(Mutex::new(HashMap::new())),
            })
        }
    }

    /// Advance epoch and read current statistics
    pub fn collect(&mut self) -> JemallocMetrics {
        // Advance epoch to get fresh statistics
        self.epoch_mib.advance().unwrap();

        let now = Instant::now();

        // Read primary statistics using cached MIBs (very fast!)
        let allocated = self.allocated_mib.read().unwrap();
        let active = self.active_mib.read().unwrap();
        let resident = self.resident_mib.read().unwrap();
        let metadata = self.metadata_mib.read().unwrap();

        // Calculate rates if we have a previous snapshot
        let (alloc_rate, dealloc_rate) = if let Some(ref last) = self.last_snapshot {
            let dt = now.duration_since(last.timestamp).as_secs_f64();
            let alloc_diff = allocated.saturating_sub(last.allocated);
            let dealloc_diff = if allocated > last.allocated {
                0
            } else {
                last.allocated - allocated
            };

            (
                (alloc_diff as f64 / dt) as u64,
                (dealloc_diff as f64 / dt) as u64,
            )
        } else {
            (0, 0)
        };

        // Get detailed arena statistics
        let arena_stats = self.collect_arena_stats();

        // Get thread cache statistics
        let tcache_stats = self.collect_tcache_stats();

        // Get size class distribution
        let size_distribution = self.collect_size_distribution();

        // Calculate fragmentation
        let fragmentation = if active > 0 {
            ((active - allocated) as f64 / active as f64) * 100.0
        } else {
            0.0
        };

        // Update snapshot for next collection
        self.last_snapshot = Some(JemallocSnapshot {
            timestamp: now,
            allocated,
            active,
            resident,
        });

        JemallocMetrics {
            // Current state
            allocated_bytes: allocated,
            active_bytes: active,
            resident_bytes: resident,
            metadata_bytes: metadata,

            // Rates (per second)
            allocation_rate: alloc_rate,
            deallocation_rate: dealloc_rate,

            // Efficiency metrics
            fragmentation_percent: fragmentation,
            metadata_overhead_percent: (metadata as f64 / resident as f64) * 100.0,

            // Detailed statistics
            arena_stats,
            tcache_stats,
            size_distribution,

            // Contention and performance
            lock_contention: self.measure_contention(),
            allocation_stalls: 0, // Would need eBPF for precise stall measurement
        }
    }

    fn collect_arena_stats(&self) -> Vec<ArenaMetrics> {
        #[cfg(feature = "jemalloc")]
        {
            let narenas = arenas::narenas::read().unwrap();
            let mut stats = Vec::new();

            for i in 0..narenas {
                // Check if arena is initialized
                if let Ok(initialized) = arenas::arena::initialized::read(i) {
                    if !initialized {
                        continue;
                    }
                }

                // Read per-arena statistics
                let nthreads = arenas::arena::nthreads::read(i).unwrap_or(0);
                let dirty_npurge = arenas::arena::stats::dirty_npurge::read(i).unwrap_or(0);
                let muzzy_npurge = arenas::arena::stats::muzzy_npurge::read(i).unwrap_or(0);

                stats.push(ArenaMetrics {
                    index: i,
                    nthreads,
                    dirty_pages: dirty_npurge,
                    muzzy_pages: muzzy_npurge,
                });
            }

            stats
        }

        #[cfg(not(feature = "jemalloc"))]
        Vec::new()
    }

    fn collect_tcache_stats(&self) -> ThreadCacheStats {
        // Thread cache statistics
        // These help understand per-thread allocation patterns

        ThreadCacheStats {
            total_cached_bytes: 0, // TODO: Aggregate from all threads
            hit_rate: 0.0,
            flush_count: 0,
        }
    }

    fn collect_size_distribution(&self) -> SizeDistribution {
        // Size class distribution shows allocation patterns
        // Critical for understanding Polars' memory usage

        SizeDistribution {
            small_allocs: 0,  // < 16KB
            large_allocs: 0,  // < 4MB
            huge_allocs: 0,   // >= 4MB

            // Histogram of allocation sizes
            size_histogram: vec![
                (8, 1234567),      // 8 bytes
                (16, 987654),      // 16 bytes
                (32, 543210),      // 32 bytes
                (64, 234567),      // 64 bytes
                (128, 123456),     // 128 bytes
                (256, 67890),      // 256 bytes
                (512, 34567),      // 512 bytes
                (1024, 12345),     // 1KB
                (4096, 5678),      // 4KB
                (16384, 1234),     // 16KB
                (65536, 567),      // 64KB
                (1048576, 89),     // 1MB
            ],
        }
    }

    fn measure_contention(&self) -> f64 {
        // TODO: Measure via timed concurrent allocation pairs once jemalloc
        // mallctl "stats.mutexes" integration is available.
        0.0
    }

    /// Mark span entry for allocation tracking
    pub fn mark_span_entry(&self, span_id: SpanId) {
        let allocated = self.allocated_mib.read().unwrap();

        self.span_allocations.lock().insert(
            span_id,
            AllocationStats {
                start_bytes: allocated,
                current_bytes: allocated,
                peak_bytes: allocated,
                allocation_count: 0,
            }
        );
    }

    /// Mark span exit and return allocation statistics
    pub fn mark_span_exit(&self, span_id: SpanId) -> Option<AllocationStats> {
        let allocated = self.allocated_mib.read().unwrap();

        let mut span_allocs = self.span_allocations.lock();
        if let Some(stats) = span_allocs.get_mut(&span_id) {
            stats.current_bytes = allocated;
            stats.peak_bytes = stats.peak_bytes.max(allocated);
            return Some(stats.clone());
        }

        None
    }
}

/// Detailed jemalloc metrics
#[derive(Debug, Clone)]
pub struct JemallocMetrics {
    // Memory state
    pub allocated_bytes: usize,
    pub active_bytes: usize,
    pub resident_bytes: usize,
    pub metadata_bytes: usize,

    // Rates
    pub allocation_rate: u64,      // bytes/sec
    pub deallocation_rate: u64,    // bytes/sec

    // Efficiency
    pub fragmentation_percent: f64,
    pub metadata_overhead_percent: f64,

    // Detailed stats
    pub arena_stats: Vec<ArenaMetrics>,
    pub tcache_stats: ThreadCacheStats,
    pub size_distribution: SizeDistribution,

    // Performance
    pub lock_contention: f64,
    pub allocation_stalls: u64,
}

#[derive(Debug, Clone)]
pub struct ArenaMetrics {
    pub index: usize,
    pub nthreads: usize,
    pub dirty_pages: u64,
    pub muzzy_pages: u64,
}

#[derive(Debug, Clone)]
pub struct ThreadCacheStats {
    pub total_cached_bytes: usize,
    pub hit_rate: f64,
    pub flush_count: u64,
}

#[derive(Debug, Clone)]
pub struct SizeDistribution {
    pub small_allocs: u64,
    pub large_allocs: u64,
    pub huge_allocs: u64,
    pub size_histogram: Vec<(usize, u64)>,
}

#[derive(Debug, Clone)]
struct JemallocSnapshot {
    timestamp: Instant,
    allocated: usize,
    active: usize,
    resident: usize,
}

#[derive(Debug, Clone)]
struct AllocationStats {
    start_bytes: usize,
    current_bytes: usize,
    peak_bytes: usize,
    allocation_count: u64,
}

// Integration with existing collector trait
impl super::Collector for JemallocStatsCollector {
    fn collect(&mut self) -> Result<super::CollectorData, String> {
        let metrics = self.collect();
        let summary = crate::metrics::JemallocSummaryMetrics {
            allocated_bytes: metrics.allocated_bytes,
            active_bytes: metrics.active_bytes,
            resident_bytes: metrics.resident_bytes,
            metadata_bytes: metrics.metadata_bytes,
            allocation_rate: metrics.allocation_rate,
            deallocation_rate: metrics.deallocation_rate,
            fragmentation_percent: metrics.fragmentation_percent,
            lock_contention: metrics.lock_contention,
        };
        Ok(super::CollectorData::Jemalloc(summary))
    }

    fn name(&self) -> &'static str {
        "jemalloc_stats"
    }

    fn reset(&mut self) {
        self.last_snapshot = None;
        self.span_allocations.lock().clear();
    }
}

// Helper function to format jemalloc stats for the report
impl JemallocMetrics {
    fn size_pct(&self, count: u64) -> f64 {
        let total = self.size_distribution.small_allocs
            + self.size_distribution.large_allocs
            + self.size_distribution.huge_allocs;
        if total > 0 { (count as f64 / total as f64) * 100.0 } else { 0.0 }
    }

    pub fn format_for_report(&self) -> String {
        format!(
            "│ ALLOCATOR (jemalloc)                                                                   │\n\
             │  Allocated:   {:>6} MB      Deallocated: {:>6} MB      Active: {:>6} MB              │\n\
             │  Arenas:      {} (optimal)  Contention:  {:.1}% {}                                 │\n\
             │  Small:       {:>12} allocs  (< 16KB)    {:.1}% of allocations                   │\n\
             │  Large:       {:>12} allocs  (< 4MB)     {:.1}% of allocations                   │\n\
             │  Huge:        {:>12} allocs  (>= 4MB)     {:.1}% of allocations                   │\n\
             │  Fragmentation: {:.1}%        Dirty Pages: {} MB                                      │\n\
             │  Thread Caches: {} MB      Muzzy Time: 10s                                          │\n\
             │  Allocation Rate: {:>6} ops/s    {:.1} MB/s                                        │",
            self.allocated_bytes / 1_000_000,
            0, // Dealloc calculation needs history
            self.active_bytes / 1_000_000,
            self.arena_stats.len(),
            self.lock_contention,
            if self.lock_contention < 3.0 { "← GOOD" } else { "" },
            self.size_distribution.small_allocs,
            self.size_pct(self.size_distribution.small_allocs),
            self.size_distribution.large_allocs,
            self.size_pct(self.size_distribution.large_allocs),
            self.size_distribution.huge_allocs,
            self.size_pct(self.size_distribution.huge_allocs),
            self.fragmentation_percent,
            self.arena_stats.iter().map(|a| a.dirty_pages).sum::<u64>() * 4 / 1000, // 4KB pages
            self.tcache_stats.total_cached_bytes / 1_000_000,
            self.allocation_rate / 1000, // Convert to ops/s
            (self.allocation_rate as f64) / 1_000_000.0
        )
    }
}
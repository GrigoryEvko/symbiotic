//! Performance profiling for Polars benchmarks
//!
//! This crate collects process-specific performance metrics:
//! - Process CPU time and usage
//! - Process memory (RSS, virtual, heap, stack)
//! - Page faults and allocator statistics
//! - Thread pool metrics
//! - Hardware performance counters (optional)

use tracing_subscriber::{layer::SubscriberExt, Registry};

pub mod layer;
pub mod collectors;
pub mod metrics;
pub mod display;
pub mod bench_integration;

// New advanced profiling modules
pub mod ebpf;
pub mod pmu;
pub mod correlation;
pub mod analysis;
pub mod report;
pub mod hybrid;

// Re-export the procedural macro
pub use deep_inspector_macros::profile_bench;

// Re-export key types
pub use layer::ProfilingLayer;
pub use metrics::{MetricsSnapshot, ProfileReport, CollectorData};
pub use bench_integration::BenchProfiler;

/// Initialize the profiling subscriber and return a handle to get the report
pub fn init_profiling() -> ProfilerHandle {
    let profiling_layer = ProfilingLayer::new();
    let handle = ProfilerHandle {
        layer: profiling_layer.clone(),
    };

    let subscriber = Registry::default()
        .with(profiling_layer);

    tracing::subscriber::set_global_default(subscriber)
        .expect("Failed to set global tracing subscriber");

    handle
}

/// Initialize profiling with custom configuration
pub fn init_with_config(config: ProfilerConfig) -> ProfilerHandle {
    let profiling_layer = ProfilingLayer::with_config(config);
    let handle = ProfilerHandle {
        layer: profiling_layer.clone(),
    };

    let subscriber = Registry::default()
        .with(profiling_layer);

    tracing::subscriber::set_global_default(subscriber)
        .expect("Failed to set global tracing subscriber");

    handle
}

/// Configuration for the profiler
#[derive(Clone, Debug)]
pub struct ProfilerConfig {
    /// Sampling interval in milliseconds
    pub sample_interval_ms: u64,
    /// Enable hardware performance counters
    pub enable_perf: bool,
    /// Enable jemalloc statistics
    pub enable_jemalloc: bool,
    /// Enable thread pool monitoring
    pub enable_threads: bool,
    /// Maximum number of samples to keep in memory
    pub max_samples: usize,
    /// Benchmark name
    pub benchmark_name: String,
}

impl Default for ProfilerConfig {
    fn default() -> Self {
        // Always use the most aggressive/verbose configuration
        Self {
            sample_interval_ms: 1,    // 1ms = 1000Hz sampling
            enable_perf: true,         // Enable all hardware counters
            enable_jemalloc: true,     // Track allocations via jemalloc-ctl
            enable_threads: true,      // Monitor all threads
            max_samples: 1000000,      // Maximum samples for high frequency
            benchmark_name: "benchmark".to_string(),
        }
    }
}

// No alternative configurations - always use the default aggressive settings

/// Handle to the profiler for getting reports
pub struct ProfilerHandle {
    layer: ProfilingLayer,
}

impl ProfilerHandle {
    /// Get the final profiling report
    pub fn report(&self) -> ProfileReport {
        self.layer.get_report()
    }

    /// Stop profiling and get the final report
    pub fn finish(self) -> ProfileReport {
        self.layer.stop();
        self.layer.get_report()
    }

    /// Report bytes processed by the benchmark
    pub fn report_bytes(&self, bytes: u64) {
        self.layer.report_bytes(bytes);
    }

    /// Report rows processed by the benchmark
    pub fn report_rows(&self, rows: u64) {
        self.layer.report_rows(rows);
    }

    /// Report both bytes and rows processed
    pub fn report_throughput(&self, bytes: u64, rows: u64) {
        self.layer.report_bytes(bytes);
        self.layer.report_rows(rows);
    }

    /// Dump a heap profile in pprof format (requires jemalloc feature)
    ///
    /// Returns gzipped protobuf data that can be analyzed with pprof:
    /// ```ignore
    /// let pprof_data = profiler.dump_heap_profile().await?;
    /// std::fs::write("heap.pb.gz", pprof_data)?;
    /// // Then analyze with: pprof -http=:8080 heap.pb.gz
    /// ```
    #[cfg(feature = "jemalloc")]
    pub async fn dump_heap_profile(&self) -> Result<Vec<u8>, String> {
        self.layer.dump_heap_profile().await
    }

    /// Dump a heap flamegraph in SVG format (requires jemalloc and flamegraph features)
    ///
    /// Returns an interactive SVG that can be viewed in a browser:
    /// ```ignore
    /// let svg = profiler.dump_heap_flamegraph().await?;
    /// std::fs::write("heap_flamegraph.svg", svg)?;
    /// ```
    #[cfg(all(feature = "jemalloc", feature = "flamegraph"))]
    pub async fn dump_heap_flamegraph(&self) -> Result<Vec<u8>, String> {
        self.layer.dump_heap_flamegraph().await
    }
}


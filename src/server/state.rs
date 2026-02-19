//! Shared state for the query server — Arc handles into the organism's internals.

use std::sync::Arc;
use std::time::Instant;
use crate::ProfilerConfig;
use crate::collectors::CollectorManager;

/// Shared state passed to every HTTP handler via axum's `State` extractor.
///
/// All fields are `Arc`-wrapped, so cloning this struct is just pointer copies.
/// The real data stays in BenchProfiler; we just hold read handles.
///
/// All `snapshot()` / `read_snapshot()` methods take `&self` — no outer
/// Mutex needed for reads. Lock-free from the server thread.
#[derive(Clone)]
pub struct ServerState {
    pub name: String,
    pub start_time: Instant,
    pub config: ProfilerConfig,

    /// OS metrics collector (CPU, memory, threads, I/O from background sampling).
    /// `snapshot()` takes `&self` — reads from the latest accumulated sample.
    pub collector: Arc<parking_lot::Mutex<CollectorManager>>,

    /// Process-wide PMU counters (inherit mode — readable from any thread).
    /// `read_snapshot()` takes `&self` via interior Mutex on the 4 counters.
    #[cfg(feature = "pmu")]
    pub process_counters: Arc<Option<crate::pmu::process_wide::ProcessWideCounters>>,

    /// eBPF profiler — `snapshot()` takes `&self` (symbolizer cache uses interior Mutex).
    #[cfg(feature = "ebpf")]
    pub ebpf_profiler: Arc<Option<crate::ebpf::EbpfProfiler>>,
}

impl ServerState {
    /// How long the profiler has been running.
    pub fn uptime_secs(&self) -> f64 {
        self.start_time.elapsed().as_secs_f64()
    }
}

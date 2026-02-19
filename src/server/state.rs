//! Shared state for the query server — Arc handles into the organism's internals.
//!
//! ## Caching architecture
//!
//! All expensive data (collector snapshots, analysis, senses, eBPF, PMU) is
//! pre-computed in a background task and stored behind `Arc` in `CachedState`.
//! Request handlers just clone an `Arc` (~5ns pointer copy) and serialize.
//! No request ever blocks on /proc reads, BPF map iterations, or analysis.

use std::sync::Arc;
use std::time::Instant;
use crate::ProfilerConfig;
use crate::collectors::CollectorManager;
use crate::bench_integration::BenchSnapshot;
use crate::senses::SensorySnapshot;
use crate::analysis::bottleneck::BottleneckAnalyzer;
use crate::analysis::insights::InsightEngine;

/// Pre-computed, Arc-wrapped data for all query endpoints.
/// Updated by the background refresh task; read by request handlers.
///
/// Every field is `Arc<T>` so cloning is a pointer copy (~5ns).
/// The `RwLock` is held only for the duration of an Arc clone (read)
/// or Arc swap (write) — sub-microsecond either way.
pub struct CachedState {
    /// Full collector snapshot (CPU, memory, threads, PMU, etc.)
    pub snapshot: Arc<BenchSnapshot>,
    /// Analysis results (bottlenecks + insights)
    pub analysis: Arc<AnalysisCache>,
    /// Sensory snapshot (identity, memory maps, FDs, network, scheduler, health)
    pub senses: Arc<SensorySnapshot>,
    /// eBPF raw snapshot (off-CPU, syscalls, locks)
    #[cfg(feature = "ebpf")]
    pub ebpf_raw: Arc<crate::ebpf::EbpfSnapshot>,
    /// eBPF resolved snapshot (with symbolized stacks)
    #[cfg(feature = "ebpf")]
    pub ebpf_resolved: Arc<crate::ebpf::EbpfSnapshot>,
    /// PMU process-wide snapshot
    #[cfg(feature = "pmu")]
    pub pmu: Arc<Option<crate::pmu::process_wide::ProcessSnapshot>>,
    /// When this cache was last refreshed
    pub refreshed_at: Instant,
}

/// Pre-computed analysis results.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AnalysisCache {
    pub bottlenecks: Vec<crate::analysis::Bottleneck>,
    pub insights: Vec<crate::analysis::insights::Insight>,
}

impl CachedState {
    /// Build initial cache from current state. Called once at server start.
    pub fn initial(
        collector: &parking_lot::Mutex<CollectorManager>,
        _config: &ProfilerConfig,
        start_time: Instant,
        #[cfg(feature = "pmu")]
        process_counters: &Option<crate::pmu::process_wide::ProcessWideCounters>,
        #[cfg(feature = "ebpf")]
        ebpf_profiler: &Option<crate::ebpf::EbpfProfiler>,
    ) -> Self {
        let _ = &start_time; // used only with pmu feature
        #[allow(unused_mut)]
        let mut snap = collector.lock().snapshot();

        // Attach PMU data
        #[cfg(feature = "pmu")]
        if let Some(ref counters) = *process_counters {
            let wall_secs = start_time.elapsed().as_secs_f64();
            let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
            let (cpu_secs, user_pct, sys_pct) = end_stat
                .map(|e| {
                    let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
                    ((e.utime + e.stime) as f64 / tps, 0.0, 0.0)
                })
                .unwrap_or((0.0, 0.0, 0.0));
            snap.process_snapshot = Some(counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct));
        }

        // Attach eBPF data
        #[cfg(feature = "ebpf")]
        let ebpf_raw;
        #[cfg(feature = "ebpf")]
        let ebpf_resolved;
        #[cfg(feature = "ebpf")]
        {
            if let Some(ref profiler) = *ebpf_profiler {
                ebpf_raw = profiler.snapshot_raw_arc();
                ebpf_resolved = profiler.snapshot_resolved_arc();
                snap.ebpf_snapshot = Some((*ebpf_raw).clone());
            } else {
                ebpf_raw = Arc::new(crate::ebpf::EbpfSnapshot::default());
                ebpf_resolved = Arc::new(crate::ebpf::EbpfSnapshot::default());
            }
        }

        // Senses
        let senses = SensorySnapshot::capture();
        snap.sensory_snapshot = Some(senses.clone());

        // Analysis
        let analysis = Self::run_analysis(&snap);

        // PMU standalone
        #[cfg(feature = "pmu")]
        let pmu = Arc::new(snap.process_snapshot.clone());

        Self {
            snapshot: Arc::new(snap),
            analysis: Arc::new(analysis),
            senses: Arc::new(senses),
            #[cfg(feature = "ebpf")]
            ebpf_raw,
            #[cfg(feature = "ebpf")]
            ebpf_resolved,
            #[cfg(feature = "pmu")]
            pmu,
            refreshed_at: Instant::now(),
        }
    }

    /// Refresh all cached data from current sources.
    pub fn refresh(
        collector: &parking_lot::Mutex<CollectorManager>,
        start_time: Instant,
        #[cfg(feature = "pmu")]
        process_counters: &Option<crate::pmu::process_wide::ProcessWideCounters>,
        #[cfg(feature = "ebpf")]
        ebpf_profiler: &Option<crate::ebpf::EbpfProfiler>,
    ) -> Self {
        let _ = &start_time; // used only with pmu feature
        #[allow(unused_mut)]
        let mut snap = collector.lock().snapshot();

        #[cfg(feature = "pmu")]
        if let Some(ref counters) = *process_counters {
            let wall_secs = start_time.elapsed().as_secs_f64();
            let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
            let (cpu_secs, user_pct, sys_pct) = end_stat
                .map(|e| {
                    let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
                    ((e.utime + e.stime) as f64 / tps, 0.0, 0.0)
                })
                .unwrap_or((0.0, 0.0, 0.0));
            snap.process_snapshot = Some(counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct));
        }

        #[cfg(feature = "ebpf")]
        let ebpf_raw;
        #[cfg(feature = "ebpf")]
        let ebpf_resolved;
        #[cfg(feature = "ebpf")]
        {
            if let Some(ref profiler) = *ebpf_profiler {
                ebpf_raw = profiler.snapshot_raw_arc();
                ebpf_resolved = profiler.snapshot_resolved_arc();
                snap.ebpf_snapshot = Some((*ebpf_raw).clone());
            } else {
                ebpf_raw = Arc::new(crate::ebpf::EbpfSnapshot::default());
                ebpf_resolved = Arc::new(crate::ebpf::EbpfSnapshot::default());
            }
        }

        let senses = SensorySnapshot::capture();
        snap.sensory_snapshot = Some(senses.clone());

        let analysis = Self::run_analysis(&snap);

        #[cfg(feature = "pmu")]
        let pmu = Arc::new(snap.process_snapshot.clone());

        Self {
            snapshot: Arc::new(snap),
            analysis: Arc::new(analysis),
            senses: Arc::new(senses),
            #[cfg(feature = "ebpf")]
            ebpf_raw,
            #[cfg(feature = "ebpf")]
            ebpf_resolved,
            #[cfg(feature = "pmu")]
            pmu,
            refreshed_at: Instant::now(),
        }
    }

    /// Run bottleneck + insight analysis on a snapshot.
    fn run_analysis(snap: &BenchSnapshot) -> AnalysisCache {
        let bottleneck_analyzer = BottleneckAnalyzer::new();
        let bottlenecks = bottleneck_analyzer.analyze_from_metrics(
            snap.pipeline_metrics.as_ref(),
            snap.cache_metrics.as_ref(),
        );

        let engine = InsightEngine::new();
        let insights = engine.analyze_global(snap);

        AnalysisCache { bottlenecks, insights }
    }
}

/// Shared state passed to every HTTP handler via axum's `State` extractor.
///
/// All fields are `Arc`-wrapped, so cloning this struct is just pointer copies.
/// The real data stays in BenchProfiler; we just hold read handles.
///
/// `cache` holds pre-computed data behind a `RwLock<Arc<CachedState>>`.
/// Readers clone the inner `Arc` under a read lock (~10ns).
/// The background task swaps the `Arc` under a write lock (~10ns).
#[derive(Clone)]
pub struct ServerState {
    pub name: String,
    pub start_time: Instant,
    pub config: ProfilerConfig,

    /// OS metrics collector (CPU, memory, threads, I/O from background sampling).
    pub collector: Arc<parking_lot::Mutex<CollectorManager>>,

    /// Process-wide PMU counters (inherit mode — readable from any thread).
    #[cfg(feature = "pmu")]
    pub process_counters: Arc<Option<crate::pmu::process_wide::ProcessWideCounters>>,

    /// eBPF profiler — `snapshot()` takes `&self` (symbolizer cache uses interior Mutex).
    #[cfg(feature = "ebpf")]
    pub ebpf_profiler: Arc<Option<crate::ebpf::EbpfProfiler>>,

    /// Pre-computed cached data for all endpoints.
    /// Read path: `read()` + `Arc::clone()` = ~10ns.
    /// Write path: background task swaps Arc every ~100ms.
    pub cache: Arc<parking_lot::RwLock<Arc<CachedState>>>,
}

impl ServerState {
    /// How long the profiler has been running.
    pub fn uptime_secs(&self) -> f64 {
        self.start_time.elapsed().as_secs_f64()
    }

    /// Get the current cached state. Pointer copy, ~10ns.
    pub fn cached(&self) -> Arc<CachedState> {
        Arc::clone(&self.cache.read())
    }
}

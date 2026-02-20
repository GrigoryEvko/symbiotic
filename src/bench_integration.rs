//! Integration with criterion benchmarks via RAII profiler
//!
//! This module provides the `BenchProfiler` type that automatically
//! profiles criterion benchmarks when used with the `#[profile_bench]` macro.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use crate::{ProfilerConfig, ProfilerHandle};
use crate::collectors::CollectorManager;
use crate::metrics::{
    CpuMetrics, MemoryMetrics, ThreadMetrics, JemallocSummaryMetrics,
    PerfMetrics, CacheMetrics, SimdMetrics,
};
use colored::Colorize;
use crate::analysis::bottleneck::BottleneckAnalyzer;
#[cfg(not(feature = "tui"))]
use crate::display::{format_bytes, format_duration};

/// Simplified snapshot for benchmark profiling
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct BenchSnapshot {
    pub cpu_metrics: Option<CpuMetrics>,
    pub memory_metrics: Option<MemoryMetrics>,
    pub thread_metrics: Option<ThreadMetrics>,
    pub jemalloc_metrics: Option<JemallocSummaryMetrics>,
    pub pipeline_metrics: Option<PerfMetrics>,
    pub cache_metrics: Option<CacheMetrics>,
    pub simd_metrics: Option<SimdMetrics>,
    pub hot_functions: Option<Vec<crate::metrics::HotFunction>>,
    pub offcpu_metrics: Option<crate::collectors::offcpu::OffCpuMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub energy_metrics: Option<crate::pmu::energy::EnergyMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_metrics: Option<crate::metrics::BandwidthMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_latency_metrics: Option<crate::pmu::mem_latency::MemLatencyMetrics>,
    /// Process-wide metrics (accurate CPU%, IPC, branch miss rate across ALL threads)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_snapshot: Option<crate::pmu::process_wide::ProcessSnapshot>,
    /// Per-core utilization timeline for charting
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilization_timeline: Option<crate::pmu::process_wide::UtilizationTimeline>,
    /// eBPF kernel-side snapshot (off-CPU, syscall latency, lock contention)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ebpf_snapshot: Option<crate::ebpf::EbpfSnapshot>,
    /// Full sensory snapshot (/proc/self identity, memory maps, FDs, network, scheduler)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensory_snapshot: Option<crate::senses::SensorySnapshot>,
}

/// RAII profiler for automatic benchmark profiling
///
/// This type starts profiling when created and generates a report when dropped.
/// It's designed to be used with the `#[profile_bench]` attribute macro.
pub struct BenchProfiler {
    /// Benchmark name
    name: String,

    /// Profiler handle (retained for future use with pprof integration)
    _handle: Option<ProfilerHandle>,

    /// Collector manager (Arc for cross-thread sharing with query server)
    collector: Arc<parking_lot::Mutex<CollectorManager>>,

    /// Start time
    start_time: Instant,

    /// Configuration (retained for export methods and future use)
    #[allow(dead_code)]
    config: ProfilerConfig,

    /// Flag to track if we've already reported
    reported: AtomicBool,

    /// Process-wide inherit-mode PMU counters (cycles, instructions, branches).
    /// `read_snapshot(&self)` uses interior Mutex — lock-free sharing with server.
    #[cfg(feature = "pmu")]
    process_counters: Arc<Option<crate::pmu::process_wide::ProcessWideCounters>>,

    /// Baseline /proc/self/stat reading at profiler start
    start_stat: Option<crate::pmu::process_wide::ProcSelfStat>,

    /// eBPF kernel-side profiler.
    /// `snapshot(&self)` uses interior Mutex on symbolizer cache — lock-free.
    #[cfg(feature = "ebpf")]
    ebpf_profiler: Arc<Option<crate::ebpf::EbpfProfiler>>,

    /// Per-line hardware profiler (IP sampling → DWARF → .symbiot trace).
    /// Wrapped in Mutex so report() can take() it via &self.
    #[cfg(feature = "line-profiler")]
    line_profiler: parking_lot::Mutex<Option<crate::line_profiler::LineProfiler>>,

    /// Shutdown signal for the query server (sends () to stop the server thread).
    #[cfg(feature = "server")]
    server_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl BenchProfiler {
    /// Create a new profiler with default configuration
    pub fn new(benchmark_name: impl Into<String>) -> Self {
        let config = ProfilerConfig::default();
        Self::with_config(benchmark_name, config)
    }

    /// Create a new profiler with specific configuration
    pub fn with_config(benchmark_name: impl Into<String>, config: ProfilerConfig) -> Self {
        let name = benchmark_name.into();

        // Print startup message
        println!("\n{}", "╔══════════════════════════════════════════════════════════════════╗".bright_cyan());
        println!("{} {} {}",
            "║".bright_cyan(),
            format!("Starting Profiling: {}", name).bright_white().bold(),
            "║".bright_cyan()
        );
        println!("{}", "╠══════════════════════════════════════════════════════════════════╣".bright_cyan());
        println!("{} Sampling Rate: {} Hz",
            "║".bright_cyan(),
            format!("{}", if config.sample_interval_ms > 0 {
                1000 / config.sample_interval_ms
            } else {
                0
            }).bright_yellow()
        );
        println!("{} Hardware PMU: {}",
            "║".bright_cyan(),
            if config.enable_perf { "✓ Enabled".bright_green() } else { "✗ Disabled".bright_red() }
        );
        println!("{} jemalloc Stats: {}",
            "║".bright_cyan(),
            if config.enable_jemalloc { "✓ Enabled".bright_green() } else { "✗ Disabled".bright_red() }
        );
        println!("{} Thread Monitoring: {}",
            "║".bright_cyan(),
            if config.enable_threads { "✓ Enabled".bright_green() } else { "✗ Disabled".bright_red() }
        );
        println!("{}", "╚══════════════════════════════════════════════════════════════════╝".bright_cyan());

        // Awaken the organism's nervous system — loads BPF sense_hub and
        // wires sensory deltas into every RegionGuard automatically.
        crate::init();

        // Create collector manager
        let collector = Arc::new(parking_lot::Mutex::new(CollectorManager::new(&config)));

        // Start collectors
        if let Err(e) = collector.lock().start_all() {
            eprintln!("Warning: Failed to start some collectors: {}", e);
        }

        // Process-wide inherit-mode counters (count across ALL threads)
        #[cfg(feature = "pmu")]
        let process_counters = Arc::new(
            crate::pmu::process_wide::ProcessWideCounters::new(),
        );

        // Baseline /proc/self/stat for CPU time delta
        let start_stat = crate::pmu::process_wide::ProcSelfStat::read();

        // eBPF kernel-side profiler
        #[cfg(feature = "ebpf")]
        let ebpf_profiler = Arc::new(
            Some(crate::ebpf::EbpfProfiler::new()),
        );

        // Per-line hardware profiler (IP sampling across all CPUs)
        // Maximum fidelity: period=1 for LLC/DTLB/branch misses — every single
        // event captured with its exact instruction pointer. No compromise.
        #[cfg(feature = "line-profiler")]
        let line_profiler = match crate::line_profiler::LineProfiler::new(
            crate::line_profiler::SamplerConfig::maximum_fidelity(),
        ) {
            Ok(lp) => {
                println!("{} Line Profiler: {} ({} samplers)",
                    "║".bright_cyan(),
                    "✓ Enabled".bright_green(),
                    lp.sampler_count(),
                );
                Some(lp)
            }
            Err(e) => {
                println!("{} Line Profiler: {} ({})",
                    "║".bright_cyan(),
                    "✗ Disabled".bright_red(),
                    e,
                );
                None
            }
        };

        // Query server — background thread with its own tokio runtime
        #[cfg(feature = "server")]
        let server_shutdown = {
            let start_time = Instant::now();

            // Build initial cache from current state
            let initial_cache = crate::server::state::CachedState::initial(
                &collector,
                &config,
                start_time,
                #[cfg(feature = "pmu")]
                &process_counters,
                #[cfg(feature = "ebpf")]
                &ebpf_profiler,
            );
            let cache = Arc::new(parking_lot::RwLock::new(Arc::new(initial_cache)));

            let state = crate::server::ServerState {
                name: name.clone(),
                start_time,
                config: config.clone(),
                collector: Arc::clone(&collector),
                #[cfg(feature = "pmu")]
                process_counters: Arc::clone(&process_counters),
                #[cfg(feature = "ebpf")]
                ebpf_profiler: Arc::clone(&ebpf_profiler),
                cache,
            };
            crate::server::try_spawn(state, &config)
        };

        Self {
            name: name.clone(),
            _handle: None,
            collector,
            start_time: Instant::now(),
            config,
            reported: AtomicBool::new(false),
            #[cfg(feature = "pmu")]
            process_counters,
            start_stat,
            #[cfg(feature = "ebpf")]
            ebpf_profiler,
            #[cfg(feature = "line-profiler")]
            line_profiler: parking_lot::Mutex::new(line_profiler),
            #[cfg(feature = "server")]
            server_shutdown,
        }
    }

    /// Mark the start of a benchmark iteration (called by macro if needed)
    pub fn start_iteration(&self) {
        // Could be used for per-iteration tracking
        // Currently we aggregate all iterations
    }

    /// Mark the end of a benchmark iteration (called by macro if needed)
    pub fn end_iteration(&self) {
        // Could be used for per-iteration tracking
    }

    /// Generate and print the profiling report
    pub fn report(&self) {
        // Mark as reported to avoid duplicate reports
        if self.reported.swap(true, Ordering::SeqCst) {
            return;
        }

        let duration = self.start_time.elapsed();
        let wall_secs = duration.as_secs_f64();

        // Build utilization timeline BEFORE stopping collectors
        let timeline = {
            let collector = self.collector.lock();
            Some(collector.build_timeline())
        };

        // Stop collectors and get final snapshot
        let mut snapshot = {
            let mut collector = self.collector.lock();
            collector.stop_all();
            collector.snapshot()
        };

        // Process-wide metrics from /proc/self/stat delta + inherit-mode PMU counters
        {
            let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
            let (cpu_secs, user_pct, sys_pct) = match (&self.start_stat, &end_stat) {
                (Some(start), Some(end)) => (
                    end.cpu_seconds_since(start),
                    end.user_fraction(start),
                    end.system_fraction(start),
                ),
                _ => (0.0, 0.0, 0.0),
            };

            #[cfg(feature = "pmu")]
            {
                if let Some(ref counters) = *self.process_counters {
                    let proc_snap = counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct);
                    snapshot.process_snapshot = Some(proc_snap);
                } else {
                    snapshot.process_snapshot = Some(crate::pmu::process_wide::ProcessSnapshot {
                        wall_time_secs: wall_secs,
                        cpu_seconds: cpu_secs,
                        cores_utilized: if wall_secs > 0.0 { cpu_secs / wall_secs } else { 0.0 },
                        user_percent: user_pct,
                        system_percent: sys_pct,
                        ..Default::default()
                    });
                }
            }
            #[cfg(not(feature = "pmu"))]
            {
                snapshot.process_snapshot = Some(crate::pmu::process_wide::ProcessSnapshot {
                    wall_time_secs: wall_secs,
                    cpu_seconds: cpu_secs,
                    cores_utilized: if wall_secs > 0.0 { cpu_secs / wall_secs } else { 0.0 },
                    user_percent: user_pct,
                    system_percent: sys_pct,
                    ..Default::default()
                });
            }
        }

        // Per-core utilization from timeline's latest sample
        if let Some(ref tl) = timeline {
            if let Some(last) = tl.samples.last() {
                if let Some(ref mut proc_snap) = snapshot.process_snapshot {
                    proc_snap.core_utilization = last.core_usage.iter()
                        .map(|&(core_id, usage)| {
                            // Find thread names for this core from thread_metrics
                            let threads = snapshot.thread_metrics.as_ref()
                                .map(|tm| {
                                    tm.threads.iter()
                                        .filter(|t| t.cpu == Some(core_id) && t.work_percent > 1.0)
                                        .map(|t| t.name.clone())
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            crate::pmu::process_wide::CoreUtilization {
                                core_id,
                                usage_percent: usage,
                                threads,
                            }
                        })
                        .collect();
                }
            }
        }
        snapshot.utilization_timeline = timeline;

        // eBPF kernel-side snapshot (lock-free — uses interior Mutex)
        #[cfg(feature = "ebpf")]
        if let Some(ref ebpf) = *self.ebpf_profiler {
            snapshot.ebpf_snapshot = Some(ebpf.snapshot());
        }

        // Full sensory snapshot — organism knows itself
        snapshot.sensory_snapshot = Some(crate::senses::SensorySnapshot::capture());

        // Per-line profiling: drain BPF PMU samples, stop perf_event sampling,
        // merge histograms, resolve IPs, export .symbiot
        #[cfg(feature = "line-profiler")]
        let (line_trace, line_ip_histograms, line_pmu_samples) = {
            // Drain BPF PMU samples (LLC/branch/DTLB from zero-copy mmapable array)
            let (bpf_histograms, bpf_timestamped) = {
                #[cfg(feature = "ebpf")]
                {
                    drain_bpf_pmu_samples(self.ebpf_profiler.as_ref().as_ref())
                }
                #[cfg(not(feature = "ebpf"))]
                {
                    (hashbrown::HashMap::new(), Vec::<crate::line_profiler::TimestampedSample>::new())
                }
            };

            let lp = self.line_profiler.lock().take();
            match lp {
                Some(profiler) => {
                    // Pass BPF histograms to merge with perf_event histograms
                    let mut result = profiler.stop_and_resolve(&self.name, wall_secs, bpf_histograms);

                    // Merge BPF timestamped samples for timeline
                    result.timestamped_samples.extend(bpf_timestamped);

                    let path = std::path::PathBuf::from(format!("{}.symbiot", self.name));
                    if let Err(e) = result.trace.write_to(&path) {
                        eprintln!("[line-profiler] Failed to write {}: {}", path.display(), e);
                    } else {
                        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                        eprintln!("[line-profiler] Wrote {} ({}, {} lines across {} files, {} timestamped samples)",
                            path.display(),
                            humansize::format_size(size, humansize::BINARY),
                            result.trace.hottest_lines.len(),
                            result.trace.files.len(),
                            result.timestamped_samples.len(),
                        );
                    }
                    (Some(result.trace), result.ip_histograms, result.timestamped_samples)
                }
                None => (None, hashbrown::HashMap::new(), Vec::<crate::line_profiler::TimestampedSample>::new()),
            }
        };

        // ── Compute analysis data ────────────────────────────────────
        let bottleneck_analyzer = BottleneckAnalyzer::new();
        let bottlenecks = bottleneck_analyzer.analyze_from_metrics(
            snapshot.pipeline_metrics.as_ref(),
            snapshot.cache_metrics.as_ref(),
        );

        let contention_analyzer = crate::analysis::contention::ContentionAnalyzer::new();
        let contentions = contention_analyzer.analyze_from_metrics(
            snapshot.cpu_metrics.as_ref(),
            snapshot.thread_metrics.as_ref(),
            None,
        );

        let engine = crate::analysis::insights::InsightEngine::new();
        let insights = engine.analyze_global(&snapshot);

        let attributed_fns = snapshot.hot_functions.as_ref()
            .filter(|fns| !fns.is_empty())
            .map(|fns| crate::correlation::attribution::attribute(
                fns,
                snapshot.pipeline_metrics.as_ref(),
                snapshot.cache_metrics.as_ref(),
            ))
            .unwrap_or_default();

        // ── Launch interactive viewer or print compact summary ────────
        #[cfg(feature = "tui")]
        {
            use crate::tui::report::data::ReportData;

            let report_data = ReportData {
                name: self.name.clone(),
                duration,
                snapshot,
                bottlenecks,
                contentions,
                insights,
                attributed_fns,
                #[cfg(feature = "profiling")]
                region_tree: Some(crate::RegionRegistry::global().merged_tree()),
                #[cfg(feature = "line-profiler")]
                line_trace,
            };

            // Export VS Code-like HTML dashboard (self-contained, offline)
            #[cfg(feature = "dashboard")]
            {
                let mut dashboard_data = crate::dashboard::DashboardData::from_report(&report_data);

                // ── Build unified Timeline from BPF + region events ──
                #[cfg(feature = "profiling")]
                {
                    let mut last_s = 0u64;
                    let mut last_sc = 0u64;
                    let mut last_l = 0u64;

                    #[cfg(feature = "ebpf")]
                    let ebpf_tl = self.ebpf_profiler.as_ref().as_ref().map(|e| &e.timeline);
                    #[cfg(not(feature = "ebpf"))]
                    let ebpf_tl: Option<&crate::ebpf::timeline::TimelineReader> = None;

                    let mut sources = crate::timeline::TimelineSources::collect(
                        ebpf_tl,
                        &mut last_s,
                        &mut last_sc,
                        &mut last_l,
                    );

                    // Inject PMU timestamped samples as point events
                    #[cfg(feature = "line-profiler")]
                    {
                        sources.pmu_samples = line_pmu_samples.iter().map(|s| {
                            crate::timeline::PmuSampleEvent {
                                ts_ns: s.ts_ns,
                                ip: s.ip,
                                tid: s.tid,
                                event_type: s.kind.to_bpf_type(),
                            }
                        }).collect();

                        if !sources.pmu_samples.is_empty() {
                            eprintln!("[timeline] injecting {} PMU samples into timeline",
                                sources.pmu_samples.len());
                        }
                    }

                    let tl = crate::timeline::Timeline::build(sources);
                    if !tl.is_empty() {
                        eprintln!(
                            "[timeline] {} events across {} threads ({:.2}ms span)",
                            tl.len(),
                            tl.tids.len(),
                            tl.duration_ns() as f64 / 1e6,
                        );
                        dashboard_data.timeline = Some(tl);
                    }
                }

                // ── Hot-function disassembly for multi-level code view ──
                #[cfg(feature = "disasm")]
                {
                    if !line_ip_histograms.is_empty() {
                        let hot_fns = crate::line_profiler::disasm::disassemble_hot_functions(
                            &line_ip_histograms, 20,
                        );
                        if !hot_fns.is_empty() {
                            eprintln!(
                                "[disasm] Disassembled {} hot functions ({} total insns)",
                                hot_fns.len(),
                                hot_fns.iter().map(|f| f.instructions.len()).sum::<usize>(),
                            );

                            // Try to build multi-level bundle (IR + MIR + ASM cross-linked)
                            match crate::line_profiler::multi_level::load_or_build(&hot_fns) {
                                Some(bundle) => {
                                    eprintln!(
                                        "[multi-level] {} functions (IR:{}, ASM:{}, MIR:{})",
                                        bundle.metadata.total_functions,
                                        bundle.metadata.total_ir_insns,
                                        bundle.metadata.total_asm_insns,
                                        if bundle.metadata.has_mir { "yes" } else { "no" },
                                    );
                                    dashboard_data.multi_level = Some(bundle);
                                }
                                None => {
                                    eprintln!(
                                        "[multi-level] No build artifacts found; \
                                         build with RUSTFLAGS=\"--emit=llvm-ir --emit=asm\" \
                                         (nightly: add -Z debug-info-for-profiling for discriminators) \
                                         for full multi-level view"
                                    );
                                }
                            }

                            dashboard_data.assembly = hot_fns;
                        }
                    }
                }

                let reports_dir = std::path::PathBuf::from("reports");
                if !reports_dir.exists() {
                    let _ = std::fs::create_dir_all(&reports_dir);
                }
                let timestamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                // Chrome trace with real Timeline timestamps (for Perfetto)
                {
                    let trace_path = reports_dir.join(format!("{}-{}.trace.json", self.name, timestamp));
                    let tl_ref = dashboard_data.timeline.as_ref();
                    match crate::export::chrome_trace::write_chrome_trace(&trace_path, tl_ref) {
                        Ok(()) => {
                            let size = std::fs::metadata(&trace_path).map(|m| m.len()).unwrap_or(0);
                            eprintln!("[chrome-trace] Wrote {} ({})",
                                trace_path.display(),
                                humansize::format_size(size, humansize::BINARY));
                        }
                        Err(e) => eprintln!("[chrome-trace] Failed: {}", e),
                    }
                }

                let html_path = reports_dir.join(format!("{}-{}.html", self.name, timestamp));
                match crate::dashboard::write_html(&dashboard_data, &html_path) {
                    Ok(()) => {
                        let size = std::fs::metadata(&html_path).map(|m| m.len()).unwrap_or(0);
                        eprintln!("[dashboard] Wrote {} ({})",
                            html_path.display(),
                            humansize::format_size(size, humansize::BINARY));
                    }
                    Err(e) => eprintln!("[dashboard] Failed to write HTML: {}", e),
                }
            }

            if let Err(e) = crate::tui::report::run(report_data) {
                eprintln!("[symbiotic] TUI report viewer failed: {}", e);
            }
        }

        #[cfg(not(feature = "tui"))]
        {
            let _ = (&bottlenecks, &contentions, &attributed_fns);
            #[cfg(feature = "line-profiler")]
            let _ = (&line_trace, &line_ip_histograms, &line_pmu_samples);
            // Compact ~30-line summary when ratatui is not available
            println!("\n═══ {} ═══ {} ═══", self.name, format_duration(duration));

            if let Some(ps) = snapshot.process_snapshot.as_ref() {
                let ipc_str = ps.process_ipc.map_or("--".to_string(), |v| format!("{:.2}", v));
                let bmr_str = ps.branch_miss_rate.map_or("--".to_string(), |v| format!("{:.2}%", v * 100.0));
                println!("Cores: {:.2} / {}  IPC: {}  Branch miss: {}",
                    ps.cores_utilized, num_cpus::get(), ipc_str, bmr_str);
            }

            if let Some(cache) = snapshot.cache_metrics.as_ref() {
                println!("L1D miss: {:.1}%  L3 miss: {:.1}%  DTLB miss: {:.2}%",
                    cache.l1d_miss_rate, cache.l3_miss_rate, cache.dtlb_miss_rate);
            }

            if let Some(mem) = snapshot.memory_metrics.as_ref() {
                println!("RSS: {}  Page faults: {}/s", format_bytes(mem.rss_bytes), mem.page_faults_per_sec);
            }

            if let Some(threads) = snapshot.thread_metrics.as_ref() {
                println!("Threads: {}/{} active", threads.active_threads, threads.total_threads);
            }

            for insight in insights.iter().take(5) {
                println!("  {} {}", match insight.severity {
                    crate::analysis::Severity::Critical => "✗",
                    crate::analysis::Severity::Warning => "⚠",
                    crate::analysis::Severity::Info => "ℹ",
                }, insight.message);
            }

            #[cfg(feature = "profiling")]
            {
                let tree = crate::RegionRegistry::global().merged_tree();
                if !tree.children.is_empty() {
                    println!("Regions: {} instrumented (use --features tui for interactive report)",
                        tree.children.len());
                }
            }

            println!();
        }
    }

    /// Export profiling data as JSON to a file.
    pub fn export_json(&self, path: &std::path::Path) -> Result<(), String> {
        let snapshot = self.collector.lock().snapshot();
        #[allow(unused_mut)]
        let mut doc = crate::export::json::ExportDocument::from_snapshot(snapshot);
        #[cfg(feature = "profiling")]
        {
            doc = doc.with_regions();
        }
        doc.write_json(path)
    }

    /// Export profiling data as Chrome Trace to a file.
    /// Open the resulting JSON in https://ui.perfetto.dev/
    #[cfg(feature = "profiling")]
    pub fn export_chrome_trace(&self, path: &std::path::Path) -> Result<(), String> {
        crate::export::chrome_trace::write_chrome_trace(path, None)
    }

    /// Export a flamegraph SVG from the region tree.
    ///
    /// Requires the `flamegraph` feature (inferno crate). Without it,
    /// writes folded-stack text that works with external flamegraph tools.
    #[cfg(feature = "profiling")]
    pub fn export_flamegraph(
        &self,
        path: &std::path::Path,
        metric: crate::export::flamegraph::FlamegraphMetric,
    ) -> Result<(), String> {
        let tree = crate::RegionRegistry::global().merged_tree();

        #[cfg(feature = "flamegraph")]
        {
            let svg = crate::export::flamegraph::generate_svg(&tree, metric)?;
            std::fs::write(path, &svg)
                .map_err(|e| format!("Failed to write flamegraph to {}: {}", path.display(), e))
        }

        #[cfg(not(feature = "flamegraph"))]
        {
            let folded = crate::export::flamegraph::generate_folded_stacks(&tree, metric);
            std::fs::write(path, folded.as_bytes())
                .map_err(|e| format!("Failed to write folded stacks to {}: {}", path.display(), e))
        }
    }

    /// Export a self-contained HTML report.
    ///
    /// Requires the `html-report` feature.
    #[cfg(feature = "html-report")]
    pub fn export_html(&self, path: &std::path::Path) -> Result<(), String> {
        let snapshot = self.collector.lock().snapshot();
        let config = crate::export::html::HtmlReportConfig {
            title: format!("{} — symbiotic report", self.name),
            flamegraph_svg: self.try_generate_flamegraph_svg(),
        };

        #[cfg(feature = "profiling")]
        let regions = crate::RegionRegistry::global().merged_tree();

        crate::export::html::write_html(
            path,
            &snapshot,
            #[cfg(feature = "profiling")]
            Some(&regions),
            &config,
        )
    }

    /// Try to generate a flamegraph SVG for embedding in reports.
    /// Returns None if the flamegraph feature is disabled or no region data exists.
    #[cfg(feature = "html-report")]
    fn try_generate_flamegraph_svg(&self) -> Option<Vec<u8>> {
        #[cfg(feature = "flamegraph")]
        {
            let tree = crate::RegionRegistry::global().merged_tree();
            if tree.children.is_empty() {
                return None;
            }
            crate::export::flamegraph::generate_svg(
                &tree,
                crate::export::flamegraph::FlamegraphMetric::Cycles,
            ).ok()
        }
        #[cfg(not(feature = "flamegraph"))]
        {
            None
        }
    }
}

/// Drain BPF mmapable PMU samples and convert to IP histograms + timestamped samples.
///
/// The BPF path captures LLC/branch/DTLB misses at period=1 (every single event)
/// via zero-copy mmapable arrays. This function drains the entire buffer and
/// returns data in the same format as the perf_event path for seamless merging.
#[cfg(all(feature = "ebpf", feature = "line-profiler"))]
fn drain_bpf_pmu_samples(
    ebpf: Option<&crate::ebpf::EbpfProfiler>,
) -> (
    hashbrown::HashMap<crate::line_profiler::EventKind, hashbrown::HashMap<u64, u64>>,
    Vec<crate::line_profiler::TimestampedSample>,
) {
    use crate::line_profiler::EventKind;

    let mut histograms: hashbrown::HashMap<EventKind, hashbrown::HashMap<u64, u64>> = hashbrown::HashMap::new();
    let mut timestamped = Vec::new();

    let ebpf = match ebpf {
        Some(e) => e,
        None => return (histograms, timestamped),
    };

    if !ebpf.timeline.has_pmu_samples() {
        return (histograms, timestamped);
    }

    // Drain all PMU samples from BPF buffer (cursor 0 = drain from the beginning)
    let (samples, _new_cursor) = ebpf.timeline.drain_pmu_samples(0);

    if samples.is_empty() {
        return (histograms, timestamped);
    }

    let mut per_event_counts = [0u64; 10]; // indexed by event_type (0..=9)

    for sample in &samples {
        let kind = match EventKind::from_bpf_type(sample.event_type) {
            Some(k) => k,
            None => continue,
        };

        // IP histogram
        let hist = histograms.entry(kind).or_default();
        *hist.entry(sample.ip).or_insert(0) += 1;

        // Timestamped sample for timeline
        timestamped.push(crate::line_profiler::TimestampedSample {
            ts_ns: sample.ts_ns,
            ip: sample.ip,
            tid: sample.tid,
            kind,
        });

        // Bounds-checked: event_type is a u8 from BPF, could be anything 0..=255
        if let Some(slot) = per_event_counts.get_mut(sample.event_type as usize) {
            *slot += 1;
        }
    }

    eprintln!(
        "[bpf-pmu] Drained {} samples (LLC:{}, branch:{}, DTLB:{}, IBS-Op:{}, IBS-Fetch:{}, pgfault:{}, migrate:{}, align:{})",
        samples.len(),
        per_event_counts[2], per_event_counts[3], per_event_counts[4],
        per_event_counts[5], per_event_counts[6],
        per_event_counts[7], per_event_counts[8], per_event_counts[9],
    );

    (histograms, timestamped)
}

impl Drop for BenchProfiler {
    fn drop(&mut self) {
        // Shut down the query server before reporting
        #[cfg(feature = "server")]
        {
            if let Some(tx) = self.server_shutdown.take() {
                let _ = tx.send(());
            }
        }
        // Generate report on drop if not already done
        self.report();
    }
}

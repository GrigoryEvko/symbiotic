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
use crate::display::{
    format_bytes, format_number, format_duration,
    gradient_progress_bar as create_progress_bar_impl,
};
use colored::Colorize;
use crate::analysis::bottleneck::BottleneckAnalyzer;
use crate::analysis::contention::ContentionAnalyzer;
use crate::analysis::BottleneckType;

/// Simplified snapshot for benchmark profiling
#[derive(Debug, serde::Serialize, serde::Deserialize)]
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

/// Wrapper for gradient progress bar from display module
fn create_progress_bar(percentage: f64, width: usize) -> String {
    create_progress_bar_impl(percentage, 100.0, width)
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

    /// Collector manager
    collector: Arc<parking_lot::Mutex<CollectorManager>>,

    /// Start time
    start_time: Instant,

    /// Configuration
    config: ProfilerConfig,

    /// Flag to track if we've already reported
    reported: AtomicBool,

    /// Process-wide inherit-mode PMU counters (cycles, instructions, branches).
    /// Wrapped in Mutex for interior mutability in report().
    #[cfg(feature = "pmu")]
    process_counters: parking_lot::Mutex<Option<crate::pmu::process_wide::ProcessWideCounters>>,

    /// Baseline /proc/self/stat reading at profiler start
    start_stat: Option<crate::pmu::process_wide::ProcSelfStat>,

    /// eBPF kernel-side profiler.
    /// Wrapped in Mutex for interior mutability in report().
    #[cfg(feature = "ebpf")]
    ebpf_profiler: parking_lot::Mutex<Option<crate::ebpf::EbpfProfiler>>,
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
            format!("{}", 1000 / config.sample_interval_ms).bright_yellow()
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
        let process_counters = crate::pmu::process_wide::ProcessWideCounters::new();

        // Baseline /proc/self/stat for CPU time delta
        let start_stat = crate::pmu::process_wide::ProcSelfStat::read();

        // eBPF kernel-side profiler
        #[cfg(feature = "ebpf")]
        let ebpf_profiler = Some(crate::ebpf::EbpfProfiler::new());

        Self {
            name: name.clone(),
            _handle: None,
            collector,
            start_time: Instant::now(),
            config,
            reported: AtomicBool::new(false),
            #[cfg(feature = "pmu")]
            process_counters: parking_lot::Mutex::new(process_counters),
            start_stat,
            #[cfg(feature = "ebpf")]
            ebpf_profiler: parking_lot::Mutex::new(ebpf_profiler),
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
                let mut guard = self.process_counters.lock();
                if let Some(counters) = guard.as_mut() {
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

        // eBPF kernel-side snapshot
        #[cfg(feature = "ebpf")]
        {
            let mut guard = self.ebpf_profiler.lock();
            if let Some(ebpf) = guard.as_mut() {
                snapshot.ebpf_snapshot = Some(ebpf.snapshot());
            }
        }

        // Full sensory snapshot — organism knows itself
        snapshot.sensory_snapshot = Some(crate::senses::SensorySnapshot::capture());

        let width = 92;
        let title = format!(" Benchmark Performance Results ");

        // Header
        println!("\n╭{}─ {} ─{}╮",
            "─".repeat((width - title.len() - 4) / 2).bright_cyan(),
            title.bright_white().bold(),
            "─".repeat((width - title.len() - 4) / 2).bright_cyan()
        );

        println!("│ {:<40} {:<47} │",
            format!("Benchmark: {}", self.name.bright_yellow()),
            format!("Duration: {}", format_duration(duration).bright_green())
        );

        // CPU UTILIZATION Section — use process-wide snapshot when available
        // (polling-based /proc/stat metrics show 0% for short workloads)
        if let Some(cpu) = snapshot.cpu_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let cpu_header = format!("{}", "CPU UTILIZATION".bright_yellow().bold());
            println!("│ {:<width$} │", cpu_header, width = width - 2);

            // Prefer process-wide /proc/self/stat delta — exact even for short workloads
            let (_total_pct, total_cores, user_pct, sys_pct) =
                if let Some(ps) = snapshot.process_snapshot.as_ref() {
                    if ps.cores_utilized > 0.001 {
                        (
                            ps.cores_utilized * 100.0,
                            ps.cores_utilized,
                            ps.user_percent * 100.0,
                            ps.system_percent * 100.0,
                        )
                    } else {
                        (cpu.total_usage_percent, cpu.total_usage_percent / 100.0, cpu.user_percent, cpu.system_percent)
                    }
                } else {
                    (cpu.total_usage_percent, cpu.total_usage_percent / 100.0, cpu.user_percent, cpu.system_percent)
                };

            let cores_indicator = if total_cores > 4.0 {
                "✓ PARALLEL".bright_green()
            } else if total_cores > 1.5 {
                "⚠ MODERATE".bright_yellow()
            } else {
                "✗ SERIAL".bright_red()
            };

            println!("│  {:.2} cores {}   Frequency: {:.1}/{:.1} GHz   Throttle: {:.0}% {:<24} │",
                total_cores,
                cores_indicator,
                cpu.frequency_ghz,
                cpu.max_frequency_ghz,
                cpu.throttle_percent,
                ""
            );

            // Per-core bars — only show when polling captured real data
            let has_real_core_data = cpu.per_core_usage.iter().any(|u| *u > 1.0);
            if has_real_core_data && !cpu.per_core_usage.is_empty() {
                for (i, usage) in cpu.per_core_usage.iter().enumerate() {
                    if i % 2 == 0 {
                        print!("│  ");
                    }
                    print!("{} C{:02}:{:>3.0}%  ",
                        create_progress_bar(*usage, 18),
                        i, usage
                    );
                    if i % 2 == 1 || i == cpu.per_core_usage.len() - 1 {
                        let padding = if i % 2 == 0 { 44 } else { 0 };
                        println!("{:width$}│", "", width = padding);
                    }
                }
            }

            println!("│  User: {:>6.1}%  System: {:>5.1}%  IOWait: {:.1}%  Steal: {:.1}% {:<31} │",
                user_pct,
                sys_pct,
                cpu.iowait_percent,
                cpu.steal_percent,
                ""
            );
        }

        // MEMORY Section
        if let Some(mem) = snapshot.memory_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let mem_header = format!("{}", "MEMORY".bright_yellow().bold());
            println!("│ {:<width$} │", mem_header, width = width - 2);

            let total_memory = crate::collectors::memory::total_memory_bytes();
            let rss_percent = if total_memory > 0 {
                (mem.rss_bytes as f64 / total_memory as f64) * 100.0
            } else { 0.0 };

            println!("│  RSS:     {:>6} / {} ({:>4.1}%)   Virtual: {:>6} {:<22} │",
                format_bytes(mem.rss_bytes),
                format_bytes(total_memory),
                rss_percent,
                format_bytes(mem.virtual_bytes),
                ""
            );
            println!("│  Peak RSS: {:>6}                     Shared:   {:>6} {:<29} │",
                format_bytes(mem.peak_rss_bytes),
                format_bytes(mem.shared_bytes),
                ""
            );
            println!("│  Heap:     {:>6}   Stack: {:>6}     Dirty:    {:>6} {:<29} │",
                format_bytes(mem.heap_bytes),
                format_bytes(mem.stack_bytes),
                format_bytes(mem.dirty_bytes),
                ""
            );
            println!("│  Page Faults: {} minor/s   {} major/s     Swap: {} {:<31} │",
                format_number(mem.page_faults_per_sec),
                mem.major_faults_per_sec,
                format_bytes(mem.swap_bytes),
                ""
            );
        }

        // THREAD POOL Section
        if let Some(threads) = snapshot.thread_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let thread_header = format!("{}", "THREAD POOL".bright_yellow().bold());
            println!("│ {:<width$} │", thread_header, width = width - 2);

            println!("│  Active/Total: {}/{} threads    Queue Depth: {} tasks {:<36} │",
                threads.active_threads,
                threads.total_threads,
                threads.queue_depth,
                ""
            );

            // Show individual threads
            for (idx, thread) in threads.threads.iter().enumerate() {
                let cpu_str = thread.cpu.map_or("--".to_string(), |c| format!("C{:02}", c));
                let work_bar = if thread.work_percent > 0.0 {
                    create_progress_bar(thread.work_percent, 16)
                } else {
                    "[░░░░░░░░░░░░░░░░]".to_string()
                };

                let thread_name = if thread.name.len() > 20 {
                    format!("{}...", &thread.name[..17])
                } else {
                    thread.name.clone()
                };

                println!("│  T{:02}: {} {:<20} CPU: {}  Work: {:>3.0}% {:<20} │",
                    idx,
                    work_bar,
                    thread_name,
                    cpu_str,
                    thread.work_percent,
                    ""
                );
            }

            if threads.work_stealing_per_sec > 0 || threads.context_switches_per_sec > 0 {
                println!("│  Work Stealing: {}/s   Migrations: {}/s   Context Switches: {}/s ({:.0}% voluntary) │",
                    threads.work_stealing_per_sec,
                    threads.migrations_per_sec,
                    threads.context_switches_per_sec,
                    threads.voluntary_switches_percent
                );
            }
        }

        // ALLOCATOR (jemalloc) Section
        if self.config.enable_jemalloc {
            if let Some(jemalloc) = snapshot.jemalloc_metrics.as_ref() {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let alloc_header = format!("{}", "ALLOCATOR (jemalloc)".bright_yellow().bold());
                println!("│ {:<width$} │", alloc_header, width = width - 2);

                println!("│  Allocated: {:>7}     Active: {:>7}     Resident: {:>7} {:<22} │",
                    format_bytes(jemalloc.allocated_bytes as u64),
                    format_bytes(jemalloc.active_bytes as u64),
                    format_bytes(jemalloc.resident_bytes as u64),
                    ""
                );

                let frag_indicator = if jemalloc.fragmentation_percent < 10.0 {
                    "✓ GOOD".bright_green()
                } else if jemalloc.fragmentation_percent < 20.0 {
                    "⚠ OK".bright_yellow()
                } else {
                    "✗ HIGH".bright_red()
                };

                println!("│  Fragmentation: {:.1}% {} {:<58} │",
                    jemalloc.fragmentation_percent,
                    frag_indicator,
                    ""
                );
            }
        }

        // CPU PIPELINE Section (from PMU counters)
        if let Some(pipe) = snapshot.pipeline_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let pipe_header = format!("{}", "CPU PIPELINE (PMU, sampling thread)".bright_yellow().bold());
            println!("│ {:<width$} │", pipe_header, width = width - 2);

            let ipc_indicator = if pipe.ipc > 2.0 {
                "✓ EXCELLENT".bright_green()
            } else if pipe.ipc > 1.0 {
                "✓ GOOD".bright_green()
            } else {
                "⚠ LOW".bright_yellow()
            };

            println!("│  IPC: {:.2} {}  CPI: {:.2}  Instructions: {}  Cycles: {} {:>5} │",
                pipe.ipc, ipc_indicator, pipe.cpi,
                format_number(pipe.instructions),
                format_number(pipe.cycles),
                ""
            );
            println!("│  Branches: {}  Misses: {} ({:.3}%)  Frontend stall: {:.1}%  Backend: {:.1}% {:>3} │",
                format_number(pipe.branches),
                format_number(pipe.branch_misses),
                pipe.branch_miss_rate * 100.0,
                pipe.frontend_stalls_percent,
                pipe.backend_stalls_percent,
                ""
            );
        }

        // CACHE HIERARCHY Section (from PMU counters)
        if let Some(cache) = snapshot.cache_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let cache_header = format!("{}", "CACHE HIERARCHY (PMU)".bright_yellow().bold());
            println!("│ {:<width$} │", cache_header, width = width - 2);

            let l1d_indicator = if cache.l1d_miss_rate < 1.0 { "✓".bright_green() } else { "⚠".bright_yellow() };
            let l3_indicator = if cache.l3_miss_rate < 5.0 { "✓".bright_green() } else { "✗".bright_red() };

            println!("│  L1D: {} refs / {} misses ({:.2}% miss) {}  {:<30} │",
                format_number(cache.l1d_refs),
                format_number(cache.l1d_misses),
                cache.l1d_miss_rate,
                l1d_indicator,
                ""
            );
            if cache.l2_refs > 0 {
                println!("│  L2:  {} refs / {} misses ({:.2}% miss)    {:<34} │",
                    format_number(cache.l2_refs),
                    format_number(cache.l2_misses),
                    cache.l2_miss_rate,
                    ""
                );
            }
            println!("│  L3:  {} refs / {} misses ({:.2}% miss) {}  {:<30} │",
                format_number(cache.l3_refs),
                format_number(cache.l3_misses),
                cache.l3_miss_rate,
                l3_indicator,
                ""
            );
            if cache.dtlb_refs > 0 {
                println!("│  DTLB: {} refs / {} misses ({:.4}% miss) {:<34} │",
                    format_number(cache.dtlb_refs),
                    format_number(cache.dtlb_misses),
                    cache.dtlb_miss_rate,
                    ""
                );
            }
        }

        // SIMD Section
        if let Some(simd) = snapshot.simd_metrics.as_ref() {
            let x86_total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops;
            let arm_total = simd.neon_ops + simd.sve_ops;
            if x86_total > 0 || arm_total > 0 {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let simd_header = format!("{}", "SIMD UTILIZATION (PMU)".bright_yellow().bold());
                println!("│ {:<width$} │", simd_header, width = width - 2);
                if x86_total > 0 {
                    println!("│  Scalar: {}  SSE: {}  AVX2: {}  AVX512: {}  Efficiency: {:.1}% {:<8} │",
                        format_number(simd.scalar_ops),
                        format_number(simd.sse_ops),
                        format_number(simd.avx2_ops),
                        format_number(simd.avx512_ops),
                        simd.vector_efficiency,
                        ""
                    );
                } else {
                    println!("│  NEON: {}  SVE: {}  Efficiency: {:.1}% {:<40} │",
                        format_number(simd.neon_ops),
                        format_number(simd.sve_ops),
                        simd.vector_efficiency,
                        ""
                    );
                }
            }
        }

        // ENERGY Section (from RAPL)
        if let Some(energy) = snapshot.energy_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let energy_header = format!("{}", "ENERGY (RAPL)".bright_yellow().bold());
            println!("│ {:<width$} │", energy_header, width = width - 2);

            println!("│  Package: {:.1} W   DRAM: {:.1} W   Cumulative: {:.3} J {:<30} │",
                energy.package_watts,
                energy.dram_watts,
                energy.cumulative_package_joules,
                ""
            );
            if energy.energy_per_instruction_nj > 0.0 {
                let eff = if energy.energy_per_instruction_nj < 10.0 {
                    "✓ EFFICIENT".bright_green()
                } else if energy.energy_per_instruction_nj < 30.0 {
                    "⚠ MODERATE".bright_yellow()
                } else {
                    "✗ HIGH".bright_red()
                };
                println!("│  Energy/instruction: {:.1} nJ {} {:<46} │",
                    energy.energy_per_instruction_nj, eff, "");
            }
        }

        // MEMORY BANDWIDTH Section
        if let Some(bw) = snapshot.bandwidth_metrics.as_ref() {
            let total_bw = bw.read_gb_per_sec + bw.write_gb_per_sec;
            if total_bw > 0.0 {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let bw_header = format!("{}", "MEMORY BANDWIDTH".bright_yellow().bold());
                println!("│ {:<width$} │", bw_header, width = width - 2);
                println!("│  Read: {:.1} GB/s   Write: {:.1} GB/s   Total: {:.1} GB/s {:<30} │",
                    bw.read_gb_per_sec,
                    bw.write_gb_per_sec,
                    total_bw,
                    ""
                );
            }
        }

        // MEMORY LOAD LATENCY Section (IBS/PEBS)
        if let Some(ml) = snapshot.mem_latency_metrics.as_ref() {
            if ml.total_samples > 0 {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let ml_header = format!("{}", "MEMORY LOAD LATENCY (IBS/PEBS)".bright_yellow().bold());
                println!("│ {:<width$} │", ml_header, width = width - 2);

                println!("│  Avg: {:.0} cyc   P50: {} cyc   P99: {} cyc   Max: {} cyc   Samples: {} {:<5} │",
                    ml.avg_latency_cycles,
                    format_number(ml.p50_latency_cycles),
                    format_number(ml.p99_latency_cycles),
                    format_number(ml.max_latency_cycles),
                    format_number(ml.total_samples),
                    ""
                );

                let total_src = ml.loads_from_l1 + ml.loads_from_l2 + ml.loads_from_l3
                    + ml.loads_from_dram + ml.loads_from_other;
                if total_src > 0 {
                    let pct = |v: u64| v as f64 / total_src as f64 * 100.0;
                    println!("│  Data source: L1 {:.0}%  L2 {:.0}%  L3 {:.0}%  DRAM {:.0}%  Other {:.0}% {:<22} │",
                        pct(ml.loads_from_l1), pct(ml.loads_from_l2),
                        pct(ml.loads_from_l3), pct(ml.loads_from_dram),
                        pct(ml.loads_from_other), ""
                    );
                }

                // Histogram: [0-10), [10-50), [50-200), [200-500), [500+)
                let hist_labels = ["<10", "10-50", "50-200", "200-500", "500+"];
                let hist_total: u64 = ml.histogram.iter().sum();
                if hist_total > 0 {
                    let mut hist_str = String::from("  Histogram: ");
                    for (i, label) in hist_labels.iter().enumerate() {
                        let pct = ml.histogram[i] as f64 / hist_total as f64 * 100.0;
                        hist_str.push_str(&format!("{}: {:.0}%  ", label, pct));
                    }
                    let pad = width.saturating_sub(hist_str.len() + 2);
                    println!("│{}{:>pad$} │", hist_str, "", pad = pad);
                }
            }
        }

        // ANALYSIS Section — real TMA bottleneck analysis
        println!("├{}┤", "─".repeat(width).bright_cyan());
        let analysis_header = format!("{}", "ANALYSIS (TMA + heuristics)".bright_yellow().bold());
        println!("│ {:<width$} │", analysis_header, width = width - 2);

        // Run bottleneck analysis from PMU data
        let bottleneck_analyzer = BottleneckAnalyzer::new();
        let bottlenecks = bottleneck_analyzer.analyze_from_metrics(
            snapshot.pipeline_metrics.as_ref(),
            snapshot.cache_metrics.as_ref(),
        );

        if bottlenecks.is_empty() {
            println!("│  {} No significant bottlenecks detected {:<49} │",
                "✓".bright_green(), "");
        } else {
            for b in bottlenecks.iter().take(5) {
                let icon = match b.type_ {
                    BottleneckType::CpuBound => "⚠".bright_yellow(),
                    BottleneckType::MemoryBandwidth => "⚠".bright_red(),
                    BottleneckType::CacheMisses => "✗".bright_red(),
                    BottleneckType::LockContention => "⚡".bright_blue(),
                    BottleneckType::IoWait => "⏳".bright_cyan(),
                };
                let msg = format!("{} ({:.1}% impact)", b.location, b.impact_percent);
                let pad = width.saturating_sub(msg.len() + 5);
                println!("│  {} {}{:>pad$} │", icon, msg, "", pad = pad);
            }
        }

        // Run contention analysis
        let contention_analyzer = ContentionAnalyzer::new();
        let contentions = contention_analyzer.analyze_from_metrics(
            snapshot.cpu_metrics.as_ref(),
            snapshot.thread_metrics.as_ref(),
            None, // IoMetrics not in bench snapshot
        );

        for c in contentions.iter().take(3) {
            let msg = format!("{}", c.resource);
            let pad = width.saturating_sub(msg.len() + 5);
            println!("│  {} {}{:>pad$} │", "⚡".bright_blue(), msg, "", pad = pad);
        }

        // HOT FUNCTIONS (attributed) — proportionally distribute PMU counters
        if let Some(hot_fns) = snapshot.hot_functions.as_ref() {
            if !hot_fns.is_empty() {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let hf_header = format!("{}", "HOT FUNCTIONS (attributed)".bright_yellow().bold());
                println!("│ {:<width$} │", hf_header, width = width - 2);

                let attributed = crate::correlation::attribution::attribute(
                    hot_fns,
                    snapshot.pipeline_metrics.as_ref(),
                    snapshot.cache_metrics.as_ref(),
                );

                for line in crate::correlation::attribution::format_report(&attributed) {
                    let pad = width.saturating_sub(line.len() + 2);
                    println!("│{}{:>pad$}│", line, "", pad = pad);
                }
            }
        }

        // OFF-CPU Section
        if let Some(offcpu) = snapshot.offcpu_metrics.as_ref() {
            if offcpu.context_switches_per_sec > 0 || offcpu.estimated_offcpu_percent > 1.0 {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let offcpu_header = format!("{}", "OFF-CPU ANALYSIS".bright_yellow().bold());
                println!("│ {:<width$} │", offcpu_header, width = width - 2);

                let cs_indicator = if offcpu.context_switches_per_sec > 10000 {
                    "✗ HIGH".bright_red()
                } else if offcpu.context_switches_per_sec > 1000 {
                    "⚠ ELEVATED".bright_yellow()
                } else {
                    "✓ NORMAL".bright_green()
                };

                println!("│  Context switches: {}/s {}   Total: {}   Off-CPU: {:.1}% {:<10} │",
                    format_number(offcpu.context_switches_per_sec),
                    cs_indicator,
                    format_number(offcpu.total_context_switches),
                    offcpu.estimated_offcpu_percent,
                    ""
                );

                if offcpu.run_delay_ns > 0 {
                    let delay_ms = offcpu.run_delay_ns as f64 / 1_000_000.0;
                    println!("│  Scheduling delay: {:.1} ms   Wait channel: {} {:<36} │",
                        delay_ms, offcpu.wait_channel, "");
                }

                if !offcpu.offcpu_stacks.is_empty() {
                    println!("│  Top off-CPU stacks ({} unique): {:<52} │",
                        offcpu.offcpu_stacks.len(), "");
                    for (i, stack) in offcpu.offcpu_stacks.iter().take(3).enumerate() {
                        let addrs: String = stack.ips.iter().take(4)
                            .map(|ip| format!("{:#x}", ip))
                            .collect::<Vec<_>>()
                            .join(" → ");
                        let msg = format!("  #{}: {} (×{})", i + 1, addrs, stack.count);
                        let pad = width.saturating_sub(msg.len() + 4);
                        println!("│  {}{:>pad$} │", msg, "", pad = pad);
                    }
                }
            }
        }

        // PROCESS-WIDE PMU Section (inherit-mode counters across all threads)
        if let Some(proc_snap) = snapshot.process_snapshot.as_ref() {
            let has_pmu = proc_snap.process_ipc.is_some();
            if has_pmu {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let pw_header = format!("{}", "PROCESS-WIDE PMU (all threads, inherit mode)".bright_yellow().bold());
                println!("│ {:<width$} │", pw_header, width = width - 2);

                if let Some(ipc) = proc_snap.process_ipc {
                    let ipc_ind = if ipc > 2.0 { "✓".bright_green() } else if ipc > 1.0 { "⚠".bright_yellow() } else { "✗".bright_red() };
                    let cycles_str = proc_snap.total_cycles.map_or(String::new(), |c| format!("  Cycles: {}", format_number(c)));
                    let instr_str = proc_snap.total_instructions.map_or(String::new(), |i| format!("  Instr: {}", format_number(i)));
                    let msg = format!("IPC: {:.2} {}{}{}", ipc, ipc_ind, cycles_str, instr_str);
                    let pad = width.saturating_sub(msg.len() + 4);
                    println!("│  {}{:>pad$} │", msg, "", pad = pad);
                }

                if let Some(bmr) = proc_snap.branch_miss_rate {
                    let msg = format!("Branch miss rate: {:.3}%", bmr * 100.0);
                    let pad = width.saturating_sub(msg.len() + 4);
                    println!("│  {}{:>pad$} │", msg, "", pad = pad);
                }
            }
        }

        // UTILIZATION TIMELINE Section
        if let Some(ref tl) = snapshot.utilization_timeline {
            if tl.samples.len() > 1 {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let tl_header = format!("{}", "UTILIZATION TIMELINE".bright_yellow().bold());
                println!("│ {:<width$} │", tl_header, width = width - 2);

                let chart = tl.render_ascii(width - 4);
                for line in &chart {
                    let pad = width.saturating_sub(line.len() + 4);
                    println!("│  {}{:>pad$} │", line, "", pad = pad);
                }
            }
        }

        // SENSORY SNAPSHOT Section
        if let Some(senses) = snapshot.sensory_snapshot.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let sense_header = format!("{}", "ORGANISM SENSES (/proc/self)".bright_yellow().bold());
            println!("│ {:<width$} │", sense_header, width = width - 2);

            // Identity
            let id = &senses.identity;
            let exe_short = id.exe.rsplit('/').next().unwrap_or(&id.exe);
            let msg = format!("Identity: {} (pid {}, uid {}, {} threads, seccomp={})",
                exe_short, id.pid, id.uid, id.threads, id.seccomp);
            let pad = width.saturating_sub(msg.len() + 4);
            println!("│  {}{:>pad$} │", msg, "", pad = pad);

            if !id.cpus_allowed.is_empty() {
                let msg = format!("CPUs allowed: {}   Capabilities: {}",
                    id.cpus_allowed,
                    if id.capabilities.is_empty() { "none" } else { &id.capabilities });
                let pad = width.saturating_sub(msg.len() + 4);
                println!("│  {}{:>pad$} │", msg, "", pad = pad);
            }

            // Memory layout
            let mem = &senses.memory;
            let agg = &mem.aggregate;
            let msg = format!("Memory: {} mappings, RSS {} PSS {} Swap {} ({})",
                mem.num_mappings,
                format_bytes(agg.rss_bytes),
                format_bytes(agg.pss_bytes),
                format_bytes(agg.swap_bytes),
                format_bytes(mem.total_virtual_bytes));
            let pad = width.saturating_sub(msg.len() + 4);
            println!("│  {}{:>pad$} │", msg, "", pad = pad);

            // Top memory categories
            for cat in mem.by_category.iter().take(3) {
                let msg = format!("  {}: {} ({} regions, largest {})",
                    cat.category, format_bytes(cat.total_bytes),
                    cat.count, format_bytes(cat.largest_bytes));
                let pad = width.saturating_sub(msg.len() + 4);
                println!("│  {}{:>pad$} │", msg, "", pad = pad);
            }

            // File descriptors
            let files = &senses.files;
            let io = &files.io_counters;
            let msg = format!("Files: {} open FDs ({} files, {} sockets, {} pipes)   I/O: r:{} w:{}",
                files.summary.total, files.summary.regular_files,
                files.summary.sockets, files.summary.pipes,
                format_bytes(io.read_bytes), format_bytes(io.write_bytes));
            let pad = width.saturating_sub(msg.len() + 4);
            println!("│  {}{:>pad$} │", msg, "", pad = pad);

            // Network
            let net = &senses.network;
            let ns = &net.summary;
            if ns.tcp_established > 0 || ns.tcp_listen > 0 || ns.udp_count > 0 || ns.unix_count > 0 {
                let msg = format!("Network: {} established, {} listen, {} UDP, {} UNIX   Queued: tx={} rx={}",
                    ns.tcp_established, ns.tcp_listen, ns.udp_count, ns.unix_count,
                    format_bytes(ns.total_tx_queued), format_bytes(ns.total_rx_queued));
                let pad = width.saturating_sub(msg.len() + 4);
                println!("│  {}{:>pad$} │", msg, "", pad = pad);
            }

            // Scheduler
            let sched = &senses.scheduler;
            let ps = &sched.process;
            let msg = format!("Scheduler: {} vol + {} invol switches, {} migrations, policy={}",
                format_number(ps.voluntary_switches),
                format_number(ps.involuntary_switches),
                format_number(ps.nr_migrations),
                ps.policy);
            let pad = width.saturating_sub(msg.len() + 4);
            println!("│  {}{:>pad$} │", msg, "", pad = pad);

            // Top threads by wait%
            let top_waiters: Vec<_> = sched.threads.iter()
                .filter(|t| t.wait_percent > 10.0)
                .take(3)
                .collect();
            if !top_waiters.is_empty() {
                let tw_msg: String = top_waiters.iter()
                    .map(|t| format!("{}:{:.0}%wait", t.name, t.wait_percent))
                    .collect::<Vec<_>>()
                    .join("  ");
                let msg = format!("  High-wait threads: {}", tw_msg);
                let pad = width.saturating_sub(msg.len() + 4);
                println!("│  {}{:>pad$} │", msg, "", pad = pad);
            }
        }

        // Basic heuristics for metrics not covered by TMA
        if let Some(mem) = snapshot.memory_metrics.as_ref() {
            if mem.page_faults_per_sec > 1000 {
                let msg = format!("High page fault rate ({}/s) — consider huge pages", mem.page_faults_per_sec);
                let pad = width.saturating_sub(msg.len() + 5);
                println!("│  {} {}{:>pad$} │", "⚠".bright_yellow(), msg, "", pad = pad);
            }
        }

        // INSIGHTS Section — rule-based optimization hints
        {
            let engine = crate::analysis::insights::InsightEngine::new();
            let insights = engine.analyze_global(&snapshot);
            if !insights.is_empty() {
                println!("├{}┤", "─".repeat(width).bright_cyan());
                let insight_header = format!("{}", "INSIGHTS".bright_yellow().bold());
                println!("│ {:<width$} │", insight_header, width = width - 2);

                for insight in insights.iter().take(8) {
                    let icon = match insight.severity {
                        crate::analysis::Severity::Critical => "✗".bright_red(),
                        crate::analysis::Severity::Warning => "⚠".bright_yellow(),
                        crate::analysis::Severity::Info => "ℹ".bright_cyan(),
                    };
                    let msg = &insight.message;
                    let pad = width.saturating_sub(msg.len() + 5);
                    println!("│  {} {}{:>pad$} │", icon, msg, "", pad = pad);
                    let sug = format!("  → {}", insight.suggestion);
                    let sug_pad = width.saturating_sub(sug.len() + 4);
                    println!("│  {}{:>sug_pad$} │", sug.bright_black(), "", sug_pad = sug_pad);
                }
            }
        }

        // Region profiling results (if any regions were instrumented)
        #[cfg(feature = "profiling")]
        {
            crate::RegionRegistry::global().print_report();
        }

        // Footer
        println!("╰{}╯", "─".repeat(width).bright_cyan());
        println!();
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
        crate::export::chrome_trace::write_chrome_trace(path)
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
            title: format!("{} — deep-inspector report", self.name),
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

impl Drop for BenchProfiler {
    fn drop(&mut self) {
        // Generate report on drop if not already done
        self.report();
    }
}
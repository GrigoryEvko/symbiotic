//! Metrics data structures

use std::time::{Duration, Instant};
use std::fmt;
use hashbrown::HashMap;
use prettytable::{Table, Row, Cell, format, Attr, color};

/// A snapshot of metrics at a point in time
#[derive(Clone, Debug)]
pub struct MetricsSnapshot {
    pub timestamp: Instant,
    pub frame_number: u64,
    pub benchmark_name: String,
    pub duration: Duration,
    pub collectors: HashMap<String, CollectorData>,
    pub span_metrics: HashMap<String, SpanMetric>,
}

/// Metrics for a traced span
#[derive(Clone, Debug)]
pub struct SpanMetric {
    pub name: String,
    pub duration: Duration,
    pub thread_id: String,
    pub count: u64,
}

/// Data from a collector
#[derive(Clone, Debug)]
pub enum CollectorData {
    Cpu(CpuMetrics),
    Memory(MemoryMetrics),
    Cache(CacheMetrics),
    Threads(ThreadMetrics),
    Allocator(AllocatorMetrics),
    Jemalloc(JemallocSummaryMetrics),
    Perf(PerfMetrics),
    Io(IoMetrics),
    HotFunctions(Vec<HotFunction>),
    /// PMU pipeline metrics (instructions, cycles, IPC, branch prediction, stalls)
    Pipeline(PerfMetrics),
    /// PMU bandwidth metrics (memory throughput, NUMA locality)
    Bandwidth(BandwidthMetrics),
    /// PMU SIMD utilization metrics (scalar/SSE/AVX2/AVX512 ops)
    Simd(SimdMetrics),
    /// Off-CPU profiling metrics (context switches, wait channels, callchains)
    OffCpu(crate::collectors::offcpu::OffCpuMetrics),
    /// RAPL energy consumption metrics (package watts, DRAM watts, nJ/instruction)
    Energy(crate::pmu::energy::EnergyMetrics),
    /// Memory load latency metrics from AMD IBS or Intel PEBS sampling
    MemLatency(crate::pmu::mem_latency::MemLatencyMetrics),
}

/// Summary jemalloc metrics (crate-independent — no tikv_jemalloc_ctl types)
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct JemallocSummaryMetrics {
    pub allocated_bytes: usize,
    pub active_bytes: usize,
    pub resident_bytes: usize,
    pub metadata_bytes: usize,
    pub allocation_rate: u64,
    pub deallocation_rate: u64,
    pub fragmentation_percent: f64,
    pub lock_contention: f64,
}

/// CPU metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CpuMetrics {
    pub total_usage_percent: f64,
    pub per_core_usage: Vec<f64>,
    pub frequency_ghz: f64,
    pub max_frequency_ghz: f64,
    pub user_percent: f64,
    pub system_percent: f64,
    pub iowait_percent: f64,
    pub steal_percent: f64,
    pub throttle_percent: f64,
}

/// Memory metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MemoryMetrics {
    pub rss_bytes: u64,
    pub virtual_bytes: u64,
    pub peak_rss_bytes: u64,
    pub heap_bytes: u64,
    pub stack_bytes: u64,
    pub shared_bytes: u64,
    pub dirty_bytes: u64,
    pub page_faults_per_sec: u64,
    pub major_faults_per_sec: u64,
    pub swap_bytes: u64,
    pub available_bytes: u64,
    pub total_bytes: u64,
}

/// Memory bandwidth metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct BandwidthMetrics {
    pub read_gb_per_sec: f64,
    pub write_gb_per_sec: f64,
    pub copy_gb_per_sec: f64,
    pub peak_bandwidth_gb_per_sec: f64,
    pub numa_local_percent: f64,
    pub numa_remote_mb_per_sec: f64,
}

/// Cache hierarchy metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CacheMetrics {
    pub l1d_refs: u64,
    pub l1d_misses: u64,
    pub l1d_miss_rate: f64,
    pub l1i_refs: u64,
    pub l1i_misses: u64,
    pub l1i_miss_rate: f64,
    pub l2_refs: u64,
    pub l2_misses: u64,
    pub l2_miss_rate: f64,
    pub l3_refs: u64,
    pub l3_misses: u64,
    pub l3_miss_rate: f64,
    pub dtlb_refs: u64,
    pub dtlb_misses: u64,
    pub dtlb_miss_rate: f64,
    pub itlb_refs: u64,
    pub itlb_misses: u64,
    pub itlb_miss_rate: f64,
    pub prefetch_accuracy: f64,
    pub prefetch_coverage: f64,
}

/// Thread pool metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ThreadMetrics {
    pub active_threads: usize,
    pub total_threads: usize,
    pub queue_depth: usize,
    pub work_stealing_per_sec: u64,
    pub migrations_per_sec: u64,
    pub context_switches_per_sec: u64,
    pub voluntary_switches_percent: f64,
    pub threads: Vec<ThreadInfo>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ThreadInfo {
    pub id: String,
    pub name: String,
    pub cpu: Option<usize>,
    pub function: String,
    pub duration_ms: f64,
    pub work_percent: f64,
}

/// Per-core CPU usage aggregated from threads
#[derive(Clone, Debug)]
pub struct CoreUsageMetrics {
    pub total_process_cpu: f64,  // e.g., 687.2%
    pub cores_utilized: f64,     // e.g., 6.87 cores
    pub core_usage: Vec<CoreUsage>,
}

#[derive(Clone, Debug)]
pub struct CoreUsage {
    pub core_id: usize,
    pub threads: Vec<(String, f64)>, // (thread_name, cpu_percent)
    pub total_usage: f64,  // Sum of thread percentages on this core
}

impl ThreadMetrics {
    /// Aggregate thread metrics by CPU core
    pub fn aggregate_by_core(&self) -> CoreUsageMetrics {
        let mut cores: HashMap<usize, Vec<(String, f64)>> = HashMap::new();
        let mut total_cpu = 0.0;

        // Group threads by their current CPU
        for thread in &self.threads {
            total_cpu += thread.work_percent;
            if let Some(cpu) = thread.cpu {
                cores.entry(cpu)
                    .or_insert_with(Vec::new)
                    .push((thread.name.clone(), thread.work_percent));
            }
        }

        // Build core usage metrics
        let mut core_usage: Vec<CoreUsage> = cores
            .into_iter()
            .map(|(core_id, mut threads)| {
                threads.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
                let total = threads.iter().map(|(_, pct)| pct).sum();
                CoreUsage {
                    core_id,
                    threads,
                    total_usage: total,
                }
            })
            .collect();

        core_usage.sort_by_key(|c| c.core_id);

        CoreUsageMetrics {
            total_process_cpu: total_cpu,
            cores_utilized: total_cpu / 100.0,
            core_usage,
        }
    }
}

/// Allocator metrics (jemalloc)
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AllocatorMetrics {
    pub allocated_bytes: u64,
    pub deallocated_bytes: u64,
    pub active_bytes: u64,
    pub arenas: usize,
    pub contention_percent: f64,
    pub small_allocs: u64,
    pub large_allocs: u64,
    pub huge_allocs: u64,
    pub fragmentation_percent: f64,
    pub dirty_pages_bytes: u64,
    pub thread_cache_bytes: u64,
    pub allocation_rate_per_sec: u64,
    pub allocation_bandwidth_mb_per_sec: f64,
}

/// Hardware performance counter metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PerfMetrics {
    pub instructions: u64,
    pub cycles: u64,
    pub ipc: f64,
    pub cpi: f64,
    pub branches: u64,
    pub branch_misses: u64,
    pub branch_miss_rate: f64,
    pub frontend_stalls_percent: f64,
    pub backend_stalls_percent: f64,
    pub port_usage: Vec<f64>,
    pub uop_cache_hit_percent: f64,
}

/// SIMD utilization metrics (architecture-neutral)
///
/// x86_64: scalar/SSE/AVX2/AVX512 via FP_ARITH_INST_RETIRED
/// aarch64: neon/SVE (when PMU events are available)
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SimdMetrics {
    // x86 SIMD tiers
    pub scalar_ops: u64,
    pub sse_ops: u64,
    pub avx2_ops: u64,
    pub avx512_ops: u64,
    // aarch64 SIMD tiers
    pub neon_ops: u64,
    pub sve_ops: u64,
    /// Weighted vectorization efficiency (0-100%)
    pub vector_efficiency: f64,
    /// Ratio of packed (vector) to total FP ops (0-100%)
    pub packed_ratio: f64,
}

/// I/O and syscall metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IoMetrics {
    pub read_mb_per_sec: f64,
    pub read_ops_per_sec: u64,
    pub read_avg_kb_per_op: f64,
    pub read_latency_ms: f64,
    pub write_mb_per_sec: f64,
    pub write_ops_per_sec: u64,
    pub write_avg_kb_per_op: f64,
    pub write_latency_ms: f64,
    pub mmap_calls: u64,
    pub munmap_calls: u64,
    pub brk_calls: u64,
    pub madvise_calls: u64,
    pub futex_per_sec: u64,
    pub clone_per_sec: u64,
}

/// Hot functions from profiling
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HotFunction {
    pub rank: usize,
    pub name: String,
    pub cpu_percent: f64,
    pub samples: u64,
}

/// Statistical summary for a metric
#[derive(Clone, Debug)]
pub struct StatSummary {
    pub mean: f64,
    pub std_dev: f64,
    pub min: f64,
    pub max: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub samples: usize,
}

impl StatSummary {
    pub fn from_samples(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Self {
                mean: 0.0, std_dev: 0.0, min: 0.0, max: 0.0,
                p50: 0.0, p95: 0.0, p99: 0.0, samples: 0,
            };
        }

        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let n = samples.len();
        let mean = samples.iter().sum::<f64>() / n as f64;
        let variance = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
        let std_dev = variance.sqrt();

        Self {
            mean,
            std_dev,
            min: sorted[0],
            max: sorted[n - 1],
            p50: sorted[n / 2],
            p95: sorted[((n as f64 * 0.95) as usize).min(n - 1)],
            p99: sorted[((n as f64 * 0.99) as usize).min(n - 1)],
            samples: n,
        }
    }
}

/// Per-core usage statistics
#[derive(Clone, Debug)]
pub struct CoreStatistics {
    pub core_id: usize,
    pub stats: StatSummary,
}

/// Profile report aggregating all metrics
#[derive(Clone, Debug)]
pub struct ProfileReport {
    pub benchmark_name: String,
    pub total_duration: Duration,
    pub samples_collected: usize,

    // Throughput metrics
    pub throughput: ThroughputMetrics,

    // Process CPU metrics
    pub cpu_usage_avg: f64,
    pub cpu_usage_peak: f64,
    pub cpu_user_percent: f64,
    pub cpu_system_percent: f64,
    pub cpu_frequency_avg_ghz: f64,
    pub cpu_frequency_max_ghz: f64,

    // Process memory metrics
    pub memory_rss_avg_mb: f64,
    pub memory_rss_peak_mb: f64,
    pub memory_virtual_peak_mb: f64,
    pub memory_heap_peak_mb: f64,
    pub total_page_faults: u64,
    pub total_major_faults: u64,
    pub dirty_pages_stats: StatSummary,  // NEW: Statistical summary

    // Thread metrics if available
    pub thread_count_avg: f64,
    pub thread_count_peak: usize,
    pub thread_stats: Vec<(String, StatSummary)>,  // thread_name -> work% statistics
    pub core_statistics: Vec<CoreStatistics>,  // Statistical summary per core
    pub migrations_per_sec: u64,
    pub context_switches_per_sec: u64,

    // I/O metrics
    pub io_read_mb_per_sec: f64,
    pub io_write_mb_per_sec: f64,
    pub io_read_ops_per_sec: u64,
    pub io_write_ops_per_sec: u64,

    // Span timing summary
    pub span_timings: HashMap<String, SpanSummary>,

    // Hot functions from CPU profiling
    pub hot_functions: Vec<HotFunction>,
}

#[derive(Clone, Debug, Default)]
pub struct ThroughputMetrics {
    pub total_bytes_processed: u64,
    pub total_rows_processed: u64,
    pub mb_per_sec: f64,
    pub rows_per_sec: f64,
    pub mb_per_sec_per_core: f64,
}

#[derive(Clone, Debug)]
pub struct ThreadDetail {
    pub name: String,
    pub cpu: Option<usize>,
    pub cpu_percent: f64,
}

#[derive(Clone, Debug)]
pub struct SpanSummary {
    pub total_duration: Duration,
    pub call_count: u64,
    pub avg_duration_ms: f64,
}

impl ProfileReport {
    /// Create report from snapshots
    pub fn from_snapshots(
        snapshots: &[MetricsSnapshot],
        total_duration: Duration,
        total_bytes: u64,
        total_rows: u64,
    ) -> Self {
        if snapshots.is_empty() {
            return Self::empty(total_duration);
        }

        let benchmark_name = snapshots.first()
            .map(|s| s.benchmark_name.clone())
            .unwrap_or_else(|| "benchmark".to_string());

        // Aggregate CPU metrics
        let mut cpu_usage_sum = 0.0;
        let mut cpu_usage_peak: f64 = 0.0;
        let mut cpu_user_sum = 0.0;
        let mut cpu_system_sum = 0.0;
        let mut cpu_frequency_sum = 0.0;
        let mut cpu_frequency_max: f64 = 0.0;
        let mut cpu_samples = 0;

        // Aggregate memory metrics
        let mut memory_rss_sum = 0.0;
        let mut memory_rss_peak = 0u64;
        let mut memory_virtual_peak = 0u64;
        let mut memory_heap_peak = 0u64;
        let mut total_page_faults = 0u64;
        let mut total_major_faults = 0u64;

        // Collect samples for statistical analysis
        let mut thread_count_sum = 0.0;
        let mut thread_count_peak = 0usize;
        let mut thread_samples = 0;
        let mut core_samples: HashMap<usize, Vec<f64>> = HashMap::new();  // core_id -> usage samples
        let mut thread_work_samples: HashMap<String, Vec<f64>> = HashMap::new();  // thread_name -> work% samples
        let mut dirty_page_samples: Vec<f64> = Vec::new();
        let mut migrations_per_sec = 0u64;
        let mut context_switches_per_sec = 0u64;

        // Aggregate I/O metrics
        let mut io_read_mb_per_sec_sum = 0.0;
        let mut io_write_mb_per_sec_sum = 0.0;
        let mut io_read_ops_sum = 0u64;
        let mut io_write_ops_sum = 0u64;
        let mut io_samples = 0;

        // Collect hot functions from last sample with profiling data
        let mut hot_functions = Vec::new();

        // Process each snapshot
        for snapshot in snapshots {
            // CPU metrics
            if let Some(CollectorData::Cpu(cpu)) = snapshot.collectors.get("cpu") {
                cpu_usage_sum += cpu.total_usage_percent;
                cpu_usage_peak = cpu_usage_peak.max(cpu.total_usage_percent);
                cpu_user_sum += cpu.user_percent;
                cpu_system_sum += cpu.system_percent;
                cpu_frequency_sum += cpu.frequency_ghz;
                cpu_frequency_max = cpu_frequency_max.max(cpu.max_frequency_ghz);
                cpu_samples += 1;
            }

            // Memory metrics
            if let Some(CollectorData::Memory(mem)) = snapshot.collectors.get("memory") {
                memory_rss_sum += mem.rss_bytes as f64;
                memory_rss_peak = memory_rss_peak.max(mem.rss_bytes);
                memory_virtual_peak = memory_virtual_peak.max(mem.virtual_bytes);
                memory_heap_peak = memory_heap_peak.max(mem.heap_bytes);
                total_page_faults += mem.page_faults_per_sec;
                total_major_faults += mem.major_faults_per_sec;
            }

            // Thread metrics - collect samples for statistics
            if let Some(CollectorData::Threads(threads)) = snapshot.collectors.get("thread_cpu") {
                thread_count_sum += threads.active_threads as f64;
                thread_count_peak = thread_count_peak.max(threads.total_threads);
                migrations_per_sec = migrations_per_sec.max(threads.migrations_per_sec);
                context_switches_per_sec = context_switches_per_sec.max(threads.context_switches_per_sec);
                thread_samples += 1;

                // Collect per-core usage samples
                let mut sample_core_usage: HashMap<usize, f64> = HashMap::new();
                for thread in &threads.threads {
                    if let Some(cpu) = thread.cpu {
                        if thread.work_percent > 0.1 {
                            *sample_core_usage.entry(cpu).or_insert(0.0) += thread.work_percent;
                        }
                    }

                    // Collect thread work percentage samples
                    thread_work_samples.entry(thread.name.clone())
                        .or_insert_with(Vec::new)
                        .push(thread.work_percent);
                }

                // Store core usage samples (capped at 100% per core)
                for (core, usage) in &sample_core_usage {
                    let capped_usage = usage.min(100.0);
                    core_samples.entry(*core)
                        .or_insert_with(Vec::new)
                        .push(capped_usage);
                }

                // Also ensure cores with no activity get a 0 sample
                for core_id in 0..num_cpus::get() {
                    if !sample_core_usage.contains_key(&core_id) {
                        core_samples.entry(core_id)
                            .or_insert_with(Vec::new)
                            .push(0.0);
                    }
                }
            }

            // Collect dirty pages if available
            if let Some(CollectorData::Memory(mem)) = snapshot.collectors.get("memory") {
                dirty_page_samples.push(mem.dirty_bytes as f64);
            }

            // I/O metrics
            if let Some(CollectorData::Io(io)) = snapshot.collectors.get("io") {
                io_read_mb_per_sec_sum += io.read_mb_per_sec;
                io_write_mb_per_sec_sum += io.write_mb_per_sec;
                io_read_ops_sum += io.read_ops_per_sec;
                io_write_ops_sum += io.write_ops_per_sec;
                io_samples += 1;
            }

            // Collect hot functions from profiler (take from last snapshot with data)
            if let Some(CollectorData::HotFunctions(functions)) = snapshot.collectors.get("pprof") {
                if !functions.is_empty() {
                    hot_functions = functions.clone();
                }
            }
        }

        // Aggregate span timings
        let mut span_timings: HashMap<String, SpanSummary> = HashMap::new();
        for snapshot in snapshots {
            for (name, metric) in &snapshot.span_metrics {
                let entry = span_timings.entry(name.clone()).or_insert(SpanSummary {
                    total_duration: Duration::ZERO,
                    call_count: 0,
                    avg_duration_ms: 0.0,
                });
                entry.total_duration += metric.duration;
                entry.call_count += metric.count;
            }
        }

        // Calculate averages for span timings
        for summary in span_timings.values_mut() {
            if summary.call_count > 0 {
                summary.avg_duration_ms = summary.total_duration.as_secs_f64() * 1000.0 / summary.call_count as f64;
            }
        }

        // Calculate throughput metrics
        let duration_secs = total_duration.as_secs_f64();
        let throughput = if duration_secs > 0.0 {
            let cores_utilized = if cpu_samples > 0 {
                cpu_usage_peak / 100.0  // Convert percentage to cores
            } else {
                1.0
            };

            ThroughputMetrics {
                total_bytes_processed: total_bytes,
                total_rows_processed: total_rows,
                mb_per_sec: (total_bytes as f64 / (1024.0 * 1024.0)) / duration_secs,
                rows_per_sec: total_rows as f64 / duration_secs,
                mb_per_sec_per_core: if cores_utilized > 0.0 {
                    ((total_bytes as f64 / (1024.0 * 1024.0)) / duration_secs) / cores_utilized
                } else {
                    0.0
                },
            }
        } else {
            ThroughputMetrics::default()
        };

        // Calculate statistics from collected samples
        let mut core_statistics: Vec<CoreStatistics> = Vec::new();
        for (core_id, samples) in core_samples {
            // Only include cores that had some activity
            if samples.iter().any(|&s| s > 0.1) {
                core_statistics.push(CoreStatistics {
                    core_id,
                    stats: StatSummary::from_samples(&samples),
                });
            }
        }
        core_statistics.sort_by_key(|cs| cs.core_id);

        // Calculate thread statistics
        let mut thread_stats: Vec<(String, StatSummary)> = Vec::new();
        for (thread_name, samples) in thread_work_samples {
            // Only include threads with meaningful activity
            if samples.iter().any(|&s| s > 0.1) {
                thread_stats.push((thread_name, StatSummary::from_samples(&samples)));
            }
        }
        thread_stats.sort_by(|a, b| b.1.mean.partial_cmp(&a.1.mean).unwrap());

        // Calculate dirty pages statistics
        let dirty_pages_stats = StatSummary::from_samples(&dirty_page_samples);

        ProfileReport {
            benchmark_name,
            total_duration,
            samples_collected: snapshots.len(),
            throughput,

            cpu_usage_avg: if cpu_samples > 0 { cpu_usage_sum / cpu_samples as f64 } else { 0.0 },
            cpu_usage_peak,
            cpu_user_percent: if cpu_samples > 0 { cpu_user_sum / cpu_samples as f64 } else { 0.0 },
            cpu_system_percent: if cpu_samples > 0 { cpu_system_sum / cpu_samples as f64 } else { 0.0 },
            cpu_frequency_avg_ghz: if cpu_samples > 0 { cpu_frequency_sum / cpu_samples as f64 } else { 0.0 },
            cpu_frequency_max_ghz: cpu_frequency_max,

            memory_rss_avg_mb: if snapshots.len() > 0 {
                memory_rss_sum / snapshots.len() as f64 / 1_048_576.0
            } else { 0.0 },
            memory_rss_peak_mb: memory_rss_peak as f64 / 1_048_576.0,
            memory_virtual_peak_mb: memory_virtual_peak as f64 / 1_048_576.0,
            memory_heap_peak_mb: memory_heap_peak as f64 / 1_048_576.0,
            total_page_faults,
            total_major_faults,
            dirty_pages_stats,

            thread_count_avg: if thread_samples > 0 { thread_count_sum / thread_samples as f64 } else { 0.0 },
            thread_count_peak,
            thread_stats,
            core_statistics,
            migrations_per_sec,
            context_switches_per_sec,

            io_read_mb_per_sec: if io_samples > 0 { io_read_mb_per_sec_sum / io_samples as f64 } else { 0.0 },
            io_write_mb_per_sec: if io_samples > 0 { io_write_mb_per_sec_sum / io_samples as f64 } else { 0.0 },
            io_read_ops_per_sec: if io_samples > 0 { io_read_ops_sum / io_samples as u64 } else { 0 },
            io_write_ops_per_sec: if io_samples > 0 { io_write_ops_sum / io_samples as u64 } else { 0 },

            span_timings,
            hot_functions,
        }
    }

    fn empty(total_duration: Duration) -> Self {
        Self {
            benchmark_name: "benchmark".to_string(),
            total_duration,
            samples_collected: 0,
            throughput: ThroughputMetrics::default(),
            cpu_usage_avg: 0.0,
            cpu_usage_peak: 0.0,
            cpu_user_percent: 0.0,
            cpu_system_percent: 0.0,
            cpu_frequency_avg_ghz: 0.0,
            cpu_frequency_max_ghz: 0.0,
            memory_rss_avg_mb: 0.0,
            memory_rss_peak_mb: 0.0,
            memory_virtual_peak_mb: 0.0,
            memory_heap_peak_mb: 0.0,
            total_page_faults: 0,
            total_major_faults: 0,
            dirty_pages_stats: StatSummary::from_samples(&[]),
            thread_count_avg: 0.0,
            thread_count_peak: 0,
            thread_stats: Vec::new(),
            core_statistics: Vec::new(),
            migrations_per_sec: 0,
            context_switches_per_sec: 0,
            io_read_mb_per_sec: 0.0,
            io_write_mb_per_sec: 0.0,
            io_read_ops_per_sec: 0,
            io_write_ops_per_sec: 0,
            span_timings: HashMap::new(),
            hot_functions: Vec::new(),
        }
    }
}

impl MetricsSnapshot {
    pub fn new() -> Self {
        Self {
            timestamp: Instant::now(),
            frame_number: 0,
            benchmark_name: String::new(),
            duration: Duration::ZERO,
            collectors: HashMap::new(),
            span_metrics: HashMap::new(),
        }
    }

    pub fn add_collector_data(&mut self, name: &str, data: CollectorData) {
        self.collectors.insert(name.to_string(), data);
    }
}

impl fmt::Display for ProfileReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::display::{format_number};
        let mut table = Table::new();

        // Set custom format with box drawing characters
        table.set_format(
            format::FormatBuilder::new()
                .column_separator('│')
                .borders('│')
                .separators(
                    &[format::LinePosition::Top],
                    format::LineSeparator::new('─', '┬', '╭', '╮'),
                )
                .separators(
                    &[format::LinePosition::Title],
                    format::LineSeparator::new('─', '┼', '├', '┤'),
                )
                .separators(
                    &[format::LinePosition::Bottom],
                    format::LineSeparator::new('─', '┴', '╰', '╯'),
                )
                .padding(1, 1)
                .build(),
        );

        // Title
        table.set_titles(Row::new(vec![
            Cell::new("Benchmark Profile Report")
                .with_style(Attr::Bold)
                .with_hspan(2)
        ]));
        // Basic info
        table.add_row(Row::new(vec![
            Cell::new("Benchmark:").with_style(Attr::Bold),
            Cell::new(&self.benchmark_name)
        ]));
        table.add_row(Row::new(vec![
            Cell::new("Duration:").with_style(Attr::Bold),
            Cell::new(&format!("{:.3}s", self.total_duration.as_secs_f64()))
        ]));
        table.add_row(Row::new(vec![
            Cell::new("Samples:").with_style(Attr::Bold),
            Cell::new(&format!("{}", self.samples_collected))
        ]));

        // Throughput section
        if self.throughput.total_bytes_processed > 0 || self.throughput.total_rows_processed > 0 {
            table.add_row(Row::new(vec![
                Cell::new("THROUGHPUT")
                    .with_style(Attr::Bold)
                    .with_style(Attr::ForegroundColor(color::CYAN))
                    .with_hspan(2)
            ]));

            if self.throughput.total_bytes_processed > 0 {
                let data_mb = self.throughput.total_bytes_processed as f64 / (1024.0 * 1024.0);
                table.add_row(Row::new(vec![
                    Cell::new("  Data:"),
                    Cell::new(&format!("{:.1} MB @ {:.1} MB/s", data_mb, self.throughput.mb_per_sec))
                ]));
                table.add_row(Row::new(vec![
                    Cell::new("  Per-Core:"),
                    Cell::new(&format!("{:.1} MB/s/core", self.throughput.mb_per_sec_per_core))
                ]));
            }

            if self.throughput.total_rows_processed > 0 {
                table.add_row(Row::new(vec![
                    Cell::new("  Rows:"),
                    Cell::new(&format!("{} @ {} rows/s",
                        format_number(self.throughput.total_rows_processed),
                        format_number(self.throughput.rows_per_sec as u64)))
                ]));
            }
        }

        // CPU section
        table.add_row(Row::new(vec![
            Cell::new("CPU UTILIZATION")
                .with_style(Attr::Bold)
                .with_style(Attr::ForegroundColor(color::CYAN))
                .with_hspan(2)
        ]));

        let cores_utilized = self.cpu_usage_peak / 100.0;
        table.add_row(Row::new(vec![
            Cell::new("  Total:"),
            Cell::new(&format!("{:.1}% ({:.2} cores)", self.cpu_usage_peak, cores_utilized))
        ]));
        table.add_row(Row::new(vec![
            Cell::new("  Frequency:"),
            Cell::new(&format!("{:.1}/{:.1} GHz", self.cpu_frequency_avg_ghz, self.cpu_frequency_max_ghz))
        ]));
        table.add_row(Row::new(vec![
            Cell::new("  User/System:"),
            Cell::new(&format!("{:.1}% / {:.1}%", self.cpu_user_percent, self.cpu_system_percent))
        ]));

        // Memory section
        table.add_row(Row::new(vec![
            Cell::new("PROCESS MEMORY")
                .with_style(Attr::Bold)
                .with_style(Attr::ForegroundColor(color::CYAN))
                .with_hspan(2)
        ]));

        table.add_row(Row::new(vec![
            Cell::new("  RSS:"),
            Cell::new(&format!("Avg: {:.1} MB, Peak: {:.1} MB",
                self.memory_rss_avg_mb, self.memory_rss_peak_mb))
        ]));
        table.add_row(Row::new(vec![
            Cell::new("  Virtual/Heap:"),
            Cell::new(&format!("{:.1} MB / {:.1} MB",
                self.memory_virtual_peak_mb, self.memory_heap_peak_mb))
        ]));
        table.add_row(Row::new(vec![
            Cell::new("  Page Faults:"),
            Cell::new(&format!("{} (Major: {})",
                format_number(self.total_page_faults),
                format_number(self.total_major_faults)))
        ]));

        // Thread metrics if available
        if self.thread_count_peak > 0 {
            table.add_row(Row::new(vec![
                Cell::new("THREADS")
                    .with_style(Attr::Bold)
                    .with_style(Attr::ForegroundColor(color::CYAN))
                    .with_hspan(2)
            ]));

            table.add_row(Row::new(vec![
                Cell::new("  Threads:"),
                Cell::new(&format!("Peak: {} / Avg Active: {:.1}",
                    self.thread_count_peak, self.thread_count_avg))
            ]));

            table.add_row(Row::new(vec![
                Cell::new("  Total CPU:"),
                Cell::new(&format!("Peak: {:.1}% / Avg: {:.1}%",
                    self.cpu_usage_peak, self.cpu_usage_avg))
            ]));

            // Show statistical core usage
            if !self.core_statistics.is_empty() {
                table.add_row(Row::new(vec![
                    Cell::new("  Cores Used:"),
                    Cell::new(&format!("{} cores with activity", self.core_statistics.len()))
                ]));

                // Create core statistics display
                let mut core_stats_lines = Vec::new();
                for chunk in self.core_statistics.chunks(2) {
                    let mut line = String::new();
                    for cs in chunk {
                        if !line.is_empty() {
                            line.push_str("  ");
                        }
                        // Show mean ± std dev [min-max]
                        line.push_str(&format!(
                            "C{:02}: {:.1}% (±{:.1}%) [{:.1}-{:.1}%]",
                            cs.core_id, cs.stats.mean, cs.stats.std_dev,
                            cs.stats.min, cs.stats.max
                        ));
                    }
                    core_stats_lines.push(line);
                }

                // Add per-core statistics
                if !core_stats_lines.is_empty() {
                    table.add_row(Row::new(vec![
                        Cell::new("  Core Usage (mean±σ):"),
                        Cell::new(&core_stats_lines[0])
                    ]));
                    for stats_line in core_stats_lines.iter().skip(1) {
                        table.add_row(Row::new(vec![
                            Cell::new(""),
                            Cell::new(stats_line)
                        ]));
                    }
                }
            }

            // Show thread statistics
            if !self.thread_stats.is_empty() {
                table.add_row(Row::new(vec![
                    Cell::new("  Thread Work (mean±σ, peak):"),
                    Cell::new("")
                ]));

                for (thread_name, stats) in self.thread_stats.iter().take(5) {
                    table.add_row(Row::new(vec![
                        Cell::new(&format!("    {}:", thread_name)),
                        Cell::new(&format!(
                            "{:.1}% (±{:.1}%), peak {:.1}%",
                            stats.mean, stats.std_dev, stats.max
                        ))
                    ]));
                }
            }

            // Show dirty pages statistics
            if self.dirty_pages_stats.samples > 0 {
                table.add_row(Row::new(vec![
                    Cell::new("  Dirty Pages:"),
                    Cell::new(&format!(
                        "mean {:.1} MB (±{:.1} MB), peak {:.1} MB",
                        self.dirty_pages_stats.mean / 1_048_576.0,
                        self.dirty_pages_stats.std_dev / 1_048_576.0,
                        self.dirty_pages_stats.max / 1_048_576.0
                    ))
                ]));
            }

            if self.migrations_per_sec > 0 || self.context_switches_per_sec > 0 {
                table.add_row(Row::new(vec![
                    Cell::new("  Migrations:"),
                    Cell::new(&format!("{}/s, Context Switches: {}/s",
                        self.migrations_per_sec, self.context_switches_per_sec))
                ]));
            }
        }

        // I/O metrics if available
        if self.io_read_mb_per_sec > 0.0 || self.io_write_mb_per_sec > 0.0 {
            table.add_row(Row::new(vec![
                Cell::new("I/O STATISTICS")
                    .with_style(Attr::Bold)
                    .with_style(Attr::ForegroundColor(color::CYAN))
                    .with_hspan(2)
            ]));

            table.add_row(Row::new(vec![
                Cell::new("  Read:"),
                Cell::new(&format!("{:.1} MB/s ({} ops/s)",
                    self.io_read_mb_per_sec, self.io_read_ops_per_sec))
            ]));
            table.add_row(Row::new(vec![
                Cell::new("  Write:"),
                Cell::new(&format!("{:.1} MB/s ({} ops/s)",
                    self.io_write_mb_per_sec, self.io_write_ops_per_sec))
            ]));
        }

        // Hot functions if available (THIS SHOWS WHERE CPU IS GOING!)
        if !self.hot_functions.is_empty() {
            table.add_row(Row::new(vec![
                Cell::new("HOT FUNCTIONS (CPU Profile)")
                    .with_style(Attr::Bold)
                    .with_style(Attr::ForegroundColor(color::RED))
                    .with_hspan(2)
            ]));

            for func in self.hot_functions.iter().take(10) {
                table.add_row(Row::new(vec![
                    Cell::new(&format!("  #{}", func.rank)),
                    Cell::new(&format!("{}: {:.1}%", func.name, func.cpu_percent))
                ]));
            }
        }

        // Span timings if available
        if !self.span_timings.is_empty() {
            table.add_row(Row::new(vec![
                Cell::new("SPAN TIMINGS")
                    .with_style(Attr::Bold)
                    .with_style(Attr::ForegroundColor(color::CYAN))
                    .with_hspan(2)
            ]));

            let mut timings: Vec<_> = self.span_timings.iter().collect();
            timings.sort_by(|a, b| b.1.total_duration.cmp(&a.1.total_duration));

            for (name, summary) in timings.iter().take(10) {
                table.add_row(Row::new(vec![
                    Cell::new(&format!("  {}", name)),
                    Cell::new(&format!("{} calls, avg {:.2}ms, total {:.2}ms",
                        summary.call_count,
                        summary.avg_duration_ms,
                        summary.total_duration.as_secs_f64() * 1000.0))
                ]));
            }
        }

        // Write the table to formatter
        write!(f, "\n{}", table)?;
        Ok(())
    }
}

/// Generate mini histogram from samples
fn _create_mini_histogram(samples: &[f64], width: usize) -> String {
    if samples.is_empty() || width == 0 {
        return String::new();
    }

    let min = samples.iter().fold(f64::INFINITY, |a, &b| a.min(b));
    let max = samples.iter().fold(f64::NEG_INFINITY, |a, &b| a.max(b));
    let range = if max > min { max - min } else { 1.0 };

    // Create bins
    let mut bins = vec![0usize; width];
    for &value in samples {
        let bin = ((value - min) / range * (width as f64 - 0.01)) as usize;
        bins[bin.min(width - 1)] += 1;
    }

    // Find max bin count for scaling
    let max_count = *bins.iter().max().unwrap_or(&1) as f64;

    // Generate sparkline using block characters
    let blocks = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let mut histogram = String::with_capacity(width);
    for count in bins {
        let height = (count as f64 / max_count * 8.0) as usize;
        histogram.push(blocks[height.min(8)]);
    }

    histogram
}
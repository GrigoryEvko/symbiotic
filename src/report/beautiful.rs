//! Beautiful terminal report generator with box-drawing characters
//!
//! Produces the detailed performance report with colored output and progress bars

use std::fmt::Write as FmtWrite;
use colored::*;
use crate::display::*;

/// Generate the beautiful detailed performance report
pub struct BeautifulReport {
    width: usize,
}

impl Default for BeautifulReport {
    fn default() -> Self {
        Self { width: 96 }
    }
}

impl BeautifulReport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn generate(&self, metrics: &ReportMetrics) -> String {
        let mut output = String::new();

        // Header
        self.write_header(&mut output, metrics);

        // Throughput section
        self.write_throughput(&mut output, metrics);

        // CPU utilization
        self.write_cpu(&mut output, metrics);

        // Memory
        self.write_memory(&mut output, metrics);

        // Cache hierarchy
        self.write_cache(&mut output, metrics);

        // Memory bandwidth
        self.write_bandwidth(&mut output, metrics);

        // Thread pool
        self.write_threads(&mut output, metrics);

        // Allocator
        self.write_allocator(&mut output, metrics);

        // CPU pipeline
        self.write_pipeline(&mut output, metrics);

        // SIMD utilization
        self.write_simd(&mut output, metrics);

        // I/O & syscalls
        self.write_io(&mut output, metrics);

        // Hot functions
        self.write_hot_functions(&mut output, metrics);

        // Warnings and suggestions
        self.write_suggestions(&mut output, metrics);

        // Footer
        writeln!(&mut output, "╰{}╯", "─".repeat(self.width - 2)).unwrap();

        output
    }

    fn write_header(&self, output: &mut String, metrics: &ReportMetrics) {
        let title = format!(" {} Performance Results ", metrics.benchmark_name);
        let padding = self.width.saturating_sub(title.len() + 2);
        let left_pad = padding / 2;
        let right_pad = padding - left_pad;

        writeln!(output, "╭{}{}{}╮",
            "─".repeat(left_pad),
            title.bright_cyan().bold(),
            "─".repeat(right_pad)
        ).unwrap();

        writeln!(output, "│ Benchmark: {:40} Duration: {:>15}        │",
            metrics.benchmark_name.bright_white(),
            format_duration(metrics.duration_ms)
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_throughput(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                             │",
            "THROUGHPUT".bright_white().bold()
        ).unwrap();

        writeln!(output, "│  Current:     {:>6.2} MB/s  {:>10} rows/s    {:>6.1} MB/s/core                         │",
            metrics.throughput.current_mb_s,
            format_number(metrics.throughput.current_rows_s),
            metrics.throughput.mb_per_core
        ).unwrap();

        writeln!(output, "│  Average:     {:>6.2} MB/s  {:>10} rows/s    {:>6.1} MB/s/core                         │",
            metrics.throughput.avg_mb_s,
            format_number(metrics.throughput.avg_rows_s),
            metrics.throughput.avg_mb_per_core
        ).unwrap();

        writeln!(output, "│  Peak:        {:>6.2} MB/s  {:>10} rows/s    {:>6.1} MB/s/core                         │",
            metrics.throughput.peak_mb_s,
            format_number(metrics.throughput.peak_rows_s),
            metrics.throughput.peak_mb_per_core
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_cpu(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                        │",
            "CPU UTILIZATION".bright_white().bold()
        ).unwrap();

        let total_cpu_str = format!("{:.1}%", metrics.cpu.total_percent);
        let cores_str = format!("{:.2} cores", metrics.cpu.cores_used);
        let freq_str = format!("{:.1}/{:.1} GHz", metrics.cpu.current_freq_ghz, metrics.cpu.max_freq_ghz);

        writeln!(output, "│  Total:   {} ({})   Frequency: {}   Throttle: {}%              │",
            total_cpu_str.bright_yellow(),
            cores_str.bright_cyan(),
            freq_str,
            metrics.cpu.throttle_percent
        ).unwrap();

        // Per-core bars (2 cores per line)
        for chunk in metrics.cpu.per_core.chunks(2) {
            write!(output, "│  ").unwrap();
            for (i, core) in chunk.iter().enumerate() {
                let bar = gradient_progress_bar(core.usage_percent, 100.0, 20);
                let colored_bar = if core.usage_percent > 90.0 {
                    bar.bright_red()
                } else if core.usage_percent > 70.0 {
                    bar.bright_yellow()
                } else {
                    bar.bright_green()
                };
                write!(output, "{} C{:2}:{:>3.0}%", colored_bar, core.core_id, core.usage_percent).unwrap();
                if i == 0 && chunk.len() > 1 {
                    write!(output, "  ").unwrap();
                }
            }
            // Pad to full width
            writeln!(output, "{}│", " ".repeat(self.width.saturating_sub(output.lines().last().unwrap().len() + 1))).unwrap();
        }

        writeln!(output, "│  User: {:.1}%  System: {:.1}%  IOWait: {:.1}%  Steal: {:.1}%                             │",
            metrics.cpu.user_percent,
            metrics.cpu.system_percent,
            metrics.cpu.iowait_percent,
            metrics.cpu.steal_percent
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_memory(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                                 │",
            "MEMORY".bright_white().bold()
        ).unwrap();

        writeln!(output, "│  RSS:        {} / {} ({:>4.1}%)   Virtual: {}                        │",
            format_bytes_colored(metrics.memory.rss_bytes),
            format_bytes(metrics.memory.total_bytes),
            metrics.memory.rss_percent,
            format_bytes(metrics.memory.virtual_bytes)
        ).unwrap();

        writeln!(output, "│  Peak RSS:   {}                       Shared:    {}                        │",
            format_bytes(metrics.memory.peak_rss_bytes),
            format_bytes(metrics.memory.shared_bytes)
        ).unwrap();

        writeln!(output, "│  Heap:       {}   Stack: {}        Code:      {}                        │",
            format_bytes(metrics.memory.heap_bytes),
            format_bytes(metrics.memory.stack_bytes),
            format_bytes(metrics.memory.code_bytes)
        ).unwrap();

        writeln!(output, "│  Page Faults: {} minor/s   {} major/s     Swap: {}                              │",
            format_number(metrics.memory.minor_faults_per_s),
            metrics.memory.major_faults_per_s,
            format_bytes(metrics.memory.swap_bytes)
        ).unwrap();

        writeln!(output, "│  Dirty:         {}                      Writeback: {}                          │",
            format_bytes(metrics.memory.dirty_bytes),
            format_bytes(metrics.memory.writeback_bytes)
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_cache(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                        │",
            "CACHE HIERARCHY".bright_white().bold()
        ).unwrap();

        for cache in &metrics.cache_levels {
            let miss_indicator = if cache.miss_rate < 1.0 {
                "← GOOD!".bright_green()
            } else if cache.miss_rate < 5.0 {
                "".normal()
            } else {
                "← HIGH".bright_red()
            };

            writeln!(output, "│  {}: {:>12} refs  {:>10} misses ({:>5.2}% miss rate) {}                        │",
                cache.name,
                format_number(cache.references),
                format_number(cache.misses),
                cache.miss_rate,
                miss_indicator
            ).unwrap();
        }

        writeln!(output, "│  Prefetch Accuracy: {:.1}%    Coverage: {:.1}%                                         │",
            metrics.cache_levels[0].prefetch_accuracy,
            metrics.cache_levels[0].prefetch_coverage
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_bandwidth(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                       │",
            "MEMORY BANDWIDTH".bright_white().bold()
        ).unwrap();

        let read_bar = gradient_progress_bar(
            metrics.bandwidth.read_gb_s,
            metrics.bandwidth.peak_bandwidth_gb_s,
            20
        );
        writeln!(output, "│  Read:  {:>6.1} GB/s ({:>4.1}% of peak {:>3.0} GB/s)  {}                 │",
            metrics.bandwidth.read_gb_s,
            (metrics.bandwidth.read_gb_s / metrics.bandwidth.peak_bandwidth_gb_s * 100.0),
            metrics.bandwidth.peak_bandwidth_gb_s,
            read_bar.bright_cyan()
        ).unwrap();

        let write_bar = gradient_progress_bar(
            metrics.bandwidth.write_gb_s,
            metrics.bandwidth.peak_bandwidth_gb_s,
            20
        );
        writeln!(output, "│  Write:  {:>5.1} GB/s ({:>4.1}% of peak {:>3.0} GB/s)  {}                 │",
            metrics.bandwidth.write_gb_s,
            (metrics.bandwidth.write_gb_s / metrics.bandwidth.peak_bandwidth_gb_s * 100.0),
            metrics.bandwidth.peak_bandwidth_gb_s,
            write_bar.bright_magenta()
        ).unwrap();

        writeln!(output, "│  Copy:   {:>5.1} GB/s                           Total: {:>5.1} GB/s                       │",
            metrics.bandwidth.copy_gb_s,
            metrics.bandwidth.total_gb_s
        ).unwrap();

        let numa_indicator = if metrics.bandwidth.numa_remote_percent > 5.0 {
            format!("({} MB/s penalty!)", format_number(metrics.bandwidth.numa_penalty_mb_s as u64)).bright_red()
        } else {
            "".normal()
        };

        writeln!(output, "│  NUMA Local:  {:.1}%   Remote: {:.1}% {}                               │",
            metrics.bandwidth.numa_local_percent,
            metrics.bandwidth.numa_remote_percent,
            numa_indicator
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_threads(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {} (Rayon)                                                                    │",
            "THREAD POOL".bright_white().bold()
        ).unwrap();

        writeln!(output, "│  Active/Total: {}/{} threads    Queue Depth: {} tasks                             │",
            metrics.threads.active_count,
            metrics.threads.total_count,
            format_number(metrics.threads.queue_depth as u64)
        ).unwrap();

        for thread in &metrics.threads.threads {
            let bar = gradient_progress_bar(thread.work_percent, 100.0, 16);
            let colored_bar = if thread.work_percent < 10.0 {
                bar.bright_black()
            } else if thread.work_percent > 90.0 {
                bar.bright_green()
            } else {
                bar.bright_cyan()
            };

            writeln!(output, "│  T{:02}: {} {:20} CPU: {:3}  {:>6.1}ms  Work: {:>3.0}%                 │",
                thread.id,
                colored_bar,
                truncate_or_pad(&thread.function_name, 20),
                thread.cpu_core.map(|c| format!("C{}", c)).unwrap_or_else(|| "--".to_string()),
                thread.duration_ms,
                thread.work_percent
            ).unwrap();
        }

        writeln!(output, "│  Work Stealing: {}/s   Migrations: {}/s   Context Switches: {}/s ({:.0}% voluntary) │",
            metrics.threads.work_stealing_per_s,
            metrics.threads.migrations_per_s,
            format_number(metrics.threads.context_switches_per_s as u64),
            metrics.threads.voluntary_switches_percent
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_allocator(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {} (jemalloc)                                                                   │",
            "ALLOCATOR".bright_white().bold()
        ).unwrap();

        writeln!(output, "│  Allocated:   {:>6}      Deallocated: {:>6}      Active: {:>6}              │",
            format_bytes(metrics.allocator.allocated_bytes),
            format_bytes(metrics.allocator.deallocated_bytes),
            format_bytes(metrics.allocator.active_bytes)
        ).unwrap();

        let contention_indicator = if metrics.allocator.contention_percent < 5.0 {
            "← GOOD".bright_green()
        } else {
            "← HIGH".bright_red()
        };

        writeln!(output, "│  Arenas:      {} (optimal)  Contention:  {:.1}% {}                                 │",
            metrics.allocator.arena_count,
            metrics.allocator.contention_percent,
            contention_indicator
        ).unwrap();

        writeln!(output, "│  Small:       {:>11} allocs  (< 16KB)    {:.1}% of allocations                   │",
            format_number(metrics.allocator.small_allocs),
            metrics.allocator.small_allocs_percent
        ).unwrap();

        writeln!(output, "│  Large:       {:>11} allocs  (< 4MB)     {:.1}% of allocations                   │",
            format_number(metrics.allocator.large_allocs),
            metrics.allocator.large_allocs_percent
        ).unwrap();

        writeln!(output, "│  Huge:        {:>11} allocs  (>= 4MB)     {:.1}% of allocations                   │",
            format_number(metrics.allocator.huge_allocs),
            metrics.allocator.huge_allocs_percent
        ).unwrap();

        // Bin distribution
        write!(output, "│  Bins:        ").unwrap();
        for bin in &metrics.allocator.bins {
            write!(output, "[{}]:{:.0}% ", bin.range, bin.percent).unwrap();
        }
        writeln!(output, "     │").unwrap();

        writeln!(output, "│  Fragmentation: {:.1}%        Dirty Pages: {}                                      │",
            metrics.allocator.fragmentation_percent,
            format_bytes(metrics.allocator.dirty_pages_bytes)
        ).unwrap();

        writeln!(output, "│  Thread Caches: {}      Muzzy Time: {}s                                          │",
            format_bytes(metrics.allocator.thread_cache_bytes),
            metrics.allocator.muzzy_time_s
        ).unwrap();

        writeln!(output, "│  Allocation Rate: {} ops/s    {} MB/s                                        │",
            format_number(metrics.allocator.allocation_rate_ops_s),
            metrics.allocator.allocation_rate_mb_s
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_pipeline(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                           │",
            "CPU PIPELINE".bright_white().bold()
        ).unwrap();

        let ipc_indicator = if metrics.pipeline.ipc > 2.0 {
            "(excellent!)"
        } else if metrics.pipeline.ipc > 1.5 {
            "(good for memory-bound)"
        } else {
            "(suboptimal)"
        };

        writeln!(output, "│  Instructions:  {:>15}     IPC: {:.2} {}                │",
            format_number(metrics.pipeline.instructions),
            metrics.pipeline.ipc,
            ipc_indicator
        ).unwrap();

        writeln!(output, "│  Cycles:        {:>15}     CPI: {:.2}                                        │",
            format_number(metrics.pipeline.cycles),
            1.0 / metrics.pipeline.ipc
        ).unwrap();

        writeln!(output, "│  Branches:      {:>15}     Mispredicts: {} ({:.4}%)                   │",
            format_number(metrics.pipeline.branches),
            format_number(metrics.pipeline.branch_misses),
            metrics.pipeline.branch_miss_rate * 100.0
        ).unwrap();

        let bottleneck_indicator = if metrics.pipeline.backend_stalls_percent > 50.0 {
            "← MEMORY BOUND".bright_red()
        } else if metrics.pipeline.frontend_stalls_percent > 30.0 {
            "← FRONTEND BOUND".bright_yellow()
        } else {
            "".normal()
        };

        writeln!(output, "│  Frontend Stalls: {:>4.1}% of cycles   Backend Stalls: {:>4.1}% of cycles {}   │",
            metrics.pipeline.frontend_stalls_percent,
            metrics.pipeline.backend_stalls_percent,
            bottleneck_indicator
        ).unwrap();

        write!(output, "│  Port Usage: ").unwrap();
        for port in &metrics.pipeline.port_usage {
            write!(output, "P{}:{:.0}% ", port.id, port.usage_percent).unwrap();
        }
        writeln!(output, "                │").unwrap();

        writeln!(output, "│  µop Cache Hit: {:.1}%               Decoder: {:.1}%                                   │",
            metrics.pipeline.uop_cache_hit_percent,
            metrics.pipeline.decoder_percent
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_simd(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                       │",
            "SIMD UTILIZATION".bright_white().bold()
        ).unwrap();

        writeln!(output, "│  Scalar:     {:>11} ops ({:>5.1}%)                                                  │",
            format_number(metrics.simd.scalar_ops),
            metrics.simd.scalar_percent
        ).unwrap();

        writeln!(output, "│  SSE:        {:>11} ops ({:>5.1}%)                                                  │",
            format_number(metrics.simd.sse_ops),
            metrics.simd.sse_percent
        ).unwrap();

        let avx2_indicator = if metrics.simd.avx2_percent > 60.0 {
            "← GOOD!".bright_green()
        } else {
            "".normal()
        };

        writeln!(output, "│  AVX2:       {:>11} ops ({:>5.1}%) {}                                          │",
            format_number(metrics.simd.avx2_ops),
            metrics.simd.avx2_percent,
            avx2_indicator
        ).unwrap();

        writeln!(output, "│  AVX-512:    {:>11} ops ({:>5.1}%)                                                  │",
            format_number(metrics.simd.avx512_ops),
            metrics.simd.avx512_percent
        ).unwrap();

        writeln!(output, "│  Vector Efficiency: {:.1}%           Packed Ratio: {:.2}                               │",
            metrics.simd.vector_efficiency,
            metrics.simd.packed_ratio
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_io(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                         │",
            "I/O & SYSCALLS".bright_white().bold()
        ).unwrap();

        writeln!(output, "│  Read:   {} MB/s   {} ops/s    Avg: {} KB/op   Latency: {:.2}ms                 │",
            metrics.io.read_mb_s,
            format_number(metrics.io.read_ops_s as u64),
            metrics.io.avg_read_kb,
            metrics.io.read_latency_ms
        ).unwrap();

        writeln!(output, "│  Write:  {} MB/s   {} ops/s    Avg: {} KB/op   Latency: {:.2}ms                 │",
            metrics.io.write_mb_s,
            format_number(metrics.io.write_ops_s as u64),
            metrics.io.avg_write_kb,
            metrics.io.write_latency_ms
        ).unwrap();

        writeln!(output, "│  mmap:    {} calls  munmap: {}      brk: {}        madvise: {}                     │",
            metrics.io.mmap_calls,
            metrics.io.munmap_calls,
            metrics.io.brk_calls,
            metrics.io.madvise_calls
        ).unwrap();

        writeln!(output, "│  futex:  {}/s (thread sync)        clone: {}/s      nanosleep: {}/s                 │",
            metrics.io.futex_per_s,
            metrics.io.clone_per_s,
            metrics.io.nanosleep_per_s
        ).unwrap();

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_hot_functions(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {} (Top 10)                                                  CPU%   Samples│",
            "HOT FUNCTIONS".bright_white().bold()
        ).unwrap();

        for (i, func) in metrics.hot_functions.iter().take(10).enumerate() {
            writeln!(output, "│ {:2}. {:<60} {:>5.1}% {:>8} │",
                i + 1,
                truncate_or_pad(&func.name, 60),
                func.cpu_percent,
                format_number(func.samples)
            ).unwrap();
        }

        writeln!(output, "├{}┤", "─".repeat(self.width - 2)).unwrap();
    }

    fn write_suggestions(&self, output: &mut String, metrics: &ReportMetrics) {
        writeln!(output, "│ {}                                                                 │",
            "WARNINGS & SUGGESTIONS".bright_white().bold()
        ).unwrap();

        for warning in &metrics.warnings {
            let icon = if warning.severity == "critical" {
                "⚠".bright_red()
            } else {
                "⚠".bright_yellow()
            };
            writeln!(output, "│  {} {}                             │",
                icon,
                warning.message
            ).unwrap();
        }

        for suggestion in &metrics.suggestions {
            writeln!(output, "│  {} Suggestion: {}               │",
                "⚡".bright_cyan(),
                suggestion
            ).unwrap();
        }
    }
}

// Helper functions
fn format_duration(ms: f64) -> String {
    let minutes = (ms / 60000.0) as u64;
    let seconds = ((ms % 60000.0) / 1000.0) as u64;
    let millis = (ms % 1000.0) as u64;
    format!("{:02}:{:02}.{:03}", minutes, seconds, millis)
}

fn format_bytes_colored(bytes: u64) -> ColoredString {
    let formatted = format_bytes(bytes);
    if bytes > 4_000_000_000 {
        formatted.bright_red()
    } else if bytes > 2_000_000_000 {
        formatted.bright_yellow()
    } else {
        formatted.normal()
    }
}

// Data structures for metrics
#[derive(Clone, Debug)]
pub struct ReportMetrics {
    pub benchmark_name: String,
    pub duration_ms: f64,
    pub throughput: ThroughputMetrics,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub cache_levels: Vec<CacheLevel>,
    pub bandwidth: BandwidthMetrics,
    pub threads: ThreadPoolMetrics,
    pub allocator: AllocatorMetrics,
    pub pipeline: PipelineMetrics,
    pub simd: SimdMetrics,
    pub io: IoMetrics,
    pub hot_functions: Vec<HotFunction>,
    pub warnings: Vec<Warning>,
    pub suggestions: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ThroughputMetrics {
    pub current_mb_s: f64,
    pub current_rows_s: u64,
    pub mb_per_core: f64,
    pub avg_mb_s: f64,
    pub avg_rows_s: u64,
    pub avg_mb_per_core: f64,
    pub peak_mb_s: f64,
    pub peak_rows_s: u64,
    pub peak_mb_per_core: f64,
}

#[derive(Clone, Debug)]
pub struct CpuMetrics {
    pub total_percent: f64,
    pub cores_used: f64,
    pub current_freq_ghz: f64,
    pub max_freq_ghz: f64,
    pub throttle_percent: f64,
    pub per_core: Vec<CoreUsage>,
    pub user_percent: f64,
    pub system_percent: f64,
    pub iowait_percent: f64,
    pub steal_percent: f64,
}

#[derive(Clone, Debug)]
pub struct CoreUsage {
    pub core_id: usize,
    pub usage_percent: f64,
}

#[derive(Clone, Debug)]
pub struct MemoryMetrics {
    pub rss_bytes: u64,
    pub total_bytes: u64,
    pub rss_percent: f64,
    pub virtual_bytes: u64,
    pub peak_rss_bytes: u64,
    pub shared_bytes: u64,
    pub heap_bytes: u64,
    pub stack_bytes: u64,
    pub code_bytes: u64,
    pub minor_faults_per_s: u64,
    pub major_faults_per_s: u64,
    pub swap_bytes: u64,
    pub dirty_bytes: u64,
    pub writeback_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct CacheLevel {
    pub name: String,
    pub references: u64,
    pub misses: u64,
    pub miss_rate: f64,
    pub prefetch_accuracy: f64,
    pub prefetch_coverage: f64,
}

#[derive(Clone, Debug)]
pub struct BandwidthMetrics {
    pub read_gb_s: f64,
    pub write_gb_s: f64,
    pub copy_gb_s: f64,
    pub total_gb_s: f64,
    pub peak_bandwidth_gb_s: f64,
    pub numa_local_percent: f64,
    pub numa_remote_percent: f64,
    pub numa_penalty_mb_s: f64,
}

#[derive(Clone, Debug)]
pub struct ThreadPoolMetrics {
    pub active_count: usize,
    pub total_count: usize,
    pub queue_depth: usize,
    pub threads: Vec<ThreadInfo>,
    pub work_stealing_per_s: u64,
    pub migrations_per_s: u64,
    pub context_switches_per_s: u64,
    pub voluntary_switches_percent: f64,
}

#[derive(Clone, Debug)]
pub struct ThreadInfo {
    pub id: usize,
    pub function_name: String,
    pub cpu_core: Option<usize>,
    pub duration_ms: f64,
    pub work_percent: f64,
}

#[derive(Clone, Debug)]
pub struct AllocatorMetrics {
    pub allocated_bytes: u64,
    pub deallocated_bytes: u64,
    pub active_bytes: u64,
    pub arena_count: usize,
    pub contention_percent: f64,
    pub small_allocs: u64,
    pub small_allocs_percent: f64,
    pub large_allocs: u64,
    pub large_allocs_percent: f64,
    pub huge_allocs: u64,
    pub huge_allocs_percent: f64,
    pub bins: Vec<BinUsage>,
    pub fragmentation_percent: f64,
    pub dirty_pages_bytes: u64,
    pub thread_cache_bytes: u64,
    pub muzzy_time_s: u64,
    pub allocation_rate_ops_s: u64,
    pub allocation_rate_mb_s: f64,
}

#[derive(Clone, Debug)]
pub struct BinUsage {
    pub range: String,
    pub percent: f64,
}

#[derive(Clone, Debug)]
pub struct PipelineMetrics {
    pub instructions: u64,
    pub cycles: u64,
    pub ipc: f64,
    pub branches: u64,
    pub branch_misses: u64,
    pub branch_miss_rate: f64,
    pub frontend_stalls_percent: f64,
    pub backend_stalls_percent: f64,
    pub port_usage: Vec<PortUsage>,
    pub uop_cache_hit_percent: f64,
    pub decoder_percent: f64,
}

#[derive(Clone, Debug)]
pub struct PortUsage {
    pub id: usize,
    pub usage_percent: f64,
}

#[derive(Clone, Debug)]
pub struct SimdMetrics {
    pub scalar_ops: u64,
    pub scalar_percent: f64,
    pub sse_ops: u64,
    pub sse_percent: f64,
    pub avx2_ops: u64,
    pub avx2_percent: f64,
    pub avx512_ops: u64,
    pub avx512_percent: f64,
    pub vector_efficiency: f64,
    pub packed_ratio: f64,
}

#[derive(Clone, Debug)]
pub struct IoMetrics {
    pub read_mb_s: u64,
    pub read_ops_s: f64,
    pub avg_read_kb: u64,
    pub read_latency_ms: f64,
    pub write_mb_s: u64,
    pub write_ops_s: f64,
    pub avg_write_kb: u64,
    pub write_latency_ms: f64,
    pub mmap_calls: u64,
    pub munmap_calls: u64,
    pub brk_calls: u64,
    pub madvise_calls: u64,
    pub futex_per_s: u64,
    pub clone_per_s: u64,
    pub nanosleep_per_s: u64,
}

#[derive(Clone, Debug)]
pub struct HotFunction {
    pub name: String,
    pub cpu_percent: f64,
    pub samples: u64,
}

#[derive(Clone, Debug)]
pub struct Warning {
    pub severity: String,
    pub message: String,
}
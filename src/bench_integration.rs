//! Integration with criterion benchmarks via RAII profiler
//!
//! This module provides the `BenchProfiler` type that automatically
//! profiles criterion benchmarks when used with the `#[profile_bench]` macro.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use crate::{ProfilerConfig, ProfilerHandle, init_with_config};
use crate::collectors::CollectorManager;
use crate::metrics::{CpuMetrics, MemoryMetrics, ThreadMetrics, JemallocSummaryMetrics};
use crate::display::{
    format_bytes, format_number, format_duration,
    gradient_progress_bar as create_progress_bar_impl,
};
use colored::Colorize;

/// Simplified snapshot for benchmark profiling
#[derive(Debug)]
pub struct BenchSnapshot {
    pub cpu_metrics: Option<CpuMetrics>,
    pub memory_metrics: Option<MemoryMetrics>,
    pub thread_metrics: Option<ThreadMetrics>,
    pub jemalloc_metrics: Option<JemallocSummaryMetrics>,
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

    /// Profiler handle
    handle: Option<ProfilerHandle>,

    /// Collector manager
    collector: Arc<parking_lot::Mutex<CollectorManager>>,

    /// Start time
    start_time: Instant,

    /// Configuration
    config: ProfilerConfig,

    /// Flag to track if we've already reported
    reported: AtomicBool,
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

        // Create collector manager
        let collector = Arc::new(parking_lot::Mutex::new(CollectorManager::new(&config)));

        // Start collectors
        if let Err(e) = collector.lock().start_all() {
            eprintln!("Warning: Failed to start some collectors: {}", e);
        }

        Self {
            name: name.clone(),
            handle: None, // We'll use direct collector access instead
            collector,
            start_time: Instant::now(),
            config,
            reported: AtomicBool::new(false),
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

        // Stop collectors and get final snapshot
        let snapshot = {
            let mut collector = self.collector.lock();
            collector.stop_all();
            collector.snapshot()
        };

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

        // CPU UTILIZATION Section
        if let Some(cpu) = snapshot.cpu_metrics.as_ref() {
            println!("├{}┤", "─".repeat(width).bright_cyan());
            let cpu_header = format!("{}", "CPU UTILIZATION".bright_yellow().bold());
            println!("│ {:<width$} │", cpu_header, width = width - 2);

            let total_cores = cpu.total_usage_percent / 100.0;
            println!("│  Total: {:>6.1}% ({:.2} cores)   Frequency: {:.1}/{:.1} GHz   Throttle: {:.0}% {:<18} │",
                cpu.total_usage_percent.to_string().bright_white(),
                total_cores,
                cpu.frequency_ghz,
                cpu.max_frequency_ghz,
                cpu.throttle_percent,
                ""
            );

            // Per-core visualization
            if !cpu.per_core_usage.is_empty() {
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
                cpu.user_percent,
                cpu.system_percent,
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

            let total_memory = 64000u64; // Assume 64GB for percentage calc
            let rss_percent = (mem.rss_bytes as f64 / (total_memory * 1_000_000) as f64) * 100.0;

            println!("│  RSS:     {:>6} / {} ({:>4.1}%)   Virtual: {:>6} {:<22} │",
                format_bytes(mem.rss_bytes),
                "64 GB",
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

        // WARNINGS & SUGGESTIONS Section
        println!("├{}┤", "─".repeat(width).bright_cyan());
        let analysis_header = format!("{}", "ANALYSIS & SUGGESTIONS".bright_yellow().bold());
        println!("│ {:<width$} │", analysis_header, width = width - 2);

        // Analyze and provide suggestions
        if let Some(cpu) = snapshot.cpu_metrics.as_ref() {
            if cpu.total_usage_percent < 50.0 {
                println!("│  {} CPU utilization low ({:.1}%) - possible I/O or lock contention {:<18} │",
                    "⚠".bright_yellow(),
                    cpu.total_usage_percent,
                    ""
                );
            } else if cpu.total_usage_percent > 90.0 * cpu.per_core_usage.len() as f64 {
                println!("│  {} Excellent CPU utilization ({:.1}%) {:<46} │",
                    "✓".bright_green(),
                    cpu.total_usage_percent,
                    ""
                );
            }
        }

        if let Some(mem) = snapshot.memory_metrics.as_ref() {
            if mem.page_faults_per_sec > 1000 {
                println!("│  {} High page fault rate ({}/s) - consider increasing memory {:<19} │",
                    "⚠".bright_yellow(),
                    mem.page_faults_per_sec,
                    ""
                );
            }
        }

        if let Some(threads) = snapshot.thread_metrics.as_ref() {
            if threads.active_threads < threads.total_threads / 2 {
                println!("│  {} Thread pool underutilized ({}/{} active) {:<37} │",
                    "⚡".bright_blue(),
                    threads.active_threads,
                    threads.total_threads,
                    ""
                );
            }
        }

        // Footer
        println!("╰{}╯", "─".repeat(width).bright_cyan());
        println!();
    }
}

impl Drop for BenchProfiler {
    fn drop(&mut self) {
        // Generate report on drop if not already done
        self.report();
    }
}
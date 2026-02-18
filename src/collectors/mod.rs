//! Collectors for various performance metrics

pub mod cpu;
pub mod memory;
pub mod cache;
pub mod threads;
pub mod thread_cpu;
pub mod io;
pub mod allocator;
#[cfg(feature = "jemalloc")]
pub mod jemalloc;
#[cfg(feature = "jemalloc")]
pub mod jemalloc_stats;
pub mod perf;

// New improved collectors using proven crates
pub mod sysinfo_cpu;
pub mod sysinfo_threads;
pub mod pprof;

use crate::ProfilerConfig;
pub use crate::metrics::CollectorData;
use crate::metrics::{CpuMetrics, MemoryMetrics, ThreadMetrics};
use crate::bench_integration::BenchSnapshot;
use hashbrown::HashMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use parking_lot::Mutex;

/// Manages all collectors
pub struct CollectorManager {
    collectors: Arc<Mutex<Vec<Box<dyn Collector>>>>,
    config: ProfilerConfig,
    sampling_thread: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
    samples: Arc<Mutex<VecDeque<HashMap<String, CollectorData>>>>,
}

impl CollectorManager {
    /// Create new collector manager
    pub fn new(config: &ProfilerConfig) -> Self {
        let mut collectors: Vec<Box<dyn Collector>> = Vec::new();

        // Use original cpu collector that actually works
        collectors.push(Box::new(cpu::CpuCollector::new()));

        // Still use old memory collector for now (TODO: replace with sysinfo)
        collectors.push(Box::new(memory::MemoryCollector::new()));

        // Add I/O statistics
        collectors.push(Box::new(io::IoCollector::new()));

        // Use original thread_cpu collector
        if config.enable_threads {
            collectors.push(Box::new(thread_cpu::ThreadCpuCollector::new()));
        }

        // Add pprof for hot function profiling - THIS WILL SHOW WHERE CPU GOES!
        if let Ok(pprof) = pprof::PprofCollector::new(100) {  // 100Hz sampling
            collectors.push(Box::new(pprof));
        }

        #[cfg(feature = "jemalloc")]
        if config.enable_jemalloc {
            if let Ok(jemalloc) = jemalloc::JemallocCollector::new() {
                collectors.push(Box::new(jemalloc));
            }
        }

        if config.enable_perf {
            if let Ok(perf) = perf::PerfCollector::new() {
                collectors.push(Box::new(perf));
            }
        }

        Self {
            collectors: Arc::new(Mutex::new(collectors)),
            config: config.clone(),
            sampling_thread: None,
            running: Arc::new(AtomicBool::new(false)),
            samples: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Start all collectors
    pub fn start_all(&mut self) -> Result<(), String> {
        if self.running.load(Ordering::SeqCst) {
            return Ok(()); // Already running
        }

        self.running.store(true, Ordering::SeqCst);

        // Clear old samples
        self.samples.lock().clear();

        // Do an initial sample to establish baseline
        {
            let mut collectors = self.collectors.lock();
            for collector in collectors.iter_mut() {
                let _ = collector.collect(); // Initial sample for baseline
            }
        }

        // Clone Arc references for the thread
        let collectors = Arc::clone(&self.collectors);
        let running = Arc::clone(&self.running);
        let samples = Arc::clone(&self.samples);
        let interval_ms = self.config.sample_interval_ms;

        // Spawn sampling thread
        let handle = thread::spawn(move || {
            let interval = Duration::from_millis(interval_ms);

            while running.load(Ordering::SeqCst) {
                let sample_start = Instant::now();

                // Collect from all collectors
                let mut current_sample = HashMap::new();
                {
                    let mut collectors_guard = collectors.lock();
                    for collector in collectors_guard.iter_mut() {
                        if let Ok(data) = collector.collect() {
                            current_sample.insert(collector.name().to_string(), data);
                        }
                    }
                }

                // Store the sample
                {
                    let mut samples_guard = samples.lock();
                    // Keep only last 10000 samples to avoid unbounded memory growth
                    if samples_guard.len() > 10000 {
                        samples_guard.pop_front();
                    }
                    samples_guard.push_back(current_sample);
                }

                // Sleep for the remaining interval time
                let elapsed = sample_start.elapsed();
                if elapsed < interval {
                    thread::sleep(interval - elapsed);
                }
            }
        });

        self.sampling_thread = Some(handle);
        Ok(())
    }

    /// Stop all collectors
    pub fn stop_all(&mut self) {
        self.running.store(false, Ordering::SeqCst);

        if let Some(handle) = self.sampling_thread.take() {
            let _ = handle.join();
        }
    }

    /// Collect from all collectors
    pub fn collect_all(&mut self) -> HashMap<String, CollectorData> {
        let mut results = HashMap::new();

        let mut collectors = self.collectors.lock();
        for collector in collectors.iter_mut() {
            if let Ok(data) = collector.collect() {
                results.insert(collector.name().to_string(), data);
            }
        }

        results
    }

    /// Get a snapshot of current metrics
    pub fn snapshot(&mut self) -> BenchSnapshot {
        // Get the latest samples
        let samples_guard = self.samples.lock();

        let mut snapshot = BenchSnapshot {
            cpu_metrics: None,
            memory_metrics: None,
            thread_metrics: None,
            jemalloc_metrics: None,
        };

        // If we have samples, use the latest one
        // In the future, we could average over multiple samples
        if let Some(latest_sample) = samples_guard.back() {
            for (_name, collector_data) in latest_sample.iter() {
                match collector_data {
                    CollectorData::Cpu(metrics) => snapshot.cpu_metrics = Some(metrics.clone()),
                    CollectorData::Memory(metrics) => snapshot.memory_metrics = Some(metrics.clone()),
                    CollectorData::Threads(metrics) => snapshot.thread_metrics = Some(metrics.clone()),
                    CollectorData::Jemalloc(metrics) => snapshot.jemalloc_metrics = Some(metrics.clone()),
                    _ => {} // Ignore other types for now
                }
            }
        } else {
            // If no samples yet, do a single collection
            drop(samples_guard); // Release lock
            let data = self.collect_all();
            for (_name, collector_data) in data {
                match collector_data {
                    CollectorData::Cpu(metrics) => snapshot.cpu_metrics = Some(metrics),
                    CollectorData::Memory(metrics) => snapshot.memory_metrics = Some(metrics),
                    CollectorData::Threads(metrics) => snapshot.thread_metrics = Some(metrics),
                    CollectorData::Jemalloc(metrics) => snapshot.jemalloc_metrics = Some(metrics),
                    _ => {} // Ignore other types for now
                }
            }
        }

        snapshot
    }
}

/// Trait for metric collectors
pub trait Collector: Send + Sync {
    /// Collect current metrics
    fn collect(&mut self) -> Result<CollectorData, String>;
    /// Name of the collector
    fn name(&self) -> &'static str;
    /// Reset any accumulated statistics
    fn reset(&mut self);
}
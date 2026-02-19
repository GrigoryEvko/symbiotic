//! Collectors for various performance metrics
//!
//! Two kinds of collectors:
//! - **OS collectors** (CPU, memory, IO, threads): read /proc, work from any thread
//! - **PMU collectors** (pipeline, cache, SIMD): perf counters are per-thread,
//!   must be created AND read on the profiled thread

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
pub mod offcpu;

// New improved collectors using proven crates
pub mod sysinfo_cpu;
pub mod sysinfo_threads;
pub mod pprof;

use crate::ProfilerConfig;
pub use crate::metrics::CollectorData;
use crate::bench_integration::BenchSnapshot;
use hashbrown::HashMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use parking_lot::Mutex;

/// A timestamped sample from the background polling thread.
struct TimedSample {
    /// When this sample was taken (monotonic)
    timestamp: Instant,
    data: HashMap<String, CollectorData>,
}

/// Manages all collectors.
///
/// OS collectors (CPU, memory, IO, threads) run on a background sampling thread.
/// PMU collectors (pipeline, cache, SIMD) are held separately and read on the
/// **caller's thread** in `snapshot()` — because Linux perf counters are per-thread.
pub struct CollectorManager {
    /// OS-level collectors — safe to read from any thread
    os_collectors: Arc<Mutex<Vec<Box<dyn Collector>>>>,
    /// PMU collectors — MUST be read on the thread that created them.
    /// Behind Mutex so `snapshot()` can take `&self`.
    #[cfg(feature = "pmu")]
    pmu_collectors: Mutex<Vec<Box<dyn Collector>>>,
    config: ProfilerConfig,
    sampling_thread: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
    samples: Arc<Mutex<VecDeque<TimedSample>>>,
    /// When sampling started (for computing timeline offsets)
    start_time: Instant,
}

impl CollectorManager {
    /// Create new collector manager
    pub fn new(config: &ProfilerConfig) -> Self {
        let mut os_collectors: Vec<Box<dyn Collector>> = Vec::new();

        os_collectors.push(Box::new(cpu::CpuCollector::new()));
        os_collectors.push(Box::new(memory::MemoryCollector::new()));
        os_collectors.push(Box::new(io::IoCollector::new()));

        if config.enable_threads {
            os_collectors.push(Box::new(thread_cpu::ThreadCpuCollector::new()));
        }

        if let Ok(pprof) = pprof::PprofCollector::new(100) {
            os_collectors.push(Box::new(pprof));
        }

        #[cfg(feature = "jemalloc")]
        if config.enable_jemalloc {
            if let Ok(jemalloc) = jemalloc::JemallocCollector::new() {
                os_collectors.push(Box::new(jemalloc));
            }
        }

        // PMU collectors: created here (on the profiled thread), will be
        // read here too (in snapshot/collect_all). Never touched by sampling thread.
        #[cfg(feature = "pmu")]
        let pmu_collectors = {
            let mut pmu: Vec<Box<dyn Collector>> = Vec::new();
            if config.enable_perf {
                use crate::pmu::{pipeline, cache_hierarchy, simd};

                match pipeline::PipelineCollector::new() {
                    Ok(pipe) => pmu.push(Box::new(pipe)),
                    Err(e) => eprintln!("[deep-inspector] Pipeline PMU: {}", e),
                }
                match cache_hierarchy::CacheHierarchyCollector::new() {
                    Ok(cache) => pmu.push(Box::new(cache)),
                    Err(e) => eprintln!("[deep-inspector] Cache PMU: {}", e),
                }
                match simd::SimdCollector::new() {
                    Ok(simd) => pmu.push(Box::new(simd)),
                    Err(e) => eprintln!("[deep-inspector] SIMD PMU: {}", e),
                }

                match offcpu::OffCpuCollector::new() {
                    Ok(offcpu) => pmu.push(Box::new(offcpu)),
                    Err(e) => eprintln!("[deep-inspector] Off-CPU: {}", e),
                }

                match crate::pmu::energy::EnergyCollector::new() {
                    Ok(energy) => pmu.push(Box::new(energy)),
                    Err(e) => eprintln!("[deep-inspector] Energy RAPL: {}", e),
                }

                match crate::pmu::bandwidth::BandwidthCollector::new() {
                    Ok(bw) => pmu.push(Box::new(bw)),
                    Err(e) => eprintln!("[deep-inspector] Bandwidth: {}", e),
                }

                match crate::pmu::mem_latency::MemLatencyCollector::new() {
                    Ok(ml) => pmu.push(Box::new(ml)),
                    Err(e) => eprintln!("[deep-inspector] Mem Latency: {}", e),
                }
            }
            pmu
        };

        Self {
            os_collectors: Arc::new(Mutex::new(os_collectors)),
            #[cfg(feature = "pmu")]
            pmu_collectors: Mutex::new(pmu_collectors),
            config: config.clone(),
            sampling_thread: None,
            running: Arc::new(AtomicBool::new(false)),
            samples: Arc::new(Mutex::new(VecDeque::new())),
            start_time: Instant::now(),
        }
    }

    /// Start background sampling of OS collectors
    pub fn start_all(&mut self) -> Result<(), String> {
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.running.store(true, Ordering::SeqCst);
        self.start_time = Instant::now();
        self.samples.lock().clear();

        // Initial baseline for OS collectors
        {
            let mut collectors = self.os_collectors.lock();
            for collector in collectors.iter_mut() {
                let _ = collector.collect();
            }
        }

        // Initial baseline for PMU collectors (on THIS thread — the profiled thread)
        #[cfg(feature = "pmu")]
        for collector in self.pmu_collectors.lock().iter_mut() {
            let _ = collector.collect();
        }

        // Background sampling thread — OS collectors only
        let collectors = Arc::clone(&self.os_collectors);
        let running = Arc::clone(&self.running);
        let samples = Arc::clone(&self.samples);
        let interval_ms = self.config.sample_interval_ms;

        let handle = thread::spawn(move || {
            let interval = Duration::from_millis(interval_ms);

            while running.load(Ordering::SeqCst) {
                let sample_start = Instant::now();

                let mut current_sample = HashMap::new();
                {
                    let mut guard = collectors.lock();
                    for collector in guard.iter_mut() {
                        if let Ok(data) = collector.collect() {
                            current_sample.insert(collector.name().to_string(), data);
                        }
                    }
                }

                {
                    let mut guard = samples.lock();
                    if guard.len() > 10000 {
                        guard.pop_front();
                    }
                    guard.push_back(TimedSample {
                        timestamp: Instant::now(),
                        data: current_sample,
                    });
                }

                let elapsed = sample_start.elapsed();
                if elapsed < interval {
                    thread::sleep(interval - elapsed);
                }
            }
        });

        self.sampling_thread = Some(handle);
        Ok(())
    }

    /// Stop background sampling
    pub fn stop_all(&mut self) {
        self.running.store(false, Ordering::SeqCst);

        if let Some(handle) = self.sampling_thread.take() {
            let _ = handle.join();
        }
    }

    /// Collect from all collectors (call from profiled thread for PMU accuracy)
    pub fn collect_all(&self) -> HashMap<String, CollectorData> {
        let mut results = HashMap::new();

        let mut os = self.os_collectors.lock();
        for collector in os.iter_mut() {
            if let Ok(data) = collector.collect() {
                results.insert(collector.name().to_string(), data);
            }
        }
        drop(os);

        #[cfg(feature = "pmu")]
        for collector in self.pmu_collectors.lock().iter_mut() {
            if let Ok(data) = collector.collect() {
                results.insert(collector.name().to_string(), data);
            }
        }

        results
    }

    /// Get a snapshot of current metrics.
    ///
    /// **Should be called from the profiled thread** for PMU counter accuracy.
    /// OS metrics come from the background sampling thread's latest sample;
    /// PMU metrics are read fresh right here on the calling thread.
    /// When called from the server thread, OS metrics work; PMU data may be stale.
    pub fn snapshot(&self) -> BenchSnapshot {
        let mut snapshot = BenchSnapshot {
            cpu_metrics: None,
            memory_metrics: None,
            thread_metrics: None,
            jemalloc_metrics: None,
            pipeline_metrics: None,
            cache_metrics: None,
            simd_metrics: None,
            hot_functions: None,
            offcpu_metrics: None,
            energy_metrics: None,
            bandwidth_metrics: None,
            mem_latency_metrics: None,
            process_snapshot: None,
            utilization_timeline: None,
            ebpf_snapshot: None,
            sensory_snapshot: None,
        };

        fn populate(snapshot: &mut BenchSnapshot, data: &HashMap<String, CollectorData>) {
            for (_name, collector_data) in data.iter() {
                match collector_data {
                    CollectorData::Cpu(m) => snapshot.cpu_metrics = Some(m.clone()),
                    CollectorData::Memory(m) => snapshot.memory_metrics = Some(m.clone()),
                    CollectorData::Threads(m) => snapshot.thread_metrics = Some(m.clone()),
                    CollectorData::Jemalloc(m) => snapshot.jemalloc_metrics = Some(m.clone()),
                    CollectorData::Pipeline(m) => snapshot.pipeline_metrics = Some(m.clone()),
                    CollectorData::Cache(m) => snapshot.cache_metrics = Some(m.clone()),
                    CollectorData::Simd(m) => snapshot.simd_metrics = Some(m.clone()),
                    CollectorData::HotFunctions(fns) if !fns.is_empty() => {
                        snapshot.hot_functions = Some(fns.clone());
                    }
                    CollectorData::OffCpu(m) => snapshot.offcpu_metrics = Some(m.clone()),
                    CollectorData::Energy(m) => snapshot.energy_metrics = Some(m.clone()),
                    CollectorData::Bandwidth(m) => snapshot.bandwidth_metrics = Some(m.clone()),
                    CollectorData::MemLatency(m) => snapshot.mem_latency_metrics = Some(m.clone()),
                    _ => {}
                }
            }
        }

        // OS metrics: from the latest background sample
        {
            let guard = self.samples.lock();
            if let Some(latest) = guard.back() {
                populate(&mut snapshot, &latest.data);
            }
        }

        // PMU metrics: read NOW on the caller's thread (this is the profiled thread)
        #[cfg(feature = "pmu")]
        for collector in self.pmu_collectors.lock().iter_mut() {
            if let Ok(data) = collector.collect() {
                match data {
                    CollectorData::Pipeline(m) => snapshot.pipeline_metrics = Some(m),
                    CollectorData::Cache(m) => snapshot.cache_metrics = Some(m),
                    CollectorData::Simd(m) => snapshot.simd_metrics = Some(m),
                    CollectorData::Energy(m) => snapshot.energy_metrics = Some(m),
                    CollectorData::Bandwidth(m) => snapshot.bandwidth_metrics = Some(m),
                    CollectorData::MemLatency(m) => snapshot.mem_latency_metrics = Some(m),
                    _ => {}
                }
            }
        }

        // Fallback: if no background samples yet, collect OS metrics directly
        if snapshot.cpu_metrics.is_none() {
            let mut os = self.os_collectors.lock();
            for collector in os.iter_mut() {
                if let Ok(data) = collector.collect() {
                    match &data {
                        CollectorData::Cpu(_) if snapshot.cpu_metrics.is_none() => {
                            populate(&mut snapshot, &{
                                let mut m = HashMap::new();
                                m.insert(collector.name().to_string(), data);
                                m
                            });
                        }
                        _ => {
                            populate(&mut snapshot, &{
                                let mut m = HashMap::new();
                                m.insert(collector.name().to_string(), data);
                                m
                            });
                        }
                    }
                }
            }
        }

        snapshot
    }

    /// Build a utilization timeline from all collected samples.
    ///
    /// Extracts per-thread CPU% and core assignment from each periodic sample
    /// to produce a time-series suitable for charting.
    pub fn build_timeline(&self) -> crate::pmu::process_wide::UtilizationTimeline {
        let guard = self.samples.lock();
        let start = self.start_time;

        let thread_samples: Vec<(f64, crate::metrics::ThreadMetrics)> = guard.iter()
            .filter_map(|sample| {
                let offset = sample.timestamp.duration_since(start).as_secs_f64();
                if let Some(CollectorData::Threads(tm)) = sample.data.get("thread_cpu") {
                    Some((offset, tm.clone()))
                } else {
                    None
                }
            })
            .collect();

        crate::pmu::process_wide::UtilizationTimeline::from_thread_samples(&thread_samples)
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

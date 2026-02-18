//! Tracing layer that collects performance metrics

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use parking_lot::{RwLock, Mutex};
use tracing::{Event, Id, Subscriber};
use tracing_subscriber::{layer::Context, Layer};
use hashbrown::HashMap;

use crate::collectors::CollectorManager;
use crate::metrics::{MetricsSnapshot, ProfileReport};
use crate::ProfilerConfig;

/// Tracing layer that collects performance metrics
#[derive(Clone)]
pub struct ProfilingLayer {
    inner: Arc<ProfilingLayerInner>,
}

struct ProfilingLayerInner {
    config: ProfilerConfig,
    _collector_manager: Arc<RwLock<CollectorManager>>,
    collected_metrics: Arc<Mutex<Vec<MetricsSnapshot>>>,
    span_timings: Arc<RwLock<HashMap<Id, SpanTiming>>>,
    running: Arc<AtomicBool>,
    start_time: Instant,
    throughput_data: Arc<Mutex<ThroughputData>>,
}

#[derive(Clone, Debug, Default)]
struct ThroughputData {
    total_bytes: u64,
    total_rows: u64,
}

#[derive(Debug, Clone)]
struct SpanTiming {
    name: String,
    start: Instant,
    thread_id: std::thread::ThreadId,
}

impl ProfilingLayer {
    /// Create new profiling layer
    pub fn new() -> Self {
        Self::with_config(ProfilerConfig::default())
    }

    /// Create with custom configuration
    pub fn with_config(config: ProfilerConfig) -> Self {
        let collector_manager = Arc::new(RwLock::new(CollectorManager::new(&config)));
        let collected_metrics = Arc::new(Mutex::new(Vec::new()));
        let span_timings = Arc::new(RwLock::new(HashMap::new()));
        let running = Arc::new(AtomicBool::new(true));
        let start_time = Instant::now();

        // Start background collection thread
        let bg_collector = collector_manager.clone();
        let bg_metrics = collected_metrics.clone();
        let bg_running = running.clone();
        let interval = config.sample_interval_ms;
        let benchmark_name = config.benchmark_name.clone();

        std::thread::spawn(move || {
            let mut frame_count = 0u64;
            let start_time = Instant::now();

            while bg_running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(interval));
                frame_count += 1;

                let mut snapshot = MetricsSnapshot {
                    timestamp: Instant::now(),
                    frame_number: frame_count,
                    benchmark_name: benchmark_name.clone(),
                    duration: start_time.elapsed(),
                    collectors: HashMap::new(),
                    span_metrics: HashMap::new(),
                };

                // Collect from all collectors
                {
                    let mut manager = bg_collector.write();
                    for (name, data) in manager.collect_all() {
                        snapshot.collectors.insert(name, data);
                    }
                }

                // Store snapshot
                bg_metrics.lock().push(snapshot);
            }
        });

        Self {
            inner: Arc::new(ProfilingLayerInner {
                config,
                _collector_manager: collector_manager,
                collected_metrics,
                span_timings,
                running,
                start_time,
                throughput_data: Arc::new(Mutex::new(ThroughputData::default())),
            }),
        }
    }

    /// Stop profiling
    pub fn stop(&self) {
        self.inner.running.store(false, Ordering::Relaxed);
        // Give the background thread time to finish its last collection
        std::thread::sleep(Duration::from_millis(self.inner.config.sample_interval_ms + 50));
    }

    /// Get the final profiling report
    pub fn get_report(&self) -> ProfileReport {
        let snapshots = self.inner.collected_metrics.lock().clone();
        let throughput = self.inner.throughput_data.lock().clone();
        ProfileReport::from_snapshots(
            &snapshots,
            self.inner.start_time.elapsed(),
            throughput.total_bytes,
            throughput.total_rows,
        )
    }

    /// Report bytes processed by the benchmark
    pub fn report_bytes(&self, bytes: u64) {
        self.inner.throughput_data.lock().total_bytes += bytes;
    }

    /// Report rows processed by the benchmark
    pub fn report_rows(&self, rows: u64) {
        self.inner.throughput_data.lock().total_rows += rows;
    }

    /// Dump a heap profile in pprof format (requires jemalloc feature)
    #[cfg(feature = "jemalloc")]
    pub async fn dump_heap_profile(&self) -> Result<Vec<u8>, String> {
        Err("Not yet implemented".to_string())
    }

    /// Dump a heap flamegraph in SVG format (requires jemalloc and flamegraph features)
    #[cfg(all(feature = "jemalloc", feature = "flamegraph"))]
    pub async fn dump_heap_flamegraph(&self) -> Result<Vec<u8>, String> {
        Err("Not yet implemented".to_string())
    }
}

impl<S> Layer<S> for ProfilingLayer
where
    S: Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &Id,
        _ctx: Context<'_, S>,
    ) {
        let metadata = attrs.metadata();
        let name = metadata.name().to_string();

        let timing = SpanTiming {
            name,
            start: Instant::now(),
            thread_id: std::thread::current().id(),
        };

        self.inner.span_timings.write().insert(id.clone(), timing);
    }

    fn on_enter(&self, id: &Id, _ctx: Context<'_, S>) {
        // Update thread association if needed
        if let Some(timing) = self.inner.span_timings.write().get_mut(id) {
            timing.thread_id = std::thread::current().id();
        }
    }

    fn on_exit(&self, _id: &Id, _ctx: Context<'_, S>) {
        // Could track partial timings here if needed
    }

    fn on_close(&self, id: Id, _ctx: Context<'_, S>) {
        if let Some(timing) = self.inner.span_timings.write().remove(&id) {
            let duration = timing.start.elapsed();

            // Record span timing in collected metrics
            let mut snapshot = MetricsSnapshot {
                timestamp: Instant::now(),
                frame_number: 0,
                benchmark_name: self.inner.config.benchmark_name.clone(),
                duration,
                collectors: HashMap::new(),
                span_metrics: HashMap::new(),
            };

            snapshot.span_metrics.insert(
                timing.name.clone(),
                crate::metrics::SpanMetric {
                    name: timing.name,
                    duration,
                    thread_id: format!("{:?}", timing.thread_id),
                    count: 1,
                },
            );

            self.inner.collected_metrics.lock().push(snapshot);
        }
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        // Capture performance-related events
        let metadata = event.metadata();

        if metadata.target().starts_with("deep_inspector") {
            // Handle our own performance events
            // This could include memory allocations, cache misses, etc.
        }
    }
}
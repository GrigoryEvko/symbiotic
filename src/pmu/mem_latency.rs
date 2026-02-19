//! Memory load latency profiling via AMD IBS or Intel PEBS.
//!
//! Uses the kernel's `ibs_op` PMU (AMD) or `MEM_LOAD_RETIRED` (Intel) to sample
//! individual load instructions with exact latency (cycles) and data source
//! (L1/L2/L3/DRAM). Builds a latency histogram and computes percentiles.
//!
//! Feature-gated behind `pmu`.

#[cfg(feature = "pmu")]
use perf_event::events::Dynamic;
#[cfg(feature = "pmu")]
use perf_event::{Builder, SampleFlag};

use crate::collectors::Collector;
use crate::metrics::CollectorData;

/// Memory load latency metrics from IBS/PEBS sampling.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MemLatencyMetrics {
    pub avg_latency_cycles: f64,
    pub p50_latency_cycles: u64,
    pub p99_latency_cycles: u64,
    pub max_latency_cycles: u64,
    pub total_samples: u64,
    /// Loads served from each cache level
    pub loads_from_l1: u64,
    pub loads_from_l2: u64,
    pub loads_from_l3: u64,
    pub loads_from_dram: u64,
    pub loads_from_other: u64,
    /// Latency histogram buckets: [0-10), [10-50), [50-200), [200-500), [500+) cycles
    pub histogram: [u64; 5],
}

impl MemLatencyMetrics {
    pub fn zero() -> Self {
        Self {
            avg_latency_cycles: 0.0,
            p50_latency_cycles: 0,
            p99_latency_cycles: 0,
            max_latency_cycles: 0,
            total_samples: 0,
            loads_from_l1: 0,
            loads_from_l2: 0,
            loads_from_l3: 0,
            loads_from_dram: 0,
            loads_from_other: 0,
            histogram: [0; 5],
        }
    }
}

/// Memory load latency collector using sampling.
pub struct MemLatencyCollector {
    #[cfg(feature = "pmu")]
    inner: Option<LatencyInner>,
    #[cfg(not(feature = "pmu"))]
    _phantom: (),
}

#[cfg(feature = "pmu")]
struct LatencyInner {
    sampler: perf_event::Sampler,
    latencies: Vec<u64>,
    loads_l1: u64,
    loads_l2: u64,
    loads_l3: u64,
    loads_dram: u64,
    loads_other: u64,
}

impl MemLatencyCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for memory latency profiling".to_string());

        #[cfg(feature = "pmu")]
        {
            let inner = match Self::try_create() {
                Ok(inner) => Some(inner),
                Err(e) => {
                    eprintln!("[deep-inspector] Memory latency init failed ({}), disabled", e);
                    None
                }
            };
            Ok(Self { inner })
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create() -> Result<LatencyInner, String> {
        // Try AMD IBS first, then Intel PEBS
        if let Ok(inner) = Self::try_amd_ibs() {
            return Ok(inner);
        }
        Self::try_intel_pebs()
    }

    /// AMD IBS_OP: sample every ~100K ops, request weight + data_src.
    #[cfg(feature = "pmu")]
    fn try_amd_ibs() -> Result<LatencyInner, String> {
        let mut db = Dynamic::builder("ibs_op")
            .map_err(|e| format!("ibs_op PMU: {}", e))?;
        // cnt_ctl=1 means use cycles (not dispatched ops) for sampling interval
        db.field("cnt_ctl", 1)
            .map_err(|e| format!("ibs_op cnt_ctl: {}", e))?;
        let event = db.build()
            .map_err(|e| format!("ibs_op build: {}", e))?;

        let counter = Builder::new(event)
            .sample(SampleFlag::WEIGHT)
            .sample(SampleFlag::DATA_SRC)
            .sample_period(100_000) // Sample every ~100K cycles
            .build()
            .map_err(|e| format!("ibs_op counter: {}", e))?;

        let mut sampler = counter.sampled(8) // 8 data pages = 32KB ring buffer
            .map_err(|e| format!("ibs_op sampler: {}", e))?;
        sampler.enable()
            .map_err(|e| format!("ibs_op enable: {}", e))?;

        Ok(LatencyInner {
            sampler,
            latencies: Vec::with_capacity(4096),
            loads_l1: 0,
            loads_l2: 0,
            loads_l3: 0,
            loads_dram: 0,
            loads_other: 0,
        })
    }

    /// Intel PEBS: MEM_LOAD_RETIRED.L1_MISS or MEM_INST_RETIRED.ALL_LOADS
    #[cfg(feature = "pmu")]
    fn try_intel_pebs() -> Result<LatencyInner, String> {
        use perf_event::events::{Cache, CacheId, CacheOp, CacheResult};

        // Use L1D read misses as the sampling event — these have latency data
        let counter = Builder::new(Cache {
            which: CacheId::L1D,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        })
        .sample(SampleFlag::WEIGHT)
        .sample(SampleFlag::DATA_SRC)
        .sample_period(10_000) // Sample every ~10K L1D misses
        .precise_ip(perf_event::SampleSkid::Arbitrary)
        .build()
        .map_err(|e| format!("PEBS L1D miss counter: {}", e))?;

        let mut sampler = counter.sampled(8)
            .map_err(|e| format!("PEBS sampler: {}", e))?;
        sampler.enable()
            .map_err(|e| format!("PEBS enable: {}", e))?;

        Ok(LatencyInner {
            sampler,
            latencies: Vec::with_capacity(4096),
            loads_l1: 0,
            loads_l2: 0,
            loads_l3: 0,
            loads_dram: 0,
            loads_other: 0,
        })
    }

    #[cfg(feature = "pmu")]
    fn drain_samples(&mut self) {
        let inner = match self.inner.as_mut() {
            Some(inner) => inner,
            None => return,
        };

        while let Some(record) = inner.sampler.next_record() {
            if let Ok(perf_event::data::Record::Sample(sample)) = record.parse_record() {
                // Extract load latency from weight field
                if let Some(weight) = sample.weight() {
                    if weight > 0 {
                        inner.latencies.push(weight);
                    }
                }

                // Classify data source
                if let Some(src) = sample.data_src() {
                    let lvl = src.mem_lvl_num();
                    match lvl {
                        perf_event::data::MemLevelNum::L1 |
                        perf_event::data::MemLevelNum::LFB => inner.loads_l1 += 1,
                        perf_event::data::MemLevelNum::L2 => inner.loads_l2 += 1,
                        perf_event::data::MemLevelNum::L3 => inner.loads_l3 += 1,
                        perf_event::data::MemLevelNum::RAM => inner.loads_dram += 1,
                        _ => inner.loads_other += 1,
                    }
                }
            }
        }
    }

    #[cfg(feature = "pmu")]
    fn compute_metrics(&mut self) -> MemLatencyMetrics {
        self.drain_samples();

        let inner = match self.inner.as_mut() {
            Some(inner) => inner,
            None => return MemLatencyMetrics::zero(),
        };

        let n = inner.latencies.len();
        if n == 0 {
            return MemLatencyMetrics {
                total_samples: 0,
                loads_from_l1: inner.loads_l1,
                loads_from_l2: inner.loads_l2,
                loads_from_l3: inner.loads_l3,
                loads_from_dram: inner.loads_dram,
                loads_from_other: inner.loads_other,
                ..MemLatencyMetrics::zero()
            };
        }

        inner.latencies.sort_unstable();

        let sum: u64 = inner.latencies.iter().sum();
        let avg = sum as f64 / n as f64;
        let p50 = inner.latencies[n / 2];
        let p99 = inner.latencies[((n as f64 * 0.99) as usize).min(n - 1)];
        let max = inner.latencies[n - 1];

        // Histogram buckets: [0-10), [10-50), [50-200), [200-500), [500+)
        let mut hist = [0u64; 5];
        for &lat in &inner.latencies {
            let bucket = if lat < 10 { 0 }
                else if lat < 50 { 1 }
                else if lat < 200 { 2 }
                else if lat < 500 { 3 }
                else { 4 };
            hist[bucket] += 1;
        }

        let metrics = MemLatencyMetrics {
            avg_latency_cycles: avg,
            p50_latency_cycles: p50,
            p99_latency_cycles: p99,
            max_latency_cycles: max,
            total_samples: n as u64,
            loads_from_l1: inner.loads_l1,
            loads_from_l2: inner.loads_l2,
            loads_from_l3: inner.loads_l3,
            loads_from_dram: inner.loads_dram,
            loads_from_other: inner.loads_other,
            histogram: hist,
        };

        // Clear for next collection interval
        inner.latencies.clear();

        metrics
    }
}

impl Collector for MemLatencyCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let metrics = self.compute_metrics();
            return Ok(CollectorData::MemLatency(metrics));
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for memory latency profiling".to_string())
    }

    fn name(&self) -> &'static str {
        "mem_latency"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        if let Some(inner) = self.inner.as_mut() {
            inner.latencies.clear();
            inner.loads_l1 = 0;
            inner.loads_l2 = 0;
            inner.loads_l3 = 0;
            inner.loads_dram = 0;
            inner.loads_other = 0;
        }
    }
}

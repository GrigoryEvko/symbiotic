//! Off-CPU profiling via perf-event2's safe Sampler API.
//!
//! Captures context switch events to understand where time is spent waiting
//! (locks, I/O, page faults, futex). Two modes:
//!
//! 1. **Counting mode** (via perf-event2): context switches per second.
//!    Low overhead, always-on, feeds into the thread detail view.
//!
//! 2. **Sampling mode** (via perf-event2 `Sampler`): captures stack traces
//!    at each context switch for off-CPU flame graphs. Requires CAP_PERFMON
//!    and has higher overhead.
//!
//! Feature-gated behind `pmu`.

#[cfg(feature = "pmu")]
use perf_event::events::Software;
#[cfg(feature = "pmu")]
use perf_event::{Builder, SampleFlag};

use crate::collectors::Collector;
use crate::metrics::CollectorData;
#[cfg(feature = "pmu")]
use std::time::Instant;

/// Off-CPU profiling collector
pub struct OffCpuCollector {
    #[cfg(feature = "pmu")]
    inner: Option<OffCpuInner>,
    #[cfg(feature = "pmu")]
    sampling: Option<SamplingState>,
    #[cfg(not(feature = "pmu"))]
    _phantom: (),
}

#[cfg(feature = "pmu")]
struct OffCpuInner {
    ctx_switch_counter: perf_event::Counter,
    last_read: Instant,
    last_count: u64,
}

/// Aggregated off-CPU metrics
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OffCpuMetrics {
    /// Context switches per second
    pub context_switches_per_sec: u64,
    /// Total context switches since start
    pub total_context_switches: u64,
    /// Estimated off-CPU percentage (from /proc/self/stat)
    pub estimated_offcpu_percent: f64,
    /// Current wait channel (from /proc/self/wchan)
    pub wait_channel: String,
    /// Scheduling run delay in nanoseconds
    pub run_delay_ns: u64,
    /// Top off-CPU stack traces (if sampling enabled)
    pub offcpu_stacks: Vec<OffCpuStack>,
}

/// A stack trace captured at a context switch
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OffCpuStack {
    /// Instruction pointer addresses (deepest first)
    pub ips: Vec<u64>,
    /// Times this exact stack was observed
    pub count: u64,
}

#[cfg(feature = "pmu")]
struct SamplingState {
    sampler: perf_event::Sampler,
    stacks: hashbrown::HashMap<Vec<u64>, u64>,
}

impl OffCpuCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for off-CPU profiling".to_string());

        #[cfg(feature = "pmu")]
        {
            let inner = match Self::try_create_counter() {
                Ok(inner) => Some(inner),
                Err(e) => {
                    eprintln!("[deep-inspector] Off-CPU counter init failed ({}), will use /proc fallback", e);
                    None
                }
            };

            let sampling = Self::try_create_sampler().ok();

            Ok(Self { inner, sampling })
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create_counter() -> Result<OffCpuInner, String> {
        let mut counter = Builder::new(Software::CONTEXT_SWITCHES)
            .build()
            .map_err(|e| format!("CONTEXT_SWITCHES counter: {}", e))?;

        counter.enable().map_err(|e| format!("counter.enable: {}", e))?;

        Ok(OffCpuInner {
            ctx_switch_counter: counter,
            last_read: Instant::now(),
            last_count: 0,
        })
    }

    /// Set up sampling with callchain capture via perf-event2's safe Sampler API.
    #[cfg(feature = "pmu")]
    fn try_create_sampler() -> Result<SamplingState, String> {
        let counter = Builder::new(Software::CONTEXT_SWITCHES)
            .sample(SampleFlag::IP | SampleFlag::TID | SampleFlag::CALLCHAIN)
            .sample_period(1) // Every context switch
            .sample_max_stack(64)
            .build()
            .map_err(|e| format!("sampling counter: {}", e))?;

        // 8 data pages = 32KB ring buffer
        let mut sampler = counter.sampled(8)
            .map_err(|e| format!("sampler mmap: {}", e))?;

        sampler.enable().map_err(|e| format!("sampler enable: {}", e))?;

        Ok(SamplingState {
            sampler,
            stacks: hashbrown::HashMap::new(),
        })
    }

    /// Drain all pending samples from the ring buffer and aggregate callchains.
    #[cfg(feature = "pmu")]
    fn drain_samples(sampling: &mut SamplingState) {
        while let Some(record) = sampling.sampler.next_record() {
            // PERF_RECORD_SAMPLE = 9
            if record.ty() != 9 {
                continue;
            }

            if let Ok(perf_event::data::Record::Sample(sample)) = record.parse_record() {
                if let Some(callchain) = sample.callchain() {
                    // Filter kernel sentinel markers (PERF_CONTEXT_* near u64::MAX)
                    let ips: Vec<u64> = callchain.iter()
                        .copied()
                        .filter(|&ip| ip < 0xFFFF_FFFF_FFFF_FF00)
                        .collect();

                    if !ips.is_empty() {
                        *sampling.stacks.entry(ips).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    #[cfg(feature = "pmu")]
    fn collect_metrics(&mut self) -> OffCpuMetrics {
        let (ctx_per_sec, total_ctx) = if let Some(inner) = self.inner.as_mut() {
            let now = Instant::now();
            let elapsed = now.duration_since(inner.last_read).as_secs_f64();

            let current = inner.ctx_switch_counter.read()
                .map(|v| v as u64)
                .unwrap_or(0);

            let delta = current.saturating_sub(inner.last_count);
            let rate = if elapsed > 0.001 { (delta as f64 / elapsed) as u64 } else { 0 };

            inner.last_count = current;
            inner.last_read = now;

            (rate, current)
        } else {
            (0, 0)
        };

        let wchan = std::fs::read_to_string("/proc/self/wchan")
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_string();

        let run_delay = read_schedstat_delay();
        let offcpu_pct = estimate_offcpu_percent();

        let mut offcpu_stacks = Vec::new();
        if let Some(sampling) = self.sampling.as_mut() {
            Self::drain_samples(sampling);

            let mut sorted: Vec<_> = sampling.stacks.iter()
                .map(|(ips, count)| (ips.clone(), *count))
                .collect();
            sorted.sort_by(|a, b| b.1.cmp(&a.1));

            offcpu_stacks = sorted.into_iter()
                .take(20)
                .map(|(ips, count)| OffCpuStack { ips, count })
                .collect();
        }

        OffCpuMetrics {
            context_switches_per_sec: ctx_per_sec,
            total_context_switches: total_ctx,
            estimated_offcpu_percent: offcpu_pct,
            wait_channel: wchan,
            run_delay_ns: run_delay,
            offcpu_stacks,
        }
    }
}

impl Collector for OffCpuCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let metrics = self.collect_metrics();
            return Ok(CollectorData::OffCpu(metrics));
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for off-CPU profiling".to_string())
    }

    fn name(&self) -> &'static str {
        "offcpu"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        if let Some(sampling) = self.sampling.as_mut() {
            sampling.stacks.clear();
        }
    }
}

// --- Helpers ---

/// Read run_delay_ns from /proc/self/schedstat (field 2: wait time in ns)
#[cfg(feature = "pmu")]
fn read_schedstat_delay() -> u64 {
    std::fs::read_to_string("/proc/self/schedstat")
        .ok()
        .and_then(|s| {
            let parts: Vec<&str> = s.trim().split_whitespace().collect();
            parts.get(1).and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

/// Estimate off-CPU percentage from /proc/self/stat.
///
/// Compares (utime + stime) ticks to wall-clock elapsed time.
/// A process that's 100% on-CPU has off-CPU% ≈ 0.
#[cfg(feature = "pmu")]
fn estimate_offcpu_percent() -> f64 {
    let stat = match std::fs::read_to_string("/proc/self/stat") {
        Ok(s) => s,
        Err(_) => return 0.0,
    };

    // Fields after comm (which may contain spaces): skip past ')'
    let after_comm = match stat.rfind(')') {
        Some(idx) => &stat[idx + 2..],
        None => return 0.0,
    };

    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // field 11 = utime, field 12 = stime (0-indexed after ')')
    let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    let cpu_ticks = utime + stime;

    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    if hz <= 0.0 { return 0.0; }

    let cpu_seconds = cpu_ticks as f64 / hz;

    // field 19 = starttime (ticks since boot)
    let starttime: u64 = fields.get(19).and_then(|v| v.parse().ok()).unwrap_or(0);

    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);

    let process_uptime = uptime - (starttime as f64 / hz);
    if process_uptime <= 0.01 { return 0.0; }

    let on_cpu_ratio = cpu_seconds / process_uptime;
    ((1.0 - on_cpu_ratio) * 100.0).clamp(0.0, 100.0)
}

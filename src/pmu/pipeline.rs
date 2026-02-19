//! CPU pipeline performance collector using real hardware PMU counters
//!
//! Measures: instructions, cycles, IPC, branch prediction, frontend/backend stalls.
//! Uses perf-event2 counter groups for atomic reads.

#[cfg(feature = "pmu")]
use perf_event::events::Hardware;
#[cfg(feature = "pmu")]
use perf_event::{Builder, Counter, Group};

use crate::collectors::Collector;
use crate::metrics::CollectorData;
#[cfg(feature = "pmu")]
use crate::metrics::PerfMetrics;

/// Pipeline performance collector backed by hardware PMU counters
pub struct PipelineCollector {
    #[cfg(feature = "pmu")]
    inner: Option<PipelineInner>,
}

#[cfg(feature = "pmu")]
struct PipelineInner {
    group: Group,
    cycles: Counter,
    instructions: Counter,
    branches: Counter,
    branch_misses: Counter,
    stalls_frontend: Option<Counter>,
    stalls_backend: Option<Counter>,
}

impl PipelineCollector {
    /// Create a new pipeline collector.
    ///
    /// Gracefully degrades: if perf counters can't be opened
    /// (permissions, VM, etc.), returns Ok with empty metrics on collect().
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for pipeline counters".to_string());

        #[cfg(feature = "pmu")]
        {
            match Self::try_create_group() {
                Ok(inner) => Ok(Self { inner: Some(inner) }),
                Err(e) => {
                    eprintln!("[deep-inspector] Pipeline PMU init failed ({}), will skip pipeline metrics", e);
                    Ok(Self { inner: None })
                }
            }
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create_group() -> Result<PipelineInner, String> {
        let mut group = Group::new().map_err(|e| format!("Group::new: {}", e))?;

        // Core pipeline counters — generic Hardware events work on all x86 CPUs
        let cycles = group
            .add(&Builder::new(Hardware::CPU_CYCLES))
            .map_err(|e| format!("CPU_CYCLES: {}", e))?;
        let instructions = group
            .add(&Builder::new(Hardware::INSTRUCTIONS))
            .map_err(|e| format!("INSTRUCTIONS: {}", e))?;
        let branches = group
            .add(&Builder::new(Hardware::BRANCH_INSTRUCTIONS))
            .map_err(|e| format!("BRANCH_INSTRUCTIONS: {}", e))?;
        let branch_misses = group
            .add(&Builder::new(Hardware::BRANCH_MISSES))
            .map_err(|e| format!("BRANCH_MISSES: {}", e))?;

        // Stall counters — may not be available on all CPUs (graceful fallback)
        let stalls_frontend = group
            .add(&Builder::new(Hardware::STALLED_CYCLES_FRONTEND))
            .ok();
        let stalls_backend = group
            .add(&Builder::new(Hardware::STALLED_CYCLES_BACKEND))
            .ok();

        group.enable().map_err(|e| format!("group.enable: {}", e))?;

        Ok(PipelineInner {
            group,
            cycles,
            instructions,
            branches,
            branch_misses,
            stalls_frontend,
            stalls_backend,
        })
    }

    #[cfg(feature = "pmu")]
    fn read_metrics(&mut self) -> Result<PerfMetrics, String> {
        let inner = self.inner.as_mut()
            .ok_or("Pipeline counters not available on this system")?;

        let counts = inner.group.read()
            .map_err(|e| format!("group.read: {}", e))?;

        let cycles_raw = counts[&inner.cycles];
        let insns_raw = counts[&inner.instructions];
        let branches_raw = counts[&inner.branches];
        let branch_misses_raw = counts[&inner.branch_misses];

        // Apply multiplexing scaling if the group was time-shared
        let (enabled_ns, running_ns) = match (counts.time_enabled(), counts.time_running()) {
            (Some(e), Some(r)) => (e.as_nanos() as u64, r.as_nanos() as u64),
            _ => (1, 1),
        };
        let scale = |v: u64| crate::pmu::scale_counter(v, enabled_ns, running_ns);

        let cycles = scale(cycles_raw);
        let instructions = scale(insns_raw);
        let branches = scale(branches_raw);
        let branch_misses = scale(branch_misses_raw);

        let ipc = if cycles > 0 { instructions as f64 / cycles as f64 } else { 0.0 };
        let cpi = if instructions > 0 { cycles as f64 / instructions as f64 } else { 0.0 };
        let branch_miss_rate = if branches > 0 {
            branch_misses as f64 / branches as f64
        } else {
            0.0
        };

        // Stall fractions (percent of total cycles)
        let read_stall = |counter: &Option<Counter>| -> f64 {
            counter.as_ref()
                .and_then(|c| counts.get(c))
                .map(|e| {
                    let val = scale(e.value());
                    if cycles > 0 { (val as f64 / cycles as f64) * 100.0 } else { 0.0 }
                })
                .unwrap_or(0.0)
        };

        let frontend_pct = read_stall(&inner.stalls_frontend);
        let backend_pct = read_stall(&inner.stalls_backend);

        // Reset counters for next collection interval
        let _ = inner.group.reset();
        let _ = inner.group.enable();

        Ok(PerfMetrics {
            instructions,
            cycles,
            ipc,
            cpi,
            branches,
            branch_misses,
            branch_miss_rate,
            frontend_stalls_percent: frontend_pct,
            backend_stalls_percent: backend_pct,
            port_usage: vec![],
            uop_cache_hit_percent: 0.0,
        })
    }
}

impl Collector for PipelineCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            return self.read_metrics().map(CollectorData::Pipeline);
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for pipeline counters".to_string())
    }

    fn name(&self) -> &'static str {
        "pipeline"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        if let Some(inner) = self.inner.as_mut() {
            let _ = inner.group.reset();
            let _ = inner.group.enable();
        }
    }
}

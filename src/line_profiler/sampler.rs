//! Per-CPU IP sampling for multiple hardware PMU events.
//!
//! Opens one `perf_event` sampler per online CPU per event type (cycles, L1D miss,
//! LLC miss, branch miss, DTLB miss). Each sampler captures the instruction pointer
//! on overflow, enabling per-source-line attribution after DWARF resolution.
//!
//! Uses `any_pid() + one_cpu(N)` (the same approach as `perf record -p PID`) to
//! capture samples from ALL process threads, including rayon workers.

use hashbrown::HashMap;
use perf_event::events::{Cache, CacheId, CacheOp, CacheResult, Hardware};
use perf_event::{Builder, SampleFlag, SampleSkid};
use std::io;

/// Which hardware event to sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    Cycles,
    L1dMiss,
    LlcMiss,
    BranchMiss,
    DtlbMiss,
}

impl EventKind {
    pub const ALL: [EventKind; 5] = [
        EventKind::Cycles,
        EventKind::L1dMiss,
        EventKind::LlcMiss,
        EventKind::BranchMiss,
        EventKind::DtlbMiss,
    ];

    pub fn name(self) -> &'static str {
        match self {
            EventKind::Cycles => "cycles",
            EventKind::L1dMiss => "L1D-miss",
            EventKind::LlcMiss => "LLC-miss",
            EventKind::BranchMiss => "branch-miss",
            EventKind::DtlbMiss => "DTLB-miss",
        }
    }
}

/// One perf_event sampler bound to a specific CPU.
struct CpuSampler {
    sampler: perf_event::Sampler,
    #[allow(dead_code)]
    cpu: usize,
}

/// Per-event group of per-CPU samplers.
struct EventGroup {
    kind: EventKind,
    samplers: Vec<CpuSampler>,
}

/// All samplers across all events and all CPUs.
pub struct EventSamplers {
    groups: Vec<EventGroup>,
    our_pid: u32,
}

/// Configuration for sample periods per event.
#[derive(Debug, Clone)]
pub struct SamplerConfig {
    pub cycles_period: u64,
    pub l1d_period: u64,
    pub llc_period: u64,
    pub branch_period: u64,
    pub dtlb_period: u64,
    /// Ring buffer pages per sampler (each page = 4KB).
    pub ring_pages: usize,
}

impl Default for SamplerConfig {
    fn default() -> Self {
        Self {
            cycles_period: 1_000_000,  // ~4K samples/s/core at 4GHz
            l1d_period: 10_000,
            llc_period: 1_000,
            branch_period: 100_000,
            dtlb_period: 10_000,
            ring_pages: 16, // 64KB per sampler
        }
    }
}

impl SamplerConfig {
    fn period_for(&self, kind: EventKind) -> u64 {
        match kind {
            EventKind::Cycles => self.cycles_period,
            EventKind::L1dMiss => self.l1d_period,
            EventKind::LlcMiss => self.llc_period,
            EventKind::BranchMiss => self.branch_period,
            EventKind::DtlbMiss => self.dtlb_period,
        }
    }
}

/// Build a perf_event Builder for the given event kind.
fn make_builder(kind: EventKind, period: u64) -> Builder<'static> {
    let mut b = match kind {
        EventKind::Cycles => Builder::new(Hardware::CPU_CYCLES),
        EventKind::L1dMiss => Builder::new(Cache {
            which: CacheId::L1D,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        }),
        EventKind::LlcMiss => Builder::new(Cache {
            which: CacheId::LL,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        }),
        EventKind::BranchMiss => Builder::new(Hardware::BRANCH_MISSES),
        EventKind::DtlbMiss => Builder::new(Cache {
            which: CacheId::DTLB,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        }),
    };

    b.sample(SampleFlag::IP)
        .sample(SampleFlag::TID)
        .sample_period(period)
        .precise_ip(SampleSkid::RequestZero);

    b
}

impl EventSamplers {
    /// Open per-CPU samplers for all event types.
    ///
    /// Gracefully skips events or CPUs that fail to open (e.g., unsupported
    /// cache events on some hardware). Returns `Err` only if zero samplers
    /// could be opened across all events.
    pub fn open(config: &SamplerConfig) -> io::Result<Self> {
        let online_cpus = online_cpu_list();
        let our_pid = std::process::id();
        let mut groups = Vec::new();
        let mut total_opened = 0usize;

        for &kind in &EventKind::ALL {
            let period = config.period_for(kind);
            let mut samplers = Vec::new();

            for &cpu in &online_cpus {
                match open_one(kind, period, cpu, config.ring_pages) {
                    Ok(s) => {
                        samplers.push(CpuSampler { sampler: s, cpu });
                    }
                    Err(e) => {
                        // First CPU failure for an event → skip remaining CPUs for this event
                        if samplers.is_empty() {
                            eprintln!(
                                "[line-profiler] {} sampling unavailable on CPU {}: {}",
                                kind.name(),
                                cpu,
                                e
                            );
                            break;
                        }
                        // Non-first failure: just skip this CPU
                    }
                }
            }

            if !samplers.is_empty() {
                total_opened += samplers.len();
                groups.push(EventGroup { kind, samplers });
            }
        }

        if total_opened == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "line-profiler: could not open any PMU samplers (need perf_event_paranoid ≤ 0)",
            ));
        }

        eprintln!(
            "[line-profiler] {} events × {} CPUs = {} samplers active",
            groups.len(),
            online_cpus.len(),
            total_opened
        );

        Ok(Self { groups, our_pid })
    }

    /// Drain all ring buffers and return per-event IP histograms.
    ///
    /// Filters samples to only include our process's threads.
    /// Each histogram maps instruction_pointer → sample_count.
    pub fn drain_all(&mut self) -> HashMap<EventKind, HashMap<u64, u64>> {
        let mut result: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();

        for group in &mut self.groups {
            let hist = result.entry(group.kind).or_default();

            for cs in &mut group.samplers {
                while let Some(record) = cs.sampler.next_record() {
                    // PERF_RECORD_SAMPLE = 9
                    if record.ty() != 9 {
                        continue;
                    }
                    if let Ok(perf_event::data::Record::Sample(sample)) = record.parse_record() {
                        // Filter: only our process
                        if let Some(pid) = sample.pid() {
                            if pid != self.our_pid {
                                continue;
                            }
                        }
                        // Capture instruction pointer
                        if let Some(ip) = sample.ip() {
                            // Skip kernel IPs (shouldn't appear with exclude_kernel=true,
                            // but guard anyway)
                            if ip >= 0xFFFF_8000_0000_0000 {
                                continue;
                            }
                            *hist.entry(ip).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        result
    }

    /// Total number of active samplers.
    pub fn sampler_count(&self) -> usize {
        self.groups.iter().map(|g| g.samplers.len()).sum()
    }

    /// Which events are being sampled.
    pub fn active_events(&self) -> Vec<EventKind> {
        self.groups.iter().map(|g| g.kind).collect()
    }
}

/// Open a single per-CPU sampler for the given event.
fn open_one(
    kind: EventKind,
    period: u64,
    cpu: usize,
    ring_pages: usize,
) -> io::Result<perf_event::Sampler> {
    let mut builder = make_builder(kind, period);
    builder.any_pid().one_cpu(cpu);

    let counter = builder.build()?;
    let mut sampler = counter.sampled(ring_pages)?;
    sampler.enable()?;
    Ok(sampler)
}

/// Parse online CPUs from /sys/devices/system/cpu/online.
///
/// Format: "0-31" or "0-3,8-15" etc.
fn online_cpu_list() -> Vec<usize> {
    let text = match std::fs::read_to_string("/sys/devices/system/cpu/online") {
        Ok(t) => t,
        Err(_) => {
            // Fallback: assume 0..num_cpus
            return (0..num_cpus::get()).collect();
        }
    };

    let mut cpus = Vec::new();
    for part in text.trim().split(',') {
        if let Some((lo, hi)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (lo.parse::<usize>(), hi.parse::<usize>()) {
                cpus.extend(lo..=hi);
            }
        } else if let Ok(cpu) = part.parse::<usize>() {
            cpus.push(cpu);
        }
    }
    cpus
}

//! Per-CPU IP sampling for multiple hardware PMU events.
//!
//! Opens one `perf_event` sampler per online CPU per event type (cycles, L1D miss,
//! LLC miss, branch miss, DTLB miss). Each sampler captures the instruction pointer
//! on overflow, enabling per-source-line attribution after DWARF resolution.
//!
//! Uses `any_pid() + one_cpu(N)` (the same approach as `perf record -p PID`) to
//! capture samples from ALL process threads, including rayon workers.
//!
//! AMD Zen doesn't support generic `PERF_COUNT_HW_CACHE_*` events, so we fall back
//! to CPU-specific raw event codes when generic events fail.

use hashbrown::HashMap;
use perf_event::events::{Cache, CacheId, CacheOp, CacheResult, Hardware, Raw};
use perf_event::{Builder, SampleFlag};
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

/// A single PMU sample with timestamp — used for timeline visualization.
/// The `ts_ns` is the perf clock (typically CLOCK_MONOTONIC on modern kernels).
#[derive(Clone, Copy, Debug)]
pub struct TimestampedSample {
    pub ts_ns: u64,
    pub ip: u64,
    pub tid: u32,
    pub kind: EventKind,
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
            cycles_period: 1_000_000, // ~4K samples/s/core at 4GHz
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

// AMD Zen raw event codes for cache events.
// Generic PERF_COUNT_HW_CACHE_* events return ENOENT on AMD.
mod amd_raw {
    /// L1 Data Cache Misses (PMC event 0x41, unit mask 0x01)
    pub const L1D_MISS: u64 = 0x0141;
    /// L2 Cache Misses from DC Misses (PMC event 0x64, unit mask 0x01)
    pub const L2_MISS: u64 = 0x0164;
    /// Retired Branch Instructions Mispredicted (event 0xC3, umask 0x00)
    pub const BR_MISS_RETIRED: u64 = 0x00C3;
    /// L1 DTLB miss, L2 DTLB hit or miss (event 0x45, umask 0xFF)
    pub const DTLB_MISS: u64 = 0xFF45;
}

/// Try to build a sampler for the given event on the given CPU.
/// Attempts the generic perf event first, then falls back to AMD raw events.
fn open_one(
    kind: EventKind,
    period: u64,
    cpu: usize,
    ring_pages: usize,
) -> io::Result<perf_event::Sampler> {
    // Try generic event first
    if let Ok(s) = try_open(build_generic(kind, period), cpu, ring_pages) {
        return Ok(s);
    }
    // Fallback: AMD raw event (for cache events that fail with ENOENT on Zen)
    if let Some(raw_code) = amd_fallback(kind) {
        if let Ok(s) = try_open(build_raw(raw_code, period), cpu, ring_pages) {
            return Ok(s);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::Other,
        format!("{} not supported on this CPU", kind.name()),
    ))
}

fn try_open(
    mut builder: Builder<'static>,
    cpu: usize,
    ring_pages: usize,
) -> io::Result<perf_event::Sampler> {
    builder.any_pid().one_cpu(cpu);
    let counter = builder.build()?;
    let mut sampler = counter.sampled(ring_pages)?;
    sampler.enable()?;
    Ok(sampler)
}

/// Build a generic perf event builder (works on Intel, may fail on AMD for cache events).
/// Samples IP + TID + TIME for per-sample timestamps (aligned with CLOCK_MONOTONIC).
fn build_generic(kind: EventKind, period: u64) -> Builder<'static> {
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
        .sample(SampleFlag::TIME)
        .sample_period(period);
    b
}

/// Build a raw PMU event builder from a CPU-specific event code.
fn build_raw(code: u64, period: u64) -> Builder<'static> {
    let mut b = Builder::new(Raw::new(code));
    b.sample(SampleFlag::IP)
        .sample(SampleFlag::TID)
        .sample(SampleFlag::TIME)
        .sample_period(period);
    b
}

/// Return the AMD raw event code fallback for a given event kind.
fn amd_fallback(kind: EventKind) -> Option<u64> {
    match kind {
        EventKind::Cycles => None, // CPU_CYCLES should always work
        EventKind::L1dMiss => Some(amd_raw::L1D_MISS),
        EventKind::LlcMiss => Some(amd_raw::L2_MISS),
        EventKind::BranchMiss => Some(amd_raw::BR_MISS_RETIRED),
        EventKind::DtlbMiss => Some(amd_raw::DTLB_MISS),
    }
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
                    Err(_) => {
                        // First CPU failure → skip remaining CPUs for this event
                        if samplers.is_empty() {
                            eprintln!(
                                "[line-profiler] {} not available on this CPU",
                                kind.name(),
                            );
                            break;
                        }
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

        let event_names: Vec<&str> = groups.iter().map(|g| g.kind.name()).collect();
        eprintln!(
            "[line-profiler] {} active: [{}] × {} CPUs = {} samplers",
            groups.len(),
            event_names.join(", "),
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
                            // Skip kernel IPs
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

    /// Drain all ring buffers and return both IP histograms AND timestamped samples.
    ///
    /// The histograms are the same as `drain_all()` — per-event IP frequency maps.
    /// The timestamped samples provide per-sample timing for the timeline visualizer.
    /// Each sample's `ts_ns` comes from the kernel's perf clock (sample.time()).
    pub fn drain_all_timestamped(
        &mut self,
    ) -> (HashMap<EventKind, HashMap<u64, u64>>, Vec<TimestampedSample>) {
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut timestamped = Vec::new();

        for group in &mut self.groups {
            let hist = histograms.entry(group.kind).or_default();

            for cs in &mut group.samplers {
                while let Some(record) = cs.sampler.next_record() {
                    if record.ty() != 9 {
                        continue;
                    }
                    if let Ok(perf_event::data::Record::Sample(sample)) = record.parse_record() {
                        if let Some(pid) = sample.pid() {
                            if pid != self.our_pid {
                                continue;
                            }
                        }
                        if let Some(ip) = sample.ip() {
                            if ip >= 0xFFFF_8000_0000_0000 {
                                continue;
                            }
                            *hist.entry(ip).or_insert(0) += 1;

                            // Extract timestamp for timeline
                            if let Some(ts) = sample.time() {
                                let tid = sample.tid().unwrap_or(0);
                                timestamped.push(TimestampedSample {
                                    ts_ns: ts,
                                    ip,
                                    tid,
                                    kind: group.kind,
                                });
                            }
                        }
                    }
                }
            }
        }

        (histograms, timestamped)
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

/// Parse online CPUs from /sys/devices/system/cpu/online.
///
/// Format: "0-31" or "0-3,8-15" etc.
fn online_cpu_list() -> Vec<usize> {
    let text = match std::fs::read_to_string("/sys/devices/system/cpu/online") {
        Ok(t) => t,
        Err(_) => {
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

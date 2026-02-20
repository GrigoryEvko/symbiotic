//! Per-CPU IP sampling for high-frequency hardware PMU events.
//!
//! Opens one `perf_event` sampler per online CPU for cycles and L1D misses only.
//! Rare events (LLC miss, branch miss, DTLB miss) are captured by the BPF
//! perf_event path with period=1 (every single event) via zero-copy mmapable
//! arrays -- see `bpf/pmu_sample.bpf.c`.
//!
//! Uses `any_pid() + one_cpu(N)` (the same approach as `perf record -p PID`) to
//! capture samples from ALL process threads, including rayon workers.
//!
//! AMD Zen doesn't support generic `PERF_COUNT_HW_CACHE_*` events, so we fall back
//! to CPU-specific raw event codes when generic events fail.
//!
//! # Two Data Planes
//!
//! ```text
//! High-frequency (perf_event ring buffer):
//!   cycles (period=50K)     -> ~80K samples/s/core
//!   L1D-miss (period=100)   -> variable, depends on miss rate
//!
//! Rare events (BPF mmapable array, period=1):
//!   LLC-miss   -> every single miss, zero-copy from NMI
//!   branch-miss -> every single miss, zero-copy from NMI
//!   DTLB-miss  -> every single miss, zero-copy from NMI
//! ```

use hashbrown::HashMap;
use perf_event::events::{Cache, CacheId, CacheOp, CacheResult, Hardware, Raw};
use perf_event::{Builder, SampleFlag};
use std::fmt;
use std::io;

/// Page size (4KB on both x86_64 and aarch64 with 4K pages).
const PAGE_SIZE: usize = 4096;

/// Kernel virtual address space boundary -- IPs above this are kernel-space.
/// x86_64:  canonical high half starts at 0xFFFF800000000000
/// aarch64: TTBR1 (kernel) range starts at 0xFFFF000000000000 (48-bit VA)
#[cfg(target_arch = "x86_64")]
const KERNEL_ADDR_MIN: u64 = 0xFFFF_8000_0000_0000;
#[cfg(target_arch = "aarch64")]
const KERNEL_ADDR_MIN: u64 = 0xFFFF_0000_0000_0000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const KERNEL_ADDR_MIN: u64 = 0xFFFF_0000_0000_0000;

/// Approximate perf record size for our sample flags (IP + TID + TIME).
/// Header: 8 bytes, body: IP(8) + PID(4) + TID(4) + TIME(8) = 32 bytes total.
const APPROX_RECORD_SIZE: usize = 32;

/// Which hardware/software event to sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    Cycles,
    L1dMiss,
    LlcMiss,
    BranchMiss,
    DtlbMiss,
    /// AMD IBS-Op: precise micro-op sample (zero skid, exact instruction).
    IbsOp,
    /// AMD IBS-Fetch: instruction fetch sample (I-cache, I-TLB).
    IbsFetch,
    /// Major page fault: IP of the faulting load/store instruction.
    PageFaultMaj,
    /// CPU migration: IP where the task was running when moved to another core.
    CpuMigration,
    /// Alignment fault: IP of the misaligned memory access.
    AlignmentFault,
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl EventKind {
    /// All event types (used for IP histogram merging).
    pub const ALL: [EventKind; 10] = [
        EventKind::Cycles,
        EventKind::L1dMiss,
        EventKind::LlcMiss,
        EventKind::BranchMiss,
        EventKind::DtlbMiss,
        EventKind::IbsOp,
        EventKind::IbsFetch,
        EventKind::PageFaultMaj,
        EventKind::CpuMigration,
        EventKind::AlignmentFault,
    ];

    /// Events handled by the perf_event ring buffer path.
    pub const PERF_EVENT_PATH: [EventKind; 2] = [
        EventKind::Cycles,
        EventKind::L1dMiss,
    ];

    pub fn name(self) -> &'static str {
        match self {
            EventKind::Cycles => "cycles",
            EventKind::L1dMiss => "L1D-miss",
            EventKind::LlcMiss => "LLC-miss",
            EventKind::BranchMiss => "branch-miss",
            EventKind::DtlbMiss => "DTLB-miss",
            EventKind::IbsOp => "IBS-Op",
            EventKind::IbsFetch => "IBS-Fetch",
            EventKind::PageFaultMaj => "major-pagefault",
            EventKind::CpuMigration => "cpu-migration",
            EventKind::AlignmentFault => "alignment-fault",
        }
    }

    /// Convert BPF event_type u8 to EventKind.
    pub fn from_bpf_type(t: u8) -> Option<Self> {
        match t {
            0 => Some(EventKind::Cycles),
            1 => Some(EventKind::L1dMiss),
            2 => Some(EventKind::LlcMiss),
            3 => Some(EventKind::BranchMiss),
            4 => Some(EventKind::DtlbMiss),
            5 => Some(EventKind::IbsOp),
            6 => Some(EventKind::IbsFetch),
            7 => Some(EventKind::PageFaultMaj),
            8 => Some(EventKind::CpuMigration),
            9 => Some(EventKind::AlignmentFault),
            _ => None,
        }
    }

    /// Convert EventKind to BPF event_type u8.
    pub fn to_bpf_type(self) -> u8 {
        match self {
            EventKind::Cycles => 0,
            EventKind::L1dMiss => 1,
            EventKind::LlcMiss => 2,
            EventKind::BranchMiss => 3,
            EventKind::DtlbMiss => 4,
            EventKind::IbsOp => 5,
            EventKind::IbsFetch => 6,
            EventKind::PageFaultMaj => 7,
            EventKind::CpuMigration => 8,
            EventKind::AlignmentFault => 9,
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
/// Only handles cycles + L1D via perf_event ring buffers.
/// LLC/branch/DTLB are handled by BPF (see ebpf/controller.rs).
pub struct EventSamplers {
    groups: Vec<EventGroup>,
    our_pid: u32,
}

/// A single PMU sample with timestamp -- used for timeline visualization.
/// The `ts_ns` is the perf clock (typically CLOCK_MONOTONIC on modern kernels).
#[derive(Clone, Copy, Debug)]
pub struct TimestampedSample {
    pub ts_ns: u64,
    pub ip: u64,
    pub tid: u32,
    pub kind: EventKind,
}

/// Statistics from draining the ring buffers.
#[derive(Debug, Default)]
pub struct DrainStats {
    /// Total samples successfully captured across all events and CPUs.
    pub total_captured: u64,
    /// Total samples lost due to ring buffer overflow.
    pub total_lost: u64,
    /// Per-event breakdown: (kind, captured, lost).
    pub per_event: Vec<(EventKind, u64, u64)>,
}

impl DrainStats {
    /// Overall capture rate (0.0--1.0). Returns 1.0 if nothing was sampled.
    pub fn capture_rate(&self) -> f64 {
        let total = self.total_captured + self.total_lost;
        if total == 0 { 1.0 } else { self.total_captured as f64 / total as f64 }
    }
}

impl fmt::Display for DrainStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} captured, {} lost ({:.1}% rate)",
            self.total_captured,
            self.total_lost,
            self.capture_rate() * 100.0,
        )?;
        for &(kind, captured, lost) in &self.per_event {
            if captured > 0 || lost > 0 {
                write!(f, " | {}: {}/{}", kind.name(), captured, captured + lost)?;
            }
        }
        Ok(())
    }
}

/// Configuration for sample periods per event.
#[derive(Debug, Clone)]
pub struct SamplerConfig {
    pub cycles_period: u64,
    pub l1d_period: u64,
    /// Ring buffer pages per sampler (each page = 4KB).
    /// Must be a power of two. Total buffer = ring_pages * 4096 bytes.
    pub ring_pages: usize,
}

impl Default for SamplerConfig {
    fn default() -> Self {
        Self {
            cycles_period: 1_000_000, // ~4K samples/s/core at 4GHz
            l1d_period: 10_000,
            ring_pages: 32, // 128KB per sampler
        }
    }
}

impl SamplerConfig {
    /// Maximum fidelity for the perf_event path.
    ///
    /// Aggressive periods for cycles and L1D misses.
    /// LLC/branch/DTLB are period=1 via BPF -- not configured here.
    pub fn maximum_fidelity() -> Self {
        Self {
            cycles_period: 50_000,     // 20x more precise than default
            l1d_period: 100,           // 100x more precise than default
            ring_pages: 128,           // 512KB per sampler
        }
    }

    /// Return the sample period for the given event kind.
    ///
    /// For events handled by the perf_event path (Cycles, L1dMiss), returns
    /// the configured period. For BPF-path events, returns the period used
    /// by the BPF programs (informational only -- not used to configure
    /// perf_event samplers).
    pub fn period_for(&self, kind: EventKind) -> u64 {
        match kind {
            EventKind::Cycles => self.cycles_period,
            EventKind::L1dMiss => self.l1d_period,
            // BPF path: rare hardware events (period=1, every single event)
            EventKind::LlcMiss | EventKind::BranchMiss | EventKind::DtlbMiss => 1,
            // AMD IBS (BPF path, period=100K dispatched ops/fetches)
            EventKind::IbsOp | EventKind::IbsFetch => 100_000,
            // Software events (period=1, every single event)
            EventKind::PageFaultMaj | EventKind::CpuMigration | EventKind::AlignmentFault => 1,
        }
    }
}

// --- Architecture-specific raw PMU event codes ---

/// AMD Zen raw event codes (generic PERF_COUNT_HW_CACHE_* returns ENOENT).
#[cfg(target_arch = "x86_64")]
mod raw_events {
    /// L1 Data Cache Misses (PMC event 0x41, unit mask 0x01)
    pub const L1D_MISS: u64 = 0x0141;
}

/// ARM PMUv3 architectural event codes (ARMv8.0+, Cortex-A53/A72+).
#[cfg(target_arch = "aarch64")]
mod raw_events {
    /// L1D_CACHE_REFILL -- L1 data cache refill (miss)
    pub const L1D_MISS: u64 = 0x0003;
}

/// Try to build a sampler for the given event on the given CPU.
/// Attempts the generic perf event first, then falls back to arch-specific raw events.
fn open_one(
    kind: EventKind,
    period: u64,
    cpu: usize,
    ring_buffer_bytes: usize,
) -> io::Result<perf_event::Sampler> {
    // Try generic event first
    if let Ok(s) = try_open(build_generic(kind, period), cpu, ring_buffer_bytes) {
        return Ok(s);
    }
    // Fallback: architecture-specific raw event
    if let Some(raw_code) = raw_fallback(kind) {
        if let Ok(s) = try_open(build_raw(raw_code, period), cpu, ring_buffer_bytes) {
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
    ring_buffer_bytes: usize,
) -> io::Result<perf_event::Sampler> {
    builder.any_pid().one_cpu(cpu);
    let counter = builder.build()?;
    let mut sampler = counter.sampled(ring_buffer_bytes)?;
    sampler.enable()?;
    Ok(sampler)
}

/// Build a generic perf event builder (works on Intel, may fail on AMD for cache events).
/// Samples IP + TID + TIME for per-sample timestamps (aligned with CLOCK_MONOTONIC).
///
/// Only Cycles and L1dMiss are valid here. Other event kinds trigger a
/// debug assertion failure in debug builds and fall through to Cycles in
/// release (which will be rejected by the raw-fallback path anyway).
fn build_generic(kind: EventKind, period: u64) -> Builder<'static> {
    let mut b = match kind {
        EventKind::Cycles => Builder::new(Hardware::CPU_CYCLES),
        EventKind::L1dMiss => Builder::new(Cache {
            which: CacheId::L1D,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        }),
        other => {
            debug_assert!(
                false,
                "build_generic called with BPF-path event {other:?} -- this is a bug"
            );
            // Fallback to cycles so the raw-fallback path can reject it
            Builder::new(Hardware::CPU_CYCLES)
        }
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

/// Return architecture-specific raw event code fallback.
/// x86_64: AMD Zen raw codes. aarch64: ARM PMUv3 architectural events.
fn raw_fallback(kind: EventKind) -> Option<u64> {
    match kind {
        EventKind::Cycles => None, // CPU_CYCLES works on all architectures
        EventKind::L1dMiss => Some(raw_events::L1D_MISS),
        // LLC/branch/DTLB handled by BPF path
        _ => None,
    }
}

impl EventSamplers {
    /// Open per-CPU samplers for cycles + L1D misses only.
    ///
    /// LLC/branch/DTLB are captured by BPF perf_event programs with period=1,
    /// writing to a shared mmapable circular buffer (see bpf/pmu_sample.bpf.c).
    pub fn open(config: &SamplerConfig) -> io::Result<Self> {
        let online_cpus = online_cpu_list();
        let our_pid = std::process::id();
        let mut groups = Vec::new();
        let mut total_opened = 0usize;

        let ring_buffer_bytes = config.ring_pages * PAGE_SIZE;

        // Only open samplers for high-frequency events (cycles + L1D)
        for &kind in &EventKind::PERF_EVENT_PATH {
            let period = config.period_for(kind);
            let mut samplers = Vec::new();

            for &cpu in &online_cpus {
                match open_one(kind, period, cpu, ring_buffer_bytes) {
                    Ok(s) => {
                        samplers.push(CpuSampler { sampler: s, cpu });
                    }
                    Err(_) => {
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
                "line-profiler: could not open any PMU samplers (need perf_event_paranoid <= 0)",
            ));
        }

        let event_names: Vec<&str> = groups.iter().map(|g| g.kind.name()).collect();
        let buf_kb = ring_buffer_bytes / 1024;
        let records_per_cpu = ring_buffer_bytes / APPROX_RECORD_SIZE;
        eprintln!(
            "[line-profiler] perf_event path: [{}] x {} CPUs = {} samplers ({}KB buf, ~{} records/CPU)",
            event_names.join(", "),
            online_cpus.len(),
            total_opened,
            buf_kb,
            records_per_cpu,
        );
        eprintln!(
            "[line-profiler] BPF path: [LLC-miss, branch-miss, DTLB-miss] x {} CPUs (period=1, zero-copy)",
            online_cpus.len(),
        );

        Ok(Self { groups, our_pid })
    }

    /// Drain all ring buffers: IP histograms + timestamped samples + loss stats.
    ///
    /// Filters samples to only include our process's threads and discards
    /// kernel-space IPs. Detects `PERF_RECORD_LOST` to report ring buffer
    /// overflow.
    ///
    /// The returned timestamped samples are sorted by `ts_ns` (ascending)
    /// so consumers can rely on monotonic ordering for timeline rendering.
    /// Samples from different CPUs may have been produced in interleaved
    /// timestamp order; the final sort merges them correctly.
    pub fn drain_all_timestamped(
        &mut self,
    ) -> (HashMap<EventKind, HashMap<u64, u64>>, Vec<TimestampedSample>, DrainStats) {
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut timestamped = Vec::new();
        let mut stats = DrainStats::default();

        for group in &mut self.groups {
            let hist = histograms.entry(group.kind).or_default();
            let mut captured = 0u64;
            let mut lost = 0u64;

            for cs in &mut group.samplers {
                while let Some(record) = cs.sampler.next_record() {
                    match record.ty() {
                        // PERF_RECORD_SAMPLE = 9
                        9 => {
                            if let Ok(perf_event::data::Record::Sample(sample)) = record.parse_record() {
                                if let Some(pid) = sample.pid() {
                                    if pid != self.our_pid {
                                        continue;
                                    }
                                }
                                if let Some(ip) = sample.ip() {
                                    if ip >= KERNEL_ADDR_MIN {
                                        continue;
                                    }
                                    *hist.entry(ip).or_insert(0) += 1;
                                    captured += 1;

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
                        // PERF_RECORD_LOST = 2
                        2 => {
                            if let Ok(perf_event::data::Record::Lost(l)) = record.parse_record() {
                                lost += l.lost;
                            }
                        }
                        _ => {}
                    }
                }
            }

            stats.per_event.push((group.kind, captured, lost));
            stats.total_captured += captured;
            stats.total_lost += lost;
        }

        // Sort by timestamp so consumers get monotonic ordering across CPUs
        timestamped.sort_unstable_by_key(|s| s.ts_ns);

        (histograms, timestamped, stats)
    }

    /// Total number of active samplers.
    pub fn sampler_count(&self) -> usize {
        self.groups.iter().map(|g| g.samplers.len()).sum()
    }

    /// Which events are being sampled via the perf_event path.
    #[allow(dead_code)]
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
    parse_cpu_list(&text)
}

/// Parse a CPU list string (e.g. "0-3,8-15,20") into a sorted vec of CPU indices.
fn parse_cpu_list(text: &str) -> Vec<usize> {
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

#[cfg(test)]
mod tests {
    use super::*;

    // --- EventKind tests ---

    #[test]
    fn event_kind_bpf_type_roundtrip() {
        for &kind in &EventKind::ALL {
            let bpf = kind.to_bpf_type();
            let back = EventKind::from_bpf_type(bpf)
                .unwrap_or_else(|| panic!("from_bpf_type({bpf}) returned None for {kind:?}"));
            assert_eq!(kind, back, "roundtrip failed for {kind:?}");
        }
    }

    #[test]
    fn event_kind_from_bpf_type_invalid() {
        assert!(EventKind::from_bpf_type(10).is_none());
        assert!(EventKind::from_bpf_type(255).is_none());
    }

    #[test]
    fn event_kind_all_has_correct_count() {
        assert_eq!(EventKind::ALL.len(), 10);
    }

    #[test]
    fn event_kind_all_bpf_values_are_sequential() {
        for (i, &kind) in EventKind::ALL.iter().enumerate() {
            assert_eq!(
                kind.to_bpf_type() as usize,
                i,
                "BPF type for {kind:?} should be {i}"
            );
        }
    }

    #[test]
    fn event_kind_display() {
        assert_eq!(format!("{}", EventKind::Cycles), "cycles");
        assert_eq!(format!("{}", EventKind::LlcMiss), "LLC-miss");
    }

    #[test]
    fn event_kind_perf_event_path_contains_only_supported() {
        for &kind in &EventKind::PERF_EVENT_PATH {
            assert!(
                matches!(kind, EventKind::Cycles | EventKind::L1dMiss),
                "PERF_EVENT_PATH should only contain Cycles and L1dMiss, got {kind:?}"
            );
        }
    }

    // --- SamplerConfig tests ---

    #[test]
    fn sampler_config_default_values() {
        let cfg = SamplerConfig::default();
        assert_eq!(cfg.cycles_period, 1_000_000);
        assert_eq!(cfg.l1d_period, 10_000);
        assert_eq!(cfg.ring_pages, 32);
        assert!(cfg.ring_pages.is_power_of_two());
    }

    #[test]
    fn sampler_config_maximum_fidelity() {
        let cfg = SamplerConfig::maximum_fidelity();
        assert_eq!(cfg.cycles_period, 50_000);
        assert_eq!(cfg.l1d_period, 100);
        assert_eq!(cfg.ring_pages, 128);
        assert!(cfg.ring_pages.is_power_of_two());
        // Maximum fidelity should have shorter periods than default
        let default = SamplerConfig::default();
        assert!(cfg.cycles_period < default.cycles_period);
        assert!(cfg.l1d_period < default.l1d_period);
        assert!(cfg.ring_pages > default.ring_pages);
    }

    #[test]
    fn sampler_config_period_for_perf_event_path() {
        let cfg = SamplerConfig::maximum_fidelity();
        assert_eq!(cfg.period_for(EventKind::Cycles), 50_000);
        assert_eq!(cfg.period_for(EventKind::L1dMiss), 100);
    }

    #[test]
    fn sampler_config_period_for_bpf_events() {
        let cfg = SamplerConfig::default();
        assert_eq!(cfg.period_for(EventKind::LlcMiss), 1);
        assert_eq!(cfg.period_for(EventKind::BranchMiss), 1);
        assert_eq!(cfg.period_for(EventKind::DtlbMiss), 1);
    }

    #[test]
    fn sampler_config_period_for_ibs() {
        let cfg = SamplerConfig::default();
        assert_eq!(cfg.period_for(EventKind::IbsOp), 100_000);
        assert_eq!(cfg.period_for(EventKind::IbsFetch), 100_000);
    }

    #[test]
    fn sampler_config_period_for_software_events() {
        let cfg = SamplerConfig::default();
        assert_eq!(cfg.period_for(EventKind::PageFaultMaj), 1);
        assert_eq!(cfg.period_for(EventKind::CpuMigration), 1);
        assert_eq!(cfg.period_for(EventKind::AlignmentFault), 1);
    }

    // --- DrainStats tests ---

    #[test]
    fn drain_stats_capture_rate_zero_samples() {
        let stats = DrainStats::default();
        assert!((stats.capture_rate() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn drain_stats_capture_rate_no_loss() {
        let stats = DrainStats {
            total_captured: 1000,
            total_lost: 0,
            per_event: vec![],
        };
        assert!((stats.capture_rate() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn drain_stats_capture_rate_50_percent_loss() {
        let stats = DrainStats {
            total_captured: 500,
            total_lost: 500,
            per_event: vec![],
        };
        assert!((stats.capture_rate() - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn drain_stats_capture_rate_all_lost() {
        let stats = DrainStats {
            total_captured: 0,
            total_lost: 1000,
            per_event: vec![],
        };
        assert!((stats.capture_rate() - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn drain_stats_display() {
        let stats = DrainStats {
            total_captured: 900,
            total_lost: 100,
            per_event: vec![
                (EventKind::Cycles, 800, 80),
                (EventKind::L1dMiss, 100, 20),
            ],
        };
        let display = format!("{stats}");
        assert!(display.contains("900 captured"));
        assert!(display.contains("100 lost"));
        assert!(display.contains("90.0%"));
        assert!(display.contains("cycles"));
        assert!(display.contains("L1D-miss"));
    }

    // --- TimestampedSample tests ---

    #[test]
    fn timestamped_sample_clone_copy() {
        let s = TimestampedSample {
            ts_ns: 12345,
            ip: 0x7fff_dead_beef,
            tid: 42,
            kind: EventKind::Cycles,
        };
        let copied = s;
        assert_eq!(copied.ts_ns, 12345);
        assert_eq!(copied.ip, 0x7fff_dead_beef);
        assert_eq!(copied.tid, 42);
        assert_eq!(copied.kind, EventKind::Cycles);
    }

    // --- parse_cpu_list tests ---

    #[test]
    fn parse_cpu_list_single_range() {
        assert_eq!(parse_cpu_list("0-3"), vec![0, 1, 2, 3]);
    }

    #[test]
    fn parse_cpu_list_multiple_ranges() {
        assert_eq!(parse_cpu_list("0-3,8-11"), vec![0, 1, 2, 3, 8, 9, 10, 11]);
    }

    #[test]
    fn parse_cpu_list_single_cpu() {
        assert_eq!(parse_cpu_list("5"), vec![5]);
    }

    #[test]
    fn parse_cpu_list_mixed() {
        assert_eq!(parse_cpu_list("0-2,5,8-9"), vec![0, 1, 2, 5, 8, 9]);
    }

    #[test]
    fn parse_cpu_list_with_newline() {
        assert_eq!(parse_cpu_list("0-31\n"), (0..=31).collect::<Vec<_>>());
    }

    #[test]
    fn parse_cpu_list_empty() {
        assert_eq!(parse_cpu_list(""), Vec::<usize>::new());
    }

    #[test]
    fn parse_cpu_list_whitespace() {
        assert_eq!(parse_cpu_list("  0-3  \n"), vec![0, 1, 2, 3]);
    }

    // --- Kernel address filter tests ---

    #[test]
    fn kernel_addr_min_is_high_half() {
        // Verify the constant filters kernel-space addresses correctly
        let kernel_ip: u64 = 0xFFFF_FFFF_FFFF_FFFF;
        assert!(kernel_ip >= KERNEL_ADDR_MIN);
        assert!(0x0000_7FFF_FFFF_FFFF < KERNEL_ADDR_MIN);
        // Typical userspace address
        assert!(0x0000_5555_5555_5555 < KERNEL_ADDR_MIN);
    }

    // --- Event names are unique ---

    #[test]
    fn event_names_are_unique() {
        let mut names: Vec<&str> = EventKind::ALL.iter().map(|k| k.name()).collect();
        let original_len = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), original_len, "Duplicate event names detected");
    }
}

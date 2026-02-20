//! BPF map key/value types matching `bpf/common.h`.
//!
//! These `#[repr(C)]` structs have identical layout to the C-side
//! definitions. Aya reads/writes them directly via the `Pod` trait.

#[cfg(feature = "ebpf")]
use aya::Pod;

/// Off-CPU aggregation key: stack trace + thread ID.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Hash, Eq, PartialEq)]
pub struct OffCpuKey {
    pub stack_id: i32,
    pub tid: u32,
}

#[cfg(feature = "ebpf")]
unsafe impl Pod for OffCpuKey {}

/// Off-CPU aggregation value: total nanoseconds, event count, max duration.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct OffCpuVal {
    pub total_ns: u64,
    pub count: u64,
    pub max_ns: u64,
}

#[cfg(feature = "ebpf")]
unsafe impl Pod for OffCpuVal {}

/// Per-syscall latency statistics.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct SyscallStats {
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub min_ns: u64,
}

#[cfg(feature = "ebpf")]
unsafe impl Pod for SyscallStats {}

/// Lock contention key: futex address + stack at contention site.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Hash, Eq, PartialEq)]
pub struct LockKey {
    pub addr: u64,
    pub stack_id: i32,
    pub _pad: u32,
}

#[cfg(feature = "ebpf")]
unsafe impl Pod for LockKey {}

/// Lock contention value: total wait time, event count, max single wait.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct LockVal {
    pub total_wait_ns: u64,
    pub count: u64,
    pub max_wait_ns: u64,
}

#[cfg(feature = "ebpf")]
unsafe impl Pod for LockVal {}

// ─── Zero-copy timeline types (mmap'd circular buffers) ───────────

/// Number of events per timeline category. Must match TIMELINE_CAPACITY in common.h.
pub const TIMELINE_CAPACITY: usize = 4096;
pub const TIMELINE_MASK: u64 = (TIMELINE_CAPACITY as u64) - 1;

/// Circular buffer header. `write_idx` is atomically incremented by BPF.
/// Padded to 64 bytes (one cache line) so events array starts aligned.
/// Layout matches `struct timeline_header` in bpf/common.h.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, Default)]
pub struct TimelineHeader {
    pub write_idx: u64,
    pub _pad: [u64; 7],
}

/// Sched switch event. `ts_ns` written last by BPF (non-zero = complete).
/// Layout matches `struct timeline_sched_event` in bpf/common.h.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct TimelineSchedEvent {
    pub off_cpu_ns: u64,
    pub tid: u32,
    pub on_cpu: u32,
    pub ts_ns: u64,
}

/// Syscall completion event. `ts_ns` written last.
/// Layout matches `struct timeline_syscall_event` in bpf/common.h.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct TimelineSyscallEvent {
    pub duration_ns: u64,
    pub tid: u32,
    pub syscall_nr: u32,
    pub ts_ns: u64,
}

/// Lock contention event. `ts_ns` written last.
/// Layout matches `struct timeline_lock_event` in bpf/common.h.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct TimelineLockEvent {
    pub futex_addr: u64,
    pub wait_ns: u64,
    pub tid: u32,
    pub _pad: u32,
    pub ts_ns: u64,
}

/// Full sched timeline buffer (header + 4096 events).
/// Directly mmap'd from BPF — read via volatile loads.
#[repr(C)]
pub struct SchedTimeline {
    pub hdr: TimelineHeader,
    pub events: [TimelineSchedEvent; TIMELINE_CAPACITY],
}

/// Full syscall timeline buffer.
#[repr(C)]
pub struct SyscallTimeline {
    pub hdr: TimelineHeader,
    pub events: [TimelineSyscallEvent; TIMELINE_CAPACITY],
}

/// Full lock timeline buffer.
#[repr(C)]
pub struct LockTimeline {
    pub hdr: TimelineHeader,
    pub events: [TimelineLockEvent; TIMELINE_CAPACITY],
}

// ─── Zero-copy PMU sample types (BPF perf_event → mmap'd buffer) ────

/// Number of PMU sample events per buffer. Must match PMU_SAMPLE_CAPACITY in common.h.
pub const PMU_SAMPLE_CAPACITY: usize = 32768;
pub const PMU_SAMPLE_MASK: u64 = (PMU_SAMPLE_CAPACITY as u64) - 1;

/// PMU sample event captured by BPF perf_event program.
/// event_type: 0=cycles, 1=L1D, 2=LLC, 3=branch, 4=DTLB, 5=IBS-Op, 6=IBS-Fetch, 7=pgfault, 8=migrate, 9=align
/// `ts_ns` written last by BPF (non-zero = complete).
/// Layout matches `struct pmu_sample_event` in bpf/common.h.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct PmuSampleBpfEvent {
    pub ip: u64,
    pub tid: u32,
    pub event_type: u8,
    pub _pad: [u8; 3],
    pub ts_ns: u64,
}

/// Full PMU sample timeline buffer (header + 32768 events).
/// Directly mmap'd from BPF — read via volatile loads.
#[repr(C)]
pub struct PmuSampleTimeline {
    pub hdr: TimelineHeader,
    pub events: [PmuSampleBpfEvent; PMU_SAMPLE_CAPACITY],
}

const _: () = {
    assert!(std::mem::size_of::<TimelineHeader>() == 64);
    assert!(std::mem::size_of::<TimelineSchedEvent>() == 24);
    assert!(std::mem::size_of::<TimelineSyscallEvent>() == 24);
    assert!(std::mem::size_of::<TimelineLockEvent>() == 32);
    assert!(std::mem::size_of::<PmuSampleBpfEvent>() == 24);
    assert!(std::mem::size_of::<SchedTimeline>() == 64 + 24 * TIMELINE_CAPACITY);
    assert!(std::mem::size_of::<SyscallTimeline>() == 64 + 24 * TIMELINE_CAPACITY);
    assert!(std::mem::size_of::<LockTimeline>() == 64 + 32 * TIMELINE_CAPACITY);
    assert!(std::mem::size_of::<PmuSampleTimeline>() == 64 + 24 * PMU_SAMPLE_CAPACITY);
};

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

//! PMU (Performance Monitoring Unit) collector coordination
//!
//! Orchestrates hardware performance counter collection:
//! - CPU pipeline metrics (IPC, stalls, branch prediction)
//! - Cache hierarchy (L1/L2/L3/TLB)
//! - SIMD instruction utilization (best-effort)
//! - Memory bandwidth (via /proc/vmstat fallback)

pub mod cache_hierarchy;
pub mod pipeline;
pub mod bandwidth;
pub mod simd;
pub mod aggressive_config;
pub mod energy;
pub mod mem_latency;
pub mod process_wide;

#[cfg(target_arch = "aarch64")]
pub mod arm_events;

/// CPU vendor/architecture detected from /proc/cpuinfo
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuVendor {
    Intel,
    Amd,
    /// ARM implementer (Cortex, Neoverse, Apple Silicon under Linux, etc.)
    Arm,
    Unknown,
}

/// Detect CPU vendor from /proc/cpuinfo.
///
/// On x86_64: parses `vendor_id` field (GenuineIntel, AuthenticAMD).
/// On aarch64: parses `CPU implementer` field (0x41=ARM, 0x51=Qualcomm, etc.).
pub fn detect_cpu_vendor() -> CpuVendor {
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            // x86_64: "vendor_id	: GenuineIntel"
            if line.starts_with("vendor_id") {
                if line.contains("GenuineIntel") {
                    return CpuVendor::Intel;
                } else if line.contains("AuthenticAMD") {
                    return CpuVendor::Amd;
                }
                break;
            }
            // aarch64: "CPU implementer	: 0x41" (ARM), "0x51" (Qualcomm), etc.
            if line.starts_with("CPU implementer") {
                return CpuVendor::Arm;
            }
        }
    }
    CpuVendor::Unknown
}

/// Scale a raw counter value by the multiplexing ratio.
///
/// When multiple counter groups share limited hardware PMU registers,
/// the kernel time-shares them. `time_enabled` is how long the counter
/// was supposed to be counting, `time_running` is how long it actually was.
/// The scaled value = raw * (enabled / running).
pub fn scale_counter(raw: u64, time_enabled_ns: u64, time_running_ns: u64) -> u64 {
    if time_running_ns == 0 || time_running_ns >= time_enabled_ns {
        return raw;
    }
    ((raw as f64) * (time_enabled_ns as f64 / time_running_ns as f64)) as u64
}

/// Intel-specific raw event codes for model-specific counters
#[cfg(target_arch = "x86_64")]
pub mod intel_events {
    // L2 requests (Skylake+)
    pub const L2_RQSTS_ALL_DEMAND_DATA_RD: u64 = 0xE124;
    pub const L2_RQSTS_DEMAND_DATA_RD_MISS: u64 = 0x2124;

    // FP_ARITH_INST_RETIRED sub-events (Skylake+)
    pub const FP_ARITH_SCALAR_DOUBLE: u64 = 0x01C7;
    pub const FP_ARITH_SCALAR_SINGLE: u64 = 0x02C7;
    pub const FP_ARITH_128B_PACKED: u64 = 0x04C7;
    pub const FP_ARITH_256B_PACKED: u64 = 0x08C7;
    pub const FP_ARITH_512B_PACKED: u64 = 0x10C7;

    // Top-Down events
    pub const IDQ_UOPS_NOT_DELIVERED_CORE: u64 = 0x019C;
    pub const UOPS_ISSUED_ANY: u64 = 0x010E;
    pub const UOPS_RETIRED_RETIRE_SLOTS: u64 = 0x02C2;
    pub const INT_MISC_RECOVERY_CYCLES: u64 = 0x01AD;
}

/// AMD-specific raw event codes
#[cfg(target_arch = "x86_64")]
pub mod amd_events {
    // L2 cache (Zen 2+)
    pub const L2_CACHE_ACCESSES_FROM_DC_MISSES: u64 = 0x0064;
    pub const L2_CACHE_MISSES_FROM_DC_MISSES: u64 = 0x0164;

    // FP operations (Zen)
    pub const FP_RETD_SSE_AVX_OPS: u64 = 0x0003;
}

/// Types of cache levels
#[derive(Debug, Clone, Copy)]
pub enum CacheLevel {
    L1D,
    L1I,
    L2,
    L3,
    DTLB,
    ITLB,
}

/// Per-span PMU counter snapshot
#[derive(Default, Clone, Debug)]
pub struct SpanCounters {
    pub duration_ns: u64,
    pub instructions: u64,
    pub cycles: u64,
    pub l1d_misses: u64,
    pub l2_misses: u64,
    pub l3_misses: u64,
    pub branch_misses: u64,
}

/// Global system-wide counter snapshot
#[derive(Clone, Debug)]
pub struct GlobalCounters {
    pub timestamp: std::time::Instant,
    pub instructions: u64,
    pub cycles: u64,
    pub ipc: f64,
    pub l1d_miss_rate: f64,
    pub l3_miss_rate: f64,
    pub branch_miss_rate: f64,
}

impl Default for GlobalCounters {
    fn default() -> Self {
        Self {
            timestamp: std::time::Instant::now(),
            instructions: 0,
            cycles: 0,
            ipc: 0.0,
            l1d_miss_rate: 0.0,
            l3_miss_rate: 0.0,
            branch_miss_rate: 0.0,
        }
    }
}

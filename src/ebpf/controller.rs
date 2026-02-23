//! eBPF program loader and lifecycle management.
//!
//! Loads compiled BPF object files via aya, sets up PID filtering,
//! attaches to tracepoints/perf_events, and populates the TID set for sched_switch.

#[cfg(feature = "ebpf")]
use aya::{Btf, Ebpf, EbpfLoader};
#[cfg(feature = "ebpf")]
use aya::programs::{TracePoint, BtfTracePoint};
#[cfg(feature = "ebpf")]
use aya::maps::HashMap as AyaHashMap;

/// Include a BPF object file with 8-byte alignment.
///
/// `include_bytes!()` returns `&[u8]` with alignment 1, but the `object`
/// crate's ELF parser casts the data to `FileHeader64` which requires
/// 8-byte alignment. Without this wrapper, BPF loading fails with
/// "Invalid ELF header size or alignment" on some linker layouts.
#[cfg(feature = "ebpf")]
macro_rules! include_bytes_aligned {
    ($path:expr) => {{
        #[repr(C)]
        struct Aligned<A, B: ?Sized> {
            _align: [A; 0],
            bytes: B,
        }
        static DATA: &Aligned<u64, [u8]> = &Aligned {
            _align: [],
            bytes: *include_bytes!($path),
        };
        &DATA.bytes
    }};
}

/// Runtime-configurable BPF map sizes.
///
/// Overrides compile-time constants via `EbpfLoader::map_max_entries()`.
/// Useful for tuning memory footprint: stack trace maps dominate at
/// ~16MB each (16384 entries × 127 frames × 8B).
#[derive(Clone, Debug)]
pub struct BpfMapConfig {
    /// Max entries for hash maps (offcpu, switch_start, our_tids, etc.).
    /// Default: 65536. Reduce on memory-constrained systems.
    pub hash_map_entries: u32,
    /// Max entries for stack trace maps (sched stacks, lock stacks).
    /// Default: 16384. Each entry = 127 frames × 8B = 1016B.
    pub stack_trace_entries: u32,
}

impl Default for BpfMapConfig {
    fn default() -> Self {
        Self {
            hash_map_entries: 65536,
            stack_trace_entries: 16384,
        }
    }
}

/// Loaded BPF program set. Each program is independent and can fail
/// gracefully — the organism degrades but doesn't die.
#[cfg(feature = "ebpf")]
pub struct LoadedPrograms {
    pub sched: Option<Ebpf>,
    pub syscall: Option<Ebpf>,
    pub lock: Option<Ebpf>,
    pub pmu: Option<Ebpf>,
}

#[cfg(feature = "ebpf")]
impl LoadedPrograms {
    /// Load all BPF programs, injecting our PID as the filter.
    /// Each program loads independently — partial success is OK.
    pub fn load(pid: u32) -> Self {
        Self::load_with_config(pid, &BpfMapConfig::default())
    }

    /// Load with custom map sizes for memory tuning.
    pub fn load_with_config(pid: u32, map_cfg: &BpfMapConfig) -> Self {
        let sched = Self::load_sched(pid, map_cfg);
        let syscall = Self::load_syscall(pid, map_cfg);
        let lock = Self::load_lock(pid, map_cfg);
        let pmu = Self::load_pmu(pid);

        let active = sched.is_some() as usize
            + syscall.is_some() as usize
            + lock.is_some() as usize
            + pmu.is_some() as usize;
        if active == 0 {
            eprintln!("[symbiot] All eBPF programs failed to load — kernel-side profiling disabled");
        }

        Self { sched, syscall, lock, pmu }
    }

    /// Load sched_switch: try BTF tracepoint first (lower overhead, CO-RE),
    /// fall back to legacy tracepoint if BTF isn't available.
    fn load_sched(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        // Try tp_btf first (~30% less overhead, typed args, CO-RE portable)
        if let Some(bpf) = Self::load_sched_tp_btf(pid, map_cfg) {
            return Some(bpf);
        }

        // Fallback: legacy tracepoint (works on all kernels)
        Self::load_sched_tracepoint(pid, map_cfg)
    }

    fn load_sched_tp_btf(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sched_tp_btf.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .set_max_entries("switch_start", map_cfg.hash_map_entries)
            .set_max_entries("switch_stack", map_cfg.hash_map_entries)
            .set_max_entries("offcpu", map_cfg.hash_map_entries)
            .set_max_entries("our_tids", map_cfg.hash_map_entries)
            .set_max_entries("stacks", map_cfg.stack_trace_entries)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] sched tp_btf load failed: {e} (detail: {e:?}) — trying legacy tracepoint");
                return None;
            }
        };

        let btf = match Btf::from_sys_fs() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] BTF not available: {e} — trying legacy tracepoint");
                return None;
            }
        };

        if let Err(e) = attach_btf_tracepoint(&mut bpf, "handle_sched_switch_btf", "sched_switch", &btf)
        {
            eprintln!("[symbiot] sched tp_btf attach failed: {e} — trying legacy tracepoint");
            return None;
        }

        if let Err(e) = populate_our_tids(&mut bpf) {
            eprintln!("[symbiot] our_tids populate warning: {e}");
        }

        eprintln!("[symbiot] sched_switch: attached via tp_btf (BTF tracepoint, lower overhead)");
        Some(bpf)
    }

    fn load_sched_tracepoint(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sched_switch.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .set_max_entries("switch_start", map_cfg.hash_map_entries)
            .set_max_entries("switch_stack", map_cfg.hash_map_entries)
            .set_max_entries("offcpu", map_cfg.hash_map_entries)
            .set_max_entries("our_tids", map_cfg.hash_map_entries)
            .set_max_entries("stacks", map_cfg.stack_trace_entries)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] sched_switch load failed: {e}");
                return None;
            }
        };

        if let Err(e) = attach_tracepoint(&mut bpf, "handle_sched_switch", "sched", "sched_switch")
        {
            eprintln!("[symbiot] sched_switch attach failed: {e}");
            return None;
        }

        if let Err(e) = populate_our_tids(&mut bpf) {
            eprintln!("[symbiot] our_tids populate warning: {e}");
        }

        eprintln!("[symbiot] sched_switch: attached via tracepoint (legacy path)");
        Some(bpf)
    }

    /// Load syscall latency: try BTF tracepoints first, fall back to legacy.
    fn load_syscall(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        if let Some(bpf) = Self::load_syscall_tp_btf(pid, map_cfg) {
            return Some(bpf);
        }
        Self::load_syscall_tracepoint(pid, map_cfg)
    }

    fn load_syscall_tp_btf(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/syscall_tp_btf.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .set_max_entries("syscall_start", map_cfg.hash_map_entries)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] syscall tp_btf load failed: {e} — trying legacy tracepoint");
                return None;
            }
        };

        let btf = match Btf::from_sys_fs() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] BTF not available: {e} — trying legacy tracepoint");
                return None;
            }
        };

        if let Err(e) = attach_btf_tracepoint(&mut bpf, "handle_sys_enter_btf", "sys_enter", &btf) {
            eprintln!("[symbiot] syscall tp_btf sys_enter attach failed: {e} — trying legacy");
            return None;
        }
        if let Err(e) = attach_btf_tracepoint(&mut bpf, "handle_sys_exit_btf", "sys_exit", &btf) {
            eprintln!("[symbiot] syscall tp_btf sys_exit attach failed: {e} — trying legacy");
            return None;
        }

        eprintln!("[symbiot] syscall_latency: attached via tp_btf (lower overhead)");
        Some(bpf)
    }

    fn load_syscall_tracepoint(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/syscall_latency.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .set_max_entries("syscall_start", map_cfg.hash_map_entries)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] syscall_latency load failed: {e}");
                return None;
            }
        };

        if let Err(e) = attach_tracepoint(&mut bpf, "handle_sys_enter", "raw_syscalls", "sys_enter")
        {
            eprintln!("[symbiot] sys_enter attach failed: {e}");
            return None;
        }
        if let Err(e) = attach_tracepoint(&mut bpf, "handle_sys_exit", "raw_syscalls", "sys_exit") {
            eprintln!("[symbiot] sys_exit attach failed: {e}");
            return None;
        }

        eprintln!("[symbiot] syscall_latency: attached via tracepoint (legacy path)");
        Some(bpf)
    }

    fn load_lock(pid: u32, map_cfg: &BpfMapConfig) -> Option<Ebpf> {
        let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/lock_contention.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .set_max_entries("wait_start", map_cfg.hash_map_entries)
            .set_max_entries("contention", map_cfg.hash_map_entries)
            .set_max_entries("lock_stacks", map_cfg.stack_trace_entries)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] lock_contention load failed: {e}");
                return None;
            }
        };

        if let Err(e) = attach_tracepoint(
            &mut bpf,
            "handle_futex_enter",
            "syscalls",
            "sys_enter_futex",
        ) {
            eprintln!("[symbiot] futex enter attach failed: {e}");
            return None;
        }
        if let Err(e) =
            attach_tracepoint(&mut bpf, "handle_futex_exit", "syscalls", "sys_exit_futex")
        {
            eprintln!("[symbiot] futex exit attach failed: {e}");
            return None;
        }

        eprintln!("[symbiot] lock_contention: attached (mutex profiling active)");
        Some(bpf)
    }

    /// Load PMU sample BPF program and attach to hardware counter overflows.
    ///
    /// Three SEC("perf_event") programs capture instruction pointers on:
    /// - LLC miss (event_type=2) — every single last-level cache miss
    /// - Branch miss (event_type=3) — every branch misprediction
    /// - DTLB miss (event_type=4) — every data TLB miss
    ///
    /// All write to a shared BPF_F_MMAPABLE circular buffer — zero-copy from
    /// NMI context to userspace.
    fn load_pmu(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/pmu_sample.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] pmu_sample load failed: {e}");
                return None;
            }
        };

        let online_cpus = match aya::util::online_cpus() {
            Ok(cpus) => cpus,
            Err((_code, e)) => {
                eprintln!("[symbiot] pmu_sample: failed to get online CPUs: {e}");
                return None;
            }
        };

        let mut total_attached = 0usize;

        // Attach each PMU program to its hardware event on all CPUs.
        // Try AMD raw events first (generic events fail on Zen),
        // then fall back to generic PERF_TYPE_HARDWARE/HW_CACHE.
        let llc = llc_miss_configs();
        let branch = branch_miss_configs();
        let dtlb = dtlb_miss_configs();
        let pmu_configs: &[(&str, &[PmuConfig])] = &[
            ("pmu_llc", &llc),
            ("pmu_branch", &branch),
            ("pmu_dtlb", &dtlb),
        ];

        for &(prog_name, configs) in pmu_configs {
            match attach_perf_event(&mut bpf, prog_name, configs, &online_cpus) {
                Ok(n) => {
                    total_attached += n;
                    eprintln!(
                        "[symbiot] pmu_sample: {} attached to {} CPUs (period=1, every event)",
                        prog_name, n
                    );
                }
                Err(e) => {
                    eprintln!("[symbiot] pmu_sample: {} attach failed: {e}", prog_name);
                }
            }
        }

        // ── AMD IBS: precise instruction-based sampling ────────────────
        // IBS provides zero-skid IPs (exact instruction, not statistical).
        // Detected at runtime from sysfs — graceful no-op on Intel/ARM.
        #[cfg(target_arch = "x86_64")]
        {
            // IBS-Op: samples completed micro-ops (config=0 = dispatched ops mode)
            // Period=100_000: sample every 100K dispatched ops (~10-50K samples/sec)
            if let Some(ibs_op_type) = detect_ibs_op_type() {
                // IBS uses dynamic PMU type from sysfs — aya 0.13 PerfTypeId has no Custom variant.
                // Transmute the sysfs type ID into PerfTypeId (repr(u32) enum, kernel treats it as raw u32).
                let ibs_perf_type: PerfTypeId = unsafe { std::mem::transmute(ibs_op_type) };
                let ibs_op_cfg: [PmuConfig; 1] = [(ibs_perf_type, 0)];
                match attach_perf_event_with_period(&mut bpf, "pmu_ibs_op", &ibs_op_cfg, &online_cpus, 100_000) {
                    Ok(n) => {
                        total_attached += n;
                        eprintln!(
                            "[symbiot] pmu_sample: IBS-Op attached to {} CPUs (type={}, period=100000, precise IP)",
                            n, ibs_op_type
                        );
                    }
                    Err(e) => {
                        eprintln!("[symbiot] pmu_sample: IBS-Op attach failed: {e}");
                    }
                }
            }

            // IBS-Fetch: samples instruction fetches (I-cache, I-TLB analysis)
            // Period=100_000: same rate as IBS-Op
            if let Some(ibs_fetch_type) = detect_ibs_fetch_type() {
                let ibs_fetch_perf_type: PerfTypeId = unsafe { std::mem::transmute(ibs_fetch_type) };
                let ibs_fetch_cfg: [PmuConfig; 1] = [(ibs_fetch_perf_type, 0)];
                match attach_perf_event_with_period(&mut bpf, "pmu_ibs_fetch", &ibs_fetch_cfg, &online_cpus, 100_000) {
                    Ok(n) => {
                        total_attached += n;
                        eprintln!(
                            "[symbiot] pmu_sample: IBS-Fetch attached to {} CPUs (type={}, period=100000, precise IP)",
                            n, ibs_fetch_type
                        );
                    }
                    Err(e) => {
                        eprintln!("[symbiot] pmu_sample: IBS-Fetch attach failed: {e}");
                    }
                }
            }
        }

        // ── Software events: page faults, migrations, alignment ─────────
        // These fire on kernel software events and capture the IP at the
        // point of the event. Period=1 for rare events (every single one).
        // Software event raw config IDs (from linux/perf_event.h)
        const SW_PAGE_FAULTS_MAJ: u64 = 6;
        const SW_CPU_MIGRATIONS: u64 = 4;
        const SW_ALIGNMENT_FAULTS: u64 = 7;

        let sw_events: &[(&str, PmuConfig)] = &[
            ("pmu_sw_pagefault_maj", (PerfTypeId::Software, SW_PAGE_FAULTS_MAJ)),
            ("pmu_sw_cpu_migration", (PerfTypeId::Software, SW_CPU_MIGRATIONS)),
            ("pmu_sw_alignment_fault", (PerfTypeId::Software, SW_ALIGNMENT_FAULTS)),
        ];

        for (prog_name, cfg) in sw_events {
            let cfgs = [(cfg.0.clone(), cfg.1)];
            match attach_perf_event(&mut bpf, prog_name, &cfgs, &online_cpus) {
                Ok(n) => {
                    total_attached += n;
                    eprintln!(
                        "[symbiot] pmu_sample: {} attached to {} CPUs (period=1, every event)",
                        prog_name, n
                    );
                }
                Err(e) => {
                    // Software events may not be supported on all kernels/configs
                    eprintln!("[symbiot] pmu_sample: {} attach failed: {e}", prog_name);
                }
            }
        }

        if total_attached == 0 {
            eprintln!("[symbiot] pmu_sample: no events attached — PMU BPF path disabled");
            return None;
        }

        eprintln!(
            "[symbiot] pmu_sample: {} total attachments across {} CPUs — zero-copy PMU capture active",
            total_attached,
            online_cpus.len(),
        );
        Some(bpf)
    }

    /// Refresh the our_tids map (call when new threads are created,
    /// e.g. after rayon pool initialization).
    pub fn refresh_tids(&mut self) {
        if let Some(ref mut bpf) = self.sched {
            if let Err(e) = populate_our_tids(bpf) {
                eprintln!("[symbiot] tid refresh warning: {e}");
            }
        }
    }

    /// Check how many programs are active.
    pub fn active_count(&self) -> usize {
        self.sched.is_some() as usize
            + self.syscall.is_some() as usize
            + self.lock.is_some() as usize
            + self.pmu.is_some() as usize
    }
}

// ─── PMU event configuration ────────────────────────────────────────────
//
// aya 0.13 uses PerfTypeId + raw u64 config (kernel ABI).
// We define PmuConfig as (PerfTypeId, u64) for the fallback chain.

#[cfg(feature = "ebpf")]
use aya::programs::perf_event::PerfTypeId;

/// PMU event config: (perf_type, raw config u64).
///
/// aya 0.13 uses the raw kernel ABI: `PerfTypeId` discriminator + u64 config.
/// For PERF_TYPE_HW_CACHE, config = (cache_id) | (op << 8) | (result << 16).
#[cfg(feature = "ebpf")]
type PmuConfig = (PerfTypeId, u64);

// libc perf_hw_id constants
#[cfg(feature = "ebpf")]
const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;

// libc perf_hw_cache_id / op / result constants for composing HW_CACHE configs
#[cfg(feature = "ebpf")]
const fn hw_cache_config(cache_id: u64, op: u64, result: u64) -> u64 {
    cache_id | (op << 8) | (result << 16)
}
#[cfg(feature = "ebpf")]
const PERF_COUNT_HW_CACHE_LL: u64 = 2;
#[cfg(feature = "ebpf")]
const PERF_COUNT_HW_CACHE_DTLB: u64 = 3;
#[cfg(feature = "ebpf")]
const PERF_COUNT_HW_CACHE_OP_READ: u64 = 0;
#[cfg(feature = "ebpf")]
const PERF_COUNT_HW_CACHE_RESULT_MISS: u64 = 1;

// ─── AMD IBS (Instruction-Based Sampling) detection ─────────────────────
//
// IBS is an AMD-specific feature providing *precise* instruction sampling:
// zero skid (exact IP), data addresses, cache level, load latency, TLB info.
// The PMU type is dynamically assigned by the kernel — read from sysfs.

/// Detect AMD IBS-Op PMU type from sysfs. Returns None on non-AMD or if unavailable.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
fn detect_ibs_op_type() -> Option<u32> {
    std::fs::read_to_string("/sys/bus/event_source/devices/ibs_op/type")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

/// Detect AMD IBS-Fetch PMU type from sysfs.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
fn detect_ibs_fetch_type() -> Option<u32> {
    std::fs::read_to_string("/sys/bus/event_source/devices/ibs_fetch/type")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

// ─── x86_64 PMU event configs ───────────────────────────────────────────
//
// AMD Zen: generic PERF_COUNT_HW_CACHE_* events return ENOENT, so try AMD
// raw event codes first. Intel supports generic events fine.

/// LLC miss: AMD raw (L2 miss from DC) → generic HW_CACHE LL|READ|MISS.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
fn llc_miss_configs() -> [PmuConfig; 2] {
    [
        (PerfTypeId::Raw, 0x0164),                                            // AMD Zen: L2 miss
        (PerfTypeId::HwCache, hw_cache_config(                                // LL READ MISS
            PERF_COUNT_HW_CACHE_LL, PERF_COUNT_HW_CACHE_OP_READ, PERF_COUNT_HW_CACHE_RESULT_MISS)),
    ]
}

/// Branch miss: AMD raw → generic PERF_COUNT_HW_BRANCH_MISSES.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
fn branch_miss_configs() -> [PmuConfig; 2] {
    [
        (PerfTypeId::Raw, 0x00C3),                                            // AMD: BR_MISP_RETIRED
        (PerfTypeId::Hardware, PERF_COUNT_HW_BRANCH_MISSES),
    ]
}

/// DTLB miss: AMD raw → generic HW_CACHE DTLB|READ|MISS.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
fn dtlb_miss_configs() -> [PmuConfig; 2] {
    [
        (PerfTypeId::Raw, 0xFF45),                                            // AMD: DTLB miss
        (PerfTypeId::HwCache, hw_cache_config(                                // DTLB READ MISS
            PERF_COUNT_HW_CACHE_DTLB, PERF_COUNT_HW_CACHE_OP_READ, PERF_COUNT_HW_CACHE_RESULT_MISS)),
    ]
}

// ─── aarch64 PMU event configs ──────────────────────────────────────────
//
// ARM PMUv3 architectural events — guaranteed on ALL ARMv8.0+ cores:
// Cortex-A53, A55, A72, A73, A75, A76, A77, A78, X1-X4, Neoverse N1/N2/V1/V2.
//
// Generic PERF_TYPE_HW_CACHE usually works on ARM (unlike AMD where it fails),
// but we fall back to raw PMU event IDs from the ARM Architecture Reference Manual.
//
// Raw ARM PMUv3 event IDs (base architectural, ARMv8.0+):
//   0x03 L1D_CACHE_REFILL    — L1 data cache miss
//   0x05 L1D_TLB_REFILL      — L1 DTLB miss
//   0x10 BR_MIS_PRED          — Branch misprediction
//   0x17 L2D_CACHE_REFILL    — L2/LLC cache miss

/// LLC miss: generic HW_CACHE LL|READ|MISS → ARM raw L2D_CACHE_REFILL.
#[cfg(all(feature = "ebpf", target_arch = "aarch64"))]
fn llc_miss_configs() -> [PmuConfig; 2] {
    [
        (PerfTypeId::HwCache, hw_cache_config(                                // LL READ MISS
            PERF_COUNT_HW_CACHE_LL, PERF_COUNT_HW_CACHE_OP_READ, PERF_COUNT_HW_CACHE_RESULT_MISS)),
        (PerfTypeId::Raw, 0x0017),                                            // L2D_CACHE_REFILL
    ]
}

/// Branch miss: generic PERF_COUNT_HW_BRANCH_MISSES → ARM raw BR_MIS_PRED.
#[cfg(all(feature = "ebpf", target_arch = "aarch64"))]
fn branch_miss_configs() -> [PmuConfig; 2] {
    [
        (PerfTypeId::Hardware, PERF_COUNT_HW_BRANCH_MISSES),
        (PerfTypeId::Raw, 0x0010),                                            // BR_MIS_PRED
    ]
}

/// DTLB miss: generic HW_CACHE DTLB|READ|MISS → ARM raw L1D_TLB_REFILL.
#[cfg(all(feature = "ebpf", target_arch = "aarch64"))]
fn dtlb_miss_configs() -> [PmuConfig; 2] {
    [
        (PerfTypeId::HwCache, hw_cache_config(                                // DTLB READ MISS
            PERF_COUNT_HW_CACHE_DTLB, PERF_COUNT_HW_CACHE_OP_READ, PERF_COUNT_HW_CACHE_RESULT_MISS)),
        (PerfTypeId::Raw, 0x0005),                                            // L1D_TLB_REFILL
    ]
}

// ─── Attach helpers ─────────────────────────────────────────────────────

/// Attach a BPF perf_event program to hardware PMU counters on all CPUs.
///
/// Tries each config in the fallback chain. First one that succeeds on CPU 0
/// is used for all CPUs. `period` controls sampling frequency:
/// - Period(1) for rare events (LLC miss, branch miss) — capture every single event
/// - Period(100_000) for IBS — sample every 100K dispatched micro-ops
///
/// Returns the number of successful attachments.
#[cfg(feature = "ebpf")]
fn attach_perf_event(
    bpf: &mut Ebpf,
    prog_name: &str,
    configs: &[PmuConfig],
    online_cpus: &[u32],
) -> Result<usize, String> {
    attach_perf_event_with_period(bpf, prog_name, configs, online_cpus, 1)
}

/// Like `attach_perf_event` but with explicit sampling period.
#[cfg(feature = "ebpf")]
fn attach_perf_event_with_period(
    bpf: &mut Ebpf,
    prog_name: &str,
    configs: &[PmuConfig],
    online_cpus: &[u32],
    period: u64,
) -> Result<usize, String> {
    use aya::programs::perf_event::{PerfEvent, PerfEventScope, SamplePolicy};

    let prog: &mut PerfEvent = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program '{}' not found in BPF object", prog_name))?
        .try_into()
        .map_err(|e| format!("not a PerfEvent: {e}"))?;

    prog.load().map_err(|e| format!("load {prog_name}: {e}"))?;

    // Find working config by testing on the first CPU
    let first_cpu = online_cpus.first().copied().unwrap_or(0);
    let mut working_idx = None;

    for (i, &(ref perf_type, config)) in configs.iter().enumerate() {
        let result = prog.attach(
            perf_type.clone(),
            config,
            PerfEventScope::AllProcessesOneCpu { cpu: first_cpu },
            SamplePolicy::Period(period),
            false,
        );
        if result.is_ok() {
            working_idx = Some(i);
            break;
        }
    }

    let idx = working_idx.ok_or_else(|| {
        format!("{prog_name}: no PMU event config worked on this CPU")
    })?;

    // Attach to remaining CPUs with the working config
    let (ref perf_type, config) = configs[idx];
    let mut attached = 1; // first CPU already attached above
    for &cpu in &online_cpus[1..] {
        if prog.attach(
            perf_type.clone(),
            config,
            PerfEventScope::AllProcessesOneCpu { cpu },
            SamplePolicy::Period(period),
            false,
        ).is_ok() {
            attached += 1;
        }
    }

    Ok(attached)
}

/// Attach a BTF-typed tracepoint program from the BPF object.
/// Lower overhead than legacy tracepoints — skips format string processing.
#[cfg(feature = "ebpf")]
fn attach_btf_tracepoint(
    bpf: &mut Ebpf,
    prog_name: &str,
    tp_name: &str,
    btf: &Btf,
) -> Result<(), String> {
    let prog: &mut BtfTracePoint = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program '{}' not found in BPF object", prog_name))?
        .try_into()
        .map_err(|e| format!("not a BtfTracePoint: {e}"))?;

    prog.load(tp_name, btf).map_err(|e| format!("load {prog_name}: {e}"))?;
    prog.attach().map_err(|e| format!("attach tp_btf/{tp_name}: {e}"))?;
    Ok(())
}

/// Attach a named tracepoint program from the BPF object.
#[cfg(feature = "ebpf")]
fn attach_tracepoint(
    bpf: &mut Ebpf,
    prog_name: &str,
    category: &str,
    tp_name: &str,
) -> Result<(), String> {
    let prog: &mut TracePoint = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program '{}' not found in BPF object", prog_name))?
        .try_into()
        .map_err(|e| format!("not a TracePoint: {e}"))?;

    prog.load().map_err(|e| format!("load {prog_name}: {e}"))?;
    prog.attach(category, tp_name)
        .map_err(|e| format!("attach {category}/{tp_name}: {e}"))?;
    Ok(())
}

/// Read /proc/self/task/ and insert all TIDs into the BPF `our_tids` map.
#[cfg(feature = "ebpf")]
fn populate_our_tids(bpf: &mut Ebpf) -> Result<(), String> {
    let map = bpf
        .map_mut("our_tids")
        .ok_or("our_tids map not found")?;
    let mut tid_map: AyaHashMap<&mut aya::maps::MapData, u32, u8> =
        AyaHashMap::try_from(map).map_err(|e| format!("our_tids map type: {e}"))?;

    let task_dir = std::fs::read_dir("/proc/self/task")
        .map_err(|e| format!("/proc/self/task: {e}"))?;

    let mut count = 0u32;
    for entry in task_dir.flatten() {
        if let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() {
            let _ = tid_map.insert(tid, 1u8, 0);
            count += 1;
        }
    }

    eprintln!("[symbiot] registered {count} thread IDs for sched_switch tracking");
    Ok(())
}

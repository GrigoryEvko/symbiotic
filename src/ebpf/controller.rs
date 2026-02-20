//! eBPF program loader and lifecycle management.
//!
//! Loads compiled BPF object files via aya, sets up PID filtering,
//! attaches to tracepoints/perf_events, and populates the TID set for sched_switch.

#[cfg(feature = "ebpf")]
use aya::{Ebpf, EbpfLoader};
#[cfg(feature = "ebpf")]
use aya::programs::TracePoint;
#[cfg(feature = "ebpf")]
use aya::maps::HashMap as AyaHashMap;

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
        let sched = Self::load_sched(pid);
        let syscall = Self::load_syscall(pid);
        let lock = Self::load_lock(pid);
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

    fn load_sched(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/sched_switch.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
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

        eprintln!("[symbiot] sched_switch: attached (off-CPU analysis active)");
        Some(bpf)
    }

    fn load_syscall(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/syscall_latency.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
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

        eprintln!("[symbiot] syscall_latency: attached (syscall profiling active)");
        Some(bpf)
    }

    fn load_lock(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/lock_contention.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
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
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/pmu_sample.bpf.o"));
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
        let pmu_configs: &[(&str, &[PmuEventConfig])] = &[
            ("pmu_llc", &LLC_MISS_CONFIGS),
            ("pmu_branch", &BRANCH_MISS_CONFIGS),
            ("pmu_dtlb", &DTLB_MISS_CONFIGS),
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

/// Configuration for a single PMU event fallback entry.
#[cfg(feature = "ebpf")]
struct PmuEventConfig {
    perf_type: PmuPerfType,
    config: u64,
}

/// Perf type discriminator (mirrors PerfTypeId but is Copy for const configs).
#[cfg(feature = "ebpf")]
#[derive(Clone, Copy)]
enum PmuPerfType {
    Hardware,
    HwCache,
    Raw,
}

#[cfg(feature = "ebpf")]
impl PmuPerfType {
    fn to_aya(self) -> aya::programs::perf_event::PerfTypeId {
        use aya::programs::perf_event::PerfTypeId;
        match self {
            PmuPerfType::Hardware => PerfTypeId::Hardware,
            PmuPerfType::HwCache => PerfTypeId::HwCache,
            PmuPerfType::Raw => PerfTypeId::Raw,
        }
    }
}

// ─── x86_64 PMU event configs ───────────────────────────────────────────
//
// AMD Zen: generic PERF_COUNT_HW_CACHE_* events return ENOENT, so try AMD
// raw event codes first. Intel supports generic events fine.

/// LLC miss: AMD raw (L2 miss from DC) → generic HW_CACHE LL|READ|MISS.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
const LLC_MISS_CONFIGS: [PmuEventConfig; 2] = [
    PmuEventConfig { perf_type: PmuPerfType::Raw, config: 0x0164 },                          // AMD Zen: L2 miss
    PmuEventConfig { perf_type: PmuPerfType::HwCache, config: hw_cache_config(2, 0, 1) },     // LL READ MISS
];

/// Branch miss: AMD raw → generic PERF_COUNT_HW_BRANCH_MISSES.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
const BRANCH_MISS_CONFIGS: [PmuEventConfig; 2] = [
    PmuEventConfig { perf_type: PmuPerfType::Raw, config: 0x00C3 },        // AMD: BR_MISP_RETIRED
    PmuEventConfig { perf_type: PmuPerfType::Hardware, config: 5 },         // PERF_COUNT_HW_BRANCH_MISSES
];

/// DTLB miss: AMD raw → generic HW_CACHE DTLB|READ|MISS.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
const DTLB_MISS_CONFIGS: [PmuEventConfig; 2] = [
    PmuEventConfig { perf_type: PmuPerfType::Raw, config: 0xFF45 },                          // AMD: DTLB miss
    PmuEventConfig { perf_type: PmuPerfType::HwCache, config: hw_cache_config(3, 0, 1) },     // DTLB READ MISS
];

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
const LLC_MISS_CONFIGS: [PmuEventConfig; 2] = [
    PmuEventConfig { perf_type: PmuPerfType::HwCache, config: hw_cache_config(2, 0, 1) },     // LL READ MISS
    PmuEventConfig { perf_type: PmuPerfType::Raw, config: 0x0017 },                            // L2D_CACHE_REFILL
];

/// Branch miss: generic PERF_COUNT_HW_BRANCH_MISSES → ARM raw BR_MIS_PRED.
#[cfg(all(feature = "ebpf", target_arch = "aarch64"))]
const BRANCH_MISS_CONFIGS: [PmuEventConfig; 2] = [
    PmuEventConfig { perf_type: PmuPerfType::Hardware, config: 5 },                            // PERF_COUNT_HW_BRANCH_MISSES
    PmuEventConfig { perf_type: PmuPerfType::Raw, config: 0x0010 },                            // BR_MIS_PRED
];

/// DTLB miss: generic HW_CACHE DTLB|READ|MISS → ARM raw L1D_TLB_REFILL.
#[cfg(all(feature = "ebpf", target_arch = "aarch64"))]
const DTLB_MISS_CONFIGS: [PmuEventConfig; 2] = [
    PmuEventConfig { perf_type: PmuPerfType::HwCache, config: hw_cache_config(3, 0, 1) },     // DTLB READ MISS
    PmuEventConfig { perf_type: PmuPerfType::Raw, config: 0x0005 },                            // L1D_TLB_REFILL
];

/// Encode PERF_COUNT_HW_CACHE_* config: (cache_id) | (op << 8) | (result << 16).
#[cfg(feature = "ebpf")]
const fn hw_cache_config(cache_id: u64, op: u64, result: u64) -> u64 {
    cache_id | (op << 8) | (result << 16)
}

// ─── Attach helpers ─────────────────────────────────────────────────────

/// Attach a BPF perf_event program to hardware PMU counters on all CPUs.
///
/// Tries each config in the fallback chain. First one that succeeds on CPU 0
/// is used for all CPUs. Returns the number of successful attachments.
#[cfg(feature = "ebpf")]
fn attach_perf_event(
    bpf: &mut Ebpf,
    prog_name: &str,
    configs: &[PmuEventConfig],
    online_cpus: &[u32],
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
    let mut working_config = None;

    for cfg in configs {
        let result = prog.attach(
            cfg.perf_type.to_aya(),
            cfg.config,
            PerfEventScope::AllProcessesOneCpu { cpu: first_cpu },
            SamplePolicy::Period(1),
            false,
        );
        if result.is_ok() {
            working_config = Some(cfg);
            break;
        }
    }

    let cfg = working_config.ok_or_else(|| {
        format!("{prog_name}: no PMU event config worked on this CPU")
    })?;

    // Attach to remaining CPUs with the working config
    let mut attached = 1; // first CPU already attached above
    for &cpu in &online_cpus[1..] {
        if prog.attach(
            cfg.perf_type.to_aya(),
            cfg.config,
            PerfEventScope::AllProcessesOneCpu { cpu },
            SamplePolicy::Period(1),
            false,
        ).is_ok() {
            attached += 1;
        }
    }

    Ok(attached)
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

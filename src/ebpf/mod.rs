//! eBPF kernel-side intelligence layer.
//!
//! Loads BPF programs into the kernel that watch our process from the
//! inside — scheduling events, syscall latencies, lock contention.
//! The kernel aggregates data in BPF maps; we read them on demand.
//!
//! This is the organism's nervous system: always-on, zero-copy
//! kernel-side aggregation, instant queryability.
//!
//! Feature-gated behind `ebpf`.

pub mod types;
pub mod stacks;
pub mod controller;
pub mod events;
pub mod maps;

pub use events::EbpfSnapshot;

#[cfg(feature = "ebpf")]
use aya::maps::{
    Array as AyaArray,
    HashMap as AyaHashMap,
    StackTraceMap,
};

#[cfg(feature = "ebpf")]
use stacks::StackSymbolizer;

/// The kernel-side brain. Loads BPF programs, reads their maps,
/// produces snapshots of what the kernel sees about our process.
///
/// `snapshot()` takes `&self` — all internal mutation uses interior
/// mutability (Mutex on the symbolizer cache). This enables lock-free
/// reads from the query server thread.
pub struct EbpfProfiler {
    #[cfg(feature = "ebpf")]
    programs: controller::LoadedPrograms,

    #[cfg(feature = "ebpf")]
    symbolizer: StackSymbolizer,
}

impl EbpfProfiler {
    /// Create and attach all BPF programs for the current process.
    /// Gracefully degrades — partial attachment is OK.
    pub fn new() -> Self {
        #[cfg(feature = "ebpf")]
        let pid = std::process::id();

        #[cfg(feature = "ebpf")]
        let programs = controller::LoadedPrograms::load(pid);

        #[cfg(feature = "ebpf")]
        {
            let n = programs.active_count();
            if n > 0 {
                eprintln!("[symbiot] eBPF: {n}/3 programs active — kernel-side profiling online");
            }
        }

        Self {
            #[cfg(feature = "ebpf")]
            programs,
            #[cfg(feature = "ebpf")]
            symbolizer: StackSymbolizer::new(pid),
        }
    }

    /// Refresh the TID set (call after rayon/thread pool initialization).
    pub fn refresh_tids(&mut self) {
        #[cfg(feature = "ebpf")]
        self.programs.refresh_tids();
    }

    /// How many BPF programs are actively attached.
    pub fn active_programs(&self) -> usize {
        #[cfg(feature = "ebpf")]
        { self.programs.active_count() }
        #[cfg(not(feature = "ebpf"))]
        { 0 }
    }

    /// Read all BPF maps and produce a complete snapshot.
    /// This is the organism asking itself: "what did the kernel see?"
    ///
    /// Takes `&self` — the only mutation is the symbolizer's address cache,
    /// which uses interior mutability (parking_lot::Mutex).
    pub fn snapshot(&self) -> EbpfSnapshot {
        #[allow(unused_mut)]
        let mut snap = EbpfSnapshot::default();

        #[cfg(feature = "ebpf")]
        {
            self.read_offcpu(&mut snap);
            self.read_syscalls(&mut snap);
            self.read_locks(&mut snap);
        }

        snap
    }

    // ── Off-CPU (sched_switch) ──────────────────────────────────────

    #[cfg(feature = "ebpf")]
    fn read_offcpu(&self, snap: &mut EbpfSnapshot) {
        let bpf = match self.programs.sched.as_ref() {
            Some(b) => b,
            None => return,
        };

        // Read context switch counter
        if let Some(map) = bpf.map("cs_count") {
            if let Ok(arr) = AyaArray::<_, u64>::try_from(map) {
                snap.total_context_switches = maps::read_counter(&arr);
            }
        }

        // Read stack trace map (needed for symbolization)
        let stacks_map = bpf.map("stacks")
            .and_then(|m| StackTraceMap::try_from(m).ok());

        // Read aggregated off-CPU data
        if let Some(map) = bpf.map("offcpu") {
            if let Ok(offcpu_map) = AyaHashMap::<_, types::OffCpuKey, types::OffCpuVal>::try_from(map) {
                let entries = maps::drain_hashmap(&offcpu_map);
                for (key, val) in entries {
                    // Resolve stack if possible
                    let ips = stacks_map.as_ref()
                        .map(|sm| maps::read_stack(sm, key.stack_id))
                        .unwrap_or_default();
                    let resolved = if !ips.is_empty() {
                        Some(self.symbolizer.resolve(&ips))
                    } else {
                        None
                    };
                    let folded = resolved.as_ref()
                        .map(|r| r.folded())
                        .unwrap_or_else(|| format!("[stack_id={}]", key.stack_id));

                    snap.total_offcpu_ns += val.total_ns;
                    snap.offcpu_stacks.push(events::OffCpuEntry {
                        tid: key.tid,
                        stack_id: key.stack_id,
                        stack: resolved,
                        stack_folded: folded,
                        total_ns: val.total_ns,
                        count: val.count,
                        max_ns: val.max_ns,
                    });
                }

                // Sort by total off-CPU time descending
                snap.offcpu_stacks.sort_by(|a, b| b.total_ns.cmp(&a.total_ns));
            }
        }
    }

    // ── Syscall latency ─────────────────────────────────────────────

    #[cfg(feature = "ebpf")]
    fn read_syscalls(&self, snap: &mut EbpfSnapshot) {
        let bpf = match self.programs.syscall.as_ref() {
            Some(b) => b,
            None => return,
        };

        // Total syscall counter
        if let Some(map) = bpf.map("total_syscalls") {
            if let Ok(arr) = AyaArray::<_, u64>::try_from(map) {
                snap.total_syscalls = maps::read_counter(&arr);
            }
        }

        // Per-syscall stats
        if let Some(map) = bpf.map("syscall_latency") {
            if let Ok(sc_map) = AyaHashMap::<_, u32, types::SyscallStats>::try_from(map) {
                let entries = maps::drain_hashmap(&sc_map);
                for (nr, stats) in entries {
                    let avg = if stats.count > 0 {
                        stats.total_ns / stats.count
                    } else {
                        0
                    };

                    snap.total_syscall_ns += stats.total_ns;
                    snap.syscall_stats.push(events::SyscallEntry {
                        nr,
                        name: events::syscall_name(nr).to_string(),
                        count: stats.count,
                        total_ns: stats.total_ns,
                        max_ns: stats.max_ns,
                        min_ns: stats.min_ns,
                        avg_ns: avg,
                    });
                }

                // Sort by total time descending
                snap.syscall_stats.sort_by(|a, b| b.total_ns.cmp(&a.total_ns));
            }
        }
    }

    // ── Lock contention ─────────────────────────────────────────────

    #[cfg(feature = "ebpf")]
    fn read_locks(&self, snap: &mut EbpfSnapshot) {
        let bpf = match self.programs.lock.as_ref() {
            Some(b) => b,
            None => return,
        };

        // Total lock wait counter
        if let Some(map) = bpf.map("lock_wait_count") {
            if let Ok(arr) = AyaArray::<_, u64>::try_from(map) {
                snap.total_lock_waits = maps::read_counter(&arr);
            }
        }

        // Stack traces for lock contention
        let stacks_map = bpf.map("lock_stacks")
            .and_then(|m| StackTraceMap::try_from(m).ok());

        // Contention data
        if let Some(map) = bpf.map("contention") {
            if let Ok(lock_map) = AyaHashMap::<_, types::LockKey, types::LockVal>::try_from(map) {
                let entries = maps::drain_hashmap(&lock_map);
                for (key, val) in entries {
                    let ips = stacks_map.as_ref()
                        .map(|sm| maps::read_stack(sm, key.stack_id))
                        .unwrap_or_default();
                    let resolved = if !ips.is_empty() {
                        Some(self.symbolizer.resolve(&ips))
                    } else {
                        None
                    };
                    let folded = resolved.as_ref()
                        .map(|r| r.folded())
                        .unwrap_or_else(|| format!("[stack_id={}]", key.stack_id));

                    snap.total_lock_wait_ns += val.total_wait_ns;
                    snap.lock_contentions.push(events::LockEntry {
                        addr: key.addr,
                        stack_id: key.stack_id,
                        stack: resolved,
                        stack_folded: folded,
                        total_wait_ns: val.total_wait_ns,
                        count: val.count,
                        max_wait_ns: val.max_wait_ns,
                    });
                }

                // Sort by total wait time descending
                snap.lock_contentions.sort_by(|a, b| b.total_wait_ns.cmp(&a.total_wait_ns));
            }
        }
    }
}

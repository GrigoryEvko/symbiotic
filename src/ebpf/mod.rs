//! eBPF kernel-side intelligence layer.
//!
//! Loads BPF programs into the kernel that watch our process from the
//! inside — scheduling events, syscall latencies, lock contention.
//! The kernel aggregates data in BPF maps; we read them on demand.
//!
//! ## Two-phase snapshot architecture
//!
//! Map reads are fast (~100μs). Stack symbolization is slow (~5ms cold, ~1ms warm).
//! So we split into phases:
//!
//! 1. **Raw snapshot** — reads BPF maps, stores raw instruction pointers. Fast.
//! 2. **Resolved snapshot** — resolves IPs to symbols via blazesym. Cached + background-refreshed.
//!
//! The server uses raw for `/ebpf` (instant) and resolved for `/ebpf?resolve=true`
//! (pre-computed in background, also instant).
//!
//! Feature-gated behind `ebpf`.

pub mod types;
pub mod stacks;
pub mod controller;
pub mod events;
pub mod maps;
pub mod timeline;

pub use events::EbpfSnapshot;
pub use controller::BpfMapConfig;

#[cfg(feature = "ebpf")]
use aya::maps::{
    Array as AyaArray,
    HashMap as AyaHashMap,
    StackTraceMap,
};

#[cfg(feature = "ebpf")]
use stacks::StackSymbolizer;

use std::sync::Arc;
use std::time::Instant;

/// Cached snapshots — raw (fast) and resolved (symbolized).
/// Inner data is `Arc`-wrapped so consumers get pointer copies (~5ns)
/// instead of deep clones of Vec<OffCpuEntry>, Vec<SyscallEntry>, etc.
struct EbpfCache {
    raw: Arc<EbpfSnapshot>,
    raw_at: Instant,
    resolved: Arc<EbpfSnapshot>,
    resolved_at: Instant,
}

impl Default for EbpfCache {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            raw: Arc::new(EbpfSnapshot::default()),
            raw_at: now - std::time::Duration::from_secs(3600), // force first refresh
            resolved: Arc::new(EbpfSnapshot::default()),
            resolved_at: now - std::time::Duration::from_secs(3600),
        }
    }
}

/// The kernel-side brain. Loads BPF programs, reads their maps,
/// produces snapshots of what the kernel sees about our process.
///
/// All methods take `&self` — interior mutability via parking_lot::Mutex.
pub struct EbpfProfiler {
    #[cfg(feature = "ebpf")]
    programs: controller::LoadedPrograms,

    #[cfg(feature = "ebpf")]
    symbolizer: StackSymbolizer,

    cache: parking_lot::Mutex<EbpfCache>,

    /// Zero-copy timeline reader (mmap'd circular buffers, sub-ns reads).
    pub timeline: timeline::TimelineReader,
}

/// Minimum interval between raw map reads (avoid BPF map iteration storms).
const RAW_REFRESH_MS: u64 = 200;

impl EbpfProfiler {
    /// Create and attach all BPF programs for the current process.
    pub fn new() -> Self {
        #[cfg(feature = "ebpf")]
        let pid = std::process::id();

        #[cfg(feature = "ebpf")]
        let programs = controller::LoadedPrograms::load(pid);

        #[cfg(feature = "ebpf")]
        {
            let n = programs.active_count();
            if n > 0 {
                eprintln!("[symbiot] eBPF: {n}/4 programs active — kernel-side profiling online");
            }
        }

        #[cfg(feature = "ebpf")]
        let tl_reader = timeline::TimelineReader::from_programs(
            programs.sched.as_ref(),
            programs.syscall.as_ref(),
            programs.lock.as_ref(),
            programs.pmu.as_ref(),
        );
        #[cfg(not(feature = "ebpf"))]
        let tl_reader = timeline::TimelineReader::empty();

        Self {
            #[cfg(feature = "ebpf")]
            programs,
            #[cfg(feature = "ebpf")]
            symbolizer: StackSymbolizer::new(pid),
            cache: parking_lot::Mutex::new(EbpfCache::default()),
            timeline: tl_reader,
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

    /// Fast snapshot — reads BPF maps but skips symbolization.
    /// Returns cached data if fresh (< 200ms old), otherwise refreshes.
    /// Returns `Arc` — clone is a pointer copy (~5ns), no allocation.
    pub fn snapshot_raw_arc(&self) -> Arc<EbpfSnapshot> {
        let mut cache = self.cache.lock();
        if cache.raw_at.elapsed().as_millis() < RAW_REFRESH_MS as u128 {
            return Arc::clone(&cache.raw);
        }
        let snap = Arc::new(self.read_maps_raw());
        cache.raw = Arc::clone(&snap);
        cache.raw_at = Instant::now();
        snap
    }

    /// Fast snapshot — convenience method that returns owned data.
    /// Prefer `snapshot_raw_arc()` when you only need to serialize.
    pub fn snapshot_raw(&self) -> EbpfSnapshot {
        (*self.snapshot_raw_arc()).clone()
    }

    /// Resolved snapshot as Arc — pointer copy, zero allocation.
    pub fn snapshot_resolved_arc(&self) -> Arc<EbpfSnapshot> {
        Arc::clone(&self.cache.lock().resolved)
    }

    /// Resolved snapshot — returns pre-symbolized data from cache.
    /// Never blocks on symbolization. Call `refresh_resolved()` to update.
    pub fn snapshot_resolved(&self) -> EbpfSnapshot {
        (*self.snapshot_resolved_arc()).clone()
    }

    /// Full refresh: read maps + symbolize. Updates both raw and resolved caches.
    /// Call this from a background timer (~500ms interval).
    pub fn refresh_resolved(&self) {
        let mut snap = self.read_maps_raw();
        self.resolve_stacks(&mut snap);
        let arc = Arc::new(snap);
        let mut cache = self.cache.lock();
        cache.raw = Arc::clone(&arc);
        cache.raw_at = Instant::now();
        cache.resolved = arc;
        cache.resolved_at = Instant::now();
    }

    /// Backward-compatible: returns resolved snapshot (from cache).
    /// Use `snapshot_raw()` for the fast path.
    pub fn snapshot(&self) -> EbpfSnapshot {
        self.snapshot_resolved()
    }

    // ── Phase 1: Read maps (fast, no symbolization) ─────────────────

    fn read_maps_raw(&self) -> EbpfSnapshot {
        #[allow(unused_mut)]
        let mut snap = EbpfSnapshot::default();

        #[cfg(feature = "ebpf")]
        {
            self.read_offcpu_raw(&mut snap);
            self.read_syscalls(&mut snap);
            self.read_locks_raw(&mut snap);
        }

        snap
    }

    // ── Phase 2: Symbolize stored IPs ───────────────────────────────

    #[cfg(feature = "ebpf")]
    fn resolve_stacks(&self, snap: &mut EbpfSnapshot) {
        for entry in &mut snap.offcpu_stacks {
            if !entry.raw_ips.is_empty() {
                let resolved = self.symbolizer.resolve(&entry.raw_ips);
                entry.stack_folded = resolved.folded();
                entry.stack = Some(resolved);
            }
        }
        for entry in &mut snap.lock_contentions {
            if !entry.raw_ips.is_empty() {
                let resolved = self.symbolizer.resolve(&entry.raw_ips);
                entry.stack_folded = resolved.folded();
                entry.stack = Some(resolved);
            }
        }
    }

    #[cfg(not(feature = "ebpf"))]
    fn resolve_stacks(&self, _snap: &mut EbpfSnapshot) {}

    // ── Off-CPU (sched_switch) — raw phase ──────────────────────────

    #[cfg(feature = "ebpf")]
    fn read_offcpu_raw(&self, snap: &mut EbpfSnapshot) {
        let bpf = match self.programs.sched.as_ref() {
            Some(b) => b,
            None => return,
        };

        if let Some(map) = bpf.map("cs_count") {
            if let Ok(arr) = AyaArray::<_, u64>::try_from(map) {
                snap.total_context_switches = maps::read_counter(&arr);
            }
        }

        let stacks_map = bpf.map("stacks")
            .and_then(|m| StackTraceMap::try_from(m).ok());

        if let Some(map) = bpf.map("offcpu") {
            if let Ok(offcpu_map) = AyaHashMap::<_, types::OffCpuKey, types::OffCpuVal>::try_from(map) {
                let entries = maps::drain_hashmap(&offcpu_map);
                for (key, val) in entries {
                    let raw_ips = stacks_map.as_ref()
                        .map(|sm| maps::read_stack(sm, key.stack_id))
                        .unwrap_or_default();

                    snap.total_offcpu_ns += val.total_ns;
                    snap.offcpu_stacks.push(events::OffCpuEntry {
                        tid: key.tid,
                        stack_id: key.stack_id,
                        stack: None,
                        stack_folded: format!("[stack_id={}]", key.stack_id),
                        raw_ips,
                        total_ns: val.total_ns,
                        count: val.count,
                        max_ns: val.max_ns,
                    });
                }
                snap.offcpu_stacks.sort_by(|a, b| b.total_ns.cmp(&a.total_ns));
            }
        }
    }

    // ── Syscall latency (no stacks, always fast) ────────────────────

    #[cfg(feature = "ebpf")]
    fn read_syscalls(&self, snap: &mut EbpfSnapshot) {
        let bpf = match self.programs.syscall.as_ref() {
            Some(b) => b,
            None => return,
        };

        if let Some(map) = bpf.map("total_syscalls") {
            if let Ok(arr) = AyaArray::<_, u64>::try_from(map) {
                snap.total_syscalls = maps::read_counter(&arr);
            }
        }

        if let Some(map) = bpf.map("syscall_latency") {
            if let Ok(sc_map) = AyaHashMap::<_, u32, types::SyscallStats>::try_from(map) {
                let entries = maps::drain_hashmap(&sc_map);
                for (nr, stats) in entries {
                    let avg = if stats.count > 0 { stats.total_ns / stats.count } else { 0 };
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
                snap.syscall_stats.sort_by(|a, b| b.total_ns.cmp(&a.total_ns));
            }
        }
    }

    // ── Lock contention — raw phase ─────────────────────────────────

    #[cfg(feature = "ebpf")]
    fn read_locks_raw(&self, snap: &mut EbpfSnapshot) {
        let bpf = match self.programs.lock.as_ref() {
            Some(b) => b,
            None => return,
        };

        if let Some(map) = bpf.map("lock_wait_count") {
            if let Ok(arr) = AyaArray::<_, u64>::try_from(map) {
                snap.total_lock_waits = maps::read_counter(&arr);
            }
        }

        let stacks_map = bpf.map("lock_stacks")
            .and_then(|m| StackTraceMap::try_from(m).ok());

        if let Some(map) = bpf.map("contention") {
            if let Ok(lock_map) = AyaHashMap::<_, types::LockKey, types::LockVal>::try_from(map) {
                let entries = maps::drain_hashmap(&lock_map);
                for (key, val) in entries {
                    let raw_ips = stacks_map.as_ref()
                        .map(|sm| maps::read_stack(sm, key.stack_id))
                        .unwrap_or_default();

                    snap.total_lock_wait_ns += val.total_wait_ns;
                    snap.lock_contentions.push(events::LockEntry {
                        addr: key.addr,
                        stack_id: key.stack_id,
                        stack: None,
                        stack_folded: format!("[stack_id={}]", key.stack_id),
                        raw_ips,
                        total_wait_ns: val.total_wait_ns,
                        count: val.count,
                        max_wait_ns: val.max_wait_ns,
                    });
                }
                snap.lock_contentions.sort_by(|a, b| b.total_wait_ns.cmp(&a.total_wait_ns));
            }
        }
    }
}

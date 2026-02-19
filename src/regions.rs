//! Per-region hardware counter profiling engine
//!
//! Thread-local PMU counter groups with enter/exit RAII guards.
//! Each `#[profile]`-annotated function or `region!()` block gets exact hardware
//! metrics: cycles, instructions, branches, branch misses, L1D misses, LLC misses,
//! wall time, and optionally allocation counts.
//!
//! # Design
//!
//! - **Diff-based reads**: counters are never reset — nested regions work by
//!   snapshotting on enter and diffing on exit. Inner regions don't destroy
//!   outer region baselines.
//! - **Thread-local state**: each thread gets its own PMU group (Linux perf
//!   counters are per-thread) and its own region call tree.
//! - **6 counters in one group**: CPU_CYCLES, INSTRUCTIONS, BRANCH_INSTRUCTIONS,
//!   BRANCH_MISSES, L1D read misses, LLC read misses — fits Zen 3's 6 GP
//!   registers with zero multiplexing.
//! - **Global registry**: merges per-thread trees for the final report.

use std::cell::RefCell;
use std::fmt;
use std::sync::atomic::{AtomicPtr, Ordering};

use parking_lot::Mutex;
use hashbrown::HashMap as HbHashMap;

// ─── Sensory integration ────────────────────────────────────────────────────

/// Global pointer to the mmap'd BPF counters array.
/// Set once by `enable_senses()`, read by every `RegionGuard`.
/// Null = senses not available, skip capture.
static SENSE_PTR: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// Enable sensory capture in all subsequent `RegionGuard` instances.
/// Called by `deep_inspector::init()` after BPF setup.
pub fn enable_senses(ptr: *const u8) {
    SENSE_PTR.store(ptr as *mut u8, Ordering::Release);
}

/// Kernel event deltas captured during a region's execution.
///
/// These come from the BPF sensory system — volatile loads from the mmap'd
/// counter array. Each field is the delta between region entry and exit.
/// Cost: ~8 volatile loads per snapshot = ~10 cycles total for entry+exit.
#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SenseDelta {
    pub page_faults_minor: u64,
    pub page_faults_major: u64,
    pub ctx_voluntary: u64,
    pub ctx_involuntary: u64,
    pub futex_wait_ns: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub disk_io_latency_ns: u64,
}

impl SenseDelta {
    /// True if all fields are zero (no kernel events during this region).
    pub fn is_empty(&self) -> bool {
        self.page_faults_minor == 0
            && self.page_faults_major == 0
            && self.ctx_voluntary == 0
            && self.ctx_involuntary == 0
            && self.futex_wait_ns == 0
            && self.io_read_bytes == 0
            && self.io_write_bytes == 0
            && self.disk_io_latency_ns == 0
    }
}

/// Raw sense values at a point in time (indices into the BPF counter array).
/// Used internally by RegionGuard to compute deltas.
#[derive(Clone, Copy)]
struct SenseSnap {
    page_faults_minor: u64,  // idx 17
    page_faults_major: u64,  // idx 18
    ctx_voluntary: u64,      // idx 20
    ctx_involuntary: u64,    // idx 21
    futex_wait_ns: u64,      // idx 26
    io_read_bytes: u64,      // idx 11
    io_write_bytes: u64,     // idx 12
    disk_io_latency_ns: u64, // idx 54
}

impl SenseSnap {
    /// Read key counters from the mmap'd BPF array via volatile loads.
    #[inline(always)]
    unsafe fn capture(ptr: *const u64) -> Self {
        Self {
            io_read_bytes:      std::ptr::read_volatile(ptr.add(11)),
            io_write_bytes:     std::ptr::read_volatile(ptr.add(12)),
            page_faults_minor:  std::ptr::read_volatile(ptr.add(17)),
            page_faults_major:  std::ptr::read_volatile(ptr.add(18)),
            ctx_voluntary:      std::ptr::read_volatile(ptr.add(20)),
            ctx_involuntary:    std::ptr::read_volatile(ptr.add(21)),
            futex_wait_ns:      std::ptr::read_volatile(ptr.add(26)),
            disk_io_latency_ns: std::ptr::read_volatile(ptr.add(54)),
        }
    }

    fn delta_to(&self, exit: &SenseSnap) -> SenseDelta {
        SenseDelta {
            page_faults_minor:  exit.page_faults_minor.saturating_sub(self.page_faults_minor),
            page_faults_major:  exit.page_faults_major.saturating_sub(self.page_faults_major),
            ctx_voluntary:      exit.ctx_voluntary.saturating_sub(self.ctx_voluntary),
            ctx_involuntary:    exit.ctx_involuntary.saturating_sub(self.ctx_involuntary),
            futex_wait_ns:      exit.futex_wait_ns.saturating_sub(self.futex_wait_ns),
            io_read_bytes:      exit.io_read_bytes.saturating_sub(self.io_read_bytes),
            io_write_bytes:     exit.io_write_bytes.saturating_sub(self.io_write_bytes),
            disk_io_latency_ns: exit.disk_io_latency_ns.saturating_sub(self.disk_io_latency_ns),
        }
    }
}

// ─── Timeline event types (CLOCK_MONOTONIC aligned with BPF) ────────────────

/// Maximum region events per thread before recording stops.
/// Prevents unbounded memory growth for tight-loop regions.
const MAX_REGION_EVENTS_PER_THREAD: usize = 100_000;

/// Read CLOCK_MONOTONIC as raw nanoseconds — same time base as BPF's `bpf_ktime_get_ns()`.
/// Cost: ~15ns via vDSO (no syscall). We call this ONCE per region entry/exit,
/// replacing the previous `Instant::now()` — zero additional overhead for timeline.
#[inline(always)]
fn clock_monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts); }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// A single region enter/exit event with absolute CLOCK_MONOTONIC timestamps.
/// Used by the timeline visualizer to render region execution as swimlane blocks.
/// 24 bytes — stores 100K events per thread in ~2.4MB.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct RegionTimestamp {
    pub enter_ns: u64,
    pub exit_ns: u64,
    pub tid: u32,
    pub name_id: u16,
    /// Nesting depth (1 = top-level region, 2 = nested, etc.)
    pub depth: u16,
}

/// Global region name interner — maps name strings to compact u16 IDs.
/// Typically <100 unique names. Lock contention negligible (one lock per NEW name).
struct NameInterner {
    names: Vec<String>,
    lookup: HbHashMap<String, u16>,
}

static NAME_INTERNER: once_cell::sync::Lazy<Mutex<NameInterner>> =
    once_cell::sync::Lazy::new(|| Mutex::new(NameInterner {
        names: Vec::new(),
        lookup: HbHashMap::new(),
    }));

/// Intern a region name, returning a compact u16 ID.
/// Fast path (existing name): lock + hashmap lookup (~20ns).
fn intern_region_name(name: &str) -> u16 {
    let mut interner = NAME_INTERNER.lock();
    if let Some(&id) = interner.lookup.get(name) {
        return id;
    }
    let id = interner.names.len() as u16;
    interner.names.push(name.to_string());
    interner.lookup.insert(name.to_string(), id);
    id
}

/// Resolve a region name ID back to its string.
pub fn region_name_by_id(id: u16) -> String {
    NAME_INTERNER.lock().names.get(id as usize)
        .cloned().unwrap_or_else(|| "?".to_string())
}

/// Get all interned region names (index = name_id).
pub fn all_region_names() -> Vec<String> {
    NAME_INTERNER.lock().names.clone()
}

// ─── Counter snapshot (raw values at a point in time) ────────────────────────

/// Raw counter values read from the PMU group at a single instant.
/// Uses raw CLOCK_MONOTONIC nanoseconds instead of opaque `Instant` —
/// this lets the timeline reuse the same clock read (zero additional overhead).
#[derive(Clone, Copy, Debug)]
struct CounterSnapshot {
    wall_time_ns: u64,
    cycles: u64,
    instructions: u64,
    branches: u64,
    branch_misses: u64,
    l1d_misses: u64,
    llc_misses: u64,
}

impl CounterSnapshot {
    fn zero_now() -> Self {
        Self {
            wall_time_ns: clock_monotonic_ns(),
            cycles: 0,
            instructions: 0,
            branches: 0,
            branch_misses: 0,
            l1d_misses: 0,
            llc_misses: 0,
        }
    }
}

// ─── Accumulated metrics for one region ──────────────────────────────────────

/// Hardware counter totals accumulated across all invocations of a region.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct RegionCounters {
    pub wall_time_ns: u64,
    pub cycles: u64,
    pub instructions: u64,
    pub branches: u64,
    pub branch_misses: u64,
    pub l1d_misses: u64,
    pub llc_misses: u64,
    pub alloc_count: u64,
    pub alloc_bytes: u64,
    pub dealloc_count: u64,
    pub dealloc_bytes: u64,
    /// Kernel event deltas from BPF sensory system (zero when senses disabled).
    pub senses: SenseDelta,
}

impl RegionCounters {
    /// Instructions per cycle
    pub fn ipc(&self) -> f64 {
        if self.cycles > 0 {
            self.instructions as f64 / self.cycles as f64
        } else {
            0.0
        }
    }

    /// Branch misprediction rate (0..1)
    pub fn branch_miss_rate(&self) -> f64 {
        if self.branches > 0 {
            self.branch_misses as f64 / self.branches as f64
        } else {
            0.0
        }
    }

    /// L1D miss rate (percent)
    pub fn l1d_miss_rate_percent(&self) -> f64 {
        // L1D misses as fraction of total memory-touching instructions is hard
        // to compute without L1D refs. We report raw misses and let callers
        // compare across regions.
        0.0
    }
}

// ─── Call tree node ──────────────────────────────────────────────────────────

/// A node in the per-thread region call tree.
///
/// Each unique (name, position-in-tree) gets one node. Repeated calls
/// to the same region at the same tree position accumulate into the
/// same node (call_count increments).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RegionNode {
    pub name: String,
    pub counters: RegionCounters,
    pub call_count: u64,
    pub children: Vec<RegionNode>,
}

impl RegionNode {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            counters: RegionCounters::default(),
            call_count: 0,
            children: Vec::new(),
        }
    }

    /// Find or create a child with the given name, return its index.
    fn find_or_create_child(&mut self, name: &str) -> usize {
        // Search existing children
        for (i, child) in self.children.iter().enumerate() {
            if child.name == name {
                return i;
            }
        }
        // Create new child
        self.children.push(RegionNode::new(name));
        self.children.len() - 1
    }

    /// Self-time: this node's counters minus sum of children's counters
    pub fn self_cycles(&self) -> u64 {
        let children_cycles: u64 = self.children.iter().map(|c| c.counters.cycles).sum();
        self.counters.cycles.saturating_sub(children_cycles)
    }

    pub fn self_wall_ns(&self) -> u64 {
        let children_ns: u64 = self.children.iter().map(|c| c.counters.wall_time_ns).sum();
        self.counters.wall_time_ns.saturating_sub(children_ns)
    }

    /// Merge another tree node into this one (same name assumed).
    /// Used to merge per-thread trees into the global report.
    fn merge_from(&mut self, other: &RegionNode) {
        self.counters.wall_time_ns += other.counters.wall_time_ns;
        self.counters.cycles += other.counters.cycles;
        self.counters.instructions += other.counters.instructions;
        self.counters.branches += other.counters.branches;
        self.counters.branch_misses += other.counters.branch_misses;
        self.counters.l1d_misses += other.counters.l1d_misses;
        self.counters.llc_misses += other.counters.llc_misses;
        self.counters.alloc_count += other.counters.alloc_count;
        self.counters.alloc_bytes += other.counters.alloc_bytes;
        self.counters.dealloc_count += other.counters.dealloc_count;
        self.counters.dealloc_bytes += other.counters.dealloc_bytes;
        self.counters.senses.page_faults_minor += other.counters.senses.page_faults_minor;
        self.counters.senses.page_faults_major += other.counters.senses.page_faults_major;
        self.counters.senses.ctx_voluntary += other.counters.senses.ctx_voluntary;
        self.counters.senses.ctx_involuntary += other.counters.senses.ctx_involuntary;
        self.counters.senses.futex_wait_ns += other.counters.senses.futex_wait_ns;
        self.counters.senses.io_read_bytes += other.counters.senses.io_read_bytes;
        self.counters.senses.io_write_bytes += other.counters.senses.io_write_bytes;
        self.counters.senses.disk_io_latency_ns += other.counters.senses.disk_io_latency_ns;
        self.call_count += other.call_count;

        // Merge children by name
        for other_child in &other.children {
            let idx = self.find_or_create_child(&other_child.name);
            self.children[idx].merge_from(other_child);
        }
    }
}

// ─── Per-thread PMU state ────────────────────────────────────────────────────

/// Handles into the perf counter group.
#[cfg(feature = "pmu")]
struct CounterIds {
    cycles: perf_event::Counter,
    instructions: perf_event::Counter,
    branches: perf_event::Counter,
    branch_misses: perf_event::Counter,
    l1d_misses: Option<perf_event::Counter>,
    llc_misses: Option<perf_event::Counter>,
}

/// Per-thread state: PMU group + region call tree.
struct ThreadRegionState {
    #[cfg(feature = "pmu")]
    group: perf_event::Group,
    #[cfg(feature = "pmu")]
    ids: CounterIds,
    /// Root of the call tree for this thread
    root: RegionNode,
    /// Stack of child indices tracing the current path in the tree.
    /// Empty = we're at root level.
    active_stack: Vec<usize>,
    /// Thread ID for reporting
    thread_id: u64,
    /// Per-invocation timeline events (enter_ns, exit_ns, tid, name_id).
    /// Drained on flush_thread() to the global registry.
    region_events: Vec<RegionTimestamp>,
    /// Pointer-comparison cache for sub-ns name interning on repeated calls.
    /// Since `#[profile]` names are string literals (&'static str), the pointer
    /// is stable across calls. Fast path: ~1ns (usize compare + branch).
    last_name_ptr: usize,
    last_name_id: u16,
}

impl ThreadRegionState {
    /// Try to initialize PMU counters for this thread.
    /// Falls back gracefully if counters aren't available.
    fn new() -> Self {
        let thread_id = thread_id();

        #[cfg(feature = "pmu")]
        {
            match Self::try_create_pmu() {
                Ok((group, ids)) => {
                    return Self {
                        group,
                        ids,
                        root: RegionNode::new("<thread_root>"),
                        active_stack: Vec::with_capacity(32),
                        thread_id,
                        region_events: Vec::with_capacity(1024),
                        last_name_ptr: 0,
                        last_name_id: 0,
                    };
                }
                Err(e) => {
                    eprintln!("[deep-inspector] Region PMU init failed on thread {}: {}", thread_id, e);
                    // Fall through to no-PMU state — we still track wall time
                }
            }
        }

        // PMU not available or feature disabled — still track wall time + allocs
        #[allow(unreachable_code)]
        Self {
            #[cfg(feature = "pmu")]
            group: {
                // Create a dummy group that we'll never read
                // This shouldn't be reached if try_create_pmu failed, but
                // we need the struct field to exist
                perf_event::Group::new().unwrap()
            },
            #[cfg(feature = "pmu")]
            ids: Self::try_create_pmu().unwrap().1,
            root: RegionNode::new("<thread_root>"),
            active_stack: Vec::with_capacity(32),
            thread_id,
            region_events: Vec::with_capacity(1024),
            last_name_ptr: 0,
            last_name_id: 0,
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create_pmu() -> Result<(perf_event::Group, CounterIds), String> {
        use perf_event::events::{Hardware, Cache, CacheId, CacheOp, CacheResult};
        use perf_event::{Builder, Group};

        let mut group = Group::new().map_err(|e| format!("Group::new: {}", e))?;

        let cycles = group.add(&Builder::new(Hardware::CPU_CYCLES))
            .map_err(|e| format!("CPU_CYCLES: {}", e))?;
        let instructions = group.add(&Builder::new(Hardware::INSTRUCTIONS))
            .map_err(|e| format!("INSTRUCTIONS: {}", e))?;
        let branches = group.add(&Builder::new(Hardware::BRANCH_INSTRUCTIONS))
            .map_err(|e| format!("BRANCH_INSTRUCTIONS: {}", e))?;
        let branch_misses = group.add(&Builder::new(Hardware::BRANCH_MISSES))
            .map_err(|e| format!("BRANCH_MISSES: {}", e))?;

        // L1D read misses — may not be available on all CPUs
        let l1d_misses = group.add(&Builder::new(Cache {
            which: CacheId::L1D,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        })).ok();

        // LLC (L3) read misses
        let llc_misses = group.add(&Builder::new(Cache {
            which: CacheId::LL,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        })).ok();

        group.enable().map_err(|e| format!("group.enable: {}", e))?;

        Ok((group, CounterIds {
            cycles,
            instructions,
            branches,
            branch_misses,
            l1d_misses,
            llc_misses,
        }))
    }

    /// Read current counter values without resetting.
    /// The returned snapshot includes a raw CLOCK_MONOTONIC nanosecond timestamp
    /// that serves double duty: wall-time diff for counters AND timeline events.
    fn snapshot_counters(&mut self) -> CounterSnapshot {
        #[cfg(feature = "pmu")]
        {
            if let Ok(counts) = self.group.read() {
                return CounterSnapshot {
                    wall_time_ns: clock_monotonic_ns(),
                    cycles: counts[&self.ids.cycles],
                    instructions: counts[&self.ids.instructions],
                    branches: counts[&self.ids.branches],
                    branch_misses: counts[&self.ids.branch_misses],
                    l1d_misses: self.ids.l1d_misses.as_ref()
                        .and_then(|c| counts.get(c))
                        .map(|e| e.value())
                        .unwrap_or(0),
                    llc_misses: self.ids.llc_misses.as_ref()
                        .and_then(|c| counts.get(c))
                        .map(|e| e.value())
                        .unwrap_or(0),
                };
            }
        }

        CounterSnapshot::zero_now()
    }

    /// Enter a region: navigate to or create the child node, push onto stack.
    /// Returns (counter snapshot, interned name_id).
    ///
    /// Name interning uses a pointer-comparison fast path: since `#[profile]`
    /// names are `&'static str` literals, the pointer is stable. Repeated calls
    /// to the same region hit the fast path (~1ns usize compare) instead of the
    /// global mutex (~20ns). This keeps the full entry path under 20ns overhead.
    fn enter_region(&mut self, name: &str) -> (CounterSnapshot, u16) {
        let snap = self.snapshot_counters();

        // Sub-ns name interning: pointer comparison for repeated calls
        let name_id = if self.last_name_ptr == name.as_ptr() as usize {
            self.last_name_id
        } else {
            let id = intern_region_name(name);
            self.last_name_ptr = name.as_ptr() as usize;
            self.last_name_id = id;
            id
        };

        // Navigate to the correct node in the tree
        let parent = self.current_node_mut();
        let child_idx = parent.find_or_create_child(name);
        self.active_stack.push(child_idx);

        (snap, name_id)
    }

    /// Exit a region: diff counters, accumulate into node, pop stack.
    /// Returns the exit CLOCK_MONOTONIC timestamp (reused by timeline — zero extra cost).
    fn exit_region(&mut self, entry_snap: CounterSnapshot) -> u64 {
        let exit_snap = self.snapshot_counters();

        // Compute diffs (raw u64 subtraction — simpler and faster than Instant::duration_since)
        let wall_ns = exit_snap.wall_time_ns.saturating_sub(entry_snap.wall_time_ns);
        let cycles = exit_snap.cycles.saturating_sub(entry_snap.cycles);
        let instructions = exit_snap.instructions.saturating_sub(entry_snap.instructions);
        let branches = exit_snap.branches.saturating_sub(entry_snap.branches);
        let branch_misses = exit_snap.branch_misses.saturating_sub(entry_snap.branch_misses);
        let l1d_misses = exit_snap.l1d_misses.saturating_sub(entry_snap.l1d_misses);
        let llc_misses = exit_snap.llc_misses.saturating_sub(entry_snap.llc_misses);

        // Accumulate into the current node
        let node = self.current_node_mut();
        node.counters.wall_time_ns += wall_ns;
        node.counters.cycles += cycles;
        node.counters.instructions += instructions;
        node.counters.branches += branches;
        node.counters.branch_misses += branch_misses;
        node.counters.l1d_misses += l1d_misses;
        node.counters.llc_misses += llc_misses;
        node.call_count += 1;

        // Pop the stack
        self.active_stack.pop();
        exit_snap.wall_time_ns
    }

    /// Get mutable reference to the currently active node.
    fn current_node_mut(&mut self) -> &mut RegionNode {
        let mut node = &mut self.root;
        for &idx in &self.active_stack {
            node = &mut node.children[idx];
        }
        node
    }
}

fn thread_id() -> u64 {
    // Use OS thread ID for stable identity across thread pool reuse
    unsafe { libc::syscall(libc::SYS_gettid) as u64 }
}

// ─── Thread-local storage ────────────────────────────────────────────────────

thread_local! {
    static THREAD_STATE: RefCell<Option<ThreadRegionState>> = const { RefCell::new(None) };
}

/// Initialize the thread-local region state if not already done.
/// Called automatically by RegionGuard::new().
fn ensure_thread_state() {
    THREAD_STATE.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if borrow.is_none() {
            *borrow = Some(ThreadRegionState::new());
        }
    });
}

// ─── RAII Region Guard ───────────────────────────────────────────────────────

/// RAII guard that measures hardware counters for a code region.
///
/// Created by `RegionGuard::new("name")` or the `#[profile]` / `region!()` macros.
/// Reads PMU counters on creation, diffs on drop, and accumulates into the
/// per-thread call tree.
///
/// # Example
///
/// ```rust,no_run
/// use deep_inspector::RegionGuard;
///
/// fn my_function() {
///     let _guard = RegionGuard::new("my_function");
///     // ... work happens here ...
///     // counters are read and accumulated when _guard drops
/// }
/// ```
pub struct RegionGuard {
    entry_snap: CounterSnapshot,
    entry_sense: Option<SenseSnap>,
    /// Interned region name ID — used for timeline events (zero-cost lookup on drop).
    name_id: u16,
    #[cfg(feature = "alloc-track")]
    entry_alloc_snap: (u64, u64, u64, u64), // (alloc_count, alloc_bytes, dealloc_count, dealloc_bytes)
}

impl RegionGuard {
    /// Enter a named region. Reads PMU counters immediately.
    ///
    /// The region name should be a static string (from macros) or a
    /// meaningful identifier. It becomes a node in the call tree.
    pub fn new(name: &str) -> Self {
        ensure_thread_state();

        // Capture BPF sense snapshot (if senses are enabled)
        let sense_ptr = SENSE_PTR.load(Ordering::Relaxed);
        let entry_sense = if !sense_ptr.is_null() {
            Some(unsafe { SenseSnap::capture(sense_ptr as *const u64) })
        } else {
            None
        };

        // Enter region — snapshot_counters() reads clock_monotonic_ns() internally,
        // so entry_snap.wall_time_ns IS our timeline enter_ns. Zero extra cost.
        // Name interning happens inside enter_region() with pointer-comparison
        // fast path (~1ns) — no mutex hit on repeated calls.
        let (entry_snap, name_id) = THREAD_STATE.with(|cell| {
            let mut borrow = cell.borrow_mut();
            let state = borrow.as_mut().expect("thread state initialized above");
            state.enter_region(name)
        });

        #[cfg(feature = "alloc-track")]
        let entry_alloc_snap = crate::alloc_tracker::snapshot_alloc_counters();

        Self {
            entry_snap,
            entry_sense,
            name_id,
            #[cfg(feature = "alloc-track")]
            entry_alloc_snap,
        }
    }
}

impl Drop for RegionGuard {
    fn drop(&mut self) {
        // Capture BPF sense delta
        let sense_delta = if let Some(ref entry) = self.entry_sense {
            let sense_ptr = SENSE_PTR.load(Ordering::Relaxed);
            if !sense_ptr.is_null() {
                let exit = unsafe { SenseSnap::capture(sense_ptr as *const u64) };
                Some(entry.delta_to(&exit))
            } else {
                None
            }
        } else {
            None
        };

        // Read alloc counters before PMU (alloc tracking is cheaper)
        #[cfg(feature = "alloc-track")]
        let alloc_diff = {
            let exit = crate::alloc_tracker::snapshot_alloc_counters();
            (
                exit.0.saturating_sub(self.entry_alloc_snap.0),
                exit.1.saturating_sub(self.entry_alloc_snap.1),
                exit.2.saturating_sub(self.entry_alloc_snap.2),
                exit.3.saturating_sub(self.entry_alloc_snap.3),
            )
        };

        THREAD_STATE.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(state) = borrow.as_mut() {
                // Capture depth BEFORE exit pops the stack
                let depth = state.active_stack.len() as u16;

                // exit_region reads clock_monotonic_ns() internally and returns it —
                // we reuse that as our timeline exit_ns. Zero additional clock reads.
                let exit_mono_ns = state.exit_region(self.entry_snap);

                // Push timeline event (thread-local Vec write, ~5ns)
                if state.region_events.len() < MAX_REGION_EVENTS_PER_THREAD {
                    state.region_events.push(RegionTimestamp {
                        enter_ns: self.entry_snap.wall_time_ns,
                        exit_ns: exit_mono_ns,
                        tid: state.thread_id as u32,
                        name_id: self.name_id,
                        depth,
                    });
                }

                // Apply sense deltas and alloc counters to the just-exited node.
                // exit_region() popped the stack, so the node is a child of current.
                let parent = state.current_node_mut();
                if let Some(child) = parent.children.last_mut() {
                    if let Some(sd) = sense_delta {
                        child.counters.senses.page_faults_minor += sd.page_faults_minor;
                        child.counters.senses.page_faults_major += sd.page_faults_major;
                        child.counters.senses.ctx_voluntary += sd.ctx_voluntary;
                        child.counters.senses.ctx_involuntary += sd.ctx_involuntary;
                        child.counters.senses.futex_wait_ns += sd.futex_wait_ns;
                        child.counters.senses.io_read_bytes += sd.io_read_bytes;
                        child.counters.senses.io_write_bytes += sd.io_write_bytes;
                        child.counters.senses.disk_io_latency_ns += sd.disk_io_latency_ns;
                    }

                    #[cfg(feature = "alloc-track")]
                    {
                        child.counters.alloc_count += alloc_diff.0;
                        child.counters.alloc_bytes += alloc_diff.1;
                        child.counters.dealloc_count += alloc_diff.2;
                        child.counters.dealloc_bytes += alloc_diff.3;
                    }
                }
            }
        });
    }
}

// ─── Global Registry ─────────────────────────────────────────────────────────

/// Global registry that collects per-thread region trees for reporting.
///
/// Call `RegionRegistry::global().flush_thread()` to push the current thread's
/// tree into the registry.
pub struct RegionRegistry {
    /// Merged trees from all threads, keyed by thread ID
    thread_trees: Mutex<Vec<(u64, RegionNode)>>,
    /// Accumulated timeline events from all threads (drained on flush)
    timeline_events: Mutex<Vec<RegionTimestamp>>,
}

static GLOBAL_REGISTRY: once_cell::sync::Lazy<RegionRegistry> =
    once_cell::sync::Lazy::new(|| RegionRegistry {
        thread_trees: Mutex::new(Vec::new()),
        timeline_events: Mutex::new(Vec::new()),
    });

impl RegionRegistry {
    /// Access the global registry singleton.
    pub fn global() -> &'static RegionRegistry {
        &GLOBAL_REGISTRY
    }

    /// Flush the calling thread's region tree into the global registry.
    ///
    /// This takes the thread's tree (replacing it with a fresh root), so the
    /// thread can continue profiling new regions after the flush.
    pub fn flush_thread(&self) {
        THREAD_STATE.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(state) = borrow.as_mut() {
                // Drain timeline events even if tree is empty
                let events = std::mem::take(&mut state.region_events);

                if state.root.children.is_empty() && events.is_empty() {
                    return; // nothing to flush
                }

                let tid = state.thread_id;
                let tree = std::mem::replace(
                    &mut state.root,
                    RegionNode::new("<thread_root>"),
                );
                state.active_stack.clear();

                let mut trees = self.thread_trees.lock();
                // Merge into existing entry for this thread, or add new
                let existing = trees.iter_mut().find(|(id, _)| *id == tid);
                match existing {
                    Some((_, ref mut root)) => root.merge_from(&tree),
                    None => trees.push((tid, tree)),
                }
                drop(trees);

                // Append timeline events to global store
                if !events.is_empty() {
                    self.timeline_events.lock().extend(events);
                }
            }
        });
    }

    /// Get a merged tree across all threads.
    pub fn merged_tree(&self) -> RegionNode {
        // First flush current thread
        self.flush_thread();

        let trees = self.thread_trees.lock();
        let mut merged = RegionNode::new("<all_threads>");

        for (_, tree) in trees.iter() {
            merged.merge_from(tree);
        }

        merged
    }

    /// Get per-thread trees (thread_id, tree).
    pub fn per_thread_trees(&self) -> Vec<(u64, RegionNode)> {
        self.flush_thread();
        self.thread_trees.lock().clone()
    }

    /// Drain all accumulated timeline events. Returns ownership.
    /// Called by the unified Timeline builder to merge with BPF and PMU events.
    pub fn drain_timeline_events(&self) -> Vec<RegionTimestamp> {
        self.flush_thread();
        std::mem::take(&mut *self.timeline_events.lock())
    }

    /// Get timeline events without draining (cloned snapshot).
    pub fn timeline_events(&self) -> Vec<RegionTimestamp> {
        self.timeline_events.lock().clone()
    }

    /// Clear all collected data.
    pub fn clear(&self) {
        self.thread_trees.lock().clear();
        self.timeline_events.lock().clear();
        // Also clear the current thread's state
        THREAD_STATE.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(state) = borrow.as_mut() {
                state.root = RegionNode::new("<thread_root>");
                state.active_stack.clear();
                state.region_events.clear();
            }
        });
    }

}

impl fmt::Display for RegionCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cycles={} insns={} ipc={:.2} l1d_miss={} llc_miss={}",
            self.cycles, self.instructions, self.ipc(),
            self.l1d_misses, self.llc_misses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: find a child node by name in a node's children.
    fn find_child<'a>(node: &'a RegionNode, name: &str) -> Option<&'a RegionNode> {
        node.children.iter().find(|c| c.name == name)
    }

    #[test]
    fn test_region_guard_builds_tree() {
        // Use unique names to avoid collision with parallel tests
        {
            let _outer = RegionGuard::new("test_tree_outer");
            {
                let _inner1 = RegionGuard::new("test_tree_inner1");
                let mut sum = 0u64;
                for i in 0..1000u64 {
                    sum = sum.wrapping_add(i);
                }
                std::hint::black_box(sum);
            }
            {
                let _inner2 = RegionGuard::new("test_tree_inner2");
                let mut sum = 0u64;
                for i in 0..2000u64 {
                    sum = sum.wrapping_add(i);
                }
                std::hint::black_box(sum);
            }
        }

        let merged = RegionRegistry::global().merged_tree();
        let outer = find_child(&merged, "test_tree_outer")
            .expect("should find test_tree_outer in merged tree");

        assert_eq!(outer.call_count, 1);
        assert!(find_child(outer, "test_tree_inner1").is_some(), "inner1 missing");
        assert!(find_child(outer, "test_tree_inner2").is_some(), "inner2 missing");
        assert!(outer.counters.wall_time_ns > 0,
            "outer wall_time_ns should be > 0, got {}", outer.counters.wall_time_ns);
    }

    #[test]
    fn test_repeated_region_accumulates() {
        for _ in 0..10 {
            let _guard = RegionGuard::new("test_repeat_region");
            std::hint::black_box(42);
        }

        let merged = RegionRegistry::global().merged_tree();
        let node = find_child(&merged, "test_repeat_region")
            .expect("should find test_repeat_region");

        assert_eq!(node.call_count, 10);
    }

    #[test]
    fn test_nested_counters_consistent() {
        {
            let _outer = RegionGuard::new("test_nest_parent");
            let mut sum = 0u64;
            for i in 0..50_000u64 {
                sum = sum.wrapping_add(i.wrapping_mul(i));
            }
            std::hint::black_box(sum);
            {
                let _inner = RegionGuard::new("test_nest_child");
                let mut sum2 = 0u64;
                for i in 0..50_000u64 {
                    sum2 = sum2.wrapping_add(i.wrapping_mul(i));
                }
                std::hint::black_box(sum2);
            }
        }

        let merged = RegionRegistry::global().merged_tree();
        let parent = find_child(&merged, "test_nest_parent")
            .expect("should find test_nest_parent");
        let child = find_child(parent, "test_nest_child")
            .expect("should find test_nest_child");

        // Parent's wall time should be >= child's wall time
        assert!(parent.counters.wall_time_ns >= child.counters.wall_time_ns,
            "parent wall={} < child wall={}",
            parent.counters.wall_time_ns, child.counters.wall_time_ns);
    }
}

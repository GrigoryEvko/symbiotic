//! Sensory system — the organism's complete self-awareness.
//!
//! # Two capture paths
//!
//! **Zero-copy (eBPF, <100ns)**: When the `ebpf` feature is enabled and BPF
//! loads successfully, `capture()` reads a mmap'd shared-memory array.
//! 96 counters × 8 bytes = 768 bytes = 12 cache lines. With CCD-local
//! L3 hits on Zen 3, this takes ~60ns for the entire sensory snapshot.
//!
//! **Fallback (/proc reads)**: Without eBPF, senses are read from procfs.
//! Still fast (~100-500us) but orders of magnitude slower than zero-copy.
//!
//! Identity is always cached via `OnceLock` — 0ns after first call.

pub mod identity;
pub mod memory;
pub mod files;
pub mod network;
pub mod scheduler;
pub mod health;
#[cfg(feature = "ebpf")]
pub mod zero_copy;

#[cfg(feature = "ebpf")]
use std::sync::OnceLock;

/// Global zero-copy senses instance (initialized lazily on first use).
#[cfg(feature = "ebpf")]
static ZERO_COPY: OnceLock<Option<zero_copy::ZeroCopySenses>> = OnceLock::new();

/// Initialize the zero-copy BPF sensory system.
/// Call early (e.g. in BenchProfiler::new) for best results.
/// Returns true if BPF senses are active.
#[cfg(feature = "ebpf")]
pub fn init_zero_copy() -> bool {
    if let Some(zc) = get_zero_copy() {
        // Auto-enable sensory capture in RegionGuard
        #[cfg(feature = "profiling")]
        crate::regions::enable_senses(zc.counters_ptr());
        true
    } else {
        false
    }
}

/// Get reference to zero-copy senses (for benchmarking).
#[cfg(feature = "ebpf")]
pub fn get_zero_copy_for_bench() -> Option<&'static zero_copy::ZeroCopySenses> {
    get_zero_copy()
}

#[cfg(feature = "ebpf")]
fn get_zero_copy() -> Option<&'static zero_copy::ZeroCopySenses> {
    ZERO_COPY
        .get_or_init(|| match zero_copy::ZeroCopySenses::new() {
            Ok(zc) => Some(zc),
            Err(e) => {
                eprintln!("[symbiot] zero-copy senses unavailable: {e}");
                None
            }
        })
        .as_ref()
}

/// A complete sensory snapshot — everything the organism knows about itself.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SensorySnapshot {
    /// Who am I? (pid, exe, capabilities, cgroup, limits)
    /// Arc-wrapped for zero-cost cloning (~5ns vs ~700ns for String fields).
    pub identity: std::sync::Arc<identity::IdentitySense>,
    /// Where do I live in memory? (maps, RSS, PSS, categories)
    pub memory: memory::MemorySense,
    /// What files am I touching? (open FDs, I/O counters)
    pub files: files::FileSense,
    /// Who am I talking to? (TCP, UDP, Unix sockets)
    pub network: network::NetworkSense,
    /// How is the kernel scheduling me? (context switches, wait time, per-thread)
    pub scheduler: scheduler::SchedulerSense,
    /// Is the organism healthy? (signals, OOM, thermal, MCE)
    pub health: health::HealthSense,
}

impl SensorySnapshot {
    /// Capture all senses. Uses zero-copy BPF path when available (<50ns),
    /// falls back to /proc reads otherwise.
    pub fn capture() -> Self {
        // Try zero-copy BPF path (identity uses fast capture — skip thread count)
        #[cfg(feature = "ebpf")]
        if let Some(zc) = get_zero_copy() {
            let ident = identity::IdentitySense::capture_fast();
            let c = zc.read();
            return Self {
                identity: ident,
                network: network::NetworkSense::from_counters(&c),
                files: files::FileSense::from_counters(&c),
                memory: memory::MemorySense::from_counters(&c),
                scheduler: scheduler::SchedulerSense::from_counters(&c),
                health: health::HealthSense::from_counters(&c),
            };
        }

        // Fallback: /proc reads
        let ident = identity::IdentitySense::capture();
        Self {
            identity: ident,
            memory: memory::MemorySense::capture(),
            files: files::FileSense::capture(),
            network: network::NetworkSense::capture(),
            scheduler: scheduler::SchedulerSense::capture(),
            health: health::HealthSense::capture(),
        }
    }
}

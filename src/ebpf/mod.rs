//! eBPF profiling infrastructure for kernel-side data collection
//!
//! This module provides the userspace interface to eBPF programs:
//! - Loading and attaching eBPF programs
//! - Reading from BPF maps
//! - Processing kernel events
//! - Stack symbolization

pub mod controller;
pub mod events;
pub mod stacks;
pub mod maps;

use std::sync::Arc;
use parking_lot::RwLock;

/// Main eBPF profiling coordinator
pub struct EbpfProfiler {
    controller: controller::EbpfController,
    event_processor: events::EventProcessor,
    stack_processor: stacks::StackProcessor,
}

impl EbpfProfiler {
    pub fn new(config: EbpfConfig) -> Result<Self, String> {
        // TODO: Initialize eBPF profiler
        // 1. Check kernel version (need >= 5.8 for good eBPF support)
        // 2. Check for CAP_SYS_ADMIN or CAP_BPF capability
        // 3. Load compiled eBPF programs
        // 4. Setup event processing pipeline
        todo!("Initialize eBPF profiler")
    }

    /// Start 1000Hz CPU sampling
    pub fn start_aggressive_sampling(&mut self) -> Result<(), String> {
        // TODO: Configure and start high-frequency sampling
        // - Set sampling frequency to 1000Hz
        // - Attach to all CPUs
        // - Enable stack trace collection
        // - Start event processing threads
        todo!("Start 1000Hz sampling")
    }

    /// Mark span entry/exit for correlation
    pub fn mark_span_transition(&self, span_id: u64, entering: bool) {
        // TODO: Update eBPF maps to track current span
        // - Write to THREAD_TO_SPAN map
        // - Update span timing information
        // - Trigger span-specific counters if needed
        todo!("Mark span transition in eBPF")
    }

    /// Get aggregated profiling data
    pub fn get_profile_data(&self) -> ProfileData {
        // TODO: Read all BPF maps and aggregate data
        // - Stack counts from STACK_COUNTS map
        // - Cache miss correlations
        // - Allocation statistics
        // - Thread state information
        todo!("Get aggregated profile data")
    }

    /// Process events in real-time
    pub async fn stream_events(&mut self) -> EventStream {
        // TODO: Setup async event streaming
        // - Create per-CPU ring buffers
        // - Spawn processing tasks
        // - Return event stream
        todo!("Setup event streaming")
    }
}

/// Configuration for eBPF profiling
#[derive(Clone, Debug)]
pub struct EbpfConfig {
    /// CPU sampling frequency (Hz) - we use 1000Hz for detailed profiling
    pub cpu_sample_freq: u32,

    /// Cache miss sampling period (every N misses)
    pub cache_sample_period: u32,

    /// Enable memory allocation tracking
    pub track_allocations: bool,

    /// Minimum allocation size to track (bytes)
    pub min_alloc_size: usize,

    /// Enable thread migration tracking
    pub track_migrations: bool,

    /// Process filter (None = all processes)
    pub target_pid: Option<u32>,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            cpu_sample_freq: 1000,  // Aggressive 1000Hz
            cache_sample_period: 100, // Every 100 cache misses
            track_allocations: true,
            min_alloc_size: 4096,    // Track >= 4KB allocations
            track_migrations: true,
            target_pid: None,
        }
    }
}

/// Aggregated profile data from eBPF
#[derive(Default, Clone)]
pub struct ProfileData {
    /// CPU stack samples aggregated by stack trace
    pub stack_samples: Vec<StackSample>,

    /// Cache miss attribution to stacks
    pub cache_miss_stacks: Vec<CacheMissAttribution>,

    /// Memory allocation sites
    pub allocation_sites: Vec<AllocationSite>,

    /// Thread state timeline
    pub thread_states: Vec<ThreadStateChange>,

    /// Syscall latencies
    pub syscall_latencies: Vec<SyscallLatency>,
}

#[derive(Clone)]
pub struct StackSample {
    pub stack_trace: Vec<String>,
    pub count: u64,
    pub cpu_time_ns: u64,
}

#[derive(Clone)]
pub struct CacheMissAttribution {
    pub stack_trace: Vec<String>,
    pub l1d_misses: u64,
    pub l2_misses: u64,
    pub l3_misses: u64,
}

#[derive(Clone)]
pub struct AllocationSite {
    pub stack_trace: Vec<String>,
    pub total_bytes: u64,
    pub allocation_count: u64,
    pub avg_size: u64,
}

#[derive(Clone)]
pub struct ThreadStateChange {
    pub tid: u32,
    pub timestamp_ns: u64,
    pub old_state: ThreadState,
    pub new_state: ThreadState,
    pub cpu: u32,
}

#[derive(Clone, Debug)]
pub enum ThreadState {
    Running,
    Sleeping,
    Waiting,
    Blocked,
}

#[derive(Clone)]
pub struct SyscallLatency {
    pub syscall: String,
    pub count: u64,
    pub total_latency_ns: u64,
    pub max_latency_ns: u64,
}

/// Event stream for real-time processing
pub struct EventStream {
    // TODO: Implement async stream of events
}

// Re-export key types
pub use controller::EbpfController;
pub use events::EventProcessor;
pub use stacks::StackProcessor;
//! Sensory system — the organism's complete self-awareness.
//!
//! Each sense reads a different facet of `/proc/self/*` to build
//! a total picture of the running process: identity, memory layout,
//! open files, network connections, and scheduler behavior.

pub mod identity;
pub mod memory;
pub mod files;
pub mod network;
pub mod scheduler;

/// A complete sensory snapshot — everything the organism knows about itself.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SensorySnapshot {
    /// Who am I? (pid, exe, capabilities, cgroup, limits)
    pub identity: identity::IdentitySense,
    /// Where do I live in memory? (maps, RSS, PSS, categories)
    pub memory: memory::MemorySense,
    /// What files am I touching? (open FDs, I/O counters)
    pub files: files::FileSense,
    /// Who am I talking to? (TCP, UDP, Unix sockets)
    pub network: network::NetworkSense,
    /// How is the kernel scheduling me? (context switches, wait time, per-thread)
    pub scheduler: scheduler::SchedulerSense,
}

impl SensorySnapshot {
    /// Capture all senses in one atomic(ish) sweep.
    pub fn capture() -> Self {
        Self {
            identity: identity::IdentitySense::capture(),
            memory: memory::MemorySense::capture(),
            files: files::FileSense::capture(),
            network: network::NetworkSense::capture(),
            scheduler: scheduler::SchedulerSense::capture(),
        }
    }
}

//! Health sense — is the organism sick or dying?
//!
//! Tracks reliability-critical signals: fatal signals, OOM events,
//! thermal throttling, and hardware errors (MCE). These are "environmental
//! awareness" counters — some are system-wide (OOM, thermal, MCE) because
//! they affect the organism regardless of which process triggered them.

/// Reliability and health awareness.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct HealthSense {
    /// Fatal signals received (SIGSEGV, SIGBUS, SIGKILL, SIGABRT, SIGFPE)
    pub signal_fatal_count: u64,
    /// Last signal number received (any signal)
    pub signal_last_signo: u64,
    /// System-wide OOM kills observed
    pub oom_kills_system: u64,
    /// Whether WE are an OOM victim (1 = yes)
    pub oom_kill_us: u64,
    /// Worst-case OOM reclaim stall loops (system-wide pressure)
    pub reclaim_stall_loops: u64,
    /// Highest thermal trip type seen (0=ACTIVE, 1=PASSIVE, 2=HOT, 3=CRITICAL)
    pub thermal_max_trip: u64,
    /// Machine check exceptions (hardware errors)
    pub mce_count: u64,
}

impl HealthSense {
    /// Construct from BPF zero-copy counters.
    #[cfg(feature = "ebpf")]
    pub fn from_counters(c: &super::zero_copy::SenseCounters) -> Self {
        Self {
            signal_fatal_count: c.signal_fatal_count,
            signal_last_signo: c.signal_last_signo,
            oom_kills_system: c.oom_kills_system,
            oom_kill_us: c.oom_kill_us,
            reclaim_stall_loops: c.reclaim_stall_loops,
            thermal_max_trip: c.thermal_max_trip,
            mce_count: c.mce_count,
        }
    }

    /// Capture from /proc (limited — most health counters are BPF-only).
    pub fn capture() -> Self {
        Self::default()
    }
}

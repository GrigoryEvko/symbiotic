//! Scheduler sense — the organism knows its temporal life.
//!
//! Reads `/proc/self/sched`, `/proc/self/schedstat`, and per-thread
//! `/proc/self/task/*/schedstat` to understand scheduling behavior.

use std::fs;

/// Complete scheduler self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SchedulerSense {
    /// Process-level scheduling stats
    pub process: ProcessSchedStats,
    /// Per-thread scheduling stats (sorted by run_time descending)
    pub threads: Vec<ThreadSchedStats>,
}

/// Process-level scheduling stats from /proc/self/sched + schedstat.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ProcessSchedStats {
    /// Total voluntary context switches
    pub voluntary_switches: u64,
    /// Total involuntary context switches (preempted by kernel)
    pub involuntary_switches: u64,
    /// Total time spent running on CPU (nanoseconds)
    pub run_time_ns: u64,
    /// Total time spent waiting in run queue (nanoseconds)
    pub wait_time_ns: u64,
    /// Number of timeslices used
    pub timeslices: u64,
    /// Scheduling policy (SCHED_NORMAL, SCHED_FIFO, etc.)
    pub policy: String,
    /// Nice value
    pub nice: i32,
    /// Number of migrations between CPUs
    pub nr_migrations: u64,
    /// Number of futex wait operations
    pub futex_wait_count: u64,
    /// Total time spent in futex waits (nanoseconds)
    pub futex_wait_ns: u64,
    /// Number of new threads created (clone() calls)
    pub threads_created: u64,
    /// Time sleeping voluntarily (nanoseconds, requires schedstats)
    pub sleep_ns: u64,
    /// Time waiting on I/O (nanoseconds, requires schedstats)
    pub iowait_ns: u64,
    /// Time blocked on locks/other (nanoseconds, requires schedstats)
    pub blocked_ns: u64,
    /// Wakeups received from other threads
    pub wakeups_received: u64,
    /// Wakeups sent to other threads
    pub wakeups_sent: u64,
    /// Kernel lock contention count (mutex/spinlock)
    pub kernel_lock_count: u64,
    /// Total time in kernel lock contention (nanoseconds)
    pub kernel_lock_ns: u64,
    /// CPU time stolen by softirq handlers (nanoseconds)
    pub softirq_stolen_ns: u64,
    /// Number of threads that exited
    pub threads_exited: u64,
    /// CPU frequency change events (system-wide)
    pub cpu_freq_changes: u64,
}

/// Per-thread scheduling stats.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ThreadSchedStats {
    pub tid: u32,
    pub name: String,
    /// Time on CPU (nanoseconds)
    pub run_time_ns: u64,
    /// Time waiting in run queue (nanoseconds)
    pub wait_time_ns: u64,
    /// Number of timeslices
    pub timeslices: u64,
    /// Percentage of time spent waiting vs running
    pub wait_percent: f64,
}

impl SchedulerSense {
    /// Construct from BPF zero-copy counters (~0ns, no allocation).
    #[cfg(feature = "ebpf")]
    pub fn from_counters(c: &super::zero_copy::SenseCounters) -> Self {
        Self {
            process: ProcessSchedStats {
                voluntary_switches: c.ctx_vol,
                involuntary_switches: c.ctx_invol,
                run_time_ns: c.runtime_ns,
                wait_time_ns: c.wait_ns,
                timeslices: 0,
                policy: String::new(),
                nice: 0,
                nr_migrations: c.migrations,
                futex_wait_count: c.futex_wait_count,
                futex_wait_ns: c.futex_wait_ns,
                threads_created: c.threads_created,
                sleep_ns: c.sched_sleep_ns,
                iowait_ns: c.sched_iowait_ns,
                blocked_ns: c.sched_blocked_ns,
                wakeups_received: c.wakeups_received,
                wakeups_sent: c.wakeups_sent,
                kernel_lock_count: c.kernel_lock_count,
                kernel_lock_ns: c.kernel_lock_ns,
                softirq_stolen_ns: c.softirq_stolen_ns,
                threads_exited: c.threads_exited,
                cpu_freq_changes: c.cpu_freq_changes,
            },
            threads: Vec::new(),
        }
    }

    /// Capture a complete scheduler snapshot.
    pub fn capture() -> Self {
        let process = Self::read_process_sched();
        let mut threads = Self::read_thread_sched();
        threads.sort_by(|a, b| b.run_time_ns.cmp(&a.run_time_ns));

        Self { process, threads }
    }

    fn read_process_sched() -> ProcessSchedStats {
        let mut stats = ProcessSchedStats::default();

        // /proc/self/sched — detailed scheduling info
        if let Ok(content) = fs::read_to_string("/proc/self/sched") {
            for line in content.lines() {
                let val_u64 = |line: &str| -> Option<u64> {
                    let (_, v) = line.split_once(':')?;
                    v.trim().split('.').next()?.trim().parse().ok()
                };
                let val_i32 = |line: &str| -> Option<i32> {
                    let (_, v) = line.split_once(':')?;
                    v.trim().parse().ok()
                };

                if line.starts_with("nr_voluntary_switches") {
                    stats.voluntary_switches = val_u64(line).unwrap_or(0);
                } else if line.starts_with("nr_involuntary_switches") {
                    stats.involuntary_switches = val_u64(line).unwrap_or(0);
                } else if line.starts_with("se.sum_exec_runtime") {
                    // Value is in milliseconds with decimals
                    if let Some((_, v)) = line.split_once(':') {
                        if let Ok(ms) = v.trim().parse::<f64>() {
                            stats.run_time_ns = (ms * 1_000_000.0) as u64;
                        }
                    }
                } else if line.starts_with("se.nr_migrations") {
                    stats.nr_migrations = val_u64(line).unwrap_or(0);
                } else if line.starts_with("policy") {
                    if let Some((_, v)) = line.split_once(':') {
                        stats.policy = match v.trim() {
                            "0" => "SCHED_NORMAL".to_string(),
                            "1" => "SCHED_FIFO".to_string(),
                            "2" => "SCHED_RR".to_string(),
                            "3" => "SCHED_BATCH".to_string(),
                            "5" => "SCHED_IDLE".to_string(),
                            "6" => "SCHED_DEADLINE".to_string(),
                            other => format!("POLICY_{}", other),
                        };
                    }
                } else if line.starts_with("prio") {
                    // prio = 120 + nice, so nice = prio - 120
                    if let Some(prio) = val_i32(line) {
                        stats.nice = prio - 120;
                    }
                }
            }
        }

        // /proc/self/schedstat — run_time, wait_time, timeslices
        if let Ok(content) = fs::read_to_string("/proc/self/schedstat") {
            let parts: Vec<&str> = content.trim().split_whitespace().collect();
            if parts.len() >= 3 {
                if let Ok(run) = parts[0].parse::<u64>() {
                    stats.run_time_ns = run;
                }
                if let Ok(wait) = parts[1].parse::<u64>() {
                    stats.wait_time_ns = wait;
                }
                if let Ok(ts) = parts[2].parse::<u64>() {
                    stats.timeslices = ts;
                }
            }
        }

        stats
    }

    fn read_thread_sched() -> Vec<ThreadSchedStats> {
        let task_dir = "/proc/self/task";
        let entries = match fs::read_dir(task_dir) {
            Ok(e) => e,
            Err(_) => return Vec::new(),
        };

        entries.filter_map(|entry| {
            let entry = entry.ok()?;
            let tid: u32 = entry.file_name().to_str()?.parse().ok()?;

            // Thread name from comm
            let name = fs::read_to_string(format!("{}/{}/comm", task_dir, tid))
                .unwrap_or_else(|_| format!("thread-{}", tid))
                .trim()
                .to_string();

            // schedstat: run_time_ns wait_time_ns timeslices
            let schedstat = fs::read_to_string(format!("{}/{}/schedstat", task_dir, tid)).ok()?;
            let parts: Vec<&str> = schedstat.trim().split_whitespace().collect();
            if parts.len() < 3 { return None; }

            let run_time_ns: u64 = parts[0].parse().ok()?;
            let wait_time_ns: u64 = parts[1].parse().ok()?;
            let timeslices: u64 = parts[2].parse().ok()?;

            let total = run_time_ns + wait_time_ns;
            let wait_percent = if total > 0 {
                wait_time_ns as f64 / total as f64 * 100.0
            } else {
                0.0
            };

            Some(ThreadSchedStats {
                tid,
                name,
                run_time_ns,
                wait_time_ns,
                timeslices,
                wait_percent,
            })
        })
        .collect()
    }
}

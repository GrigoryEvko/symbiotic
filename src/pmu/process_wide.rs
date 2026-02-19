//! Process-wide PMU counters with `inherit(true)`.
//!
//! Unlike `PipelineCollector` which uses `Group::new()` (pid=0 = current thread only),
//! these are ungrouped counters with `inherit(true)` that count events across ALL
//! threads in the process — including rayon workers, thread pool threads, etc.
//!
//! `inherit(true)` is incompatible with `Group` (kernel returns EINVAL), so these
//! are standalone `Counter` objects. Only 4 counters — well within Zen 3's 6 GP PMU
//! slots, and leaves headroom for per-region counters.

#[cfg(feature = "pmu")]
use perf_event::events::Hardware;
#[cfg(feature = "pmu")]
use perf_event::{Builder, Counter};

/// Process-wide PMU counters that inherit to all child threads.
///
/// Created once at profiler start, read at end. The delta gives accurate
/// totals regardless of workload duration or thread count.
///
/// Counters are behind a `Mutex` so `read_snapshot()` takes `&self` —
/// enabling lock-free sharing with the query server. The lock is held
/// for ~4 microseconds (4 `read()` syscalls).
#[cfg(feature = "pmu")]
pub struct ProcessWideCounters {
    inner: parking_lot::Mutex<PmuInner>,
}

#[cfg(feature = "pmu")]
struct PmuInner {
    cycles: Counter,
    instructions: Counter,
    branches: Counter,
    branch_misses: Counter,
}

/// Snapshot of process-wide counter values.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ProcessSnapshot {
    pub wall_time_secs: f64,
    /// Total CPU-seconds consumed by all threads
    pub cpu_seconds: f64,
    /// cpu_seconds / wall_time_secs — how many cores were busy on average
    pub cores_utilized: f64,
    /// Fraction of CPU time in user mode (0.0–1.0)
    pub user_percent: f64,
    /// Fraction of CPU time in kernel mode (0.0–1.0)
    pub system_percent: f64,
    /// Total hardware cycles across all threads
    pub total_cycles: Option<u64>,
    /// Total retired instructions across all threads
    pub total_instructions: Option<u64>,
    /// Instructions per cycle (process-wide)
    pub process_ipc: Option<f64>,
    /// Branch miss rate (0.0–1.0)
    pub branch_miss_rate: Option<f64>,
    /// Total branches (for context)
    pub total_branches: Option<u64>,
    /// Total branch misses (for context)
    pub total_branch_misses: Option<u64>,
    /// Per-core utilization at snapshot time (core_id, cpu_percent)
    #[serde(default)]
    pub core_utilization: Vec<CoreUtilization>,
}

/// Per-core utilization at a point in time.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CoreUtilization {
    pub core_id: usize,
    /// CPU% of our process on this core (0.0–100.0)
    pub usage_percent: f64,
    /// Thread names running on this core
    pub threads: Vec<String>,
}

/// Time-series of per-core utilization for charting.
///
/// Each sample captures which cores were busy and how much.
/// Built from the background sampling thread's periodic snapshots.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct UtilizationTimeline {
    /// Timestamped samples (offset from profiling start)
    pub samples: Vec<TimelineSample>,
    /// Number of logical cores on the system
    pub num_cores: usize,
}

/// A single point in the utilization timeline.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TimelineSample {
    /// Seconds since profiling started
    pub time_offset_secs: f64,
    /// Per-core utilization (indexed by core_id, 0.0–100.0)
    /// Sparse: only cores with activity are included.
    pub core_usage: Vec<(usize, f64)>,
    /// Total process CPU% at this sample
    pub total_cpu_percent: f64,
}

impl UtilizationTimeline {
    /// Render an ASCII utilization chart for terminal output.
    ///
    /// Shows total CPU% over time as a sparkline, plus per-core heatmap.
    /// `width` is the chart width in characters.
    pub fn render_ascii(&self, width: usize) -> Vec<String> {
        if self.samples.is_empty() || width == 0 {
            return vec!["  (no utilization data)".to_string()];
        }

        let mut lines = Vec::new();

        // Total CPU% sparkline
        let total_sparkline = self.sparkline(
            &self.samples.iter().map(|s| s.total_cpu_percent).collect::<Vec<_>>(),
            width,
        );
        let peak_total: f64 = self.samples.iter()
            .map(|s| s.total_cpu_percent)
            .fold(0.0f64, f64::max);
        lines.push(format!("  Total: {} peak {:.0}%", total_sparkline, peak_total));

        // Find which cores were actually used
        let mut active_cores: Vec<usize> = Vec::new();
        for sample in &self.samples {
            for &(core_id, usage) in &sample.core_usage {
                if usage > 1.0 && !active_cores.contains(&core_id) {
                    active_cores.push(core_id);
                }
            }
        }
        active_cores.sort();

        // Per-core sparklines (only active cores, max 16)
        for &core_id in active_cores.iter().take(16) {
            let core_values: Vec<f64> = self.samples.iter()
                .map(|s| {
                    s.core_usage.iter()
                        .find(|&&(c, _)| c == core_id)
                        .map(|&(_, v)| v)
                        .unwrap_or(0.0)
                })
                .collect();
            let peak: f64 = core_values.iter().fold(0.0f64, |a, &b| a.max(b));
            if peak > 1.0 {
                let sparkline = self.sparkline(&core_values, width);
                lines.push(format!("  C{:02}:   {} peak {:.0}%", core_id, sparkline, peak));
            }
        }

        // Time axis
        if let (Some(first), Some(last)) = (self.samples.first(), self.samples.last()) {
            let duration = last.time_offset_secs - first.time_offset_secs;
            let label = format!("  {:>8} {: >width$}", "0s", format!("{:.2}s", duration), width = width - 2);
            lines.push(label);
        }

        lines
    }

    /// Downsample and render a sparkline from values.
    fn sparkline(&self, values: &[f64], width: usize) -> String {
        if values.is_empty() {
            return " ".repeat(width);
        }

        let blocks = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

        // Downsample to `width` bins
        let bin_size = (values.len() as f64 / width as f64).max(1.0);
        let mut result = String::with_capacity(width);

        for i in 0..width {
            let start = (i as f64 * bin_size) as usize;
            let end = ((i + 1) as f64 * bin_size).min(values.len() as f64) as usize;
            if start >= values.len() {
                result.push(' ');
                continue;
            }

            let avg = if end > start {
                values[start..end].iter().sum::<f64>() / (end - start) as f64
            } else {
                values[start]
            };

            // Scale: 0% = ▁, 100% = █
            let level = ((avg / 100.0) * 7.0).round() as usize;
            result.push(blocks[level.min(7)]);
        }

        result
    }

    /// Build timeline from collected thread metrics samples.
    ///
    /// Each sample's `ThreadMetrics` gives per-thread CPU% and core assignment.
    /// We aggregate by core to get per-core utilization.
    pub fn from_thread_samples(
        samples: &[(f64, crate::metrics::ThreadMetrics)],
    ) -> Self {
        let num_cores = num_cpus::get();
        let mut timeline_samples = Vec::with_capacity(samples.len());

        for (time_offset, threads) in samples {
            let mut core_usage: std::collections::HashMap<usize, f64> = std::collections::HashMap::new();
            let mut total_cpu = 0.0;

            for thread in &threads.threads {
                total_cpu += thread.work_percent;
                if let Some(cpu) = thread.cpu {
                    *core_usage.entry(cpu).or_default() += thread.work_percent;
                }
            }

            let mut core_vec: Vec<(usize, f64)> = core_usage.into_iter()
                .filter(|&(_, v)| v > 0.1)
                .collect();
            core_vec.sort_by_key(|&(c, _)| c);

            timeline_samples.push(TimelineSample {
                time_offset_secs: *time_offset,
                core_usage: core_vec,
                total_cpu_percent: total_cpu,
            });
        }

        Self {
            samples: timeline_samples,
            num_cores,
        }
    }
}

#[cfg(feature = "pmu")]
impl ProcessWideCounters {
    /// Open 4 inherit-mode counters for the current process.
    ///
    /// Returns `None` if any counter fails to open (VM, permissions, etc.)
    pub fn new() -> Option<Self> {
        let build = |hw| -> Option<Counter> {
            let mut counter = Builder::new(hw)
                .inherit(true)
                .build()
                .ok()?;
            counter.enable().ok()?;
            Some(counter)
        };

        Some(Self {
            inner: parking_lot::Mutex::new(PmuInner {
                cycles: build(Hardware::CPU_CYCLES)?,
                instructions: build(Hardware::INSTRUCTIONS)?,
                branches: build(Hardware::BRANCH_INSTRUCTIONS)?,
                branch_misses: build(Hardware::BRANCH_MISSES)?,
            }),
        })
    }

    /// Read all counters and produce a snapshot with derived metrics.
    ///
    /// Takes `&self` — the inner Mutex is held only for the 4 counter reads
    /// (~4μs total). Safe to call from any thread (inherit-mode counters
    /// aggregate across all threads in the process).
    pub fn read_snapshot(
        &self,
        wall_secs: f64,
        cpu_secs: f64,
        user_pct: f64,
        sys_pct: f64,
    ) -> ProcessSnapshot {
        let (cycles, instructions, branches, branch_misses) = {
            let mut inner = self.inner.lock();
            (
                inner.cycles.read().ok(),
                inner.instructions.read().ok(),
                inner.branches.read().ok(),
                inner.branch_misses.read().ok(),
            )
        };

        let ipc = match (instructions, cycles) {
            (Some(i), Some(c)) if c > 0 => Some(i as f64 / c as f64),
            _ => None,
        };

        let miss_rate = match (branch_misses, branches) {
            (Some(m), Some(b)) if b > 0 => Some(m as f64 / b as f64),
            _ => None,
        };

        ProcessSnapshot {
            wall_time_secs: wall_secs,
            cpu_seconds: cpu_secs,
            cores_utilized: if wall_secs > 0.0 { cpu_secs / wall_secs } else { 0.0 },
            user_percent: user_pct,
            system_percent: sys_pct,
            total_cycles: cycles,
            total_instructions: instructions,
            process_ipc: ipc,
            branch_miss_rate: miss_rate,
            total_branches: branches,
            total_branch_misses: branch_misses,
            core_utilization: Vec::new(), // filled in by BenchProfiler
        }
    }
}

/// Process CPU time from /proc/self/stat.
///
/// Fields 14 (utime) and 15 (stime) give cumulative CPU ticks
/// for all threads. Taking two readings and computing the delta
/// gives exact CPU utilization regardless of workload duration.
pub struct ProcSelfStat {
    /// User-mode CPU ticks (field 14, all threads)
    pub utime: u64,
    /// Kernel-mode CPU ticks (field 15, all threads)
    pub stime: u64,
}

impl ProcSelfStat {
    /// Read current process CPU ticks from /proc/self/stat.
    ///
    /// The comm field (field 2) can contain spaces and parentheses,
    /// so we find the last ')' and parse fields after it.
    pub fn read() -> Option<Self> {
        let data = std::fs::read_to_string("/proc/self/stat").ok()?;
        // Skip past "pid (comm_with_possible_spaces)" — find last ')'
        let after_comm = data.rfind(')')? + 2; // skip ") "
        let fields: Vec<&str> = data[after_comm..].split_whitespace().collect();
        // After comm: state(0), ppid(1), pgrp(2), session(3), tty_nr(4),
        // tpgid(5), flags(6), minflt(7), cminflt(8), majflt(9), cmajflt(10),
        // utime(11), stime(12)
        if fields.len() < 13 {
            return None;
        }
        Some(Self {
            utime: fields[11].parse().ok()?,
            stime: fields[12].parse().ok()?,
        })
    }

    /// Compute CPU-seconds delta between two readings.
    pub fn cpu_seconds_since(&self, start: &ProcSelfStat) -> f64 {
        let ticks_per_sec = ticks_per_second();
        let delta_utime = self.utime.saturating_sub(start.utime);
        let delta_stime = self.stime.saturating_sub(start.stime);
        (delta_utime + delta_stime) as f64 / ticks_per_sec as f64
    }

    /// Compute user-mode fraction of total CPU time.
    pub fn user_fraction(&self, start: &ProcSelfStat) -> f64 {
        let du = self.utime.saturating_sub(start.utime);
        let ds = self.stime.saturating_sub(start.stime);
        let total = du + ds;
        if total > 0 { du as f64 / total as f64 } else { 0.0 }
    }

    /// Compute kernel-mode fraction of total CPU time.
    pub fn system_fraction(&self, start: &ProcSelfStat) -> f64 {
        let du = self.utime.saturating_sub(start.utime);
        let ds = self.stime.saturating_sub(start.stime);
        let total = du + ds;
        if total > 0 { ds as f64 / total as f64 } else { 0.0 }
    }
}

/// Get kernel clock ticks per second (typically 100 on Linux).
fn ticks_per_second() -> u64 {
    // SAFETY: sysconf(_SC_CLK_TCK) is always safe
    let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if tps > 0 { tps as u64 } else { 100 }
}

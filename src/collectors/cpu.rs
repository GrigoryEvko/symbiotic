//! Process CPU metrics collector

use crate::collectors::Collector;
use crate::metrics::{CollectorData, CpuMetrics};
use std::time::Instant;
use std::fs;

pub struct CpuCollector {
    pid: u32,
    clock_ticks: u64,
    last_proc_stats: Option<ProcStats>,
    last_time: Option<Instant>,
    last_cpu_stats: Option<Vec<CpuCoreStats>>,
}

#[derive(Clone, Debug, Default)]
struct ProcStats {
    utime: u64,  // User mode CPU time in clock ticks
    stime: u64,  // Kernel mode CPU time in clock ticks
}

#[derive(Clone, Debug)]
struct CpuCoreStats {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
}

impl CpuCollector {
    pub fn new() -> Self {
        let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;

        Self {
            pid: std::process::id(),
            clock_ticks,
            last_proc_stats: None,
            last_time: None,
            last_cpu_stats: None,
        }
    }

    fn parse_proc_stat(&self) -> Result<ProcStats, String> {
        let path = format!("/proc/{}/stat", self.pid);
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read {}: {}", path, e))?;

        // The stat file has values separated by spaces, but the comm field (process name)
        // can contain spaces and is enclosed in parentheses.
        // Find the last ) to skip the comm field
        let rparen = content.rfind(')').ok_or("Invalid stat format")?;
        let fields = &content[rparen + 1..];
        let parts: Vec<&str> = fields.split_whitespace().collect();

        // Field indices after the comm field:
        // 0: state, 1: ppid, 2: pgrp, 3: session, 4: tty_nr, 5: tpgid
        // 6: flags, 7: minflt, 8: cminflt, 9: majflt, 10: cmajflt
        // 11: utime, 12: stime, 13: cutime, 14: cstime, 15: priority
        // 16: nice, 17: num_threads, ...

        let utime = parts.get(11)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let stime = parts.get(12)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        Ok(ProcStats {
            utime,
            stime,
        })
    }

    fn parse_system_cpu_stats(&self) -> Vec<CpuCoreStats> {
        // Read system-wide CPU usage from /proc/stat
        let mut stats = Vec::new();
        if let Ok(content) = fs::read_to_string("/proc/stat") {
            for line in content.lines() {
                if line.starts_with("cpu") && !line.starts_with("cpu ") {
                    // Per-CPU line like "cpu0 1234 0 5678 ..."
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 9 {
                        stats.push(CpuCoreStats {
                            user: parts[1].parse().unwrap_or(0),
                            nice: parts[2].parse().unwrap_or(0),
                            system: parts[3].parse().unwrap_or(0),
                            idle: parts[4].parse().unwrap_or(0),
                            iowait: parts[5].parse().unwrap_or(0),
                            irq: parts[6].parse().unwrap_or(0),
                            softirq: parts[7].parse().unwrap_or(0),
                            steal: parts[8].parse().unwrap_or(0),
                        });
                    }
                }
            }
        }
        stats
    }

    fn calculate_per_core_usage(&self, current: &[CpuCoreStats], previous: &[CpuCoreStats]) -> Vec<f64> {
        let mut usage = Vec::new();
        for (cur, prev) in current.iter().zip(previous.iter()) {
            let user_diff = cur.user.saturating_sub(prev.user);
            let nice_diff = cur.nice.saturating_sub(prev.nice);
            let system_diff = cur.system.saturating_sub(prev.system);
            let idle_diff = cur.idle.saturating_sub(prev.idle);
            let iowait_diff = cur.iowait.saturating_sub(prev.iowait);
            let irq_diff = cur.irq.saturating_sub(prev.irq);
            let softirq_diff = cur.softirq.saturating_sub(prev.softirq);
            let steal_diff = cur.steal.saturating_sub(prev.steal);

            let busy = user_diff + nice_diff + system_diff + irq_diff + softirq_diff + steal_diff;
            let total = busy + idle_diff + iowait_diff;

            if total > 0 {
                usage.push((busy as f64 / total as f64) * 100.0);
            } else {
                usage.push(0.0);
            }
        }
        usage
    }

    fn get_cpu_frequency(&self) -> (f64, f64) {
        // Try to read current and max frequency from sysfs
        let mut current_freq = 0.0;
        let mut max_freq = 0.0;
        let mut count = 0;

        for cpu in 0..32 {  // Check up to 32 CPUs
            let current_path = format!("/sys/devices/system/cpu/cpu{}/cpufreq/scaling_cur_freq", cpu);
            let max_path = format!("/sys/devices/system/cpu/cpu{}/cpufreq/scaling_max_freq", cpu);

            if let Ok(cur_str) = fs::read_to_string(&current_path) {
                if let Ok(cur_khz) = cur_str.trim().parse::<u64>() {
                    current_freq += cur_khz as f64 / 1_000_000.0; // Convert KHz to GHz
                    count += 1;
                }
            }

            if count == 1 {  // Only read max freq once
                if let Ok(max_str) = fs::read_to_string(&max_path) {
                    if let Ok(max_khz) = max_str.trim().parse::<u64>() {
                        max_freq = max_khz as f64 / 1_000_000.0; // Convert KHz to GHz
                    }
                }
            }

            if !std::path::Path::new(&current_path).exists() {
                break;  // No more CPUs
            }
        }

        if count > 0 {
            current_freq /= count as f64;  // Average frequency
        }

        (current_freq, max_freq)
    }

    fn calculate_usage(&mut self, current_stats: &ProcStats, current_cpu_stats: Vec<CpuCoreStats>) -> CpuMetrics {
        let current_time = Instant::now();
        let (freq_ghz, max_freq_ghz) = self.get_cpu_frequency();

        // Calculate per-core usage if we have previous stats
        let per_core_usage = if let Some(ref prev_cpu_stats) = self.last_cpu_stats {
            self.calculate_per_core_usage(&current_cpu_stats, prev_cpu_stats)
        } else {
            Vec::new()
        };

        let mut metrics = CpuMetrics {
            total_usage_percent: 0.0,
            per_core_usage: per_core_usage.clone(),
            frequency_ghz: freq_ghz,
            max_frequency_ghz: max_freq_ghz,
            user_percent: 0.0,
            system_percent: 0.0,
            iowait_percent: 0.0,
            steal_percent: 0.0,
            throttle_percent: 0.0,
        };

        // Calculate process CPU usage based on difference from last sample
        if let Some(ref last_stats) = self.last_proc_stats {
            if let Some(last_time) = self.last_time {
                let elapsed_secs = current_time.duration_since(last_time).as_secs_f64();
                if elapsed_secs > 0.0 {
                    // Calculate CPU ticks per second
                    let utime_diff = current_stats.utime.saturating_sub(last_stats.utime);
                    let stime_diff = current_stats.stime.saturating_sub(last_stats.stime);
                    let total_diff = utime_diff + stime_diff;

                    // Convert to CPU percentage (ticks/sec / clock_ticks * 100)
                    // Multiply by num_cpus to get percentage of total CPU capacity
                    let num_cpus = per_core_usage.len().max(1);
                    let cpu_usage = (total_diff as f64 / elapsed_secs / self.clock_ticks as f64) * 100.0 * num_cpus as f64;

                    metrics.total_usage_percent = cpu_usage;
                    metrics.user_percent = (utime_diff as f64 / elapsed_secs / self.clock_ticks as f64) * 100.0 * num_cpus as f64;
                    metrics.system_percent = (stime_diff as f64 / elapsed_secs / self.clock_ticks as f64) * 100.0 * num_cpus as f64;
                }
            }
        }

        // If we don't have process-specific usage, use system-wide average
        if metrics.total_usage_percent == 0.0 && !per_core_usage.is_empty() {
            metrics.total_usage_percent = per_core_usage.iter().sum::<f64>();
        }

        // Store current stats for next time
        self.last_cpu_stats = Some(current_cpu_stats);

        metrics
    }
}

impl Collector for CpuCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        let current_stats = self.parse_proc_stat()?;
        let current_cpu_stats = self.parse_system_cpu_stats();
        let metrics = self.calculate_usage(&current_stats, current_cpu_stats);

        self.last_proc_stats = Some(current_stats);
        self.last_time = Some(Instant::now());

        Ok(CollectorData::Cpu(metrics))
    }

    fn name(&self) -> &'static str {
        "cpu"
    }

    fn reset(&mut self) {
        self.last_proc_stats = None;
        self.last_time = None;
        self.last_cpu_stats = None;
    }
}
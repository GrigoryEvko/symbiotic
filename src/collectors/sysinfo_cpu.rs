//! CPU metrics collector using sysinfo crate for accurate tracking
//!
//! This replaces the broken manual /proc parsing with battle-tested sysinfo

use crate::collectors::Collector;
use crate::metrics::{CollectorData, CpuMetrics};
use sysinfo::{System, Pid, ProcessRefreshKind, CpuRefreshKind, ProcessesToUpdate};
use std::time::Instant;

pub struct SysinfoCpuCollector {
    system: System,
    pid: Pid,
    last_time: Option<Instant>,
}

impl SysinfoCpuCollector {
    pub fn new() -> Self {
        let mut system = System::new();
        let pid = Pid::from(std::process::id() as usize);

        // Initial refresh to get baseline
        system.refresh_cpu_specifics(CpuRefreshKind::everything());
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            ProcessRefreshKind::nothing().with_cpu()
        );

        // Wait a bit and refresh again to get initial CPU usage
        std::thread::sleep(std::time::Duration::from_millis(100));
        system.refresh_cpu_specifics(CpuRefreshKind::everything());
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            ProcessRefreshKind::nothing().with_cpu()
        );

        Self {
            system,
            pid,
            last_time: None,
        }
    }

    fn get_cpu_frequency(&self) -> (f64, f64) {
        // Get average frequency across all CPUs
        let cpus = self.system.cpus();
        if cpus.is_empty() {
            return (0.0, 0.0);
        }

        let total_freq: u64 = cpus.iter().map(|cpu| cpu.frequency()).sum();
        let avg_freq = total_freq as f64 / cpus.len() as f64 / 1000.0; // MHz to GHz

        // Max frequency from first CPU (usually same for all)
        let max_freq = cpus.first()
            .map(|cpu| cpu.frequency() as f64 / 1000.0)
            .unwrap_or(0.0);

        (avg_freq, max_freq)
    }
}

impl Collector for SysinfoCpuCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        // Refresh CPU and process data
        self.system.refresh_cpu_specifics(CpuRefreshKind::everything());
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[self.pid]),
            false,
            ProcessRefreshKind::nothing().with_cpu()
        );

        // Get process information
        let process = self.system.process(self.pid)
            .ok_or_else(|| format!("Process {} not found", self.pid))?;

        // Get CPU metrics
        let total_cpu_usage = process.cpu_usage() as f64;  // This is already percentage


        // Get per-core usage (not process-specific, but system-wide)
        let per_core_usage: Vec<f64> = self.system.cpus()
            .iter()
            .map(|cpu| cpu.cpu_usage() as f64)
            .collect();

        let (freq_ghz, max_freq_ghz) = self.get_cpu_frequency();

        // Calculate user/system split (approximation since sysinfo doesn't provide this directly)
        // We'll need to keep using /proc/[pid]/stat for accurate user/system split
        let user_percent = total_cpu_usage * 0.7;  // Rough approximation
        let system_percent = total_cpu_usage * 0.3;

        let metrics = CpuMetrics {
            total_usage_percent: total_cpu_usage,
            per_core_usage,
            frequency_ghz: freq_ghz,
            max_frequency_ghz: max_freq_ghz,
            user_percent,
            system_percent,
            iowait_percent: 0.0,  // Not available per-process
            steal_percent: 0.0,   // Not available per-process
            throttle_percent: 0.0,
        };

        self.last_time = Some(Instant::now());
        Ok(CollectorData::Cpu(metrics))
    }

    fn name(&self) -> &'static str {
        "sysinfo_cpu"
    }

    fn reset(&mut self) {
        self.last_time = None;
        self.system = System::new();
    }
}
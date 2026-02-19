//! Memory metrics collector

use crate::collectors::Collector;
use crate::metrics::{CollectorData, MemoryMetrics};
use std::time::Instant;
use std::fs;

pub struct MemoryCollector {
    pid: u32,
    last_page_faults: Option<(u64, u64)>,
    last_time: Option<Instant>,
    peak_rss: u64,
}

impl MemoryCollector {
    pub fn new() -> Self {
        Self {
            pid: std::process::id(),
            last_page_faults: None,
            last_time: None,
            peak_rss: 0,
        }
    }

    fn parse_status(&self) -> Result<StatusInfo, String> {
        let path = format!("/proc/{}/status", self.pid);
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read {}: {}", path, e))?;

        let mut info = StatusInfo::default();

        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }

            match parts[0] {
                "VmSize:" => info.vm_size = parts[1].parse().unwrap_or(0),
                "VmRSS:" => info.vm_rss = parts[1].parse().unwrap_or(0),
                "VmData:" => info.vm_data = parts[1].parse().unwrap_or(0),
                "VmStk:" => info.vm_stk = parts[1].parse().unwrap_or(0),
                "VmSwap:" => info.vm_swap = parts[1].parse().unwrap_or(0),
                "RssAnon:" => info.rss_anon = parts[1].parse().unwrap_or(0),
                "RssFile:" => info.rss_file = parts[1].parse().unwrap_or(0),
                "RssShmem:" => info.rss_shmem = parts[1].parse().unwrap_or(0),
                _ => {}
            }
        }

        Ok(info)
    }

    fn parse_stat(&self) -> Result<StatInfo, String> {
        let path = format!("/proc/{}/stat", self.pid);
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read {}: {}", path, e))?;

        // The comm field (field 2) is in parentheses and can contain spaces.
        // Skip past it by finding the last ')'.
        let rparen = content.rfind(')').ok_or("Invalid /proc/pid/stat format")?;
        let fields = &content[rparen + 1..];
        let parts: Vec<&str> = fields.split_whitespace().collect();

        // After ')': 0=state 1=ppid ... 7=minflt 8=cminflt 9=majflt
        let minflt = parts.get(7)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let majflt = parts.get(9)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        Ok(StatInfo { minflt, majflt })
    }

}

/// Read total physical memory from /proc/meminfo (returns bytes)
pub fn total_memory_bytes() -> u64 {
    fs::read_to_string("/proc/meminfo").ok()
        .and_then(|content| {
            content.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
                .map(|kb| kb * 1024)
        })
        .unwrap_or(0)
}

#[derive(Default)]
struct StatusInfo {
    vm_size: u64,  // kB
    vm_rss: u64,   // kB
    vm_data: u64,  // kB
    vm_stk: u64,   // kB
    vm_swap: u64,  // kB
    rss_anon: u64, // kB
    rss_file: u64, // kB
    rss_shmem: u64, // kB
}

#[derive(Default)]
struct StatInfo {
    minflt: u64,
    majflt: u64,
}

impl Collector for MemoryCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        let status = self.parse_status()?;
        let stat = self.parse_stat()?;

        // Convert from kB to bytes
        let rss_bytes = status.vm_rss * 1024;
        let virtual_bytes = status.vm_size * 1024;
        let heap_bytes = status.vm_data * 1024;
        let stack_bytes = status.vm_stk * 1024;
        let swap_bytes = status.vm_swap * 1024;
        let shared_bytes = status.rss_shmem * 1024;

        // Track peak RSS
        if rss_bytes > self.peak_rss {
            self.peak_rss = rss_bytes;
        }

        // Calculate page fault rates
        let mut page_faults_per_sec = 0u64;
        let mut major_faults_per_sec = 0u64;

        let current_time = Instant::now();
        if let Some(last_time) = self.last_time {
            let elapsed = current_time.duration_since(last_time).as_secs_f64();
            if elapsed > 0.0 {
                if let Some((last_minor, last_major)) = self.last_page_faults {
                    let minor_diff = stat.minflt.saturating_sub(last_minor);
                    let major_diff = stat.majflt.saturating_sub(last_major);
                    page_faults_per_sec = (minor_diff as f64 / elapsed) as u64;
                    major_faults_per_sec = (major_diff as f64 / elapsed) as u64;
                }
            }
        }

        self.last_page_faults = Some((stat.minflt, stat.majflt));
        self.last_time = Some(current_time);

        let metrics = MemoryMetrics {
            rss_bytes,
            virtual_bytes,
            peak_rss_bytes: self.peak_rss,
            heap_bytes,
            stack_bytes,
            shared_bytes,
            dirty_bytes: 0, // Process-specific dirty pages not easily available
            page_faults_per_sec,
            major_faults_per_sec,
            swap_bytes,
            available_bytes: 0, // System-wide metric, not process-specific
            total_bytes: 0, // System-wide metric, not process-specific
        };

        Ok(CollectorData::Memory(metrics))
    }

    fn name(&self) -> &'static str {
        "memory"
    }

    fn reset(&mut self) {
        self.last_page_faults = None;
        self.last_time = None;
    }
}
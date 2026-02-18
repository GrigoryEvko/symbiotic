//! I/O metrics collector for process I/O statistics

use crate::collectors::Collector;
use crate::metrics::{CollectorData, IoMetrics};
use std::fs;
use std::time::Instant;

pub struct IoCollector {
    pid: u32,
    last_stats: Option<IoStats>,
    last_time: Option<Instant>,
}

#[derive(Clone, Debug, Default)]
struct IoStats {
    rchar: u64,        // Total bytes read (includes cache)
    wchar: u64,        // Total bytes written
    syscr: u64,        // Read syscalls
    syscw: u64,        // Write syscalls
    read_bytes: u64,   // Bytes actually read from storage
    write_bytes: u64,  // Bytes actually written to storage
    cancelled_write_bytes: u64,
}

impl IoCollector {
    pub fn new() -> Self {
        Self {
            pid: std::process::id(),
            last_stats: None,
            last_time: None,
        }
    }

    fn parse_io_stats(&self) -> Result<IoStats, String> {
        let io_path = format!("/proc/{}/io", self.pid);
        let content = fs::read_to_string(&io_path)
            .map_err(|e| format!("Failed to read {}: {}", io_path, e))?;

        let mut stats = IoStats::default();

        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() != 2 {
                continue;
            }

            let key = parts[0].trim();
            let value = parts[1].trim().parse::<u64>().unwrap_or(0);

            match key {
                "rchar" => stats.rchar = value,
                "wchar" => stats.wchar = value,
                "syscr" => stats.syscr = value,
                "syscw" => stats.syscw = value,
                "read_bytes" => stats.read_bytes = value,
                "write_bytes" => stats.write_bytes = value,
                "cancelled_write_bytes" => stats.cancelled_write_bytes = value,
                _ => {}
            }
        }

        Ok(stats)
    }

    fn calculate_metrics(&mut self, current: IoStats) -> IoMetrics {
        let current_time = Instant::now();
        let mut metrics = IoMetrics {
            read_mb_per_sec: 0.0,
            read_ops_per_sec: 0,
            read_avg_kb_per_op: 0.0,
            read_latency_ms: 0.0,
            write_mb_per_sec: 0.0,
            write_ops_per_sec: 0,
            write_avg_kb_per_op: 0.0,
            write_latency_ms: 0.0,
            mmap_calls: 0,
            munmap_calls: 0,
            brk_calls: 0,
            madvise_calls: 0,
            futex_per_sec: 0,
            clone_per_sec: 0,
        };

        if let Some(ref last_stats) = self.last_stats {
            if let Some(last_time) = self.last_time {
                let elapsed_secs = current_time.duration_since(last_time).as_secs_f64();

                if elapsed_secs > 0.0 {
                    // Calculate read metrics
                    let read_bytes_diff = current.read_bytes.saturating_sub(last_stats.read_bytes);
                    let read_ops_diff = current.syscr.saturating_sub(last_stats.syscr);

                    metrics.read_mb_per_sec = (read_bytes_diff as f64 / elapsed_secs) / (1024.0 * 1024.0);
                    metrics.read_ops_per_sec = (read_ops_diff as f64 / elapsed_secs) as u64;

                    if read_ops_diff > 0 {
                        metrics.read_avg_kb_per_op = (read_bytes_diff as f64 / read_ops_diff as f64) / 1024.0;
                        // Estimate latency based on ops/sec (rough approximation)
                        if metrics.read_ops_per_sec > 0 {
                            metrics.read_latency_ms = 1000.0 / metrics.read_ops_per_sec as f64;
                        }
                    }

                    // Calculate write metrics
                    let write_bytes_diff = current.write_bytes.saturating_sub(last_stats.write_bytes);
                    let write_ops_diff = current.syscw.saturating_sub(last_stats.syscw);

                    metrics.write_mb_per_sec = (write_bytes_diff as f64 / elapsed_secs) / (1024.0 * 1024.0);
                    metrics.write_ops_per_sec = (write_ops_diff as f64 / elapsed_secs) as u64;

                    if write_ops_diff > 0 {
                        metrics.write_avg_kb_per_op = (write_bytes_diff as f64 / write_ops_diff as f64) / 1024.0;
                        // Estimate latency based on ops/sec (rough approximation)
                        if metrics.write_ops_per_sec > 0 {
                            metrics.write_latency_ms = 1000.0 / metrics.write_ops_per_sec as f64;
                        }
                    }
                }
            }
        }

        self.last_stats = Some(current);
        self.last_time = Some(current_time);

        metrics
    }
}

impl Collector for IoCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        let current_stats = self.parse_io_stats()?;
        let metrics = self.calculate_metrics(current_stats);
        Ok(CollectorData::Io(metrics))
    }

    fn name(&self) -> &'static str {
        "io"
    }

    fn reset(&mut self) {
        self.last_stats = None;
        self.last_time = None;
    }
}
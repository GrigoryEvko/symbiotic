//! Thread-level CPU metrics for multi-core tracking

use crate::collectors::Collector;
use crate::metrics::{CollectorData, ThreadMetrics, ThreadInfo};
use std::fs;
use std::time::Instant;
use hashbrown::HashMap;

pub struct ThreadCpuCollector {
    pid: u32,
    clock_ticks: u64,
    last_thread_stats: HashMap<u32, ThreadStats>,
    last_time: Option<Instant>,
}

#[derive(Clone, Debug)]
struct ThreadStats {
    _tid: u32,
    name: String,
    /// Nanoseconds of CPU run time (from schedstat, or converted jiffies)
    run_time_ns: u64,
    current_cpu: i32,
    last_cpu: Option<i32>,
}

impl ThreadCpuCollector {
    pub fn new() -> Self {
        let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;

        Self {
            pid: std::process::id(),
            clock_ticks,
            last_thread_stats: HashMap::new(),
            last_time: None,
        }
    }

    fn parse_thread_stat(&self, tid: u32) -> Result<ThreadStats, String> {
        // Primary: schedstat provides nanosecond-resolution CPU time
        // Format: "run_time_ns wait_time_ns run_count"
        let run_time_ns = {
            let schedstat_path = format!("/proc/{}/task/{}/schedstat", self.pid, tid);
            fs::read_to_string(&schedstat_path)
                .ok()
                .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
        };

        // Parse stat for CPU affinity (and jiffy fallback)
        let stat_path = format!("/proc/{}/task/{}/stat", self.pid, tid);
        let content = fs::read_to_string(&stat_path)
            .map_err(|e| format!("Failed to read {}: {}", stat_path, e))?;

        let rparen = content.rfind(')').ok_or("Invalid stat format")?;
        let parts: Vec<&str> = content[rparen + 1..].split_whitespace().collect();

        let current_cpu = parts.get(36)
            .and_then(|s| s.parse().ok())
            .unwrap_or(-1);

        // Use schedstat ns if available, otherwise convert jiffies → ns
        let run_time_ns = run_time_ns.unwrap_or_else(|| {
            let utime: u64 = parts.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
            let stime: u64 = parts.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
            (utime + stime) * (1_000_000_000 / self.clock_ticks)
        });

        let comm_path = format!("/proc/{}/task/{}/comm", self.pid, tid);
        let name = fs::read_to_string(&comm_path)
            .unwrap_or_else(|_| format!("thread-{}", tid))
            .trim()
            .to_string();

        Ok(ThreadStats {
            _tid: tid,
            name,
            run_time_ns,
            current_cpu,
            last_cpu: None,
        })
    }

    fn get_all_thread_ids(&self) -> Vec<u32> {
        let task_dir = format!("/proc/{}/task", self.pid);

        fs::read_dir(&task_dir)
            .ok()
            .map(|entries| {
                entries
                    .filter_map(|entry| {
                        entry.ok()
                            .and_then(|e| e.file_name().to_str()
                                .and_then(|s| s.parse::<u32>().ok()))
                    })
                    .collect()
            })
            .unwrap_or_else(Vec::new)
    }

    fn calculate_thread_metrics(&mut self, current_stats: HashMap<u32, ThreadStats>) -> ThreadMetrics {
        let current_time = Instant::now();
        let mut threads = Vec::new();
        let mut active_threads = 0;

        if let Some(last_time) = self.last_time {
            let elapsed_ns = current_time.duration_since(last_time).as_nanos() as u64;

            for (tid, current) in &current_stats {
                let cpu_percent = if let Some(last) = self.last_thread_stats.get(tid) {
                    // schedstat gives nanosecond-resolution CPU time
                    let run_delta = current.run_time_ns.saturating_sub(last.run_time_ns);
                    if elapsed_ns > 0 {
                        ((run_delta as f64 / elapsed_ns as f64) * 100.0).min(100.0)
                    } else {
                        0.0
                    }
                } else {
                    0.0 // New thread — no baseline yet
                };

                if cpu_percent > 0.1 {
                    active_threads += 1;
                }

                threads.push(ThreadInfo {
                    id: format!("{}", tid),
                    name: current.name.clone(),
                    cpu: if current.current_cpu >= 0 {
                        Some(current.current_cpu as usize)
                    } else {
                        None
                    },
                    function: String::new(),
                    duration_ms: 0.0,
                    work_percent: cpu_percent,
                });
            }
        } else {
            // First sample — record all threads with zero work
            for (tid, current) in &current_stats {
                threads.push(ThreadInfo {
                    id: format!("{}", tid),
                    name: current.name.clone(),
                    cpu: if current.current_cpu >= 0 {
                        Some(current.current_cpu as usize)
                    } else {
                        None
                    },
                    function: String::new(),
                    duration_ms: 0.0,
                    work_percent: 0.0,
                });
            }
        }

        threads.sort_by(|a, b| b.work_percent.partial_cmp(&a.work_percent).unwrap());

        ThreadMetrics {
            active_threads,
            total_threads: current_stats.len(),
            queue_depth: 0,
            work_stealing_per_sec: 0,
            migrations_per_sec: calculate_migrations(&self.last_thread_stats, &current_stats),
            context_switches_per_sec: 0,
            voluntary_switches_percent: 0.0,
            threads,
        }
    }
}

fn calculate_migrations(last: &HashMap<u32, ThreadStats>, current: &HashMap<u32, ThreadStats>) -> u64 {
    let mut migrations = 0u64;

    for (tid, current_stat) in current {
        if let Some(last_stat) = last.get(tid) {
            if last_stat.current_cpu != current_stat.current_cpu &&
               last_stat.current_cpu >= 0 &&
               current_stat.current_cpu >= 0 {
                migrations += 1;
            }
        }
    }

    migrations
}

impl Collector for ThreadCpuCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        let thread_ids = self.get_all_thread_ids();
        let mut current_stats = HashMap::new();

        for tid in thread_ids {
            if let Ok(stats) = self.parse_thread_stat(tid) {
                // Track CPU migrations
                if let Some(last) = self.last_thread_stats.get(&tid) {
                    let mut stats = stats;
                    stats.last_cpu = Some(last.current_cpu);
                    current_stats.insert(tid, stats);
                } else {
                    current_stats.insert(tid, stats);
                }
            }
        }

        let metrics = self.calculate_thread_metrics(current_stats.clone());

        self.last_thread_stats = current_stats;
        self.last_time = Some(Instant::now());

        Ok(CollectorData::Threads(metrics))
    }

    fn name(&self) -> &'static str {
        "thread_cpu"
    }

    fn reset(&mut self) {
        self.last_thread_stats.clear();
        self.last_time = None;
    }
}
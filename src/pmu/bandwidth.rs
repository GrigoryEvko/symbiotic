//! Memory bandwidth monitoring using uncore PMU and other techniques
//!
//! Tracks memory bandwidth to identify bottlenecks:
//! - Read/Write bandwidth in GB/s
//! - NUMA local vs remote access
//! - Memory controller saturation
//! - Correlation with workload phases

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use parking_lot::Mutex;

/// Memory bandwidth collector using multiple data sources
pub struct BandwidthCollector {
    /// Uncore PMU counters (Intel)
    uncore_counters: Option<UncoreCounters>,

    /// /proc/vmstat based fallback
    vmstat_reader: VmstatReader,

    /// Real-time samples
    samples: Arc<Mutex<Vec<BandwidthSample>>>,

    /// Background sampling thread handle
    sampler_thread: Option<thread::JoinHandle<()>>,

    /// Stop flag for background thread
    stop_flag: Arc<AtomicBool>,
}

impl BandwidthCollector {
    pub fn new() -> Result<Self, String> {
        // Try to initialize uncore PMU first (best accuracy)
        let uncore_counters = UncoreCounters::try_new().ok();

        // Fallback to vmstat (always available but less accurate)
        let vmstat_reader = VmstatReader::new()?;

        Ok(Self {
            uncore_counters,
            vmstat_reader,
            samples: Arc::new(Mutex::new(Vec::with_capacity(10000))),
            sampler_thread: None,
            stop_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Start 1ms bandwidth sampling (aggressive!)
    pub fn start_aggressive_sampling(&mut self) -> Result<(), String> {
        let samples = Arc::clone(&self.samples);
        let stop_flag = Arc::clone(&self.stop_flag);
        let mut uncore = self.uncore_counters.clone();
        let mut vmstat = self.vmstat_reader.clone();

        // Spawn high-frequency sampling thread
        let handle = thread::Builder::new()
            .name("bandwidth-sampler".to_string())
            .spawn(move || {
                // Pin to isolated CPU if available for consistent timing
                if let Ok(isolated_cpus) = get_isolated_cpus() {
                    if let Some(cpu) = isolated_cpus.first() {
                        set_thread_affinity(*cpu);
                    }
                }

                let mut last_sample = Instant::now();

                while !stop_flag.load(Ordering::Relaxed) {
                    let now = Instant::now();

                    // Sample bandwidth from best available source
                    let bandwidth = if let Some(ref mut unc) = uncore {
                        unc.sample_bandwidth()
                    } else {
                        vmstat.sample_bandwidth()
                    };

                    // Store sample
                    samples.lock().push(BandwidthSample {
                        timestamp: now,
                        read_gb_s: bandwidth.read_gb_s,
                        write_gb_s: bandwidth.write_gb_s,
                        numa_local_gb_s: bandwidth.numa_local_gb_s,
                        numa_remote_gb_s: bandwidth.numa_remote_gb_s,
                    });

                    // Sleep precisely for 1ms
                    let target = last_sample + Duration::from_millis(1);
                    while Instant::now() < target {
                        std::hint::spin_loop();
                    }
                    last_sample = target;
                }
            })
            .map_err(|e| e.to_string())?;

        self.sampler_thread = Some(handle);
        Ok(())
    }

    /// Get current bandwidth snapshot
    pub fn get_current(&self) -> BandwidthMetrics {
        let samples = self.samples.lock();

        if samples.is_empty() {
            return BandwidthMetrics::default();
        }

        // Calculate averages over last 100ms
        let cutoff = Instant::now() - Duration::from_millis(100);
        let recent: Vec<_> = samples.iter()
            .filter(|s| s.timestamp > cutoff)
            .collect();

        if recent.is_empty() {
            return BandwidthMetrics::default();
        }

        // Calculate statistics
        let avg_read = recent.iter().map(|s| s.read_gb_s).sum::<f64>() / recent.len() as f64;
        let avg_write = recent.iter().map(|s| s.write_gb_s).sum::<f64>() / recent.len() as f64;
        let max_read = recent.iter().map(|s| s.read_gb_s).fold(0.0, f64::max);
        let max_write = recent.iter().map(|s| s.write_gb_s).fold(0.0, f64::max);

        // NUMA statistics
        let total_numa = recent.iter().map(|s| s.numa_local_gb_s + s.numa_remote_gb_s).sum::<f64>();
        let remote_numa = recent.iter().map(|s| s.numa_remote_gb_s).sum::<f64>();
        let numa_remote_percent = if total_numa > 0.0 {
            (remote_numa / total_numa) * 100.0
        } else {
            0.0
        };

        BandwidthMetrics {
            read_gb_s: avg_read,
            write_gb_s: avg_write,
            total_gb_s: avg_read + avg_write,

            peak_read_gb_s: max_read,
            peak_write_gb_s: max_write,

            // Platform-specific limits (DDR4-3200 dual channel theoretical)
            theoretical_max_gb_s: 51.2,
            saturation_percent: ((avg_read + avg_write) / 51.2) * 100.0,

            numa_local_gb_s: recent.iter().map(|s| s.numa_local_gb_s).sum::<f64>() / recent.len() as f64,
            numa_remote_gb_s: recent.iter().map(|s| s.numa_remote_gb_s).sum::<f64>() / recent.len() as f64,
            numa_remote_percent,

            samples_collected: recent.len(),
        }
    }

    /// Get time-series data for visualization
    pub fn get_timeseries(&self, duration: Duration) -> Vec<BandwidthSample> {
        let samples = self.samples.lock();
        let cutoff = Instant::now() - duration;

        samples.iter()
            .filter(|s| s.timestamp > cutoff)
            .cloned()
            .collect()
    }

    /// Detect bandwidth patterns
    pub fn analyze_patterns(&self) -> BandwidthPattern {
        let samples = self.samples.lock();

        if samples.len() < 1000 {  // Need at least 1 second of data
            return BandwidthPattern::Unknown;
        }

        // Analyze last 1000 samples (1 second at 1ms sampling)
        let recent: Vec<_> = samples.iter().rev().take(1000).collect();

        // Calculate variance to detect patterns
        let mean_read = recent.iter().map(|s| s.read_gb_s).sum::<f64>() / 1000.0;
        let variance = recent.iter()
            .map(|s| (s.read_gb_s - mean_read).powi(2))
            .sum::<f64>() / 1000.0;

        let cv = (variance.sqrt() / mean_read) * 100.0; // Coefficient of variation

        // Detect streaming pattern (consistent high bandwidth)
        if mean_read > 100.0 && cv < 10.0 {
            return BandwidthPattern::Streaming;
        }

        // Detect burst pattern (alternating high/low)
        if cv > 50.0 {
            return BandwidthPattern::Bursty;
        }

        // Check for saturation
        if self.get_current().saturation_percent > 90.0 {
            return BandwidthPattern::Saturated;
        }

        BandwidthPattern::Normal
    }
}

/// Intel uncore PMU counters for memory bandwidth
#[derive(Clone)]
struct UncoreCounters {
    // TODO: Implement actual uncore PMU access
    // This requires:
    // - Finding IMC (Integrated Memory Controller) devices
    // - Opening perf events for UNC_M_CAS_COUNT.RD and .WR
    // - Reading from multiple memory controllers
}

impl UncoreCounters {
    fn try_new() -> Result<Self, String> {
        // TODO: Initialize uncore PMU events
        // Example Intel events:
        // - UNC_M_CAS_COUNT.RD (0x0304) - Memory reads
        // - UNC_M_CAS_COUNT.WR (0x0c04) - Memory writes
        // - UNC_M_PMM_BANDWIDTH.TOTAL - Optane DC bandwidth

        Err("Uncore PMU not yet implemented".to_string())
    }

    fn sample_bandwidth(&mut self) -> Bandwidth {
        // TODO: Read uncore counters
        // Each CAS event = 64 bytes (cache line)

        Bandwidth::default()
    }
}

/// /proc/vmstat based bandwidth estimation (fallback)
#[derive(Clone)]
struct VmstatReader {
    last_pgpgin: u64,
    last_pgpgout: u64,
    last_sample_time: Instant,
}

impl VmstatReader {
    fn new() -> Result<Self, String> {
        Ok(Self {
            last_pgpgin: 0,
            last_pgpgout: 0,
            last_sample_time: Instant::now(),
        })
    }

    fn sample_bandwidth(&mut self) -> Bandwidth {
        // Read /proc/vmstat for page in/out statistics
        let vmstat = std::fs::read_to_string("/proc/vmstat").unwrap_or_default();

        let mut pgpgin = 0;
        let mut pgpgout = 0;

        for line in vmstat.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 2 {
                match parts[0] {
                    "pgpgin" => pgpgin = parts[1].parse().unwrap_or(0),
                    "pgpgout" => pgpgout = parts[1].parse().unwrap_or(0),
                    _ => {}
                }
            }
        }

        let now = Instant::now();
        let dt = now.duration_since(self.last_sample_time).as_secs_f64();

        // Calculate bandwidth (pages are typically 4KB)
        let read_gb_s = if dt > 0.0 {
            ((pgpgin - self.last_pgpgin) as f64 * 4096.0) / (dt * 1e9)
        } else {
            0.0
        };

        let write_gb_s = if dt > 0.0 {
            ((pgpgout - self.last_pgpgout) as f64 * 4096.0) / (dt * 1e9)
        } else {
            0.0
        };

        self.last_pgpgin = pgpgin;
        self.last_pgpgout = pgpgout;
        self.last_sample_time = now;

        Bandwidth {
            read_gb_s,
            write_gb_s,
            numa_local_gb_s: read_gb_s + write_gb_s, // Can't distinguish NUMA from vmstat
            numa_remote_gb_s: 0.0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Bandwidth {
    pub read_gb_s: f64,
    pub write_gb_s: f64,
    pub numa_local_gb_s: f64,
    pub numa_remote_gb_s: f64,
}

#[derive(Debug, Clone)]
pub struct BandwidthSample {
    pub timestamp: Instant,
    pub read_gb_s: f64,
    pub write_gb_s: f64,
    pub numa_local_gb_s: f64,
    pub numa_remote_gb_s: f64,
}

#[derive(Debug, Clone, Default)]
pub struct BandwidthMetrics {
    pub read_gb_s: f64,
    pub write_gb_s: f64,
    pub total_gb_s: f64,

    pub peak_read_gb_s: f64,
    pub peak_write_gb_s: f64,

    pub theoretical_max_gb_s: f64,
    pub saturation_percent: f64,

    pub numa_local_gb_s: f64,
    pub numa_remote_gb_s: f64,
    pub numa_remote_percent: f64,

    pub samples_collected: usize,
}

#[derive(Debug, Clone)]
pub enum BandwidthPattern {
    Unknown,
    Normal,
    Streaming,     // Consistent high bandwidth
    Bursty,        // Alternating high/low
    Saturated,     // At memory controller limit
}

// Helper functions
use std::sync::atomic::AtomicBool;

fn get_isolated_cpus() -> Result<Vec<usize>, String> {
    // Parse /sys/devices/system/cpu/isolated
    // These CPUs have minimal OS interference
    Ok(vec![])  // Placeholder
}

fn set_thread_affinity(cpu: usize) {
    // Use libc::sched_setaffinity to pin thread
    // This ensures consistent sampling timing
}
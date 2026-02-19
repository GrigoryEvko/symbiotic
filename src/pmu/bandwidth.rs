//! Memory bandwidth monitoring via hardware PMU counters.
//!
//! Tries in order:
//! 1. AMD Data Fabric PMU (`amd_df`) — UMC read/write events, 64 bytes per request
//! 2. Intel uncore IMC PMU (`uncore_imc_*`) — CAS_COUNT.RD / CAS_COUNT.WR
//! 3. `/proc/vmstat` fallback (pgpgin/pgpgout) — always available but measures
//!    page I/O, not raw memory bandwidth
//!
//! Feature-gated behind `pmu`.

#[cfg(feature = "pmu")]
use perf_event::events::Dynamic;
#[cfg(feature = "pmu")]
use perf_event::Builder;

use crate::collectors::Collector;
use crate::metrics::{CollectorData, BandwidthMetrics};

#[cfg(feature = "pmu")]
use std::time::Instant;

/// Memory bandwidth collector implementing the standard `Collector` trait.
///
/// Reads counters on-demand (no background thread) — ~200ns per read.
pub struct BandwidthCollector {
    #[cfg(feature = "pmu")]
    source: BandwidthSource,
    #[cfg(not(feature = "pmu"))]
    vmstat: VmstatReader,
}

#[cfg(feature = "pmu")]
enum BandwidthSource {
    /// AMD Data Fabric UMC (Unified Memory Controller) events
    AmdDf {
        read_counter: perf_event::Counter,
        write_counter: perf_event::Counter,
        last_read_val: u64,
        last_write_val: u64,
        last_time: Instant,
    },
    /// Intel uncore IMC CAS_COUNT events
    IntelImc {
        read_counter: perf_event::Counter,
        write_counter: perf_event::Counter,
        last_read_val: u64,
        last_write_val: u64,
        last_time: Instant,
    },
    /// /proc/vmstat fallback (page I/O based estimation)
    Vmstat(VmstatReader),
}

impl BandwidthCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        {
            Ok(Self { vmstat: VmstatReader::new() })
        }

        #[cfg(feature = "pmu")]
        {
            // Try AMD Data Fabric first
            if let Ok(source) = Self::try_amd_df() {
                return Ok(Self { source });
            }

            // Try Intel uncore IMC
            if let Ok(source) = Self::try_intel_imc() {
                return Ok(Self { source });
            }

            // Fall back to /proc/vmstat
            Ok(Self { source: BandwidthSource::Vmstat(VmstatReader::new()) })
        }
    }

    #[cfg(feature = "pmu")]
    fn try_amd_df() -> Result<BandwidthSource, String> {
        // UMC read: event=0x07, umask=0x38
        let mut read_db = Dynamic::builder("amd_df")
            .map_err(|e| format!("amd_df PMU: {}", e))?;
        read_db.field("event", 0x07).map_err(|e| format!("amd_df read event field: {}", e))?;
        read_db.field("umask", 0x38).map_err(|e| format!("amd_df read umask field: {}", e))?;
        let read_event = read_db.build().map_err(|e| format!("amd_df read build: {}", e))?;

        let mut read_counter = Builder::new(read_event)
            .build()
            .map_err(|e| format!("amd_df read counter: {}", e))?;

        // UMC write: event=0x07, umask=0x3f
        let mut write_db = Dynamic::builder("amd_df")
            .map_err(|e| format!("amd_df PMU: {}", e))?;
        write_db.field("event", 0x07).map_err(|e| format!("amd_df write event field: {}", e))?;
        write_db.field("umask", 0x3f).map_err(|e| format!("amd_df write umask field: {}", e))?;
        let write_event = write_db.build().map_err(|e| format!("amd_df write build: {}", e))?;

        let mut write_counter = Builder::new(write_event)
            .build()
            .map_err(|e| format!("amd_df write counter: {}", e))?;

        read_counter.enable().map_err(|e| format!("amd_df read enable: {}", e))?;
        write_counter.enable().map_err(|e| format!("amd_df write enable: {}", e))?;

        let r0 = read_counter.read().unwrap_or(0);
        let w0 = write_counter.read().unwrap_or(0);

        Ok(BandwidthSource::AmdDf {
            read_counter,
            write_counter,
            last_read_val: r0,
            last_write_val: w0,
            last_time: Instant::now(),
        })
    }

    #[cfg(feature = "pmu")]
    fn try_intel_imc() -> Result<BandwidthSource, String> {
        // Intel uncore IMC: use named events if available, else raw fields
        // CAS_COUNT.RD: event=0x04, umask=0x03
        let mut read_db = Dynamic::builder("uncore_imc_0")
            .map_err(|e| format!("uncore_imc_0 PMU: {}", e))?;
        // Try named event first, fall back to raw field setting
        if read_db.event("cas_count_read").is_err() {
            read_db.field("event", 0x04).map_err(|e| format!("IMC read event: {}", e))?;
            read_db.field("umask", 0x03).map_err(|e| format!("IMC read umask: {}", e))?;
        }
        let read_event = read_db.build().map_err(|e| format!("IMC read build: {}", e))?;

        // CAS_COUNT.WR: event=0x04, umask=0x0c
        let mut write_db = Dynamic::builder("uncore_imc_0")
            .map_err(|e| format!("uncore_imc_0 PMU: {}", e))?;
        if write_db.event("cas_count_write").is_err() {
            write_db.field("event", 0x04).map_err(|e| format!("IMC write event: {}", e))?;
            write_db.field("umask", 0x0c).map_err(|e| format!("IMC write umask: {}", e))?;
        }
        let write_event = write_db.build().map_err(|e| format!("IMC write build: {}", e))?;

        let mut read_counter = Builder::new(read_event)
            .build()
            .map_err(|e| format!("IMC read counter: {}", e))?;
        let mut write_counter = Builder::new(write_event)
            .build()
            .map_err(|e| format!("IMC write counter: {}", e))?;

        read_counter.enable().map_err(|e| format!("IMC read enable: {}", e))?;
        write_counter.enable().map_err(|e| format!("IMC write enable: {}", e))?;

        let r0 = read_counter.read().unwrap_or(0);
        let w0 = write_counter.read().unwrap_or(0);

        Ok(BandwidthSource::IntelImc {
            read_counter,
            write_counter,
            last_read_val: r0,
            last_write_val: w0,
            last_time: Instant::now(),
        })
    }

    #[cfg(feature = "pmu")]
    fn collect_metrics(&mut self) -> BandwidthMetrics {
        match &mut self.source {
            BandwidthSource::AmdDf { read_counter, write_counter, last_read_val, last_write_val, last_time } |
            BandwidthSource::IntelImc { read_counter, write_counter, last_read_val, last_write_val, last_time } => {
                let now = Instant::now();
                let dt = now.duration_since(*last_time).as_secs_f64();

                let r = read_counter.read().unwrap_or(0);
                let w = write_counter.read().unwrap_or(0);

                let dr = r.wrapping_sub(*last_read_val);
                let dw = w.wrapping_sub(*last_write_val);

                *last_read_val = r;
                *last_write_val = w;
                *last_time = now;

                // Each request = 64 bytes (cache line)
                let read_bytes = dr as f64 * 64.0;
                let write_bytes = dw as f64 * 64.0;

                let read_gb_s = if dt > 0.001 { read_bytes / (dt * 1e9) } else { 0.0 };
                let write_gb_s = if dt > 0.001 { write_bytes / (dt * 1e9) } else { 0.0 };

                BandwidthMetrics {
                    read_gb_per_sec: read_gb_s,
                    write_gb_per_sec: write_gb_s,
                    copy_gb_per_sec: 0.0,
                    peak_bandwidth_gb_per_sec: read_gb_s + write_gb_s,
                    numa_local_percent: 100.0,
                    numa_remote_mb_per_sec: 0.0,
                }
            }
            BandwidthSource::Vmstat(reader) => reader.sample(),
        }
    }
}

impl Collector for BandwidthCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let metrics = self.collect_metrics();
            return Ok(CollectorData::Bandwidth(metrics));
        }

        #[cfg(not(feature = "pmu"))]
        {
            let metrics = self.vmstat.sample();
            Ok(CollectorData::Bandwidth(metrics))
        }
    }

    fn name(&self) -> &'static str {
        "bandwidth"
    }

    fn reset(&mut self) {
        // Counter deltas reset naturally on next read
    }
}

/// /proc/vmstat based bandwidth estimation (always-available fallback).
///
/// Reads pgpgin/pgpgout (page-in/page-out counts in kilobytes) and
/// estimates memory throughput. Less accurate than PMU counters since it
/// measures disk-backed page I/O rather than raw memory bandwidth.
struct VmstatReader {
    last_pgpgin: u64,
    last_pgpgout: u64,
    #[cfg(feature = "pmu")]
    last_time: Instant,
    #[cfg(not(feature = "pmu"))]
    last_time: std::time::Instant,
}

impl VmstatReader {
    fn new() -> Self {
        Self {
            last_pgpgin: 0,
            last_pgpgout: 0,
            last_time: std::time::Instant::now(),
        }
    }

    fn sample(&mut self) -> BandwidthMetrics {
        let vmstat = std::fs::read_to_string("/proc/vmstat").unwrap_or_default();

        let mut pgpgin = 0u64;
        let mut pgpgout = 0u64;

        for line in vmstat.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                match key {
                    "pgpgin" => pgpgin = val.parse().unwrap_or(0),
                    "pgpgout" => pgpgout = val.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }

        let now = std::time::Instant::now();
        let dt = now.duration_since(self.last_time).as_secs_f64();

        // pgpgin/pgpgout are in kilobytes
        let read_gb_s = if dt > 0.001 {
            ((pgpgin.saturating_sub(self.last_pgpgin)) as f64 * 1024.0) / (dt * 1e9)
        } else {
            0.0
        };
        let write_gb_s = if dt > 0.001 {
            ((pgpgout.saturating_sub(self.last_pgpgout)) as f64 * 1024.0) / (dt * 1e9)
        } else {
            0.0
        };

        self.last_pgpgin = pgpgin;
        self.last_pgpgout = pgpgout;
        self.last_time = now;

        BandwidthMetrics {
            read_gb_per_sec: read_gb_s,
            write_gb_per_sec: write_gb_s,
            copy_gb_per_sec: 0.0,
            peak_bandwidth_gb_per_sec: read_gb_s + write_gb_s,
            numa_local_percent: 100.0,
            numa_remote_mb_per_sec: 0.0,
        }
    }
}

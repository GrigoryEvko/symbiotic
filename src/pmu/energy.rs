//! RAPL energy profiling via the kernel's `power` PMU device.
//!
//! Reads `energy-pkg` (CPU package) and optionally `energy-ram` (DRAM) counters
//! exposed through `/sys/bus/event_source/devices/power/`. On AMD Zen 3: both
//! available. On Intel: both available since Sandy Bridge.
//!
//! The counters wrap at 32 bits of the underlying MSR, but the kernel handles
//! that transparently — we just read monotonically increasing joule values.
//!
//! Feature-gated behind `pmu`.

#[cfg(feature = "pmu")]
use perf_event::events::Dynamic;
#[cfg(feature = "pmu")]
use perf_event::Builder;

use crate::collectors::Collector;
use crate::metrics::CollectorData;

#[cfg(feature = "pmu")]
use std::time::Instant;

/// Energy consumption metrics from RAPL counters.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EnergyMetrics {
    /// Package energy consumed during measurement interval (joules)
    pub package_joules: f64,
    /// Package power draw (watts) — joules / elapsed_seconds
    pub package_watts: f64,
    /// DRAM energy consumed during measurement interval (joules)
    pub dram_joules: f64,
    /// DRAM power draw (watts)
    pub dram_watts: f64,
    /// Cumulative package energy since profiler start (joules)
    pub cumulative_package_joules: f64,
    /// Energy efficiency: nanojoules per retired instruction
    pub energy_per_instruction_nj: f64,
}

/// RAPL energy collector using the kernel `power` PMU.
pub struct EnergyCollector {
    #[cfg(feature = "pmu")]
    inner: Option<EnergyInner>,
    #[cfg(not(feature = "pmu"))]
    _phantom: (),
}

#[cfg(feature = "pmu")]
struct EnergyInner {
    pkg_counter: perf_event::Counter,
    dram_counter: Option<perf_event::Counter>,
    pkg_scale: f64,
    dram_scale: f64,
    last_read: Instant,
    last_pkg_raw: u64,
    last_dram_raw: u64,
    cumulative_pkg_joules: f64,
}

impl EnergyCollector {
    /// Try to create the energy collector. Returns `Ok` with graceful degradation
    /// if RAPL is not available (inner will be `None`).
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for energy profiling".to_string());

        #[cfg(feature = "pmu")]
        {
            let inner = match Self::try_create() {
                Ok(inner) => Some(inner),
                Err(e) => {
                    eprintln!("[deep-inspector] RAPL energy init failed ({}), energy metrics disabled", e);
                    None
                }
            };
            Ok(Self { inner })
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create() -> Result<EnergyInner, String> {
        // Read scale factors from sysfs
        let pkg_scale = read_sysfs_scale("energy-pkg").unwrap_or(2.3283064365e-10);
        let dram_scale = read_sysfs_scale("energy-ram").unwrap_or(2.3283064365e-10);

        // Build energy-pkg counter via Dynamic PMU:
        // DynamicBuilder::event() returns &mut DynamicBuilder, so we must
        // call .build() to get a Dynamic that implements Event.
        let mut db = Dynamic::builder("power")
            .map_err(|e| format!("power PMU not available: {}", e))?;
        db.event("energy-pkg")
            .map_err(|e| format!("energy-pkg event not found: {}", e))?;
        let pkg_event = db.build()
            .map_err(|e| format!("energy-pkg build: {}", e))?;

        let mut pkg_counter = Builder::new(pkg_event)
            .build()
            .map_err(|e| format!("energy-pkg counter: {}", e))?;

        pkg_counter.enable().map_err(|e| format!("pkg enable: {}", e))?;

        // Try DRAM counter (optional — not all systems expose it)
        let dram_counter = (|| -> Option<perf_event::Counter> {
            let mut db = Dynamic::builder("power").ok()?;
            db.event("energy-ram").ok()?;
            let event = db.build().ok()?;
            let mut counter = Builder::new(event).build().ok()?;
            counter.enable().ok()?;
            Some(counter)
        })();

        let initial_pkg = pkg_counter.read().unwrap_or(0);
        let initial_dram = dram_counter.as_ref()
            .map(|_| 0u64) // Can't read &ref (need &mut), use 0 as baseline
            .unwrap_or(0);

        Ok(EnergyInner {
            pkg_counter,
            dram_counter,
            pkg_scale,
            dram_scale,
            last_read: Instant::now(),
            last_pkg_raw: initial_pkg,
            last_dram_raw: initial_dram,
            cumulative_pkg_joules: 0.0,
        })
    }

    #[cfg(feature = "pmu")]
    fn collect_metrics(&mut self) -> EnergyMetrics {
        let inner = match self.inner.as_mut() {
            Some(inner) => inner,
            None => return EnergyMetrics::zero(),
        };

        let now = Instant::now();
        let elapsed_secs = now.duration_since(inner.last_read).as_secs_f64();

        let pkg_raw = inner.pkg_counter.read().unwrap_or(0);
        let dram_raw = inner.dram_counter.as_mut()
            .and_then(|c| c.read().ok())
            .unwrap_or(0);

        let pkg_delta = pkg_raw.wrapping_sub(inner.last_pkg_raw);
        let dram_delta = dram_raw.wrapping_sub(inner.last_dram_raw);

        let pkg_joules = pkg_delta as f64 * inner.pkg_scale;
        let dram_joules = dram_delta as f64 * inner.dram_scale;

        inner.cumulative_pkg_joules += pkg_joules;
        inner.last_pkg_raw = pkg_raw;
        inner.last_dram_raw = dram_raw;
        inner.last_read = now;

        let pkg_watts = if elapsed_secs > 0.001 { pkg_joules / elapsed_secs } else { 0.0 };
        let dram_watts = if elapsed_secs > 0.001 { dram_joules / elapsed_secs } else { 0.0 };

        EnergyMetrics {
            package_joules: pkg_joules,
            package_watts: pkg_watts,
            dram_joules,
            dram_watts,
            cumulative_package_joules: inner.cumulative_pkg_joules,
            energy_per_instruction_nj: 0.0, // Filled in by bench_integration with instruction count
        }
    }
}

impl EnergyMetrics {
    /// Zero-valued metrics (used when RAPL is unavailable).
    pub fn zero() -> Self {
        Self {
            package_joules: 0.0,
            package_watts: 0.0,
            dram_joules: 0.0,
            dram_watts: 0.0,
            cumulative_package_joules: 0.0,
            energy_per_instruction_nj: 0.0,
        }
    }
}

impl Collector for EnergyCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let metrics = self.collect_metrics();
            return Ok(CollectorData::Energy(metrics));
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for energy profiling".to_string())
    }

    fn name(&self) -> &'static str {
        "energy"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        if let Some(inner) = self.inner.as_mut() {
            inner.cumulative_pkg_joules = 0.0;
            inner.last_read = Instant::now();
        }
    }
}

/// Read the scale factor from sysfs for a RAPL event.
///
/// Path: `/sys/bus/event_source/devices/power/events/{event}.scale`
#[cfg(feature = "pmu")]
fn read_sysfs_scale(event_name: &str) -> Option<f64> {
    let path = format!("/sys/bus/event_source/devices/power/events/{}.scale", event_name);
    std::fs::read_to_string(&path)
        .ok()?
        .trim()
        .parse::<f64>()
        .ok()
}

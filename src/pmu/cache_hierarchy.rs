//! Cache hierarchy metrics collector using hardware PMU counters
//!
//! Collects L1D, LLC (L3), DTLB, ITLB via generic perf Cache events.
//! L2 is attempted via CPU-specific raw events with graceful fallback.

#[cfg(feature = "pmu")]
use perf_event::events::{Cache, CacheId, CacheOp, CacheResult, Raw};
#[cfg(feature = "pmu")]
use perf_event::{Builder, Counter, Group};

use crate::collectors::Collector;
use crate::metrics::CollectorData;
#[cfg(feature = "pmu")]
use crate::metrics::CacheMetrics;

/// Cache hierarchy collector using hardware PMU counter groups.
///
/// Each cache level gets its own perf counter group for atomic reads.
/// Groups that fail to initialize (unsupported CPU, no permissions) are
/// silently skipped — we report whatever the hardware gives us.
pub struct CacheHierarchyCollector {
    #[cfg(feature = "pmu")]
    l1d: Option<CacheGroup>,
    #[cfg(feature = "pmu")]
    llc: Option<CacheGroup>,
    #[cfg(feature = "pmu")]
    dtlb: Option<CacheGroup>,
    #[cfg(feature = "pmu")]
    itlb: Option<CacheGroup>,
    #[cfg(feature = "pmu")]
    l2_raw: Option<RawCacheGroup>,
}

/// A pair of counters for (references, misses) in a single group
#[cfg(feature = "pmu")]
struct CacheGroup {
    group: Group,
    refs: Counter,
    misses: Counter,
}

/// Raw event pair for L2 (CPU-specific encoding)
#[cfg(feature = "pmu")]
struct RawCacheGroup {
    group: Group,
    refs: Counter,
    misses: Counter,
}

impl CacheHierarchyCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for cache hierarchy counters".to_string());

        #[cfg(feature = "pmu")]
        {
            let l1d = Self::try_cache_group(CacheId::L1D);
            let llc = Self::try_cache_group(CacheId::LL);
            let dtlb = Self::try_cache_group(CacheId::DTLB);
            let itlb = Self::try_cache_group(CacheId::ITLB);
            let l2_raw = Self::try_l2_raw();

            // At minimum we need L1D or LLC to be useful
            if l1d.is_none() && llc.is_none() {
                return Err("Could not open any cache counters (check perf_event_paranoid)".to_string());
            }

            Ok(Self { l1d, llc, dtlb, itlb, l2_raw })
        }
    }

    #[cfg(feature = "pmu")]
    fn try_cache_group(cache_id: CacheId) -> Option<CacheGroup> {
        let mut group = Group::new().ok()?;

        let refs_event = Cache {
            which: cache_id,
            operation: CacheOp::READ,
            result: CacheResult::ACCESS,
        };
        let miss_event = Cache {
            which: cache_id,
            operation: CacheOp::READ,
            result: CacheResult::MISS,
        };

        let refs = group.add(&Builder::new(refs_event)).ok()?;
        let misses = group.add(&Builder::new(miss_event)).ok()?;
        group.enable().ok()?;

        Some(CacheGroup { group, refs, misses })
    }

    /// Try L2 via CPU-specific raw events (Intel Skylake+, AMD Zen 2+).
    /// Returns None on non-x86 architectures (L2 generic events aren't available
    /// via the perf Cache API, so we need vendor-specific raw codes).
    #[cfg(feature = "pmu")]
    fn try_l2_raw() -> Option<RawCacheGroup> {
        #[cfg(target_arch = "x86_64")]
        {
            let vendor = crate::pmu::detect_cpu_vendor();
            let (refs_code, miss_code) = match vendor {
                crate::pmu::CpuVendor::Intel => (
                    crate::pmu::intel_events::L2_RQSTS_ALL_DEMAND_DATA_RD,
                    crate::pmu::intel_events::L2_RQSTS_DEMAND_DATA_RD_MISS,
                ),
                crate::pmu::CpuVendor::Amd => (
                    crate::pmu::amd_events::L2_CACHE_ACCESSES_FROM_DC_MISSES,
                    crate::pmu::amd_events::L2_CACHE_MISSES_FROM_DC_MISSES,
                ),
                _ => return None,
            };

            let mut group = Group::new().ok()?;
            let refs = group.add(&Builder::new(Raw::new(refs_code))).ok()?;
            let misses = group.add(&Builder::new(Raw::new(miss_code))).ok()?;
            group.enable().ok()?;

            return Some(RawCacheGroup { group, refs, misses });
        }

        // aarch64 and other: L2 raw events not yet implemented
        #[allow(unreachable_code)]
        None
    }

    #[cfg(feature = "pmu")]
    fn read_group(cg: &mut CacheGroup) -> (u64, u64) {
        if let Ok(counts) = cg.group.read() {
            let (en, rn) = match (counts.time_enabled(), counts.time_running()) {
                (Some(e), Some(r)) => (e.as_nanos() as u64, r.as_nanos() as u64),
                _ => (1, 1),
            };
            let scale = |v: u64| crate::pmu::scale_counter(v, en, rn);
            let refs = scale(counts[&cg.refs]);
            let misses = scale(counts[&cg.misses]);
            let _ = cg.group.reset();
            let _ = cg.group.enable();
            (refs, misses)
        } else {
            (0, 0)
        }
    }

    #[cfg(feature = "pmu")]
    fn read_raw_group(rg: &mut RawCacheGroup) -> (u64, u64) {
        if let Ok(counts) = rg.group.read() {
            let (en, rn) = match (counts.time_enabled(), counts.time_running()) {
                (Some(e), Some(r)) => (e.as_nanos() as u64, r.as_nanos() as u64),
                _ => (1, 1),
            };
            let scale = |v: u64| crate::pmu::scale_counter(v, en, rn);
            let refs = scale(counts[&rg.refs]);
            let misses = scale(counts[&rg.misses]);
            let _ = rg.group.reset();
            let _ = rg.group.enable();
            (refs, misses)
        } else {
            (0, 0)
        }
    }
}

#[cfg(feature = "pmu")]
fn miss_rate(refs: u64, misses: u64) -> f64 {
    if refs > 0 { (misses as f64 / refs as f64) * 100.0 } else { 0.0 }
}

impl Collector for CacheHierarchyCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let (l1d_refs, l1d_misses) = self.l1d.as_mut()
                .map(|g| Self::read_group(g)).unwrap_or((0, 0));
            let (llc_refs, llc_misses) = self.llc.as_mut()
                .map(|g| Self::read_group(g)).unwrap_or((0, 0));
            let (dtlb_refs, dtlb_misses) = self.dtlb.as_mut()
                .map(|g| Self::read_group(g)).unwrap_or((0, 0));
            let (itlb_refs, itlb_misses) = self.itlb.as_mut()
                .map(|g| Self::read_group(g)).unwrap_or((0, 0));
            let (l2_refs, l2_misses) = self.l2_raw.as_mut()
                .map(|g| Self::read_raw_group(g)).unwrap_or((0, 0));

            let metrics = CacheMetrics {
                l1d_refs,
                l1d_misses,
                l1d_miss_rate: miss_rate(l1d_refs, l1d_misses),
                l1i_refs: 0,    // L1I read access generic events often not supported
                l1i_misses: 0,
                l1i_miss_rate: 0.0,
                l2_refs,
                l2_misses,
                l2_miss_rate: miss_rate(l2_refs, l2_misses),
                l3_refs: llc_refs,
                l3_misses: llc_misses,
                l3_miss_rate: miss_rate(llc_refs, llc_misses),
                dtlb_refs,
                dtlb_misses,
                dtlb_miss_rate: miss_rate(dtlb_refs, dtlb_misses),
                itlb_refs,
                itlb_misses,
                itlb_miss_rate: miss_rate(itlb_refs, itlb_misses),
                prefetch_accuracy: 0.0,
                prefetch_coverage: 0.0,
            };
            return Ok(CollectorData::Cache(metrics));
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for cache hierarchy counters".to_string())
    }

    fn name(&self) -> &'static str {
        "cache_hierarchy"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        {
            if let Some(g) = self.l1d.as_mut() { let _ = g.group.reset(); let _ = g.group.enable(); }
            if let Some(g) = self.llc.as_mut() { let _ = g.group.reset(); let _ = g.group.enable(); }
            if let Some(g) = self.dtlb.as_mut() { let _ = g.group.reset(); let _ = g.group.enable(); }
            if let Some(g) = self.itlb.as_mut() { let _ = g.group.reset(); let _ = g.group.enable(); }
            if let Some(g) = self.l2_raw.as_mut() { let _ = g.group.reset(); let _ = g.group.enable(); }
        }
    }
}

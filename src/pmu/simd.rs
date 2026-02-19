//! SIMD utilization tracking via hardware PMU events
//!
//! x86_64: Intel FP_ARITH_INST_RETIRED or AMD FP_OPS_RETIRED
//! aarch64: ASE_SPEC (NEON), VFP_SPEC (scalar FP), SVE_INST_SPEC
//!
//! Best-effort: these are model-specific raw events that may not be available
//! on all CPUs. All counters are Optional — we report what we can.

#[cfg(feature = "pmu")]
use perf_event::events::Raw;
#[cfg(feature = "pmu")]
use perf_event::{Builder, Counter, Group};

use crate::collectors::Collector;
use crate::metrics::CollectorData;
#[cfg(feature = "pmu")]
use crate::metrics::SimdMetrics;

/// SIMD instruction collector using CPU-specific PMU events
pub struct SimdCollector {
    #[cfg(feature = "pmu")]
    inner: Option<SimdInner>,
}

#[cfg(feature = "pmu")]
struct SimdInner {
    group: Group,
    // x86_64 counters (None on aarch64)
    scalar: Option<Counter>,
    packed_128: Option<Counter>,
    packed_256: Option<Counter>,
    packed_512: Option<Counter>,
    // aarch64 counters (None on x86_64)
    neon: Option<Counter>,
    sve: Option<Counter>,
    vfp_scalar: Option<Counter>,
}

impl SimdCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for SIMD tracking".to_string());

        #[cfg(feature = "pmu")]
        {
            match Self::try_create() {
                Ok(inner) => Ok(Self { inner: Some(inner) }),
                Err(e) => {
                    eprintln!("[deep-inspector] SIMD PMU init failed ({}), SIMD metrics unavailable", e);
                    Ok(Self { inner: None })
                }
            }
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create() -> Result<SimdInner, String> {
        let vendor = crate::pmu::detect_cpu_vendor();
        let mut group = Group::new().map_err(|e| format!("Group::new: {}", e))?;

        // These are only assigned under their respective #[cfg(target_arch)],
        // but we need `mut` for the assignment on the target arch.
        #[allow(unused_mut)]
        let (mut scalar, mut packed_128, mut packed_256, mut packed_512) =
            (None, None, None, None);
        #[allow(unused_mut)]
        let (mut neon, mut sve, mut vfp_scalar) = (None, None, None);

        match vendor {
            #[cfg(target_arch = "x86_64")]
            crate::pmu::CpuVendor::Intel => {
                use crate::pmu::intel_events::*;
                scalar = group.add(&Builder::new(Raw::new(FP_ARITH_SCALAR_DOUBLE))).ok();
                packed_128 = group.add(&Builder::new(Raw::new(FP_ARITH_128B_PACKED))).ok();
                packed_256 = group.add(&Builder::new(Raw::new(FP_ARITH_256B_PACKED))).ok();
                packed_512 = group.add(&Builder::new(Raw::new(FP_ARITH_512B_PACKED))).ok();
            }
            #[cfg(target_arch = "x86_64")]
            crate::pmu::CpuVendor::Amd => {
                // AMD FP_OPS_RETIRED — less granular, single event with umask
                packed_128 = group.add(&Builder::new(Raw::new(
                    crate::pmu::amd_events::FP_RETD_SSE_AVX_OPS,
                ))).ok();
            }
            #[cfg(target_arch = "aarch64")]
            crate::pmu::CpuVendor::Arm => {
                use crate::pmu::arm_events::*;
                // ASE_SPEC: NEON operations (Cortex-A76+, Neoverse N1+)
                neon = group.add(&Builder::new(Raw::new(ASE_SPEC))).ok();
                // VFP_SPEC: Scalar FP (Cortex-A76+)
                vfp_scalar = group.add(&Builder::new(Raw::new(VFP_SPEC))).ok();
                // SVE_INST_SPEC: SVE instructions (Neoverse V1/V2, Cortex-X2+)
                // Will fail gracefully on non-SVE cores
                sve = group.add(&Builder::new(Raw::new(SVE_INST_SPEC))).ok();
            }
            _ => {}
        }

        // Need at least one counter from either arch
        let has_x86 = scalar.is_some() || packed_128.is_some()
            || packed_256.is_some() || packed_512.is_some();
        let has_arm = neon.is_some() || sve.is_some() || vfp_scalar.is_some();
        if !has_x86 && !has_arm {
            return Err("No SIMD PMU events available on this CPU".to_string());
        }

        group.enable().map_err(|e| format!("group.enable: {}", e))?;

        Ok(SimdInner {
            group, scalar, packed_128, packed_256, packed_512,
            neon, sve, vfp_scalar,
        })
    }
}

impl Collector for SimdCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let inner = match self.inner.as_mut() {
                Some(i) => i,
                None => return Err("SIMD counters not available".to_string()),
            };

            let counts = inner.group.read()
                .map_err(|e| format!("group.read: {}", e))?;

            let (en, rn) = match (counts.time_enabled(), counts.time_running()) {
                (Some(e), Some(r)) => (e.as_nanos() as u64, r.as_nanos() as u64),
                _ => (1, 1),
            };
            let scale = |v: u64| crate::pmu::scale_counter(v, en, rn);

            let read_opt = |counter: &Option<Counter>| -> u64 {
                counter.as_ref()
                    .and_then(|c| counts.get(c))
                    .map(|e| scale(e.value()))
                    .unwrap_or(0)
            };

            // x86 counters
            let scalar_ops = read_opt(&inner.scalar);
            let sse_ops = read_opt(&inner.packed_128);
            let avx2_ops = read_opt(&inner.packed_256);
            let avx512_ops = read_opt(&inner.packed_512);

            // aarch64 counters
            let neon_ops = read_opt(&inner.neon);
            let sve_ops = read_opt(&inner.sve);
            let arm_scalar = read_opt(&inner.vfp_scalar);

            // Compute efficiency across both architectures
            let x86_total = scalar_ops + sse_ops + avx2_ops + avx512_ops;
            let arm_total = arm_scalar + neon_ops + sve_ops;
            let grand_total = x86_total + arm_total;

            let (vector_efficiency, packed_ratio) = if grand_total > 0 {
                if x86_total > 0 {
                    // x86: weight scalar=0, SSE=0.25, AVX2=0.5, AVX512=1.0
                    let weighted = sse_ops as f64 * 0.25
                        + avx2_ops as f64 * 0.5
                        + avx512_ops as f64 * 1.0;
                    let eff = (weighted / x86_total as f64) * 100.0;
                    let packed = ((sse_ops + avx2_ops + avx512_ops) as f64
                        / x86_total as f64) * 100.0;
                    (eff, packed)
                } else {
                    // ARM: weight scalar_vfp=0, NEON=0.5, SVE=1.0
                    let weighted = neon_ops as f64 * 0.5 + sve_ops as f64 * 1.0;
                    let eff = (weighted / arm_total as f64) * 100.0;
                    let packed = ((neon_ops + sve_ops) as f64
                        / arm_total as f64) * 100.0;
                    (eff, packed)
                }
            } else {
                (0.0, 0.0)
            };

            let _ = inner.group.reset();
            let _ = inner.group.enable();

            return Ok(CollectorData::Simd(SimdMetrics {
                scalar_ops: scalar_ops + arm_scalar,
                sse_ops,
                avx2_ops,
                avx512_ops,
                neon_ops,
                sve_ops,
                vector_efficiency,
                packed_ratio,
            }));
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for SIMD tracking".to_string())
    }

    fn name(&self) -> &'static str {
        "simd"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        if let Some(inner) = self.inner.as_mut() {
            let _ = inner.group.reset();
            let _ = inner.group.enable();
        }
    }
}

//! Roofline model analysis
//!
//! Plots workload against compute ceiling and memory bandwidth ceiling
//! to classify as compute-bound or memory-bound.
//!
//! Operational Intensity (OI) = total_fp_ops / (l3_misses * cache_line_size)
//! Ridge Point = peak_flops / peak_bandwidth

use crate::metrics::{PerfMetrics, CacheMetrics, SimdMetrics};

/// Roofline analysis result
#[derive(Clone, Debug)]
pub struct RooflinePoint {
    /// Operational intensity: FLOP/byte
    pub operational_intensity: f64,
    /// Achieved performance: GFLOP/s
    pub achieved_gflops: f64,
    /// Peak compute ceiling: GFLOP/s
    pub compute_ceiling: f64,
    /// Peak bandwidth ceiling at this OI: GFLOP/s
    pub bandwidth_ceiling: f64,
    /// Classification
    pub bound: Bound,
    /// Ridge point: OI where compute = bandwidth ceiling
    pub ridge_point: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Bound {
    ComputeBound,
    MemoryBound,
    Balanced,
}

/// System hardware parameters for roofline model
pub struct SystemParams {
    /// Peak GFLOP/s (scalar * cores * frequency)
    pub peak_gflops: f64,
    /// Peak memory bandwidth GB/s (e.g., DDR4-3200 dual channel = 51.2)
    pub peak_bandwidth_gbs: f64,
    /// Cache line size in bytes (typically 64)
    pub cache_line_bytes: u64,
}

impl Default for SystemParams {
    fn default() -> Self {
        Self {
            // Conservative defaults — real values come from detection
            peak_gflops: 100.0,     // ~100 GFLOP/s for modern desktop
            peak_bandwidth_gbs: 40.0, // ~40 GB/s for DDR4 dual channel
            cache_line_bytes: 64,
        }
    }
}

impl SystemParams {
    /// Try to detect system parameters from /proc/cpuinfo and /sys
    pub fn detect() -> Self {
        let mut params = Self::default();

        // Detect core count and frequency for compute ceiling
        let num_cores = num_cpus::get() as f64;
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            for line in cpuinfo.lines() {
                if line.starts_with("cpu MHz") {
                    if let Some(mhz_str) = line.split(':').nth(1) {
                        if let Ok(mhz) = mhz_str.trim().parse::<f64>() {
                            // Rough estimate: 2 FLOPs/cycle (FMA) * freq * cores
                            params.peak_gflops = 2.0 * (mhz / 1000.0) * num_cores;
                            break;
                        }
                    }
                }
            }
        }

        params
    }
}

/// Perform roofline analysis from collected metrics
pub fn analyze(
    pipeline: Option<&PerfMetrics>,
    cache: Option<&CacheMetrics>,
    simd: Option<&SimdMetrics>,
    params: &SystemParams,
) -> Option<RooflinePoint> {
    let cache = cache?;
    let pipeline = pipeline?;

    // Total FP operations (from SIMD counters or estimate from instructions)
    let total_fp_ops = if let Some(simd) = simd {
        // x86 weights: scalar=1, SSE=4(128-bit), AVX2=8(256-bit), AVX512=16(512-bit)
        // aarch64 weights: NEON=4(128-bit), SVE varies by implementation
        let x86_ops = simd.scalar_ops
            + simd.sse_ops * 4
            + simd.avx2_ops * 8
            + simd.avx512_ops * 16;
        let arm_ops = simd.neon_ops * 4 + simd.sve_ops * 8; // SVE assumed 256-bit avg
        let total = x86_ops + arm_ops;
        if total > 0 { total } else { pipeline.instructions / 4 }
    } else {
        // Rough estimate: ~25% of instructions are FP (very rough)
        pipeline.instructions / 4
    };

    // Bytes transferred from main memory (L3 misses * cache line size)
    let bytes_from_memory = cache.l3_misses * params.cache_line_bytes;

    if bytes_from_memory == 0 || total_fp_ops == 0 {
        return None;
    }

    // Operational Intensity = FLOP / byte
    let oi = total_fp_ops as f64 / bytes_from_memory as f64;

    // Ridge point: OI where compute ceiling meets bandwidth ceiling
    let ridge_point = params.peak_gflops / params.peak_bandwidth_gbs;

    // Bandwidth ceiling at this OI = peak_bw * OI
    let bandwidth_ceiling = params.peak_bandwidth_gbs * oi;

    // Achieved GFLOP/s (requires timing — estimate from cycle count)
    // Assume ~3 GHz clock as rough estimate
    let approx_seconds = if pipeline.cycles > 0 {
        pipeline.cycles as f64 / 3.0e9
    } else {
        1.0
    };
    let achieved_gflops = (total_fp_ops as f64 / 1.0e9) / approx_seconds;

    let bound = if oi < ridge_point {
        Bound::MemoryBound
    } else if oi > ridge_point * 1.5 {
        Bound::ComputeBound
    } else {
        Bound::Balanced
    };

    Some(RooflinePoint {
        operational_intensity: oi,
        achieved_gflops,
        compute_ceiling: params.peak_gflops,
        bandwidth_ceiling: bandwidth_ceiling.min(params.peak_gflops),
        bound,
        ridge_point,
    })
}

//! Bottleneck analysis using Intel Top-Down Microarchitecture Analysis (TMA)
//!
//! Classifies CPU time into: Retiring, Bad Speculation, Frontend Bound, Backend Bound.
//! Also detects memory-bound vs compute-bound from cache/bandwidth data.

use crate::analysis::{Bottleneck, BottleneckType};
use crate::correlation::CorrelatedProfile;
use crate::metrics::{PerfMetrics, CacheMetrics};

pub struct BottleneckAnalyzer;

impl BottleneckAnalyzer {
    pub fn new() -> Self {
        Self
    }

    pub fn find_bottlenecks(&self, _profile: &CorrelatedProfile) -> Vec<Bottleneck> {
        // Without full correlation data, return empty
        // Real analysis happens via analyze_from_metrics()
        Vec::new()
    }

    /// Analyze bottlenecks from raw PMU metrics (no correlation needed)
    pub fn analyze_from_metrics(
        &self,
        pipeline: Option<&PerfMetrics>,
        cache: Option<&CacheMetrics>,
    ) -> Vec<Bottleneck> {
        let mut bottlenecks = Vec::new();

        if let Some(pipe) = pipeline {
            // TMA Level 1 classification
            let frontend_frac = pipe.frontend_stalls_percent;
            let backend_frac = pipe.backend_stalls_percent;
            // Retiring + BadSpec ~= 100% - frontend - backend
            let retiring_frac = 100.0 - frontend_frac - backend_frac;

            // Identify dominant bottleneck
            if backend_frac > 40.0 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::MemoryBandwidth,
                    location: "Backend (execution/memory)".to_string(),
                    impact_percent: backend_frac,
                });
            }
            if frontend_frac > 20.0 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::CpuBound,
                    location: "Frontend (instruction fetch/decode)".to_string(),
                    impact_percent: frontend_frac,
                });
            }

            // Branch misprediction check
            if pipe.branch_miss_rate > 0.05 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::CpuBound,
                    location: format!("Branch misprediction ({:.1}% miss rate)", pipe.branch_miss_rate * 100.0),
                    impact_percent: pipe.branch_miss_rate * 100.0,
                });
            }

            // IPC-based classification
            if pipe.ipc < 1.0 && retiring_frac < 30.0 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::CpuBound,
                    location: format!("Low IPC ({:.2}) — CPU underutilized", pipe.ipc),
                    impact_percent: (1.0 - pipe.ipc) * 50.0, // rough impact estimate
                });
            }
        }

        if let Some(cache) = cache {
            // High L3 miss rate = memory bound
            if cache.l3_miss_rate > 10.0 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::CacheMisses,
                    location: format!("L3 cache miss rate {:.1}%", cache.l3_miss_rate),
                    impact_percent: cache.l3_miss_rate,
                });
            }

            // High L1D miss rate
            if cache.l1d_miss_rate > 5.0 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::CacheMisses,
                    location: format!("L1D cache miss rate {:.1}%", cache.l1d_miss_rate),
                    impact_percent: cache.l1d_miss_rate,
                });
            }

            // TLB misses (can be very costly)
            if cache.dtlb_miss_rate > 1.0 {
                bottlenecks.push(Bottleneck {
                    type_: BottleneckType::CacheMisses,
                    location: format!("DTLB miss rate {:.2}% — consider huge pages", cache.dtlb_miss_rate),
                    impact_percent: cache.dtlb_miss_rate * 5.0, // TLB misses are expensive
                });
            }
        }

        // Sort by impact (highest first)
        bottlenecks.sort_by(|a, b| b.impact_percent.partial_cmp(&a.impact_percent).unwrap_or(std::cmp::Ordering::Equal));
        bottlenecks
    }
}

//! Rule-based insight engine that produces actionable optimization hints.
//!
//! Examines `RegionCounters` and `BenchSnapshot` to generate diagnostics like:
//! - "IPC 0.25 in 'sharpening' — memory-stalled, check L1D misses"
//! - "Branch miss rate 8% in 'dispatch' — suggest branchless algorithms"
//!
//! Each rule implements the `InsightRule` trait and can evaluate per-region
//! counters or global snapshot data independently.

use crate::analysis::{Severity, Category};
use crate::bench_integration::BenchSnapshot;

#[cfg(feature = "profiling")]
use crate::regions::RegionCounters;

/// A single actionable insight from the analysis engine.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Insight {
    pub severity: Severity,
    pub category: Category,
    /// Region name (None for global insights)
    pub region: Option<String>,
    /// What was detected
    pub message: String,
    /// What to do about it
    pub suggestion: String,
}

/// Rule interface for the insight engine.
///
/// Rules can evaluate per-region hardware counters and/or the global
/// benchmark snapshot. Return `None` if the rule doesn't fire.
trait InsightRule: Send + Sync {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, total_cycles: u64) -> Option<Insight>;

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight>;
}

/// The insight engine: holds all rules, runs them, collects results.
pub struct InsightEngine {
    rules: Vec<Box<dyn InsightRule>>,
}

impl InsightEngine {
    /// Create an engine with all built-in rules.
    pub fn new() -> Self {
        Self {
            rules: vec![
                Box::new(MemoryStallRule),
                Box::new(ComputeBoundRule),
                Box::new(BranchMissRule),
                Box::new(L1DMissRule),
                Box::new(LlcMissRule),
                Box::new(DtlbMissRule),
                Box::new(AllocHeavyRule),
                Box::new(LowSimdRule),
                Box::new(HighContextSwitchRule),
                Box::new(HighLoadLatencyRule),
            ],
        }
    }

    /// Run all rules against region counters and global snapshot.
    #[cfg(feature = "profiling")]
    pub fn analyze(
        &self,
        regions: &[(String, RegionCounters)],
        total_cycles: u64,
        snapshot: &BenchSnapshot,
    ) -> Vec<Insight> {
        let mut insights = Vec::new();

        // Per-region rules
        for (name, counters) in regions {
            for rule in &self.rules {
                if let Some(insight) = rule.evaluate_region(name, counters, total_cycles) {
                    insights.push(insight);
                }
            }
        }

        // Global rules
        for rule in &self.rules {
            insights.extend(rule.evaluate_global(snapshot));
        }

        // Sort by severity (Critical first)
        insights.sort_by(|a, b| severity_ord(&b.severity).cmp(&severity_ord(&a.severity)));
        insights
    }

    /// Run global-only rules (when no region data is available).
    pub fn analyze_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let mut insights = Vec::new();
        for rule in &self.rules {
            insights.extend(rule.evaluate_global(snapshot));
        }
        insights.sort_by(|a, b| severity_ord(&b.severity).cmp(&severity_ord(&a.severity)));
        insights
    }
}

fn severity_ord(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 2,
        Severity::Warning => 1,
        Severity::Info => 0,
    }
}

// ─── Rule 1: Memory-stalled (low IPC with significant cycle share) ───────────

struct MemoryStallRule;

impl InsightRule for MemoryStallRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, total_cycles: u64) -> Option<Insight> {
        if total_cycles == 0 || counters.cycles == 0 { return None; }
        let cycle_share = counters.cycles as f64 / total_cycles as f64;
        let ipc = counters.ipc();

        if ipc < 1.0 && ipc > 0.0 && cycle_share > 0.01 {
            Some(Insight {
                severity: if ipc < 0.5 { Severity::Critical } else { Severity::Warning },
                category: Category::Memory,
                region: Some(name.to_string()),
                message: format!("IPC {:.2} in '{}' ({:.1}% of cycles) — memory-stalled", ipc, name, cycle_share * 100.0),
                suggestion: "Check L1D miss rate; consider prefetching, AoS→SoA transform, or reducing working set".to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(pipe) = &snapshot.pipeline_metrics {
            if pipe.ipc < 1.0 && pipe.ipc > 0.0 && pipe.backend_stalls_percent > 30.0 {
                return vec![Insight {
                    severity: Severity::Warning,
                    category: Category::Memory,
                    region: None,
                    message: format!("Global IPC {:.2} with {:.1}% backend stalls — memory subsystem bottleneck", pipe.ipc, pipe.backend_stalls_percent),
                    suggestion: "Profile cache hierarchy; consider data layout optimization".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 2: Compute-bound (high IPC, large cycle share) ─────────────────────

struct ComputeBoundRule;

impl InsightRule for ComputeBoundRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, total_cycles: u64) -> Option<Insight> {
        if total_cycles == 0 || counters.cycles == 0 { return None; }
        let cycle_share = counters.cycles as f64 / total_cycles as f64;
        let ipc = counters.ipc();

        if ipc > 2.5 && cycle_share > 0.20 {
            Some(Insight {
                severity: Severity::Info,
                category: Category::Cpu,
                region: Some(name.to_string()),
                message: format!("IPC {:.2} in '{}' ({:.1}% of cycles) — compute-bound", ipc, name, cycle_share * 100.0),
                suggestion: "Consider SIMD widening (AVX2→AVX-512) or algorithmic improvement".to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Rule 3: Branch misprediction ────────────────────────────────────────────

struct BranchMissRule;

impl InsightRule for BranchMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        let miss_rate = counters.branch_miss_rate();
        if miss_rate > 0.05 && counters.branches > 1000 {
            Some(Insight {
                severity: if miss_rate > 0.10 { Severity::Critical } else { Severity::Warning },
                category: Category::Cpu,
                region: Some(name.to_string()),
                message: format!("Branch miss rate {:.1}% in '{}' ({} branches)", miss_rate * 100.0, name, counters.branches),
                suggestion: "Consider branchless algorithms, lookup tables, or sorting input data".to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(pipe) = &snapshot.pipeline_metrics {
            if pipe.branch_miss_rate > 0.05 && pipe.branches > 10_000 {
                return vec![Insight {
                    severity: Severity::Warning,
                    category: Category::Cpu,
                    region: None,
                    message: format!("Global branch miss rate {:.1}%", pipe.branch_miss_rate * 100.0),
                    suggestion: "Profile branch-heavy functions; consider branchless patterns".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 4: L1D miss heavy ──────────────────────────────────────────────────

struct L1DMissRule;

impl InsightRule for L1DMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.instructions == 0 { return None; }
        let miss_per_insn = counters.l1d_misses as f64 / counters.instructions as f64;

        if miss_per_insn > 0.02 && counters.l1d_misses > 1000 {
            Some(Insight {
                severity: if miss_per_insn > 0.05 { Severity::Critical } else { Severity::Warning },
                category: Category::Cache,
                region: Some(name.to_string()),
                message: format!("L1D misses/instruction {:.1}% in '{}' ({} misses)", miss_per_insn * 100.0, name, counters.l1d_misses),
                suggestion: "Consider software prefetching, AoS→SoA, or reducing working set size".to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cache) = &snapshot.cache_metrics {
            if cache.l1d_miss_rate > 5.0 {
                return vec![Insight {
                    severity: Severity::Warning,
                    category: Category::Cache,
                    region: None,
                    message: format!("Global L1D miss rate {:.1}%", cache.l1d_miss_rate),
                    suggestion: "Data access patterns are cache-unfriendly; consider layout optimization".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 5: LLC (L3) miss heavy — data from DRAM ───────────────────────────

struct LlcMissRule;

impl InsightRule for LlcMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.llc_misses > 10_000 {
            Some(Insight {
                severity: Severity::Warning,
                category: Category::Cache,
                region: Some(name.to_string()),
                message: format!("{} LLC misses in '{}' — fetching from DRAM", counters.llc_misses, name),
                suggestion: "Reduce working set to fit in L3, or use huge pages to reduce TLB pressure".to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cache) = &snapshot.cache_metrics {
            if cache.l3_miss_rate > 10.0 {
                return vec![Insight {
                    severity: Severity::Critical,
                    category: Category::Cache,
                    region: None,
                    message: format!("L3 miss rate {:.1}% — significant DRAM traffic", cache.l3_miss_rate),
                    suggestion: "Working set exceeds L3 capacity; consider partitioning data or reducing footprint".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 6: DTLB miss heavy ────────────────────────────────────────────────

struct DtlbMissRule;

impl InsightRule for DtlbMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        // DTLB misses are not tracked per-region (would need additional counters)
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cache) = &snapshot.cache_metrics {
            if cache.dtlb_miss_rate > 0.5 && cache.dtlb_refs > 10_000 {
                return vec![Insight {
                    severity: Severity::Warning,
                    category: Category::Memory,
                    region: None,
                    message: format!("DTLB miss rate {:.2}% ({} misses)", cache.dtlb_miss_rate, cache.dtlb_misses),
                    suggestion: "Enable transparent huge pages (THP) or use explicit madvise(MADV_HUGEPAGE)".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 7: Allocation-heavy region ─────────────────────────────────────────

struct AllocHeavyRule;

impl InsightRule for AllocHeavyRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.alloc_count > 100 {
            let allocs_per_call = if counters.alloc_count > 0 {
                counters.alloc_count
            } else {
                0
            };

            if allocs_per_call > 100 {
                return Some(Insight {
                    severity: if allocs_per_call > 1000 { Severity::Warning } else { Severity::Info },
                    category: Category::Memory,
                    region: Some(name.to_string()),
                    message: format!("{} allocations in '{}' ({} bytes)", counters.alloc_count, name, counters.alloc_bytes),
                    suggestion: "Consider arena/bump allocation, pre-allocation, or object pooling".to_string(),
                });
            }
        }
        None
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Rule 8: Low SIMD utilization ────────────────────────────────────────────

struct LowSimdRule;

impl InsightRule for LowSimdRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        // SIMD counters are global, not per-region
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(simd) = &snapshot.simd_metrics {
            let total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops + simd.avx512_ops + simd.neon_ops + simd.sve_ops;
            if total > 10_000 && simd.vector_efficiency < 30.0 {
                return vec![Insight {
                    severity: Severity::Warning,
                    category: Category::Cpu,
                    region: None,
                    message: format!("SIMD utilization {:.1}% — mostly scalar FP operations", simd.vector_efficiency),
                    suggestion: "Enable auto-vectorization (-C target-cpu=native), use SIMD intrinsics, or check data alignment".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 9: High context switch rate ────────────────────────────────────────

struct HighContextSwitchRule;

impl InsightRule for HighContextSwitchRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(offcpu) = &snapshot.offcpu_metrics {
            if offcpu.context_switches_per_sec > 5000 {
                return vec![Insight {
                    severity: if offcpu.context_switches_per_sec > 20_000 { Severity::Critical } else { Severity::Warning },
                    category: Category::Threading,
                    region: None,
                    message: format!("{} context switches/s — excessive thread scheduling", offcpu.context_switches_per_sec),
                    suggestion: "Reduce thread pool size, increase work granularity, or use work-stealing".to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 10: High memory load latency (from IBS/PEBS sampling) ──────────────

struct HighLoadLatencyRule;

impl InsightRule for HighLoadLatencyRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let ml = match &snapshot.mem_latency_metrics {
            Some(m) if m.total_samples > 100 => m,
            _ => return vec![],
        };

        let mut insights = Vec::new();

        // Flag high average latency
        if ml.avg_latency_cycles > 100.0 {
            let total_src = ml.loads_from_l1 + ml.loads_from_l2 + ml.loads_from_l3
                + ml.loads_from_dram + ml.loads_from_other;
            let dram_pct = if total_src > 0 { ml.loads_from_dram as f64 / total_src as f64 * 100.0 } else { 0.0 };

            insights.push(Insight {
                severity: if ml.avg_latency_cycles > 200.0 { Severity::Critical } else { Severity::Warning },
                category: Category::Memory,
                region: None,
                message: format!(
                    "Average load latency {:.0} cycles (P99: {} cyc, {:.0}% from DRAM)",
                    ml.avg_latency_cycles, ml.p99_latency_cycles, dram_pct
                ),
                suggestion: "Reduce working set, improve data locality, or add software prefetches".to_string(),
            });
        }

        insights
    }
}

impl serde::Serialize for Severity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        })
    }
}

impl serde::Serialize for Category {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Category::Cpu => "cpu",
            Category::Memory => "memory",
            Category::Cache => "cache",
            Category::Io => "io",
            Category::Threading => "threading",
        })
    }
}

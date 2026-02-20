//! Rule-based insight engine that produces actionable optimization hints.
//!
//! Examines `RegionCounters` and `BenchSnapshot` to generate diagnostics like:
//! - "IPC 0.25 in 'sharpening' -- memory-stalled, check L1D misses"
//! - "Branch miss rate 8% in 'dispatch' -- suggest branchless algorithms"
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
                // CPU pipeline rules
                Box::new(MemoryStallRule),
                Box::new(ComputeBoundRule),
                Box::new(FrontendStallRule),
                Box::new(BranchMissRule),
                Box::new(LowSimdRule),
                // Cache hierarchy rules
                Box::new(L1DMissRule),
                Box::new(LlcMissRule),
                Box::new(CacheHierarchyRule),
                Box::new(ItlbMissRule),
                // Memory subsystem rules
                Box::new(DtlbMissRule),
                Box::new(HighLoadLatencyRule),
                Box::new(PageFaultRule),
                Box::new(MemoryBandwidthRule),
                Box::new(AllocHeavyRule),
                // Threading and scheduling rules
                Box::new(HighContextSwitchRule),
                Box::new(CpuMigrationRule),
                Box::new(ThreadUtilizationRule),
                // eBPF-derived rules
                Box::new(SyscallHeavyRule),
                Box::new(LockContentionRule),
                Box::new(OffCpuRule),
                // Energy rules
                Box::new(EnergyEfficiencyRule),
                // System health rules
                Box::new(KernelTimeRule),
                Box::new(IoWaitRule),
                Box::new(JemallocFragRule),
                // Per-region kernel event rules
                Box::new(RegionPageFaultRule),
                Box::new(RegionFutexRule),
                Box::new(RegionIoRule),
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

        for (name, counters) in regions {
            for rule in &self.rules {
                if let Some(insight) = rule.evaluate_region(name, counters, total_cycles) {
                    insights.push(insight);
                }
            }
        }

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

/// Format large numbers with K/M/G suffixes for readability.
fn fmt_count(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.1}G", n as f64 / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1e6)
    } else if n >= 10_000 {
        format!("{:.1}K", n as f64 / 1e3)
    } else {
        format!("{}", n)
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
                message: format!(
                    "IPC {:.2} in '{}' ({:.1}% of cycles) -- memory-stalled",
                    ipc, name, cycle_share * 100.0,
                ),
                suggestion: "Check L1D miss rate; consider prefetching, \
                    AoS->SoA transform, or reducing working set"
                    .to_string(),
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
                    message: format!(
                        "Global IPC {:.2} with {:.1}% backend stalls -- memory subsystem bottleneck",
                        pipe.ipc, pipe.backend_stalls_percent,
                    ),
                    suggestion: "Profile cache hierarchy; consider data layout optimization"
                        .to_string(),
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
                message: format!(
                    "IPC {:.2} in '{}' ({:.1}% of cycles) -- compute-bound",
                    ipc, name, cycle_share * 100.0,
                ),
                suggestion: "Consider SIMD widening (AVX2->AVX-512), \
                    algorithmic improvement, or parallelization"
                    .to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Rule 3: Frontend stalls ─────────────────────────────────────────────────

struct FrontendStallRule;

impl InsightRule for FrontendStallRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(pipe) = &snapshot.pipeline_metrics {
            if pipe.frontend_stalls_percent > 25.0 {
                return vec![Insight {
                    severity: if pipe.frontend_stalls_percent > 40.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Cpu,
                    region: None,
                    message: format!(
                        "Frontend stalls {:.1}% -- instruction delivery bottleneck",
                        pipe.frontend_stalls_percent,
                    ),
                    suggestion: "Check ITLB miss rate and code size; \
                        reduce function pointer indirection, \
                        use __builtin_expect for branch hints, \
                        or enable PGO/BOLT for layout optimization"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 4: Branch misprediction ────────────────────────────────────────────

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
                message: format!(
                    "Branch miss rate {:.1}% in '{}' ({} branches)",
                    miss_rate * 100.0, name, fmt_count(counters.branches),
                ),
                suggestion: "Consider branchless algorithms (cmov), \
                    lookup tables, or sorting input data to improve branch predictability"
                    .to_string(),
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
                    message: format!(
                        "Global branch miss rate {:.1}% ({} misses / {} branches)",
                        pipe.branch_miss_rate * 100.0,
                        fmt_count(pipe.branch_misses),
                        fmt_count(pipe.branches),
                    ),
                    suggestion: "Profile branch-heavy functions; \
                        consider branchless patterns or PGO"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 5: L1D miss heavy ──────────────────────────────────────────────────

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
                message: format!(
                    "L1D misses/instruction {:.1}% in '{}' ({} misses)",
                    miss_per_insn * 100.0, name, fmt_count(counters.l1d_misses),
                ),
                suggestion: "Consider software prefetching (core::arch::x86_64::_mm_prefetch), \
                    AoS->SoA, or reducing working set size below 32KB"
                    .to_string(),
            })
        } else {
            None
        }
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cache) = &snapshot.cache_metrics {
            if cache.l1d_miss_rate > 5.0 {
                return vec![Insight {
                    severity: if cache.l1d_miss_rate > 15.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Cache,
                    region: None,
                    message: format!(
                        "Global L1D miss rate {:.1}% ({} misses / {} refs)",
                        cache.l1d_miss_rate,
                        fmt_count(cache.l1d_misses),
                        fmt_count(cache.l1d_refs),
                    ),
                    suggestion: "Data access patterns are cache-unfriendly; \
                        consider struct-of-arrays layout, loop tiling, \
                        or cache-oblivious algorithms"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 6: LLC (L3) miss heavy -- data from DRAM ──────────────────────────

struct LlcMissRule;

impl InsightRule for LlcMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.instructions == 0 { return None; }
        // Normalize by instructions for a meaningful cross-region comparison
        let miss_per_insn = counters.llc_misses as f64 / counters.instructions as f64;

        if miss_per_insn > 0.005 && counters.llc_misses > 500 {
            Some(Insight {
                severity: if miss_per_insn > 0.02 { Severity::Critical } else { Severity::Warning },
                category: Category::Cache,
                region: Some(name.to_string()),
                message: format!(
                    "{} LLC misses in '{}' ({:.2}% of instructions) -- fetching from DRAM",
                    fmt_count(counters.llc_misses), name, miss_per_insn * 100.0,
                ),
                suggestion: "Reduce working set to fit in L3, \
                    use huge pages to reduce TLB pressure, \
                    or add software prefetching for streaming access"
                    .to_string(),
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
                    message: format!(
                        "L3 miss rate {:.1}% ({} misses) -- significant DRAM traffic",
                        cache.l3_miss_rate, fmt_count(cache.l3_misses),
                    ),
                    suggestion: "Working set exceeds L3 capacity; \
                        consider partitioning data, reducing footprint, \
                        or using NUMA-aware allocation"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 7: Cache hierarchy cross-analysis (L1D high + L3 low = fits in L3) ─

struct CacheHierarchyRule;

impl InsightRule for CacheHierarchyRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let cache = match &snapshot.cache_metrics {
            Some(c) if c.l1d_refs > 10_000 => c,
            _ => return vec![],
        };

        let mut insights = Vec::new();

        // Pattern: high L1D miss rate but low L3 miss rate = working set fits in L3
        // but not in L1D. This is the "medium working set" case.
        if cache.l1d_miss_rate > 5.0 && cache.l3_miss_rate < 2.0 && cache.l3_refs > 1000 {
            insights.push(Insight {
                severity: Severity::Info,
                category: Category::Cache,
                region: None,
                message: format!(
                    "L1D miss rate {:.1}% but L3 miss rate only {:.1}% -- \
                     working set fits in L3 but exceeds L1D (32KB)",
                    cache.l1d_miss_rate, cache.l3_miss_rate,
                ),
                suggestion: "Data fits in shared L3 cache. \
                    Focus on L1D optimization: loop tiling with 4-8KB blocks, \
                    struct field reordering to keep hot fields in same cache line (64B)"
                    .to_string(),
            });
        }

        // Pattern: both L1D and L3 miss rates high = streaming/random access
        if cache.l1d_miss_rate > 10.0 && cache.l3_miss_rate > 10.0 {
            insights.push(Insight {
                severity: Severity::Critical,
                category: Category::Cache,
                region: None,
                message: format!(
                    "L1D miss rate {:.1}% AND L3 miss rate {:.1}% -- \
                     cache hierarchy completely ineffective",
                    cache.l1d_miss_rate, cache.l3_miss_rate,
                ),
                suggestion: "Data access is either random or streaming beyond L3. \
                    For random: redesign data structures (B-tree, hash with open addressing). \
                    For streaming: use non-temporal stores (_mm_stream_si128) \
                    and prefetch the next cache line"
                    .to_string(),
            });
        }

        insights
    }
}

// ─── Rule 8: ITLB miss heavy ────────────────────────────────────────────────

struct ItlbMissRule;

impl InsightRule for ItlbMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cache) = &snapshot.cache_metrics {
            if cache.itlb_miss_rate > 1.0 && cache.itlb_refs > 10_000 {
                return vec![Insight {
                    severity: if cache.itlb_miss_rate > 5.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Cache,
                    region: None,
                    message: format!(
                        "ITLB miss rate {:.2}% ({} misses) -- instruction fetch penalty",
                        cache.itlb_miss_rate, fmt_count(cache.itlb_misses),
                    ),
                    suggestion: "Code footprint is too large for ITLB. \
                        Use PGO or BOLT to improve code layout, \
                        reduce template/generic instantiation, \
                        or enable huge pages for text segment (ld -z max-page-size=2097152)"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 9: DTLB miss heavy ────────────────────────────────────────────────

struct DtlbMissRule;

impl InsightRule for DtlbMissRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cache) = &snapshot.cache_metrics {
            if cache.dtlb_miss_rate > 0.5 && cache.dtlb_refs > 10_000 {
                return vec![Insight {
                    severity: if cache.dtlb_miss_rate > 2.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Memory,
                    region: None,
                    message: format!(
                        "DTLB miss rate {:.2}% ({} misses / {} refs)",
                        cache.dtlb_miss_rate,
                        fmt_count(cache.dtlb_misses),
                        fmt_count(cache.dtlb_refs),
                    ),
                    suggestion: "Enable transparent huge pages: \
                        echo madvise > /sys/kernel/mm/transparent_hugepage/enabled \
                        and use madvise(MADV_HUGEPAGE) on large allocations, \
                        or link with -lhugetlbfs"
                        .to_string(),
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

        if ml.avg_latency_cycles > 100.0 {
            let total_src = ml.loads_from_l1 + ml.loads_from_l2 + ml.loads_from_l3
                + ml.loads_from_dram + ml.loads_from_other;
            let dram_pct = if total_src > 0 {
                ml.loads_from_dram as f64 / total_src as f64 * 100.0
            } else {
                0.0
            };

            insights.push(Insight {
                severity: if ml.avg_latency_cycles > 200.0 {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                category: Category::Memory,
                region: None,
                message: format!(
                    "Average load latency {:.0} cycles (P50: {} cyc, P99: {} cyc, {:.0}% from DRAM)",
                    ml.avg_latency_cycles,
                    ml.p50_latency_cycles,
                    ml.p99_latency_cycles,
                    dram_pct,
                ),
                suggestion: "Reduce working set, improve data locality, \
                    or add software prefetches. \
                    If DRAM-dominated, consider NUMA pinning (numactl --membind)"
                    .to_string(),
            });
        }

        // Also flag extremely high tail latency even if average is OK
        if ml.p99_latency_cycles > 500 && ml.avg_latency_cycles <= 100.0 {
            insights.push(Insight {
                severity: Severity::Warning,
                category: Category::Memory,
                region: None,
                message: format!(
                    "Load latency P99 {} cycles (avg {:.0} cyc) -- \
                     tail latency spikes from occasional DRAM/remote-NUMA access",
                    ml.p99_latency_cycles, ml.avg_latency_cycles,
                ),
                suggestion: "Check NUMA topology; \
                    pin threads to same NUMA node as their data with numactl or libnuma"
                    .to_string(),
            });
        }

        insights
    }
}

// ─── Rule 11: Page fault rate ────────────────────────────────────────────────

struct PageFaultRule;

impl InsightRule for PageFaultRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let mem = match &snapshot.memory_metrics {
            Some(m) => m,
            None => return vec![],
        };

        let mut insights = Vec::new();

        // Major page faults indicate swapping -- extremely costly (~10ms each)
        if mem.major_faults_per_sec > 10 {
            insights.push(Insight {
                severity: Severity::Critical,
                category: Category::Memory,
                region: None,
                message: format!(
                    "{} major page faults/s -- process is swapping to disk",
                    mem.major_faults_per_sec,
                ),
                suggestion: "Reduce memory usage or increase physical RAM. \
                    Check RSS ({} bytes) vs available memory. \
                    Consider mlockall(MCL_CURRENT) to prevent swapping, \
                    or disable swap entirely for latency-critical workloads"
                    .to_string()
                    .replace("{}", &humanize_bytes(mem.rss_bytes)),
            });
        }

        // High minor fault rate means lots of new page mappings
        if mem.page_faults_per_sec > 50_000 {
            insights.push(Insight {
                severity: Severity::Warning,
                category: Category::Memory,
                region: None,
                message: format!(
                    "{} minor page faults/s -- high new-page allocation rate",
                    fmt_count(mem.page_faults_per_sec),
                ),
                suggestion: "Pre-fault pages with madvise(MADV_POPULATE_WRITE), \
                    use huge pages to reduce fault count 512x, \
                    or pre-allocate with MAP_POPULATE"
                    .to_string(),
            });
        }

        // Swap usage present
        if mem.swap_bytes > 0 {
            insights.push(Insight {
                severity: Severity::Warning,
                category: Category::Memory,
                region: None,
                message: format!(
                    "Process using {} swap -- data has been paged out",
                    humanize_bytes(mem.swap_bytes),
                ),
                suggestion: "Reduce memory footprint or add more physical RAM. \
                    RSS: {}, Virtual: {}"
                    .to_string()
                    .replacen("{}", &humanize_bytes(mem.rss_bytes), 1)
                    .replacen("{}", &humanize_bytes(mem.virtual_bytes), 1),
            });
        }

        insights
    }
}

// ─── Rule 12: Memory bandwidth utilization ───────────────────────────────────

struct MemoryBandwidthRule;

impl InsightRule for MemoryBandwidthRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let bw = match &snapshot.bandwidth_metrics {
            Some(b) => b,
            None => return vec![],
        };

        let mut insights = Vec::new();
        let total_bw = bw.read_gb_per_sec + bw.write_gb_per_sec;

        // Flag when approaching peak bandwidth (memory-bandwidth-bound)
        if bw.peak_bandwidth_gb_per_sec > 0.0 {
            let utilization = total_bw / bw.peak_bandwidth_gb_per_sec * 100.0;
            if utilization > 60.0 {
                insights.push(Insight {
                    severity: if utilization > 80.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Memory,
                    region: None,
                    message: format!(
                        "Memory bandwidth {:.1} GB/s ({:.0}% of peak {:.1} GB/s) -- bandwidth-bound",
                        total_bw, utilization, bw.peak_bandwidth_gb_per_sec,
                    ),
                    suggestion: "Reduce memory traffic: cache intermediate results, \
                        use non-temporal stores for write-only patterns, \
                        or compress data in memory. \
                        For NUMA: ensure local-node allocation with numactl --localalloc"
                        .to_string(),
                });
            }
        }

        // NUMA remote access fraction
        if bw.numa_local_percent < 90.0 && bw.numa_remote_mb_per_sec > 100.0 {
            insights.push(Insight {
                severity: if bw.numa_local_percent < 70.0 {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                category: Category::Memory,
                region: None,
                message: format!(
                    "NUMA locality only {:.0}% ({:.0} MB/s remote) -- \
                     cross-node memory traffic",
                    bw.numa_local_percent, bw.numa_remote_mb_per_sec,
                ),
                suggestion: "Pin threads to their NUMA node: numactl --membind=N --cpunodebind=N. \
                    Use first-touch policy and initialize data on the thread that uses it"
                    .to_string(),
            });
        }

        insights
    }
}

// ─── Rule 13: Allocation-heavy region ────────────────────────────────────────

struct AllocHeavyRule;

impl InsightRule for AllocHeavyRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.alloc_count <= 100 {
            return None;
        }

        // Scale severity by allocation volume
        let severity = if counters.alloc_count > 10_000 || counters.alloc_bytes > 100_000_000 {
            Severity::Warning
        } else {
            Severity::Info
        };

        Some(Insight {
            severity,
            category: Category::Memory,
            region: Some(name.to_string()),
            message: format!(
                "{} allocations ({}) in '{}'",
                fmt_count(counters.alloc_count),
                humanize_bytes(counters.alloc_bytes),
                name,
            ),
            suggestion: if counters.alloc_bytes > 0 && counters.alloc_count > 0 {
                let avg_size = counters.alloc_bytes / counters.alloc_count;
                if avg_size < 64 {
                    "Many tiny allocations (avg < 64B): \
                        use a bump/arena allocator (bumpalo crate) \
                        or SmallVec to keep data on the stack"
                        .to_string()
                } else if avg_size < 4096 {
                    "Consider pre-allocating with Vec::with_capacity() \
                        or using an object pool to reuse allocations"
                        .to_string()
                } else {
                    "Large allocations: consider mmap with MAP_POPULATE \
                        for predictable latency, or reuse buffers across iterations"
                        .to_string()
                }
            } else {
                "Consider arena/bump allocation, pre-allocation, or object pooling"
                    .to_string()
            },
        })
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Rule 14: Low SIMD utilization ───────────────────────────────────────────

struct LowSimdRule;

impl InsightRule for LowSimdRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let simd = match &snapshot.simd_metrics {
            Some(s) => s,
            None => return vec![],
        };
        let total = simd.scalar_ops + simd.sse_ops + simd.avx2_ops
            + simd.avx512_ops + simd.neon_ops + simd.sve_ops;

        if total < 10_000 {
            return vec![];
        }

        let mut insights = Vec::new();

        if simd.vector_efficiency < 30.0 {
            insights.push(Insight {
                severity: Severity::Warning,
                category: Category::Cpu,
                region: None,
                message: format!(
                    "SIMD utilization {:.1}% -- {:.0}% of FP ops are scalar",
                    simd.vector_efficiency,
                    if total > 0 { simd.scalar_ops as f64 / total as f64 * 100.0 } else { 0.0 },
                ),
                suggestion: "Build with -C target-cpu=native for auto-vectorization. \
                    Ensure data is 32-byte aligned for AVX2 (#[repr(align(32))]). \
                    Check for loop-carried dependencies preventing vectorization"
                    .to_string(),
            });
        }

        // Flag if using SSE but not AVX2 when available
        if simd.sse_ops > 10_000 && simd.avx2_ops == 0 && simd.avx512_ops == 0 {
            insights.push(Insight {
                severity: Severity::Info,
                category: Category::Cpu,
                region: None,
                message: format!(
                    "{} SSE ops but no AVX2/AVX-512 -- running at half vector width",
                    fmt_count(simd.sse_ops),
                ),
                suggestion: "Compile with RUSTFLAGS='-C target-cpu=native' \
                    to enable AVX2 (256-bit) vectors. \
                    This can double throughput for FP workloads"
                    .to_string(),
            });
        }

        insights
    }
}

// ─── Rule 15: High context switch rate ───────────────────────────────────────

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
                    severity: if offcpu.context_switches_per_sec > 20_000 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Threading,
                    region: None,
                    message: format!(
                        "{} context switches/s -- excessive thread scheduling overhead",
                        fmt_count(offcpu.context_switches_per_sec),
                    ),
                    suggestion: "Reduce thread pool size to match core count, \
                        increase work granularity (batch more items per task), \
                        or switch to work-stealing (rayon/tokio) to reduce contention"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 16: CPU migration rate ─────────────────────────────────────────────

struct CpuMigrationRule;

impl InsightRule for CpuMigrationRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(threads) = &snapshot.thread_metrics {
            if threads.migrations_per_sec > 1000 {
                return vec![Insight {
                    severity: if threads.migrations_per_sec > 5000 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Threading,
                    region: None,
                    message: format!(
                        "{} CPU migrations/s -- threads bouncing between cores, \
                         destroying cache locality",
                        fmt_count(threads.migrations_per_sec),
                    ),
                    suggestion: "Pin threads to cores with pthread_setaffinity_np \
                        or core_affinity crate. \
                        For rayon: set RAYON_NUM_THREADS to physical core count"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 17: Thread utilization (underutilized parallelism) ─────────────────

struct ThreadUtilizationRule;

impl InsightRule for ThreadUtilizationRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let proc_snap = match &snapshot.process_snapshot {
            Some(p) if p.wall_time_secs > 0.1 => p,
            _ => return vec![],
        };

        let total_cores = num_cpus::get() as f64;
        if total_cores <= 1.0 {
            return vec![];
        }

        let mut insights = Vec::new();
        let utilization_pct = proc_snap.cores_utilized / total_cores * 100.0;

        // Severely underutilized: using less than 25% of available cores
        if proc_snap.cores_utilized > 0.5 && utilization_pct < 25.0 && proc_snap.wall_time_secs > 1.0 {
            insights.push(Insight {
                severity: Severity::Warning,
                category: Category::Threading,
                region: None,
                message: format!(
                    "Only {:.1} of {} cores utilized ({:.0}% parallelism) -- \
                     {:.0}% of hardware is idle",
                    proc_snap.cores_utilized,
                    total_cores as u32,
                    utilization_pct,
                    100.0 - utilization_pct,
                ),
                suggestion: "Increase parallelism: \
                    use rayon::par_iter for data parallelism, \
                    split work into more tasks, \
                    or check for serial bottlenecks (Amdahl's law)"
                    .to_string(),
            });
        }

        // Single-threaded workload on multi-core system
        if proc_snap.cores_utilized < 1.1 && total_cores >= 4.0 && proc_snap.wall_time_secs > 2.0 {
            insights.push(Insight {
                severity: Severity::Warning,
                category: Category::Threading,
                region: None,
                message: format!(
                    "Effectively single-threaded ({:.1} cores used) on {}-core system",
                    proc_snap.cores_utilized, total_cores as u32,
                ),
                suggestion: "This workload could benefit from parallelization. \
                    Consider rayon for CPU-bound loops, \
                    tokio for I/O-bound work, \
                    or crossbeam scoped threads for shared-state parallelism"
                    .to_string(),
            });
        }

        insights
    }
}

// ─── Rule 18: Syscall-heavy (from eBPF) ──────────────────────────────────────

struct SyscallHeavyRule;

impl InsightRule for SyscallHeavyRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let ebpf = match &snapshot.ebpf_snapshot {
            Some(e) if e.total_syscalls > 100 => e,
            _ => return vec![],
        };

        let mut insights = Vec::new();

        // High total syscall overhead
        let syscall_ms = ebpf.total_syscall_ns as f64 / 1e6;
        let wall_ms = snapshot.process_snapshot.as_ref()
            .map(|p| p.wall_time_secs * 1000.0)
            .unwrap_or(1.0);

        if wall_ms > 0.0 {
            let syscall_pct = syscall_ms / wall_ms * 100.0;
            if syscall_pct > 10.0 {
                insights.push(Insight {
                    severity: if syscall_pct > 30.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Io,
                    region: None,
                    message: format!(
                        "{:.0}% of wall time ({:.1}ms) spent in {} syscalls",
                        syscall_pct, syscall_ms, fmt_count(ebpf.total_syscalls),
                    ),
                    suggestion: "Reduce syscall frequency: \
                        batch I/O with vectored read/write (readv/writev), \
                        use io_uring for async I/O, \
                        or mmap files instead of read/write calls"
                        .to_string(),
                });
            }
        }

        // Find the hottest syscall
        if let Some(top) = ebpf.syscall_stats.first() {
            if top.count > 1000 && top.total_ns > 1_000_000 {
                let avg_us = top.total_ns as f64 / top.count as f64 / 1000.0;
                insights.push(Insight {
                    severity: Severity::Info,
                    category: Category::Io,
                    region: None,
                    message: format!(
                        "Hottest syscall: {} called {} times ({:.1}us avg, {:.1}ms max)",
                        top.name,
                        fmt_count(top.count),
                        avg_us,
                        top.max_ns as f64 / 1e6,
                    ),
                    suggestion: format!(
                        "Optimize '{}' usage: reduce call frequency or batch operations",
                        top.name,
                    ),
                });
            }
        }

        insights
    }
}

// ─── Rule 19: Lock contention (from eBPF futex tracing) ──────────────────────

struct LockContentionRule;

impl InsightRule for LockContentionRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let ebpf = match &snapshot.ebpf_snapshot {
            Some(e) if e.total_lock_waits > 10 => e,
            _ => return vec![],
        };

        let lock_ms = ebpf.total_lock_wait_ns as f64 / 1e6;
        let wall_ms = snapshot.process_snapshot.as_ref()
            .map(|p| p.wall_time_secs * 1000.0)
            .unwrap_or(1.0);

        if wall_ms > 0.0 && lock_ms > 1.0 {
            let lock_pct = lock_ms / wall_ms * 100.0;
            if lock_pct > 1.0 {
                let top_addr = ebpf.lock_contentions.first()
                    .map(|l| format!(" (hottest lock: {:#x})", l.addr))
                    .unwrap_or_default();

                return vec![Insight {
                    severity: if lock_pct > 10.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Threading,
                    region: None,
                    message: format!(
                        "{} lock waits totaling {:.1}ms ({:.1}% of wall time){}",
                        fmt_count(ebpf.total_lock_waits), lock_ms, lock_pct, top_addr,
                    ),
                    suggestion: "Reduce lock contention: \
                        use lock-free data structures (crossbeam), \
                        shard data across threads, \
                        use RwLock instead of Mutex for read-heavy workloads, \
                        or reduce critical section duration"
                        .to_string(),
                }];
            }
        }

        vec![]
    }
}

// ─── Rule 20: Off-CPU time (from eBPF sched_switch) ──────────────────────────

struct OffCpuRule;

impl InsightRule for OffCpuRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let ebpf = match &snapshot.ebpf_snapshot {
            Some(e) if e.total_offcpu_ns > 1_000_000 => e,
            _ => return vec![],
        };

        let offcpu_ms = ebpf.total_offcpu_ns as f64 / 1e6;
        let wall_ms = snapshot.process_snapshot.as_ref()
            .map(|p| p.wall_time_secs * 1000.0)
            .unwrap_or(1.0);

        if wall_ms > 0.0 {
            let offcpu_pct = offcpu_ms / wall_ms * 100.0;
            if offcpu_pct > 20.0 {
                let top_stack = ebpf.offcpu_stacks.first()
                    .and_then(|s| s.stack_folded.split(';').last())
                    .unwrap_or("unknown");

                return vec![Insight {
                    severity: if offcpu_pct > 50.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Threading,
                    region: None,
                    message: format!(
                        "{:.0}% of wall time ({:.1}ms) spent off-CPU \
                         ({} context switches, top: {})",
                        offcpu_pct, offcpu_ms,
                        fmt_count(ebpf.total_context_switches),
                        top_stack,
                    ),
                    suggestion: "Threads are blocked waiting. \
                        Check for I/O waits, lock contention, \
                        or insufficient work in the thread pool. \
                        Use async I/O to avoid blocking threads"
                        .to_string(),
                }];
            }
        }

        vec![]
    }
}

// ─── Rule 21: Energy efficiency (RAPL) ───────────────────────────────────────

struct EnergyEfficiencyRule;

impl InsightRule for EnergyEfficiencyRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        let energy = match &snapshot.energy_metrics {
            Some(e) => e,
            None => return vec![],
        };

        let mut insights = Vec::new();

        // High package power draw
        if energy.package_watts > 100.0 {
            insights.push(Insight {
                severity: Severity::Info,
                category: Category::Cpu,
                region: None,
                message: format!(
                    "Package power {:.1}W (DRAM {:.1}W), {:.1}J total consumed",
                    energy.package_watts, energy.dram_watts,
                    energy.cumulative_package_joules,
                ),
                suggestion: "High power draw is expected for compute-heavy workloads. \
                    If reducing power matters: lower CPU frequency with cpupower, \
                    or batch work to allow C-state idle periods"
                    .to_string(),
            });
        }

        // Energy per instruction analysis
        if energy.energy_per_instruction_nj > 20.0 {
            insights.push(Insight {
                severity: if energy.energy_per_instruction_nj > 50.0 {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                category: Category::Cpu,
                region: None,
                message: format!(
                    "Energy efficiency {:.1} nJ/instruction -- \
                     high energy cost per retired instruction",
                    energy.energy_per_instruction_nj,
                ),
                suggestion: "Memory-bound workloads waste energy on stalls. \
                    Improve cache utilization to retire more instructions per joule. \
                    Typical efficient code: 2-5 nJ/insn, memory-bound: 20-50+ nJ/insn"
                    .to_string(),
            });
        }

        // High DRAM power relative to package
        if energy.package_watts > 10.0 && energy.dram_watts > 0.0 {
            let dram_ratio = energy.dram_watts / energy.package_watts;
            if dram_ratio > 0.3 {
                insights.push(Insight {
                    severity: Severity::Info,
                    category: Category::Memory,
                    region: None,
                    message: format!(
                        "DRAM consumes {:.0}% of package power ({:.1}W / {:.1}W) -- \
                         memory-traffic-dominated energy profile",
                        dram_ratio * 100.0, energy.dram_watts, energy.package_watts,
                    ),
                    suggestion: "Reduce memory bandwidth usage \
                        to lower both power consumption and execution time simultaneously"
                        .to_string(),
                });
            }
        }

        insights
    }
}

// ─── Rule 22: High kernel time ───────────────────────────────────────────────

struct KernelTimeRule;

impl InsightRule for KernelTimeRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(proc) = &snapshot.process_snapshot {
            if proc.system_percent > 0.2 && proc.cpu_seconds > 0.5 {
                return vec![Insight {
                    severity: if proc.system_percent > 0.4 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Io,
                    region: None,
                    message: format!(
                        "{:.0}% of CPU time in kernel mode (user {:.0}%, sys {:.0}%)",
                        proc.system_percent * 100.0,
                        proc.user_percent * 100.0,
                        proc.system_percent * 100.0,
                    ),
                    suggestion: "Excessive kernel time indicates heavy syscall usage, \
                        I/O operations, or page fault handling. \
                        Profile with 'perf top -p PID' to identify kernel hotspots. \
                        Consider mmap instead of read/write, \
                        or io_uring for async I/O"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 23: I/O wait ──────────────────────────────────────────────────────

struct IoWaitRule;

impl InsightRule for IoWaitRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(cpu) = &snapshot.cpu_metrics {
            if cpu.iowait_percent > 5.0 {
                return vec![Insight {
                    severity: if cpu.iowait_percent > 20.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Io,
                    region: None,
                    message: format!(
                        "I/O wait {:.1}% -- CPUs idle waiting for disk/network",
                        cpu.iowait_percent,
                    ),
                    suggestion: "Use async I/O (io_uring/epoll) to overlap computation with I/O. \
                        For disk: use direct I/O with aligned buffers, SSD, or tmpfs. \
                        For network: increase socket buffer sizes or use zero-copy (sendfile)"
                        .to_string(),
                }];
            }
        }
        vec![]
    }
}

// ─── Rule 24: jemalloc fragmentation ─────────────────────────────────────────

struct JemallocFragRule;

impl InsightRule for JemallocFragRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, _name: &str, _counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        None
    }

    fn evaluate_global(&self, snapshot: &BenchSnapshot) -> Vec<Insight> {
        if let Some(je) = &snapshot.jemalloc_metrics {
            let mut insights = Vec::new();

            if je.fragmentation_percent > 20.0 {
                insights.push(Insight {
                    severity: if je.fragmentation_percent > 40.0 {
                        Severity::Warning
                    } else {
                        Severity::Info
                    },
                    category: Category::Memory,
                    region: None,
                    message: format!(
                        "jemalloc fragmentation {:.1}% (allocated {} vs resident {})",
                        je.fragmentation_percent,
                        humanize_bytes(je.allocated_bytes as u64),
                        humanize_bytes(je.resident_bytes as u64),
                    ),
                    suggestion: "Reduce fragmentation: \
                        use sized deallocation, \
                        align allocation sizes to jemalloc size classes, \
                        or call mallctl('arena.N.purge') periodically"
                        .to_string(),
                });
            }

            if je.lock_contention > 5.0 {
                insights.push(Insight {
                    severity: Severity::Warning,
                    category: Category::Threading,
                    region: None,
                    message: format!(
                        "jemalloc lock contention {:.1}% -- allocator is a bottleneck",
                        je.lock_contention,
                    ),
                    suggestion: "Increase jemalloc arenas (MALLOC_CONF=narenas:N), \
                        use thread-local allocation caches, \
                        or switch to a lock-free allocator (mimalloc)"
                        .to_string(),
                });
            }

            return insights;
        }
        vec![]
    }
}

// ─── Rule 25: Per-region page faults (from SenseDelta) ───────────────────────

struct RegionPageFaultRule;

impl InsightRule for RegionPageFaultRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.senses.is_empty() {
            return None;
        }

        // Major faults in a region are extremely serious
        if counters.senses.page_faults_major > 0 {
            return Some(Insight {
                severity: Severity::Critical,
                category: Category::Memory,
                region: Some(name.to_string()),
                message: format!(
                    "{} major page faults in '{}' -- swapping to disk during hot path",
                    counters.senses.page_faults_major, name,
                ),
                suggestion: "Region is triggering disk I/O from swap. \
                    mlockall(MCL_CURRENT | MCL_FUTURE) to prevent paging, \
                    or reduce memory usage in this region"
                    .to_string(),
            });
        }

        // High minor fault count relative to wall time indicates heavy allocation
        if counters.senses.page_faults_minor > 1000 && counters.wall_time_ns > 0 {
            let faults_per_ms = counters.senses.page_faults_minor as f64
                / (counters.wall_time_ns as f64 / 1e6);
            if faults_per_ms > 100.0 {
                return Some(Insight {
                    severity: Severity::Warning,
                    category: Category::Memory,
                    region: Some(name.to_string()),
                    message: format!(
                        "{} minor page faults in '{}' ({:.0}/ms) -- heavy new-page allocation",
                        fmt_count(counters.senses.page_faults_minor), name, faults_per_ms,
                    ),
                    suggestion: "Pre-allocate memory before entering this region, \
                        or use madvise(MADV_POPULATE_WRITE) to pre-fault pages"
                        .to_string(),
                });
            }
        }

        None
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Rule 26: Per-region futex contention (from SenseDelta) ──────────────────

struct RegionFutexRule;

impl InsightRule for RegionFutexRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.senses.is_empty() || counters.senses.futex_wait_ns == 0 {
            return None;
        }

        let futex_ms = counters.senses.futex_wait_ns as f64 / 1e6;
        let wall_ms = counters.wall_time_ns as f64 / 1e6;

        if wall_ms > 0.0 {
            let futex_pct = futex_ms / wall_ms * 100.0;
            if futex_pct > 5.0 {
                return Some(Insight {
                    severity: if futex_pct > 20.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    category: Category::Threading,
                    region: Some(name.to_string()),
                    message: format!(
                        "{:.1}ms ({:.0}%) of '{}' spent waiting on locks (futex)",
                        futex_ms, futex_pct, name,
                    ),
                    suggestion: "Reduce lock scope in this region, \
                        use lock-free algorithms, \
                        or partition data to avoid contention"
                        .to_string(),
                });
            }
        }

        None
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Rule 27: Per-region I/O (from SenseDelta) ──────────────────────────────

struct RegionIoRule;

impl InsightRule for RegionIoRule {
    #[cfg(feature = "profiling")]
    fn evaluate_region(&self, name: &str, counters: &RegionCounters, _total_cycles: u64) -> Option<Insight> {
        if counters.senses.is_empty() {
            return None;
        }

        let total_io = counters.senses.io_read_bytes + counters.senses.io_write_bytes;
        if total_io > 10_000_000 && counters.wall_time_ns > 0 {
            let wall_s = counters.wall_time_ns as f64 / 1e9;
            let io_mb_s = total_io as f64 / (1024.0 * 1024.0) / wall_s;

            // Also check if disk I/O latency is significant
            let io_latency_ms = counters.senses.disk_io_latency_ns as f64 / 1e6;
            let wall_ms = wall_s * 1000.0;
            let io_pct = if wall_ms > 0.0 { io_latency_ms / wall_ms * 100.0 } else { 0.0 };

            if io_pct > 10.0 {
                return Some(Insight {
                    severity: if io_pct > 30.0 { Severity::Critical } else { Severity::Warning },
                    category: Category::Io,
                    region: Some(name.to_string()),
                    message: format!(
                        "'{}' performing {} I/O at {:.1} MB/s with {:.1}ms disk latency ({:.0}% of region time)",
                        name, humanize_bytes(total_io), io_mb_s, io_latency_ms, io_pct,
                    ),
                    suggestion: "Move I/O out of the hot path, \
                        use mmap for large reads, \
                        or pipeline I/O and computation in separate phases"
                        .to_string(),
                });
            }
        }

        // Context switches in region (voluntary = blocking)
        let ctx_total = counters.senses.ctx_voluntary + counters.senses.ctx_involuntary;
        if ctx_total > 100 && counters.wall_time_ns > 0 {
            let wall_ms = counters.wall_time_ns as f64 / 1e6;
            let ctx_per_ms = ctx_total as f64 / wall_ms;
            if ctx_per_ms > 1.0 {
                return Some(Insight {
                    severity: Severity::Warning,
                    category: Category::Threading,
                    region: Some(name.to_string()),
                    message: format!(
                        "'{}' had {} context switches ({} voluntary, {} involuntary, {:.1}/ms)",
                        name, ctx_total,
                        counters.senses.ctx_voluntary,
                        counters.senses.ctx_involuntary,
                        ctx_per_ms,
                    ),
                    suggestion: if counters.senses.ctx_voluntary > counters.senses.ctx_involuntary {
                        "Mostly voluntary switches -- region is blocking on I/O or locks. \
                            Use async I/O or reduce lock hold time"
                            .to_string()
                    } else {
                        "Mostly involuntary switches -- region is being preempted. \
                            Consider raising thread priority (SCHED_FIFO) \
                            or reducing thread count to avoid oversubscription"
                            .to_string()
                    },
                });
            }
        }

        None
    }

    fn evaluate_global(&self, _snapshot: &BenchSnapshot) -> Vec<Insight> { vec![] }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn humanize_bytes(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else if bytes >= 1 << 20 {
        format!("{:.1} MiB", bytes as f64 / (1u64 << 20) as f64)
    } else if bytes >= 1 << 10 {
        format!("{:.1} KiB", bytes as f64 / (1u64 << 10) as f64)
    } else {
        format!("{} B", bytes)
    }
}

// ─── Serde implementations for Severity and Category ─────────────────────────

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

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_integration::BenchSnapshot;

    fn empty_snapshot() -> BenchSnapshot {
        BenchSnapshot {
            cpu_metrics: None,
            memory_metrics: None,
            thread_metrics: None,
            jemalloc_metrics: None,
            pipeline_metrics: None,
            cache_metrics: None,
            simd_metrics: None,
            hot_functions: None,
            offcpu_metrics: None,
            energy_metrics: None,
            bandwidth_metrics: None,
            mem_latency_metrics: None,
            process_snapshot: None,
            utilization_timeline: None,
            ebpf_snapshot: None,
            sensory_snapshot: None,
        }
    }

    #[test]
    fn test_empty_snapshot_no_insights() {
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&empty_snapshot());
        assert!(insights.is_empty(), "Empty snapshot should produce no insights");
    }

    #[test]
    fn test_severity_ordering() {
        assert_eq!(severity_ord(&Severity::Critical), 2);
        assert_eq!(severity_ord(&Severity::Warning), 1);
        assert_eq!(severity_ord(&Severity::Info), 0);
    }

    #[test]
    fn test_fmt_count() {
        assert_eq!(fmt_count(42), "42");
        assert_eq!(fmt_count(9999), "9999");
        assert_eq!(fmt_count(10_000), "10.0K");
        assert_eq!(fmt_count(1_500_000), "1.5M");
        assert_eq!(fmt_count(2_500_000_000), "2.5G");
    }

    #[test]
    fn test_humanize_bytes() {
        assert_eq!(humanize_bytes(512), "512 B");
        assert_eq!(humanize_bytes(1024), "1.0 KiB");
        assert_eq!(humanize_bytes(1_048_576), "1.0 MiB");
        assert_eq!(humanize_bytes(1_073_741_824), "1.0 GiB");
    }

    #[test]
    fn test_memory_stall_global() {
        let mut snap = empty_snapshot();
        snap.pipeline_metrics = Some(crate::metrics::PerfMetrics {
            instructions: 100_000,
            cycles: 200_000,
            ipc: 0.5,
            cpi: 2.0,
            branches: 10_000,
            branch_misses: 100,
            branch_miss_rate: 0.01,
            frontend_stalls_percent: 10.0,
            backend_stalls_percent: 45.0,
            port_usage: vec![],
            uop_cache_hit_percent: 95.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("backend stalls")),
            "Should detect memory stall from low IPC + high backend stalls",
        );
    }

    #[test]
    fn test_branch_miss_global() {
        let mut snap = empty_snapshot();
        snap.pipeline_metrics = Some(crate::metrics::PerfMetrics {
            instructions: 500_000,
            cycles: 200_000,
            ipc: 2.5,
            cpi: 0.4,
            branches: 100_000,
            branch_misses: 8_000,
            branch_miss_rate: 0.08,
            frontend_stalls_percent: 5.0,
            backend_stalls_percent: 10.0,
            port_usage: vec![],
            uop_cache_hit_percent: 95.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("branch miss rate")),
            "Should detect branch miss rate > 5%",
        );
    }

    #[test]
    fn test_l1d_miss_global() {
        let mut snap = empty_snapshot();
        snap.cache_metrics = Some(crate::metrics::CacheMetrics {
            l1d_refs: 100_000,
            l1d_misses: 8_000,
            l1d_miss_rate: 8.0,
            l1i_refs: 50_000,
            l1i_misses: 100,
            l1i_miss_rate: 0.2,
            l2_refs: 8_000,
            l2_misses: 2_000,
            l2_miss_rate: 25.0,
            l3_refs: 2_000,
            l3_misses: 100,
            l3_miss_rate: 5.0,
            dtlb_refs: 100_000,
            dtlb_misses: 200,
            dtlb_miss_rate: 0.2,
            itlb_refs: 50_000,
            itlb_misses: 50,
            itlb_miss_rate: 0.1,
            prefetch_accuracy: 80.0,
            prefetch_coverage: 60.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("L1D miss rate")),
            "Should detect high L1D miss rate",
        );
    }

    #[test]
    fn test_cache_hierarchy_l1d_high_l3_low() {
        let mut snap = empty_snapshot();
        snap.cache_metrics = Some(crate::metrics::CacheMetrics {
            l1d_refs: 100_000,
            l1d_misses: 8_000,
            l1d_miss_rate: 8.0,
            l1i_refs: 50_000,
            l1i_misses: 100,
            l1i_miss_rate: 0.2,
            l2_refs: 8_000,
            l2_misses: 2_000,
            l2_miss_rate: 25.0,
            l3_refs: 2_000,
            l3_misses: 20,
            l3_miss_rate: 1.0,
            dtlb_refs: 100_000,
            dtlb_misses: 200,
            dtlb_miss_rate: 0.2,
            itlb_refs: 50_000,
            itlb_misses: 50,
            itlb_miss_rate: 0.1,
            prefetch_accuracy: 80.0,
            prefetch_coverage: 60.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("fits in L3")),
            "Should detect L1D-miss-but-L3-hit pattern",
        );
    }

    #[test]
    fn test_dtlb_miss_global() {
        let mut snap = empty_snapshot();
        snap.cache_metrics = Some(crate::metrics::CacheMetrics {
            l1d_refs: 100_000,
            l1d_misses: 1_000,
            l1d_miss_rate: 1.0,
            l1i_refs: 50_000,
            l1i_misses: 100,
            l1i_miss_rate: 0.2,
            l2_refs: 1_000,
            l2_misses: 200,
            l2_miss_rate: 20.0,
            l3_refs: 200,
            l3_misses: 10,
            l3_miss_rate: 5.0,
            dtlb_refs: 100_000,
            dtlb_misses: 1_000,
            dtlb_miss_rate: 1.0,
            itlb_refs: 50_000,
            itlb_misses: 50,
            itlb_miss_rate: 0.1,
            prefetch_accuracy: 80.0,
            prefetch_coverage: 60.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("DTLB")),
            "Should detect DTLB miss rate > 0.5%",
        );
    }

    #[test]
    fn test_frontend_stall_rule() {
        let mut snap = empty_snapshot();
        snap.pipeline_metrics = Some(crate::metrics::PerfMetrics {
            instructions: 500_000,
            cycles: 200_000,
            ipc: 2.5,
            cpi: 0.4,
            branches: 100_000,
            branch_misses: 1_000,
            branch_miss_rate: 0.01,
            frontend_stalls_percent: 35.0,
            backend_stalls_percent: 10.0,
            port_usage: vec![],
            uop_cache_hit_percent: 70.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("Frontend stalls")),
            "Should detect frontend stall > 25%",
        );
    }

    #[test]
    fn test_page_fault_major() {
        let mut snap = empty_snapshot();
        snap.memory_metrics = Some(crate::metrics::MemoryMetrics {
            rss_bytes: 1_000_000_000,
            virtual_bytes: 2_000_000_000,
            peak_rss_bytes: 1_200_000_000,
            heap_bytes: 800_000_000,
            stack_bytes: 8_000_000,
            shared_bytes: 100_000_000,
            dirty_bytes: 50_000_000,
            page_faults_per_sec: 10_000,
            major_faults_per_sec: 50,
            swap_bytes: 0,
            available_bytes: 16_000_000_000,
            total_bytes: 32_000_000_000,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| matches!(i.severity, Severity::Critical) && i.message.contains("major page faults")),
            "Should flag major page faults as Critical",
        );
    }

    #[test]
    fn test_thread_utilization_underutilized() {
        let mut snap = empty_snapshot();
        snap.process_snapshot = Some(crate::pmu::process_wide::ProcessSnapshot {
            wall_time_secs: 5.0,
            cpu_seconds: 5.0,
            cores_utilized: 1.0,
            user_percent: 0.9,
            system_percent: 0.1,
            total_cycles: None,
            total_instructions: None,
            process_ipc: None,
            branch_miss_rate: None,
            total_branches: None,
            total_branch_misses: None,
            core_utilization: vec![],
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        // On a multi-core system (>= 4 cores) the single-threaded rule fires
        if num_cpus::get() >= 4 {
            assert!(
                insights.iter().any(|i|
                    i.message.contains("single-threaded")
                    || i.message.contains("cores utilized")),
                "Should detect underutilized parallelism: got {:?}",
                insights.iter().map(|i| &i.message).collect::<Vec<_>>(),
            );
        }
    }

    #[test]
    fn test_kernel_time_rule() {
        let mut snap = empty_snapshot();
        snap.process_snapshot = Some(crate::pmu::process_wide::ProcessSnapshot {
            wall_time_secs: 10.0,
            cpu_seconds: 8.0,
            cores_utilized: 0.8,
            user_percent: 0.5,
            system_percent: 0.3,
            total_cycles: None,
            total_instructions: None,
            process_ipc: None,
            branch_miss_rate: None,
            total_branches: None,
            total_branch_misses: None,
            core_utilization: vec![],
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("kernel mode")),
            "Should detect high kernel time > 20%",
        );
    }

    #[test]
    fn test_iowait_rule() {
        let mut snap = empty_snapshot();
        snap.cpu_metrics = Some(crate::metrics::CpuMetrics {
            total_usage_percent: 50.0,
            per_core_usage: vec![50.0; 4],
            frequency_ghz: 3.5,
            max_frequency_ghz: 4.5,
            user_percent: 40.0,
            system_percent: 5.0,
            iowait_percent: 15.0,
            steal_percent: 0.0,
            throttle_percent: 0.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("I/O wait")),
            "Should detect I/O wait > 5%",
        );
    }

    #[test]
    fn test_context_switch_rule() {
        let mut snap = empty_snapshot();
        snap.offcpu_metrics = Some(crate::collectors::offcpu::OffCpuMetrics {
            context_switches_per_sec: 25_000,
            total_context_switches: 250_000,
            estimated_offcpu_percent: 30.0,
            wait_channel: String::new(),
            run_delay_ns: 0,
            offcpu_stacks: vec![],
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| matches!(i.severity, Severity::Critical) && i.message.contains("context switches")),
            "Should flag >20K context switches/s as Critical",
        );
    }

    #[test]
    fn test_cpu_migration_rule() {
        let mut snap = empty_snapshot();
        snap.thread_metrics = Some(crate::metrics::ThreadMetrics {
            active_threads: 8,
            total_threads: 16,
            queue_depth: 0,
            work_stealing_per_sec: 0,
            migrations_per_sec: 3000,
            context_switches_per_sec: 10_000,
            voluntary_switches_percent: 50.0,
            threads: vec![],
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("CPU migrations")),
            "Should detect CPU migrations > 1000/s",
        );
    }

    #[test]
    fn test_low_simd_rule() {
        let mut snap = empty_snapshot();
        snap.simd_metrics = Some(crate::metrics::SimdMetrics {
            scalar_ops: 90_000,
            sse_ops: 0,
            avx2_ops: 0,
            avx512_ops: 0,
            neon_ops: 0,
            sve_ops: 0,
            vector_efficiency: 5.0,
            packed_ratio: 5.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("SIMD")),
            "Should detect low SIMD utilization",
        );
    }

    #[test]
    fn test_load_latency_tail() {
        let mut snap = empty_snapshot();
        snap.mem_latency_metrics = Some(crate::pmu::mem_latency::MemLatencyMetrics {
            avg_latency_cycles: 50.0,
            p50_latency_cycles: 30,
            p99_latency_cycles: 800,
            max_latency_cycles: 2000,
            total_samples: 10_000,
            loads_from_l1: 8000,
            loads_from_l2: 1000,
            loads_from_l3: 500,
            loads_from_dram: 300,
            loads_from_other: 200,
            histogram: [5000, 3000, 1500, 400, 100],
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("P99")),
            "Should detect high tail latency even with low average",
        );
    }

    #[test]
    fn test_insights_sorted_by_severity() {
        let mut snap = empty_snapshot();
        // Create conditions for multiple severity levels
        snap.pipeline_metrics = Some(crate::metrics::PerfMetrics {
            instructions: 100_000,
            cycles: 200_000,
            ipc: 0.5,
            cpi: 2.0,
            branches: 100_000,
            branch_misses: 8_000,
            branch_miss_rate: 0.08,
            frontend_stalls_percent: 5.0,
            backend_stalls_percent: 45.0,
            port_usage: vec![],
            uop_cache_hit_percent: 95.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);

        // Verify sorted: each insight's severity should be >= next's
        for window in insights.windows(2) {
            assert!(
                severity_ord(&window[0].severity) >= severity_ord(&window[1].severity),
                "Insights not sorted by severity: {:?} before {:?}",
                window[0].severity,
                window[1].severity,
            );
        }
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_region_memory_stall() {
        let counters = RegionCounters {
            wall_time_ns: 1_000_000,
            cycles: 100_000,
            instructions: 30_000,
            branches: 5_000,
            branch_misses: 100,
            l1d_misses: 500,
            llc_misses: 50,
            alloc_count: 0,
            alloc_bytes: 0,
            dealloc_count: 0,
            dealloc_bytes: 0,
            senses: crate::regions::SenseDelta::default(),
        };
        let engine = InsightEngine::new();
        let insights = engine.analyze(
            &[("hot_loop".to_string(), counters)],
            200_000,
            &empty_snapshot(),
        );
        assert!(
            insights.iter().any(|i| i.message.contains("memory-stalled") && i.region == Some("hot_loop".to_string())),
            "Should detect memory stall in region with IPC 0.3",
        );
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_region_alloc_heavy() {
        let counters = RegionCounters {
            wall_time_ns: 10_000_000,
            cycles: 50_000,
            instructions: 100_000,
            branches: 10_000,
            branch_misses: 100,
            l1d_misses: 200,
            llc_misses: 10,
            alloc_count: 5000,
            alloc_bytes: 500_000,
            dealloc_count: 4000,
            dealloc_bytes: 400_000,
            senses: crate::regions::SenseDelta::default(),
        };
        let engine = InsightEngine::new();
        let insights = engine.analyze(
            &[("allocator_test".to_string(), counters)],
            100_000,
            &empty_snapshot(),
        );
        assert!(
            insights.iter().any(|i| i.message.contains("allocations") && i.region == Some("allocator_test".to_string())),
            "Should detect allocation-heavy region",
        );
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_region_branch_miss() {
        let counters = RegionCounters {
            wall_time_ns: 1_000_000,
            cycles: 100_000,
            instructions: 200_000,
            branches: 50_000,
            branch_misses: 6_000,
            l1d_misses: 100,
            llc_misses: 10,
            alloc_count: 0,
            alloc_bytes: 0,
            dealloc_count: 0,
            dealloc_bytes: 0,
            senses: crate::regions::SenseDelta::default(),
        };
        let engine = InsightEngine::new();
        let insights = engine.analyze(
            &[("dispatch".to_string(), counters)],
            200_000,
            &empty_snapshot(),
        );
        assert!(
            insights.iter().any(|i| i.message.contains("Branch miss rate") && i.message.contains("dispatch")),
            "Should detect branch miss rate 12% in region",
        );
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_region_major_page_fault() {
        let counters = RegionCounters {
            wall_time_ns: 10_000_000,
            cycles: 100_000,
            instructions: 200_000,
            branches: 10_000,
            branch_misses: 100,
            l1d_misses: 500,
            llc_misses: 50,
            alloc_count: 0,
            alloc_bytes: 0,
            dealloc_count: 0,
            dealloc_bytes: 0,
            senses: crate::regions::SenseDelta {
                page_faults_minor: 100,
                page_faults_major: 5,
                ctx_voluntary: 0,
                ctx_involuntary: 0,
                futex_wait_ns: 0,
                io_read_bytes: 0,
                io_write_bytes: 0,
                disk_io_latency_ns: 0,
            },
        };
        let engine = InsightEngine::new();
        let insights = engine.analyze(
            &[("swapping_region".to_string(), counters)],
            200_000,
            &empty_snapshot(),
        );
        assert!(
            insights.iter().any(|i| matches!(i.severity, Severity::Critical) && i.message.contains("major page faults")),
            "Should flag region with major page faults as Critical",
        );
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn test_region_futex_contention() {
        let counters = RegionCounters {
            wall_time_ns: 10_000_000, // 10ms
            cycles: 100_000,
            instructions: 200_000,
            branches: 10_000,
            branch_misses: 100,
            l1d_misses: 200,
            llc_misses: 10,
            alloc_count: 0,
            alloc_bytes: 0,
            dealloc_count: 0,
            dealloc_bytes: 0,
            senses: crate::regions::SenseDelta {
                page_faults_minor: 0,
                page_faults_major: 0,
                ctx_voluntary: 50,
                ctx_involuntary: 10,
                futex_wait_ns: 3_000_000, // 3ms of 10ms
                io_read_bytes: 0,
                io_write_bytes: 0,
                disk_io_latency_ns: 0,
            },
        };
        let engine = InsightEngine::new();
        let insights = engine.analyze(
            &[("lock_heavy".to_string(), counters)],
            200_000,
            &empty_snapshot(),
        );
        assert!(
            insights.iter().any(|i| i.message.contains("futex") && i.region == Some("lock_heavy".to_string())),
            "Should detect futex contention in region using 30% of wall time",
        );
    }

    #[test]
    fn test_jemalloc_fragmentation() {
        let mut snap = empty_snapshot();
        snap.jemalloc_metrics = Some(crate::metrics::JemallocSummaryMetrics {
            allocated_bytes: 100_000_000,
            active_bytes: 120_000_000,
            resident_bytes: 160_000_000,
            metadata_bytes: 5_000_000,
            allocation_rate: 10_000,
            deallocation_rate: 9_000,
            fragmentation_percent: 37.5,
            lock_contention: 2.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("fragmentation")),
            "Should detect jemalloc fragmentation > 20%",
        );
    }

    #[test]
    fn test_energy_efficiency() {
        let mut snap = empty_snapshot();
        snap.energy_metrics = Some(crate::pmu::energy::EnergyMetrics {
            package_joules: 50.0,
            package_watts: 120.0,
            dram_joules: 5.0,
            dram_watts: 12.0,
            cumulative_package_joules: 50.0,
            energy_per_instruction_nj: 35.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("nJ/instruction")),
            "Should detect high energy per instruction",
        );
    }

    #[test]
    fn test_bandwidth_rule() {
        let mut snap = empty_snapshot();
        snap.bandwidth_metrics = Some(crate::metrics::BandwidthMetrics {
            read_gb_per_sec: 30.0,
            write_gb_per_sec: 10.0,
            copy_gb_per_sec: 0.0,
            peak_bandwidth_gb_per_sec: 50.0,
            numa_local_percent: 95.0,
            numa_remote_mb_per_sec: 100.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("bandwidth")),
            "Should detect bandwidth utilization > 60%",
        );
    }

    #[test]
    fn test_numa_locality_rule() {
        let mut snap = empty_snapshot();
        snap.bandwidth_metrics = Some(crate::metrics::BandwidthMetrics {
            read_gb_per_sec: 5.0,
            write_gb_per_sec: 2.0,
            copy_gb_per_sec: 0.0,
            peak_bandwidth_gb_per_sec: 50.0,
            numa_local_percent: 65.0,
            numa_remote_mb_per_sec: 2000.0,
        });
        let engine = InsightEngine::new();
        let insights = engine.analyze_global(&snap);
        assert!(
            insights.iter().any(|i| i.message.contains("NUMA locality")),
            "Should detect poor NUMA locality < 90%",
        );
    }
}

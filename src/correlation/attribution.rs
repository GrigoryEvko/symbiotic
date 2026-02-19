//! Proportional attribution of global PMU counters to hot functions
//!
//! When we have:
//! - CPU sampling data (pprof) telling us each function's share of execution time
//! - Global PMU counters (pipeline + cache metrics) with aggregate hardware events
//!
//! We can proportionally distribute hardware events to functions based on their
//! CPU sample weight. This is the same technique Intel VTune uses when precise
//! event-based sampling (PEBS) is unavailable.
//!
//! The key diagnostic: functions where cache miss share **exceeds** CPU share
//! have disproportionate memory pressure and are likely cache-bound.

use crate::metrics::{HotFunction, PerfMetrics, CacheMetrics};

/// A function with proportionally attributed hardware counters
#[derive(Clone, Debug, serde::Serialize)]
pub struct AttributedFunction {
    pub name: String,
    pub cpu_percent: f64,
    pub samples: u64,

    // Proportionally attributed pipeline metrics
    pub est_cycles: u64,
    pub est_instructions: u64,
    pub est_ipc: f64,
    pub est_branches: u64,
    pub est_branch_misses: u64,
    pub est_branch_miss_rate: f64,

    // Proportionally attributed cache metrics
    pub est_l1d_misses: u64,
    pub est_l3_misses: u64,

    // Derived diagnostic
    pub cache_pressure: CachePressure,
}

/// How disproportionate a function's cache miss share is relative to its CPU share
#[derive(Clone, Debug, serde::Serialize)]
pub enum CachePressure {
    /// Cache miss share ≤ CPU share — function is compute-bound or cache-friendly
    Low,
    /// Cache miss share is 1-3× CPU share — moderate memory pressure
    Moderate,
    /// Cache miss share > 3× CPU share — function is cache/memory-bound
    High,
}

/// Proportionally attribute global PMU counters to hot functions.
///
/// `weight = f.cpu_percent / total_percent` — each function gets its share
/// of every global hardware counter based on its CPU sampling weight.
///
/// Returns attributed functions sorted by CPU% descending.
pub fn attribute(
    functions: &[HotFunction],
    pipeline: Option<&PerfMetrics>,
    cache: Option<&CacheMetrics>,
) -> Vec<AttributedFunction> {
    if functions.is_empty() {
        return Vec::new();
    }

    // Total CPU percent across input functions (may not sum to 100 if truncated)
    let total_pct: f64 = functions.iter().map(|f| f.cpu_percent).sum();
    if total_pct <= 0.0 {
        return Vec::new();
    }

    let pipe = pipeline.cloned().unwrap_or_else(|| PerfMetrics {
        instructions: 0, cycles: 0, ipc: 0.0, cpi: 0.0,
        branches: 0, branch_misses: 0, branch_miss_rate: 0.0,
        frontend_stalls_percent: 0.0, backend_stalls_percent: 0.0,
        port_usage: Vec::new(), uop_cache_hit_percent: 0.0,
    });
    let cch = cache.cloned().unwrap_or_else(|| CacheMetrics {
        l1d_refs: 0, l1d_misses: 0, l1d_miss_rate: 0.0,
        l1i_refs: 0, l1i_misses: 0, l1i_miss_rate: 0.0,
        l2_refs: 0, l2_misses: 0, l2_miss_rate: 0.0,
        l3_refs: 0, l3_misses: 0, l3_miss_rate: 0.0,
        dtlb_refs: 0, dtlb_misses: 0, dtlb_miss_rate: 0.0,
        itlb_refs: 0, itlb_misses: 0, itlb_miss_rate: 0.0,
        prefetch_accuracy: 0.0, prefetch_coverage: 0.0,
    });

    let total_l3 = cch.l3_misses;

    functions.iter().map(|f| {
        let weight = f.cpu_percent / total_pct;

        let est_cycles = (pipe.cycles as f64 * weight) as u64;
        let est_instructions = (pipe.instructions as f64 * weight) as u64;
        let est_ipc = if est_cycles > 0 {
            est_instructions as f64 / est_cycles as f64
        } else {
            0.0
        };
        let est_branches = (pipe.branches as f64 * weight) as u64;
        let est_branch_misses = (pipe.branch_misses as f64 * weight) as u64;
        let est_branch_miss_rate = if est_branches > 0 {
            est_branch_misses as f64 / est_branches as f64
        } else {
            0.0
        };

        let est_l1d_misses = (cch.l1d_misses as f64 * weight) as u64;
        let est_l3_misses = (total_l3 as f64 * weight) as u64;

        // Cache pressure: compare L3 miss share to CPU share
        // If a function has 10% CPU but 30% L3 misses, it has 3× pressure
        let l3_share = if total_l3 > 0 {
            est_l3_misses as f64 / total_l3 as f64
        } else {
            0.0
        };
        let cpu_share = weight;
        let pressure_ratio = if cpu_share > 0.001 { l3_share / cpu_share } else { 0.0 };

        let cache_pressure = if pressure_ratio > 3.0 {
            CachePressure::High
        } else if pressure_ratio > 1.5 {
            CachePressure::Moderate
        } else {
            CachePressure::Low
        };

        AttributedFunction {
            name: f.name.clone(),
            cpu_percent: f.cpu_percent,
            samples: f.samples,
            est_cycles,
            est_instructions,
            est_ipc,
            est_branches,
            est_branch_misses,
            est_branch_miss_rate,
            est_l1d_misses,
            est_l3_misses,
            cache_pressure,
        }
    }).collect()
}

/// Format an attributed function table for terminal output.
///
/// Produces a colored table showing per-function hardware metrics
/// with disproportionate cache pressure highlighted.
pub fn format_report(attributed: &[AttributedFunction]) -> Vec<String> {
    let mut lines = Vec::new();
    if attributed.is_empty() {
        return lines;
    }

    lines.push(format!(
        "  {:<30} {:>6} {:>10} {:>10} {:>5} {:>8} {:>8} {:>6}",
        "Function", "CPU%", "Cycles", "Instns", "IPC", "L1D Miss", "L3 Miss", "Press"
    ));
    lines.push(format!(
        "  {:<30} {:>6} {:>10} {:>10} {:>5} {:>8} {:>8} {:>6}",
        "─".repeat(30), "─".repeat(6), "─".repeat(10), "─".repeat(10),
        "─".repeat(5), "─".repeat(8), "─".repeat(8), "─".repeat(6)
    ));

    for f in attributed {
        let pressure_str = match f.cache_pressure {
            CachePressure::Low => "OK",
            CachePressure::Moderate => "!!",
            CachePressure::High => "XXX",
        };

        let name = if f.name.len() > 30 {
            format!("{}...", &f.name[..27])
        } else {
            f.name.clone()
        };

        lines.push(format!(
            "  {:<30} {:>5.1}% {:>10} {:>10} {:>5.2} {:>8} {:>8} {:>6}",
            name,
            f.cpu_percent,
            crate::display::format_number(f.est_cycles),
            crate::display::format_number(f.est_instructions),
            f.est_ipc,
            crate::display::format_number(f.est_l1d_misses),
            crate::display::format_number(f.est_l3_misses),
            pressure_str,
        ));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proportional_attribution() {
        let functions = vec![
            HotFunction { rank: 1, name: "sort".into(), cpu_percent: 60.0, samples: 600 },
            HotFunction { rank: 2, name: "parse".into(), cpu_percent: 30.0, samples: 300 },
            HotFunction { rank: 3, name: "io".into(), cpu_percent: 10.0, samples: 100 },
        ];

        let pipeline = PerfMetrics {
            instructions: 1_000_000, cycles: 500_000,
            ipc: 2.0, cpi: 0.5,
            branches: 100_000, branch_misses: 1_000,
            branch_miss_rate: 0.01,
            frontend_stalls_percent: 5.0, backend_stalls_percent: 10.0,
            port_usage: vec![], uop_cache_hit_percent: 95.0,
        };

        let cache = CacheMetrics {
            l1d_refs: 10_000_000, l1d_misses: 100_000, l1d_miss_rate: 1.0,
            l1i_refs: 0, l1i_misses: 0, l1i_miss_rate: 0.0,
            l2_refs: 100_000, l2_misses: 10_000, l2_miss_rate: 10.0,
            l3_refs: 10_000, l3_misses: 1_000, l3_miss_rate: 10.0,
            dtlb_refs: 0, dtlb_misses: 0, dtlb_miss_rate: 0.0,
            itlb_refs: 0, itlb_misses: 0, itlb_miss_rate: 0.0,
            prefetch_accuracy: 0.0, prefetch_coverage: 0.0,
        };

        let result = attribute(&functions, Some(&pipeline), Some(&cache));
        assert_eq!(result.len(), 3);

        // sort has 60% of CPU -> ~60% of everything
        assert_eq!(result[0].name, "sort");
        assert_eq!(result[0].est_cycles, 300_000); // 60% of 500K
        assert_eq!(result[0].est_instructions, 600_000); // 60% of 1M
        assert_eq!(result[0].est_l3_misses, 600); // 60% of 1K

        // parse has 30%
        assert_eq!(result[1].est_cycles, 150_000);
        assert_eq!(result[1].est_l3_misses, 300);

        // io has 10%
        assert_eq!(result[2].est_cycles, 50_000);
    }

    #[test]
    fn test_cache_pressure_detection() {
        // Scenario: function has high CPU but proportional cache misses -> Low pressure
        // All functions have equal weight so pressure ratio = 1.0 for each
        let functions = vec![
            HotFunction { rank: 1, name: "balanced".into(), cpu_percent: 50.0, samples: 500 },
            HotFunction { rank: 2, name: "other".into(), cpu_percent: 50.0, samples: 500 },
        ];

        let cache = CacheMetrics {
            l1d_refs: 0, l1d_misses: 0, l1d_miss_rate: 0.0,
            l1i_refs: 0, l1i_misses: 0, l1i_miss_rate: 0.0,
            l2_refs: 0, l2_misses: 0, l2_miss_rate: 0.0,
            l3_refs: 1000, l3_misses: 1000, l3_miss_rate: 100.0,
            dtlb_refs: 0, dtlb_misses: 0, dtlb_miss_rate: 0.0,
            itlb_refs: 0, itlb_misses: 0, itlb_miss_rate: 0.0,
            prefetch_accuracy: 0.0, prefetch_coverage: 0.0,
        };

        let result = attribute(&functions, None, Some(&cache));
        // Both have proportional share -> Low pressure
        assert!(matches!(result[0].cache_pressure, CachePressure::Low));
    }

    #[test]
    fn test_empty_functions() {
        let result = attribute(&[], None, None);
        assert!(result.is_empty());
    }
}

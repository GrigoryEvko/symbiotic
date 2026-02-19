//! Per-thread PMU attribution and load balance analysis.
//!
//! Uses `RegionRegistry::per_thread_trees()` to analyze work distribution
//! across threads: cycle counts, IPC per thread, load imbalance (Gini
//! coefficient), and parallelism efficiency.
//!
//! Feature-gated behind `profiling`.

#[cfg(feature = "profiling")]
use crate::regions::RegionNode;

/// Per-thread PMU attribution results.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ThreadAttribution {
    pub threads: Vec<ThreadProfile>,
    /// Gini coefficient of cycle distribution (0 = perfect balance, 1 = one thread does all work)
    pub load_imbalance: f64,
    /// actual_speedup / ideal_speedup (1.0 = perfect parallelism)
    pub parallelism_efficiency: f64,
}

/// Profile data for a single thread.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ThreadProfile {
    pub thread_id: u64,
    pub thread_name: String,
    pub total_cycles: u64,
    pub total_instructions: u64,
    pub ipc: f64,
    /// Percentage of total cycles this thread consumed
    pub work_share_percent: f64,
    /// Top regions by cycle count
    pub top_regions: Vec<(String, RegionSummary)>,
}

/// Minimal region summary for per-thread reporting.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RegionSummary {
    pub cycles: u64,
    pub instructions: u64,
    pub ipc: f64,
    pub call_count: u64,
}

impl ThreadAttribution {
    /// Analyze per-thread data from the region registry.
    #[cfg(feature = "profiling")]
    pub fn from_registry() -> Self {
        let registry = crate::regions::RegionRegistry::global();
        let trees = registry.per_thread_trees();
        Self::from_trees(&trees)
    }

    /// Analyze from pre-fetched per-thread trees.
    #[cfg(feature = "profiling")]
    pub fn from_trees(trees: &[(u64, RegionNode)]) -> Self {
        if trees.is_empty() {
            return Self {
                threads: Vec::new(),
                load_imbalance: 0.0,
                parallelism_efficiency: 0.0,
            };
        }

        let mut total_cycles_all = 0u64;
        let mut profiles = Vec::with_capacity(trees.len());

        for (tid, tree) in trees {
            let counters = &tree.counters;
            let total_cycles = counters.cycles;
            total_cycles_all += total_cycles;

            // Read thread name from /proc
            let thread_name = read_thread_name(*tid);

            // Collect top regions from direct children
            let mut top_regions: Vec<(String, RegionSummary)> = tree.children.iter()
                .map(|child| {
                    (child.name.clone(), RegionSummary {
                        cycles: child.counters.cycles,
                        instructions: child.counters.instructions,
                        ipc: child.counters.ipc(),
                        call_count: child.call_count,
                    })
                })
                .collect();
            top_regions.sort_by(|a, b| b.1.cycles.cmp(&a.1.cycles));
            top_regions.truncate(5);

            profiles.push(ThreadProfile {
                thread_id: *tid,
                thread_name,
                total_cycles,
                total_instructions: counters.instructions,
                ipc: counters.ipc(),
                work_share_percent: 0.0, // filled below
                top_regions,
            });
        }

        // Compute work share percentages
        if total_cycles_all > 0 {
            for profile in &mut profiles {
                profile.work_share_percent = profile.total_cycles as f64 / total_cycles_all as f64 * 100.0;
            }
        }

        // Sort by cycle count descending
        profiles.sort_by(|a, b| b.total_cycles.cmp(&a.total_cycles));

        // Compute Gini coefficient
        let load_imbalance = gini_coefficient(&profiles.iter().map(|p| p.total_cycles as f64).collect::<Vec<_>>());

        // Parallelism efficiency: how close are we to ideal speedup?
        // ideal = n threads, actual = total_cycles / max_cycles
        let n = profiles.len() as f64;
        let max_cycles = profiles.iter().map(|p| p.total_cycles).max().unwrap_or(1) as f64;
        let parallelism_efficiency = if max_cycles > 0.0 && n > 0.0 {
            (total_cycles_all as f64 / (max_cycles * n)).min(1.0)
        } else {
            0.0
        };

        Self {
            threads: profiles,
            load_imbalance,
            parallelism_efficiency,
        }
    }
}

/// Gini coefficient: measures inequality in a distribution.
///
/// 0.0 = all values equal (perfect balance)
/// 1.0 = one value has everything (maximum imbalance)
///
/// Uses the sorted-data formula: G = (2 * sum(i * xi)) / (n * sum(xi)) - (n+1)/n
#[cfg(any(feature = "profiling", test))]
fn gini_coefficient(values: &[f64]) -> f64 {
    let n = values.len();
    if n < 2 { return 0.0; }

    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let sum: f64 = sorted.iter().sum();
    if sum <= 0.0 { return 0.0; }

    let weighted_sum: f64 = sorted.iter().enumerate()
        .map(|(i, &x)| (i as f64 + 1.0) * x)
        .sum();

    let gini = (2.0 * weighted_sum) / (n as f64 * sum) - (n as f64 + 1.0) / n as f64;
    gini.clamp(0.0, 1.0)
}

/// Read thread name from /proc/self/task/{tid}/comm.
#[cfg(feature = "profiling")]
fn read_thread_name(tid: u64) -> String {
    std::fs::read_to_string(format!("/proc/self/task/{}/comm", tid))
        .unwrap_or_else(|_| format!("thread-{}", tid))
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gini_equal() {
        let values = vec![100.0, 100.0, 100.0, 100.0];
        let g = gini_coefficient(&values);
        assert!(g < 0.01, "Equal values should give Gini ≈ 0, got {}", g);
    }

    #[test]
    fn test_gini_unequal() {
        let values = vec![0.0, 0.0, 0.0, 1000.0];
        let g = gini_coefficient(&values);
        assert!(g > 0.7, "One-thread-dominates should give Gini > 0.7, got {}", g);
    }

    #[test]
    fn test_gini_single() {
        let values = vec![42.0];
        assert_eq!(gini_coefficient(&values), 0.0);
    }
}

//! Differential profiling: compare two profiling runs to identify regressions.
//!
//! `DiffEngine::compare()` walks both `RegionNode` trees in lockstep by name,
//! computing percentage changes in cycles, IPC, cache misses, etc. Nodes present
//! in only one tree are flagged as `New` or `Removed`.
//!
//! For multi-run comparison with statistical confidence, see `statistics.rs`.

pub mod statistics;

use std::path::Path;
use crate::export::json::ExportDocument;
use colored::Colorize;

#[cfg(feature = "profiling")]
use crate::regions::{RegionCounters, RegionNode};

/// Full differential report comparing two profiling runs.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DiffReport {
    pub baseline_label: String,
    pub current_label: String,
    pub region_diffs: Vec<RegionDiff>,
    /// Regions with >5% cycle increase (regression)
    pub regressions: Vec<RegionDiff>,
    /// Regions with >5% cycle decrease (improvement)
    pub improvements: Vec<RegionDiff>,
}

/// Diff result for a single region.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RegionDiff {
    pub name: String,
    pub path: Vec<String>,
    #[cfg(feature = "profiling")]
    pub baseline: RegionCounters,
    #[cfg(feature = "profiling")]
    pub current: RegionCounters,
    /// Percentage change in cycles (positive = regression)
    pub pct_change_cycles: f64,
    /// Absolute change in IPC
    pub delta_ipc: f64,
    pub verdict: DiffVerdict,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub enum DiffVerdict {
    Improved,
    Regressed,
    Unchanged,
    New,
    Removed,
}

/// Comparison engine.
pub struct DiffEngine;

impl DiffEngine {
    /// Compare two export documents.
    #[cfg(feature = "profiling")]
    pub fn compare(baseline: &ExportDocument, current: &ExportDocument) -> DiffReport {
        let baseline_tree = baseline.regions.as_ref();
        let current_tree = current.regions.as_ref();

        let mut diffs = Vec::new();

        match (baseline_tree, current_tree) {
            (Some(base), Some(curr)) => {
                Self::diff_trees(base, curr, &mut Vec::new(), &mut diffs);
            }
            (Some(base), None) => {
                Self::collect_removed(base, &mut Vec::new(), &mut diffs);
            }
            (None, Some(curr)) => {
                Self::collect_new(curr, &mut Vec::new(), &mut diffs);
            }
            (None, None) => {}
        }

        let regressions: Vec<_> = diffs.iter()
            .filter(|d| d.verdict == DiffVerdict::Regressed)
            .cloned()
            .collect();
        let improvements: Vec<_> = diffs.iter()
            .filter(|d| d.verdict == DiffVerdict::Improved)
            .cloned()
            .collect();

        DiffReport {
            baseline_label: baseline.tool.clone(),
            current_label: current.tool.clone(),
            region_diffs: diffs,
            regressions,
            improvements,
        }
    }

    /// Compare two JSON export files.
    pub fn compare_files(baseline_path: &Path, current_path: &Path) -> Result<DiffReport, String> {
        let baseline = ExportDocument::read_json(baseline_path)?;
        let current = ExportDocument::read_json(current_path)?;

        #[cfg(feature = "profiling")]
        return Ok(Self::compare(&baseline, &current));

        #[cfg(not(feature = "profiling"))]
        {
            let _ = (baseline, current);
            Err("Enable 'profiling' feature for differential analysis".to_string())
        }
    }

    /// Recursively diff two trees by matching children by name.
    #[cfg(feature = "profiling")]
    fn diff_trees(base: &RegionNode, curr: &RegionNode, path: &mut Vec<String>, out: &mut Vec<RegionDiff>) {
        // Diff children by name
        for base_child in &base.children {
            let matching_curr = curr.children.iter().find(|c| c.name == base_child.name);

            match matching_curr {
                Some(curr_child) => {
                    path.push(curr_child.name.clone());
                    let diff = Self::compute_diff(&curr_child.name, path, &base_child.counters, &curr_child.counters);
                    out.push(diff);
                    Self::diff_trees(base_child, curr_child, path, out);
                    path.pop();
                }
                None => {
                    path.push(base_child.name.clone());
                    out.push(RegionDiff {
                        name: base_child.name.clone(),
                        path: path.clone(),
                        baseline: base_child.counters.clone(),
                        current: RegionCounters::default(),
                        pct_change_cycles: -100.0,
                        delta_ipc: 0.0,
                        verdict: DiffVerdict::Removed,
                    });
                    path.pop();
                }
            }
        }

        // Check for new regions in current that aren't in baseline
        for curr_child in &curr.children {
            if !base.children.iter().any(|b| b.name == curr_child.name) {
                path.push(curr_child.name.clone());
                out.push(RegionDiff {
                    name: curr_child.name.clone(),
                    path: path.clone(),
                    baseline: RegionCounters::default(),
                    current: curr_child.counters.clone(),
                    pct_change_cycles: 100.0,
                    delta_ipc: 0.0,
                    verdict: DiffVerdict::New,
                });
                path.pop();
            }
        }
    }

    #[cfg(feature = "profiling")]
    fn compute_diff(name: &str, path: &[String], base: &RegionCounters, curr: &RegionCounters) -> RegionDiff {
        let pct_change = if base.cycles > 0 {
            ((curr.cycles as f64 - base.cycles as f64) / base.cycles as f64) * 100.0
        } else if curr.cycles > 0 {
            100.0
        } else {
            0.0
        };

        let delta_ipc = curr.ipc() - base.ipc();

        let verdict = if pct_change > 5.0 {
            DiffVerdict::Regressed
        } else if pct_change < -5.0 {
            DiffVerdict::Improved
        } else {
            DiffVerdict::Unchanged
        };

        RegionDiff {
            name: name.to_string(),
            path: path.to_vec(),
            baseline: base.clone(),
            current: curr.clone(),
            pct_change_cycles: pct_change,
            delta_ipc,
            verdict,
        }
    }

    #[cfg(feature = "profiling")]
    fn collect_removed(node: &RegionNode, path: &mut Vec<String>, out: &mut Vec<RegionDiff>) {
        for child in &node.children {
            path.push(child.name.clone());
            out.push(RegionDiff {
                name: child.name.clone(),
                path: path.clone(),
                baseline: child.counters.clone(),
                current: RegionCounters::default(),
                pct_change_cycles: -100.0,
                delta_ipc: 0.0,
                verdict: DiffVerdict::Removed,
            });
            Self::collect_removed(child, path, out);
            path.pop();
        }
    }

    #[cfg(feature = "profiling")]
    fn collect_new(node: &RegionNode, path: &mut Vec<String>, out: &mut Vec<RegionDiff>) {
        for child in &node.children {
            path.push(child.name.clone());
            out.push(RegionDiff {
                name: child.name.clone(),
                path: path.clone(),
                baseline: RegionCounters::default(),
                current: child.counters.clone(),
                pct_change_cycles: 100.0,
                delta_ipc: 0.0,
                verdict: DiffVerdict::New,
            });
            Self::collect_new(child, path, out);
            path.pop();
        }
    }
}

impl DiffReport {
    /// Print a color-coded terminal summary.
    pub fn print_terminal(&self) {
        println!("\n{}", "╔══════════════════════════════════════════════════════════════════╗".bright_cyan());
        println!("{} {} {}",
            "║".bright_cyan(),
            "Differential Profiling Report".bright_white().bold(),
            "║".bright_cyan()
        );
        println!("{}", "╚══════════════════════════════════════════════════════════════════╝".bright_cyan());

        if !self.regressions.is_empty() {
            println!("\n{} ({}):", "REGRESSIONS".bright_red().bold(), self.regressions.len());
            for diff in &self.regressions {
                println!("  {} {:>+6.1}%  {}  (IPC {:>+.2})",
                    "▲".bright_red(),
                    diff.pct_change_cycles,
                    diff.name.bright_white(),
                    diff.delta_ipc,
                );
            }
        }

        if !self.improvements.is_empty() {
            println!("\n{} ({}):", "IMPROVEMENTS".bright_green().bold(), self.improvements.len());
            for diff in &self.improvements {
                println!("  {} {:>+6.1}%  {}  (IPC {:>+.2})",
                    "▼".bright_green(),
                    diff.pct_change_cycles,
                    diff.name.bright_white(),
                    diff.delta_ipc,
                );
            }
        }

        let unchanged = self.region_diffs.iter()
            .filter(|d| d.verdict == DiffVerdict::Unchanged)
            .count();
        if unchanged > 0 {
            println!("\n  {} {} regions unchanged (within ±5%)", "─".bright_white(), unchanged);
        }
    }
}

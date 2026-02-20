//! `.symbiot` trace file format — self-contained per-line profiling data.
//!
//! The `.symbiot` JSON file is the bridge between profiling and viewing.
//! Like NCU's `.ncu-rep`, it contains all data needed for offline analysis:
//! per-file, per-function, per-line hardware event sample counts.
//!
//! The file is self-contained: source locations are resolved at profile time,
//! so the trace doesn't depend on debug info being present when viewed later.

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// Top-level `.symbiot` document.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymbiotTrace {
    /// Schema version (currently 1).
    pub version: u32,
    /// Tool identifier.
    pub tool: String,
    /// When the profile was captured (ISO 8601).
    pub timestamp: String,
    /// Benchmark/workload name.
    pub name: String,
    /// Wall-clock profiling duration in seconds.
    pub duration_secs: f64,
    /// System info for context.
    pub system: SystemInfo,
    /// Sample periods used (needed to interpret counts as event frequencies).
    pub sample_config: SamplePeriods,
    /// Total samples captured across all events.
    pub total_samples: EventCounts,
    /// Samples that could not be resolved to source (no DWARF info).
    pub unresolved_samples: u64,
    /// Per-file profiling data.
    pub files: Vec<FileTrace>,
    /// Top hottest lines across all files, pre-sorted by cycle count.
    pub hottest_lines: Vec<HotLine>,
}

/// System identification for context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemInfo {
    pub cpu_model: String,
    pub cores: usize,
    pub kernel: String,
}

/// Sample periods per event (the denominator for computing event rates).
///
/// To convert sample counts to estimated event counts: `events = samples * period`.
/// Period=1 means every single event was captured (no sampling).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamplePeriods {
    pub cycles: u64,
    pub l1d_miss: u64,
    pub llc_miss: u64,
    pub branch_miss: u64,
    pub dtlb_miss: u64,
    #[serde(default)]
    pub ibs_op: u64,
    #[serde(default)]
    pub ibs_fetch: u64,
    #[serde(default = "default_period_one")]
    pub page_fault_maj: u64,
    #[serde(default = "default_period_one")]
    pub cpu_migration: u64,
    #[serde(default = "default_period_one")]
    pub alignment_fault: u64,
}

fn default_period_one() -> u64 { 1 }

/// Sample counts for all hardware/software events.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EventCounts {
    pub cycles: u64,
    pub l1d_misses: u64,
    pub llc_misses: u64,
    pub branch_misses: u64,
    pub dtlb_misses: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ibs_op: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ibs_fetch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub page_fault_maj: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cpu_migration: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub alignment_fault: u64,
}

fn is_zero_u64(v: &u64) -> bool { *v == 0 }

impl EventCounts {
    /// Sum of all 10 event fields. Uses saturating arithmetic to avoid overflow.
    pub fn total(&self) -> u64 {
        self.cycles
            .saturating_add(self.l1d_misses)
            .saturating_add(self.llc_misses)
            .saturating_add(self.branch_misses)
            .saturating_add(self.dtlb_misses)
            .saturating_add(self.ibs_op)
            .saturating_add(self.ibs_fetch)
            .saturating_add(self.page_fault_maj)
            .saturating_add(self.cpu_migration)
            .saturating_add(self.alignment_fault)
    }

    pub fn is_zero(&self) -> bool {
        self.cycles == 0
            && self.l1d_misses == 0
            && self.llc_misses == 0
            && self.branch_misses == 0
            && self.dtlb_misses == 0
            && self.ibs_op == 0
            && self.ibs_fetch == 0
            && self.page_fault_maj == 0
            && self.cpu_migration == 0
            && self.alignment_fault == 0
    }

    /// Add all fields from `other` into `self` using saturating arithmetic.
    pub fn accumulate(&mut self, other: &EventCounts) {
        self.cycles = self.cycles.saturating_add(other.cycles);
        self.l1d_misses = self.l1d_misses.saturating_add(other.l1d_misses);
        self.llc_misses = self.llc_misses.saturating_add(other.llc_misses);
        self.branch_misses = self.branch_misses.saturating_add(other.branch_misses);
        self.dtlb_misses = self.dtlb_misses.saturating_add(other.dtlb_misses);
        self.ibs_op = self.ibs_op.saturating_add(other.ibs_op);
        self.ibs_fetch = self.ibs_fetch.saturating_add(other.ibs_fetch);
        self.page_fault_maj = self.page_fault_maj.saturating_add(other.page_fault_maj);
        self.cpu_migration = self.cpu_migration.saturating_add(other.cpu_migration);
        self.alignment_fault = self.alignment_fault.saturating_add(other.alignment_fault);
    }
}

/// Per-file profiling data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileTrace {
    /// Absolute source file path.
    pub path: String,
    /// Total metrics across all lines in this file.
    pub totals: EventCounts,
    /// Function summaries in this file, sorted by cycles descending.
    pub functions: Vec<FunctionSummary>,
    /// Sparse per-line metrics (only lines with samples).
    pub lines: BTreeMap<u32, EventCounts>,
}

/// Per-function summary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionSummary {
    pub name: String,
    pub start_line: u32,
    pub metrics: EventCounts,
}

/// A hot source line with full context (for the top-N list).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HotLine {
    pub file: String,
    pub line: u32,
    pub function: String,
    pub metrics: EventCounts,
    /// Percentage of total cycle samples on this line.
    pub cycle_pct: f64,
}

/// zstd magic bytes: `0x28 0xB5 0x2F 0xFD`.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Default zstd compression level for `.symbiot` files.
const ZSTD_LEVEL: i32 = 5;

impl SymbiotTrace {
    /// Write the trace as zstd-compressed JSON (level 5).
    ///
    /// Typical compression: 10-15x on JSON profiling data.
    /// 74KB JSON → ~5-7KB compressed. Sub-millisecond at level 5.
    pub fn write_to(&self, path: &Path) -> io::Result<()> {
        let json = serde_json::to_vec(self).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("JSON serialize: {}", e))
        })?;
        let compressed = zstd::encode_all(json.as_slice(), ZSTD_LEVEL).map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("zstd compress: {}", e))
        })?;
        std::fs::write(path, &compressed)
    }

    /// Write the trace as uncompressed pretty-printed JSON.
    pub fn write_to_json(&self, path: &Path) -> io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("JSON serialize: {}", e))
        })?;
        std::fs::write(path, json.as_bytes())
    }

    /// Read a `.symbiot` trace file (auto-detects zstd or plain JSON).
    ///
    /// Returns a clear error for empty files, truncated zstd streams,
    /// and malformed JSON.
    pub fn read_from(path: &Path) -> io::Result<Self> {
        let data = std::fs::read(path)?;
        if data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: file is empty", path.display()),
            ));
        }
        let json_bytes = if data.len() >= 4 && data[..4] == ZSTD_MAGIC {
            zstd::decode_all(data.as_slice()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: zstd decompress failed ({} bytes): {}", path.display(), data.len(), e),
                )
            })?
        } else {
            data
        };
        serde_json::from_slice(&json_bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: JSON parse failed: {}", path.display(), e),
            )
        })
    }
}

/// Build a SymbiotTrace from raw aggregated data.
///
/// Aggregation strategy:
/// 1. Single pass over `ip_functions` to build per-file line-to-function and
///    function-to-start-line maps.
/// 2. For each file, accumulate line metrics into function summaries.
/// 3. Build the global hottest-lines list from per-file data.
///
/// Determinism: when multiple IPs map to the same source line with different
/// function names, the lexicographically smallest function name wins. This
/// guarantees identical output regardless of HashMap iteration order.
pub(crate) fn build_trace(
    name: &str,
    duration_secs: f64,
    sample_config: SamplePeriods,
    // file_path -> (line -> EventCounts)
    per_line: HashMap<String, BTreeMap<u32, EventCounts>>,
    // ip -> (function_name, file, line)
    ip_functions: &HashMap<u64, (String, Option<String>, Option<u32>)>,
    unresolved: u64,
) -> SymbiotTrace {
    // -- Step 1: Build per-file lookup tables (single pass over ip_functions) --
    //
    // line_to_func: file -> (line -> function_name)
    //   Tie-break: lexicographically smallest name for deterministic output.
    //
    // func_start: file -> (function_name -> min_start_line)
    let mut line_to_func: HashMap<String, HashMap<u32, String>> = HashMap::new();
    let mut func_start: HashMap<String, HashMap<String, u32>> = HashMap::new();

    for (_ip, (func_name, file_opt, line_opt)) in ip_functions {
        if let (Some(file), Some(line)) = (file_opt, line_opt) {
            // line -> function: keep lexicographically smallest function name
            line_to_func
                .entry(file.clone())
                .or_default()
                .entry(*line)
                .and_modify(|existing| {
                    if *func_name < *existing {
                        *existing = func_name.clone();
                    }
                })
                .or_insert_with(|| func_name.clone());

            // function -> min start line
            func_start
                .entry(file.clone())
                .or_default()
                .entry(func_name.clone())
                .and_modify(|min_line| *min_line = (*min_line).min(*line))
                .or_insert(*line);
        }
    }

    // -- Step 2: Build file traces with function summaries --
    let mut total_samples = EventCounts::default();
    let mut files: Vec<FileTrace> = Vec::new();

    for (path, lines) in &per_line {
        let mut file_totals = EventCounts::default();
        for counts in lines.values() {
            file_totals.accumulate(counts);
        }
        total_samples.accumulate(&file_totals);

        // Build function summaries for this file
        let l2f = line_to_func.get(path);
        let fs = func_start.get(path);

        let mut func_metrics: HashMap<&str, (u32, EventCounts)> = HashMap::new();

        // Initialize all known functions (even those with no per_line data yet)
        if let Some(fs_map) = fs {
            for (fname, &start) in fs_map {
                func_metrics
                    .entry(fname.as_str())
                    .or_insert((start, EventCounts::default()));
            }
        }

        // Accumulate each line's metrics into its assigned function
        if let Some(l2f_map) = l2f {
            for (&line_no, counts) in lines {
                if let Some(func_name) = l2f_map.get(&line_no) {
                    let entry = func_metrics
                        .entry(func_name.as_str())
                        .or_insert((line_no, EventCounts::default()));
                    entry.0 = entry.0.min(line_no);
                    entry.1.accumulate(counts);
                }
            }
        }

        let mut functions: Vec<FunctionSummary> = func_metrics
            .into_iter()
            .filter(|(_, (_, m))| !m.is_zero())
            .map(|(name, (start_line, metrics))| FunctionSummary {
                name: name.to_string(),
                start_line,
                metrics,
            })
            .collect();
        functions.sort_by(|a, b| b.metrics.cycles.cmp(&a.metrics.cycles));

        files.push(FileTrace {
            path: path.clone(),
            totals: file_totals,
            functions,
            lines: lines.clone(),
        });
    }

    // Sort files by total cycles descending
    files.sort_by(|a, b| b.totals.cycles.cmp(&a.totals.cycles));

    // -- Step 3: Build hottest lines list (top 50) --
    let total_cy = total_samples.cycles.max(1) as f64;
    let mut all_hot: Vec<HotLine> = Vec::new();

    for ft in &files {
        let l2f = line_to_func.get(&ft.path);

        for (&line_no, counts) in &ft.lines {
            if counts.cycles > 0 {
                let func_name = l2f
                    .and_then(|m| m.get(&line_no))
                    .cloned()
                    .unwrap_or_else(|| "??".to_string());

                all_hot.push(HotLine {
                    file: ft.path.clone(),
                    line: line_no,
                    function: func_name,
                    metrics: counts.clone(),
                    cycle_pct: counts.cycles as f64 / total_cy * 100.0,
                });
            }
        }
    }
    all_hot.sort_by(|a, b| b.metrics.cycles.cmp(&a.metrics.cycles));
    all_hot.truncate(50);

    let system = read_system_info();

    SymbiotTrace {
        version: 1,
        tool: "symbiot".to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        name: name.to_string(),
        duration_secs,
        system,
        sample_config,
        total_samples,
        unresolved_samples: unresolved,
        files,
        hottest_lines: all_hot,
    }
}

fn read_system_info() -> SystemInfo {
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split(':').nth(1))
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());

    let kernel = std::fs::read_to_string("/proc/version")
        .ok()
        .and_then(|s| s.split_whitespace().nth(2).map(String::from))
        .unwrap_or_else(|| "unknown".to_string());

    SystemInfo {
        cpu_model,
        cores: num_cpus::get(),
        kernel,
    }
}

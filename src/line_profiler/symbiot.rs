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
}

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
    pub fn total(&self) -> u64 {
        self.cycles + self.l1d_misses + self.llc_misses
            + self.branch_misses + self.dtlb_misses
            + self.ibs_op + self.ibs_fetch
            + self.page_fault_maj + self.cpu_migration + self.alignment_fault
    }

    pub fn is_zero(&self) -> bool {
        self.total() == 0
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
    pub fn read_from(path: &Path) -> io::Result<Self> {
        let data = std::fs::read(path)?;
        let json_bytes = if data.len() >= 4 && data[..4] == ZSTD_MAGIC {
            zstd::decode_all(data.as_slice()).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("zstd decompress: {}", e))
            })?
        } else {
            data
        };
        serde_json::from_slice(&json_bytes).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("JSON parse: {}", e))
        })
    }
}

/// Build a SymbiotTrace from raw aggregated data.
pub(crate) fn build_trace(
    name: &str,
    duration_secs: f64,
    sample_config: SamplePeriods,
    // file_path → (line → EventCounts)
    per_line: HashMap<String, BTreeMap<u32, EventCounts>>,
    // ip → (function_name, file, line)
    ip_functions: &HashMap<u64, (String, Option<String>, Option<u32>)>,
    unresolved: u64,
) -> SymbiotTrace {
    // Aggregate per-function from ip_functions
    // key: (file, function_name) → (min_line, EventCounts)
    let mut func_agg: HashMap<(String, String), (u32, EventCounts)> = HashMap::new();

    // Build file traces
    let mut total_samples = EventCounts::default();
    let mut files: Vec<FileTrace> = Vec::new();

    for (path, lines) in &per_line {
        let mut file_totals = EventCounts::default();
        for counts in lines.values() {
            file_totals.cycles += counts.cycles;
            file_totals.l1d_misses += counts.l1d_misses;
            file_totals.llc_misses += counts.llc_misses;
            file_totals.branch_misses += counts.branch_misses;
            file_totals.dtlb_misses += counts.dtlb_misses;
        }
        total_samples.cycles += file_totals.cycles;
        total_samples.l1d_misses += file_totals.l1d_misses;
        total_samples.llc_misses += file_totals.llc_misses;
        total_samples.branch_misses += file_totals.branch_misses;
        total_samples.dtlb_misses += file_totals.dtlb_misses;

        files.push(FileTrace {
            path: path.clone(),
            totals: file_totals,
            functions: Vec::new(), // filled below
            lines: lines.clone(),
        });
    }

    // Sort files by total cycles descending
    files.sort_by(|a, b| b.totals.cycles.cmp(&a.totals.cycles));

    // Build function summaries from ip_functions
    for (_ip, (func_name, file, line)) in ip_functions {
        if let (Some(file), Some(line)) = (file, line) {
            let key = (file.clone(), func_name.clone());
            let entry = func_agg.entry(key).or_insert((*line, EventCounts::default()));
            entry.0 = entry.0.min(*line);
            // We'll sum from per-line data below
        }
    }

    // Sum function metrics from per-line data
    for ft in &mut files {
        let mut file_funcs: HashMap<String, (u32, EventCounts)> = HashMap::new();

        // Gather function names that appear in this file
        for ((_f, func_name), (min_line, _)) in &func_agg {
            if *_f == ft.path {
                file_funcs
                    .entry(func_name.clone())
                    .or_insert((*min_line, EventCounts::default()));
            }
        }

        // Assign each line's metrics to its function (by matching ip_functions)
        // Simpler approach: sum all lines into the file's function list
        // For now, aggregate all lines per function name from ip_functions
        for (ip, (func_name, file, line)) in ip_functions {
            if file.as_deref() != Some(&ft.path) {
                continue;
            }
            if let Some(line) = line {
                if let Some(line_counts) = ft.lines.get(line) {
                    let entry = file_funcs
                        .entry(func_name.clone())
                        .or_insert((*line, EventCounts::default()));
                    // Only add once per line (avoid double-counting from multiple IPs on same line)
                    // This is approximate — good enough for function summaries
                    let _ = ip; // IP used only for function→file mapping
                    entry.1.cycles = entry.1.cycles.max(line_counts.cycles);
                    entry.1.l1d_misses = entry.1.l1d_misses.max(line_counts.l1d_misses);
                }
            }
        }

        // Actually, let's just sum line metrics per function properly
        // Reset and re-aggregate
        for v in file_funcs.values_mut() {
            v.1 = EventCounts::default();
        }

        // Map line → function name (best effort from ip_functions)
        let mut line_to_func: HashMap<u32, String> = HashMap::new();
        for (_, (func_name, file, line)) in ip_functions {
            if file.as_deref() == Some(&ft.path) {
                if let Some(line) = line {
                    line_to_func.entry(*line).or_insert_with(|| func_name.clone());
                }
            }
        }

        for (&line_no, counts) in &ft.lines {
            if let Some(func_name) = line_to_func.get(&line_no) {
                if let Some(entry) = file_funcs.get_mut(func_name) {
                    entry.1.cycles += counts.cycles;
                    entry.1.l1d_misses += counts.l1d_misses;
                    entry.1.llc_misses += counts.llc_misses;
                    entry.1.branch_misses += counts.branch_misses;
                    entry.1.dtlb_misses += counts.dtlb_misses;
                }
            }
        }

        ft.functions = file_funcs
            .into_iter()
            .map(|(name, (start_line, metrics))| FunctionSummary {
                name,
                start_line,
                metrics,
            })
            .collect();
        ft.functions
            .sort_by(|a, b| b.metrics.cycles.cmp(&a.metrics.cycles));
    }

    // Build hottest lines list (top 50)
    let total_cy = total_samples.cycles.max(1) as f64;
    let mut all_hot: Vec<HotLine> = Vec::new();

    for ft in &files {
        // Build line→function map for this file
        let mut line_to_func: HashMap<u32, String> = HashMap::new();
        for (_, (func_name, file, line)) in ip_functions {
            if file.as_deref() == Some(&ft.path) {
                if let Some(line) = line {
                    line_to_func.entry(*line).or_insert_with(|| func_name.clone());
                }
            }
        }

        for (&line_no, counts) in &ft.lines {
            if counts.cycles > 0 {
                all_hot.push(HotLine {
                    file: ft.path.clone(),
                    line: line_no,
                    function: line_to_func
                        .get(&line_no)
                        .cloned()
                        .unwrap_or_else(|| "??".to_string()),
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

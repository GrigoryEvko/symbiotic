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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> SamplePeriods {
        SamplePeriods {
            cycles: 50_000,
            l1d_miss: 100,
            llc_miss: 1,
            branch_miss: 1,
            dtlb_miss: 1,
            ibs_op: 100_000,
            ibs_fetch: 100_000,
            page_fault_maj: 1,
            cpu_migration: 1,
            alignment_fault: 1,
        }
    }

    fn counts(cy: u64, l1d: u64, llc: u64, br: u64, dtlb: u64) -> EventCounts {
        EventCounts {
            cycles: cy,
            l1d_misses: l1d,
            llc_misses: llc,
            branch_misses: br,
            dtlb_misses: dtlb,
            ..Default::default()
        }
    }

    // ── EventCounts tests ──────────────────────────────────────

    #[test]
    fn event_counts_default_is_zero() {
        let ec = EventCounts::default();
        assert!(ec.is_zero());
        assert_eq!(ec.total(), 0);
    }

    #[test]
    fn event_counts_total_sums_all_10_fields() {
        let ec = EventCounts {
            cycles: 1,
            l1d_misses: 2,
            llc_misses: 3,
            branch_misses: 4,
            dtlb_misses: 5,
            ibs_op: 6,
            ibs_fetch: 7,
            page_fault_maj: 8,
            cpu_migration: 9,
            alignment_fault: 10,
        };
        assert_eq!(ec.total(), 55);
        assert!(!ec.is_zero());
    }

    #[test]
    fn event_counts_accumulate_adds_all_fields() {
        let mut a = counts(10, 20, 30, 40, 50);
        a.ibs_op = 1;
        a.page_fault_maj = 2;

        let mut b = counts(5, 10, 15, 20, 25);
        b.ibs_op = 3;
        b.ibs_fetch = 7;
        b.cpu_migration = 4;
        b.alignment_fault = 6;

        a.accumulate(&b);
        assert_eq!(a.cycles, 15);
        assert_eq!(a.l1d_misses, 30);
        assert_eq!(a.llc_misses, 45);
        assert_eq!(a.branch_misses, 60);
        assert_eq!(a.dtlb_misses, 75);
        assert_eq!(a.ibs_op, 4);
        assert_eq!(a.ibs_fetch, 7);
        assert_eq!(a.page_fault_maj, 2);
        assert_eq!(a.cpu_migration, 4);
        assert_eq!(a.alignment_fault, 6);
    }

    #[test]
    fn event_counts_saturating_arithmetic() {
        let mut a = EventCounts { cycles: u64::MAX, ..Default::default() };
        let b = EventCounts { cycles: 1, ..Default::default() };
        a.accumulate(&b);
        assert_eq!(a.cycles, u64::MAX, "saturating_add should cap at MAX");

        // total() should also saturate
        let big = EventCounts {
            cycles: u64::MAX,
            l1d_misses: 1,
            ..Default::default()
        };
        assert_eq!(big.total(), u64::MAX);
    }

    #[test]
    fn is_zero_checks_all_fields() {
        // Only one non-zero field should make is_zero return false
        let mut ec = EventCounts::default();
        assert!(ec.is_zero());

        ec.alignment_fault = 1;
        assert!(!ec.is_zero());

        ec.alignment_fault = 0;
        ec.cpu_migration = 1;
        assert!(!ec.is_zero());
    }

    // ── Serde round-trip tests ─────────────────────────────────

    #[test]
    fn serde_skip_zero_fields() {
        let ec = counts(100, 50, 0, 0, 0);
        let json = serde_json::to_string(&ec).unwrap();
        // Zero optional fields should be skipped
        assert!(!json.contains("ibs_op"), "zero ibs_op should be skipped");
        assert!(!json.contains("page_fault_maj"), "zero page_fault_maj should be skipped");
        assert!(json.contains("cycles"), "non-zero cycles must be present");
    }

    #[test]
    fn serde_round_trip_event_counts() {
        let original = EventCounts {
            cycles: 100,
            l1d_misses: 50,
            llc_misses: 25,
            branch_misses: 12,
            dtlb_misses: 6,
            ibs_op: 0, // will be skipped
            ibs_fetch: 3,
            page_fault_maj: 0, // will be skipped
            cpu_migration: 1,
            alignment_fault: 0, // will be skipped
        };
        let json = serde_json::to_string(&original).unwrap();
        let restored: EventCounts = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.cycles, original.cycles);
        assert_eq!(restored.ibs_op, 0); // default for skipped field
        assert_eq!(restored.ibs_fetch, original.ibs_fetch);
        assert_eq!(restored.cpu_migration, original.cpu_migration);
    }

    #[test]
    fn serde_deserialize_missing_optional_fields() {
        // Old format without IBS/page-fault fields
        let json = r#"{"cycles":100,"l1d_misses":50,"llc_misses":0,"branch_misses":0,"dtlb_misses":0}"#;
        let ec: EventCounts = serde_json::from_str(json).unwrap();
        assert_eq!(ec.cycles, 100);
        assert_eq!(ec.ibs_op, 0);
        assert_eq!(ec.page_fault_maj, 0);
    }

    // ── File I/O tests ─────────────────────────────────────────

    #[test]
    fn write_read_zstd_round_trip() {
        let trace = build_trace(
            "test-bench",
            1.5,
            sample_config(),
            HashMap::new(),
            &HashMap::new(),
            0,
        );

        let dir = std::env::temp_dir().join("symbiot_test_zstd");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.symbiot");

        trace.write_to(&path).unwrap();
        let loaded = SymbiotTrace::read_from(&path).unwrap();

        assert_eq!(loaded.version, 1);
        assert_eq!(loaded.name, "test-bench");
        assert_eq!(loaded.tool, "symbiot");
        assert!(loaded.files.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_read_json_round_trip() {
        let trace = build_trace(
            "json-test",
            2.0,
            sample_config(),
            HashMap::new(),
            &HashMap::new(),
            42,
        );

        let dir = std::env::temp_dir().join("symbiot_test_json");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.symbiot.json");

        trace.write_to_json(&path).unwrap();
        let loaded = SymbiotTrace::read_from(&path).unwrap();

        assert_eq!(loaded.name, "json-test");
        assert_eq!(loaded.unresolved_samples, 42);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_from_empty_file() {
        let dir = std::env::temp_dir().join("symbiot_test_empty");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("empty.symbiot");
        std::fs::write(&path, b"").unwrap();

        let err = SymbiotTrace::read_from(&path).unwrap_err();
        assert!(err.to_string().contains("empty"), "error should mention empty: {}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_from_corrupted_zstd() {
        let dir = std::env::temp_dir().join("symbiot_test_corrupt");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("corrupt.symbiot");
        // Write zstd magic followed by garbage
        let mut data = ZSTD_MAGIC.to_vec();
        data.extend_from_slice(b"not valid zstd data at all");
        std::fs::write(&path, &data).unwrap();

        let err = SymbiotTrace::read_from(&path).unwrap_err();
        assert!(err.to_string().contains("zstd"), "error should mention zstd: {}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_from_invalid_json() {
        let dir = std::env::temp_dir().join("symbiot_test_badjson");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("bad.symbiot");
        std::fs::write(&path, b"{not json}").unwrap();

        let err = SymbiotTrace::read_from(&path).unwrap_err();
        assert!(err.to_string().contains("JSON"), "error should mention JSON: {}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_from_nonexistent_file() {
        let path = std::path::PathBuf::from("/tmp/definitely_does_not_exist_12345.symbiot");
        let err = SymbiotTrace::read_from(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    // ── build_trace tests ──────────────────────────────────────

    #[test]
    fn build_trace_empty_inputs() {
        let trace = build_trace(
            "empty",
            0.0,
            sample_config(),
            HashMap::new(),
            &HashMap::new(),
            0,
        );
        assert_eq!(trace.version, 1);
        assert!(trace.files.is_empty());
        assert!(trace.hottest_lines.is_empty());
        assert!(trace.total_samples.is_zero());
    }

    #[test]
    fn build_trace_single_file_single_function() {
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(10, counts(100, 5, 2, 1, 0));
        lines.insert(11, counts(200, 10, 3, 0, 0));
        lines.insert(12, counts(50, 0, 0, 0, 0));
        per_line.insert("/src/main.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1000, ("main".to_string(), Some("/src/main.rs".to_string()), Some(10)));
        ip_funcs.insert(0x1004, ("main".to_string(), Some("/src/main.rs".to_string()), Some(11)));
        ip_funcs.insert(0x1008, ("main".to_string(), Some("/src/main.rs".to_string()), Some(12)));

        let trace = build_trace("test", 1.0, sample_config(), per_line, &ip_funcs, 5);

        // File totals
        assert_eq!(trace.files.len(), 1);
        let ft = &trace.files[0];
        assert_eq!(ft.totals.cycles, 350); // 100+200+50
        assert_eq!(ft.totals.l1d_misses, 15); // 5+10+0
        assert_eq!(ft.totals.llc_misses, 5); // 2+3+0

        // Function summary
        assert_eq!(ft.functions.len(), 1);
        assert_eq!(ft.functions[0].name, "main");
        assert_eq!(ft.functions[0].start_line, 10);
        assert_eq!(ft.functions[0].metrics.cycles, 350); // all lines belong to main
        assert_eq!(ft.functions[0].metrics.l1d_misses, 15);

        // Total samples
        assert_eq!(trace.total_samples.cycles, 350);
        assert_eq!(trace.unresolved_samples, 5);

        // Hottest lines
        assert_eq!(trace.hottest_lines.len(), 3);
        assert_eq!(trace.hottest_lines[0].line, 11); // 200 cycles is hottest
        assert_eq!(trace.hottest_lines[0].function, "main");
    }

    #[test]
    fn build_trace_multiple_functions_same_file() {
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(5, counts(100, 0, 0, 0, 0));
        lines.insert(6, counts(50, 0, 0, 0, 0));
        lines.insert(20, counts(300, 0, 0, 0, 0));
        lines.insert(21, counts(400, 0, 0, 0, 0));
        per_line.insert("/src/lib.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0xA, ("foo".to_string(), Some("/src/lib.rs".to_string()), Some(5)));
        ip_funcs.insert(0xB, ("foo".to_string(), Some("/src/lib.rs".to_string()), Some(6)));
        ip_funcs.insert(0xC, ("bar".to_string(), Some("/src/lib.rs".to_string()), Some(20)));
        ip_funcs.insert(0xD, ("bar".to_string(), Some("/src/lib.rs".to_string()), Some(21)));

        let trace = build_trace("multi-fn", 1.0, sample_config(), per_line, &ip_funcs, 0);

        let ft = &trace.files[0];
        assert_eq!(ft.functions.len(), 2);

        // Functions sorted by cycles descending
        assert_eq!(ft.functions[0].name, "bar"); // 700 cycles
        assert_eq!(ft.functions[0].metrics.cycles, 700);
        assert_eq!(ft.functions[0].start_line, 20);

        assert_eq!(ft.functions[1].name, "foo"); // 150 cycles
        assert_eq!(ft.functions[1].metrics.cycles, 150);
        assert_eq!(ft.functions[1].start_line, 5);
    }

    #[test]
    fn build_trace_functions_scoped_to_files() {
        // Two files, each with their own "process" function. They should NOT leak.
        let mut per_line = HashMap::new();
        let mut lines_a = BTreeMap::new();
        lines_a.insert(10, counts(100, 0, 0, 0, 0));
        per_line.insert("/a.rs".to_string(), lines_a);

        let mut lines_b = BTreeMap::new();
        lines_b.insert(10, counts(200, 0, 0, 0, 0));
        per_line.insert("/b.rs".to_string(), lines_b);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1, ("process".to_string(), Some("/a.rs".to_string()), Some(10)));
        ip_funcs.insert(0x2, ("process".to_string(), Some("/b.rs".to_string()), Some(10)));

        let trace = build_trace("scope", 1.0, sample_config(), per_line, &ip_funcs, 0);

        assert_eq!(trace.files.len(), 2);

        // Each file should have exactly 1 function with its own metrics
        for ft in &trace.files {
            assert_eq!(ft.functions.len(), 1);
            assert_eq!(ft.functions[0].name, "process");
            assert_eq!(ft.functions[0].metrics.cycles, ft.totals.cycles);
        }

        // Total should be sum of both
        assert_eq!(trace.total_samples.cycles, 300);
    }

    #[test]
    fn build_trace_multiple_ips_same_line_no_double_count() {
        // Two IPs resolve to the same (file, line) -- the per_line data already
        // has the correct aggregated count. Function summary should use per_line
        // data, not multiply by number of IPs.
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(42, counts(500, 20, 10, 5, 0));
        per_line.insert("/src/hot.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        // Two IPs both point to line 42 with same function
        ip_funcs.insert(0xA0, ("hot_loop".to_string(), Some("/src/hot.rs".to_string()), Some(42)));
        ip_funcs.insert(0xA4, ("hot_loop".to_string(), Some("/src/hot.rs".to_string()), Some(42)));

        let trace = build_trace("no-dupe", 1.0, sample_config(), per_line, &ip_funcs, 0);

        let ft = &trace.files[0];
        assert_eq!(ft.functions[0].metrics.cycles, 500,
            "function summary should use per_line data, not double-count");
        assert_eq!(ft.functions[0].metrics.l1d_misses, 20);
    }

    #[test]
    fn build_trace_multiple_ips_same_line_different_functions_deterministic() {
        // Two IPs map to the same line but different function names.
        // The lexicographically smallest function name should win.
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(10, counts(100, 0, 0, 0, 0));
        per_line.insert("/src/main.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x100, ("zebra".to_string(), Some("/src/main.rs".to_string()), Some(10)));
        ip_funcs.insert(0x104, ("alpha".to_string(), Some("/src/main.rs".to_string()), Some(10)));

        let trace = build_trace("determinism", 1.0, sample_config(), per_line, &ip_funcs, 0);

        // "alpha" < "zebra" lexicographically
        assert_eq!(trace.hottest_lines[0].function, "alpha");

        let ft = &trace.files[0];
        // The line's metrics should be attributed to "alpha"
        let alpha_fn = ft.functions.iter().find(|f| f.name == "alpha");
        assert!(alpha_fn.is_some(), "alpha should have function summary");
        assert_eq!(alpha_fn.unwrap().metrics.cycles, 100);
    }

    #[test]
    fn build_trace_cycle_pct_correct() {
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(1, counts(250, 0, 0, 0, 0));
        lines.insert(2, counts(750, 0, 0, 0, 0));
        per_line.insert("/f.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1, ("f".to_string(), Some("/f.rs".to_string()), Some(1)));
        ip_funcs.insert(0x2, ("f".to_string(), Some("/f.rs".to_string()), Some(2)));

        let trace = build_trace("pct", 1.0, sample_config(), per_line, &ip_funcs, 0);

        // total cycles = 1000
        let hot = &trace.hottest_lines;
        assert_eq!(hot.len(), 2);
        // Line 2 has 750/1000 = 75%
        assert_eq!(hot[0].line, 2);
        assert!((hot[0].cycle_pct - 75.0).abs() < 0.01);
        // Line 1 has 250/1000 = 25%
        assert_eq!(hot[1].line, 1);
        assert!((hot[1].cycle_pct - 25.0).abs() < 0.01);
    }

    #[test]
    fn build_trace_zero_cycles_safe() {
        // No cycles at all -- should not divide by zero
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(1, EventCounts { l1d_misses: 10, ..Default::default() });
        per_line.insert("/f.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1, ("f".to_string(), Some("/f.rs".to_string()), Some(1)));

        let trace = build_trace("zero-cy", 1.0, sample_config(), per_line, &ip_funcs, 0);

        // No hottest lines (cycles > 0 filter)
        assert!(trace.hottest_lines.is_empty());
        // But file should still have the l1d data
        assert_eq!(trace.files[0].totals.l1d_misses, 10);
    }

    #[test]
    fn build_trace_hottest_lines_capped_at_50() {
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        let mut ip_funcs = HashMap::new();

        for i in 1..=100 {
            lines.insert(i, counts(i as u64, 0, 0, 0, 0));
            ip_funcs.insert(i as u64, ("f".to_string(), Some("/f.rs".to_string()), Some(i)));
        }
        per_line.insert("/f.rs".to_string(), lines);

        let trace = build_trace("cap50", 1.0, sample_config(), per_line, &ip_funcs, 0);

        assert_eq!(trace.hottest_lines.len(), 50);
        // Should be the 50 highest cycle lines (lines 51..=100)
        assert_eq!(trace.hottest_lines[0].line, 100);
        assert_eq!(trace.hottest_lines[49].line, 51);
    }

    #[test]
    fn build_trace_lines_without_ip_function_mapping() {
        // per_line has a line that no IP mapped to -- it should still appear
        // in file totals and per-line data, but not in any function summary.
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(10, counts(100, 0, 0, 0, 0));
        lines.insert(20, counts(200, 0, 0, 0, 0)); // no IP maps here
        per_line.insert("/src/main.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1, ("main".to_string(), Some("/src/main.rs".to_string()), Some(10)));
        // Note: no IP for line 20

        let trace = build_trace("unmapped", 1.0, sample_config(), per_line, &ip_funcs, 0);

        let ft = &trace.files[0];
        // File totals include ALL lines
        assert_eq!(ft.totals.cycles, 300);
        // Function summary only includes mapped lines
        assert_eq!(ft.functions[0].metrics.cycles, 100);
        // Line 20 should still appear in per-line data
        assert!(ft.lines.contains_key(&20));
        // Hottest lines for unmapped line shows "??"
        let hot20 = trace.hottest_lines.iter().find(|h| h.line == 20);
        assert!(hot20.is_some());
        assert_eq!(hot20.unwrap().function, "??");
    }

    #[test]
    fn build_trace_ip_without_file_or_line_ignored() {
        // IPs with None file or None line should be silently skipped
        let per_line = HashMap::new();
        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1, ("unknown".to_string(), None, None));
        ip_funcs.insert(0x2, ("partial".to_string(), Some("/f.rs".to_string()), None));
        ip_funcs.insert(0x3, ("partial2".to_string(), None, Some(10)));

        let trace = build_trace("skip", 1.0, sample_config(), per_line, &ip_funcs, 3);
        assert!(trace.files.is_empty());
        assert_eq!(trace.unresolved_samples, 3);
    }

    #[test]
    fn build_trace_files_sorted_by_cycles_desc() {
        let mut per_line = HashMap::new();

        let mut lines_a = BTreeMap::new();
        lines_a.insert(1, counts(100, 0, 0, 0, 0));
        per_line.insert("/a.rs".to_string(), lines_a);

        let mut lines_b = BTreeMap::new();
        lines_b.insert(1, counts(500, 0, 0, 0, 0));
        per_line.insert("/b.rs".to_string(), lines_b);

        let mut lines_c = BTreeMap::new();
        lines_c.insert(1, counts(300, 0, 0, 0, 0));
        per_line.insert("/c.rs".to_string(), lines_c);

        let trace = build_trace("sort", 1.0, sample_config(), per_line, &HashMap::new(), 0);
        assert_eq!(trace.files[0].path, "/b.rs");
        assert_eq!(trace.files[1].path, "/c.rs");
        assert_eq!(trace.files[2].path, "/a.rs");
    }

    #[test]
    fn build_trace_all_event_types_in_function_summary() {
        // Verify all 10 event types flow through to function summaries
        let mut per_line = HashMap::new();
        let mut lines = BTreeMap::new();
        lines.insert(1, EventCounts {
            cycles: 10,
            l1d_misses: 20,
            llc_misses: 30,
            branch_misses: 40,
            dtlb_misses: 50,
            ibs_op: 60,
            ibs_fetch: 70,
            page_fault_maj: 80,
            cpu_migration: 90,
            alignment_fault: 100,
        });
        per_line.insert("/f.rs".to_string(), lines);

        let mut ip_funcs = HashMap::new();
        ip_funcs.insert(0x1, ("f".to_string(), Some("/f.rs".to_string()), Some(1)));

        let trace = build_trace("all-events", 1.0, sample_config(), per_line, &ip_funcs, 0);

        let func = &trace.files[0].functions[0];
        assert_eq!(func.metrics.cycles, 10);
        assert_eq!(func.metrics.l1d_misses, 20);
        assert_eq!(func.metrics.llc_misses, 30);
        assert_eq!(func.metrics.branch_misses, 40);
        assert_eq!(func.metrics.dtlb_misses, 50);
        assert_eq!(func.metrics.ibs_op, 60);
        assert_eq!(func.metrics.ibs_fetch, 70);
        assert_eq!(func.metrics.page_fault_maj, 80);
        assert_eq!(func.metrics.cpu_migration, 90);
        assert_eq!(func.metrics.alignment_fault, 100);
    }

    // ── System info test ───────────────────────────────────────

    #[test]
    fn read_system_info_does_not_panic() {
        let info = read_system_info();
        // On Linux these should be populated, on other platforms "unknown"
        assert!(!info.cpu_model.is_empty());
        assert!(!info.kernel.is_empty());
        assert!(info.cores > 0);
    }

    // ── is_zero_u64 serde helper ───────────────────────────────

    #[test]
    fn is_zero_u64_correct() {
        assert!(is_zero_u64(&0));
        assert!(!is_zero_u64(&1));
        assert!(!is_zero_u64(&u64::MAX));
    }

    // ── SamplePeriods serde ────────────────────────────────────

    #[test]
    fn sample_periods_defaults_for_missing_fields() {
        // Old format without page_fault_maj/cpu_migration/alignment_fault
        let json = r#"{"cycles":50000,"l1d_miss":100,"llc_miss":1,"branch_miss":1,"dtlb_miss":1}"#;
        let sp: SamplePeriods = serde_json::from_str(json).unwrap();
        assert_eq!(sp.cycles, 50000);
        assert_eq!(sp.ibs_op, 0); // #[serde(default)]
        assert_eq!(sp.page_fault_maj, 1); // default_period_one
        assert_eq!(sp.cpu_migration, 1);
        assert_eq!(sp.alignment_fault, 1);
    }
}

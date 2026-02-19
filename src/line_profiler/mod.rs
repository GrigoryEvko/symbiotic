//! Per-line hardware profiling — the app knows which source line caused each cache miss.
//!
//! Samples 5 hardware PMU events (cycles, L1D miss, LLC miss, branch miss, DTLB miss)
//! with instruction pointer capture across all CPUs. After profiling, resolves IPs to
//! source lines via DWARF and exports a `.symbiot` trace file for IDE viewing.
//!
//! # Architecture
//!
//! ```text
//! [per-CPU perf_event samplers] → drain → [IP histograms]
//!                                            ↓
//!                               [blazesym batch DWARF resolution]
//!                                            ↓
//!                               [per-(file, line) aggregation]
//!                                            ↓
//!                               [.symbiot JSON trace file]
//! ```
//!
//! # Feature gate
//!
//! Requires `line-profiler` feature (pulls in `perf-event2` + `blazesym`).

mod resolver;
mod sampler;
pub mod symbiot;

#[cfg(feature = "disasm")]
pub mod disasm;

// Multi-level code view: .rs source → MIR → LLVM IR → x86 ASM
#[cfg(feature = "disasm")]
pub mod ir_parser;
#[cfg(feature = "disasm")]
pub mod asm_parser;
#[cfg(feature = "disasm")]
pub mod mir_parser;
#[cfg(feature = "disasm")]
pub mod multi_level;
#[cfg(feature = "disasm")]
pub mod embed;

use hashbrown::HashMap;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

pub use sampler::{EventKind, SamplerConfig};
pub use symbiot::SymbiotTrace;

/// Result of stopping the line profiler: resolved trace + raw IP histograms + timestamped samples.
///
/// The trace contains per-(file, line) aggregated sample counts.
/// The IP histograms are the raw per-event, per-instruction-pointer counts
/// needed by the disassembler to annotate individual machine instructions.
/// The timestamped samples carry per-sample CLOCK_MONOTONIC timestamps for
/// the timeline swimlane — each sample becomes a point event in Perfetto.
pub struct LineProfileResult {
    pub trace: SymbiotTrace,
    pub ip_histograms: HashMap<EventKind, HashMap<u64, u64>>,
    pub timestamped_samples: Vec<sampler::TimestampedSample>,
}

/// Per-line hardware profiler.
///
/// Created at profiling start, consumed at stop to produce a `SymbiotTrace`.
pub struct LineProfiler {
    samplers: sampler::EventSamplers,
    config: SamplerConfig,
}

impl LineProfiler {
    /// Start per-line profiling.
    ///
    /// Opens per-CPU PMU samplers for all configured events.
    /// Sampling begins immediately — call `stop_and_resolve` to finalize.
    pub fn new(config: SamplerConfig) -> io::Result<Self> {
        let samplers = sampler::EventSamplers::open(&config)?;
        Ok(Self { samplers, config })
    }

    /// Stop sampling, drain ring buffers, resolve IPs, and build a trace.
    ///
    /// This is the expensive step: DWARF resolution can take 100-500ms for
    /// 10K unique IPs. Call this at the end of profiling, not on the hot path.
    ///
    /// Returns both the resolved trace and the raw IP histograms. The histograms
    /// are needed by the disassembler to annotate individual instructions.
    pub fn stop_and_resolve(mut self, name: &str, duration_secs: f64) -> LineProfileResult {
        // 1. Drain all ring buffers → per-event IP histograms + timestamped samples.
        //    drain_all_timestamped gives us both the frequency maps (for DWARF
        //    resolution + disassembly) and per-sample timestamps (for the timeline).
        let (ip_histograms, timestamped_samples) = self.samplers.drain_all_timestamped();

        // 2. Collect unique IPs across all events
        let mut all_ips: hashbrown::HashSet<u64> = hashbrown::HashSet::new();
        for hist in ip_histograms.values() {
            all_ips.extend(hist.keys());
        }
        let unique_ips: Vec<u64> = all_ips.into_iter().collect();

        eprintln!(
            "[line-profiler] Resolving {} unique IPs across {} events...",
            unique_ips.len(),
            ip_histograms.len()
        );

        // 3. Batch-resolve all IPs via blazesym DWARF
        let resolver = resolver::IpResolver::new();
        let resolution = resolver.resolve_batch(&unique_ips);

        eprintln!(
            "[line-profiler] Resolved {} IPs, {} unresolved",
            resolution.resolved.len(),
            resolution.unresolved_count
        );

        // 4. Aggregate by (file, line) across all events
        let mut per_line: HashMap<String, BTreeMap<u32, symbiot::EventCounts>> = HashMap::new();

        // Also track ip → (function, file, line) for function summaries
        let mut ip_functions: HashMap<u64, (String, Option<String>, Option<u32>)> = HashMap::new();

        for (&ip, resolved) in &resolution.resolved {
            ip_functions.insert(
                ip,
                (
                    resolved.function.clone(),
                    resolved.file.clone(),
                    resolved.line,
                ),
            );

            if let (Some(file), Some(line)) = (&resolved.file, resolved.line) {
                let file_lines = per_line.entry(file.clone()).or_default();
                let entry = file_lines
                    .entry(line)
                    .or_insert_with(symbiot::EventCounts::default);

                // Sum sample counts from each event's histogram for this IP
                for (&kind, hist) in &ip_histograms {
                    let count = hist.get(&ip).copied().unwrap_or(0);
                    match kind {
                        EventKind::Cycles => entry.cycles += count,
                        EventKind::L1dMiss => entry.l1d_misses += count,
                        EventKind::LlcMiss => entry.llc_misses += count,
                        EventKind::BranchMiss => entry.branch_misses += count,
                        EventKind::DtlbMiss => entry.dtlb_misses += count,
                    }
                }
            }
        }

        // 5. Build the trace document
        let sample_config = symbiot::SamplePeriods {
            cycles: self.config.cycles_period,
            l1d_miss: self.config.l1d_period,
            llc_miss: self.config.llc_period,
            branch_miss: self.config.branch_period,
            dtlb_miss: self.config.dtlb_period,
        };

        let trace = symbiot::build_trace(
            name,
            duration_secs,
            sample_config,
            per_line,
            &ip_functions,
            resolution.unresolved_count as u64,
        );

        LineProfileResult { trace, ip_histograms, timestamped_samples }
    }

    /// Export a `.symbiot` trace file (zstd-compressed) after stopping.
    ///
    /// Convenience wrapper that calls `stop_and_resolve` then writes compressed trace.
    pub fn export(self, name: &str, duration_secs: f64, path: &Path) -> io::Result<LineProfileResult> {
        let result = self.stop_and_resolve(name, duration_secs);
        result.trace.write_to(path)?;
        let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        eprintln!(
            "[line-profiler] Wrote {} ({} compressed)",
            path.display(),
            humansize::format_size(file_size, humansize::BINARY),
        );
        Ok(result)
    }

    /// Number of active samplers (events × CPUs).
    pub fn sampler_count(&self) -> usize {
        self.samplers.sampler_count()
    }
}

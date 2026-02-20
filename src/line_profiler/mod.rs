//! Per-line hardware profiling — the app knows which source line caused each cache miss.
//!
//! Two data planes capture 10 hardware/software events with instruction pointer attribution:
//!
//! - **perf_event ring buffer** (high-rate): cycles + L1D misses
//! - **BPF mmapable array** (rare, period=1): LLC miss, branch miss, DTLB miss,
//!   IBS-Op, IBS-Fetch, major page fault, CPU migration, alignment fault
//!
//! After profiling, resolves IPs to source lines via DWARF and exports a `.symbiot` trace.
//!
//! # Architecture
//!
//! ```text
//! [perf_event samplers (cycles+L1D)]       ──┐
//!                                             ├── drain → [merged IP histograms]
//! [BPF mmapable (LLC+branch+DTLB+5 more)] ──┘               ↓
//!                                                [blazesym batch DWARF resolution]
//!                                                            ↓
//!                                                [per-(file, line) aggregation]
//!                                                            ↓
//!                                                [.symbiot JSON trace file]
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

pub use sampler::{DrainStats, EventKind, SamplerConfig, TimestampedSample};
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

    /// Stop sampling, drain ring buffers, merge BPF samples, resolve IPs, and build a trace.
    ///
    /// `bpf_histograms` contains IP histograms from the BPF mmapable path (LLC/branch/DTLB).
    /// These are merged with the perf_event ring buffer histograms (cycles/L1D) before
    /// DWARF resolution. Pass an empty map if BPF path is not available.
    ///
    /// This is the expensive step: DWARF resolution can take 100-500ms for
    /// 10K unique IPs. Call this at the end of profiling, not on the hot path.
    pub fn stop_and_resolve(
        mut self,
        name: &str,
        duration_secs: f64,
        bpf_histograms: HashMap<EventKind, HashMap<u64, u64>>,
    ) -> LineProfileResult {
        // 1. Drain perf_event ring buffers → IP histograms + timestamped samples + loss stats.
        let (mut ip_histograms, timestamped_samples, stats) = self.samplers.drain_all_timestamped();

        // 1b. Merge BPF mmapable path histograms (LLC/branch/DTLB + IBS + software events).
        //     Uses saturating_add in case the same IP appears in both paths
        //     (defensive: BPF normally only captures events NOT on the perf_event path).
        for (kind, bpf_hist) in bpf_histograms {
            let hist = ip_histograms.entry(kind).or_default();
            for (ip, count) in bpf_hist {
                let entry = hist.entry(ip).or_insert(0);
                *entry = entry.saturating_add(count);
            }
        }

        // Count BPF-contributed samples (not in perf_event drain stats)
        let bpf_total: u64 = ip_histograms.iter()
            .filter(|(kind, _)| !stats.per_event.iter().any(|(k, _, _)| k == *kind))
            .map(|(_, hist)| hist.values().sum::<u64>())
            .sum();

        // Report drain statistics — makes sample loss visible
        if stats.total_lost > 0 {
            eprintln!(
                "[line-profiler] WARNING: {}/{} perf_event samples lost ({:.1}% capture rate) \
                 — consider larger ring buffers",
                stats.total_lost,
                stats.total_captured + stats.total_lost,
                stats.capture_rate() * 100.0,
            );
            for &(kind, captured, lost) in &stats.per_event {
                if lost > 0 {
                    eprintln!("[line-profiler]   {}: {} captured, {} lost", kind.name(), captured, lost);
                }
            }
        } else {
            eprintln!(
                "[line-profiler] Drained {} perf_event samples, {} timestamped (zero loss)",
                stats.total_captured,
                timestamped_samples.len(),
            );
            for &(kind, captured, _) in &stats.per_event {
                if captured > 0 {
                    let period = self.config.period_for(kind);
                    let fidelity = if period == 1 { "EVERY event" } else { "sampled" };
                    eprintln!("[line-profiler]   {}: {} samples (period={}, {})",
                        kind.name(), captured, period, fidelity);
                }
            }
        }

        // Report BPF-contributed events (merged above, not in perf_event stats)
        if bpf_total > 0 {
            eprintln!("[line-profiler] Merged {} BPF samples:", bpf_total);
            for kind in &EventKind::ALL {
                // Skip events already reported via perf_event stats
                if stats.per_event.iter().any(|(k, _, _)| k == kind) {
                    continue;
                }
                if let Some(hist) = ip_histograms.get(kind) {
                    let count: u64 = hist.values().sum();
                    if count > 0 {
                        let period = self.config.period_for(*kind);
                        let fidelity = if period == 1 { "EVERY event" } else { "sampled" };
                        eprintln!("[line-profiler]   {}: {} samples (period={}, {})",
                            kind.name(), count, period, fidelity);
                    }
                }
            }
        }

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

                // Sum sample counts from each event's histogram for this IP.
                // Uses saturating_add to prevent overflow in extreme workloads.
                for (&kind, hist) in &ip_histograms {
                    let count = hist.get(&ip).copied().unwrap_or(0);
                    if count == 0 {
                        continue;
                    }
                    match kind {
                        EventKind::Cycles => entry.cycles = entry.cycles.saturating_add(count),
                        EventKind::L1dMiss => entry.l1d_misses = entry.l1d_misses.saturating_add(count),
                        EventKind::LlcMiss => entry.llc_misses = entry.llc_misses.saturating_add(count),
                        EventKind::BranchMiss => entry.branch_misses = entry.branch_misses.saturating_add(count),
                        EventKind::DtlbMiss => entry.dtlb_misses = entry.dtlb_misses.saturating_add(count),
                        EventKind::IbsOp => entry.ibs_op = entry.ibs_op.saturating_add(count),
                        EventKind::IbsFetch => entry.ibs_fetch = entry.ibs_fetch.saturating_add(count),
                        EventKind::PageFaultMaj => entry.page_fault_maj = entry.page_fault_maj.saturating_add(count),
                        EventKind::CpuMigration => entry.cpu_migration = entry.cpu_migration.saturating_add(count),
                        EventKind::AlignmentFault => entry.alignment_fault = entry.alignment_fault.saturating_add(count),
                    }
                }
            }
        }

        // 5. Build the trace document
        // Use period_for() to ensure consistency with SamplerConfig
        let sample_config = symbiot::SamplePeriods {
            cycles: self.config.period_for(EventKind::Cycles),
            l1d_miss: self.config.period_for(EventKind::L1dMiss),
            llc_miss: self.config.period_for(EventKind::LlcMiss),
            branch_miss: self.config.period_for(EventKind::BranchMiss),
            dtlb_miss: self.config.period_for(EventKind::DtlbMiss),
            ibs_op: self.config.period_for(EventKind::IbsOp),
            ibs_fetch: self.config.period_for(EventKind::IbsFetch),
            page_fault_maj: self.config.period_for(EventKind::PageFaultMaj),
            cpu_migration: self.config.period_for(EventKind::CpuMigration),
            alignment_fault: self.config.period_for(EventKind::AlignmentFault),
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
    pub fn export(
        self,
        name: &str,
        duration_secs: f64,
        path: &Path,
        bpf_histograms: HashMap<EventKind, HashMap<u64, u64>>,
    ) -> io::Result<LineProfileResult> {
        let result = self.stop_and_resolve(name, duration_secs, bpf_histograms);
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

/// Merge BPF IP histograms into existing histograms (used by stop_and_resolve).
///
/// Exposed for testing and for callers who need to merge histograms
/// outside of the LineProfiler pipeline (e.g., differential profiling).
pub fn merge_ip_histograms(
    target: &mut HashMap<EventKind, HashMap<u64, u64>>,
    source: HashMap<EventKind, HashMap<u64, u64>>,
) {
    for (kind, src_hist) in source {
        let dst_hist = target.entry(kind).or_default();
        for (ip, count) in src_hist {
            let entry = dst_hist.entry(ip).or_insert(0);
            *entry = entry.saturating_add(count);
        }
    }
}

/// Aggregate per-IP event counts into a single EventCounts structure.
///
/// Takes an IP and iterates all event histograms to build the total counts
/// for that IP. Useful for building per-instruction annotations.
pub fn aggregate_ip_counts(
    ip: u64,
    ip_histograms: &HashMap<EventKind, HashMap<u64, u64>>,
) -> symbiot::EventCounts {
    let mut counts = symbiot::EventCounts::default();
    for (&kind, hist) in ip_histograms {
        let count = hist.get(&ip).copied().unwrap_or(0);
        if count == 0 {
            continue;
        }
        match kind {
            EventKind::Cycles => counts.cycles = counts.cycles.saturating_add(count),
            EventKind::L1dMiss => counts.l1d_misses = counts.l1d_misses.saturating_add(count),
            EventKind::LlcMiss => counts.llc_misses = counts.llc_misses.saturating_add(count),
            EventKind::BranchMiss => counts.branch_misses = counts.branch_misses.saturating_add(count),
            EventKind::DtlbMiss => counts.dtlb_misses = counts.dtlb_misses.saturating_add(count),
            EventKind::IbsOp => counts.ibs_op = counts.ibs_op.saturating_add(count),
            EventKind::IbsFetch => counts.ibs_fetch = counts.ibs_fetch.saturating_add(count),
            EventKind::PageFaultMaj => counts.page_fault_maj = counts.page_fault_maj.saturating_add(count),
            EventKind::CpuMigration => counts.cpu_migration = counts.cpu_migration.saturating_add(count),
            EventKind::AlignmentFault => counts.alignment_fault = counts.alignment_fault.saturating_add(count),
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashbrown::HashMap;

    /// Helper: build a single-event histogram with the given IP→count pairs.
    fn hist(kind: EventKind, pairs: &[(u64, u64)]) -> HashMap<EventKind, HashMap<u64, u64>> {
        let mut m = HashMap::new();
        let mut h = HashMap::new();
        for &(ip, count) in pairs {
            h.insert(ip, count);
        }
        m.insert(kind, h);
        m
    }

    #[test]
    fn test_merge_ip_histograms_disjoint_events() {
        let mut target = hist(EventKind::Cycles, &[(0x1000, 10), (0x2000, 20)]);
        let source = hist(EventKind::LlcMiss, &[(0x3000, 5)]);

        merge_ip_histograms(&mut target, source);

        assert_eq!(target.len(), 2);
        assert_eq!(target[&EventKind::Cycles][&0x1000], 10);
        assert_eq!(target[&EventKind::Cycles][&0x2000], 20);
        assert_eq!(target[&EventKind::LlcMiss][&0x3000], 5);
    }

    #[test]
    fn test_merge_ip_histograms_overlapping_ips() {
        // Same event kind, same IP — counts should add
        let mut target = hist(EventKind::Cycles, &[(0x1000, 10)]);
        let source = hist(EventKind::Cycles, &[(0x1000, 7), (0x2000, 3)]);

        merge_ip_histograms(&mut target, source);

        assert_eq!(target[&EventKind::Cycles][&0x1000], 17);
        assert_eq!(target[&EventKind::Cycles][&0x2000], 3);
    }

    #[test]
    fn test_merge_ip_histograms_saturating() {
        let mut target = hist(EventKind::Cycles, &[(0x1000, u64::MAX - 5)]);
        let source = hist(EventKind::Cycles, &[(0x1000, 100)]);

        merge_ip_histograms(&mut target, source);

        // Should saturate at u64::MAX, not wrap
        assert_eq!(target[&EventKind::Cycles][&0x1000], u64::MAX);
    }

    #[test]
    fn test_merge_ip_histograms_empty_source() {
        let mut target = hist(EventKind::Cycles, &[(0x1000, 10)]);
        let source = HashMap::new();

        merge_ip_histograms(&mut target, source);

        assert_eq!(target.len(), 1);
        assert_eq!(target[&EventKind::Cycles][&0x1000], 10);
    }

    #[test]
    fn test_merge_ip_histograms_empty_target() {
        let mut target: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let source = hist(EventKind::BranchMiss, &[(0xABCD, 42)]);

        merge_ip_histograms(&mut target, source);

        assert_eq!(target.len(), 1);
        assert_eq!(target[&EventKind::BranchMiss][&0xABCD], 42);
    }

    #[test]
    fn test_aggregate_ip_counts_all_events() {
        let mut hists = HashMap::new();
        hists.insert(EventKind::Cycles, HashMap::from([(0x1000, 100u64)]));
        hists.insert(EventKind::L1dMiss, HashMap::from([(0x1000, 50)]));
        hists.insert(EventKind::LlcMiss, HashMap::from([(0x1000, 5)]));
        hists.insert(EventKind::BranchMiss, HashMap::from([(0x1000, 3)]));
        hists.insert(EventKind::DtlbMiss, HashMap::from([(0x1000, 2)]));
        hists.insert(EventKind::IbsOp, HashMap::from([(0x1000, 1)]));
        hists.insert(EventKind::IbsFetch, HashMap::from([(0x1000, 7)]));
        hists.insert(EventKind::PageFaultMaj, HashMap::from([(0x1000, 4)]));
        hists.insert(EventKind::CpuMigration, HashMap::from([(0x1000, 8)]));
        hists.insert(EventKind::AlignmentFault, HashMap::from([(0x1000, 6)]));

        let counts = aggregate_ip_counts(0x1000, &hists);

        assert_eq!(counts.cycles, 100);
        assert_eq!(counts.l1d_misses, 50);
        assert_eq!(counts.llc_misses, 5);
        assert_eq!(counts.branch_misses, 3);
        assert_eq!(counts.dtlb_misses, 2);
        assert_eq!(counts.ibs_op, 1);
        assert_eq!(counts.ibs_fetch, 7);
        assert_eq!(counts.page_fault_maj, 4);
        assert_eq!(counts.cpu_migration, 8);
        assert_eq!(counts.alignment_fault, 6);
        assert_eq!(counts.total(), 186);
    }

    #[test]
    fn test_aggregate_ip_counts_missing_ip() {
        let hists = hist(EventKind::Cycles, &[(0x1000, 100)]);
        let counts = aggregate_ip_counts(0x9999, &hists);
        assert!(counts.is_zero());
    }

    #[test]
    fn test_aggregate_ip_counts_empty_histograms() {
        let hists: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let counts = aggregate_ip_counts(0x1000, &hists);
        assert!(counts.is_zero());
        assert_eq!(counts.total(), 0);
    }

    #[test]
    fn test_event_kind_match_exhaustive() {
        // Verify the EventKind→EventCounts mapping covers all 10 variants.
        // This test will fail to compile if a new EventKind variant is added
        // without updating the match in aggregate_ip_counts.
        for kind in EventKind::ALL {
            let mut hists = HashMap::new();
            hists.insert(kind, HashMap::from([(0x42, 1u64)]));
            let counts = aggregate_ip_counts(0x42, &hists);
            assert_eq!(counts.total(), 1, "EventKind::{} not mapped", kind.name());
        }
    }

    #[test]
    fn test_sample_periods_consistency() {
        // Verify that SamplerConfig::period_for covers all EventKind variants
        // and returns sensible values (> 0).
        let config = SamplerConfig::default();
        for kind in EventKind::ALL {
            let period = config.period_for(kind);
            assert!(period > 0, "period_for({}) returned 0", kind.name());
        }

        let max_config = SamplerConfig::maximum_fidelity();
        for kind in EventKind::ALL {
            let period = max_config.period_for(kind);
            assert!(period > 0, "maximum_fidelity period_for({}) returned 0", kind.name());
        }
    }

    #[test]
    fn test_fidelity_label_accuracy() {
        // BPF-path events and software events should all be period=1 → "EVERY event"
        let config = SamplerConfig::default();
        let every_event_kinds = [
            EventKind::LlcMiss,
            EventKind::BranchMiss,
            EventKind::DtlbMiss,
            EventKind::PageFaultMaj,
            EventKind::CpuMigration,
            EventKind::AlignmentFault,
        ];
        for kind in every_event_kinds {
            assert_eq!(config.period_for(kind), 1,
                "{} should have period=1 (EVERY event)", kind.name());
        }

        // perf_event path events should be sampled (period > 1)
        assert!(config.period_for(EventKind::Cycles) > 1);
        assert!(config.period_for(EventKind::L1dMiss) > 1);

        // IBS has its own large period
        assert!(config.period_for(EventKind::IbsOp) > 1);
        assert!(config.period_for(EventKind::IbsFetch) > 1);
    }

    #[test]
    fn test_drain_stats_capture_rate() {
        let stats = DrainStats {
            total_captured: 900,
            total_lost: 100,
            per_event: vec![],
        };
        let rate = stats.capture_rate();
        assert!((rate - 0.9).abs() < 1e-10);

        // Zero-loss case
        let stats_ok = DrainStats {
            total_captured: 1000,
            total_lost: 0,
            per_event: vec![],
        };
        assert_eq!(stats_ok.capture_rate(), 1.0);

        // No samples at all
        let stats_empty = DrainStats::default();
        assert_eq!(stats_empty.capture_rate(), 1.0);
    }

    #[test]
    fn test_event_kind_bpf_roundtrip() {
        // Every EventKind should round-trip through to_bpf_type → from_bpf_type
        for kind in EventKind::ALL {
            let bpf_type = kind.to_bpf_type();
            let recovered = EventKind::from_bpf_type(bpf_type);
            assert_eq!(recovered, Some(kind),
                "EventKind::{} failed BPF roundtrip (bpf_type={})", kind.name(), bpf_type);
        }
    }

    #[test]
    fn test_event_kind_from_bpf_type_invalid() {
        assert_eq!(EventKind::from_bpf_type(10), None);
        assert_eq!(EventKind::from_bpf_type(255), None);
    }

    #[test]
    fn test_event_kind_all_count() {
        // Exactly 10 event types
        assert_eq!(EventKind::ALL.len(), 10);
    }

    #[test]
    fn test_sample_periods_complete() {
        // Build SamplePeriods the same way stop_and_resolve does,
        // verify all fields are populated with non-zero values.
        let config = SamplerConfig::default();
        let sp = symbiot::SamplePeriods {
            cycles: config.period_for(EventKind::Cycles),
            l1d_miss: config.period_for(EventKind::L1dMiss),
            llc_miss: config.period_for(EventKind::LlcMiss),
            branch_miss: config.period_for(EventKind::BranchMiss),
            dtlb_miss: config.period_for(EventKind::DtlbMiss),
            ibs_op: config.period_for(EventKind::IbsOp),
            ibs_fetch: config.period_for(EventKind::IbsFetch),
            page_fault_maj: config.period_for(EventKind::PageFaultMaj),
            cpu_migration: config.period_for(EventKind::CpuMigration),
            alignment_fault: config.period_for(EventKind::AlignmentFault),
        };
        assert!(sp.cycles > 0);
        assert!(sp.l1d_miss > 0);
        assert_eq!(sp.llc_miss, 1);
        assert_eq!(sp.branch_miss, 1);
        assert_eq!(sp.dtlb_miss, 1);
        assert_eq!(sp.ibs_op, 100_000);
        assert_eq!(sp.ibs_fetch, 100_000);
        assert_eq!(sp.page_fault_maj, 1);
        assert_eq!(sp.cpu_migration, 1);
        assert_eq!(sp.alignment_fault, 1);
    }

    #[test]
    fn test_sample_periods_serde_backward_compat() {
        // Old traces without page_fault_maj/cpu_migration/alignment_fault fields
        // should deserialize with default period=1 via serde(default = "default_period_one")
        let json = r#"{
            "cycles": 50000,
            "l1d_miss": 100,
            "llc_miss": 1,
            "branch_miss": 1,
            "dtlb_miss": 1,
            "ibs_op": 100000,
            "ibs_fetch": 100000
        }"#;
        let sp: symbiot::SamplePeriods = serde_json::from_str(json).unwrap();
        assert_eq!(sp.page_fault_maj, 1);
        assert_eq!(sp.cpu_migration, 1);
        assert_eq!(sp.alignment_fault, 1);
    }

    #[test]
    fn test_merge_multiple_event_kinds() {
        // Simulate a realistic merge: perf_event has cycles+L1D, BPF has LLC+branch+DTLB
        let mut target = HashMap::new();
        target.insert(EventKind::Cycles, HashMap::from([(0x1000, 500), (0x2000, 300)]));
        target.insert(EventKind::L1dMiss, HashMap::from([(0x1000, 50), (0x3000, 10)]));

        let mut source = HashMap::new();
        source.insert(EventKind::LlcMiss, HashMap::from([(0x1000, 5), (0x4000, 2)]));
        source.insert(EventKind::BranchMiss, HashMap::from([(0x2000, 3)]));
        source.insert(EventKind::DtlbMiss, HashMap::from([(0x1000, 1)]));

        merge_ip_histograms(&mut target, source);

        // Should now have 5 event kinds
        assert_eq!(target.len(), 5);

        // Collect unique IPs
        let mut all_ips: hashbrown::HashSet<u64> = hashbrown::HashSet::new();
        for hist in target.values() {
            all_ips.extend(hist.keys());
        }
        // IPs: 0x1000, 0x2000, 0x3000, 0x4000
        assert_eq!(all_ips.len(), 4);

        // Verify each IP has correct counts
        let c1000 = aggregate_ip_counts(0x1000, &target);
        assert_eq!(c1000.cycles, 500);
        assert_eq!(c1000.l1d_misses, 50);
        assert_eq!(c1000.llc_misses, 5);
        assert_eq!(c1000.dtlb_misses, 1);

        let c2000 = aggregate_ip_counts(0x2000, &target);
        assert_eq!(c2000.cycles, 300);
        assert_eq!(c2000.branch_misses, 3);

        let c4000 = aggregate_ip_counts(0x4000, &target);
        assert_eq!(c4000.llc_misses, 2);
        assert!(c4000.cycles == 0); // No cycles at 0x4000
    }
}

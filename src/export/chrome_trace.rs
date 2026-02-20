//! Chrome Trace format export (Perfetto / chrome://tracing compatible).
//!
//! Emits the JSON Array Format: `[{"ph":"X","name":"sort","ts":0,"dur":1234,...}]`
//!
//! Two modes:
//! - **With Timeline**: uses real CLOCK_MONOTONIC timestamps from the unified
//!   timeline, including regions, off-CPU, syscalls, locks, and PMU samples.
//! - **Fallback**: synthetic sequential timestamps from the region tree.
//!
//! Open the output in:
//! - <https://ui.perfetto.dev/> (drag & drop the .json file)
//! - chrome://tracing (paste URL or load file)

/// A single Chrome Trace event.
///
/// Supports all Trace Event Format phases:
/// - `"X"` = complete event (span with start + duration)
/// - `"i"` = instant event (point in time, used for PMU samples)
/// - `"M"` = metadata event (process/thread names)
#[cfg(feature = "profiling")]
#[derive(serde::Serialize)]
struct TraceEvent {
    /// Event name (region name, syscall name, PMU sample type, etc.)
    name: String,
    /// Category for filtering in Perfetto (region, sched, syscall, lock, pmu)
    cat: &'static str,
    /// Phase: "X" = complete, "i" = instant, "M" = metadata
    ph: &'static str,
    /// Start timestamp in microseconds (Chrome Trace uses microseconds)
    ts: f64,
    /// Duration in microseconds (0 for instant/metadata events)
    dur: f64,
    /// Process ID
    pid: u64,
    /// Thread ID
    tid: u64,
    /// Instant event scope: "t" = thread, "p" = process, "g" = global.
    /// Only serialized for instant events ("i" phase).
    #[serde(skip_serializing_if = "Option::is_none")]
    s: Option<&'static str>,
    /// Additional metadata shown on hover in Perfetto
    #[serde(skip_serializing_if = "TraceArgs::is_empty")]
    args: TraceArgs,
}

/// Metadata fields attached to trace events.
///
/// All fields are optional -- only non-None fields are serialized.
/// Perfetto displays these in the event detail panel on click/hover.
#[cfg(feature = "profiling")]
#[derive(serde::Serialize, Default)]
struct TraceArgs {
    // ── PMU counters (from region tree) ──
    #[serde(skip_serializing_if = "Option::is_none")]
    ipc: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cycles: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branches: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_misses: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_miss_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l1d_misses: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    llc_misses: Option<u64>,

    // ── Allocation tracking ──
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dealloc_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dealloc_bytes: Option<u64>,

    // ── Region metadata ──
    #[serde(skip_serializing_if = "Option::is_none")]
    call_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wall_time_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    depth: Option<u16>,

    // ── BPF sensory data ──
    #[serde(skip_serializing_if = "Option::is_none")]
    page_faults_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_faults_major: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ctx_switches_voluntary: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ctx_switches_involuntary: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    futex_wait_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    io_read_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    io_write_bytes: Option<u64>,

    // ── Event-specific fields ──
    #[serde(skip_serializing_if = "Option::is_none")]
    syscall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    syscall_nr: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    futex_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    off_cpu_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    on_cpu: Option<u32>,

    // ── PMU sample fields ──
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_type: Option<&'static str>,

    // ── Metadata event (process/thread name) ──
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[cfg(feature = "profiling")]
impl TraceArgs {
    /// True when all fields are None -- suppresses the `args` key entirely.
    fn is_empty(&self) -> bool {
        self.ipc.is_none()
            && self.cycles.is_none()
            && self.instructions.is_none()
            && self.branches.is_none()
            && self.branch_misses.is_none()
            && self.branch_miss_rate.is_none()
            && self.l1d_misses.is_none()
            && self.llc_misses.is_none()
            && self.alloc_count.is_none()
            && self.alloc_bytes.is_none()
            && self.dealloc_count.is_none()
            && self.dealloc_bytes.is_none()
            && self.call_count.is_none()
            && self.wall_time_ns.is_none()
            && self.depth.is_none()
            && self.page_faults_minor.is_none()
            && self.page_faults_major.is_none()
            && self.ctx_switches_voluntary.is_none()
            && self.ctx_switches_involuntary.is_none()
            && self.futex_wait_ns.is_none()
            && self.io_read_bytes.is_none()
            && self.io_write_bytes.is_none()
            && self.syscall.is_none()
            && self.syscall_nr.is_none()
            && self.futex_addr.is_none()
            && self.off_cpu_ns.is_none()
            && self.on_cpu.is_none()
            && self.ip.is_none()
            && self.event_type.is_none()
            && self.name.is_none()
    }
}

/// Helper: non-zero u64 as Option (suppresses zeros in JSON).
#[cfg(feature = "profiling")]
#[inline]
fn nonzero(v: u64) -> Option<u64> {
    if v > 0 { Some(v) } else { None }
}

/// Current process ID (cached via lazy).
#[cfg(feature = "profiling")]
fn current_pid() -> u64 {
    std::process::id() as u64
}

/// Map PMU event_type integer to human-readable name.
#[cfg(feature = "profiling")]
fn pmu_event_name(event_type: u8) -> &'static str {
    match event_type {
        0 => "cycles",
        1 => "L1D-miss",
        2 => "LLC-miss",
        3 => "branch-miss",
        4 => "DTLB-miss",
        5 => "IBS-Op",
        6 => "IBS-Fetch",
        7 => "major-pagefault",
        8 => "cpu-migration",
        9 => "alignment-fault",
        _ => "pmu",
    }
}

/// Generate Chrome Trace from a unified Timeline (real timestamps).
///
/// Each timeline event becomes a trace event with actual CLOCK_MONOTONIC
/// timestamps, giving accurate thread-level parallelism in Perfetto.
/// Includes metadata events for process and thread names.
#[cfg(feature = "profiling")]
pub fn generate_chrome_trace_from_timeline(
    timeline: &crate::timeline::Timeline,
) -> Result<String, String> {
    use crate::timeline::TimelineEventKind;

    let t0 = timeline.start_ns;
    let pid = current_pid();

    // Pre-allocate: timeline events + metadata events (1 process + N threads)
    let meta_count = 1 + timeline.tids.len();
    let mut events: Vec<TraceEvent> = Vec::with_capacity(timeline.events.len() + meta_count);

    // ── Metadata: process name ──
    events.push(TraceEvent {
        name: "process_name".into(),
        cat: "__metadata",
        ph: "M",
        ts: 0.0,
        dur: 0.0,
        pid,
        tid: 0,
        s: None,
        args: TraceArgs {
            name: Some(
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| "symbiot-profiled".into()),
            ),
            ..Default::default()
        },
    });

    // ── Metadata: thread names ──
    for &tid in &timeline.tids {
        events.push(TraceEvent {
            name: "thread_name".into(),
            cat: "__metadata",
            ph: "M",
            ts: 0.0,
            dur: 0.0,
            pid,
            tid: tid as u64,
            s: None,
            args: TraceArgs {
                name: Some(format!("Thread {}", tid)),
                ..Default::default()
            },
        });
    }

    // ── Timeline events ──
    for ev in &timeline.events {
        let ts_us = (ev.ts_ns.saturating_sub(t0)) as f64 / 1000.0;
        let dur_ns = ev.end_ns.saturating_sub(ev.ts_ns);
        let dur_us = dur_ns as f64 / 1000.0;

        let (name, cat, ph, scope, args) = match &ev.kind {
            TimelineEventKind::Region { name, depth, .. } => {
                if dur_ns == 0 { continue; }
                let args = TraceArgs {
                    wall_time_ns: Some(dur_ns),
                    depth: if *depth > 0 { Some(*depth) } else { None },
                    ..Default::default()
                };
                (name.clone(), "region", "X", None, args)
            }
            TimelineEventKind::OffCpu { off_cpu_ns, on_cpu } => {
                if dur_ns == 0 { continue; }
                let args = TraceArgs {
                    off_cpu_ns: Some(*off_cpu_ns),
                    on_cpu: Some(*on_cpu),
                    ..Default::default()
                };
                (
                    format!("off-cpu ({})", fmt_ns(*off_cpu_ns)),
                    "sched",
                    "X",
                    None,
                    args,
                )
            }
            TimelineEventKind::Syscall {
                name, nr, duration_ns, ..
            } => {
                if dur_ns == 0 { continue; }
                let args = TraceArgs {
                    syscall: Some(name.clone()),
                    syscall_nr: Some(*nr),
                    wall_time_ns: Some(*duration_ns),
                    ..Default::default()
                };
                (
                    format!("{} ({})", name, fmt_ns(*duration_ns)),
                    "syscall",
                    "X",
                    None,
                    args,
                )
            }
            TimelineEventKind::Lock {
                futex_addr,
                wait_ns,
            } => {
                if dur_ns == 0 { continue; }
                let args = TraceArgs {
                    futex_addr: Some(format!("0x{:x}", futex_addr)),
                    futex_wait_ns: Some(*wait_ns),
                    ..Default::default()
                };
                (
                    format!("lock wait ({})", fmt_ns(*wait_ns)),
                    "lock",
                    "X",
                    None,
                    args,
                )
            }
            // PMU samples -> Perfetto instant events ("i" phase, thread scope "t")
            TimelineEventKind::PmuSample { ip, event_type } => {
                let etype = pmu_event_name(*event_type);
                let args = TraceArgs {
                    ip: Some(format!("0x{:x}", ip)),
                    event_type: Some(etype),
                    ..Default::default()
                };
                (format!("sample:{}", etype), "pmu", "i", Some("t"), args)
            }
        };

        events.push(TraceEvent {
            name,
            cat,
            ph,
            ts: ts_us,
            dur: if ph == "i" { 0.0 } else { dur_us.max(0.001) },
            pid,
            tid: ev.tid as u64,
            s: scope,
            args,
        });
    }

    // Use compact JSON for timeline path -- can be 500K+ events.
    // Pretty-printing would add ~30% whitespace overhead for no benefit.
    serde_json::to_string(&events)
        .map_err(|e| format!("Chrome trace serialization failed: {}", e))
}

/// Format nanoseconds into human-readable duration string.
#[cfg(feature = "profiling")]
fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{}ns", ns)
    } else if ns < 1_000_000 {
        format!("{:.1}\u{00B5}s", ns as f64 / 1e3)
    } else if ns < 1_000_000_000 {
        format!("{:.2}ms", ns as f64 / 1e6)
    } else {
        format!("{:.3}s", ns as f64 / 1e9)
    }
}

/// Generate Chrome Trace events from the region registry (fallback).
///
/// Uses synthetic sequential timestamps when no Timeline is available.
/// Includes full PMU counters, allocation stats, and BPF sense deltas.
#[cfg(feature = "profiling")]
pub fn generate_chrome_trace() -> Result<String, String> {
    let registry = crate::regions::RegionRegistry::global();
    let per_thread = registry.per_thread_trees();
    let pid = current_pid();

    let mut events: Vec<TraceEvent> = Vec::new();

    // ── Metadata: process name ──
    events.push(TraceEvent {
        name: "process_name".into(),
        cat: "__metadata",
        ph: "M",
        ts: 0.0,
        dur: 0.0,
        pid,
        tid: 0,
        s: None,
        args: TraceArgs {
            name: Some(
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| "symbiot-profiled".into()),
            ),
            ..Default::default()
        },
    });

    for (tid, tree) in &per_thread {
        // ── Metadata: thread name ──
        events.push(TraceEvent {
            name: "thread_name".into(),
            cat: "__metadata",
            ph: "M",
            ts: 0.0,
            dur: 0.0,
            pid,
            tid: *tid,
            s: None,
            args: TraceArgs {
                name: Some(format!("Thread {}", tid)),
                ..Default::default()
            },
        });

        let mut offset_us = 0.0;
        flatten_tree(&tree.children, *tid, pid, &mut offset_us, &mut events);
    }

    // Fallback path typically has fewer events -- pretty-print is fine here.
    serde_json::to_string_pretty(&events)
        .map_err(|e| format!("Chrome trace serialization failed: {}", e))
}

/// Write Chrome Trace JSON to a file, preferring real Timeline timestamps.
#[cfg(feature = "profiling")]
pub fn write_chrome_trace(
    path: &std::path::Path,
    timeline: Option<&crate::timeline::Timeline>,
) -> Result<(), String> {
    use std::io::Write;

    let json = if let Some(tl) = timeline {
        if !tl.is_empty() {
            generate_chrome_trace_from_timeline(tl)?
        } else {
            generate_chrome_trace()?
        }
    } else {
        generate_chrome_trace()?
    };

    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("Failed to create {}: {}", path.display(), e))?;
    file.write_all(json.as_bytes())
        .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    Ok(())
}

/// Recursively flatten the region tree into trace events (synthetic timestamps).
///
/// Each node becomes a complete ("X") event with full PMU counters, allocation
/// stats, BPF sense deltas, and call count metadata. Nested children are placed
/// sequentially within the parent's duration span.
#[cfg(feature = "profiling")]
fn flatten_tree(
    children: &[crate::regions::RegionNode],
    tid: u64,
    pid: u64,
    offset_us: &mut f64,
    events: &mut Vec<TraceEvent>,
) {
    for node in children {
        let dur_us = node.counters.wall_time_ns as f64 / 1000.0;
        let start_us = *offset_us;

        let ipc = node.counters.ipc();
        let bmr = node.counters.branch_miss_rate();
        let senses = &node.counters.senses;

        events.push(TraceEvent {
            name: if node.call_count > 1 {
                format!("{} [x{}]", node.name, node.call_count)
            } else {
                node.name.clone()
            },
            cat: "region",
            ph: "X",
            ts: start_us,
            dur: dur_us,
            pid,
            tid,
            s: None,
            args: TraceArgs {
                ipc: if ipc > 0.0 {
                    Some((ipc * 100.0).round() / 100.0)
                } else {
                    None
                },
                cycles: nonzero(node.counters.cycles),
                instructions: nonzero(node.counters.instructions),
                branches: nonzero(node.counters.branches),
                branch_misses: nonzero(node.counters.branch_misses),
                branch_miss_rate: if bmr > 0.0 {
                    Some((bmr * 10000.0).round() / 100.0)
                } else {
                    None
                },
                l1d_misses: nonzero(node.counters.l1d_misses),
                llc_misses: nonzero(node.counters.llc_misses),
                alloc_count: nonzero(node.counters.alloc_count),
                alloc_bytes: nonzero(node.counters.alloc_bytes),
                dealloc_count: nonzero(node.counters.dealloc_count),
                dealloc_bytes: nonzero(node.counters.dealloc_bytes),
                call_count: if node.call_count > 1 {
                    Some(node.call_count)
                } else {
                    None
                },
                wall_time_ns: nonzero(node.counters.wall_time_ns),
                // BPF sensory data
                page_faults_minor: nonzero(senses.page_faults_minor),
                page_faults_major: nonzero(senses.page_faults_major),
                ctx_switches_voluntary: nonzero(senses.ctx_voluntary),
                ctx_switches_involuntary: nonzero(senses.ctx_involuntary),
                futex_wait_ns: nonzero(senses.futex_wait_ns),
                io_read_bytes: nonzero(senses.io_read_bytes),
                io_write_bytes: nonzero(senses.io_write_bytes),
                ..Default::default()
            },
        });

        let mut child_offset = start_us;
        flatten_tree(&node.children, tid, pid, &mut child_offset, events);
        *offset_us += dur_us;
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
#[cfg(feature = "profiling")]
mod tests {
    use super::*;

    #[test]
    fn test_trace_args_is_empty_all_none() {
        let args = TraceArgs::default();
        assert!(args.is_empty(), "default TraceArgs should be empty");
    }

    #[test]
    fn test_trace_args_is_empty_with_cycles() {
        let args = TraceArgs {
            cycles: Some(1000),
            ..Default::default()
        };
        assert!(!args.is_empty(), "TraceArgs with cycles should not be empty");
    }

    #[test]
    fn test_trace_args_is_empty_with_instructions_only() {
        let args = TraceArgs {
            instructions: Some(500),
            ..Default::default()
        };
        assert!(
            !args.is_empty(),
            "TraceArgs with instructions should not be empty"
        );
    }

    #[test]
    fn test_trace_args_is_empty_with_branches_only() {
        let args = TraceArgs {
            branches: Some(42),
            ..Default::default()
        };
        assert!(
            !args.is_empty(),
            "TraceArgs with branches should not be empty"
        );
    }

    #[test]
    fn test_trace_args_is_empty_with_dealloc_only() {
        let args = TraceArgs {
            dealloc_count: Some(10),
            ..Default::default()
        };
        assert!(
            !args.is_empty(),
            "TraceArgs with dealloc_count should not be empty"
        );
    }

    #[test]
    fn test_trace_args_is_empty_with_sense_data() {
        let args = TraceArgs {
            page_faults_minor: Some(3),
            ..Default::default()
        };
        assert!(
            !args.is_empty(),
            "TraceArgs with page_faults_minor should not be empty"
        );
    }

    #[test]
    fn test_trace_args_is_empty_with_ip() {
        let args = TraceArgs {
            ip: Some("0xdead".into()),
            ..Default::default()
        };
        assert!(!args.is_empty(), "TraceArgs with ip should not be empty");
    }

    #[test]
    fn test_trace_args_is_empty_with_event_type() {
        let args = TraceArgs {
            event_type: Some("cycles"),
            ..Default::default()
        };
        assert!(
            !args.is_empty(),
            "TraceArgs with event_type should not be empty"
        );
    }

    #[test]
    fn test_trace_args_is_empty_with_name() {
        let args = TraceArgs {
            name: Some("test".into()),
            ..Default::default()
        };
        assert!(
            !args.is_empty(),
            "TraceArgs with name should not be empty"
        );
    }

    #[test]
    fn test_nonzero_helper() {
        assert_eq!(nonzero(0), None);
        assert_eq!(nonzero(1), Some(1));
        assert_eq!(nonzero(u64::MAX), Some(u64::MAX));
    }

    #[test]
    fn test_pmu_event_name_known_types() {
        assert_eq!(pmu_event_name(0), "cycles");
        assert_eq!(pmu_event_name(1), "L1D-miss");
        assert_eq!(pmu_event_name(2), "LLC-miss");
        assert_eq!(pmu_event_name(3), "branch-miss");
        assert_eq!(pmu_event_name(4), "DTLB-miss");
        assert_eq!(pmu_event_name(5), "IBS-Op");
        assert_eq!(pmu_event_name(6), "IBS-Fetch");
        assert_eq!(pmu_event_name(7), "major-pagefault");
        assert_eq!(pmu_event_name(8), "cpu-migration");
        assert_eq!(pmu_event_name(9), "alignment-fault");
    }

    #[test]
    fn test_pmu_event_name_unknown() {
        assert_eq!(pmu_event_name(10), "pmu");
        assert_eq!(pmu_event_name(255), "pmu");
    }

    #[test]
    fn test_fmt_ns_nanoseconds() {
        assert_eq!(fmt_ns(0), "0ns");
        assert_eq!(fmt_ns(999), "999ns");
    }

    #[test]
    fn test_fmt_ns_microseconds() {
        assert_eq!(fmt_ns(1_000), "1.0\u{00B5}s");
        assert_eq!(fmt_ns(999_999), "1000.0\u{00B5}s");
    }

    #[test]
    fn test_fmt_ns_milliseconds() {
        assert_eq!(fmt_ns(1_000_000), "1.00ms");
        assert_eq!(fmt_ns(999_999_999), "1000.00ms");
    }

    #[test]
    fn test_fmt_ns_seconds() {
        assert_eq!(fmt_ns(1_000_000_000), "1.000s");
        assert_eq!(fmt_ns(2_500_000_000), "2.500s");
    }

    #[test]
    fn test_trace_event_serialization_complete_event() {
        let event = TraceEvent {
            name: "test_region".into(),
            cat: "region",
            ph: "X",
            ts: 100.0,
            dur: 50.0,
            pid: 42,
            tid: 7,
            s: None,
            args: TraceArgs {
                cycles: Some(1000),
                instructions: Some(2000),
                ..Default::default()
            },
        };

        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"ph\":\"X\""));
        assert!(json.contains("\"name\":\"test_region\""));
        assert!(json.contains("\"ts\":100.0"));
        assert!(json.contains("\"dur\":50.0"));
        assert!(json.contains("\"pid\":42"));
        assert!(json.contains("\"tid\":7"));
        assert!(json.contains("\"cycles\":1000"));
        assert!(json.contains("\"instructions\":2000"));
        // "s" field should not appear for non-instant events
        assert!(!json.contains("\"s\":"));
    }

    #[test]
    fn test_trace_event_serialization_instant_event() {
        let event = TraceEvent {
            name: "sample:cycles".into(),
            cat: "pmu",
            ph: "i",
            ts: 200.0,
            dur: 0.0,
            pid: 1,
            tid: 5,
            s: Some("t"),
            args: TraceArgs {
                ip: Some("0xdeadbeef".into()),
                event_type: Some("cycles"),
                ..Default::default()
            },
        };

        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"ph\":\"i\""));
        assert!(json.contains("\"s\":\"t\""));
        assert!(json.contains("\"ip\":\"0xdeadbeef\""));
        assert!(json.contains("\"event_type\":\"cycles\""));
        assert!(json.contains("\"dur\":0.0"));
    }

    #[test]
    fn test_trace_event_serialization_metadata_event() {
        let event = TraceEvent {
            name: "process_name".into(),
            cat: "__metadata",
            ph: "M",
            ts: 0.0,
            dur: 0.0,
            pid: 42,
            tid: 0,
            s: None,
            args: TraceArgs {
                name: Some("my-app".into()),
                ..Default::default()
            },
        };

        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"ph\":\"M\""));
        assert!(json.contains("\"name\":\"my-app\""), "json: {}", json);
    }

    #[test]
    fn test_trace_event_empty_args_skipped() {
        let event = TraceEvent {
            name: "test".into(),
            cat: "region",
            ph: "X",
            ts: 0.0,
            dur: 1.0,
            pid: 1,
            tid: 1,
            s: None,
            args: TraceArgs::default(),
        };

        let json = serde_json::to_string(&event).unwrap();
        // Empty args should be skipped entirely
        assert!(!json.contains("\"args\""), "empty args should be skipped: {}", json);
    }

    #[test]
    fn test_trace_event_sense_data_serialization() {
        let event = TraceEvent {
            name: "compute".into(),
            cat: "region",
            ph: "X",
            ts: 0.0,
            dur: 100.0,
            pid: 1,
            tid: 1,
            s: None,
            args: TraceArgs {
                page_faults_minor: Some(5),
                ctx_switches_voluntary: Some(2),
                io_read_bytes: Some(4096),
                ..Default::default()
            },
        };

        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"page_faults_minor\":5"));
        assert!(json.contains("\"ctx_switches_voluntary\":2"));
        assert!(json.contains("\"io_read_bytes\":4096"));
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_empty() {
        let tl = crate::timeline::Timeline::default();
        // Empty timeline should produce valid JSON (empty array)
        let result = generate_chrome_trace_from_timeline(&tl);
        assert!(result.is_ok());
        let json = result.unwrap();
        // Should be valid JSON parseable back
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        // Only metadata event for process name (no thread metadata since tids is empty)
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["ph"], "M");
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_with_events() {
        use crate::timeline::{Timeline, TimelineEvent, TimelineEventKind};

        let tl = Timeline {
            events: vec![
                TimelineEvent {
                    ts_ns: 1_000_000,
                    end_ns: 2_000_000,
                    tid: 100,
                    kind: TimelineEventKind::Region {
                        name_id: 0,
                        name: "test_fn".into(),
                        depth: 1,
                    },
                },
                TimelineEvent {
                    ts_ns: 1_500_000,
                    end_ns: 1_500_000,
                    tid: 100,
                    kind: TimelineEventKind::PmuSample {
                        ip: 0xDEAD,
                        event_type: 0,
                    },
                },
            ],
            start_ns: 1_000_000,
            end_ns: 2_000_000,
            tids: vec![100],
            region_names: vec!["test_fn".into()],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();

        // 1 process metadata + 1 thread metadata + 1 region + 1 PMU sample = 4
        assert_eq!(parsed.len(), 4, "expected 4 events, got {}: {:?}", parsed.len(), parsed);

        // Find the region event
        let region = parsed.iter().find(|e| e["cat"] == "region").unwrap();
        assert_eq!(region["name"], "test_fn");
        assert_eq!(region["ph"], "X");
        assert_eq!(region["ts"], 0.0); // relative to t0
        assert_eq!(region["dur"], 1000.0); // 1ms in microseconds
        assert_eq!(region["tid"], 100);
        // wall_time_ns should be present in args
        assert_eq!(region["args"]["wall_time_ns"], 1_000_000);
        assert_eq!(region["args"]["depth"], 1);

        // Find the PMU sample event
        let pmu = parsed.iter().find(|e| e["cat"] == "pmu").unwrap();
        assert_eq!(pmu["ph"], "i");
        assert_eq!(pmu["s"], "t"); // thread scope
        assert_eq!(pmu["dur"], 0.0);
        assert_eq!(pmu["args"]["ip"], "0xdead");
        assert_eq!(pmu["args"]["event_type"], "cycles");
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_offcpu() {
        use crate::timeline::{Timeline, TimelineEvent, TimelineEventKind};

        let tl = Timeline {
            events: vec![TimelineEvent {
                ts_ns: 5_000_000,
                end_ns: 6_000_000,
                tid: 200,
                kind: TimelineEventKind::OffCpu {
                    off_cpu_ns: 1_000_000,
                    on_cpu: 3,
                },
            }],
            start_ns: 5_000_000,
            end_ns: 6_000_000,
            tids: vec![200],
            region_names: vec![],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();

        let offcpu = parsed.iter().find(|e| e["cat"] == "sched").unwrap();
        assert_eq!(offcpu["ph"], "X");
        assert_eq!(offcpu["args"]["off_cpu_ns"], 1_000_000);
        assert_eq!(offcpu["args"]["on_cpu"], 3);
        // Should NOT have cycles field (was the old bug)
        assert!(offcpu["args"]["cycles"].is_null());
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_syscall() {
        use crate::timeline::{Timeline, TimelineEvent, TimelineEventKind};

        let tl = Timeline {
            events: vec![TimelineEvent {
                ts_ns: 10_000_000,
                end_ns: 10_500_000,
                tid: 300,
                kind: TimelineEventKind::Syscall {
                    nr: 1,
                    name: "write".into(),
                    duration_ns: 500_000,
                },
            }],
            start_ns: 10_000_000,
            end_ns: 10_500_000,
            tids: vec![300],
            region_names: vec![],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();

        let syscall = parsed.iter().find(|e| e["cat"] == "syscall").unwrap();
        assert_eq!(syscall["args"]["syscall"], "write");
        assert_eq!(syscall["args"]["syscall_nr"], 1);
        assert_eq!(syscall["args"]["wall_time_ns"], 500_000);
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_lock() {
        use crate::timeline::{Timeline, TimelineEvent, TimelineEventKind};

        let tl = Timeline {
            events: vec![TimelineEvent {
                ts_ns: 20_000_000,
                end_ns: 20_100_000,
                tid: 400,
                kind: TimelineEventKind::Lock {
                    futex_addr: 0x7fff_1234,
                    wait_ns: 100_000,
                },
            }],
            start_ns: 20_000_000,
            end_ns: 20_100_000,
            tids: vec![400],
            region_names: vec![],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();

        let lock = parsed.iter().find(|e| e["cat"] == "lock").unwrap();
        assert_eq!(lock["args"]["futex_addr"], "0x7fff1234");
        assert_eq!(lock["args"]["futex_wait_ns"], 100_000);
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_zero_dur_skipped() {
        use crate::timeline::{Timeline, TimelineEvent, TimelineEventKind};

        let tl = Timeline {
            events: vec![TimelineEvent {
                ts_ns: 1_000_000,
                end_ns: 1_000_000, // zero duration
                tid: 1,
                kind: TimelineEventKind::Region {
                    name_id: 0,
                    name: "zero_dur".into(),
                    depth: 0,
                },
            }],
            start_ns: 1_000_000,
            end_ns: 1_000_000,
            tids: vec![1],
            region_names: vec!["zero_dur".into()],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();

        // Should have metadata events only, region with zero dur skipped
        assert!(
            parsed.iter().all(|e| e["cat"] != "region"),
            "zero-duration regions should be skipped"
        );
    }

    #[test]
    fn test_generate_chrome_trace_from_timeline_metadata_events() {
        use crate::timeline::Timeline;

        let tl = Timeline {
            events: vec![],
            start_ns: 0,
            end_ns: 0,
            tids: vec![10, 20, 30],
            region_names: vec![],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();

        // 1 process_name + 3 thread_name = 4 metadata events
        let meta_events: Vec<_> = parsed.iter().filter(|e| e["ph"] == "M").collect();
        assert_eq!(meta_events.len(), 4, "expected 4 metadata events");

        // Check process name
        let proc_name = meta_events
            .iter()
            .find(|e| e["name"] == "process_name")
            .unwrap();
        assert!(proc_name["args"]["name"].is_string());

        // Check thread names
        let thread_names: Vec<_> = meta_events
            .iter()
            .filter(|e| e["name"] == "thread_name")
            .collect();
        assert_eq!(thread_names.len(), 3);
    }

    #[test]
    fn test_flatten_tree_with_counters() {
        use crate::regions::{RegionCounters, RegionNode, SenseDelta};

        let node = RegionNode {
            name: "hot_function".into(),
            call_count: 5,
            counters: RegionCounters {
                wall_time_ns: 10_000_000, // 10ms
                cycles: 30_000_000,
                instructions: 60_000_000,
                branches: 5_000_000,
                branch_misses: 50_000,
                l1d_misses: 1_000,
                llc_misses: 100,
                alloc_count: 42,
                alloc_bytes: 8192,
                dealloc_count: 40,
                dealloc_bytes: 7680,
                senses: SenseDelta {
                    page_faults_minor: 3,
                    page_faults_major: 0,
                    ctx_voluntary: 1,
                    ctx_involuntary: 0,
                    futex_wait_ns: 500,
                    io_read_bytes: 4096,
                    io_write_bytes: 0,
                    disk_io_latency_ns: 0,
                },
            },
            children: vec![],
        };

        let mut events = Vec::new();
        let mut offset = 0.0;
        let pid = current_pid();
        flatten_tree(&[node], 99, pid, &mut offset, &mut events);

        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.name, "hot_function [x5]");
        assert_eq!(ev.tid, 99);
        assert_eq!(ev.ts, 0.0);
        assert!((ev.dur - 10_000.0).abs() < 0.01); // 10ms = 10000us

        let args = &ev.args;
        assert_eq!(args.cycles, Some(30_000_000));
        assert_eq!(args.instructions, Some(60_000_000));
        assert_eq!(args.branches, Some(5_000_000));
        assert_eq!(args.branch_misses, Some(50_000));
        assert_eq!(args.l1d_misses, Some(1_000));
        assert_eq!(args.llc_misses, Some(100));
        assert_eq!(args.alloc_count, Some(42));
        assert_eq!(args.alloc_bytes, Some(8192));
        assert_eq!(args.dealloc_count, Some(40));
        assert_eq!(args.dealloc_bytes, Some(7680));
        assert_eq!(args.call_count, Some(5));
        assert_eq!(args.wall_time_ns, Some(10_000_000));
        assert_eq!(args.page_faults_minor, Some(3));
        assert_eq!(args.ctx_switches_voluntary, Some(1));
        assert_eq!(args.io_read_bytes, Some(4096));
        // Zero values should be None
        assert_eq!(args.page_faults_major, None);
        assert_eq!(args.ctx_switches_involuntary, None);
        assert_eq!(args.io_write_bytes, None);
        assert_eq!(args.futex_wait_ns, Some(500));
        // IPC should be 2.0
        assert!((args.ipc.unwrap() - 2.0).abs() < 0.01);
        // branch miss rate = 50000/5000000 = 0.01 => 1.0%
        assert!((args.branch_miss_rate.unwrap() - 1.0).abs() < 0.01);
    }

    #[test]
    fn test_flatten_tree_nested_children() {
        use crate::regions::{RegionCounters, RegionNode, SenseDelta};

        let child = RegionNode {
            name: "inner".into(),
            call_count: 1,
            counters: RegionCounters {
                wall_time_ns: 3_000_000,
                ..Default::default()
            },
            children: vec![],
        };

        let parent = RegionNode {
            name: "outer".into(),
            call_count: 1,
            counters: RegionCounters {
                wall_time_ns: 10_000_000,
                ..Default::default()
            },
            children: vec![child],
        };

        let mut events = Vec::new();
        let mut offset = 0.0;
        let pid = current_pid();
        flatten_tree(&[parent], 1, pid, &mut offset, &mut events);

        assert_eq!(events.len(), 2);
        // Parent comes first
        assert_eq!(events[0].name, "outer");
        assert_eq!(events[0].ts, 0.0);
        assert!((events[0].dur - 10_000.0).abs() < 0.01);
        // Child starts within parent
        assert_eq!(events[1].name, "inner");
        assert_eq!(events[1].ts, 0.0); // child_offset starts at parent's start
        assert!((events[1].dur - 3_000.0).abs() < 0.01);
        // offset_us advances by parent's dur
        assert!((offset - 10_000.0).abs() < 0.01);
    }

    #[test]
    fn test_output_is_valid_json_array() {
        let result = generate_chrome_trace();
        assert!(result.is_ok());
        let json = result.unwrap();
        // Must parse as a JSON array
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_str(&json);
        assert!(parsed.is_ok(), "output must be valid JSON array");
    }

    #[test]
    fn test_timestamp_precision_microseconds() {
        use crate::timeline::{Timeline, TimelineEvent, TimelineEventKind};

        // 1234567ns = 1234.567us
        let tl = Timeline {
            events: vec![TimelineEvent {
                ts_ns: 1_000_000_000,
                end_ns: 1_001_234_567,
                tid: 1,
                kind: TimelineEventKind::Region {
                    name_id: 0,
                    name: "precision_test".into(),
                    depth: 0,
                },
            }],
            start_ns: 1_000_000_000,
            end_ns: 1_001_234_567,
            tids: vec![1],
            region_names: vec!["precision_test".into()],
        };

        let json_str = generate_chrome_trace_from_timeline(&tl).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();
        let region = parsed.iter().find(|e| e["cat"] == "region").unwrap();

        // ts should be 0.0 (relative to start)
        assert_eq!(region["ts"], 0.0);
        // dur should be 1234.567 microseconds
        let dur = region["dur"].as_f64().unwrap();
        assert!(
            (dur - 1234.567).abs() < 0.001,
            "expected ~1234.567us, got {}",
            dur
        );
    }
}

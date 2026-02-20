//! Chrome Trace format export (Perfetto / chrome://tracing compatible).
//!
//! Emits the JSON Array Format: `[{"ph":"X","name":"sort","ts":0,"dur":1234,...}]`
//!
//! Two modes:
//! - **With Timeline**: uses real CLOCK_MONOTONIC timestamps from the unified
//!   timeline, including regions, off-CPU, syscalls, and locks.
//! - **Fallback**: synthetic sequential timestamps from the region tree.
//!
//! Open the output in:
//! - https://ui.perfetto.dev/ (drag & drop the .json file)
//! - chrome://tracing (paste URL or load file)

/// A single Chrome Trace event.
#[cfg(feature = "profiling")]
#[derive(serde::Serialize)]
struct TraceEvent {
    /// Event name (region name)
    name: String,
    /// Category
    cat: &'static str,
    /// Phase: "X" = complete event (has start + duration)
    ph: &'static str,
    /// Start timestamp in microseconds
    ts: f64,
    /// Duration in microseconds
    dur: f64,
    /// Process ID
    pid: u64,
    /// Thread ID
    tid: u64,
    /// Additional metadata shown on hover in Perfetto
    #[serde(skip_serializing_if = "TraceArgs::is_empty")]
    args: TraceArgs,
}

#[cfg(feature = "profiling")]
#[derive(serde::Serialize, Default)]
struct TraceArgs {
    #[serde(skip_serializing_if = "Option::is_none")]
    ipc: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cycles: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_miss_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l1d_misses: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    llc_misses: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_misses: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    syscall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    futex_addr: Option<String>,
}

#[cfg(feature = "profiling")]
impl TraceArgs {
    fn is_empty(&self) -> bool {
        self.ipc.is_none()
            && self.cycles.is_none()
            && self.l1d_misses.is_none()
            && self.syscall.is_none()
            && self.futex_addr.is_none()
    }
}

/// Generate Chrome Trace from a unified Timeline (real timestamps).
///
/// Each timeline event becomes a trace event with actual CLOCK_MONOTONIC
/// timestamps, giving accurate thread-level parallelism in Perfetto.
#[cfg(feature = "profiling")]
pub fn generate_chrome_trace_from_timeline(
    timeline: &crate::timeline::Timeline,
) -> Result<String, String> {
    use crate::timeline::TimelineEventKind;

    let t0 = timeline.start_ns;
    let mut events: Vec<TraceEvent> = Vec::with_capacity(timeline.events.len());

    for ev in &timeline.events {
        let ts_us = (ev.ts_ns - t0) as f64 / 1000.0;
        let dur_ns = ev.end_ns.saturating_sub(ev.ts_ns);
        let dur_us = dur_ns as f64 / 1000.0;

        let (name, cat, ph, args) = match &ev.kind {
            TimelineEventKind::Region { name, .. } => {
                if dur_ns == 0 { continue; }
                (name.clone(), "region", "X", TraceArgs::default())
            }
            TimelineEventKind::OffCpu { off_cpu_ns, .. } => {
                if dur_ns == 0 { continue; }
                let mut args = TraceArgs::default();
                args.cycles = Some(*off_cpu_ns);
                (
                    format!("off-cpu ({})", fmt_ns(*off_cpu_ns)),
                    "sched",
                    "X",
                    args,
                )
            }
            TimelineEventKind::Syscall {
                name, duration_ns, ..
            } => {
                if dur_ns == 0 { continue; }
                let mut args = TraceArgs::default();
                args.syscall = Some(name.clone());
                (
                    format!("{} ({})", name, fmt_ns(*duration_ns)),
                    "syscall",
                    "X",
                    args,
                )
            }
            TimelineEventKind::Lock {
                futex_addr,
                wait_ns,
            } => {
                if dur_ns == 0 { continue; }
                let mut args = TraceArgs::default();
                args.futex_addr = Some(format!("0x{:x}", futex_addr));
                (
                    format!("lock wait ({})", fmt_ns(*wait_ns)),
                    "lock",
                    "X",
                    args,
                )
            }
            // PMU samples → Perfetto instant events ("i" phase, thread scope)
            TimelineEventKind::PmuSample { ip, event_type } => {
                let etype = match event_type {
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
                };
                let mut args = TraceArgs::default();
                args.cycles = Some(*ip); // stash IP in cycles field for tooltip
                (format!("sample:{}", etype), "pmu", "i", args)
            }
        };

        events.push(TraceEvent {
            name,
            cat,
            ph,
            ts: ts_us,
            dur: if ph == "i" { 0.0 } else { dur_us.max(0.001) },
            pid: 1,
            tid: ev.tid as u64,
            args,
        });
    }

    serde_json::to_string_pretty(&events)
        .map_err(|e| format!("Chrome trace serialization failed: {}", e))
}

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
#[cfg(feature = "profiling")]
pub fn generate_chrome_trace() -> Result<String, String> {
    let registry = crate::regions::RegionRegistry::global();
    let per_thread = registry.per_thread_trees();

    let mut events: Vec<TraceEvent> = Vec::new();

    for (tid, tree) in &per_thread {
        let mut offset_us = 0.0;
        flatten_tree(&tree.children, *tid, &mut offset_us, &mut events);
    }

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
#[cfg(feature = "profiling")]
fn flatten_tree(
    children: &[crate::regions::RegionNode],
    tid: u64,
    offset_us: &mut f64,
    events: &mut Vec<TraceEvent>,
) {
    for node in children {
        let dur_us = node.counters.wall_time_ns as f64 / 1000.0;
        let start_us = *offset_us;

        let ipc = node.counters.ipc();
        let bmr = node.counters.branch_miss_rate();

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
            pid: 1,
            tid,
            args: TraceArgs {
                ipc: if ipc > 0.0 {
                    Some((ipc * 100.0).round() / 100.0)
                } else {
                    None
                },
                cycles: if node.counters.cycles > 0 {
                    Some(node.counters.cycles)
                } else {
                    None
                },
                instructions: if node.counters.instructions > 0 {
                    Some(node.counters.instructions)
                } else {
                    None
                },
                branch_miss_rate: if bmr > 0.0 {
                    Some((bmr * 10000.0).round() / 100.0)
                } else {
                    None
                },
                l1d_misses: if node.counters.l1d_misses > 0 {
                    Some(node.counters.l1d_misses)
                } else {
                    None
                },
                llc_misses: if node.counters.llc_misses > 0 {
                    Some(node.counters.llc_misses)
                } else {
                    None
                },
                branch_misses: if node.counters.branch_misses > 0 {
                    Some(node.counters.branch_misses)
                } else {
                    None
                },
                alloc_count: if node.counters.alloc_count > 0 {
                    Some(node.counters.alloc_count)
                } else {
                    None
                },
                alloc_bytes: if node.counters.alloc_bytes > 0 {
                    Some(node.counters.alloc_bytes)
                } else {
                    None
                },
                call_count: if node.call_count > 1 {
                    Some(node.call_count)
                } else {
                    None
                },
                ..Default::default()
            },
        });

        let mut child_offset = start_us;
        flatten_tree(&node.children, tid, &mut child_offset, events);
        *offset_us += dur_us;
    }
}

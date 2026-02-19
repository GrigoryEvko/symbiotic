//! Chrome Trace format export (Perfetto / chrome://tracing compatible).
//!
//! Emits the JSON Array Format: `[{"ph":"X","name":"sort","ts":0,"dur":1234,...}]`
//!
//! Each profiled region becomes a "complete" event (`ph: "X"`) with:
//! - `name`: region name
//! - `ts`: start timestamp in microseconds
//! - `dur`: duration in microseconds
//! - `pid`: process ID (always 1 for single-process)
//! - `tid`: thread ID
//! - `args`: hardware metrics (IPC, cache misses, etc.)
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
    /// Category (always "region" for our events)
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
    alloc_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_count: Option<u64>,
}

#[cfg(feature = "profiling")]
impl TraceArgs {
    fn is_empty(&self) -> bool {
        self.ipc.is_none()
            && self.cycles.is_none()
            && self.l1d_misses.is_none()
    }
}

/// Generate Chrome Trace events from the region registry.
///
/// Returns a JSON string in the Chrome Trace Array Format.
#[cfg(feature = "profiling")]
pub fn generate_chrome_trace() -> Result<String, String> {
    let registry = crate::regions::RegionRegistry::global();
    let per_thread = registry.per_thread_trees();

    let mut events: Vec<TraceEvent> = Vec::new();

    for (tid, tree) in &per_thread {
        // Each thread's regions are laid out sequentially.
        // We assign timestamps based on wall_time_ns, starting from 0.
        let mut offset_us = 0.0;
        flatten_tree(&tree.children, *tid, &mut offset_us, &mut events);
    }

    serde_json::to_string_pretty(&events)
        .map_err(|e| format!("Chrome trace serialization failed: {}", e))
}

/// Write Chrome Trace JSON to a file.
#[cfg(feature = "profiling")]
pub fn write_chrome_trace(path: &std::path::Path) -> Result<(), String> {
    use std::io::Write;
    let json = generate_chrome_trace()?;
    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("Failed to create {}: {}", path.display(), e))?;
    file.write_all(json.as_bytes())
        .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    Ok(())
}

/// Recursively flatten the region tree into trace events.
///
/// Children are placed sequentially within the parent's duration,
/// creating a nested timeline view in Perfetto.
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
                ipc: if ipc > 0.0 { Some((ipc * 100.0).round() / 100.0) } else { None },
                cycles: if node.counters.cycles > 0 { Some(node.counters.cycles) } else { None },
                instructions: if node.counters.instructions > 0 { Some(node.counters.instructions) } else { None },
                branch_miss_rate: if bmr > 0.0 { Some((bmr * 10000.0).round() / 100.0) } else { None },
                l1d_misses: if node.counters.l1d_misses > 0 { Some(node.counters.l1d_misses) } else { None },
                llc_misses: if node.counters.llc_misses > 0 { Some(node.counters.llc_misses) } else { None },
                alloc_count: if node.counters.alloc_count > 0 { Some(node.counters.alloc_count) } else { None },
                alloc_bytes: if node.counters.alloc_bytes > 0 { Some(node.counters.alloc_bytes) } else { None },
                call_count: if node.call_count > 1 { Some(node.call_count) } else { None },
            },
        });

        // Recurse into children — they sit inside the parent's time span
        let mut child_offset = start_us;
        flatten_tree(&node.children, tid, &mut child_offset, events);

        // Advance offset past this node's duration
        *offset_us += dur_us;
    }
}

//! Unified timeline — merges BPF kernel events, region timestamps, and PMU samples
//! into one sorted sequence with nanosecond precision.
//!
//! All sources use CLOCK_MONOTONIC, so events align without clock correction.
//! This is the data model powering the nsys-style swimlane visualization.

use serde::{Deserialize, Serialize};

use crate::ebpf::types::{TimelineLockEvent, TimelineSchedEvent, TimelineSyscallEvent};
use crate::regions::RegionTimestamp;

// ─── Timeline event ─────────────────────────────────────────────────────────

/// A single timeline event — span (off-CPU, syscall, lock, region) or point (PMU sample).
/// Common fields enable uniform sorting and swimlane rendering.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineEvent {
    /// Span start in CLOCK_MONOTONIC nanoseconds (or point time).
    pub ts_ns: u64,
    /// Span end (= ts_ns for point events like PMU samples).
    pub end_ns: u64,
    /// Thread that produced this event.
    pub tid: u32,
    /// Event-specific payload.
    pub kind: TimelineEventKind,
}

/// Event payload, internally tagged for clean JSON serialization.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TimelineEventKind {
    /// Thread was descheduled (from BPF sched_switch).
    OffCpu { off_cpu_ns: u64, on_cpu: u32 },
    /// Syscall completed (from BPF syscall_latency).
    Syscall {
        nr: u32,
        name: String,
        duration_ns: u64,
    },
    /// Lock contention resolved (from BPF lock_contention).
    Lock { futex_addr: u64, wait_ns: u64 },
    /// Profiled code region span.
    Region {
        name_id: u16,
        name: String,
        depth: u16,
    },
    /// PMU sample at instruction pointer (point event).
    PmuSample { ip: u64, event_type: u8 },
}

// ─── PMU sample (decoupled from line-profiler feature) ──────────────────────

/// PMU sample for timeline input. Caller converts from `sampler::TimestampedSample`.
#[derive(Clone, Copy, Debug)]
pub struct PmuSampleEvent {
    pub ts_ns: u64,
    pub ip: u64,
    pub tid: u32,
    /// 0=cycles, 1=L1D, 2=LLC, 3=branch, 4=DTLB, 5=IBS-Op, 6=IBS-Fetch, 7=pgfault, 8=migrate, 9=align
    pub event_type: u8,
}

// ─── Complete timeline ──────────────────────────────────────────────────────

/// Complete timeline snapshot — all events merged and sorted by timestamp.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Timeline {
    /// All events sorted by `ts_ns`.
    pub events: Vec<TimelineEvent>,
    /// Earliest event timestamp.
    pub start_ns: u64,
    /// Latest event end timestamp.
    pub end_ns: u64,
    /// Unique thread IDs (sorted).
    pub tids: Vec<u32>,
    /// Region name table (index = `name_id`).
    pub region_names: Vec<String>,
}

/// Hard cap for span events (regions, off-CPU, syscalls, locks).
/// These are always preserved in full — they form the structural backbone.
const MAX_SPAN_EVENTS: usize = 500_000;

/// Hard cap for PMU point events before downsampling kicks in.
/// Point events are statistical samples — thinning preserves distribution.
const MAX_PMU_EVENTS: usize = 200_000;

impl Timeline {
    /// Build a unified timeline from all available sources.
    /// All timestamps are CLOCK_MONOTONIC — zero alignment correction.
    pub fn build(sources: TimelineSources) -> Self {
        // ── Phase 1: Collect span events (structural backbone — never dropped) ──

        let span_cap = sources.sched_events.len()
            + sources.syscall_events.len()
            + sources.lock_events.len()
            + sources.region_events.len();
        let mut spans = Vec::with_capacity(span_cap.min(MAX_SPAN_EVENTS));

        for e in &sources.sched_events {
            if e.ts_ns == 0 { continue; }
            spans.push(TimelineEvent {
                ts_ns: e.ts_ns.saturating_sub(e.off_cpu_ns),
                end_ns: e.ts_ns,
                tid: e.tid,
                kind: TimelineEventKind::OffCpu {
                    off_cpu_ns: e.off_cpu_ns,
                    on_cpu: e.on_cpu,
                },
            });
        }

        for e in &sources.syscall_events {
            if e.ts_ns == 0 { continue; }
            spans.push(TimelineEvent {
                ts_ns: e.ts_ns.saturating_sub(e.duration_ns),
                end_ns: e.ts_ns,
                tid: e.tid,
                kind: TimelineEventKind::Syscall {
                    nr: e.syscall_nr,
                    name: crate::ebpf::events::syscall_name(e.syscall_nr).to_string(),
                    duration_ns: e.duration_ns,
                },
            });
        }

        for e in &sources.lock_events {
            if e.ts_ns == 0 { continue; }
            spans.push(TimelineEvent {
                ts_ns: e.ts_ns.saturating_sub(e.wait_ns),
                end_ns: e.ts_ns,
                tid: e.tid,
                kind: TimelineEventKind::Lock {
                    futex_addr: e.futex_addr,
                    wait_ns: e.wait_ns,
                },
            });
        }

        for e in &sources.region_events {
            spans.push(TimelineEvent {
                ts_ns: e.enter_ns,
                end_ns: e.exit_ns,
                tid: e.tid,
                kind: TimelineEventKind::Region {
                    name_id: e.name_id,
                    name: sources
                        .region_names
                        .get(e.name_id as usize)
                        .cloned()
                        .unwrap_or_default(),
                    depth: e.depth,
                },
            });
        }

        // Truncate spans if over hard cap (unlikely but safe)
        if spans.len() > MAX_SPAN_EVENTS {
            spans.truncate(MAX_SPAN_EVENTS);
        }

        // ── Phase 2: Collect + downsample PMU point events ──────────────

        let mut pmu_events: Vec<TimelineEvent> = sources
            .pmu_samples
            .iter()
            .map(|e| TimelineEvent {
                ts_ns: e.ts_ns,
                end_ns: e.ts_ns,
                tid: e.tid,
                kind: TimelineEventKind::PmuSample {
                    ip: e.ip,
                    event_type: e.event_type,
                },
            })
            .collect();

        // Thin PMU events if over cap — keep evenly-spaced samples
        if pmu_events.len() > MAX_PMU_EVENTS {
            pmu_events.sort_unstable_by_key(|e| e.ts_ns);
            let step = pmu_events.len() / MAX_PMU_EVENTS;
            let mut thinned = Vec::with_capacity(MAX_PMU_EVENTS);
            for (i, event) in pmu_events.iter().enumerate() {
                if i % step == 0 || i == pmu_events.len() - 1 {
                    thinned.push(event.clone());
                }
            }
            pmu_events = thinned;
        }

        // ── Phase 3: Merge and sort ─────────────────────────────────────

        let mut events = Vec::with_capacity(spans.len() + pmu_events.len());
        events.append(&mut spans);
        events.append(&mut pmu_events);
        events.sort_unstable_by_key(|e| e.ts_ns);

        // Compute time range
        let start_ns = events.first().map_or(0, |e| e.ts_ns);
        let end_ns = events
            .iter()
            .map(|e| e.end_ns.max(e.ts_ns))
            .max()
            .unwrap_or(0);

        // Collect unique TIDs
        let mut tids: Vec<u32> = events.iter().map(|e| e.tid).collect();
        tids.sort_unstable();
        tids.dedup();

        Timeline {
            events,
            start_ns,
            end_ns,
            tids,
            region_names: sources.region_names,
        }
    }

    /// Number of events in the timeline.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether the timeline is empty.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Duration of the captured time range in nanoseconds.
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

// ─── Input sources ──────────────────────────────────────────────────────────

/// All sources for building a unified timeline.
/// The caller drains each source before passing them here.
#[derive(Default)]
pub struct TimelineSources {
    pub sched_events: Vec<TimelineSchedEvent>,
    pub syscall_events: Vec<TimelineSyscallEvent>,
    pub lock_events: Vec<TimelineLockEvent>,
    pub region_events: Vec<RegionTimestamp>,
    pub pmu_samples: Vec<PmuSampleEvent>,
    pub region_names: Vec<String>,
}

impl TimelineSources {
    /// Collect from BPF timeline reader + region registry in one shot.
    ///
    /// `last_*` cursors track what's already been drained from BPF circular buffers.
    /// PMU samples must be added separately by the caller (feature-gated).
    pub fn collect(
        ebpf_timeline: Option<&crate::ebpf::timeline::TimelineReader>,
        last_sched: &mut u64,
        last_syscall: &mut u64,
        last_lock: &mut u64,
    ) -> Self {
        let (sched_events, new_sched) = ebpf_timeline
            .map_or_else(|| (Vec::new(), *last_sched), |t| t.drain_sched(*last_sched));
        let (syscall_events, new_syscall) = ebpf_timeline.map_or_else(
            || (Vec::new(), *last_syscall),
            |t| t.drain_syscall(*last_syscall),
        );
        let (lock_events, new_lock) = ebpf_timeline
            .map_or_else(|| (Vec::new(), *last_lock), |t| t.drain_lock(*last_lock));

        *last_sched = new_sched;
        *last_syscall = new_syscall;
        *last_lock = new_lock;

        let region_events = crate::regions::RegionRegistry::global().drain_timeline_events();
        let region_names = crate::regions::all_region_names();

        Self {
            sched_events,
            syscall_events,
            lock_events,
            region_events,
            pmu_samples: Vec::new(),
            region_names,
        }
    }
}

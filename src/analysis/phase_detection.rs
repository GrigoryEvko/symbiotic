//! Phase detection in workloads via change-point detection
//!
//! Classifies execution phases: Init, Compute, IO, Cleanup
//! based on metric time-series behavior changes.

use crate::analysis::{Phase, PhaseCharacteristics};
use crate::correlation::CorrelatedProfile;
use crate::metrics::MetricsSnapshot;

pub struct PhaseDetector;

impl PhaseDetector {
    pub fn new() -> Self {
        Self
    }

    pub fn detect_phases(&self, _profile: &CorrelatedProfile) -> Vec<Phase> {
        Vec::new()
    }

    /// Detect phases from a sequence of metric snapshots
    pub fn detect_from_snapshots(&self, snapshots: &[MetricsSnapshot]) -> Vec<Phase> {
        if snapshots.len() < 2 {
            return vec![];
        }

        let mut phases = Vec::new();
        let mut current_phase_start = 0u64;
        let mut current_characteristics = classify_snapshot(snapshots.first().unwrap());

        for (_i, snapshot) in snapshots.iter().enumerate().skip(1) {
            let new_chars = classify_snapshot(snapshot);
            let elapsed_ms = snapshot.duration.as_millis() as u64;

            // Detect phase change: characteristics changed significantly
            if new_chars.cpu_intensive != current_characteristics.cpu_intensive
                || new_chars.memory_intensive != current_characteristics.memory_intensive
                || new_chars.io_bound != current_characteristics.io_bound
            {
                // End current phase
                phases.push(Phase {
                    name: phase_name(&current_characteristics),
                    start_ms: current_phase_start,
                    duration_ms: elapsed_ms.saturating_sub(current_phase_start),
                    characteristics: current_characteristics.clone(),
                });

                current_phase_start = elapsed_ms;
                current_characteristics = new_chars;
            }
        }

        // Final phase
        let final_ms = snapshots.last()
            .map(|s| s.duration.as_millis() as u64)
            .unwrap_or(current_phase_start);
        phases.push(Phase {
            name: phase_name(&current_characteristics),
            start_ms: current_phase_start,
            duration_ms: final_ms.saturating_sub(current_phase_start),
            characteristics: current_characteristics,
        });

        phases
    }
}

/// Classify a single snapshot's dominant behavior
fn classify_snapshot(snapshot: &MetricsSnapshot) -> PhaseCharacteristics {
    let mut cpu_intensive = false;
    let mut memory_intensive = false;
    let mut io_bound = false;

    for (_name, data) in &snapshot.collectors {
        match data {
            crate::metrics::CollectorData::Cpu(cpu) => {
                cpu_intensive = cpu.total_usage_percent > 70.0;
            }
            crate::metrics::CollectorData::Memory(mem) => {
                memory_intensive = mem.page_faults_per_sec > 1000
                    || mem.major_faults_per_sec > 10;
            }
            crate::metrics::CollectorData::Io(io) => {
                io_bound = io.read_mb_per_sec + io.write_mb_per_sec > 100.0;
            }
            _ => {}
        }
    }

    PhaseCharacteristics { cpu_intensive, memory_intensive, io_bound }
}

fn phase_name(chars: &PhaseCharacteristics) -> String {
    if chars.io_bound {
        "IO".to_string()
    } else if chars.memory_intensive {
        "Memory-intensive".to_string()
    } else if chars.cpu_intensive {
        "Compute".to_string()
    } else {
        "Init/Idle".to_string()
    }
}

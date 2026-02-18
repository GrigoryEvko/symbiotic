//! Thread pool metrics collector (stub)
//!
//! The real thread metric collection is in `thread_cpu.rs` which reads /proc.
//! This module exists for the `ThreadCollector` type but returns an error
//! directing users to the real collector.

use crate::collectors::Collector;
use crate::metrics::CollectorData;

pub struct ThreadCollector;

impl ThreadCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for ThreadCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        // Use thread_cpu::ThreadCpuCollector for real thread metrics
        Err("Use ThreadCpuCollector for real thread metrics".to_string())
    }

    fn name(&self) -> &'static str {
        "threads"
    }

    fn reset(&mut self) {}
}

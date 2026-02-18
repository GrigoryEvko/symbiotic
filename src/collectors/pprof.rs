//! CPU profiling collector using pprof for hot function detection
//!
//! This will show us WHERE the mysterious 900% CPU is actually being used!

use crate::collectors::Collector;
use crate::metrics::{CollectorData, HotFunction};
use pprof::{ProfilerGuard, ProfilerGuardBuilder};
use std::sync::Arc;
use parking_lot::Mutex;

pub struct PprofCollector {
    guard: Option<Arc<Mutex<ProfilerGuard<'static>>>>,
    sampling_frequency: i32,
}

impl PprofCollector {
    pub fn new(frequency: i32) -> Result<Self, String> {
        Ok(Self {
            guard: None,
            sampling_frequency: frequency,
        })
    }

    pub fn start_profiling(&mut self) -> Result<(), String> {
        if self.guard.is_some() {
            return Ok(()); // Already profiling
        }

        let guard = ProfilerGuardBuilder::default()
            .frequency(self.sampling_frequency)
            .blocklist(&["libc", "libgcc", "libstdc++"])
            .build()
            .map_err(|e| format!("Failed to start profiler: {}", e))?;

        self.guard = Some(Arc::new(Mutex::new(guard)));
        Ok(())
    }

    pub fn get_hot_functions(&self, top_n: usize) -> Result<Vec<HotFunction>, String> {
        let guard = self.guard.as_ref()
            .ok_or_else(|| "Profiler not started".to_string())?;

        let guard = guard.lock();
        let report = guard.report().build()
            .map_err(|e| format!("Failed to build report: {}", e))?;

        // Parse the report to extract hot functions
        let mut functions = Vec::new();
        let mut total_samples = 0u64;

        // The pprof report contains frames with their sample counts
        for (_, count) in report.data.iter() {
            total_samples += *count as u64;
        }

        if total_samples == 0 {
            return Ok(Vec::new());
        }

        // Aggregate samples by function name
        let mut function_samples: hashbrown::HashMap<String, u64> = hashbrown::HashMap::new();

        for (frames, count) in report.data.iter() {
            if let Some(frame) = frames.frames.first() {
                // Get the function name from the frame
                // frame is a Vec<Symbol>, get first symbol's name
                let func_name = if !frame.is_empty() {
                    format!("{}", frame[0])
                } else {
                    "unknown".to_string()
                };

                *function_samples.entry(func_name).or_insert(0) += *count as u64;
            }
        }

        // Convert to HotFunction structs
        for (name, samples) in function_samples.iter() {
            let cpu_percent = (*samples as f64 / total_samples as f64) * 100.0;
            functions.push(HotFunction {
                rank: 0, // Will be set after sorting
                name: name.clone(),
                cpu_percent,
                samples: *samples,
            });
        }

        // Sort by CPU percentage and assign ranks
        functions.sort_by(|a, b| b.cpu_percent.partial_cmp(&a.cpu_percent).unwrap());
        for (i, func) in functions.iter_mut().enumerate() {
            func.rank = i + 1;
        }

        // Return top N functions
        functions.truncate(top_n);


        Ok(functions)
    }

    pub fn dump_flamegraph(&self) -> Result<Vec<u8>, String> {
        #[cfg(feature = "flamegraph")]
        {
            let guard = self.guard.as_ref()
                .ok_or_else(|| "Profiler not started".to_string())?;

            let guard = guard.lock();
            let report = guard.report().build()
                .map_err(|e| format!("Failed to build report: {}", e))?;

            let mut flamegraph_bytes = Vec::new();
            report.flamegraph(&mut flamegraph_bytes)
                .map_err(|e| format!("Failed to generate flamegraph: {}", e))?;

            Ok(flamegraph_bytes)
        }

        #[cfg(not(feature = "flamegraph"))]
        Err("Flamegraph feature not enabled".to_string())
    }
}

impl Collector for PprofCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        // Start profiling if not already started
        if self.guard.is_none() {
            self.start_profiling()?;
            // Return empty on first collection since we need time to gather samples
            return Ok(CollectorData::HotFunctions(Vec::new()));
        }

        // Get top 10 hot functions
        let hot_functions = self.get_hot_functions(10)?;

        Ok(CollectorData::HotFunctions(hot_functions))
    }

    fn name(&self) -> &'static str {
        "pprof"
    }

    fn reset(&mut self) {
        self.guard = None;
    }
}

impl Drop for PprofCollector {
    fn drop(&mut self) {
        // Profiler guard will be dropped automatically, stopping profiling
        if self.guard.is_some() {
        }
    }
}
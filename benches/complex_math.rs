//! Complex mathematical benchmark with random sampling
//! Applies the function: 1/x * (sqrt(x) + log(x)) to random samples

use deep_inspector::{init_with_config, ProfilerConfig};
use rand::prelude::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

fn mathematical_operation(x: f64) -> f64 {
    // Apply: 1/x * (sqrt(x) + log(x))
    // Handle edge cases to avoid NaN/infinity
    if x <= 0.0 || !x.is_finite() {
        return 0.0;
    }

    let sqrt_x = x.sqrt();
    let log_x = x.ln();  // natural log

    // 1/x * (sqrt(x) + log(x))
    (sqrt_x + log_x) / x
}

fn worker_thread(
    thread_id: usize,
    samples: usize,
    progress: Arc<AtomicUsize>
) -> f64 {
    let mut rng = rand::thread_rng();
    let mut accumulator = 0.0;


    for i in 0..samples {
        // Generate random number between 0.001 and 1000.0
        let x: f64 = rng.gen_range(0.001..1000.0);

        // Apply the mathematical function
        let result = mathematical_operation(x);
        accumulator += result;

        // Update progress every 1M samples
        if i % 1_000_000 == 0 {
            let current = progress.fetch_add(1_000_000, Ordering::Relaxed);
            if thread_id == 0 && i > 0 {
                println!("Progress: {} samples processed", current);
            }
        }
    }

    // Add remaining samples to progress
    let remaining = samples % 1_000_000;
    if remaining > 0 {
        progress.fetch_add(remaining, Ordering::Relaxed);
    }

    accumulator
}

fn main() {
    println!("Complex Mathematical Benchmark");
    println!("Function: 1/x * (sqrt(x) + log(x))");
    println!("========================================\n");

    // Configuration
    let num_threads = 4;
    let samples_per_thread = 10_000_000;  // 10 million samples per thread
    let total_samples = num_threads * samples_per_thread;

    // Configure profiling
    let config = ProfilerConfig {
        sample_interval_ms: 10,  // Sample every 10ms (100Hz)
        enable_perf: false,
        enable_jemalloc: false,
        enable_threads: true,
        max_samples: 50000,
        benchmark_name: "complex_math".to_string(),
        server_port: None,
        server_socket: None,
        server_grpc_port: None,
    };

    // Initialize profiling
    let profiler = init_with_config(config);

    println!("Starting benchmark:");
    println!("  Threads: {}", num_threads);
    println!("  Samples per thread: {}", samples_per_thread);
    println!("  Total samples: {}\n", total_samples);

    let start = Instant::now();
    let progress = Arc::new(AtomicUsize::new(0));

    // Spawn worker threads
    let handles: Vec<_> = (0..num_threads)
        .map(|i| {
            let progress_clone = Arc::clone(&progress);
            thread::spawn(move || {
                worker_thread(i, samples_per_thread, progress_clone)
            })
        })
        .collect();

    // Wait for all threads and collect results
    let mut total_accumulator = 0.0;
    for handle in handles {
        let result = handle.join().unwrap();
        total_accumulator += result;
    }

    let elapsed = start.elapsed();
    let total_processed = progress.load(Ordering::Relaxed);

    println!("\n========================================");
    println!("Benchmark Complete!");
    println!("  Time elapsed: {:.2?}", elapsed);
    println!("  Total samples processed: {}", total_processed);
    println!("  Samples/second: {:.0}", total_processed as f64 / elapsed.as_secs_f64());
    println!("  Final accumulator: {:.6}", total_accumulator);
    println!("  Average result: {:.6}", total_accumulator / total_processed as f64);

    // Report throughput metrics to profiler
    // Each sample is a f64 (8 bytes) input and output
    let bytes_processed = (total_processed * 16) as u64;  // 8 bytes in, 8 bytes out
    profiler.report_bytes(bytes_processed);
    profiler.report_rows(total_processed as u64);

    // Get and display the profiling report
    println!("\n========================================");
    println!("PROFILING REPORT");
    println!("========================================");
    let report = profiler.finish();
    println!("{}", report);
}
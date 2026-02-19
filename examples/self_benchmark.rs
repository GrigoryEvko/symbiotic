//! Self-benchmark — the organism profiles itself.
//!
//! Measures the cost of each sense and the full sensory capture,
//! then runs the full BenchProfiler to show the profiler profiling itself.
//!
//! Run with: cargo run --features profiling --example self_benchmark

use std::time::Instant;

fn main() {
    println!("=== Deep Inspector Self-Benchmark ===\n");
    println!("The organism observes itself observing.\n");

    // Phase 1: Measure raw sense capture times
    println!("--- Phase 1: Raw Sense Capture Latency ---\n");

    let runs = 100;

    let identity_ns = bench(runs, || {
        std::hint::black_box(deep_inspector::senses::identity::IdentitySense::capture());
    });
    println!("  Identity:   {:>8.1} us/capture  ({} runs)", identity_ns as f64 / 1000.0, runs);

    let memory_ns = bench(runs, || {
        std::hint::black_box(deep_inspector::senses::memory::MemorySense::capture());
    });
    println!("  Memory:     {:>8.1} us/capture  ({} runs)", memory_ns as f64 / 1000.0, runs);

    let files_ns = bench(runs, || {
        std::hint::black_box(deep_inspector::senses::files::FileSense::capture());
    });
    println!("  Files:      {:>8.1} us/capture  ({} runs)", files_ns as f64 / 1000.0, runs);

    let network_ns = bench(runs, || {
        std::hint::black_box(deep_inspector::senses::network::NetworkSense::capture());
    });
    println!("  Network:    {:>8.1} us/capture  ({} runs)", network_ns as f64 / 1000.0, runs);

    let scheduler_ns = bench(runs, || {
        std::hint::black_box(deep_inspector::senses::scheduler::SchedulerSense::capture());
    });
    println!("  Scheduler:  {:>8.1} us/capture  ({} runs)", scheduler_ns as f64 / 1000.0, runs);

    let full_ns = bench(runs, || {
        std::hint::black_box(deep_inspector::senses::SensorySnapshot::capture());
    });
    println!("  ─────────────────────────────────");
    println!("  Full:       {:>8.1} us/capture  ({} runs)", full_ns as f64 / 1000.0, runs);
    println!("  Overhead:   {:>8.1} us (coordinator + struct assembly)",
        (full_ns as f64 - (identity_ns + memory_ns + files_ns + network_ns + scheduler_ns) as f64) / 1000.0);

    // Phase 2: Profile some actual work through BenchProfiler
    println!("\n--- Phase 2: Full Profiler Self-Test ---\n");

    let profiler = deep_inspector::BenchProfiler::new("self-benchmark");

    // Do some work that exercises parallelism
    let data: Vec<f64> = (0..1_000_000).map(|i| (i as f64 * 0.001).sin()).collect();
    let mut chunks: Vec<Vec<f64>> = data.chunks(10_000).map(|c| c.to_vec()).collect();

    // Sort each chunk (simulates parallel work)
    for chunk in chunks.iter_mut() {
        chunk.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap());
    }

    // Reduce
    let total: f64 = chunks.iter().map(|c| c.iter().sum::<f64>()).sum();
    std::hint::black_box(total);

    // Some allocation churn
    for _ in 0..1000 {
        let v: Vec<u8> = vec![42; 4096];
        std::hint::black_box(&v);
    }

    // This triggers the full report including all senses
    profiler.report();

    println!("\nSelf-benchmark complete.");
}

/// Run `f` `n` times and return median nanoseconds per call.
fn bench(n: usize, f: impl Fn()) -> u64 {
    // Warmup
    for _ in 0..3 {
        f();
    }

    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f();
        times.push(start.elapsed().as_nanos() as u64);
    }

    times.sort();
    times[n / 2] // median
}

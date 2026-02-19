//! Recursive self-benchmark — the organism profiles itself profiling itself.
//!
//! Each nesting level creates a BenchProfiler + RegionGuard, measures the cost
//! of the inner profiler's report(), and shows the observer effect: how much
//! overhead each layer of observation adds.
//!
//! Run with: cargo run --features profiling --example self_benchmark

use std::time::Instant;

const MAX_DEPTH: usize = 3;

fn main() {
    println!("=== Deep Inspector Recursive Self-Benchmark ===\n");
    println!("Nesting {} levels deep. The organism observes itself", MAX_DEPTH);
    println!("observing itself observing itself...\n");

    // Phase 1: Raw sense latency (flat, no nesting)
    println!("--- Phase 1: Raw Sense Capture Latency ---\n");

    let runs = 100;

    let identity_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::identity::IdentitySense::capture());
    });
    println!("  Identity:   {:>8.1} us/capture", identity_ns as f64 / 1000.0);

    let memory_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::memory::MemorySense::capture());
    });
    println!("  Memory:     {:>8.1} us/capture", memory_ns as f64 / 1000.0);

    let files_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::files::FileSense::capture());
    });
    println!("  Files:      {:>8.1} us/capture", files_ns as f64 / 1000.0);

    let network_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::network::NetworkSense::capture());
    });
    println!("  Network:    {:>8.1} us/capture", network_ns as f64 / 1000.0);

    let scheduler_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::scheduler::SchedulerSense::capture());
    });
    println!("  Scheduler:  {:>8.1} us/capture", scheduler_ns as f64 / 1000.0);

    let full_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::SensorySnapshot::capture());
    });
    println!("  ─────────────────────────────────");
    println!("  Full:       {:>8.1} us/capture", full_ns as f64 / 1000.0);

    // Phase 2: Recursive profiling
    println!("\n--- Phase 2: Recursive Self-Profiling (depth {}) ---\n", MAX_DEPTH);
    println!("Each level profiles the level below it.");
    println!("The outermost level captures the total cost of all inner profilers.\n");

    let mut level_times = Vec::new();
    recursive_profile(0, &mut level_times);

    // Phase 3: Observer effect analysis
    // level_times[0] = outermost (depth 0, includes all overhead)
    // level_times[last] = deepest (base case, pure work)
    println!("\n--- Phase 3: Observer Effect Analysis ---\n");
    println!("  {:>7}  {:>12}  {:>12}  {:>14}", "Depth", "Wall Time", "Layer Cost", "Description");
    println!("  {}  {}  {}  {}", "─".repeat(7), "─".repeat(12), "─".repeat(12), "─".repeat(30));

    let n = level_times.len();
    let base_work_ms = if n > 0 { level_times[n - 1] } else { 0.0 };

    for i in 0..n {
        let depth = i;
        let time_ms = level_times[i];
        // Layer cost = what THIS level added beyond the level inside it
        let layer_cost = if i < n - 1 {
            time_ms - level_times[i + 1]
        } else {
            time_ms // base case: pure work
        };
        let desc = if i == n - 1 {
            "pure work (base case)"
        } else {
            "profiler overhead (report + senses)"
        };
        println!("  {:>7}  {:>9.2} ms  {:>9.2} ms  {}",
            depth, time_ms, layer_cost, desc);
    }

    if n > 1 {
        let total_overhead = level_times[0] - base_work_ms;
        let overhead_pct = total_overhead / base_work_ms * 100.0;
        let per_level = total_overhead / (n - 1) as f64;
        println!("\n  Base work (depth {}):   {:.2} ms", n - 1, base_work_ms);
        println!("  Total observer effect: {:.2} ms ({:.1}% of base work)", total_overhead, overhead_pct);
        println!("  Per-level overhead:    {:.2} ms/level", per_level);
        println!("  Observation layers:    {}", n - 1);
    }

    println!("\nRecursive self-benchmark complete.");
}

/// Recursive profiler — each level wraps the level below.
///
/// At MAX_DEPTH (base case): does actual compute work.
/// At every level: creates a BenchProfiler + RegionGuard, calls the next level,
/// then the profiler reports on drop (which is work the parent level measures).
fn recursive_profile(depth: usize, level_times: &mut Vec<f64>) {
    // Static region names (RegionGuard needs &str)
    static NAMES: [&str; 8] = [
        "depth_0", "depth_1", "depth_2", "depth_3",
        "depth_4", "depth_5", "depth_6", "depth_7",
    ];

    let _region_name = NAMES.get(depth).copied().unwrap_or("depth_N");
    let profiler_name = format!("recursive-depth-{}", depth);

    println!("{}[depth {}] Creating profiler...",
        "  ".repeat(depth), depth);

    let start = Instant::now();

    // Create profiler at this level — starts background collector
    let profiler = deep_inspector::BenchProfiler::new(&profiler_name);

    // Create region guard — PMU counters start counting
    #[cfg(feature = "profiling")]
    let _region = deep_inspector::RegionGuard::new(_region_name);

    if depth < MAX_DEPTH {
        // Recurse: the inner profiler's report() is "work" we measure
        recursive_profile(depth + 1, level_times);
    } else {
        // Base case: actual compute work
        println!("{}[depth {}] === BASE CASE: doing real work ===",
            "  ".repeat(depth), depth);

        do_work();
    }

    // Drop region guard before profiler reports (so our region ends cleanly)
    #[cfg(feature = "profiling")]
    drop(_region);

    // Profiler reports — this is itself expensive work (senses, display, etc.)
    // Parent level's profiler captures this cost
    println!("\n{}[depth {}] Reporting...\n", "  ".repeat(depth), depth);
    profiler.report();

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    // Store times from base case outward so index 0 = deepest (pure work)
    // We insert at the front so level_times[0] is always the base case
    level_times.insert(0, elapsed_ms);

    println!("{}[depth {}] Total time at this level: {:.2} ms\n",
        "  ".repeat(depth), depth, elapsed_ms);
}

/// The actual workload at the deepest nesting level.
fn do_work() {
    // Sort 1M floats — enough to take a few ms
    let mut data: Vec<f64> = (0..1_000_000)
        .map(|i| (i as f64 * 0.001).sin())
        .collect();
    data.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap());
    std::hint::black_box(&data);

    // Allocation churn
    for _ in 0..5000 {
        let v: Vec<u8> = vec![42; 4096];
        std::hint::black_box(&v);
    }

    // Some math
    let total: f64 = data.iter().sum();
    std::hint::black_box(total);
}

/// Benchmark helper: returns median nanoseconds per call.
fn bench_fn(n: usize, f: impl Fn()) -> u64 {
    for _ in 0..3 { f(); } // warmup
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f();
        times.push(start.elapsed().as_nanos() as u64);
    }
    times.sort();
    times[n / 2]
}

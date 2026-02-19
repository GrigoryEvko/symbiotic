//! Pathological workload — intentionally awful code for profiler testing.
//!
//! Each region exhibits a distinct hardware bottleneck:
//! - branch_hell:   ~50% branch misprediction rate (random if/else)
//! - cache_thrash:  LLC misses on every access (random stride in 256MB)
//! - compute_bound: pure ALU saturation (no memory, no branches)
//! - lock_storm:    mutex contention across threads
//!
//! Run with the query server to poke it live:
//!   SYMBIOT_PORT=9876 cargo run --example pathological \
//!       --release --features "profiling,server,pmu"
//!
//!   curl localhost:9876/pmu
//!   curl localhost:9876/regions
//!   curl localhost:9876/senses

use deep_inspector::{BenchProfiler, region};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Barrier;
use std::time::{Duration, Instant};

// ── Configuration ──────────────────────────────────────────────────────

const DEFAULT_DURATION_SECS: u64 = 30;
/// 32M entries × 8 bytes = 256 MB (larger than most L3 caches)
const CACHE_ARRAY_SIZE: usize = 32 * 1024 * 1024;
const BRANCH_ITERS: usize = 2_000_000;
const COMPUTE_ITERS: usize = 4_000_000;
const LOCK_THREADS: usize = 8;
const LOCK_OPS_PER_THREAD: usize = 200_000;

// ── Simple xorshift64 PRNG (no rand dependency) ───────────────────────

#[inline(always)]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

// ── Workloads ──────────────────────────────────────────────────────────

/// 50/50 unpredictable branches → ~50% branch misprediction rate.
/// The CPU's pattern predictor can't learn random coin flips.
fn branch_hell() -> u64 {
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let mut sum: u64 = 0;
    for _ in 0..BRANCH_ITERS {
        let r = xorshift64(&mut rng);
        // Unpredictable 50/50 branch
        if r & 1 == 0 {
            sum = sum.wrapping_add(r);
        } else {
            sum = sum.wrapping_sub(r);
        }
        // Second unpredictable branch (different bit)
        if r & 0x8000 != 0 {
            sum = sum.wrapping_mul(3);
        } else {
            sum = sum.wrapping_add(7);
        }
    }
    sum
}

/// Random access into 256 MB array — virtually every load misses LLC.
/// Sequential prefetcher can't help with random strides.
fn cache_thrash(data: &[u64]) -> u64 {
    let mask = data.len() - 1; // Power-of-2 for fast modulo
    let mut rng: u64 = 0xCAFE_BABE_1234_5678;
    let mut sum: u64 = 0;
    for _ in 0..BRANCH_ITERS {
        let idx = xorshift64(&mut rng) as usize & mask;
        // SAFETY: mask guarantees idx < data.len()
        sum = sum.wrapping_add(unsafe { *data.get_unchecked(idx) });
    }
    sum
}

/// Pure compute — polynomial evaluation with no memory traffic.
/// High IPC, near-zero cache misses, zero branch misses.
fn compute_bound() -> f64 {
    let mut x: f64 = 0.001;
    let mut acc: f64 = 0.0;
    for _ in 0..COMPUTE_ITERS {
        // Horner's method: 5 FMAs, all register-to-register
        let poly = ((((1.23 * x + 4.56) * x - 7.89) * x + 0.12) * x - 3.45) * x + 6.78;
        acc += poly;
        x += 0.000001;
    }
    acc
}

/// Multiple threads fighting over a single mutex — lock contention.
/// The mutex bounces between cores, causing coherency traffic.
fn lock_storm() -> u64 {
    let counter = std::sync::Mutex::new(0u64);
    let barrier = Barrier::new(LOCK_THREADS);

    std::thread::scope(|s| {
        for _ in 0..LOCK_THREADS {
            s.spawn(|| {
                barrier.wait(); // All start simultaneously
                for _ in 0..LOCK_OPS_PER_THREAD {
                    let mut guard = counter.lock().unwrap();
                    *guard = guard.wrapping_add(1);
                    // Tiny critical section — maximizes lock/unlock overhead
                }
            });
        }
    });

    let result = *counter.lock().unwrap();
    result
}

/// False sharing — threads write to adjacent AtomicU64s on the same cache line.
/// Each write invalidates the line on all other cores.
fn false_sharing_storm() -> u64 {
    // 8 counters packed in 64 bytes = 1 cache line
    let counters: Vec<AtomicU64> = (0..LOCK_THREADS).map(|_| AtomicU64::new(0)).collect();
    let barrier = Barrier::new(LOCK_THREADS);

    std::thread::scope(|s| {
        for i in 0..LOCK_THREADS {
            let ctr = &counters[i];
            let neighbor = &counters[(i + 1) % LOCK_THREADS];
            let barrier_ref = &barrier;
            s.spawn(move || {
                barrier_ref.wait();
                for _ in 0..LOCK_OPS_PER_THREAD {
                    ctr.fetch_add(1, Ordering::Relaxed);
                    // Read neighbor's counter — cross-core invalidation
                    black_box(neighbor.load(Ordering::Relaxed));
                }
            });
        }
    });

    counters.iter().map(|c| c.load(Ordering::Relaxed)).sum()
}

// ── Main loop ──────────────────────────────────────────────────────────

fn main() {
    let duration_secs = std::env::var("DURATION")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_DURATION_SECS);

    println!("Pathological workload — running for {}s", duration_secs);
    println!("Allocating {} MB array for cache thrashing...",
        CACHE_ARRAY_SIZE * 8 / (1024 * 1024));

    // Pre-allocate the huge array (one-time cost)
    let cache_data: Vec<u64> = (0..CACHE_ARRAY_SIZE as u64).collect();
    assert!(CACHE_ARRAY_SIZE.is_power_of_two(), "CACHE_ARRAY_SIZE must be power of 2");

    // Start the profiler (and query server if SYMBIOT_PORT is set)
    let _profiler = BenchProfiler::new("pathological");

    let deadline = Instant::now() + Duration::from_secs(duration_secs);
    let mut iteration = 0u64;
    let mut last_report = Instant::now();

    while Instant::now() < deadline {
        let r1 = region!("branch_hell", branch_hell());
        black_box(r1);

        let r2 = region!("cache_thrash", cache_thrash(&cache_data));
        black_box(r2);

        let r3 = region!("compute_bound", compute_bound());
        black_box(r3);

        let r4 = region!("lock_storm", lock_storm());
        black_box(r4);

        let r5 = region!("false_sharing", false_sharing_storm());
        black_box(r5);

        iteration += 1;

        // Progress report every 5 seconds
        if last_report.elapsed() >= Duration::from_secs(5) {
            let elapsed = Instant::now().duration_since(deadline - Duration::from_secs(duration_secs));
            println!("[{:.0}s] iteration {} complete",
                elapsed.as_secs_f64(), iteration);
            last_report = Instant::now();
        }
    }

    println!("Completed {} iterations in {}s", iteration, duration_secs);
    // BenchProfiler drops here → prints full report
}

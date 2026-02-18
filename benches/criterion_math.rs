//! Criterion benchmark with automatic profiling via `#[profile_bench]` macro
//!
//! This demonstrates how to use the profile_bench attribute for zero-effort profiling.

use criterion::{black_box, criterion_group, criterion_main, Criterion, BenchmarkId};
use deep_inspector::profile_bench;
use rand::prelude::*;
use std::time::Duration;

/// Mathematical operation: 1/x * (sqrt(x) + log(x))
fn mathematical_operation(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return 0.0;
    }
    let sqrt_x = x.sqrt();
    let log_x = x.ln();
    (sqrt_x + log_x) / x
}

/// Process a batch of random numbers
fn process_batch(size: usize) -> f64 {
    let mut rng = rand::thread_rng();
    let mut accumulator = 0.0;

    for _ in 0..size {
        let x: f64 = rng.gen_range(0.001..1000.0);
        let result = mathematical_operation(x);
        accumulator += result;
    }

    accumulator
}

/// Simple benchmark without profiling (for comparison)
fn bench_math_simple(c: &mut Criterion) {
    c.bench_function("math_simple", |b| {
        b.iter(|| {
            process_batch(black_box(1000))
        })
    });
}

/// Benchmark with automatic profiling - just add `#[profile_bench]`!
#[profile_bench]
fn bench_math_profiled(c: &mut Criterion) {
    let mut group = c.benchmark_group("mathematical_operations");

    // Test different batch sizes
    for size in [100, 1000, 10000].iter() {
        group.bench_with_input(
            BenchmarkId::new("batch_size", size),
            size,
            |b, &size| {
                b.iter(|| process_batch(black_box(size)))
            }
        );
    }

    group.finish();
}

/// Heavy computation benchmark
#[profile_bench]
fn bench_heavy_computation(c: &mut Criterion) {
    let mut group = c.benchmark_group("heavy_computation");
    group.measurement_time(Duration::from_secs(10));

    group.bench_function("matrix_style", |b| {
        b.iter(|| {
            let mut sum = 0.0;
            // Simulate matrix-like computation
            for i in 0..100 {
                for j in 0..100 {
                    let x = (i as f64 + 1.0) * (j as f64 + 1.0);
                    sum += mathematical_operation(x);
                }
            }
            black_box(sum)
        })
    });

    group.finish();
}

/// Quick sqrt benchmark
#[profile_bench]
fn bench_sqrt_operations(c: &mut Criterion) {
    c.bench_function("sqrt_operations", |b| {
        b.iter(|| {
            // Simple sqrt operations benchmark
            let mut sum = 0.0;
            for i in 1..=100 {
                sum += (i as f64).sqrt();
            }
            black_box(sum)
        })
    });
}

// Create benchmark groups
criterion_group!(
    benches,
    bench_math_simple,
    bench_math_profiled,
    bench_heavy_computation,
    bench_sqrt_operations
);

// Main entry point
criterion_main!(benches);
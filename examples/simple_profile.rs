//! Simple example to test the profiler

use deep_inspector::BenchProfiler;
use std::time::Duration;
use std::thread;

fn cpu_intensive_work() {
    let mut sum = 0.0;
    for i in 0..100_000_000 {
        sum += (i as f64).sqrt();
    }
    println!("Sum: {}", sum);
}

fn main() {
    println!("Starting CPU-intensive work with profiling...");

    {
        let _profiler = BenchProfiler::new("cpu_intensive_test");

        // Give profiler time to start sampling
        thread::sleep(Duration::from_millis(10));

        // Do actual work
        cpu_intensive_work();

        // Give profiler time to collect final samples
        thread::sleep(Duration::from_millis(10));

        // Profiler will report on drop
    }

    println!("Done!");
}
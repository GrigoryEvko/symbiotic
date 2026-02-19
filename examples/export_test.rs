//! Test JSON and Chrome Trace export.
//!
//! Run with: cargo run --features profiling --example export_test

#[cfg(feature = "profiling")]
fn main() {
    use deep_inspector::{RegionGuard, RegionRegistry};

    println!("=== Export Test ===\n");

    // Create some profiled regions
    {
        let _outer = RegionGuard::new("process_file");
        let mut data: Vec<f64> = (0..100_000).map(|i| (i as f64).sin()).collect();

        {
            let _parse = RegionGuard::new("parse");
            for x in data.iter_mut() {
                *x = x.abs();
            }
        }

        {
            let _sort = RegionGuard::new("sort");
            data.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap());
        }

        {
            let _reduce = RegionGuard::new("reduce");
            let total: f64 = data.iter().sum();
            std::hint::black_box(total);
        }
    }

    // Export JSON
    let json_path = std::path::Path::new("/tmp/di-export-test.json");
    let doc = deep_inspector::export::json::ExportDocument::from_snapshot(
        deep_inspector::bench_integration::BenchSnapshot {
            cpu_metrics: None,
            memory_metrics: None,
            thread_metrics: None,
            jemalloc_metrics: None,
            pipeline_metrics: None,
            cache_metrics: None,
            simd_metrics: None,
            hot_functions: None,
            offcpu_metrics: None,
            energy_metrics: None,
            bandwidth_metrics: None,
            mem_latency_metrics: None,
            process_snapshot: None,
            utilization_timeline: None,
            ebpf_snapshot: None,
            sensory_snapshot: None,
        }
    ).with_regions();

    match doc.write_json(json_path) {
        Ok(()) => println!("JSON exported to {}", json_path.display()),
        Err(e) => println!("JSON export failed: {}", e),
    }

    // Export Chrome Trace
    let trace_path = std::path::Path::new("/tmp/di-export-test-trace.json");
    match deep_inspector::export::chrome_trace::write_chrome_trace(trace_path, None) {
        Ok(()) => println!("Chrome trace exported to {}", trace_path.display()),
        Err(e) => println!("Chrome trace export failed: {}", e),
    }

    // Print the region report for reference
    RegionRegistry::global().print_report();

    // Verify Chrome trace is valid JSON
    let trace_content = std::fs::read_to_string(trace_path).expect("read trace");
    let parsed: serde_json::Value = serde_json::from_str(&trace_content).expect("parse trace JSON");
    if let Some(arr) = parsed.as_array() {
        println!("\nChrome trace: {} events", arr.len());
        for event in arr.iter().take(3) {
            println!("  {}", serde_json::to_string(event).unwrap());
        }
    }

    println!("\nOpen {} in https://ui.perfetto.dev/", trace_path.display());
}

#[cfg(not(feature = "profiling"))]
fn main() {
    eprintln!("Run with: cargo run --features profiling --example export_test");
}

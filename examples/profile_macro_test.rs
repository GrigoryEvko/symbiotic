//! Test the #[profile] attribute macro and region!() declarative macro.
//!
//! Run with: cargo run --features profiling --example profile_macro_test

use deep_inspector::profile;
use deep_inspector::region;

#[profile]
fn compute_sum(data: &[f64]) -> f64 {
    data.iter().sum()
}

#[profile(no_inline)]
fn process_data(data: &mut Vec<f64>) -> f64 {
    region!("generate", {
        for i in 0..data.len() {
            data[i] = (i as f64 * 0.7).sin();
        }
    });

    region!("sort", {
        data.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap());
    });

    region!("reduce", {
        compute_sum(data)
    })
}

#[profile]
fn allocation_test() {
    let mut vecs: Vec<Vec<u64>> = Vec::new();
    for i in 0..50 {
        let v: Vec<u64> = (0..(i + 1) * 100).collect();
        vecs.push(v);
    }
    std::hint::black_box(&vecs);
}

#[cfg(feature = "profiling")]
fn main() {
    println!("=== #[profile] Macro Test ===\n");

    // Test 1: Simple profiled function
    let mut data = vec![0.0f64; 100_000];
    let result = process_data(&mut data);
    println!("process_data result: {:.4}", result);

    // Test 2: Called multiple times
    for _ in 0..3 {
        let mut d = vec![0.0f64; 50_000];
        let _ = process_data(&mut d);
    }

    // Test 3: Allocation-heavy function
    allocation_test();

    // Print the region tree
    println!();
    deep_inspector::RegionRegistry::global().print_report();

    // Print raw data
    println!("\n=== Raw Region Tree ===");
    let merged = deep_inspector::RegionRegistry::global().merged_tree();
    print_tree(&merged.children, "");
}

#[cfg(feature = "profiling")]
fn print_tree(children: &[deep_inspector::RegionNode], prefix: &str) {
    for (i, node) in children.iter().enumerate() {
        let is_last = i == children.len() - 1;
        let connector = if is_last { "└── " } else { "├── " };
        let child_prefix = if is_last { "    " } else { "│   " };

        let ipc = node.counters.ipc();
        let wall_ms = node.counters.wall_time_ns as f64 / 1_000_000.0;

        println!("{}{}{}  [x{}]  {:.2}ms  IPC:{:.2}  cy:{}  L1D:{}  L3:{}",
            prefix, connector, node.name, node.call_count,
            wall_ms, ipc,
            node.counters.cycles,
            node.counters.l1d_misses,
            node.counters.llc_misses,
        );

        if !node.children.is_empty() {
            let new_prefix = format!("{}{}", prefix, child_prefix);
            print_tree(&node.children, &new_prefix);
        }
    }
}

#[cfg(not(feature = "profiling"))]
fn main() {
    eprintln!("Run with: cargo run --features profiling --example profile_macro_test");
}

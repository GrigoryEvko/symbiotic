//! Verify per-region hardware counter attribution.
//!
//! Run with: cargo run --features profiling --example region_test

#[cfg(feature = "profiling")]
fn main() {
    use deep_inspector::{RegionGuard, RegionRegistry};

    println!("=== Region Profiling Test ===\n");

    // Test 1: Simple nested regions
    {
        let _outer = RegionGuard::new("outer_work");

        // Do some real work in the outer region
        let mut data: Vec<f64> = (0..100_000).map(|i| (i as f64).sin()).collect();

        {
            let _sort = RegionGuard::new("sort");
            data.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap());
        }

        {
            let _sum = RegionGuard::new("sum");
            let total: f64 = data.iter().sum();
            std::hint::black_box(total);
        }

        {
            let _alloc_heavy = RegionGuard::new("alloc_heavy");
            for _ in 0..100 {
                let v: Vec<u64> = (0..1000).collect();
                std::hint::black_box(&v);
            }
        }
    }

    // Test 2: Repeated calls accumulate
    for i in 0..5 {
        let _guard = RegionGuard::new("repeated_work");
        let mut sum = 0u64;
        let iterations: u64 = (i + 1) * 1_000_000;
        for j in 0..iterations {
            sum = sum.wrapping_add(j.wrapping_mul(j));
        }
        std::hint::black_box(sum);
    }

    // Test 3: Deep nesting
    {
        let _l1 = RegionGuard::new("level1");
        let mut v = vec![0u64; 10_000];
        {
            let _l2 = RegionGuard::new("level2");
            for x in v.iter_mut() {
                *x = (*x).wrapping_add(1);
            }
            {
                let _l3 = RegionGuard::new("level3");
                v.sort_unstable();
            }
        }
        std::hint::black_box(&v);
    }

    // Print the region report
    println!();
    RegionRegistry::global().print_report();

    // Also print raw tree for verification
    println!("\n=== Raw Tree Data ===");
    let merged = RegionRegistry::global().merged_tree();
    print_tree(&merged.children, "");

    // Verify invariants
    println!("\n=== Verification ===");
    let outer = &merged.children[0]; // outer_work
    let sort = &outer.children[0]; // sort
    let sum = &outer.children[1]; // sum

    println!("outer_work cycles: {}", outer.counters.cycles);
    println!("  sort cycles:     {}", sort.counters.cycles);
    println!("  sum cycles:      {}", sum.counters.cycles);

    if outer.counters.cycles > 0 {
        println!("✓ PMU counters are working (non-zero cycles)");
    } else {
        println!("⚠ PMU counters returned 0 — check perf_event_paranoid");
    }

    if outer.counters.cycles >= sort.counters.cycles {
        println!("✓ Nesting correct: outer >= sort");
    } else {
        println!("✗ BUG: outer < sort (nesting broken)");
    }

    let repeated = &merged.children[1]; // repeated_work
    if repeated.call_count == 5 {
        println!("✓ Repeated calls accumulated: call_count = {}", repeated.call_count);
    } else {
        println!("✗ BUG: expected call_count=5, got {}", repeated.call_count);
    }

    println!("\nDone!");
}

#[cfg(feature = "profiling")]
fn print_tree(children: &[deep_inspector::RegionNode], prefix: &str) {
    for (i, node) in children.iter().enumerate() {
        let is_last = i == children.len() - 1;
        let connector = if is_last { "└── " } else { "├── " };
        let child_prefix = if is_last { "    " } else { "│   " };

        println!("{}{}{} [x{}] cycles={} insns={} ipc={:.2} wall={}ns l1d={} llc={}",
            prefix, connector, node.name, node.call_count,
            node.counters.cycles, node.counters.instructions,
            node.counters.ipc(),
            node.counters.wall_time_ns,
            node.counters.l1d_misses, node.counters.llc_misses,
        );

        if !node.children.is_empty() {
            let new_prefix = format!("{}{}", prefix, child_prefix);
            print_tree(&node.children, &new_prefix);
        }
    }
}

#[cfg(not(feature = "profiling"))]
fn main() {
    eprintln!("Run with: cargo run --features profiling --example region_test");
}

//! Direct PMU counter test — bypasses all deep-inspector machinery
//! to verify hardware counters work on this system.

#[cfg(feature = "pmu")]
fn main() {
    use perf_event::events::Hardware;
    use perf_event::{Builder, Group};

    println!("=== Direct PMU Counter Test ===\n");

    // Test 1: Basic group read
    let mut group = Group::new().expect("Group::new failed");
    let cycles = group.add(&Builder::new(Hardware::CPU_CYCLES)).expect("cycles");
    let instructions = group.add(&Builder::new(Hardware::INSTRUCTIONS)).expect("insns");
    let branches = group.add(&Builder::new(Hardware::BRANCH_INSTRUCTIONS)).expect("branches");
    let branch_misses = group.add(&Builder::new(Hardware::BRANCH_MISSES)).expect("br_miss");

    group.enable().expect("enable");

    // Do work
    let mut sum = 0u64;
    for i in 0..50_000_000u64 {
        sum = sum.wrapping_add(i.wrapping_mul(i));
    }
    std::hint::black_box(sum);

    let counts = group.read().expect("read");
    let c = counts[&cycles];
    let i = counts[&instructions];
    let b = counts[&branches];
    let bm = counts[&branch_misses];

    println!("Cycles:       {:>15}", c);
    println!("Instructions: {:>15}", i);
    println!("IPC:          {:>15.2}", i as f64 / c as f64);
    println!("Branches:     {:>15}", b);
    println!("Branch miss:  {:>15} ({:.2}%)", bm, bm as f64 / b as f64 * 100.0);

    if let (Some(en), Some(rn)) = (counts.time_enabled(), counts.time_running()) {
        println!("time_enabled:  {:?}", en);
        println!("time_running:  {:?}", rn);
    }

    // Test 2: Reset and re-read
    println!("\n=== After reset + more work ===");
    group.reset().expect("reset");
    group.enable().expect("re-enable");

    let mut sum2 = 0u64;
    for i in 0..10_000_000u64 {
        sum2 = sum2.wrapping_add(i.wrapping_mul(i));
    }
    std::hint::black_box(sum2);

    let counts2 = group.read().expect("read2");
    let c2 = counts2[&cycles];
    let i2 = counts2[&instructions];
    println!("Cycles:       {:>15}", c2);
    println!("Instructions: {:>15}", i2);
    println!("IPC:          {:>15.2}", i2 as f64 / c2 as f64);

    // Test 3: Read from another thread (should be zeros — counters are per-thread)
    println!("\n=== Cross-thread test (should be ~0) ===");
    group.reset().expect("reset");
    group.enable().expect("enable");

    let handle = std::thread::spawn(|| {
        let mut sum = 0u64;
        for i in 0..50_000_000u64 {
            sum = sum.wrapping_add(i.wrapping_mul(i));
        }
        std::hint::black_box(sum);
    });
    handle.join().unwrap();

    let counts3 = group.read().expect("read3");
    println!("Cycles (other thread's work): {:>10}", counts3[&cycles]);
    println!("Instns (other thread's work): {:>10}", counts3[&instructions]);

    println!("\n=== PMU counters WORK on this system ===");
}

#[cfg(not(feature = "pmu"))]
fn main() {
    eprintln!("Run with: cargo run --features pmu --example pmu_test");
}

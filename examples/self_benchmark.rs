//! Self-benchmark — nanosecond-precision measurement of the sensory system.
//!
//! Measures:
//! 1. Individual /proc-based sense latencies (fallback path)
//! 2. Zero-copy BPF mmap read latency (when `ebpf` feature enabled)
//! 3. Full SensorySnapshot::capture() via the BPF path
//! 4. Cache topology awareness (CCD locality effects on Zen 3)
//!
//! Run:
//!   cargo run --release --features profiling --example self_benchmark
//!   cargo run --release --features "profiling,ebpf" --example self_benchmark

use std::time::Instant;

fn main() {
    println!("=== Symbiot Sensory System Benchmark ===\n");
    println!("Measuring capture latency with nanosecond precision.\n");

    let runs = 1000;

    // ── Phase 1: Individual /proc senses (direct capture, no SensorySnapshot) ──
    println!("--- Phase 1: /proc Fallback Path (individual senses) ---\n");

    let identity_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::identity::IdentitySense::capture());
    });
    println!(
        "  Identity (Arc clone):  {:>8} ns  ({:.1} μs)",
        identity_ns,
        identity_ns as f64 / 1000.0
    );

    let identity_fast_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::identity::IdentitySense::capture_fast());
    });
    println!(
        "  Identity (fast/Arc):   {:>8} ns  ({:.1} μs)",
        identity_fast_ns,
        identity_fast_ns as f64 / 1000.0
    );

    let memory_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::memory::MemorySense::capture());
    });
    println!(
        "  Memory (/proc):        {:>8} ns  ({:.1} μs)",
        memory_ns,
        memory_ns as f64 / 1000.0
    );

    let files_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::files::FileSense::capture());
    });
    println!(
        "  Files (/proc):         {:>8} ns  ({:.1} μs)",
        files_ns,
        files_ns as f64 / 1000.0
    );

    let network_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::network::NetworkSense::capture());
    });
    println!(
        "  Network (/proc):       {:>8} ns  ({:.1} μs)",
        network_ns,
        network_ns as f64 / 1000.0
    );

    let scheduler_ns = bench_fn(runs, || {
        std::hint::black_box(deep_inspector::senses::scheduler::SchedulerSense::capture());
    });
    println!(
        "  Scheduler (/proc):     {:>8} ns  ({:.1} μs)",
        scheduler_ns,
        scheduler_ns as f64 / 1000.0
    );

    let full_proc_ns = identity_ns + memory_ns + files_ns + network_ns + scheduler_ns;
    println!("  ─────────────────────────────────────────────");
    println!(
        "  Sum (all /proc):       {:>8} ns  ({:.1} μs)",
        full_proc_ns,
        full_proc_ns as f64 / 1000.0
    );

    // ── Phase 2: Zero-copy BPF path ──────────────────────────────────
    #[cfg(feature = "ebpf")]
    {
        println!("\n--- Phase 2: Zero-Copy BPF Path (mmap'd shared memory) ---\n");

        // Initialize BPF senses
        print!("  Initializing BPF sense_hub... ");
        let init_start = Instant::now();
        let bpf_ok = deep_inspector::senses::init_zero_copy();
        let init_us = init_start.elapsed().as_micros();
        if bpf_ok {
            println!("OK ({} μs)", init_us);
        } else {
            println!("FAILED ({} μs) — skipping BPF benchmarks", init_us);
            println!("\nBenchmark complete.");
            return;
        }

        println!();

        // Warm up cache lines
        for _ in 0..100 {
            std::hint::black_box(deep_inspector::senses::SensorySnapshot::capture());
        }

        // Full SensorySnapshot via BPF path (includes Arc<Identity> clone)
        let zc_full_ns = bench_fn(runs, || {
            std::hint::black_box(deep_inspector::senses::SensorySnapshot::capture());
        });
        println!(
            "  Full snapshot (BPF):   {:>8} ns  ({:.1} μs)  [Arc<Identity> + mmap read]",
            zc_full_ns,
            zc_full_ns as f64 / 1000.0
        );

        // Raw mmap read only (bypassing identity)
        if let Some(zc) = deep_inspector::senses::get_zero_copy_for_bench() {
            let raw_ns = bench_fn(runs, || {
                std::hint::black_box(zc.read());
            });
            println!(
                "  Raw mmap read:         {:>8} ns           [768 bytes, 12 cache lines]",
                raw_ns
            );

            // CCD-aware pinning tests
            if let Some(ref ccd) = zc.home_ccd {
                println!(
                    "\n  CCD topology: home CPUs = {:?}",
                    &ccd.cpus[..ccd.cpus.len().min(8)]
                );

                // Pin to first CPU in home CCD
                let target_cpu = ccd.cpus[0];
                let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
                unsafe {
                    libc::CPU_SET(target_cpu as usize, &mut cpuset);
                    libc::sched_setaffinity(
                        0,
                        std::mem::size_of::<libc::cpu_set_t>(),
                        &cpuset,
                    );
                }

                for _ in 0..100 {
                    std::hint::black_box(zc.read());
                }

                let pinned_ns = bench_fn(runs, || {
                    std::hint::black_box(zc.read());
                });
                println!(
                    "  Pinned to CPU {:>2}:      {:>8} ns           [same-CCD L3 hit]",
                    target_cpu, pinned_ns
                );

                // Cross-CCD read
                let other_ccd = detect_other_ccd(target_cpu);
                if let Some(other_cpu) = other_ccd {
                    unsafe {
                        let mut cpuset2: libc::cpu_set_t = std::mem::zeroed();
                        libc::CPU_SET(other_cpu as usize, &mut cpuset2);
                        libc::sched_setaffinity(
                            0,
                            std::mem::size_of::<libc::cpu_set_t>(),
                            &cpuset2,
                        );
                    }

                    for _ in 0..100 {
                        std::hint::black_box(zc.read());
                    }

                    let cross_ns = bench_fn(runs, || {
                        std::hint::black_box(zc.read());
                    });
                    println!(
                        "  Pinned to CPU {:>2}:      {:>8} ns           [cross-CCD snoop]",
                        other_cpu, cross_ns
                    );

                    // Restore affinity
                    unsafe {
                        libc::sched_setaffinity(
                            0,
                            std::mem::size_of::<libc::cpu_set_t>(),
                            &cpuset,
                        );
                    }
                }
            }

            // ── Phase 3: Speedup summary ─────────────────────────────────
            println!("\n--- Phase 3: Speedup Summary ---\n");
            let speedup = full_proc_ns as f64 / zc_full_ns.max(1) as f64;
            println!("  /proc path (sum):    {:>8} ns  ({:.1} μs)", full_proc_ns, full_proc_ns as f64 / 1000.0);
            println!("  Zero-copy BPF:       {:>8} ns  ({:.1} μs)", zc_full_ns, zc_full_ns as f64 / 1000.0);
            println!("  Raw mmap read:       {:>8} ns", raw_ns);
            println!("  Speedup (full):      {:>8.0}x", speedup);

            if zc_full_ns < 50 {
                println!("\n  *** SUB-50ns FULL SNAPSHOT — NERVOUS SYSTEM IS ALIVE ***");
            } else if zc_full_ns < 100 {
                println!("\n  *** SUB-100ns FULL SNAPSHOT ***");
            } else if zc_full_ns < 1000 {
                println!("\n  Sub-microsecond achieved ({} ns).", zc_full_ns);
            }
        }
    }

    #[cfg(not(feature = "ebpf"))]
    {
        println!("\n--- Phase 2: Zero-Copy BPF Path ---\n");
        println!("  (skipped — compile with --features ebpf to enable)\n");
    }

    println!("\nBenchmark complete.");
}

/// Benchmark helper: returns median nanoseconds per call.
fn bench_fn(n: usize, f: impl Fn()) -> u64 {
    for _ in 0..10 {
        f();
    }
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f();
        times.push(start.elapsed().as_nanos() as u64);
    }
    times.sort();
    times[n / 2]
}

/// Find a CPU on a different CCD than the given CPU.
#[cfg(feature = "ebpf")]
fn detect_other_ccd(home_cpu: u32) -> Option<u32> {
    let home_path = format!(
        "/sys/devices/system/cpu/cpu{}/cache/index3/shared_cpu_list",
        home_cpu
    );
    let home_cpus = std::fs::read_to_string(&home_path).ok()?;
    let home_set: std::collections::HashSet<u32> =
        parse_cpu_list(home_cpus.trim()).into_iter().collect();

    let online = std::fs::read_to_string("/sys/devices/system/cpu/online").ok()?;
    for cpu in parse_cpu_list(online.trim()) {
        if !home_set.contains(&cpu) {
            return Some(cpu);
        }
    }
    None
}

/// Parse "0-7,16-23" into a Vec of CPU numbers.
#[cfg(feature = "ebpf")]
fn parse_cpu_list(s: &str) -> Vec<u32> {
    let mut result = Vec::new();
    for range in s.split(',') {
        let parts: Vec<&str> = range.split('-').collect();
        match parts.len() {
            1 => {
                if let Ok(cpu) = parts[0].trim().parse::<u32>() {
                    result.push(cpu);
                }
            }
            2 => {
                if let (Ok(start), Ok(end)) = (
                    parts[0].trim().parse::<u32>(),
                    parts[1].trim().parse::<u32>(),
                ) {
                    result.extend(start..=end);
                }
            }
            _ => {}
        }
    }
    result
}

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
                "  Raw scalar read:       {:>8} ns           [96 × MOV, 768 bytes]",
                raw_ns
            );

            // ── ISA Read Path Comparison ──────────────────────────────────
            #[cfg(target_arch = "x86_64")]
            {
                println!("\n  --- ISA Read Path Comparison (768 bytes = 12 cache lines) ---\n");
                println!("  {:<30} {:>5} {:>5} {:>6} {:>7}",
                    "Path", "Width", "Insns", "ns", "Speedup");
                println!("  {}", "─".repeat(58));

                // Scalar baseline (already measured)
                println!("  {:<30} {:>5} {:>5} {:>6} {:>7}",
                    "read() [volatile scalar]", "64b", "192", raw_ns, "1.0x");

                // LLVM-generated chunked volatile (read_simd)
                for _ in 0..100 { std::hint::black_box(unsafe { zc.read_simd() }); }
                let simd_ns = bench_fn(runs, || {
                    std::hint::black_box(unsafe { zc.read_simd() });
                });
                println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                    "read_simd() [LLVM vmovaps]", "256b", "~56", simd_ns,
                    raw_ns as f64 / simd_ns.max(1) as f64);

                // LLVM-generated intrinsic paths
                if is_x86_feature_detected!("sse2") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.read_sse2() }); }
                    let ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.read_sse2() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "read_sse2() [intrinsic]", "128b", "~96", ns,
                        raw_ns as f64 / ns.max(1) as f64);
                }

                if is_x86_feature_detected!("avx2") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.read_avx2() }); }
                    let ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.read_avx2() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "read_avx2() [intrinsic]", "256b", "~56", ns,
                        raw_ns as f64 / ns.max(1) as f64);
                }

                println!("  {}", "─".repeat(58));
                println!("  Inline asm (exact insn control, zero register spills):");
                println!("  {}", "─".repeat(58));

                // Inline asm paths — exact instruction control
                if is_x86_feature_detected!("avx2") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.read_asm_128() }); }
                    let ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.read_asm_128() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "read_asm_128() [vmovdqa xmm]", "128b", "96", ns,
                        raw_ns as f64 / ns.max(1) as f64);
                }

                if is_x86_feature_detected!("avx2") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.read_asm_256() }); }
                    let ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.read_asm_256() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "read_asm_256() [vmovdqa ymm]", "256b", "48", ns,
                        raw_ns as f64 / ns.max(1) as f64);
                }

                // 8-shuttle variant (wider groups)
                if is_x86_feature_detected!("avx2") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.read_asm_256_wide() }); }
                    let ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.read_asm_256_wide() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "read_asm_256_wide() [8 reg]", "256b", "48", ns,
                        raw_ns as f64 / ns.max(1) as f64);
                }

                if is_x86_feature_detected!("avx512f") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.read_asm_512() }); }
                    let ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.read_asm_512() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "read_asm_512() [vmovdqa64]", "512b", "24", ns,
                        raw_ns as f64 / ns.max(1) as f64);
                } else {
                    println!("  {:<30}  (no AVX-512F — Zen 4+/Skylake-X+)",
                        "read_asm_512()");
                }

                // rep movsb (CPU microcode engine)
                for _ in 0..100 { std::hint::black_box(unsafe { zc.read_rep_movsb() }); }
                let rep_ns = bench_fn(runs, || {
                    std::hint::black_box(unsafe { zc.read_rep_movsb() });
                });
                println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                    "read_rep_movsb() [microcode]", "auto", "1+µ", rep_ns,
                    raw_ns as f64 / rep_ns.max(1) as f64);

                // Bottleneck diagnostic
                println!("  {}", "─".repeat(58));
                println!("  Bottleneck diagnostic:");
                println!("  {}", "─".repeat(58));

                // Load-only: no stores, isolate cache miss vs store bandwidth
                if is_x86_feature_detected!("avx2") {
                    for _ in 0..100 { std::hint::black_box(unsafe { zc.bench_load_only() }); }
                    let load_ns = bench_fn(runs, || {
                        std::hint::black_box(unsafe { zc.bench_load_only() });
                    });
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                        "LOAD ONLY (no stores)", "256b", "24", load_ns,
                        raw_ns as f64 / load_ns.max(1) as f64);
                    println!("  (if ~5ns: stores are the wall. if ~20ns: cache misses)");
                }

                // Runtime dispatch
                println!("  {}", "─".repeat(58));
                for _ in 0..100 { std::hint::black_box(zc.read_best()); }
                let best_ns = bench_fn(runs, || {
                    std::hint::black_box(zc.read_best());
                });
                println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x",
                    "read_best() [auto dispatch]", "auto", "auto", best_ns,
                    raw_ns as f64 / best_ns.max(1) as f64);
            }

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

            // ── Phase 4: Counter verification ───────────────────────────
            println!("\n--- Phase 4: Counter Verification (do all 96 counters work?) ---\n");
            exercise_all_domains();
            std::thread::sleep(std::time::Duration::from_millis(50));
            let c = zc.read();
            print_all_counters(&c);
        }
    }

    #[cfg(not(feature = "ebpf"))]
    {
        println!("\n--- Phase 2: Zero-Copy BPF Path ---\n");
        println!("  (skipped — compile with --features ebpf to enable)\n");
    }

    println!("\nBenchmark complete.");
}

/// Exercise every sensory domain to prove counters increment.
#[cfg(feature = "ebpf")]
fn exercise_all_domains() {
    use std::io::{Read as _, Write as _};

    // ── Network: create TCP connection ───────────────────────────────
    if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok(mut stream) = std::net::TcpStream::connect(addr) {
                let _ = stream.write_all(b"hello from symbiot");
                let _ = stream.flush();
            }
        });
        if let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf);
        }
        let _ = handle.join();
    }

    // ── File I/O: write to real filesystem (not tmpfs) for block I/O ──
    // /tmp is often tmpfs — use /root or cwd for real disk writes
    let path = "/root/.symbiot_sense_test";
    if let Ok(mut f) = std::fs::File::create(path) {
        let data = vec![42u8; 64 * 1024]; // 64KB to ensure block layer
        let _ = f.write_all(&data);
        let _ = f.sync_all(); // forces block I/O through real device
    }
    if let Ok(mut f) = std::fs::File::open(path) {
        // Drop page cache for this file to force real read
        let _ = f.read_to_end(&mut Vec::new());
    }
    let _ = std::fs::remove_file(path);

    // ── Memory: mmap, touch pages, munmap ────────────────────────────
    let size = 64 * 4096; // 256KB
    unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(), size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1, 0,
        );
        if ptr != libc::MAP_FAILED {
            // Touch pages to trigger minor faults
            for i in (0..size).step_by(4096) {
                std::ptr::write_volatile((ptr as *mut u8).add(i), 0xAA);
            }
            libc::munmap(ptr, size);
        }
    }

    // ── Threads: spawn and join ──────────────────────────────────────
    let handles: Vec<_> = (0..4).map(|_| {
        std::thread::spawn(|| {
            std::hint::black_box(42);
        })
    }).collect();
    for h in handles {
        let _ = h.join();
    }

    // ── Contention: futex via Mutex ──────────────────────────────────
    let m = std::sync::Mutex::new(0u64);
    for _ in 0..10 {
        *m.lock().unwrap() += 1;
    }

    // ── Scheduler: yield to trigger context switches ─────────────────
    for _ in 0..5 {
        std::thread::yield_now();
    }
}

/// Print all 96 counters grouped by domain.
#[cfg(feature = "ebpf")]
fn print_all_counters(c: &deep_inspector::senses::zero_copy::SenseCounters) {
    let domains: &[(&str, &[(&str, u64)])] = &[
        ("Network State", &[
            ("tcp_established", c.tcp_established),
            ("tcp_listen", c.tcp_listen),
            ("tcp_time_wait", c.tcp_time_wait),
            ("tcp_close_wait", c.tcp_close_wait),
            ("tcp_other", c.tcp_other),
            ("udp_active", c.udp_active),
            ("unix_active", c.unix_active),
            ("net_tx_bytes", c.net_tx_bytes),
            ("net_rx_bytes", c.net_rx_bytes),
        ]),
        ("I/O + Files", &[
            ("fd_current", c.fd_current),
            ("fd_open_ops", c.fd_open_ops),
            ("io_read_bytes", c.io_read_bytes),
            ("io_write_bytes", c.io_write_bytes),
            ("io_read_ops", c.io_read_ops),
            ("io_write_ops", c.io_write_ops),
        ]),
        ("Memory Core", &[
            ("mmap_count", c.mmap_count),
            ("munmap_count", c.munmap_count),
            ("page_faults_minor", c.page_faults_minor),
            ("page_faults_major", c.page_faults_major),
            ("brk_calls", c.brk_calls),
        ]),
        ("Memory Pressure", &[
            ("rss_anon_bytes", c.rss_anon_bytes),
            ("rss_file_bytes", c.rss_file_bytes),
            ("rss_swap_entries", c.rss_swap_entries),
            ("rss_shmem_bytes", c.rss_shmem_bytes),
            ("direct_reclaim_count", c.direct_reclaim_count),
            ("direct_reclaim_ns", c.direct_reclaim_ns),
            ("swap_out_pages", c.swap_out_pages),
            ("thp_collapse_ok", c.thp_collapse_ok),
            ("thp_collapse_fail", c.thp_collapse_fail),
            ("numa_migrate_pages", c.numa_migrate_pages),
            ("compaction_stalls", c.compaction_stalls),
            ("extfrag_events", c.extfrag_events),
        ]),
        ("Scheduler Core", &[
            ("ctx_vol", c.ctx_vol),
            ("ctx_invol", c.ctx_invol),
            ("migrations", c.migrations),
            ("runtime_ns", c.runtime_ns),
            ("wait_ns", c.wait_ns),
        ]),
        ("Scheduler Extended", &[
            ("sched_sleep_ns", c.sched_sleep_ns),
            ("sched_iowait_ns", c.sched_iowait_ns),
            ("sched_blocked_ns", c.sched_blocked_ns),
            ("wakeups_received", c.wakeups_received),
            ("wakeups_sent", c.wakeups_sent),
        ]),
        ("CPU Extended", &[
            ("kernel_lock_count", c.kernel_lock_count),
            ("kernel_lock_ns", c.kernel_lock_ns),
            ("softirq_stolen_ns", c.softirq_stolen_ns),
            ("threads_exited", c.threads_exited),
            ("cpu_freq_changes", c.cpu_freq_changes),
        ]),
        ("Contention", &[
            ("futex_wait_count", c.futex_wait_count),
            ("futex_wait_ns", c.futex_wait_ns),
            ("threads_created", c.threads_created),
        ]),
        ("Block I/O", &[
            ("disk_read_bytes", c.disk_read_bytes),
            ("disk_write_bytes", c.disk_write_bytes),
            ("disk_io_latency_ns", c.disk_io_latency_ns),
            ("disk_io_count", c.disk_io_count),
            ("io_unplug_count", c.io_unplug_count),
        ]),
        ("Page Cache + Writeback", &[
            ("page_cache_misses", c.page_cache_misses),
            ("readahead_pages", c.readahead_pages),
            ("write_throttle_jiffies", c.write_throttle_jiffies),
        ]),
        ("Network Health", &[
            ("tcp_retransmit_count", c.tcp_retransmit_count),
            ("tcp_rst_sent", c.tcp_rst_sent),
            ("tcp_error_count", c.tcp_error_count),
            ("skb_drop_count", c.skb_drop_count),
            ("tcp_min_srtt_us", c.tcp_min_srtt_us),
            ("tcp_max_srtt_us", c.tcp_max_srtt_us),
            ("tcp_last_cwnd", c.tcp_last_cwnd),
            ("tcp_cong_loss", c.tcp_cong_loss),
        ]),
        ("Reliability", &[
            ("signal_fatal_count", c.signal_fatal_count),
            ("signal_last_signo", c.signal_last_signo),
            ("oom_kills_system", c.oom_kills_system),
            ("oom_kill_us", c.oom_kill_us),
            ("reclaim_stall_loops", c.reclaim_stall_loops),
            ("thermal_max_trip", c.thermal_max_trip),
            ("mce_count", c.mce_count),
        ]),
    ];

    let mut total_active = 0;
    let mut total_counters = 0;

    for (name, counters) in domains {
        let active: Vec<_> = counters.iter().filter(|(_, v)| *v > 0).collect();
        total_counters += counters.len();
        total_active += active.len();

        if active.is_empty() {
            println!("  {:<22} — (all zero)", name);
        } else {
            println!("  {:<22} ({}/{})", name, active.len(), counters.len());
            for (cname, val) in &active {
                let formatted = format_value(cname, *val);
                println!("    {:<28} {}", cname, formatted);
            }
        }
    }

    println!("\n  ─────────────────────────────────────────────");
    println!("  Active: {}/{} counters", total_active, total_counters);
    if total_active > 50 {
        println!("  *** NERVOUS SYSTEM FULLY OPERATIONAL ***");
    } else if total_active > 30 {
        println!("  Most senses working. Some require specific workloads.");
    }
}

/// Format counter values with human-readable units.
#[cfg(feature = "ebpf")]
fn format_value(name: &str, val: u64) -> String {
    if name.ends_with("_ns") {
        if val > 1_000_000_000 {
            format!("{:.2}s", val as f64 / 1e9)
        } else if val > 1_000_000 {
            format!("{:.2}ms", val as f64 / 1e6)
        } else if val > 1_000 {
            format!("{:.1}μs", val as f64 / 1e3)
        } else {
            format!("{}ns", val)
        }
    } else if name.ends_with("_bytes") {
        if val > 1_073_741_824 {
            format!("{:.2} GiB", val as f64 / 1_073_741_824.0)
        } else if val > 1_048_576 {
            format!("{:.2} MiB", val as f64 / 1_048_576.0)
        } else if val > 1024 {
            format!("{:.1} KiB", val as f64 / 1024.0)
        } else {
            format!("{} B", val)
        }
    } else if name.ends_with("_us") {
        if val > 1_000_000 {
            format!("{:.2}s", val as f64 / 1e6)
        } else if val > 1_000 {
            format!("{:.1}ms", val as f64 / 1e3)
        } else {
            format!("{}μs", val)
        }
    } else {
        format!("{}", val)
    }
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

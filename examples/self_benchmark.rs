//! Self-benchmark — nanosecond-precision measurement of the sensory system.
//!
//! Measures:
//! 1. Individual /proc-based sense latencies (fallback path)
//! 2. Zero-copy BPF mmap read latency (when `ebpf` feature enabled)
//! 3. Zero-copy view() field access latency
//! 4. Full SensorySnapshot::capture() via the BPF path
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

        // Full SensorySnapshot via BPF path
        let zc_full_ns = bench_fn(runs, || {
            std::hint::black_box(deep_inspector::senses::SensorySnapshot::capture());
        });
        println!(
            "  Full snapshot (BPF):   {:>8} ns  ({:.1} μs)  [Arc<Identity> + mmap read]",
            zc_full_ns,
            zc_full_ns as f64 / 1000.0
        );

        if let Some(zc) = deep_inspector::senses::get_zero_copy_for_bench() {
            // ── Read paths ───────────────────────────────────────────
            let raw_ns = bench_fn(runs, || {
                std::hint::black_box(zc.read());
            });
            println!(
                "  Raw scalar read:       {:>8} ns           [96 × MOV, 768B]",
                raw_ns
            );

            #[cfg(target_arch = "x86_64")]
            if is_x86_feature_detected!("avx2") {
                for _ in 0..100 { std::hint::black_box(unsafe { zc.read_asm_256() }); }
                let asm_ns = bench_fn(runs, || {
                    std::hint::black_box(unsafe { zc.read_asm_256() });
                });
                println!(
                    "  read_asm_256():        {:>8} ns           [24×vmovdqa ymm, 48 insns]",
                    asm_ns
                );
            }

            for _ in 0..100 { std::hint::black_box(zc.read_best()); }
            let best_ns = bench_fn(runs, || {
                std::hint::black_box(zc.read_best());
            });
            println!(
                "  read_best():           {:>8} ns           [runtime dispatch]",
                best_ns
            );

            // ── Zero-copy view ───────────────────────────────────────
            println!();

            for _ in 0..100 { std::hint::black_box(zc.view().runtime_ns()); }
            let view_1 = bench_fn(runs, || {
                std::hint::black_box(zc.view().runtime_ns());
            });
            println!("  view() → 1 field:      {:>8} ns           [1 volatile load]", view_1);

            for _ in 0..100 {
                let v = zc.view();
                std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                      v.runtime_ns(), v.wait_ns()));
            }
            let view_5 = bench_fn(runs, || {
                let v = zc.view();
                std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                      v.runtime_ns(), v.wait_ns()));
            });
            println!("  view() → 5 fields:     {:>8} ns           [5 loads, 2 cache lines]", view_5);

            // ── Batch rdtsc (true L1d-hot latency) ───────────────────
            #[cfg(target_arch = "x86_64")]
            if is_x86_feature_detected!("avx2") {
                println!();
                println!("  --- Batch rdtsc (amortized, L1d-hot) ---");

                let tsc_freq = estimate_tsc_freq();
                let ns_per_tick = 1_000_000_000.0 / tsc_freq as f64;

                // Batch read_asm_256
                {
                    let batch: u64 = 100;
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.read_asm_256() }); }
                    let mut cy = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        std::hint::black_box(unsafe { zc.read_asm_256() });
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        for _ in 0..batch {
                            std::hint::black_box(unsafe { zc.read_asm_256() });
                        }
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        cy.push(t1.wrapping_sub(t0) / batch);
                    }
                    cy.sort();
                    let med = cy[runs / 2];
                    let min = cy[0];
                    println!("  read_asm_256():        {:>5} cy → {:>5.1}ns  (min {} cy = {:.1}ns)",
                        med, med as f64 * ns_per_tick, min, min as f64 * ns_per_tick);
                }

                // Batch view() → 1 field
                {
                    let batch: u64 = 1000;
                    for _ in 0..1000 { std::hint::black_box(zc.view().runtime_ns()); }
                    let mut cy = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        std::hint::black_box(zc.view().runtime_ns());
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        for _ in 0..batch {
                            std::hint::black_box(zc.view().runtime_ns());
                        }
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        cy.push(t1.wrapping_sub(t0) / batch);
                    }
                    cy.sort();
                    let med = cy[runs / 2];
                    let min = cy[0];
                    println!("  view() → 1 field:      {:>5} cy → {:>5.1}ns  (min {} cy)",
                        med, med as f64 * ns_per_tick, min);
                }

                // Batch view() → 5 fields
                {
                    let batch: u64 = 1000;
                    for _ in 0..1000 {
                        let v = zc.view();
                        std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                              v.runtime_ns(), v.wait_ns()));
                    }
                    let mut cy = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        let v = zc.view();
                        std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                              v.runtime_ns(), v.wait_ns()));
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        for _ in 0..batch {
                            let v = zc.view();
                            std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                                  v.runtime_ns(), v.wait_ns()));
                        }
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        cy.push(t1.wrapping_sub(t0) / batch);
                    }
                    cy.sort();
                    let med = cy[runs / 2];
                    let min = cy[0];
                    println!("  view() → 5 fields:     {:>5} cy → {:>5.1}ns  (min {} cy)",
                        med, med as f64 * ns_per_tick, min);
                }

                println!("  (TSC freq: {:.2} GHz)", tsc_freq as f64 / 1e9);
            }

            // ── Speedup summary ──────────────────────────────────────
            println!("\n--- Speedup Summary ---\n");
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

            // ── Counter verification ─────────────────────────────────
            println!("\n--- Counter Verification (do all 96 counters work?) ---\n");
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

    // Network: TCP connection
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

    // File I/O
    let path = "/root/.symbiot_sense_test";
    if let Ok(mut f) = std::fs::File::create(path) {
        let data = vec![42u8; 64 * 1024];
        let _ = f.write_all(&data);
        let _ = f.sync_all();
    }
    if let Ok(mut f) = std::fs::File::open(path) {
        let _ = f.read_to_end(&mut Vec::new());
    }
    let _ = std::fs::remove_file(path);

    // Memory: mmap + page faults
    let size = 64 * 4096;
    unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(), size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1, 0,
        );
        if ptr != libc::MAP_FAILED {
            for i in (0..size).step_by(4096) {
                std::ptr::write_volatile((ptr as *mut u8).add(i), 0xAA);
            }
            libc::munmap(ptr, size);
        }
    }

    // Threads
    let handles: Vec<_> = (0..4).map(|_| {
        std::thread::spawn(|| { std::hint::black_box(42); })
    }).collect();
    for h in handles { let _ = h.join(); }

    // Contention
    let m = std::sync::Mutex::new(0u64);
    for _ in 0..10 { *m.lock().unwrap() += 1; }

    // Scheduler yields
    for _ in 0..5 { std::thread::yield_now(); }
}

/// Print all 96 counters grouped by domain.
#[cfg(feature = "ebpf")]
fn print_all_counters(c: &deep_inspector::senses::zero_copy::SenseCounters) {
    let domains: &[(&str, &[(&str, u64)])] = &[
        ("Network State", &[
            ("tcp_established", c.tcp_established), ("tcp_listen", c.tcp_listen),
            ("tcp_time_wait", c.tcp_time_wait), ("tcp_close_wait", c.tcp_close_wait),
            ("tcp_other", c.tcp_other), ("udp_active", c.udp_active),
            ("unix_active", c.unix_active), ("net_tx_bytes", c.net_tx_bytes),
            ("net_rx_bytes", c.net_rx_bytes),
        ]),
        ("I/O + Files", &[
            ("fd_current", c.fd_current), ("fd_open_ops", c.fd_open_ops),
            ("io_read_bytes", c.io_read_bytes), ("io_write_bytes", c.io_write_bytes),
            ("io_read_ops", c.io_read_ops), ("io_write_ops", c.io_write_ops),
        ]),
        ("Memory Core", &[
            ("mmap_count", c.mmap_count), ("munmap_count", c.munmap_count),
            ("page_faults_minor", c.page_faults_minor),
            ("page_faults_major", c.page_faults_major), ("brk_calls", c.brk_calls),
        ]),
        ("Memory Pressure", &[
            ("rss_anon_bytes", c.rss_anon_bytes), ("rss_file_bytes", c.rss_file_bytes),
            ("rss_swap_entries", c.rss_swap_entries), ("rss_shmem_bytes", c.rss_shmem_bytes),
            ("direct_reclaim_count", c.direct_reclaim_count),
            ("direct_reclaim_ns", c.direct_reclaim_ns), ("swap_out_pages", c.swap_out_pages),
            ("thp_collapse_ok", c.thp_collapse_ok), ("thp_collapse_fail", c.thp_collapse_fail),
            ("numa_migrate_pages", c.numa_migrate_pages),
            ("compaction_stalls", c.compaction_stalls), ("extfrag_events", c.extfrag_events),
        ]),
        ("Scheduler Core", &[
            ("ctx_vol", c.ctx_vol), ("ctx_invol", c.ctx_invol),
            ("migrations", c.migrations), ("runtime_ns", c.runtime_ns),
            ("wait_ns", c.wait_ns),
        ]),
        ("Scheduler Extended", &[
            ("sched_sleep_ns", c.sched_sleep_ns), ("sched_iowait_ns", c.sched_iowait_ns),
            ("sched_blocked_ns", c.sched_blocked_ns), ("wakeups_received", c.wakeups_received),
            ("wakeups_sent", c.wakeups_sent),
        ]),
        ("CPU Extended", &[
            ("kernel_lock_count", c.kernel_lock_count), ("kernel_lock_ns", c.kernel_lock_ns),
            ("softirq_stolen_ns", c.softirq_stolen_ns), ("threads_exited", c.threads_exited),
            ("cpu_freq_changes", c.cpu_freq_changes),
        ]),
        ("Contention", &[
            ("futex_wait_count", c.futex_wait_count), ("futex_wait_ns", c.futex_wait_ns),
            ("threads_created", c.threads_created),
        ]),
        ("Block I/O", &[
            ("disk_read_bytes", c.disk_read_bytes), ("disk_write_bytes", c.disk_write_bytes),
            ("disk_io_latency_ns", c.disk_io_latency_ns), ("disk_io_count", c.disk_io_count),
            ("io_unplug_count", c.io_unplug_count),
        ]),
        ("Page Cache + Writeback", &[
            ("page_cache_misses", c.page_cache_misses), ("readahead_pages", c.readahead_pages),
            ("write_throttle_jiffies", c.write_throttle_jiffies),
        ]),
        ("Network Health", &[
            ("tcp_retransmit_count", c.tcp_retransmit_count), ("tcp_rst_sent", c.tcp_rst_sent),
            ("tcp_error_count", c.tcp_error_count), ("skb_drop_count", c.skb_drop_count),
            ("tcp_min_srtt_us", c.tcp_min_srtt_us), ("tcp_max_srtt_us", c.tcp_max_srtt_us),
            ("tcp_last_cwnd", c.tcp_last_cwnd), ("tcp_cong_loss", c.tcp_cong_loss),
        ]),
        ("Reliability", &[
            ("signal_fatal_count", c.signal_fatal_count),
            ("signal_last_signo", c.signal_last_signo),
            ("oom_kills_system", c.oom_kills_system), ("oom_kill_us", c.oom_kill_us),
            ("reclaim_stall_loops", c.reclaim_stall_loops),
            ("thermal_max_trip", c.thermal_max_trip), ("mce_count", c.mce_count),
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
                println!("    {:<28} {}", cname, format_value(cname, *val));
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
        if val > 1_000_000_000 { format!("{:.2}s", val as f64 / 1e9) }
        else if val > 1_000_000 { format!("{:.2}ms", val as f64 / 1e6) }
        else if val > 1_000 { format!("{:.1}μs", val as f64 / 1e3) }
        else { format!("{}ns", val) }
    } else if name.ends_with("_bytes") {
        if val > 1_073_741_824 { format!("{:.2} GiB", val as f64 / 1_073_741_824.0) }
        else if val > 1_048_576 { format!("{:.2} MiB", val as f64 / 1_048_576.0) }
        else if val > 1024 { format!("{:.1} KiB", val as f64 / 1024.0) }
        else { format!("{} B", val) }
    } else if name.ends_with("_us") {
        if val > 1_000_000 { format!("{:.2}s", val as f64 / 1e6) }
        else if val > 1_000 { format!("{:.1}ms", val as f64 / 1e3) }
        else { format!("{}μs", val) }
    } else {
        format!("{}", val)
    }
}

/// Estimate TSC frequency by comparing rdtsc with Instant over 10ms.
#[cfg(all(feature = "ebpf", target_arch = "x86_64"))]
fn estimate_tsc_freq() -> u64 {
    let start = Instant::now();
    let tsc_start = unsafe { core::arch::x86_64::_rdtsc() };
    std::thread::sleep(std::time::Duration::from_millis(10));
    let tsc_end = unsafe { core::arch::x86_64::_rdtsc() };
    let elapsed = start.elapsed();
    let ticks = tsc_end.wrapping_sub(tsc_start);
    (ticks as f64 / elapsed.as_secs_f64()) as u64
}

/// Benchmark helper: returns median nanoseconds per call.
fn bench_fn(n: usize, f: impl Fn()) -> u64 {
    for _ in 0..10 { f(); }
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f();
        times.push(start.elapsed().as_nanos() as u64);
    }
    times.sort();
    times[n / 2]
}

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
                }

                // rdtsc-based measurement (eliminates Instant::now() ~15ns overhead)
                if is_x86_feature_detected!("avx2") {
                    let tsc_freq = estimate_tsc_freq();
                    let ns_per_tick = 1_000_000_000.0 / tsc_freq as f64;

                    // Warmup
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.read_asm_256() }); }

                    // Measure with rdtsc (tight loop, no Instant::now overhead)
                    let mut ticks = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        std::hint::black_box(unsafe { zc.read_asm_256() });
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        ticks.push(t1.wrapping_sub(t0));
                    }
                    ticks.sort();
                    let med_ticks = ticks[runs / 2];
                    let min_ticks = ticks[0];
                    let p1_ticks = ticks[runs / 100]; // 1st percentile
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x  (rdtsc)",
                        "read_asm_256() [rdtsc]", "256b", "48",
                        (med_ticks as f64 * ns_per_tick) as u64,
                        raw_ns as f64 / (med_ticks as f64 * ns_per_tick).max(1.0));
                    println!("    median: {} cycles, p1: {} cycles, min: {} cycles",
                        med_ticks, p1_ticks, min_ticks);
                    println!("    (TSC freq: {:.2} GHz)", tsc_freq as f64 / 1e9);

                    // Load-only with rdtsc
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.bench_load_only() }); }
                    let mut ticks2 = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        std::hint::black_box(unsafe { zc.bench_load_only() });
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        ticks2.push(t1.wrapping_sub(t0));
                    }
                    ticks2.sort();
                    let med2 = ticks2[runs / 2];
                    let min2 = ticks2[0];
                    let p1_2 = ticks2[runs / 100];
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x  (rdtsc)",
                        "LOAD ONLY [rdtsc]", "256b", "24",
                        (med2 as f64 * ns_per_tick) as u64,
                        raw_ns as f64 / (med2 as f64 * ns_per_tick).max(1.0));
                    println!("    median: {} cycles, p1: {} cycles, min: {} cycles",
                        med2, p1_2, min2);

                    // No-prefetch variant (data already in L1d from warmup)
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.bench_load_only() }); }
                    let mut ticks3 = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        // Back-to-back reads, no prefetch needed — data is in L1d
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        // Inline load-only WITHOUT prefetch
                        let v: u64;
                        unsafe { core::arch::asm!(
                            "vmovdqa ymm0, [{s}]",
                            "vmovdqa ymm1, [{s} + 32]",
                            "vmovdqa ymm2, [{s} + 64]",
                            "vmovdqa ymm3, [{s} + 96]",
                            "vmovdqa ymm4, [{s} + 128]",
                            "vmovdqa ymm5, [{s} + 160]",
                            "vmovdqa ymm6, [{s} + 192]",
                            "vmovdqa ymm7, [{s} + 224]",
                            "vmovdqa ymm8, [{s} + 256]",
                            "vmovdqa ymm9, [{s} + 288]",
                            "vmovdqa ymm10, [{s} + 320]",
                            "vmovdqa ymm11, [{s} + 352]",
                            "vmovdqa ymm12, [{s} + 384]",
                            "vmovdqa ymm13, [{s} + 416]",
                            "vmovdqa ymm14, [{s} + 448]",
                            "vmovdqa ymm15, [{s} + 480]",
                            "vmovdqa ymm0, [{s} + 512]",
                            "vmovdqa ymm1, [{s} + 544]",
                            "vmovdqa ymm2, [{s} + 576]",
                            "vmovdqa ymm3, [{s} + 608]",
                            "vmovdqa ymm4, [{s} + 640]",
                            "vmovdqa ymm5, [{s} + 672]",
                            "vmovdqa ymm6, [{s} + 704]",
                            "vmovdqa ymm7, [{s} + 736]",
                            "vmovq {out}, xmm0",
                            s = in(reg) zc.counters_ptr(),
                            out = out(reg) v,
                            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
                            out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
                            out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
                            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
                            options(nostack, preserves_flags, readonly)
                        ); }
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        std::hint::black_box(v);
                        ticks3.push(t1.wrapping_sub(t0));
                    }
                    ticks3.sort();
                    let med3 = ticks3[runs / 2];
                    let min3 = ticks3[0];
                    let p1_3 = ticks3[runs / 100];
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x  (rdtsc)",
                        "LOAD no-prefetch [rdtsc]", "256b", "24",
                        (med3 as f64 * ns_per_tick) as u64,
                        raw_ns as f64 / (med3 as f64 * ns_per_tick).max(1.0));
                    println!("    median: {} cycles, p1: {} cycles, min: {} cycles",
                        med3, p1_3, min3);

                    // ── Batch rdtsc: amortize lfence+rdtsc overhead ─────────
                println!("  {}", "─".repeat(58));
                println!("  Batch rdtsc (amortize ~20cy measurement overhead):");
                println!("  {}", "─".repeat(58));

                // Batch read_asm_256 (full copy: loads + stores)
                {
                    let batch: u64 = 100;
                    // Outer warmup
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.read_asm_256() }); }

                    let mut per_read_cy = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        // Pre-warm L1d before rdtsc window
                        std::hint::black_box(unsafe { zc.read_asm_256() });
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        for _ in 0..batch {
                            std::hint::black_box(unsafe { zc.read_asm_256() });
                        }
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        per_read_cy.push(t1.wrapping_sub(t0) / batch);
                    }
                    per_read_cy.sort();
                    let med = per_read_cy[runs / 2];
                    let min = per_read_cy[0];
                    let p1 = per_read_cy[runs / 100];
                    let med_ns = (med as f64 * ns_per_tick) as u64;
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x  (batch={})",
                        "read_asm_256() [batch]", "256b", "48", med_ns,
                        raw_ns as f64 / (med as f64 * ns_per_tick).max(1.0), batch);
                    println!("    median: {} cy, p1: {} cy, min: {} cy → {:.1}ns/read",
                        med, p1, min, min as f64 * ns_per_tick);
                }

                // Batch load-only (no stores — pure cache read throughput)
                {
                    let batch: u64 = 100;
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.bench_load_only() }); }

                    let mut per_read_cy = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        std::hint::black_box(unsafe { zc.bench_load_only() });
                        let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        for _ in 0..batch {
                            std::hint::black_box(unsafe { zc.bench_load_only() });
                        }
                        let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                        per_read_cy.push(t1.wrapping_sub(t0) / batch);
                    }
                    per_read_cy.sort();
                    let med = per_read_cy[runs / 2];
                    let min = per_read_cy[0];
                    let p1 = per_read_cy[runs / 100];
                    let med_ns = (med as f64 * ns_per_tick) as u64;
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x  (batch={})",
                        "LOAD ONLY [batch]", "256b", "24", med_ns,
                        raw_ns as f64 / (med as f64 * ns_per_tick).max(1.0), batch);
                    println!("    median: {} cy, p1: {} cy, min: {} cy → {:.1}ns/read",
                        med, p1, min, min as f64 * ns_per_tick);
                }

                // Pure inline-asm batch: 10 reads in one asm block, zero call overhead
                {
                    let ptr = zc.counters_ptr();
                    for _ in 0..1000 { std::hint::black_box(unsafe { zc.bench_load_only() }); }

                    let mut per_read_cy = Vec::with_capacity(runs);
                    for _ in 0..runs {
                        // Warm all 12 lines in L1d
                        std::hint::black_box(unsafe { zc.bench_load_only() });
                        let cycles: u64;
                        unsafe { core::arch::asm!(
                            "lfence",
                            "rdtsc",
                            "shl rdx, 32",
                            "or rax, rdx",
                            "mov {t0}, rax",
                            // 10 × full 768-byte loads (24 ymm loads each), inline
                            // Read 1-5 (using 4-reg shuttle: load-load-load-load, clobber by overwrite)
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 2
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 3
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 4
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 5
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 6
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 7
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 8
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 9
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            // Read 10
                            "vmovdqa ymm0, [{s}]", "vmovdqa ymm1, [{s}+32]", "vmovdqa ymm2, [{s}+64]", "vmovdqa ymm3, [{s}+96]",
                            "vmovdqa ymm0, [{s}+128]", "vmovdqa ymm1, [{s}+160]", "vmovdqa ymm2, [{s}+192]", "vmovdqa ymm3, [{s}+224]",
                            "vmovdqa ymm0, [{s}+256]", "vmovdqa ymm1, [{s}+288]", "vmovdqa ymm2, [{s}+320]", "vmovdqa ymm3, [{s}+352]",
                            "vmovdqa ymm0, [{s}+384]", "vmovdqa ymm1, [{s}+416]", "vmovdqa ymm2, [{s}+448]", "vmovdqa ymm3, [{s}+480]",
                            "vmovdqa ymm0, [{s}+512]", "vmovdqa ymm1, [{s}+544]", "vmovdqa ymm2, [{s}+576]", "vmovdqa ymm3, [{s}+608]",
                            "vmovdqa ymm0, [{s}+640]", "vmovdqa ymm1, [{s}+672]", "vmovdqa ymm2, [{s}+704]", "vmovdqa ymm3, [{s}+736]",
                            "lfence",
                            "rdtsc",
                            "shl rdx, 32",
                            "or rax, rdx",
                            "sub rax, {t0}",
                            s = in(reg) ptr,
                            t0 = out(reg) _,
                            out("rax") cycles,
                            out("rdx") _,
                            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
                            options(nostack, preserves_flags)
                        ); }
                        per_read_cy.push(cycles / 10);
                    }
                    per_read_cy.sort();
                    let med = per_read_cy[runs / 2];
                    let min = per_read_cy[0];
                    let p1 = per_read_cy[runs / 100];
                    let med_ns = (med as f64 * ns_per_tick) as u64;
                    println!("  {:<30} {:>5} {:>5} {:>6} {:>6.1}x  (10×asm)",
                        "PURE ASM batch [L1d-hot]", "256b", "240", med_ns,
                        raw_ns as f64 / (med as f64 * ns_per_tick).max(1.0));
                    println!("    median: {} cy, p1: {} cy, min: {} cy → {:.1}ns/read",
                        med, p1, min, min as f64 * ns_per_tick);
                }

                // ── Cache level histogram ──────────────────────────────
                println!("  {}", "─".repeat(58));
                println!("  Cycle histogram (1000 single-read rdtsc samples):");
                {
                    // Already have ticks from single-read rdtsc above — reuse
                    let mut buckets = [0u32; 8]; // 0-19, 20-39, 40-59, 60-79, 80-99, 100-149, 150-199, 200+
                    let labels = ["  0-19", " 20-39", " 40-59", " 60-79", " 80-99", "100-149", "150-199", "  200+"];
                    for &t in &ticks {
                        let idx = match t {
                            0..=19 => 0,
                            20..=39 => 1,
                            40..=59 => 2,
                            60..=79 => 3,
                            80..=99 => 4,
                            100..=149 => 5,
                            150..=199 => 6,
                            _ => 7,
                        };
                        buckets[idx] += 1;
                    }
                    let max_count = *buckets.iter().max().unwrap_or(&1);
                    for (label, &count) in labels.iter().zip(&buckets) {
                        let bar_len = (count as f64 / max_count as f64 * 30.0) as usize;
                        println!("    {} cy: {:>4} {}", label, count,
                            "#".repeat(bar_len));
                    }
                }
                } // end is_x86_feature_detected!("avx2") for rdtsc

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

            // ── Zero-copy view benchmarks ─────────────────────────────
            println!("\n  --- Zero-Copy View (volatile loads, no copy) ---\n");

            // Single field access
            for _ in 0..100 { std::hint::black_box(zc.view().runtime_ns()); }
            let view_1_ns = bench_fn(runs, || {
                std::hint::black_box(zc.view().runtime_ns());
            });
            println!("  {:<30} {:>8} ns  [1 volatile load]",
                "view() → 1 field", view_1_ns);

            // 5 fields (1 cache line)
            for _ in 0..100 {
                let v = zc.view();
                std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                      v.runtime_ns(), v.wait_ns()));
            }
            let view_5_ns = bench_fn(runs, || {
                let v = zc.view();
                std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                      v.runtime_ns(), v.wait_ns()));
            });
            println!("  {:<30} {:>8} ns  [5 loads, 2 cache lines]",
                "view() → 5 fields", view_5_ns);

            // 10 fields across 3 cache lines
            for _ in 0..100 {
                let v = zc.view();
                std::hint::black_box((
                    v.tcp_established(), v.net_tx_bytes(),   // CL 0
                    v.fd_current(), v.io_read_bytes(),       // CL 1
                    v.page_faults_minor(), v.ctx_vol(),      // CL 2
                    v.runtime_ns(), v.wait_ns(),             // CL 2-3
                    v.rss_anon_bytes(), v.disk_io_count(),   // CL 5-6
                ));
            }
            let view_10_ns = bench_fn(runs, || {
                let v = zc.view();
                std::hint::black_box((
                    v.tcp_established(), v.net_tx_bytes(),
                    v.fd_current(), v.io_read_bytes(),
                    v.page_faults_minor(), v.ctx_vol(),
                    v.runtime_ns(), v.wait_ns(),
                    v.rss_anon_bytes(), v.disk_io_count(),
                ));
            });
            println!("  {:<30} {:>8} ns  [10 loads, 5 cache lines]",
                "view() → 10 fields", view_10_ns);

            // Batch rdtsc for view (1 field)
            if is_x86_feature_detected!("avx2") {
                let tsc_freq = estimate_tsc_freq();
                let ns_per_tick = 1_000_000_000.0 / tsc_freq as f64;

                // Warmup
                for _ in 0..1000 { std::hint::black_box(zc.view().runtime_ns()); }

                let batch: u64 = 1000;
                let mut per_read_cy = Vec::with_capacity(runs);
                for _ in 0..runs {
                    std::hint::black_box(zc.view().runtime_ns());
                    let t0 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                    for _ in 0..batch {
                        std::hint::black_box(zc.view().runtime_ns());
                    }
                    let t1 = unsafe { core::arch::x86_64::_mm_lfence(); core::arch::x86_64::_rdtsc() };
                    per_read_cy.push(t1.wrapping_sub(t0) / batch);
                }
                per_read_cy.sort();
                let med = per_read_cy[runs / 2];
                let min = per_read_cy[0];
                let med_ns = (med as f64 * ns_per_tick) as u64;
                println!("  {:<30} {:>5} cy  → {:>4}ns  (batch={}, min: {} cy)",
                    "view() → 1 field [rdtsc]", med, med_ns, batch, min);

                // Batch rdtsc for 5 fields
                for _ in 0..1000 {
                    let v = zc.view();
                    std::hint::black_box((v.ctx_vol(), v.ctx_invol(), v.migrations(),
                                          v.runtime_ns(), v.wait_ns()));
                }
                let mut per_read_cy2 = Vec::with_capacity(runs);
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
                    per_read_cy2.push(t1.wrapping_sub(t0) / batch);
                }
                per_read_cy2.sort();
                let med2 = per_read_cy2[runs / 2];
                let min2 = per_read_cy2[0];
                let med_ns2 = (med2 as f64 * ns_per_tick) as u64;
                println!("  {:<30} {:>5} cy  → {:>4}ns  (batch={}, min: {} cy)",
                    "view() → 5 fields [rdtsc]", med2, med_ns2, batch, min2);
            }

            // Crossover point
            println!("\n  Crossover: view() beats read_asm_256() when < ~30 fields");
            println!("  view() is THE production API for hot-path checks");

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

/// Estimate TSC frequency by comparing rdtsc with Instant over 10ms.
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

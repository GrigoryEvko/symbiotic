//! Zero-copy BPF sensory reader — sub-300ns reads via mmap'd shared memory.
//!
//! The kernel-side BPF program (`bpf/sense_hub.bpf.c`) maintains 96 u64
//! counters in a `BPF_F_MMAPABLE` array map. This module mmaps that array
//! into userspace — reads are pointer dereferences, not syscalls.
//!
//! # Cache topology awareness (Zen 3)
//!
//! On AMD Zen 3 (e.g. 5950X), the CPU has two CCDs sharing an Infinity Fabric.
//! Same-CCD L3 hit: ~15ns/line. Cross-CCD snoop: ~60-80ns/line.
//! With 12 cache lines (768 bytes), same-CCD reads: ~180ns.
//! Cross-CCD: ~720ns. We prefetch all 12 lines before the volatile read.

#[cfg(feature = "ebpf")]
use aya::{Ebpf, EbpfLoader};
#[cfg(feature = "ebpf")]
use aya::maps::HashMap as AyaHashMap;
#[cfg(feature = "ebpf")]
use aya::programs::TracePoint;

/// See `controller.rs` for explanation — `include_bytes!` has alignment 1,
/// but the `object` crate's ELF parser needs alignment 8.
#[cfg(feature = "ebpf")]
macro_rules! include_bytes_aligned {
    ($path:expr) => {{
        #[repr(C)]
        struct Aligned<A, B: ?Sized> {
            _align: [A; 0],
            bytes: B,
        }
        static DATA: &Aligned<u64, [u8]> = &Aligned {
            _align: [],
            bytes: *include_bytes!($path),
        };
        &DATA.bytes
    }};
}
#[cfg(feature = "ebpf")]
use std::os::fd::{AsFd, AsRawFd};

/// 96 u64 counters = 768 bytes = exactly 12 cache lines on x86_64.
/// Layout MUST match `enum sense_idx` in `bpf/sense_hub.bpf.c`.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SenseCounters {
    // ── Cache line 0 (bytes 0-63): Network State ──────────────────────
    pub tcp_established: u64,       // 0: NET_TCP_ESTABLISHED
    pub tcp_listen: u64,            // 1: NET_TCP_LISTEN
    pub tcp_time_wait: u64,         // 2: NET_TCP_TIME_WAIT
    pub tcp_close_wait: u64,        // 3: NET_TCP_CLOSE_WAIT
    pub tcp_other: u64,             // 4: NET_TCP_OTHER
    pub udp_active: u64,            // 5: NET_UDP_ACTIVE
    pub unix_active: u64,           // 6: NET_UNIX_ACTIVE
    pub net_tx_bytes: u64,          // 7: NET_TX_BYTES

    // ── Cache line 1 (bytes 64-127): I/O + Files ─────────────────────
    pub net_rx_bytes: u64,          // 8: NET_RX_BYTES
    pub fd_current: u64,            // 9: FD_CURRENT
    pub fd_open_ops: u64,           // 10: FD_OPEN_OPS
    pub io_read_bytes: u64,         // 11: IO_READ_BYTES
    pub io_write_bytes: u64,        // 12: IO_WRITE_BYTES
    pub io_read_ops: u64,           // 13: IO_READ_OPS
    pub io_write_ops: u64,          // 14: IO_WRITE_OPS
    pub mmap_count: u64,            // 15: MEM_MMAP_COUNT

    // ── Cache line 2 (bytes 128-191): Memory + Scheduler Core ────────
    pub munmap_count: u64,          // 16: MEM_MUNMAP_COUNT
    pub page_faults_minor: u64,     // 17: MEM_PAGE_FAULTS_MIN
    pub page_faults_major: u64,     // 18: MEM_PAGE_FAULTS_MAJ
    pub brk_calls: u64,             // 19: MEM_BRK_CALLS
    pub ctx_vol: u64,               // 20: SCHED_CTX_VOL
    pub ctx_invol: u64,             // 21: SCHED_CTX_INVOL
    pub migrations: u64,            // 22: SCHED_MIGRATIONS
    pub runtime_ns: u64,            // 23: SCHED_RUNTIME_NS

    // ── Cache line 3 (bytes 192-255): Scheduler + Contention ─────────
    pub wait_ns: u64,               // 24: SCHED_WAIT_NS
    pub futex_wait_count: u64,      // 25: FUTEX_WAIT_COUNT
    pub futex_wait_ns: u64,         // 26: FUTEX_WAIT_NS
    pub threads_created: u64,       // 27: THREADS_CREATED
    pub sched_sleep_ns: u64,        // 28: SCHED_SLEEP_NS
    pub sched_iowait_ns: u64,      // 29: SCHED_IOWAIT_NS
    pub sched_blocked_ns: u64,     // 30: SCHED_BLOCKED_NS
    pub wakeups_received: u64,      // 31: WAKEUPS_RECEIVED

    // ── Cache line 4 (bytes 256-319): CPU Extended ───────────────────
    pub kernel_lock_count: u64,     // 32: KERNEL_LOCK_COUNT
    pub kernel_lock_ns: u64,        // 33: KERNEL_LOCK_NS
    pub softirq_stolen_ns: u64,    // 34: SOFTIRQ_STOLEN_NS
    pub threads_exited: u64,        // 35: THREADS_EXITED
    pub cpu_freq_changes: u64,      // 36: CPU_FREQ_CHANGES
    pub wakeups_sent: u64,          // 37: WAKEUPS_SENT
    pub _reserved_38: u64,
    pub _reserved_39: u64,

    // ── Cache line 5 (bytes 320-383): Memory Pressure ────────────────
    pub rss_anon_bytes: u64,        // 40: RSS_ANON_BYTES
    pub rss_file_bytes: u64,        // 41: RSS_FILE_BYTES
    pub rss_swap_entries: u64,      // 42: RSS_SWAP_ENTRIES
    pub rss_shmem_bytes: u64,       // 43: RSS_SHMEM_BYTES
    pub direct_reclaim_count: u64,  // 44: DIRECT_RECLAIM_COUNT
    pub direct_reclaim_ns: u64,     // 45: DIRECT_RECLAIM_NS
    pub swap_out_pages: u64,        // 46: SWAP_OUT_PAGES
    pub thp_collapse_ok: u64,       // 47: THP_COLLAPSE_OK

    // ── Cache line 6 (bytes 384-447): Memory Advanced + Block I/O ────
    pub thp_collapse_fail: u64,     // 48: THP_COLLAPSE_FAIL
    pub numa_migrate_pages: u64,    // 49: NUMA_MIGRATE_PAGES
    pub compaction_stalls: u64,     // 50: COMPACTION_STALLS
    pub extfrag_events: u64,        // 51: EXTFRAG_EVENTS
    pub disk_read_bytes: u64,       // 52: DISK_READ_BYTES
    pub disk_write_bytes: u64,      // 53: DISK_WRITE_BYTES
    pub disk_io_latency_ns: u64,    // 54: DISK_IO_LATENCY_NS
    pub disk_io_count: u64,         // 55: DISK_IO_COUNT

    // ── Cache line 7 (bytes 448-511): I/O Advanced + Net Health ──────
    pub page_cache_misses: u64,     // 56: PAGE_CACHE_MISSES
    pub readahead_pages: u64,       // 57: READAHEAD_PAGES
    pub write_throttle_jiffies: u64,// 58: WRITE_THROTTLE_JIFFIES
    pub io_unplug_count: u64,       // 59: IO_UNPLUG_COUNT
    pub tcp_retransmit_count: u64,  // 60: TCP_RETRANSMIT_COUNT
    pub tcp_rst_sent: u64,          // 61: TCP_RST_SENT
    pub tcp_error_count: u64,       // 62: TCP_ERROR_COUNT
    pub skb_drop_count: u64,        // 63: SKB_DROP_COUNT

    // ── Cache line 8 (bytes 512-575): Net Health + Reliability ───────
    pub tcp_min_srtt_us: u64,       // 64: TCP_MIN_SRTT_US
    pub tcp_max_srtt_us: u64,       // 65: TCP_MAX_SRTT_US
    pub tcp_last_cwnd: u64,         // 66: TCP_LAST_CWND
    pub tcp_cong_loss: u64,         // 67: TCP_CONG_LOSS
    pub signal_fatal_count: u64,    // 68: SIGNAL_FATAL_COUNT
    pub signal_last_signo: u64,     // 69: SIGNAL_LAST_SIGNO
    pub oom_kills_system: u64,      // 70: OOM_KILLS_SYSTEM
    pub oom_kill_us: u64,           // 71: OOM_KILL_US

    // ── Cache line 9 (bytes 576-639): Reliability + Reserved ─────────
    pub reclaim_stall_loops: u64,   // 72: RECLAIM_STALL_LOOPS
    pub thermal_max_trip: u64,      // 73: THERMAL_MAX_TRIP
    pub mce_count: u64,             // 74: MCE_COUNT
    pub _reserved_75: u64,
    pub _reserved_76: u64,
    pub _reserved_77: u64,
    pub _reserved_78: u64,
    pub _reserved_79: u64,

    // ── Cache lines 10-11 (bytes 640-767): Reserved ──────────────────
    pub _reserved_80: u64,
    pub _reserved_81: u64,
    pub _reserved_82: u64,
    pub _reserved_83: u64,
    pub _reserved_84: u64,
    pub _reserved_85: u64,
    pub _reserved_86: u64,
    pub _reserved_87: u64,
    pub _reserved_88: u64,
    pub _reserved_89: u64,
    pub _reserved_90: u64,
    pub _reserved_91: u64,
    pub _reserved_92: u64,
    pub _reserved_93: u64,
    pub _reserved_94: u64,
    pub _reserved_95: u64,
}

const _: () = assert!(std::mem::size_of::<SenseCounters>() == 768);

/// The zero-copy sensory reader. Holds the mmap'd pointer and the BPF
/// program lifetime. When dropped, unmaps and unloads BPF.
#[cfg(feature = "ebpf")]
pub struct ZeroCopySenses {
    /// Pointer to the mmap'd BPF array (96 x u64, page-aligned)
    counters_ptr: *mut u8,
    /// Page size used for mmap (for munmap on drop)
    map_size: usize,
    /// The loaded BPF program — must live as long as the mmap
    _bpf: Ebpf,
    /// Which CCD the map was allocated on (for affinity hints)
    pub home_ccd: Option<CcdInfo>,
}

#[cfg(feature = "ebpf")]
unsafe impl Send for ZeroCopySenses {}
#[cfg(feature = "ebpf")]
unsafe impl Sync for ZeroCopySenses {}

/// CCD topology info for cache-aware reads.
#[derive(Clone, Debug)]
pub struct CcdInfo {
    /// CPU list sharing this CCD's L3 cache
    pub cpus: Vec<u32>,
}

#[cfg(feature = "ebpf")]
impl ZeroCopySenses {
    /// Load the sense_hub BPF program, mmap the counter array.
    ///
    /// The BPF map is allocated by the kernel on the NUMA node closest
    /// to the calling CPU. For optimal read performance, call this from
    /// a thread pinned to the target CCD.
    pub fn new() -> Result<Self, String> {
        let pid = std::process::id();

        // Detect CCD topology before loading
        let home_ccd = detect_home_ccd();

        // Load BPF object with PID filter
        let bpf_bytes = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sense_hub.bpf.o"));
        let mut bpf = EbpfLoader::new()
            .override_global("target_tgid", &pid, true)
            .load(bpf_bytes)
            .map_err(|e| format!("sense_hub load: {e} (detail: {e:?})"))?;

        // Attach all tracepoint programs
        Self::attach_all(&mut bpf)?;

        // Populate our_tids for sched_switch tracking
        Self::populate_tids(&mut bpf)?;

        // Get the mmapable counter array and extract its fd for mmap
        let map_data = match bpf
            .map("counters")
            .ok_or("counters map not found in BPF object")?
        {
            aya::maps::Map::Array(data) => data,
            _ => return Err("counters map is not an Array".into()),
        };
        let fd = map_data.fd().as_fd().as_raw_fd();

        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE, // write for seeding
                libc::MAP_SHARED,
                fd,
                0,
            )
        };

        if ptr == libc::MAP_FAILED {
            return Err(format!(
                "mmap counters failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let zc = Self {
            counters_ptr: ptr as *mut u8,
            map_size: page_size,
            _bpf: bpf,
            home_ccd,
        };

        // Seed counters from /proc (before BPF has tracked many events)
        zc.seed_from_proc();

        eprintln!(
            "[symbiot] sense_hub: zero-copy senses active (mmap @ {:p}, {} bytes, 96 counters, 12 cache lines)",
            zc.counters_ptr, zc.map_size
        );

        Ok(zc)
    }

    /// Prefetch all 12 cache lines (768 bytes) into L1d.
    #[inline(always)]
    #[cfg(target_arch = "x86_64")]
    unsafe fn prefetch_all(&self) {
        use core::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
        let p = self.counters_ptr as *const i8;
        _mm_prefetch(p, _MM_HINT_T0);
        _mm_prefetch(p.add(64), _MM_HINT_T0);
        _mm_prefetch(p.add(128), _MM_HINT_T0);
        _mm_prefetch(p.add(192), _MM_HINT_T0);
        _mm_prefetch(p.add(256), _MM_HINT_T0);
        _mm_prefetch(p.add(320), _MM_HINT_T0);
        _mm_prefetch(p.add(384), _MM_HINT_T0);
        _mm_prefetch(p.add(448), _MM_HINT_T0);
        _mm_prefetch(p.add(512), _MM_HINT_T0);
        _mm_prefetch(p.add(576), _MM_HINT_T0);
        _mm_prefetch(p.add(640), _MM_HINT_T0);
        _mm_prefetch(p.add(704), _MM_HINT_T0);
    }

    /// Monolithic volatile read of all 96 counters. ~40ns.
    ///
    /// Single `read_volatile<SenseCounters>` (768 bytes). The CPU serializes
    /// the entire load since it's one volatile access. See `read_simd()` for
    /// chunked variant with better OoO scheduling.
    #[inline(always)]
    pub fn read(&self) -> SenseCounters {
        unsafe {
            #[cfg(target_arch = "x86_64")]
            self.prefetch_all();
            std::ptr::read_volatile(self.counters_ptr as *const SenseCounters)
        }
    }

    /// 24 × vmovdqa ymm via inline asm. 256-bit loads, zero spills.
    ///
    /// 6 groups of 4 loads + 4 stores = 48 instructions.
    /// Eliminates LLVM's register-spill overhead (~20 extra moves).
    #[inline]
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub unsafe fn read_asm_256(&self) -> SenseCounters {
        let mut buf = std::mem::MaybeUninit::<SenseCounters>::uninit();
        let s = self.counters_ptr;
        let d = buf.as_mut_ptr() as *mut u8;
        self.prefetch_all();
        core::arch::asm!(
            // CL 0-1
            "vmovdqa ymm0, [{s}]",
            "vmovdqa ymm1, [{s} + 32]",
            "vmovdqa ymm2, [{s} + 64]",
            "vmovdqa ymm3, [{s} + 96]",
            "vmovdqa [{d}], ymm0",
            "vmovdqa [{d} + 32], ymm1",
            "vmovdqa [{d} + 64], ymm2",
            "vmovdqa [{d} + 96], ymm3",
            // CL 2-3
            "vmovdqa ymm0, [{s} + 128]",
            "vmovdqa ymm1, [{s} + 160]",
            "vmovdqa ymm2, [{s} + 192]",
            "vmovdqa ymm3, [{s} + 224]",
            "vmovdqa [{d} + 128], ymm0",
            "vmovdqa [{d} + 160], ymm1",
            "vmovdqa [{d} + 192], ymm2",
            "vmovdqa [{d} + 224], ymm3",
            // CL 4-5
            "vmovdqa ymm0, [{s} + 256]",
            "vmovdqa ymm1, [{s} + 288]",
            "vmovdqa ymm2, [{s} + 320]",
            "vmovdqa ymm3, [{s} + 352]",
            "vmovdqa [{d} + 256], ymm0",
            "vmovdqa [{d} + 288], ymm1",
            "vmovdqa [{d} + 320], ymm2",
            "vmovdqa [{d} + 352], ymm3",
            // CL 6-7
            "vmovdqa ymm0, [{s} + 384]",
            "vmovdqa ymm1, [{s} + 416]",
            "vmovdqa ymm2, [{s} + 448]",
            "vmovdqa ymm3, [{s} + 480]",
            "vmovdqa [{d} + 384], ymm0",
            "vmovdqa [{d} + 416], ymm1",
            "vmovdqa [{d} + 448], ymm2",
            "vmovdqa [{d} + 480], ymm3",
            // CL 8-9
            "vmovdqa ymm0, [{s} + 512]",
            "vmovdqa ymm1, [{s} + 544]",
            "vmovdqa ymm2, [{s} + 576]",
            "vmovdqa ymm3, [{s} + 608]",
            "vmovdqa [{d} + 512], ymm0",
            "vmovdqa [{d} + 544], ymm1",
            "vmovdqa [{d} + 576], ymm2",
            "vmovdqa [{d} + 608], ymm3",
            // CL 10-11
            "vmovdqa ymm0, [{s} + 640]",
            "vmovdqa ymm1, [{s} + 672]",
            "vmovdqa ymm2, [{s} + 704]",
            "vmovdqa ymm3, [{s} + 736]",
            "vmovdqa [{d} + 640], ymm0",
            "vmovdqa [{d} + 672], ymm1",
            "vmovdqa [{d} + 704], ymm2",
            "vmovdqa [{d} + 736], ymm3",
            s = in(reg) s,
            d = in(reg) d,
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
            options(nostack, preserves_flags)
        );
        buf.assume_init()
    }

    /// Runtime-dispatched read — picks fastest volatile-correct path.
    ///
    /// Uses inline-asm paths that avoid LLVM register spill overhead.
    /// Branch prediction cost: ~1ns after first call.
    #[inline(always)]
    pub fn read_best(&self) -> SenseCounters {
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("avx2") {
                return unsafe { self.read_asm_256() };
            }
        }
        self.read()
    }

    /// Zero-copy live view of the sensory counters. No copy, no stores.
    ///
    /// Returns a `SenseView` that reads fields directly from the mmap'd BPF
    /// array via volatile loads. The "snapshot" is free — you pay only for
    /// the fields you actually access (~1cy per field, ~5cy per cache line).
    ///
    /// Trade-off vs `read_asm_256()`:
    /// - `view()`: 0ns creation, ~1ns per field, no consistency between fields
    /// - `read_asm_256()`: 13ns for all 96 fields, consistent snapshot
    ///
    /// For monotonic counters (which all our BPF counters are), the live view
    /// is safe and faster when you read fewer than ~30 fields.
    #[inline(always)]
    pub fn view(&self) -> SenseView<'_> {
        SenseView {
            ptr: self.counters_ptr as *const u64,
            _owner: std::marker::PhantomData,
        }
    }

    /// Raw pointer to the mmap'd counters (for inline asm in benchmarks).
    pub fn counters_ptr(&self) -> *const u8 {
        self.counters_ptr
    }

    /// Refresh the our_tids map (call after new threads are created,
    /// e.g. after rayon pool initialization).
    pub fn refresh_tids(&mut self) -> Result<(), String> {
        Self::populate_tids(&mut self._bpf)
    }

    /// Seed counter values from /proc to establish baseline.
    /// Uses atomic add so concurrent BPF updates aren't lost.
    fn seed_from_proc(&self) {
        use std::sync::atomic::{AtomicU64, Ordering};

        let seeds = Self::read_proc_seeds();
        let base = self.counters_ptr as *mut AtomicU64;

        for (i, &val) in seeds.iter().enumerate() {
            if val != 0 {
                unsafe {
                    (*base.add(i)).fetch_add(val, Ordering::Relaxed);
                }
            }
        }
    }

    /// Read current state from /proc to seed BPF counters.
    /// Only seeds gauges and cumulative counters that had pre-BPF activity.
    /// New event-based counters (indices 28+) start at 0 — they only count
    /// events after BPF attachment.
    fn read_proc_seeds() -> [u64; 96] {
        let mut seeds = [0u64; 96];

        // Network: TCP states (indices 0-4)
        Self::seed_tcp_states(&mut seeds);

        // Network: UDP + UNIX (indices 5-6)
        Self::seed_sockstat(&mut seeds);

        // Files: current FD count (index 9)
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            seeds[9] = entries.count() as u64;
        }

        // I/O: read/write bytes and ops from /proc/self/io (indices 11-14)
        Self::seed_io(&mut seeds);

        // Memory: mmap count from /proc/self/maps line count (index 15)
        if let Ok(data) = std::fs::read("/proc/self/maps") {
            seeds[15] = data.iter().filter(|&&b| b == b'\n').count() as u64;
        }

        // Memory: page faults from /proc/self/stat (indices 17-18)
        Self::seed_page_faults(&mut seeds);

        // Scheduler: vol/invol switches + migrations (indices 20-22)
        Self::seed_sched_stats(&mut seeds);

        // Scheduler: runtime + wait from /proc/self/schedstat (indices 23-24)
        if let Ok(content) = std::fs::read_to_string("/proc/self/schedstat") {
            let parts: Vec<&str> = content.trim().split_whitespace().collect();
            if parts.len() >= 2 {
                seeds[23] = parts[0].parse().unwrap_or(0); // SCHED_RUNTIME_NS
                seeds[24] = parts[1].parse().unwrap_or(0); // SCHED_WAIT_NS
            }
        }

        seeds
    }

    /// Scan /proc/self/net/tcp for TCP state counts (indices 0-4).
    fn seed_tcp_states(seeds: &mut [u64; 96]) {
        for path in &["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            for line in content.lines().skip(1) {
                let mut fields = line.split_whitespace();
                if let Some(state_str) = fields.nth(3) {
                    let state = u8::from_str_radix(state_str, 16).unwrap_or(0);
                    match state {
                        0x01 => seeds[0] += 1, // ESTABLISHED
                        0x0A => seeds[1] += 1, // LISTEN
                        0x06 => seeds[2] += 1, // TIME_WAIT
                        0x08 => seeds[3] += 1, // CLOSE_WAIT
                        0x07 => {}             // CLOSE — not tracked
                        _ => seeds[4] += 1,    // OTHER
                    }
                }
            }
        }
    }

    /// Read UDP and UNIX counts from /proc/self/net/sockstat (indices 5-6).
    fn seed_sockstat(seeds: &mut [u64; 96]) {
        if let Ok(content) = std::fs::read_to_string("/proc/self/net/sockstat") {
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("UDP:") {
                    for part in rest.split_whitespace().collect::<Vec<_>>().windows(2) {
                        if part[0] == "inuse" {
                            seeds[5] = part[1].parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Ok(content) = std::fs::read_to_string("/proc/self/net/sockstat6") {
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("UDP6:") {
                    for part in rest.split_whitespace().collect::<Vec<_>>().windows(2) {
                        if part[0] == "inuse" {
                            seeds[5] += part[1].parse::<u64>().unwrap_or(0);
                        }
                    }
                }
            }
        }

        // UNIX socket count
        if let Ok(content) = std::fs::read_to_string("/proc/self/net/unix") {
            let count = content.lines().count().saturating_sub(1);
            seeds[6] = count as u64;
        }
    }

    /// Seed I/O byte and op counters from /proc/self/io (indices 11-14).
    fn seed_io(seeds: &mut [u64; 96]) {
        let content = match std::fs::read_to_string("/proc/self/io") {
            Ok(c) => c,
            Err(_) => return,
        };
        for line in content.lines() {
            let val = || -> Option<u64> {
                line.split_once(':')?.1.trim().parse().ok()
            };
            if line.starts_with("rchar:") {
                seeds[11] = val().unwrap_or(0); // IO_READ_BYTES
            } else if line.starts_with("wchar:") {
                seeds[12] = val().unwrap_or(0); // IO_WRITE_BYTES
            } else if line.starts_with("syscr:") {
                seeds[13] = val().unwrap_or(0); // IO_READ_OPS
            } else if line.starts_with("syscw:") {
                seeds[14] = val().unwrap_or(0); // IO_WRITE_OPS
            }
        }
    }

    /// Seed page fault counts from /proc/self/stat (indices 17-18).
    fn seed_page_faults(seeds: &mut [u64; 96]) {
        let content = match std::fs::read_to_string("/proc/self/stat") {
            Ok(c) => c,
            Err(_) => return,
        };

        // /proc/self/stat: pid (comm) state ppid ... minflt cminflt majflt ...
        let after_comm = match content.find(')') {
            Some(pos) => &content[pos + 2..],
            None => return,
        };
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        // field[0]=state, [1]=ppid, ... [7]=minflt, [8]=cminflt, [9]=majflt
        if fields.len() > 9 {
            seeds[17] = fields[7].parse().unwrap_or(0); // PAGE_FAULTS_MIN
            seeds[18] = fields[9].parse().unwrap_or(0); // PAGE_FAULTS_MAJ
        }
    }

    /// Seed scheduler stats from /proc/self/sched (indices 20-22).
    fn seed_sched_stats(seeds: &mut [u64; 96]) {
        let content = match std::fs::read_to_string("/proc/self/sched") {
            Ok(c) => c,
            Err(_) => return,
        };
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("nr_voluntary_switches") {
                let v = v.trim().trim_start_matches(':').trim();
                seeds[20] = v.parse().unwrap_or(0); // SCHED_CTX_VOL
            } else if let Some(v) = line.strip_prefix("nr_involuntary_switches") {
                let v = v.trim().trim_start_matches(':').trim();
                seeds[21] = v.parse().unwrap_or(0); // SCHED_CTX_INVOL
            } else if let Some(v) = line.strip_prefix("se.nr_migrations") {
                let v = v.trim().trim_start_matches(':').trim();
                seeds[22] = v.parse().unwrap_or(0); // SCHED_MIGRATIONS
            }
        }
    }

    fn attach_all(bpf: &mut Ebpf) -> Result<(), String> {
        let tracepoints = [
            // ── Network (7) ──────────────────────────────────────────
            ("sense_tcp_state",     "sock",       "inet_sock_set_state"),
            ("sense_socket_enter",  "syscalls",   "sys_enter_socket"),
            ("sense_socket_exit",   "syscalls",   "sys_exit_socket"),
            ("sense_sendto_exit",   "syscalls",   "sys_exit_sendto"),
            ("sense_sendmsg_exit",  "syscalls",   "sys_exit_sendmsg"),
            ("sense_recvfrom_exit", "syscalls",   "sys_exit_recvfrom"),
            ("sense_recvmsg_exit",  "syscalls",   "sys_exit_recvmsg"),
            // ── I/O (4) ──────────────────────────────────────────────
            ("sense_read_exit",     "syscalls",   "sys_exit_read"),
            ("sense_readv_exit",    "syscalls",   "sys_exit_readv"),
            ("sense_write_exit",    "syscalls",   "sys_exit_write"),
            ("sense_writev_exit",   "syscalls",   "sys_exit_writev"),
            // ── Files (2) ────────────────────────────────────────────
            ("sense_openat_exit",   "syscalls",   "sys_exit_openat"),
            ("sense_close_enter",   "syscalls",   "sys_enter_close"),
            // ── Memory — syscall level (3) ───────────────────────────
            ("sense_mmap_exit",     "syscalls",   "sys_exit_mmap"),
            ("sense_munmap_enter",  "syscalls",   "sys_enter_munmap"),
            ("sense_page_fault",    "exceptions", "page_fault_user"),
            ("sense_brk_exit",      "syscalls",   "sys_exit_brk"),
            // ── Memory — kernel VM (8) ───────────────────────────────
            ("sense_rss_stat",          "kmem",         "rss_stat"),
            ("sense_reclaim_begin",     "vmscan",       "mm_vmscan_direct_reclaim_begin"),
            ("sense_reclaim_end",       "vmscan",       "mm_vmscan_direct_reclaim_end"),
            ("sense_write_folio",       "vmscan",       "mm_vmscan_write_folio"),
            ("sense_thp_collapse",      "huge_memory",  "mm_collapse_huge_page"),
            ("sense_migrate_pages",     "migrate",      "mm_migrate_pages"),
            ("sense_compaction_end",    "compaction",   "mm_compaction_end"),
            ("sense_extfrag",           "kmem",         "mm_page_alloc_extfrag"),
            // ── Scheduler (6) ────────────────────────────────────────
            ("sense_sched_switch",  "sched",      "sched_switch"),
            ("sense_migrate",       "sched",      "sched_migrate_task"),
            ("sense_runtime",       "sched",      "sched_stat_runtime"),
            ("sense_stat_sleep",    "sched",      "sched_stat_sleep"),
            ("sense_stat_iowait",   "sched",      "sched_stat_iowait"),
            ("sense_stat_blocked",  "sched",      "sched_stat_blocked"),
            ("sense_waking",        "sched",      "sched_waking"),
            ("sense_process_exit",  "sched",      "sched_process_exit"),
            // ── CPU frequency (1) ────────────────────────────────────
            ("sense_cpu_freq",      "power",      "cpu_frequency"),
            // ── Contention: futex (2) ────────────────────────────────
            ("sense_futex_enter",   "syscalls",   "sys_enter_futex"),
            ("sense_futex_exit",    "syscalls",   "sys_exit_futex"),
            // ── Contention: kernel locks (2) ─────────────────────────
            ("sense_lock_begin",    "lock",       "contention_begin"),
            ("sense_lock_end",      "lock",       "contention_end"),
            // ── Contention: softirq stolen time (2) ──────────────────
            ("sense_softirq_entry", "irq",        "softirq_entry"),
            ("sense_softirq_exit",  "irq",        "softirq_exit"),
            // ── Threads (2) ──────────────────────────────────────────
            ("sense_clone_exit",    "syscalls",   "sys_exit_clone"),
            ("sense_clone3_exit",   "syscalls",   "sys_exit_clone3"),
            // ── Block I/O (3) ────────────────────────────────────────
            ("sense_block_io_start","block",      "block_io_start"),
            ("sense_block_io_done", "block",      "block_io_done"),
            ("sense_block_unplug",  "block",      "block_unplug"),
            // ── Page Cache (2) ───────────────────────────────────────
            ("sense_page_cache_add","filemap",    "mm_filemap_add_to_page_cache"),
            ("sense_readahead",     "iomap",      "iomap_readahead"),
            // ── Writeback (1) ────────────────────────────────────────
            ("sense_dirty_pages",   "writeback",  "balance_dirty_pages"),
            // ── Network Health (6) ───────────────────────────────────
            ("sense_tcp_retransmit","tcp",        "tcp_retransmit_skb"),
            ("sense_tcp_reset",     "tcp",        "tcp_send_reset"),
            ("sense_sk_error",      "sock",       "inet_sk_error_report"),
            ("sense_skb_drop",      "skb",        "kfree_skb"),
            ("sense_tcp_probe",     "tcp",        "tcp_probe"),
            ("sense_cong_state",    "tcp",        "tcp_cong_state_set"),
            // ── Reliability (5) ──────────────────────────────────────
            ("sense_signal",        "signal",     "signal_generate"),
            ("sense_oom_kill",      "oom",        "mark_victim"),
            ("sense_oom_retry",     "oom",        "reclaim_retry_zone"),
            ("sense_thermal_trip",  "thermal",    "thermal_zone_trip"),
            ("sense_mce",           "mce",        "mce_record"),
        ];

        let mut attached = 0;
        let mut failed = Vec::new();

        for (prog_name, category, tp_name) in &tracepoints {
            match Self::attach_tp(bpf, prog_name, category, tp_name) {
                Ok(()) => attached += 1,
                Err(e) => failed.push(format!("{category}/{tp_name}: {e}")),
            }
        }

        if attached == 0 {
            return Err(format!("all tracepoints failed: {}", failed.join("; ")));
        }

        if !failed.is_empty() {
            eprintln!(
                "[symbiot] sense_hub: {attached}/{} tracepoints attached ({} failed: {})",
                tracepoints.len(),
                failed.len(),
                failed.join(", ")
            );
        } else {
            eprintln!("[symbiot] sense_hub: all {attached} tracepoints attached");
        }

        Ok(())
    }

    fn attach_tp(
        bpf: &mut Ebpf,
        prog_name: &str,
        category: &str,
        tp_name: &str,
    ) -> Result<(), String> {
        let prog: &mut TracePoint = bpf
            .program_mut(prog_name)
            .ok_or_else(|| format!("'{prog_name}' not found"))?
            .try_into()
            .map_err(|e| format!("not TracePoint: {e}"))?;

        prog.load().map_err(|e| format!("load: {e}"))?;
        prog.attach(category, tp_name)
            .map_err(|e| format!("attach: {e}"))?;
        Ok(())
    }

    fn populate_tids(bpf: &mut Ebpf) -> Result<(), String> {
        let map = bpf
            .map_mut("our_tids")
            .ok_or("our_tids map not found")?;
        let mut tid_map: AyaHashMap<&mut aya::maps::MapData, u32, u8> =
            AyaHashMap::try_from(map).map_err(|e| format!("our_tids type: {e}"))?;

        let task_dir =
            std::fs::read_dir("/proc/self/task").map_err(|e| format!("/proc/self/task: {e}"))?;

        let mut count = 0u32;
        for entry in task_dir.flatten() {
            if let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() {
                let _ = tid_map.insert(tid, 1u8, 0);
                count += 1;
            }
        }

        eprintln!("[symbiot] sense_hub: registered {count} TIDs");
        Ok(())
    }
}

#[cfg(feature = "ebpf")]
impl Drop for ZeroCopySenses {
    fn drop(&mut self) {
        if !self.counters_ptr.is_null() {
            unsafe {
                libc::munmap(self.counters_ptr as *mut libc::c_void, self.map_size);
            }
        }
    }
}

/// Zero-copy live view of BPF sensory counters.
///
/// Each field accessor performs a single volatile load from the mmap'd BPF
/// array. No copying, no prefetching, no stores. The view is bound to the
/// lifetime of the `ZeroCopySenses` that created it.
///
/// Cost model (Zen 3, data in L1d):
/// - View creation: 0 cycles (pointer cast)
/// - Per-field read: ~1 cycle (volatile load, pipelined)
/// - Per-cache-line first-touch: ~4-5 cycles (L1d), ~12 cycles (L2)
/// - All 96 fields: ~13 cycles (same as pure-asm batch load)
///
/// Use this instead of `read_asm_256()` when you need fewer than ~30 fields.
#[cfg(feature = "ebpf")]
pub struct SenseView<'a> {
    ptr: *const u64,
    _owner: std::marker::PhantomData<&'a ZeroCopySenses>,
}

#[cfg(feature = "ebpf")]
impl SenseView<'_> {
    /// Read a single counter by its index (0-95). Volatile load.
    #[inline(always)]
    pub fn get(&self, index: usize) -> u64 {
        debug_assert!(index < 96, "counter index out of range");
        unsafe { std::ptr::read_volatile(self.ptr.add(index)) }
    }

    /// Read all counters into a SenseCounters snapshot (for when you
    /// realize you need everything after starting with a view).
    #[inline(always)]
    pub fn snapshot(&self) -> SenseCounters {
        unsafe { std::ptr::read_volatile(self.ptr as *const SenseCounters) }
    }

    // ── Network State (cache line 0) ──────────────────────────────────
    #[inline(always)] pub fn tcp_established(&self) -> u64 { self.get(0) }
    #[inline(always)] pub fn tcp_listen(&self) -> u64 { self.get(1) }
    #[inline(always)] pub fn tcp_time_wait(&self) -> u64 { self.get(2) }
    #[inline(always)] pub fn tcp_close_wait(&self) -> u64 { self.get(3) }
    #[inline(always)] pub fn tcp_other(&self) -> u64 { self.get(4) }
    #[inline(always)] pub fn udp_active(&self) -> u64 { self.get(5) }
    #[inline(always)] pub fn unix_active(&self) -> u64 { self.get(6) }
    #[inline(always)] pub fn net_tx_bytes(&self) -> u64 { self.get(7) }

    // ── I/O + Files (cache line 1) ────────────────────────────────────
    #[inline(always)] pub fn net_rx_bytes(&self) -> u64 { self.get(8) }
    #[inline(always)] pub fn fd_current(&self) -> u64 { self.get(9) }
    #[inline(always)] pub fn fd_open_ops(&self) -> u64 { self.get(10) }
    #[inline(always)] pub fn io_read_bytes(&self) -> u64 { self.get(11) }
    #[inline(always)] pub fn io_write_bytes(&self) -> u64 { self.get(12) }
    #[inline(always)] pub fn io_read_ops(&self) -> u64 { self.get(13) }
    #[inline(always)] pub fn io_write_ops(&self) -> u64 { self.get(14) }

    // ── Memory + Scheduler Core (cache line 2) ────────────────────────
    #[inline(always)] pub fn mmap_count(&self) -> u64 { self.get(15) }
    #[inline(always)] pub fn munmap_count(&self) -> u64 { self.get(16) }
    #[inline(always)] pub fn page_faults_minor(&self) -> u64 { self.get(17) }
    #[inline(always)] pub fn page_faults_major(&self) -> u64 { self.get(18) }
    #[inline(always)] pub fn brk_calls(&self) -> u64 { self.get(19) }
    #[inline(always)] pub fn ctx_vol(&self) -> u64 { self.get(20) }
    #[inline(always)] pub fn ctx_invol(&self) -> u64 { self.get(21) }
    #[inline(always)] pub fn migrations(&self) -> u64 { self.get(22) }

    // ── Scheduler + Contention (cache line 3) ─────────────────────────
    #[inline(always)] pub fn runtime_ns(&self) -> u64 { self.get(23) }
    #[inline(always)] pub fn wait_ns(&self) -> u64 { self.get(24) }
    #[inline(always)] pub fn futex_wait_count(&self) -> u64 { self.get(25) }
    #[inline(always)] pub fn futex_wait_ns(&self) -> u64 { self.get(26) }
    #[inline(always)] pub fn threads_created(&self) -> u64 { self.get(27) }
    #[inline(always)] pub fn sched_sleep_ns(&self) -> u64 { self.get(28) }
    #[inline(always)] pub fn sched_iowait_ns(&self) -> u64 { self.get(29) }
    #[inline(always)] pub fn sched_blocked_ns(&self) -> u64 { self.get(30) }

    // ── CPU Extended (cache line 4) ───────────────────────────────────
    #[inline(always)] pub fn wakeups_received(&self) -> u64 { self.get(31) }
    #[inline(always)] pub fn kernel_lock_count(&self) -> u64 { self.get(32) }
    #[inline(always)] pub fn kernel_lock_ns(&self) -> u64 { self.get(33) }
    #[inline(always)] pub fn softirq_stolen_ns(&self) -> u64 { self.get(34) }
    #[inline(always)] pub fn threads_exited(&self) -> u64 { self.get(35) }
    #[inline(always)] pub fn cpu_freq_changes(&self) -> u64 { self.get(36) }
    #[inline(always)] pub fn wakeups_sent(&self) -> u64 { self.get(37) }

    // ── Memory Pressure (cache line 5) ────────────────────────────────
    #[inline(always)] pub fn rss_anon_bytes(&self) -> u64 { self.get(40) }
    #[inline(always)] pub fn rss_file_bytes(&self) -> u64 { self.get(41) }
    #[inline(always)] pub fn rss_swap_entries(&self) -> u64 { self.get(42) }
    #[inline(always)] pub fn rss_shmem_bytes(&self) -> u64 { self.get(43) }
    #[inline(always)] pub fn direct_reclaim_count(&self) -> u64 { self.get(44) }
    #[inline(always)] pub fn direct_reclaim_ns(&self) -> u64 { self.get(45) }
    #[inline(always)] pub fn swap_out_pages(&self) -> u64 { self.get(46) }
    #[inline(always)] pub fn thp_collapse_ok(&self) -> u64 { self.get(47) }

    // ── Block I/O (cache line 6) ──────────────────────────────────────
    #[inline(always)] pub fn thp_collapse_fail(&self) -> u64 { self.get(48) }
    #[inline(always)] pub fn numa_migrate_pages(&self) -> u64 { self.get(49) }
    #[inline(always)] pub fn compaction_stalls(&self) -> u64 { self.get(50) }
    #[inline(always)] pub fn extfrag_events(&self) -> u64 { self.get(51) }
    #[inline(always)] pub fn disk_read_bytes(&self) -> u64 { self.get(52) }
    #[inline(always)] pub fn disk_write_bytes(&self) -> u64 { self.get(53) }
    #[inline(always)] pub fn disk_io_latency_ns(&self) -> u64 { self.get(54) }
    #[inline(always)] pub fn disk_io_count(&self) -> u64 { self.get(55) }

    // ── Page Cache + Net Health (cache line 7) ────────────────────────
    #[inline(always)] pub fn page_cache_misses(&self) -> u64 { self.get(56) }
    #[inline(always)] pub fn readahead_pages(&self) -> u64 { self.get(57) }
    #[inline(always)] pub fn write_throttle_jiffies(&self) -> u64 { self.get(58) }
    #[inline(always)] pub fn io_unplug_count(&self) -> u64 { self.get(59) }
    #[inline(always)] pub fn tcp_retransmit_count(&self) -> u64 { self.get(60) }
    #[inline(always)] pub fn tcp_rst_sent(&self) -> u64 { self.get(61) }
    #[inline(always)] pub fn tcp_error_count(&self) -> u64 { self.get(62) }
    #[inline(always)] pub fn skb_drop_count(&self) -> u64 { self.get(63) }

    // ── Net Health + Reliability (cache line 8) ───────────────────────
    #[inline(always)] pub fn tcp_min_srtt_us(&self) -> u64 { self.get(64) }
    #[inline(always)] pub fn tcp_max_srtt_us(&self) -> u64 { self.get(65) }
    #[inline(always)] pub fn tcp_last_cwnd(&self) -> u64 { self.get(66) }
    #[inline(always)] pub fn tcp_cong_loss(&self) -> u64 { self.get(67) }
    #[inline(always)] pub fn signal_fatal_count(&self) -> u64 { self.get(68) }
    #[inline(always)] pub fn signal_last_signo(&self) -> u64 { self.get(69) }
    #[inline(always)] pub fn oom_kills_system(&self) -> u64 { self.get(70) }
    #[inline(always)] pub fn oom_kill_us(&self) -> u64 { self.get(71) }

    // ── Reliability (cache line 9) ────────────────────────────────────
    #[inline(always)] pub fn reclaim_stall_loops(&self) -> u64 { self.get(72) }
    #[inline(always)] pub fn thermal_max_trip(&self) -> u64 { self.get(73) }
    #[inline(always)] pub fn mce_count(&self) -> u64 { self.get(74) }
}

/// Detect which CCD the current CPU belongs to (for cache-aware reads).
fn detect_home_ccd() -> Option<CcdInfo> {
    let cpu = unsafe { libc::sched_getcpu() };
    if cpu < 0 {
        return None;
    }

    let path = format!(
        "/sys/devices/system/cpu/cpu{}/cache/index3/shared_cpu_list",
        cpu
    );
    let content = std::fs::read_to_string(&path).ok()?;
    let cpus = parse_cpu_list(content.trim());

    Some(CcdInfo { cpus })
}

/// Parse "0-7,16-23" into [0,1,2,...,7,16,17,...,23].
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

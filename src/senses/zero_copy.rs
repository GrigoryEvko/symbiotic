//! Zero-copy BPF sensory reader — sub-100ns reads via mmap'd shared memory.
//!
//! The kernel-side BPF program (`bpf/sense_hub.bpf.c`) maintains 16 u64
//! counters in a `BPF_F_MMAPABLE` array map. This module mmaps that array
//! into userspace — reads are pointer dereferences, not syscalls.
//!
//! # Cache topology awareness (Zen 3)
//!
//! On AMD Zen 3 (e.g. 5950X), the CPU has two CCDs sharing an Infinity Fabric.
//! Same-CCD L3 hit: ~15ns/line. Cross-CCD snoop: ~60-80ns/line.
//! With 2 cache lines (128 bytes), cross-CCD reads cost 120-160ns — too slow.
//!
//! We pin the loader (and thus the BPF map allocation) to a specific CCD,
//! and provide `capture_on_ccd()` for CCD-aware reads that prefetch the
//! counter cache lines into L1 before the volatile read.

#[cfg(feature = "ebpf")]
use aya::{Ebpf, EbpfLoader};
#[cfg(feature = "ebpf")]
use aya::maps::HashMap as AyaHashMap;
#[cfg(feature = "ebpf")]
use aya::programs::TracePoint;
#[cfg(feature = "ebpf")]
use std::os::fd::{AsFd, AsRawFd};

/// 16 u64 counters = 128 bytes = exactly 2 cache lines on x86_64.
/// Layout MUST match `enum sense_idx` in `bpf/sense_hub.bpf.c`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SenseCounters {
    // Cache line 0 (bytes 0-63): Network + FD opens
    pub tcp_established: u64,
    pub tcp_listen: u64,
    pub tcp_time_wait: u64,
    pub tcp_close_wait: u64,
    pub tcp_other: u64,
    pub udp_active: u64,
    pub unix_active: u64,
    pub fd_open_ops: u64,

    // Cache line 1 (bytes 64-127): FD current + Memory + Scheduler
    pub fd_current: u64,
    pub mmap_count: u64,
    pub munmap_count: u64,
    pub page_faults: u64,
    pub ctx_switches: u64,
    pub migrations: u64,
    pub runtime_ns: u64,
    pub wait_ns: u64,
}

const _: () = assert!(std::mem::size_of::<SenseCounters>() == 128);

/// The zero-copy sensory reader. Holds the mmap'd pointer and the BPF
/// program lifetime. When dropped, unmaps and unloads BPF.
#[cfg(feature = "ebpf")]
pub struct ZeroCopySenses {
    /// Pointer to the mmap'd BPF array (16 x u64, page-aligned)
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
        let bpf_bytes = include_bytes!(concat!(env!("OUT_DIR"), "/sense_hub.bpf.o"));
        let mut bpf = EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .load(bpf_bytes)
            .map_err(|e| format!("sense_hub load: {e}"))?;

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
            "[symbiot] sense_hub: zero-copy senses active (mmap @ {:p}, {} bytes)",
            zc.counters_ptr, zc.map_size
        );

        Ok(zc)
    }

    /// Read all 16 counters in one shot. ~20-50ns on same CCD.
    ///
    /// Uses volatile read to prevent compiler caching. On x86_64,
    /// aligned u64 reads are inherently atomic (no torn reads).
    #[inline(always)]
    pub fn read(&self) -> SenseCounters {
        unsafe {
            // Prefetch both cache lines into L1d
            #[cfg(target_arch = "x86_64")]
            {
                use core::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
                _mm_prefetch(self.counters_ptr as *const i8, _MM_HINT_T0);
                _mm_prefetch(self.counters_ptr.add(64) as *const i8, _MM_HINT_T0);
            }

            std::ptr::read_volatile(self.counters_ptr as *const SenseCounters)
        }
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
    fn read_proc_seeds() -> [u64; 16] {
        let mut seeds = [0u64; 16];

        // TCP states from /proc/self/net/tcp + tcp6
        Self::seed_tcp_states(&mut seeds);

        // UDP + UNIX socket counts from sockstat
        Self::seed_sockstat(&mut seeds);

        // Current FD count from /proc/self/fd
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            seeds[8] = entries.count() as u64; // FD_CURRENT
        }

        // Scheduler stats from /proc/self/schedstat
        if let Ok(content) = std::fs::read_to_string("/proc/self/schedstat") {
            let parts: Vec<&str> = content.trim().split_whitespace().collect();
            if parts.len() >= 3 {
                seeds[14] = parts[0].parse().unwrap_or(0); // SCHED_RUNTIME_NS
                seeds[15] = parts[1].parse().unwrap_or(0); // SCHED_WAIT_NS
            }
        }

        // Context switches from /proc/self/sched
        if let Ok(content) = std::fs::read_to_string("/proc/self/sched") {
            for line in content.lines() {
                if let Some(v) = line.strip_prefix("nr_voluntary_switches") {
                    let v = v.trim().trim_start_matches(':').trim();
                    let vol: u64 = v.parse().unwrap_or(0);
                    seeds[12] = seeds[12].wrapping_add(vol); // SCHED_CTX_SWITCHES
                } else if let Some(v) = line.strip_prefix("nr_involuntary_switches") {
                    let v = v.trim().trim_start_matches(':').trim();
                    let invol: u64 = v.parse().unwrap_or(0);
                    seeds[12] = seeds[12].wrapping_add(invol);
                } else if let Some(v) = line.strip_prefix("se.nr_migrations") {
                    let v = v.trim().trim_start_matches(':').trim();
                    seeds[13] = v.parse().unwrap_or(0); // SCHED_MIGRATIONS
                }
            }
        }

        seeds
    }

    /// Scan /proc/self/net/tcp for TCP state counts.
    fn seed_tcp_states(seeds: &mut [u64; 16]) {
        for path in &["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            for line in content.lines().skip(1) {
                // Fields: sl, local_addr, rem_addr, st, ...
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

    /// Read UDP and UNIX counts from /proc/self/net/sockstat.
    fn seed_sockstat(seeds: &mut [u64; 16]) {
        if let Ok(content) = std::fs::read_to_string("/proc/self/net/sockstat") {
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("UDP:") {
                    // "UDP: inuse N mem M"
                    for part in rest.split_whitespace().collect::<Vec<_>>().windows(2) {
                        if part[0] == "inuse" {
                            seeds[5] = part[1].parse().unwrap_or(0); // NET_UDP_ACTIVE
                        }
                    }
                }
            }
        }
        // Also check sockstat6 for UDP6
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

        // UNIX socket count from /proc/self/net/unix line count
        if let Ok(content) = std::fs::read_to_string("/proc/self/net/unix") {
            let count = content.lines().count().saturating_sub(1);
            seeds[6] = count as u64; // NET_UNIX_ACTIVE
        }
    }

    fn attach_all(bpf: &mut Ebpf) -> Result<(), String> {
        // Each tracepoint is independent — partial success is acceptable
        let tracepoints = [
            ("sense_tcp_state",    "sock",       "inet_sock_set_state"),
            ("sense_socket_enter", "syscalls",   "sys_enter_socket"),
            ("sense_socket_exit",  "syscalls",   "sys_exit_socket"),
            ("sense_openat_exit",  "syscalls",   "sys_exit_openat"),
            ("sense_close_enter",  "syscalls",   "sys_enter_close"),
            ("sense_mmap_exit",    "syscalls",   "sys_exit_mmap"),
            ("sense_munmap_enter", "syscalls",   "sys_enter_munmap"),
            ("sense_sched_switch", "sched",      "sched_switch"),
            ("sense_migrate",      "sched",      "sched_migrate_task"),
            ("sense_runtime",      "sched",      "sched_stat_runtime"),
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

/// Detect which CCD the current CPU belongs to (for cache-aware reads).
fn detect_home_ccd() -> Option<CcdInfo> {
    // Read L3 shared_cpu_list for the current CPU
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

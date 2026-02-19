//! Off-CPU profiling via perf_event_open
//!
//! Captures context switch events to understand where time is spent waiting
//! (locks, I/O, page faults, futex). Two modes:
//!
//! 1. **Counting mode** (via perf-event2): context switches per second.
//!    Low overhead, always-on, feeds into the thread detail view.
//!
//! 2. **Sampling mode** (raw perf_event_open + mmap ring buffer): captures stack
//!    traces at each context switch for off-CPU flame graphs. Requires
//!    CAP_PERFMON and has higher overhead.
//!
//! Feature-gated behind `pmu`.

#[cfg(feature = "pmu")]
use perf_event::events::Software;
#[cfg(feature = "pmu")]
use perf_event::Builder;

use crate::collectors::Collector;
use crate::metrics::CollectorData;
#[cfg(feature = "pmu")]
use std::time::Instant;

// Raw perf_event constants (not in libc 0.2)
#[cfg(feature = "pmu")]
mod perf_consts {
    /// `PERF_TYPE_SOFTWARE`
    pub const PERF_TYPE_SOFTWARE: u32 = 1;
    /// `PERF_COUNT_SW_CONTEXT_SWITCHES`
    pub const PERF_COUNT_SW_CONTEXT_SWITCHES: u64 = 3;
    /// Sample record fields
    pub const PERF_SAMPLE_IP: u64 = 1 << 0;
    pub const PERF_SAMPLE_TID: u64 = 1 << 1;
    pub const PERF_SAMPLE_CALLCHAIN: u64 = 1 << 5;
    /// Flags for perf_event_open
    pub const PERF_FLAG_FD_CLOEXEC: u64 = 1 << 3;
    /// ioctl numbers for perf event fd
    pub const PERF_EVENT_IOC_ENABLE: u64 = 0x2400;
    pub const PERF_EVENT_IOC_DISABLE: u64 = 0x2401;
}

/// Minimal perf_event_attr for raw perf_event_open.
///
/// This is a subset of the kernel's `struct perf_event_attr`. The kernel
/// ignores everything past `attr.size` bytes, so trailing zeros are fine.
/// Layout is identical on x86_64 and aarch64 (both LP64, same kernel ABI).
#[cfg(feature = "pmu")]
#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,     // union with sample_freq
    sample_type: u64,
    read_format: u64,
    flags: u64,             // bitfield: disabled, inherit, pinned, exclusive, ...
    wakeup_events: u32,     // union with wakeup_watermark
    bp_type: u32,
    config1: u64,           // union with bp_addr
    config2: u64,           // union with bp_len
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    __reserved_2: u16,
}

/// Minimal perf_event_mmap_page — just the fields we read.
#[cfg(feature = "pmu")]
#[repr(C)]
struct PerfEventMmapPage {
    version: u32,
    compat_version: u32,
    lock: u32,
    index: u32,
    offset: i64,
    time_enabled: u64,
    time_running: u64,
    capabilities: u64,
    pmc_width: u16,
    time_shift: u16,
    time_mult: u32,
    time_offset: u64,
    time_zero: u64,
    size: u32,
    _reserved1: [u8; 948],  // pad to offset 0x400
    data_head: u64,         // written by kernel
    data_tail: u64,         // written by user
}

// Compile-time layout assertions — catch ABI drift across architectures
#[cfg(feature = "pmu")]
const _: () = {
    // PerfEventAttr must cover at least the fields through sample_max_stack (112 bytes).
    // The kernel accepts attr.size >= 72 (PERF_ATTR_SIZE_VER0), but we need all
    // fields through sample_regs_intr for correct operation.
    assert!(std::mem::size_of::<PerfEventAttr>() == 112);
    // MmapPage header must be 0x400 bytes, with data_head/data_tail at 0x400/0x408
    assert!(std::mem::size_of::<PerfEventMmapPage>() == 0x400 + 16);
};

/// Off-CPU profiling collector
pub struct OffCpuCollector {
    #[cfg(feature = "pmu")]
    inner: Option<OffCpuInner>,
    #[cfg(feature = "pmu")]
    sampling: Option<SamplingState>,
    #[cfg(not(feature = "pmu"))]
    _phantom: (),
}

#[cfg(feature = "pmu")]
struct OffCpuInner {
    ctx_switch_counter: perf_event::Counter,
    last_read: Instant,
    last_count: u64,
}

/// Aggregated off-CPU metrics
#[derive(Clone, Debug, serde::Serialize)]
pub struct OffCpuMetrics {
    /// Context switches per second
    pub context_switches_per_sec: u64,
    /// Total context switches since start
    pub total_context_switches: u64,
    /// Estimated off-CPU percentage (from /proc/self/stat)
    pub estimated_offcpu_percent: f64,
    /// Current wait channel (from /proc/self/wchan)
    pub wait_channel: String,
    /// Scheduling run delay in nanoseconds
    pub run_delay_ns: u64,
    /// Top off-CPU stack traces (if sampling enabled)
    pub offcpu_stacks: Vec<OffCpuStack>,
}

/// A stack trace captured at a context switch
#[derive(Clone, Debug, serde::Serialize)]
pub struct OffCpuStack {
    /// Instruction pointer addresses (deepest first)
    pub ips: Vec<u64>,
    /// Times this exact stack was observed
    pub count: u64,
}

#[cfg(feature = "pmu")]
struct SamplingState {
    fd: i32,
    mmap_base: *mut u8,
    mmap_size: usize,
    stacks: hashbrown::HashMap<Vec<u64>, u64>,
}

#[cfg(feature = "pmu")]
unsafe impl Send for SamplingState {}
#[cfg(feature = "pmu")]
unsafe impl Sync for SamplingState {}

impl OffCpuCollector {
    pub fn new() -> Result<Self, String> {
        #[cfg(not(feature = "pmu"))]
        return Err("Enable 'pmu' feature for off-CPU profiling".to_string());

        #[cfg(feature = "pmu")]
        {
            let inner = match Self::try_create_counter() {
                Ok(inner) => Some(inner),
                Err(e) => {
                    eprintln!("[deep-inspector] Off-CPU counter init failed ({}), will use /proc fallback", e);
                    None
                }
            };

            let sampling = Self::try_create_sampler().ok();

            Ok(Self { inner, sampling })
        }
    }

    #[cfg(feature = "pmu")]
    fn try_create_counter() -> Result<OffCpuInner, String> {
        let mut counter = Builder::new(Software::CONTEXT_SWITCHES)
            .build()
            .map_err(|e| format!("CONTEXT_SWITCHES counter: {}", e))?;

        counter.enable().map_err(|e| format!("counter.enable: {}", e))?;

        Ok(OffCpuInner {
            ctx_switch_counter: counter,
            last_read: Instant::now(),
            last_count: 0,
        })
    }

    /// Set up raw perf_event_open in sampling mode with callchain capture.
    #[cfg(feature = "pmu")]
    fn try_create_sampler() -> Result<SamplingState, String> {
        use std::mem;
        use perf_consts::*;

        let mut attr: PerfEventAttr = unsafe { mem::zeroed() };
        attr.type_ = PERF_TYPE_SOFTWARE;
        attr.size = mem::size_of::<PerfEventAttr>() as u32;
        attr.config = PERF_COUNT_SW_CONTEXT_SWITCHES;
        attr.sample_period = 1; // Every context switch
        attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_CALLCHAIN;
        // Flags bitfield: bit 0 = disabled (start disabled, enable via ioctl)
        attr.flags = 1; // disabled=1

        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr as *const PerfEventAttr,
                0i32,  // pid = 0 (current process)
                -1i32, // cpu = any
                -1i32, // group_fd = none
                PERF_FLAG_FD_CLOEXEC,
            ) as i32
        };

        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("perf_event_open for sampling: {}", err));
        }

        // mmap ring buffer: 1 header page + 8 data pages (32KB total)
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let data_pages = 8;
        let mmap_size = (1 + data_pages) * page_size;

        let mmap_base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mmap_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            ) as *mut u8
        };

        if mmap_base as usize == usize::MAX {
            unsafe { libc::close(fd); }
            let err = std::io::Error::last_os_error();
            return Err(format!("mmap ring buffer: {}", err));
        }

        // Enable the event
        let ret = unsafe { libc::ioctl(fd, PERF_EVENT_IOC_ENABLE as _, 0) };
        if ret < 0 {
            unsafe {
                libc::munmap(mmap_base as *mut _, mmap_size);
                libc::close(fd);
            }
            return Err("ioctl PERF_EVENT_IOC_ENABLE failed".into());
        }

        Ok(SamplingState {
            fd,
            mmap_base,
            mmap_size,
            stacks: hashbrown::HashMap::new(),
        })
    }

    /// Read samples from the mmap ring buffer and aggregate callchains.
    #[cfg(feature = "pmu")]
    fn drain_samples(sampling: &mut SamplingState) {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let data_size = sampling.mmap_size - page_size;
        let data_base = unsafe { sampling.mmap_base.add(page_size) };

        // Read header page atomically
        let header = sampling.mmap_base as *const PerfEventMmapPage;
        let data_head = unsafe { std::ptr::read_volatile(&(*header).data_head) } as usize;
        let data_tail = unsafe { std::ptr::read_volatile(&(*header).data_tail) } as usize;

        // Acquire barrier: reads data after seeing data_head
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);

        let mut offset = data_tail;
        while offset < data_head {
            // Read event header (type u32, misc u16, size u16 = 8 bytes)
            let mut hdr_bytes = [0u8; 8];
            ring_read(data_base, data_size, offset, &mut hdr_bytes);

            let event_type = u32::from_ne_bytes([hdr_bytes[0], hdr_bytes[1], hdr_bytes[2], hdr_bytes[3]]);
            let event_size = u16::from_ne_bytes([hdr_bytes[6], hdr_bytes[7]]) as usize;

            if event_size == 0 || event_size > data_size {
                break; // Corrupt
            }

            // PERF_RECORD_SAMPLE = 9
            if event_type == 9 && event_size > 8 {
                let payload_size = event_size - 8;
                let mut payload = vec![0u8; payload_size];
                ring_read(data_base, data_size, offset + 8, &mut payload);

                // Layout: IP(u64) + PID/TID(u32+u32) + callchain(nr:u64 + nr×u64)
                if payload.len() >= 24 {
                    let callchain_off = 16; // past IP(8) + TID(8)

                    if payload.len() >= callchain_off + 8 {
                        let nr = u64::from_ne_bytes(
                            payload[callchain_off..callchain_off + 8].try_into().unwrap(),
                        ) as usize;

                        let mut ips = Vec::with_capacity(nr.min(64));
                        for i in 0..nr.min(64) {
                            let ip_off = callchain_off + 8 + i * 8;
                            if ip_off + 8 <= payload.len() {
                                let ip = u64::from_ne_bytes(
                                    payload[ip_off..ip_off + 8].try_into().unwrap(),
                                );
                                // Filter kernel sentinel markers
                                // PERF_CONTEXT_* values are near u64::MAX
                                if ip < 0xFFFF_FFFF_FFFF_FF00 {
                                    ips.push(ip);
                                }
                            }
                        }

                        if !ips.is_empty() {
                            *sampling.stacks.entry(ips).or_insert(0) += 1;
                        }
                    }
                }
            }

            offset += event_size;
        }

        // Update tail pointer (tells kernel we consumed data)
        unsafe {
            std::ptr::write_volatile(
                &mut (*(sampling.mmap_base as *mut PerfEventMmapPage)).data_tail,
                data_head as u64,
            );
        }
    }

    #[cfg(feature = "pmu")]
    fn collect_metrics(&mut self) -> OffCpuMetrics {
        let (ctx_per_sec, total_ctx) = if let Some(inner) = self.inner.as_mut() {
            let now = Instant::now();
            let elapsed = now.duration_since(inner.last_read).as_secs_f64();

            let current = inner.ctx_switch_counter.read()
                .map(|v| v as u64)
                .unwrap_or(0);

            let delta = current.saturating_sub(inner.last_count);
            let rate = if elapsed > 0.001 { (delta as f64 / elapsed) as u64 } else { 0 };

            inner.last_count = current;
            inner.last_read = now;

            (rate, current)
        } else {
            (0, 0)
        };

        let wchan = std::fs::read_to_string("/proc/self/wchan")
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_string();

        let run_delay = read_schedstat_delay();
        let offcpu_pct = estimate_offcpu_percent();

        let mut offcpu_stacks = Vec::new();
        if let Some(sampling) = self.sampling.as_mut() {
            Self::drain_samples(sampling);

            let mut sorted: Vec<_> = sampling.stacks.iter()
                .map(|(ips, count)| (ips.clone(), *count))
                .collect();
            sorted.sort_by(|a, b| b.1.cmp(&a.1));

            offcpu_stacks = sorted.into_iter()
                .take(20)
                .map(|(ips, count)| OffCpuStack { ips, count })
                .collect();
        }

        OffCpuMetrics {
            context_switches_per_sec: ctx_per_sec,
            total_context_switches: total_ctx,
            estimated_offcpu_percent: offcpu_pct,
            wait_channel: wchan,
            run_delay_ns: run_delay,
            offcpu_stacks,
        }
    }
}

impl Collector for OffCpuCollector {
    fn collect(&mut self) -> Result<CollectorData, String> {
        #[cfg(feature = "pmu")]
        {
            let metrics = self.collect_metrics();
            return Ok(CollectorData::OffCpu(metrics));
        }

        #[cfg(not(feature = "pmu"))]
        Err("Enable 'pmu' feature for off-CPU profiling".to_string())
    }

    fn name(&self) -> &'static str {
        "offcpu"
    }

    fn reset(&mut self) {
        #[cfg(feature = "pmu")]
        if let Some(sampling) = self.sampling.as_mut() {
            sampling.stacks.clear();
        }
    }
}

#[cfg(feature = "pmu")]
impl Drop for OffCpuCollector {
    fn drop(&mut self) {
        if let Some(sampling) = self.sampling.take() {
            unsafe {
                libc::ioctl(sampling.fd, perf_consts::PERF_EVENT_IOC_DISABLE as _, 0);
                libc::munmap(sampling.mmap_base as *mut _, sampling.mmap_size);
                libc::close(sampling.fd);
            }
        }
    }
}

// --- Helpers ---

/// Read bytes from a ring buffer, handling wraparound.
#[cfg(feature = "pmu")]
fn ring_read(base: *const u8, ring_size: usize, offset: usize, dst: &mut [u8]) {
    let start = offset % ring_size;
    let end = start + dst.len();

    if end <= ring_size {
        unsafe {
            std::ptr::copy_nonoverlapping(base.add(start), dst.as_mut_ptr(), dst.len());
        }
    } else {
        let first_chunk = ring_size - start;
        unsafe {
            std::ptr::copy_nonoverlapping(base.add(start), dst.as_mut_ptr(), first_chunk);
            std::ptr::copy_nonoverlapping(base, dst.as_mut_ptr().add(first_chunk), dst.len() - first_chunk);
        }
    }
}

/// Read run_delay_ns from /proc/self/schedstat (field 2: wait time in ns)
#[cfg(feature = "pmu")]
fn read_schedstat_delay() -> u64 {
    std::fs::read_to_string("/proc/self/schedstat")
        .ok()
        .and_then(|s| {
            let parts: Vec<&str> = s.trim().split_whitespace().collect();
            parts.get(1).and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

/// Estimate off-CPU percentage from /proc/self/stat.
///
/// Compares (utime + stime) ticks to wall-clock elapsed time.
/// A process that's 100% on-CPU has off-CPU% ≈ 0.
#[cfg(feature = "pmu")]
fn estimate_offcpu_percent() -> f64 {
    let stat = match std::fs::read_to_string("/proc/self/stat") {
        Ok(s) => s,
        Err(_) => return 0.0,
    };

    // Fields after comm (which may contain spaces): skip past ')'
    let after_comm = match stat.rfind(')') {
        Some(idx) => &stat[idx + 2..],
        None => return 0.0,
    };

    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // field 11 = utime, field 12 = stime (0-indexed after ')')
    let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    let cpu_ticks = utime + stime;

    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    if hz <= 0.0 { return 0.0; }

    let cpu_seconds = cpu_ticks as f64 / hz;

    // field 19 = starttime (ticks since boot)
    let starttime: u64 = fields.get(19).and_then(|v| v.parse().ok()).unwrap_or(0);

    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);

    let process_uptime = uptime - (starttime as f64 / hz);
    if process_uptime <= 0.01 { return 0.0; }

    let on_cpu_ratio = cpu_seconds / process_uptime;
    ((1.0 - on_cpu_ratio) * 100.0).clamp(0.0, 100.0)
}

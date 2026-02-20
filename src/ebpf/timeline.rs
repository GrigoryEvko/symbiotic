//! Zero-copy timeline reader — sub-nanosecond per-event reads via mmap'd BPF arrays.
//!
//! Each BPF program (sched_switch, syscall_latency, lock_contention) maintains a
//! `BPF_F_MMAPABLE` circular buffer. We mmap these directly — reads are volatile
//! pointer dereferences, not syscalls.
//!
//! Architecture (same as SenseCounters):
//! - BPF side: `bpf_map_lookup_elem()` → atomic `write_idx` increment → write event fields
//! - Rust side: `mmap()` the array fd → `read_volatile()` per field → sub-nanosecond
//!
//! Write ordering: BPF writes `ts_ns` LAST. x86_64 TSO guarantees that if the reader
//! sees a non-zero `ts_ns`, all prior field stores from that CPU are visible.

#[cfg(feature = "ebpf")]
use aya::Ebpf;
#[cfg(feature = "ebpf")]
use std::os::fd::{AsFd, AsRawFd};

use super::types::*;

/// Mmap'd pointer to one timeline buffer + its unmap size.
struct MmapRegion {
    ptr: *mut u8,
    size: usize,
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.size); }
        }
    }
}

// SAFETY: The mmap'd memory is shared with BPF (kernel-side).
// BPF programs are single-threaded per CPU. Rust reads via volatile loads.
// x86_64 TSO provides the memory ordering guarantees we need.
unsafe impl Send for MmapRegion {}
unsafe impl Sync for MmapRegion {}

/// Zero-copy timeline reader. Holds mmap'd pointers to 4 BPF circular buffers.
/// Each read is a volatile pointer dereference — no syscalls, no copies.
pub struct TimelineReader {
    sched: Option<MmapRegion>,
    syscall: Option<MmapRegion>,
    lock: Option<MmapRegion>,
    pmu: Option<MmapRegion>,
}

unsafe impl Send for TimelineReader {}
unsafe impl Sync for TimelineReader {}

/// Mmap a BPF_F_MMAPABLE array map from a loaded BPF program.
#[cfg(feature = "ebpf")]
fn mmap_timeline_map(bpf: &Ebpf, map_name: &str, expected_size: usize) -> Option<MmapRegion> {
    let map = bpf.map(map_name)?;
    let map_data = match map {
        aya::maps::Map::Array(data) => data,
        _ => {
            eprintln!("[symbiot] timeline: {map_name} is not an Array");
            return None;
        }
    };

    let fd = map_data.fd().as_fd().as_raw_fd();
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    // Round up to page boundary
    let map_size = (expected_size + page_size - 1) & !(page_size - 1);

    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_size,
            libc::PROT_READ, // read-only from Rust side
            libc::MAP_SHARED,
            fd,
            0,
        )
    };

    if ptr == libc::MAP_FAILED {
        eprintln!(
            "[symbiot] timeline: mmap {map_name} failed: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }

    eprintln!(
        "[symbiot] timeline: {map_name} mmap'd @ {:p} ({} bytes, {} pages)",
        ptr, map_size, map_size / page_size
    );

    Some(MmapRegion { ptr: ptr as *mut u8, size: map_size })
}

impl TimelineReader {
    /// Create timeline reader by mmap'ing timeline maps from loaded BPF programs.
    #[cfg(feature = "ebpf")]
    pub fn from_programs(
        sched_bpf: Option<&Ebpf>,
        syscall_bpf: Option<&Ebpf>,
        lock_bpf: Option<&Ebpf>,
        pmu_bpf: Option<&Ebpf>,
    ) -> Self {
        let sched = sched_bpf.and_then(|b| {
            mmap_timeline_map(b, "sched_timeline", std::mem::size_of::<SchedTimeline>())
        });
        let syscall = syscall_bpf.and_then(|b| {
            mmap_timeline_map(b, "syscall_timeline", std::mem::size_of::<SyscallTimeline>())
        });
        let lock = lock_bpf.and_then(|b| {
            mmap_timeline_map(b, "lock_timeline", std::mem::size_of::<LockTimeline>())
        });
        let pmu = pmu_bpf.and_then(|b| {
            mmap_timeline_map(b, "pmu_sample_buf", std::mem::size_of::<PmuSampleTimeline>())
        });

        let n = sched.is_some() as usize
            + syscall.is_some() as usize
            + lock.is_some() as usize
            + pmu.is_some() as usize;
        if n > 0 {
            eprintln!("[symbiot] timeline: {n}/4 zero-copy buffers active");
        }

        Self { sched, syscall, lock, pmu }
    }

    /// Stub for non-ebpf builds.
    #[cfg(not(feature = "ebpf"))]
    pub fn empty() -> Self {
        Self { sched: None, syscall: None, lock: None, pmu: None }
    }

    // ─── Sub-nanosecond volatile reads ─────────────────────────────

    /// Acquire fence after reading a write cursor from shared BPF memory.
    ///
    /// On x86_64 TSO this is a no-op (all loads are acquire). On aarch64/ARM,
    /// this ensures that event field reads issued after the cursor load see
    /// all stores the BPF side made before incrementing `write_idx`.
    #[inline(always)]
    fn acquire_fence() {
        #[cfg(not(target_arch = "x86_64"))]
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
    }

    /// Read the sched timeline write cursor. Single volatile load (~1cy).
    #[inline(always)]
    pub fn sched_write_idx(&self) -> u64 {
        match &self.sched {
            Some(m) => unsafe {
                let idx = std::ptr::read_volatile(&(*(m.ptr as *const SchedTimeline)).hdr.write_idx);
                Self::acquire_fence();
                idx
            },
            None => 0,
        }
    }

    /// Read one sched event by slot index. 3 volatile loads (~3cy).
    #[inline(always)]
    pub fn sched_event(&self, slot: usize) -> Option<TimelineSchedEvent> {
        let m = self.sched.as_ref()?;
        debug_assert!(slot < TIMELINE_CAPACITY);
        Some(unsafe {
            std::ptr::read_volatile(
                &(*(m.ptr as *const SchedTimeline)).events[slot]
            )
        })
    }

    /// Read the syscall timeline write cursor.
    #[inline(always)]
    pub fn syscall_write_idx(&self) -> u64 {
        match &self.syscall {
            Some(m) => unsafe {
                let idx = std::ptr::read_volatile(&(*(m.ptr as *const SyscallTimeline)).hdr.write_idx);
                Self::acquire_fence();
                idx
            },
            None => 0,
        }
    }

    /// Read one syscall event by slot index.
    #[inline(always)]
    pub fn syscall_event(&self, slot: usize) -> Option<TimelineSyscallEvent> {
        let m = self.syscall.as_ref()?;
        debug_assert!(slot < TIMELINE_CAPACITY);
        Some(unsafe {
            std::ptr::read_volatile(
                &(*(m.ptr as *const SyscallTimeline)).events[slot]
            )
        })
    }

    /// Read the lock timeline write cursor.
    #[inline(always)]
    pub fn lock_write_idx(&self) -> u64 {
        match &self.lock {
            Some(m) => unsafe {
                let idx = std::ptr::read_volatile(&(*(m.ptr as *const LockTimeline)).hdr.write_idx);
                Self::acquire_fence();
                idx
            },
            None => 0,
        }
    }

    /// Read one lock event by slot index.
    #[inline(always)]
    pub fn lock_event(&self, slot: usize) -> Option<TimelineLockEvent> {
        let m = self.lock.as_ref()?;
        debug_assert!(slot < TIMELINE_CAPACITY);
        Some(unsafe {
            std::ptr::read_volatile(
                &(*(m.ptr as *const LockTimeline)).events[slot]
            )
        })
    }

    // ─── PMU sample volatile reads ─────────────────────────────────

    /// Read the PMU sample write cursor.
    #[inline(always)]
    pub fn pmu_write_idx(&self) -> u64 {
        match &self.pmu {
            Some(m) => unsafe {
                let idx = std::ptr::read_volatile(&(*(m.ptr as *const PmuSampleTimeline)).hdr.write_idx);
                Self::acquire_fence();
                idx
            },
            None => 0,
        }
    }

    /// Read one PMU sample event by slot index.
    #[inline(always)]
    pub fn pmu_event(&self, slot: usize) -> Option<PmuSampleBpfEvent> {
        let m = self.pmu.as_ref()?;
        debug_assert!(slot < PMU_SAMPLE_CAPACITY);
        Some(unsafe {
            std::ptr::read_volatile(
                &(*(m.ptr as *const PmuSampleTimeline)).events[slot]
            )
        })
    }

    // ─── Bulk drain: snapshot new events since last read ───────────

    /// Drain all new sched events since `last_idx`. Returns (events, new_idx).
    /// Each event read is 3 volatile loads (~100ns for 100 events).
    pub fn drain_sched(&self, last_idx: u64) -> (Vec<TimelineSchedEvent>, u64) {
        let write_idx = self.sched_write_idx();
        if write_idx <= last_idx || self.sched.is_none() {
            return (Vec::new(), last_idx);
        }

        // If we wrapped more than CAPACITY, skip the overwritten events
        let start = if write_idx - last_idx > TIMELINE_CAPACITY as u64 {
            write_idx - TIMELINE_CAPACITY as u64
        } else {
            last_idx
        };

        let count = (write_idx - start) as usize;
        let mut events = Vec::with_capacity(count);

        for i in start..write_idx {
            let slot = (i & TIMELINE_MASK) as usize;
            if let Some(evt) = self.sched_event(slot) {
                // ts_ns != 0 means the event was fully written
                if evt.ts_ns != 0 {
                    events.push(evt);
                }
            }
        }

        (events, write_idx)
    }

    /// Drain all new syscall events since `last_idx`.
    pub fn drain_syscall(&self, last_idx: u64) -> (Vec<TimelineSyscallEvent>, u64) {
        let write_idx = self.syscall_write_idx();
        if write_idx <= last_idx || self.syscall.is_none() {
            return (Vec::new(), last_idx);
        }

        let start = if write_idx - last_idx > TIMELINE_CAPACITY as u64 {
            write_idx - TIMELINE_CAPACITY as u64
        } else {
            last_idx
        };

        let count = (write_idx - start) as usize;
        let mut events = Vec::with_capacity(count);

        for i in start..write_idx {
            let slot = (i & TIMELINE_MASK) as usize;
            if let Some(evt) = self.syscall_event(slot) {
                if evt.ts_ns != 0 {
                    events.push(evt);
                }
            }
        }

        (events, write_idx)
    }

    /// Drain all new lock events since `last_idx`.
    pub fn drain_lock(&self, last_idx: u64) -> (Vec<TimelineLockEvent>, u64) {
        let write_idx = self.lock_write_idx();
        if write_idx <= last_idx || self.lock.is_none() {
            return (Vec::new(), last_idx);
        }

        let start = if write_idx - last_idx > TIMELINE_CAPACITY as u64 {
            write_idx - TIMELINE_CAPACITY as u64
        } else {
            last_idx
        };

        let count = (write_idx - start) as usize;
        let mut events = Vec::with_capacity(count);

        for i in start..write_idx {
            let slot = (i & TIMELINE_MASK) as usize;
            if let Some(evt) = self.lock_event(slot) {
                if evt.ts_ns != 0 {
                    events.push(evt);
                }
            }
        }

        (events, write_idx)
    }

    /// Drain all new PMU sample events since `last_idx`.
    pub fn drain_pmu_samples(&self, last_idx: u64) -> (Vec<PmuSampleBpfEvent>, u64) {
        let write_idx = self.pmu_write_idx();
        if write_idx <= last_idx || self.pmu.is_none() {
            return (Vec::new(), last_idx);
        }

        let start = if write_idx - last_idx > PMU_SAMPLE_CAPACITY as u64 {
            write_idx - PMU_SAMPLE_CAPACITY as u64
        } else {
            last_idx
        };

        let count = (write_idx - start) as usize;
        let mut events = Vec::with_capacity(count);

        for i in start..write_idx {
            let slot = (i & PMU_SAMPLE_MASK) as usize;
            if let Some(evt) = self.pmu_event(slot) {
                if evt.ts_ns != 0 {
                    events.push(evt);
                }
            }
        }

        (events, write_idx)
    }

    /// Whether the PMU sample buffer is active.
    pub fn has_pmu_samples(&self) -> bool {
        self.pmu.is_some()
    }

    /// How many timeline buffers are active.
    pub fn active_count(&self) -> usize {
        self.sched.is_some() as usize
            + self.syscall.is_some() as usize
            + self.lock.is_some() as usize
            + self.pmu.is_some() as usize
    }
}

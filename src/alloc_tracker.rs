//! Per-region allocation tracking via a global allocator wrapper.
//!
//! When the `alloc-track` feature is enabled, `TrackingAllocator<A>` wraps any
//! `GlobalAlloc` and increments thread-local counters on each alloc/dealloc.
//! `RegionGuard` snapshots these counters on enter and diffs on exit, attributing
//! allocations to the active profiling region.
//!
//! Overhead: ~50ns per alloc/dealloc (TLS counter increment).

use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;

// ─── Thread-local allocation counters ────────────────────────────────────────

thread_local! {
    static ALLOC_COUNT: Cell<u64> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<u64> = const { Cell::new(0) };
    static DEALLOC_COUNT: Cell<u64> = const { Cell::new(0) };
    static DEALLOC_BYTES: Cell<u64> = const { Cell::new(0) };
}

/// Snapshot current thread-local allocation counters.
/// Returns (alloc_count, alloc_bytes, dealloc_count, dealloc_bytes).
pub fn snapshot_alloc_counters() -> (u64, u64, u64, u64) {
    ALLOC_COUNT.with(|c| {
        ALLOC_BYTES.with(|b| {
            DEALLOC_COUNT.with(|dc| {
                DEALLOC_BYTES.with(|db| {
                    (c.get(), b.get(), dc.get(), db.get())
                })
            })
        })
    })
}

// ─── Tracking allocator wrapper ──────────────────────────────────────────────

/// A global allocator wrapper that counts allocations per thread.
///
/// Delegates all allocation to the inner allocator `A`, but increments
/// thread-local counters for every alloc and dealloc. These counters are
/// read by `RegionGuard` to attribute allocations to profiling regions.
///
/// # Usage
///
/// ```rust,ignore
/// use deep_inspector::alloc_tracker::TrackingAllocator;
///
/// #[global_allocator]
/// static ALLOC: TrackingAllocator<std::alloc::System> =
///     TrackingAllocator::new(std::alloc::System);
/// ```
pub struct TrackingAllocator<A: GlobalAlloc> {
    inner: A,
}

impl<A: GlobalAlloc> TrackingAllocator<A> {
    /// Create a new tracking allocator wrapping the given inner allocator.
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for TrackingAllocator<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { self.inner.alloc(layout) };
        if !ptr.is_null() {
            // Increment counters. We use Cell<u64> which is lock-free.
            // This may fail during thread TLS init/shutdown — ignore silently.
            let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
            let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size() as u64));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.inner.dealloc(ptr, layout) };
        let _ = DEALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
        let _ = DEALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size() as u64));
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { self.inner.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
            let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size() as u64));
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { self.inner.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            // Count as dealloc of old + alloc of new
            let _ = DEALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
            let _ = DEALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size() as u64));
            let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
            let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + new_size as u64));
        }
        new_ptr
    }
}

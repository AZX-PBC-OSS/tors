//! Thread-local allocation accounting for regression pins that must prove a
//! call does not retain work-proportional memory while its state is still
//! alive. A test-only `GlobalAlloc` wrapper counts only allocations made on
//! the calling thread while tracking is enabled, so libtest harness and
//! peer-thread allocations never pollute a measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static IN_ALLOCATION: Cell<bool> = const { Cell::new(false) };
}

struct RetainedAllocationCounter;

#[expect(
    unsafe_code,
    reason = "test-only GlobalAlloc wrapper measures retained allocations for bounded-memory regression pins"
)]
unsafe impl GlobalAlloc for RetainedAllocationCounter {
    #[expect(unsafe_code, reason = "GlobalAlloc::alloc contract is unsafe")]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_alloc(layout.size());
        unsafe { System.alloc(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::alloc_zeroed contract is unsafe")]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_alloc(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::realloc contract is unsafe")]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_realloc(layout.size(), new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::dealloc contract is unsafe")]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note_dealloc(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: RetainedAllocationCounter = RetainedAllocationCounter;

fn note_alloc(bytes: usize) {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = IN_ALLOCATION.try_with(|active| {
            if active.get() {
                return;
            }
            active.set(true);
            let _ = LIVE_BYTES.try_with(|live| {
                live.set(live.get().saturating_add(bytes as isize));
            });
            active.set(false);
        });
    });
}

fn note_realloc(old_size: usize, new_size: usize) {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = IN_ALLOCATION.try_with(|active| {
            if active.get() {
                return;
            }
            active.set(true);
            let _ = LIVE_BYTES.try_with(|live| {
                let next = live
                    .get()
                    .saturating_sub(old_size as isize)
                    .saturating_add(new_size as isize);
                live.set(next);
            });
            active.set(false);
        });
    });
}

fn note_dealloc(bytes: usize) {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = IN_ALLOCATION.try_with(|active| {
            if active.get() {
                return;
            }
            active.set(true);
            let _ = LIVE_BYTES.try_with(|live| {
                live.set(live.get().saturating_sub(bytes as isize));
            });
            active.set(false);
        });
    });
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RetainedStats {
    /// Heap bytes allocated on this thread during the measured closure that
    /// are still live when it returns.
    pub(super) live_bytes: usize,
}

/// Run `f` while counting this thread's allocations, returning its result plus
/// the bytes still live after it returns.
pub(super) fn measure_retained<R>(f: impl FnOnce() -> R) -> (R, RetainedStats) {
    LIVE_BYTES.with(|live| live.set(0));
    TRACKING.with(|tracking| tracking.set(true));
    let result = f();
    TRACKING.with(|tracking| tracking.set(false));
    let live = LIVE_BYTES.with(Cell::get);
    (
        result,
        RetainedStats {
            live_bytes: usize::try_from(live).unwrap_or(0),
        },
    )
}

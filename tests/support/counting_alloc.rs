//! Thread-local allocation accounting for the `*_alloc_scaling.rs` evidence
//! tests: a test-only `GlobalAlloc` wrapper counts only allocations made on
//! the calling thread while tracking is enabled, so libtest harness and
//! peer-thread allocations never pollute a measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static ALLOCATED_BYTES: Cell<usize> = const { Cell::new(0) };
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static IN_ALLOCATION: Cell<bool> = const { Cell::new(false) };
}

struct CountingAllocator;

#[expect(
    unsafe_code,
    reason = "test-only GlobalAlloc wrapper counts allocations for allocation scaling evidence"
)]
unsafe impl GlobalAlloc for CountingAllocator {
    #[expect(unsafe_code, reason = "GlobalAlloc::alloc contract is unsafe")]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation(layout.size());
        unsafe { System.alloc(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::alloc_zeroed contract is unsafe")]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::realloc contract is unsafe")]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::dealloc contract is unsafe")]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

fn note_allocation(bytes: usize) {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = ALLOCATIONS.try_with(|count| {
            let _ = ALLOCATED_BYTES.try_with(|total_bytes| {
                let _ = IN_ALLOCATION.try_with(|active| {
                    if !active.get() {
                        active.set(true);
                        count.set(count.get().saturating_add(1));
                        total_bytes.set(total_bytes.get().saturating_add(bytes));
                        active.set(false);
                    }
                });
            });
        });
    });
}

#[derive(Clone, Copy, Debug)]
pub struct AllocStats {
    pub calls: usize,
    pub bytes: usize,
}

pub fn measure_allocations<R>(f: impl FnOnce() -> R) -> (R, AllocStats) {
    ALLOCATIONS.with(|count| count.set(0));
    ALLOCATED_BYTES.with(|bytes| bytes.set(0));
    TRACKING.with(|tracking| tracking.set(true));
    let result = f();
    TRACKING.with(|tracking| tracking.set(false));
    let stats = AllocStats {
        calls: ALLOCATIONS.with(Cell::get),
        bytes: ALLOCATED_BYTES.with(Cell::get),
    };
    (result, stats)
}

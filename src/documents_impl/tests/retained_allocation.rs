//! Retained-memory measurements over the crate's shared test allocator.
//! Keeping one global allocator lets the documents and Python binding test
//! surfaces compile together without dropping either allocation contract.

use crate::counting_alloc::measure_allocations;

#[derive(Clone, Copy, Debug)]
pub(super) struct RetainedStats {
    /// Heap bytes allocated on this thread during the measured closure that
    /// are still live when it returns.
    pub(super) live_bytes: usize,
}

/// Run `f` while counting this thread's allocations, returning its result plus
/// the bytes still live after it returns.
pub(super) fn measure_retained<R>(f: impl FnOnce() -> R) -> (R, RetainedStats) {
    let (result, stats) = measure_allocations(f);
    (
        result,
        RetainedStats {
            live_bytes: stats.live_bytes,
        },
    )
}

#![cfg(feature = "documents")]
//! Deterministic retained-allocation evidence for page-furniture detection.
//!
//! A test-only `GlobalAlloc` wrapper tracks allocations made on the calling
//! thread while tracking is enabled. Reading the live allocation count and
//! bytes after detection returns, while the report is still held, measures
//! exactly the report's own heap storage: fixture allocations were made
//! before tracking, and detection's transient normalization and pass-two
//! allocations are freed before the report is returned.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use tors::documents_impl::{FurnitureOptions, detect_page_furniture};

thread_local! {
    static LIVE_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static LIVE_BYTES: Cell<usize> = const { Cell::new(0) };
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static IN_ALLOCATION: Cell<bool> = const { Cell::new(false) };
}

struct CountingAllocator;

#[expect(
    unsafe_code,
    reason = "test-only GlobalAlloc wrapper counts retained report allocations for page-furniture evidence"
)]
unsafe impl GlobalAlloc for CountingAllocator {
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
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

fn with_counters(update: impl FnOnce(&Cell<usize>, &Cell<usize>)) {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = LIVE_ALLOCATIONS.try_with(|count| {
            let _ = LIVE_BYTES.try_with(|total_bytes| {
                let _ = IN_ALLOCATION.try_with(|active| {
                    if !active.get() {
                        active.set(true);
                        update(count, total_bytes);
                        active.set(false);
                    }
                });
            });
        });
    });
}

fn note_alloc(bytes: usize) {
    with_counters(|count, total_bytes| {
        count.set(count.get().saturating_add(1));
        total_bytes.set(total_bytes.get().saturating_add(bytes));
    });
}

fn note_realloc(old_size: usize, new_size: usize) {
    with_counters(|_, total_bytes| {
        total_bytes.set(
            total_bytes
                .get()
                .saturating_sub(old_size)
                .saturating_add(new_size),
        );
    });
}

fn note_dealloc(bytes: usize) {
    with_counters(|count, total_bytes| {
        count.set(count.get().saturating_sub(1));
        total_bytes.set(total_bytes.get().saturating_sub(bytes));
    });
}

#[derive(Clone, Copy, Debug)]
struct RetainedStats {
    allocations: usize,
    bytes: usize,
}

fn measure_retained<R>(f: impl FnOnce() -> R) -> (R, RetainedStats) {
    LIVE_ALLOCATIONS.with(|count| count.set(0));
    LIVE_BYTES.with(|bytes| bytes.set(0));
    TRACKING.with(|tracking| tracking.set(true));
    let result = f();
    TRACKING.with(|tracking| tracking.set(false));
    let stats = RetainedStats {
        allocations: LIVE_ALLOCATIONS.with(Cell::get),
        bytes: LIVE_BYTES.with(Cell::get),
    };
    (result, stats)
}

const SLOTS: usize = 16;
const LINES_PER_PAGE: usize = SLOTS * 2;
const MAX_REPORT_ALLOCATIONS: usize = 512;
const PACKED_BYTES_PER_LINE: usize = 96;
const PATTERN_SLACK_BYTES: usize = 1024 * 1024;

fn token(mut value: usize) -> String {
    let mut token = String::with_capacity(5);
    for _ in 0..5 {
        token.push(char::from(b'a' + (value % 26) as u8));
        value /= 26;
    }
    token
}

/// 16 repeated exact header lines plus 16 page-varying numeric footer lines on
/// every page: 32 matched lines per page under `header_lines = footer_lines =
/// 16`.
fn matched_fixture(page_count: usize) -> Vec<String> {
    (0..page_count)
        .map(|page_index| {
            let mut page = String::new();
            for slot in 0..SLOTS {
                page.push_str(&format!(
                    "Header slot {slot} mark {} repeated\n",
                    token(slot)
                ));
            }
            for slot in 0..SLOTS {
                page.push_str(&format!(
                    "Footer slot {slot} page {} mark {}\n",
                    page_index + 1,
                    token(slot)
                ));
            }
            page
        })
        .collect()
}

/// Same page, line, slot, digit, and token shape as [`matched_fixture`], but
/// every line carries a unique token on every page so nothing repeats.
fn unique_fixture(page_count: usize) -> Vec<String> {
    (0..page_count)
        .map(|page_index| {
            let mut page = String::new();
            for slot in 0..SLOTS {
                page.push_str(&format!(
                    "Header slot {slot} mark {} repeated\n",
                    token(page_index * LINES_PER_PAGE + slot)
                ));
            }
            for slot in 0..SLOTS {
                page.push_str(&format!(
                    "Footer slot {slot} page {} mark {}\n",
                    page_index + 1,
                    token(page_index * LINES_PER_PAGE + SLOTS + slot)
                ));
            }
            page
        })
        .collect()
}

fn options() -> FurnitureOptions {
    FurnitureOptions::default()
        .with_header_lines(SLOTS)
        .with_footer_lines(SLOTS)
}

#[derive(Debug)]
struct MeasuredDetection {
    stats: RetainedStats,
    lines: usize,
    patterns: usize,
    matched_text_bytes: usize,
}

fn measure_detection(owned: &[String]) -> MeasuredDetection {
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let (report, stats) = measure_retained(|| detect_page_furniture(&pages, options()));
    let matched_text_bytes = report
        .line_expectations()
        .map(|(_, expected)| expected.content.len())
        .sum();
    MeasuredDetection {
        stats,
        lines: report.lines().len(),
        patterns: report.patterns().len(),
        matched_text_bytes,
    }
}

#[test]
fn report_storage_allocations_stay_constant_in_matched_lines() {
    let small_owned = matched_fixture(1_000);
    let small = measure_detection(&small_owned);
    assert_eq!(small.lines, 1_000 * LINES_PER_PAGE);
    assert_eq!(small.patterns, LINES_PER_PAGE);

    let large_owned = matched_fixture(4_000);
    let large = measure_detection(&large_owned);
    assert_eq!(large.lines, 128_000);
    assert_eq!(large.patterns, LINES_PER_PAGE);

    let unique_owned = unique_fixture(4_000);
    let unique = measure_detection(&unique_owned);
    assert_eq!(unique.lines, 0);
    assert_eq!(unique.patterns, 0);

    // Retained heap allocations belong to the report itself: the same-shape
    // all-unique fixture retains none, and the report's allocation count stays
    // constant-class when matched lines quadruple past the 128k-line fixture.
    assert_eq!(unique.stats.allocations, 0);
    assert_eq!(unique.stats.bytes, 0);
    let small_report_allocations = small.stats.allocations - unique.stats.allocations;
    let large_report_allocations = large.stats.allocations - unique.stats.allocations;
    assert!(
        large_report_allocations <= MAX_REPORT_ALLOCATIONS,
        "128k matched lines retained {large_report_allocations} report allocations: {large:?}"
    );
    assert!(
        large_report_allocations <= small_report_allocations * 2 + 8,
        "report allocations grew with matched lines: 32k lines -> {small_report_allocations}, \
         128k lines -> {large_report_allocations}"
    );

    // Retained bytes stay inside the packed envelope: the per-line metadata
    // allowance covers the 64-byte line, its 16-byte text span, and its
    // terminator with headroom, plus one copy of the matched text and 1 MiB of
    // pattern slack.
    for measured in [&small, &large] {
        let envelope = measured.lines * PACKED_BYTES_PER_LINE
            + measured.matched_text_bytes
            + PATTERN_SLACK_BYTES;
        assert!(
            measured.stats.bytes >= measured.matched_text_bytes,
            "report retained {} bytes but matched text alone is {} bytes",
            measured.stats.bytes,
            measured.matched_text_bytes
        );
        assert!(
            measured.stats.bytes <= envelope,
            "report retained {} bytes for {} matched lines and {} matched text bytes, \
             exceeding the {envelope}-byte packed envelope",
            measured.stats.bytes,
            measured.lines,
            measured.matched_text_bytes,
        );
    }
}

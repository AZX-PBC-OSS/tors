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

struct CounterState {
    live_allocations: Cell<usize>,
    live_bytes: Cell<usize>,
    peak_live_bytes: Cell<usize>,
    total_allocations: Cell<usize>,
    allocated_bytes: Cell<usize>,
}

thread_local! {
    static COUNTERS: CounterState = const {
        CounterState {
            live_allocations: Cell::new(0),
            live_bytes: Cell::new(0),
            peak_live_bytes: Cell::new(0),
            total_allocations: Cell::new(0),
            allocated_bytes: Cell::new(0),
        }
    };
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

fn with_counters(update: impl FnOnce(&CounterState)) {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = IN_ALLOCATION.try_with(|active| {
            if active.get() {
                return;
            }
            active.set(true);
            let _ = COUNTERS.try_with(update);
            active.set(false);
        });
    });
}

fn note_alloc(bytes: usize) {
    with_counters(|counters| {
        counters
            .live_allocations
            .set(counters.live_allocations.get().saturating_add(1));
        counters
            .total_allocations
            .set(counters.total_allocations.get().saturating_add(1));
        counters
            .allocated_bytes
            .set(counters.allocated_bytes.get().saturating_add(bytes));
        let live = counters.live_bytes.get().saturating_add(bytes);
        counters.live_bytes.set(live);
        if live > counters.peak_live_bytes.get() {
            counters.peak_live_bytes.set(live);
        }
    });
}

fn note_realloc(old_size: usize, new_size: usize) {
    with_counters(|counters| {
        counters
            .total_allocations
            .set(counters.total_allocations.get().saturating_add(1));
        counters
            .allocated_bytes
            .set(counters.allocated_bytes.get().saturating_add(new_size));
        let live = counters
            .live_bytes
            .get()
            .saturating_sub(old_size)
            .saturating_add(new_size);
        counters.live_bytes.set(live);
        if live > counters.peak_live_bytes.get() {
            counters.peak_live_bytes.set(live);
        }
    });
}

fn note_dealloc(bytes: usize) {
    with_counters(|counters| {
        counters
            .live_allocations
            .set(counters.live_allocations.get().saturating_sub(1));
        counters
            .live_bytes
            .set(counters.live_bytes.get().saturating_sub(bytes));
    });
}

#[derive(Clone, Copy, Debug)]
struct RetainedStats {
    allocations: usize,
    bytes: usize,
    allocation_calls: usize,
    allocated_bytes: usize,
    peak_bytes: usize,
}

fn measure_retained<R>(f: impl FnOnce() -> R) -> (R, RetainedStats) {
    COUNTERS.with(|counters| {
        counters.live_allocations.set(0);
        counters.live_bytes.set(0);
        counters.peak_live_bytes.set(0);
        counters.total_allocations.set(0);
        counters.allocated_bytes.set(0);
    });
    TRACKING.with(|tracking| tracking.set(true));
    let result = f();
    TRACKING.with(|tracking| tracking.set(false));
    let stats = COUNTERS.with(|counters| RetainedStats {
        allocations: counters.live_allocations.get(),
        bytes: counters.live_bytes.get(),
        allocation_calls: counters.total_allocations.get(),
        allocated_bytes: counters.allocated_bytes.get(),
        peak_bytes: counters.peak_live_bytes.get(),
    });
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

fn measure_detection_with_options(
    owned: &[String],
    options: FurnitureOptions,
) -> MeasuredDetection {
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let (report, stats) = measure_retained(|| detect_page_furniture(&pages, options));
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

fn measure_detection(owned: &[String]) -> MeasuredDetection {
    measure_detection_with_options(owned, options())
}

fn edge_options() -> FurnitureOptions {
    FurnitureOptions::default()
        .with_header_lines(1)
        .with_footer_lines(1)
}

fn interior_body_fixture(page_count: usize, body_lines: usize) -> Vec<String> {
    (0..page_count)
        .map(|page_index| {
            let mut page = String::from("ACME Running Header\n");
            for line_index in 0..body_lines {
                page.push_str(&format!(
                    "Body paragraph {line_index} mark {}\n",
                    token(page_index * body_lines + line_index)
                ));
            }
            page.push_str(&format!("Page {}\n", page_index + 1));
            page
        })
        .collect()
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

#[test]
fn interior_body_lines_do_not_drive_detection_work_or_memory() {
    const PAGE_COUNT: usize = 6;
    const SMALL_BODY_LINES: usize = 16;
    const LARGE_BODY_LINES: usize = 512;

    let small_owned = interior_body_fixture(PAGE_COUNT, SMALL_BODY_LINES);
    let large_owned = interior_body_fixture(PAGE_COUNT, LARGE_BODY_LINES);
    let large_pages: Vec<&str> = large_owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&large_pages, edge_options());
    assert_eq!(report.patterns().len(), 2);
    let header = report
        .patterns()
        .iter()
        .find(|pattern| pattern.template == "acme running header")
        .expect("the repeated header pattern is detected");
    let footer = report
        .patterns()
        .iter()
        .find(|pattern| pattern.template == "page #")
        .expect("the numeric footer pattern is detected");
    assert_eq!(header.pages, (0..PAGE_COUNT).collect::<Vec<_>>());
    assert_eq!(footer.pages, (0..PAGE_COUNT).collect::<Vec<_>>());
    assert_eq!(report.lines().len(), PAGE_COUNT * 2);
    for page_index in 0..PAGE_COUNT {
        let page_lines: Vec<_> = report
            .lines()
            .iter()
            .filter(|line| line.page_index == page_index)
            .collect();
        assert_eq!(page_lines.len(), 2);
        assert_eq!(page_lines[0].line_index, 0);
        assert_eq!(
            page_lines[0].band,
            tors::documents_impl::FurnitureBand::Header
        );
        assert_eq!(page_lines[1].line_index, LARGE_BODY_LINES + 1);
        assert_eq!(
            page_lines[1].band,
            tors::documents_impl::FurnitureBand::Footer
        );
    }

    let small = measure_detection_with_options(&small_owned, edge_options());
    let large = measure_detection_with_options(&large_owned, edge_options());
    assert_eq!(small.lines, PAGE_COUNT * 2);
    assert_eq!(large.lines, PAGE_COUNT * 2);
    assert_eq!(small.patterns, 2);
    assert_eq!(large.patterns, 2);

    // Interior body lines are streamed and discarded, so neither transient
    // allocation work nor retained report storage grows with them. A single
    // full-page line `Vec` plus `matches` in the old two-pass splitter scales
    // by hundreds of kilobytes across this gap.
    const SLACK_BYTES: usize = 4096;
    const SLACK_CALLS: usize = 64;
    assert!(
        large.stats.allocation_calls <= small.stats.allocation_calls + SLACK_CALLS,
        "interior body lines increased allocation calls: {} -> {}",
        small.stats.allocation_calls,
        large.stats.allocation_calls,
    );
    assert!(
        large.stats.allocated_bytes <= small.stats.allocated_bytes + SLACK_BYTES,
        "interior body lines increased gross allocated bytes: {} -> {}",
        small.stats.allocated_bytes,
        large.stats.allocated_bytes,
    );
    assert!(
        large.stats.peak_bytes <= small.stats.peak_bytes + SLACK_BYTES,
        "interior body lines increased peak live bytes: {} -> {}",
        small.stats.peak_bytes,
        large.stats.peak_bytes,
    );
    assert!(
        large.stats.bytes <= small.stats.bytes + SLACK_BYTES,
        "interior body lines increased retained report bytes: {} -> {}",
        small.stats.bytes,
        large.stats.bytes,
    );
}

/// 32 exact repeated lines per page with no page-varying tokens: every
/// candidate analysis repeats on every page.
fn repeated_exact_fixture(page_count: usize) -> Vec<String> {
    let mut page = String::new();
    for slot in 0..SLOTS {
        page.push_str(&format!(
            "Header {} mark {} repeated\n",
            token(slot),
            token(slot)
        ));
    }
    for slot in 0..SLOTS {
        page.push_str(&format!(
            "Footer {} mark {} repeated\n",
            token(slot + SLOTS),
            token(slot)
        ));
    }
    vec![page; page_count]
}

#[test]
fn candidate_analysis_work_does_not_scale_per_page_allocations() {
    const SMALL_PAGES: usize = 1_000;
    const LARGE_PAGES: usize = 4_000;

    let small_owned = repeated_exact_fixture(SMALL_PAGES);
    let small = measure_detection(&small_owned);
    assert_eq!(small.lines, SMALL_PAGES * LINES_PER_PAGE);
    assert_eq!(small.patterns, LINES_PER_PAGE);

    let large_owned = repeated_exact_fixture(LARGE_PAGES);
    let large = measure_detection(&large_owned);
    assert_eq!(large.lines, LARGE_PAGES * LINES_PER_PAGE);
    assert_eq!(large.patterns, LINES_PER_PAGE);

    // Retained per-candidate analyses added dozens of heap allocations for
    // every page and scaled peak and gross bytes with the page count. Reused
    // transient analysis buffers leave only the compact descriptor and report
    // vectors growing across this page-count gap.
    const SLACK_CALLS: usize = 128;
    const ALLOCATED_BYTES_PER_LINE: usize = 768;
    const PEAK_BYTES_PER_LINE: usize = 384;
    const SLACK_BYTES: usize = 4 * 1024 * 1024;
    assert!(
        large.stats.allocation_calls <= small.stats.allocation_calls + SLACK_CALLS,
        "allocation calls grew with page count: {} -> {}",
        small.stats.allocation_calls,
        large.stats.allocation_calls,
    );
    for measured in [&small, &large] {
        let allocated_bound = measured.lines * ALLOCATED_BYTES_PER_LINE + SLACK_BYTES;
        assert!(
            measured.stats.allocated_bytes <= allocated_bound,
            "gross allocated bytes {} exceeded {allocated_bound} for {} matched lines",
            measured.stats.allocated_bytes,
            measured.lines,
        );
        let peak_bound = measured.lines * PEAK_BYTES_PER_LINE + SLACK_BYTES;
        assert!(
            measured.stats.peak_bytes <= peak_bound,
            "peak live bytes {} exceeded {peak_bound} for {} matched lines",
            measured.stats.peak_bytes,
            measured.lines,
        );
    }
}

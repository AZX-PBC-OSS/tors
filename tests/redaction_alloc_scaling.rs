#![cfg(feature = "redaction")]
//! Deterministic allocation-count evidence for the redaction scanners through
//! the public `scrub_log_text` entry point. A test-only `GlobalAlloc` wrapper
//! counts only allocations made on the calling thread while tracking is
//! enabled, so libtest harness and peer-thread allocations never pollute the
//! measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use tors::scrub_impl::{RuleSet, scrub_log_text};

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static IN_ALLOCATION: Cell<bool> = const { Cell::new(false) };
}

struct CountingAllocator;

#[expect(
    unsafe_code,
    reason = "test-only GlobalAlloc wrapper counts allocations for redaction scaling evidence"
)]
unsafe impl GlobalAlloc for CountingAllocator {
    #[expect(unsafe_code, reason = "GlobalAlloc::alloc contract is unsafe")]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        unsafe { System.alloc(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::alloc_zeroed contract is unsafe")]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        unsafe { System.alloc_zeroed(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::realloc contract is unsafe")]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation();
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::dealloc contract is unsafe")]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

fn note_allocation() {
    let _ = TRACKING.try_with(|tracking| {
        if !tracking.get() {
            return;
        }
        let _ = ALLOCATIONS.try_with(|count| {
            let _ = IN_ALLOCATION.try_with(|active| {
                if !active.get() {
                    active.set(true);
                    count.set(count.get().saturating_add(1));
                    active.set(false);
                }
            });
        });
    });
}

fn measure_allocations<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOCATIONS.with(|count| count.set(0));
    TRACKING.with(|tracking| tracking.set(true));
    let result = f();
    TRACKING.with(|tracking| tracking.set(false));
    let allocations = ALLOCATIONS.with(Cell::get);
    (result, allocations)
}

#[test]
fn ordinary_single_anchor_no_edit_paths_allocate_nothing() {
    let cases: [(&str, RuleSet); 8] = [
        ("Authorization: Bearer ***", RuleSet::AUTH_HEADERS_STRICT),
        (
            "Authorization: Bearer *** status=200",
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        ("Authorization: Bearer \"\"", RuleSet::AUTH_HEADERS_STRICT),
        ("Authorization: Bearer ''", RuleSet::AUTH_HEADERS_STRICT),
        (
            r#"Authorization: Bearer \"\""#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"Authorization: Bearer \\"\\""#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        ("plain log line status=200", RuleSet::DEFAULT),
        ("plain log line request failed", RuleSet::AUTH_HEADERS),
    ];
    for (text, rules) in cases {
        let (_, _) = measure_allocations(|| scrub_log_text(text, rules));
        let (out, allocations) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert_eq!(allocations, 0, "{text:?} allocated on a no-edit path");
    }
}

#[test]
fn ordinary_single_anchor_edit_paths_allocate_a_constant_count() {
    let mut counts = Vec::new();
    for length in [32usize, 64, 128] {
        let secret = "a1".repeat(length / 2);
        let text = format!("Authorization: Bearer {secret}");
        let expected = "Authorization: Bearer ***";
        let _ = measure_allocations(|| scrub_log_text(&text, RuleSet::AUTH_HEADERS_STRICT));
        let (out, allocations) =
            measure_allocations(|| scrub_log_text(&text, RuleSet::AUTH_HEADERS_STRICT));
        assert_eq!(out.as_ref(), expected);
        counts.push(allocations);
    }
    assert!(
        counts.iter().all(|&count| count == counts[0]),
        "ordinary single-anchor edit allocation count grew with payload length: {counts:?}"
    );
}

fn assert_linear_allocation_growth(
    label: &str,
    build: impl Fn(usize) -> String,
    expected: impl Fn(usize) -> String,
    rules: RuleSet,
) {
    let sizes = [500usize, 1_000, 2_000];
    let texts: Vec<String> = sizes.iter().map(|&size| build(size)).collect();
    let _ = measure_allocations(|| scrub_log_text(&texts[0], rules));
    let mut allocation_counts = Vec::with_capacity(sizes.len());
    for (size, text) in sizes.iter().zip(&texts) {
        let expected = expected(*size);
        let (out, allocations) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), expected);
        allocation_counts.push(allocations);
    }
    for counts in allocation_counts.windows(2) {
        let previous = counts[0];
        let next = counts[1];
        assert!(
            next <= previous.saturating_mul(3).saturating_add(8),
            "{label} allocations grew faster than linearly: {allocation_counts:?}"
        );
    }
}

#[test]
fn flood_shapes_keep_bounded_linear_allocation_growth() {
    assert_linear_allocation_growth(
        "adjacent empty bearer frames",
        |count| {
            "Authorization: Bearer secret123456 ".to_owned()
                + &"'Authorization: Bearer ".repeat(count)
        },
        |count| "Authorization: Bearer *** ".to_owned() + &"'Authorization: Bearer ".repeat(count),
        RuleSet::AUTH_HEADERS,
    );
    assert_linear_allocation_growth(
        "strict clean structural tail",
        |count| "Authorization: Bearer abcdef123456".to_owned() + &"&:".repeat(count),
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "legacy clean structural tail",
        |count| "Authorization: Bearer abcdef123456".to_owned() + &"&:".repeat(count),
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::AUTH_HEADERS,
    );
    assert_linear_allocation_growth(
        "clean-tail separator flood",
        |count| "Authorization: Bearer abc".to_owned() + &"&;".repeat(count),
        |_| "Authorization: Bearer ***;".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "following Authorization header boundaries",
        |count| "Authorization: Bearer abc,".repeat(count) + "Authorization: Bearer \"abc\" tail",
        |count| "Authorization: Bearer ***,".repeat(count) + "Authorization: Bearer *** tail",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "single-hop interval subsumption",
        |count| "x-api-key: ".to_owned() + &"access_token=a|".repeat(count) + " secret",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
    );
    assert_linear_allocation_growth(
        "nested delimiter subsumption",
        |count| "x-api-key:access_token=".repeat(count) + "tok",
        |_| "x-api-key:access_token=***".to_owned(),
        RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
    );
    assert_linear_allocation_growth(
        "multi-hop anchor chains",
        |count| "x-api-key: ".to_owned() + &"access_token=t;".repeat(count) + " secret",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
    );
    assert_linear_allocation_growth(
        "deep matched container nesting",
        |count| "(".repeat(count) + "Authorization: " + &")".repeat(count) + " status=200",
        |count| "(".repeat(count) + "Authorization: " + &")".repeat(count) + " status=200",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "prefix closer mismatch flood",
        |count| "(".repeat(count) + &"]".repeat(count) + " Authorization: ) mac=TOPSECRET123",
        |count| "(".repeat(count) + &"]".repeat(count) + " Authorization: ***",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "list-wrapped empty frame chain",
        |count| {
            "[".to_owned()
                + &"(Authorization: Bearer ), ".repeat(count)
                + "(x-api-key: )] status=200"
        },
        |count| {
            "[".to_owned()
                + &"(Authorization: Bearer ), ".repeat(count)
                + "(x-api-key: )] status=200"
        },
        RuleSet::ALL,
    );
    assert_linear_allocation_growth(
        "excess closer list-wrapped chain",
        |count| {
            "[".to_owned()
                + &"(Authorization: Bearer )), ".repeat(count)
                + "(x-api-key: )] status=200"
        },
        |count| "[".to_owned() + &"(Authorization: Bearer )), ".repeat(count) + "(x-api-key: ***",
        RuleSet::ALL,
    );
    assert_linear_allocation_growth(
        "out-of-order multi-anchor boundaries",
        |count| {
            "Authorization: Bearer tok (Authorization: ) (Authorization: ) trailing status=200 "
                .repeat(count)
        },
        |_| {
            "Authorization: Bearer *** (Authorization: ***(Authorization: *** status=200 "
                .to_owned()
        },
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "leading ampersand run",
        |count| "Authorization: ".to_owned() + &"&".repeat(count) + "mac=TOPSECRET123",
        |_| "Authorization: ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "known-scheme comma run",
        |count| "Authorization: Bearer ".to_owned() + &", ".repeat(count) + "TOPSECRET123",
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "quote barrier prefix",
        |count| "error=\"expected [\" ".repeat(count) + "Proxy-Authorization: ] mac=TOPSECRET123",
        |count| "error=\"expected [\" ".repeat(count) + "Proxy-Authorization: ***",
        RuleSet::AUTH_HEADERS_STRICT,
    );
}

#![cfg(feature = "full")]
//! Deterministic allocation pins for the grounding token caps, the fuzzy
//! window matcher's op-vector-free counting spine, and the grounding report's
//! reuse of prepared text and sentences.

use tors::grounded_impl::is_grounded_fuzzy;
use tors::grounding_impl::{MAX_QUERY_TOKENS, MAX_TEXT_TOKENS, grounding_report, highlight};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::{AllocStats, measure_allocations};

fn assert_same_allocations(label: &str, base: AllocStats, extended: AllocStats) {
    assert_eq!(
        (extended.calls, extended.bytes),
        (base.calls, base.bytes),
        "{label}: allocation grew from {base:?} to {extended:?}"
    );
}

#[test]
fn tokenization_work_stops_at_the_text_and_query_caps() {
    // Both Latin and CJK text far past the text cap: the tokenizer stops at
    // the cap, so going from 2x to 20x over-cap input changes neither the
    // observable result nor the allocations made.
    for (label, unit) in [("latin text cap", "word "), ("cjk text cap", "日本語 ")] {
        let small = unit.repeat(2 * MAX_TEXT_TOKENS + 7);
        let extended = unit.repeat(20 * MAX_TEXT_TOKENS + 7);
        let _ = highlight("needle", &small, 1, 400);
        let _ = highlight("needle", &extended, 1, 400);
        let (small_out, small_stats) = measure_allocations(|| highlight("needle", &small, 1, 400));
        let (extended_out, extended_stats) =
            measure_allocations(|| highlight("needle", &extended, 1, 400));
        assert_eq!(small_out, extended_out, "{label}: output changed");
        assert!(
            small_out.snippets.is_empty(),
            "{label}: fixture must not match"
        );
        assert_eq!(small_out.score, 0.0, "{label}: fixture must score zero");
        assert_same_allocations(label, small_stats, extended_stats);
    }

    // The query cap is independent of the text cap: an overlong Latin or CJK
    // query stops tokenizing at MAX_QUERY_TOKENS, so 2x and 20x over-cap
    // queries allocate identically and score identically against the same
    // text.
    for (label, unit, text) in [
        ("latin query cap", "alpha ", "alpha alpha"),
        ("cjk query cap", "日本語 ", "日本語"),
    ] {
        let small = unit.repeat(2 * MAX_QUERY_TOKENS + 3);
        let extended = unit.repeat(20 * MAX_QUERY_TOKENS + 3);
        let _ = highlight(&small, text, 1, 400);
        let _ = highlight(&extended, text, 1, 400);
        let (small_out, small_stats) = measure_allocations(|| highlight(&small, text, 1, 400));
        let (extended_out, extended_stats) =
            measure_allocations(|| highlight(&extended, text, 1, 400));
        assert_eq!(small_out, extended_out, "{label}: output changed");
        assert!(
            !small_out.snippets.is_empty(),
            "{label}: fixture must match"
        );
        assert_same_allocations(label, small_stats, extended_stats);
    }
}

#[test]
fn fuzzy_windows_do_not_materialize_op_vectors() {
    // Each disjoint window runs a Myers diff. The op-vector-free counting
    // spine allocates only the engine's two working vectors per window (the
    // V forward/backward arrays); a capturing hook would add its Capture and
    // Compact op vectors on top. The fixture's all-z source is disjoint from
    // the claim, so every window scores zero and the scan visits every window
    // without candidates or refinement.
    let claim = "abcdefghijklmnopqrstuvwx";
    let claim_len = claim.chars().count();
    let stride = (claim_len / 2).max(1);
    let source_for_windows = |windows: usize| "z".repeat(claim_len + stride * (windows - 1));
    let small_windows = 1usize;
    let large_windows = 1 + 16usize;
    let small_source = source_for_windows(small_windows);
    let large_source = source_for_windows(large_windows);
    let _ = is_grounded_fuzzy(claim, &small_source, 1.0, None);
    let _ = is_grounded_fuzzy(claim, &large_source, 1.0, None);

    let (small_out, small_stats) =
        measure_allocations(|| is_grounded_fuzzy(claim, &small_source, 1.0, None));
    let (large_out, large_stats) =
        measure_allocations(|| is_grounded_fuzzy(claim, &large_source, 1.0, None));
    assert_eq!(small_out, Ok(false));
    assert_eq!(large_out, Ok(false));

    let extra_windows = large_windows - small_windows;
    let delta_calls = large_stats.calls - small_stats.calls;
    let delta_bytes = large_stats.bytes - small_stats.bytes;
    assert!(
        delta_calls > 0 && delta_bytes > 0,
        "fixture must exercise per-window diffs"
    );
    assert_eq!(delta_calls % extra_windows, 0);
    assert_eq!(delta_bytes % extra_windows, 0);
    let per_window_calls = delta_calls / extra_windows;
    let per_window_bytes = delta_bytes / extra_windows;

    // Two Myers working vectors, each 2*max_d usizes (similar::Myers' V).
    let max_d = (claim_len + claim_len).div_ceil(2) + 1;
    let myers_vectors_bytes = 2 * (2 * max_d) * std::mem::size_of::<usize>();
    assert!(
        per_window_calls <= 2,
        "each window made {per_window_calls} allocations, expected at most the two Myers vectors"
    );
    assert!(
        per_window_bytes <= myers_vectors_bytes,
        "each window allocated {per_window_bytes} bytes, exceeding the {myers_vectors_bytes}-byte Myers working vectors"
    );
}

#[test]
fn report_query_reuses_prepared_text_and_sentences() {
    // A token-free query returns score 0 without re-tokenizing the text or
    // re-segmenting sentences: the report already prepared the text for
    // coverage and computed the sentence spans at entry, so the report with
    // that query allocates exactly as much as the report without one.
    let text = "The pump failed. The bushing torque spec was 42 Nm. Replaced.";
    let sources = ["The bushing torque spec was 42 Nm.", "the pump failed"];
    let _ = grounding_report(text, &sources, None, 0.85);
    let _ = grounding_report(text, &sources, Some("!!!"), 0.85);
    let (without_query, without_stats) =
        measure_allocations(|| grounding_report(text, &sources, None, 0.85));
    let (token_free_query, query_stats) =
        measure_allocations(|| grounding_report(text, &sources, Some("!!!"), 0.85));
    assert_eq!(without_query, token_free_query);
    assert_eq!(without_query.query_score, 0.0);
    assert_eq!(
        query_stats.calls, without_stats.calls,
        "query re-tokenized text"
    );
    assert_eq!(
        query_stats.bytes, without_stats.bytes,
        "query re-tokenized text"
    );
}

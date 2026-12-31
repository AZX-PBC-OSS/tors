#![cfg(feature = "full")]
//! Deterministic allocation pins for ASCII chunking and truncation: the
//! compact boundary representations replace the former per-cluster and
//! budget-sized `Vec<usize>` grids, and small-budget prefix truncation stays
//! independent of the unread tail.

use tors::chunk_impl::{chunk_text, chunk_text_overlapping};
use tors::truncate_impl::{
    Boundary, truncate_ellipsis, truncate_to_bounds, truncate_to_bytes, truncate_to_grapheme_bounds,
};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::{AllocStats, measure_allocations};

fn assert_allocation_budget(label: &str, stats: AllocStats, limit: usize) {
    assert!(
        stats.bytes <= limit,
        "{label}: allocated {} bytes, above the {limit}-byte ceiling ({stats:?})",
        stats.bytes
    );
}

#[test]
fn large_ascii_chunking_allocates_far_below_the_old_grid_footprint() {
    // One terminator-free ASCII sentence keeps segmentation bounds tiny
    // (the sentence capacity heuristic reserves len / 24 tuples) so the
    // measured allocation is dominated by the chunker's own boundary and
    // trim structures. The old two per-cluster usize grids were about
    // 16 bytes per codepoint; the compact bitmap plus one-pass trim stays
    // under 2 bytes per codepoint.
    let text = "a".repeat(1 << 20);
    let max_chars = 4096;
    let expected: Vec<(usize, usize)> = (0..text.len())
        .step_by(max_chars)
        .map(|start| (start, (start + max_chars).min(text.len())))
        .collect();

    let _ = chunk_text(&text, max_chars, Boundary::Sentence);
    let _ = chunk_text_overlapping(&text, max_chars, 512, Boundary::Sentence);

    let (plain, plain_stats) =
        measure_allocations(|| chunk_text(&text, max_chars, Boundary::Sentence));
    assert_eq!(plain, expected, "chunk_text spans changed");
    assert_allocation_budget("chunk_text", plain_stats, 2 * text.len());

    let (overlapping, overlap_stats) =
        measure_allocations(|| chunk_text_overlapping(&text, max_chars, 512, Boundary::Sentence));
    assert_eq!(
        overlapping, expected,
        "chunk_text_overlapping spans changed"
    );
    assert_allocation_budget("chunk_text_overlapping", overlap_stats, 2 * text.len());
}

#[test]
fn large_budget_ascii_truncation_allocates_far_below_the_old_grid_footprint() {
    // Every prefix truncation returns a near-full ASCII copy as owned output;
    // the old budget-sized grids allocated two usize vectors (about 16 bytes
    // per in-budget codepoint) on top of that copy. The ceiling allows the
    // output copy plus a small constant, roughly 2 bytes per input byte.
    let text = "a".repeat(1 << 20);
    let near_full_chars = text.len() - 1;
    let near_full_bytes = text.len() - 1;
    let limit = 2 * text.len();

    let _ = truncate_to_bounds(&text, near_full_chars, Boundary::Sentence);
    let _ = truncate_to_bytes(&text, near_full_bytes, Boundary::Sentence, "");
    let _ = truncate_to_grapheme_bounds(&text, near_full_chars);
    let _ = truncate_ellipsis(&text, near_full_chars);

    let (bounded, bounded_stats) =
        measure_allocations(|| truncate_to_bounds(&text, near_full_chars, Boundary::Sentence));
    assert_eq!(bounded.as_ref(), &text[..near_full_chars]);
    assert_allocation_budget("truncate_to_bounds", bounded_stats, limit);

    let (bytes, bytes_stats) =
        measure_allocations(|| truncate_to_bytes(&text, near_full_bytes, Boundary::Sentence, ""));
    assert_eq!(bytes.as_ref(), &text[..near_full_bytes]);
    assert_allocation_budget("truncate_to_bytes", bytes_stats, limit);

    let (grapheme, grapheme_stats) =
        measure_allocations(|| truncate_to_grapheme_bounds(&text, near_full_chars));
    assert_eq!(grapheme.as_ref(), &text[..near_full_chars]);
    assert_allocation_budget("truncate_to_grapheme_bounds", grapheme_stats, limit);

    let (ellipsis, ellipsis_stats) =
        measure_allocations(|| truncate_ellipsis(&text, near_full_chars));
    let mut expected_ellipsis = text[..near_full_chars - 1].to_string();
    expected_ellipsis.push('\u{2026}');
    assert_eq!(ellipsis.as_ref(), expected_ellipsis);
    assert_allocation_budget("truncate_ellipsis", ellipsis_stats, limit + 4);
}

#[test]
fn non_ascii_prefix_truncation_allocates_only_the_output_copy() {
    // A multi-byte script exercises the non-ASCII prefix cursor without the
    // former two budget-sized Vec<usize> offset grids: each cut allocates
    // only its owned result string, no parallel offset arrays.
    let text = "\u{4E2D}".repeat(4096);
    let total_chars = text.chars().count();
    let max_chars = total_chars - 1;
    let expected_bounded = text.chars().take(max_chars).collect::<String>();
    let expected_bytes = &text[..text.len() - 3];

    let _ = truncate_to_bounds(&text, max_chars, Boundary::Sentence);
    let _ = truncate_to_bytes(&text, text.len() - 1, Boundary::Sentence, "");

    let (bounded, bounded_stats) =
        measure_allocations(|| truncate_to_bounds(&text, max_chars, Boundary::Sentence));
    assert_eq!(bounded.as_ref(), expected_bounded);
    assert_allocation_budget(
        "non-ASCII truncate_to_bounds",
        bounded_stats,
        2 * expected_bounded.len(),
    );

    let (bytes, bytes_stats) =
        measure_allocations(|| truncate_to_bytes(&text, text.len() - 1, Boundary::Sentence, ""));
    assert_eq!(bytes.as_ref(), expected_bytes);
    assert_allocation_budget(
        "non-ASCII truncate_to_bytes",
        bytes_stats,
        2 * expected_bytes.len(),
    );
}

#[test]
fn small_budget_ascii_truncation_allocation_does_not_grow_with_the_tail() {
    // The same small budget over a 4 KiB and a 2 MiB ASCII text must allocate
    // identically: the ASCII probe and boundary walk read only the bounded
    // prefix, never allocating or materializing a boundary grid for the tail.
    const BUDGET: usize = 64;
    let small = "a".repeat(4096);
    let huge = "a".repeat(2 * 1024 * 1024);

    let check = |label: &str, run: &dyn Fn(&str) -> String| {
        let _ = run(&small);
        let _ = run(&huge);
        let (small_out, small_stats) = measure_allocations(|| run(&small));
        let (huge_out, huge_stats) = measure_allocations(|| run(&huge));
        assert_eq!(small_out, huge_out, "{label}: output depends on the tail");
        assert_eq!(
            (small_stats.calls, small_stats.bytes),
            (huge_stats.calls, huge_stats.bytes),
            "{label}: allocation grew with the unread tail: small={small_stats:?} huge={huge_stats:?}"
        );
        assert!(
            huge_stats.bytes <= 2 * BUDGET + 8,
            "{label}: small-budget allocation is not prefix-sized: {huge_stats:?}"
        );
    };

    check("truncate_to_bounds", &|text| {
        truncate_to_bounds(text, BUDGET, Boundary::Sentence).into_owned()
    });
    check("truncate_to_bytes", &|text| {
        truncate_to_bytes(text, BUDGET, Boundary::Sentence, "..").into_owned()
    });
    check("truncate_to_grapheme_bounds", &|text| {
        truncate_to_grapheme_bounds(text, BUDGET).into_owned()
    });
    check("truncate_ellipsis", &|text| {
        truncate_ellipsis(text, BUDGET).into_owned()
    });
}

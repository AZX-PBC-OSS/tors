#![cfg(feature = "full")]
//! Deterministic allocation pins for chunk quality, fuzzy metrics, and
//! fence dedenting: the eager char-to-byte grid and sentence shingles are
//! skipped when unneeded, empty fuzzy operands avoid materializing the
//! other side, and dedent borrows identity inputs without copying.

use std::borrow::Cow;

use tors::chunk_quality_impl::{ChunkQuality, chunk_quality};
use tors::fence_impl::dedent;
use tors::fuzzy_impl::{jaro, jaro_winkler, levenshtein};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

fn assert_zero_alloc(label: &str, calls: usize, bytes: usize) {
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "{label}: expected a zero-allocation degenerate path"
    );
}

#[test]
fn empty_chunk_list_skips_quality_grid_and_sentence_shingles() {
    // Enough token-bearing sentences that eagerly building their shingle sets
    // would dominate the segmentation vector's own allocation budget.
    let text = "One two three. Four five six. ".repeat(1024);
    let _ = chunk_quality(&[], &text, 0);
    let (quality, stats) = measure_allocations(|| chunk_quality(&[], &text, 0));
    assert_eq!(
        quality,
        ChunkQuality {
            integrity: 1.0,
            cohesion: 0.0,
        }
    );
    assert!(
        stats.bytes <= 192 * 1024,
        "empty chunk list allocated {} bytes ({stats:?}), above the 192 KiB segmentation-only ceiling",
        stats.bytes
    );
}

#[test]
fn ascii_chunk_quality_skips_the_char_to_byte_grid() {
    let text = " ".repeat(1 << 18);
    let chunks = [(0, text.len())];
    let _ = chunk_quality(&chunks, &text, 0);
    let (quality, stats) = measure_allocations(|| chunk_quality(&chunks, &text, 0));
    assert_eq!(
        quality,
        ChunkQuality {
            integrity: 1.0,
            cohesion: 1.0,
        }
    );
    assert!(
        stats.bytes <= 16 * 1024,
        "ASCII chunk quality allocated {} bytes ({stats:?}), above the 16 KiB ceiling",
        stats.bytes
    );
}

#[test]
fn empty_fuzzy_operands_do_not_allocate() {
    let large = "xyz🦀".repeat(50_000);
    let large_chars = large.chars().count();

    let (distance, stats) = measure_allocations(|| levenshtein("", &large, None));
    assert_eq!(distance, Ok(large_chars));
    assert_zero_alloc("levenshtein(\"\", large)", stats.calls, stats.bytes);

    let (distance, stats) = measure_allocations(|| levenshtein(&large, "", None));
    assert_eq!(distance, Ok(large_chars));
    assert_zero_alloc("levenshtein(large, \"\")", stats.calls, stats.bytes);

    let (similarity, stats) = measure_allocations(|| jaro("", &large, None));
    assert_eq!(similarity, Ok(0.0));
    assert_zero_alloc("jaro(\"\", large)", stats.calls, stats.bytes);

    let (similarity, stats) = measure_allocations(|| jaro(&large, "", None));
    assert_eq!(similarity, Ok(0.0));
    assert_zero_alloc("jaro(large, \"\")", stats.calls, stats.bytes);

    let (similarity, stats) = measure_allocations(|| jaro_winkler("", &large, None));
    assert_eq!(similarity, Ok(0.0));
    assert_zero_alloc("jaro_winkler(\"\", large)", stats.calls, stats.bytes);

    let (similarity, stats) = measure_allocations(|| jaro_winkler(&large, "", None));
    assert_eq!(similarity, Ok(0.0));
    assert_zero_alloc("jaro_winkler(large, \"\")", stats.calls, stats.bytes);
}

#[test]
fn dedent_identity_borrows_without_allocating() {
    let small = "already dedented\nsecond line\n";
    let large = "already dedented line\n".repeat(1 << 14);

    let (small_out, small_stats) = measure_allocations(|| dedent(small));
    assert!(matches!(small_out, Cow::Borrowed(_)));
    assert_eq!(&*small_out, small);
    assert_zero_alloc(
        "small dedent identity",
        small_stats.calls,
        small_stats.bytes,
    );

    let (large_out, large_stats) = measure_allocations(|| dedent(&large));
    assert!(matches!(large_out, Cow::Borrowed(_)));
    assert_eq!(&*large_out, large);
    assert_zero_alloc(
        "large dedent identity",
        large_stats.calls,
        large_stats.bytes,
    );

    let indented = "  alpha\n  beta\n";
    let (out, stats) = measure_allocations(|| dedent(indented));
    assert!(matches!(out, Cow::Owned(_)));
    assert_eq!(&*out, "alpha\nbeta\n");
    assert!(
        stats.calls > 0 && stats.bytes >= "alpha\nbeta\n".len(),
        "modified dedent did not allocate its output copy: {stats:?}"
    );

    let blank = "alpha\n   \nbeta\n";
    let (out, stats) = measure_allocations(|| dedent(blank));
    assert!(matches!(out, Cow::Owned(_)));
    assert_eq!(&*out, "alpha\n\nbeta\n");
    assert!(
        stats.calls > 0 && stats.bytes >= "alpha\n\nbeta\n".len(),
        "whitespace-only normalization did not allocate its output copy: {stats:?}"
    );
}

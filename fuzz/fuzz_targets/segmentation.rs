//! `grapheme_bounds`/`word_bounds`/`sentence_bounds` never panic on arbitrary
//! text, cover [0, char_len) exactly (contiguous, no gaps, no overlaps, no
//! empty segments), and joining the segments reproduces the input.
//!
//! The word family additionally runs across all three [`WordFilter`] modes
//! and answers four stronger questions on arbitrary UTF-8: the count and
//! list spellings agree per filter, the selections nest
//! (`alphanumeric <= non_whitespace <= all`) at the exact same offsets,
//! every kept span is non-empty, ordered, and in range, and the
//! `WordFilter::All` partition is exactly the contiguous cover of the
//! input. A same-input naive differential oracle walks the
//! `unicode-segmentation` crate's word segments once with plain full
//! codepoint counting and re-derives all three selections, so every
//! production fast path (the ASCII byte walks, the byte-offset cursors)
//! is pinned to the tables rather than to a well-formed partition.
//!
//! `grapheme_bounds` also answers two stronger questions: its list length
//! is `grapheme_count`'s answer, and its spans are exactly the crate's own
//! extended-grapheme walk indexed in codepoints.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::segmentation_impl::{
    WordFilter, grapheme_bounds, grapheme_count, sentence_bounds, word_bounds,
    word_bounds_filtered, word_count, word_count_filtered,
};
use unicode_segmentation::UnicodeSegmentation;

fuzz_target!(|s: &str| {
    let bounds = grapheme_bounds(s);
    check_bounds(&bounds, s, "grapheme");
    assert_eq!(
        bounds.len(),
        grapheme_count(s),
        "grapheme count/list disagreement"
    );
    // The differential oracle: the crate's own extended-grapheme walk, indexed
    // in codepoints. Kept as the plain definition (counting every cluster's
    // `chars()`) rather than mirroring production's one-byte shortcut, so a
    // shortcut that miscounts shows up as a disagreement here.
    let expected: Vec<(usize, usize)> = {
        let mut start = 0usize;
        s.graphemes(true)
            .map(|cluster| {
                let end = start + cluster.chars().count();
                let span = (start, end);
                start = end;
                span
            })
            .collect()
    };
    assert_eq!(
        bounds, expected,
        "grapheme_bounds diverged from the crate's extended-grapheme walk"
    );
    check_bounds(&sentence_bounds(s), s, "sentence");

    let all = word_bounds_filtered(s, WordFilter::All);
    let non_whitespace = word_bounds_filtered(s, WordFilter::NonWhitespace);
    let alphanumeric = word_bounds_filtered(s, WordFilter::Alphanumeric);

    // The plain spellings are the All mode: the backwards-compatible
    // delegation pinned on the same input.
    assert_eq!(word_bounds(s), all, "word_bounds is not WordFilter::All");
    assert_eq!(
        word_count(s),
        word_count_filtered(s, WordFilter::All),
        "word_count is not WordFilter::All"
    );

    for (filter, kept) in [
        (WordFilter::All, &all),
        (WordFilter::NonWhitespace, &non_whitespace),
        (WordFilter::Alphanumeric, &alphanumeric),
    ] {
        assert_eq!(
            word_count_filtered(s, filter),
            kept.len(),
            "count/bounds disagreement for {filter:?}"
        );
        check_kept_spans(kept, s, filter.as_str());
    }

    // All is the exact contiguous partition of the text (check_bounds also
    // re-verifies the join-back against the input).
    check_bounds(&all, s, "word");

    // The documented nesting, at the exact same offsets and in order.
    assert_spans_subsequence(
        &alphanumeric,
        &non_whitespace,
        "alphanumeric",
        "non_whitespace",
    );
    assert_spans_subsequence(&non_whitespace, &all, "non_whitespace", "all");

    let naive = naive_filtered_word_bounds(s);
    assert_eq!(all, naive.all, "All partition diverged from the naive walk");
    assert_eq!(
        non_whitespace, naive.non_whitespace,
        "NonWhitespace selection diverged from the naive walk"
    );
    assert_eq!(
        alphanumeric, naive.alphanumeric,
        "Alphanumeric selection diverged from the naive walk"
    );
});

/// The three filter selections, re-derived the naive way.
struct NaiveSelections {
    all: Vec<(usize, usize)>,
    non_whitespace: Vec<(usize, usize)>,
    alphanumeric: Vec<(usize, usize)>,
}

/// One independent walk over the crate's UAX #29 word segments with plain
/// full codepoint counting: no ASCII fast path, no byte-offset cursors.
/// The Alphanumeric selection asks the segment's own `unicode_words` walk
/// (never `char::is_alphanumeric`: the toolchain's UCD tables are older
/// than the crate's and disagree on thousands of scalars), so the oracle
/// stays MSRV-safe and answers exactly the mode's documented definition.
fn naive_filtered_word_bounds(s: &str) -> NaiveSelections {
    let mut selections = NaiveSelections {
        all: Vec::new(),
        non_whitespace: Vec::new(),
        alphanumeric: Vec::new(),
    };
    let mut start = 0usize;
    for segment in s.split_word_bounds() {
        let end = start + segment.chars().count();
        selections.all.push((start, end));
        if segment.chars().any(|ch| !ch.is_whitespace()) {
            selections.non_whitespace.push((start, end));
        }
        if segment.unicode_words().next().is_some() {
            selections.alphanumeric.push((start, end));
        }
        start = end;
    }
    selections
}

/// The filtered selections' span invariants: ordered, non-overlapping,
/// non-empty, and inside [0, char_len). Gaps are expected (that is what a
/// filter drops); contiguity and the join-back are `check_bounds`'s job on
/// the All partition.
fn check_kept_spans(bounds: &[(usize, usize)], s: &str, kind: &str) {
    let char_len = s.chars().count();
    let mut prev_end = 0;
    for &(start, end) in bounds {
        assert!(
            start >= prev_end,
            "{kind} bounds overlap or backtrack at ({start}, {end})"
        );
        assert!(start < end, "empty {kind} segment: ({start}, {end})");
        assert!(
            end <= char_len,
            "{kind} segment end {end} past char_len {char_len}"
        );
        prev_end = end;
    }
}

/// Every span of `sub` appears in `sup`, in order, at the exact same
/// offsets: the documented `sub <= sup` nesting. Spans `sup` keeps but
/// `sub` dropped are skipped, not failures, which is the whole point of a
/// subsequence.
fn assert_spans_subsequence(
    sub: &[(usize, usize)],
    sup: &[(usize, usize)],
    sub_name: &str,
    sup_name: &str,
) {
    let mut candidates = sup.iter();
    for span in sub {
        let matched = candidates.find(|candidate| *candidate == span);
        assert_eq!(
            matched,
            Some(span),
            "{sub_name} span {span:?} missing from {sup_name}"
        );
    }
}

fn check_bounds(bounds: &[(usize, usize)], s: &str, kind: &str) {
    let char_len = s.chars().count();
    let mut prev_end = 0;
    for &(start, end) in bounds {
        assert_eq!(
            start, prev_end,
            "{kind} bounds not contiguous at ({start}, {end})"
        );
        assert!(start < end, "empty {kind} segment: ({start}, {end})");
        assert!(
            end <= char_len,
            "{kind} segment end {end} past char_len {char_len}"
        );
        prev_end = end;
    }
    assert_eq!(prev_end, char_len, "{kind} bounds do not cover the text");
    // Join-back walks the text's chars once per segment; cap it so large
    // inputs keep exploring segmentation instead of re-verifying one huge
    // rebuild.
    if s.len() < 4096 {
        let mut rebuilt = String::with_capacity(s.len());
        let mut chars = s.chars();
        for &(start, end) in bounds {
            for _ in start..end {
                rebuilt.push(
                    chars
                        .next()
                        .expect("bounds outran the text's char iterator"),
                );
            }
        }
        assert_eq!(rebuilt, s, "{kind} join-back diverged from the input");
    }
}

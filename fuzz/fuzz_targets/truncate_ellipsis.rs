//! The truncation family (`truncate_ellipsis`, `truncate_to_bounds`,
//! `truncate_to_grapheme_bounds`, `truncate_suffix_to_bounds`,
//! `truncate_suffix_to_grapheme_bounds`, `truncate_to_bytes`, and
//! `truncate_to_grapheme_bytes`) never panics on an arbitrary string at an
//! arbitrary budget, never exceeds the budget, never splits a grapheme
//! cluster (exact cluster-count additivity against `unicode-segmentation`),
//! and the identity path never lies (`Cow::Borrowed` iff the text fits).

#![no_main]

use std::borrow::Cow;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::truncate_impl::{
    Boundary, ELLIPSIS, truncate_ellipsis, truncate_suffix_to_bounds,
    truncate_suffix_to_grapheme_bounds, truncate_to_bounds, truncate_to_bytes,
    truncate_to_grapheme_bounds, truncate_to_grapheme_bytes,
};
use unicode_segmentation::UnicodeSegmentation;

#[derive(Arbitrary, Debug)]
struct Input {
    s: String,
    // Small budgets are the interesting ones (every cluster-boundary
    // interaction lives there); the modulo keeps the fuzzer in that
    // range while still reaching past the text length sometimes.
    budget: u8,
}

fn check_prefix_invariants(
    text: &str,
    total_chars: usize,
    total_graphemes: usize,
    cluster_byte_starts: &[usize],
    max_chars: usize,
    res: Cow<'_, str>,
) {
    let got = res.as_ref();
    assert!(
        got.chars().count() <= max_chars,
        "prefix exceeded budget {max_chars} on {text:?}: {got:?}"
    );
    assert_eq!(
        matches!(res, Cow::Borrowed(_)),
        total_chars <= max_chars,
        "prefix identity contract broken at {max_chars} on {text:?}: {res:?}"
    );
    assert!(
        text.starts_with(got),
        "prefix output is not a prefix of {text:?}: {got:?}"
    );
    assert!(
        cluster_byte_starts.binary_search(&got.len()).is_ok(),
        "prefix cut {} is not a grapheme-cluster boundary at {max_chars} on {text:?}: {got:?}",
        got.len()
    );
    if !got.is_empty() {
        let tail = &text[got.len()..];
        assert_eq!(
            got.graphemes(true).count() + tail.graphemes(true).count(),
            total_graphemes,
            "prefix split a grapheme cluster at {max_chars} on {text:?}: {got:?}"
        );
    }
}

fn check_suffix_invariants(
    text: &str,
    total_chars: usize,
    total_graphemes: usize,
    cluster_byte_starts: &[usize],
    max_chars: usize,
    res: Cow<'_, str>,
) {
    let got = res.as_ref();
    assert!(
        got.chars().count() <= max_chars,
        "suffix exceeded budget {max_chars} on {text:?}: {got:?}"
    );
    assert_eq!(
        matches!(res, Cow::Borrowed(_)),
        total_chars <= max_chars,
        "suffix identity contract broken at {max_chars} on {text:?}: {res:?}"
    );
    assert!(
        text.ends_with(got),
        "suffix output is not a suffix of {text:?}: {got:?}"
    );
    let cut = text.len() - got.len();
    assert!(
        cluster_byte_starts.binary_search(&cut).is_ok(),
        "suffix cut {cut} is not a grapheme-cluster boundary at {max_chars} on {text:?}: {got:?}"
    );
    if !got.is_empty() {
        let prefix = &text[..cut];
        assert_eq!(
            prefix.graphemes(true).count() + got.graphemes(true).count(),
            total_graphemes,
            "suffix split a grapheme cluster at {max_chars} on {text:?}: {got:?}"
        );
    }
}

fn check_byte_prefix_invariants(
    text: &str,
    total_graphemes: usize,
    cluster_byte_starts: &[usize],
    max_bytes: usize,
    ellipsis: &str,
    res: Cow<'_, str>,
) {
    let got = res.as_ref();
    assert!(
        got.len() <= max_bytes,
        "byte prefix exceeded budget {max_bytes} on {text:?}: {got:?}"
    );
    assert_eq!(
        matches!(res, Cow::Borrowed(_)),
        text.len() <= max_bytes,
        "byte prefix identity contract broken at {max_bytes} on {text:?}: {res:?}"
    );
    if text.len() <= max_bytes {
        return;
    }
    if ellipsis.len() > max_bytes {
        assert!(
            got.is_empty(),
            "an over-budget marker left output at {max_bytes} on {text:?}: {got:?}"
        );
        return;
    }
    assert!(
        got.ends_with(ellipsis),
        "byte prefix output lacks the marker at {max_bytes} on {text:?}: {got:?} ({ellipsis:?})"
    );
    let kept = &got[..got.len() - ellipsis.len()];
    assert!(
        text.starts_with(kept),
        "byte prefix output is not a prefix of {text:?}: {got:?}"
    );
    assert!(
        cluster_byte_starts.binary_search(&kept.len()).is_ok(),
        "byte prefix cut {} is not a grapheme-cluster boundary at {max_bytes} on {text:?}: {got:?}",
        kept.len()
    );
    if !kept.is_empty() {
        let tail = &text[kept.len()..];
        assert_eq!(
            kept.graphemes(true).count() + tail.graphemes(true).count(),
            total_graphemes,
            "byte prefix split a grapheme cluster at {max_bytes} on {text:?}: {got:?}"
        );
    }
}

fuzz_target!(|input: Input| {
    let max_chars = (input.budget as usize) % 40;
    let text = input.s.as_str();
    let total_chars = text.chars().count();
    let total_graphemes = text.graphemes(true).count();
    let cluster_byte_starts: Vec<usize> = text
        .grapheme_indices(true)
        .map(|(i, _)| i)
        .chain(std::iter::once(text.len()))
        .collect();

    let got = truncate_ellipsis(text, max_chars);
    let got = got.as_ref();

    // The budget invariant, in codepoints.
    assert!(
        got.chars().count() <= max_chars,
        "exceeded budget {max_chars} on {text:?}: {got:?}"
    );
    // Valid UTF-8 by construction (Rust &str), and the kept prefix is a
    // prefix of the input: truncation only drops a tail.
    if got != text {
        if max_chars == 0 {
            assert!(
                got.is_empty(),
                "non-empty output at zero budget on {text:?}: {got:?}"
            );
        } else {
            assert!(
                got.ends_with(ELLIPSIS),
                "truncated output lacks the marker on {text:?}: {got:?}"
            );
            let kept = &got[..got.len() - ELLIPSIS.len_utf8()];
            assert!(
                text.starts_with(kept),
                "kept prefix is not a prefix of the input on {text:?}: {got:?}"
            );
            assert!(
                cluster_byte_starts.binary_search(&kept.len()).is_ok(),
                "truncate_ellipsis cut {} is not a grapheme-cluster boundary at {max_chars} on {text:?}: {got:?}",
                kept.len()
            );
        }
    }

    for boundary in [Boundary::Word, Boundary::Sentence] {
        let prefix_res = truncate_to_bounds(text, max_chars, boundary);
        check_prefix_invariants(
            text,
            total_chars,
            total_graphemes,
            &cluster_byte_starts,
            max_chars,
            prefix_res,
        );

        let suffix_res = truncate_suffix_to_bounds(text, max_chars, boundary);
        check_suffix_invariants(
            text,
            total_chars,
            total_graphemes,
            &cluster_byte_starts,
            max_chars,
            suffix_res,
        );
    }

    let prefix_grapheme = truncate_to_grapheme_bounds(text, max_chars);
    check_prefix_invariants(
        text,
        total_chars,
        total_graphemes,
        &cluster_byte_starts,
        max_chars,
        prefix_grapheme,
    );

    let suffix_grapheme = truncate_suffix_to_grapheme_bounds(text, max_chars);
    check_suffix_invariants(
        text,
        total_chars,
        total_graphemes,
        &cluster_byte_starts,
        max_chars,
        suffix_grapheme,
    );

    // The byte-budget prefix truncations: the same cluster-safety and cap
    // contract with the budget measured in UTF-8 bytes, plus the marker
    // arithmetic (the prefix budget is the byte budget minus the marker).
    let max_bytes = (input.budget as usize) % 40;
    let marker = ["", "\u{2026}", "..", "\u{0301}"][((input.budget as usize) / 40) % 4];
    for boundary in [Boundary::Word, Boundary::Sentence] {
        let res = truncate_to_bytes(text, max_bytes, boundary, marker);
        check_byte_prefix_invariants(
            text,
            total_graphemes,
            &cluster_byte_starts,
            max_bytes,
            marker,
            res,
        );
    }
    let res = truncate_to_grapheme_bytes(text, max_bytes, marker);
    check_byte_prefix_invariants(
        text,
        total_graphemes,
        &cluster_byte_starts,
        max_bytes,
        marker,
        res,
    );
});

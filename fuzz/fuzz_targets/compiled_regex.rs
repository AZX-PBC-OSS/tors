//! `CompiledRegex` never panics on an arbitrary pattern and arbitrary text;
//! its reported spans are ascending, non-overlapping, and in bounds;
//! `search`/`is_match` agree with the span walk; a `start` offset only
//! removes matches; and `replace_all` is the independent splice of those
//! spans with its `Cow` identity contract intact.

#![no_main]

use std::borrow::Cow;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::regex_impl::{CompiledRegex, RegexError, RegexOptions};

/// The match cap these checks walk with. A legal refusal past it is an
/// expected outcome for a match-dense input, not a defect; the invariant
/// checks then apply to the runs that stayed under it.
const MATCH_CAP: usize = 200_000;

#[derive(Arbitrary, Debug)]
struct Input {
    pattern: String,
    text: String,
    start: u16,
    case_insensitive: bool,
    multi_line: bool,
    dot_matches_new_line: bool,
}

/// The independent splice reference: walk `text` by codepoint, copying gaps
/// and replacing each reported span with `replacement`.
fn splice_spans(text: &str, spans: &[(usize, usize)], replacement: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut last = 0usize;
    for &(start, end) in spans {
        out.extend(&chars[last..start]);
        out.push_str(replacement);
        last = end;
    }
    out.extend(&chars[last..]);
    out
}

/// Unwrap a scan result, asserting that a refusal is the documented
/// fail-closed match limit rather than a defect.
fn expect_spans(result: Result<Vec<(usize, usize)>, RegexError>) -> Option<Vec<(usize, usize)>> {
    match result {
        Ok(spans) => Some(spans),
        Err(err) => {
            assert_eq!(
                err.kind(),
                "match_limit_exceeded",
                "unexpected refusal: {err}"
            );
            None
        }
    }
}

/// Assert a `replace_all` refusal is the documented match or output limit.
/// Both are expected on a match-dense or document-sized fuzz input; anything
/// else would be a defect.
fn expect_replace_refusal(err: RegexError) {
    let kind = err.kind();
    assert!(
        kind == "match_limit_exceeded" || kind == "output_limit_exceeded",
        "unexpected replace_all refusal: {err}"
    );
}

fuzz_target!(|input: Input| {
    // A pattern over the surface's ceilings is an expected refusal, never a
    // panic; everything that compiles is scanned below. The options struct is
    // `#[non_exhaustive]`, so this crate starts from `Default` and assigns.
    let mut options = RegexOptions::default();
    options.case_insensitive = input.case_insensitive;
    options.multi_line = input.multi_line;
    options.dot_matches_new_line = input.dot_matches_new_line;
    let Ok(compiled) = CompiledRegex::build(&input.pattern, options) else {
        return;
    };
    let text = input.text.as_str();
    let char_len = text.chars().count();
    let start = usize::from(input.start) % (char_len + 1);

    let Some(spans) = expect_spans(compiled.find_spans(text, 0, MATCH_CAP)) else {
        return;
    };
    let mut previous_end = 0usize;
    for &(span_start, span_end) in &spans {
        assert!(
            span_start >= previous_end,
            "matches overlap or regress: {span_start}..{span_end} after {previous_end}"
        );
        assert!(
            span_start <= span_end,
            "inverted span: {span_start}..{span_end}"
        );
        assert!(
            span_end <= char_len,
            "span past the text end: {span_end} > {char_len}"
        );
        previous_end = span_end;
    }

    // `search` is the first span; `is_match` is whether any span exists.
    assert_eq!(
        compiled
            .search(text, 0)
            .expect("start 0 is always in range"),
        spans.first().copied(),
        "search disagrees with the span walk: {input:?}"
    );
    assert_eq!(
        compiled
            .is_match(text, 0)
            .expect("start 0 is always in range"),
        !spans.is_empty(),
        "is_match disagrees with the span walk: {input:?}"
    );

    // A `start` inside the text can only remove matches, never invent one
    // before it.
    if let Some(shifted) = expect_spans(compiled.find_spans(text, start, MATCH_CAP)) {
        for &(span_start, _) in &shifted {
            assert!(
                span_start >= start,
                "match before the requested start: {input:?}"
            );
        }
    }

    // `replace_all` is the independent splice of the spans it reports, and
    // its borrowed-vs-owned answer tracks output equality.
    let replacement = "<R>";
    match compiled.replace_all(text, replacement, MATCH_CAP) {
        Ok(out) => {
            assert_eq!(
                out,
                splice_spans(text, &spans, replacement),
                "replace_all disagrees with the span splice: {input:?}"
            );
            assert_eq!(
                matches!(&out, Cow::Borrowed(_)),
                out.as_ref() == text,
                "replace_all Cow identity disagrees with output equality: {input:?}"
            );
        }
        Err(err) => expect_replace_refusal(err),
    }
});

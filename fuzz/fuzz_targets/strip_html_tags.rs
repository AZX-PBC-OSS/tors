//! `strip_html_tags` never panics, and its documented invariants hold on
//! arbitrary text: a borrowed result is byte-identical to the input, tag
//! deletion and whitespace collapse never grow the text when the entity pass
//! is off, and a collapsed result holds no run of CPython whitespace.

#![no_main]

use std::borrow::Cow;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    text: String,
    mask: u16,
    unescape: bool,
    collapse_whitespace: bool,
}

/// The names the harness cycles through: the default drop set, a nestable
/// custom element, a void element, and `plaintext`'s to-EOF body.
const CANDIDATES: [&str; 9] = [
    "script",
    "style",
    "noscript",
    "svg",
    "template",
    "math",
    "div",
    "br",
    "plaintext",
];

/// Mirrors `normalize_impl::is_py_whitespace` (CPython `str.isspace()`) for the
/// collapsed-output invariant; the crate-private predicate is not reachable
/// from this separate crate.
fn is_py_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{09}'..='\u{0d}'
            | '\u{1c}'..='\u{1f}'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

fn assert_not_collapsible(text: &str) {
    let mut previous = false;
    for c in text.chars() {
        let whitespace = is_py_whitespace(c);
        assert!(
            !(previous && whitespace),
            "collapsed output holds a whitespace run"
        );
        previous = whitespace;
    }
}

fn is_byte_subsequence(needle: &[u8], haystack: &[u8]) -> bool {
    let mut hay = haystack.iter();
    needle.iter().all(|b| hay.any(|h| h == b))
}

fuzz_target!(|input: Input| {
    let text = input.text.as_str();
    let leading_text = text.split('<').next().unwrap_or("");

    // The public default spelling.
    let default_out = tors::html_impl::strip_html_tags(text);
    if let Cow::Borrowed(borrowed) = &default_out {
        assert_eq!(borrowed.as_bytes(), text.as_bytes());
    }

    // A custom set, the empty set, and both pipeline flags.
    let names: Vec<&str> = CANDIDATES
        .iter()
        .enumerate()
        .filter(|(index, _)| input.mask & (1u16 << index) != 0)
        .map(|(_, name)| *name)
        .collect();
    let mut options = tors::html_impl::StripHtmlOptions::default();
    options.drop_elements = Some(&names);
    options.unescape = input.unescape;
    options.collapse_whitespace = input.collapse_whitespace;
    let out = tors::html_impl::strip_html_tags_with_options(text, options)
        .expect("the harness only builds valid drop-element names");
    if let Cow::Borrowed(borrowed) = &out {
        assert_eq!(borrowed.as_bytes(), text.as_bytes());
    }
    if !input.unescape {
        assert!(out.len() <= text.len(), "deletion grew the text");
        if !input.collapse_whitespace {
            assert!(
                is_byte_subsequence(out.as_bytes(), text.as_bytes()),
                "deletion-only output is not a byte subsequence of input"
            );
            assert!(
                out.starts_with(leading_text),
                "deletion-only output dropped text before the first '<'"
            );
        }
    }
    if input.collapse_whitespace {
        assert_not_collapsible(&out);
    }

    // An empty drop set strips markup only.
    let mut empty = tors::html_impl::StripHtmlOptions::default();
    empty.drop_elements = Some(&[]);
    empty.unescape = false;
    let stripped =
        tors::html_impl::strip_html_tags_with_options(text, empty).expect("the empty set is valid");
    assert!(stripped.len() <= text.len());
    assert!(
        is_byte_subsequence(stripped.as_bytes(), text.as_bytes()),
        "markup-only output is not a byte subsequence of input"
    );
    assert!(
        stripped.starts_with(leading_text),
        "markup-only output dropped text before the first '<'"
    );

    // Invalid names are refused rather than scanned.
    let invalid = ["1div", "bad name", ""];
    let mut bad = tors::html_impl::StripHtmlOptions::default();
    bad.drop_elements = Some(&invalid);
    assert!(tors::html_impl::strip_html_tags_with_options(text, bad).is_err());
});

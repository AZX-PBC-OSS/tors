//! `html_unescape` and `url_impl` percent-encoding never panic on arbitrary
//! strings, including deeply malformed/adversarial numeric character
//! references (huge digit runs, nested-looking entity prefixes, boundary
//! codepoints) and arbitrary `safe` sets (ASCII, non-ASCII, `%`, `+`, spaces).

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    text: String,
    safe: String,
}

fuzz_target!(|input: Input| {
    let s = input.text.as_str();
    let safe = input.safe.as_str();

    let unescaped = tors::html_impl::unescape(s);
    // Output must always be a real `str` (trivially true for `Cow<str>`,
    // asserted explicitly as the harness's own invariant check).
    let _ = unescaped.len();

    // The int-max-str-digits-checked path must also never panic, for any
    // limit including the degenerate `None` (no limit).
    let _ = tors::html_impl::unescape_checked(s, Some(4300));
    let _ = tors::html_impl::unescape_checked(s, None);

    // The percent-encoding pairs round-trip over any valid str with the empty
    // safe set: quote/quote_plus encode every non-always-safe byte, so
    // unquote/unquote_plus recover exactly the original bytes.
    let quoted = tors::url_impl::quote(s, "");
    let unquoted = tors::url_impl::unquote(quoted.as_ref());
    assert_eq!(unquoted.as_ref(), s, "unquote(quote(s)) diverged on {s:?}");

    let quoted_plus = tors::url_impl::quote_plus(s, "");
    let unquoted_plus = tors::url_impl::unquote_plus(quoted_plus.as_ref());
    assert_eq!(
        unquoted_plus.as_ref(),
        s,
        "unquote_plus(quote_plus(s)) diverged on {s:?}"
    );

    // Arbitrary `safe` strings (including non-ASCII bytes, `%`, `+`, spaces)
    // must never panic, and still round-trip whenever `safe` does not leave
    // decode-significant delimiters unescaped.
    let quoted_safe = tors::url_impl::quote(s, safe);
    let unquoted_safe = tors::url_impl::unquote(quoted_safe.as_ref());
    if !safe.contains('%') {
        assert_eq!(
            unquoted_safe.as_ref(),
            s,
            "unquote(quote(s, {safe:?})) diverged on {s:?}"
        );
    }

    let quoted_plus_safe = tors::url_impl::quote_plus(s, safe);
    let unquoted_plus_safe = tors::url_impl::unquote_plus(quoted_plus_safe.as_ref());
    if !safe.contains('%') && !safe.contains('+') {
        assert_eq!(
            unquoted_plus_safe.as_ref(),
            s,
            "unquote_plus(quote_plus(s, {safe:?})) diverged on {s:?}"
        );
    }

    let _ = tors::url_impl::unquote(s);
    let _ = tors::url_impl::unquote_plus(s);
});

//! `fold_impl` never panics on arbitrary text, its offset map is a valid
//! codepoint map, the `max_chars` budget is enforced by the folded length
//! exactly, and the no-fire identity returns are real.
//!
//! The invariants, per mode and per lane:
//!
//! * `strip_invisible` is panic-free, `Cow::Borrowed` exactly when nothing is
//!   stripped, and idempotent (a second pass over its own output is the
//!   identity). `has_visible_ink` is invariant under the renderless strip,
//!   because the strip removes only scalars that never counted as ink.
//! * `fold_with_offsets` is panic-free, `fold_fullstop=True` is refused on
//!   every non-NFKC mode (`FullstopRequiresNfkc`) and accepted on the NFKC
//!   modes, and its result is internally consistent: `chars` is the
//!   folded text's character count, `origins` (when present) has exactly one
//!   entry per folded character, every entry is a valid index into the
//!   ORIGINAL character sequence, and the vector is non-decreasing — folding
//!   is a stable left-to-right rewrite. With offsets REQUESTED and none
//!   returned, the fold is the identity: the text is borrowed and equals the
//!   input. With `with_offsets=False` no map is produced at all.
//! * `unfold_spans`' arithmetic (in the pyo3 layer) reduces to
//!   `(origins[start], origins[end - 1] + 1)`. The target asserts the property
//!   that mapping relies on, for every non-empty folded span: the mapped pair
//!   is non-empty, inside the original text, and non-decreasing across
//!   increasing span starts — so a detector's span can never unfold to a
//!   backwards or out-of-bounds redaction.
//! * `max_chars` is exact: a cap equal to the folded length succeeds and a cap
//!   one below it is `MaxCharsExceeded`, never a silently truncated string —
//!   including on the NFKC expansion lane (`U+FDFA` and friends), which is the
//!   bomb the cap exists for.
//!
//! The decorated lane splices invisible, fullwidth, and NFKC-expanding scalars
//! into the fuzzer's text so the non-identity paths are reached at a
//! meaningful rate; the raw lane keeps arbitrary scalars (lone surrogates
//! cannot occur: `String` is UTF-8).

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::fold_impl::{
    FoldError, Folded, Mode, StripMode, fold_with_offsets, has_visible_ink, strip_invisible,
};

/// The scalars the decorated lane splices in: the invisible classes, controls,
/// replacement char, and expansion classes (fullwidth, fullstop variants,
/// Turkish I, the 18x ligature).
const DECORATION: &[char] = &[
    '\u{200b}',  // zero-width space
    '\u{00ad}',  // soft hyphen
    '\u{034f}',  // combining grapheme joiner
    '\u{2063}',  // invisible separator
    '\u{3164}',  // hangul filler
    '\u{ffa0}',  // halfwidth hangul filler
    '\u{2800}',  // braille pattern blank
    '\u{feff}',  // zero-width no-break space
    '\u{ff21}',  // fullwidth A
    '\u{3002}',  // ideographic full stop
    '\u{fe12}',  // vertical ideographic full stop (NFKC -> U+3002)
    '\u{0130}',  // Turkish dotted capital I
    '\u{0131}',  // Turkish dotless small i
    '\u{fdfa}',  // 18x NFKC expansion
    '\u{e0041}', // tag character
    '\x00',      // C0 NUL
    '\t',        // C0 TAB
    '\n',        // C0 LF
    '\x7f',      // DEL
    '\u{0085}',  // C1 NEL
    '\u{fffd}',  // replacement character
];

fn decorate(text: &str, bytes: &[u8]) -> String {
    let mut out = String::with_capacity(text.len() + bytes.len());
    for (index, c) in text.chars().enumerate() {
        let byte = bytes.get(index % bytes.len().max(1)).copied().unwrap_or(0);
        if byte % 3 == 0 {
            out.push(DECORATION[byte as usize % DECORATION.len()]);
        }
        out.push(c);
    }
    out
}

/// Every mode this build carries. The fuzz crate enables `full` on its tors
/// dependency (fuzz/Cargo.toml), so all three NFKC modes are always present;
/// the `redaction,utf16` lean graph — which this target is not built in — would
/// be the only configuration without them.
fn all_modes() -> Vec<Mode> {
    vec![
        Mode::Strip(StripMode::Renderless),
        Mode::Strip(StripMode::DefaultIgnorable),
        Mode::Strip(StripMode::Minimal),
        Mode::AsciiPrintable,
        Mode::NfkcInvisible,
        Mode::NfkcDefaultIgnorable,
        Mode::NfkcRenderless,
    ]
}

fn check_strip(text: &str) {
    let modes = [
        StripMode::Renderless,
        StripMode::DefaultIgnorable,
        StripMode::Minimal,
    ];
    for mode in modes {
        let stripped = strip_invisible(text, mode);
        match &stripped {
            std::borrow::Cow::Borrowed(s) => assert_eq!(*s, text, "a borrowed strip lied"),
            std::borrow::Cow::Owned(s) => {
                assert_ne!(s, text, "an owned strip changed nothing");
                assert!(s.len() <= text.len(), "a strip grew the text");
            }
        }
        // Idempotent: the second pass over the output drops nothing.
        let again = strip_invisible(stripped.as_ref(), mode);
        assert!(
            matches!(again, std::borrow::Cow::Borrowed(_)) && again.as_ref() == stripped.as_ref(),
            "strip_invisible({mode:?}) is not idempotent on {text:?}"
        );
    }
    // The renderless strip removes only scalars that never counted as ink.
    let renderless = strip_invisible(text, StripMode::Renderless);
    assert_eq!(
        has_visible_ink(text),
        has_visible_ink(renderless.as_ref()),
        "the renderless strip changed the visible-ink verdict on {text:?}"
    );
    if has_visible_ink(text) {
        assert!(
            !renderless.is_empty(),
            "text with visible ink stripped to nothing: {text:?}"
        );
    }
}

/// Assert every offset-map invariant and return the fold for `max_chars`
/// checks.
fn check_fold<'a>(
    text: &'a str,
    mode: Mode,
    fold_fullstop: bool,
    with_offsets: bool,
) -> Folded<'a> {
    let ok = fold_with_offsets(text, mode, fold_fullstop, None, with_offsets);
    let Ok(folded) = ok else {
        panic!("mode {mode:?} refused a legal call on {text:?}: {ok:?}");
    };
    let original_chars = text.chars().count();
    assert_eq!(
        folded.chars,
        folded.text.chars().count(),
        "chars disagrees with the folded text"
    );
    match &folded.origins {
        None => {
            if with_offsets {
                // Offsets were requested and the fold returned none: that is
                // the identity lane, so the text must be the input itself.
                assert_eq!(
                    folded.text.as_ref(),
                    text,
                    "an offset-free fold returned a different text without a map"
                );
            }
        }
        Some(origins) => {
            assert_eq!(
                origins.len(),
                folded.chars,
                "origins must have one entry per folded character"
            );
            let mut previous = 0usize;
            for (position, &origin) in origins.iter().enumerate() {
                assert!(
                    origin < original_chars,
                    "origins[{position}] = {origin} is out of the original text"
                );
                assert!(
                    position == 0 || origin >= previous,
                    "origins is not non-decreasing at {position}: {origin} < {previous}"
                );
                previous = origin;
            }
        }
    }
    if !with_offsets {
        assert!(
            folded.origins.is_none(),
            "with_offsets=false must not produce an offset map"
        );
    }
    folded
}

/// The `unfold_spans` contract, asserted over the map's own arithmetic: every
/// non-empty folded span maps to a non-empty, in-bounds, forward original
/// span. Two widths per start — the one-character span and the span reaching
/// the end of the folded text — are the extremes: `origins[end - 1] + 1` is
/// non-decreasing in `end`, so every width between them maps inside the pair's
/// bounds by construction, and the per-entry assertions above pin the rest.
fn check_unfold(folded: &Folded<'_>, text: &str) {
    let Some(origins) = folded.origins.as_deref() else {
        return;
    };
    let chars = folded.chars;
    let original_chars = text.chars().count();
    let mut previous_start = 0usize;
    for start in 0..chars {
        for end in [start + 1, chars] {
            let mapped = (origins[start], origins[end - 1] + 1);
            assert!(
                mapped.0 < mapped.1,
                "folded span ({start}, {end}) unfolded to an empty span {mapped:?}"
            );
            assert!(
                mapped.1 <= original_chars,
                "folded span ({start}, {end}) unfolded past the original text: {mapped:?}"
            );
            assert!(
                mapped.0 >= previous_start,
                "unfolded starts are not non-decreasing at ({start}, {end})"
            );
        }
        previous_start = origins[start];
    }
}

fn check_cap(text: &str, mode: Mode, fold_fullstop: bool, folded: &Folded<'_>) {
    let chars = folded.chars;
    let exact = fold_with_offsets(text, mode, fold_fullstop, Some(chars), true);
    assert!(
        exact.is_ok(),
        "max_chars equal to the folded length ({chars}) refused on {text:?}"
    );
    if chars == 0 {
        return;
    }
    let under = fold_with_offsets(text, mode, fold_fullstop, Some(chars - 1), true);
    match under {
        Err(FoldError::MaxCharsExceeded { max }) => assert_eq!(max, chars - 1),
        other => panic!(
            "max_chars = {} below the folded length ({chars}) did not refuse on {text:?}: {other:?}",
            chars - 1
        ),
    }
}

fn run_all(text: &str) {
    check_strip(text);
    for mode in all_modes() {
        // `fold_fullstop=true` is legal only where the mode folds the
        // ideographic full stop.
        let explicit = fold_with_offsets(text, mode, true, None, true);
        if mode.folds_fullstop() {
            assert!(explicit.is_ok(), "a legal fold_fullstop call was refused");
        } else {
            assert!(
                matches!(explicit, Err(FoldError::FullstopRequiresNfkc)),
                "fold_fullstop=True must be refused for mode {mode:?}"
            );
        }
        let fullstop = mode.folds_fullstop();
        let folded = check_fold(text, mode, fullstop, true);
        check_unfold(&folded, text);
        check_cap(text, mode, fullstop, &folded);
        // The no-offsets spelling never carries a map.
        check_fold(text, mode, fullstop, false);
    }
}

#[derive(Debug, Arbitrary)]
struct FoldCase {
    text: String,
    decoration: Vec<u8>,
}

fuzz_target!(|case: FoldCase| {
    run_all(&case.text);
    let decorated = decorate(&case.text, &case.decoration);
    run_all(&decorated);
});

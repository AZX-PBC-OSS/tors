//! The standalone Unicode normalization forms: the pure-Rust core of
//! `tors.nfc` / `tors.nfd` / `tors.nfkc` / `tors.nfkd`, exposed without the
//! v0.1 pipeline's folding/collapsing/strip stages. `unicodedata.normalize`
//! is the original GIL-held whole-text C call this class of work exists for;
//! these are that call's four spellings as one detached pass each.
//!
//! The module also owns the accent-folding sanitizer built on those tables,
//! `strip_accents`: the canonical decomposition with every combining mark
//! dropped, recomposed. It is a transform rather than a form (its output is
//! always the NFC form of a changed string), but it is the same table read,
//! the same fused-iterator shape, and the same identity-return contract, and
//! it is the one core `tors.strip_accents`, `tf_idf`, `bm25_rank`, and
//! `apply_pipeline` all share.
//!
//! Same tables as the pipeline (the `unicode-normalization` crate), so the
//! cross-interpreter determinism guarantee carries over unchanged: same input
//! -> same output on every supported Python. Parity with each interpreter's
//! own `unicodedata` is pinned per CI matrix leg by the exhaustive sweeps in
//! tests/test_parity.py (every decomposable codepoint, both canonical and
//! compatibility, under all four forms, on both the raw character and its
//! NFD rendering, plus every Hangul syllable) and by the hypothesis
//! differentials in tests/test_forms.py.
//!
//! v0.4 identity-return contract: each form consults the crate's quick check
//! first (`is_nfc_quick` etc., the same property data CPython's
//! `unicodedata.normalize` fast path uses); a Yes proves the form is the
//! identity and the input is returned borrowed: the pyo3 wrapper then hands
//! back the original `PyString` object, zero allocation and zero marshalling
//! (CPython's own `if is_normalized(...): return input` idiom). A No/Maybe
//! runs the full pass, and a final output==input comparison catches the
//! Maybe-but-already-normalized class (e.g. canonically-ordered combining
//! marks with no composable pair), so the contract is complete: the caller
//! gets the same object back whenever the form changes nothing. The quick
//! check's cost is the whole fast path: 2.4ms on 12 MiB ASCII prose,
//! measured, against the 94ms NFC collect it skips (docs/performance.md:
//! the end-to-end before/after numbers).
//!
//! Pure Rust, no pyo3 types: the criterion bench (benches/normalize.rs,
//! benches/text.rs) drives these paths directly; the pyo3 wrappers in
//! `lib.rs` add only the argument borrow and return marshalling (see the
//! crate GIL model there, including the one-time O(input) UTF-8
//! materialization on the first non-ASCII call, the same class
//! `tors.normalize` pays, pinned by the decomposed-corpus cells of
//! tests/test_gil_release.py).

use std::borrow::Cow;

use unicode_normalization::char::is_combining_mark;
use unicode_normalization::{
    IsNormalized, UnicodeNormalization, is_nfc_quick, is_nfd_quick, is_nfkc_quick, is_nfkd_quick,
};

/// NFC: canonical composition, exactly `unicodedata.normalize("NFC", text)`.
/// Quick-check Yes (or an output==input collect) returns the input borrowed.
pub fn nfc(text: &str) -> Cow<'_, str> {
    if is_nfc_quick(text.chars()) == IsNormalized::Yes {
        return Cow::Borrowed(text);
    }
    let composed: String = text.nfc().collect();
    if composed == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(composed)
    }
}

/// NFD: canonical decomposition, exactly `unicodedata.normalize("NFD", text)`.
pub fn nfd(text: &str) -> Cow<'_, str> {
    if is_nfd_quick(text.chars()) == IsNormalized::Yes {
        return Cow::Borrowed(text);
    }
    let decomposed: String = text.nfd().collect();
    if decomposed == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(decomposed)
    }
}

/// NFKC: compatibility composition, canonical decomposition with the
/// compatibility (`<...>`) mappings applied, then composed. Exactly
/// `unicodedata.normalize("NFKC", text)`.
pub fn nfkc(text: &str) -> Cow<'_, str> {
    if is_nfkc_quick(text.chars()) == IsNormalized::Yes {
        return Cow::Borrowed(text);
    }
    let composed: String = text.nfkc().collect();
    if composed == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(composed)
    }
}

/// NFKD: compatibility decomposition, exactly
/// `unicodedata.normalize("NFKD", text)`.
pub fn nfkd(text: &str) -> Cow<'_, str> {
    if is_nfkd_quick(text.chars()) == IsNormalized::Yes {
        return Cow::Borrowed(text);
    }
    let decomposed: String = text.nfkd().collect();
    if decomposed == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(decomposed)
    }
}

/// Accent folding: `NFC(NFD(text) minus General_Category=Mark)`.
///
/// The canonical decomposition is filtered of every combining mark and then
/// recomposed, so `"caf\u{e9}"` becomes `"cafe"` and `"cafe\u{301}"` becomes
/// `"cafe"` whether or not the caller's input was precomposed. The mark
/// filter covers all three mark categories: non-spacing (`Mn`, the Latin and
/// Greek accents), spacing (`Mc`, Indic vowel signs), and enclosing (`Me`, a
/// keycap's `U+20E3`).
///
/// The recomposition is not decoration. Decomposing Hangul syllables yields
/// jamo, so an NFD-only answer would silently leave `"\u{d55c}\u{ae00}"` split
/// into six jamo scalars; composing again returns the caller's syllables
/// unchanged, which is what a caller folding Latin diacritics expects of
/// unrelated scripts.
///
/// NFD, not NFKD: the compatibility decomposition would also fold ligatures
/// and width variants (`"\u{fb01}"` to `"fi"`), which is normalization, not
/// accent folding.
///
/// One fused iterator, no intermediate `String` between the decomposition and
/// the composition. Text that is already ASCII or already the answer is
/// returned borrowed, so the pyo3 wrapper hands the caller's original
/// `PyString` back (`tors.strip_accents(s) is s` whenever nothing changed).
pub fn strip_accents(text: &str) -> Cow<'_, str> {
    // The cheapest lane first: ASCII carries no marks and is already NFC.
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    // An NFC quick-check Yes only proves the recomposition round trip; the
    // decomposition still has to be mark-free for the answer to be the input
    // itself (a precomposed "\u{e9}" is NFC but its decomposition holds
    // U+0301, which must be stripped).
    if is_nfc_quick(text.chars()) == IsNormalized::Yes && !text.nfd().any(is_combining_mark) {
        return Cow::Borrowed(text);
    }
    let stripped: String = text
        .nfd()
        .filter(|ch| !is_combining_mark(*ch))
        .nfc()
        .collect();
    if stripped == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(stripped)
    }
}

/// Accent folding that keeps the decomposition: `NFD(text)` minus every
/// combining mark, left in NFD.
///
/// This is [`strip_accents`]'s sibling for callers that asked for NFD output
/// explicitly (`apply_pipeline(nfd=True, strip_accents=True)`): composing here
/// would silently undo the step the caller asked for first. Already-NFD
/// mark-free text is returned borrowed by [`nfd`]'s own quick check.
#[cfg(feature = "retrieval")]
pub(crate) fn strip_accents_nfd(text: &str) -> Cow<'_, str> {
    let decomposed = nfd(text);
    if !decomposed.chars().any(is_combining_mark) {
        return decomposed;
    }
    Cow::Owned(
        decomposed
            .chars()
            .filter(|ch| !is_combining_mark(*ch))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;
    use unicode_normalization::{IsNormalized, is_nfd_quick, is_nfkc_quick, is_nfkd_quick};

    const E_ACUTE_PRECOMPOSED: &str = "\u{e9}";
    const E_ACUTE_DECOMPOSED: &str = "e\u{0301}";
    const LIGATURE_FI: &str = "\u{fb01}";

    #[test]
    fn nfc_composes_and_nfd_decomposes_the_acute_pair() {
        assert_eq!(nfc(E_ACUTE_DECOMPOSED), E_ACUTE_PRECOMPOSED);
        assert_eq!(nfd(E_ACUTE_PRECOMPOSED), E_ACUTE_DECOMPOSED);
        // Both are idempotent on their own output.
        assert_eq!(nfc(E_ACUTE_PRECOMPOSED), E_ACUTE_PRECOMPOSED);
        assert_eq!(nfd(E_ACUTE_DECOMPOSED), E_ACUTE_DECOMPOSED);
    }

    #[test]
    fn compat_decompositions_fire_only_under_the_k_forms() {
        // The form-level distinction: U+FB01 is untouched by NFC/NFD, mapped to
        // "fi" (composed, two chars) by NFKC and its decomposed spelling by NFKD.
        assert_eq!(nfc(LIGATURE_FI), LIGATURE_FI);
        assert_eq!(nfd(LIGATURE_FI), LIGATURE_FI);
        assert_eq!(nfkc(LIGATURE_FI), "fi");
        assert_eq!(nfkd(LIGATURE_FI), "fi");
    }

    #[test]
    fn fullwidth_maps_to_halfwidth_only_under_the_k_forms() {
        assert_eq!(nfkc("\u{ff01}"), "!");
        assert_eq!(nfkd("\u{ff01}"), "!");
        assert_eq!(nfc("\u{ff01}"), "\u{ff01}");
        assert_eq!(nfd("\u{ff01}"), "\u{ff01}");
    }

    #[test]
    fn hangul_syllables_compose_decompose_and_survive_the_k_forms() {
        // U+AC00 "가": NFC of its jamo NFD is the syllable; NFKC leaves the
        // composed syllable alone (Hangul has no compatibility mapping).
        let syllable = "\u{ac00}";
        let jamo = nfd(syllable);
        assert_eq!(jamo, "\u{1100}\u{1161}");
        assert_eq!(nfc(&jamo), syllable);
        assert_eq!(nfkc(syllable), syllable);
        assert_eq!(nfkd(syllable), jamo);
    }

    #[test]
    fn every_string_round_trips_through_nfd_then_nfc() {
        // The canonical-forms invariant: NFC(NFD(x)) == NFC(x) for any x.
        let repeated_decomposed = E_ACUTE_DECOMPOSED.repeat(10);
        let cases = [
            "",
            "plain text",
            "caf\u{e9} na\u{ef}ve",
            repeated_decomposed.as_str(),
            LIGATURE_FI,
            "\u{ac00}\u{1100}\u{1161}\u{11a8}",
        ];
        for case in cases {
            assert_eq!(nfc(&nfd(case)), nfc(case), "mismatch for {case:?}");
        }
    }

    #[test]
    fn empty_and_ascii_text_are_untouched_by_every_form() {
        for case in ["", "plain composed text"] {
            assert_eq!(nfc(case), case);
            assert_eq!(nfd(case), case);
            assert_eq!(nfkc(case), case);
            assert_eq!(nfkd(case), case);
        }
    }

    // --- v0.4: quick-check fast paths + the identity-return contract ---------

    fn qc_all_forms(text: &str) -> [IsNormalized; 4] {
        [
            unicode_normalization::is_nfc_quick(text.chars()),
            is_nfd_quick(text.chars()),
            is_nfkc_quick(text.chars()),
            is_nfkd_quick(text.chars()),
        ]
    }

    #[test]
    fn ascii_quick_checks_yes_under_every_form() {
        // The v0.4 subsumption claim, pinned: ASCII carries no canonical or
        // compatibility mappings and no combining marks, so every ASCII string
        // quick-checks Yes under all four forms and the whole normalization
        // pass is skippable, which is why tors needs no separate ASCII
        // special case. (The crate's quick-check loop has an explicit ASCII
        // lane, `if ch <= '\x7f' { continue }`, measured 2.4ms against the
        // 94ms NFC collect it can skip on 12 MiB of ASCII prose.)
        for text in [
            "",
            "plain text",
            "The quarterly oil sample. ".repeat(500).as_str(),
        ] {
            for (i, result) in qc_all_forms(text).into_iter().enumerate() {
                assert_eq!(
                    result,
                    IsNormalized::Yes,
                    "form {i}, text len {}",
                    text.len()
                );
            }
        }
        for byte in 0u32..0x80 {
            let ch = char::from_u32(byte).expect("ASCII byte is a char");
            for (i, result) in qc_all_forms(&ch.to_string()).into_iter().enumerate() {
                assert_eq!(result, IsNormalized::Yes, "form {i}, U+{byte:04X}");
            }
        }
    }

    #[test]
    fn quick_check_yes_inputs_borrow_the_input_instead_of_allocating() {
        // The identity-return contract's core lane: the crate's quick check
        // proves the form is the identity, so the pass is skipped entirely and
        // the input is returned borrowed (the pyo3 layer hands back the
        // original PyObject, as CPython's own `unicodedata.normalize` fast path does).
        for text in ["", "plain text", "caf\u{e9} na\u{ef}ve", "\u{ac00}"] {
            assert!(
                matches!(nfc(text), Cow::Borrowed(s) if s == text),
                "nfc {text:?}"
            );
            assert!(
                matches!(nfkc(text), Cow::Borrowed(s) if s == text),
                "nfkc {text:?}"
            );
        }
        for text in ["", "plain text", "cafe\u{0301}"] {
            assert!(
                matches!(nfd(text), Cow::Borrowed(s) if s == text),
                "nfd {text:?}"
            );
            assert!(
                matches!(nfkd(text), Cow::Borrowed(s) if s == text),
                "nfkd {text:?}"
            );
        }
    }

    #[test]
    fn transform_bearing_inputs_return_owned_output() {
        for (text, form) in [
            ("cafe\u{0301}", nfc as fn(&str) -> Cow<'_, str>),
            ("caf\u{e9}", nfd),
            ("\u{fb01}", nfkc),
            ("\u{fb01}", nfkd),
            ("\u{ac00}", nfd),
            ("\u{ac00}", nfkd),
        ] {
            assert!(matches!(form(text), Cow::Owned(_)), "form on {text:?}");
        }
    }

    #[test]
    fn qc_maybe_value_identity_inputs_borrow_via_the_output_comparison() {
        // "q" + ogonek + acute: canonically ordered (ccc 202 < 230), no
        // composable pair (no precomposed q-ogonek exists); NFC leaves it
        // byte-identical, but its combining marks make the quick check Maybe.
        // The collect runs, then the output==input comparison returns the
        // input instead of marshalling a fresh copy: the contract's second
        // lane, so `f(s) is s` holds whenever `f(s) == s`, not only when the
        // quick check could prove it up front.
        let text = "q\u{0328}\u{0301}";
        assert_eq!(
            unicode_normalization::is_nfc_quick(text.chars()),
            IsNormalized::Maybe
        );
        assert!(matches!(nfc(text), Cow::Borrowed(s) if s == text));
    }

    // --- strip_accents: the accent-folding sanitizer -------------------------

    const HANGUL_SYLLABLES: &str = "\u{d55c}\u{ae00}";
    const HANGUL_JAMO: &str = "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}";

    #[test]
    fn strip_accents_folds_latin_marks_and_preserves_hangul_syllables() {
        assert_eq!(
            strip_accents("\u{d55c}\u{ae00} caf\u{e9}"),
            "\u{d55c}\u{ae00} cafe"
        );
    }

    #[test]
    fn strip_accents_strips_marks_from_precomposed_and_decomposed_input() {
        // Both spellings of the same word fold to the same term. The second
        // case is the one a decomposition-is-a-no-op short circuit gets wrong.
        assert_eq!(strip_accents("caf\u{e9}"), "cafe");
        assert_eq!(strip_accents("cafe\u{301}"), "cafe");
        assert_eq!(strip_accents("e\u{301}"), "e");
    }

    #[test]
    fn strip_accents_drops_spacing_and_enclosing_marks_too() {
        // Mc: DEVANAGARI VOWEL SIGN I after its base consonant. Me: the
        // enclosing keycap and the emoji variation selector after a digit.
        assert_eq!(strip_accents("\u{915}\u{93f}"), "\u{915}");
        assert_eq!(strip_accents("1\u{fe0f}\u{20e3}"), "1");
    }

    #[test]
    fn strip_accents_leaves_compatibility_mappings_alone() {
        // Canonical decomposition only: the ligature and the fullwidth
        // exclamation mark are NFKC/NFKD's business, not accent folding's.
        assert_eq!(strip_accents("\u{fb01}"), "\u{fb01}");
        assert_eq!(strip_accents("\u{ff01}"), "\u{ff01}");
    }

    #[test]
    fn strip_accents_output_is_nfc_and_mark_free_in_decomposition() {
        for text in [
            "e\u{301}",
            "caf\u{e9}",
            "\u{1fb}",
            "\u{915}\u{93f}",
            HANGUL_SYLLABLES,
            HANGUL_JAMO,
        ] {
            let stripped = strip_accents(text);
            assert_eq!(
                unicode_normalization::is_nfc_quick(stripped.chars()),
                IsNormalized::Yes,
                "{text:?}"
            );
            assert!(!stripped.chars().nfd().any(is_combining_mark), "{text:?}");
        }
    }

    #[test]
    fn strip_accents_borrows_when_it_changes_nothing() {
        for text in [
            "",
            "plain text",
            HANGUL_SYLLABLES,
            "\u{65e5}\u{672c}\u{8a9e}",
        ] {
            assert!(
                matches!(strip_accents(text), Cow::Borrowed(s) if s == text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn strip_accents_borrows_a_maybe_quick_check_input_it_leaves_alone() {
        // A lone Hangul vowel jamo quick-checks Maybe (it could compose with a
        // preceding consonant) but has no mark, so the fold leaves it
        // unchanged and only the output==input comparison can see that.
        let text = "\u{1161}";
        assert_eq!(
            unicode_normalization::is_nfc_quick(text.chars()),
            IsNormalized::Maybe
        );
        assert_eq!(strip_accents(text), text);
        assert!(matches!(strip_accents(text), Cow::Borrowed(s) if s == text));
    }

    #[test]
    fn strip_accents_is_idempotent_and_borrows_its_own_output() {
        for text in [
            "caf\u{e9} naive",
            "e\u{301}",
            "\u{d55c}\u{ae00} caf\u{e9}",
            "\u{1fb}",
            HANGUL_JAMO,
        ] {
            let once = strip_accents(text);
            let twice = strip_accents(once.as_ref());
            assert_eq!(once, twice, "{text:?}");
            assert!(matches!(twice, Cow::Borrowed(_)), "{text:?}");
        }
    }

    #[test]
    fn strip_accents_depends_only_on_the_nfc_equivalence_class() {
        // Canonical equivalents fold identically: the composed spelling, the
        // decomposed one, and the jamo form of the same syllables.
        for text in [
            "caf\u{e9}",
            "cafe\u{301}",
            "\u{1fb}",
            "a\u{30a}\u{301}",
            "\u{d55c}\u{ae00}",
            HANGUL_JAMO,
        ] {
            assert_eq!(strip_accents(&nfc(text)), strip_accents(text), "{text:?}");
        }
    }

    #[cfg(feature = "retrieval")]
    #[test]
    fn strip_accents_nfd_keeps_the_decomposition() {
        // The sibling explicit `nfd=True` asks for: Hangul stays jamo, the
        // Latin marks are gone.
        assert_eq!(
            strip_accents_nfd("\u{d55c}\u{ae00} caf\u{e9}"),
            format!("{HANGUL_JAMO} cafe")
        );
        assert_eq!(strip_accents_nfd("cafe\u{301}"), "cafe");
    }

    #[cfg(feature = "retrieval")]
    #[test]
    fn strip_accents_nfd_borrows_already_decomposed_mark_free_input() {
        for text in ["", "plain text", "\u{65e5}\u{672c}\u{8a9e}"] {
            assert!(
                matches!(strip_accents_nfd(text), Cow::Borrowed(s) if s == text),
                "{text:?}"
            );
        }
    }
}

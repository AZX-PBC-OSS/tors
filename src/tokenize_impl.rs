//! Opt-in term-normalization knobs for `tf_idf`/`bm25_rank`: accent
//! folding and Snowball stemming, shared by both rather than duplicated
//! (the same dry discipline that already put their base tokenization in
//! `segmentation_impl::lowercased_word_tokens`/`real_word_segments`).
//!
//! # What this is not: lemmatization
//!
//! Full lemmatization needs a per-language dictionary or a POS-tagging
//! model. It is not an algorithm you hand-roll or a small crate you
//! vendor, and pulling one in would break tors's no-external-model
//! philosophy (the same boundary that kept schema-aware JSON/YAML
//! coercion and a heavy multi-language detection table out of this
//! crate). Snowball stemming, a fast, deterministic, model-free suffix-
//! stripping algorithm, is the offered alternative: cruder than a real
//! lemmatizer (it can't tell "better" the comparative from "better" the
//! verb), but correct, dependency-light, and in scope.
//!
//! # Accent folding
//!
//! `strip_accents`: the shared `forms_impl::strip_accents` core
//! (`NFC(NFD(token) minus General_Category=Mark)`, the same function
//! `tors.strip_accents` exposes), applied per token. Folding here rather
//! than in the caller keeps `tf_idf`/`bm25_rank`'s vocabulary and the
//! standalone sanitizer on one code path, so a token folds exactly the way
//! `tors.strip_accents` would fold it. Order: lowercase first, then fold,
//! matching `pipeline_impl`'s documented `lowercase` -> `strip_accents`
//! step order exactly, so the two normalization surfaces stay in lockstep.
//! Case mapping and accent-stripping commute for every script this crate
//! has been checked against (case affects only a codepoint's identity, not
//! whether it is a combining mark), so this ordering choice is about
//! keeping one documented order across the crate, not about avoiding a
//! correctness hazard the other order would have.
//!
//! **Ownership of the decompose-then-strip rule**: the core in
//! `forms_impl` documents why stripping always runs over the decomposition
//! (a decomposition that is a no-op must never imply stripping is
//! skippable), why every mark category is dropped, and why the result is
//! recomposed. `already_decomposed_input_still_strips` below and
//! `strip_accents_keeps_hangul_syllables_composed` pin the two token-level
//! consequences.
//!
//! # Stemming
//!
//! `stemmer`: an optional Snowball algorithm name (`rust-stemmers`, MIT/
//! BSD-3-Clause, both allowed by `deny.toml`), applied after lowercasing
//! and any accent-folding (the crate's own contract: `Stemmer::stem`
//! expects already-lowercased input). `None` (the default) applies no
//! stemming.
//!
//! `rust-stemmers` 2.0 declares `Algorithm` as `#[non_exhaustive]`, so
//! downstream exhaustive `match` expressions over
//! `tors::tokenize_impl::Algorithm` need a wildcard arm. Persisted stemmed
//! terms or indexes must also be rebuilt on upgrade: rust-stemmers 2.0 uses
//! Snowball 3.2.1 definitions, which changed stems for several languages
//! (for example, Dutch now uses Kraaij-Pohlmann).

use std::collections::HashMap;

use crate::forms_impl;
use crate::segmentation_impl::{is_non_whitespace_segment, real_word_segments};
/// Re-exports `rust-stemmers` 2.0's `Algorithm` and `Stemmer`. `Algorithm`
/// is `#[non_exhaustive]`, so downstream exhaustive matches on
/// `tors::tokenize_impl::Algorithm` need a wildcard arm. Persisted stemmed
/// terms or indexes must be rebuilt on upgrade because Snowball 3.2.1
/// changed stems for several languages (see the module's `Stemming` docs).
pub use rust_stemmers::{Algorithm, Stemmer};

/// The full, sorted list of Snowball language names this crate exposes:
/// 18 of `rust-stemmers` 2.0's 38 `Algorithm` variants, spelled lowercased
/// (the caller-facing spelling; `parse_stemmer_algorithm` is
/// case-insensitive). Used both to build the `Literal[...]` set in the
/// `.pyi` stub and to name the valid choices in a bad-name `ValueError`.
pub const STEMMER_LANGUAGES: &[&str] = &[
    "arabic",
    "danish",
    "dutch",
    "english",
    "finnish",
    "french",
    "german",
    "greek",
    "hungarian",
    "italian",
    "norwegian",
    "portuguese",
    "romanian",
    "russian",
    "spanish",
    "swedish",
    "tamil",
    "turkish",
];

/// `name` (case-insensitive) -> the matching `Algorithm`, or `Err` naming
/// every valid choice (never a silent no-op on a typo'd language name).
pub fn parse_stemmer_algorithm(name: &str) -> Result<Algorithm, String> {
    let lower = name.to_lowercase();
    let algorithm = match lower.as_str() {
        "arabic" => Algorithm::Arabic,
        "danish" => Algorithm::Danish,
        "dutch" => Algorithm::Dutch,
        "english" => Algorithm::English,
        "finnish" => Algorithm::Finnish,
        "french" => Algorithm::French,
        "german" => Algorithm::German,
        "greek" => Algorithm::Greek,
        "hungarian" => Algorithm::Hungarian,
        "italian" => Algorithm::Italian,
        "norwegian" => Algorithm::Norwegian,
        "portuguese" => Algorithm::Portuguese,
        "romanian" => Algorithm::Romanian,
        "russian" => Algorithm::Russian,
        "spanish" => Algorithm::Spanish,
        "swedish" => Algorithm::Swedish,
        "tamil" => Algorithm::Tamil,
        "turkish" => Algorithm::Turkish,
        _ => {
            return Err(format!(
                "unrecognized stemmer language {name:?}; valid choices are: {}",
                STEMMER_LANGUAGES.join(", ")
            ));
        }
    };
    Ok(algorithm)
}

/// The richer, opt-in-normalizing sibling of
/// `segmentation_impl::lowercased_word_tokens`: the same real-word-segment
/// walk, lowercased, with `strip_accents`/`stemmer`/`lemma_dict` applied in
/// the same single pass (no second full-corpus scan). `strip_accents =
/// false`, `stemmer = None`, `lemma_dict = None` (the defaults every
/// caller gets when not opting in) reproduce `lowercased_word_tokens`'
/// exact output, pinned as a byte-identical regression test, not just
/// assumed.
///
/// `lemma_dict`, a caller-supplied `word -> lemma` mapping, is the last
/// step, looked up on the fully-folded token (after lowercase/
/// strip_accents/stem, whichever ran): if the folded token is a key,
/// its mapped value replaces it; otherwise the folded token is kept
/// as-is. This is mechanism, not data: tors does not bundle
/// a lemma dictionary (full lemmatization needs a per-language dictionary
/// or a POS-tagging model, the same "no external model" boundary that
/// kept schema-aware JSON/YAML coercion and a heavy language-detection
/// table out of this crate); it only applies one, the same shape
/// `replace_many` already takes a caller-supplied replacement map rather
/// than bundling one. Combining `stemmer` and `lemma_dict` together is
/// unusual in practice but well-defined, not an error: the dict is
/// consulted on the already-stemmed form (a caller wanting lemma-only
/// normalization simply omits `stemmer`).
/// Note on empty and whitespace-only terms: `strip_accents` can reduce a
/// segment to nothing (a bare combining mark with no base letter) or to
/// whitespace alone (for example `" \u{0301}"`, where UAX #29 WB4 attaches
/// the combining mark to the preceding space so `real_word_segments` yields
/// one segment, and dropping marks leaves `" "`). Such a segment is dropped
/// immediately after `strip_accents`, before `stemmer` or `lemma_dict` can
/// inspect or resurrect it, and the shared [`is_non_whitespace_segment`] rule
/// runs on the final emit so neither a stemmer nor a `lemma_dict` mapping to
/// `""` or whitespace can introduce a blank term into
/// `tf_idf`/`bm25_rank`'s vocabulary. This is the same structural exclusion
/// `scikit-learn`'s `TfidfVectorizer` achieves via its default
/// `token_pattern` (`r"(?u)\b\w\w+\b"`, which can never match empty or
/// whitespace-only tokens), applied here downstream because tors's tokenizer
/// walks real-word segments rather than a regex over the raw text. The check
/// never fires on the all-defaults path (nothing upstream of it can produce
/// an empty or whitespace-only token from a non-whitespace segment).
/// The no-knob token stream (`strip_accents = false`, no stemmer, no
/// lemma dict: the path `minhash_impl` and every default caller ride) as a
/// lazy iterator: `real_word_segments`, lowercased, empty terms dropped.
/// Collecting it is exactly `normalized_word_tokens(text, false, None,
/// None)` (which delegates here when every knob is off, so the stream and
/// the `Vec` spelling cannot drift). The streaming shape lets wide-window
/// callers hold only their live window instead of the whole token list.
pub(crate) fn normalized_word_tokens_stream(text: &str) -> impl Iterator<Item = String> + '_ {
    real_word_segments(text)
        .map(|segment| segment.to_lowercase())
        .filter(|term| !term.is_empty())
}

pub(crate) fn normalized_word_tokens(
    text: &str,
    strip_accents: bool,
    stemmer: Option<&Stemmer>,
    lemma_dict: Option<&HashMap<String, String>>,
) -> Vec<String> {
    if !strip_accents && stemmer.is_none() && lemma_dict.is_none() {
        return normalized_word_tokens_stream(text).collect();
    }
    real_word_segments(text)
        .filter_map(|segment| {
            let lowered = segment.to_lowercase();
            let folded: String = if strip_accents {
                let stripped = forms_impl::strip_accents(&lowered);
                if !is_non_whitespace_segment(&stripped) {
                    return None;
                }
                stripped.into_owned()
            } else {
                lowered
            };
            let stemmed = match stemmer {
                Some(stemmer) => stemmer.stem(&folded).into_owned(),
                None => folded,
            };
            let term = match lemma_dict.and_then(|dict| dict.get(&stemmed)) {
                Some(lemma) => lemma.clone(),
                None => stemmed,
            };
            is_non_whitespace_segment(&term).then_some(term)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segmentation_impl::lowercased_word_tokens;

    #[test]
    fn defaults_reproduce_lowercased_word_tokens_exactly() {
        let samples = [
            "Cat sat on the MAT.",
            "",
            "   ",
            "café société naïve",
            "日本語のテキスト",
            "MiXeD Ünïcödé Tëxt",
        ];
        for text in samples {
            assert_eq!(
                normalized_word_tokens(text, false, None, None),
                lowercased_word_tokens(text),
                "mismatch for {text:?}"
            );
        }
    }

    #[test]
    fn strip_accents_folds_latin_diacritics() {
        assert_eq!(
            normalized_word_tokens("café", true, None, None),
            vec!["cafe".to_string()]
        );
        assert_eq!(
            normalized_word_tokens("MÜNCHEN", true, None, None),
            vec!["munchen".to_string()]
        );
    }

    #[test]
    fn already_decomposed_input_still_strips() {
        // "e" + COMBINING ACUTE ACCENT (U+0301), not precomposed "é": the
        // exact shape sklearn's strip_accents_unicode gets wrong (its
        // NFKD(s)==s short-circuit sees this as already-decomposed and
        // skips stripping entirely). tors must strip it regardless.
        let already_decomposed = "e\u{0301}clair";
        assert_eq!(
            normalized_word_tokens(already_decomposed, true, None, None),
            vec!["eclair".to_string()]
        );
    }

    #[test]
    fn strip_accents_drops_a_token_made_entirely_of_combining_marks() {
        // A bare U+0301 COMBINING ACUTE ACCENT with no preceding base
        // character (start of string) is its own UAX #29 word segment
        // (`real_word_segments` yields it, since it's not whitespace).
        // NFD is a no-op on it (already decomposed), and stripping every
        // combining mark then removes the whole segment. Must be dropped
        // from the term list, not kept as a bogus "" term.
        let tokens = normalized_word_tokens("\u{0301}au caf\u{0301}", true, None, None);
        assert_eq!(
            tokens,
            vec!["au".to_string(), "caf".to_string()],
            "a combining-marks-only segment must be filtered out, not yield an empty term"
        );
        assert!(tokens.iter().all(|t| !t.is_empty()));
    }

    #[test]
    fn strip_accents_drops_tokens_that_collapse_to_whitespace_before_lemma_lookup() {
        // UAX #29 WB4 attaches a combining mark to a preceding space, so
        // " \u{0301}" arrives as one non-whitespace segment and collapses to
        // " " after stripping marks. It must be dropped immediately rather
        // than emitted as a blank term or matched against lemma_dict.
        let mut dict = HashMap::new();
        dict.insert(" ".to_string(), "resurrected".to_string());
        dict.insert("".to_string(), "resurrected_empty".to_string());
        let tokens = normalized_word_tokens(
            " \u{0301}caf\u{00e9}\t\u{0301}\u{00a0}\u{0301}",
            true,
            None,
            Some(&dict),
        );
        assert_eq!(tokens, vec!["cafe".to_string()]);
    }

    #[test]
    fn lemma_dict_blank_or_empty_mapping_is_dropped_at_final_emit() {
        let mut dict = HashMap::new();
        dict.insert("blank".to_string(), "   ".to_string());
        dict.insert("empty".to_string(), "".to_string());
        dict.insert("nbsp".to_string(), "\u{00a0}\t".to_string());
        assert_eq!(
            normalized_word_tokens("keep blank empty nbsp word", false, None, Some(&dict)),
            vec!["keep".to_string(), "word".to_string()]
        );
    }

    #[test]
    fn strip_accents_leaves_non_latin_scripts_untouched() {
        // CJK/Cyrillic have no combining marks to strip here; must not be
        // corrupted by the fold.
        assert_eq!(
            normalized_word_tokens("日本語", true, None, None),
            normalized_word_tokens("日本語", false, None, None),
        );
        assert_eq!(
            normalized_word_tokens("Москва", true, None, None),
            vec!["москва".to_string()],
        );
    }

    #[test]
    fn strip_accents_keeps_hangul_syllables_composed() {
        // Decomposing Hangul yields jamo; folding must recompose, so the
        // term a caller indexes is the syllable they wrote, not its jamo.
        let hangul = "\u{d55c}\u{ae00}";
        assert_eq!(
            normalized_word_tokens(hangul, true, None, None),
            vec![hangul.to_string()],
        );
        assert_eq!(
            normalized_word_tokens(hangul, true, None, None),
            normalized_word_tokens(hangul, false, None, None),
        );
    }

    #[test]
    fn stemmer_none_is_a_true_no_op() {
        let stemmer = Stemmer::create(Algorithm::English);
        assert_eq!(
            normalized_word_tokens("running runs runner", false, Some(&stemmer), None),
            vec!["run".to_string(), "run".to_string(), "runner".to_string()],
        );
    }

    #[test]
    fn stemming_and_accent_folding_compose() {
        let stemmer = Stemmer::create(Algorithm::French);
        // "décider" -> fold -> "decider" -> French-stem -> "decid".
        let tokens = normalized_word_tokens("décider", true, Some(&stemmer), None);
        assert_eq!(tokens, vec!["decid".to_string()]);
    }

    #[test]
    fn unrecognized_language_names_every_valid_choice() {
        let err = parse_stemmer_algorithm("klingon").unwrap_err();
        assert!(err.contains("klingon"));
        for lang in STEMMER_LANGUAGES {
            assert!(err.contains(lang), "{err} missing {lang}");
        }
    }

    #[test]
    fn language_names_are_case_insensitive() {
        assert_eq!(
            parse_stemmer_algorithm("English").unwrap(),
            parse_stemmer_algorithm("ENGLISH").unwrap()
        );
    }

    #[test]
    fn lemma_dict_none_or_empty_is_a_true_no_op() {
        let empty: HashMap<String, String> = HashMap::new();
        let baseline = normalized_word_tokens("better geese cats", false, None, None);
        assert_eq!(
            normalized_word_tokens("better geese cats", false, None, Some(&empty)),
            baseline
        );
    }

    #[test]
    fn lemma_dict_substitutes_a_mapped_token_and_leaves_others_alone() {
        let mut dict = HashMap::new();
        dict.insert("better".to_string(), "good".to_string());
        dict.insert("geese".to_string(), "goose".to_string());
        assert_eq!(
            normalized_word_tokens("the better geese ran", false, None, Some(&dict)),
            vec![
                "the".to_string(),
                "good".to_string(),
                "goose".to_string(),
                "ran".to_string(),
            ]
        );
    }

    #[test]
    fn lemma_dict_is_looked_up_on_the_stemmed_form() {
        // English-stem("running") == "run"; the dict only has "run", not
        // "running", so the lookup must happen after stemming, not before.
        let stemmer = Stemmer::create(Algorithm::English);
        let mut dict = HashMap::new();
        dict.insert("run".to_string(), "MOVE".to_string());
        assert_eq!(
            normalized_word_tokens("running", false, Some(&stemmer), Some(&dict)),
            vec!["MOVE".to_string()]
        );
    }

    #[test]
    fn lemma_dict_lookup_is_case_and_accent_sensitive_to_the_folded_form() {
        // Lookup key must match the already lowercased+accent-folded
        // token, not the original spelling.
        let mut dict = HashMap::new();
        dict.insert("cafe".to_string(), "COFFEE_SHOP".to_string());
        assert_eq!(
            normalized_word_tokens("CAFÉ", true, None, Some(&dict)),
            vec!["COFFEE_SHOP".to_string()]
        );
        // Without strip_accents, the folded token is "café" (only
        // lowercased), which the dict (keyed on unaccented "cafe") does
        // not match; kept as-is.
        assert_eq!(
            normalized_word_tokens("CAFÉ", false, None, Some(&dict)),
            vec!["café".to_string()]
        );
    }
}

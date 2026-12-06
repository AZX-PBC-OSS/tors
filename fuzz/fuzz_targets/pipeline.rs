//! `apply_pipeline` never panics on arbitrary text batches and option
//! combinations (including all Snowball stemmers and lemma dicts), preserves
//! batch length, returns `Cow::Borrowed` on the all-disabled identity call,
//! and is idempotent under flag-only pipelines.

#![no_main]

use std::borrow::Cow;
use std::collections::HashMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::tokenize_impl::{STEMMER_LANGUAGES, Stemmer, parse_stemmer_algorithm};

#[derive(Arbitrary, Debug)]
struct Input {
    texts: Vec<String>,
    do_nfd: bool,
    lowercase: bool,
    strip_accents: bool,
    stemmer: Option<u8>,
    collapse_whitespace: bool,
    lemmas: Vec<(String, String)>,
    stemmer_probe: String,
}

fuzz_target!(|input: Input| {
    let _ = parse_stemmer_algorithm(&input.stemmer_probe);

    let texts: Vec<&str> = input.texts.iter().take(32).map(String::as_str).collect();
    let stemmer = input.stemmer.map(|idx| {
        let lang = STEMMER_LANGUAGES[usize::from(idx) % STEMMER_LANGUAGES.len()];
        let alg = parse_stemmer_algorithm(lang).expect("STEMMER_LANGUAGES entry must parse");
        Stemmer::create(alg)
    });
    let lemma_dict: Option<HashMap<String, String>> = if input.lemmas.is_empty() {
        None
    } else {
        Some(input.lemmas.into_iter().take(16).collect())
    };

    let identity =
        tors::pipeline_impl::apply_pipeline(&texts, false, false, false, None, None, false);
    assert_eq!(identity.len(), texts.len());
    for (out, orig) in identity.iter().zip(&texts) {
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), *orig);
    }

    let out = tors::pipeline_impl::apply_pipeline(
        &texts,
        input.do_nfd,
        input.lowercase,
        input.strip_accents,
        stemmer.as_ref(),
        lemma_dict.as_ref(),
        input.collapse_whitespace,
    );
    assert_eq!(out.len(), texts.len());

    if stemmer.is_none() && lemma_dict.is_none() {
        let refs: Vec<&str> = out.iter().map(Cow::as_ref).collect();
        let again = tors::pipeline_impl::apply_pipeline(
            &refs,
            input.do_nfd,
            input.lowercase,
            input.strip_accents,
            None,
            None,
            input.collapse_whitespace,
        );
        for (a, b) in out.iter().zip(&again) {
            assert_eq!(
                a.as_ref(),
                b.as_ref(),
                "flag-only pipeline must be idempotent"
            );
        }
    }
});

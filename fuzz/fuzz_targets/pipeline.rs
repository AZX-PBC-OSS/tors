//! `apply_pipeline` never panics on arbitrary text batches and flag
//! combinations, preserves batch length, returns `Cow::Borrowed` on the
//! all-disabled identity call, and is idempotent under flag-only pipelines.

#![no_main]

use std::borrow::Cow;
use std::collections::HashMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    texts: Vec<String>,
    do_nfd: bool,
    lowercase: bool,
    strip_accents: bool,
    collapse_whitespace: bool,
    lemmas: Vec<(String, String)>,
}

fuzz_target!(|input: Input| {
    let texts: Vec<&str> = input.texts.iter().take(32).map(String::as_str).collect();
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
        None,
        lemma_dict.as_ref(),
        input.collapse_whitespace,
    );
    assert_eq!(out.len(), texts.len());

    if lemma_dict.is_none() {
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

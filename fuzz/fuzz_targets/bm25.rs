//! `bm25_rank` never panics on arbitrary queries, corpora, and tokenization
//! options (`strip_accents`, Snowball `stemmer`, `lemma_dict`) within the
//! validated parameter domain (`k1 >= 0`, `0 <= b <= 1`, derived here from
//! the input), ranks EVERY document (no top-k cutoff), in score-descending
//! order with ties broken by original index ascending, all scores finite
//! and non-negative.

#![no_main]

use std::collections::HashMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::tokenize_impl::{STEMMER_LANGUAGES, Stemmer, parse_stemmer_algorithm};

#[derive(Arbitrary, Debug)]
struct Input {
    query: String,
    corpus: Vec<String>,
    strip_accents: bool,
    stemmer: Option<u8>,
    lemmas: Vec<(String, String)>,
}

fuzz_target!(|input: Input| {
    let corpus: Vec<&str> = input.corpus.iter().map(String::as_str).collect();
    if corpus.is_empty() {
        return; // the empty-corpus early return is pinned by crate tests
    }
    // k1/b inside the pyo3 layer's validated domain, derived from the
    // input so the fuzzer steers them.
    let k1 = (input.query.as_bytes().first().copied().unwrap_or(0) % 40) as f64;
    let b = (input.query.as_bytes().get(1).copied().unwrap_or(0) % 101) as f64 / 100.0;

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

    let ranked = tors::bm25_impl::bm25_rank(
        &input.query,
        &corpus,
        k1,
        b,
        input.strip_accents,
        stemmer.as_ref(),
        lemma_dict.as_ref(),
    );
    assert_eq!(ranked.len(), corpus.len(), "every document must be ranked");
    for w in ranked.windows(2) {
        assert!(w[0].1 >= w[1].1, "scores not descending: {w:?}");
        if w[0].1 == w[1].1 {
            assert!(
                w[0].0 < w[1].0,
                "ties must break by original index ascending: {w:?}"
            );
        }
    }
    let mut indices: Vec<usize> = ranked.iter().map(|(i, _)| *i).collect();
    indices.sort_unstable();
    assert_eq!(
        indices,
        (0..corpus.len()).collect::<Vec<_>>(),
        "ranked indices are not a permutation of the corpus"
    );
    for (idx, score) in &ranked {
        assert!(
            score.is_finite() && *score >= 0.0,
            "non-finite or negative score {score} at index {idx}"
        );
        assert!(*idx < corpus.len(), "index out of range: {idx}");
    }
});

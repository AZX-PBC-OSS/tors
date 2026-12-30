#![cfg(feature = "retrieval")]
//! Deterministic allocation evidence for `tf_idf`'s term interning.
//! A test-only `GlobalAlloc` wrapper counts only allocations made on the
//! calling thread while tracking is enabled, so libtest harness and
//! peer-thread allocations never pollute the measurement.
//!
//! The pin: on a corpus where every document repeats the same shared
//! vocabulary, total allocation calls must stay below one String per
//! token occurrence (tokenization) plus one per `(doc, distinct term)`
//! pair. Output term strings are moved out of the per-document maps, not
//! allocated per emitted pair, so the per-pair allowance is deliberate
//! headroom above tokenization allocations. Cloning a term String per
//! `(doc, term)` in the DF pass, the shape this pins against, adds a
//! per-pair clone layer on top of tokenization that exceeds the bound;
//! the interning implementation has no clone layer to add.

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use tors::tfidf_impl::tf_idf;

use counting_alloc::measure_allocations;

/// 32 documents, each repeating the same 24 shared terms twice: 1536 token
/// occurrences but only 24 distinct terms and 768 `(doc, distinct term)`
/// pairs, so a per-pair String clone would add an allocation layer as
/// large as the tokenization layer itself.
fn shared_vocabulary_corpus() -> Vec<String> {
    let terms: Vec<String> = (0..24).map(|term| format!("term{term:02}")).collect();
    (0..32)
        .map(|_| {
            terms
                .iter()
                .chain(&terms)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

#[test]
fn df_and_idf_passes_add_no_per_document_term_clones() {
    let owned_corpus = shared_vocabulary_corpus();
    let corpus: Vec<&str> = owned_corpus.iter().map(String::as_str).collect();
    let docs = corpus.len();
    let shared_terms = 24usize;
    let pairs = docs * shared_terms;
    let token_occurrences = 2 * pairs;

    // Warm the allocator's thread-local counters once so one-time setup
    // noise (test harness laziness) cannot leak into the measured call.
    let _ = measure_allocations(|| tf_idf(&corpus, false, None, None));

    let (result, stats) = measure_allocations(|| tf_idf(&corpus, false, None, None));

    // Correctness guard: the scored output the measurement covered is the
    // real one (every document scores all 24 shared terms).
    assert_eq!(result.len(), docs);
    for doc in &result {
        assert_eq!(doc.len(), shared_terms);
    }

    let allowed = token_occurrences + pairs;
    assert!(
        stats.calls < allowed,
        "df/idf cloning leaked into allocations: {} calls / {} bytes \
         against an allowed {} ({} token occurrences, {} emitted pairs, \
         {} distinct terms)",
        stats.calls,
        stats.bytes,
        allowed,
        token_occurrences,
        pairs,
        shared_terms
    );
}

//! Criterion benches for the token-alignment core:
//! `fuzzy_align_impl::fuzzy_align_tokens`, the "where in this document does
//! this phrase appear" primitive. Every cell runs the whole core call over
//! the shared prose recipe in `benches/common/mod.rs`, with a 12-token
//! phrase (the realistic query) against whitespace-token haystacks:
//!
//! - `exact_match`: the phrase occurs contiguously in the haystack, the
//!   O(n + m) KMP fast path over interned token ids (no DP). The shape the
//!   module docs say the fast path owns.
//! - `fuzzy_typo`: every five-or-more-character query token carries one
//!   deleted character (similarity at or just past the default 0.8
//!   threshold), so no exact occurrence exists and the Sellers DP crosses the whole
//!   haystack. The realistic OCR-noise workload, laddered over 500 and
//!   2k-token haystacks, with an `include_ops = true` twin at 2k so the
//!   Stage 2 traceback's overhead is visible next to the span-only call.
//! - `no_match`: twelve query tokens unrelated to anything in the haystack:
//!   the worst case, the DP sweeps to the end and returns `None`. Pinned so
//!   an accidental shortcut that answers cheaply shows up.
//! - `fuzzy_typo_threshold_1_0`: the same typo workload at
//!   `token_threshold = 1.0` (exact tokens only, every non-identical pair
//!   rejected by the O(1) prefilters) against the default 0.8 cell,
//!   isolating what the prepared-character-distance work adds.
//!
//! Run locally with
//! `cargo bench --no-default-features --features full --bench fuzzy_align`.
//! CI only compiles it (`cargo bench --no-run`, equally with
//! `--no-default-features --features full`).

#[expect(dead_code)] // `repeat_to`/`prose`/`decomposed`/`crlf` have no
// fuzzy-align-bench cell (normalize.rs/bytes.rs/text.rs bench them), so
// within THIS bench's compilation the shared module's other builders are
// dead, allowed here only; the expectation is deliberate and
// self-retiring. Same pattern as benches/grounding.rs.
mod common;

use common::PROSE_SENTENCE;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tors::fuzzy_align_impl::{AlignConfig, fuzzy_align_tokens};

/// The query length every cell uses: a realistic phrase lookup, the shape
/// the Python surface documents.
const QUERY_TOKENS: usize = 12;

/// The haystack sizes the DP-bound cells ladder over (the grounding bench's
/// chunk ladder, so the two surfaces' numbers are comparable).
const HAYSTACK_SIZES: [usize; 2] = [500, 2_000];

/// One filler sentence's words (numbered per sentence, so the haystack is
/// not one giant repeated string, the same shape the grounding bench uses).
/// Seven words plus the number token, eight tokens per sentence.
const FILLER_SENTENCE_WORDS: [&str; 7] = [
    "unrelated",
    "filler",
    "material",
    "about",
    "grid",
    "schedules",
    "follows",
];

/// The non-exhaustive config's one construction site in this bench.
fn config(token_threshold: f64, include_ops: bool) -> AlignConfig {
    let mut config = AlignConfig::default();
    config.token_threshold = token_threshold;
    config.include_ops = include_ops;
    config
}

/// Delete one character from the middle of tokens long enough to clear the
/// default 0.8 threshold with a single edit (five or more characters, the
/// module docs' on-the-line case); shorter tokens stay exact, since a
/// one-edit typo there is over the threshold and the pair degrades to a gap.
fn ocr_typo(token: &str) -> String {
    let mut chars: Vec<char> = token.chars().collect();
    if chars.len() >= 5 {
        chars.remove(chars.len() / 2);
    }
    chars.into_iter().collect()
}

/// The benched query: the prose recipe's first twelve tokens.
fn query_phrase() -> Vec<String> {
    PROSE_SENTENCE
        .split_whitespace()
        .take(QUERY_TOKENS)
        .map(str::to_owned)
        .collect()
}

/// The typo-carrying spelling of the query (the DP cells' input).
fn typo_query(phrase: &[&str]) -> Vec<String> {
    phrase.iter().map(|token| ocr_typo(token)).collect()
}

/// Query tokens unrelated to anything in the haystack (every pair rejected at
/// the 0.8 threshold): the `no_match` cell's input.
fn unrelated_query() -> Vec<String> {
    [
        "qzxvjw", "kvpmze", "wjqxub", "zmvkqp", "xwqzjn", "bvkcqf", "jwqvxk", "pzjqwm", "kxzvbq",
        "wqjkxv", "zxqkpj", "vkwjqx",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// A haystack of roughly `tokens` whitespace-separated words: numbered
/// filler sentences with the phrase spliced in once, near the middle, so the
/// DP in the fuzzy cells crosses filler on both sides of the best span.
fn haystack_with_phrase(tokens: usize, phrase: &[&str]) -> Vec<String> {
    let sentence_tokens = FILLER_SENTENCE_WORDS.len() + 1;
    let sentences = tokens / sentence_tokens;
    let splice_at = sentences / 2;
    let mut out: Vec<String> = Vec::with_capacity(tokens + phrase.len());
    for count in 0..sentences {
        if count == splice_at {
            out.extend(phrase.iter().copied().map(str::to_owned));
        } else {
            out.extend(FILLER_SENTENCE_WORDS.map(str::to_owned));
            out.push(count.to_string());
        }
    }
    out
}

/// The haystack as borrowed `&str` tokens, the core call's input shape.
fn token_refs(tokens: &[String]) -> Vec<&str> {
    tokens.iter().map(String::as_str).collect()
}

/// The haystack's byte size, the cells' throughput denominator.
fn haystack_bytes(tokens: &[String]) -> u64 {
    tokens.iter().map(|token| token.len() as u64 + 1).sum()
}

fn bench_fuzzy_align(c: &mut Criterion) {
    let phrase = query_phrase();
    assert_eq!(
        phrase.len(),
        QUERY_TOKENS,
        "the shared prose recipe must still supply the whole bench query"
    );
    let phrase_refs: Vec<&str> = phrase.iter().map(String::as_str).collect();
    let default_config = config(0.8, false);
    let ops_config = config(0.8, true);
    let exact_only_config = config(1.0, false);

    let mut group = c.benchmark_group("fuzzy_align_tokens");

    // exact_match: the KMP fast path, no DP.
    let haystack = haystack_with_phrase(2_000, &phrase_refs);
    let hay_refs = token_refs(&haystack);
    let found = fuzzy_align_tokens(&phrase_refs, &hay_refs, &default_config)
        .expect("the bench config is valid")
        .expect("the bench haystack contains the exact phrase");
    assert_eq!(
        found.end - found.start,
        QUERY_TOKENS,
        "the exact-match cell must find the spliced phrase"
    );
    assert_eq!(
        found.cost_ppm, 0,
        "the exact-match cell must be the zero-cost fast path"
    );
    group.throughput(Throughput::Bytes(haystack_bytes(&haystack)));
    group.bench_with_input(
        BenchmarkId::new("exact_match", 2_000),
        &hay_refs,
        |b, hay| {
            b.iter(|| {
                fuzzy_align_tokens(
                    black_box(&phrase_refs),
                    black_box(hay),
                    black_box(&default_config),
                )
            })
        },
    );

    for tokens in HAYSTACK_SIZES {
        let haystack = haystack_with_phrase(tokens, &phrase_refs);
        let hay_refs = token_refs(&haystack);
        let typos = typo_query(&phrase_refs);
        let typo_refs: Vec<&str> = typos.iter().map(String::as_str).collect();

        // The typo cell must actually land on the spliced phrase: a corpus
        // that drifted into a no-match shape would bench the wrong thing.
        let found = fuzzy_align_tokens(&typo_refs, &hay_refs, &default_config)
            .expect("the bench config is valid")
            .expect("the typo query must still align across the OCR noise");
        let expected_start = haystack
            .windows(QUERY_TOKENS)
            .position(|window| window == phrase.as_slice())
            .expect("the bench haystack contains the exact source phrase");
        assert_eq!(
            (found.start, found.end),
            (expected_start, expected_start + QUERY_TOKENS),
            "the typo query must land on the spliced phrase"
        );
        assert!(found.cost_ppm > 0, "the typo query is not the exact phrase");

        group.throughput(Throughput::Bytes(haystack_bytes(&haystack)));
        group.bench_with_input(
            BenchmarkId::new("fuzzy_typo", tokens),
            &(&hay_refs, &typo_refs),
            |b, (hay, query)| {
                b.iter(|| {
                    fuzzy_align_tokens(black_box(query), black_box(hay), black_box(&default_config))
                })
            },
        );

        // no_match: the full-haystack DP sweep that returns None.
        let unrelated = unrelated_query();
        assert_eq!(
            unrelated.len(),
            QUERY_TOKENS,
            "the no-match cell must use the same query length as the fuzzy cells"
        );
        let unrelated_refs: Vec<&str> = unrelated.iter().map(String::as_str).collect();
        assert!(
            fuzzy_align_tokens(&unrelated_refs, &hay_refs, &default_config)
                .expect("the bench config is valid")
                .is_none(),
            "the unrelated query must find nothing in the filler haystack"
        );
        group.bench_with_input(
            BenchmarkId::new("no_match", tokens),
            &(&hay_refs, &unrelated_refs),
            |b, (hay, query)| {
                b.iter(|| {
                    fuzzy_align_tokens(black_box(query), black_box(hay), black_box(&default_config))
                })
            },
        );
    }

    // include_ops = true on the 2k typo cell: the Stage 2 traceback next to
    // the span-only call above.
    let haystack = haystack_with_phrase(2_000, &phrase_refs);
    let hay_refs = token_refs(&haystack);
    let typos = typo_query(&phrase_refs);
    let typo_refs: Vec<&str> = typos.iter().map(String::as_str).collect();
    group.throughput(Throughput::Bytes(haystack_bytes(&haystack)));
    group.bench_with_input(
        BenchmarkId::new("fuzzy_typo_ops", 2_000),
        &(&hay_refs, &typo_refs),
        |b, (hay, query)| {
            b.iter(|| fuzzy_align_tokens(black_box(query), black_box(hay), black_box(&ops_config)))
        },
    );

    // token_threshold = 1.0 on the same 2k typo workload: every non-identical
    // pair is rejected by the O(1) prefilters, next to the default-0.8 cell
    // above.
    group.bench_with_input(
        BenchmarkId::new("fuzzy_typo_threshold_1_0", 2_000),
        &(&hay_refs, &typo_refs),
        |b, (hay, query)| {
            b.iter(|| {
                fuzzy_align_tokens(
                    black_box(query),
                    black_box(hay),
                    black_box(&exact_only_config),
                )
            })
        },
    );

    group.finish();
}

criterion_group!(benches, bench_fuzzy_align);
criterion_main!(benches);

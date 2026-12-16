//! Criterion benches for the v0.3 str surface: `html_impl::unescape_checked`
//! (the limit-aware spelling the pyo3 layer calls — benched with the default
//! 4300 limit, the value a CPython 3.11+ call reads), `forms_impl::nfc`/
//! `nfkd`, `segmentation_impl::grapheme_count`/`grapheme_bounds`/
//! `word_bounds`, and `b64_impl::decode`. The shared corpus recipes (prose,
//! decomposed, crlf) live once in `benches/common/mod.rs`, matching
//! `tests/reference.py`;
//! the v0.3/v0.4-only recipes below are the entity-bearing prose corpus
//! (`entities`) and the compat corpus, plus the b64-decode corpus (the prose
//! corpus rendered through the same
//! `base64::engine::general_purpose::STANDARD` engine `b64_impl::encode`
//! uses — i.e. `reference.corpus_b64` on the Python side). Ladder: entities
//! at 1 KiB / 1 MiB / 12 MiB / 100 MiB plus the no-`&` prose cell for the
//! unescape fast path; prose at the same ladder for the forms/segmentation
//! cells plus the decomposed and compat variants at 12 MiB.
//!
//! v0.4 note on what the forms cells measure: the quick-check fast path
//! changed the corpus→work mapping. The PROSE cells now measure the fast
//! lane (ASCII quick-checks Yes under every form, so `nfc`/`nfkd` return the
//! input borrowed — the scan alone, ~2.4ms at 12 MiB); the DECOMPOSED cell
//! still measures NFC's full pass (combining marks keep the quick check at
//! Maybe) but is the identity under NFKD (no compatibility mappings); the
//! COMPAT corpus (decomposed accents plus U+FB01 and U+FF10 per unit) is the
//! one that still pays BOTH forms' full passes — the direct-runtime
//! regression cells for the K-forms.
//!
//! v0.8 note: the `sentence_bounds` group benches the sentence-segmentation
//! core — the `split_sentence_bound_indices` pass plus the bounds-vector
//! fill — over the plain prose corpus at the 1 KiB / 1 MiB / 12 MiB /
//! 100 MiB ladder: the word_bounds cells' list shape on the far sparser
//! sentence class (~170k tuples at 12 MiB where word_bounds fills ~3.67M),
//! so like every other cell in this file it keeps criterion's default
//! sampling at every leg.
//!
//! The word-filter cells (`word_bounds_filtered`/`word_count_filtered` under
//! `non_whitespace` and `alphanumeric`) run over the three plain corpora
//! (prose, decomposed, crlf) plus four degenerate 12 MiB shapes:
//! `all_spaces` (one whitespace run the filters must scan and keep nothing
//! of), `all_punctuation` (a segment per mark, kept by NonWhitespace and
//! dropped by Alphanumeric), `one_long_token` (a single whole-corpus
//! segment every filter keeps), and `one_word_at_end` (a wall of
//! whitespace with the word at the far end, the sparse shape the filtered
//! modes' unallocated start exists for). The All arm needs no cell of its
//! own: `word_bounds_filtered(text, All)` is the same call the
//! `word_bounds` cell already measures.
//!
//! The `quote`/`unquote` groups bench the percent-encoding pair over the
//! plain prose corpus at the same 1 KiB / 1 MiB / 12 MiB / 100 MiB ladder:
//! `url_impl::quote(text, "/")` (the stdlib's default `safe`) measures the
//! owned-branch encode — the corpus's spaces and newlines are exactly the
//! bytes that become `%XX` under it — and `url_impl::unquote` measures the
//! decode pass over the percent-encoded variant of the same corpus, built
//! once per bench setup the way the b64 corpus is pre-rendered (the `quote`
//! output itself, so every escape the decode resolves is a real one). Both
//! are linear single-pass cores, so every leg keeps this file's default
//! sampling.
//!
//! The `strip_html_tags` group benches the plain-text extraction pipeline
//! (tag deletion, entity decode, and the reallocated output) over a marked-up
//! prose corpus at 1 KiB / 1 MiB / 12 MiB plus a 12 MiB drop-heavy document
//! exercising the default `<script>`, `<style>`, `<svg>`, and `<template>`
//! drop scanners.
//!
//! The `scrub_log_text` group benches the named-rule scrub chain over the
//! exception-shaped corpus (the text.rs-local `scrub` recipe, pinned to
//! `reference.scrub_corpus` by the corpus-parity gate) at the same ladder:
//! the DETAIL/userinfo/conninfo rules fire once per unit and the protocol
//! and unified secret no-fire lanes execute too, so the cells measure the
//! canonical chain plus the splice, not the whole-call identity fast path
//! — plus a query-dense corpus whose extended names actually fire (the
//! wider 33-entry name table, with real masked-output work).
//!
//! These guard tors against its own regressions across versions — the
//! cross-implementation wall-time claims are owned by tests/test_performance.py
//! (only the Python side can run the stdlib/reference), and the GIL-release
//! claims by tests/test_gil_release.py (word_bounds' list marshalling
//! included, which lives at the pyo3 layer this bench deliberately does not
//! measure).
//!
//! Run locally with `cargo bench --no-default-features --features full --bench
//! text` — `--no-default-features` because `extension-module` deliberately does
//! not link libpython, which a bench binary needs, and `--features full` because
//! every bench target declares that required feature. CI only compiles it
//! (`cargo bench --no-run`, equally with both flags). Sample
//! sizes are criterion's defaults.
//!
//! Results are recorded in the README (performance table) from a local run on
//! the shared dev box with load disclosed; re-run quiet before quoting
//! release numbers.

mod common;

use base64::Engine;
use common::{crlf, decomposed, prose};
use criterion::{
    BenchmarkGroup, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main,
};
use std::hint::black_box;
use tors::b64_impl;
use tors::forms_impl;
use tors::html_impl;
use tors::scrub_impl::{self, RuleSet};
use tors::segmentation_impl::{self, WordFilter};
use tors::url_impl;

// The decomposed sentence plus a compatibility ligature (U+FB01) and a
// fullwidth digit (U+FF10) — mirrors tests/reference.py's `_COMPAT_SENTENCE`:
// the corpus that still pays NFKC/NFKD's full pass under the v0.4
// quick-check fast paths (plain decomposed prose quick-checks Yes for the
// K-forms and comes back borrowed).
const COMPAT_SENTENCE: &str = "The quarte\u{0301}rly oil sa\u{0301}mple interval \u{fb01}eld outa\u{0301}ges was adjusted \u{ff10} days after the bushing torque specifications changed. Maintenance windows now close within fourteen days. ";

// Entity-bearing prose — mirrors tests/reference.py's `_ENTITY_SENTENCE`
// (nine HTML5 refs per sentence): the html_unescape corpus.
const ENTITY_SENTENCE: &str = "The quarterly &amp; field &lt;outage&gt; interval &quot;adjusted&quot; after &#233; the bushing &copy; changed &nbsp; for torque &there4; specs. ";

// Exception-shaped text — mirrors tests/reference.py's `_SCRUB_SENTENCE`
// (a rendered asyncpg-style failure with a DETAIL line, a DSN carrying
// both credential shapes, and a repr()-flattened DETAIL run whose escaped
// newline is a literal backslash-n, spelled `\\n` here and `\\n` there):
// the scrub_log_text corpus, the DETAIL/userinfo/conninfo rules firing once
// per unit, so the scrub cells measure the scan+splice, never the identity fast path.
const SCRUB_SENTENCE: &str = "Traceback (most recent call last):\n  File 'worker/run.py', line 88, in run\nJobError: duplicate key value violates unique constraint 'jobs_idempotency_key'\nDETAIL:  Key (idempotency_key)=(customer-4417-a3f2) already exists.\nHINT: The SQL statement is unchanged.\nconnect dsn=postgresql://worker:S3cr3t-x9@db.internal:5432/prod?password=fallback\nJobError('duplicate key\\nDETAIL:  Key (idempotency_key)=(customer-4417-a3f2) already exists.')\n";

// A prose paragraph wrapped in real markup: the strip_html_tags corpus, so
// the pass deletes inline tags, decodes entities, and reallocates the
// surviving text on every iteration.
const HTML_DOCUMENT_UNIT: &str = "<p class=\"note\">The <b>quarterly</b> field &amp; &lt;outage&gt; interval was <i>adjusted</i> after &#233; the bushing torque changed.</p>\n";

// A drop-heavy document mixing small surviving prose paragraphs with the
// default drop subtrees (<script>, <style>, <svg>, <template>) so the
// drop-scanner paths are benchmarked alongside the inline-tag document cell.
const HTML_DROP_DOCUMENT_UNIT: &str = "<p>Summary &amp; status.</p><script>var cfg = {a: 1, b: \"x\"}; <!-- <script></script> --> function f(x) { return x < 10 ? x + 1 : 0; }</script><style>.card > .title { color: #333; margin: 0 12px; }</style><svg viewBox=\"0 0 10 10\"><g><path d=\"M0 0 L10 10\"/><![CDATA[</svg>]]></g></svg><template><div><span>placeholder content</span></div></template>\n";

fn repeat_to(target_bytes: usize, unit: &str) -> String {
    unit.repeat((target_bytes / unit.len()).max(1))
}

fn compat(target_bytes: usize) -> String {
    repeat_to(
        target_bytes,
        &format!("{}{}", COMPAT_SENTENCE.repeat(4), "\n\n"),
    )
}

fn entities(target_bytes: usize) -> String {
    repeat_to(
        target_bytes,
        &format!("{}{}", ENTITY_SENTENCE.repeat(4), "\n\n"),
    )
}

fn scrub(target_bytes: usize) -> String {
    repeat_to(
        target_bytes,
        &format!("{}{}", SCRUB_SENTENCE.repeat(4), "\n"),
    )
}

fn html_document(target_bytes: usize) -> String {
    repeat_to(target_bytes, HTML_DOCUMENT_UNIT)
}

fn html_drop_document(target_bytes: usize) -> String {
    repeat_to(target_bytes, HTML_DROP_DOCUMENT_UNIT)
}

// Degenerate shapes for the filtered word cells, sized like the prose
// corpora: each defeats a different assumption a selection pass could
// quietly make, and every one is pure ASCII, so the cells exercise the
// ASCII fast paths of both spellings (the decomposed corpus above covers
// the general walk).

/// Nothing but one whitespace run: the filtered modes must scan all of it,
/// keep nothing, and never reserve proportional bounds for it.
fn all_spaces(target_bytes: usize) -> String {
    " ".repeat(target_bytes)
}

/// Punctuation soup: the All partition breaks it into a segment per mark,
/// every one of which NonWhitespace keeps and Alphanumeric drops.
fn all_punctuation(target_bytes: usize) -> String {
    repeat_to(target_bytes, ".,;:!?")
}

/// One whole-corpus word: a single UAX #29 segment every filter keeps, so
/// the cells measure the scan, not the selection.
fn one_long_token(target_bytes: usize) -> String {
    repeat_to(target_bytes, "quarterly")
}

/// One word at the very end of a wall of whitespace: the sparse shape the
/// filtered modes' unallocated start exists for.
fn one_word_at_end(target_bytes: usize) -> String {
    let mut text = " ".repeat(target_bytes.saturating_sub(4));
    text.push_str("word");
    text
}

fn bench_html(c: &mut Criterion) {
    let mut group = c.benchmark_group("html_unescape");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024, 100 * 1024 * 1024] {
        let corpus = entities(target_bytes);
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("entities", format!("{}B", corpus.len())),
            &corpus,
            |b, text| {
                b.iter(|| {
                    html_impl::unescape_checked(black_box(text), black_box(Some(4300)))
                        .expect("bench corpus carries no over-limit refs")
                })
            },
        );
    }
    // The no-'&' fast path: a borrowed return, the scan-for-'&' cost alone.
    let corpus = prose(12 * 1024 * 1024);
    group.throughput(Throughput::Bytes(corpus.len() as u64));
    group.bench_with_input(
        BenchmarkId::new("no-amp", format!("{}B", corpus.len())),
        &corpus,
        |b, text| {
            b.iter(|| {
                html_impl::unescape_checked(black_box(text), black_box(Some(4300)))
                    .expect("no-'&' corpus carries no refs at all")
            })
        },
    );
    group.finish();

    // The full plain-text pipeline over a marked-up document (tag deletion,
    // entity decode, and output reallocation) plus a 12 MiB drop-heavy
    // document exercising the default drop scanners.
    let mut group = c.benchmark_group("strip_html_tags");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024] {
        let corpus = html_document(target_bytes);
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("document", format!("{}B", corpus.len())),
            &corpus,
            |b, text| b.iter(|| html_impl::strip_html_tags(black_box(text))),
        );
    }
    let drop_corpus = html_drop_document(12 * 1024 * 1024);
    group.throughput(Throughput::Bytes(drop_corpus.len() as u64));
    group.bench_with_input(
        BenchmarkId::new("drop-heavy", format!("{}B", drop_corpus.len())),
        &drop_corpus,
        |b, text| b.iter(|| html_impl::strip_html_tags(black_box(text))),
    );
    group.finish();
}

fn bench_forms(c: &mut Criterion) {
    for (kind, corpus) in [
        ("prose", prose(12 * 1024 * 1024)),
        ("decomposed", decomposed(12 * 1024 * 1024)),
        ("compat", compat(12 * 1024 * 1024)),
    ] {
        let mut group = c.benchmark_group(kind.to_string());
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        let label = format!("{}B", corpus.len());
        group.bench_with_input(BenchmarkId::new("nfc", &label), &corpus, |b, text| {
            b.iter(|| forms_impl::nfc(black_box(text)))
        });
        group.bench_with_input(BenchmarkId::new("nfkd", &label), &corpus, |b, text| {
            b.iter(|| forms_impl::nfkd(black_box(text)))
        });
        group.finish();
    }
}

fn bench_segmentation(c: &mut Criterion) {
    // Three corpora across the three cores. prose and crlf are pure ASCII, so
    // `grapheme_bounds` runs its GB3 fast path on both (crlf being the corpus
    // whose `\r\n` pairs join into one cluster), while decomposed's combining
    // marks take the general walk and its `chars().count()` path.
    for (kind, corpus) in [
        ("prose", prose(12 * 1024 * 1024)),
        ("decomposed", decomposed(12 * 1024 * 1024)),
        ("crlf", crlf(12 * 1024 * 1024)),
    ] {
        let mut group = c.benchmark_group(kind.to_string());
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        let label = format!("{}B", corpus.len());
        group.bench_with_input(
            BenchmarkId::new("grapheme_count", &label),
            &corpus,
            |b, text| b.iter(|| segmentation_impl::grapheme_count(black_box(text))),
        );
        group.bench_with_input(
            BenchmarkId::new("grapheme_bounds", &label),
            &corpus,
            |b, text| b.iter(|| segmentation_impl::grapheme_bounds(black_box(text))),
        );
        group.bench_with_input(
            BenchmarkId::new("word_bounds", &label),
            &corpus,
            |b, text| b.iter(|| segmentation_impl::word_bounds(black_box(text))),
        );
        bench_filtered_words(&mut group, &corpus, &label);
        group.finish();
    }
    // The degenerate shapes run the filtered cells only: the question they
    // exist to answer is how the filtered selections behave on them, and
    // their All partitions are either trivial (a single segment for
    // all_spaces and one_long_token, a whitespace run plus one word for
    // one_word_at_end) or a denser spelling of the mixed partition the
    // prose word_bounds cell already measures.
    for (kind, corpus) in [
        ("all_spaces", all_spaces(12 * 1024 * 1024)),
        ("all_punctuation", all_punctuation(12 * 1024 * 1024)),
        ("one_long_token", one_long_token(12 * 1024 * 1024)),
        ("one_word_at_end", one_word_at_end(12 * 1024 * 1024)),
    ] {
        let mut group = c.benchmark_group(kind.to_string());
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        bench_filtered_words(&mut group, &corpus, &format!("{}B", corpus.len()));
        group.finish();
    }
}

/// The filtered word cells: `word_bounds_filtered` and `word_count_filtered`
/// under the two modes that add real selection work. The All arm needs no
/// cell of its own where a `word_bounds` cell runs (the two calls are the
/// same function); the degenerate shapes run only these, so both new
/// spellings are measured across all seven corpora.
fn bench_filtered_words<M: criterion::measurement::Measurement>(
    group: &mut BenchmarkGroup<'_, M>,
    corpus: &str,
    label: &str,
) {
    for filter in [WordFilter::NonWhitespace, WordFilter::Alphanumeric] {
        let id = format!("{}-{label}", filter.as_str());
        group.bench_with_input(
            BenchmarkId::new("word_bounds_filtered", &id),
            corpus,
            |b, text| {
                b.iter(|| {
                    segmentation_impl::word_bounds_filtered(black_box(text), black_box(filter))
                })
            },
        );
        group.bench_with_input(
            BenchmarkId::new("word_count_filtered", &id),
            corpus,
            |b, text| {
                b.iter(|| {
                    segmentation_impl::word_count_filtered(black_box(text), black_box(filter))
                })
            },
        );
    }
}

fn bench_sentence_bounds(c: &mut Criterion) {
    let mut group = c.benchmark_group("sentence_bounds");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024, 100 * 1024 * 1024] {
        let corpus = prose(target_bytes);
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        // The word_bounds cells' list shape on the sentence class: the
        // split_sentence_bound_indices pass plus the bounds-vector fill, one
        // whole-core call per iteration — default sampling (this file's
        // convention; the 100 MiB leg is the same linear pass, just longer).
        group.bench_with_input(
            BenchmarkId::new("prose", format!("{}B", corpus.len())),
            &corpus,
            |b, text| b.iter(|| segmentation_impl::sentence_bounds(black_box(text))),
        );
    }
    group.finish();
}

fn bench_b64_decode(c: &mut Criterion) {
    let mut group = c.benchmark_group("b64_decode");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024, 100 * 1024 * 1024] {
        // The decode corpus is the prose corpus rendered through the same
        // STANDARD engine `b64_impl::encode` uses — matching
        // `reference.corpus_b64` on the Python side.
        let corpus = prose(target_bytes);
        let b64 = base64::engine::general_purpose::STANDARD.encode(corpus.as_bytes());
        group.throughput(Throughput::Bytes(b64.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("prose-b64", format!("{}B", b64.len())),
            &b64,
            |b, text| b.iter(|| b64_impl::decode(black_box(text), true)),
        );
    }
    group.finish();
}

fn bench_quote(c: &mut Criterion) {
    let mut group = c.benchmark_group("quote");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024, 100 * 1024 * 1024] {
        let corpus = prose(target_bytes);
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        // The owned-branch encode: the corpus's spaces and newlines are
        // exactly the bytes that become %XX under safe="/" — every unit
        // pays the table walk plus the hex emit.
        group.bench_with_input(
            BenchmarkId::new("prose", format!("{}B", corpus.len())),
            &corpus,
            |b, text| b.iter(|| url_impl::quote(black_box(text), black_box("/"))),
        );
    }
    group.finish();
}

fn bench_unquote(c: &mut Criterion) {
    let mut group = c.benchmark_group("unquote");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024, 100 * 1024 * 1024] {
        let corpus = prose(target_bytes);
        // The percent-encoded variant of the same corpus, built once per
        // setup the way the b64 corpus is: the quote output itself, so
        // every escape the decode pass resolves is a real one (and the
        // pair round-trips by construction).
        let encoded = url_impl::quote(&corpus, "/").into_owned();
        group.throughput(Throughput::Bytes(encoded.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("prose-pct", format!("{}B", encoded.len())),
            &encoded,
            |b, text| b.iter(|| url_impl::unquote(black_box(text))),
        );
    }
    group.finish();
}

fn bench_scrub_log_text(c: &mut Criterion) {
    let mut group = c.benchmark_group("scrub_log_text");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024, 100 * 1024 * 1024] {
        let corpus = scrub(target_bytes);
        group.throughput(Throughput::Bytes(corpus.len() as u64));
        // The public one-call path (the only spelling the Python-side
        // cells measure): the canonical rule chain run to its bounded fixed
        // point. This corpus fires DETAIL/userinfo/conninfo in round one and
        // arms no later anchor, so it measures the two-round firing shape
        // (the value-changing round plus the confirming round where the
        // spliced `***` values re-match themselves); the convergence-corner
        // leg below measures the deepest documented interaction.
        // The DETAIL deletions leave the output ~87% of the input, a linear
        // scan+splice at every leg, so this file's default sampling
        // convention holds.
        group.bench_with_input(
            BenchmarkId::new("exceptions", format!("{}B", corpus.len())),
            &corpus,
            |b, text| {
                b.iter(|| scrub_impl::scrub_log_text(black_box(text), black_box(RuleSet::ALL)))
            },
        );
    }
    // A query-dense corpus the extended names actually fire on: one DSN
    // unit carrying sig/api_key/sas_token params, so the leg measures
    // the wider table's real masked-output work, not just its misses.
    let dense =
        "GET https://h/p?sv=2020&sig=abc123&api_key=kk&sas_token=t&key=k&x=1\n".repeat(1024);
    group.throughput(Throughput::Bytes(dense.len() as u64));
    group.bench_with_input(
        BenchmarkId::new("query-dense-extended", format!("{}B", dense.len())),
        &dense,
        |b, text| b.iter(|| scrub_impl::scrub_log_text(black_box(text), black_box(RuleSet::ALL))),
    );
    // The adversarial convergence corner: the quoted conninfo alternative
    // masks the quoted span and leaves its tail, the next round's unquoted
    // alternative consumes the tail, and only then does the userinfo rule
    // fire — three value-changing rounds plus the confirming round, so this
    // leg pays four whole chains per unit where the corpus above pays two.
    // The dedicated leg exists so a round-count regression shows up as a
    // wall movement here rather than as a hidden multiplier everywhere.
    let adversarial = "x://u:p&pwd='a'/b&x@h\n".repeat(1024);
    group.throughput(Throughput::Bytes(adversarial.len() as u64));
    group.bench_with_input(
        BenchmarkId::new("convergence-corner", format!("{}B", adversarial.len())),
        &adversarial,
        |b, text| b.iter(|| scrub_impl::scrub_log_text(black_box(text), black_box(RuleSet::ALL))),
    );
    group.finish();
}

fn bench_tors_text(c: &mut Criterion) {
    bench_html(c);
    bench_forms(c);
    bench_segmentation(c);
    bench_sentence_bounds(c);
    bench_b64_decode(c);
    bench_quote(c);
    bench_unquote(c);
    bench_scrub_log_text(c);
}

criterion_group!(benches, bench_tors_text);
criterion_main!(benches);

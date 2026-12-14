//! Criterion benches for the evasion-folding surface
//! (`fold_impl::strip_invisible`, `fold_impl::has_visible_ink`, and
//! `fold_impl::fold_with_offsets`), the GIL-free replacement for a consumer's
//! character-folding fallback.
//!
//! Three shapes, because the fold's cost has three sources:
//!
//! * plain prose (the shared deterministic corpus): every scalar is printable
//!   and ASCII, so every mode takes the identity fast path (a borrow, no
//!   allocation, no offset vector), the NFKC modes included. The identity
//!   lane is the shape a document-scale caller hits most, so it is benched,
//!   not assumed.
//! * the invisible-spliced corpus: alternating zero-width spaces and soft
//!   hyphens after the words, so the output is a fresh string and the offset
//!   vector is allocated and filled — the fold's real output path.
//! * the NFKC-non-ASCII corpus: fullwidth letters, which expand/rewrite per
//!   scalar and are the input class the NFKC modes exist for, on
//!   `nfkc_invisible` and on `nfkc_renderless` — the dearest of the three
//!   NFKC lanes, which all share the `fold_pipeline` walker (a 736-range
//!   printability lookup per scalar against `nfkc_default_ignorable`'s
//!   17-range one), so its cell bounds the lane this file does not bench
//!   separately.
//!
//! `max_chars` is deliberately not benched as a separate cell: it is a
//! comparison against a running count, on the same walk.
//!
//! Run locally with `cargo bench --no-default-features --features full --bench
//! fold` (`--no-default-features` because `extension-module` does not link
//! libpython, which a bench binary needs; `--features full` because every
//! bench target declares it). CI only compiles this target (`cargo bench
//! --no-run`, equally with both flags).
//!
//! The nfkc group runs criterion's minimum sample size so the fullwidth
//! per-scalar rewrite and the 12 MiB identity lane do not pay for a default
//! 100-sample run; the fullwidth rewrite cell carries the regression signal.

#[expect(dead_code)] // `decomposed`/`crlf` have no folding cell (normalize.rs
// benches them), so within THIS bench's compilation the shared module's
// builders are dead — allowed here only; the expectation is self-retiring.
// Same pattern as benches/redaction.rs and benches/search.rs.
mod common;

use common::prose;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tors::fold_impl::{self, Mode, StripMode};

/// Prose with an alternating zero-width space / soft hyphen spliced after
/// every word: the text a paste-defeated detector actually receives, and the
/// shape that forces the fold's output path (a fresh string plus the
/// per-character offset vector) on every mode.
fn spliced(target_bytes: usize) -> String {
    let mut out = String::with_capacity(target_bytes + target_bytes / 8);
    for (index, word) in prose(target_bytes).split_inclusive(' ').enumerate() {
        out.push_str(word);
        match index % 2 {
            0 => out.push('\u{200b}'),
            _ => out.push('\u{00ad}'),
        }
    }
    out
}

/// Prose with its ASCII alphanumerics transposed into fullwidth Latin: the
/// per-scalar NFKC rewrite class (spaces and punctuation stay unchanged).
fn fullwidth(target_bytes: usize) -> String {
    let mut out = String::with_capacity(target_bytes);
    for c in prose(target_bytes / 3).chars() {
        if c.is_ascii_alphanumeric() {
            // ASCII letters/digits sit at 0x30-0x7A; their fullwidth forms are
            // exactly 0xFEE0 above them.
            match char::from_u32(c as u32 + 0xFEE0) {
                Some(wide) => out.push(wide),
                None => out.push(c),
            }
        } else {
            out.push(c);
        }
        if out.len() >= target_bytes {
            break;
        }
    }
    out
}

fn bench_strip_invisible(c: &mut Criterion) {
    let mut group = c.benchmark_group("strip_invisible");
    for mode in [
        StripMode::Renderless,
        StripMode::DefaultIgnorable,
        StripMode::Minimal,
    ] {
        let text = spliced(1024 * 1024);
        group.throughput(Throughput::Bytes(text.len() as u64));
        group.bench_with_input(
            BenchmarkId::new(format!("{mode:?}"), format!("{}B", text.len())),
            &text,
            |bench, text| bench.iter(|| fold_impl::strip_invisible(black_box(text), mode)),
        );
    }
    // The identity lane: nothing to strip, so the return is a borrow.
    let text = prose(1024 * 1024);
    group.throughput(Throughput::Bytes(text.len() as u64));
    group.bench_with_input(
        BenchmarkId::new("Renderless", format!("identity_{}B", text.len())),
        &text,
        |bench, text| {
            bench.iter(|| fold_impl::strip_invisible(black_box(text), StripMode::Renderless))
        },
    );
    group.finish();
}

fn bench_has_visible_ink(c: &mut Criterion) {
    let mut group = c.benchmark_group("has_visible_ink");
    // The two answers have very different costs: True exits on the first
    // visible scalar, False walks the whole text.
    let visible = prose(1024 * 1024);
    let blank = "\u{3164}\u{2800}\u{200b}\u{034f}\u{00a0} ".repeat(1024 * 64);
    for (label, text) in [("visible", &visible), ("blank", &blank)] {
        group.throughput(Throughput::Bytes(text.len() as u64));
        group.bench_with_input(
            BenchmarkId::new(label, format!("{}B", text.len())),
            text,
            |bench, text| bench.iter(|| fold_impl::has_visible_ink(black_box(text))),
        );
    }
    group.finish();
}

fn bench_fold_with_offsets(c: &mut Criterion) {
    let prose_1k = prose(1024);
    let prose_1m = prose(1024 * 1024);
    let prose_12m = prose(12 * 1024 * 1024);
    let spliced_1m = spliced(1024 * 1024);
    let fullwidth_1m = fullwidth(1024 * 1024);

    // The table modes: identity on prose, the output path on spliced text.
    let mut group = c.benchmark_group("fold_with_offsets_table");
    for (label, text) in [
        ("prose_identity", &prose_1m),
        ("spliced_renderless", &spliced_1m),
        ("spliced_ascii_printable", &spliced_1m),
    ] {
        group.throughput(Throughput::Bytes(text.len() as u64));
        let mode = match label {
            "spliced_ascii_printable" => Mode::AsciiPrintable,
            _ => Mode::Strip(StripMode::Renderless),
        };
        group.bench_with_input(
            BenchmarkId::new(label, format!("{}B", text.len())),
            text,
            |bench, text| {
                bench.iter(|| {
                    fold_impl::fold_with_offsets(black_box(text), mode, false, None, true)
                        .expect("no cap")
                })
            },
        );
    }
    group.finish();

    // NFKC's two cost classes: the zero-allocation identity fast path on ASCII
    // prose, and the per-scalar walk over the fullwidth rewrite class.
    // `nfkc_renderless` adds the renderless table checks to that same walk, so
    // it is benched on the fullwidth corpus too.
    let mut group = c.benchmark_group("fold_with_offsets_nfkc");
    group.sample_size(10);
    for (label, text, mode) in [
        ("prose_1KiB", &prose_1k, Mode::NfkcInvisible),
        ("prose_1MiB", &prose_1m, Mode::NfkcInvisible),
        ("prose_12MiB", &prose_12m, Mode::NfkcInvisible),
        ("fullwidth_1MiB", &fullwidth_1m, Mode::NfkcInvisible),
        (
            "fullwidth_1MiB_renderless",
            &fullwidth_1m,
            Mode::NfkcRenderless,
        ),
    ] {
        group.throughput(Throughput::Bytes(text.len() as u64));
        group.bench_with_input(
            BenchmarkId::new(label, format!("{}B", text.len())),
            text,
            |bench, text| {
                bench.iter(|| {
                    fold_impl::fold_with_offsets(black_box(text), mode, true, None, true)
                        .expect("no cap")
                })
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_strip_invisible,
    bench_has_visible_ink,
    bench_fold_with_offsets
);
criterion_main!(benches);

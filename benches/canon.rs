//! Criterion benches for `tors.content_hash`'s detached half: the
//! canonical-form emitter plus SHA-256 over an owned `Canon` tree (the
//! `pyo3` walk that builds the tree is GIL-held interpreter work, measured
//! Python-side by `tests/test_gil_release.py` and
//! `tests/test_performance.py` -- the same split every bench in this
//! directory makes: the pure-Rust core here, the binding-layer costs in
//! the Python suites).
//!
//! Two corpus shapes over an object-size ladder (sizes count the
//! CANONICAL form's bytes, the same sizing `reference.content_object`
//! uses; the trees MIRROR that corpus's shape -- same fields, notes
//! carrying the shared prose sentence twice -- without a byte-parity
//! pin, which the bench-corpus-parity mechanism reserves for the str
//! corpora):
//!
//! - `records`: the str-heavy JSON shape the Python-side cells measure,
//!   where the escape table is an idle branch (prose is printable ASCII)
//!   and the work is raw-run copying plus SHA-256.
//! - `escape_heavy`: the same records shape with the note replaced by a
//!   cycling run of EVERY valid Unicode codepoint (controls, DEL, `"` and
//!   `\`, BMP non-ASCII, astral), so the escape table -- the five short
//!   escapes, `\u00XX`, `\uXXXX`, and the surrogate pairs -- is the whole
//!   workload: the adversarial side of the emitter's cost, the shape the
//!   fuzz target attacks.
//!
//! The `jcs` group measures the same two corpora through the RFC 8785
//! emitter (`tors::jcs_impl`), cell for cell: `canonical_string` for the
//! string sink and `digest_hex` for the streaming SHA-256 sink, which never
//! materializes a canonical buffer. The tree is the same records shape typed
//! the way JCS needs it -- the score is a real `f64` instead of Python's repr
//! spelling -- so the two canonical emitters are directly comparable rather
//! than merely both measured.
//!
//! Run locally with `cargo bench --no-default-features --features full --bench canon`.
//! CI only compiles it (`cargo bench --no-run`, equally with
//! `--no-default-features --features full`).

#[expect(dead_code)] // `decomposed` and `crlf` have no canon-bench cell
// (normalize.rs/bytes.rs/text.rs bench them), so within THIS bench's
// compilation the shared module's builders are dead — allowed here only;
// the expectation is deliberate and self-retiring. Same pattern as
// benches/integrity.rs and benches/search.rs.
mod common;

use common::PROSE_SENTENCE;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tors::canon_impl::{self, Canon};
use tors::jcs_impl::{self as jcs, JcsValue};

/// One records-corpus record, mirroring `reference._content_record`'s
/// field set (sorted keys, the shape a serialized API row has). The score
/// spelling mimics Python's repr for the k/8 values (Rust's `Display`
/// prints `1.0` as `1`); the bench corpus mirrors the shape, it is not
/// byte-parity-pinned with the Python corpus.
fn record(i: usize, note: &str) -> Canon {
    let score = (i % 40) as f64 * 0.125;
    let mut score_spelling = format!("{score}");
    if !score_spelling.contains('.') {
        score_spelling.push_str(".0");
    }
    let tags = if i.is_multiple_of(2) {
        vec![Canon::Str("alpha".into()), Canon::Str("beta".into())]
    } else {
        vec![]
    };
    Canon::Map(vec![
        ("active".into(), Canon::Bool(i.is_multiple_of(3))),
        ("id".into(), Canon::Int(i as i64)),
        ("name".into(), Canon::Str(format!("record-{i:06}"))),
        ("note".into(), Canon::Str(note.to_string())),
        ("score".into(), Canon::Float(score_spelling)),
        ("tags".into(), Canon::Seq(tags)),
    ])
}

/// The canonical-form byte length of `tree` for `Throughput::Bytes`: the
/// emitter's byte collector is crate-internal, so the bench sizes its
/// corpora over the public `Canon` tree with its own length walk.
fn canonical_len(tree: &Canon) -> usize {
    fn escaped_len(ch: char) -> usize {
        let code = ch as u32;
        if (0x20..=0x7E).contains(&code) && code != 0x22 && code != 0x5C {
            1
        } else if ch == '"' || ch == '\\' || matches!(ch, '\u{08}' | '\t' | '\n' | '\u{0C}' | '\r')
        {
            2
        } else if code < 0x10000 {
            6
        } else {
            12
        }
    }

    fn string_len(text: &str) -> usize {
        2 + text.chars().map(escaped_len).sum::<usize>()
    }

    fn decimal_len(value: i64) -> usize {
        let mut magnitude = value.unsigned_abs();
        let mut digits = 1;
        while magnitude >= 10 {
            magnitude /= 10;
            digits += 1;
        }
        digits + usize::from(value < 0)
    }

    match tree {
        Canon::Null => 4,
        Canon::Bool(true) => 4,
        Canon::Bool(false) => 5,
        Canon::Int(value) => decimal_len(*value),
        Canon::BigInt(spelling) | Canon::Float(spelling) => spelling.len(),
        Canon::Str(text) => string_len(text),
        Canon::Seq(items) => {
            2 + items.iter().map(canonical_len).sum::<usize>() + items.len().saturating_sub(1)
        }
        Canon::Map(pairs) => {
            2 + pairs
                .iter()
                .map(|(key, value)| string_len(key) + 1 + canonical_len(value))
                .sum::<usize>()
                + pairs.len().saturating_sub(1)
        }
    }
}

/// The records document at `target_bytes` of canonical form: whole-record
/// quantization, the same idiom `reference.content_object` uses.
fn records_tree(target_bytes: usize, note: &str) -> Canon {
    let unit = canonical_len(&record(0, note)) + 1;
    let n = (target_bytes / unit).max(1);
    Canon::Map(vec![
        ("count".into(), Canon::Int(n as i64)),
        (
            "records".into(),
            Canon::Seq((0..n).map(|i| record(i, note)).collect()),
        ),
        ("schema".into(), Canon::Int(2)),
    ])
}

/// A note-length run cycling every valid Unicode codepoint (surrogates
/// are not valid scalar values and are skipped by `char::from_u32`):
/// controls and DEL, `"` and `\`, BMP non-ASCII, and astral codepoints,
/// so every branch of the escape table fires per note.
fn codepoint_note(target_len: usize) -> String {
    let mut out = String::with_capacity(target_len + 4);
    for cp in (0u32..0x110000).cycle().filter_map(char::from_u32) {
        if out.len() >= target_len {
            break;
        }
        out.push(cp);
    }
    out
}

fn bench_content_hash(c: &mut Criterion) {
    let mut group = c.benchmark_group("content_hash");
    let note = format!("{PROSE_SENTENCE}{PROSE_SENTENCE}");
    for target_bytes in [1024, 1024 * 1024, 12 * 1024 * 1024] {
        let tree = records_tree(target_bytes, &note);
        let canonical_len = canonical_len(&tree);
        group.throughput(Throughput::Bytes(canonical_len as u64));
        group.bench_with_input(
            BenchmarkId::new("records", format!("{canonical_len}B")),
            &tree,
            |bench, tree| bench.iter(|| canon_impl::digest_hex(black_box(tree))),
        );
    }
    let hot_note = codepoint_note(PROSE_SENTENCE.len() * 2);
    for target_bytes in [1024 * 1024, 12 * 1024 * 1024] {
        let tree = records_tree(target_bytes, &hot_note);
        let canonical_len = canonical_len(&tree);
        group.throughput(Throughput::Bytes(canonical_len as u64));
        group.bench_with_input(
            BenchmarkId::new("escape_heavy", format!("{canonical_len}B")),
            &tree,
            |bench, tree| bench.iter(|| canon_impl::digest_hex(black_box(tree))),
        );
    }
    group.finish();
}

/// One records-corpus record as a JCS tree: the same fields and values as
/// `record`, typed the way RFC 8785 needs them (the score is the `f64` itself
/// rather than Python's repr spelling), which is the only difference between
/// the two emitters' workloads.
fn jcs_record(i: usize, note: &str) -> JcsValue {
    let tags = if i.is_multiple_of(2) {
        vec![JcsValue::Str("alpha".into()), JcsValue::Str("beta".into())]
    } else {
        vec![]
    };
    JcsValue::Object(vec![
        ("active".into(), JcsValue::Bool(i.is_multiple_of(3))),
        ("id".into(), JcsValue::Int(i as i64)),
        ("name".into(), JcsValue::Str(format!("record-{i:06}"))),
        ("note".into(), JcsValue::Str(note.to_string())),
        ("score".into(), JcsValue::Float((i % 40) as f64 * 0.125)),
        ("tags".into(), JcsValue::Array(tags)),
    ])
}

/// The records document at `target_bytes` of JCS canonical form, quantized the
/// same way `records_tree` is.
fn jcs_records_tree(target_bytes: usize, note: &str) -> JcsValue {
    let unit = jcs::canonical_bytes(&jcs_record(0, note))
        .expect("the bench corpus record has a canonical form")
        .len()
        + 1;
    let n = (target_bytes / unit).max(1);
    JcsValue::Object(vec![
        ("count".into(), JcsValue::Int(n as i64)),
        (
            "records".into(),
            JcsValue::Array((0..n).map(|i| jcs_record(i, note)).collect()),
        ),
        ("schema".into(), JcsValue::Int(2)),
    ])
}

fn bench_jcs(c: &mut Criterion) {
    let note = format!("{PROSE_SENTENCE}{PROSE_SENTENCE}");
    let hot_note = codepoint_note(PROSE_SENTENCE.len() * 2);
    let mut group = c.benchmark_group("jcs");
    for (corpus, note, sizes) in [
        ("records", &note, &[1024, 1024 * 1024, 12 * 1024 * 1024][..]),
        (
            "escape_heavy",
            &hot_note,
            &[1024 * 1024, 12 * 1024 * 1024][..],
        ),
    ] {
        for &target_bytes in sizes {
            let tree = jcs_records_tree(target_bytes, note);
            let canonical_len = jcs::canonical_bytes(&tree)
                .expect("the bench corpus has a canonical form")
                .len();
            group.throughput(Throughput::Bytes(canonical_len as u64));
            let size = format!("{canonical_len}B");
            group.bench_with_input(
                BenchmarkId::new(format!("canonical_string/{corpus}"), &size),
                &tree,
                |bench, tree| bench.iter(|| jcs::canonical_string(black_box(tree))),
            );
            group.bench_with_input(
                BenchmarkId::new(format!("digest_hex/{corpus}"), &size),
                &tree,
                |bench, tree| bench.iter(|| jcs::digest_hex(black_box(tree))),
            );
        }
    }
    group.finish();
}

criterion_group!(benches, bench_content_hash, bench_jcs);
criterion_main!(benches);

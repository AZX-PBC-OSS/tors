//! `tors::jcs_impl` under adversarial value trees: crash-freedom, agreement
//! across the three sinks, and the two properties that make a canonical form
//! canonical -- the emitted bytes parse as JSON for a real implementation, and
//! canonicalizing what that implementation reads back is byte-identical.
//!
//! Two producers feed one invariant check, because neither reaches every shape
//! the RFC 8785 rules govern:
//!
//! - **JSON text lane:** input that parses as a JSON document becomes a tree
//!   through `serde_json`, so the round-trip below is answered by a real JSON
//!   implementation instead of by the emitter's own opinion of itself. Every
//!   curated seed under `fuzz/seeds/jcs/` is an ordinary JSON document for
//!   this lane: the RFC 8785 Appendix B numbers, the UTF-16 key-order traps,
//!   the escape table, and nested containers stay readable as the vectors they
//!   are, and stay meaningful if this harness changes. They are compiled in and
//!   replayed once at startup, so the vectors run even when no seed directory
//!   is passed and a seed that stops being JSON text fails loudly.
//! - **Byte-tagged lane:** the shapes JSON text cannot spell. `serde_json`
//!   refuses a literal that overflows to infinity rather than yielding one, so
//!   `NaN`, the infinities, and arbitrary `f64` bit patterns only arrive here;
//!   arbitrary `i64` patterns reach both sides of the safe integer range;
//!   object keys are drawn from a small pool so duplicate keys arrive within a
//!   handful of inputs (a `serde_json::Value` object has already collapsed
//!   them); and raw byte runs plus arbitrary codepoints drive the escape
//!   table.
//!
//! Both lanes always run, so no input is spent on a lane choice.
//!
//! Every tree is checked for: `canonical_string` and `canonical_bytes`
//! agreeing byte for byte; `digest_hex` equal to SHA-256 over those bytes and
//! repeatable; the canonical bytes parsing as JSON; re-canonicalizing the
//! parsed value reproducing those bytes; and, when a tree is refused, all
//! three entry points refusing with the same `JcsError` variant.

#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tors::jcs_impl::{self, JCS_MAX_SAFE_INT, JCS_MIN_SAFE_INT, JcsValue};

/// Object keys drawn from a small pool, so duplicate keys -- the shape the
/// JSON lane cannot express once `serde_json` has collapsed them -- arrive
/// within a handful of fuzzer inputs instead of waiting for a random string
/// collision. The pool spans the UTF-16 ordering traps: `\r` and a plain
/// ASCII key first, then `U+0080`, the supplementary `U+1F600`, and the two
/// high-BMP keys the supplementary character must sort before.
const KEY_POOL: [&str; 7] = ["", "a", "\r", "\u{80}", "\u{1f600}", "\u{e000}", "\u{fb33}"];

/// The deepest tree the tagged lane builds. The JSON lane inherits
/// `serde_json`'s own 128-level parse cap instead, which is also what makes an
/// emitted canonical form parse back: both stay inside the limit. Depth is not
/// this emitter's risk (the crate-side tests drive 100k levels through the
/// iterative emit and `Drop`); the fuzzer's job is shape.
const MAX_DEPTH: usize = 64;

/// One byte of the fuzz input, zero past its end: the tagged builder stays
/// total over any byte string, including the one- and two-byte inputs
/// libFuzzer starts from.
fn next(data: &[u8], cursor: &mut usize) -> u8 {
    let byte = data.get(*cursor).copied().unwrap_or(0);
    *cursor += 1;
    byte
}

/// Up to `len` bytes from the cursor, clamped to the input's end.
fn next_slice<'a>(data: &'a [u8], cursor: &mut usize, len: usize) -> &'a [u8] {
    let start = (*cursor).min(data.len());
    let end = (start + len).min(data.len());
    *cursor = end;
    &data[start..end]
}

/// Eight raw bytes as an `i64`: every bit pattern, so both sides of the
/// I-JSON safe range (and `i64::MIN`/`MAX`) are reachable.
fn next_integer(data: &[u8], cursor: &mut usize) -> i64 {
    let mut raw = [0u8; 8];
    for slot in &mut raw {
        *slot = next(data, cursor);
    }
    i64::from_le_bytes(raw)
}

/// Eight raw bytes as an `f64`: every bit pattern, `NaN`, both infinities,
/// subnormals, and `-0.0` included.
fn next_float(data: &[u8], cursor: &mut usize) -> f64 {
    let mut raw = [0u8; 8];
    for slot in &mut raw {
        *slot = next(data, cursor);
    }
    f64::from_le_bytes(raw)
}

/// A string from a raw byte run, through the lossy conversion: every byte-level
/// edge of the escape table (controls, DEL, quotes, backslash runs, invalid
/// sequences rendered `U+FFFD`) stays reachable while the result is valid
/// UTF-8, as a Rust `&str` is by construction.
fn raw_string(data: &[u8], cursor: &mut usize) -> String {
    let len = usize::from(next(data, cursor)) % 97;
    String::from_utf8_lossy(next_slice(data, cursor, len)).into_owned()
}

/// A string from raw little-endian `u32`s filtered to valid scalar values:
/// controls, DEL, `"`, `\`, BMP non-ASCII, astral codepoints, and `U+10FFFF`.
fn codepoint_string(data: &[u8], cursor: &mut usize) -> String {
    let len = usize::from(next(data, cursor)) % 33;
    let mut out = String::new();
    for chunk in next_slice(data, cursor, len * 4).chunks(4) {
        let mut raw = [0u8; 4];
        raw[..chunk.len()].copy_from_slice(chunk);
        if let Some(ch) = char::from_u32(u32::from_le_bytes(raw)) {
            out.push(ch);
        }
    }
    out
}

/// The byte-tagged tree: one tag byte per node, drawing its payload from the
/// cursor. Tag 8 is the integral-float edge: an `i64` bit pattern rounded to
/// `f64`, which is how a canonical form spells a double above the safe integer
/// range as a digit run.
fn build(data: &[u8], cursor: &mut usize, depth: usize) -> JcsValue {
    if depth >= MAX_DEPTH {
        return JcsValue::Null;
    }
    match next(data, cursor) % 12 {
        0 => JcsValue::Null,
        1 => JcsValue::Bool(true),
        2 => JcsValue::Bool(false),
        3 => JcsValue::Int(i64::from(next(data, cursor)) - 128),
        4 => JcsValue::Int(next_integer(data, cursor)),
        5 => JcsValue::Float(next_float(data, cursor)),
        6 => JcsValue::Str(raw_string(data, cursor)),
        7 => JcsValue::Str(codepoint_string(data, cursor)),
        8 => JcsValue::Float(next_integer(data, cursor) as f64),
        9 | 10 => {
            let len = usize::from(next(data, cursor)) % 9;
            JcsValue::Array((0..len).map(|_| build(data, cursor, depth + 1)).collect())
        }
        _ => {
            let len = usize::from(next(data, cursor)) % 9;
            JcsValue::Object(
                (0..len)
                    .map(|_| {
                        let key = match next(data, cursor) % 3 {
                            0 => {
                                let index = usize::from(next(data, cursor)) % KEY_POOL.len();
                                KEY_POOL[index].to_owned()
                            }
                            1 => raw_string(data, cursor),
                            _ => codepoint_string(data, cursor),
                        };
                        (key, build(data, cursor, depth + 1))
                    })
                    .collect(),
            )
        }
    }
}

/// Materializes a parsed JSON document as the JCS tree a canonical-form
/// consumer would build from it. JSON text carries no integer/float
/// distinction, so an integral number inside the I-JSON safe range becomes
/// `Int` (its spelling is identical either way) and everything else becomes
/// `Float`, which is what an I-JSON consumer's `f64` parse of a wider integer
/// yields anyway. The rule is by magnitude, not by spelling: a canonical form
/// legitimately spells `Float(9_007_199_254_740_992.0)` as a digit run.
fn jcs_value_from_json(value: &Value) -> JcsValue {
    match value {
        Value::Null => JcsValue::Null,
        Value::Bool(flag) => JcsValue::Bool(*flag),
        Value::Number(number) => match number.as_i64() {
            Some(integer) if (JCS_MIN_SAFE_INT..=JCS_MAX_SAFE_INT).contains(&integer) => {
                JcsValue::Int(integer)
            }
            _ => JcsValue::Float(
                number
                    .as_f64()
                    .expect("every serde_json number has an f64 value"),
            ),
        },
        Value::String(text) => JcsValue::Str(text.clone()),
        Value::Array(items) => JcsValue::Array(items.iter().map(jcs_value_from_json).collect()),
        Value::Object(entries) => JcsValue::Object(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), jcs_value_from_json(value)))
                .collect(),
        ),
    }
}

/// The invariants every produced tree must satisfy, whichever lane built it.
fn check(tree: &JcsValue) {
    match jcs_impl::canonical_string(tree) {
        Ok(canonical) => {
            let bytes = jcs_impl::canonical_bytes(tree)
                .expect("canonical_bytes refused a tree canonical_string accepted");
            assert_eq!(
                canonical.as_bytes(),
                bytes.as_slice(),
                "the str and byte spellings of one tree disagree"
            );

            let digest = jcs_impl::digest_hex(tree)
                .expect("digest_hex refused a tree canonical_string accepted");
            assert_eq!(
                digest,
                const_hex::encode(Sha256::digest(&bytes)),
                "the streaming digest is not SHA-256 over the collected canonical bytes"
            );
            assert_eq!(
                digest,
                jcs_impl::digest_hex(tree).expect("digest_hex is not repeatable"),
                "the same tree digested to two different values"
            );

            let document: Value =
                serde_json::from_slice(&bytes).expect("the canonical form is not valid JSON");
            let reparsed = jcs_impl::canonical_bytes(&jcs_value_from_json(&document))
                .expect("a parsed canonical form was refused");
            assert_eq!(
                reparsed, bytes,
                "canonicalizing a parsed canonical form is not a fixed point"
            );
        }
        Err(error) => {
            // Error agreement: a caller picks an entry point by what it needs,
            // so every sink must refuse the same tree for the same reason.
            let byte_error = jcs_impl::canonical_bytes(tree)
                .expect_err("canonical_bytes accepted a tree canonical_string refused");
            assert_eq!(byte_error, error, "the byte and str sinks disagree");
            let digest_error = jcs_impl::digest_hex(tree)
                .expect_err("digest_hex accepted a tree canonical_string refused");
            assert_eq!(digest_error, error, "the digest and str sinks disagree");
        }
    }
}

/// The committed seeds, compiled in rather than read from disk: every run then
/// exercises the curated vectors whatever corpus directories the caller
/// passes (a bare `cargo +nightly fuzz run jcs` has none), and a seed that
/// stops being JSON text fails at startup instead of quietly turning into an
/// opaque tagged-lane input.
const COMMITTED_SEEDS: [(&str, &[u8]); 5] = [
    (
        "appendix-b-numbers.json",
        include_bytes!("../seeds/jcs/appendix-b-numbers.json"),
    ),
    (
        "escape-table.json",
        include_bytes!("../seeds/jcs/escape-table.json"),
    ),
    (
        "nested-containers.json",
        include_bytes!("../seeds/jcs/nested-containers.json"),
    ),
    (
        "unicode-no-normalization.json",
        include_bytes!("../seeds/jcs/unicode-no-normalization.json"),
    ),
    (
        "utf16-key-order.json",
        include_bytes!("../seeds/jcs/utf16-key-order.json"),
    ),
];

/// Runs each committed seed through the JSON lane once, so a seed that is no
/// longer a JSON document, or that trips an invariant, fails loudly at startup
/// rather than being silently demoted to a tagged-lane input.
fn verify_committed_seeds() {
    for (name, seed) in COMMITTED_SEEDS {
        let document: Value = serde_json::from_slice(seed).unwrap_or_else(|error| {
            panic!("committed JCS seed {name} is not valid JSON text: {error}")
        });
        check(&jcs_value_from_json(&document));
    }
}

fuzz_target!(init: {
    verify_committed_seeds();
}, |data: &[u8]| {
    if let Ok(document) = serde_json::from_slice::<Value>(data) {
        check(&jcs_value_from_json(&document));
    }
    let mut cursor = 0usize;
    check(&build(data, &mut cursor, 0));
});

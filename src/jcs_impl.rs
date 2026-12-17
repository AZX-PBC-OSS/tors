//! RFC 8785 (JSON Canonicalization Scheme) over an owned value tree: the
//! canonical UTF-8 form ([`canonical_string`], [`canonical_bytes`]) and its
//! SHA-256 digest ([`digest_hex`]).
//!
//! # Relationship to `canon_impl`
//!
//! [`crate::canon_impl`] emits the byte form of Python's
//! `json.dumps(obj, sort_keys=True, separators=(",", ":"))`: `ensure_ascii`
//! escapes for every non-ASCII scalar, Python's own float and big-int
//! spellings, and codepoint key order. JCS is a different wire format for a
//! different job (cross-language signatures and content addressing): raw UTF-8
//! strings, ECMAScript number formatting, and UTF-16 code-unit key order. The
//! two emitters are deliberately separate; nothing here changes `Canon`.
//!
//! # Why the emitter is hand-written
//!
//! Existing JCS serializer crates do not meet the contract here.
//! `serde_json_canonicalizer` recurses on the call stack, emits `null` for
//! nested `NaN` values, silently rounds integers outside the IEEE 754 safe
//! range, and collapses duplicate keys through `BTreeSet`. `serde_jcs`
//! inherits Serde's call-stack recursion and permits lossy integers, and
//! `canon-json` likewise misses the non-recursive, fail-closed tree contract.
//! For floating-point formatting, plain `ryu` and `zmij` do not implement
//! ECMA-262 section 7.1.12.1 (`Number::toString`). The tree walk and JSON
//! framing stay in this module so emission and teardown remain iterative and
//! fail closed; everything with a compliant crate is delegated to it
//! (`ryu-js` for ECMA-262 number formatting, `sha2` for SHA-256 streaming,
//! and `const_hex` for lowercase hex encoding).
//!
//! # Strings (RFC 8785 section 3.2.2.2)
//!
//! Text is emitted as raw UTF-8 with no normalization (NFC, NFKC, and every
//! other form are someone else's decision) and only the escapes JSON forces:
//!
//! - `"` becomes `\"`, `\` becomes `\\`
//! - `U+0008` `\b`, `U+0009` `\t`, `U+000A` `\n`, `U+000C` `\f`, `U+000D` `\r`
//! - every other `U+0000..=U+001F` becomes `\u00xx` with lowercase hex
//!
//! Everything else passes through as its own UTF-8 bytes: `/` is never
//! escaped, `U+007F` (DEL) is emitted raw rather than as `\u007f`, and
//! non-ASCII scalars, including the valid noncharacters (`U+FDD0..=U+FDEF`,
//! `U+nFFFE`, `U+nFFFF`), are emitted verbatim. That last point is what makes
//! a JCS digest comparable with implementations whose string type (a
//! JavaScript or Java `String`) can hold any UTF-16 sequence, so the
//! noncharacters must survive rather than being rejected.
//!
//! A Rust `&str` cannot hold a lone surrogate, so the "fail closed on lone
//! surrogates" half of the contract belongs to the boundary that materializes
//! a `JcsValue` from a foreign string type (the Python walk).
//!
//! # Numbers (RFC 8785 section 3.2.2.3)
//!
//! - `NaN`, `Infinity`, and `-Infinity` are not JSON: [`JcsError::NonFiniteFloat`].
//! - Finite `f64` values are spelled by `ryu-js`, boa-dev's port of Ryu, which
//!   implements ECMA-262 section 7.1.12.1 (`Number::toString`): `-0.0` is `0`,
//!   `1e20` is `100000000000000000000`, `1e21` is `1e+21`, `1e-7` is `1e-7`.
//!   Plain `ryu` implements a different, non-ECMAScript format, which is why
//!   it is not used here.
//! - [`JcsValue::Int`] carries an I-JSON safe integer only:
//!   [`JCS_MIN_SAFE_INT`]..=[`JCS_MAX_SAFE_INT`]. Anything wider is refused
//!   with [`JcsError::UnsafeInteger`] rather than emitted. This is the I-JSON
//!   interoperability boundary: every integer inside it has an exact f64
//!   representation, while wider integers are not all exactly representable
//!   by JSON consumers that store numbers as f64. The float variant is not
//!   range-limited: RFC 8785 section 3.2.2.3 spells
//!   every finite f64, Appendix B's `9007199254740992` and `2**68` samples
//!   included.
//!
//! # Objects (RFC 8785 section 3.2.3)
//!
//! Keys are sorted lexicographically by UTF-16 code unit, which is not
//! scalar order: a supplementary character's surrogate pair begins at
//! `0xD800..=0xDBFF`, so `U+1F600` sorts before `U+E000`. All-ASCII key pairs
//! compare by bytes on a fast path (byte, scalar, and UTF-16 code-unit order
//! agree there, and ASCII keys are the common case); everything else compares
//! `str::encode_utf16` iterators, which allocates nothing.
//!
//! Duplicate keys are refused with [`JcsError::DuplicateKey`]: a canonical
//! form with two values for one name is not injective, and different
//! serializers disagree about which one wins.
//!
//! # No recursion anywhere
//!
//! Neither emission nor teardown recurses. The emitter walks an explicit work
//! stack, and each object frame computes its own key order locally before any
//! child frame is opened, so a child object can never overwrite a parent's
//! pending order. [`JcsValue`]'s `Drop` drains children into a work stack for
//! the same reason: a tree is as deep as its producer chooses, and a recursive
//! teardown would trade a heap cost for a stack overflow. This matters most on
//! the Python boundary, where the walk builds trees far deeper than a Rust
//! call stack allows.
//!
//! # Streaming sinks
//!
//! The emitter writes into a `StrSink`, never into an intermediate tree
//! spelling: [`canonical_string`] appends to a `String` (no UTF-8
//! re-validation), [`canonical_bytes`] to a `Vec<u8>`, and [`digest_hex`]
//! straight into a `Sha256`, so hashing a large object never materializes its
//! canonical form. Validation errors surface while emitting (an unsafe integer
//! three levels down, say); the partial sink contents are dropped with the
//! error, so no caller ever observes a truncated canonical form.

use std::cmp::Ordering;
use std::error::Error;
use std::fmt;

use sha2::{Digest, Sha256};

/// The smallest integer RFC 8785 permits as an I-JSON safe integer,
/// `-(2^53 - 1)`.
pub const JCS_MIN_SAFE_INT: i64 = -((1i64 << 53) - 1);

/// The largest integer RFC 8785 permits as an I-JSON safe integer,
/// `2^53 - 1`.
pub const JCS_MAX_SAFE_INT: i64 = (1i64 << 53) - 1;

/// The ways a value can fail to have an RFC 8785 canonical form.
///
/// `#[non_exhaustive]`: a wire-format contract can grow new refusals (a
/// future JCS revision, a stricter integer policy), and callers must not
/// depend on this being the complete set.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    /// A `NaN` or an infinity. JSON has no representation for either.
    NonFiniteFloat,
    /// An integer outside [`JCS_MIN_SAFE_INT`]..=[`JCS_MAX_SAFE_INT`].
    UnsafeInteger(i64),
    /// The same object key name, as its content.
    DuplicateKey(String),
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JcsError::NonFiniteFloat => {
                f.write_str("JCS numbers must be finite: NaN and Infinity are not valid JSON")
            }
            JcsError::UnsafeInteger(value) => write!(
                f,
                "JCS integers must be within the I-JSON safe range \
                 {JCS_MIN_SAFE_INT}..={JCS_MAX_SAFE_INT}, not {value}"
            ),
            JcsError::DuplicateKey(key) => {
                write!(
                    f,
                    "JCS objects must not repeat a key name: {key:?} appears more than once"
                )
            }
        }
    }
}

impl Error for JcsError {}

/// An owned JSON value tree for RFC 8785 canonicalization.
///
/// The tree is unvalidated at construction: canonicalization is where the
/// format's rules (finite numbers, safe integers, unique object keys) are
/// enforced, so the public functions stay the single source of truth for
/// them and a value can be inspected or discarded without paying for
/// validation it never uses.
///
/// `Drop` is iterative (see the module docs), so a tree may nest as deeply as
/// its producer likes; `Debug`, `Clone`, and `PartialEq` are derived recursive
/// forms and are not part of the deep-tree contract.
#[derive(Debug, Clone, PartialEq)]
pub enum JcsValue {
    /// JSON `null`.
    Null,
    /// JSON `true` or `false`.
    Bool(bool),
    /// A JSON number that is an I-JSON safe integer; canonicalization refuses
    /// anything outside [`JCS_MIN_SAFE_INT`]..=[`JCS_MAX_SAFE_INT`].
    Int(i64),
    /// A JSON number that is an IEEE 754 double.
    Float(f64),
    /// A JSON string, in its raw (unescaped) content.
    Str(String),
    /// A JSON array. Element order is preserved.
    Array(Vec<JcsValue>),
    /// A JSON object as its entries in producer order; canonicalization sorts
    /// them by key and refuses duplicates, so producers need no ordering
    /// discipline of their own.
    Object(Vec<(String, JcsValue)>),
}

/// Tears a tree down iteratively: a recursively nested `Vec<JcsValue>` would
/// overflow the call stack at the depths this module supports on both ends,
/// so each node drains its children onto a work stack instead. One node's own
/// fields are the only thing the recursive `Drop` still runs on.
impl Drop for JcsValue {
    fn drop(&mut self) {
        let mut stack: Vec<JcsValue> = Vec::new();
        drain_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_children(&mut node, &mut stack);
        }
    }
}

/// Moves `node`'s children onto the teardown stack, leaving `node` empty so
/// its own `Drop` stays shallow.
fn drain_children(node: &mut JcsValue, stack: &mut Vec<JcsValue>) {
    match node {
        JcsValue::Array(items) => stack.append(items),
        JcsValue::Object(entries) => stack.extend(entries.drain(..).map(|(_, value)| value)),
        JcsValue::Null
        | JcsValue::Bool(_)
        | JcsValue::Int(_)
        | JcsValue::Float(_)
        | JcsValue::Str(_) => {}
    }
}

/// The text sink the canonical emitter drives: a `String` for the `str`
/// spelling, a `Vec<u8>` for the byte spelling, or a `Sha256` for the digest
/// spelling, which hashes each span as it is produced so no canonical buffer
/// ever exists.
///
/// Every span the emitter produces is valid UTF-8 by construction (raw string
/// runs are `&str` slices, structural tokens and number spellings are ASCII),
/// so the sink speaks `&str` and `String` appends without re-validating.
trait StrSink {
    fn write(&mut self, text: &str);
}

impl StrSink for String {
    fn write(&mut self, text: &str) {
        self.push_str(text);
    }
}

impl StrSink for Vec<u8> {
    fn write(&mut self, text: &str) {
        self.extend_from_slice(text.as_bytes());
    }
}

impl StrSink for Sha256 {
    fn write(&mut self, text: &str) {
        self.update(text.as_bytes());
    }
}

/// The digit spellings the emitter builds from: the first ten are the decimal
/// digits the integer path indexes, and all sixteen are the lowercase hex
/// digits of the `\u00xx` escape.
const DIGITS: [&str; 16] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
];

/// One character's RFC 8785 section 3.2.2.2 escape.
enum Escape {
    /// A fixed spelling (`"`, `\`, and the five two-byte control escapes).
    Fixed(&'static str),
    /// A remaining C0 control, emitted as `\u00xx`.
    C0(u8),
}

/// The escape `ch` needs, or `None` when it is emitted verbatim. Total over
/// every scalar, so the emitter has no fallthrough that could pass an
/// unescaped control through.
fn escape_for(ch: char) -> Option<Escape> {
    Some(match ch {
        '"' => Escape::Fixed("\\\""),
        '\\' => Escape::Fixed("\\\\"),
        '\u{08}' => Escape::Fixed("\\b"),
        '\t' => Escape::Fixed("\\t"),
        '\n' => Escape::Fixed("\\n"),
        '\u{0C}' => Escape::Fixed("\\f"),
        '\r' => Escape::Fixed("\\r"),
        // Every other C0 control, and nothing else: DEL and everything above
        // it are emitted as their own UTF-8 bytes.
        c if (c as u32) < 0x20 => Escape::C0(c as u8),
        _ => return None,
    })
}

/// Writes `text` as a quoted JCS string: raw runs copied in place, escapes
/// only where [`escape_for`] says one is needed.
fn write_string<S: StrSink>(text: &str, sink: &mut S) {
    sink.write("\"");
    let mut run_start = 0;
    for (index, ch) in text.char_indices() {
        let escape = match escape_for(ch) {
            Some(escape) => escape,
            None => continue,
        };
        if run_start < index {
            sink.write(&text[run_start..index]);
        }
        match escape {
            Escape::Fixed(spelling) => sink.write(spelling),
            Escape::C0(control) => {
                sink.write("\\u00");
                sink.write(DIGITS[usize::from(control >> 4)]);
                sink.write(DIGITS[usize::from(control & 0xF)]);
            }
        }
        run_start = index + ch.len_utf8();
    }
    if run_start < text.len() {
        sink.write(&text[run_start..]);
    }
    sink.write("\"");
}

/// Writes `value` as plain decimal digits: built right-to-left in a stack
/// buffer and handed to the sink one digit at a time, because the sink speaks
/// text and the alternative is a per-integer `format!` allocation on the
/// number-heavy path. Nineteen bytes cover every i64 magnitude, including
/// `i64::MIN`'s `2^63`.
fn write_int<S: StrSink>(value: i64, sink: &mut S) {
    if value < 0 {
        sink.write("-");
    }
    let mut magnitude = value.unsigned_abs();
    let mut digits = [0u8; 19];
    let mut position = digits.len();
    loop {
        position -= 1;
        digits[position] = (magnitude % 10) as u8;
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    for digit in &digits[position..] {
        sink.write(DIGITS[usize::from(*digit)]);
    }
}

/// RFC 8785 section 3.2.3 order: lexicographic over UTF-16 code units.
fn cmp_utf16(left: &str, right: &str) -> Ordering {
    if left.is_ascii() && right.is_ascii() {
        // Byte, scalar, and UTF-16 code-unit order agree on ASCII, and ASCII
        // keys are the common case, so the fast path never transcodes.
        left.cmp(right)
    } else {
        left.encode_utf16().cmp(right.encode_utf16())
    }
}

/// An object's entry indices in canonical key order, or
/// [`JcsError::DuplicateKey`].
///
/// Every object frame computes its own order vector, which it turns into
/// pending work before any child is opened: an ordering decision is never
/// shared mutable state, so a nested object cannot disturb its parent's.
fn sorted_key_order(entries: &[(String, JcsValue)]) -> Result<Vec<usize>, JcsError> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    if entries.len() > 1 {
        order.sort_unstable_by(|&left, &right| cmp_utf16(&entries[left].0, &entries[right].0));
        for pair in order.windows(2) {
            let (first, second) = (&entries[pair[0]].0, &entries[pair[1]].0);
            if first == second {
                return Err(JcsError::DuplicateKey(first.clone()));
            }
        }
    }
    Ok(order)
}

/// The pending work of the iterative emitter: a subtree to emit, an object
/// key to emit as an escaped string, or a structural token to copy.
enum Work<'a> {
    Value(&'a JcsValue),
    Key(&'a str),
    Token(&'static str),
}

/// Emits `value` in canonical form into `sink`, iterative over an explicit
/// work stack (see the module docs).
fn emit_into<S: StrSink>(value: &JcsValue, sink: &mut S) -> Result<(), JcsError> {
    // One float buffer for the whole tree: `format_finite` writes into the
    // caller's storage, so no number allocates a spelling.
    let mut float_buffer = ryu_js::Buffer::new();
    let mut stack: Vec<Work<'_>> = Vec::with_capacity(16);
    stack.push(Work::Value(value));
    while let Some(work) = stack.pop() {
        match work {
            Work::Token(token) => sink.write(token),
            Work::Key(key) => write_string(key, sink),
            Work::Value(node) => match node {
                JcsValue::Null => sink.write("null"),
                JcsValue::Bool(true) => sink.write("true"),
                JcsValue::Bool(false) => sink.write("false"),
                JcsValue::Int(integer) => {
                    if !(JCS_MIN_SAFE_INT..=JCS_MAX_SAFE_INT).contains(integer) {
                        return Err(JcsError::UnsafeInteger(*integer));
                    }
                    write_int(*integer, sink);
                }
                JcsValue::Float(float) => {
                    if !float.is_finite() {
                        return Err(JcsError::NonFiniteFloat);
                    }
                    sink.write(float_buffer.format_finite(*float));
                }
                JcsValue::Str(text) => write_string(text, sink),
                JcsValue::Array(items) => {
                    sink.write("[");
                    stack.push(Work::Token("]"));
                    for (position, item) in items.iter().enumerate().rev() {
                        stack.push(Work::Value(item));
                        if position > 0 {
                            stack.push(Work::Token(","));
                        }
                    }
                }
                JcsValue::Object(entries) => {
                    let order = sorted_key_order(entries)?;
                    sink.write("{");
                    stack.push(Work::Token("}"));
                    for (position, &index) in order.iter().enumerate().rev() {
                        let (key, child) = &entries[index];
                        stack.push(Work::Value(child));
                        stack.push(Work::Token(":"));
                        stack.push(Work::Key(key));
                        if position > 0 {
                            stack.push(Work::Token(","));
                        }
                    }
                }
            },
        }
    }
    Ok(())
}

/// The canonical UTF-8 form of `value`.
///
/// # Errors
///
/// [`JcsError::NonFiniteFloat`], [`JcsError::UnsafeInteger`], or
/// [`JcsError::DuplicateKey`] when the tree has no RFC 8785 form.
pub fn canonical_string(value: &JcsValue) -> Result<String, JcsError> {
    let mut out = String::new();
    emit_into(value, &mut out)?;
    Ok(out)
}

/// The canonical UTF-8 form of `value`, as bytes.
///
/// # Errors
///
/// The same refusals as [`canonical_string`].
pub fn canonical_bytes(value: &JcsValue) -> Result<Vec<u8>, JcsError> {
    let mut out = Vec::new();
    emit_into(value, &mut out)?;
    Ok(out)
}

/// The SHA-256 of the canonical UTF-8 form of `value`, lowercase hex: the
/// RFC 8785 content-addressing spelling `hashlib.sha256(
/// canonical_json_jcs(value).encode("utf-8")).hexdigest()`.
///
/// The canonical form streams straight into the hasher, so no intermediate
/// buffer of it exists.
///
/// # Errors
///
/// The same refusals as [`canonical_string`].
pub fn digest_hex(value: &JcsValue) -> Result<String, JcsError> {
    let mut hasher = Sha256::new();
    emit_into(value, &mut hasher)?;
    Ok(const_hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(text: &str) -> JcsValue {
        JcsValue::Str(text.to_owned())
    }

    fn array(items: Vec<JcsValue>) -> JcsValue {
        JcsValue::Array(items)
    }

    fn object(entries: Vec<(&str, JcsValue)>) -> JcsValue {
        JcsValue::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    fn canonical(value: &JcsValue) -> String {
        canonical_string(value).expect("the tree has a canonical form")
    }

    fn canonical_of(text: &str) -> String {
        canonical(&s(text))
    }

    /// Decodes one published vector's hex dump into the bytes it denotes.
    fn official_bytes(hex: &str) -> Vec<u8> {
        const_hex::decode(hex).expect("published vector hex")
    }

    #[test]
    fn strings_escape_only_the_forced_json_characters() {
        for codepoint in 0u32..0x80 {
            let ch = char::from_u32(codepoint).expect("ASCII scalar");
            let expected = match codepoint {
                0x08 => "\\b".to_owned(),
                0x09 => "\\t".to_owned(),
                0x0A => "\\n".to_owned(),
                0x0C => "\\f".to_owned(),
                0x0D => "\\r".to_owned(),
                0x22 => "\\\"".to_owned(),
                0x5C => "\\\\".to_owned(),
                control if control < 0x20 => format!("\\u{control:04x}"),
                // `/` and DEL are emitted raw in JCS. Python's json.dumps
                // escapes DEL (though not `/`).
                _ => ch.to_string(),
            };
            assert_eq!(
                canonical_of(&ch.to_string()),
                format!("\"{expected}\""),
                "U+{codepoint:04X}"
            );
        }
    }

    #[test]
    fn non_ascii_text_is_raw_utf8_without_normalization() {
        for text in [
            "",
            "\u{80}",
            "p\u{E9}ch\u{E9}",
            "p\u{EA}che",
            "\u{20AC}$",
            "\u{2028}\u{2029}",
            "\u{1F602}",
            // Valid noncharacters must survive verbatim for cross-language
            // JCS interoperability.
            "\u{FDD0}",
            "\u{FDEF}",
            "\u{FFFE}",
            "\u{FFFF}",
            "\u{1FFFE}",
            "\u{10FFFF}",
        ] {
            assert_eq!(canonical_of(text), format!("\"{text}\""), "{text:?}");
        }
        // No NFC: "A" + combining ring stays decomposed and does not collapse
        // into U+00C5.
        assert_eq!(canonical_of("A\u{30A}"), "\"A\u{30A}\"");
        assert_ne!(canonical_of("A\u{30A}"), canonical_of("\u{C5}"));
    }

    #[test]
    fn raw_runs_and_escapes_interleave() {
        assert_eq!(canonical_of("plain"), "\"plain\"");
        assert_eq!(canonical_of("a\tb"), "\"a\\tb\"");
        assert_eq!(canonical_of("a/b"), "\"a/b\"");
        assert_eq!(
            canonical_of("say \"hi\" \\ ok"),
            "\"say \\\"hi\\\" \\\\ ok\""
        );
        assert_eq!(
            canonical_of("a\u{0}\u{8}\u{1F}\u{7F}\u{E9}\u{1F602}\t"),
            "\"a\\u0000\\b\\u001f\u{7F}\u{E9}\u{1F602}\\t\""
        );
    }

    #[test]
    fn containers_are_compact_and_arrays_keep_their_order() {
        assert_eq!(canonical(&array(vec![])), "[]");
        assert_eq!(canonical(&object(vec![])), "{}");
        assert_eq!(
            canonical(&array(vec![
                JcsValue::Null,
                JcsValue::Bool(true),
                JcsValue::Bool(false)
            ])),
            "[null,true,false]"
        );
        assert_eq!(
            canonical(&array(vec![
                JcsValue::Int(3),
                JcsValue::Int(1),
                JcsValue::Int(2)
            ])),
            "[3,1,2]"
        );
        assert_eq!(
            canonical(&object(vec![("only", array(vec![JcsValue::Null]))])),
            "{\"only\":[null]}"
        );
    }

    #[test]
    fn rfc8785_appendix_b_number_samples() {
        let samples: [(u64, &str); 24] = [
            (0x0000_0000_0000_0000, "0"),
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x8000_0000_0000_0001, "-5e-324"),
            (0x7FEF_FFFF_FFFF_FFFF, "1.7976931348623157e+308"),
            (0xFFEF_FFFF_FFFF_FFFF, "-1.7976931348623157e+308"),
            (0x4340_0000_0000_0000, "9007199254740992"),
            (0xC340_0000_0000_0000, "-9007199254740992"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x44B5_2D02_C7E1_4AF5, "9.999999999999997e+22"),
            (0x44B5_2D02_C7E1_4AF6, "1e+23"),
            (0x44B5_2D02_C7E1_4AF7, "1.0000000000000001e+23"),
            (0x444B_1AE4_D6E2_EF4E, "999999999999999700000"),
            (0x444B_1AE4_D6E2_EF4F, "999999999999999900000"),
            (0x444B_1AE4_D6E2_EF50, "1e+21"),
            (0x3EB0_C6F7_A0B5_ED8C, "9.999999999999997e-7"),
            (0x3EB0_C6F7_A0B5_ED8D, "0.000001"),
            (0x41B3_DE43_5555_5553, "333333333.3333332"),
            (0x41B3_DE43_5555_5554, "333333333.33333325"),
            (0x41B3_DE43_5555_5555, "333333333.3333333"),
            (0x41B3_DE43_5555_5556, "333333333.3333334"),
            (0x41B3_DE43_5555_5557, "333333333.33333343"),
            (0xBECB_F647_612F_3696, "-0.0000033333333333333333"),
            (0x4314_3FF3_C1CB_0959, "1424953923781206.2"),
        ];
        for (bits, expected) in samples {
            assert_eq!(
                canonical(&JcsValue::Float(f64::from_bits(bits))),
                expected,
                "{bits:016X}"
            );
        }
    }

    #[test]
    fn non_finite_floats_are_refused() {
        for bits in [
            0x7FFF_FFFF_FFFF_FFFF, // the Appendix B NaN sample
            0x7FF0_0000_0000_0000, // +Infinity
            0xFFF0_0000_0000_0000, // -Infinity
            f64::NAN.to_bits(),
        ] {
            assert_eq!(
                canonical_string(&JcsValue::Float(f64::from_bits(bits))),
                Err(JcsError::NonFiniteFloat),
                "{bits:016X}"
            );
        }
        assert_eq!(
            canonical_string(&array(vec![
                JcsValue::Int(1),
                JcsValue::Float(f64::NEG_INFINITY)
            ])),
            Err(JcsError::NonFiniteFloat)
        );
    }

    #[test]
    fn safe_integers_agree_with_their_float_spelling() {
        assert_eq!(JCS_MIN_SAFE_INT, -9_007_199_254_740_991);
        assert_eq!(JCS_MAX_SAFE_INT, 9_007_199_254_740_991);
        for value in [
            0i64,
            1,
            -1,
            42,
            -42,
            255,
            JCS_MAX_SAFE_INT,
            JCS_MIN_SAFE_INT,
        ] {
            let canonical_int = canonical(&JcsValue::Int(value));
            assert_eq!(canonical_int, value.to_string(), "{value}");
            // Inside the safe range every integer is exactly representable as
            // an f64, so both spellings must agree byte for byte.
            assert_eq!(
                canonical_int,
                canonical(&JcsValue::Float(value as f64)),
                "{value}"
            );
        }
        // Both zero spellings, and the integer zero, are the same one byte.
        assert_eq!(canonical(&JcsValue::Float(0.0)), "0");
        assert_eq!(canonical(&JcsValue::Float(-0.0)), "0");
        assert_eq!(canonical(&JcsValue::Int(0)), "0");
    }

    #[test]
    fn integers_outside_the_safe_range_are_refused() {
        for value in [
            1i64 << 53,
            -(1i64 << 53),
            (1i64 << 53) + 1,
            -((1i64 << 53) + 1),
            i64::MAX,
            i64::MIN,
        ] {
            assert_eq!(
                canonical_string(&JcsValue::Int(value)),
                Err(JcsError::UnsafeInteger(value)),
                "{value}"
            );
        }
        assert_eq!(
            canonical_string(&object(vec![("n", JcsValue::Int(1i64 << 53))])),
            Err(JcsError::UnsafeInteger(1i64 << 53))
        );
    }

    #[test]
    fn object_keys_sort_by_utf16_code_unit_not_scalar_value() {
        // U+1F600 is the surrogate pair D83D DE00, below U+E000's single E000
        // code unit; its scalar value is above. Scalar (or UTF-8 byte) order
        // would put them the other way round.
        let tree = object(vec![
            ("\u{E000}", JcsValue::Int(1)),
            ("\u{1F600}", JcsValue::Int(2)),
        ]);
        assert_eq!(canonical(&tree), "{\"\u{1F600}\":2,\"\u{E000}\":1}");
    }

    #[test]
    fn key_order_matches_the_rfc8785_sorting_ladder() {
        let tree = object(vec![
            ("\u{20AC}", s("Euro Sign")),
            ("\r", s("Carriage Return")),
            ("\u{FB33}", s("Hebrew Letter Dalet With Dagesh")),
            ("1", s("One")),
            ("\u{1F600}", s("Emoji: Grinning Face")),
            ("\u{80}", s("Control")),
            ("\u{F6}", s("Latin Small Letter O With Diaeresis")),
        ]);
        assert_eq!(
            canonical(&tree),
            concat!(
                "{\"\\r\":\"Carriage Return\",",
                "\"1\":\"One\",",
                "\"\u{80}\":\"Control\",",
                "\"\u{F6}\":\"Latin Small Letter O With Diaeresis\",",
                "\"\u{20AC}\":\"Euro Sign\",",
                "\"\u{1F600}\":\"Emoji: Grinning Face\",",
                "\"\u{FB33}\":\"Hebrew Letter Dalet With Dagesh\"}"
            )
        );
    }

    #[test]
    fn nested_objects_keep_their_own_key_order() {
        // The parent's order and both children's orders disagree, and the
        // children are opened after the parent's order is decided: a shared
        // ordering scratch buffer would corrupt the parent here.
        let tree = object(vec![
            (
                "z",
                object(vec![("b", JcsValue::Int(1)), ("a", JcsValue::Int(2))]),
            ),
            (
                "a",
                object(vec![("y", JcsValue::Int(3)), ("x", JcsValue::Int(4))]),
            ),
            ("m", JcsValue::Int(5)),
        ]);
        assert_eq!(
            canonical(&tree),
            "{\"a\":{\"x\":4,\"y\":3},\"m\":5,\"z\":{\"a\":2,\"b\":1}}"
        );
        // Array elements keep their order and sort their own nested objects.
        let tree = array(vec![
            object(vec![("b", JcsValue::Int(1)), ("a", JcsValue::Int(2))]),
            object(vec![("d", JcsValue::Int(3)), ("c", JcsValue::Int(4))]),
        ]);
        assert_eq!(canonical(&tree), "[{\"a\":2,\"b\":1},{\"c\":4,\"d\":3}]");
    }

    #[test]
    fn duplicate_keys_are_refused_at_every_level() {
        let root = object(vec![("a", JcsValue::Int(1)), ("a", JcsValue::Int(2))]);
        assert_eq!(
            canonical_string(&root),
            Err(JcsError::DuplicateKey("a".to_owned()))
        );

        let nested = object(vec![(
            "outer",
            object(vec![("k", JcsValue::Int(1)), ("k", JcsValue::Int(2))]),
        )]);
        assert_eq!(
            canonical_string(&nested),
            Err(JcsError::DuplicateKey("k".to_owned()))
        );

        let in_array = array(vec![object(vec![
            ("\u{20AC}", JcsValue::Null),
            ("\u{20AC}", JcsValue::Null),
        ])]);
        assert_eq!(
            canonical_string(&in_array),
            Err(JcsError::DuplicateKey("\u{20AC}".to_owned()))
        );
    }

    #[test]
    fn cyberphone_official_vectors_match_bytes_and_digests() {
        let vectors: [(&str, JcsValue, &str, &str); 6] = [
            (
                "arrays",
                array(vec![
                    JcsValue::Int(56),
                    object(vec![
                        ("d", JcsValue::Bool(true)),
                        ("10", JcsValue::Null),
                        ("1", array(vec![])),
                    ]),
                ]),
                "5b35362c7b2231223a5b5d2c223130223a6e756c6c2c2264223a747275657d5d",
                "099601b171cafed97c333f8878d68e7f8c8f795412adb34b2fdcf0e7c7beac42",
            ),
            (
                "french",
                object(vec![
                    ("peach", s("This sorting order")),
                    ("p\u{E9}ch\u{E9}", s("is wrong according to French")),
                    ("p\u{EA}che", s("but canonicalization MUST")),
                    ("sin", s("ignore locale")),
                ]),
                "7b227065616368223a225468697320736f7274696e67206f72646572222c2270c3a96368c3a9223a2269732077726f6e67206163636f7264696e6720746f204672656e6368222c2270c3aa636865223a226275742063616e6f6e6963616c697a6174696f6e204d555354222c2273696e223a2269676e6f7265206c6f63616c65227d",
                "d99d0ebdcb0033cb858cfa830ae46bc0fb3309413b271f1da828c89901a27ed5",
            ),
            (
                "structures",
                object(vec![
                    (
                        "1",
                        object(vec![
                            ("f", object(vec![("f", s("hi")), ("F", JcsValue::Int(5))])),
                            ("\n", JcsValue::Float(56.0)),
                        ]),
                    ),
                    ("10", object(vec![])),
                    ("", s("empty")),
                    ("a", object(vec![])),
                    (
                        "111",
                        array(vec![object(vec![("e", s("yes")), ("E", s("no"))])]),
                    ),
                    ("A", object(vec![])),
                ]),
                "7b22223a22656d707479222c2231223a7b225c6e223a35362c2266223a7b2246223a352c2266223a226869227d7d2c223130223a7b7d2c22313131223a5b7b2245223a226e6f222c2265223a22796573227d5d2c2241223a7b7d2c2261223a7b7d7d",
                "605f65004ec2db7692522a0852c22f1c989e036d547e88963d1a3143cf3195d5",
            ),
            (
                "unicode",
                object(vec![("Unnormalized Unicode", s("A\u{30A}"))]),
                "7b22556e6e6f726d616c697a656420556e69636f6465223a2241cc8a227d",
                "0d99aad92a125196ff887876643fd3206786a84ddce2cee52ba4ad256d2381d3",
            ),
            (
                "values",
                object(vec![
                    (
                        "numbers",
                        array(vec![
                            // The vector's input spelling is
                            // `333333333.33333329`; it parses to this double,
                            // whose shortest form is the expected output.
                            JcsValue::Float(333_333_333.333_333_3),
                            JcsValue::Float(1E30),
                            JcsValue::Float(4.50),
                            JcsValue::Float(2e-3),
                            JcsValue::Float(0.000000000000000000000000001),
                        ]),
                    ),
                    ("string", s("\u{20AC}$\u{F}\nA'B\"\\\\\"/")),
                    (
                        "literals",
                        array(vec![
                            JcsValue::Null,
                            JcsValue::Bool(true),
                            JcsValue::Bool(false),
                        ]),
                    ),
                ]),
                "7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d",
                "2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb",
            ),
            (
                "weird",
                object(vec![
                    ("\u{20AC}", s("Euro Sign")),
                    ("\r", s("Carriage Return")),
                    ("\n", s("Newline")),
                    ("1", s("One")),
                    ("\u{80}", s("Control\u{7F}")),
                    ("\u{1F602}", s("Smiley")),
                    ("\u{F6}", s("Latin Small Letter O With Diaeresis")),
                    ("\u{FB33}", s("Hebrew Letter Dalet With Dagesh")),
                    ("</script>", s("Browser Challenge")),
                ]),
                "7b225c6e223a224e65776c696e65222c225c72223a2243617272696167652052657475726e222c2231223a224f6e65222c223c2f7363726970743e223a2242726f77736572204368616c6c656e6765222c22c280223a22436f6e74726f6c7f222c22c3b6223a224c6174696e20536d616c6c204c6574746572204f205769746820446961657265736973222c22e282ac223a224575726f205369676e222c22f09f9882223a22536d696c6579222c22efacb3223a22486562726577204c65747465722044616c6574205769746820446167657368227d",
                "6af595a9aa80110b964b4de3f82a05fa6ae7423005019bacfa2620dddc4e94d1",
            ),
        ];
        for (name, value, expected_hex, expected_digest) in vectors {
            let expected = official_bytes(expected_hex);
            assert_eq!(
                canonical_bytes(&value).expect("canonical bytes"),
                expected,
                "{name} bytes"
            );
            assert_eq!(
                canonical_string(&value)
                    .expect("canonical text")
                    .into_bytes(),
                expected,
                "{name} text"
            );
            let digest = digest_hex(&value).expect("digest");
            assert_eq!(digest, expected_digest, "{name} digest");
            assert_eq!(
                digest,
                const_hex::encode(Sha256::digest(&expected)),
                "{name} digest is sha256 over the canonical bytes"
            );
        }
    }

    #[test]
    fn the_three_public_forms_agree_on_every_shape() {
        let shapes = [
            JcsValue::Null,
            JcsValue::Bool(false),
            JcsValue::Int(-7),
            JcsValue::Float(0.002),
            s("esc\tape\u{1F602}\u{7F}"),
            array(vec![JcsValue::Int(1), s("x"), JcsValue::Null]),
            object(vec![
                ("b", array(vec![JcsValue::Bool(true)])),
                ("a", JcsValue::Float(-0.0)),
                ("", object(vec![])),
            ]),
        ];
        for value in &shapes {
            let text = canonical_string(value).expect("canonical text");
            let bytes = canonical_bytes(value).expect("canonical bytes");
            assert_eq!(text.as_bytes(), bytes.as_slice(), "{value:?}");
            assert_eq!(
                digest_hex(value).expect("digest"),
                const_hex::encode(Sha256::digest(&bytes)),
                "{value:?}"
            );
            assert_eq!(digest_hex(value).expect("digest").len(), 64);
        }
    }

    #[test]
    fn all_public_forms_reject_the_same_invalid_trees() {
        let cases = [
            (
                array(vec![JcsValue::Int(1), JcsValue::Float(f64::NAN)]),
                JcsError::NonFiniteFloat,
            ),
            (
                object(vec![("n", JcsValue::Int(1i64 << 53))]),
                JcsError::UnsafeInteger(1i64 << 53),
            ),
            (
                array(vec![object(vec![
                    ("k", JcsValue::Null),
                    ("k", JcsValue::Bool(true)),
                ])]),
                JcsError::DuplicateKey("k".to_owned()),
            ),
        ];
        for (value, expected) in cases {
            assert_eq!(canonical_string(&value), Err(expected.clone()));
            assert_eq!(canonical_bytes(&value), Err(expected.clone()));
            assert_eq!(digest_hex(&value), Err(expected));
        }
    }

    #[test]
    fn deeply_nested_trees_emit_and_drop_without_recursion() {
        // Deeper than any call-stack budget: an emitter or teardown that
        // recursed per level would overflow here.
        let mut value = JcsValue::Null;
        for _ in 0..100_000 {
            value = array(vec![value]);
        }
        let bytes = canonical_bytes(&value).expect("canonical bytes");
        assert_eq!(bytes.len(), 100_000 * 2 + 4);
        assert_eq!(bytes.first(), Some(&b'['));
        assert_eq!(bytes.last(), Some(&b']'));
        drop(value);

        // The object flavor drives the per-frame ordering path at every level
        // as well: six bytes open ({, "k", :, [) and two close (], }).
        let mut value = JcsValue::Null;
        for _ in 0..100_000 {
            value = object(vec![("k", array(vec![value]))]);
        }
        let bytes = canonical_bytes(&value).expect("canonical bytes");
        assert_eq!(bytes.len(), 100_000 * 8 + 4);
        drop(value);
    }

    #[test]
    fn errors_name_the_offending_value() {
        let unsafe_message = JcsError::UnsafeInteger(1i64 << 53).to_string();
        assert!(
            unsafe_message.contains("9007199254740992"),
            "{unsafe_message}"
        );
        let duplicate_message = JcsError::DuplicateKey("k".to_owned()).to_string();
        assert!(duplicate_message.contains("\"k\""), "{duplicate_message}");
        let non_finite_message = JcsError::NonFiniteFloat.to_string();
        assert!(
            non_finite_message.contains("finite"),
            "{non_finite_message}"
        );
    }

    #[test]
    fn jcs_error_is_a_standard_error() {
        fn assert_error<E: Error>(_: &E) {}
        assert_error(&JcsError::NonFiniteFloat);
    }
}

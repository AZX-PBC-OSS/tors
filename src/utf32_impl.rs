//! CPython-parity UTF-32 decoding of raw bytes: the pure-Rust core of
//! `tors.decode_auto`'s four-byte-BOM tier.
//!
//! Hand-rolled over four-byte units for the same reason `utf16_impl` is:
//! `encoding_rs` has no UTF-32 codec, and CPython's own decoder distinguishes
//! three error shapes whose byte spans are part of the contract, so the walk
//! stays close to the bytes instead of routing through an iterator that
//! discards positions.
//!
//! Semantics were verified against a running CPython 3.12 interpreter, not
//! assumed from the codec's documentation:
//! - Trailing bytes that do not make a full unit are `"truncated data"`,
//!   spanning from the incomplete unit's first byte through the end of the
//!   input (one to three bytes).
//! - A unit decoding to a UTF-16 surrogate is `"code point in surrogate code
//!   point range(0xd800, 0xe000)"`, spanning its four bytes.
//! - A unit decoding above U+10FFFF is `"code point not in range(0x110000)"`,
//!   spanning its four bytes.
//! - `errors="replace"` emits exactly one U+FFFD per bad unit, a truncated
//!   tail included.
//!
//! `.start`/`.end` are always offsets into the caller's original input: the
//! walk takes an `offset` because `decode_auto`'s BOM tier slices the BOM off
//! before decoding.
//!
//! BOM handling itself is the caller's: `decode_auto` owns the four-byte-BOM
//! precedence (so `FF FE 00 00` is never mistaken for a UTF-16LE BOM), strips
//! the marker, and passes the body plus its start position here. There is no
//! `Native` byte order and no `is_valid` twin: a UTF-32 body is only ever
//! reached through a BOM, so "which order" and "is it well formed" are already
//! answered by the tier that selected this decoder.

/// Which byte order to decode with, resolved from the BOM the caller matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

/// The three `UnicodeDecodeError` shapes CPython's strict UTF-32 decoder
/// produces, with CPython's exact byte span and reason string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// One to three trailing bytes, not a full four-byte unit. Span: from the
    /// incomplete unit's first byte through the end of the input.
    TruncatedData { start: usize, end: usize },
    /// A unit that decodes to a UTF-16 surrogate. Span: its four bytes.
    SurrogateCodePoint { start: usize, end: usize },
    /// A unit that decodes above U+10FFFF. Span: its four bytes.
    OutOfRange { start: usize, end: usize },
}

impl DecodeError {
    pub fn start(&self) -> usize {
        match self {
            DecodeError::TruncatedData { start, .. }
            | DecodeError::SurrogateCodePoint { start, .. }
            | DecodeError::OutOfRange { start, .. } => *start,
        }
    }

    pub fn end(&self) -> usize {
        match self {
            DecodeError::TruncatedData { end, .. }
            | DecodeError::SurrogateCodePoint { end, .. }
            | DecodeError::OutOfRange { end, .. } => *end,
        }
    }

    /// CPython's reason string, verbatim.
    pub fn reason(&self) -> &'static str {
        match self {
            DecodeError::TruncatedData { .. } => "truncated data",
            DecodeError::SurrogateCodePoint { .. } => {
                "code point in surrogate code point range(0xd800, 0xe000)"
            }
            DecodeError::OutOfRange { .. } => "code point not in range(0x110000)",
        }
    }
}

const SURROGATE_RANGE: std::ops::RangeInclusive<u32> = 0xD800..=0xDFFF;

fn read_unit(bytes: &[u8], order: ByteOrder) -> u32 {
    let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match order {
        ByteOrder::Little => u32::from_le_bytes(quad),
        ByteOrder::Big => u32::from_be_bytes(quad),
    }
}

/// One step of the decode walk: either a decoded scalar value or an error
/// span, handed to a single callback so strict and replace modes share one
/// traversal (see `utf16_impl::walk` for the same shape and rationale).
enum Event {
    Char(char),
    Error(DecodeError),
}

/// The decode core shared by strict and replace modes: walks `body` four bytes
/// at a time, calling `on_event` for each decoded scalar value or error span.
/// `offset` is `body`'s start position in the caller's input, so reported
/// spans land in that coordinate system. `on_event` returns `false` to stop
/// (strict mode's first-error-wins walk).
fn walk(body: &[u8], order: ByteOrder, offset: usize, mut on_event: impl FnMut(Event) -> bool) {
    let mut pos = 0usize;
    while pos < body.len() {
        if body.len() - pos < 4 {
            // Nothing can consume the partial unit; the whole tail folds into
            // this one error regardless of what the callback would do next.
            on_event(Event::Error(DecodeError::TruncatedData {
                start: offset + pos,
                end: offset + body.len(),
            }));
            return;
        }
        let unit = read_unit(&body[pos..], order);
        let event = match char::from_u32(unit) {
            Some(c) => Event::Char(c),
            None if SURROGATE_RANGE.contains(&unit) => {
                Event::Error(DecodeError::SurrogateCodePoint {
                    start: offset + pos,
                    end: offset + pos + 4,
                })
            }
            None => Event::Error(DecodeError::OutOfRange {
                start: offset + pos,
                end: offset + pos + 4,
            }),
        };
        if !on_event(event) {
            return;
        }
        pos += 4;
    }
}

/// Strict decoding: the first error encountered (leftmost byte position) stops
/// the walk and is returned, matching CPython's single-pass strict behavior.
pub fn decode_strict(body: &[u8], order: ByteOrder, offset: usize) -> Result<String, DecodeError> {
    let mut out = String::with_capacity(body.len() / 4);
    let mut error = None;
    walk(body, order, offset, |event| match event {
        Event::Char(c) => {
            out.push(c);
            true
        }
        Event::Error(err) => {
            error = Some(err);
            false
        }
    });
    match error {
        Some(err) => Err(err),
        None => Ok(out),
    }
}

/// `errors="replace"` decoding: every error emits one U+FFFD and decoding
/// continues, matching CPython's per-unit granularity exactly.
pub fn decode_replace(body: &[u8], order: ByteOrder, offset: usize) -> String {
    let mut out = String::with_capacity(body.len() / 4);
    walk(body, order, offset, |event| {
        match event {
            Event::Char(c) => out.push(c),
            Event::Error(_) => out.push('\u{FFFD}'),
        }
        true
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOM: usize = 4;

    fn strict_le(body: &[u8]) -> Result<String, DecodeError> {
        decode_strict(body, ByteOrder::Little, BOM)
    }

    fn strict_be(body: &[u8]) -> Result<String, DecodeError> {
        decode_strict(body, ByteOrder::Big, BOM)
    }

    #[test]
    fn empty_body_decodes_to_empty_string() {
        assert_eq!(strict_le(b"").unwrap(), "");
    }

    #[test]
    fn little_and_big_endian_units_decode_to_the_same_scalars() {
        // Accents (BMP) and the maximum scalar value (astral) span both code
        // point widths a UTF-32 unit can hold.
        let text = "héllo \u{10ffff}";
        let mut le = Vec::new();
        let mut be = Vec::new();
        for c in text.chars() {
            let cp = c as u32;
            le.extend_from_slice(&cp.to_le_bytes());
            be.extend_from_slice(&cp.to_be_bytes());
        }
        assert_eq!(strict_le(&le).unwrap(), text);
        assert_eq!(strict_be(&be).unwrap(), text);
    }

    #[test]
    fn trailing_partial_unit_is_truncated_data_with_bom_offset() {
        assert!(matches!(
            strict_le(b"A\x00\x00\x00B"),
            Err(DecodeError::TruncatedData { start: 8, end: 9 })
        ));
        assert!(matches!(
            strict_le(b"A"),
            Err(DecodeError::TruncatedData { start: 4, end: 5 })
        ));
        assert!(matches!(
            strict_le(b"A\x00\x00\x00BBB"),
            Err(DecodeError::TruncatedData { start: 8, end: 11 })
        ));
    }

    #[test]
    fn surrogate_unit_is_its_own_reason_and_four_byte_span() {
        assert!(matches!(
            strict_le(&0xD800u32.to_le_bytes()),
            Err(DecodeError::SurrogateCodePoint { start: 4, end: 8 })
        ));
        // U+DFFF, the other end of the surrogate block.
        assert!(matches!(
            strict_le(&0xDFFFu32.to_le_bytes()),
            Err(DecodeError::SurrogateCodePoint { start: 4, end: 8 })
        ));
        assert_eq!(
            DecodeError::SurrogateCodePoint { start: 0, end: 0 }.reason(),
            "code point in surrogate code point range(0xd800, 0xe000)"
        );
    }

    #[test]
    fn above_the_last_scalar_value_is_out_of_range() {
        assert!(matches!(
            strict_le(&0x110000u32.to_le_bytes()),
            Err(DecodeError::OutOfRange { start: 4, end: 8 })
        ));
        assert!(matches!(
            strict_be(&0xFFFF_FFFFu32.to_be_bytes()),
            Err(DecodeError::OutOfRange { start: 4, end: 8 })
        ));
        assert_eq!(
            DecodeError::OutOfRange { start: 0, end: 0 }.reason(),
            "code point not in range(0x110000)"
        );
    }

    #[test]
    fn the_last_valid_scalar_and_the_noncharacter_before_it_are_accepted() {
        // U+10FFFF is the ceiling; U+FFFF is a noncharacter but a valid encoding.
        let body = [0xFF, 0xFF, 0x10, 0x00, 0xFF, 0xFF, 0x00, 0x00];
        assert_eq!(strict_le(&body).unwrap(), "\u{10ffff}\u{ffff}");
    }

    #[test]
    fn the_first_error_wins_in_leftmost_order() {
        let mut body = Vec::new();
        body.extend_from_slice(&0xD800u32.to_le_bytes());
        body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(matches!(
            strict_le(&body),
            Err(DecodeError::SurrogateCodePoint { start: 4, end: 8 })
        ));
    }

    #[test]
    fn replace_emits_one_fffd_per_bad_unit_and_continues() {
        let mut body = Vec::new();
        body.extend_from_slice(&('A' as u32).to_le_bytes());
        body.extend_from_slice(&0xD800u32.to_le_bytes());
        body.extend_from_slice(&('B' as u32).to_le_bytes());
        body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        body.extend_from_slice(&('C' as u32).to_le_bytes());
        assert_eq!(
            decode_replace(&body, ByteOrder::Little, BOM),
            "A\u{fffd}B\u{fffd}C"
        );
        // A truncated tail is one replacement, not one per byte.
        assert_eq!(
            decode_replace(b"A\x00\x00\x00B", ByteOrder::Little, BOM),
            "A\u{fffd}"
        );
    }
}

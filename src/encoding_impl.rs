//! Legacy/unlabeled byte-content encoding detection and automatic decoding:
//! the pure-Rust core of `tors.detect_encoding` and `tors.decode_auto`.
//!
//! `detect` is `chardetng` (Mozilla's detector, the one Firefox ships) over
//! the whole input in one `feed(..., last = true)` call, then `guess`. This is
//! a heuristic, not a validator: unlike `utf8_is_valid`/`decode_utf8`, there is
//! no ground truth to be byte-exact against, and the detector always returns
//! some encoding: confidence is not exposed by the crate beyond the single best
//! guess, so neither is it here. The intended pipeline shape is `utf8_is_valid`
//! first; only reach for `detect` on the bytes that already failed that check,
//! then decode with the returned codec name. `decode_auto` ships that ladder as
//! one call, with `encoding_rs`'s WHATWG mappings rather than CPython's codec
//! tables owning the heuristic decode.
//!
//! `decode_auto` resolves a precedence ladder, because the three byte-level
//! signals are not equally trustworthy:
//!
//! 1. A leading BOM, four-byte markers first: `FF FE 00 00` and `00 00 FE FF`
//!    are UTF-32, and the little-endian spelling also starts with the UTF-16LE
//!    BOM, so checking the two-byte markers first would misdecode it. Then
//!    `EF BB BF` (UTF-8) and `FF FE`/`FE FF` (UTF-16). The marker is stripped.
//! 2. Valid UTF-8 anywhere in the input, borrowed zero-copy. Pure 7-bit
//!    ISO-2022-JP lands here as valid ASCII/UTF-8: escaping is only meaningful
//!    to a decoder that chose the codec first, and a heuristic must never
//!    override bytes that are already unambiguous.
//! 3. The bounded `chardetng` guess over a 64 KiB window, decoded with
//!    `encoding_rs`: lossy for `errors="replace"`, first-malformed-sequence
//!    for `errors="strict"`.
//!
//! Every tier reports a canonical label accepted by Python's codec registry,
//! with heuristic labels using the same mapping as `detect`. `detect` itself
//! stays a full-buffer pass (its documented contract); only `decode_auto`'s
//! tier 3 samples.
//!
//! Pure Rust, no pyo3 types: the pyo3 wrappers in `src/py/` add only the
//! zero-copy `PyBytes` argument borrow and the return marshalling (see the
//! crate GIL model in `lib.rs`).

use std::borrow::Cow;

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::{DecoderResult, Encoding};

use crate::{decode_impl, utf8_impl, utf16_impl, utf32_impl};

/// BOM length the tier ladder strips from a four-byte marker. Four-byte
/// markers must be checked before the two-byte UTF-16 ones (`FF FE 00 00`
/// collides with UTF-16LE).
const UTF32_BOM_LEN: usize = 4;

/// How much of the input `decode_auto`'s heuristic tier feeds `chardetng`:
/// the same 64 KiB window `html_encoding`'s WHATWG fallback uses. The
/// detector's verdict is settled by its first kilobytes, so a multi-megabyte
/// upload would spend O(input) time reaching the guess the window already
/// gives.
const CHARDET_SAMPLE_BYTES: usize = 64 * 1024;

/// The reason `UnicodeDecodeError` carries for a strict tier-3 failure. CPython
/// has no single reason for "the guessed codec rejected these bytes" (it
/// varies per codec: "invalid start byte", "character maps to <undefined>",
/// ...), and re-deriving each codec's wording would be a second, drifting copy
/// of CPython's registry. The span is exact; the reason names the shape
/// honestly instead of pretending to a parity it does not have.
const LEGACY_MALFORMED_REASON: &str = "invalid byte sequence";

/// `chardetng::EncodingDetector::guess`'s `tld` argument panics (an
/// `assert!`, not a `Result`) if it contains an uppercase letter, a period,
/// or any non-ASCII byte; so a caller passing the natural spellings
/// `".jp"` or `"JP"` (rather than the crate's exact expected `"jp"`) would
/// crash the whole call. Normalize defensively instead: lowercase, strip
/// one leading `.` (the shape everyone actually has on hand: `some.tld`
/// off a parsed URL, or a leading-dot literal), and if what's left still
/// trips the crate's own precondition (an embedded period from a
/// caller passing a full domain, non-ASCII, or empty), treat it as no hint
/// at all rather than propagate to the panicking assert: a bad hint
/// degrading to "no hint" is the correct heuristic-detector behavior; a
/// panic on ordinary caller input is not.
fn normalize_tld(tld: &str) -> Option<String> {
    let lower = tld.strip_prefix('.').unwrap_or(tld).to_ascii_lowercase();
    if lower.is_empty() || !lower.is_ascii() || lower.contains('.') {
        return None;
    }
    Some(lower)
}

/// `encoding_rs::Encoding::name()` returns WHATWG Encoding Standard labels,
/// which mostly double as valid Python codec names (`codecs.lookup` is
/// case/punctuation-insensitive) but not always: `"windows-874"` is the
/// one label chardetng's candidate set can actually produce that Python's
/// codec registry does not recognize under that spelling (it wants
/// `"cp874"`); this table exists for exactly that gap, not as a general
/// WHATWG→Python translator; and it's a Rust `&'static str` on both sides,
/// so an unmatched name still returns the original label unchanged.
fn python_codec_name(whatwg_name: &'static str) -> &'static str {
    match whatwg_name {
        "windows-874" => "cp874",
        // The logical-ordered Hebrew label; CPython's registry only knows
        // iso-8859-8 (the byte mapping is identical: the -I suffix only
        // signals logical bidi ordering to downstream renderers, which a
        // decode does not consult).
        "ISO-8859-8-I" => "ISO-8859-8",
        other => other,
    }
}

/// The shared `chardetng` tail: normalize the caller's `tld` spelling once,
/// then guess. `detect` feeds the whole buffer (its documented contract) while
/// `decode_auto` feeds [`chardet_sample`]; only the feed differs.
fn guess(detector: &EncodingDetector, tld: Option<&str>) -> &'static Encoding {
    let normalized_tld = tld.and_then(normalize_tld);
    let tld_bytes = normalized_tld.as_deref().map(str::as_bytes);
    detector.guess(tld_bytes, Utf8Detection::Allow)
}

/// The bytes the heuristic tier actually feeds `chardetng`: a window starting
/// just before the first non-ASCII byte (the detector's own advice) and bounded
/// to [`CHARDET_SAMPLE_BYTES`], so the detector's guess cannot scale with a
/// large input's size. Decoding the selected encoding still walks the full input.
/// Also answers whether the window reached the real end of `raw`: the `feed`
/// contract only permits `last = true` when the slice IS the whole stream —
/// finalizing a truncated prefix as EOF flushes a dangling multi-byte lead
/// byte as malformed, which disqualifies the true codec and silently falls
/// back to a mis-aligned guess decoding to mojibake.
fn chardet_sample(raw: &[u8]) -> (&[u8], bool) {
    let first_non_ascii = raw.iter().position(|&b| b >= 0x80).unwrap_or(0);
    let start = first_non_ascii.saturating_sub(2);
    let end = raw.len().min(start.saturating_add(CHARDET_SAMPLE_BYTES));
    (&raw[start..end], end == raw.len())
}

/// Best-guess encoding name for `raw`, as a Python `bytes.decode`-usable
/// codec name (see `python_codec_name` for the two labels this crate's
/// candidate set can produce that need translating). `tld` is an optional
/// top-level-domain hint that disambiguates language-family-ambiguous
/// input: accepted in whatever natural spelling a caller has (leading dot
/// or not, any case; see `normalize_tld`), degrading to "no hint" rather
/// than panicking on anything chardetng's own precondition would reject.
///
/// UTF-8 and ISO-2022-JP are both allowed guess results: this is a
/// general-purpose detector over arbitrary bytes, not a Web browser (whose
/// security posture is why the crate makes both of those opt-in rather than
/// default). Empty input guesses UTF-8: chardetng's own answer for a
/// zero-byte feed, and the least surprising one (empty bytes are trivially
/// valid UTF-8 already).
pub fn detect(raw: &[u8], tld: Option<&str>) -> &'static str {
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Allow);
    detector.feed(raw, true);
    python_codec_name(guess(&detector, tld).name())
}

/// Bytes decoded as [`Decoded::encoding`], with the decoded text. `text`
/// borrows the input whenever the selected UTF-8 path can decode zero-copy;
/// UTF-16/UTF-32 and heuristic decodes own their output.
#[derive(Debug)]
pub struct Decoded<'a> {
    /// The decoded text.
    pub text: Cow<'a, str>,
    /// The canonical encoding label that decoded it, in [`detect`]'s
    /// vocabulary (always a Python `bytes.decode`-usable codec name).
    pub encoding: &'static str,
}

/// A strict-mode decode failure, carrying the four fields `UnicodeDecodeError`
/// reports: the canonical encoding label that was tried, the failing byte span
/// in the original input (BOM included), and the reason string for the shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeFailure {
    /// The label of the tier whose decoder rejected the bytes.
    pub encoding: &'static str,
    /// First byte of the failing sequence, in the caller's coordinates.
    pub start: usize,
    /// One past the failing sequence's last byte.
    pub end: usize,
    /// The reason string for the shape (CPython's own for the BOM tiers).
    pub reason: &'static str,
}

/// Which decoder a call takes, decided once by [`plan`] so the strict and
/// replace entry points cannot diverge on precedence.
enum Source<'a> {
    /// A UTF-32 BOM: the body after it, decoded in the BOM's byte order.
    Utf32 {
        body: &'a [u8],
        order: utf32_impl::ByteOrder,
    },
    /// A UTF-16 BOM: `utf16_impl`'s native-order sniff strips it and reports
    /// spans in the original coordinates.
    Utf16,
    /// No BOM and valid UTF-8: the borrow the tier check already took, so the
    /// fast path never re-scans the input.
    Utf8(&'a str),
    /// A UTF-8 BOM: the rest of the input is not known valid, so the decode
    /// runs over the whole input (keeping error spans in the original
    /// coordinates) and the marker is dropped from the text.
    Utf8Bom,
    /// No BOM and not valid UTF-8: the bounded heuristic guess.
    Legacy(&'static Encoding),
}

/// The resolved tier plus the canonical label it reports. Both come out of one
/// pass so the two error modes and `return_encoding` see exactly the same
/// answer.
struct Plan<'a> {
    label: &'static str,
    source: Source<'a>,
}

fn plan<'a>(raw: &'a [u8], tld: Option<&str>) -> Plan<'a> {
    // Four-byte markers first: `FF FE 00 00` also starts with the UTF-16LE BOM.
    if raw.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        Plan {
            label: "UTF-32LE",
            source: Source::Utf32 {
                body: &raw[UTF32_BOM_LEN..],
                order: utf32_impl::ByteOrder::Little,
            },
        }
    } else if raw.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        Plan {
            label: "UTF-32BE",
            source: Source::Utf32 {
                body: &raw[UTF32_BOM_LEN..],
                order: utf32_impl::ByteOrder::Big,
            },
        }
    } else if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Plan {
            label: "UTF-8",
            source: Source::Utf8Bom,
        }
    } else if raw.starts_with(&[0xFF, 0xFE]) {
        Plan {
            label: "UTF-16LE",
            source: Source::Utf16,
        }
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        Plan {
            label: "UTF-16BE",
            source: Source::Utf16,
        }
    } else if let Some(text) = utf8_impl::as_str(raw) {
        Plan {
            label: "UTF-8",
            source: Source::Utf8(text),
        }
    } else {
        let (sample, last) = chardet_sample(raw);
        let mut detector = EncodingDetector::new(Iso2022JpDetection::Allow);
        detector.feed(sample, last);
        let encoding = guess(&detector, tld);
        Plan {
            label: python_codec_name(encoding.name()),
            source: Source::Legacy(encoding),
        }
    }
}

/// Drop one leading U+FEFF from decoded UTF-8 text, preserving the borrow when
/// possible. The BOM bytes are themselves valid UTF-8, which is why the tier
/// decodes the whole input (keeping error spans in the caller's coordinates)
/// and removes the marker from the text instead of from the input.
fn strip_utf8_bom(text: Cow<'_, str>) -> Cow<'_, str> {
    match text {
        Cow::Borrowed(s) => Cow::Borrowed(s.strip_prefix('\u{feff}').unwrap_or(s)),
        Cow::Owned(mut s) => {
            if s.starts_with('\u{feff}') {
                s.replace_range(..'\u{feff}'.len_utf8(), "");
            }
            Cow::Owned(s)
        }
    }
}

/// Decode `raw` with the first tier that recognises it, failing on the first
/// malformed sequence of the chosen decoder (`errors="strict"`).
///
/// `tld` is the same optional hint [`detect`] takes, applied only on the
/// heuristic tier.
pub fn decode_strict<'a>(raw: &'a [u8], tld: Option<&str>) -> Result<Decoded<'a>, DecodeFailure> {
    let plan = plan(raw, tld);
    match plan.source {
        Source::Utf32 { body, order } => utf32_impl::decode_strict(body, order, UTF32_BOM_LEN)
            .map(|text| Decoded {
                text: Cow::Owned(text),
                encoding: plan.label,
            })
            .map_err(|err| DecodeFailure {
                encoding: plan.label,
                start: err.start(),
                end: err.end(),
                reason: err.reason(),
            }),
        // `Native` re-sniffs the very BOM `plan` matched, so it strips the same
        // marker and reports spans from the original input's first byte. The
        // label is `plan`'s canonical one, not the lowercase codec spelling
        // `utf16_impl` returns.
        Source::Utf16 => utf16_impl::decode_strict(raw, utf16_impl::ByteOrder::Native)
            .map(|(text, _resolved)| Decoded {
                text: Cow::Owned(text),
                encoding: plan.label,
            })
            .map_err(|(err, _resolved)| DecodeFailure {
                encoding: plan.label,
                start: err.start(),
                end: err.end(),
                reason: err.reason(),
            }),
        Source::Utf8(text) => Ok(Decoded {
            text: Cow::Borrowed(text),
            encoding: plan.label,
        }),
        Source::Utf8Bom => decode_impl::decode_strict(raw)
            .map(|text| Decoded {
                text: strip_utf8_bom(text),
                encoding: plan.label,
            })
            .map_err(|err| DecodeFailure {
                encoding: plan.label,
                start: err.start(),
                end: err.end(),
                reason: err.reason(),
            }),
        Source::Legacy(encoding) => decode_legacy_strict(raw, encoding, plan.label),
    }
}

/// Strict `encoding_rs` decode: the first malformed sequence stops the pass and
/// is reported with its exact byte span. `encoding_rs` reports the malformed
/// sequence's length and any lookahead it consumed separately, so both are
/// subtracted from the decoder's read position to delimit the malformed bytes.
fn decode_legacy_strict<'a>(
    raw: &'a [u8],
    encoding: &'static Encoding,
    label: &'static str,
) -> Result<Decoded<'a>, DecodeFailure> {
    let mut decoder = encoding.new_decoder_without_bom_handling();
    // Grow with the decoded output instead of reserving the decoder's
    // worst-case bound up front: a single-byte codec's UTF-8 ceiling is 3x the
    // input, and strict mode usually stops at the first malformed sequence, so
    // the theoretical maximum is not a good initial allocation for untrusted
    // input. Doubling keeps the total copying amortised O(n).
    let mut text = String::new();
    let mut pos = 0usize;
    loop {
        let (result, read) =
            decoder.decode_to_string_without_replacement(&raw[pos..], &mut text, true);
        pos += read;
        match result {
            DecoderResult::InputEmpty => {
                return Ok(Decoded {
                    text: Cow::Owned(text),
                    encoding: label,
                });
            }
            DecoderResult::OutputFull => text.reserve(text.capacity().max(1024)),
            DecoderResult::Malformed(len, lookahead) => {
                // `read` covers the malformed sequence and any bytes consumed
                // after it. Saturation keeps a future mid-stream buffer split
                // a clamped span instead of risking arithmetic underflow.
                let end = pos.saturating_sub(usize::from(lookahead));
                let start = end.saturating_sub(usize::from(len));
                return Err(DecodeFailure {
                    encoding: label,
                    start,
                    end,
                    reason: LEGACY_MALFORMED_REASON,
                });
            }
        }
    }
}

/// Decode `raw` with the same tier ladder as [`decode_strict`], substituting
/// U+FFFD for every malformed sequence (`errors="replace"`).
pub fn decode_replace<'a>(raw: &'a [u8], tld: Option<&str>) -> Decoded<'a> {
    let plan = plan(raw, tld);
    let text = match plan.source {
        Source::Utf32 { body, order } => {
            Cow::Owned(utf32_impl::decode_replace(body, order, UTF32_BOM_LEN))
        }
        Source::Utf16 => {
            Cow::Owned(utf16_impl::decode_replace(raw, utf16_impl::ByteOrder::Native).0)
        }
        Source::Utf8(text) => Cow::Borrowed(text),
        Source::Utf8Bom => strip_utf8_bom(decode_impl::decode_replace(raw)),
        Source::Legacy(encoding) => encoding.decode_without_bom_handling(raw).0,
    };
    Decoded {
        text,
        encoding: plan.label,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strict(raw: &[u8]) -> Result<(String, &'static str), DecodeFailure> {
        decode_strict(raw, None).map(|decoded| (decoded.text.into_owned(), decoded.encoding))
    }

    fn replace(raw: &[u8]) -> (String, &'static str) {
        let decoded = decode_replace(raw, None);
        (decoded.text.into_owned(), decoded.encoding)
    }

    #[test]
    fn empty_input_guesses_utf8() {
        assert_eq!(detect(b"", None), "UTF-8");
    }

    #[test]
    fn plain_ascii_guesses_utf8() {
        assert_eq!(detect(b"hello, plain ASCII text.", None), "UTF-8");
    }

    #[test]
    fn well_formed_utf8_with_multibyte_content_guesses_utf8() {
        assert_eq!(detect("café société 日本語".as_bytes(), None), "UTF-8");
    }

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        // A heuristic detector always answers
        // something for any byte string, valid UTF-8 or not.
        for raw in [
            &b"\xff\xfe\x00\x01"[..],
            &b"\x00\x00\x00\x00"[..],
            &(0u8..=255).collect::<Vec<u8>>()[..],
        ] {
            let _ = detect(raw, None);
        }
    }

    #[test]
    fn tld_hint_is_threaded_through_without_panicking() {
        let raw = b"\x82\xa0\x82\xa2\x82\xa4\x82\xa6\x82\xa8"; // Shift_JIS hiragana
        let without_hint = detect(raw, None);
        let with_hint = detect(raw, Some("jp"));
        // Both must be valid, non-empty guesses; the hint changing the
        // outcome on this specific ambiguous input is a bonus, not a
        // contract this test enforces (chardetng's disambiguation logic is
        // its own to evolve); the contract pinned here is "doesn't panic,
        // always returns a name".
        assert!(!without_hint.is_empty());
        assert!(!with_hint.is_empty());
    }

    #[test]
    fn tld_hint_never_panics_on_the_spellings_that_would_trip_the_crates_own_assert() {
        let raw = b"plain ascii text";
        for tld in [".jp", "JP", "Jp", "example.co.jp", "日本", ""] {
            let _ = detect(raw, Some(tld));
        }
    }

    #[test]
    fn windows_874_is_translated_to_the_python_codec_name() {
        // b'A\xa7\xa8', the exact hypothesis-shrunk input that surfaced this:
        // chardetng's WHATWG label "windows-874" is not a name Python's
        // codecs registry recognizes (it wants "cp874").
        assert_eq!(detect(b"A\xa7\xa8", None), "cp874");
    }

    #[test]
    fn empty_and_ascii_input_decode_as_utf8() {
        assert_eq!(strict(b"").unwrap(), (String::new(), "UTF-8"));
        assert_eq!(
            strict(b"hello, plain ASCII text.").unwrap(),
            ("hello, plain ASCII text.".to_string(), "UTF-8")
        );
    }

    #[test]
    fn valid_utf8_is_the_borrowed_fast_path() {
        let raw = "café société 日本語".as_bytes();
        let decoded = decode_strict(raw, None).unwrap();
        assert_eq!(decoded.encoding, "UTF-8");
        assert_eq!(decoded.text, "café société 日本語");
        assert!(matches!(decoded.text, Cow::Borrowed(_)));
    }

    #[test]
    fn a_utf8_bom_is_stripped_and_its_absence_changes_nothing() {
        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice("héllo".as_bytes());
        assert_eq!(strict(&raw).unwrap(), ("héllo".to_string(), "UTF-8"));
        // A bare BOM decodes to the empty string, not a U+FEFF character.
        assert_eq!(strict(b"\xef\xbb\xbf").unwrap().0, "");
        assert_eq!(replace(b"\xef\xbb\xbf"), (String::new(), "UTF-8"));
    }

    #[test]
    fn a_utf16_bom_selects_the_endianness_and_is_stripped() {
        let mut le = vec![0xFF, 0xFE];
        le.extend_from_slice(
            &"hi"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        );
        assert_eq!(strict(&le).unwrap(), ("hi".to_string(), "UTF-16LE"));
        let mut be = vec![0xFE, 0xFF];
        be.extend_from_slice(
            &"hi"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect::<Vec<_>>(),
        );
        assert_eq!(strict(&be).unwrap(), ("hi".to_string(), "UTF-16BE"));
    }

    #[test]
    fn a_utf32_le_bom_is_checked_before_the_utf16_le_bom() {
        // `FF FE 00 00` is both a UTF-32LE BOM and a UTF-16LE BOM followed by
        // U+0000: the four-byte marker has to win or the text decodes as a
        // NUL-prefixed UTF-16 string.
        let mut raw = vec![0xFF, 0xFE, 0x00, 0x00];
        raw.extend_from_slice(&('A' as u32).to_le_bytes());
        assert_eq!(strict(&raw).unwrap(), ("A".to_string(), "UTF-32LE"));
    }

    #[test]
    fn a_utf32_be_bom_decodes_big_endian() {
        let mut raw = vec![0x00, 0x00, 0xFE, 0xFF];
        raw.extend_from_slice(&('A' as u32).to_be_bytes());
        assert_eq!(strict(&raw).unwrap(), ("A".to_string(), "UTF-32BE"));
    }

    #[test]
    fn a_utf32_astral_scalar_survives_the_round_trip() {
        let mut raw = vec![0xFF, 0xFE, 0x00, 0x00];
        raw.extend_from_slice(&0x1F600u32.to_le_bytes());
        assert_eq!(strict(&raw).unwrap(), ("\u{1f600}".to_string(), "UTF-32LE"));
    }

    #[test]
    fn strict_utf32_failures_report_the_bom_bearing_span_and_cpython_reason() {
        // Truncated tail: the span starts at the incomplete unit (BOM included).
        let mut truncated = vec![0xFF, 0xFE, 0x00, 0x00];
        truncated.extend_from_slice(b"A\x00\x00\x00B");
        let failure = decode_strict(&truncated, None).unwrap_err();
        assert_eq!(
            (failure.encoding, failure.start, failure.end, failure.reason),
            ("UTF-32LE", 8, 9, "truncated data")
        );

        // Surrogate and out-of-range units each span their four bytes.
        let mut surrogate = vec![0xFF, 0xFE, 0x00, 0x00];
        surrogate.extend_from_slice(&0xD800u32.to_le_bytes());
        let failure = decode_strict(&surrogate, None).unwrap_err();
        assert_eq!(
            (failure.start, failure.end, failure.reason),
            (
                4,
                8,
                "code point in surrogate code point range(0xd800, 0xe000)"
            )
        );

        let mut out_of_range = vec![0xFF, 0xFE, 0x00, 0x00];
        out_of_range.extend_from_slice(&0x110000u32.to_le_bytes());
        let failure = decode_strict(&out_of_range, None).unwrap_err();
        assert_eq!(
            (failure.start, failure.end, failure.reason),
            (4, 8, "code point not in range(0x110000)")
        );
    }

    #[test]
    fn replace_emits_one_fffd_per_bad_unit_and_keeps_going() {
        let mut raw = vec![0xFF, 0xFE, 0x00, 0x00];
        raw.extend_from_slice(&('A' as u32).to_le_bytes());
        raw.extend_from_slice(&0xD800u32.to_le_bytes());
        raw.extend_from_slice(&('B' as u32).to_le_bytes());
        assert_eq!(replace(&raw), ("A\u{fffd}B".to_string(), "UTF-32LE"));
    }

    #[test]
    fn strict_utf16_failures_report_the_bom_bearing_span() {
        // FF FE, then U+D800 with nothing following: "unexpected end of data"
        // spans from the surrogate (offset 2) through the end.
        let raw = b"\xff\xfe\x00\xd8";
        let failure = decode_strict(raw, None).unwrap_err();
        assert_eq!(
            (failure.encoding, failure.start, failure.end, failure.reason),
            ("UTF-16LE", 2, 4, "unexpected end of data")
        );
    }

    #[test]
    fn strict_utf8_failures_report_the_bom_bearing_span() {
        // EF BB BF (3 bytes) then 0xFF: the BOM is valid UTF-8, so the span is
        // the offending byte in the caller's coordinates.
        let raw = b"\xef\xbb\xbf\xff";
        let failure = decode_strict(raw, None).unwrap_err();
        assert_eq!(
            (failure.encoding, failure.start, failure.end, failure.reason),
            ("UTF-8", 3, 4, "invalid start byte")
        );
    }

    #[test]
    fn legacy_tier_decodes_a_windows_1252_fixture() {
        // Contains 0x80 and 0x92, bytes no UTF-8 input can hold, so tier 2
        // cannot catch it; chardetng guesses windows-1252 for this shape.
        let raw = b"na\xefve caf\xe9 \x80 \x92 smart quotes";
        let (text, encoding) = strict(raw).unwrap();
        assert_eq!(encoding, "windows-1252");
        assert_eq!(text, "naïve café € ’ smart quotes");
    }

    #[test]
    fn legacy_tier_decodes_the_other_fixture_encodings() {
        // Clean multi-byte fixtures whose text alone is unambiguous enough for
        // the unhinted guess: each is its own encoding's byte string for the
        // text asserted (taken from the encoding's own round trip).
        assert_eq!(
            strict(b"\x93\xfa\x96\x7b\x8c\xea\x82\xcc\x83\x65\x83\x4c\x83\x58\x83\x67\x82\xc5\x82\xb7\x81\x42")
                .unwrap(),
            ("日本語のテキストです。".to_string(), "Shift_JIS")
        );
        assert_eq!(
            strict(b"\xd6\xd0\xce\xc4\xce\xc4\xb1\xbe\xb2\xe2\xca\xd4\xc4\xda\xc8\xdd\xa1\xa3")
                .unwrap(),
            ("中文文本测试内容。".to_string(), "GBK")
        );
        assert_eq!(
            strict(
                b"\xc7\xd1\xb1\xb9\xbe\xee\x20\xc5\xd8\xbd\xba\xc6\xae\xc0\xd4\xb4\xcf\xb4\xd9\x2e"
            )
            .unwrap(),
            ("한국어 텍스트입니다.".to_string(), "EUC-KR")
        );
    }

    #[test]
    fn legacy_strict_reports_the_exact_malformed_span() {
        // A Japanese Shift_JIS text with one invalid trailing byte. The hint
        // is what makes the guess deterministic here: an un-hinted detector
        // reads the stray 0xFF as plausible windows-1252 and decodes it as a
        // character, so only the hinted call reaches the multi-byte decoder
        // whose strict mode can fail.
        let mut raw = b"\x93\xfa\x96\x7b\x8c\xea\x82\xcc\x83\x65\x83\x4c\x83\x58\x83\x67\x82\xc5\x82\xb7\x81\x42"
            .to_vec();
        raw.push(0xFF);
        let failure = decode_strict(&raw, Some("jp")).unwrap_err();
        assert_eq!(failure.encoding, "Shift_JIS");
        assert_eq!((failure.start, failure.end), (22, 23));
        assert_eq!(failure.reason, LEGACY_MALFORMED_REASON);
    }

    #[test]
    fn a_long_legacy_decode_grows_its_output_buffer_and_stays_exact() {
        // Enough windows-1252 text to cross several `OutputFull` boundaries, so
        // the incremental growth path is exercised end to end rather than only
        // by the small fixtures above.
        let unit = b"na\xefve caf\xe9 \x80 \x92 ";
        let raw: Vec<u8> = unit
            .iter()
            .copied()
            .cycle()
            .take(unit.len() * 512)
            .collect();
        let (text, encoding) = strict(&raw).unwrap();
        assert_eq!(encoding, "windows-1252");
        assert_eq!(text, "naïve café € ’ ".repeat(512));
    }

    #[test]
    fn legacy_strict_excludes_decoder_lookahead_from_the_malformed_span() {
        // GBK: 81 30 81 starts a four-byte sequence, but 41 cannot terminate
        // it. encoding_rs reports Malformed(1, 2): only the first byte is
        // malformed, and the next two are reprocessed. The ASCII prefix first
        // crosses several output-buffer growth boundaries.
        let mut raw = vec![b'A'; 2048];
        raw.extend_from_slice(b"\x81\x30\x81\x41");
        let failure = decode_legacy_strict(&raw, encoding_rs::GBK, "GBK").unwrap_err();
        assert_eq!((failure.start, failure.end), (2048, 2049));
    }

    #[test]
    fn legacy_replace_substitutes_the_undecodable_byte_and_continues() {
        let mut raw = b"\x93\xfa\x96\x7b\x8c\xea\x82\xcc\x83\x65\x83\x4c\x83\x58\x83\x67\x82\xc5\x82\xb7\x81\x42"
            .to_vec();
        raw.push(0xFF);
        let decoded = decode_replace(&raw, Some("jp"));
        assert_eq!(decoded.encoding, "Shift_JIS");
        assert_eq!(decoded.text, "日本語のテキストです。\u{fffd}");
    }

    #[test]
    fn tld_hint_is_applied_to_the_heuristic_tier() {
        let raw = b"\x82\xa0\x82\xa2\x82\xa4\x82\xa6\x82\xa8"; // Shift_JIS hiragana
        let without_hint = decode_replace(raw, None);
        let with_hint = decode_replace(raw, Some("jp"));
        // The hint must not change the no-panic / valid-text contract, and it
        // must be accepted in every natural spelling.
        assert!(!without_hint.text.is_empty());
        assert_eq!(with_hint.text, decode_replace(raw, Some(".JP")).text);
    }

    #[test]
    fn pure_seven_bit_iso_2022_jp_fast_paths_to_utf8() {
        // An ISO-2022-JP escape sequence is pure ASCII: tier 2 decodes it as
        // UTF-8 verbatim, and a hint cannot override unambiguous bytes.
        let raw = b"\x1b$B$3$s$K$A$O\x1b(B";
        assert_eq!(
            strict(raw).unwrap(),
            (String::from_utf8(raw.to_vec()).unwrap(), "UTF-8")
        );
    }

    #[test]
    fn the_heuristic_sample_is_bounded_and_starts_before_the_first_non_ascii_byte() {
        let mut raw = vec![b'a'; 200 * 1024];
        raw[100 * 1024] = 0x80;
        let (sample, last) = chardet_sample(&raw);
        assert_eq!(sample.len(), CHARDET_SAMPLE_BYTES);
        assert_eq!(sample[0], b'a');
        assert_eq!(sample.as_ptr(), raw[100 * 1024 - 2..].as_ptr());
        // Truncated at the cap: `last` is false, so chardetng does not
        // finalize the prefix as EOF.
        assert!(!last);

        // Truncation exactly at the end of the input is not a truncation.
        let exact = vec![0x80; CHARDET_SAMPLE_BYTES];
        assert_eq!(chardet_sample(&exact), (&exact[..], true));

        // Short input: the whole buffer, unchanged, and genuinely last.
        assert_eq!(chardet_sample(b"abc"), (&b"abc"[..], true));
        assert_eq!(chardet_sample(b""), (&b""[..], true));
    }
}

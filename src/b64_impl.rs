//! RFC 4648 base64 of raw bytes (standard and URL-safe alphabets, padded or
//! unpadded): the pure-Rust core of
//! `tors.b64_encode_bytes` (an OCR content-addressing path: ~150ms of GIL-held
//! `base64.b64encode` at a 100MB document cap, the measured motivating case) and
//! `tors.b64_decode`
//! (the decode direction of the same content-addressing pair).
//!
//! Encode parity contract: `tors.b64_encode_bytes(raw)` equals
//! `base64.b64encode(raw).decode("ascii")` (standard alphabet, padded)
//! over arbitrary bytes, pinned over hypothesis-binary and an exhaustive
//! every-byte-value sweep on the Python side (tests/test_b64.py); the RFC 4648
//! §10 vectors below pin the same semantics crate-side without the stdlib.
//!
//! [`encode_with_options`] and [`decode_with_options`] add the two independent
//! axes RFC 4648 defines on top of that default: the alphabet (§4 standard vs
//! §5 URL-safe, which differ only in the symbols for 6-bit values 62 and 63) and
//! padding (encode: emit `=` or not; decode: require canonical padding or also
//! accept a wholly unpadded final quad). [`EncodeOptions::default`] and
//! [`DecodeOptions::default`] reproduce [`encode`] and [`decode`] exactly, so
//! the original pair is a spelling of the defaulted options, not a second
//! implementation. `DecodeOptions::strict_padding_bits` adds RFC 4648 §3.5's
//! canonical-final-symbol rule on top of those axes (the unused low bits of a
//! 2- or 3-symbol final quantum must be zero); it is off by default because
//! CPython's `binascii.a2b_base64`, whose behavior `decode` pins, accepts the
//! non-canonical spelling.
//! The stdlib is the encode-side oracle in all four modes
//! (`base64.b64encode` / `base64.urlsafe_b64encode`, with the trailing `=`
//! stripped for the unpadded spelling); on the decode side, Python 3.12-3.14
//! has no padding switch on `base64.b64decode`, Python 3.15's
//! `base64.b64decode(..., padded=False)` forbids padding altogether (raising
//! on `"Zg=="`) whereas tors's `padding=False` accepts both canonical padded
//! and wholly unpadded tails, and `urlsafe_b64decode` is a lenient
//! translated-alphabet wrapper, so the decode-side modes are pinned by the RFC
//! 4648 vectors, literal batteries, cross-alphabet rejection, and four-way
//! round-trip symmetry (tests/test_b64_decode.py).
//!
//! Decode parity contract: `tors.b64_decode(s, validate=...)` is
//! `base64.b64decode(s, validate=...)` over ASCII strings (results, raised
//! exception type, and messages; the exception is the real `binascii.Error`,
//! constructed by the pyo3 layer), pinned by the battery + differentials in
//! tests/test_b64_decode.py. `decode` is a line-for-line port of the
//! post-gh-145264 `binascii_a2b_base64_impl` (Modules/binascii.c on CPython's
//! 3.13 and 3.14 maintenance branches: identical there by the backports
//! 1f9958f9 / e31c5512; gh-145264, March 2026). The retarget is
//! security-motivated: the pre-fix machine (which CPython 3.12.x,
//! 3.13.0–3.13.13 and 3.14.0 run; measured on this box) stopped lenient
//! decoding at the first completed pad sequence and silently dropped the rest
//! of the input, a parser differential CPython fixed as a security issue; a
//! decoder that returns `b'f'` for `"Zg==Zg=="` on one interpreter and
//! `b'f\x06`'` on another is a version-dependent parser, which is exactly
//! what a content-addressing pair must never be. tors ships the fixed machine
//! on every interpreter it supports (output does not depend on the Python it
//! runs under), with the pre-fix stdlibs (and 3.10's entirely different regex
//! validator, which pre-dates the `strict_mode` machine) recorded as
//! documented divergences in the Python-side gate.
//!
//! What the fixed machine changes, both pinned crate-side and in the Python
//! battery (literals recorded on CPython 3.13.14, byte-identical on 3.15.0b2):
//!
//! * lenient mode ignores excess pads (RFC 4648 §3.3 "MAY ignore") and
//!   decodes data chars that follow a completed pad sequence, instead of
//!   truncating: `"Zg==Zg=="` → `b"f\x06\x60"`, `"Zm9vYg==Zg=="`
//!   → `b"foob\x06\x60"`. A stray mid-string pad at a quad boundary still
//!   starts a fresh quad (`Zm9v=Zg==` → `foof`).
//! * strict mode: a pad arriving at quad position 1 breaks to the end-of-input
//!   length error (`Z=g=` → count 1) instead of raising "Discontinuous
//!   padding" at the following data char; a third pad beyond a quad is
//!   "Excess padding" (`Zg===`) instead of "Excess data after padding"; a
//!   non-alphabet char after a completed pad sequence is "Only base64 data"
//!   (`Zm9vYg==\n`): the pad no longer ends the parse, so the non-alphabet
//!   check fires first. "Discontinuous padding" remains reachable (a data
//!   char after one pad at quad position 2, `Zg=g`), as does "Excess data
//!   after padding" (a data char after a completed quad of pads, `Zg==Z`),
//!   and "Leading padding" is now classified in-loop (`=` as the very first
//!   input char) rather than by a pre-loop check.
//! * Unchanged: the five distinct strict messages' exact text, the
//!   acceptance of non-canonical trailing bits (`Zh==` → `f`), the
//!   quad-position-1 count error's formula (emitted bytes / 3 × 4 + 1, both
//!   modes), and "Incorrect padding" for quad positions 2/3 whose pads do
//!   not complete the quad.
//!
//! The base64 crate's own `decode` could not be used here (unchanged from the
//! pre-fix decision): its default engine rejects non-canonical trailing bits
//! (`InvalidLastSymbol`), which CPython accepts, and its error taxonomy does
//! not map onto CPython's strict messages.
//!
//! Pure Rust, no pyo3 types: the criterion benches (benches/bytes.rs and
//! benches/text.rs) drive this path directly; the pyo3 wrapper in `lib.rs`
//! adds only the argument borrow, the ASCII/surrogate argument-boundary checks,
//! and the return marshalling (see the crate GIL model there).

use base64::Engine;

/// The base64 alphabet: RFC 4648 §4 (standard) or §5 (URL- and filename-safe).
///
/// The two alphabets differ only in the symbols for 6-bit values 62 and 63
/// (`+`/`/` against `-`/`_`); indices 0..=61 are identical.
///
/// `#[non_exhaustive]`: RFC 4648 defines no third alphabet, but a later
/// addition is additive rather than a SemVer break.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Alphabet {
    /// `A-Z a-z 0-9 + /`: what `base64.b64encode` emits.
    #[default]
    Standard,
    /// `A-Z a-z 0-9 - _`: what `base64.urlsafe_b64encode` emits, safe to place
    /// verbatim in a URL path/query or a JWT segment.
    UrlSafe,
}

/// Whether a decode requires the canonical `=` padding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodePadding {
    /// Every final quad must be complete: fully padded (`"Zg=="`) or full
    /// (`"Zm9v"`). An unpadded tail (`"Zg"`, `"Zm9vYg"`) is
    /// [`DecodeError::IncorrectPadding`], exactly as the stdlib rejects it.
    #[default]
    Required,
    /// Also accept a wholly unpadded final quad (`"Zg"`, `"Zm9vYg"`), beside
    /// the canonical padded spelling. Partial padding (`"Zg="`) stays
    /// [`DecodeError::IncorrectPadding`] and a 1-mod-4 length stays
    /// [`DecodeError::InvalidCharCount`]: only omitted padding is added.
    Optional,
}

/// The knobs of [`encode_with_options`].
///
/// Construct it with [`Default`] and override the fields: the struct is
/// non-exhaustive, so other crates cannot build it with a literal (additive
/// fields stay SemVer-safe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodeOptions {
    /// Which of RFC 4648's two 64-symbol alphabets to emit.
    pub alphabet: Alphabet,
    /// Emit the canonical `=` padding (every output length is a multiple of
    /// 4), or omit it (RFC 4648 §3.2's unused-bit count becomes implicit).
    pub padding: bool,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            alphabet: Alphabet::Standard,
            padding: true,
        }
    }
}

/// The knobs of [`decode_with_options`].
///
/// Construct it with [`Default`] and override the fields (non-exhaustive, same
/// additive-safety rule as [`EncodeOptions`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeOptions {
    /// Reject any non-alphabet character instead of discarding it, and classify
    /// structural padding errors: [`decode`]'s `strict` argument.
    pub strict: bool,
    /// Which alphabet the symbols are read from.
    pub alphabet: Alphabet,
    /// Whether the canonical `=` padding is required.
    pub padding: DecodePadding,
    /// Require RFC 4648 §3.5's unused trailing bits to be zero: reject a
    /// non-canonical final symbol (`"Zh=="`, `"Zm9="`, `"Zh"`) with
    /// [`DecodeError::IncorrectPadding`] instead of decoding it, and reject a
    /// padded quantum mid-stream the same way (lenient mode resumes the quad,
    /// so `"Zh==Zg=="` would otherwise consume the non-canonical bits as
    /// data). Canonicality is checked at the completing pad before later input
    /// is classified, so with `strict_padding_bits = true` inputs like
    /// `"Zh==Z"`, `"Zh==\n"`, and `"Zh==="` return
    /// [`DecodeError::IncorrectPadding`] (`"Incorrect padding"`) instead of
    /// trailing-input errors. Off by default, matching the stdlib's acceptance
    /// of the non-canonical spelling.
    pub strict_padding_bits: bool,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            strict: true,
            alphabet: Alphabet::Standard,
            padding: DecodePadding::Required,
            strict_padding_bits: false,
        }
    }
}

/// RFC 4648 standard-alphabet, padded base64 of `raw`, exactly
/// `base64.b64encode(raw).decode("ascii")`: [`encode_with_options`] under
/// [`EncodeOptions::default`]. The base64 crate's preconfigured `STANDARD`
/// engine is precisely this combination (standard alphabet + `PAD`), verified in
/// its source for both 0.22 and 0.23 (the 0.23 release notes list no encode-side
/// changes), so there is nothing of our own to get wrong here: the parity pins in
/// tests/test_b64.py are the contract's proof.
pub fn encode(raw: &[u8]) -> String {
    encode_with_options(raw, EncodeOptions::default())
}

/// `raw` encoded under `options`: one of the base64 crate's four preconfigured
/// engines (the two alphabets crossed with padding on/off), each of which is
/// the corresponding stdlib expression (`base64.b64encode`,
/// `base64.urlsafe_b64encode`, and the same output with the trailing `=`
/// stripped).
pub fn encode_with_options(raw: &[u8], options: EncodeOptions) -> String {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let engine = match (options.alphabet, options.padding) {
        (Alphabet::Standard, true) => &STANDARD,
        (Alphabet::Standard, false) => &STANDARD_NO_PAD,
        (Alphabet::UrlSafe, true) => &URL_SAFE,
        (Alphabet::UrlSafe, false) => &URL_SAFE_NO_PAD,
    };
    engine.encode(raw)
}

/// The error shapes of CPython's post-gh-145264 `binascii.a2b_base64`: one
/// variant per distinct message, `message()` rendering each exactly as the
/// stdlib raises it (the pyo3 layer attaches these to the real
/// `binascii.Error` class, so `str(exc)` matches byte-for-byte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Strict mode, `=` as the very first input char (`====`):
    /// "Leading padding not allowed" (classified in-loop by position in the
    /// post-fix machine; the pre-fix machine pre-checked position 0).
    LeadingPadding,
    /// Strict mode, any other pad the machine rejects (a pad at a quad
    /// boundary mid-string, `Zm9v=`, or a third pad beyond a quad, `Zg===`):
    /// "Excess padding not allowed".
    ExcessPadding,
    /// Strict mode, any non-alphabet char (whitespace included):
    /// "Only base64 data is allowed".
    OnlyBase64Data,
    /// Strict mode, a data char after one pad at quad position 2 (`Zg=g`):
    /// "Discontinuous padding not allowed". (A pad at quad position 1 no
    /// longer lands here post-fix; it breaks to the count error below.)
    DiscontinuousPadding,
    /// Strict mode, a data char after a completed quad of pads (`Zg==Z`):
    /// "Excess data after padding".
    ExcessDataAfterPadding,
    /// End of input with one unmatched data char (both modes): the count is
    /// the emitted bytes' complete quads × 4 + 1. Post-fix this is also where
    /// a strict pad at quad position 1 lands (`Z=g=`, `Z==g=`).
    InvalidCharCount(usize),
    /// End of input with 2 or 3 data chars in the final quad whose present
    /// pads do not complete it (both modes): "Incorrect padding". Under
    /// [`DecodePadding::Optional`] that is a *partially* padded tail only; a
    /// wholly unpadded tail is accepted.
    IncorrectPadding,
}

impl DecodeError {
    /// The exact `str()` of the `binascii.Error` CPython raises for this
    /// shape, recorded on 3.13.14, re-verified per CI leg by the
    /// Python-side battery's live differential against the running stdlib
    /// (where that stdlib has the fix).
    pub fn message(&self) -> String {
        match self {
            DecodeError::LeadingPadding => "Leading padding not allowed".to_string(),
            DecodeError::ExcessPadding => "Excess padding not allowed".to_string(),
            DecodeError::OnlyBase64Data => "Only base64 data is allowed".to_string(),
            DecodeError::DiscontinuousPadding => "Discontinuous padding not allowed".to_string(),
            DecodeError::ExcessDataAfterPadding => "Excess data after padding".to_string(),
            DecodeError::InvalidCharCount(n) => format!(
                "Invalid base64-encoded string: number of data characters ({n}) \
                 cannot be 1 more than a multiple of 4"
            ),
            DecodeError::IncorrectPadding => "Incorrect padding".to_string(),
        }
    }
}

/// RFC 4648 §4: the standard 64-symbol alphabet.
const STANDARD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 §5: the URL- and filename-safe 64-symbol alphabet, identical to
/// [`STANDARD_ALPHABET`] except for the last two symbols (`-`/`_`).
const URL_SAFE_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The a2b decode table (value 0..=63 for `alphabet`, 0xFF for everything
/// else), built as a const fn so each alphabet appears literally (a hand-written
/// 256-entry table is the classic place to mistype one entry).
const fn a2b_table(alphabet: &[u8; 64]) -> [u8; 256] {
    let mut table = [0xFFu8; 256];
    let mut i = 0;
    while i < 64 {
        table[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    table
}

static A2B_STANDARD_TABLE: [u8; 256] = a2b_table(STANDARD_ALPHABET);
static A2B_URLSAFE_TABLE: [u8; 256] = a2b_table(URL_SAFE_ALPHABET);

/// A line-for-line port of the post-gh-145264 `binascii_a2b_base64_impl`
/// (Modules/binascii.c, CPython 3.13/3.14 branches); see the module docs for
/// the parity contract and the retarget's security rationale. The caller
/// guarantees `s` is ASCII (the pyo3 wrapper enforces `base64.b64decode`'s
/// str contract first), so bytes == chars here. [`decode_with_options`] under
/// [`DecodeOptions::default`]: standard alphabet, canonical padding required.
pub fn decode(s: &str, strict: bool) -> Result<Vec<u8>, DecodeError> {
    decode_with_options(
        s,
        DecodeOptions {
            strict,
            ..DecodeOptions::default()
        },
    )
}

/// `s` decoded under `options`: the same machine as [`decode`], reading the
/// alphabet's a2b table and only relaxing the end-of-input padding check when
/// [`DecodePadding::Optional`] asks for it.
pub fn decode_with_options(s: &str, options: DecodeOptions) -> Result<Vec<u8>, DecodeError> {
    let ascii = s.as_bytes();
    let table: &[u8; 256] = match options.alphabet {
        Alphabet::Standard => &A2B_STANDARD_TABLE,
        Alphabet::UrlSafe => &A2B_URLSAFE_TABLE,
    };
    let strict = options.strict;
    let strict_padding_bits = options.strict_padding_bits;
    let mut out: Vec<u8> = Vec::with_capacity(ascii.len() / 4 * 3 + 3);
    let mut quad_pos: usize = 0;
    let mut leftchar: u8 = 0;
    // usize, not u8/int: a lenient-mode input can run hundreds of '=' through
    // quads (each ignored per RFC 4648 §3.3) without any gate firing, and the
    // count must not wrap where CPython's `int pads` does not.
    let mut pads: usize = 0;

    for (i, &ch) in ascii.iter().enumerate() {
        if ch == b'=' {
            pads += 1;
            if quad_pos >= 2 && quad_pos + pads <= 4 {
                // A pad completing the current quad (positions 2/3). The
                // unused low bits of that final symbol must be zero under
                // RFC 4648 §3.5. Checked at the completing pad rather than
                // only at end of input because lenient mode resumes the quad
                // with later data (`"Zh==Zg=="`), which would otherwise fold
                // the non-canonical bits into the next byte.
                if quad_pos + pads == 4 && strict_padding_bits && leftchar != 0 {
                    return Err(DecodeError::IncorrectPadding);
                }
                continue;
            }
            // RFC 4648 §3.3: a pad before the end of the encoded data and
            // excess pads may be ignored. Lenient mode does exactly that, and
            // (the gh-145264 change) decoding continues with later data
            // chars instead of truncating at the first pad sequence.
            if !strict {
                continue;
            }
            if quad_pos == 1 {
                // CPython breaks to "set an error below": the end-of-input
                // count error, not a padding classification.
                break;
            }
            return Err(if quad_pos == 0 && i == 0 {
                DecodeError::LeadingPadding
            } else {
                DecodeError::ExcessPadding
            });
        }

        let val = table[ch as usize];
        if val >= 64 {
            if strict {
                return Err(DecodeError::OnlyBase64Data);
            }
            continue; // lenient: discard any non-alphabet char, whitespace included
        }

        // A data char while pads are pending (strict only; lenient resets
        // below and decodes on, the resumption rule): whether the pads had
        // completed the quad decides the message.
        if pads > 0 && strict {
            return Err(if quad_pos + pads == 4 {
                DecodeError::ExcessDataAfterPadding
            } else {
                DecodeError::DiscontinuousPadding
            });
        }
        pads = 0;

        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = val;
            }
            1 => {
                quad_pos = 2;
                out.push((leftchar << 2) | (val >> 4));
                leftchar = val & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push((leftchar << 4) | (val >> 2));
                leftchar = val & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((leftchar << 6) | val);
                leftchar = 0;
            }
        }
    }

    if quad_pos == 1 {
        // Mode-independent, and post-fix also the destination of a strict pad
        // at quad position 1: the count comes from the emitted bytes
        // (complete quads × 4 + 1), exactly as CPython's PyErr_Format
        // argument does.
        return Err(DecodeError::InvalidCharCount(out.len() / 3 * 4 + 1));
    }
    if strict_padding_bits && leftchar != 0 {
        // The accepted unpadded tail (`DecodePadding::Optional`, `"Zh"`) is
        // still a final quantum under RFC 4648 §3.5; a padded tail was
        // checked at its completing pad above, and `quad_pos == 1` returned as
        // the count error, where `leftchar` holds a whole symbol rather than
        // unused bits.
        return Err(DecodeError::IncorrectPadding);
    }
    if quad_pos != 0 && quad_pos + pads < 4 {
        // Quad positions 2/3 whose pads do not complete the quad: an
        // unpadded tail under `DecodePadding::Optional` is the one accepted
        // shape (its 2 or 3 symbols already emitted every complete byte), so
        // only a partial pad keeps this an error. A 1-mod-4 tail was handled
        // above, in both padding modes.
        let reject_incomplete = match options.padding {
            DecodePadding::Required => true,
            DecodePadding::Optional => pads != 0,
        };
        if reject_incomplete {
            return Err(DecodeError::IncorrectPadding);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_the_rfc_4648_section_10_vectors_verbatim() {
        // The RFC's own test vectors, pinned literally so a wrong alphabet or
        // padding wiring cannot hide behind parity with the stdlib alone.
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, expected) in vectors {
            assert_eq!(&encode(raw), expected, "mismatch for {expected}");
        }
    }

    #[test]
    fn encodes_the_padding_shape_for_each_input_length_mod_three() {
        // 1 byte -> "==", 2 bytes -> "=", 0 mod 3 -> none: the padding shapes are
        // the parity cases the Python sweep tests stress, pinned directly against
        // the stdlib's own output for these exact inputs.
        assert_eq!(&encode(&[0xff]), "/w==");
        assert_eq!(&encode(&[0xff, 0xff]), "//8=");
        assert_eq!(&encode(&[0xff, 0xff, 0xff]), "////");
        assert_eq!(&encode(&[0xff, 0xff, 0xff, 0xff]), "/////w==");
    }

    #[test]
    fn encodes_a_four_byte_utf8_emoji_to_its_known_encoding() {
        // U+1F600 as UTF-8 bytes: a known-answer vector outside pure ASCII.
        assert_eq!(&encode("\u{1f600}".as_bytes()), "8J+YgA==");
    }

    #[test]
    fn output_is_always_standard_alphabet_plus_padding() {
        for byte in 0..=255u8 {
            let encoded = encode(&[byte]);
            assert_eq!(encoded.len(), 4);
            assert!(
                encoded[..2]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
            );
            assert_eq!(&encoded[2..], "==");
        }
    }

    // --- decode: the measured post-gh-145264 battery (see the module docs) ---
    //
    // (input, strict, expected): expected is Ok(bytes) or Err(variant), with
    // InvalidCharCount carrying the stdlib's interpolated count. Every row was
    // recorded from a real post-fix `base64.b64decode` (CPython 3.13.14,
    // cross-verified byte-identical on 3.15.0b2) before this retarget existed
    // and is re-verified against the running interpreter by
    // tests/test_b64_decode.py on every CI leg whose stdlib has the fix.

    #[test]
    fn decode_decodes_the_valid_battery_in_both_modes() {
        let cases: &[(&str, Result<&[u8], DecodeError>)] = &[
            ("", Ok(b"")),
            ("Zm9vYmFy", Ok(b"foobar")),
            ("Zg==", Ok(b"f")),
            ("Zm9=", Ok(b"fo")),
            // Non-canonical trailing bits: accepted (the base64 crate's default
            // engine would reject `Zh==`; this is the reason the port exists).
            ("Zh==", Ok(b"f")),
            ("ABCDEFGH", Ok(b"\x00\x10\x83\x10Q\x87")),
        ];
        for (s, expected) in cases {
            for &strict in &[true, false] {
                assert_eq!(
                    decode(s, strict),
                    expected.clone().map(<[u8]>::to_vec),
                    "mismatch for {s:?} strict={strict}"
                );
            }
        }
    }

    #[test]
    fn decode_strict_mode_raises_each_of_the_five_distinct_messages() {
        let cases: &[(&str, DecodeError)] = &[
            ("====", DecodeError::LeadingPadding),
            ("=====", DecodeError::LeadingPadding),
            ("Zm9v=", DecodeError::ExcessPadding),
            ("Zm9v=Zg==", DecodeError::ExcessPadding),
            // A third pad beyond a complete quad: post-fix this is "Excess
            // padding" (the completed quad no longer ends the parse).
            ("Zg===", DecodeError::ExcessPadding),
            ("Zm9vYg===", DecodeError::ExcessPadding),
            ("Zm9vYg====", DecodeError::ExcessPadding),
            ("Zm9v!", DecodeError::OnlyBase64Data),
            ("Zm 9v\nYg==", DecodeError::OnlyBase64Data),
            // The non-alphabet check fires before the pending-pads check, so a
            // newline after a pad is "Only base64 data is allowed", and
            // post-fix a newline after a completed pad sequence is too (the
            // pad no longer ends the parse).
            ("Zm9vYg=\n=", DecodeError::OnlyBase64Data),
            ("Zm9vYg==\n", DecodeError::OnlyBase64Data),
            ("Zg==\n", DecodeError::OnlyBase64Data),
            // A pad at quad position 1: post-fix the end-of-input count error,
            // not "Discontinuous padding" (which now needs a data char after
            // one pad at quad position 2).
            ("Z=g=", DecodeError::InvalidCharCount(1)),
            ("Z==g=", DecodeError::InvalidCharCount(1)),
            ("Zg=g", DecodeError::DiscontinuousPadding),
            // A data char after a completed quad of pads.
            ("Zg==Z", DecodeError::ExcessDataAfterPadding),
            ("Zg==Zg==", DecodeError::ExcessDataAfterPadding),
            ("Zm9vYg==Zg==", DecodeError::ExcessDataAfterPadding),
            ("Zm9vYg==Zm9vYg==", DecodeError::ExcessDataAfterPadding),
        ];
        for &(s, ref expected) in cases {
            assert_eq!(decode(s, true).as_ref().unwrap_err(), expected, "for {s:?}");
        }
    }

    #[test]
    fn decode_strict_messages_render_byte_identically_to_the_stdlib() {
        // The exact str() a caller's handlers and logs match on, pinned
        // literally, not just as variants.
        assert_eq!(
            decode("Zm9v!", true).unwrap_err().message(),
            "Only base64 data is allowed"
        );
        assert_eq!(
            decode("Zm9v=", true).unwrap_err().message(),
            "Excess padding not allowed"
        );
        assert_eq!(
            decode("Zg===", true).unwrap_err().message(),
            "Excess padding not allowed"
        );
        assert_eq!(
            decode("Zg=g", true).unwrap_err().message(),
            "Discontinuous padding not allowed"
        );
        assert_eq!(
            decode("====", true).unwrap_err().message(),
            "Leading padding not allowed"
        );
        assert_eq!(
            decode("Zg==Zg==", true).unwrap_err().message(),
            "Excess data after padding"
        );
        assert_eq!(
            decode("Zg=", true).unwrap_err().message(),
            "Incorrect padding"
        );
    }

    #[test]
    fn decode_reports_the_interpolated_data_char_count_from_emitted_bytes() {
        // quad_pos == 1 at end of input: count = complete quads × 4 + 1, in
        // both modes (padding does not rescue a 1-data-char quad; a lenient
        // run of pads after one data char never resumes, so qp is still 1).
        for &(s, count) in &[
            ("Z", 1),
            ("Zm9vY", 5),
            ("Z==", 1),
            ("A=", 1),
            ("Zm9vYmFyZ", 9),
        ] {
            for &strict in &[true, false] {
                assert_eq!(
                    decode(s, strict),
                    Err(DecodeError::InvalidCharCount(count)),
                    "for {s:?} strict={strict}"
                );
            }
        }
        // strict-only: a pad arriving at quad position 1 breaks to this same
        // count error (the post-fix change); the lenient spelling of the
        // same inputs ignores the pads and the following data char resumes
        // the quad, so it fails with "Incorrect padding" instead (pinned in
        // the lenient battery below).
        for &(s, count) in &[("Z=g=", 1), ("Z==g=", 1)] {
            assert_eq!(
                decode(s, true),
                Err(DecodeError::InvalidCharCount(count)),
                "for {s:?}"
            );
            assert_eq!(
                decode(s, false),
                Err(DecodeError::IncorrectPadding),
                "for {s:?}"
            );
        }
        assert_eq!(
            decode("Z", true).unwrap_err().message(),
            "Invalid base64-encoded string: number of data characters (1) cannot be \
             1 more than a multiple of 4"
        );
    }

    #[test]
    fn decode_lenient_mode_discards_non_alphabet_and_decodes_past_padding() {
        // The gh-145264 fix itself: excess pads are ignored and later data
        // chars decode, where the pre-fix machine silently dropped everything
        // after the first completed pad sequence.
        let cases: &[(&str, Result<&[u8], DecodeError>)] = &[
            ("Zm9v!", Ok(b"foo")),
            ("Zm 9v\nYg==", Ok(b"foob")),
            ("Zm9vYg=\n=", Ok(b"foob")),
            ("Zg==\n", Ok(b"f")),
            // Data after a completed pad sequence is decoded, not dropped.
            ("Zg==Zg==", Ok(b"f\x06`")),
            ("Zg==!Zg==", Ok(b"f\x06`")),
            ("Zg==Zg==Zg==", Ok(b"f\x06`f")),
            ("Zm9vYg==Zg==", Ok(b"foob\x06`")),
            ("Zm9vYg==Zm9vYg==", Ok(b"foob\x06f\xf6\xf6 ")),
            ("====", Ok(b"")),
            ("=====", Ok(b"")),
            // A stray mid-string pad at a quad boundary starts a fresh quad.
            ("Zm9v=", Ok(b"foo")),
            ("Zm9v=Zg==", Ok(b"foof")),
            ("Zg===", Ok(b"f")),
            ("Zm9vYm E=", Ok(b"fooba")),
            // quad_pos 2/3 at end of input is still "Incorrect padding",
            // including the lenient spelling of a pad at quad position 1
            // whose data char resumes the quad (`Z=g=`, `Z==g=`).
            ("Zg=", Err(DecodeError::IncorrectPadding)),
            ("Zm9vYg", Err(DecodeError::IncorrectPadding)),
            ("Z=g=", Err(DecodeError::IncorrectPadding)),
            ("Z==g=", Err(DecodeError::IncorrectPadding)),
            // A 1-data-char quad is the count error even in lenient mode
            // (the pads after it are ignored, never resumed).
            ("Z==", Err(DecodeError::InvalidCharCount(1))),
            ("A=", Err(DecodeError::InvalidCharCount(1))),
        ];
        for (s, expected) in cases {
            assert_eq!(
                decode(s, false),
                expected.clone().map(<[u8]>::to_vec),
                "mismatch for {s:?} lenient"
            );
        }
    }

    #[test]
    fn decode_round_trips_every_encode_and_handles_very_long_pad_runs() {
        // The pair's own round trip at every residue mod 3 up to 64 bytes.
        for length in 0..=64u32 {
            let raw: Vec<u8> = (0..length).map(|i| ((i * 251 + 7) % 256) as u8).collect();
            let s = encode(&raw);
            assert_eq!(decode(&s, true), Ok(raw));
        }
        // 300 '=' through lenient quads must not wrap any counter (the port
        // uses usize where CPython's C uses int): every pad is ignored and
        // the count error quad_pos-1 fires on the byte 'Z', never here.
        assert_eq!(decode(&"=".repeat(300), false), Ok(Vec::new()));
        // ...and strict still classifies the very first one as leading padding.
        assert_eq!(
            decode(&"=".repeat(300), true),
            Err(DecodeError::LeadingPadding)
        );
    }

    // --- the two orthogonal option axes: alphabet (§4/§5) and padding ---

    /// The two alphabet-distinguishing 6-bit values: 62 and 63, `+`/`/` in the
    /// standard alphabet and `-`/`_` in the URL-safe one.
    const ALPHABET_PROBE: &[u8] = b"\xfb\xff\xbf";

    fn options(urlsafe: bool, padding: bool) -> EncodeOptions {
        EncodeOptions {
            alphabet: if urlsafe {
                Alphabet::UrlSafe
            } else {
                Alphabet::Standard
            },
            padding,
        }
    }

    #[test]
    fn encode_with_options_selects_the_expected_alphabet_and_padding() {
        // RFC 4648 §10's shared vectors (identical under both alphabets) plus a
        // probe that lands on values 62/63, where the alphabets differ.
        let vectors: &[(&[u8], &str, &str, &str, &str)] = &[
            (b"", "", "", "", ""),
            (b"f", "Zg==", "Zg", "Zg==", "Zg"),
            (b"fo", "Zm8=", "Zm8", "Zm8=", "Zm8"),
            (b"foo", "Zm9v", "Zm9v", "Zm9v", "Zm9v"),
            (b"foob", "Zm9vYg==", "Zm9vYg", "Zm9vYg==", "Zm9vYg"),
        ];
        // The probe's spellings are written out separately: its point is the
        // two-symbol difference, which a shared vector row would hide.
        assert_eq!(
            encode_with_options(ALPHABET_PROBE, options(false, true)),
            "+/+/"
        );
        assert_eq!(
            encode_with_options(ALPHABET_PROBE, options(false, false)),
            "+/+/"
        );
        assert_eq!(
            encode_with_options(ALPHABET_PROBE, options(true, true)),
            "-_-_"
        );
        assert_eq!(
            encode_with_options(ALPHABET_PROBE, options(true, false)),
            "-_-_"
        );
        for &(raw, standard_pad, standard_no_pad, urlsafe_pad, urlsafe_no_pad) in vectors {
            assert_eq!(encode_with_options(raw, options(false, true)), standard_pad);
            assert_eq!(
                encode_with_options(raw, options(false, false)),
                standard_no_pad
            );
            assert_eq!(encode_with_options(raw, options(true, true)), urlsafe_pad);
            assert_eq!(
                encode_with_options(raw, options(true, false)),
                urlsafe_no_pad
            );
        }
    }

    #[test]
    fn default_options_reproduce_the_original_pair() {
        for length in 0..=64u32 {
            let raw: Vec<u8> = (0..length).map(|i| ((i * 251 + 7) % 256) as u8).collect();
            let encoded = encode(&raw);
            assert_eq!(encoded, encode_with_options(&raw, EncodeOptions::default()));
            assert_eq!(
                decode(&encoded, true),
                decode_with_options(&encoded, DecodeOptions::default())
            );
        }
        for s in ["Zm9v!", "Zg", "Zg==Z"] {
            assert_eq!(
                decode(s, true),
                decode_with_options(s, DecodeOptions::default()),
                "default options changed strict/padding behavior for {s:?}"
            );
        }
    }

    #[test]
    fn decode_reads_each_alphabet_and_rejects_the_other() {
        // Each alphabet decodes its own symbols; the other alphabet's 62/63
        // symbols are non-alphabet characters, so strict mode classifies them
        // and lenient mode discards them (all four are non-alphabet here, so
        // nothing is left to decode).
        let urlsafe = DecodeOptions {
            alphabet: Alphabet::UrlSafe,
            ..DecodeOptions::default()
        };
        assert_eq!(
            decode_with_options("-_-_", urlsafe),
            Ok(ALPHABET_PROBE.to_vec())
        );
        assert_eq!(
            decode_with_options("+/+/", urlsafe),
            Err(DecodeError::OnlyBase64Data)
        );
        assert_eq!(decode("-_-_", true), Err(DecodeError::OnlyBase64Data));
        assert_eq!(decode("+/+/", true), Ok(ALPHABET_PROBE.to_vec()));
        let lenient_urlsafe = DecodeOptions {
            strict: false,
            ..urlsafe
        };
        assert_eq!(decode_with_options("+/+/", lenient_urlsafe), Ok(Vec::new()));
    }

    #[test]
    fn optional_padding_accepts_a_whole_unpadded_tail() {
        let optional = DecodeOptions {
            padding: DecodePadding::Optional,
            ..DecodeOptions::default()
        };
        let cases: &[(&str, &[u8])] = &[
            ("", b""),
            ("Zg", b"f"),
            ("Zm8", b"fo"),
            ("Zm9vYg", b"foob"),
            ("Zm9vYmE", b"fooba"),
            // Non-canonical trailing bits stay accepted, as in `Zh==`.
            ("Zh", b"f"),
            // The canonically padded spellings are accepted beside them.
            ("Zg==", b"f"),
            ("Zm9vYg==", b"foob"),
            ("Zm9vYmE=", b"fooba"),
        ];
        for &(s, expected) in cases {
            assert_eq!(
                decode_with_options(s, optional),
                Ok(expected.to_vec()),
                "for {s:?}"
            );
        }
    }

    #[test]
    fn optional_padding_still_rejects_partial_padding_and_one_mod_four() {
        let optional = DecodeOptions {
            padding: DecodePadding::Optional,
            ..DecodeOptions::default()
        };
        for &(s, ref expected) in &[
            ("Zg=", DecodeError::IncorrectPadding),
            ("Zm9vYg=", DecodeError::IncorrectPadding),
            ("Z", DecodeError::InvalidCharCount(1)),
            ("Zm9vY", DecodeError::InvalidCharCount(5)),
            ("Z==", DecodeError::InvalidCharCount(1)),
        ] {
            assert_eq!(
                decode_with_options(s, optional),
                Err(expected.clone()),
                "for {s:?}"
            );
        }
        // Optional padding is not an escape hatch from the structural checks:
        // every strict padding classification keeps firing in strict mode, and
        // the lenient mode keeps its own two end-of-input errors.
        for &(s, ref expected) in &[
            ("====", DecodeError::LeadingPadding),
            ("Zm9v=", DecodeError::ExcessPadding),
            ("Zg===", DecodeError::ExcessPadding),
            ("Zg=g", DecodeError::DiscontinuousPadding),
            ("Zg==Z", DecodeError::ExcessDataAfterPadding),
        ] {
            assert_eq!(
                decode_with_options(s, optional),
                Err(expected.clone()),
                "for {s:?}"
            );
        }
        let lenient_optional = DecodeOptions {
            strict: false,
            ..optional
        };
        assert_eq!(
            decode_with_options("Zg=", lenient_optional),
            Err(DecodeError::IncorrectPadding)
        );
        assert_eq!(
            decode_with_options("Zm9vY", lenient_optional),
            Err(DecodeError::InvalidCharCount(5))
        );
    }

    // --- RFC 4648 §3.5: canonical final-symbol padding bits ---

    /// The base64 crate's answer for the same decode mode, used as the oracle
    /// for the strict-padding-bits flag.
    ///
    /// `Required` accepts only the fully padded spelling, so the padded-only
    /// engine is the exact oracle. `Optional` accepts either spelling, so the
    /// padded-only then unpadded-only engine is tried in turn. (The crate's
    /// `PAD_INDIFFERENT` engines are *not* this oracle: they also tolerate the
    /// partial padding tors rejects, such as `"AA="`.)
    fn base64_crate_decode(
        s: &str,
        options: DecodeOptions,
    ) -> Result<Vec<u8>, base64::DecodeError> {
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        let (padded, unpadded) = match options.alphabet {
            Alphabet::Standard => (&STANDARD, &STANDARD_NO_PAD),
            Alphabet::UrlSafe => (&URL_SAFE, &URL_SAFE_NO_PAD),
        };
        match options.padding {
            DecodePadding::Required => padded.decode(s),
            DecodePadding::Optional => padded.decode(s).or_else(|_| unpadded.decode(s)),
        }
    }

    /// Ok/Err agreement over arbitrary shapes: both decoders reject malformed
    /// input for their own reasons, so only the acceptance set and the decoded
    /// bytes are compared.
    fn assert_strict_bits_parity(s: &str, options: DecodeOptions) {
        let ours = decode_with_options(s, options);
        let theirs = base64_crate_decode(s, options);
        match (ours, theirs) {
            (Ok(decoded), Ok(oracle_decoded)) => assert_eq!(
                decoded, oracle_decoded,
                "decoded bytes disagree with the base64 crate for {s:?}"
            ),
            (Err(_), Err(_)) => {}
            (ours, theirs) => panic!(
                "strict_padding_bits disagrees with the base64 crate for {s:?}: \
                 tors={ours:?} base64={theirs:?}"
            ),
        }
    }

    #[test]
    fn strict_padding_bits_agrees_with_the_base64_crate_for_every_final_symbol() {
        // A canonical prefix per tail length: `Z` leaves 4 unused bits in the
        // second symbol, `Zm` leaves 2 in the third. Each of the alphabet's 64
        // members then fills the symbol that carries those bits, so every
        // canonical and non-canonical final symbol is exercised on the only
        // shapes where a rejection can mean nothing but non-zero trailing
        // bits.
        let shapes: &[(&str, &str)] = &[("Z", "=="), ("Zm", "=")];
        for &(symbols, alphabet) in &[
            (STANDARD_ALPHABET, Alphabet::Standard),
            (URL_SAFE_ALPHABET, Alphabet::UrlSafe),
        ] {
            for &symbol in symbols.iter() {
                let symbol = char::from(symbol);
                for &(prefix, suffix) in shapes {
                    let padded = format!("{prefix}{symbol}{suffix}");
                    let unpadded = format!("{prefix}{symbol}");
                    let required = DecodeOptions {
                        alphabet,
                        padding: DecodePadding::Required,
                        strict_padding_bits: true,
                        ..DecodeOptions::default()
                    };
                    assert_eq!(
                        decode_with_options(&padded, required),
                        base64_crate_decode(&padded, required)
                            .map_err(|_| DecodeError::IncorrectPadding),
                        "for {padded:?}"
                    );
                    let optional = DecodeOptions {
                        padding: DecodePadding::Optional,
                        ..required
                    };
                    for shape in [&padded, &unpadded] {
                        assert_eq!(
                            decode_with_options(shape, optional),
                            base64_crate_decode(shape, optional)
                                .map_err(|_| DecodeError::IncorrectPadding),
                            "for {shape:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn strict_padding_bits_rejects_the_non_canonical_spelling_in_every_mode() {
        // (canonical, its non-canonical twin, alphabet, padding mode): every
        // combination of the flag with the two other axes, under both `strict`
        // modes below.
        let cases: &[(&str, &str, Alphabet, DecodePadding)] = &[
            ("Zg==", "Zh==", Alphabet::Standard, DecodePadding::Required),
            ("Zg==", "Zv==", Alphabet::Standard, DecodePadding::Required),
            ("Zm8=", "Zm9=", Alphabet::Standard, DecodePadding::Required),
            ("--8=", "--9=", Alphabet::UrlSafe, DecodePadding::Required),
            ("aQ==", "aR==", Alphabet::UrlSafe, DecodePadding::Required),
            ("Zg", "Zh", Alphabet::Standard, DecodePadding::Optional),
            ("Zm8", "Zm9", Alphabet::Standard, DecodePadding::Optional),
            ("--8", "--9", Alphabet::UrlSafe, DecodePadding::Optional),
        ];
        for &(canonical, non_canonical, alphabet, padding) in cases {
            for &strict in &[true, false] {
                let options = DecodeOptions {
                    strict,
                    alphabet,
                    padding,
                    strict_padding_bits: true,
                };
                let decoded = decode_with_options(canonical, options)
                    .unwrap_or_else(|err| panic!("{canonical:?} rejected: {err:?}"));
                assert_eq!(
                    decode_with_options(non_canonical, options),
                    Err(DecodeError::IncorrectPadding),
                    "for {non_canonical:?} strict={strict}"
                );
                // The flag off still accepts the same symbol and decodes it to
                // the same bytes: the legacy spelling is unchanged.
                let flag_off = DecodeOptions {
                    strict_padding_bits: false,
                    ..options
                };
                assert_eq!(
                    decode_with_options(non_canonical, flag_off),
                    Ok(decoded),
                    "for {non_canonical:?} strict={strict} flag off"
                );
            }
        }
    }

    #[test]
    fn strict_padding_bits_fails_lenient_inputs_that_hide_bits_behind_padding() {
        let options = DecodeOptions {
            strict: false,
            strict_padding_bits: true,
            ..DecodeOptions::default()
        };
        let cases: &[(&str, Result<&[u8], DecodeError>)] = &[
            // Line-wrapped canonical output stays accepted: discarded
            // non-alphabet chars never carry data bits.
            ("Zg==\n", Ok(b"f")),
            ("Zm9vYg==\n", Ok(b"foob")),
            ("Zg==\nZg==\n", Ok(b"f\x06`")),
            ("Zm9v!", Ok(b"foo")),
            // Pads that complete no quantum (the machine kept `quad_pos` at 2
            // across the first block's pads) are ignored and the following
            // symbols continue that quad, so no unused bits are left over.
            ("Zg==Zh==", Ok(b"f\x06a")),
            // The non-canonical twin is rejected at the pad that completes its
            // quantum, before lenient mode can resume the quad and fold the
            // bits into the next byte.
            ("Zh==\n", Err(DecodeError::IncorrectPadding)),
            ("Zh==Zg==", Err(DecodeError::IncorrectPadding)),
            ("Zm9vZh==", Err(DecodeError::IncorrectPadding)),
            ("Zg==Zg==Zh==", Err(DecodeError::IncorrectPadding)),
        ];
        for &(s, ref expected) in cases {
            assert_eq!(
                decode_with_options(s, options),
                expected.clone().map(<[u8]>::to_vec),
                "for {s:?} lenient"
            );
        }
    }

    #[test]
    fn strict_padding_bits_is_checked_at_the_completing_pad_before_later_input() {
        // Precedence: with the flag on, a non-canonical quantum is rejected
        // when its pad completes, before a later data char or non-alphabet char
        // is classified. With the flag off, today's taxonomy is unchanged.
        let flag_on = DecodeOptions {
            strict_padding_bits: true,
            ..DecodeOptions::default()
        };
        let flag_off = DecodeOptions::default();
        for &(s, ref expected) in &[
            ("Zh==Z", DecodeError::IncorrectPadding),
            ("Zh==\n", DecodeError::IncorrectPadding),
            ("Zh===", DecodeError::IncorrectPadding),
        ] {
            assert_eq!(
                decode_with_options(s, flag_on),
                Err(expected.clone()),
                "for {s:?} flag on"
            );
        }
        for &(s, ref expected) in &[
            ("Zh==Z", DecodeError::ExcessDataAfterPadding),
            ("Zh==\n", DecodeError::OnlyBase64Data),
            ("Zh===", DecodeError::ExcessPadding),
        ] {
            assert_eq!(
                decode_with_options(s, flag_off),
                Err(expected.clone()),
                "for {s:?} flag off"
            );
        }
        // Canonical and structural classifications are untouched by the flag.
        for &(s, ref expected) in &[
            ("Zg==Z", DecodeError::ExcessDataAfterPadding),
            ("Zg==\n", DecodeError::OnlyBase64Data),
            ("Zg===", DecodeError::ExcessPadding),
            ("Zg=g", DecodeError::DiscontinuousPadding),
        ] {
            assert_eq!(
                decode_with_options(s, flag_on),
                Err(expected.clone()),
                "for {s:?} flag on"
            );
            assert_eq!(
                decode_with_options(s, flag_off),
                Err(expected.clone()),
                "for {s:?} flag off"
            );
        }
    }

    #[test]
    fn strict_padding_bits_accepts_empty_and_whole_quads_and_defaults_off() {
        assert!(!DecodeOptions::default().strict_padding_bits);
        let options = DecodeOptions {
            strict_padding_bits: true,
            ..DecodeOptions::default()
        };
        for &(s, expected) in &[
            ("", b"".as_slice()),
            ("Zm9v", b"foo"),
            ("Zm9vYmFy", b"foobar"),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
        ] {
            assert_eq!(
                decode_with_options(s, options),
                Ok(expected.to_vec()),
                "for {s:?}"
            );
        }
    }

    #[test]
    fn every_mode_round_trips_its_own_output() {
        for length in 0..=64u32 {
            let raw: Vec<u8> = (0..length).map(|i| ((i * 131 + 29) % 256) as u8).collect();
            for &urlsafe in &[false, true] {
                for &padding in &[true, false] {
                    let encoded = encode_with_options(&raw, options(urlsafe, padding));
                    let optional = DecodeOptions {
                        alphabet: if urlsafe {
                            Alphabet::UrlSafe
                        } else {
                            Alphabet::Standard
                        },
                        padding: DecodePadding::Optional,
                        ..DecodeOptions::default()
                    };
                    // Optional accepts both spellings, so every encoder output
                    // round-trips under it; Required is exercised on the
                    // padded output it demands.
                    assert_eq!(
                        decode_with_options(&encoded, optional),
                        Ok(raw.clone()),
                        "urlsafe={urlsafe} padding={padding} len={length} optional"
                    );
                    if padding {
                        let required = DecodeOptions {
                            padding: DecodePadding::Required,
                            ..optional
                        };
                        assert_eq!(
                            decode_with_options(&encoded, required),
                            Ok(raw.clone()),
                            "urlsafe={urlsafe} padding={padding} len={length} required"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn strict_padding_bits_matches_the_base64_crate_over_every_short_shape() {
        // Exhaustive over every string of up to five characters drawn from a
        // mix of alphabet symbols, padding, junk, and whitespace: it covers
        // padding placement, partial padding, and the resumption rule in
        // combination, where the final-symbol matrix above covers only
        // well-formed shapes. Strict mode only: the crate has no equivalent of
        // lenient mode's discard-non-alphabet rule.
        fn walk(alphabet: &[char], depth: usize, s: &mut String, options: DecodeOptions) {
            assert_strict_bits_parity(s, options);
            if depth == 0 {
                return;
            }
            for &c in alphabet {
                s.push(c);
                walk(alphabet, depth - 1, s, options);
                s.pop();
            }
        }
        let alphabet = ['A', 'g', 'Z', 'm', '9', '=', '!', '-', '_', '\n'];
        for &(alphabet_, padding) in &[
            (Alphabet::Standard, DecodePadding::Required),
            (Alphabet::Standard, DecodePadding::Optional),
            (Alphabet::UrlSafe, DecodePadding::Required),
            (Alphabet::UrlSafe, DecodePadding::Optional),
        ] {
            let options = DecodeOptions {
                strict: true,
                alphabet: alphabet_,
                padding,
                strict_padding_bits: true,
            };
            walk(&alphabet, 5, &mut String::new(), options);
        }
    }
}

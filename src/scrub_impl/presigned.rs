//! The presigned-URL signature lane (`presigned_url_sigs`).

use std::borrow::Cow;

use memchr::memchr_iter;

use crate::pii_impl::ends_with_re_ci;
use crate::secret_impl;

use super::lexical::is_ascii_word_byte;
use super::spans::splice_edits;

/// The presigned-URL signature parameter names, longest first (the shared
/// `signature`/`sig` spelling is a suffix of the vendor-prefixed ones).
/// Selection takes the longest name whose own left anchor holds: a glued
/// vendor prefix can still carry a valid signature suffix after its `-`.
const PRESIGNED_SIG_NAMES: [&str; 5] = [
    "x-amz-security-token",
    "x-goog-signature",
    "x-amz-signature",
    "signature",
    "sig",
];

/// The leading byte of a presigned-signature value: URL-safe base64/base62,
/// percent-encoding (`%`), and standard base64's `+` and `/`. `=` is excluded
/// on byte 0 so comparisons such as `if sig==1:` and `signature==None` stay
/// untouched, `*` is excluded so `***` remains idempotent, and `~` stays
/// outside the value class so correlation tokens cannot be partially eaten.
fn is_signature_value_start_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'%' | b'-' | b'+' | b'/')
}

/// The continuation byte of a presigned-signature value: the start alphabet
/// plus standard base64 padding (`=`). Structural delimiters (`&`, `#`, `"`,
/// `'`, `,`, `;`, whitespace, `>`, and non-ASCII bytes) end the value.
fn is_signature_value_byte(b: u8) -> bool {
    is_signature_value_start_byte(b) || b == b'='
}

/// Whether a preserved correlation token ends before a structural delimiter
/// rather than glued credential material. The broader token alphabet's `.`
/// and `~` are not boundaries even though the signature value class stops
/// before them.
fn is_presigned_token_right_boundary(bytes: &[u8], end: usize) -> bool {
    !bytes
        .get(end)
        .copied()
        .is_some_and(|b| is_signature_value_byte(b) || matches!(b, b'.' | b'~'))
}

/// Mask presigned-URL signature parameters (`X-Amz-Signature`,
/// `X-Amz-Security-Token`, `X-Goog-Signature`, `signature`, `sig`),
/// case-insensitively, behind a `=` at an anchor (`?`, `&`, `;`, start of
/// text, or any non-identifier char).
pub(super) fn mask_presigned_url_sigs_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for eq in memchr_iter(b'=', bytes) {
        if eq < cursor {
            continue;
        }
        let Some(_) = PRESIGNED_SIG_NAMES.iter().find_map(|name| {
            let start = ends_with_re_ci(text, eq, name.as_bytes())?;
            (start >= cursor && (start == 0 || !is_ascii_word_byte(bytes[start - 1])))
                .then_some(start)
        }) else {
            continue;
        };
        let start = eq + 1;
        // A composed correlation token is already the redacted form, and this
        // lane's signature class stops at the token's `~` and would corrupt it
        // to `***~<digest>`. Probe the whole token first and resume past it,
        // but only at a structural right boundary. A glued suffix is ordinary
        // signature payload, so it still falls through to the class.
        if let Some(token_end) = secret_impl::secret_correlation_token_end_at(text, start)
            && is_presigned_token_right_boundary(bytes, token_end)
        {
            cursor = token_end;
            continue;
        }
        if start >= bytes.len() || !is_signature_value_start_byte(bytes[start]) {
            continue;
        }
        let mut end = start + 1;
        while end < bytes.len() && is_signature_value_byte(bytes[end]) {
            end += 1;
        }
        edits.push((start, end));
        cursor = end;
    }
    edits
}

pub(super) fn mask_presigned_url_sigs(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_presigned_url_sigs_edits(text), "***")
}

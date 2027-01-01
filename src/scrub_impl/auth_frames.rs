//! Legacy and serialized auth-frame geometry shared by the scrub scanners.

use memchr::memchr2_iter;

use crate::pii_impl::starts_with_re_ci;

use super::anchors::{anchor_prefix_end, classify_anchor_at};
use super::auth_legacy::{header_scheme_value, legacy_quoted_fail_closed_end};
use super::auth_strict::{AdjacentWrapperOwnership, adjacent_wrapper_ownership};
use super::auth_tail::is_auth_value_tail_boundary;
use super::auth_unknown::{
    checked_auth_span, unknown_scheme_credential_proof, unknown_scheme_start_stateless,
};
use super::cookie::cookie_enclosing_encoded_frame;
use super::framing::is_strict_nonempty_eq_field_at;
use super::lexical::{
    QuoteFrame, has_odd_preceding_backslashes, is_ascii_word_byte, is_auth_value_byte,
    is_strict_value_boundary, quote_frame_at, raw_string_wrapper_quote_frame, skip_hspace,
    skip_quote_frame, skip_uri_query_leading_space, value_end, wrapper_quote_frame,
};
use super::names::{
    AUTH_HEADER_NAMES, AUTH_SCHEMES, BARE_AUTH_MIN_VALUE_BYTES, header_left_boundary_ok,
};
use super::quote_frames::scan_auth_quote_closer;
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, QuoteCloserMemo,
    TailGuardPolicy, bare_frame_kind_at,
};
use super::serialized_headers::{
    ArrayEncoding, serialized_array_key_before, serialized_array_key_with_arity_before,
};

/// The left-boundary rule a header spelling keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderBoundary {
    /// Not preceded by an ASCII word byte (`[A-Za-z0-9_]`), except for
    /// repr/JSON-escaped line breaks and tabs (`\n`, `\r`, `\t` with odd
    /// backslash parity) in flattened dumps. The historical `Authorization:`
    /// arm keeps this rule so `-`-prefixed `Proxy-Authorization:` and
    /// `X-Authorization:` suffix spellings still mask alongside escaped-dump
    /// headers.
    WordByte,
    /// The shared header-name rule ([`header_left_boundary_ok`]): a preceding
    /// `-` also means the candidate is the tail of a longer name, so
    /// `x-proxy-authorization=` never claims a header frame.
    HeaderName,
}

impl HeaderBoundary {
    pub(super) fn admits(self, bytes: &[u8], name_start: usize) -> bool {
        match self {
            HeaderBoundary::WordByte => {
                if name_start == 0 {
                    return true;
                }
                let prev = bytes[name_start - 1];
                if !is_ascii_word_byte(prev) {
                    return true;
                }
                matches!(prev, b'n' | b'r' | b't')
                    && has_odd_preceding_backslashes(bytes, name_start - 1)
            }
            HeaderBoundary::HeaderName => header_left_boundary_ok(bytes, name_start),
        }
    }
}

/// Parsed components of one legacy `auth_headers` frame before the scheme:
/// header name delimiter, quoting flag, the raw value-frame start (before an
/// optional quote frame), and the start after that quote frame.
#[derive(Clone, Copy)]
pub(super) struct LegacyHeaderFrame {
    pub(super) name_start: usize,
    pub(super) delimiter_pos: usize,
    pub(super) delimiter: u8,
    pub(super) value_is_quoted: bool,
    pub(super) key_had_closing_quote: bool,
    pub(super) value_raw_start: usize,
    pub(super) value_frame_start: usize,
}

/// Parsed components of one owner-valid legacy `auth_headers` frame: header
/// name, delimiter, quoting flag, scheme start (the value-frame boundary), and
/// the first byte of the credential value.
pub(super) struct LegacyHeaderSchemeFrame {
    pub(super) delimiter: u8,
    pub(super) value_is_quoted: bool,
    pub(super) value_frame_start: usize,
    pub(super) val_start: usize,
}

/// Parse one legacy `auth_headers` frame prefix at `pos`: one of `names`
/// (CPython-IGNORECASE) behind `boundary`, optional quote frame, `[ \t]*`, one
/// of `delimiters`, `[ \t]*`, and an optional quote frame.
pub(super) fn legacy_header_frame(
    text: &str,
    pos: usize,
    names: &[&str],
    delimiters: &[u8],
    boundary: Option<HeaderBoundary>,
) -> Option<LegacyHeaderFrame> {
    let bytes = text.as_bytes();
    let name_end = names
        .iter()
        .find_map(|name| starts_with_re_ci(text, pos, name.as_bytes()))?;
    if let Some(boundary) = boundary
        && !boundary.admits(bytes, pos)
    {
        return None;
    }
    let mut i = skip_quote_frame(bytes, name_end);
    let key_had_closing_quote = i != name_end;
    i = skip_hspace(bytes, i);
    let delimiter = *bytes.get(i)?;
    if !delimiters.contains(&delimiter) {
        return None;
    }
    let query_anchored = delimiter == b'='
        && !key_had_closing_quote
        && pos > 0
        && matches!(bytes[pos - 1], b'?' | b'&');
    let value_raw_start = if query_anchored {
        skip_uri_query_leading_space(text, i + 1)
    } else {
        skip_hspace(bytes, i + 1)
    };
    let value_is_quoted = quote_frame_at(bytes, value_raw_start).is_some()
        || wrapper_quote_frame(bytes, pos, key_had_closing_quote).is_some();
    let value_frame_start = skip_quote_frame(bytes, value_raw_start);
    Some(LegacyHeaderFrame {
        name_start: pos,
        delimiter_pos: i,
        delimiter,
        value_is_quoted,
        key_had_closing_quote,
        value_raw_start,
        value_frame_start,
    })
}

/// Parse one owner-valid legacy auth-header frame at `pos`: the single source
/// of truth shared by the auth-header value scanner, the legacy anchor
/// recognizer, and both nested empty-header walks. Three mutually disjoint
/// arms: `Authorization:` behind the historical word-byte boundary,
/// `proxy_authorization:` behind the shared header-name boundary, and any
/// shared auth name behind `=` behind the shared header-name boundary.
pub(super) fn legacy_auth_header_frame(
    text: &str,
    pos: usize,
    check_boundary: bool,
) -> Option<LegacyHeaderFrame> {
    let word_boundary = check_boundary.then_some(HeaderBoundary::WordByte);
    let header_boundary = check_boundary.then_some(HeaderBoundary::HeaderName);
    legacy_header_frame(text, pos, &["authorization"], b":", word_boundary)
        .or_else(|| legacy_header_frame(text, pos, &["proxy_authorization"], b":", header_boundary))
        .or_else(|| legacy_header_frame(text, pos, &AUTH_HEADER_NAMES, b"=", header_boundary))
}

/// Match the legacy scheme at a parsed header frame, without validating the
/// credential value's first byte.
pub(super) fn legacy_header_scheme_frame_parts(
    text: &str,
    header: LegacyHeaderFrame,
) -> Option<LegacyHeaderSchemeFrame> {
    let bytes = text.as_bytes();
    let scheme_end = AUTH_SCHEMES
        .iter()
        .find_map(|scheme| starts_with_re_ci(text, header.value_frame_start, scheme))?;
    if !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
        return None;
    }
    let val_start = skip_hspace(bytes, scheme_end);
    Some(LegacyHeaderSchemeFrame {
        delimiter: header.delimiter,
        value_is_quoted: header.value_is_quoted,
        value_frame_start: header.value_frame_start,
        val_start,
    })
}

/// Whether a redacted legacy value's `***` ends at a clean value boundary,
/// including a closing quote followed by one, so an already-masked nested
/// header stays recognized and the pass remains a one-round fixed point.
pub(super) fn legacy_redacted_value_boundary(text: &str, end: usize) -> bool {
    is_strict_value_boundary(text, end)
        || (matches!(text.as_bytes().get(end), Some(b'"' | b'\''))
            && is_strict_value_boundary(text, end + 1))
}

/// The start of the full header name when the legacy matcher matched the
/// `authorization` tail of a hyphen-prefixed spelling (`Proxy-Authorization`,
/// `X-Authorization`), so wrapper-quote and frame parsing see the real name.
pub(super) fn legacy_effective_name_start(bytes: &[u8], matched: usize) -> usize {
    let mut start = matched;
    while start > 0
        && (bytes[start - 1].is_ascii_alphanumeric()
            || matches!(bytes[start - 1], b'_' | b'.' | b'-'))
    {
        if matches!(bytes[start - 1], b'n' | b'r' | b't')
            && has_odd_preceding_backslashes(bytes, start - 1)
        {
            break;
        }
        start -= 1;
    }
    start
}

/// Whether `value` is only structural closer/punctuation bytes (no token
/// material), so a following whitespace run decides whether the tail is an
/// empty outer frame or closer-led credential content.
pub(super) fn legacy_value_is_frame_only(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| matches!(c, ')' | ']' | '}' | '>' | '&' | ':'))
}

/// The shortest scheme-less opaque token this lane masks. Below it the branch
/// would mask log-frame words; above it a run that also carries a credential
/// tell (see [`is_opaque_auth_credential`]) is token-shaped.
pub(super) const OPAQUE_AUTH_MIN_BYTES: usize = 16;

/// Whether `pos` opens a plain nonempty logfmt `name=value` field that is not
/// a reserved anchor spelling. Reserved anchors are never treated as generic
/// logfmt boundaries, even when their owning lane is inactive or rejects an
/// incomplete tail, so a rejected anchor is masked by its outer lane instead
/// of leaking to a generic field boundary.
pub(super) fn is_non_anchor_logfmt_field_at(text: &str, pos: usize) -> bool {
    classify_anchor_at(text, pos).is_none() && is_strict_nonempty_eq_field_at(text, pos)
}

/// Validate one owner-valid legacy `auth_headers` frame at `pos`: one of
/// `names` (CPython-IGNORECASE) behind `boundary`, optional quote frame,
/// `[ \t]*`, one of `delimiters`, `[ \t]*`, optional quote frame, then either
/// one of [`AUTH_SCHEMES`] followed by a non-empty [`is_auth_value_byte`] run
/// (rejecting an unquoted `=` frame whose value starts at `&`), an eligible
/// unknown scheme followed by a proved credential, or a redacted `***` value
/// at a legacy redacted value boundary. Shared by the legacy anchor recognizer
/// so it cannot drift from the frame spelling.
pub(super) fn legacy_header_scheme_frame(
    text: &str,
    header: LegacyHeaderFrame,
) -> Option<LegacyHeaderSchemeFrame> {
    if let Some(frame) = legacy_header_scheme_frame_parts(text, header) {
        let first = text[frame.val_start..].chars().next()?;
        if !is_auth_value_byte(first)
            || (frame.delimiter == b'=' && !frame.value_is_quoted && first == '&')
        {
            return None;
        }
        return Some(frame);
    }
    let bytes = text.as_bytes();
    let value_frame_limit = legacy_header_value_frame_limit(text, header);
    let Some(start) =
        unknown_scheme_start_stateless(text, header.value_frame_start, value_frame_limit, None)
    else {
        let value_start = header.value_frame_start;
        if !bytes
            .get(value_start..)
            .is_some_and(|rest| rest.starts_with(b"***"))
            || !legacy_redacted_value_boundary(text, value_start + 3)
        {
            return None;
        }
        return Some(LegacyHeaderSchemeFrame {
            delimiter: header.delimiter,
            value_is_quoted: header.value_is_quoted,
            value_frame_start: value_start,
            val_start: value_start,
        });
    };
    if start.credential_start >= value_frame_limit {
        return None;
    }
    let first = bytes.get(start.credential_start).copied();
    let unquoted_eq = header.delimiter == b'=' && !header.value_is_quoted;
    if unquoted_eq && first == Some(b'&') {
        return None;
    }
    let stop_at_amp = unquoted_eq
        && bare_frame_kind_at(
            bytes,
            legacy_effective_name_start(bytes, header.name_start),
            header.delimiter_pos,
            header.key_had_closing_quote,
        )
        .stops_at_query_amp();
    let accepted = unknown_scheme_credential_proof(
        text,
        start.credential_start,
        value_frame_limit,
        stop_at_amp,
        None,
    );
    if !accepted {
        return None;
    }
    Some(LegacyHeaderSchemeFrame {
        delimiter: header.delimiter,
        value_is_quoted: header.value_is_quoted,
        value_frame_start: header.value_frame_start,
        val_start: start.credential_start,
    })
}

/// The exclusive end of the header's own quoted value frame, or the whole
/// text for an unquoted value. Unknown-scheme anchor recognition must bound
/// its credential proof here so a candidate at or beyond a closing quote
/// cannot claim an anchor and suppress the enclosing fail-closed span.
fn legacy_header_value_frame_limit(text: &str, header: LegacyHeaderFrame) -> usize {
    let bytes = text.as_bytes();
    let name_start = legacy_effective_name_start(bytes, header.name_start);
    let query_field = header.delimiter == b'=';
    let adjacent_wrapper = wrapper_quote_frame(bytes, name_start, header.key_had_closing_quote);
    let raw_wrapper = if adjacent_wrapper.is_none() {
        raw_string_wrapper_quote_frame(bytes, name_start, header.key_had_closing_quote)
    } else {
        None
    };
    let after = header.value_raw_start;
    let (start, frame) = match quote_frame_at(bytes, after) {
        Some((quote_frame, _)) if adjacent_wrapper == Some(quote_frame) => {
            let wrapper_frame = match quote_frame {
                QuoteFrame::Plain(quote) => AuthValueFrame::WrapperQuoted(quote),
                QuoteFrame::Escaped(quote) => AuthValueFrame::EscapedQuoted(quote),
            };
            match adjacent_wrapper_ownership(
                text,
                after,
                wrapper_frame,
                name_start,
                query_field,
                PreservedAnchors::default(),
                &mut AnchorScanMemo::default(),
            ) {
                AdjacentWrapperOwnership::CleanEmpty => return after,
                AdjacentWrapperOwnership::Glued {
                    frame, value_start, ..
                } => (value_start, frame),
            }
        }
        Some((QuoteFrame::Plain(quote), len)) => (after + len, AuthValueFrame::Quoted(quote)),
        Some((QuoteFrame::Escaped(quote), len)) => {
            (after + len, AuthValueFrame::EscapedQuoted(quote))
        }
        None => match adjacent_wrapper.or(raw_wrapper) {
            Some(QuoteFrame::Plain(quote)) => (after, AuthValueFrame::WrapperQuoted(quote)),
            Some(QuoteFrame::Escaped(quote)) => (after, AuthValueFrame::EscapedQuoted(quote)),
            None => return bytes.len(),
        },
    };
    let outcome = scan_auth_quote_closer(
        text,
        start,
        frame,
        query_field,
        &mut QuoteCloserMemo::default(),
    );
    match frame {
        AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => match outcome {
            AuthQuoteCloser::Closed(pos)
            | AuthQuoteCloser::UnclosedAtEol(pos)
            | AuthQuoteCloser::MalformedAt(pos) => pos,
        },
        _ => match outcome {
            AuthQuoteCloser::Closed(pos) | AuthQuoteCloser::UnclosedAtEol(pos) => pos,
            AuthQuoteCloser::MalformedAt(pos) => memchr2_iter(b'\r', b'\n', &bytes[pos..])
                .next()
                .map_or(bytes.len(), |offset| pos + offset),
        },
    }
}

/// The value-frame start (scheme offset) of one owner-valid legacy auth-header
/// frame at `pos`, or `None`. Pass `boundary: None` when the caller has already
/// validated the anchor's left boundary (for example, on the original text
/// before a fold-deleted separator).
pub(super) fn legacy_header_scheme_frame_end(
    text: &str,
    pos: usize,
    names: &[&str],
    delimiters: &[u8],
    boundary: Option<HeaderBoundary>,
) -> Option<usize> {
    let header = legacy_header_frame(text, pos, names, delimiters, boundary)?;
    legacy_header_scheme_frame(text, header).map(|frame| frame.value_frame_start)
}

/// The credential value span of one `auth_headers` frame at `pos`, or `None`.
///
/// Two spellings, tried in order:
///
/// * the historical `Authorization: <scheme> <value>` frame, with its
///   pre-existing word-byte left boundary, so every `*Authorization:` suffix
///   spelling that has always masked still masks;
/// * `proxy_authorization` behind `:` or `=`, plus `Proxy-Authorization` and
///   `Authorization` behind `=`, each behind [`header_left_boundary_ok`] so a
///   name that is the tail of a longer one is never a frame. The historical
///   colon arm above remains the only `Authorization:` spelling.
pub(super) fn auth_header_value(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let header = legacy_auth_header_frame(text, pos, true)?;
    header_scheme_value(text, header, anchors, memo)
}

/// A standalone `<scheme> <value>` credential's value span at `pos`, or
/// `None` when the value fails the bare-scheme guards: without a header
/// frame nothing distinguishes a credential from the prose word after a
/// scheme ("bearer of bad news"), so the unclamped value token must be at
/// least [`BARE_AUTH_MIN_VALUE_BYTES`] long AND carry an ASCII digit. An
/// active anchor then clamps the span so the prefix before it still masks.
pub(super) fn bare_scheme_value(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if pos > 0 && is_ascii_word_byte(bytes[pos - 1]) {
        return None;
    }
    let i = AUTH_SCHEMES
        .iter()
        .find_map(|scheme| starts_with_re_ci(text, pos, scheme))?;
    if !matches!(bytes.get(i), Some(b' ' | b'\t')) {
        return None;
    }
    let (start, raw_end) = value_end(text, skip_hspace(bytes, i), is_auth_value_byte)?;
    let guarded = raw_end - start >= BARE_AUTH_MIN_VALUE_BYTES
        && bytes[start..raw_end].iter().any(u8::is_ascii_digit);
    if !guarded {
        return None;
    }
    let end = anchor_prefix_end(text, start, raw_end, anchors, false, memo)?;
    if end < raw_end {
        return checked_auth_span(text, (start, end));
    }
    if is_auth_value_tail_boundary(
        text,
        end,
        BareFrameKind::Colon,
        anchors,
        TailGuardPolicy::None,
        memo,
    ) {
        return checked_auth_span(text, (start, end));
    }
    let end = legacy_quoted_fail_closed_end(text, end, false, anchors, memo);
    checked_auth_span(text, (start, end))
}

/// One left-to-right walk collecting the value spans `span_at` accepts, in
/// order: shared by the `auth_headers` and `bare_bearer` scanners so both
/// enforce the same cursor rules: a rejected candidate is non-consuming (the
/// scan resumes one byte later, never swallowing a later credential), and an
/// accepted span resumes at its end (no pass rescans a span it already
/// reported).
pub(super) fn value_spans(
    text: &str,
    mut span_at: impl FnMut(usize) -> Option<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let Some((start, end)) = span_at(pos) else {
            pos += 1;
            continue;
        };
        spans.push((start, end));
        pos = end;
    }
    spans
}

/// One serialized `AUTH_HEADER_NAMES` array opener found at a candidate key.
#[derive(Clone, Copy)]
pub(super) enum SerializedAuthArray {
    /// The bounded legacy frame (quote arity 0..=2).
    Bounded {
        key_frame: AuthValueFrame,
        bracket_pos: usize,
    },
    /// The arbitrary-arity frame (quote arity 3 or deeper).
    Deep {
        encoding: ArrayEncoding,
        bracket_pos: usize,
    },
}

/// Cheap first-byte gate for the auth-header scalar and serialized-array
/// probes. The closed ASCII starts are `a`/`p` for the header names and the
/// array key names, and `b`/`t` for the standalone `Bearer`/`Basic`/`Token`
/// schemes. Every non-ASCII byte falls through because Python's IGNORECASE
/// folding can map a multi-byte scalar to an ASCII literal.
#[inline]
pub(super) fn is_auth_candidate_start(b: u8) -> bool {
    b >= 0x80 || matches!(b, b'a' | b'A' | b'p' | b'P' | b'b' | b'B' | b't' | b'T')
}

/// The colon and bracket offsets of a colon-delimited quoted `AUTH_HEADER_NAMES`
/// array key whose name starts at `pos`, when the key opens a serialized array.
/// One name-prefix probe serves both the bounded legacy frame (arity 0..=2) and
/// the arbitrary-arity deep frame (arity 3+).
pub(super) fn serialized_auth_array_at(text: &str, pos: usize) -> Option<SerializedAuthArray> {
    let bytes = text.as_bytes();
    if !bytes.get(pos).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    for name in AUTH_HEADER_NAMES {
        let name_end = pos.checked_add(name.len())?;
        if name_end > bytes.len() || !bytes[pos..name_end].eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        let mut quote_pos = name_end;
        while quote_pos < bytes.len() && bytes[quote_pos] == b'\\' {
            quote_pos += 1;
        }
        let arity = quote_pos.checked_sub(name_end)?;
        if !matches!(bytes.get(quote_pos), Some(b'"' | b'\'')) {
            continue;
        }
        let colon = skip_hspace(bytes, quote_pos + 1);
        if bytes.get(colon) != Some(&b':') {
            continue;
        }
        let bracket_pos = skip_hspace(bytes, colon + 1);
        if bytes.get(bracket_pos) != Some(&b'[') {
            continue;
        }
        if arity < 3 {
            let close_len = arity + 1;
            if let Some((name_start, key_frame)) = serialized_array_key_before(
                &AUTH_HEADER_NAMES,
                bytes,
                colon,
                pos.saturating_sub(close_len),
            ) && name_start == pos
            {
                return Some(SerializedAuthArray::Bounded {
                    key_frame,
                    bracket_pos,
                });
            }
        } else if let Some((name_start, encoding)) = serialized_array_key_with_arity_before(
            &AUTH_HEADER_NAMES,
            bytes,
            colon,
            pos.saturating_sub(arity + 1),
            arity,
            ArrayEncoding::stride_for_arity(arity),
        ) && name_start == pos
        {
            return Some(SerializedAuthArray::Deep {
                encoding,
                bracket_pos,
            });
        }
    }
    None
}

/// The structural quote arity expected for a serialized header array nested
/// one escape level inside the innermost validated escaped string at `at`.
pub(super) fn encoded_deep_array_shape(
    text: &str,
    at: usize,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let (_, arity) = cookie_enclosing_encoded_frame(text, at, memo)?;
    let stride = ArrayEncoding::stride_for_arity(arity);
    (arity > 0).then_some((arity + stride, stride * 2))
}

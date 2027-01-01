//! Unknown-scheme eligibility, credential proof, and tail diagnostics shared
//! by the auth scanners.

use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::secret_impl;

use super::anchors::{
    classify_anchor_at, is_anchor_at, is_delegable_anchor_at,
    is_following_header_anchor_boundary_at, is_glued_eq_padding_before_hspace,
    is_pem_private_key_header_at,
};
use super::auth_frames::OPAQUE_AUTH_MIN_BYTES;
use super::auth_params::{
    AuthParamStart, KnownSchemeBareMode, auth_bare_fail_closed_end, auth_param_list_end_detailed,
    classify_auth_param_start, is_anchor_separator_at, known_scheme_credential,
    strict_known_scheme_bare_value,
};
use super::auth_strict::{
    clamp_enclosing_wrapper_end, frame_body_start_for_clamp, normalize_strict_uri_query_site,
    strict_preserved_prefix_end, strict_unknown_scheme_bare_span,
};
use super::auth_tail::clean_auth_whitespace_tail_end;
use super::framing::{is_strict_nonempty_eq_field_at, strict_field_name_and_after};
use super::lexical::{
    is_ascii_word_byte, is_auth_word_boundary_at, is_b64token_byte, is_strict_value_boundary,
    literal_whitespace_escape_end, skip_hspace, skip_python_non_eol_space,
};
use super::names::AUTH_HEADER_SCHEMES;
use super::quote_frames::scan_auth_quote_closer;
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, HeaderValueSite,
    StatusTailMode, StrictCommaMode, StrictScanContext, StrictValueRole, TailGuardPolicy,
    auth_frame_closer_len,
};
use super::strict_tail::{
    is_preserved_token_chain, strict_bare_content_end_with_mode, strict_preserved_prefix_run_end,
    strict_value_end_scan,
};

/// Whether `b` is an RFC 9110 `tchar`. The unknown-scheme scan further
/// excludes `'` and `&`, which frame an enclosing Python/repr string or a
/// flattened query field.
pub(super) fn is_auth_tchar_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The stateless unknown-scheme eligibility core shared by the non-strict auth
/// lanes, the legacy anchor recognizer, and serialized array elements.
#[derive(Clone, Copy)]
pub(super) struct UnknownSchemeStart {
    pub(super) scheme_end: usize,
    pub(super) credential_start: usize,
    /// The scheme word is not in [`AUTH_HEADER_SCHEMES`] (ASCII
    /// case-insensitive) and the scheme-less opaque arm claims that exact
    /// leading token, so the value fails closed across the whole candidate
    /// instead of preserving an indistinguishable credential as a scheme.
    pub(super) ambiguous_opaque: bool,
}

pub(super) enum UnknownSchemeStartPolicy<'a> {
    NonStrict {
        limit: usize,
        escape_stride: Option<usize>,
    },
    Strict {
        anchors: PreservedAnchors,
        query_field: bool,
        memo: &'a mut AnchorScanMemo,
    },
}

pub(super) fn scan_unknown_scheme_start(
    text: &str,
    value_start: usize,
    mut policy: UnknownSchemeStartPolicy<'_>,
) -> Option<UnknownSchemeStart> {
    let bytes = text.as_bytes();
    let limit = match &policy {
        UnknownSchemeStartPolicy::NonStrict { limit, .. } => *limit,
        UnknownSchemeStartPolicy::Strict { .. } => bytes.len(),
    };
    if matches!(&policy, UnknownSchemeStartPolicy::NonStrict { .. }) && value_start >= limit {
        return None;
    }
    match &mut policy {
        UnknownSchemeStartPolicy::NonStrict { limit, .. } => {
            if secret_impl::secret_correlation_token_end_at(text, value_start)
                .is_some_and(|end| end <= *limit && is_strict_value_boundary(text, end))
            {
                return None;
            }
            if is_pem_private_key_header_at(bytes, value_start)
                || classify_anchor_at(text, value_start).is_some()
            {
                return None;
            }
        }
        UnknownSchemeStartPolicy::Strict {
            anchors,
            query_field,
            memo,
        } => {
            if strict_preserved_prefix_end(text, value_start, *anchors, *query_field, memo)
                .is_some()
                || is_anchor_at(text, value_start, *anchors, *query_field, memo)
            {
                return None;
            }
        }
    }
    let mut scheme_end = value_start;
    while scheme_end < limit {
        let b = bytes[scheme_end];
        if !is_auth_tchar_byte(b) || b == b'\'' || b == b'&' {
            break;
        }
        if !is_ascii_word_byte(b) && b != b'-' {
            let boundary_hit = match &mut policy {
                UnknownSchemeStartPolicy::NonStrict { limit, .. } => {
                    scheme_end + 1 < *limit
                        && (is_pem_private_key_header_at(bytes, scheme_end + 1)
                            || classify_anchor_at(text, scheme_end + 1).is_some())
                }
                UnknownSchemeStartPolicy::Strict {
                    anchors,
                    query_field,
                    memo,
                } => is_anchor_at(text, scheme_end + 1, *anchors, *query_field, memo),
            };
            if boundary_hit {
                return None;
            }
        }
        scheme_end += 1;
    }
    if scheme_end == value_start {
        return None;
    }
    let (credential_start, ambiguous_opaque) = match &mut policy {
        UnknownSchemeStartPolicy::NonStrict {
            limit,
            escape_stride,
        } => {
            let scheme = &bytes[value_start..scheme_end];
            if !scheme[0].is_ascii_alphabetic() {
                return None;
            }
            unknown_scheme_hspace_end(bytes, scheme_end, *limit, *escape_stride)?;
            let credential_start =
                skip_unknown_scheme_hspace(bytes, scheme_end, *limit, *escape_stride);
            let ambiguous_opaque = opaque_auth_token(bytes, value_start)
                .is_some_and(|(_, end)| end == scheme_end)
                && !AUTH_HEADER_SCHEMES
                    .iter()
                    .any(|known| known.as_bytes().eq_ignore_ascii_case(scheme));
            (credential_start, ambiguous_opaque)
        }
        UnknownSchemeStartPolicy::Strict { .. } => {
            if !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
                return None;
            }
            (skip_hspace(bytes, scheme_end), false)
        }
    };
    Some(UnknownSchemeStart {
        scheme_end,
        credential_start,
        ambiguous_opaque,
    })
}

pub(super) fn unknown_scheme_start_stateless(
    text: &str,
    value_start: usize,
    limit: usize,
    escape_stride: Option<usize>,
) -> Option<UnknownSchemeStart> {
    scan_unknown_scheme_start(
        text,
        value_start,
        UnknownSchemeStartPolicy::NonStrict {
            limit,
            escape_stride,
        },
    )
}

/// Whether one suffix token is a complete diagnostic field rather than a
/// valid `name=value` prefix with credential material glued to its value.
/// Quoted values must close at the token boundary; unquoted values reject
/// quote and escape bytes instead of letting a valid prefix hide their tail.
pub(super) fn unknown_scheme_logfmt_field_token(
    text: &str,
    start: usize,
    end: usize,
    stop_at_amp: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if !is_strict_nonempty_eq_field_at(text, start) {
        return false;
    }
    let bytes = text.as_bytes();
    let Some((name, after_name)) = strict_field_name_and_after(bytes, start) else {
        return false;
    };
    let value_start = if after_name > start + name.len() {
        skip_hspace(bytes, after_name + 1)
    } else {
        after_name + 1
    };
    if value_start >= end {
        return false;
    }
    if let Some((frame, open_len)) = auth_param_quote_frame(bytes, value_start) {
        return match scan_auth_quote_closer(
            text,
            value_start + open_len,
            frame,
            stop_at_amp,
            &mut memo.quote_closer,
        ) {
            AuthQuoteCloser::Closed(pos) => pos + auth_frame_closer_len(frame) == end,
            AuthQuoteCloser::MalformedAt(_) | AuthQuoteCloser::UnclosedAtEol(_) => false,
        };
    }
    !text[value_start..end]
        .chars()
        .any(|c| matches!(c, '"' | '\'' | '\\'))
}

/// Whether any non-field token after an already-preserved credential still
/// carries the unknown scheme's live-credential proof. Diagnostic logfmt
/// fields and exact preserved tokens do not turn a clean residual tail into a
/// new credential; opaque tokens, quoted material, and nested schemes do.
/// Top-level commas and semicolons separate tokens, while the shared quote
/// scanner keeps punctuation inside quoted field values.
pub(super) fn unknown_scheme_tail_has_live_token_proof(
    text: &str,
    mut start: usize,
    limit: usize,
    stop_at_amp: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    while start < limit {
        if let Some(end) = unknown_scheme_hspace_end(bytes, start, limit, None) {
            start = end;
            continue;
        }
        if matches!(bytes[start], b'\r' | b'\n') || (stop_at_amp && bytes[start] == b'&') {
            break;
        }
        if matches!(bytes[start], b',' | b';') {
            start += 1;
            continue;
        }
        let mut token_end = start;
        while token_end < limit {
            if unknown_scheme_hspace_end(bytes, token_end, limit, None).is_some()
                || matches!(bytes[token_end], b'\r' | b'\n' | b',' | b';')
                || (stop_at_amp && bytes[token_end] == b'&')
            {
                break;
            }
            if let Some((frame, open_len)) = auth_param_quote_frame(bytes, token_end) {
                if token_end == start {
                    return true;
                }
                token_end = match scan_auth_quote_closer(
                    text,
                    token_end + open_len,
                    frame,
                    stop_at_amp,
                    &mut memo.quote_closer,
                ) {
                    AuthQuoteCloser::Closed(pos) => pos + auth_frame_closer_len(frame),
                    AuthQuoteCloser::UnclosedAtEol(pos) | AuthQuoteCloser::MalformedAt(pos) => pos,
                }
                .min(limit);
                continue;
            }
            token_end += text[token_end..limit]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
        }
        let token = &bytes[start..token_end];
        let preserved = token == b"***"
            || secret_impl::secret_correlation_token_end_at(text, start) == Some(token_end);
        let field = unknown_scheme_logfmt_field_token(text, start, token_end, stop_at_amp, memo);
        if !preserved
            && !field
            && (unknown_scheme_nested_known_scheme(text, start, limit, stop_at_amp, None)
                || unknown_scheme_quote_open(bytes, start, token_end, None).is_some()
                || unknown_scheme_single_token_proof(text, start, token_end, stop_at_amp, None))
        {
            return true;
        }
        start = token_end;
    }
    false
}

/// Result of probing a whitespace-introduced `:: <status>` diagnostic tail in
/// a non-strict unknown-scheme value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StatusTailProbe {
    NotStatus,
    /// A valid diagnostic whose clean suffix carries no live credential.
    Clean(usize),
    /// A diagnostic followed by live credential material; the second byte is
    /// the monotonic suffix watermark that later probes can skip.
    Blocked(usize),
}

/// End of the suffix scanned for a live credential after a diagnostic status:
/// the next active anchor boundary, query `&`, or end of line.
pub(super) fn unknown_scheme_diagnostic_suffix_end(
    text: &str,
    start: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' | b'\n' => break,
            b'&' if query_field => break,
            _ => {}
        }
        if bytes[i].is_ascii_alphanumeric()
            && is_auth_word_boundary_at(bytes, i, start)
            && is_following_header_anchor_boundary_at(text, i, anchors, query_field, memo)
        {
            break;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    i
}

/// Classify a whitespace-flanked `:: <100..=599>` diagnostic at `start` and
/// decide whether a non-strict unknown-scheme span can end there. A malformed
/// colon form is not a diagnostic; a valid diagnostic followed by live
/// credential material blocks stopping across its whole suffix.
pub(super) fn unknown_scheme_status_tail_probe(
    text: &str,
    start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> StatusTailProbe {
    let bytes = text.as_bytes();
    let next = skip_python_non_eol_space(text, start);
    if next == start || bytes.get(next..next + 2) != Some(b"::") {
        return StatusTailProbe::NotStatus;
    }
    let status_start = skip_python_non_eol_space(text, next + 2);
    if status_start <= next + 2 {
        return StatusTailProbe::NotStatus;
    }
    let Some(&[d0, d1, d2]) = bytes.get(status_start..status_start + 3) else {
        return StatusTailProbe::NotStatus;
    };
    if !(matches!(d0, b'1'..=b'5') && d1.is_ascii_digit() && d2.is_ascii_digit()) {
        return StatusTailProbe::NotStatus;
    }
    let status_end = status_start + 3;
    match bytes.get(status_end) {
        None | Some(b'\r' | b'\n') => {}
        Some(_)
            if text[status_end..]
                .chars()
                .next()
                .is_some_and(is_python_space) => {}
        Some(_) if is_anchor_separator_at(text, status_end, anchors, query_field, memo) => {}
        Some(b',' | b';' | b'&' | b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'\\') => {}
        _ => return StatusTailProbe::NotStatus,
    }
    let suffix_end = unknown_scheme_diagnostic_suffix_end(text, start, anchors, query_field, memo);
    if unknown_scheme_tail_has_live_token_proof(text, start, suffix_end, query_field, memo) {
        return StatusTailProbe::Blocked(suffix_end);
    }
    match clean_auth_whitespace_tail_end(
        text,
        start,
        bare_kind,
        anchors,
        TailGuardPolicy::SchemeCorrelation,
        memo,
    ) {
        Some(end) => StatusTailProbe::Clean(end),
        None => StatusTailProbe::Blocked(suffix_end),
    }
}

/// The scheme end and credential start of a bare value that opens with an
/// unknown RFC 9110 scheme, or `None` when it does not.
///
/// The scheme is one or more `tchar` bytes except `'` and `&`, followed by SP
/// or HTAB. Excluding `'` keeps an enclosing Python/repr quote intact
/// (`Error('failed Authorization: opaque_tok' status=200)`), and excluding `&`
/// keeps a flattened query or empty-closer boundary (`Authorization: &
/// status=200`, `Authorization=foo&bar token=secret`). An already-redacted
/// `***` or correlation token and a recognized header/key or PEM anchor never
/// enter this mode, and a non-word scheme byte glued to a recognized header or
/// PEM anchor ends it so `opaque_tok|-----BEGIN RSA PRIVATE KEY-----` keeps its
/// header for its own lane.
pub(super) fn unknown_auth_scheme_credential_start(
    text: &str,
    value_start: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let start = scan_unknown_scheme_start(
        text,
        value_start,
        UnknownSchemeStartPolicy::Strict {
            anchors,
            query_field,
            memo,
        },
    )?;
    Some((start.scheme_end, start.credential_start))
}

/// Resolve the non-strict suffix after any unambiguous bare credential. Clean
/// logfmt and status diagnostics survive, but live credential material anywhere
/// in that suffix keeps the scan fail-closed instead of hiding behind a field.
pub(super) fn non_strict_unknown_scheme_suffix_end(
    text: &str,
    site: HeaderValueSite,
    start: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    if clean_auth_whitespace_tail_end(
        text,
        start,
        site.bare_kind,
        anchors,
        TailGuardPolicy::SchemeCorrelation,
        memo,
    )
    .is_some()
    {
        let query_field = site.bare_kind.stops_at_query_amp();
        let suffix_end =
            unknown_scheme_diagnostic_suffix_end(text, start, anchors, query_field, memo);
        if !unknown_scheme_tail_has_live_token_proof(text, start, suffix_end, query_field, memo) {
            return start;
        }
    }
    strict_value_end_scan(
        text,
        start,
        StrictCommaMode::UnknownSchemeOwsList,
        None,
        None,
        StrictScanContext {
            bare_kind: site.bare_kind,
            anchors,
            frame_start: site.frame_start,
            role: StrictValueRole::Initial,
            wrapper: site.wrapper,
            tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
            status_tail: StatusTailMode::Stop,
        },
        memo,
    )
}

/// The credential span of one non-strict auth-header value that opens with an
/// eligible unknown RFC 9110 scheme and a proved credential. The scheme word is
/// preserved (`Authorization: SSWS tok123` -> `Authorization: SSWS ***`); an
/// ambiguous opaque-shaped candidate outside [`AUTH_HEADER_SCHEMES`] fails
/// closed across the whole value while preserving clean trailing diagnostics
/// and exact markers or correlation tokens; diagnostic prose that fails the
/// credential proof is left unchanged. An already-redacted `***` or
/// correlation-token prefix stays outside the returned span while the suffix
/// after it is scanned the same way, so a live credential behind a preserved
/// prefix still masks and the prefix stays a fixed point.
pub(super) fn non_strict_unknown_scheme_credential(
    text: &str,
    site: HeaderValueSite,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let HeaderValueSite {
        value_start,
        raw_value_start,
        frame_start,
        frame,
        bare_kind,
        wrapper,
        ..
    } = site;
    let frame_body_start = frame_body_start_for_clamp(text, value_start, raw_value_start, frame);
    let delimiter_query_field = bare_kind.stops_at_query_amp();
    let value_start =
        if strict_preserved_prefix_end(text, value_start, anchors, delimiter_query_field, memo)
            .is_some()
        {
            let prefix_end = strict_preserved_prefix_run_end(
                text,
                value_start,
                anchors,
                delimiter_query_field,
                memo,
            )?;
            let suffix_start = skip_unknown_scheme_hspace(bytes, prefix_end, bytes.len(), None);
            if suffix_start >= bytes.len() {
                return None;
            }
            suffix_start
        } else {
            value_start
        };
    if is_anchor_at(text, value_start, anchors, delimiter_query_field, memo) {
        return None;
    }
    let site = HeaderValueSite {
        value_start,
        ..site
    };
    let scheme = unknown_scheme_start_stateless(text, value_start, bytes.len(), None)?;
    let credential_start = scheme.credential_start;
    if scheme.ambiguous_opaque {
        return non_strict_ambiguous_opaque_credential(text, site, scheme, anchors, memo);
    }
    match frame {
        AuthValueFrame::Bare { kind, .. } => {
            let query_field = kind.stops_at_query_amp();
            if credential_start >= bytes.len() || matches!(bytes[credential_start], b'\r' | b'\n') {
                return None;
            }
            if let Some(candidate) = classify_anchor_at(text, credential_start)
                && is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
            {
                return None;
            }
            if is_anchor_at(text, credential_start, anchors, query_field, memo) {
                return None;
            }
            let nested_known = unknown_scheme_nested_known_scheme(
                text,
                credential_start,
                bytes.len(),
                query_field,
                None,
            );
            if nested_known
                && let Some(scheme_end) = leading_known_scheme_end(text, credential_start)
            {
                let nested_site = HeaderValueSite {
                    value_start: credential_start,
                    ..site
                };
                let (_, end) = known_scheme_credential(
                    text,
                    scheme_end,
                    nested_site,
                    KnownSchemeBareMode::Strict(anchors),
                    memo,
                )?;
                let end = non_strict_unknown_scheme_suffix_end(text, site, end, anchors, memo);
                return checked_auth_span(text, (credential_start, end));
            }
            if !is_glued_eq_padding_before_hspace(text, credential_start) {
                match classify_auth_param_start(text, credential_start) {
                    AuthParamStart::Valid => {
                        let (end, _) = auth_param_list_end_detailed(
                            text,
                            credential_start,
                            query_field,
                            memo,
                            None,
                        );
                        let end =
                            non_strict_unknown_scheme_suffix_end(text, site, end, anchors, memo);
                        return checked_auth_span(text, (credential_start, end));
                    }
                    AuthParamStart::Malformed(pos) => {
                        let end = auth_bare_fail_closed_end(text, pos, query_field, memo);
                        return checked_auth_span(text, (credential_start, end));
                    }
                    AuthParamStart::NotParam => {}
                }
            }
            let quoted_credential = auth_param_quote_frame(bytes, credential_start).is_some();
            let comma_list = unknown_scheme_comma_list_proof(
                text,
                credential_start,
                bytes.len(),
                query_field,
                None,
            );
            let preserved_prefix_end =
                strict_preserved_prefix_run_end(text, credential_start, anchors, query_field, memo);
            if is_pem_private_key_header_at(bytes, credential_start)
                || (query_field && bytes[credential_start] == b'&')
                || !(quoted_credential
                    || nested_known
                    || comma_list
                    || unknown_scheme_single_token_proof(
                        text,
                        credential_start,
                        bytes.len(),
                        query_field,
                        None,
                    ))
            {
                return None;
            }
            if let Some(prefix_end) = preserved_prefix_end {
                let (_, strict_end) = strict_unknown_scheme_bare_span(
                    text,
                    site,
                    scheme.scheme_end,
                    credential_start,
                    None,
                    anchors,
                    StatusTailMode::Stop,
                    memo,
                )?;
                let clean_none = clean_auth_whitespace_tail_end(
                    text,
                    prefix_end,
                    kind,
                    anchors,
                    TailGuardPolicy::None,
                    memo,
                )
                .is_some_and(|end| end >= strict_end);
                let clean_legacy = clean_auth_whitespace_tail_end(
                    text,
                    prefix_end,
                    kind,
                    anchors,
                    TailGuardPolicy::InactiveReservedAnchor,
                    memo,
                )
                .is_some_and(|end| end >= strict_end);
                let live_tail = unknown_scheme_tail_has_live_token_proof(
                    text,
                    prefix_end,
                    strict_end,
                    query_field,
                    memo,
                );
                let clean_tail = prefix_end == strict_end
                    || (prefix_end < strict_end && !live_tail && (clean_none || clean_legacy));
                if clean_tail {
                    return None;
                }
                return checked_auth_span(text, (credential_start, strict_end));
            }
            if quoted_credential || comma_list {
                let end = strict_bare_content_end_with_mode(
                    text,
                    credential_start,
                    StrictCommaMode::UnknownSchemeOwsList,
                    None,
                    StrictScanContext {
                        bare_kind: kind,
                        anchors,
                        frame_start,
                        role: StrictValueRole::Initial,
                        wrapper,
                        tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
                        status_tail: StatusTailMode::Stop,
                    },
                    memo,
                );
                return checked_auth_span(text, (credential_start, end));
            }
            let (_, end) = strict_known_scheme_bare_value(
                text,
                credential_start,
                frame_start,
                kind,
                anchors,
                memo,
                wrapper.wrap(),
            )?;
            let end = non_strict_unknown_scheme_suffix_end(text, site, end, anchors, memo);
            checked_auth_span(text, (credential_start, end))
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            let outcome = scan_auth_quote_closer(
                text,
                credential_start,
                frame,
                delimiter_query_field,
                &mut memo.quote_closer,
            );
            let frame_end = match frame {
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
            };
            let frame_end =
                clamp_enclosing_wrapper_end(text, site, frame_body_start, frame_end, anchors, memo);
            if credential_start >= frame_end
                || !unknown_scheme_credential_proof(text, credential_start, frame_end, false, None)
            {
                return None;
            }
            if is_preserved_token_chain(text, credential_start, frame_end, None) {
                return None;
            }
            checked_auth_span(text, (credential_start, frame_end))
        }
    }
}

/// The whole-value fail-closed span for an ambiguous opaque-shaped unknown
/// scheme candidate whose credential clears the shared proof. An exact `***`
/// or `scrub_secrets` correlation-token credential is preserved and only the
/// candidate word masks, so the marker survives and the result stays a
/// one-round fixed point.
pub(super) fn non_strict_ambiguous_opaque_credential(
    text: &str,
    site: HeaderValueSite,
    scheme: UnknownSchemeStart,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start,
        raw_value_start,
        frame,
        bare_kind,
        ..
    } = site;
    let bytes = text.as_bytes();
    let frame_body_start = frame_body_start_for_clamp(text, value_start, raw_value_start, frame);
    let credential_start = scheme.credential_start;
    let delimiter_query_field = bare_kind.stops_at_query_amp();
    match frame {
        AuthValueFrame::Bare { kind, .. } => {
            let query_field = kind.stops_at_query_amp();
            if credential_start >= bytes.len() || matches!(bytes[credential_start], b'\r' | b'\n') {
                return None;
            }
            let preserved_prefix_end =
                strict_preserved_prefix_run_end(text, credential_start, anchors, query_field, memo);
            if preserved_prefix_end.is_none()
                && !unknown_scheme_credential_proof(
                    text,
                    credential_start,
                    bytes.len(),
                    query_field,
                    None,
                )
            {
                return None;
            }
            let (frame, normalized_site) =
                normalize_strict_uri_query_site(text, site, anchors, memo);
            let AuthValueFrame::Bare {
                kind: normalized_kind,
                ..
            } = frame
            else {
                return None;
            };
            let (_, strict_end) = strict_unknown_scheme_bare_span(
                text,
                normalized_site,
                scheme.scheme_end,
                credential_start,
                None,
                anchors,
                StatusTailMode::Stop,
                memo,
            )?;
            let live_tail = preserved_prefix_end.is_some_and(|prefix_end| {
                unknown_scheme_tail_has_live_token_proof(
                    text,
                    prefix_end,
                    strict_end,
                    query_field,
                    memo,
                )
            });
            if let Some(prefix_end) = preserved_prefix_end {
                let clean_tail = prefix_end == strict_end
                    || (prefix_end < strict_end
                        && !live_tail
                        && clean_auth_whitespace_tail_end(
                            text,
                            prefix_end,
                            normalized_kind,
                            anchors,
                            TailGuardPolicy::None,
                            memo,
                        ) == Some(strict_end));
                if clean_tail {
                    return checked_auth_span(text, (value_start, scheme.scheme_end));
                }
            }
            checked_auth_span(text, (value_start, strict_end))
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            let outcome = scan_auth_quote_closer(
                text,
                credential_start,
                frame,
                delimiter_query_field,
                &mut memo.quote_closer,
            );
            let frame_end = match frame {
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
            };
            let frame_end =
                clamp_enclosing_wrapper_end(text, site, frame_body_start, frame_end, anchors, memo);
            if credential_start >= frame_end {
                return None;
            }
            if is_preserved_token_chain(text, credential_start, frame_end, None) {
                return checked_auth_span(text, (value_start, scheme.scheme_end));
            }
            if !unknown_scheme_credential_proof(text, credential_start, frame_end, false, None) {
                return None;
            }
            checked_auth_span(text, (value_start, frame_end))
        }
    }
}

/// Drop a span that is empty or that would re-mask the already-masked `***`,
/// which is what makes the lane a one-round value fixed point.
pub(super) fn checked_auth_span(text: &str, span: (usize, usize)) -> Option<(usize, usize)> {
    (span.0 < span.1 && &text.as_bytes()[span.0..span.1] != b"***").then_some(span)
}

/// A fail-closed uncovered suffix chunk with leading separators and
/// whitespace left outside the masked span.
pub(super) fn checked_uncovered_auth_span(
    text: &str,
    mut start: usize,
    end: usize,
) -> Option<(usize, usize)> {
    while start < end {
        let c = text[start..].chars().next()?;
        if is_python_space(c)
            || matches!(c, ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>' | '?' | '=')
        {
            start += c.len_utf8();
        } else {
            break;
        }
    }
    checked_auth_span(text, (start, end))
}

/// The scheme-less `token68` run at `value_start`, or `None` when it is absent,
/// shorter than [`OPAQUE_AUTH_MIN_BYTES`], or carries no credential tell. This
/// is the cheap half of the opaque branch: it never looks past the run.
pub(super) fn opaque_auth_token(bytes: &[u8], value_start: usize) -> Option<(usize, usize)> {
    let mut i = value_start;
    while i < bytes.len() && is_b64token_byte(bytes[i]) {
        i += 1;
    }
    if i == value_start {
        return None;
    }
    while i < bytes.len() && bytes[i] == b'=' {
        i += 1;
    }
    let token = &bytes[value_start..i];
    if token.len() < OPAQUE_AUTH_MIN_BYTES || !is_opaque_auth_credential(token) {
        return None;
    }
    Some((value_start, i))
}

/// The stop class of an `#auth-param` token value. `&` is handled separately
/// as a chain or query separator. `;` and `/` are NOT stops:
/// `SignedHeaders=host;range` and
/// `Credential=AKIA.../20130524/us-east-1/s3/aws4_request` must stay whole.
pub(super) fn is_auth_param_value_stop(c: char) -> bool {
    is_python_space(c) || matches!(c, ',' | '=' | '"' | '\'' | '\\' | ')' | ']' | '}' | '>')
}

/// The value frame a `#auth-param` value opens with at `i`, and the byte
/// length of that opening marker: a literal quote (`Quoted`), an escaped
/// quote (`EscapedQuoted`), or a double-escaped quote
/// (`DoubleEscapedQuoted`), or `None` for an unquoted token value. Shared by
/// [`classify_auth_param_start`] and [`auth_param_list_end`] so the detector
/// and the parser agree on the shape.
pub(super) fn auth_param_quote_frame(bytes: &[u8], i: usize) -> Option<(AuthValueFrame, usize)> {
    match bytes.get(i) {
        Some(&quote @ (b'"' | b'\'')) => Some((AuthValueFrame::Quoted(quote), 1)),
        Some(b'\\') => {
            if let Some(&b'\\') = bytes.get(i + 1)
                && let Some(&quote @ (b'"' | b'\'')) = bytes.get(i + 2)
            {
                return Some((AuthValueFrame::DoubleEscapedQuoted(quote), 3));
            }
            match bytes.get(i + 1) {
                Some(&quote @ (b'"' | b'\'')) => Some((AuthValueFrame::EscapedQuoted(quote), 2)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether a scheme-less token is credential-shaped: it must carry an ASCII
/// letter and at least one credential tell. The four tells spare ordinary
/// prose and 2-word PascalCase enum names such as `PermissionDenied` and
/// `InvalidSignature` (dropping the leading byte leaves only one uppercase
/// letter in their tail). The same predicate also defines the ambiguous
/// unknown-scheme class when the opaque arm claims the exact leading token,
/// including punctuation-bearing tokens (`_ . + ~`): a shorter punctuation
/// scheme the opaque arm does not claim is an unambiguous custom scheme.
pub(super) fn is_opaque_auth_credential(token: &[u8]) -> bool {
    if !token.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    let digit = token.iter().any(u8::is_ascii_digit);
    let punctuation = token
        .iter()
        .any(|b| matches!(b, b'_' | b'.' | b'+' | b'/' | b'=' | b'~'));
    let tail = &token[1..];
    let mixed_case = tail.iter().filter(|b| b.is_ascii_uppercase()).count() >= 2
        && tail.iter().filter(|b| b.is_ascii_lowercase()).count() >= 2;
    let hyphenated = token
        .windows(3)
        .any(|w| w[1] == b'-' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphanumeric());
    digit || punctuation || mixed_case || hyphenated
}

/// The byte end of an ASCII case-insensitive prefix match at `at`, or `None`.
/// The extended auth-header lane's scheme and header tables are ASCII CI (its
/// spec's own spelling), so an exotic Unicode fold (`ſ` for `s`, `K` for `k`)
/// is not a scheme or header letter here, unlike the older lanes'
/// `starts_with_re_ci` tables.
pub(super) fn starts_with_ascii_ci(text: &str, at: usize, needle: &[u8]) -> Option<usize> {
    let bytes = text.as_bytes();
    let end = at.checked_add(needle.len())?;
    (end <= bytes.len() && bytes[at..end].eq_ignore_ascii_case(needle)).then_some(end)
}

/// Skip the separator after a matched known scheme word, including literal
/// whitespace escape atoms.
pub(super) fn skip_known_scheme_separator(text: &str, mut i: usize) -> usize {
    let bytes = text.as_bytes();
    loop {
        let next = skip_hspace(bytes, i);
        if next > i {
            i = next;
            continue;
        }
        match literal_whitespace_escape_end(bytes, i) {
            Some(end) => i = end,
            None => return i,
        }
    }
}

/// Skip every raw or literal horizontal-whitespace atom before a credential.
pub(super) fn skip_known_scheme_credential_start(text: &str, mut i: usize) -> usize {
    let bytes = text.as_bytes();
    loop {
        let next = skip_hspace(bytes, i);
        if next > i {
            i = next;
            continue;
        }
        match literal_whitespace_escape_end(bytes, i) {
            Some(end) => i = end,
            None => return i,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct KnownSchemeSeparator {
    pub(super) scheme_end: usize,
    pub(super) credential_start: usize,
}

/// A known-table auth scheme at `pos` followed by horizontal whitespace or a
/// literal whitespace escape, with the credential start past the separator.
pub(super) fn known_scheme_separator(text: &str, pos: usize) -> Option<KnownSchemeSeparator> {
    let bytes = text.as_bytes();
    AUTH_HEADER_SCHEMES.iter().find_map(|scheme| {
        let scheme_end = starts_with_ascii_ci(text, pos, scheme.as_bytes())?;
        let has_separator = matches!(bytes.get(scheme_end), Some(b' ' | b'\t'))
            || literal_whitespace_escape_end(bytes, scheme_end).is_some();
        has_separator.then(|| KnownSchemeSeparator {
            scheme_end,
            credential_start: skip_known_scheme_separator(text, scheme_end),
        })
    })
}

/// The byte end of a known-table auth scheme at `value_start` followed by
/// horizontal whitespace or a literal whitespace escape, or `None`.
pub(super) fn leading_known_scheme_end(text: &str, value_start: usize) -> Option<usize> {
    known_scheme_separator(text, value_start).map(|separator| separator.scheme_end)
}

/// Horizontal whitespace for the stateless unknown-scheme arm: SP/HTAB and
/// flattened `\t` escapes. Scalar frames use odd-backslash escape parity;
/// serialized array strings use their element's escape stride.
pub(super) fn unknown_scheme_hspace_end(
    bytes: &[u8],
    pos: usize,
    limit: usize,
    escape_stride: Option<usize>,
) -> Option<usize> {
    if pos >= limit {
        return None;
    }
    match bytes.get(pos)? {
        b' ' | b'\t' => Some(pos + 1),
        b'\\' => match escape_stride {
            None => {
                let end = literal_whitespace_escape_end(bytes, pos)?;
                (end <= limit && bytes.get(end - 1) == Some(&b't')).then_some(end)
            }
            Some(stride) => {
                let run_end = pos.checked_add(stride)?;
                (run_end < limit
                    && bytes
                        .get(pos..run_end)
                        .is_some_and(|run| run.iter().all(|&b| b == b'\\'))
                    && bytes.get(run_end) == Some(&b't'))
                .then_some(run_end + 1)
            }
        },
        _ => None,
    }
}

pub(super) fn skip_unknown_scheme_hspace(
    bytes: &[u8],
    mut pos: usize,
    limit: usize,
    escape_stride: Option<usize>,
) -> usize {
    while let Some(next) = unknown_scheme_hspace_end(bytes, pos, limit, escape_stride) {
        pos = next;
    }
    pos
}

/// The quote byte and opening length of an inner quote frame at `pos`, for the
/// stateless unknown-scheme proof. Scalar frames accept literal/escaped quotes;
/// serialized array elements accept quotes escaped by at least `escape_stride`
/// backslashes, plus any enclosing serializer quote arity.
pub(super) fn unknown_scheme_quote_open(
    bytes: &[u8],
    pos: usize,
    limit: usize,
    escape_stride: Option<usize>,
) -> Option<(u8, usize)> {
    match escape_stride {
        None => match auth_param_quote_frame(bytes, pos) {
            Some((
                AuthValueFrame::Quoted(quote)
                | AuthValueFrame::EscapedQuoted(quote)
                | AuthValueFrame::DoubleEscapedQuoted(quote),
                len,
            )) => Some((quote, len)),
            _ => None,
        },
        Some(0) => match bytes.get(pos) {
            Some(&quote @ (b'"' | b'\'')) if pos < limit => Some((quote, 1)),
            _ => None,
        },
        Some(stride) => {
            if pos + stride >= limit {
                return None;
            }
            let mut run_end = pos;
            while run_end < limit && bytes[run_end] == b'\\' {
                run_end += 1;
            }
            let quote = *bytes.get(run_end)?;
            // The enclosing serializer's quote arity may add backslashes to
            // the element's own escape stride (JSON-in-JSON uses three raw
            // backslashes with stride two).
            (run_end - pos >= stride && matches!(quote, b'"' | b'\''))
                .then_some((quote, run_end + 1 - pos))
        }
    }
}

pub(super) fn unknown_scheme_nested_known_scheme(
    text: &str,
    start: usize,
    limit: usize,
    stop_at_amp: bool,
    escape_stride: Option<usize>,
) -> bool {
    let bytes = text.as_bytes();
    let scheme_end = match escape_stride {
        None => match leading_known_scheme_end(text, start) {
            Some(end) if end < limit => end,
            _ => return false,
        },
        Some(stride) => match AUTH_HEADER_SCHEMES.iter().find_map(|scheme| {
            let end = starts_with_ascii_ci(text, start, scheme.as_bytes())?;
            (end < limit && unknown_scheme_hspace_end(bytes, end, limit, Some(stride)).is_some())
                .then_some(end)
        }) {
            Some(end) => end,
            None => return false,
        },
    };
    let credential_start = if escape_stride.is_none() {
        skip_known_scheme_credential_start(text, scheme_end)
    } else {
        skip_unknown_scheme_hspace(bytes, scheme_end, limit, escape_stride)
    };
    credential_start < limit
        && !matches!(bytes[credential_start], b'\r' | b'\n')
        && unknown_scheme_credential_proof_inner(
            text,
            credential_start,
            limit,
            stop_at_amp,
            escape_stride,
            false,
        )
}

pub(super) fn unknown_scheme_auth_param_start(
    text: &str,
    start: usize,
    limit: usize,
    escape_stride: Option<usize>,
) -> bool {
    let bytes = text.as_bytes();
    if start >= limit || !bytes[start].is_ascii_alphanumeric() {
        return false;
    }
    let mut i = start + 1;
    while i < limit && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
    {
        i += 1;
    }
    i = skip_unknown_scheme_hspace(bytes, i, limit, escape_stride);
    if i >= limit || bytes[i] != b'=' {
        return false;
    }
    i = skip_unknown_scheme_hspace(bytes, i + 1, limit, escape_stride);
    if i >= limit {
        return false;
    }
    if unknown_scheme_quote_open(bytes, i, limit, escape_stride).is_some() {
        return true;
    }
    let Some(c) = text[i..limit].chars().next() else {
        return false;
    };
    if !is_auth_param_value_stop(c) && c != ';' {
        return true;
    }
    if matches!(c, '=' | ';' | ')' | ']' | '}' | '>' | '\r' | '\n') {
        return false;
    }
    true
}

pub(super) fn unknown_scheme_comma_list_proof(
    text: &str,
    start: usize,
    limit: usize,
    stop_at_amp: bool,
    escape_stride: Option<usize>,
) -> bool {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < limit {
        let b = bytes[i];
        if matches!(b, b',' | b';' | b'\r' | b'\n') || (b == b'&' && stop_at_amp) {
            break;
        }
        if unknown_scheme_hspace_end(bytes, i, limit, escape_stride).is_some() {
            break;
        }
        i += text[i..limit].chars().next().map_or(1, char::len_utf8);
    }
    if i == start {
        return false;
    }
    i = skip_unknown_scheme_hspace(bytes, i, limit, escape_stride);
    if i >= limit || bytes[i] != b',' {
        return false;
    }
    i = skip_unknown_scheme_hspace(bytes, i + 1, limit, escape_stride);
    i < limit && !matches!(bytes[i], b'\r' | b'\n' | b',')
}

pub(super) fn unknown_scheme_single_token_proof(
    text: &str,
    start: usize,
    limit: usize,
    stop_at_amp: bool,
    escape_stride: Option<usize>,
) -> bool {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < limit {
        let b = bytes[i];
        if matches!(b, b'\r' | b'\n' | b',' | b';') || (b == b'&' && stop_at_amp) {
            break;
        }
        if unknown_scheme_hspace_end(bytes, i, limit, escape_stride).is_some() {
            break;
        }
        i += text[i..limit].chars().next().map_or(1, char::len_utf8);
    }
    let token = &bytes[start..i];
    // A mask prefix glued to live text is credential material, not a fixed
    // point. `checked_auth_span` still drops an exact `***` span.
    !token.is_empty()
        && (token.starts_with(b"***")
            || is_opaque_auth_credential(token)
            || token.len() >= OPAQUE_AUTH_MIN_BYTES
            || token.ends_with(b"="))
}

/// Whether the unknown scheme's credential at `credential_start` clears the
/// structural or single-leading-token proof, bounded at `limit`.
pub(super) fn unknown_scheme_credential_proof(
    text: &str,
    credential_start: usize,
    limit: usize,
    stop_at_amp: bool,
    escape_stride: Option<usize>,
) -> bool {
    unknown_scheme_credential_proof_inner(
        text,
        credential_start,
        limit,
        stop_at_amp,
        escape_stride,
        true,
    )
}

pub(super) fn unknown_scheme_credential_proof_inner(
    text: &str,
    credential_start: usize,
    limit: usize,
    stop_at_amp: bool,
    escape_stride: Option<usize>,
    allow_nested_known: bool,
) -> bool {
    let bytes = text.as_bytes();
    if credential_start >= limit || matches!(bytes[credential_start], b'\r' | b'\n') {
        return false;
    }
    if stop_at_amp && bytes[credential_start] == b'&' {
        return false;
    }
    if is_pem_private_key_header_at(bytes, credential_start) {
        return false;
    }
    if unknown_scheme_quote_open(bytes, credential_start, limit, escape_stride).is_some() {
        return true;
    }
    if allow_nested_known
        && unknown_scheme_nested_known_scheme(
            text,
            credential_start,
            limit,
            stop_at_amp,
            escape_stride,
        )
    {
        return true;
    }
    if !is_glued_eq_padding_before_hspace(text, credential_start)
        && unknown_scheme_auth_param_start(text, credential_start, limit, escape_stride)
    {
        return true;
    }
    if unknown_scheme_comma_list_proof(text, credential_start, limit, stop_at_amp, escape_stride) {
        return true;
    }
    unknown_scheme_single_token_proof(text, credential_start, limit, stop_at_amp, escape_stride)
}

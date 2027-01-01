//! Prose and whitespace tail landings, wrapper closers, and frame-run scanning
//! shared by the auth grammar.

use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::secret_impl;

use super::anchors::{
    classify_anchor_at, is_anchor_at, is_following_header_anchor_boundary_at,
    is_reserved_anchor_shape_at, is_strict_field_or_delegable_anchor_at,
};
use super::auth_frames::is_non_anchor_logfmt_field_at;
use super::auth_params::{auth_fail_closed_end, is_anchor_separator_at, skip_auth_whitespace};
use super::auth_strict::{
    WrapperClamp, auth_bare_query_value_has_fail_closed_quote, clamp_enclosing_wrapper_end,
    clamp_wrapper_quote_end,
};
use super::auth_unknown::{
    auth_param_quote_frame, checked_auth_span, leading_known_scheme_end,
    skip_known_scheme_separator, starts_with_ascii_ci,
};
use super::framing::{FollowingQuotedKeyScan, following_quoted_key_value_start};
use super::lexical::{
    QuoteFrame, has_odd_preceding_backslashes, is_auth_value_byte, is_auth_word_boundary_at,
    is_strict_value_boundary, literal_whitespace_escape_end, quote_frame_at, skip_hspace,
    skip_python_non_eol_space, value_end,
};
use super::names::BARE_AUTH_MIN_VALUE_BYTES;
use super::quote_frames::{
    classify_even_quote_suffix, find_auth_quote_closer, is_following_json_sibling_with,
    is_frame_json_outer_quote_closer, is_json_outer_quote_closer, is_strict_json_sibling_prefix,
    scan_auth_quote_closer, serialized_outer_quote_run_start,
};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, BracketCursor, HeaderValueSite,
    InlineByteRanges, PlainQuoteDecision, ProseTailMemo, QuoteCloserMemo, StrictCommaMode,
    StrictFrameContext, StrictScanContext, StrictValueRole, TailDecision, TailGuardPolicy,
    TailSuffixMode, WhitespaceTailMemo, auth_frame_closer_len, auth_frame_quote,
    bare_cookie_context_key,
};
use super::strict_tail::{
    QueryQuoteResume, StrictValueTailScan, TailMemoKind, is_strict_record_tail, query_quote_resume,
};

/// The enclosing value frame and lane tail policy shared by the known-scheme
/// fail-closed wrappers.
#[derive(Clone, Copy)]
pub(super) struct KnownSchemeTail {
    pub(super) bare_kind: BareFrameKind,
    pub(super) frame_start: usize,
    pub(super) wrapper: Option<QuoteFrame>,
}

pub(super) fn strict_known_scheme_bare_fail_closed_end_with_policy(
    text: &str,
    scan_from: usize,
    tail: KnownSchemeTail,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> usize {
    let KnownSchemeTail {
        bare_kind,
        frame_start,
        wrapper,
    } = tail;
    let fail_end = auth_fail_closed_end(
        text,
        scan_from,
        bare_kind.stops_at_query_amp(),
        anchors,
        policy,
        memo,
    );
    match wrapper {
        Some(wrapper) => clamp_wrapper_quote_end(
            text,
            WrapperClamp {
                scan_from,
                limit: fail_end,
                wrapper,
                frame_start,
            },
            bare_kind,
            anchors,
            memo,
        )
        .unwrap_or(fail_end),
        None => fail_end,
    }
}

/// Where a record or whitespace tail landing ends: at a clean endpoint, or on
/// structural punctuation that must be rescanned as a plain frame run.
#[derive(Clone, Copy)]
pub(super) enum TailLanding {
    Clean(usize),
    ContinuePlain(usize),
    Reject,
}

/// Whether `bytes[next]` opens a structural run that must be rescanned by the
/// plain frame walk rather than accepted as an ordinary prose tail.
pub(super) fn is_structural_run_start(bytes: &[u8], next: usize) -> bool {
    matches!(
        bytes.get(next),
        Some(b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'\\')
    )
}

/// Rescan a structural tail as a plain frame run and return its clean
/// endpoint, or `None` when the run carries credential content.
pub(super) fn clean_structural_tail_from(
    text: &str,
    from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    match frame_run_scan(
        text,
        from,
        true,
        StrictScanContext::plain(BareFrameKind::from_query_field(query_field), anchors),
        memo,
        None,
    ) {
        FrameRunStop::Clean(end) => Some(end),
        FrameRunStop::Content(_) => None,
    }
}

/// Non-recursive leaf classifier for the tail after a `,`/`;` separator: a
/// clean ordinary-prose landing, structural punctuation to rescan as a plain
/// frame run, or not a record tail at all.
pub(super) fn record_tail_landing(
    text: &str,
    i: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailLanding {
    if !is_strict_record_tail(text, i + 1) {
        return TailLanding::Reject;
    }
    let bytes = text.as_bytes();
    let next = skip_python_non_eol_space(text, i + 1);
    if auth_param_quote_frame(bytes, next).is_some()
        && is_strict_json_sibling_prefix(text, next, query_field, false, &mut memo.quote_closer)
    {
        return TailLanding::Clean(next);
    }
    if is_structural_run_start(bytes, next) {
        TailLanding::ContinuePlain(i)
    } else {
        TailLanding::Clean(next)
    }
}

/// Nested known schemes after an explicit separator use the scheme-correlation
/// guard even where direct whitespace prose keeps the known-scheme boundary's
/// narrower reserved-anchor policy.
pub(super) fn separator_tail_guard_policy(policy: TailGuardPolicy) -> TailGuardPolicy {
    match policy {
        TailGuardPolicy::InactiveReservedAnchor => TailGuardPolicy::SchemeCorrelation,
        other => other,
    }
}

/// End of a locally redacted `<scheme> ***` token at `pos`, with its value
/// boundary reaching `limit` when supplied or a strict value boundary.
pub(super) fn redacted_scheme_credential_end(
    text: &str,
    pos: usize,
    limit: Option<usize>,
) -> Option<usize> {
    let scheme_end = leading_known_scheme_end(text, pos)?;
    let cred = skip_known_scheme_separator(text, scheme_end);
    let end = cred + 3;
    let bytes = text.as_bytes();
    if !bytes
        .get(cred..)
        .is_some_and(|rest| rest.starts_with(b"***"))
    {
        return None;
    }
    ((limit == Some(end)) || is_strict_value_boundary(text, end)).then_some(end)
}

/// End of an already-redacted value (`***` or `<scheme> ***`) at `pos`.
pub(super) fn redacted_tail_token_end(text: &str, pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes
        .get(pos..)
        .is_some_and(|rest| rest.starts_with(b"***"))
        && is_strict_value_boundary(text, pos + 3)
    {
        return Some(pos + 3);
    }
    redacted_scheme_credential_end(text, pos, None)
}

/// End of the consecutive already-redacted value chain starting at `after`,
/// or `None` for a malformed status diagnostic. Ordinary prose and structural
/// boundaries are left to the caller's forward scan, keeping the chain walker
/// iterative even when redacted values are separated by benign prose.
pub(super) fn redacted_tail_chain_end(text: &str, mut after: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    loop {
        let mut pos = skip_python_non_eol_space(text, after);
        let spaced = pos > after;
        if spaced && bytes.get(pos..).is_some_and(|rest| rest.starts_with(b"::")) {
            let status_start = skip_python_non_eol_space(text, pos + 2);
            if status_start > pos + 2
                && matches!(
                    bytes.get(status_start..status_start + 3),
                    Some([d0, d1, d2])
                        if matches!(d0, b'1'..=b'5')
                            && d1.is_ascii_digit()
                            && d2.is_ascii_digit()
                )
            {
                let status_end = status_start + 3;
                match bytes.get(status_end) {
                    None | Some(b'\r' | b'\n') => return Some(after),
                    Some(_)
                        if text[status_end..]
                            .chars()
                            .next()
                            .is_some_and(is_python_space) =>
                    {
                        pos = skip_python_non_eol_space(text, status_end);
                    }
                    Some(
                        b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>' | b'"' | b'\''
                        | b'\\',
                    ) => {
                        pos = status_end;
                    }
                    _ => return None,
                }
            }
        }
        if bytes
            .get(pos)
            .is_some_and(|b| matches!(b, b',' | b';' | b'&'))
        {
            pos = skip_python_non_eol_space(text, pos + 1);
        }
        if let Some(end) = redacted_tail_token_end(text, pos) {
            after = end;
            continue;
        }
        return Some(after);
    }
}

pub(super) fn tail_suffix_mode(policy: TailGuardPolicy) -> TailSuffixMode {
    match policy {
        TailGuardPolicy::SchemeCorrelation
        | TailGuardPolicy::UnclosedQuoted
        | TailGuardPolicy::StructuralLanding => TailSuffixMode::CredentialAware,
        TailGuardPolicy::None | TailGuardPolicy::InactiveReservedAnchor => {
            TailSuffixMode::LegacyResidual
        }
    }
}

/// Whether `pos..scheme_end` is a legacy standalone `Bearer`/`Token`/`Basic`
/// scheme followed by a live credential, owned by the companion legacy lane
/// whenever `anchors.auth_legacy` is active.
pub(super) fn legacy_companion_scheme_at(text: &str, pos: usize, scheme_end: usize) -> bool {
    if ![
        b"Bearer".as_slice(),
        b"Token".as_slice(),
        b"Basic".as_slice(),
    ]
    .iter()
    .any(|scheme| starts_with_ascii_ci(text, pos, scheme) == Some(scheme_end))
    {
        return false;
    }
    let cred = skip_known_scheme_separator(text, scheme_end);
    let Some((_, raw_end)) = value_end(text, cred, is_auth_value_byte) else {
        return false;
    };
    let token = &text[cred..raw_end];
    token.len() >= BARE_AUTH_MIN_VALUE_BYTES && token.bytes().any(|b| b.is_ascii_digit())
}

/// Whether a nested known scheme at `pos` still carries a live credential-like
/// non-boundary, treating a locally redacted `<scheme> ***` token as clean so
/// the caller's forward scan owns its continuation.
pub(super) fn nested_known_scheme_tail_rejects(text: &str, pos: usize, limit: usize) -> bool {
    let Some(scheme_end) = leading_known_scheme_end(text, pos) else {
        return false;
    };
    let cred = skip_known_scheme_separator(text, scheme_end);
    if redacted_scheme_credential_end(text, pos, Some(limit)).is_some() {
        return false;
    }
    matches!(text[cred..].chars().next(), Some(c)
        if !matches!(c, '\r' | '\n') && !is_strict_value_boundary(text, cred))
}

/// Whether a bounded closed-quote content span contains a nested known-scheme
/// credential or a separator continuation that must fail closed.
pub(super) fn quote_content_has_guarded_credential(
    text: &str,
    start: usize,
    end: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let mut i = start.min(end);
    while i < end {
        let b = bytes[i];
        if b == b'\\'
            && let Some(atom_end) = literal_whitespace_escape_end(bytes, i)
        {
            i = atom_end;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let boundary = is_auth_word_boundary_at(bytes, i, start);
            if boundary {
                if let Some(redacted_end) = redacted_scheme_credential_end(text, i, Some(end)) {
                    let Some(chain_end) = redacted_tail_chain_end(text, redacted_end) else {
                        return true;
                    };
                    if chain_end >= end {
                        break;
                    }
                    i = chain_end;
                    continue;
                }
                if nested_known_scheme_tail_rejects(text, i, end) {
                    return true;
                }
            }
        }
        if matches!(b, b',' | b';' | b'&') {
            let tail = skip_auth_whitespace(text, i + 1);
            if tail < end
                && tail_guard_rejects(
                    text,
                    tail,
                    bare_kind,
                    anchors,
                    TailGuardPolicy::SchemeCorrelation,
                    memo,
                )
            {
                return true;
            }
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// End of a clean trailing prose region, or `None` when it contains a nested
/// known-scheme credential (in credential-aware mode), a credential-bearing
/// closed quote, or a record/query separator whose continuation is guarded.
/// Closed quotes are skipped after checking their content; an unclosed quote
/// fails closed. Each byte is visited once for this boundary check. A verified
/// clean range or rejection is memoized per line and context so repeated
/// landings inside the same prose suffix reuse it instead of rescanning.
pub(super) fn prose_tail_clean_end(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    mode: TailSuffixMode,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let query_field = bare_kind.stops_at_query_amp();
    let start = i;
    let slot = usize::from(memo.anchor_probe_stop);
    let context_key = bare_cookie_context_key(memo);
    if let Some(cached) = &memo.prose_tail[slot]
        && cached.bare_kind == bare_kind
        && cached.anchors == anchors
        && cached.mode == mode
        && cached.context_key == context_key
        && start >= cached.scan_start
        && (if cached.rejected {
            start <= cached.end
        } else {
            start < cached.end
        })
        && !(bytes[start].is_ascii_alphanumeric()
            && start > 0
            && (bytes[start - 1].is_ascii_alphanumeric()
                || matches!(bytes[start - 1], b'_' | b'.' | b'-')))
        && !(start > 0
            && bytes[start - 1] == b'\\'
            && matches!(bytes[start], b'\\' | b't' | b'n' | b'r'))
    {
        let index = cached
            .unsafe_starts
            .partition_point(|&(_, end)| end <= start);
        if index >= cached.unsafe_starts.len() || cached.unsafe_starts[index].0 > start {
            return if cached.rejected {
                None
            } else {
                Some(cached.end)
            };
        }
    }
    let mut i = start;
    let mut unsafe_starts: Vec<(usize, usize)> = Vec::new();
    let result: Result<usize, usize> = 'scan: {
        while i < bytes.len() {
            if bytes[i] == b'\\'
                && let Some(atom_end) = literal_whitespace_escape_end(bytes, i)
            {
                if i + 1 < atom_end {
                    unsafe_starts.push((i + 1, atom_end));
                }
                i = atom_end;
                continue;
            }
            let word_boundary = is_auth_word_boundary_at(bytes, i, start);
            if bytes[i].is_ascii_alphanumeric()
                && word_boundary
                && is_following_header_anchor_boundary_at(text, i, anchors, query_field, memo)
            {
                break 'scan Ok(i);
            }
            if mode == TailSuffixMode::CredentialAware
                && bytes[i].is_ascii_alphabetic()
                && word_boundary
            {
                if let Some(redacted_end) =
                    redacted_scheme_credential_end(text, i, Some(bytes.len()))
                {
                    let Some(chain_end) = redacted_tail_chain_end(text, redacted_end) else {
                        break 'scan Err(i);
                    };
                    if i + 1 < chain_end {
                        unsafe_starts.push((i + 1, chain_end));
                    }
                    i = chain_end;
                    continue;
                }
                if nested_known_scheme_tail_rejects(text, i, bytes.len()) {
                    break 'scan Err(i);
                }
            }
            match bytes[i] {
                b'\r' | b'\n' => break 'scan Ok(i),
                b'"' | b'\'' | b'\\' => {
                    if let Some((frame, open_len)) = auth_param_quote_frame(bytes, i) {
                        if is_json_outer_quote_closer(text, i, &mut memo.quote_closer)
                            || is_strict_outer_quote_closer_with_kind(
                                text,
                                i + open_len,
                                bare_kind,
                                memo,
                                anchors,
                            )
                            || serialized_outer_quote_run_start(text, i, 0, &mut memo.quote_closer)
                                .is_some()
                        {
                            break 'scan Ok(i);
                        }
                        if let Some(closer) = find_auth_quote_closer(
                            text,
                            i + open_len,
                            frame,
                            query_field,
                            &mut memo.quote_closer,
                        ) {
                            if quote_content_has_guarded_credential(
                                text,
                                i + open_len,
                                closer,
                                bare_kind,
                                anchors,
                                memo,
                            ) {
                                break 'scan Err(i);
                            }
                            let skip_start = i;
                            i = closer + auth_frame_closer_len(frame);
                            if skip_start + 1 < i {
                                unsafe_starts.push((skip_start + 1, i));
                            }
                            continue;
                        }
                        break 'scan Err(i);
                    }
                }
                b',' | b';' | b'&' => {
                    let tail = skip_auth_whitespace(text, i + 1);
                    if tail_guard_rejects(
                        text,
                        tail,
                        bare_kind,
                        anchors,
                        TailGuardPolicy::SchemeCorrelation,
                        memo,
                    ) {
                        break 'scan Err(i);
                    }
                }
                _ => {}
            }
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
        Ok(bytes.len())
    };
    let (end, rejected) = match result {
        Ok(clean_end) if clean_end > start => (clean_end, false),
        Err(reject_pos) if reject_pos > start => (reject_pos, true),
        _ => return result.ok(),
    };
    let keep_existing = memo.prose_tail[slot].as_ref().is_some_and(|cached| {
        cached.bare_kind == bare_kind
            && cached.anchors == anchors
            && cached.mode == mode
            && cached.context_key == context_key
            && cached.scan_start <= start
            && start < cached.end
            && cached.end >= end
    });
    if !keep_existing {
        memo.prose_tail[slot] = Some(ProseTailMemo {
            bare_kind,
            anchors,
            mode,
            context_key,
            scan_start: start,
            end,
            rejected,
            unsafe_starts,
        });
    }
    result.ok()
}

/// A landing-tail classification for guarded acceptance arms.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LandingVerdict {
    Clean(usize),
    Reject,
}

/// Whether a literal whitespace escape is followed by a guarded continuation.
pub(super) fn literal_escape_tail_rejects(
    text: &str,
    pos: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let pos = skip_auth_whitespace(text, pos);
    tail_guard_rejects(
        text,
        pos,
        bare_kind,
        anchors,
        TailGuardPolicy::SchemeCorrelation,
        memo,
    )
}

/// Classify the continuation after a structural closer run, colon, separator,
/// or literal whitespace escape. `TailGuardPolicy::None` preserves the legacy
/// clean boundary; otherwise the shared guarded-tail pipeline decides whether
/// a nested scheme or anchor continuation must fail closed.
pub(super) fn classify_landing_tail(
    text: &str,
    landing: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    mode: TailSuffixMode,
    memo: &mut AnchorScanMemo,
) -> LandingVerdict {
    if matches!(policy, TailGuardPolicy::None) {
        return LandingVerdict::Clean(landing);
    }
    let effective_policy = match policy {
        TailGuardPolicy::StructuralLanding => TailGuardPolicy::SchemeCorrelation,
        other => other,
    };
    let bytes = text.as_bytes();
    let query_field = bare_kind.stops_at_query_amp();
    let mut pos = landing;
    let structural = matches!(bytes.get(pos), Some(b')' | b']' | b'}' | b'>'));
    while matches!(bytes.get(pos), Some(b')' | b']' | b'}' | b'>')) {
        pos += 1;
    }
    if structural {
        loop {
            let next = skip_auth_whitespace(text, pos);
            if next > pos {
                pos = next;
            }
            match bytes.get(pos) {
                Some(b':' | b',' | b';' | b'&') => pos += 1,
                _ => break,
            }
        }
    } else {
        match bytes.get(pos) {
            Some(b':' | b',' | b';' | b'&') => {
                pos = skip_auth_whitespace(text, pos + 1);
            }
            Some(b' ' | b'\t') => pos = skip_auth_whitespace(text, pos),
            Some(b'\\') => {
                if let Some(end) = literal_whitespace_escape_end(bytes, pos) {
                    pos = skip_auth_whitespace(text, end);
                }
            }
            _ => {}
        }
    }
    if tail_guard_rejects(text, pos, bare_kind, anchors, effective_policy, memo) {
        return LandingVerdict::Reject;
    }
    if bytes.get(pos) == Some(&b':')
        && prose_tail_clean_end(text, pos, bare_kind, anchors, mode, memo).is_none()
    {
        return LandingVerdict::Reject;
    }
    if matches!(bytes.get(pos), Some(b'"' | b'\''))
        && let Some((frame, open_len)) = auth_param_quote_frame(bytes, pos)
    {
        if is_json_outer_quote_closer(text, pos, &mut memo.quote_closer)
            || is_strict_outer_quote_closer_with_kind(
                text,
                pos + open_len,
                bare_kind,
                memo,
                anchors,
            )
        {
            return LandingVerdict::Clean(pos);
        }
        let mut scratch_memo = AnchorScanMemo::default();
        let Some(closer) = find_auth_quote_closer(
            text,
            pos + open_len,
            frame,
            query_field,
            &mut scratch_memo.quote_closer,
        ) else {
            memo.landing_quote_rejected = true;
            return LandingVerdict::Reject;
        };
        if quote_content_has_guarded_credential(
            text,
            pos + open_len,
            closer,
            bare_kind,
            anchors,
            memo,
        ) {
            return LandingVerdict::Reject;
        }
        let after = skip_auth_whitespace(text, closer + auth_frame_closer_len(frame));
        if tail_guard_rejects(text, after, bare_kind, anchors, effective_policy, memo)
            || prose_tail_clean_end(text, after, bare_kind, anchors, mode, memo).is_none()
        {
            return LandingVerdict::Reject;
        }
    }
    LandingVerdict::Clean(pos)
}

/// Whether trailing prose after a resolved credential contains guarded
/// continuation material.
pub(super) fn prose_tail_has_guarded_separator(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    mode: TailSuffixMode,
    memo: &mut AnchorScanMemo,
) -> bool {
    prose_tail_clean_end(text, i, bare_kind, anchors, mode, memo).is_none()
}

/// Whether `pos` after skipped whitespace still carries a tail that must fail
/// closed under `policy`.
pub(super) fn tail_guard_rejects(
    text: &str,
    pos: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> bool {
    if matches!(policy, TailGuardPolicy::None) {
        return false;
    }
    let query_field = bare_kind.stops_at_query_amp();
    let inactive_reserved = is_reserved_anchor_shape_at(text, pos)
        && !is_following_header_anchor_boundary_at(text, pos, anchors, query_field, memo);
    match policy {
        TailGuardPolicy::None | TailGuardPolicy::StructuralLanding => false,
        TailGuardPolicy::InactiveReservedAnchor => inactive_reserved,
        TailGuardPolicy::SchemeCorrelation | TailGuardPolicy::UnclosedQuoted => {
            let bytes = text.as_bytes();
            let scheme_end = leading_known_scheme_end(text, pos);
            let already_masked_scheme = matches!(
                policy,
                TailGuardPolicy::SchemeCorrelation | TailGuardPolicy::UnclosedQuoted
            ) && redacted_scheme_credential_end(text, pos, None)
                .is_some();
            inactive_reserved
                || (scheme_end.is_some() && !already_masked_scheme)
                || secret_impl::secret_correlation_token_end_at(text, pos).is_some()
                || (bytes[pos..].starts_with(b"***") && !is_strict_value_boundary(text, pos + 3))
        }
    }
}

/// Whether `at` opens an escaped wrapper close (`\` + `quote`) followed by a
/// serialized string delimiter `quote` whose tail is a clean strict outer
/// quote closer.
pub(super) fn is_escaped_wrapper_close_before_json_delimiter(
    text: &str,
    at: usize,
    quote: u8,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    bytes.get(at) == Some(&b'\\')
        && bytes.get(at + 1) == Some(&quote)
        && bytes.get(at + 2) == Some(&quote)
        && is_strict_outer_quote_closer_with_kind(text, at + 3, bare_kind, memo, anchors)
}

/// Classify the byte at `i` after a resolved bare token or `:: <status>`
/// diagnostic as a clean tail boundary, returning its landing endpoint. The
/// bare and status paths share this byte table so their structural,
/// serialized-closer, and empty-quote rules cannot drift apart.
pub(super) fn auth_tail_boundary_end(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    allow_json_outer_quote_closer: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let separator_policy = separator_tail_guard_policy(policy);
    let record_tail_end = |i: usize, memo: &mut AnchorScanMemo| -> Option<usize> {
        let end = clean_auth_record_tail_end(text, i, query_field, anchors, memo)?;
        if tail_guard_rejects(text, end, bare_kind, anchors, separator_policy, memo) {
            return None;
        }
        Some(end)
    };
    match bytes.get(i) {
        None => Some(i),
        Some(b'&') => {
            if query_field
                && tail_guard_rejects(
                    text,
                    skip_auth_whitespace(text, i + 1),
                    bare_kind,
                    anchors,
                    separator_policy,
                    memo,
                )
            {
                None
            } else if query_field
                || record_tail_end(i, memo).is_some()
                || is_strict_field_or_delegable_anchor_at(text, i + 1, anchors, query_field, memo)
            {
                Some(i)
            } else {
                None
            }
        }
        Some(b',' | b';') => record_tail_end(i, memo).or_else(|| {
            is_following_header_anchor_boundary_at(text, i + 1, anchors, query_field, memo)
                .then_some(i)
        }),
        Some(b')' | b']' | b'}' | b'>') => {
            (strict_frame_run_glued_content_start(text, i, query_field, anchors, memo).is_none()
                && matches!(
                    classify_landing_tail(
                        text,
                        i,
                        bare_kind,
                        anchors,
                        policy,
                        tail_suffix_mode(policy),
                        memo,
                    ),
                    LandingVerdict::Clean(_)
                ))
            .then_some(i)
        }
        Some(b':') => matches!(
            classify_landing_tail(
                text,
                i,
                bare_kind,
                anchors,
                policy,
                tail_suffix_mode(policy),
                memo,
            ),
            LandingVerdict::Clean(_)
        )
        .then_some(i),
        Some(b'"' | b'\'') => {
            let ungated = allow_json_outer_quote_closer || bare_kind.stops_at_whitespace();
            ((ungated && is_json_outer_quote_closer(text, i, &mut memo.quote_closer))
                || is_strict_outer_quote_closer_with_kind(text, i + 1, bare_kind, memo, anchors))
            .then_some(i)
        }
        Some(b'\\') => {
            if (allow_json_outer_quote_closer || bare_kind.stops_at_whitespace())
                && serialized_outer_quote_run_start(text, i, 0, &mut memo.quote_closer).is_some()
            {
                return Some(i);
            }
            let mut run_end = i;
            while bytes.get(run_end) == Some(&b'\\') {
                run_end += 1;
            }
            let run_len = run_end - i;
            let atom = literal_whitespace_escape_end(bytes, i);
            let clean = if let Some(atom_end) = atom {
                let letter = bytes.get(run_end).copied();
                let guarded = !matches!(policy, TailGuardPolicy::None)
                    && literal_escape_tail_rejects(text, atom_end, bare_kind, anchors, memo);
                if guarded {
                    false
                } else if letter == Some(b't') {
                    bare_kind.stops_at_whitespace()
                        || is_anchor_at(
                            text,
                            skip_auth_whitespace(text, atom_end),
                            anchors,
                            query_field,
                            memo,
                        )
                } else {
                    true
                }
            } else if run_len == 1 {
                match bytes.get(run_end) {
                    None | Some(b'\r' | b'\n') => true,
                    Some(&quote @ (b'"' | b'\'')) => {
                        is_strict_outer_quote_closer_with_kind(
                            text,
                            run_end + 1,
                            bare_kind,
                            memo,
                            anchors,
                        ) || is_escaped_wrapper_close_before_json_delimiter(
                            text,
                            run_end + 1,
                            quote,
                            bare_kind,
                            anchors,
                            memo,
                        )
                    }
                    Some(_) => false,
                }
            } else {
                false
            };
            clean.then_some(i)
        }
        // The token scan only stops at EOF, `&`, anchor-introducing
        // separators, the punctuation above, or Python whitespace.
        Some(_) => (!text[i..].chars().next().is_some_and(is_python_space)
            || is_clean_auth_whitespace_tail(text, i, bare_kind, anchors, policy, memo))
        .then_some(i),
    }
}

/// Non-recursive leaf classifier for the whitespace tail after a resolved
/// token: complete closed quotes and whitespace-flanked `:: <HTTP status>`
/// diagnostics join the walk iteratively, while an unclosed quote, an empty
/// quote with glued content, or any other structural run stops on punctuation.
pub(super) fn whitespace_tail_landing(
    text: &str,
    mut i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> TailLanding {
    let query_field = bare_kind.stops_at_query_amp();
    let slot_index = usize::from(query_field) * 4 + usize::from(memo.quote_closer.scan_context());
    let bytes = text.as_bytes();
    let scan_start = i;
    let policy_none = matches!(policy, TailGuardPolicy::None);
    if policy_none
        && let Some(cached) = &memo.whitespace_tail[slot_index]
        && scan_start >= cached.scan_start
        && scan_start < cached.clean_end
        && !cached.unsafe_starts.contains(scan_start)
    {
        return TailLanding::Clean(cached.clean_end);
    }
    let mut unsafe_starts = InlineByteRanges::default();
    loop {
        let next = skip_python_non_eol_space(text, i);
        if next > i && tail_guard_rejects(text, next, bare_kind, anchors, policy, memo) {
            return TailLanding::Reject;
        }
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, next)
            && let Some(closer) = find_auth_quote_closer(
                text,
                next + open_len,
                frame,
                query_field,
                &mut memo.quote_closer,
            )
        {
            let after_quote = closer + auth_frame_closer_len(frame);
            let empty = text[next + open_len..closer].chars().all(is_python_space);
            let glued_content = text[after_quote..].chars().next().is_some_and(|c| {
                !is_python_space(c)
                    && !matches!(
                        c,
                        ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>' | '"' | '\'' | '\\'
                    )
            });
            if !(empty && glued_content) {
                if !matches!(policy, TailGuardPolicy::None)
                    && quote_content_has_guarded_credential(
                        text,
                        next + open_len,
                        closer,
                        bare_kind,
                        anchors,
                        memo,
                    )
                {
                    return TailLanding::Reject;
                }
                if policy_none {
                    unsafe_starts.push(next + 1, after_quote);
                }
                i = after_quote;
                continue;
            }
        }
        // A whitespace-flanked `:: <HTTP 3-digit status (100..=599)>` with a
        // clean existing tail boundary is a diagnostic tail. Every other
        // colon form falls through to the structural machine below.
        if next > i && bytes.get(next..next + 2) == Some(b"::") {
            let status_start = skip_python_non_eol_space(text, next + 2);
            if status_start > next + 2
                && let Some(&[d0, d1, d2]) = bytes.get(status_start..status_start + 3)
                && matches!(d0, b'1'..=b'5')
                && d1.is_ascii_digit()
                && d2.is_ascii_digit()
            {
                let status_end = status_start + 3;
                match bytes.get(status_end) {
                    None | Some(b'\r' | b'\n') => return TailLanding::Clean(status_end),
                    Some(_)
                        if text[status_end..]
                            .chars()
                            .next()
                            .is_some_and(is_python_space) =>
                    {
                        if policy_none {
                            unsafe_starts.push(next, status_end);
                        }
                        i = status_end;
                        continue;
                    }
                    Some(_)
                        if is_anchor_separator_at(text, status_end, anchors, query_field, memo) =>
                    {
                        return TailLanding::Clean(status_end);
                    }
                    Some(b',' | b';' | b'&' | b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'\\') => {
                        if let Some(end) = auth_tail_boundary_end(
                            text, status_end, bare_kind, anchors, policy, true, memo,
                        ) && (matches!(policy, TailGuardPolicy::None)
                            || !prose_tail_has_guarded_separator(
                                text,
                                end,
                                bare_kind,
                                anchors,
                                tail_suffix_mode(policy),
                                memo,
                            ))
                        {
                            return TailLanding::Clean(end);
                        }
                    }
                    _ => {}
                }
            }
        }
        if policy_none {
            if is_structural_run_start(bytes, next) {
                return TailLanding::ContinuePlain(i);
            }
            if next > scan_start {
                let keep_existing =
                    memo.whitespace_tail[slot_index]
                        .as_ref()
                        .is_some_and(|cached| {
                            cached.scan_start <= scan_start
                                && scan_start < cached.clean_end
                                && cached.clean_end >= next
                        });
                if !keep_existing {
                    memo.whitespace_tail[slot_index] = Some(WhitespaceTailMemo {
                        scan_start,
                        clean_end: next,
                        unsafe_starts,
                    });
                }
            }
            return TailLanding::Clean(next);
        }
        let Some(clean_end) = prose_tail_clean_end(
            text,
            next,
            bare_kind,
            anchors,
            tail_suffix_mode(policy),
            memo,
        ) else {
            return TailLanding::Reject;
        };
        return if is_structural_run_start(bytes, next) {
            TailLanding::ContinuePlain(i)
        } else {
            TailLanding::Clean(clean_end)
        };
    }
}

/// Whether `,`/`;` at `i` is a clean record tail. Ordinary following prose
/// remains outside a single-token credential, but a structural run must be
/// content-free: `token, )` is clean while `token, )secret` is not.
pub(super) fn clean_auth_record_tail_end(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    match record_tail_landing(text, i, query_field, memo) {
        TailLanding::Clean(end) => Some(end),
        TailLanding::ContinuePlain(from) => {
            clean_structural_tail_from(text, from, query_field, anchors, memo)
        }
        TailLanding::Reject => None,
    }
}

pub(super) fn is_clean_auth_record_tail(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    clean_auth_record_tail_end(text, i, query_field, anchors, memo).is_some()
}

/// End of the clean whitespace tail after a resolved token. Complete closed
/// quotes and whitespace-flanked HTTP status diagnostics join the walk
/// iteratively; an unclosed quote or an empty quote with glued content is not
/// a clean tail.
pub(super) fn clean_auth_whitespace_tail_end(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let query_field = bare_kind.stops_at_query_amp();
    match whitespace_tail_landing(text, i, bare_kind, anchors, policy, memo) {
        TailLanding::Clean(end) => Some(end),
        TailLanding::ContinuePlain(from) => {
            let end = clean_structural_tail_from(text, from, query_field, anchors, memo)?;
            if !matches!(policy, TailGuardPolicy::None) && text.as_bytes().get(end) == Some(&b'&') {
                return None;
            }
            Some(end)
        }
        TailLanding::Reject => None,
    }
}

pub(super) fn is_clean_auth_whitespace_tail(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> bool {
    clean_auth_whitespace_tail_end(text, i, bare_kind, anchors, policy, memo).is_some()
}

/// Whether the stop byte at `i` after an ordinary bare auth token is a clean
/// single-token boundary rather than a glued malformed tail.
pub(super) fn is_auth_value_tail_boundary(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> bool {
    auth_tail_boundary_end(text, i, bare_kind, anchors, policy, false, memo).is_some()
}

/// The span of a quoted credential whose content starts at `value`, masked
/// from `start`: a quote closed at a clean tail boundary ends the credential
/// there, so trailing log prose survives; an empty outer quote frame is not a
/// credential; an unclosed or quote-desynchronized frame fails closed to the
/// record end.
pub(super) fn strict_known_scheme_quoted(
    text: &str,
    start: usize,
    site: HeaderValueSite,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start: value,
        frame_start,
        frame,
        bare_kind,
        ..
    } = site;
    let query_field = bare_kind.stops_at_query_amp();
    if is_strict_known_scheme_quote_empty(text, value, frame, frame_start, bare_kind, anchors, memo)
    {
        return None;
    }
    let bytes = text.as_bytes();
    // An enclosing wrapper quote stays outside the credential when its
    // immediate-empty tail reaches the closing quote.
    let wrapped = site.clamp_wrapper().is_some();
    let outcome = scan_auth_quote_closer(text, value, frame, query_field, &mut memo.quote_closer);
    let closed_end = match outcome {
        AuthQuoteCloser::Closed(closer) => Some(closer + auth_frame_closer_len(frame)),
        AuthQuoteCloser::MalformedAt(pos)
            if is_frame_json_outer_quote_closer(text, pos, frame, &mut memo.quote_closer) =>
        {
            return checked_auth_span(text, (start, pos));
        }
        _ => None,
    };
    let mut empty_amp_content = None;
    if let Some(closer_end) = closed_end {
        let immediate_empty_amp = !query_field
            && matches!(outcome, AuthQuoteCloser::Closed(closer) if closer == value)
            && bytes.get(closer_end) == Some(&b'&');
        if immediate_empty_amp {
            let context = StrictFrameContext::initial(frame_start, StrictCommaMode::RecordTail);
            match frame_run_scan(
                text,
                closer_end,
                true,
                StrictScanContext::plain(bare_kind, anchors),
                memo,
                Some(context),
            ) {
                FrameRunStop::Clean(_) => return None,
                FrameRunStop::Content(content) => empty_amp_content = Some(content),
            }
        } else if (is_strict_known_scheme_quoted_tail_boundary(
            text, closer_end, bare_kind, anchors, memo,
        ) && !strict_quoted_tail_has_guarded_content(
            text,
            closer_end,
            bare_kind,
            anchors,
            if text.get(value..closer_end.saturating_sub(auth_frame_closer_len(frame)))
                == Some("***")
            {
                TailSuffixMode::LegacyResidual
            } else {
                TailSuffixMode::CredentialAware
            },
            memo,
        )) || is_frame_json_outer_quote_closer(
            text,
            closer_end,
            frame,
            &mut memo.quote_closer,
        ) || (matches!(
            frame,
            AuthValueFrame::EscapedQuoted(_) | AuthValueFrame::DoubleEscapedQuoted(_)
        ) && auth_frame_quote(frame).is_some_and(|quote| {
            is_escaped_wrapper_close_before_json_delimiter(
                text, closer_end, quote, bare_kind, anchors, memo,
            )
        })) {
            return checked_auth_span(text, (start, closer_end));
        }
    }
    // A malformed frame can contain the quote or closer that made it
    // malformed. Glued content after a structural run is credential content,
    // not a clean outer-frame boundary. Each scan starts after the previous
    // one's terminator, keeping this O(N).
    // A closed but desynchronized value owns everything through that closer;
    // start with its malformed tail rather than stopping at an earlier frame
    // delimiter and leaving the closer's glued content visible.
    let scan_from = match (empty_amp_content, closed_end) {
        (Some(content), _) => content,
        (None, Some(end)) => end,
        (None, None) => {
            strict_outer_frame_content_start(text, value, query_field, anchors, memo, None)
                .unwrap_or(value)
        }
    };
    let stop_at_query_amp = closed_end.is_some() && query_field;
    let mut scan = StrictScanContext::plain(bare_kind, anchors);
    scan.tail_guard_policy = if closed_end.is_none() {
        TailGuardPolicy::UnclosedQuoted
    } else {
        TailGuardPolicy::SchemeCorrelation
    };
    let mut tail = StrictValueTailScan {
        text,
        comma_mode: StrictCommaMode::RecordTail,
        initial_frame_start: None,
        scan,
        clean_tail_until: 0,
        memo_kind: TailMemoKind::RecordTail,
        skip_tail_store: false,
    };
    let mut end = tail.run(scan_from, None, memo);
    while let Some(&byte) = bytes.get(end) {
        if byte == b'&' {
            if stop_at_query_amp {
                let line_end = memchr2_iter(b'\r', b'\n', &bytes[end + 1..])
                    .next()
                    .map_or(bytes.len(), |offset| end + 1 + offset);
                if !auth_bare_query_value_has_fail_closed_quote(text, end + 1, line_end, memo) {
                    break;
                }
            }
            if is_anchor_at(text, end + 1, anchors, stop_at_query_amp, memo) {
                break;
            }
            end = tail.run(end + 1, None, memo);
            continue;
        }
        if matches!(byte, b'"' | b'\'') {
            if wrapped
                && matches!(outcome, AuthQuoteCloser::Closed(closer) if closer == value)
                && is_strict_outer_quote_closer_with_kind(text, end + 1, bare_kind, memo, anchors)
            {
                break;
            }
            match query_quote_resume(text, end, query_field, memo) {
                QueryQuoteResume::Resume(resume) => {
                    end = tail.run(resume, None, memo);
                }
                QueryQuoteResume::BlankFrame(after) => {
                    end = tail.run_after_blank_quote(after, memo);
                }
                QueryQuoteResume::FailClosed(line_end) => {
                    end = line_end;
                    break;
                }
            }
            continue;
        }
        if matches!(byte, b')' | b']' | b'}' | b'>')
            && let Some(content) =
                strict_frame_run_glued_content_start(text, end, stop_at_query_amp, anchors, memo)
        {
            end = tail.run(content, None, memo);
            continue;
        }
        break;
    }
    let end = clamp_enclosing_wrapper_end(text, site, scan_from, end, anchors, memo);
    checked_auth_span(text, (start, end))
}

/// Whether a clean quoted credential's trailing diagnostics contain a live
/// guarded suffix rather than only prose or genuinely redacted values.
pub(super) fn strict_quoted_tail_has_guarded_content(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    mode: TailSuffixMode,
    memo: &mut AnchorScanMemo,
) -> bool {
    let policy = match mode {
        TailSuffixMode::LegacyResidual => TailGuardPolicy::InactiveReservedAnchor,
        TailSuffixMode::CredentialAware => TailGuardPolicy::SchemeCorrelation,
    };
    matches!(
        classify_landing_tail(text, i, bare_kind, anchors, policy, mode, memo),
        LandingVerdict::Reject
    ) || strict_tail_has_later_escaped_quote_sibling(text, i)
}

/// Whether the record tail after a closed quoted frame carries a later
/// comma/semicolon-separated escaped quote sequence before a line break or an
/// unescaped outer quote, as in `", status=200, \"fake\": \"tail"` inside an
/// escaped wrapper. Such sibling-shaped content fails closed with the frame.
pub(super) fn strict_tail_has_later_escaped_quote_sibling(text: &str, from: usize) -> bool {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' | b'\n' => return false,
            b'"' | b'\'' if !has_odd_preceding_backslashes(bytes, i) => return false,
            b',' | b';' => {
                let next = skip_hspace(bytes, i + 1);
                if bytes.get(next) == Some(&b'\\') {
                    return true;
                }
                i = next;
                continue;
            }
            _ => i += text[i..].chars().next().map_or(1, char::len_utf8),
        }
    }
    false
}

/// Whether a closed quote ends a bare known-scheme credential. Unlike an
/// `#auth-param` or wrapped header value, this value has no outer quote frame,
/// so another literal or escaped quote directly after the closer is
/// desynchronization rather than a clean tail boundary. A `,` or `;` is a
/// boundary only before a record tail or recognized anchor or non-anchor
/// logfmt field; `&` is a boundary in query fields or before a record tail,
/// non-anchor logfmt field, or delegable anchor; other structural closers are
/// boundaries only when no credential content is glued to their run.
pub(super) fn is_strict_known_scheme_quoted_tail_boundary(
    text: &str,
    i: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    match bytes.get(i) {
        None => true,
        Some(b',' | b';') => {
            is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                || is_anchor_at(text, i + 1, anchors, query_field, memo)
        }
        Some(b'&') => {
            query_field
                || is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                || is_strict_field_or_delegable_anchor_at(text, i + 1, anchors, query_field, memo)
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_frame_run_glued_content_start(text, i, query_field, anchors, memo).is_none()
        }
        Some(b'"' | b'\'') => false,
        Some(b'\\') => match bytes.get(i + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => true,
            Some(b't') => {
                bare_kind.stops_at_whitespace()
                    || is_anchor_at(text, i + 2, anchors, query_field, memo)
            }
            Some(_) => false,
        },
        Some(_) => {
            (text[i..].chars().next().is_some_and(is_python_space)
                && is_clean_auth_whitespace_tail(
                    text,
                    i,
                    bare_kind,
                    anchors,
                    TailGuardPolicy::None,
                    memo,
                ))
                || is_anchor_at(text, i, anchors, query_field, memo)
                || is_anchor_separator_at(text, i, anchors, query_field, memo)
        }
    }
}

pub(super) enum FollowingKeyTask<'a> {
    Key(Option<FollowingQuotedKeyScan<'a>>),
    Value(usize),
    Tail(usize),
    Walker(FrameRunWalker<'a>),
}

pub(super) enum TailLeafFallback {
    Anchor(usize),
    FieldOrAnchor(usize),
    Whitespace(usize),
}

pub(super) enum FollowingKeyAwaiting<'a> {
    Key(FollowingQuotedKeyScan<'a>),
    Value { closer_end: usize },
    TailLeaf(TailLeafFallback),
    Walker(FrameRunWalker<'a>),
}

/// Whether a closed quote ends a structurally complete tail for sibling and
/// handoff validation. Unlike [`is_strict_known_scheme_quoted_tail_boundary`],
/// non-EOL whitespace is only skipped ahead of an actual record end, a
/// structural closer, or a genuine logfmt boundary, so diagnostic prose after
/// a known-scheme credential remains governed by that separate grammar while a
/// malformed quoted-key tail cannot masquerade as a complete sibling.
pub(super) fn is_strict_structural_quoted_tail_boundary(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let mut at = i;
    while let Some(c) = text.get(at..).and_then(|tail| tail.chars().next()) {
        if matches!(c, '\r' | '\n') {
            return true;
        }
        if is_python_space(c) {
            at += c.len_utf8();
            continue;
        }
        break;
    }
    match bytes.get(at) {
        None => true,
        Some(b',' | b';') => {
            let nxt = skip_hspace(bytes, at + 1);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
                return true;
            }
            is_non_anchor_logfmt_field_at(text, nxt)
        }
        Some(b'&') => {
            query_field
                || matches!(bytes.get(at + 1), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, at + 1)
                || is_strict_field_or_delegable_anchor_at(text, at + 1, anchors, query_field, memo)
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_frame_run_glued_content_start(text, at, query_field, anchors, memo).is_none()
        }
        Some(b'"' | b'\'') => false,
        Some(b'\\') => match bytes.get(at + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => true,
            Some(b't') => is_anchor_at(text, at + 2, anchors, query_field, memo),
            _ => false,
        },
        Some(_) => {
            is_anchor_at(text, at, anchors, query_field, memo)
                || is_anchor_separator_at(text, at, anchors, query_field, memo)
        }
    }
}

/// Classify the comma/semicolon tail after a partial owner's accepted value
/// or outer quote. OWS-only tails must resolve to an actual record end, a
/// genuine non-anchor logfmt boundary, a complete JSON sibling, or an anchor
/// that continues the iterative handoff chain.
pub(super) fn handoff_punctuation_tail(
    text: &str,
    pos: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailDecision {
    let bytes = text.as_bytes();
    let nxt = skip_hspace(bytes, pos + 1);
    if nxt == pos + 1 {
        return if is_strict_record_tail(text, nxt)
            || is_following_json_sibling_with(
                text,
                nxt,
                query_field,
                false,
                &mut memo.quote_closer,
                true,
            ) {
            TailDecision::Accept
        } else {
            TailDecision::Continue(nxt)
        };
    }
    if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
        return TailDecision::Accept;
    }
    if bytes.get(pos) == Some(&b',')
        && bytes.get(nxt) == Some(&b'\\')
        && matches!(bytes.get(nxt + 1), None | Some(b'\r' | b'\n' | b'n' | b'r'))
    {
        return TailDecision::Accept;
    }
    if is_following_json_sibling_with(text, nxt, query_field, false, &mut memo.quote_closer, true) {
        return TailDecision::Accept;
    }
    if classify_anchor_at(text, nxt).is_some() {
        return TailDecision::Continue(nxt);
    }
    TailDecision::Continue(nxt)
}

/// Whether `key_start` opens a quoted key whose value is either unquoted or a
/// complete closed quote at a clean tail boundary (or before another compact
/// quoted key `,"k":`). Used by quote framing and handoff tail validation;
/// its tail check deliberately validates structural quote closure rather than
/// inheriting the caller's active-owner anchor policy.
pub(super) fn is_complete_following_quoted_key(
    text: &str,
    key_start: usize,
    bare_kind: BareFrameKind,
    memo: &mut AnchorScanMemo,
) -> bool {
    resolve_following_quoted_key(text, key_start, bare_kind, memo)
}

/// Settle a following-quoted-key chain iteratively. A quoted key's value tail
/// can begin another quoted key, so resolving it recursively would grow the
/// call stack with every link (and overflow on untrusted log lines); the
/// chain shares one anchor memo and explicit awaiting stack instead.
pub(super) fn resolve_following_quoted_key(
    text: &str,
    key_start: usize,
    bare_kind: BareFrameKind,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = bare_kind.stops_at_query_amp();
    let previous_lookahead = memo.quote_closer.in_following_key_lookahead;
    let previous_tail_only = memo.quote_closer.object_value_tail_only;
    let bytes = text.as_bytes();
    let anchors = PreservedAnchors::default();
    let mut awaiting: Vec<FollowingKeyAwaiting<'_>> = Vec::new();
    let mut task = Some(FollowingKeyTask::Key(FollowingQuotedKeyScan::new(
        bytes, key_start, false,
    )));
    let mut resolved: Option<bool> = None;
    let answer = loop {
        if let Some(result) = resolved.take() {
            let Some(frame) = awaiting.pop() else {
                break result;
            };
            match frame {
                FollowingKeyAwaiting::Key(mut scan) => {
                    if result {
                        resolved = Some(true);
                    } else if let Some(value) = scan.next_value() {
                        awaiting.push(FollowingKeyAwaiting::Key(scan));
                        task = Some(FollowingKeyTask::Value(value));
                    } else {
                        resolved = Some(false);
                    }
                }
                FollowingKeyAwaiting::Value { closer_end } => {
                    resolved = Some(
                        result
                            || (bytes.get(closer_end) == Some(&b',')
                                && quote_frame_at(bytes, closer_end + 1).is_some_and(
                                    |(_, len)| {
                                        following_quoted_key_value_start(
                                            bytes,
                                            closer_end + 1 + len,
                                        )
                                        .is_some()
                                    },
                                )),
                    );
                }
                FollowingKeyAwaiting::TailLeaf(fallback) => {
                    resolved = Some(
                        result
                            || match fallback {
                                TailLeafFallback::Anchor(pos) => {
                                    is_anchor_at(text, pos, anchors, query_field, memo)
                                }
                                TailLeafFallback::FieldOrAnchor(pos) => {
                                    is_strict_field_or_delegable_anchor_at(
                                        text,
                                        pos,
                                        anchors,
                                        query_field,
                                        memo,
                                    )
                                }
                                TailLeafFallback::Whitespace(pos) => {
                                    is_anchor_at(text, pos, anchors, query_field, memo)
                                        || is_anchor_separator_at(
                                            text,
                                            pos,
                                            anchors,
                                            query_field,
                                            memo,
                                        )
                                }
                            },
                    );
                }
                FollowingKeyAwaiting::Walker(mut walker) => match walker.resume(result, memo) {
                    FrameRunProgress::Stop(FrameRunStop::Clean(_)) => resolved = Some(true),
                    FrameRunProgress::Stop(FrameRunStop::Content(_)) => resolved = Some(false),
                    FrameRunProgress::Pending { key_start } => {
                        awaiting.push(FollowingKeyAwaiting::Walker(walker));
                        task = Some(FollowingKeyTask::Key(FollowingQuotedKeyScan::new(
                            bytes, key_start, false,
                        )));
                    }
                },
            }
            continue;
        }
        let Some(current) = task.take() else {
            break false;
        };
        match current {
            FollowingKeyTask::Key(scan) => match scan {
                Some(mut scan) => {
                    if let Some(value) = scan.next_value() {
                        awaiting.push(FollowingKeyAwaiting::Key(scan));
                        task = Some(FollowingKeyTask::Value(value));
                    } else {
                        resolved = Some(false);
                    }
                }
                None => resolved = Some(false),
            },
            FollowingKeyTask::Value(value) => {
                let Some((value_frame, open_len)) = quote_frame_at(bytes, value) else {
                    resolved = Some(true);
                    continue;
                };
                let frame = match value_frame {
                    QuoteFrame::Plain(quote) => AuthValueFrame::Quoted(quote),
                    QuoteFrame::Escaped(quote) => AuthValueFrame::EscapedQuoted(quote),
                };
                let closer = {
                    let m = &mut memo.quote_closer;
                    m.in_following_key_lookahead = true;
                    m.object_value_tail_only = true;
                    let closer = m.find(text, value + open_len, frame, query_field);
                    m.in_following_key_lookahead = true;
                    m.object_value_tail_only = false;
                    closer
                };
                let Some(closer) = closer else {
                    resolved = Some(false);
                    continue;
                };
                let closer_end = closer + auth_frame_closer_len(frame);
                awaiting.push(FollowingKeyAwaiting::Value { closer_end });
                task = Some(FollowingKeyTask::Tail(closer_end));
            }
            FollowingKeyTask::Tail(closer_end) => match bytes.get(closer_end) {
                None => resolved = Some(true),
                Some(b',' | b';') => match record_tail_landing(text, closer_end, query_field, memo)
                {
                    TailLanding::Clean(_) => resolved = Some(true),
                    TailLanding::ContinuePlain(from) => {
                        awaiting.push(FollowingKeyAwaiting::TailLeaf(TailLeafFallback::Anchor(
                            closer_end + 1,
                        )));
                        task = Some(FollowingKeyTask::Walker(FrameRunWalker::plain(
                            text, from, bare_kind, anchors,
                        )));
                    }
                    TailLanding::Reject => {
                        resolved = Some(is_anchor_at(
                            text,
                            closer_end + 1,
                            anchors,
                            query_field,
                            memo,
                        ));
                    }
                },
                Some(b'&') => {
                    if query_field {
                        resolved = Some(true);
                    } else {
                        match record_tail_landing(text, closer_end, query_field, memo) {
                            TailLanding::Clean(_) => resolved = Some(true),
                            TailLanding::ContinuePlain(from) => {
                                awaiting.push(FollowingKeyAwaiting::TailLeaf(
                                    TailLeafFallback::FieldOrAnchor(closer_end + 1),
                                ));
                                task = Some(FollowingKeyTask::Walker(FrameRunWalker::plain(
                                    text, from, bare_kind, anchors,
                                )));
                            }
                            TailLanding::Reject => {
                                resolved = Some(is_strict_field_or_delegable_anchor_at(
                                    text,
                                    closer_end + 1,
                                    anchors,
                                    query_field,
                                    memo,
                                ));
                            }
                        }
                    }
                }
                Some(b')' | b']' | b'}' | b'>') => {
                    resolved = Some(
                        strict_frame_run_glued_content_start(
                            text,
                            closer_end,
                            query_field,
                            anchors,
                            memo,
                        )
                        .is_none(),
                    );
                }
                Some(b'"' | b'\'') => resolved = Some(false),
                Some(b'\\') => {
                    resolved = Some(match bytes.get(closer_end + 1) {
                        None | Some(b'\r' | b'\n' | b'n' | b'r') => true,
                        Some(b't') => {
                            is_anchor_at(text, closer_end + 2, anchors, query_field, memo)
                        }
                        Some(_) => false,
                    });
                }
                Some(_) => {
                    if text[closer_end..]
                        .chars()
                        .next()
                        .is_some_and(is_python_space)
                    {
                        match whitespace_tail_landing(
                            text,
                            closer_end,
                            bare_kind,
                            anchors,
                            TailGuardPolicy::None,
                            memo,
                        ) {
                            TailLanding::Clean(_) => resolved = Some(true),
                            TailLanding::ContinuePlain(from) => {
                                awaiting.push(FollowingKeyAwaiting::TailLeaf(
                                    TailLeafFallback::Whitespace(closer_end),
                                ));
                                task = Some(FollowingKeyTask::Walker(FrameRunWalker::plain(
                                    text, from, bare_kind, anchors,
                                )));
                            }
                            TailLanding::Reject => {
                                resolved = Some(
                                    is_anchor_at(text, closer_end, anchors, query_field, memo)
                                        || is_anchor_separator_at(
                                            text,
                                            closer_end,
                                            anchors,
                                            query_field,
                                            memo,
                                        ),
                                );
                            }
                        }
                    } else {
                        resolved = Some(
                            is_anchor_at(text, closer_end, anchors, query_field, memo)
                                || is_anchor_separator_at(
                                    text,
                                    closer_end,
                                    anchors,
                                    query_field,
                                    memo,
                                ),
                        );
                    }
                }
            },
            FollowingKeyTask::Walker(mut walker) => match walker.step(memo) {
                FrameRunProgress::Stop(FrameRunStop::Clean(_)) => resolved = Some(true),
                FrameRunProgress::Stop(FrameRunStop::Content(_)) => resolved = Some(false),
                FrameRunProgress::Pending { key_start } => {
                    awaiting.push(FollowingKeyAwaiting::Walker(walker));
                    task = Some(FollowingKeyTask::Key(FollowingQuotedKeyScan::new(
                        bytes, key_start, false,
                    )));
                }
            },
        }
    };
    memo.quote_closer.in_following_key_lookahead = previous_lookahead;
    memo.quote_closer.object_value_tail_only = previous_tail_only;
    answer
}

/// Whether a quote immediately before `after_quote` cleanly closes an outer
/// frame (such as an embedded JSON or repr string) rather than gluing more
/// credential material to the token.
pub(super) fn is_strict_outer_quote_closer(
    text: &str,
    after_quote: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
    anchors: PreservedAnchors,
) -> bool {
    is_strict_outer_quote_closer_with_kind(
        text,
        after_quote,
        BareFrameKind::from_query_field(query_field),
        memo,
        anchors,
    )
}

pub(super) fn is_strict_outer_quote_closer_with_kind(
    text: &str,
    after_quote: usize,
    bare_kind: BareFrameKind,
    memo: &mut AnchorScanMemo,
    anchors: PreservedAnchors,
) -> bool {
    let bytes = text.as_bytes();
    let query_field = bare_kind.stops_at_query_amp();
    if is_strict_known_scheme_quoted_tail_boundary(text, after_quote, bare_kind, anchors, memo) {
        return true;
    }
    if matches!(bytes.get(after_quote), Some(b',' | b';')) {
        return is_following_json_sibling_with(
            text,
            after_quote + 1,
            query_field,
            false,
            &mut memo.quote_closer,
            true,
        );
    }
    let mut at = after_quote;
    while matches!(bytes.get(at), Some(b')' | b']' | b'}')) {
        at += 1;
    }
    let at = skip_hspace(bytes, at);
    bytes.get(at) == Some(&b',')
        && is_following_json_sibling_with(
            text,
            at + 1,
            query_field,
            false,
            &mut memo.quote_closer,
            true,
        )
}

/// The byte just past the canonical closing delimiter of the outer wrapper
/// quote `wrapper` starting at `at`, or `None` when no delimiter starts there.
pub(super) fn matches_wrapper_closer_end(
    text: &str,
    at: usize,
    wrapper: QuoteFrame,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    // Only a maximal run's first backslash (or a genuinely unescaped quote)
    // can begin the wrapper delimiter. Matching a suffix would both misread
    // escaped content as the outer closer and rescan long runs quadratically.
    if at > 0 && bytes.get(at - 1) == Some(&b'\\') {
        return None;
    }
    match wrapper {
        QuoteFrame::Plain(quote) => {
            if bytes.get(at) == Some(&quote) {
                return Some(at + 1);
            }
            if bytes.get(at) != Some(&b'\\') {
                return None;
            }
            let mut end = at;
            while bytes.get(end) == Some(&b'\\') {
                end += 1;
            }
            let slashes = end - at;
            (slashes >= 2
                && slashes.is_multiple_of(2)
                && bytes.get(end) == Some(&quote)
                && classify_even_quote_suffix(text, end, quote, query_field, memo)
                    == PlainQuoteDecision::Close)
                .then_some(end + 1)
        }
        QuoteFrame::Escaped(quote) => {
            if bytes.get(at) != Some(&b'\\') {
                return None;
            }
            let mut end = at;
            while bytes.get(end) == Some(&b'\\') {
                end += 1;
            }
            let slashes = end - at;
            (bytes.get(end) == Some(&quote) && slashes % 4 == 1).then_some(end + 1)
        }
    }
}

/// Whether `at` starts the canonical closing delimiter of the outer wrapper
/// quote `wrapper`.
pub(super) fn matches_wrapper_closer_at(
    text: &str,
    at: usize,
    wrapper: QuoteFrame,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    matches_wrapper_closer_end(text, at, wrapper, query_field, memo).is_some()
}

/// Whether a matched wrapper closer starting at `at` is itself followed by a
/// clean outer boundary.
pub(super) fn matches_clean_wrapper_closer_at(
    text: &str,
    at: usize,
    wrapper: QuoteFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let Some(end) =
        matches_wrapper_closer_end(text, at, wrapper, query_field, &mut memo.quote_closer)
    else {
        return false;
    };
    is_strict_outer_quote_closer(text, end, query_field, memo, anchors)
        || is_json_outer_quote_closer(text, end - 1, &mut memo.quote_closer)
}

/// Whether the quote frame whose content starts at `after` is the outer
/// closer of an enclosing wrapper rather than a list element, proven only by
/// a genuine outer-closer boundary so leading-space quoted elements always mask.
pub(super) fn is_comma_list_outer_quote_closer(
    text: &str,
    after: usize,
    frame: AuthValueFrame,
    check_element_closer: bool,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = scan.query_field();
    let anchors = scan.anchors;
    let wrapper = scan.clamp_wrapper();
    let bytes = text.as_bytes();
    let skipped = skip_hspace(bytes, after);
    if matches!(bytes.get(skipped), None | Some(b'\r' | b'\n')) {
        return true;
    }
    if let Some(wrapper) = wrapper
        && matches_clean_wrapper_closer_at(text, after, wrapper, query_field, anchors, memo)
    {
        return true;
    }
    // A canonical closer proves that a comma-introduced quote opens an
    // element. Use a copied memo so this lookahead cannot affect outer scans.
    let quote_closer = memo.quote_closer;
    let has_element_closer = || {
        if !check_element_closer {
            return false;
        }
        let mut lookahead = quote_closer;
        find_auth_quote_closer(text, after, frame, query_field, &mut lookahead).is_some()
    };
    match bytes.get(after) {
        Some(b'}' | b']' | b')' | b'>') => {
            !has_element_closer()
                && strict_frame_run_glued_content_start(text, after, query_field, anchors, memo)
                    .is_none()
        }
        Some(b',' | b';') => {
            !has_element_closer()
                && (is_following_json_sibling_with(
                    text,
                    after + 1,
                    query_field,
                    false,
                    &mut memo.quote_closer,
                    true,
                ) || is_clean_auth_record_tail(text, after, query_field, anchors, memo)
                    || is_anchor_at(text, after + 1, anchors, query_field, memo))
        }
        Some(b'&') => {
            !has_element_closer()
                && (is_clean_auth_record_tail(text, after, query_field, anchors, memo)
                    || is_strict_field_or_delegable_anchor_at(
                        text,
                        after + 1,
                        anchors,
                        query_field,
                        memo,
                    ))
        }
        Some(b'\\') => {
            !has_element_closer()
                && match bytes.get(after + 1) {
                    None | Some(b'n' | b'r' | b'\r' | b'\n') => true,
                    Some(b't') => is_strict_field_or_delegable_anchor_at(
                        text,
                        after + 2,
                        anchors,
                        query_field,
                        memo,
                    ),
                    _ => false,
                }
        }
        Some(b' ' | b'\t') => {
            let field_start = skip_hspace(bytes, after);
            wrapper.is_some_and(|outer| {
                let outer_quote = match outer {
                    QuoteFrame::Plain(quote) | QuoteFrame::Escaped(quote) => quote,
                };
                auth_frame_quote(frame) == Some(outer_quote)
            }) && !has_element_closer()
                && is_non_anchor_logfmt_field_at(text, field_start)
        }
        _ => false,
    }
}

pub(super) enum FrameRunStop {
    Content(usize),
    Clean(usize),
}

#[derive(Clone, Copy)]
pub(super) struct FrameRunScanState {
    pub(super) bracket_cursor: Option<BracketCursor>,
    pub(super) amp_count: usize,
    pub(super) all_closers_matched: bool,
    pub(super) saw_matched_closer: bool,
    pub(super) saw_comma: bool,
}

impl Default for FrameRunScanState {
    fn default() -> Self {
        Self {
            bracket_cursor: None,
            amp_count: 0,
            all_closers_matched: true,
            saw_matched_closer: false,
            saw_comma: false,
        }
    }
}

/// Walk a structural frame-punctuation run starting at `i` and return the
/// first byte that carries credential content, or the clean boundary endpoint
/// where the tail terminates in a record/field/anchor/frame boundary. Both the
/// glued mid-value check ([`strict_frame_run_glued_content_start`], whitespace
/// terminates) and the leading outer-frame check
/// ([`strict_outer_frame_content_start`], whitespace is crossed and quote
/// frames are validated) share this walk so their punctuation set, escape
/// handling, and anchor/field checks cannot drift apart.
pub(super) fn frame_run_scan(
    text: &str,
    i: usize,
    cross_whitespace: bool,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> FrameRunStop {
    let mut state = FrameRunScanState::default();
    frame_run_scan_with_state(text, i, cross_whitespace, scan, memo, context, &mut state)
}

pub(super) enum FrameQuoteStep {
    Stop(FrameRunStop),
    SkipImmediatePair {
        closer_end: usize,
        next: usize,
    },
    SwitchInitialFromPair {
        pair_quote: usize,
        closer_end: usize,
    },
    ResetPlain(usize),
    /// The quote frame's tail delegates to a following-quoted-key check that
    /// the iterative driver must settle before the step can be applied.
    CheckFollowingKey {
        key_start: usize,
        quote_pos: usize,
    },
}

/// Classify one quote frame encounter during a frame-run walk without
/// recursing into the frame-run scanner.
pub(super) fn frame_run_quote_step(
    text: &str,
    i: usize,
    frame: AuthValueFrame,
    initial_mode: bool,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> FrameQuoteStep {
    let query_field = bare_kind.stops_at_query_amp();
    let open_len = match frame {
        AuthValueFrame::EscapedQuoted(_) => 2,
        AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::WrapperQuoted(_)
        | AuthValueFrame::Bare { .. } => 1,
    };
    let value = i + open_len;
    if let Some((pair_frame, pair_len, closer_end)) =
        immediate_empty_quote_pair_at(text.as_bytes(), i)
    {
        if initial_mode {
            if is_frame_json_outer_quote_closer(
                text,
                closer_end,
                pair_frame,
                &mut memo.quote_closer,
            ) {
                return FrameQuoteStep::Stop(FrameRunStop::Clean(closer_end));
            }
            return FrameQuoteStep::SkipImmediatePair {
                closer_end,
                next: i + pair_len,
            };
        }
        return match classify_empty_quote_tail_step(
            text, closer_end, pair_frame, bare_kind, anchors, memo,
        ) {
            EmptyQuoteTailStep::Clean(end) => FrameQuoteStep::Stop(FrameRunStop::Clean(end)),
            EmptyQuoteTailStep::Content(pos) => FrameQuoteStep::Stop(FrameRunStop::Content(pos)),
            EmptyQuoteTailStep::ContinueInitial(closer_end) => {
                FrameQuoteStep::SwitchInitialFromPair {
                    pair_quote: i,
                    closer_end,
                }
            }
            EmptyQuoteTailStep::ContinuePlain(from) => FrameQuoteStep::ResetPlain(from),
        };
    }
    match classify_non_immediate_quote_step(text, value, frame, query_field, anchors, memo) {
        NonImmediateQuoteStep::Clean => FrameQuoteStep::Stop(FrameRunStop::Clean(i)),
        NonImmediateQuoteStep::Dirty => FrameQuoteStep::Stop(FrameRunStop::Content(i)),
        NonImmediateQuoteStep::ContinuePlain(from) => FrameQuoteStep::ResetPlain(from),
        NonImmediateQuoteStep::CheckFollowingKey(key_start) => FrameQuoteStep::CheckFollowingKey {
            key_start,
            quote_pos: i,
        },
    }
}

/// Mutable per-call frame-run state, shared so both the plain-quote and
/// escaped-quote arms apply a classified step through one implementation.
pub(super) struct FrameRunLoopState {
    pub(super) initial: Option<StrictFrameContext>,
    pub(super) frame_start: usize,
    pub(super) after_comma: bool,
    pub(super) separated: bool,
    pub(super) ows_after_last: bool,
    pub(super) switched_from_plain: bool,
    pub(super) last_empty_quote: Option<(usize, usize)>,
}

impl FrameRunLoopState {
    /// Apply one classified quote step: `Some(stop)` ends the scan, `None`
    /// leaves the loop to continue from the updated cursor.
    pub(super) fn apply_quote_step(
        &mut self,
        step: FrameQuoteStep,
        i: &mut usize,
        state: &mut FrameRunScanState,
    ) -> Option<FrameRunStop> {
        match step {
            FrameQuoteStep::Stop(stop) => Some(stop),
            FrameQuoteStep::SkipImmediatePair { closer_end, next } => {
                if self.switched_from_plain {
                    self.last_empty_quote = Some((*i, closer_end));
                }
                *i = next;
                self.ows_after_last = false;
                None
            }
            FrameQuoteStep::SwitchInitialFromPair {
                pair_quote,
                closer_end,
            } => {
                self.initial = Some(StrictFrameContext::initial(
                    self.frame_start,
                    StrictCommaMode::RecordTail,
                ));
                *state = FrameRunScanState::default();
                self.after_comma = false;
                self.separated = false;
                self.ows_after_last = false;
                self.switched_from_plain = true;
                self.last_empty_quote = Some((pair_quote, closer_end));
                *i = closer_end;
                None
            }
            FrameQuoteStep::ResetPlain(from) => {
                // Equivalent to a fresh plain frame-run scan from `from`.
                self.initial = None;
                self.frame_start = from;
                *state = FrameRunScanState::default();
                self.after_comma = false;
                self.separated = false;
                self.ows_after_last = false;
                self.switched_from_plain = false;
                self.last_empty_quote = None;
                *i = from;
                None
            }
            // Every walker call site intercepts a pending following-key check
            // before applying its quote step.
            FrameQuoteStep::CheckFollowingKey { .. } => {
                unreachable!("following-key check must be resolved before applying a quote step")
            }
        }
    }

    /// Position to report when an Initial-role scan that entered from a plain
    /// region stops at credential content: keep the final empty quote pair as
    /// the resume point so the caller advances over it once, preserving
    /// resolved-prefix `&<field>` geometry in O(N).
    pub(super) fn content_pos(&self, i: usize) -> usize {
        if self.switched_from_plain {
            self.last_empty_quote.map_or(i, |(quote, _)| quote)
        } else {
            i
        }
    }
}

pub(super) enum FrameRunProgress {
    Stop(FrameRunStop),
    /// The walk suspended on a following-quoted-key check starting at
    /// `key_start`; the caller must answer it with [`FrameRunWalker::resume`].
    Pending {
        key_start: usize,
    },
}

/// The step deferred while a following-quoted-key check is outstanding.
pub(super) enum PendingQuotedKey {
    /// Site B/C: true stops clean at the quote, false runs the quote step.
    QuoteAfterComma { quote_pos: usize },
    /// Site A: true stops clean at the quote, false stops on content there.
    NonImmediate { quote_pos: usize },
}

/// Resumable structural frame-punctuation walk. Both the glued mid-value check
/// ([`strict_frame_run_glued_content_start`], whitespace terminates) and the
/// leading outer-frame check ([`strict_outer_frame_content_start`], whitespace
/// is crossed and quote frames are validated) share this walk so their
/// punctuation set, escape handling, and anchor/field checks cannot drift
/// apart. Following-quoted-key checks suspend the walk so callers can resolve
/// them iteratively instead of nesting stack frames.
pub(super) struct FrameRunWalker<'a> {
    pub(super) text: &'a str,
    pub(super) bare_kind: BareFrameKind,
    pub(super) query_field: bool,
    pub(super) anchors: PreservedAnchors,
    pub(super) cross_whitespace: bool,
    pub(super) i: usize,
    pub(super) loop_state: FrameRunLoopState,
    pub(super) state: FrameRunScanState,
    pub(super) pending: Option<PendingQuotedKey>,
    pub(super) skip_check_at: Option<usize>,
}

impl<'a> FrameRunWalker<'a> {
    pub(super) fn new(
        text: &'a str,
        i: usize,
        cross_whitespace: bool,
        scan: StrictScanContext,
        context: Option<StrictFrameContext>,
    ) -> Self {
        let initial = context.filter(|ctx| ctx.role == StrictValueRole::Initial);
        Self {
            text,
            bare_kind: scan.bare_kind,
            query_field: scan.query_field(),
            anchors: scan.anchors,
            cross_whitespace,
            i,
            loop_state: FrameRunLoopState {
                initial,
                frame_start: initial.map_or(i, |ctx| ctx.frame_start),
                after_comma: false,
                separated: false,
                ows_after_last: false,
                switched_from_plain: false,
                last_empty_quote: None,
            },
            state: FrameRunScanState::default(),
            pending: None,
            skip_check_at: None,
        }
    }

    pub(super) fn plain(
        text: &'a str,
        i: usize,
        bare_kind: BareFrameKind,
        anchors: PreservedAnchors,
    ) -> Self {
        Self::new(
            text,
            i,
            true,
            StrictScanContext::plain(bare_kind, anchors),
            None,
        )
    }

    pub(super) fn run_to_stop(&mut self, memo: &mut AnchorScanMemo) -> FrameRunStop {
        let mut progress = self.step(memo);
        loop {
            match progress {
                FrameRunProgress::Stop(stop) => return stop,
                FrameRunProgress::Pending { key_start } => {
                    let answer =
                        resolve_following_quoted_key(self.text, key_start, self.bare_kind, memo);
                    progress = self.resume(answer, memo);
                }
            }
        }
    }

    pub(super) fn resume(&mut self, answer: bool, memo: &mut AnchorScanMemo) -> FrameRunProgress {
        let Some(pending) = self.pending.take() else {
            return FrameRunProgress::Stop(FrameRunStop::Content(self.i));
        };
        match pending {
            PendingQuotedKey::QuoteAfterComma { quote_pos } => {
                if answer {
                    return FrameRunProgress::Stop(FrameRunStop::Clean(quote_pos));
                }
                self.i = quote_pos;
                self.skip_check_at = Some(quote_pos);
                self.step(memo)
            }
            PendingQuotedKey::NonImmediate { quote_pos } => FrameRunProgress::Stop(if answer {
                FrameRunStop::Clean(quote_pos)
            } else {
                FrameRunStop::Content(quote_pos)
            }),
        }
    }

    pub(super) fn step(&mut self, memo: &mut AnchorScanMemo) -> FrameRunProgress {
        let text = self.text;
        let query_field = self.query_field;
        let anchors = self.anchors;
        let cross_whitespace = self.cross_whitespace;
        let bytes = text.as_bytes();
        loop {
            let i = self.i;
            let &b = match bytes.get(i) {
                Some(b) => b,
                None => return FrameRunProgress::Stop(FrameRunStop::Clean(i)),
            };
            if self.skip_check_at.is_some_and(|pos| pos != i) {
                self.skip_check_at = None;
            }
            if matches!(b, b'\r' | b'\n') {
                return FrameRunProgress::Stop(FrameRunStop::Clean(i));
            }
            if !b.is_ascii() {
                let Some(c) = text[i..].chars().next() else {
                    return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                };
                if is_python_space(c) {
                    if !cross_whitespace {
                        return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                    }
                    self.i = skip_python_non_eol_space(text, i + c.len_utf8());
                    self.loop_state.separated = true;
                    if self.loop_state.initial.is_some() {
                        self.loop_state.ows_after_last = true;
                    }
                    continue;
                }
                if is_anchor_separator_at(text, i, anchors, query_field, memo) {
                    return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                }
                if cross_whitespace {
                    if is_anchor_at(text, i + c.len_utf8(), anchors, query_field, memo) {
                        return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                    }
                    if let Some(ctx) = self.loop_state.initial {
                        if is_strict_field_or_delegable_anchor_at(
                            text,
                            i,
                            anchors,
                            query_field,
                            memo,
                        ) {
                            if self.loop_state.ows_after_last
                                && self.state.all_closers_matched
                                && self.state.amp_count <= 1
                                && !(ctx.comma_blocks_eq
                                    && self.state.saw_comma
                                    && !self.state.saw_matched_closer)
                            {
                                return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                            }
                            return FrameRunProgress::Stop(FrameRunStop::Content(
                                self.loop_state.content_pos(i),
                            ));
                        }
                        return FrameRunProgress::Stop(FrameRunStop::Content(i));
                    }
                    if self.loop_state.separated
                        && is_strict_field_or_delegable_anchor_at(
                            text,
                            i,
                            anchors,
                            query_field,
                            memo,
                        )
                    {
                        return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                    }
                    return FrameRunProgress::Stop(FrameRunStop::Content(i));
                }
                return FrameRunProgress::Stop(FrameRunStop::Content(i));
            }
            if matches!(b, b' ' | b'\t' | 0x0b | 0x0c | 0x1c..=0x1f) {
                if !cross_whitespace {
                    return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                }
                self.i = skip_python_non_eol_space(text, i + 1);
                self.loop_state.separated = true;
                if self.loop_state.initial.is_some() {
                    self.loop_state.ows_after_last = true;
                }
                continue;
            }
            if matches!(b, b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>') {
                if b == b'&' && query_field {
                    return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                }
                if let Some(ctx) = self.loop_state.initial {
                    match b {
                        b'&' => {
                            self.state.amp_count += 1;
                            self.loop_state.ows_after_last = false;
                        }
                        b',' => {
                            self.loop_state.after_comma = true;
                            self.state.saw_comma = true;
                            self.loop_state.ows_after_last = false;
                        }
                        b';' | b':' => {
                            self.loop_state.ows_after_last = false;
                        }
                        b')' | b']' | b'}' | b'>' => {
                            let mut cursor = match self.state.bracket_cursor {
                                Some(cursor) => cursor,
                                None => memo.brackets.snapshot_at(text, ctx.frame_start),
                            };
                            let matched =
                                memo.brackets
                                    .match_closer(text, ctx.frame_start, &mut cursor, b);
                            self.state.bracket_cursor = Some(cursor);
                            if matched {
                                self.state.saw_matched_closer = true;
                            } else {
                                self.state.all_closers_matched = false;
                            }
                            self.loop_state.ows_after_last = false;
                        }
                        _ => {}
                    }
                } else {
                    if b == b',' {
                        self.loop_state.after_comma = true;
                    }
                    if b == b'&' {
                        self.loop_state.separated = true;
                    }
                }
                self.i += 1;
                continue;
            }
            if matches!(b, b'"' | b'\'') {
                if cross_whitespace {
                    let frame = match b {
                        b'"' => AuthValueFrame::Quoted(b'"'),
                        _ => AuthValueFrame::Quoted(b'\''),
                    };
                    let value = i + 1;
                    if self.loop_state.after_comma && self.skip_check_at != Some(i) {
                        self.pending = Some(PendingQuotedKey::QuoteAfterComma { quote_pos: i });
                        return FrameRunProgress::Pending { key_start: value };
                    }
                    self.skip_check_at = None;
                    let step = frame_run_quote_step(
                        text,
                        i,
                        frame,
                        self.loop_state.initial.is_some(),
                        self.bare_kind,
                        anchors,
                        memo,
                    );
                    if let FrameQuoteStep::CheckFollowingKey {
                        key_start,
                        quote_pos,
                    } = step
                    {
                        self.pending = Some(PendingQuotedKey::NonImmediate { quote_pos });
                        return FrameRunProgress::Pending { key_start };
                    }
                    if let Some(stop) =
                        self.loop_state
                            .apply_quote_step(step, &mut self.i, &mut self.state)
                    {
                        return FrameRunProgress::Stop(stop);
                    }
                    continue;
                }
                self.i += 1;
                continue;
            }
            if b == b'\\' {
                if cross_whitespace
                    && self.loop_state.initial.is_some()
                    && let Some((frame, pair_len, closer_end)) =
                        immediate_empty_quote_pair_at(bytes, i)
                    && !is_frame_json_outer_quote_closer(
                        text,
                        closer_end,
                        frame,
                        &mut memo.quote_closer,
                    )
                {
                    if self.loop_state.switched_from_plain {
                        self.loop_state.last_empty_quote = Some((i, closer_end));
                    }
                    self.i += pair_len;
                    self.loop_state.ows_after_last = false;
                    continue;
                }
                if cross_whitespace
                    && let Some((frame, open_len)) = auth_param_quote_frame(bytes, i)
                {
                    let value = i + open_len;
                    if self.loop_state.after_comma && self.skip_check_at != Some(i) {
                        self.pending = Some(PendingQuotedKey::QuoteAfterComma { quote_pos: i });
                        return FrameRunProgress::Pending { key_start: value };
                    }
                    self.skip_check_at = None;
                    let step = frame_run_quote_step(
                        text,
                        i,
                        frame,
                        self.loop_state.initial.is_some(),
                        self.bare_kind,
                        anchors,
                        memo,
                    );
                    if let FrameQuoteStep::CheckFollowingKey {
                        key_start,
                        quote_pos,
                    } = step
                    {
                        self.pending = Some(PendingQuotedKey::NonImmediate { quote_pos });
                        return FrameRunProgress::Pending { key_start };
                    }
                    if let Some(stop) =
                        self.loop_state
                            .apply_quote_step(step, &mut self.i, &mut self.state)
                    {
                        return FrameRunProgress::Stop(stop);
                    }
                    continue;
                }
                match bytes.get(i + 1) {
                    None | Some(b'n' | b'r') => {
                        return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                    }
                    Some(b't') if is_anchor_at(text, i + 2, anchors, query_field, memo) => {
                        return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                    }
                    _ => {}
                }
            }
            if is_anchor_separator_at(text, i, anchors, query_field, memo) {
                return FrameRunProgress::Stop(FrameRunStop::Clean(i));
            }
            if !cross_whitespace {
                let Some(c) = text[i..].chars().next() else {
                    return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                };
                if !is_python_space(c)
                    && !is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo)
                {
                    return FrameRunProgress::Stop(FrameRunStop::Content(i));
                }
                return FrameRunProgress::Stop(FrameRunStop::Clean(i));
            }
            if is_anchor_at(text, i, anchors, query_field, memo) {
                return FrameRunProgress::Stop(FrameRunStop::Clean(i));
            }
            if let Some(ctx) = self.loop_state.initial {
                if is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo) {
                    if self.loop_state.ows_after_last
                        && self.state.all_closers_matched
                        && self.state.amp_count <= 1
                        && !(ctx.comma_blocks_eq
                            && self.state.saw_comma
                            && !self.state.saw_matched_closer)
                    {
                        return FrameRunProgress::Stop(FrameRunStop::Clean(i));
                    }
                    return FrameRunProgress::Stop(FrameRunStop::Content(
                        self.loop_state.content_pos(i),
                    ));
                }
                return FrameRunProgress::Stop(FrameRunStop::Content(i));
            }
            if self.loop_state.separated
                && is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo)
            {
                return FrameRunProgress::Stop(FrameRunStop::Clean(i));
            }
            return FrameRunProgress::Stop(FrameRunStop::Content(i));
        }
    }
}

pub(super) fn frame_run_scan_with_state(
    text: &str,
    i: usize,
    cross_whitespace: bool,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
    state: &mut FrameRunScanState,
) -> FrameRunStop {
    let mut walker = FrameRunWalker::new(text, i, cross_whitespace, scan, context);
    walker.state = *state;
    let stop = walker.run_to_stop(memo);
    *state = walker.state;
    stop
}

pub(super) fn frame_run_content_start(
    text: &str,
    i: usize,
    cross_whitespace: bool,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> Option<usize> {
    match frame_run_scan(text, i, cross_whitespace, scan, memo, context) {
        FrameRunStop::Content(content) => Some(content),
        FrameRunStop::Clean(_) => None,
    }
}

/// The non-whitespace credential content glued directly to a run of frame
/// punctuation. A following field, query separator (when `query_field`
/// holds), or header anchor is a clean boundary for its own lane, not
/// credential content for the malformed value.
pub(super) fn strict_frame_run_glued_content_start(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    frame_run_content_start(
        text,
        i,
        false,
        StrictScanContext::new(
            BareFrameKind::from_query_field(query_field),
            anchors,
            i,
            StrictValueRole::AfterResolvedPrefix,
        ),
        memo,
        None,
    )
}

/// The first credential-content byte in the tail of a leading outer frame, or
/// `None` when the tail terminates cleanly at a record/field/anchor boundary or
/// a content-free quote frame. Crosses non-EOL Python whitespace so spaced
/// closer/punctuation runs cannot hide glued credential content.
pub(super) fn strict_outer_frame_content_start(
    text: &str,
    pos: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> Option<usize> {
    let (frame_start, role) = context
        .map(|ctx| (ctx.frame_start, ctx.role))
        .unwrap_or((pos, StrictValueRole::AfterResolvedPrefix));
    frame_run_content_start(
        text,
        pos,
        true,
        StrictScanContext::new(
            BareFrameKind::from_query_field(query_field),
            anchors,
            frame_start,
            role,
        ),
        memo,
        context,
    )
}

/// Recognize two adjacent empty-quote markers at the same serializer escape
/// depth. Backslash runs above the three named frame arities occur in nested
/// JSON/repr strings and must not turn the following bare token into trailing
/// prose.
pub(super) fn immediate_empty_quote_pair_at(
    bytes: &[u8],
    start: usize,
) -> Option<(AuthValueFrame, usize, usize)> {
    let mut quote_pos = start;
    while bytes.get(quote_pos) == Some(&b'\\') {
        quote_pos += 1;
    }
    let slashes = quote_pos - start;
    let &quote = bytes.get(quote_pos)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let marker_len = slashes + 1;
    let second = quote_pos + 1;
    let closer_end = second + marker_len;
    if bytes.get(second..closer_end) != bytes.get(start..second) {
        return None;
    }
    let frame = match slashes {
        0 => AuthValueFrame::Quoted(quote),
        1 => AuthValueFrame::EscapedQuoted(quote),
        _ => AuthValueFrame::DoubleEscapedQuoted(quote),
    };
    Some((frame, 2 * marker_len, closer_end))
}

/// How the tail after an immediate empty-quote pair classifies without
/// recursing into the frame-run scanner.
#[derive(Clone, Copy)]
pub(super) enum EmptyQuoteTailStep {
    Clean(usize),
    Content(usize),
    ContinueInitial(usize),
    ContinuePlain(usize),
}

pub(super) fn classify_empty_quote_tail_step(
    text: &str,
    closer_end: usize,
    frame: AuthValueFrame,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> EmptyQuoteTailStep {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    if !query_field && bytes.get(closer_end) == Some(&b'&') {
        return EmptyQuoteTailStep::ContinueInitial(closer_end);
    }
    match bytes.get(closer_end) {
        None => EmptyQuoteTailStep::Clean(closer_end),
        Some(b',') | Some(b';') => match record_tail_landing(text, closer_end, query_field, memo) {
            TailLanding::Clean(end) => EmptyQuoteTailStep::Clean(end),
            TailLanding::ContinuePlain(from) => EmptyQuoteTailStep::ContinuePlain(from),
            TailLanding::Reject => {
                if is_anchor_at(text, closer_end + 1, anchors, query_field, memo) {
                    EmptyQuoteTailStep::Clean(closer_end)
                } else {
                    EmptyQuoteTailStep::Content(closer_end)
                }
            }
        },
        Some(b'&') => EmptyQuoteTailStep::Clean(closer_end),
        Some(b')' | b']' | b'}' | b'>') => {
            match strict_frame_run_glued_content_start(text, closer_end, query_field, anchors, memo)
            {
                Some(content) => EmptyQuoteTailStep::Content(content),
                None => EmptyQuoteTailStep::Clean(closer_end),
            }
        }
        Some(b'"' | b'\'') => {
            if is_frame_json_outer_quote_closer(text, closer_end, frame, &mut memo.quote_closer) {
                EmptyQuoteTailStep::Clean(closer_end)
            } else {
                EmptyQuoteTailStep::Content(closer_end)
            }
        }
        Some(b'\\') => match bytes.get(closer_end + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => EmptyQuoteTailStep::Clean(closer_end),
            Some(b't')
                if bare_kind.stops_at_whitespace()
                    || is_anchor_at(text, closer_end + 2, anchors, query_field, memo) =>
            {
                EmptyQuoteTailStep::Clean(closer_end)
            }
            Some(_) => EmptyQuoteTailStep::Content(closer_end),
        },
        Some(_) => {
            if text[closer_end..]
                .chars()
                .next()
                .is_some_and(is_python_space)
            {
                match whitespace_tail_landing(
                    text,
                    closer_end,
                    bare_kind,
                    anchors,
                    TailGuardPolicy::None,
                    memo,
                ) {
                    TailLanding::Clean(end) => EmptyQuoteTailStep::Clean(end),
                    TailLanding::ContinuePlain(from) => EmptyQuoteTailStep::ContinuePlain(from),
                    TailLanding::Reject => EmptyQuoteTailStep::Content(closer_end),
                }
            } else if is_anchor_at(text, closer_end, anchors, query_field, memo)
                || is_anchor_separator_at(text, closer_end, anchors, query_field, memo)
            {
                EmptyQuoteTailStep::Clean(closer_end)
            } else {
                EmptyQuoteTailStep::Content(closer_end)
            }
        }
    }
}

/// How a non-immediate quoted value classifies without recursing into the
/// frame-run scanner.
#[derive(Clone, Copy)]
pub(super) enum NonImmediateQuoteStep {
    Clean,
    Dirty,
    ContinuePlain(usize),
    /// A content-free frame whose closed tail starts a following quoted key;
    /// the enclosing driver resolves that key check iteratively.
    CheckFollowingKey(usize),
}

pub(super) fn classify_non_immediate_quote_step(
    text: &str,
    value: usize,
    frame: AuthValueFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> NonImmediateQuoteStep {
    let Some(quote) = auth_frame_quote(frame) else {
        return NonImmediateQuoteStep::Dirty;
    };
    let bytes = text.as_bytes();
    let escaped = matches!(frame, AuthValueFrame::EscapedQuoted(_));
    let double_escaped = matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_));
    let desynced = (escaped || double_escaped) && bytes.get(value) == Some(&quote);
    if desynced {
        return NonImmediateQuoteStep::Dirty;
    }
    if let Some(closer) =
        find_auth_quote_closer(text, value, frame, query_field, &mut memo.quote_closer)
    {
        // The quote can open a following key in an outer flattened record only
        // when everything before it is record punctuation or whitespace.
        // Credential content before the same shape is a desynchronized value.
        let content_free = text[value..closer].chars().all(|c| {
            is_python_space(c) || matches!(c, ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>')
        });
        let closer_end = closer + auth_frame_closer_len(frame);
        return if content_free {
            NonImmediateQuoteStep::CheckFollowingKey(closer_end)
        } else {
            NonImmediateQuoteStep::Dirty
        };
    }
    if strict_frame_run_glued_content_start(text, value, query_field, anchors, memo).is_some() {
        return NonImmediateQuoteStep::Dirty;
    }
    let end = skip_python_non_eol_space(text, value);
    if matches!(bytes.get(end), None | Some(b'\r' | b'\n')) {
        return NonImmediateQuoteStep::Clean;
    }
    if matches!(
        bytes.get(value),
        Some(b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>')
    ) {
        return NonImmediateQuoteStep::ContinuePlain(value);
    }
    NonImmediateQuoteStep::Dirty
}

/// Whether an immediate empty-quote pair leaves a clean known-scheme tail.
/// The frame start supplies the initial bracket context when a following
/// ampersand must be distinguished from a clean query-field boundary.
pub(super) fn is_strict_empty_quote_tail_clean(
    text: &str,
    closer_end: usize,
    frame: AuthValueFrame,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = bare_kind.stops_at_query_amp();
    match classify_empty_quote_tail_step(text, closer_end, frame, bare_kind, anchors, memo) {
        EmptyQuoteTailStep::Clean(_) => true,
        EmptyQuoteTailStep::Content(_) => false,
        EmptyQuoteTailStep::ContinueInitial(closer_end) => {
            let context = StrictFrameContext::initial(frame_start, StrictCommaMode::RecordTail);
            matches!(
                frame_run_scan(
                    text,
                    closer_end,
                    true,
                    StrictScanContext::new(
                        bare_kind,
                        anchors,
                        frame_start,
                        StrictValueRole::Initial,
                    ),
                    memo,
                    Some(context),
                ),
                FrameRunStop::Clean(_)
            )
        }
        EmptyQuoteTailStep::ContinuePlain(from) => {
            clean_structural_tail_from(text, from, query_field, anchors, memo).is_some()
        }
    }
}

/// Whether a quoted credential is empty. Escaped frames recognize their
/// two-byte closer where a plain frame recognizes its quote; an unescaped
/// matching quote is desynchronization, not an empty frame. An immediate
/// closer is empty only at a clean tail boundary, never when secret material
/// is glued directly to it. A closed nonempty value is an outer frame only
/// when its supposed closer opens a following quoted key with a complete value.
/// An unclosed value is
/// empty only at a content-free record tail or outer delimiter; punctuation
/// and field-like text can be quoted credential content.
pub(super) fn immediate_empty_frame_closer_len(
    bytes: &[u8],
    value: usize,
    frame: AuthValueFrame,
) -> Option<usize> {
    let quote = auth_frame_quote(frame)?;
    let matches = match frame {
        AuthValueFrame::Quoted(_) => bytes.get(value) == Some(&quote),
        AuthValueFrame::EscapedQuoted(_) => {
            bytes.get(value) == Some(&b'\\') && bytes.get(value + 1) == Some(&quote)
        }
        AuthValueFrame::DoubleEscapedQuoted(_) => {
            bytes.get(value) == Some(&b'\\')
                && bytes.get(value + 1) == Some(&b'\\')
                && bytes.get(value + 2) == Some(&quote)
        }
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => false,
    };
    matches.then(|| auth_frame_closer_len(frame))
}

pub(super) fn is_strict_known_scheme_quote_empty(
    text: &str,
    value: usize,
    frame: AuthValueFrame,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = bare_kind.stops_at_query_amp();
    let Some(quote) = auth_frame_quote(frame) else {
        return false;
    };
    let bytes = text.as_bytes();
    let escaped = matches!(frame, AuthValueFrame::EscapedQuoted(_));
    let double_escaped = matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_));
    let nested_empty =
        (escaped && bytes.get(value) == Some(&b'\\') && bytes.get(value + 1) == Some(&quote))
            || (double_escaped
                && bytes.get(value) == Some(&b'\\')
                && bytes.get(value + 1) == Some(&b'\\')
                && bytes.get(value + 2) == Some(&quote));
    if nested_empty || (!escaped && !double_escaped && bytes.get(value) == Some(&quote)) {
        let end = value + auth_frame_closer_len(frame);
        return is_strict_empty_quote_tail_clean(
            text,
            end,
            frame,
            frame_start,
            bare_kind,
            anchors,
            memo,
        );
    }
    match classify_non_immediate_quote_step(text, value, frame, query_field, anchors, memo) {
        NonImmediateQuoteStep::Clean => true,
        NonImmediateQuoteStep::Dirty => false,
        NonImmediateQuoteStep::ContinuePlain(value) => {
            strict_outer_frame_content_start(text, value, query_field, anchors, memo, None)
                .is_none()
        }
        NonImmediateQuoteStep::CheckFollowingKey(key_start) => {
            resolve_following_quoted_key(text, key_start, bare_kind, memo)
        }
    }
}

/// Whether the value byte at `pos` closes an enclosing frame or flattened
/// field instead of opening credential content: an empty quoted string, a
/// structural closer or `&` with nothing credential-shaped behind it, or a
/// `&` that opens the next field. The nested known-scheme walk breaks on it so
/// the inner scheme word masks as the ordinary single token, and the
/// closer-led arm of [`strict_known_scheme_bare_value`] has nothing before it
/// to mask when it holds.
pub(super) fn is_empty_outer_frame_at(
    text: &str,
    pos: usize,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    match bytes.get(pos) {
        Some(&quote @ (b'"' | b'\'')) => is_strict_known_scheme_quote_empty(
            text,
            pos + 1,
            AuthValueFrame::Quoted(quote),
            frame_start,
            bare_kind,
            anchors,
            memo,
        ),
        Some(b'\\') => match bytes.get(pos + 1) {
            Some(b'\\') => match bytes.get(pos + 2) {
                Some(&quote @ (b'"' | b'\'')) => is_strict_known_scheme_quote_empty(
                    text,
                    pos + 3,
                    AuthValueFrame::DoubleEscapedQuoted(quote),
                    frame_start,
                    bare_kind,
                    anchors,
                    memo,
                ),
                _ => false,
            },
            Some(&quote @ (b'"' | b'\'')) => is_strict_known_scheme_quote_empty(
                text,
                pos + 2,
                AuthValueFrame::EscapedQuoted(quote),
                frame_start,
                bare_kind,
                anchors,
                memo,
            ),
            _ => false,
        },
        Some(b'&') => {
            query_field
                || strict_outer_frame_content_start(text, pos, query_field, anchors, memo, None)
                    .is_none()
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_outer_frame_content_start(text, pos, query_field, anchors, memo, None).is_none()
        }
        _ => false,
    }
}

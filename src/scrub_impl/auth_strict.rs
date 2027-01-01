//! Extended and strict auth-header scanning, wrapper geometry, candidate
//! collection, and the strict bare/opaque value grammar.

use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::fold_impl;
use crate::secret_impl;

use super::anchors::{
    AnchorCandidate, AnchorFamily, classify_anchor_at, is_anchor_at, is_delegable_anchor_at,
    is_glued_eq_padding_before_hspace, is_pem_private_key_header_at, is_reserved_anchor_shape_at,
    legacy_auth_header_anchor_value_start,
};
use super::auth_params::{
    AuthParamStart, KnownSchemeBareMode, auth_bare_fail_closed_end, auth_extended_value,
    auth_param_list_end_detailed, classify_auth_param_start, is_anchor_separator_at,
    is_auth_ext_token_byte, is_auth_token_stop_punct, known_scheme_correlation_token_end_at,
    known_scheme_credential, strict_known_scheme_bare_fail_closed_end,
};
use super::auth_tail::{
    FrameRunStop, TailLanding, frame_run_scan, immediate_empty_frame_closer_len,
    immediate_empty_quote_pair_at, is_auth_value_tail_boundary,
    is_escaped_wrapper_close_before_json_delimiter, is_strict_outer_quote_closer,
    is_strict_outer_quote_closer_with_kind, matches_clean_wrapper_closer_at,
    prose_tail_has_guarded_separator, record_tail_landing, separator_tail_guard_policy,
    strict_quoted_tail_has_guarded_content, tail_guard_rejects, whitespace_tail_landing,
};
use super::auth_unknown::{
    auth_param_quote_frame, checked_auth_span, known_scheme_separator, leading_known_scheme_end,
    unknown_auth_scheme_credential_start,
};
use super::cookie::enclosing_wrapper_at;
use super::framing::{auth_frame_closer_at, starts_with_wrapper_delimiter};
use super::lexical::{
    QuoteFrame, is_strict_value_boundary, quote_frame_at, raw_string_wrapper_quote_frame,
    skip_hspace, skip_hspace_back, skip_python_non_eol_space, skip_quote_frame,
    skip_quote_frame_back, skip_uri_query_leading_space, wrapper_quote_frame,
};
use super::names::{API_KEY_HEADER_NAMES, AUTH_HEADER_NAMES, header_left_boundary_ok, match_name};
use super::quote_frames::{
    classify_even_quote_suffix, is_frame_json_outer_quote_closer, is_json_outer_quote_closer,
    scan_auth_quote_closer, wrapper_closer_is_strong,
};
use super::rules::{BareListSpans, PreservedAnchors, SplittableListSpan};
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, BareQueryValueStop,
    BareQueryValueTailMemo, HeaderValueSite, PlainQuoteDecision, QuoteCloserMemo, StatusTailMode,
    StrictCommaMode, StrictFrameContext, StrictScanContext, StrictValueRole, TailGuardPolicy,
    TailSuffixMode, WrapperProvenance, auth_frame_closer_len, auth_frame_quote, bare_frame_kind_at,
};
use super::serialized_headers::{
    ArrayLane, ProsePosition, SerializedArrayDriver, serialized_array_key_before,
    serialized_array_key_with_arity_before,
};
use super::strict_tail::{
    StrictFrameTailScan, checked_comma_ows_list_span, comma_ows_list_continuation,
    is_frame_led_bare_value, is_preserved_quoted_element, strict_bare_content_end_with_mode,
    strict_comma_ows_list_value, strict_frame_tail_scan_start, strict_preserved_list_tail_start,
    strict_value_end_scan,
};

/// How a bare `=`-delimited auth value scan stops before its query separator.
/// A cached delimiter may lie at or beyond `end` because JSON outer closers
/// are look-ahead boundaries; fail-closed quote queries normalize to the
/// requested end. `&` inside a quoted auth-param is credential content, not a
/// field boundary;
/// an unclosed quote keeps the parser's fail-closed end rather than exposing
/// the remainder of that quote. A fail-closed span extending past a
/// correlation token also keeps its suffix instead of collapsing back to a
/// preserved token at the separator.
pub(super) fn auth_bare_query_value_stop(
    text: &str,
    start: usize,
    end: usize,
    memo: &mut AnchorScanMemo,
) -> BareQueryValueStop {
    if let Some(cached) = &memo.bare_query_value_tail
        && cached.certifies(start, end)
    {
        return match cached.stop {
            BareQueryValueStop::FailClosed if end < cached.certified_end => {
                BareQueryValueStop::ReachedLimit
            }
            stop => stop,
        };
    }
    let bytes = text.as_bytes();
    let mut i = start;
    let mut quote_memo = QuoteCloserMemo::default();
    let mut unsafe_starts = Vec::new();
    let (stop, certified_end) = 'scan: {
        while i < end {
            if bytes[i] == b'&' {
                break 'scan (BareQueryValueStop::Delimiter(i), i);
            }
            if let Some((frame, open_len)) = auth_param_quote_frame(bytes, i) {
                match scan_auth_quote_closer(text, i + open_len, frame, true, &mut quote_memo) {
                    AuthQuoteCloser::Closed(closer) => {
                        let next = (closer + auth_frame_closer_len(frame)).min(end);
                        if i + 1 < next {
                            unsafe_starts.push((i + 1, next));
                        }
                        i = next;
                    }
                    AuthQuoteCloser::MalformedAt(pos)
                        if matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_))
                            && is_json_outer_quote_closer(text, pos, &mut quote_memo) =>
                    {
                        if i + 1 < pos {
                            unsafe_starts.push((i + 1, pos));
                        }
                        break 'scan (BareQueryValueStop::Delimiter(pos), pos);
                    }
                    AuthQuoteCloser::MalformedAt(_) | AuthQuoteCloser::UnclosedAtEol(_) => {
                        break 'scan (BareQueryValueStop::FailClosed, i + 1);
                    }
                }
            } else {
                i += text[i..].chars().next().map_or(1, char::len_utf8);
            }
        }
        (BareQueryValueStop::ReachedLimit, end)
    };
    if certified_end > start {
        // An interior miss can start inside a skipped frame and find another
        // endpoint. Keep the wider enclosing verdict unless a longer query
        // end reaches past a short reached-limit entry.
        let keep_existing = memo.bare_query_value_tail.as_ref().is_some_and(|cached| {
            cached.scan_start <= start
                && start < cached.certified_end
                && cached.certified_end >= certified_end
                && (cached.stop != BareQueryValueStop::ReachedLimit || end <= cached.certified_end)
        });
        if !keep_existing {
            memo.bare_query_value_tail = Some(BareQueryValueTailMemo {
                scan_start: start,
                certified_end,
                stop,
                unsafe_starts,
            });
        }
    }
    stop
}

/// The end of a bare `=`-delimited auth value before its query separator.
pub(super) fn auth_bare_query_value_end(
    text: &str,
    start: usize,
    end: usize,
    memo: &mut AnchorScanMemo,
) -> usize {
    match auth_bare_query_value_stop(text, start, end, memo) {
        BareQueryValueStop::Delimiter(stop) => stop.min(end),
        BareQueryValueStop::FailClosed | BareQueryValueStop::ReachedLimit => end,
    }
}

/// Whether an unclosed or malformed quote before the next query separator
/// requires the value to fail closed.
pub(super) fn auth_bare_query_value_has_fail_closed_quote(
    text: &str,
    start: usize,
    end: usize,
    memo: &mut AnchorScanMemo,
) -> bool {
    auth_bare_query_value_stop(text, start, end, memo) == BareQueryValueStop::FailClosed
}

/// Apply the value grammar's tail guard when the generic query-boundary cut
/// lands on a separator the fail-closed scan deliberately crossed. A
/// structural fail-closed prefix before the `&` is never a clean flattened
/// field boundary, so that cut cannot split the rejected tail.
pub(super) fn auth_bare_query_value_end_with_policy(
    text: &str,
    start: usize,
    end: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> usize {
    let cut = auth_bare_query_value_end(text, start, end, memo);
    if cut < end && text.as_bytes().get(cut) == Some(&b'&') {
        let structural_prefix = text[start..cut].chars().any(|c| {
            is_python_space(c)
                || matches!(
                    c,
                    ',' | ';' | ':' | '"' | '\'' | '\\' | ')' | ']' | '}' | '>'
                )
        });
        let guard_rejected = structural_prefix
            || tail_guard_rejects(
                text,
                skip_python_non_eol_space(text, cut + 1),
                bare_kind,
                anchors,
                separator_tail_guard_policy(policy),
                memo,
            );
        if guard_rejected {
            return end;
        }
        if secret_impl::secret_correlation_token_end_at(text, start)
            .is_some_and(|token_end| token_end < end)
        {
            return end;
        }
    }
    cut
}

/// Policy for a strict-lane bare query value: a leading known scheme keeps
/// the inactive-reserved guard; any other value uses scheme/correlation
/// guards. Shared by the header lane pass and the `api_key` owner extent so
/// the two cannot drift.
pub(super) fn strict_bare_query_policy(text: &str, value_start: usize) -> TailGuardPolicy {
    if leading_known_scheme_end(text, value_start).is_some() {
        TailGuardPolicy::InactiveReservedAnchor
    } else {
        TailGuardPolicy::SchemeCorrelation
    }
}

/// Apply the strict-lane bare query cut with the shared policy selection.
pub(super) fn strict_bare_query_value_end(
    text: &str,
    start: usize,
    end: usize,
    bare_kind: BareFrameKind,
    value_start: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    let policy = strict_bare_query_policy(text, value_start);
    auth_bare_query_value_end_with_policy(text, start, end, bare_kind, anchors, policy, memo)
}

/// Mask `Authorization`, `Proxy-Authorization`, and `proxy_authorization`
/// credentials under the known [`AUTH_HEADER_SCHEMES`] table and the
/// structural value grammar (see [`auth_extended_value`]), preserving every
/// anchor enabled in `anchors` and every valid PEM private-key header.
pub(super) fn mask_auth_headers_extended_edits(
    text: &str,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_header_lane_edits(
        text,
        &AUTH_HEADER_NAMES,
        HeaderLaneMode::Extended,
        ArrayLane::AuthExtended,
        anchors,
        |text, site, separators, memo| auth_extended_value(text, site, separators, anchors, memo),
        HeaderLaneOutputs::default(),
    )
}

/// The header value frame plus the enclosing serializer wrapper quote (when
/// one exists) that bounds scans of the value.
///
/// Frame invariant: `value_start` is the first value content byte after any
/// value opener and `raw_value_start` is the opener start. A value-derived
/// quoted frame (`Quoted`, `EscapedQuoted`) therefore has `value_start`
/// immediately after its opener marker, never on an escape byte; only a
/// wrapper-derived or bare frame keeps `value_start == raw_value_start`.
#[derive(Clone, Copy)]
pub(super) struct AuthValueFrameAt {
    pub(super) frame: AuthValueFrame,
    pub(super) value_start: usize,
    pub(super) raw_value_start: usize,
    pub(super) key_had_closing_quote: bool,
    pub(super) empty_wrapper_closer: bool,
    pub(super) enclosing_wrapper: Option<QuoteFrame>,
}

/// Whether an immediately-after-delimiter quote matching the adjacent wrapper
/// is a clean empty-wrapper closer or the opener of a glued value frame.
#[derive(Clone, Copy)]
pub(super) enum AdjacentWrapperOwnership {
    CleanEmpty,
    Glued {
        frame: AuthValueFrame,
        value_start: usize,
        wrapper: QuoteFrame,
    },
}

/// The single outcome of the adjacent-wrapper quote decision, shared by the
/// legacy limit, legacy/extended unknown-scheme scanners, strict/API-key
/// reclassification, and anchor probes. The quote closes an empty wrapper only
/// when the post-quote tail is clean or delegates to an active anchor;
/// otherwise it opens the value's own quoted frame.
pub(super) fn adjacent_wrapper_ownership(
    text: &str,
    value_start: usize,
    frame: AuthValueFrame,
    frame_start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> AdjacentWrapperOwnership {
    let after_close = value_start + auth_frame_closer_len(frame);
    if is_clean_wrapper_empty_closer_tail(
        text,
        after_close,
        frame_start,
        frame,
        query_field,
        anchors,
        memo,
    ) {
        return AdjacentWrapperOwnership::CleanEmpty;
    }
    let (resolved_frame, wrapper) = match frame {
        AuthValueFrame::WrapperQuoted(quote) => {
            (AuthValueFrame::Quoted(quote), QuoteFrame::Plain(quote))
        }
        AuthValueFrame::EscapedQuoted(quote) => (
            AuthValueFrame::EscapedQuoted(quote),
            QuoteFrame::Escaped(quote),
        ),
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::Bare { .. } => (frame, QuoteFrame::Plain(b'"')),
    };
    AdjacentWrapperOwnership::Glued {
        frame: resolved_frame,
        value_start: after_close,
        wrapper,
    }
}

/// The glued adjacent-wrapper opener view when the raw frame is an empty
/// wrapper closer whose tail is glued value content; `None` for a clean empty
/// wrapper or a frame that was not an adjacent-wrapper closer.
pub(super) fn glued_adjacent_wrapper_opener(
    text: &str,
    frame_at: AuthValueFrameAt,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(AuthValueFrame, usize, QuoteFrame)> {
    if !frame_at.empty_wrapper_closer {
        return None;
    }
    match adjacent_wrapper_ownership(
        text,
        frame_at.value_start,
        frame_at.frame,
        frame_start,
        bare_kind.stops_at_query_amp(),
        anchors,
        memo,
    ) {
        AdjacentWrapperOwnership::CleanEmpty => None,
        AdjacentWrapperOwnership::Glued {
            frame,
            value_start,
            wrapper,
        } => Some((frame, value_start, wrapper)),
    }
}

/// The first value content byte of a resolved frame, independent of a
/// preserved-prefix scan offset, so wrapper clamping recognizes the
/// value-derived opener instead of widening to the outer serializer quote.
pub(super) fn frame_body_start_for_clamp(
    text: &str,
    value_start: usize,
    raw_value_start: usize,
    frame: AuthValueFrame,
) -> usize {
    let open_len = match frame {
        AuthValueFrame::Quoted(_) => 1,
        AuthValueFrame::EscapedQuoted(_) => 2,
        AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => return value_start,
    };
    let candidate = raw_value_start + open_len;
    if value_derived_frame_open_len(text.as_bytes(), candidate, frame).is_some() {
        candidate
    } else {
        value_start
    }
}

/// The header frame one delimiter opens: the value frame, the index of its
/// first value byte, and whether the quote immediately after the delimiter
/// closed an outer wrapper quote (leaving the header value empty, as in
/// `{"msg": "Authorization: "}`). Shared by every delimiter-driven header lane,
/// so the extended, strict, and api-key grammars cannot disagree about which
/// frame a header value sits in.
pub(super) fn auth_value_frame_at(
    text: &str,
    name_start: usize,
    delimiter: usize,
    key_had_closing_quote: bool,
    memo: &mut AnchorScanMemo,
) -> AuthValueFrameAt {
    let bytes = text.as_bytes();
    let bare_kind = bare_frame_kind_at(bytes, name_start, delimiter, key_had_closing_quote);
    let after = if bare_kind == BareFrameKind::UriQuery {
        skip_uri_query_leading_space(text, delimiter + 1)
    } else {
        skip_hspace(bytes, delimiter + 1)
    };
    let adjacent_wrapper = wrapper_quote_frame(bytes, name_start, key_had_closing_quote);
    let raw_wrapper = if adjacent_wrapper.is_none() {
        raw_string_wrapper_quote_frame(bytes, name_start, key_had_closing_quote)
    } else {
        None
    };
    let wrapper = adjacent_wrapper;
    let serialized_info = if wrapper.is_none() && raw_wrapper.is_none() && !key_had_closing_quote {
        enclosing_wrapper_at(text, name_start, memo)
    } else {
        None
    };
    if let Some(info) = serialized_info
        && after >= info.closer_start
        && after < info.closer_end
    {
        let frame = match info.wrapper {
            QuoteFrame::Plain(quote) => AuthValueFrame::WrapperQuoted(quote),
            QuoteFrame::Escaped(quote) => AuthValueFrame::EscapedQuoted(quote),
        };
        return AuthValueFrameAt {
            frame,
            value_start: after,
            raw_value_start: after,
            key_had_closing_quote,
            empty_wrapper_closer: true,
            enclosing_wrapper: None,
        };
    }
    let serialized = if let Some(info) = serialized_info
        && matches!(bytes.get(after), Some(b'"' | b'\'' | b'\\'))
    {
        memo.serialized_wrapper_arities
            .insert(name_start, info.arity);
        Some(info)
    } else {
        None
    };
    let enclosing_wrapper = wrapper
        .or(raw_wrapper)
        .or(serialized.map(|info| info.wrapper));
    match quote_frame_at(bytes, after) {
        Some((qf, _)) if wrapper == Some(qf) => {
            // The quote immediately after the delimiter closes the wrapper
            // frame that opened before the header name (for example,
            // `{"msg": "Authorization: "}`), so the header's value is empty.
            let frame = match qf {
                QuoteFrame::Plain(quote) => AuthValueFrame::WrapperQuoted(quote),
                QuoteFrame::Escaped(quote) => AuthValueFrame::EscapedQuoted(quote),
            };
            AuthValueFrameAt {
                frame,
                value_start: after,
                raw_value_start: after,
                key_had_closing_quote,
                empty_wrapper_closer: true,
                enclosing_wrapper: None,
            }
        }
        Some((QuoteFrame::Plain(quote), len)) => AuthValueFrameAt {
            frame: AuthValueFrame::Quoted(quote),
            value_start: after + len,
            raw_value_start: after,
            key_had_closing_quote,
            empty_wrapper_closer: false,
            enclosing_wrapper,
        },
        Some((QuoteFrame::Escaped(quote), len)) => AuthValueFrameAt {
            frame: AuthValueFrame::EscapedQuoted(quote),
            value_start: after + len,
            raw_value_start: after,
            key_had_closing_quote,
            empty_wrapper_closer: false,
            enclosing_wrapper,
        },
        None => {
            let frame = match wrapper {
                Some(QuoteFrame::Plain(quote)) => AuthValueFrame::WrapperQuoted(quote),
                Some(QuoteFrame::Escaped(quote)) => AuthValueFrame::EscapedQuoted(quote),
                None => {
                    debug_assert!(wrapper.is_none());
                    AuthValueFrame::Bare {
                        kind: bare_kind,
                        key_quoted: key_had_closing_quote,
                    }
                }
            };
            AuthValueFrameAt {
                frame,
                value_start: after,
                raw_value_start: after,
                key_had_closing_quote,
                empty_wrapper_closer: false,
                enclosing_wrapper,
            }
        }
    }
}

/// Whether a delimiter-driven header lane uses the extended or strict value
/// grammar. Only the strict and API-key lanes reclassify an immediately empty
/// wrapper quote that glues credential content after its close.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderLaneMode {
    Extended,
    Strict,
}

/// Whether an auth/API-key anchor has no credential before its own tail. An
/// immediate empty wrapper qualifies even when its tail is glued: the active
/// anchor's own lane still classifies and masks that tail independently.
pub(super) fn is_empty_auth_anchor_value(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let Some(delim) = candidate.delimiter else {
        return false;
    };
    let value = auth_value_frame_at(text, candidate.start, delim, false, memo);
    let mut frame = value.frame;
    let mut val_start = value.value_start;
    if value.empty_wrapper_closer {
        let bare_kind = bare_frame_kind_at(text.as_bytes(), candidate.start, delim, false);
        match glued_adjacent_wrapper_opener(text, value, candidate.start, bare_kind, anchors, memo)
        {
            Some((resolved_frame, resolved_start, _)) => {
                frame = resolved_frame;
                val_start = resolved_start;
            }
            None => return true,
        }
    }
    let cred_start = if candidate.family == AnchorFamily::AuthStrict {
        known_scheme_separator(text, val_start)
            .map_or(val_start, |separator| separator.credential_start)
    } else {
        val_start
    };
    let bytes = text.as_bytes();
    if cred_start >= bytes.len() || matches!(bytes[cred_start], b'\r' | b'\n') {
        return true;
    }
    match frame {
        AuthValueFrame::Bare { .. } => {
            auth_param_quote_frame(bytes, cred_start).is_some_and(|(frame, open_len)| {
                immediate_empty_frame_closer_len(bytes, cred_start + open_len, frame).is_some()
            })
        }
        AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
            bytes.get(cred_start) == Some(&quote)
        }
        AuthValueFrame::EscapedQuoted(quote) => {
            bytes.get(cred_start) == Some(&b'\\') && bytes.get(cred_start + 1) == Some(&quote)
        }
        AuthValueFrame::DoubleEscapedQuoted(quote) => {
            bytes.get(cred_start) == Some(&b'\\')
                && bytes.get(cred_start + 1) == Some(&b'\\')
                && bytes.get(cred_start + 2) == Some(&quote)
        }
    }
}

/// Whether an immediately closed wrapper quote leaves a clean tail: EOF, EOL,
/// horizontal whitespace, a clean outer quote close, a fully covered active
/// canonical anchor, or a matching doubled outer quote followed by a clean
/// outer close. A glued credential tail, including one opening with a
/// known-table scheme, must be reclassified into the bare value grammar.
pub(super) fn is_clean_wrapper_empty_closer_tail(
    text: &str,
    after_close: usize,
    frame_start: usize,
    frame: AuthValueFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(after_close) {
        None | Some(b'\r' | b'\n' | b' ' | b'\t') => return true,
        _ => {}
    }
    if is_strict_outer_quote_closer(text, after_close, query_field, memo, anchors) {
        return true;
    }
    if let Some(candidate) = classify_anchor_at(text, after_close) {
        let active = match candidate.family {
            AnchorFamily::Cookie => anchors.cookie,
            AnchorFamily::OAuth => anchors.oauth,
            AnchorFamily::AuthStrict => anchors.auth_strict,
            AnchorFamily::ApiKey => anchors.api_key,
            AnchorFamily::Pem => true,
        };
        if active
            && matches!(
                candidate.family,
                AnchorFamily::AuthStrict | AnchorFamily::ApiKey
            )
            && is_empty_auth_anchor_value(text, candidate, anchors, memo)
        {
            return true;
        }
        if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
            return true;
        }
    }
    let Some(quote) = auth_frame_quote(frame) else {
        return false;
    };
    let doubled_end = after_close + auth_frame_closer_len(frame);
    let doubled_matches = match frame {
        AuthValueFrame::WrapperQuoted(_) => bytes.get(after_close) == Some(&quote),
        AuthValueFrame::EscapedQuoted(_) => {
            bytes.get(after_close) == Some(&b'\\') && bytes.get(after_close + 1) == Some(&quote)
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::Bare { .. } => false,
    };
    if doubled_matches && bytes.get(doubled_end) == Some(&b'&') {
        let wrapper = match frame {
            AuthValueFrame::WrapperQuoted(quote) => QuoteFrame::Plain(quote),
            AuthValueFrame::EscapedQuoted(quote) => QuoteFrame::Escaped(quote),
            AuthValueFrame::Quoted(_)
            | AuthValueFrame::DoubleEscapedQuoted(_)
            | AuthValueFrame::Bare { .. } => return false,
        };
        return is_clean_immediate_empty_amp_tail(
            text,
            doubled_end,
            frame_start,
            Some(wrapper),
            query_field,
            anchors,
            memo,
        );
    }
    doubled_matches
        && (doubled_end >= bytes.len()
            || matches!(bytes[doubled_end], b'\r' | b'\n')
            || is_strict_outer_quote_closer(text, doubled_end, query_field, memo, anchors))
}

/// Reclassify an immediately empty wrapper quote whose close glues credential
/// content into a bare value at the same start, preserving the wrapper frame
/// for a clean empty value.
pub(super) fn reclassify_glued_empty_wrapper_frame(
    text: &str,
    value_start: usize,
    frame_start: usize,
    frame: AuthValueFrame,
    bare_frame: AuthValueFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> (AuthValueFrame, usize, bool, Option<QuoteFrame>) {
    let query_field = match bare_frame {
        AuthValueFrame::Bare { kind, .. } => kind.stops_at_query_amp(),
        _ => false,
    };
    match adjacent_wrapper_ownership(
        text,
        value_start,
        frame,
        frame_start,
        query_field,
        anchors,
        memo,
    ) {
        AdjacentWrapperOwnership::CleanEmpty => (frame, value_start, true, None),
        AdjacentWrapperOwnership::Glued { wrapper, .. } => {
            (bare_frame, value_start, false, Some(wrapper))
        }
    }
}

/// The wrapper delimiter's quote byte and exact backslash arity for a
/// plain (`0`) or escaped enclosing serializer wrapper starting at
/// `frame_start`.
pub(super) fn wrapper_arity(
    text: &str,
    frame_start: usize,
    wrapper: QuoteFrame,
) -> Option<(u8, usize)> {
    match wrapper {
        QuoteFrame::Plain(quote) => Some((quote, 0)),
        QuoteFrame::Escaped(quote) => {
            let bytes = text.as_bytes();
            let quote_pos = frame_start.checked_sub(1)?;
            if bytes.get(quote_pos) != Some(&quote) {
                return None;
            }
            let mut start = quote_pos;
            while start > 0 && bytes[start - 1] == b'\\' {
                start -= 1;
            }
            Some((quote, quote_pos - start))
        }
    }
}

/// First line break at or after `from`, the bound an unclosed wrapper scan
/// fails closed to.
pub(super) fn wrapper_scan_limit(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let from = from.min(bytes.len());
    memchr::memchr2(b'\r', b'\n', &bytes[from..]).map_or(bytes.len(), |offset| from + offset)
}

/// Limit passed to a wrapper clamp. A raw-string wrapper only bounds the value
/// and must not pull a later list separator or preserved escaped opener back
/// into the mask, and a serialized wrapper bounds the clamp at the scanned
/// tail; an ordinary wrapper may extend to its enclosing line or record limit.
pub(super) fn wrapper_clamp_limit(
    text: &str,
    frame_start: usize,
    memo: &AnchorScanMemo,
    scan_from: usize,
    end: usize,
) -> usize {
    let raw_wrapper = raw_string_wrapper_quote_frame(text.as_bytes(), frame_start, false).is_some();
    let serialized_wrapper = memo.serialized_wrapper_arities.contains_key(&frame_start);
    if raw_wrapper || serialized_wrapper {
        end
    } else {
        wrapper_scan_limit(text, scan_from)
    }
}

/// Target of one enclosing-wrapper closer scan: where to start, the line /
/// record limit, the wrapper frame, and the header frame start used to derive
/// the wrapper's escape arity.
#[derive(Clone, Copy)]
pub(super) struct WrapperClamp {
    pub(super) scan_from: usize,
    pub(super) limit: usize,
    pub(super) wrapper: QuoteFrame,
    pub(super) frame_start: usize,
}

/// Clamp a value scanned inside a plain or escaped enclosing wrapper against
/// the wrapper's own closing delimiter. One state machine tracks inner quote
/// pairs and a deferred weak closer so inner quotes (at any serializer
/// escape depth) are not mistaken for the wrapper's outer boundary, while a
/// genuine outer closer at EOF/EOL, a JSON outer quote, or a checked trailing
/// boundary still closes the span.
pub(super) fn clamp_wrapper_quote_end(
    text: &str,
    target: WrapperClamp,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let query_field = bare_kind.stops_at_query_amp();
    let WrapperClamp {
        scan_from,
        limit,
        wrapper,
        frame_start,
    } = target;
    let bytes = text.as_bytes();
    let limit = limit.min(bytes.len());
    let (quote, wrapper_slashes) = match memo.serialized_wrapper_arities.get(&frame_start) {
        Some(&arity) => (
            match wrapper {
                QuoteFrame::Plain(q) | QuoteFrame::Escaped(q) => q,
            },
            arity,
        ),
        None => wrapper_arity(text, frame_start, wrapper)?,
    };
    let mut cursor = scan_from.min(limit);
    let mut inner_open = false;
    let mut deferred_closer: Option<usize> = None;
    while cursor < limit {
        let Some(offset) = memchr::memchr3(quote, b'\r', b'\n', &bytes[cursor..limit]) else {
            break;
        };
        let quote_pos = cursor + offset;
        if matches!(bytes[quote_pos], b'\r' | b'\n') {
            break;
        }
        let mut run_start = quote_pos;
        while run_start > 0 && bytes[run_start - 1] == b'\\' {
            run_start -= 1;
        }
        let slashes = quote_pos - run_start;
        if wrapper_slashes == 0 && slashes > 0 {
            if slashes % 2 == 1 {
                cursor = quote_pos + 1;
                continue;
            }
            match classify_even_quote_suffix(
                text,
                quote_pos,
                quote,
                query_field,
                &mut memo.quote_closer,
            ) {
                PlainQuoteDecision::Close => {
                    let after = quote_pos + 1;
                    if is_strict_outer_quote_closer(text, after, query_field, memo, anchors)
                        || is_json_outer_quote_closer(text, quote_pos, &mut memo.quote_closer)
                    {
                        return Some(quote_pos);
                    }
                    if let Some(run_end) =
                        wrapper_rejected_run_end(text, after, bare_kind, anchors, memo)
                    {
                        cursor = run_end.max(cursor + 1);
                        continue;
                    }
                    cursor = after;
                    continue;
                }
                PlainQuoteDecision::DeferSafe => {
                    deferred_closer = Some(quote_pos);
                    cursor = quote_pos + 1;
                    continue;
                }
                PlainQuoteDecision::Content => {
                    cursor = quote_pos + 1;
                    continue;
                }
            }
        }
        if slashes != wrapper_slashes {
            if slashes < wrapper_slashes {
                if slashes.is_multiple_of(2) {
                    if is_json_outer_quote_closer(text, quote_pos, &mut memo.quote_closer) {
                        return Some(quote_pos);
                    }
                } else if wrapper_closer_is_strong(
                    text,
                    quote_pos,
                    quote,
                    slashes,
                    &mut memo.quote_closer,
                ) {
                    return Some(run_start);
                }
            }
            if matches!(wrapper, QuoteFrame::Escaped(_))
                && slashes > wrapper_slashes
                && slashes % 4 == 1
            {
                if wrapper_closer_is_strong(
                    text,
                    quote_pos,
                    quote,
                    wrapper_slashes,
                    &mut memo.quote_closer,
                ) {
                    return Some(quote_pos - 1);
                }
                if is_strict_outer_quote_closer(text, quote_pos + 1, query_field, memo, anchors) {
                    if !inner_open
                        || (memo.anchor_probe_stop
                            && is_anchor_at(text, quote_pos + 1, anchors, query_field, memo))
                    {
                        return Some(quote_pos - 1);
                    }
                    deferred_closer = Some(quote_pos - 1);
                    inner_open = false;
                    cursor = quote_pos + 1;
                    continue;
                }
            }
            cursor = quote_pos + 1;
            continue;
        }
        let after = quote_pos + 1;
        if wrapper_closer_is_strong(
            text,
            quote_pos,
            quote,
            wrapper_slashes,
            &mut memo.quote_closer,
        ) {
            return Some(run_start);
        }
        if is_strict_outer_quote_closer(text, after, query_field, memo, anchors) {
            if !inner_open
                || (memo.anchor_probe_stop && is_anchor_at(text, after, anchors, query_field, memo))
            {
                return Some(run_start);
            }
            deferred_closer = Some(run_start);
            inner_open = false;
            cursor = after;
            continue;
        }
        if starts_with_wrapper_delimiter(bytes, after, quote, wrapper_slashes) {
            inner_open = !inner_open;
            cursor = after;
            continue;
        }
        inner_open = true;
        if let Some(run_end) = wrapper_rejected_run_end(text, after, bare_kind, anchors, memo) {
            cursor = run_end.max(after);
        } else {
            cursor = after;
        }
    }
    deferred_closer
}

/// When a rejected wrapper closer at `after` starts a structural tail that a
/// plain frame run classifies dirty, return the content position that run
/// reached so the clamp walk jumps there instead of rescanning the same run
/// for every quote pair inside it.
pub(super) fn wrapper_rejected_run_end(
    text: &str,
    after: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let landing = match bytes.get(after) {
        Some(b',' | b';' | b'&') => record_tail_landing(text, after, query_field, memo),
        Some(_) if text[after..].chars().next().is_some_and(is_python_space) => {
            whitespace_tail_landing(text, after, bare_kind, anchors, TailGuardPolicy::None, memo)
        }
        _ => return None,
    };
    match landing {
        TailLanding::ContinuePlain(from) => match frame_run_scan(
            text,
            from,
            true,
            StrictScanContext::plain(bare_kind, anchors),
            memo,
            None,
        ) {
            FrameRunStop::Content(pos) => Some(pos),
            FrameRunStop::Clean(end) => Some(end),
        },
        TailLanding::Clean(_) | TailLanding::Reject => None,
    }
}

/// Whether `closer_end` opens a clean enclosing wrapper closer: a plain
/// wrapper quote with a clean outer/JSON closer after it, or an escaped
/// wrapper quote with one after its two-byte marker.
pub(super) fn is_clean_enclosing_wrapper_closer(
    text: &str,
    closer_end: usize,
    wrapper: QuoteFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    match wrapper {
        QuoteFrame::Plain(quote) => {
            bytes.get(closer_end) == Some(&quote)
                && (is_strict_outer_quote_closer(text, closer_end + 1, query_field, memo, anchors)
                    || is_json_outer_quote_closer(text, closer_end, &mut memo.quote_closer))
        }
        QuoteFrame::Escaped(quote) => {
            bytes.get(closer_end) == Some(&b'\\')
                && bytes.get(closer_end + 1) == Some(&quote)
                && (is_strict_outer_quote_closer(text, closer_end + 2, query_field, memo, anchors)
                    || is_json_outer_quote_closer(text, closer_end + 1, &mut memo.quote_closer)
                    || is_json_outer_quote_closer(text, closer_end + 2, &mut memo.quote_closer))
        }
    }
}

/// Clamp a value at its enclosing serializer wrapper. The unified resolver
/// understands arbitrary serializer escape depth and a wrapper-derived frame
/// opened without a preceding quote, so a wrapper-derived value resolves its
/// true outer boundary from `value_start`, while a value-derived frame only
/// clamps within `end`.
pub(super) fn clamp_enclosing_wrapper_end(
    text: &str,
    site: HeaderValueSite,
    value_start: usize,
    end: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    let Some(wrapper) = site.clamp_wrapper() else {
        return end;
    };
    let wrapper_derived = match site.frame {
        AuthValueFrame::WrapperQuoted(_) => true,
        AuthValueFrame::EscapedQuoted(_) => {
            value_derived_frame_open_len(text.as_bytes(), value_start, site.frame).is_none()
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::Bare { .. } => false,
    };
    let limit = if wrapper_derived { text.len() } else { end };
    clamp_wrapper_quote_end(
        text,
        WrapperClamp {
            scan_from: value_start,
            limit,
            wrapper,
            frame_start: site.frame_start,
        },
        site.bare_kind,
        anchors,
        memo,
    )
    .unwrap_or(end)
}

/// Mask a reclassified empty wrapper through the enclosing closer when its
/// glued tail is an anchor the outer lane cannot delegate to. The wrapper's
/// closing marker joins the credential span; the enclosing record closer does
/// not.
pub(super) fn reclassified_empty_wrapper_anchor_span(
    text: &str,
    value_start: usize,
    wrapper: QuoteFrame,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let closer_len = match wrapper {
        QuoteFrame::Plain(_) => 1,
        QuoteFrame::Escaped(_) => 2,
    };
    let tail_start = value_start + closer_len;
    classify_anchor_at(text, tail_start)?;
    let end = clamp_wrapper_quote_end(
        text,
        WrapperClamp {
            scan_from: value_start,
            limit: text.len(),
            wrapper,
            frame_start,
        },
        bare_kind,
        anchors,
        memo,
    )
    .unwrap_or_else(|| wrapper_scan_limit(text, value_start));
    checked_auth_span(text, (value_start, end))
}

/// One delimiter-driven header lane: `names` frames the headers, `value_at`
/// resolves the credential span of one value frame, and a `=`-delimited bare
/// value stops before the next flattened field's unquoted `&`. When supplied,
/// `bare_lists` records splittable bare-frame list spans and the exact
/// separators their walk crossed for the allowlist exemption path; quoted
/// frames stay atomic. When `strict_frames` is supplied, every validated frame
/// records the header-owned region the legacy `auth_headers` complement must
/// skip, monotonically and non-overlapping; `strict_candidate_frames` records
/// only the frames that produced a strict credential candidate, so companion
/// fallback spans never appear inside a rejected strict frame. The delimiter
/// walk is one monotonic cursor over `:` and `=`, a rejected candidate stops
/// at its own frame or terminator boundary without scanning past it, and
/// every accepted span advances `cursor` past the consumed value, so each
/// candidate inspects only its own bytes; the per-lane anchor-handoff memo
/// adds a `BTreeMap` log factor (O(N log N)) on multi-anchor
/// chains and nested legacy empty-header chains, conninfo's line-scoped
/// sibling-sequence memo adds its `BTreeMap` log factor, and certified tail
/// memos add a sorted-lookup log factor when their inline point/range storage
/// spills; deferred `api_key` owner/fallback suppression adds its
/// sort/partition path, conninfo's
/// line container views cover arities `0..=8` in bounded `O(N)` work/memory
/// with `O(log K)` active lookup, and ordinary single-anchor paths allocate nothing
/// for the memo.
/// Finish an extended-auth single token after its raw parser stopped at
/// punctuation inside a validated serialized prose string. An escaped quote
/// or a plain unlike quote is content, not a credential boundary; real or
/// escaped whitespace and ordinary field separators still bound the
/// fail-closed continuation.
pub(super) fn encoded_prose_token_end(
    text: &str,
    mut end: usize,
    limit: usize,
    query_field: bool,
) -> usize {
    let bytes = text.as_bytes();
    while end < limit {
        match bytes[end] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' => break,
            b'&' if query_field => break,
            b'\\' => {
                let run_start = end;
                while end < limit && bytes[end] == b'\\' {
                    end += 1;
                }
                if end < limit && matches!(bytes[end], b'n' | b'r' | b't') {
                    end = run_start;
                    break;
                }
                if end < limit {
                    end += text[end..].chars().next().map_or(1, char::len_utf8);
                }
            }
            _ => end += text[end..].chars().next().map_or(1, char::len_utf8),
        }
    }
    end
}

pub(super) const INLINE_STRICT_FRAMES: usize = 8;

/// Small stack-inline buffer for the strict-owned header frames of one scan
/// call (shared across the input's lines). Inputs with at most
/// [`INLINE_STRICT_FRAMES`] strict frames allocate nothing; only a scan call
/// with more than that spills to the heap.
pub(super) enum StrictFrameBuf {
    Inline {
        items: [(usize, usize); INLINE_STRICT_FRAMES],
        len: usize,
    },
    Heap(Vec<(usize, usize)>),
}

impl StrictFrameBuf {
    pub(super) fn new() -> Self {
        Self::Inline {
            items: [(0, 0); INLINE_STRICT_FRAMES],
            len: 0,
        }
    }

    fn push(&mut self, frame: (usize, usize)) {
        if let Self::Inline { items, len } = self {
            if *len < INLINE_STRICT_FRAMES {
                items[*len] = frame;
                *len += 1;
                return;
            }
            let mut spilled = Vec::with_capacity(INLINE_STRICT_FRAMES * 2);
            spilled.extend_from_slice(&items[..*len]);
            spilled.push(frame);
            *self = Self::Heap(spilled);
            return;
        }
        if let Self::Heap(items) = self {
            items.push(frame);
        }
    }

    fn last(&self) -> Option<&(usize, usize)> {
        match self {
            Self::Inline { items, len } => (*len > 0).then(|| &items[*len - 1]),
            Self::Heap(items) => items.last(),
        }
    }

    pub(super) fn as_slice(&self) -> &[(usize, usize)] {
        match self {
            Self::Inline { items, len } => &items[..*len],
            Self::Heap(items) => items.as_slice(),
        }
    }
}

#[derive(Default)]
pub(super) struct HeaderLaneOutputs<'a> {
    pub(super) bare_lists: Option<&'a mut BareListSpans>,
    pub(super) strict_frames: Option<&'a mut StrictFrameBuf>,
    pub(super) strict_candidate_frames: Option<&'a mut Vec<(usize, usize)>>,
    pub(super) legacy_auth_companion: bool,
}

pub(super) fn mask_header_lane_edits(
    text: &str,
    names: &[&str],
    mode: HeaderLaneMode,
    array_lane: ArrayLane,
    anchors: PreservedAnchors,
    value_at: impl Fn(
        &str,
        HeaderValueSite,
        Option<&mut Vec<(usize, usize)>>,
        &mut AnchorScanMemo,
    ) -> Option<(usize, usize)>,
    mut outputs: HeaderLaneOutputs<'_>,
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut driver = SerializedArrayDriver::new(array_lane, anchors, false);
    let reentry = array_lane.is_reentry();
    let mut cursor = 0usize;
    for delimiter in memchr2_iter(b':', b'=', bytes) {
        if delimiter < cursor {
            continue;
        }
        driver.flush_before(delimiter);
        let prose_pos = driver.step_prose(delimiter, text);
        let active_prose = match prose_pos {
            ProsePosition::Span(span) => Some(span),
            ProsePosition::Jump(next) => {
                cursor = next;
                continue;
            }
            ProsePosition::Unbounded | ProsePosition::OutsideUnclosedNested => None,
        };
        if bytes[delimiter] == b':' && bytes.get(skip_hspace(bytes, delimiter + 1)) == Some(&b'[') {
            let bracket_pos = skip_hspace(bytes, delimiter + 1);
            let legacy_key = serialized_array_key_before(names, bytes, delimiter, cursor)
                .filter(|&(name_start, _)| header_left_boundary_ok(bytes, name_start));
            let mut handled = false;
            if let Some((array_name_start, key_frame)) = legacy_key {
                let owned_start = array_name_start
                    .saturating_sub(auth_frame_closer_len(key_frame))
                    .max(cursor);
                let outcome = driver.legacy_array(text, bracket_pos, key_frame);
                if let Some(frames) = outputs.strict_frames.as_mut() {
                    record_strict_frame(&mut **frames, text, owned_start, outcome.scan_end);
                }
                if outcome.emitted_any
                    && let Some(frames) = outputs.strict_candidate_frames.as_deref_mut()
                {
                    record_strict_frame(frames, text, owned_start, outcome.scan_end);
                }
                cursor = driver.next_cursor(&outcome, bracket_pos, true);
                handled = true;
            }
            if !handled
                && let Some((expected_arity, expected_stride)) = active_prose
                    .map(|span| (span.embedded_arity, span.embedded_stride))
                    .filter(|&(arity, _)| arity >= 3)
                    .or_else(|| driver.encoded_deep_shape(text, delimiter))
                && let Some((array_name_start, encoding)) = serialized_array_key_with_arity_before(
                    names,
                    bytes,
                    delimiter,
                    cursor,
                    expected_arity,
                    expected_stride,
                )
                && header_left_boundary_ok(bytes, array_name_start)
            {
                let owned_start = array_name_start
                    .saturating_sub(encoding.arity() + 1)
                    .max(cursor);
                let outcome = driver.deep_array(text, bracket_pos, encoding);
                if let Some(frames) = outputs.strict_frames.as_mut() {
                    record_strict_frame(&mut **frames, text, owned_start, outcome.scan_end);
                }
                if outcome.emitted_any
                    && let Some(frames) = outputs.strict_candidate_frames.as_deref_mut()
                {
                    record_strict_frame(frames, text, owned_start, outcome.scan_end);
                }
                cursor = driver.next_cursor(&outcome, bracket_pos, outcome.emitted_any);
                handled = true;
            }
            if handled {
                continue;
            }
        }
        if matches!(prose_pos, ProsePosition::OutsideUnclosedNested) {
            continue;
        }
        let before = skip_hspace_back(bytes, delimiter, cursor);
        let name_end = skip_quote_frame_back(bytes, before, cursor);
        let key_had_closing_quote = name_end != before;
        let Some(name_start) = match_name(names, bytes, name_end, cursor) else {
            continue;
        };
        if !header_left_boundary_ok(bytes, name_start) {
            continue;
        }
        let frame_start = if key_had_closing_quote {
            skip_quote_frame_back(bytes, name_start, cursor)
        } else {
            name_start
        };
        let owned_frame_start =
            header_frame_owned_start(bytes, name_start, key_had_closing_quote, frame_start);
        let (scan_text, scan_memo) = driver.scalar_input(text, active_prose);
        scan_memo.legacy_auth_companion = outputs.legacy_auth_companion;
        let value_at_start = auth_value_frame_at(
            scan_text,
            name_start,
            delimiter,
            key_had_closing_quote,
            scan_memo,
        );
        let mut frame = value_at_start.frame;
        let mut value_start = value_at_start.value_start;
        let enclosing_wrapper = value_at_start.enclosing_wrapper;
        let mut empty_wrapper_closer = value_at_start.empty_wrapper_closer;
        let bare_kind = bare_frame_kind_at(bytes, name_start, delimiter, key_had_closing_quote);
        let query_field = bare_kind.stops_at_query_amp();
        let mut reclassified_wrapper = None;
        if empty_wrapper_closer && mode == HeaderLaneMode::Strict {
            (frame, _, empty_wrapper_closer, reclassified_wrapper) =
                reclassify_glued_empty_wrapper_frame(
                    scan_text,
                    value_start,
                    frame_start,
                    frame,
                    AuthValueFrame::Bare {
                        kind: bare_kind,
                        key_quoted: key_had_closing_quote,
                    },
                    anchors,
                    scan_memo,
                );
        } else if empty_wrapper_closer
            && mode == HeaderLaneMode::Extended
            && let Some((resolved_frame, resolved_start, _)) = glued_adjacent_wrapper_opener(
                scan_text,
                value_at_start,
                frame_start,
                bare_kind,
                anchors,
                scan_memo,
            )
        {
            frame = resolved_frame;
            value_start = resolved_start;
            empty_wrapper_closer = false;
        }
        let sep_start = outputs
            .bare_lists
            .as_ref()
            .map_or(0, |lists| lists.separators.len());
        let collect_separators = match frame {
            AuthValueFrame::Bare {
                kind: BareFrameKind::UriQuery,
                ..
            } => array_lane == ArrayLane::AuthStrict,
            _ => true,
        };
        let separators = if collect_separators {
            outputs
                .bare_lists
                .as_deref_mut()
                .map(|lists| &mut lists.separators)
        } else {
            None
        };
        let site = HeaderValueSite {
            value_start,
            raw_value_start: value_at_start.raw_value_start,
            frame_start,
            frame,
            key_had_closing_quote,
            bare_kind,
            wrapper: WrapperProvenance::from_parts(reclassified_wrapper, enclosing_wrapper),
        };
        let accepted = value_at(scan_text, site, separators, scan_memo).and_then(|(start, end)| {
            // A `=`-delimited bare credential is one field of a flattened
            // `key=value` dump, where a clean unquoted `&` opens the next
            // field (while `&` inside a quoted `#auth-param` stays inside the
            // value); the `:` frame runs to the end of the line. Every header
            // lane runs through this cut so extended, strict, and api-key bare
            // `=` spans enforce the same query boundary, with the strict
            // grammar's guard retaining a rejected tail in the current span.
            let end = match frame {
                AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp() => {
                    if matches!(mode, HeaderLaneMode::Strict) {
                        strict_bare_query_value_end(
                            scan_text,
                            start,
                            end,
                            kind,
                            value_start,
                            anchors,
                            scan_memo,
                        )
                    } else {
                        auth_bare_query_value_end_with_policy(
                            scan_text,
                            start,
                            end,
                            kind,
                            anchors,
                            TailGuardPolicy::None,
                            scan_memo,
                        )
                    }
                }
                AuthValueFrame::Bare { .. }
                | AuthValueFrame::Quoted(_)
                | AuthValueFrame::EscapedQuoted(_)
                | AuthValueFrame::DoubleEscapedQuoted(_)
                | AuthValueFrame::WrapperQuoted(_) => end,
            };
            (end > start).then_some((start, end))
        });
        let Some((start, mut end)) = accepted else {
            if let Some(lists) = outputs.bare_lists.as_deref_mut() {
                lists.separators.truncate(sep_start);
            }
            if !empty_wrapper_closer && let Some(frames) = outputs.strict_frames.as_mut() {
                let frame_end = redacted_auth_frame_end(
                    text,
                    value_start,
                    frame,
                    anchors,
                    query_field,
                    scan_memo,
                )
                .unwrap_or_else(|| {
                    leading_known_scheme_end(text, value_start).unwrap_or(value_start)
                });
                record_strict_frame(&mut **frames, text, owned_frame_start, frame_end);
            }
            continue;
        };
        let mut string_end = active_prose.map(|span| span.content_end);
        if reentry
            && let Some(encoded_end) =
                driver.clamp_encoded_frame_end(text, start, name_start, active_prose)
        {
            string_end = Some(string_end.map_or(encoded_end, |bound| bound.min(encoded_end)));
        }
        if mode == HeaderLaneMode::Extended
            && active_prose.is_some_and(|span| span.encoded)
            && end > start
            && let Some(bound) = string_end
            && end < bound
            && is_auth_token_stop_punct(bytes[end])
        {
            end = encoded_prose_token_end(text, end, bound, query_field);
        }
        if let Some(bound) = string_end {
            end = end.min(bound);
            if end <= start {
                if let Some(lists) = outputs.bare_lists.as_deref_mut() {
                    lists.separators.truncate(sep_start);
                }
                continue;
            }
        }
        if secret_impl::is_secret_correlation_token(&text[start..end]) {
            if let Some(lists) = outputs.bare_lists.as_deref_mut() {
                lists.separators.truncate(sep_start);
            }
            let owned_end = header_frame_owned_end(bytes, end, frame);
            if let Some(frames) = outputs.strict_frames.as_mut() {
                record_strict_frame(&mut **frames, text, owned_frame_start, owned_end);
            }
            cursor = end;
            continue;
        }
        let owned_end = header_frame_owned_end(bytes, end, frame);
        if let Some(frames) = outputs.strict_frames.as_mut() {
            record_strict_frame(&mut **frames, text, owned_frame_start, owned_end);
        }
        if let Some(frames) = outputs.strict_candidate_frames.as_deref_mut() {
            record_strict_frame(frames, text, owned_frame_start, owned_end);
        }
        if matches!(frame, AuthValueFrame::Bare { .. })
            && let Some(lists) = outputs.bare_lists.as_deref_mut()
        {
            while lists.separators.len() > sep_start
                && lists.separators.last().is_some_and(|&(_, next)| next > end)
            {
                lists.separators.pop();
            }
            let sep_end = lists.separators.len();
            if sep_end > sep_start {
                lists.spans.push(SplittableListSpan {
                    start,
                    end,
                    sep_start,
                    sep_end,
                    query_field,
                });
            }
        }
        driver.push_scalar((start, end));
        cursor = end;
    }
    driver.finish(text, None)
}

/// Mask every `Authorization`/`Proxy-Authorization`/`proxy_authorization`
/// value the known scheme table does not vouch for. A scheme in
/// [`AUTH_HEADER_SCHEMES`] keeps its scheme prefix and resolves the credential
/// at the RFC 9110 single-credential boundary, so trailing log prose survives
/// while nested schemes and malformed quoted or closer-led values fail closed;
/// an unknown or absent scheme masks whole to `***` (including unknown-scheme
/// `#auth-param` lists such as `Signature` or `CustomScheme`) and keeps only a
/// later logfmt field or a recognized header/PEM anchor that follows the
/// credential. See [`strict_auth_value`] and [`strict_opaque_value`] for the
/// value grammar.
pub(super) fn mask_auth_headers_strict_edits(
    text: &str,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(text, None, None, None, anchors)
}

/// Record one strict-owned header frame monotonically, asserting the sorted
/// non-overlapping invariant the complement's monotonic cursor relies on.
pub(super) trait StrictFrameSink {
    fn last_frame(&self) -> Option<(usize, usize)>;
    fn push_frame(&mut self, frame: (usize, usize));
}

impl StrictFrameSink for StrictFrameBuf {
    fn last_frame(&self) -> Option<(usize, usize)> {
        self.last().copied()
    }

    fn push_frame(&mut self, frame: (usize, usize)) {
        self.push(frame);
    }
}

impl StrictFrameSink for Vec<(usize, usize)> {
    fn last_frame(&self) -> Option<(usize, usize)> {
        self.last().copied()
    }

    fn push_frame(&mut self, frame: (usize, usize)) {
        self.push(frame);
    }
}

pub(super) fn record_strict_frame(
    frames: &mut impl StrictFrameSink,
    text: &str,
    start: usize,
    end: usize,
) {
    debug_assert!(start <= end && end <= text.len());
    debug_assert!(
        frames
            .last_frame()
            .is_none_or(|(_, prev_end)| prev_end <= start)
    );
    frames.push_frame((start, end));
}

/// The quote-inclusive start of a strict-owned header frame: the opening key
/// quote frame when the key was quoted, an immediately preceding wrapper quote
/// frame (plain one byte, escaped two bytes), or the header name itself.
pub(super) fn header_frame_owned_start(
    bytes: &[u8],
    name_start: usize,
    key_had_closing_quote: bool,
    frame_start: usize,
) -> usize {
    if key_had_closing_quote {
        return frame_start;
    }
    match wrapper_quote_frame(bytes, name_start, false) {
        Some(QuoteFrame::Plain(_)) => name_start.saturating_sub(1),
        Some(QuoteFrame::Escaped(_)) => name_start.saturating_sub(2),
        None => name_start,
    }
}

/// Whether `pos` opens a strict header/key frame (a reserved auth or API-key
/// name behind its header boundary, optional key quote, and delimiter).
pub(super) fn strict_header_frame_starts_at(bytes: &[u8], pos: usize) -> bool {
    if !header_left_boundary_ok(bytes, pos) {
        return false;
    }
    AUTH_HEADER_NAMES
        .iter()
        .chain(API_KEY_HEADER_NAMES.iter())
        .any(|name| {
            let end = pos + name.len();
            if end > bytes.len() || !bytes[pos..end].eq_ignore_ascii_case(name.as_bytes()) {
                return false;
            }
            let after_key = skip_quote_frame(bytes, end);
            let delimiter = skip_hspace(bytes, after_key);
            matches!(bytes.get(delimiter), Some(b':' | b'='))
        })
}

/// The quote-inclusive end of a strict-owned header frame: extend through the
/// frame's matching closer marker when it sits immediately at `end`, unless
/// that closer quote is also the opening frame of a following strict header.
pub(super) fn header_frame_owned_end(bytes: &[u8], end: usize, frame: AuthValueFrame) -> usize {
    if auth_frame_closer_at(bytes, end, frame) {
        let extended = end + auth_frame_closer_len(frame);
        if !strict_header_frame_starts_at(bytes, extended) {
            return extended;
        }
    }
    end
}

/// The quote-inclusive end of an already-redacted `***` or correlation-token
/// value frame at `value_start`, or `None` when the value is not an exact
/// already-redacted marker or token inside the frame.
pub(super) fn redacted_auth_frame_end(
    text: &str,
    value_start: usize,
    frame: AuthValueFrame,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let token_end = if bytes
        .get(value_start..)
        .is_some_and(|rest| rest.starts_with(b"***"))
    {
        value_start + 3
    } else {
        secret_impl::secret_correlation_token_end_at(text, value_start)?
    };
    match frame {
        AuthValueFrame::Bare { .. } => {
            strict_preserved_prefix_end(text, value_start, anchors, query_field, memo)
                .filter(|&end| end == token_end)
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::WrapperQuoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_) => {
            if auth_frame_closer_at(bytes, token_end, frame) {
                Some(header_frame_owned_end(bytes, token_end, frame))
            } else {
                None
            }
        }
    }
}

pub(super) fn mask_auth_headers_strict_edits_with(
    text: &str,
    bare_lists: Option<&mut BareListSpans>,
    strict_frames: Option<&mut StrictFrameBuf>,
    strict_candidate_frames: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let legacy_auth_companion = anchors.auth_legacy;
    let anchors = anchors.without_legacy();
    mask_header_lane_edits(
        text,
        &AUTH_HEADER_NAMES,
        HeaderLaneMode::Strict,
        ArrayLane::AuthStrict,
        anchors,
        |text, site, separators, memo| strict_auth_value(text, site, separators, anchors, memo),
        HeaderLaneOutputs {
            bare_lists,
            strict_frames,
            strict_candidate_frames,
            legacy_auth_companion,
        },
    )
}

/// The strict auth-header edits and the splittable bare-list spans whose walk
/// crossed at least one separator, for nested allowlist checks.
pub(super) fn mask_auth_headers_strict_edits_with_bare_lists(
    text: &str,
    bare_lists: &mut BareListSpans,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(text, Some(bare_lists), None, None, anchors)
}

/// The strict auth-header edits plus the strict-owned header frames the
/// legacy `auth_headers` complement must skip.
pub(super) fn mask_auth_headers_strict_edits_with_frames(
    text: &str,
    strict_frames: &mut StrictFrameBuf,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(text, None, Some(strict_frames), None, anchors)
}

/// The strict auth-header edits, every strict-owned header frame, and only the
/// strict candidate frames a companion fallback may cover.
pub(super) fn mask_auth_headers_strict_edits_with_frames_and_candidates(
    text: &str,
    strict_frames: &mut StrictFrameBuf,
    strict_candidate_frames: &mut Vec<(usize, usize)>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(
        text,
        None,
        Some(strict_frames),
        Some(strict_candidate_frames),
        anchors,
    )
}

/// The strict auth-header edits, allowlist bare-list spans, strict-owned
/// frames, and candidate frames used to reconcile companion fallbacks.
pub(super) fn mask_auth_headers_strict_edits_with_bare_lists_frames_and_candidates(
    text: &str,
    bare_lists: &mut BareListSpans,
    strict_frames: &mut StrictFrameBuf,
    strict_candidate_frames: &mut Vec<(usize, usize)>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(
        text,
        Some(bare_lists),
        Some(strict_frames),
        Some(strict_candidate_frames),
        anchors,
    )
}

/// The credential span of a bare scheme-collapsed `scrub_secrets` correlation
/// token (`Bearer~<12 lowercase hex>` in any ASCII scheme casing, restricted
/// to [`AUTH_HEADER_SCHEMES`]) when it closes at a clean value boundary and
/// no reserved or credential-bearing tail follows it. Any other frame or a
/// guarded tail returns `None` so the ordinary strict grammar resolves it.
pub(super) fn scheme_correlation_credential(
    text: &str,
    value_start: usize,
    frame: AuthValueFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let AuthValueFrame::Bare {
        kind: bare_kind,
        key_quoted: false,
    } = frame
    else {
        return None;
    };
    let token_end = known_scheme_correlation_token_end_at(text, value_start)?;
    let query_field = bare_kind.stops_at_query_amp();
    let stopped_at_end = match text[token_end..].chars().next() {
        None => true,
        Some(c) => {
            !is_auth_ext_token_byte(c)
                || c == '&'
                || is_anchor_separator_at(text, token_end, anchors, query_field, memo)
        }
    };
    if !stopped_at_end {
        return None;
    }
    if !is_auth_value_tail_boundary(
        text,
        token_end,
        bare_kind,
        anchors,
        TailGuardPolicy::SchemeCorrelation,
        memo,
    ) || prose_tail_has_guarded_separator(
        text,
        token_end,
        bare_kind,
        anchors,
        TailSuffixMode::CredentialAware,
        memo,
    ) {
        return None;
    }
    checked_auth_span(text, (value_start, token_end))
}

/// Normalize a bare URI-query value site to the flattened `=` grammar when no
/// preserved prefix precedes it. Shared by the strict value scanner and the
/// ambiguous non-strict whole-value span so both resolve query cuts alike.
pub(super) fn normalize_strict_uri_query_site(
    text: &str,
    site: HeaderValueSite,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> (AuthValueFrame, HeaderValueSite) {
    let HeaderValueSite {
        value_start,
        frame,
        bare_kind,
        ..
    } = site;
    let delimiter_query_field = bare_kind.stops_at_query_amp();
    if bare_kind == BareFrameKind::UriQuery
        && strict_preserved_prefix_end(text, value_start, anchors, delimiter_query_field, memo)
            .is_none()
    {
        let bare_kind = BareFrameKind::FlattenedEq;
        let frame = match frame {
            AuthValueFrame::Bare {
                kind: BareFrameKind::UriQuery,
                key_quoted,
            } => AuthValueFrame::Bare {
                kind: BareFrameKind::FlattenedEq,
                key_quoted,
            },
            other => other,
        };
        (
            frame,
            HeaderValueSite {
                bare_kind,
                frame,
                ..site
            },
        )
    } else {
        (frame, site)
    }
}

/// Resolve the strict unknown-scheme bare-value span starting at
/// `site.value_start` for an already-detected scheme word. Shared by
/// `auth_headers_strict` and ambiguous non-strict whole-value candidates so
/// both use one credential-end grammar.
#[expect(
    clippy::too_many_arguments,
    reason = "shared span resolver threads the lane's status-tail mode alongside its existing site, separator, anchor, and memo context"
)]
pub(super) fn strict_unknown_scheme_bare_span(
    text: &str,
    site: HeaderValueSite,
    scheme_end: usize,
    credential_start: usize,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    status_tail: StatusTailMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start,
        frame_start,
        frame,
        bare_kind,
        wrapper,
        ..
    } = site;
    let AuthValueFrame::Bare { kind, .. } = frame else {
        return None;
    };
    let query_field = kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    if matches!(bytes.get(credential_start), None | Some(b'\r' | b'\n')) {
        return checked_auth_span(text, (value_start, credential_start));
    }
    if let Some(candidate) = classify_anchor_at(text, credential_start) {
        if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
            return checked_auth_span(text, (value_start, scheme_end));
        }
        let end = strict_known_scheme_bare_fail_closed_end(
            text,
            credential_start,
            bare_kind,
            frame_start,
            wrapper.wrap(),
            anchors,
            memo,
        );
        return checked_auth_span(text, (value_start, end));
    }
    if legacy_auth_header_anchor_value_start(text, credential_start, true).is_some() {
        let end = strict_known_scheme_bare_fail_closed_end(
            text,
            credential_start,
            bare_kind,
            frame_start,
            wrapper.wrap(),
            anchors,
            memo,
        );
        return checked_auth_span(text, (value_start, end));
    }
    let anchor = is_anchor_at(text, credential_start, anchors, query_field, memo);
    // A `=` glued to the `name` and followed by a spaced value is the shape
    // a padded `token68` takes before log prose (`YWJjZGVm== value`), so it
    // fails closed rather than being read as a field or `#auth-param`.
    let padding = is_glued_eq_padding_before_hspace(text, credential_start);
    if !(padding && !anchor) {
        match classify_auth_param_start(text, credential_start) {
            AuthParamStart::Malformed(pos) => {
                return checked_auth_span(
                    text,
                    (
                        value_start,
                        auth_bare_fail_closed_end(text, pos, query_field, memo),
                    ),
                );
            }
            AuthParamStart::Valid => {
                let (end, saw_comma_or_quote) =
                    auth_param_list_end_detailed(text, credential_start, query_field, memo, None);
                // A parameter list, or any non-anchor parameter, is the
                // unknown scheme's own credential. A lone anchored
                // parameter (`Authorization=Bearer secret`) is the next
                // lane's field, so the opaque walk stops before it.
                if saw_comma_or_quote || !anchor {
                    // The parameter parser stops before trailing whitespace.
                    // Resume the strict walk so a non-field suffix masks in
                    // this same round while a real field still survives.
                    let end = strict_value_end_scan(
                        text,
                        end,
                        StrictCommaMode::UnknownSchemeOwsList,
                        None,
                        None,
                        StrictScanContext {
                            bare_kind,
                            anchors,
                            frame_start,
                            role: StrictValueRole::Initial,
                            wrapper,
                            tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
                            status_tail,
                        },
                        memo,
                    );
                    return checked_auth_span(text, (value_start, end));
                }
                return strict_opaque_value(text, site, separators, anchors, memo);
            }
            AuthParamStart::NotParam => {}
        }
    }
    if anchor {
        return checked_auth_span(text, (value_start, scheme_end));
    }
    // A clean semicolon tail after the scheme word keeps the established
    // unknown-scheme span geometry. Malformed tails still use the initial
    // fail-closed grammar, and a value that itself starts with `;` never
    // takes this compatibility route.
    let role = if bytes.get(credential_start) == Some(&b';') {
        let context =
            StrictFrameContext::initial(frame_start, StrictCommaMode::UnknownSchemeOwsList);
        if matches!(
            strict_frame_tail_scan_start(
                text,
                credential_start,
                query_field,
                anchors,
                memo,
                Some(context),
            ),
            StrictFrameTailScan::CleanFromStart(_)
        ) {
            StrictValueRole::AfterResolvedPrefix
        } else {
            StrictValueRole::Initial
        }
    } else {
        StrictValueRole::Initial
    };
    let end = strict_bare_content_end_with_mode(
        text,
        credential_start,
        StrictCommaMode::UnknownSchemeOwsList,
        separators.filter(|_| !is_frame_led_bare_value(bytes, credential_start)),
        StrictScanContext {
            bare_kind,
            anchors,
            frame_start,
            role,
            wrapper,
            tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
            status_tail,
        },
        memo,
    );
    checked_auth_span(text, (value_start, end))
}

/// The credential span of a strict auth-header value: a known scheme delegates
/// to [`known_scheme_credential`] in [`KnownSchemeBareMode::Strict`], a bare
/// scheme-collapsed correlation token delegates to
/// [`scheme_correlation_credential`], a bare unknown scheme resolves its
/// credential against the `#auth-param` grammar so a secret parameter or list
/// element masks while a later field survives, and everything else delegates
/// to [`strict_opaque_value`].
///
/// Known schemes, top-level `#auth-param` lists, and frame-led bare values
/// ignore `separators` so they stay atomic under prefix allowlists.
pub(super) fn strict_auth_value(
    text: &str,
    site: HeaderValueSite,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start,
        frame_start,
        frame,
        bare_kind,
        wrapper,
        ..
    } = site;
    let delimiter_query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let wrapper_scheme_start = if matches!(frame, AuthValueFrame::Bare { .. })
        && let WrapperProvenance::Reclassified(wrapper) = wrapper
        && let Some((found, closer_len)) = quote_frame_at(bytes, value_start)
        && found == wrapper
    {
        Some(value_start + closer_len)
    } else {
        None
    };
    let scheme_start = wrapper_scheme_start.unwrap_or(value_start);
    if let Some(scheme_end) = leading_known_scheme_end(text, scheme_start) {
        let scheme_site = HeaderValueSite {
            value_start: scheme_start,
            ..site
        };
        return known_scheme_credential(
            text,
            scheme_end,
            scheme_site,
            KnownSchemeBareMode::Strict(anchors),
            memo,
        );
    }
    if let Some(span) = scheme_correlation_credential(text, value_start, frame, anchors, memo) {
        return Some(span);
    }
    // URI-query auth headers carry `<scheme> <credential>` values that must
    // fail closed across whitespace once no recognized scheme or correlation
    // token claims them, so opaque and punctuation-led values use the
    // flattened-`=` boundaries instead of stopping at the first space.
    let (frame, site) = normalize_strict_uri_query_site(text, site, anchors, memo);
    let bare_kind = site.bare_kind;
    if matches!(
        frame,
        AuthValueFrame::WrapperQuoted(_)
            | AuthValueFrame::EscapedQuoted(_)
            | AuthValueFrame::DoubleEscapedQuoted(_)
    ) && !is_reserved_anchor_shape_at(text, value_start)
        && let Some((_, credential_start)) = unknown_auth_scheme_credential_start(
            text,
            value_start,
            anchors,
            delimiter_query_field,
            memo,
        )
        && immediate_empty_quote_pair_at(bytes, credential_start).is_some()
    {
        let frame_wrapper = match frame {
            AuthValueFrame::WrapperQuoted(quote) => Some(QuoteFrame::Plain(quote)),
            AuthValueFrame::EscapedQuoted(quote) => Some(QuoteFrame::Escaped(quote)),
            AuthValueFrame::Quoted(_)
            | AuthValueFrame::DoubleEscapedQuoted(_)
            | AuthValueFrame::Bare { .. } => None,
        };
        let end = strict_bare_content_end_with_mode(
            text,
            credential_start,
            StrictCommaMode::UnknownSchemeOwsList,
            None,
            StrictScanContext {
                bare_kind,
                anchors,
                frame_start,
                role: StrictValueRole::Initial,
                wrapper: wrapper.or_enclosing(frame_wrapper),
                tail_guard_policy: TailGuardPolicy::None,
                status_tail: StatusTailMode::Consume,
            },
            memo,
        );
        return checked_auth_span(text, (value_start, end));
    }
    if let AuthValueFrame::Bare { kind, .. } = frame
        && !is_reserved_anchor_shape_at(text, value_start)
        && let Some((scheme_end, credential_start)) = unknown_auth_scheme_credential_start(
            text,
            scheme_start,
            anchors,
            kind.stops_at_query_amp(),
            memo,
        )
    {
        return strict_unknown_scheme_bare_span(
            text,
            site,
            scheme_end,
            credential_start,
            separators,
            anchors,
            StatusTailMode::Consume,
            memo,
        );
    }
    strict_opaque_value(text, site, separators, anchors, memo)
}

/// The opener byte length of a value-derived quoted frame (`Quoted`,
/// `EscapedQuoted`, or `DoubleEscapedQuoted` opened by a quote immediately
/// before `value_start`), or `None` for `WrapperQuoted`, wrapper-derived
/// `EscapedQuoted` (no opening quote precedes `value_start`), and bare frames.
pub(super) fn value_derived_frame_open_len(
    bytes: &[u8],
    value_start: usize,
    frame: AuthValueFrame,
) -> Option<usize> {
    let open_len = match frame {
        AuthValueFrame::Quoted(_) => 1,
        AuthValueFrame::EscapedQuoted(_) => 2,
        AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => return None,
    };
    let start = value_start.checked_sub(open_len)?;
    let opener = bytes.get(start..value_start)?;
    let matches_opener = match frame {
        AuthValueFrame::Quoted(quote) => opener == [quote],
        AuthValueFrame::EscapedQuoted(quote) => opener == [b'\\', quote],
        AuthValueFrame::DoubleEscapedQuoted(quote) => opener == [b'\\', b'\\', quote],
        _ => false,
    };
    matches_opener.then_some(open_len)
}

/// Whether the `&` tail after an immediate empty-quote pair is clean, including
/// when the frame run stops at the enclosing wrapper's own clean closer.
pub(super) fn is_clean_immediate_empty_amp_tail(
    text: &str,
    closer_end: usize,
    frame_start: usize,
    enclosing_wrapper: Option<QuoteFrame>,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let context = StrictFrameContext::initial(frame_start, StrictCommaMode::RecordTail);
    match frame_run_scan(
        text,
        closer_end,
        true,
        StrictScanContext::new(
            BareFrameKind::from_query_field(query_field),
            anchors,
            frame_start,
            StrictValueRole::Initial,
        ),
        memo,
        Some(context),
    ) {
        FrameRunStop::Clean(_) => true,
        FrameRunStop::Content(content) => enclosing_wrapper.is_some_and(|wrapper| {
            is_clean_enclosing_wrapper_closer(text, content, wrapper, query_field, anchors, memo)
        }),
    }
}

/// Fail closed over a value-derived quoted frame's unbound glued tail.
///
/// A closed quoted frame whose opener matches the frame's own quote kind is
/// credential content only when its closer opens a clean outer boundary; any
/// non-canonical suffix glued past the closer masks from the opening quote
/// through the `CommaOwsList` bare tail. Wrapper-derived frames (whose opener
/// belongs to an enclosing header/repr wrapper) return `None`.
pub(super) fn strict_value_derived_glued_tail_span(
    text: &str,
    site: HeaderValueSite,
    outcome: AuthQuoteCloser,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start: frame_content_start,
        frame_start,
        frame,
        bare_kind,
        wrapper,
        ..
    } = site;
    let query_field = bare_kind.stops_at_query_amp();
    let comma_mode = if bare_kind == BareFrameKind::UriQuery {
        StrictCommaMode::UriQuery
    } else {
        StrictCommaMode::CommaOwsList
    };
    let AuthQuoteCloser::Closed(closer) = outcome else {
        return None;
    };
    let enclosing_wrapper = wrapper.wrap();
    let bytes = text.as_bytes();
    let open_len = value_derived_frame_open_len(bytes, frame_content_start, frame)?;
    let closer_end = closer + auth_frame_closer_len(frame);
    let clean_tail =
        if closer == frame_content_start && !query_field && bytes.get(closer_end) == Some(&b'&') {
            is_clean_immediate_empty_amp_tail(
                text,
                closer_end,
                frame_start,
                enclosing_wrapper,
                query_field,
                anchors,
                memo,
            )
        } else {
            (is_strict_outer_quote_closer_with_kind(text, closer_end, bare_kind, memo, anchors)
                && !strict_quoted_tail_has_guarded_content(
                    text,
                    closer_end,
                    bare_kind,
                    anchors,
                    if text.get(frame_content_start..closer) == Some("***") {
                        TailSuffixMode::LegacyResidual
                    } else {
                        TailSuffixMode::CredentialAware
                    },
                    memo,
                ))
                || is_frame_json_outer_quote_closer(text, closer_end, frame, &mut memo.quote_closer)
                || (matches!(
                    frame,
                    AuthValueFrame::EscapedQuoted(_) | AuthValueFrame::DoubleEscapedQuoted(_)
                ) && auth_frame_quote(frame).is_some_and(|quote| {
                    is_escaped_wrapper_close_before_json_delimiter(
                        text, closer_end, quote, bare_kind, anchors, memo,
                    ) || (bytes.get(closer_end) == Some(&b'\\')
                        && bytes.get(closer_end + 1) == Some(&quote)
                        && is_strict_outer_quote_closer_with_kind(
                            text,
                            closer_end + 2,
                            bare_kind,
                            memo,
                            anchors,
                        ))
                }))
                || enclosing_wrapper.is_some_and(|wrapper| {
                    matches_clean_wrapper_closer_at(
                        text,
                        closer_end,
                        wrapper,
                        query_field,
                        anchors,
                        memo,
                    ) || is_clean_enclosing_wrapper_closer(
                        text,
                        closer_end,
                        wrapper,
                        query_field,
                        anchors,
                        memo,
                    )
                })
        };
    if clean_tail {
        return None;
    }
    let frame_start_offset = frame_content_start - open_len;
    let mut scan = StrictScanContext::new(
        bare_kind,
        anchors,
        frame_start,
        StrictValueRole::AfterResolvedPrefix,
    );
    scan.wrapper = wrapper;
    scan.tail_guard_policy = TailGuardPolicy::SchemeCorrelation;
    let mut tail_end =
        strict_bare_content_end_with_mode(text, closer_end, comma_mode, None, scan, memo);
    if let Some(separator) = known_scheme_separator(text, closer_end) {
        let cred_start = separator.credential_start;
        let known_end = strict_known_scheme_bare_fail_closed_end(
            text,
            cred_start,
            bare_kind,
            frame_start,
            wrapper.wrap(),
            anchors,
            memo,
        );
        tail_end = tail_end.max(known_end);
    }
    let resume_after_amp = closer == frame_content_start
        && !query_field
        && tail_end > closer_end
        && bytes.get(tail_end) == Some(&b'&');
    if (tail_end == closer_end || resume_after_amp) && tail_end < bytes.len() {
        let next = tail_end + text[tail_end..].chars().next().map_or(1, char::len_utf8);
        tail_end = strict_value_end_scan(text, next, comma_mode, None, None, scan, memo);
    }
    if let Some(wrapper) = enclosing_wrapper {
        tail_end = clamp_wrapper_quote_end(
            text,
            WrapperClamp {
                scan_from: closer_end,
                limit: tail_end,
                wrapper,
                frame_start,
            },
            bare_kind,
            anchors,
            memo,
        )
        .unwrap_or(tail_end);
    }
    // A suffix that renders no visible ink is not credential material, so
    // leave it outside the frame rather than owning it.
    if !fold_impl::has_visible_ink(&text[closer_end..tail_end]) {
        return None;
    }
    checked_auth_span(text, (frame_start_offset, tail_end))
}

/// The strict value span of a header value no scheme vouches for.
///
/// A quoted frame masks whole up to its closer and fails closed to the
/// line/record end when the closer never arrives. A bare URI-query value is
/// atomic under [`StrictCommaMode::UriQuery`]; other bare values walk the
/// RFC 9110 comma-OWS list under [`StrictCommaMode::CommaOwsList`], masking
/// from the first byte to the earliest record boundary, recognized anchor, or
/// comma-OWS-introduced nonempty `name=value` field (which stays outside the
/// credential for the logfmt lane). Both arms skip an empty or
/// whitespace-only value, and both leave an already-masked `***` and a
/// `scrub_secrets` correlation token verbatim (the latter through
/// [`except_correlation_tokens`]), so the lane is a value fixed point.
pub(super) fn strict_opaque_value(
    text: &str,
    site: HeaderValueSite,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start,
        raw_value_start,
        frame_start,
        frame,
        key_had_closing_quote,
        bare_kind,
        wrapper,
        ..
    } = site;
    let delimiter_query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    if matches!(frame, AuthValueFrame::Bare { .. })
        && let WrapperProvenance::Reclassified(wrapper) = wrapper
        && let Some(span) = reclassified_empty_wrapper_anchor_span(
            text,
            value_start,
            wrapper,
            frame_start,
            bare_kind,
            anchors,
            memo,
        )
    {
        return Some(span);
    }
    match frame {
        AuthValueFrame::Bare { .. } => {
            strict_comma_ows_list_value(text, site, separators, anchors, memo)
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            if is_pem_private_key_header_at(text.as_bytes(), value_start) {
                return None;
            }
            if matches!(frame, AuthValueFrame::WrapperQuoted(_))
                && is_anchor_at(text, value_start, anchors, delimiter_query_field, memo)
            {
                return None;
            }
            let outcome = scan_auth_quote_closer(
                text,
                value_start,
                frame,
                delimiter_query_field,
                &mut memo.quote_closer,
            );
            if !key_had_closing_quote
                && bare_kind != BareFrameKind::UriQuery
                && let AuthQuoteCloser::Closed(close_pos) = outcome
                && value_derived_frame_open_len(bytes, value_start, frame).is_some()
            {
                let closer_end = close_pos + auth_frame_closer_len(frame);
                let ws_after = skip_hspace(bytes, closer_end);
                if bytes.get(ws_after) == Some(&b',') {
                    let scan = StrictScanContext {
                        bare_kind,
                        anchors,
                        frame_start,
                        role: StrictValueRole::Initial,
                        wrapper,
                        tail_guard_policy: TailGuardPolicy::None,
                        status_tail: StatusTailMode::Consume,
                    };
                    if let Some(next) = comma_ows_list_continuation(
                        text,
                        ws_after,
                        StrictCommaMode::CommaOwsList,
                        false,
                        None,
                        scan,
                        memo,
                    ) {
                        if is_preserved_quoted_element(text, value_start, close_pos) {
                            let tail_start = strict_preserved_list_tail_start(
                                text,
                                next,
                                bare_kind,
                                wrapper.wrap(),
                                frame_start,
                                anchors,
                                memo,
                            )?;
                            let list_end = strict_value_end_scan(
                                text,
                                tail_start,
                                StrictCommaMode::CommaOwsList,
                                None,
                                None,
                                scan,
                                memo,
                            );
                            return checked_comma_ows_list_span(text, (tail_start, list_end));
                        }
                        let list_end = strict_value_end_scan(
                            text,
                            next,
                            StrictCommaMode::CommaOwsList,
                            None,
                            None,
                            scan,
                            memo,
                        );
                        return checked_comma_ows_list_span(text, (raw_value_start, list_end));
                    }
                }
            }
            if let Some(span) =
                strict_value_derived_glued_tail_span(text, site, outcome, anchors, memo)
            {
                return Some(span);
            }
            let end = match outcome {
                AuthQuoteCloser::Closed(pos) | AuthQuoteCloser::UnclosedAtEol(pos) => pos,
                AuthQuoteCloser::MalformedAt(pos) => memchr2_iter(b'\r', b'\n', &bytes[pos..])
                    .next()
                    .map_or(bytes.len(), |offset| pos + offset),
            };
            let end = clamp_enclosing_wrapper_end(text, site, value_start, end, anchors, memo);
            if text[value_start..end].chars().all(is_python_space) {
                return None;
            }
            checked_auth_span(text, (value_start, end))
        }
    }
}

/// The end of an already-redacted value prefix at `start`: an exact `***` or
/// a `scrub_secrets` correlation token that closes at a value boundary, so it
/// is the redacted form and stays visible.
pub(super) fn strict_preserved_prefix_end(
    text: &str,
    start: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes[start..].starts_with(b"***")
        && (is_strict_value_boundary(text, start + 3)
            || is_anchor_at(text, start + 3, anchors, query_field, memo)
            || quote_frame_at(bytes, start + 3).is_some_and(|(_, open_len)| {
                is_json_outer_quote_closer(text, start + 3 + open_len - 1, &mut memo.quote_closer)
            }))
    {
        Some(start + 3)
    } else if let Some(token_end) = secret_impl::secret_correlation_token_end_at(text, start)
        && (is_strict_value_boundary(text, token_end)
            || quote_frame_at(bytes, token_end).is_some_and(|(_, open_len)| {
                is_json_outer_quote_closer(text, token_end + open_len - 1, &mut memo.quote_closer)
            }))
    {
        Some(token_end)
    } else {
        None
    }
}

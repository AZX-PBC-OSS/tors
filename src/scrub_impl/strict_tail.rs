//! Strict value/list tail scanning, strict frame-tail resumption, preserved
//! token and list-tail chains, and the strict comma-OWS value walk.

use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::secret_impl;

use super::anchors::{
    classify_anchor_at, handoff_tail_transition, is_anchor_at, is_glued_eq_padding_before_hspace,
    is_reserved_anchor_shape_at, is_strict_field_or_delegable_anchor_at, is_strict_field_start,
};
use super::auth_frames::is_non_anchor_logfmt_field_at;
use super::auth_legacy::legacy_empty_known_scheme_header_at;
use super::auth_params::{
    AuthParamStart, auth_bare_fail_closed_end, auth_param_list_end_detailed,
    classify_auth_param_start, skip_auth_whitespace, strict_known_scheme_bare_fail_closed_end,
};
use super::auth_strict::{
    WrapperClamp, clamp_wrapper_quote_end, strict_preserved_prefix_end, wrapper_clamp_limit,
};
use super::auth_tail::{
    FrameRunScanState, FrameRunStop, LandingVerdict, classify_landing_tail,
    clean_auth_record_tail_end, clean_auth_whitespace_tail_end, frame_run_scan,
    frame_run_scan_with_state, immediate_empty_quote_pair_at, is_clean_auth_record_tail,
    is_comma_list_outer_quote_closer, is_strict_known_scheme_quote_empty,
    is_strict_outer_quote_closer_with_kind, literal_escape_tail_rejects, matches_wrapper_closer_at,
    prose_tail_clean_end, prose_tail_has_guarded_separator, redacted_tail_token_end,
    separator_tail_guard_policy, strict_frame_run_glued_content_start,
    strict_outer_frame_content_start, tail_guard_rejects, tail_suffix_mode,
};
use super::auth_unknown::{
    StatusTailProbe, auth_param_quote_frame, checked_auth_span, known_scheme_separator,
    unknown_scheme_diagnostic_suffix_end, unknown_scheme_hspace_end,
    unknown_scheme_status_tail_probe, unknown_scheme_tail_has_live_token_proof,
};
use super::cookie::cookie_encoded_frame_content_end;
use super::framing::wrapper_json_string_end_with_stride;
use super::lexical::{
    QuoteFrame, is_ascii_word_byte, literal_whitespace_escape_end, quote_frame_at, skip_hspace,
    skip_hspace_back, skip_python_non_eol_space,
};
use super::names::auth_header_scheme_suffix_start;
use super::quote_frames::{
    classify_escaped_even_quote_suffix, classify_even_quote_suffix, find_auth_quote_closer,
    is_following_json_sibling_with, is_frame_json_outer_quote_closer, is_json_outer_quote_closer,
    is_quoted_key_member_sibling, is_strict_json_sibling_prefix, scan_auth_quote_closer,
    serialized_outer_quote_run_start,
};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, HeaderValueSite,
    InlineTailSplicePoints, PlainQuoteDecision, QuoteCloserMemo, StatusTailMode, StrictCommaMode,
    StrictFrameContext, StrictScanContext, StrictTailSlotKind, StrictValueRole, StrictValueTailKey,
    StrictValueTailSlot, TailDecision, TailGuardPolicy, TailSplicePoint, TailSuffixMode,
    WrapperProvenance, auth_frame_closer_len, auth_frame_quote, bare_cookie_context_key,
};

/// End of the exact `***` or correlation token at `start`, without judging
/// what follows it.
pub(super) fn exact_preserved_token_end_at(
    text: &str,
    start: usize,
    limit: usize,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if start >= limit {
        return None;
    }
    if bytes[start..limit].starts_with(b"***") {
        return Some(start + 3);
    }
    secret_impl::secret_correlation_token_end_at(text, start).filter(|&end| end <= limit)
}

/// End of one or more horizontal-whitespace-separated exact `***` or
/// correlation-token prefixes starting at `start`.
pub(super) fn strict_preserved_prefix_run_end(
    text: &str,
    start: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut pos = start;
    let mut preserved_end = None;
    while let Some(token_end) = exact_preserved_token_end_at(text, pos, bytes.len()) {
        let separator = unknown_scheme_hspace_end(bytes, token_end, bytes.len(), None);
        if strict_preserved_prefix_end(text, pos, anchors, query_field, memo) != Some(token_end)
            && separator.is_none()
        {
            break;
        }
        preserved_end = Some(token_end);
        let Some(next) = separator else {
            break;
        };
        pos = next;
    }
    preserved_end
}

/// Whether `text[start..end]` consists exclusively of one or more
/// horizontal-whitespace-separated exact `***` or correlation tokens.
pub(super) fn is_preserved_token_chain(
    text: &str,
    start: usize,
    end: usize,
    escape_stride: Option<usize>,
) -> bool {
    let bytes = text.as_bytes();
    let mut pos = start;
    loop {
        let Some(token_end) = exact_preserved_token_end_at(text, pos, end) else {
            return false;
        };
        if token_end == end {
            return true;
        }
        let Some(next) = unknown_scheme_hspace_end(bytes, token_end, end, escape_stride) else {
            return false;
        };
        pos = next;
    }
}

/// Whether `pos` starts an already-redacted preserved tail: an exact clean
/// `***`, or a known scheme followed by an exact clean `***` credential, with
/// no guarded suffix after any following separator, status, or whitespace.
pub(super) fn preserved_tail_is_already_redacted(
    text: &str,
    pos: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    if redacted_tail_token_end(text, pos).is_none() {
        return false;
    }
    prose_tail_clean_end(
        text,
        pos,
        bare_kind,
        anchors,
        TailSuffixMode::CredentialAware,
        memo,
    )
    .is_some()
}

/// Classification of the suffix after a preserved `***` or correlation token.
pub(super) struct PreservedTailVerdict {
    clean_redacted: bool,
    rejected: bool,
}

pub(super) fn preserved_tail_verdict(
    text: &str,
    pos: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    mode: TailSuffixMode,
    memo: &mut AnchorScanMemo,
) -> PreservedTailVerdict {
    let clean_redacted = preserved_tail_is_already_redacted(text, pos, bare_kind, anchors, memo);
    let policy = match mode {
        TailSuffixMode::LegacyResidual => TailGuardPolicy::InactiveReservedAnchor,
        TailSuffixMode::CredentialAware => TailGuardPolicy::SchemeCorrelation,
    };
    let legacy_marker = mode == TailSuffixMode::LegacyResidual
        && (text.as_bytes()[pos..].starts_with(b"***")
            || secret_impl::secret_correlation_token_end_at(text, pos).is_some());
    let rejected = prose_tail_has_guarded_separator(text, pos, bare_kind, anchors, mode, memo)
        || (!clean_redacted
            && (legacy_marker || tail_guard_rejects(text, pos, bare_kind, anchors, policy, memo)));
    PreservedTailVerdict {
        clean_redacted,
        rejected,
    }
}

/// Whether `slice` holds no credential at all, only list separators and
/// whitespace, so masking it would fabricate a `***` and change a comma-only
/// value on the first round.
pub(super) fn is_comma_ows_empty_span(slice: &str) -> bool {
    slice.chars().all(|c| c == ',' || is_python_space(c))
}

/// Drop a comma-OWS list span that only covers list separators and whitespace
/// before applying [`checked_auth_span`]'s own fixed-point rule.
pub(super) fn checked_comma_ows_list_span(
    text: &str,
    span: (usize, usize),
) -> Option<(usize, usize)> {
    if is_comma_ows_empty_span(&text[span.0..span.1]) {
        None
    } else {
        checked_auth_span(text, span)
    }
}

/// Whether a bare value opens with a quote or leading structural punctuation
/// (`&`, `;`, or a closer). Those values stay one credential even when their
/// fail-closed tail crosses a comma.
pub(super) fn is_frame_led_bare_value(bytes: &[u8], start: usize) -> bool {
    auth_param_quote_frame(bytes, start).is_some()
        || matches!(
            bytes.get(start),
            Some(b'&' | b';' | b')' | b']' | b'}' | b'>')
        )
}

/// The bare strict value span of a header value no scheme vouches for: a
/// leading `***` or `scrub_secrets` correlation token at a clean value boundary
/// is the already-redacted form and stays visible. A whitespace-only suffix or
/// outer frame closer stays unchanged; otherwise the clean boundary stays and
/// the remaining value masks to its earliest terminator (including credentials
/// that open with a quote or a closer followed by value content).
///
/// URI-query values use [`StrictCommaMode::UriQuery`]; other values walk the
/// RFC 9110 comma-OWS list of [`StrictCommaMode::CommaOwsList`], so a preserved
/// prefix traverses the rest of the list and trailing elements mask while the
/// prefix and any later redacted element survive as one-round fixed points.
/// Every step moves `start` forward, so the traversal stays O(N).
///
/// When `separators` is supplied, every non-frame-led list separator crossed by
/// the returned value walk is recorded so the allowlist cold path can split the
/// list along those exact boundaries.
pub(super) fn strict_comma_ows_list_value(
    text: &str,
    site: HeaderValueSite,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        value_start,
        frame_start,
        bare_kind,
        wrapper,
        ..
    } = site;
    let query_field = bare_kind.stops_at_query_amp();
    let uri_query = bare_kind == BareFrameKind::UriQuery;
    let bytes = text.as_bytes();
    let mut start = strict_preserved_prefix_end(text, value_start, anchors, query_field, memo)
        .unwrap_or(value_start);
    let preserved_next = text[start..].chars().next();
    let preserved_prefix = start > value_start;
    let correlation_prefix = preserved_prefix && !bytes[value_start..].starts_with(b"***");
    // A following guarded tail must not become a preserved one-field span at
    // a separator: evaluate `SchemeCorrelation` over `&`, compact `,`/`;`, and
    // whitespace tails before accepting the prefix, then use the colon tail
    // geometry so a credential-bearing glued suffix stays in the fail-closed
    // edit. A clean query `&`/`,`/`;` still ends the value.
    let preserved_tail_position = if !preserved_prefix {
        None
    } else {
        match preserved_next {
            Some(c) if is_python_space(c) => Some(skip_python_non_eol_space(text, start)),
            Some('&' | ',' | ';') => Some(skip_python_non_eol_space(text, start + 1)),
            _ => None,
        }
    };
    let preserved_mode = if preserved_prefix && !correlation_prefix {
        TailSuffixMode::LegacyResidual
    } else {
        TailSuffixMode::CredentialAware
    };
    let (preserved_tail_clean_redacted, preserved_tail_rejected) =
        preserved_tail_position.map_or((false, false), |pos| {
            let verdict =
                preserved_tail_verdict(text, pos, bare_kind, anchors, preserved_mode, memo);
            (verdict.clean_redacted, verdict.rejected)
        });
    let guarded_preserved_tail = preserved_tail_rejected
        || (uri_query
            && correlation_prefix
            && (preserved_next.is_some_and(is_python_space)
                || (matches!(preserved_next, Some(',' | ';'))
                    && is_strict_record_tail(text, start + 1))));
    if uri_query && start > value_start && !guarded_preserved_tail {
        let next = preserved_next;
        if next.is_none()
            || next.is_some_and(is_python_space)
            || matches!(next, Some('&'))
            || preserved_tail_clean_redacted
            || (matches!(next, Some(',' | ';')) && is_strict_record_tail(text, start + 1))
            || (matches!(next, Some(')' | ']' | '}' | '>'))
                && strict_frame_run_glued_content_start(text, start, query_field, anchors, memo)
                    .is_none())
        {
            return None;
        }
        let scan = StrictScanContext {
            bare_kind,
            anchors,
            frame_start,
            role: StrictValueRole::Initial,
            wrapper,
            tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
            status_tail: StatusTailMode::Consume,
        };
        let end = strict_value_end_scan(
            text,
            start,
            StrictCommaMode::UriQuery,
            None,
            None,
            scan,
            memo,
        );
        if end <= start {
            return None;
        }
        let mut span_start = start;
        span_start += text[start..].chars().next().map_or(1, char::len_utf8);
        return checked_comma_ows_list_span(text, (span_start, end));
    }
    let bare_kind = if guarded_preserved_tail {
        BareFrameKind::Colon
    } else {
        bare_kind
    };
    let query_field = bare_kind.stops_at_query_amp();
    if start > value_start {
        if let Some((_, open_len)) = quote_frame_at(bytes, start)
            && is_json_outer_quote_closer(text, start + open_len - 1, &mut memo.quote_closer)
        {
            return None;
        }
        let after_ws = skip_hspace(bytes, start);
        if bytes.get(after_ws) == Some(&b',') {
            let scan = StrictScanContext {
                bare_kind,
                anchors,
                frame_start,
                role: StrictValueRole::Initial,
                wrapper,
                tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
                status_tail: StatusTailMode::Consume,
            };
            let next_elem = comma_ows_list_continuation(
                text,
                after_ws,
                StrictCommaMode::CommaOwsList,
                false,
                None,
                scan,
                memo,
            )?;
            let next_elem = match scan_preserved_list_tail(
                text,
                next_elem,
                bare_kind,
                wrapper.wrap(),
                frame_start,
                anchors,
                memo,
            ) {
                PreservedListTail::AllPreserved(_) => return None,
                PreservedListTail::Unredacted(start) => start,
            };
            let end = strict_value_end_scan(
                text,
                next_elem,
                StrictCommaMode::CommaOwsList,
                None,
                separators.filter(|_| !is_frame_led_bare_value(bytes, next_elem)),
                scan,
                memo,
            );
            return checked_comma_ows_list_span(text, (next_elem, end));
        }
    }
    let end = if start > value_start {
        // After a preserved `***` or correlation token, a non-whitespace
        // closer/terminator ends the header cleanly; horizontal whitespace
        // that does not open a field or header anchor still checks for a
        // trailing quoted or closer-led credential suffix.
        match bytes.get(start) {
            Some(b' ' | b'\t')
                if !is_strict_field_start(text, start, anchors, query_field, memo) =>
            {
                let tail_start = skip_hspace(bytes, start);
                strict_bare_content_end_with_mode(
                    text,
                    tail_start,
                    StrictCommaMode::CommaOwsList,
                    separators.filter(|_| !is_frame_led_bare_value(bytes, tail_start)),
                    StrictScanContext {
                        bare_kind,
                        anchors,
                        frame_start,
                        role: StrictValueRole::AfterResolvedPrefix,
                        wrapper,
                        tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
                        status_tail: StatusTailMode::Consume,
                    },
                    memo,
                )
            }
            _ => {
                let after_sep = start + text[start..].chars().next().map_or(1, char::len_utf8);
                let scan_start = if uri_query && guarded_preserved_tail {
                    after_sep
                } else {
                    start
                };
                strict_value_end_scan(
                    text,
                    scan_start,
                    StrictCommaMode::CommaOwsList,
                    None,
                    separators.filter(|_| {
                        !is_frame_led_bare_value(bytes, start)
                            && !is_frame_led_bare_value(bytes, after_sep)
                    }),
                    StrictScanContext {
                        bare_kind,
                        anchors,
                        frame_start,
                        role: StrictValueRole::Initial,
                        wrapper,
                        tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
                        status_tail: StatusTailMode::Consume,
                    },
                    memo,
                )
            }
        }
    } else {
        let comma_mode = if uri_query {
            StrictCommaMode::UriQuery
        } else {
            StrictCommaMode::CommaOwsList
        };
        strict_bare_content_end_with_mode(
            text,
            start,
            comma_mode,
            if uri_query {
                None
            } else {
                separators.filter(|_| !is_frame_led_bare_value(bytes, start))
            },
            StrictScanContext {
                bare_kind,
                anchors,
                frame_start,
                role: StrictValueRole::Initial,
                wrapper,
                tail_guard_policy: if uri_query {
                    TailGuardPolicy::SchemeCorrelation
                } else {
                    TailGuardPolicy::StructuralLanding
                },
                status_tail: StatusTailMode::Consume,
            },
            memo,
        )
    };
    if is_comma_ows_empty_span(&text[start..end]) {
        return None;
    }
    if start > value_start && start < end {
        // Keep the clean boundary between an already-redacted prefix and the
        // mask for the remaining value. Consuming it would glue the two
        // together, so the next whole-chain round could no longer recognize
        // (and would destroy) a preserved correlation token.
        start += text[start..].chars().next().map_or(1, char::len_utf8);
    }
    checked_comma_ows_list_span(text, (start, end))
}

/// The content byte after an immediate empty quote whose tail is not
/// structurally clean, or `None` when the tail is clean: EOF/EOL, an outer JSON
/// quote closer, a JSON sibling, OWS before a field or delegable anchor, or a
/// content-free structural close. A bare non-field token after the empty quote
/// is credential content, not a clean tail.
pub(super) fn strict_structural_empty_quote_content_start(
    text: &str,
    closer_end: usize,
    frame: AuthValueFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: StrictFrameContext,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes
        .get(closer_end)
        .is_none_or(|b| matches!(b, b'\r' | b'\n'))
    {
        return None;
    }
    if is_frame_json_outer_quote_closer(text, closer_end, frame, &mut memo.quote_closer) {
        return None;
    }
    if matches!(bytes.get(closer_end), Some(b',' | b';'))
        && is_following_json_sibling_with(
            text,
            closer_end + 1,
            query_field,
            false,
            &mut memo.quote_closer,
            true,
        )
    {
        return None;
    }
    let after_ws = skip_python_non_eol_space(text, closer_end);
    if after_ws > closer_end
        && is_strict_field_or_delegable_anchor_at(text, after_ws, anchors, query_field, memo)
    {
        return None;
    }
    match frame_run_scan(
        text,
        closer_end,
        true,
        StrictScanContext::new(
            BareFrameKind::from_query_field(query_field),
            anchors,
            context.frame_start,
            context.role,
        ),
        memo,
        Some(context),
    ) {
        FrameRunStop::Clean(_) => None,
        FrameRunStop::Content(content) => Some(content),
    }
}

/// The exclusive end of bare strict value content starting at `start`:
/// distinguishes an outer frame closer (`(Authorization: )`,
/// `{"msg": "failed Authorization: Bearer "}`, `Authorization=&next=1`) from a
/// credential that opens with a quote or closer (`Authorization: Bearer "eyJ..."`,
/// `Authorization: Bearer 'ab12'`, `x-api-key: )sk-live-1`,
/// `Authorization: Bearer )abcdef123456`). The value walk then classifies its
/// commas by `comma_mode`. Only a non-frame-led value forwards `separators`, so
/// quote- or closer-led values stay atomic.
/// The end of a URI-query value that opens with a balanced bracket run
/// (`[REDACTED]`, `(opaque)`, `{token}`), including its matching closer so the
/// value is masked whole and a bracket-bearing replacement stays a fixed point.
pub(super) fn bracket_led_uri_query_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut stack = match bytes.get(start) {
        Some(b'[') => vec![b']'],
        Some(b'(') => vec![b')'],
        Some(b'{') => vec![b'}'],
        _ => return None,
    };
    let mut i = start + 1;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\r' | b'\n' => return None,
            b'[' => stack.push(b']'),
            b'(' => stack.push(b')'),
            b'{' => stack.push(b'}'),
            b']' | b')' | b'}' => {
                if stack.pop()? != b {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i + 1);
                }
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                while let Some(&q) = bytes.get(i) {
                    if matches!(q, b'\r' | b'\n') {
                        return None;
                    }
                    if q == b'\\' {
                        i += 2;
                        continue;
                    }
                    if q == quote {
                        break;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn strict_bare_content_end_with_mode(
    text: &str,
    start: usize,
    comma_mode: StrictCommaMode,
    separators: Option<&mut Vec<(usize, usize)>>,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
) -> usize {
    let query_field = scan.query_field();
    let bare_kind = scan.bare_kind;
    let anchors = scan.anchors;
    let frame_start = scan.frame_start;
    let role = scan.role;
    let bytes = text.as_bytes();
    let context = StrictFrameContext::for_mode(frame_start, role, comma_mode);
    let wrapper = scan.clamp_wrapper();
    let clamp_tail = |end: usize, memo: &mut AnchorScanMemo| -> usize {
        match wrapper {
            Some(wrapper) => {
                let limit = wrapper_clamp_limit(text, frame_start, memo, start, end);
                clamp_wrapper_quote_end(
                    text,
                    WrapperClamp {
                        scan_from: start,
                        limit,
                        wrapper,
                        frame_start,
                    },
                    bare_kind,
                    anchors,
                    memo,
                )
                .unwrap_or(end)
            }
            None => end,
        }
    };
    if let Some((frame, _, closer_end)) = immediate_empty_quote_pair_at(bytes, start) {
        match strict_structural_empty_quote_content_start(
            text,
            closer_end,
            frame,
            query_field,
            anchors,
            memo,
            context,
        ) {
            None => {
                // An unknown scheme owns its immediate empty pair even when a
                // following field is clean; other roles leave the empty frame.
                return if role == StrictValueRole::Initial
                    && matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList)
                {
                    closer_end
                } else {
                    start
                };
            }
            Some(content_start) => {
                let end =
                    strict_value_end_scan(text, content_start, comma_mode, None, None, scan, memo);
                return clamp_tail(end, memo);
            }
        }
    }
    if role == StrictValueRole::Initial
        && let WrapperProvenance::Reclassified(wrapper) = scan.wrapper
        && let Some((found, closer_len)) = quote_frame_at(bytes, start)
        && found == wrapper
    {
        let scan_start = start + closer_len;
        let end = strict_value_end_scan(text, scan_start, comma_mode, None, None, scan, memo);
        return clamp_tail(end, memo);
    }
    if let Some((frame, open_len)) = auth_param_quote_frame(bytes, start) {
        let content = start + open_len;
        if is_strict_known_scheme_quote_empty(
            text,
            content,
            frame,
            frame_start,
            bare_kind,
            anchors,
            memo,
        ) {
            return start;
        }
        // A closed quote owns everything through its closer: whether the
        // closer sits at a clean tail boundary or has credential content
        // glued to it, the value resumes after the closer. That masks a
        // desynchronized tail (`CustomScheme "a"secret`) instead of
        // leaking it, while an enclosing JSON or repr quote still ends the
        // scan, and a following field still survives. An unclosed quote
        // resumes at the first credential byte after any punctuation-only
        // prefix and fails closed to the record end.
        let scan_from =
            match find_auth_quote_closer(text, content, frame, query_field, &mut memo.quote_closer)
            {
                Some(closer) => {
                    let after = closer + auth_frame_closer_len(frame);
                    enclosing_json_quote_delimiter_start(text, after, &mut memo.quote_closer)
                        .unwrap_or(after)
                }
                None => strict_outer_frame_content_start(
                    text,
                    content,
                    query_field,
                    anchors,
                    memo,
                    None,
                )
                .unwrap_or(content),
            };
        return clamp_tail(
            strict_value_end_scan(text, scan_from, comma_mode, None, None, scan, memo),
            memo,
        );
    }
    match bytes.get(start) {
        None | Some(b'\r' | b'\n') => start,
        Some(b'&') => {
            if query_field {
                start
            } else {
                resume_strict_frame_tail_scan(text, start, comma_mode, scan, memo, context)
            }
        }
        Some(b')' | b']' | b'}' | b'>') if matches!(comma_mode, StrictCommaMode::UriQuery) => {
            let Some(content) =
                strict_frame_run_glued_content_start(text, start, query_field, anchors, memo)
            else {
                return start;
            };
            let end = strict_value_end_scan(text, content, comma_mode, None, None, scan, memo);
            clamp_tail(end, memo)
        }
        Some(b')' | b']' | b'}' | b'>') => {
            resume_strict_frame_tail_scan(text, start, comma_mode, scan, memo, context)
        }
        Some(b';')
            if role == StrictValueRole::Initial
                && matches!(comma_mode, StrictCommaMode::UriQuery) =>
        {
            let end = strict_value_end_scan(text, start, comma_mode, None, None, scan, memo);
            clamp_tail(end, memo)
        }
        Some(b';') if role == StrictValueRole::Initial => {
            let immediate_query_field = !query_field
                && bytes.get(start + 1) == Some(&b'&')
                && is_strict_field_or_delegable_anchor_at(
                    text,
                    start + 2,
                    anchors,
                    query_field,
                    memo,
                );
            if immediate_query_field {
                let end = strict_value_end_scan(
                    text,
                    start,
                    comma_mode,
                    Some(frame_start),
                    separators,
                    scan,
                    memo,
                );
                clamp_tail(end, memo)
            } else {
                resume_strict_frame_tail_scan(text, start, comma_mode, scan, memo, context)
            }
        }
        Some(b'[' | b'(' | b'{') if matches!(comma_mode, StrictCommaMode::UriQuery) => {
            if let Some(end) = bracket_led_uri_query_end(text, start) {
                return clamp_tail(end, memo);
            }
            let end = strict_value_end_scan(
                text,
                start,
                comma_mode,
                (role == StrictValueRole::Initial).then_some(frame_start),
                separators,
                scan,
                memo,
            );
            clamp_tail(end, memo)
        }
        Some(_) => {
            let end = strict_value_end_scan(
                text,
                start,
                comma_mode,
                (role == StrictValueRole::Initial).then_some(frame_start),
                separators,
                scan,
                memo,
            );
            clamp_tail(end, memo)
        }
    }
}

/// Resume the general strict value walk after a leading frame-punctuation run,
/// returning the start unchanged when the run ends at a clean boundary.
pub(super) fn resume_strict_frame_tail_scan(
    text: &str,
    start: usize,
    comma_mode: StrictCommaMode,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
    context: StrictFrameContext,
) -> usize {
    let query_field = scan.query_field();
    let anchors = scan.anchors;
    let end = match strict_frame_tail_scan_start(
        text,
        start,
        query_field,
        anchors,
        memo,
        Some(context),
    ) {
        StrictFrameTailScan::CleanFromStart(_) => start,
        StrictFrameTailScan::Content(scan_from)
        | StrictFrameTailScan::CleanAfterQuote {
            resume: scan_from, ..
        } => strict_value_end_scan(text, scan_from, comma_mode, None, None, scan, memo),
    };
    if let Some(wrapper) = scan.clamp_wrapper() {
        let limit = wrapper_clamp_limit(text, scan.frame_start, memo, start, end);
        return clamp_wrapper_quote_end(
            text,
            WrapperClamp {
                scan_from: start,
                limit,
                wrapper,
                frame_start: scan.frame_start,
            },
            scan.bare_kind,
            anchors,
            memo,
        )
        .unwrap_or(end);
    }
    end
}

/// Resume a fail-closed value scan at `content`, advancing past a closed quote
/// frame's closer so the closing quote is masked with its credential while an
/// unclosed frame resumes after its opening marker.
pub(super) fn advance_frame_content_start(
    text: &str,
    content: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let Some((frame, open_len)) = auth_param_quote_frame(bytes, content) else {
        return content;
    };
    match find_auth_quote_closer(
        text,
        content + open_len,
        frame,
        query_field,
        &mut memo.quote_closer,
    ) {
        Some(closer) => closer + auth_frame_closer_len(frame),
        None => content + open_len,
    }
}

/// Where a query-field value tail scan resumes after a quote that stopped it.
/// A closed frame with non-whitespace content is skipped so a delimiter or
/// boundary inside that credential content cannot split the fail-closed span.
/// An empty or all-whitespace frame uses a cache-preserving whole-frame resume
/// so its closer cannot become a fresh boundary. An unclosed query-field frame
/// fails closed to the line end.
pub(super) enum QueryQuoteResume {
    Resume(usize),
    BlankFrame(usize),
    FailClosed(usize),
}

pub(super) fn query_quote_resume(
    text: &str,
    quote_pos: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> QueryQuoteResume {
    if !query_field {
        return QueryQuoteResume::Resume(quote_pos + 1);
    }
    let bytes = text.as_bytes();
    let Some((frame, open_len)) = auth_param_quote_frame(bytes, quote_pos) else {
        return QueryQuoteResume::Resume(quote_pos + 1);
    };
    if let Some(closer) = find_auth_quote_closer(
        text,
        quote_pos + open_len,
        frame,
        true,
        &mut memo.quote_closer,
    ) {
        let after = closer + auth_frame_closer_len(frame);
        let content = &text[quote_pos + open_len..closer];
        if content.chars().all(is_python_space) {
            return QueryQuoteResume::BlankFrame(after);
        }
        return QueryQuoteResume::Resume(after);
    }
    let line_end = memchr2_iter(b'\r', b'\n', &bytes[quote_pos + 1..])
        .next()
        .map_or(bytes.len(), |offset| quote_pos + 1 + offset);
    QueryQuoteResume::FailClosed(line_end)
}

pub(super) enum StrictFrameTailScan {
    Content(usize),
    CleanFromStart(usize),
    CleanAfterQuote { resume: usize, end: usize },
}

/// Resume after a malformed outer-frame run, crossing any quote frames and
/// structural tails that follow them before the general value walk continues.
/// Clean tails carry their endpoint so a caller consumes the scanned suffix
/// once instead of rewalking it from the next separator.
pub(super) fn strict_frame_tail_scan_start(
    text: &str,
    start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> StrictFrameTailScan {
    let mut state = FrameRunScanState::default();
    let scan_ctx = StrictScanContext::new(
        BareFrameKind::from_query_field(query_field),
        anchors,
        context.map_or(start, |ctx| ctx.frame_start),
        context.map_or(StrictValueRole::AfterResolvedPrefix, |ctx| ctx.role),
    );
    let mut scan =
        match frame_run_scan_with_state(text, start, true, scan_ctx, memo, context, &mut state) {
            FrameRunStop::Clean(end) => return StrictFrameTailScan::CleanFromStart(end),
            FrameRunStop::Content(scan) => scan,
        };
    loop {
        let after_quote = advance_frame_content_start(text, scan, query_field, memo);
        if after_quote == scan {
            return StrictFrameTailScan::Content(scan);
        }
        match frame_run_scan_with_state(
            text,
            after_quote,
            true,
            scan_ctx,
            memo,
            context,
            &mut state,
        ) {
            FrameRunStop::Clean(end) => {
                return StrictFrameTailScan::CleanAfterQuote {
                    resume: after_quote,
                    end,
                };
            }
            FrameRunStop::Content(next) => scan = next,
        }
    }
}

impl StrictFrameTailScan {
    fn continuation(self) -> Option<usize> {
        match self {
            StrictFrameTailScan::Content(scan)
            | StrictFrameTailScan::CleanAfterQuote { resume: scan, .. } => Some(scan),
            StrictFrameTailScan::CleanFromStart(_) => None,
        }
    }

    /// Apply one frame-tail result in the general value walk. `CleanFromStart`
    /// records the clean endpoint and returns `None` so the caller's normal
    /// fallback advances one step; subsequent separators inside the clean
    /// range skip rescanning. `Content` and `CleanAfterQuote` return the next
    /// cursor for the outer loop, with the latter preserving the historical
    /// post-quote resume point so structural boundaries keep their geometry.
    fn consume(self, i: usize, clean_tail_until: &mut usize) -> Option<usize> {
        match self {
            StrictFrameTailScan::Content(scan) => Some(scan),
            StrictFrameTailScan::CleanAfterQuote { resume, end } => {
                *clean_tail_until = (*clean_tail_until).max(end);
                Some(resume)
            }
            StrictFrameTailScan::CleanFromStart(end) => {
                *clean_tail_until = (*clean_tail_until).max(end).max(i + 1);
                None
            }
        }
    }
}

/// The exclusive end of a bare strict header value from `start`: the earliest
/// of (1) a real or literal `\r`/`\n` separator outside an open quoted list
/// element or end of text, (2) `&`,
/// (3) an unquoted structural closer (`)`, `]`, `}`, `>`, `"`, `'`), (4) a
/// following `name =` field, (5) a recognized header/key anchor or PEM
/// `-----BEGIN ` block header after any non-word/non-`-` separator or
/// whitespace, or (6) a trailing `,`/`;` at a record boundary.
///
/// The set is what an unknown or absent scheme can promise: a flattened
/// `key=value` dump's next field survives, a JSON/Python-repr frame around the
/// value survives, a quoted auth-param never has its closing quote swallowed,
/// and a following header or PEM anchor survives across any realistic
/// separator so its owning pass can redact it. Everything else is value
/// content, so the mask fails closed to the end of the record. One forward
/// walk over the value, so the scan is O(N) and a rejected candidate never
/// re-reads another's bytes.
///
/// `comma_mode` changes comma handling and, for `UnknownSchemeOwsList`, the
/// treatment of structural terminators: `RecordTail` ends the value at record
/// punctuation, while the list modes follow an RFC 9110 list separator into the
/// next element. The unknown-scheme mode hands a following `#auth-param`
/// element to the parameter-list parser and continues across a quote, `&`, or
/// closer with glued credential content, but still stops at a clean outer
/// boundary. When `separators` is supplied (the allowlist cold path), every
/// crossed list separator `(comma_pos, next_elem_start)` is recorded in order.
/// Each comma is classified once and the cursor only moves forward.
/// Whether a quote or escaped-quote opener at `i` begins a list element rather
/// than sitting mid-token inside a bare value.
pub(super) fn is_quoted_element_start(bytes: &[u8], i: usize, start: usize) -> bool {
    i == start
        || matches!(bytes[i - 1], b' ' | b'\t' | b',' | b'=')
        || (i >= start + 2
            && bytes.get(i - 2) == Some(&b'\\')
            && matches!(bytes.get(i - 1), Some(b't' | b'n' | b'r')))
}

/// A quoted list element opener at arbitrary serializer escape depth. The
/// legacy frame enum covers depths zero through two; deeper JSON-in-JSON
/// strings use the wrapper parser's explicit arity instead.
pub(super) fn serialized_list_quote_frame(bytes: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let mut quote_pos = at;
    while bytes.get(quote_pos) == Some(&b'\\') {
        quote_pos += 1;
    }
    let arity = quote_pos - at;
    if arity < 3 || !matches!(bytes.get(quote_pos), Some(b'"' | b'\'')) {
        return None;
    }
    Some((bytes[quote_pos], arity, quote_pos + 1))
}

pub(super) enum QuotedElementScan {
    Closed(usize),
    Stopped(usize),
}

/// Scan one atomic quoted list element from `start` (just past its opener) to
/// its canonical closer. Stops without rewinding on a real line break, the
/// enclosing wrapper's own closer, or an outer JSON quote closer.
pub(super) fn scan_quoted_element_closer(
    text: &str,
    start: usize,
    frame: AuthValueFrame,
    wrapper: Option<QuoteFrame>,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> QuotedElementScan {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let Some(quote) = auth_frame_quote(frame) else {
        return QuotedElementScan::Stopped(limit);
    };
    let mut i = start;
    let mut deferred_safe = None;
    while i < limit {
        let b = bytes[i];
        if let Some(outer) = wrapper {
            let outer_quote = match outer {
                QuoteFrame::Plain(quote) | QuoteFrame::Escaped(quote) => quote,
            };
            if (b == b'\\' || b == outer_quote)
                && matches_wrapper_closer_at(text, i, outer, query_field, &mut memo.quote_closer)
            {
                return QuotedElementScan::Stopped(i);
            }
        }
        if matches!(b, b'\r' | b'\n') {
            return QuotedElementScan::Stopped(i);
        }
        if wrapper.is_none()
            && matches!(b, b'"' | b'\'' | b'\\')
            && is_frame_json_outer_quote_closer(text, i, frame, &mut memo.quote_closer)
        {
            return QuotedElementScan::Stopped(i);
        }
        match frame {
            AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => {
                if b == quote {
                    return QuotedElementScan::Closed(i + 1);
                }
                if b == b'\\' {
                    let run_start = i;
                    let mut run_end = i;
                    while run_end < limit && bytes[run_end] == b'\\' {
                        run_end += 1;
                    }
                    let slashes = run_end - run_start;
                    if run_end < limit && bytes[run_end] == quote {
                        let quote_pos = run_end;
                        if slashes % 2 == 1 {
                            i = quote_pos + 1;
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
                                return QuotedElementScan::Closed(quote_pos + 1);
                            }
                            PlainQuoteDecision::DeferSafe => {
                                deferred_safe = Some(quote_pos);
                                i = quote_pos + 1;
                                continue;
                            }
                            PlainQuoteDecision::Content => {
                                i = quote_pos + 1;
                                continue;
                            }
                        }
                    }
                    i = run_end;
                    continue;
                }
                i += 1;
            }
            AuthValueFrame::EscapedQuoted(_) => {
                if b == quote {
                    if wrapper.is_none() {
                        i += 1;
                        continue;
                    }
                    return QuotedElementScan::Stopped(i);
                }
                if b != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                let mut run_end = i;
                while run_end < limit && bytes[run_end] == b'\\' {
                    run_end += 1;
                }
                let slashes = run_end - run_start;
                if run_end >= limit || bytes[run_end] != quote {
                    i = run_end;
                    continue;
                }
                let quote_pos = run_end;
                match slashes % 4 {
                    1 => {
                        if slashes == 1
                            || classify_escaped_even_quote_suffix(
                                text,
                                quote_pos,
                                quote,
                                query_field,
                                &mut memo.quote_closer,
                            ) != PlainQuoteDecision::Content
                        {
                            return QuotedElementScan::Closed(quote_pos + 1);
                        }
                        i = quote_pos + 1;
                    }
                    3 => {
                        i = quote_pos + 1;
                    }
                    _ => {
                        if classify_even_quote_suffix(
                            text,
                            quote_pos,
                            quote,
                            query_field,
                            &mut memo.quote_closer,
                        ) == PlainQuoteDecision::Close
                        {
                            return QuotedElementScan::Stopped(quote_pos);
                        }
                        i = quote_pos + 1;
                    }
                }
            }
            AuthValueFrame::DoubleEscapedQuoted(_) => {
                if b == quote {
                    if wrapper.is_none() {
                        i += 1;
                        continue;
                    }
                    return QuotedElementScan::Stopped(i);
                }
                if b != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                let mut run_end = i;
                while run_end < limit && bytes[run_end] == b'\\' {
                    run_end += 1;
                }
                let slashes = run_end - run_start;
                if run_end >= limit || bytes[run_end] != quote {
                    i = run_end;
                    continue;
                }
                let quote_pos = run_end;
                match slashes % 8 {
                    2 => return QuotedElementScan::Closed(quote_pos + 1),
                    6 => {
                        i = quote_pos + 1;
                    }
                    _ => {
                        if slashes.is_multiple_of(2)
                            && classify_even_quote_suffix(
                                text,
                                quote_pos,
                                quote,
                                query_field,
                                &mut memo.quote_closer,
                            ) == PlainQuoteDecision::Close
                        {
                            return QuotedElementScan::Stopped(quote_pos);
                        }
                        i = quote_pos + 1;
                    }
                }
            }
            AuthValueFrame::Bare { .. } => return QuotedElementScan::Stopped(i),
        }
    }
    match deferred_safe {
        Some(pos) => QuotedElementScan::Closed(pos + 1),
        None => QuotedElementScan::Stopped(limit),
    }
}

/// Whether the quoted element content at `content_start..close_pos` is
/// already redacted (`***` or one correlation token).
pub(super) fn is_preserved_quoted_element(
    text: &str,
    content_start: usize,
    close_pos: usize,
) -> bool {
    content_start < close_pos && {
        let content = &text[content_start..close_pos];
        content == "***" || secret_impl::is_secret_correlation_token(content)
    }
}

/// Whether a preserved list element's tail at `after` ends cleanly at a record,
/// wrapper, structural, or field boundary instead of gluing more credentials.
pub(super) fn is_clean_preserved_list_tail(
    text: &str,
    after: usize,
    bare_kind: BareFrameKind,
    wrapper: Option<QuoteFrame>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let clean_boundary = matches!(bytes.get(after), None | Some(b'\r' | b'\n'))
        || wrapper.is_some_and(|wrapper| {
            matches_wrapper_closer_at(text, after, wrapper, query_field, &mut memo.quote_closer)
        })
        || is_strict_outer_quote_closer_with_kind(text, after, bare_kind, memo, anchors)
        || is_anchor_at(text, after, anchors, query_field, memo)
        || is_strict_field_or_delegable_anchor_at(text, after, anchors, query_field, memo);
    if !clean_boundary {
        return false;
    }
    let tail_position = match text[after..].chars().next() {
        Some(c) if is_python_space(c) => Some(skip_python_non_eol_space(text, after)),
        Some('&' | ',' | ';') => Some(skip_python_non_eol_space(text, after + 1)),
        _ => None,
    };
    !tail_position.is_some_and(|pos| {
        preserved_tail_verdict(
            text,
            pos,
            bare_kind,
            anchors,
            TailSuffixMode::CredentialAware,
            memo,
        )
        .rejected
    })
}

pub(super) enum PreservedListTail {
    AllPreserved(usize),
    Unredacted(usize),
}

/// Walk a chain of already-redacted list elements starting at `elem_pos`,
/// returning the first unredacted element start or the end of the final
/// preserved element when the whole chain is redacted.
pub(super) fn scan_preserved_list_tail(
    text: &str,
    mut elem_pos: usize,
    bare_kind: BareFrameKind,
    wrapper: Option<QuoteFrame>,
    frame_start: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> PreservedListTail {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let scan = StrictScanContext {
        bare_kind,
        anchors,
        frame_start,
        role: StrictValueRole::Initial,
        wrapper: WrapperProvenance::from_parts(None, wrapper),
        tail_guard_policy: TailGuardPolicy::SchemeCorrelation,
        status_tail: StatusTailMode::Consume,
    };
    let mut last_end = elem_pos;
    loop {
        if bytes.get(elem_pos) == Some(&b',') {
            match comma_ows_list_continuation(
                text,
                elem_pos,
                StrictCommaMode::CommaOwsList,
                false,
                None,
                scan,
                memo,
            ) {
                Some(next) => {
                    elem_pos = next;
                    continue;
                }
                None => return PreservedListTail::AllPreserved(last_end),
            }
        }
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, elem_pos) {
            let content_start = elem_pos + open_len;
            if let AuthQuoteCloser::Closed(close_pos) = scan_auth_quote_closer(
                text,
                content_start,
                frame,
                query_field,
                &mut memo.quote_closer,
            ) && is_preserved_quoted_element(text, content_start, close_pos)
            {
                let closer_end = close_pos + auth_frame_closer_len(frame);
                let after = skip_hspace(bytes, closer_end);
                if bytes.get(after) == Some(&b',') {
                    match comma_ows_list_continuation(
                        text,
                        after,
                        StrictCommaMode::CommaOwsList,
                        false,
                        None,
                        scan,
                        memo,
                    ) {
                        Some(next) => {
                            last_end = closer_end;
                            elem_pos = next;
                            continue;
                        }
                        None => return PreservedListTail::AllPreserved(closer_end),
                    }
                }
                if is_clean_preserved_list_tail(text, after, bare_kind, wrapper, anchors, memo) {
                    return PreservedListTail::AllPreserved(closer_end);
                }
                return PreservedListTail::Unredacted(elem_pos);
            }
            return PreservedListTail::Unredacted(elem_pos);
        }
        if let Some(preserved_end) =
            strict_preserved_prefix_end(text, elem_pos, anchors, query_field, memo)
        {
            let after = skip_hspace(bytes, preserved_end);
            if bytes.get(after) == Some(&b',') {
                match comma_ows_list_continuation(
                    text,
                    after,
                    StrictCommaMode::CommaOwsList,
                    false,
                    None,
                    scan,
                    memo,
                ) {
                    Some(next) => {
                        last_end = preserved_end;
                        elem_pos = next;
                        continue;
                    }
                    None => return PreservedListTail::AllPreserved(preserved_end),
                }
            }
            if is_clean_preserved_list_tail(text, after, bare_kind, wrapper, anchors, memo) {
                return PreservedListTail::AllPreserved(preserved_end);
            }
            return PreservedListTail::Unredacted(elem_pos);
        }
        return PreservedListTail::Unredacted(elem_pos);
    }
}

/// The first unredacted element after a preserved chain, or `None` when every
/// element in the chain is already redacted.
pub(super) fn strict_preserved_list_tail_start(
    text: &str,
    elem_pos: usize,
    bare_kind: BareFrameKind,
    wrapper: Option<QuoteFrame>,
    frame_start: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    match scan_preserved_list_tail(
        text,
        elem_pos,
        bare_kind,
        wrapper,
        frame_start,
        anchors,
        memo,
    ) {
        PreservedListTail::Unredacted(start) => Some(start),
        PreservedListTail::AllPreserved(_) => None,
    }
}

/// One reusable strict value-tail walk carrying its monotonic clean-tail
/// watermark across repeated resumes of the same value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StrictOpenQuote {
    /// Quote opened inside an unquoted element: list separators and external
    /// boundaries stay live while the matching closer is consumed as content.
    Inline(u8),
}

pub(super) struct StrictValueTailScan<'a> {
    pub(super) text: &'a str,
    pub(super) comma_mode: StrictCommaMode,
    pub(super) initial_frame_start: Option<usize>,
    pub(super) scan: StrictScanContext,
    pub(super) clean_tail_until: usize,
    pub(super) memo_kind: TailMemoKind,
    /// Suppress cache storage for one short post-blank-frame resume.
    pub(super) skip_tail_store: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TailMemoKind {
    RecordTail,
    ListValue,
}

/// The first byte of an enclosing JSON quote delimiter at `at`, including
/// any backslashes that must remain outside the mask.
pub(super) fn enclosing_json_quote_delimiter_start(
    text: &str,
    at: usize,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    if !is_json_outer_quote_closer(text, at, memo) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut start = at;
    while start > 0 && bytes[start - 1] == b'\\' {
        start -= 1;
    }
    Some(start)
}

/// Whether `at` begins the escape delimiter of an enclosing JSON string
/// immediately after a quoted list element. The whole delimiter must stay
/// outside the mask so the output remains serialized.
pub(super) fn is_enclosing_json_quote_after_quoted_element(
    text: &str,
    at: usize,
    start: usize,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    if !matches!(bytes.get(at + 1), Some(b'"' | b'\'')) {
        return false;
    }
    let before = skip_hspace_back(bytes, at, start);
    before > start
        && matches!(bytes[before - 1], b'"' | b'\'')
        && is_json_outer_quote_closer(text, at + 1, memo)
}

/// Whether loop-top `i` of a strict value tail walk is certified independent
/// of the scan's `start` argument: neutral quote state, a
/// non-whitespace/non-backslash byte whose ASCII predecessor cannot be part of
/// a word, header-scheme (including its non-ASCII case-fold spellings), or
/// backslash scan that reaches back to a different `start`. Query-field walks
/// additionally match the per-point `saw_query_amp_delim` prefix state, and the
/// splice point records the clean-tail watermark, the only remaining
/// `start`-dependent state in the loop.
pub(super) fn certified_tail_splice_position(
    bytes: &[u8],
    i: usize,
    start: usize,
    open_quote_none: bool,
    uri_query: bool,
) -> bool {
    if uri_query || !open_quote_none || i <= start {
        return false;
    }
    let Some(&byte) = bytes.get(i) else {
        return false;
    };
    if matches!(byte, b' ' | b'\t' | b'\\') {
        return false;
    }
    let prev = bytes[i - 1];
    prev.is_ascii() && !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.' | b'-' | b'\\'))
}

pub(super) fn is_query_amp_prefix_delim(c: char) -> bool {
    is_python_space(c)
        || matches!(
            c,
            ',' | ';' | ':' | '"' | '\'' | '\\' | ')' | ']' | '}' | '>'
        )
}

impl StrictValueTailScan<'_> {
    /// Consume a blank quote frame without letting its short tail scan evict
    /// the enclosing value's reusable suffix slot.
    pub(super) fn run_after_blank_quote(
        &mut self,
        after: usize,
        memo: &mut AnchorScanMemo,
    ) -> usize {
        self.skip_tail_store = true;
        self.run(after, None, memo)
    }

    pub(super) fn run(
        &mut self,
        start: usize,
        mut separators: Option<&mut Vec<(usize, usize)>>,
        memo: &mut AnchorScanMemo,
    ) -> usize {
        let skip_tail_store = std::mem::take(&mut self.skip_tail_store);
        let text = self.text;
        let comma_mode = self.comma_mode;
        let initial_frame_start = self.initial_frame_start;
        let scan = self.scan;
        let query_field = scan.query_field();
        let uri_query = matches!(comma_mode, StrictCommaMode::UriQuery);
        let anchors = scan.anchors;
        let preserve_legacy_empty_headers =
            matches!(comma_mode, StrictCommaMode::LegacyCommaOwsList);
        let bytes = text.as_bytes();
        let mut clean_tail_until = self.clean_tail_until;
        // While probing one partial owner's own value span, a canonical anchor at
        // the value start is a stopping boundary rather than declined reserved
        // content: the iterative multi-anchor chain owns its verdict, and the
        // probe must not fail closed across the remaining headers.
        let start_reserved = !memo.anchor_probe_stop && is_reserved_anchor_shape_at(text, start);
        if !memo.anchor_probe_stop && is_anchor_at(text, start, anchors, query_field, memo) {
            return start;
        }
        // A reserved anchor at the value start that its owner declines is
        // credential content for the outer lane: fail closed across its own
        // `name=value` tail instead of stopping at a generic logfmt field.
        let mut fail_closed_anchor_start = start_reserved;
        // A guarded `&` sibling earlier in the scan keeps a trailing
        // non-field `&` inside the already fail-closed span.
        let mut guarded_amp_tail = false;
        if bytes[start..].starts_with(b"***")
            && is_anchor_at(text, start + 3, anchors, query_field, memo)
        {
            return start + 3;
        }
        let limit = bytes.len();
        let memo_kind = match self.memo_kind {
            TailMemoKind::RecordTail
                if matches!(comma_mode, StrictCommaMode::RecordTail)
                    && initial_frame_start.is_none()
                    && separators.is_none() =>
            {
                Some(StrictTailSlotKind::RecordTail)
            }
            TailMemoKind::ListValue
                if matches!(
                    comma_mode,
                    StrictCommaMode::CommaOwsList | StrictCommaMode::UnknownSchemeOwsList
                ) && !uri_query
                    && clean_tail_until == 0
                    && separators.is_none() =>
            {
                Some(StrictTailSlotKind::ListValue)
            }
            TailMemoKind::RecordTail | TailMemoKind::ListValue => None,
        };
        let track_rejections = memo_kind.is_some();
        let mut memo_active = track_rejections;
        let entry_context_key = bare_cookie_context_key(memo);
        // Replay `landing_quote_rejected` for skipped iterations and require an
        // exact `frame_start` match only when the recorded walk read it.
        let entry_rejected = memo.landing_quote_rejected;
        let mut saw_rejected = false;
        let mut last_rejected_pos: Option<usize> = None;
        let mut prev_iter_pos = start;
        let mut used_frame_start = false;
        let mut splice_points = InlineTailSplicePoints::default();
        if track_rejections {
            memo.landing_quote_rejected = false;
        }
        let mut i = start;
        let mut open_quote: Option<StrictOpenQuote> = None;
        let track_query_amp_prefix = query_field
            && !matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList)
            && matches!(
                scan.tail_guard_policy,
                TailGuardPolicy::SchemeCorrelation | TailGuardPolicy::InactiveReservedAnchor
            );
        let mut saw_query_amp_delim = false;
        let mut checked_until = i;
        let mut status_tail_blocked_until = 0usize;
        while i < limit {
            if track_query_amp_prefix {
                if i < checked_until {
                    checked_until = start;
                    saw_query_amp_delim = false;
                }
                if checked_until < i {
                    saw_query_amp_delim |= text[checked_until..i]
                        .chars()
                        .any(is_query_amp_prefix_delim);
                    checked_until = i;
                }
            }
            if track_rejections {
                if memo.landing_quote_rejected {
                    saw_rejected = true;
                    last_rejected_pos = Some(prev_iter_pos);
                    memo.landing_quote_rejected = false;
                }
                prev_iter_pos = i;
            }
            if memo_active {
                let context_key = bare_cookie_context_key(memo);
                if context_key != entry_context_key {
                    memo_active = false;
                    splice_points.clear();
                } else if certified_tail_splice_position(
                    bytes,
                    i,
                    start,
                    open_quote.is_none(),
                    uri_query,
                ) {
                    let key = StrictValueTailKey {
                        comma_mode,
                        bare_kind: scan.bare_kind,
                        anchors,
                        wrapper: scan.clamp_wrapper(),
                        policy: scan.tail_guard_policy,
                        status_tail: scan.status_tail,
                        context_key,
                    };
                    let splice_probe = TailSplicePoint {
                        pos: i,
                        fail_closed: fail_closed_anchor_start,
                        saw_query_amp_delim,
                        clean_tail_until,
                    };
                    if let Some((slot_end, slot_clean, slot_rejected)) = memo.strict_tail_hit(
                        memo_kind.expect("active tail memo kind"),
                        memo.anchor_probe_stop,
                        &key,
                        scan.frame_start,
                        splice_probe,
                    ) {
                        clean_tail_until = clean_tail_until.max(slot_clean);
                        self.clean_tail_until = clean_tail_until;
                        memo.landing_quote_rejected = entry_rejected
                            || saw_rejected
                            || slot_rejected.is_some_and(|pos| pos >= i);
                        return slot_end;
                    }
                    splice_points.push(splice_probe);
                }
            }
            if bytes[i] == b'\\'
                && is_enclosing_json_quote_after_quoted_element(
                    text,
                    i,
                    start,
                    &mut memo.quote_closer,
                )
            {
                break;
            }
            if let Some(open) = open_quote {
                match (open, bytes[i]) {
                    (_, b'\r' | b'\n') => break,
                    (_, b'\\') => match bytes.get(i + 1) {
                        Some(&next) if next != b'\r' && next != b'\n' => {
                            i += 1 + text[i + 1..].chars().next().map_or(1, char::len_utf8);
                            continue;
                        }
                        _ => break,
                    },
                    (StrictOpenQuote::Inline(_), _) => {}
                }
            }
            if preserve_legacy_empty_headers && legacy_empty_known_scheme_header_at(text, i, memo) {
                break;
            }
            if let Some(wrapper) = scan.clamp_wrapper()
                && matches_wrapper_closer_at(text, i, wrapper, query_field, &mut memo.quote_closer)
            {
                break;
            }
            if matches!(
                comma_mode,
                StrictCommaMode::CommaOwsList | StrictCommaMode::UnknownSchemeOwsList
            ) && open_quote.is_none()
                && is_quoted_element_start(bytes, i, start)
            {
                if let Some((quote, arity, _)) = serialized_list_quote_frame(bytes, i) {
                    used_frame_start = true;
                    if let Some(encoded_end) =
                        cookie_encoded_frame_content_end(text, i, scan.frame_start, memo)
                    {
                        let mut element_end = None;
                        for stride in [arity + 1, arity + 2] {
                            if let Some(end) =
                                wrapper_json_string_end_with_stride(bytes, i, quote, arity, stride)
                            {
                                element_end = Some(end);
                                break;
                            }
                        }
                        if let Some(end) = element_end {
                            i = end;
                            if let Some(delimiter_start) = enclosing_json_quote_delimiter_start(
                                text,
                                i,
                                &mut memo.quote_closer,
                            ) {
                                i = delimiter_start;
                                break;
                            }
                            if is_anchor_at(text, i, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, i) {
                                fail_closed_anchor_start = true;
                            }
                            continue;
                        }
                        i = encoded_end;
                        break;
                    }
                }
                if let Some((inner_frame, open_len)) = auth_param_quote_frame(bytes, i) {
                    if is_comma_list_outer_quote_closer(
                        text,
                        i + open_len,
                        inner_frame,
                        skip_hspace_back(bytes, i, 0)
                            .checked_sub(1)
                            .is_some_and(|comma| bytes[comma] == b','),
                        scan,
                        memo,
                    ) {
                        break;
                    }
                    match scan_quoted_element_closer(
                        text,
                        i + open_len,
                        inner_frame,
                        scan.clamp_wrapper(),
                        query_field,
                        memo,
                    ) {
                        QuotedElementScan::Closed(closer_end) => {
                            i = closer_end;
                            if let Some(delimiter_start) = enclosing_json_quote_delimiter_start(
                                text,
                                i,
                                &mut memo.quote_closer,
                            ) {
                                i = delimiter_start;
                                break;
                            }
                            if is_anchor_at(text, i, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, i) {
                                fail_closed_anchor_start = true;
                            }
                            if let Some(separator) = known_scheme_separator(text, i) {
                                used_frame_start = true;
                                let cred_start = separator.credential_start;
                                let known_end = strict_known_scheme_bare_fail_closed_end(
                                    text,
                                    cred_start,
                                    scan.bare_kind,
                                    scan.frame_start,
                                    scan.clamp_wrapper(),
                                    anchors,
                                    memo,
                                );
                                if known_end > i {
                                    i = known_end;
                                }
                            }
                            continue;
                        }
                        QuotedElementScan::Stopped(stop_pos) => {
                            i = stop_pos;
                            if let Some(delimiter_start) = enclosing_json_quote_delimiter_start(
                                text,
                                i,
                                &mut memo.quote_closer,
                            ) {
                                i = delimiter_start;
                            }
                            break;
                        }
                    }
                }
            }
            if fail_closed_anchor_start && matches!(bytes[i], b')' | b']' | b'}' | b'>') {
                match handoff_tail_transition(text, i, query_field, memo) {
                    TailDecision::Accept => break,
                    TailDecision::Reject => {
                        i += 1;
                        continue;
                    }
                    TailDecision::Continue(next) => {
                        i = next;
                        continue;
                    }
                }
            }
            match bytes[i] {
                b'\r' | b'\n' => break,
                b'&' => {
                    let clean_record_end =
                        clean_auth_record_tail_end(text, i, query_field, anchors, memo);
                    let separator_policy = separator_tail_guard_policy(scan.tail_guard_policy);
                    // A structural landing's query `&` guard applies the
                    // scheme/correlation policy, matching `classify_landing_tail`.
                    let query_guard_policy = if query_field
                        && matches!(scan.tail_guard_policy, TailGuardPolicy::StructuralLanding)
                    {
                        TailGuardPolicy::SchemeCorrelation
                    } else {
                        separator_policy
                    };
                    let guard_rejected = (query_field
                        && !matches!(scan.tail_guard_policy, TailGuardPolicy::None)
                        && tail_guard_rejects(
                            text,
                            skip_python_non_eol_space(text, i + 1),
                            scan.bare_kind,
                            anchors,
                            query_guard_policy,
                            memo,
                        ))
                        || clean_record_end.is_some_and(|end| {
                            tail_guard_rejects(
                                text,
                                end,
                                scan.bare_kind,
                                anchors,
                                query_guard_policy,
                                memo,
                            )
                        });
                    let clean_record_tail = clean_record_end.is_some() && !guard_rejected;
                    let tail_field = is_strict_field_or_delegable_anchor_at(
                        text,
                        i + 1,
                        anchors,
                        query_field,
                        memo,
                    );
                    let query_amp_boundary =
                        if matches!(scan.tail_guard_policy, TailGuardPolicy::UnclosedQuoted) {
                            false
                        } else if !query_field {
                            clean_record_tail || tail_field
                        } else if matches!(scan.tail_guard_policy, TailGuardPolicy::None) {
                            true
                        } else if matches!(
                            scan.tail_guard_policy,
                            TailGuardPolicy::StructuralLanding
                        ) {
                            !guard_rejected
                                && open_quote.is_none()
                                && (tail_field
                                    || (!fail_closed_anchor_start
                                        || (start_reserved && !guarded_amp_tail)))
                        } else if matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList) {
                            !guard_rejected
                                && open_quote.is_none()
                                && (tail_field || !fail_closed_anchor_start)
                        } else {
                            !guard_rejected
                                && open_quote.is_none()
                                && (tail_field || !saw_query_amp_delim)
                        };
                    if query_amp_boundary {
                        break;
                    }
                    if guard_rejected || is_reserved_anchor_shape_at(text, i + 1) {
                        fail_closed_anchor_start = true;
                        guarded_amp_tail = true;
                    }
                    if i >= clean_tail_until {
                        if let Some(next) =
                            strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                                .consume(i, &mut clean_tail_until)
                        {
                            i = next;
                            continue;
                        }
                        if matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList)
                            && let Some(content) = strict_frame_run_glued_content_start(
                                text,
                                i,
                                query_field,
                                anchors,
                                memo,
                            )
                        {
                            i = content;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                b')' | b']' | b'}' | b'>' => {
                    if let Some(content) =
                        strict_frame_run_glued_content_start(text, i, query_field, anchors, memo)
                    {
                        i = content;
                        continue;
                    }
                    if matches!(scan.tail_guard_policy, TailGuardPolicy::UnclosedQuoted) {
                        while matches!(bytes.get(i), Some(b')' | b']' | b'}' | b'>')) {
                            i += 1;
                        }
                        fail_closed_anchor_start = true;
                        continue;
                    }
                    if matches!(
                        classify_landing_tail(
                            text,
                            i,
                            scan.bare_kind,
                            anchors,
                            scan.tail_guard_policy,
                            tail_suffix_mode(scan.tail_guard_policy),
                            memo,
                        ),
                        LandingVerdict::Reject
                    ) {
                        while matches!(bytes.get(i), Some(b')' | b']' | b'}' | b'>')) {
                            i += 1;
                        }
                        fail_closed_anchor_start = true;
                        continue;
                    }
                    break;
                }
                quote @ (b'"' | b'\'') => {
                    match comma_mode {
                        StrictCommaMode::CommaOwsList | StrictCommaMode::LegacyCommaOwsList => {
                            if open_quote == Some(StrictOpenQuote::Inline(quote)) {
                                open_quote = None;
                                i += 1;
                                if is_anchor_at(text, i, anchors, query_field, memo) {
                                    break;
                                }
                                if is_reserved_anchor_shape_at(text, i) {
                                    fail_closed_anchor_start = true;
                                }
                                if let Some(separator) = known_scheme_separator(text, i) {
                                    used_frame_start = true;
                                    let cred_start = separator.credential_start;
                                    let known_end = strict_known_scheme_bare_fail_closed_end(
                                        text,
                                        cred_start,
                                        scan.bare_kind,
                                        scan.frame_start,
                                        scan.clamp_wrapper(),
                                        anchors,
                                        memo,
                                    );
                                    if known_end > i {
                                        i = known_end;
                                    }
                                }
                                continue;
                            }
                            if !is_strict_outer_quote_closer_with_kind(
                                text,
                                i + 1,
                                scan.bare_kind,
                                memo,
                                anchors,
                            ) {
                                if open_quote.is_none() {
                                    open_quote = Some(StrictOpenQuote::Inline(quote));
                                }
                                i += 1;
                                if is_anchor_at(text, i, anchors, query_field, memo) {
                                    break;
                                }
                                if is_reserved_anchor_shape_at(text, i) {
                                    fail_closed_anchor_start = true;
                                }
                                continue;
                            }
                        }
                        StrictCommaMode::UnknownSchemeOwsList | StrictCommaMode::UriQuery => {
                            if uri_query
                                && is_json_outer_quote_closer(text, i, &mut memo.quote_closer)
                            {
                                break;
                            }
                            if open_quote == Some(StrictOpenQuote::Inline(quote)) {
                                open_quote = None;
                                i += 1;
                                if is_anchor_at(text, i, anchors, query_field, memo) {
                                    break;
                                }
                                if is_reserved_anchor_shape_at(text, i) {
                                    fail_closed_anchor_start = true;
                                }
                                if let Some(separator) = known_scheme_separator(text, i) {
                                    used_frame_start = true;
                                    let cred_start = separator.credential_start;
                                    let known_end = strict_known_scheme_bare_fail_closed_end(
                                        text,
                                        cred_start,
                                        scan.bare_kind,
                                        scan.frame_start,
                                        scan.clamp_wrapper(),
                                        anchors,
                                        memo,
                                    );
                                    if known_end > i {
                                        i = known_end;
                                    }
                                }
                                continue;
                            }
                            if !is_strict_outer_quote_closer_with_kind(
                                text,
                                i + 1,
                                scan.bare_kind,
                                memo,
                                anchors,
                            ) || (open_quote.is_some() && !strict_record_ends_at(bytes, i + 1))
                            {
                                if open_quote.is_none() {
                                    open_quote = Some(StrictOpenQuote::Inline(quote));
                                }
                                i += 1;
                                if is_anchor_at(text, i, anchors, query_field, memo) {
                                    break;
                                }
                                if is_reserved_anchor_shape_at(text, i) {
                                    fail_closed_anchor_start = true;
                                }
                                continue;
                            }
                        }
                        StrictCommaMode::RecordTail => {}
                    }
                    break;
                }
                b',' => match comma_mode {
                    StrictCommaMode::UriQuery => {
                        let clean_record_end =
                            clean_auth_record_tail_end(text, i, query_field, anchors, memo);
                        let guard_rejected = clean_record_end.is_some_and(|end| {
                            tail_guard_rejects(
                                text,
                                end,
                                scan.bare_kind,
                                anchors,
                                separator_tail_guard_policy(scan.tail_guard_policy),
                                memo,
                            )
                        });
                        if (clean_record_end.is_some() && !guard_rejected)
                            || is_anchor_at(text, i + 1, anchors, query_field, memo)
                        {
                            break;
                        }
                        if guard_rejected {
                            fail_closed_anchor_start = true;
                        }
                    }
                    StrictCommaMode::RecordTail => {
                        let clean_record_end =
                            clean_auth_record_tail_end(text, i, query_field, anchors, memo);
                        let guard_rejected = clean_record_end.is_some_and(|end| {
                            tail_guard_rejects(
                                text,
                                end,
                                scan.bare_kind,
                                anchors,
                                separator_tail_guard_policy(scan.tail_guard_policy),
                                memo,
                            )
                        });
                        let clean_record_tail = clean_record_end.is_some() && !guard_rejected;
                        if clean_record_tail
                            || is_anchor_at(text, i + 1, anchors, query_field, memo)
                        {
                            break;
                        }
                        if guard_rejected || is_reserved_anchor_shape_at(text, i + 1) {
                            fail_closed_anchor_start = true;
                        }
                        if i >= clean_tail_until
                            && let Some(next) = strict_frame_tail_scan_start(
                                text,
                                i,
                                query_field,
                                anchors,
                                memo,
                                None,
                            )
                            .consume(i, &mut clean_tail_until)
                        {
                            i = next;
                            continue;
                        }
                    }
                    StrictCommaMode::CommaOwsList
                    | StrictCommaMode::LegacyCommaOwsList
                    | StrictCommaMode::UnknownSchemeOwsList => {
                        if i == start && initial_frame_start.is_some() {
                            used_frame_start = true;
                        }
                        match comma_ows_list_continuation(
                            text,
                            i,
                            comma_mode,
                            fail_closed_anchor_start,
                            if i == start {
                                initial_frame_start
                            } else {
                                None
                            },
                            scan,
                            memo,
                        ) {
                            Some(next) => {
                                // Reset per-element quote tracking across list
                                // separators so allowlist-exempted and masked
                                // elements always enter the next element with
                                // identical state.
                                open_quote = None;
                                if is_reserved_anchor_shape_at(text, next) {
                                    fail_closed_anchor_start = true;
                                }
                                if let Some(seps) = separators.as_deref_mut() {
                                    seps.push((i, next));
                                }
                                match comma_mode {
                                    StrictCommaMode::UnknownSchemeOwsList => {
                                        if !is_glued_eq_padding_before_hspace(text, next) {
                                            // A comma-introduced `#auth-param` belongs to
                                            // the unknown scheme's credential, so the
                                            // parameter-list parser owns the rest of the
                                            // list: masking its end keeps a later logfmt
                                            // field while a secret parameter never leaks.
                                            match classify_auth_param_start(text, next) {
                                                AuthParamStart::Valid => {
                                                    // Resume at the parsed end: a non-field
                                                    // suffix is credential material too.
                                                    i = auth_param_list_end_detailed(
                                                        text,
                                                        next,
                                                        query_field,
                                                        memo,
                                                        separators.as_deref_mut(),
                                                    )
                                                    .0;
                                                    continue;
                                                }
                                                AuthParamStart::Malformed(pos) => {
                                                    self.clean_tail_until = clean_tail_until;
                                                    if track_rejections {
                                                        saw_rejected = saw_rejected
                                                            || memo.landing_quote_rejected;
                                                        memo.landing_quote_rejected =
                                                            entry_rejected || saw_rejected;
                                                    }
                                                    return auth_bare_fail_closed_end(
                                                        text,
                                                        pos,
                                                        query_field,
                                                        memo,
                                                    );
                                                }
                                                AuthParamStart::NotParam => {}
                                            }
                                        }
                                    }
                                    StrictCommaMode::RecordTail
                                    | StrictCommaMode::CommaOwsList
                                    | StrictCommaMode::LegacyCommaOwsList
                                    | StrictCommaMode::UriQuery => {}
                                }
                                i = next;
                                continue;
                            }
                            // Not a list separator: the comma is record punctuation,
                            // so the span ends here without rewinding the OWS before
                            // it, which keeps the original span geometry.
                            None => break,
                        }
                    }
                },
                b';' => {
                    if matches!(comma_mode, StrictCommaMode::UriQuery) {
                        let clean_record_end =
                            clean_auth_record_tail_end(text, i, query_field, anchors, memo);
                        let guard_rejected = clean_record_end.is_some_and(|end| {
                            tail_guard_rejects(
                                text,
                                end,
                                scan.bare_kind,
                                anchors,
                                separator_tail_guard_policy(scan.tail_guard_policy),
                                memo,
                            )
                        });
                        if (clean_record_end.is_some() && !guard_rejected)
                            || is_anchor_at(text, i + 1, anchors, query_field, memo)
                        {
                            break;
                        }
                        if guard_rejected {
                            fail_closed_anchor_start = true;
                        }
                    } else {
                        let next = skip_hspace(bytes, i + 1);
                        let had_ows = next > i + 1;
                        if matches!(bytes.get(next), None | Some(b'\r' | b'\n'))
                            || is_anchor_at(text, next, anchors, query_field, memo)
                            || (had_ows
                                && is_strict_field_or_delegable_anchor_at(
                                    text,
                                    next,
                                    anchors,
                                    query_field,
                                    memo,
                                ))
                        {
                            break;
                        }
                        if is_reserved_anchor_shape_at(text, next) {
                            fail_closed_anchor_start = true;
                        }
                        if i >= clean_tail_until {
                            if let Some(clean_end) =
                                clean_auth_record_tail_end(text, i, query_field, anchors, memo)
                            {
                                if tail_guard_rejects(
                                    text,
                                    clean_end,
                                    scan.bare_kind,
                                    anchors,
                                    separator_tail_guard_policy(scan.tail_guard_policy),
                                    memo,
                                ) {
                                    fail_closed_anchor_start = true;
                                }
                                clean_tail_until = clean_tail_until.max(clean_end);
                            } else if let Some(next) = strict_frame_tail_scan_start(
                                text,
                                i,
                                query_field,
                                anchors,
                                memo,
                                None,
                            )
                            .consume(i, &mut clean_tail_until)
                            {
                                i = next;
                                continue;
                            }
                        }
                    }
                }
                b' ' | b'\t' => {
                    if scan.status_tail == StatusTailMode::Stop
                        && open_quote.is_none()
                        && !fail_closed_anchor_start
                    {
                        if i < status_tail_blocked_until {
                            // A prior probe found live credential material in this suffix.
                        } else {
                            match unknown_scheme_status_tail_probe(
                                text,
                                i,
                                scan.bare_kind,
                                anchors,
                                query_field,
                                memo,
                            ) {
                                StatusTailProbe::Clean(_) => break,
                                StatusTailProbe::Blocked(blocked_until) => {
                                    status_tail_blocked_until =
                                        status_tail_blocked_until.max(blocked_until);
                                }
                                StatusTailProbe::NotStatus => {}
                            }
                        }
                    }
                    if uri_query && !fail_closed_anchor_start {
                        let next = skip_python_non_eol_space(text, i);
                        if matches!(
                            scan.tail_guard_policy,
                            TailGuardPolicy::None | TailGuardPolicy::StructuralLanding
                        ) || (!tail_guard_rejects(
                            text,
                            next,
                            scan.bare_kind,
                            anchors,
                            scan.tail_guard_policy,
                            memo,
                        ) && !prose_tail_has_guarded_separator(
                            text,
                            next,
                            scan.bare_kind,
                            anchors,
                            tail_suffix_mode(scan.tail_guard_policy),
                            memo,
                        )) {
                            break;
                        }
                        fail_closed_anchor_start = true;
                    }
                    let name_start = skip_hspace(bytes, i);
                    if auth_header_scheme_suffix_start(text, start, i).is_some()
                        && !is_anchor_at(text, name_start, anchors, query_field, memo)
                    {
                        match classify_auth_param_start(text, name_start) {
                            AuthParamStart::Valid => {
                                i = auth_param_list_end_detailed(
                                    text,
                                    name_start,
                                    query_field,
                                    memo,
                                    separators.as_deref_mut(),
                                )
                                .0;
                                continue;
                            }
                            AuthParamStart::Malformed(_) => {
                                i = name_start;
                                continue;
                            }
                            AuthParamStart::NotParam => {}
                        }
                    }
                    let probe_anchor_stop = memo.anchor_probe_stop
                        && memo.anchor_probe_boundary_stop
                        && classify_anchor_at(text, name_start).is_some();
                    if !fail_closed_anchor_start || probe_anchor_stop {
                        if is_strict_field_start(text, i, anchors, query_field, memo) {
                            if scan.status_tail == StatusTailMode::Stop {
                                let suffix_end = unknown_scheme_diagnostic_suffix_end(
                                    text,
                                    i,
                                    anchors,
                                    query_field,
                                    memo,
                                );
                                if unknown_scheme_tail_has_live_token_proof(
                                    text,
                                    i,
                                    suffix_end,
                                    query_field,
                                    memo,
                                ) {
                                    fail_closed_anchor_start = true;
                                    i = name_start;
                                    continue;
                                }
                            }
                            break;
                        }
                        if is_reserved_anchor_shape_at(text, name_start) {
                            fail_closed_anchor_start = true;
                        }
                    }
                    if i >= clean_tail_until && !matches!(bytes.get(name_start), Some(b',' | b';'))
                    {
                        if let Some(clean_end) = clean_auth_whitespace_tail_end(
                            text,
                            i,
                            scan.bare_kind,
                            anchors,
                            scan.tail_guard_policy,
                            memo,
                        ) {
                            clean_tail_until = clean_tail_until.max(clean_end);
                        } else if let Some(next) =
                            strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                                .consume(i, &mut clean_tail_until)
                        {
                            i = next;
                            continue;
                        }
                    }
                    i = name_start;
                    continue;
                }
                b'\\' => {
                    // Only the final backslash in a run can begin an odd
                    // serialized outer delimiter. Checking there avoids
                    // rescanning an even run at every pair.
                    if query_field
                        && bytes.get(i + 1) != Some(&b'\\')
                        && let Some(run_start) =
                            serialized_outer_quote_run_start(text, i, start, &mut memo.quote_closer)
                    {
                        i = run_start;
                        break;
                    }
                    if query_field
                        && matches!(comma_mode, StrictCommaMode::RecordTail)
                        && let Some((_, open_len)) = auth_param_quote_frame(bytes, i)
                    {
                        // Escaped inline openers reach the backslash arm rather
                        // than the plain-quote resume loop. Consume a closed
                        // frame as content; an unclosed one fails closed to EOL.
                        let resume = advance_frame_content_start(text, i, true, memo);
                        if resume == i + open_len {
                            i = memchr2_iter(b'\r', b'\n', &bytes[resume..])
                                .next()
                                .map_or(bytes.len(), |offset| resume + offset);
                            break;
                        }
                        i = resume;
                        if is_anchor_at(text, i, anchors, query_field, memo) {
                            break;
                        }
                        if is_reserved_anchor_shape_at(text, i) {
                            fail_closed_anchor_start = true;
                        }
                        continue;
                    }
                    if let Some(atom_end) = literal_whitespace_escape_end(bytes, i) {
                        let letter = bytes.get(i + (atom_end - i) - 1).copied();
                        let guarded = !matches!(scan.tail_guard_policy, TailGuardPolicy::None)
                            && literal_escape_tail_rejects(
                                text,
                                atom_end,
                                scan.bare_kind,
                                anchors,
                                memo,
                            );
                        if guarded {
                            fail_closed_anchor_start = true;
                            i = atom_end;
                            continue;
                        }
                        if matches!(letter, Some(b'n' | b'r'))
                            && !matches!(scan.tail_guard_policy, TailGuardPolicy::None)
                            && auth_header_scheme_suffix_start(
                                text,
                                start,
                                skip_hspace_back(bytes, i, start),
                            )
                            .is_some()
                        {
                            fail_closed_anchor_start = true;
                            i = atom_end;
                            continue;
                        }
                        let clean_boundary = letter != Some(b't')
                            || uri_query
                            || is_anchor_at(
                                text,
                                skip_auth_whitespace(text, atom_end),
                                anchors,
                                query_field,
                                memo,
                            );
                        if clean_boundary {
                            break;
                        }
                        fail_closed_anchor_start = true;
                        i = atom_end;
                        continue;
                    }
                    let mut run_end = i;
                    while bytes.get(run_end) == Some(&b'\\') {
                        run_end += 1;
                    }
                    let run_len = run_end - i;
                    if run_len > 1 {
                        i += run_len & !1;
                        continue;
                    }
                    match bytes.get(i + 1) {
                        // (1) A literal `\n`/`\r` separator ends the record.
                        Some(b'n' | b'r') => break,
                        // A literal `\t` before a recognized header/PEM anchor also
                        // ends the value so the following header survives.
                        Some(b't')
                            if uri_query
                                || is_anchor_at(text, i + 2, anchors, query_field, memo) =>
                        {
                            break;
                        }
                        // An escaped byte is value content, never a closer.
                        Some(&next) if next != b'\r' && next != b'\n' => {
                            i += 1 + text[i + 1..].chars().next().map_or(1, char::len_utf8);
                            if is_anchor_at(text, i, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, i) {
                                fail_closed_anchor_start = true;
                            }
                            continue;
                        }
                        _ => break,
                    }
                }
                // Other ASCII Python whitespace (VT, FF, FS..US) jumps the whole
                // non-EOL run in one step so repeated whitespace stays O(N) while
                // still stopping before a recognized header or PEM anchor.
                b'\x0b' | b'\x0c' | 0x1c..=0x1f => {
                    let next = skip_python_non_eol_space(text, i + 1);
                    if uri_query {
                        if !fail_closed_anchor_start
                            && (matches!(
                                scan.tail_guard_policy,
                                TailGuardPolicy::None | TailGuardPolicy::StructuralLanding
                            ) || (!tail_guard_rejects(
                                text,
                                next,
                                scan.bare_kind,
                                anchors,
                                scan.tail_guard_policy,
                                memo,
                            ) && !prose_tail_has_guarded_separator(
                                text,
                                next,
                                scan.bare_kind,
                                anchors,
                                tail_suffix_mode(scan.tail_guard_policy),
                                memo,
                            )))
                        {
                            break;
                        }
                        if !fail_closed_anchor_start {
                            fail_closed_anchor_start = true;
                        }
                        if is_anchor_at(text, next, anchors, query_field, memo) {
                            break;
                        }
                        if is_reserved_anchor_shape_at(text, next) {
                            fail_closed_anchor_start = true;
                        }
                        i = next;
                        continue;
                    }
                    if is_anchor_at(text, next, anchors, query_field, memo) {
                        break;
                    }
                    if is_reserved_anchor_shape_at(text, next) {
                        fail_closed_anchor_start = true;
                    }
                    i = next;
                    continue;
                }
                // Any other ASCII non-word, non-`-` separator (`|`, `=`, `(`, `[`,
                // `{`, `<`, `/`, `:`, ...) is a valid header left boundary
                // (`header_left_boundary_ok`), so stop before it whenever a
                // recognized header or PEM anchor immediately follows.
                b if b < 0x80 && !is_ascii_word_byte(b) && b != b'-' => {
                    if b == b':'
                        && matches!(
                            classify_landing_tail(
                                text,
                                i,
                                scan.bare_kind,
                                anchors,
                                scan.tail_guard_policy,
                                tail_suffix_mode(scan.tail_guard_policy),
                                memo,
                            ),
                            LandingVerdict::Reject
                        )
                    {
                        fail_closed_anchor_start = true;
                        i += 1;
                        continue;
                    }
                    if b == b':' {
                        let mut name_start = i;
                        while name_start > start
                            && (is_ascii_word_byte(bytes[name_start - 1])
                                || matches!(bytes[name_start - 1], b'.' | b'-'))
                        {
                            name_start -= 1;
                        }
                        if name_start < i
                            && is_reserved_anchor_shape_at(text, name_start)
                            && !is_anchor_at(text, name_start, anchors, query_field, memo)
                        {
                            fail_closed_anchor_start = true;
                        }
                    }
                    if b == b':' && i >= clean_tail_until {
                        let after_colon = skip_auth_whitespace(text, i + 1);
                        let quoted_pair = i > 0
                            && matches!(bytes.get(i - 1), Some(b'"' | b'\''))
                            && matches!(bytes.get(after_colon), Some(b'"' | b'\''));
                        if !quoted_pair
                            && let Some(next) = strict_frame_tail_scan_start(
                                text,
                                i,
                                query_field,
                                anchors,
                                memo,
                                None,
                            )
                            .consume(i, &mut clean_tail_until)
                        {
                            i = next;
                            continue;
                        }
                    }
                    if is_anchor_at(text, i + 1, anchors, query_field, memo) {
                        break;
                    }
                    if is_reserved_anchor_shape_at(text, i + 1) {
                        fail_closed_anchor_start = true;
                    }
                }
                b if b >= 0x80 => {
                    if let Some(c) = text[i..].chars().next() {
                        if uri_query && is_python_space(c) {
                            let next = skip_python_non_eol_space(text, i + c.len_utf8());
                            if !fail_closed_anchor_start
                                && (matches!(
                                    scan.tail_guard_policy,
                                    TailGuardPolicy::None | TailGuardPolicy::StructuralLanding
                                ) || (!tail_guard_rejects(
                                    text,
                                    next,
                                    scan.bare_kind,
                                    anchors,
                                    scan.tail_guard_policy,
                                    memo,
                                ) && !prose_tail_has_guarded_separator(
                                    text,
                                    next,
                                    scan.bare_kind,
                                    anchors,
                                    tail_suffix_mode(scan.tail_guard_policy),
                                    memo,
                                )))
                            {
                                break;
                            }
                            if !fail_closed_anchor_start {
                                fail_closed_anchor_start = true;
                            }
                            if is_anchor_at(text, next, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, next) {
                                fail_closed_anchor_start = true;
                            }
                            i = next;
                            continue;
                        }
                        // Every non-ASCII scalar is a header left boundary, not
                        // only the Unicode whitespace that ends this value class.
                        let next = i + c.len_utf8();
                        if is_anchor_at(text, next, anchors, query_field, memo) {
                            if memo.anchor_probe_stop {
                                i = next;
                            }
                            break;
                        }
                        if is_reserved_anchor_shape_at(text, next) {
                            fail_closed_anchor_start = true;
                        }
                        if is_python_space(c) {
                            let next = skip_python_non_eol_space(text, next);
                            if is_anchor_at(text, next, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, next) {
                                fail_closed_anchor_start = true;
                            }
                            i = next;
                            continue;
                        }
                    }
                }
                _ => {}
            }
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
        if track_rejections {
            if memo.landing_quote_rejected {
                saw_rejected = true;
                last_rejected_pos = Some(prev_iter_pos);
            }
            memo.landing_quote_rejected = entry_rejected || saw_rejected;
        }
        if memo_active
            && !skip_tail_store
            && let Some(kind) = memo_kind
            && i > start
            && !splice_points.is_empty()
        {
            let key = StrictValueTailKey {
                comma_mode,
                bare_kind: scan.bare_kind,
                anchors,
                wrapper: scan.clamp_wrapper(),
                policy: scan.tail_guard_policy,
                status_tail: scan.status_tail,
                context_key: entry_context_key,
            };
            let new_slot = StrictValueTailSlot {
                key: Some(key),
                frame_start: used_frame_start.then_some(scan.frame_start),
                scan_start: start,
                end: i,
                final_clean_tail_until: clean_tail_until,
                last_rejected_pos,
                points: splice_points,
            };
            memo.store_strict_tail(kind, memo.anchor_probe_stop, new_slot);
        }
        self.clean_tail_until = clean_tail_until;
        i
    }
}

pub(super) fn strict_value_end_scan(
    text: &str,
    start: usize,
    comma_mode: StrictCommaMode,
    initial_frame_start: Option<usize>,
    separators: Option<&mut Vec<(usize, usize)>>,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
) -> usize {
    let mut tail = StrictValueTailScan {
        text,
        comma_mode,
        initial_frame_start,
        scan,
        clean_tail_until: 0,
        memo_kind: TailMemoKind::ListValue,
        skip_tail_store: false,
    };
    tail.run(start, separators, memo)
}

/// The first byte of the list element after the comma at `comma_pos` when
/// that comma continues the value under `comma_mode`, or `None` when the comma
/// is record punctuation.
///
/// A compact comma (no OWS after it) keeps the strict walk's fail-closed
/// rule except before a record tail, an active anchor, or a complete
/// plain-quote JSON sibling. A comma
/// followed by OWS is a list separator unless the next element is a terminator
/// or a construct the walk must leave to its owning rule: a closer or quote, a
/// backslash-escaped terminator, a non-word separator glued to a header/PEM
/// anchor, or a header/PEM anchor itself. `CommaOwsList` additionally leaves a
/// nonempty `name=value` field to the logfmt lane, while
/// `UnknownSchemeOwsList` treats that same shape as the unknown scheme's own
/// `#auth-param`. Either way the scan reports the first element byte and never
/// rewinds, so the walk stays linear.
pub(super) fn comma_ows_list_continuation(
    text: &str,
    comma_pos: usize,
    comma_mode: StrictCommaMode,
    full_sibling_tail: bool,
    initial_frame_start: Option<usize>,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let anchors = scan.anchors;
    let query_field = scan.query_field();
    let wrapper = scan.clamp_wrapper();
    let bytes = text.as_bytes();
    let next = skip_hspace(bytes, comma_pos + 1);
    let initial_ctx = initial_frame_start.map(|frame_start| {
        StrictFrameContext::for_mode(frame_start, StrictValueRole::Initial, comma_mode)
    });
    let clean_record_tail = if bytes.get(next) == Some(&b'&') {
        let landed = if let Some(ctx) = initial_ctx {
            match strict_frame_tail_scan_start(
                text,
                comma_pos,
                query_field,
                anchors,
                memo,
                Some(ctx),
            ) {
                StrictFrameTailScan::CleanFromStart(end)
                | StrictFrameTailScan::CleanAfterQuote { end, .. } => Some(end),
                StrictFrameTailScan::Content(_) => None,
            }
        } else {
            clean_auth_record_tail_end(text, comma_pos, query_field, anchors, memo)
        };
        landed.is_some_and(|end| {
            !tail_guard_rejects(
                text,
                end,
                scan.bare_kind,
                anchors,
                scan.tail_guard_policy,
                memo,
            )
        })
    } else {
        is_strict_record_tail(text, next)
    };
    if clean_record_tail || is_anchor_at(text, next, anchors, query_field, memo) {
        return None;
    }
    if let Some(ctx) = initial_ctx
        && bytes.get(next) == Some(&b'&')
    {
        return strict_frame_tail_scan_start(
            text,
            comma_pos,
            query_field,
            anchors,
            memo,
            Some(ctx),
        )
        .continuation();
    }
    if next == comma_pos + 1 {
        // Compact comma (zero SP/HTAB after `,`): a quoted sibling key keeps
        // its boundary, while any other quoted opener continues the list.
        if let Some((qframe, open_len)) = auth_param_quote_frame(bytes, next) {
            if is_quoted_key_member_sibling(
                text,
                next,
                query_field,
                true,
                full_sibling_tail,
                wrapper,
                &mut memo.quote_closer,
            ) || is_comma_list_outer_quote_closer(
                text,
                next + open_len,
                qframe,
                true,
                scan,
                memo,
            ) {
                return None;
            }
            if matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList)
                && let Some(ctx) = initial_ctx
            {
                return strict_frame_tail_scan_start(
                    text,
                    comma_pos,
                    query_field,
                    anchors,
                    memo,
                    Some(ctx),
                )
                .continuation();
            }
            return Some(next);
        }
        let complete_sibling = if full_sibling_tail {
            is_following_json_sibling_with(
                text,
                next,
                query_field,
                true,
                &mut memo.quote_closer,
                true,
            )
        } else {
            is_strict_json_sibling_prefix(text, next, query_field, true, &mut memo.quote_closer)
        };
        if complete_sibling {
            return None;
        }
        return Some(next);
    }
    if next >= bytes.len() {
        return None;
    }
    if let Some((qframe, open_len)) = auth_param_quote_frame(bytes, next) {
        if is_quoted_key_member_sibling(
            text,
            next,
            query_field,
            false,
            full_sibling_tail,
            wrapper,
            &mut memo.quote_closer,
        ) || is_comma_list_outer_quote_closer(text, next + open_len, qframe, true, scan, memo)
        {
            return None;
        }
        if matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList)
            && let Some(ctx) = initial_ctx
        {
            return strict_frame_tail_scan_start(
                text,
                comma_pos,
                query_field,
                anchors,
                memo,
                Some(ctx),
            )
            .continuation();
        }
        return Some(next);
    }
    match bytes.get(next) {
        None => None,
        Some(b';' | b')' | b']' | b'}' | b'>') => {
            if let Some(ctx) = initial_ctx {
                strict_frame_tail_scan_start(text, comma_pos, query_field, anchors, memo, Some(ctx))
                    .continuation()
            } else if is_clean_auth_record_tail(text, comma_pos, query_field, anchors, memo) {
                None
            } else {
                strict_frame_tail_scan_start(text, comma_pos, query_field, anchors, memo, None)
                    .continuation()
            }
        }
        Some(b'\\') => match bytes.get(next + 1) {
            None | Some(b'n' | b'r' | b'\r' | b'\n') => None,
            Some(b't') if is_anchor_at(text, next + 2, anchors, query_field, memo) => None,
            _ => Some(next),
        },
        Some(&b)
            if b < 0x80
                && !is_ascii_word_byte(b)
                && b != b'-'
                && b != b','
                && is_anchor_at(text, next + 1, anchors, query_field, memo) =>
        {
            None
        }
        Some(_) => match comma_mode {
            StrictCommaMode::CommaOwsList | StrictCommaMode::LegacyCommaOwsList
                if is_non_anchor_logfmt_field_at(text, next) =>
            {
                if full_sibling_tail {
                    Some(next)
                } else {
                    None
                }
            }
            StrictCommaMode::RecordTail
            | StrictCommaMode::CommaOwsList
            | StrictCommaMode::LegacyCommaOwsList
            | StrictCommaMode::UnknownSchemeOwsList
            | StrictCommaMode::UriQuery => Some(next),
        },
    }
}

/// Whether a `,`/`;` at `at` is trailing record punctuation rather than value
/// content: it must be followed by end of text, Python whitespace, or `&`.
pub(super) fn is_strict_record_tail(text: &str, at: usize) -> bool {
    match text[at..].chars().next() {
        None => true,
        Some(c) => is_python_space(c) || c == '&',
    }
}

/// True when only horizontal whitespace or a record terminator separates `pos`
/// from the end of the active record, so a closing quote there is a preserved
/// outer boundary rather than the start of trailing credential material.
pub(super) fn strict_record_ends_at(bytes: &[u8], pos: usize) -> bool {
    matches!(
        bytes.get(skip_hspace(bytes, pos)),
        None | Some(b'\r' | b'\n')
    )
}

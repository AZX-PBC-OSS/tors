//! OAuth token parameter masking: key lookup, anchor chains, active-owner
//! coverage, value span variants, and escaped wrappers.

use std::borrow::Cow;

use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::pii_impl::ends_with_re_ci;

use super::anchors::{
    AnchorCandidate, AnchorFamily, classify_anchor_at, handoff_tail_transition,
    is_delegable_anchor_at, oauth_value_frame_after,
};
use super::auth_frames::{HeaderBoundary, auth_header_value, is_non_anchor_logfmt_field_at};
use super::auth_params::{auth_extended_value, is_anchor_separator_at};
use super::auth_strict::{
    AdjacentWrapperOwnership, adjacent_wrapper_ownership, auth_bare_query_value_end,
    auth_value_frame_at, strict_preserved_prefix_end,
};
use super::auth_unknown::{
    checked_auth_span, known_scheme_separator, unknown_scheme_start_stateless,
};
use super::lexical::{
    QuoteFrame, except_correlation_tokens, is_oauth_value_byte, quote_frame_before, skip_hspace,
    skip_hspace_back, skip_python_non_eol_space, skip_quote_frame_back,
};
use super::names::oauth_key_names_ending_at;
use super::quote_frames::{
    classify_even_quote_suffix, classify_even_quote_suffix_with_following_key,
    is_complete_following_quoted_key_at_quote_frame, is_json_outer_quote_closer,
};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorProbeMode, AnchorScanMemo, AuthValueFrame, BareFrameKind, HeaderValueSite,
    OAuthValueFrame, PlainQuoteDecision, QuoteCloserMemo, StatusTailMode, StrictCommaMode,
    StrictScanContext, StrictValueRole, TailDecision, TailGuardPolicy, WrapperProvenance,
    bare_frame_kind_at,
};
use super::spans::splice_edits;
use super::strict_tail::{
    PreservedListTail, comma_ows_list_continuation, scan_preserved_list_tail,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OAuthChainMode {
    /// Direct masking may continue through its own OAuth anchors only.
    Standalone,
    /// Partial-owner evaluation may continue through any canonical anchor;
    /// the iterative tail proof applies each owner's active policy next.
    Handoff,
    /// Direct escaped-frame masking may continue only through anchors whose
    /// owning lane is active in this selection or its compiled companions.
    ActiveOwners(PreservedAnchors),
}

/// Whether the escaped quote immediately before `after` unambiguously
/// closes an escaped-JSON value rather than belonging to its credential
/// content. A following structural closer is ambiguous: it may be credential
/// content, so the caller resolves it against a later escaped quote.
fn escaped_quote_is_closing(text: &str, after: usize) -> bool {
    text[after..]
        .chars()
        .next()
        .is_none_or(|c| is_python_space(c) || matches!(c, ',' | ';' | '&' | '"' | '\''))
}

/// The canonical anchor after a quote and a handoff separator, when one is
/// present. Partial-owner evaluation uses this to close the current value
/// before the iterative tail walk proves the next owner; standalone masking
/// admits only another OAuth anchor, while direct escaped masking admits only
/// anchors whose active owner proves complete coverage through a safe tail.
fn oauth_anchor_chain_start(
    text: &str,
    after_quote: usize,
    mode: OAuthChainMode,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut next = after_quote;
    match bytes.get(next)? {
        b' ' | b'\t' => next = skip_python_non_eol_space(text, next),
        b',' | b';' | b'&' => next = skip_hspace(bytes, next + 1),
        b')' | b']' | b'}' => {
            while matches!(bytes.get(next), Some(b')' | b']' | b'}')) {
                next += 1;
            }
            next = skip_hspace(bytes, next);
        }
        b'|' | b'/' => next += 1,
        _ => return None,
    }
    let candidate = classify_anchor_at(text, next)?;
    let accepted = match mode {
        OAuthChainMode::Standalone => candidate.family == AnchorFamily::OAuth,
        OAuthChainMode::Handoff => true,
        OAuthChainMode::ActiveOwners(anchors) => {
            active_owner_covers_anchor(text, candidate, anchors, query_field, memo)
        }
    };
    accepted.then_some(next)
}

/// Whether an active owner proves complete coverage for `candidate`
/// through a safe tail: canonical active owners delegate to the iterative
/// partial-owner proof, while legacy/extended auth lanes must actually cover
/// the credential value and leave a safe tail.
fn active_owner_covers_anchor(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    match candidate.family {
        AnchorFamily::Pem => false,
        AnchorFamily::Cookie | AnchorFamily::OAuth | AnchorFamily::ApiKey => {
            is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
        }
        AnchorFamily::AuthStrict => {
            if anchors.auth_strict {
                is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
            } else if anchors.auth_extended || anchors.auth_legacy {
                if let Some(end) =
                    legacy_extended_auth_anchor_final_end(text, candidate, anchors, true, memo)
                    && auth_tail_covers(text, end, query_field, anchors, true, memo)
                {
                    return true;
                }
                legacy_extended_auth_anchor_final_end(text, candidate, anchors, false, memo)
                    .is_some_and(|end| {
                        auth_tail_covers(text, end, query_field, anchors, false, memo)
                    })
            } else {
                false
            }
        }
    }
}

/// The final byte end of an already-redacted `***` credential value at
/// `cred_start`, including its frame closer padding.
pub(super) fn redacted_auth_value_final_end(
    text: &str,
    cred_start: usize,
    frame: AuthValueFrame,
    wrapper: Option<QuoteFrame>,
    anchors: PreservedAnchors,
    bare_kind: BareFrameKind,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let after = cred_start + 3;
    // An exact marker at the record boundary is complete even when the
    // original wrapper was unclosed; requiring a closer here manufactures an
    // outer credential edit on the next pass instead of preserving the fixed point.
    if matches!(bytes.get(after), None | Some(b'\r' | b'\n')) {
        return Some(after);
    }
    let end = match frame {
        AuthValueFrame::Bare { .. } => {
            strict_preserved_prefix_end(text, cred_start, anchors, query_field, memo)
                .or_else(|| {
                    is_anchor_separator_at(text, after, anchors, query_field, memo).then_some(after)
                })
                .or_else(|| {
                    matches!(bytes.get(after), Some(b'"' | b'\'' | b'\\')).then_some(after)
                })?
        }
        AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
            (bytes.get(after) == Some(&quote)).then_some(after)?
        }
        AuthValueFrame::EscapedQuoted(quote) => (bytes.get(after) == Some(&b'\\')
            && bytes.get(after + 1) == Some(&quote))
        .then_some(after)?,
        AuthValueFrame::DoubleEscapedQuoted(quote) => (bytes.get(after) == Some(&b'\\')
            && bytes.get(after + 1) == Some(&b'\\')
            && bytes.get(after + 2) == Some(&quote))
        .then_some(after)?,
    };
    let element_end = end
        + match frame {
            AuthValueFrame::Bare { .. } => 0,
            AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => 1,
            AuthValueFrame::EscapedQuoted(_) => 2,
            AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        };
    let bytes = text.as_bytes();
    let after_element = skip_hspace(bytes, element_end);
    if bytes.get(after_element) != Some(&b',') {
        return Some(element_end);
    }
    let scan = StrictScanContext {
        bare_kind,
        anchors,
        frame_start: cred_start,
        role: StrictValueRole::Initial,
        wrapper: WrapperProvenance::from_parts(None, wrapper),
        tail_guard_policy: TailGuardPolicy::None,
        status_tail: StatusTailMode::Consume,
    };
    let Some(next_elem) = comma_ows_list_continuation(
        text,
        after_element,
        StrictCommaMode::CommaOwsList,
        false,
        None,
        scan,
        memo,
    ) else {
        return Some(element_end);
    };
    match scan_preserved_list_tail(
        text, next_elem, bare_kind, wrapper, cred_start, anchors, memo,
    ) {
        PreservedListTail::AllPreserved(end) => Some(end),
        PreservedListTail::Unredacted(_) => None,
    }
}

/// The final byte end of a credential that an active legacy or extended auth
/// lane completely covers for `candidate`, or `None` when neither lane owns
/// its value. The lane's value scanner runs with every anchor disabled so the
/// proof stays non-recursive, mirroring `evaluate_partial_anchor`. When
/// `use_redacted_fast_path` is true, an exact redacted value uses its
/// fixed-point proof first; the caller retries with it false if the remaining
/// tail rejects, preserving the ordinary grammar for marker-prefixed tokens
/// and dirty list tails.
fn legacy_extended_auth_anchor_final_end(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    use_redacted_fast_path: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let delim = candidate.delimiter?;
    let bytes = text.as_bytes();
    let before = skip_hspace_back(bytes, delim, 0);
    let name_end = skip_quote_frame_back(bytes, before, 0);
    let key_had_closing_quote = name_end != before;
    let frame_at = auth_value_frame_at(text, candidate.start, delim, key_had_closing_quote, memo);
    let extended_frame_start = if key_had_closing_quote {
        skip_quote_frame_back(bytes, candidate.start, 0)
    } else {
        candidate.start
    };
    let inner_bare_kind = bare_frame_kind_at(bytes, candidate.start, delim, key_had_closing_quote);
    let mut frame = frame_at.frame;
    let mut value_start = frame_at.value_start;
    let enclosing_wrapper = frame_at.enclosing_wrapper;
    if frame_at.empty_wrapper_closer {
        match adjacent_wrapper_ownership(
            text,
            value_start,
            frame,
            extended_frame_start,
            inner_bare_kind.stops_at_query_amp(),
            anchors,
            memo,
        ) {
            AdjacentWrapperOwnership::CleanEmpty => return None,
            AdjacentWrapperOwnership::Glued {
                frame: resolved_frame,
                value_start: resolved_start,
                ..
            } => {
                frame = resolved_frame;
                value_start = resolved_start;
            }
        }
    }
    let disabled = PreservedAnchors::default();
    let mut owner_memo = memo.probe_local_state(AnchorProbeMode::Owner);
    if use_redacted_fast_path {
        let cred_start = known_scheme_separator(text, value_start)
            .map(|separator| separator.credential_start)
            .or_else(|| {
                unknown_scheme_start_stateless(text, value_start, bytes.len(), None)
                    .filter(|start| !start.ambiguous_opaque)
                    .map(|start| start.credential_start)
            })
            .unwrap_or(value_start);
        if bytes
            .get(cred_start..)
            .is_some_and(|rest| rest.starts_with(b"***"))
        {
            // An exact redacted value has no owner span. Use its fixed-point
            // proof directly instead of walking a nested empty-header chain that
            // the ordinary legacy scanner would reject again at every hop. Token
            // material after the stars still belongs to the ordinary grammar.
            if let Some(end) = redacted_auth_value_final_end(
                text,
                cred_start,
                frame,
                enclosing_wrapper,
                anchors,
                inner_bare_kind,
                &mut owner_memo,
            ) {
                return Some(end);
            }
        }
    }
    let mut value_span: Option<(usize, usize)> = None;
    if anchors.auth_legacy
        && let Some((start, end)) =
            auth_header_value(text, candidate.start, disabled, &mut owner_memo)
    {
        let end = match frame {
            AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp() => {
                auth_bare_query_value_end(text, start, end, &mut owner_memo)
            }
            _ => end,
        };
        if end > start {
            value_span = Some((start, end));
        }
    }
    let extended_site = HeaderValueSite {
        value_start,
        raw_value_start: frame_at.raw_value_start,
        frame_start: extended_frame_start,
        frame,
        key_had_closing_quote,
        bare_kind: inner_bare_kind,
        wrapper: WrapperProvenance::from_parts(None, enclosing_wrapper),
    };
    if value_span.is_none()
        && anchors.auth_extended
        && let Some((start, end)) =
            auth_extended_value(text, extended_site, None, disabled, &mut owner_memo)
    {
        let end = match frame {
            AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp() => {
                auth_bare_query_value_end(text, start, end, &mut owner_memo)
            }
            _ => end,
        };
        if end > start {
            value_span = Some((start, end));
        }
    }
    if let Some((_, end)) = value_span {
        return Some(match frame {
            AuthValueFrame::Bare { .. } => end,
            AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
                if bytes.get(end) == Some(&quote) {
                    end + 1
                } else {
                    end
                }
            }
            AuthValueFrame::EscapedQuoted(quote) => {
                if bytes.get(end) == Some(&b'\\') && bytes.get(end + 1) == Some(&quote) {
                    end + 2
                } else {
                    end
                }
            }
            AuthValueFrame::DoubleEscapedQuoted(quote) => {
                if bytes.get(end) == Some(&b'\\')
                    && bytes.get(end + 1) == Some(&b'\\')
                    && bytes.get(end + 2) == Some(&quote)
                {
                    end + 3
                } else {
                    end
                }
            }
        });
    }
    None
}

/// Whether the tail starting at `from` is safe, or continues into an anchor an
/// active owner completely covers.
fn auth_tail_covers(
    text: &str,
    mut from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    use_redacted_fast_path: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    loop {
        match handoff_tail_transition(text, from, query_field, memo) {
            TailDecision::Accept => return true,
            TailDecision::Reject => return false,
            TailDecision::Continue(next) => {
                let Some(candidate) = classify_anchor_at(text, next) else {
                    return false;
                };
                if candidate.family == AnchorFamily::AuthStrict && !anchors.auth_strict {
                    if !(anchors.auth_extended || anchors.auth_legacy) {
                        return false;
                    }
                    let Some(end) = legacy_extended_auth_anchor_final_end(
                        text,
                        candidate,
                        anchors,
                        use_redacted_fast_path,
                        memo,
                    ) else {
                        return false;
                    };
                    from = end;
                    continue;
                }
                return is_delegable_anchor_at(text, candidate, anchors, query_field, memo);
            }
        }
    }
}

/// The OAuth token value span at `i`: the value runs to the first delimiter,
/// or `None` when the span consumes no byte (an empty value is not a mask).
/// A backslash escape is credential content, so `\u005a`, `\/` and `\\`
/// never truncate the mask. Normal quoted values consume quote-bearing
/// escapes too, and unquoted values stop before them. In an escaped-JSON
/// value, a quote-bearing escape followed by credential content is content;
/// one followed by the end or a delimiter ends the span BEFORE its backslash.
/// A quote followed by a structural closer is a saved closing candidate: a
/// later quote-bearing escape proves the earlier one was content, while a
/// delimiter or the end confirms the latest candidate as the closing frame.
/// Maximal backslash runs distinguish escaped quotes from literal backslashes,
/// so a value ending in an escaped backslash (`"secret\\"`) still closes at
/// the quote that follows it. The tuple's third element records an escaped
/// candidate closer consumed into a dirty suffix, which a partial-owner
/// handoff must reject rather than treating the whole suffix as a clean value.
pub(super) fn oauth_value_span(
    text: &str,
    i: usize,
    frame: OAuthValueFrame,
    query_field: bool,
    frame_enclosed: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize, bool)> {
    match frame {
        OAuthValueFrame::Unquoted => {
            oauth_value_span_unquoted(text, i, query_field, chain_mode, memo)
                .map(|(start, end)| (start, end, false))
        }
        OAuthValueFrame::Quoted(quote) => {
            oauth_value_span_quoted(text, i, quote, query_field, &mut memo.quote_closer)
                .map(|(start, end)| (start, end, false))
        }
        OAuthValueFrame::EscapedQuoted(quote) => oauth_value_span_escaped(
            text,
            i,
            quote,
            query_field,
            frame_enclosed,
            chain_mode,
            memo,
        ),
        OAuthValueFrame::DoubleEscapedQuoted(quote) => oauth_value_span_double_escaped(
            text,
            i,
            quote,
            frame_enclosed,
            query_field,
            chain_mode,
            memo,
        )
        .map(|(start, end)| (start, end, false)),
        OAuthValueFrame::EscapedWrapperQuoted(quote) => {
            oauth_value_span_escaped_wrapper(text, i, quote, &mut memo.quote_closer)
                .map(|(start, end)| (start, end, false))
        }
    }
}

/// Classify an outer escaped quote immediately after an OAuth subframe quote.
/// The outer run is `1 mod 4`; deeper runs are credential content instead.
fn escaped_wrapper_outer_quote_decision(
    text: &str,
    subframe_quote_pos: usize,
    quote: u8,
    memo: &mut QuoteCloserMemo,
) -> Option<PlainQuoteDecision> {
    let bytes = text.as_bytes();
    let run_start = subframe_quote_pos + 1;
    if bytes.get(run_start) != Some(&b'\\') {
        return None;
    }
    let mut outer_quote = run_start;
    while bytes.get(outer_quote) == Some(&b'\\') {
        outer_quote += 1;
    }
    if bytes.get(outer_quote) != Some(&quote) || (outer_quote - run_start) % 4 != 1 {
        return None;
    }
    Some(classify_even_quote_suffix(
        text,
        outer_quote,
        quote,
        false,
        memo,
    ))
}

/// The interior span of an OAuth quoted subframe inside an escaped outer
/// container (`3 mod 8` delimiters, preserving the delimiter backslashes and
/// outer `1 mod 4` closer).
fn oauth_value_span_escaped_wrapper(
    text: &str,
    start: usize,
    quote: u8,
    memo: &mut QuoteCloserMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut deferred_safe: Option<usize> = None;
    let mut escaped_quote_content = false;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if deferred_safe.is_some() && matches!(b, b' ' | b'\t' | b',' | b';' | b'&') {
            let next = if matches!(b, b' ' | b'\t') {
                skip_hspace(bytes, end)
            } else {
                skip_hspace(bytes, end + 1)
            };
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return deferred_safe.map(|end| (start, end));
            }
            if is_non_anchor_logfmt_field_at(text, next) {
                end = next;
                continue;
            }
            deferred_safe = None;
            escaped_quote_content = true;
            continue;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if next == quote {
                if slashes % 4 == 1
                    && bytes.get(end + 1) == Some(&quote)
                    && (matches!(bytes.get(end + 2), None | Some(b'\r' | b'\n'))
                        || is_json_outer_quote_closer(text, end + 1, memo))
                {
                    let final_end = deferred_safe.unwrap_or(end - 1);
                    return (final_end > start).then_some((start, final_end));
                }
                let rem = slashes % 8;
                if rem == 3 {
                    let decision = escaped_wrapper_outer_quote_decision(text, end, quote, memo)
                        .unwrap_or_else(|| {
                            classify_even_quote_suffix(text, end, quote, false, memo)
                        });
                    match decision {
                        PlainQuoteDecision::Close => {
                            return (end - 3 > start).then_some((start, end - 3));
                        }
                        PlainQuoteDecision::DeferSafe => {
                            deferred_safe = Some(end - 3);
                            escaped_quote_content = false;
                        }
                        PlainQuoteDecision::Content => {
                            deferred_safe = None;
                            escaped_quote_content = true;
                        }
                    }
                    end += 1;
                    continue;
                }
                if slashes % 4 == 1 {
                    let decision = classify_even_quote_suffix(text, end, quote, false, memo);
                    if decision != PlainQuoteDecision::Content {
                        if let Some(end) = deferred_safe {
                            return (end > start).then_some((start, end));
                        }
                        end = run_start;
                        break;
                    }
                }
                deferred_safe = None;
                escaped_quote_content = true;
                end += 1;
                continue;
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                end += c.len_utf8();
                continue;
            }
            continue;
        }
        if b == quote {
            deferred_safe = None;
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !escaped_quote_content && !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = deferred_safe.unwrap_or(end);
    (final_end > start).then_some((start, final_end))
}

fn oauth_value_span_unquoted(
    text: &str,
    start: usize,
    query_field: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut deferred_safe: Option<usize> = None;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if matches!(next, b'"' | b'\'') {
                if slashes % 2 == 1 {
                    end -= 1;
                    break;
                }
                match classify_even_quote_suffix(
                    text,
                    end,
                    next,
                    query_field,
                    &mut memo.quote_closer,
                ) {
                    PlainQuoteDecision::Close => {
                        deferred_safe = None;
                        break;
                    }
                    PlainQuoteDecision::DeferSafe => {
                        let quote_pos = end;
                        end += 1;
                        if memo
                            .quote_closer
                            .next_plain_quote_before_eol(text, end, next)
                            .is_some()
                        {
                            // A later plain quote proves this even-run quote is
                            // inner content; mask it and leave the safe suffix.
                            deferred_safe = Some(end);
                            break;
                        }
                        deferred_safe = Some(quote_pos);
                        continue;
                    }
                    PlainQuoteDecision::Content => {
                        end += 1;
                        continue;
                    }
                }
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                if matches!(c, '\r' | '\n') {
                    end -= 1;
                    break;
                }
                end += c.len_utf8();
            }
            continue;
        }
        if oauth_anchor_chain_start(text, end, chain_mode, query_field, memo).is_some() {
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = deferred_safe.unwrap_or(end);
    (final_end > start).then_some((start, final_end))
}

fn oauth_value_span_quoted(
    text: &str,
    start: usize,
    quote: u8,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut deferred_safe: Option<usize> = None;
    let mut escaped_quote_content = false;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if next == quote {
                if slashes % 2 == 1 {
                    escaped_quote_content = true;
                    end += 1;
                    continue;
                }
                if bytes.get(end + 1) == Some(&quote)
                    && matches!(bytes.get(end + 2), None | Some(b'\r' | b'\n'))
                {
                    deferred_safe = None;
                    break;
                }
                match classify_even_quote_suffix(text, end, quote, query_field, memo) {
                    PlainQuoteDecision::Close => {
                        deferred_safe = None;
                        break;
                    }
                    PlainQuoteDecision::DeferSafe => {
                        deferred_safe = Some(end);
                        escaped_quote_content = false;
                        end += 1;
                        continue;
                    }
                    PlainQuoteDecision::Content => {
                        escaped_quote_content = true;
                        end += 1;
                        continue;
                    }
                }
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                if matches!(c, '\r' | '\n') {
                    end += 1;
                    continue;
                }
                end += c.len_utf8();
            }
            continue;
        }
        if b == quote {
            deferred_safe = None;
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !escaped_quote_content && !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = deferred_safe.unwrap_or(end);
    (final_end > start).then_some((start, final_end))
}

fn oauth_value_span_escaped(
    text: &str,
    start: usize,
    quote: u8,
    query_field: bool,
    enclosed: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize, bool)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut structural_close: Option<usize> = None;
    let mut escaped_quote_content = false;
    let mut fail_closed = false;
    let mut candidate_closed = false;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if fail_closed {
            if b == b'\\' {
                let run_start = end;
                while end < limit && bytes[end] == b'\\' {
                    end += 1;
                }
                if end < limit
                    && bytes[end] == quote
                    && (end - run_start) % 4 == 1
                    && bytes.get(end + 1) == Some(&quote)
                    && (matches!(bytes.get(end + 2), None | Some(b'\r' | b'\n'))
                        || is_json_outer_quote_closer(text, end + 1, &mut memo.quote_closer))
                {
                    end -= 1;
                    break;
                }
                continue;
            }
            if b == quote
                && (matches!(bytes.get(end + 1), None | Some(b'\r' | b'\n'))
                    || is_json_outer_quote_closer(text, end, &mut memo.quote_closer))
            {
                break;
            }
            end += text[end..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if structural_close.is_some() && matches!(b, b' ' | b'\t' | b',' | b';' | b'&') {
            let next = if matches!(b, b' ' | b'\t') {
                skip_hspace(bytes, end)
            } else {
                skip_hspace(bytes, end + 1)
            };
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return structural_close.map(|end| (start, end, false));
            }
            if is_non_anchor_logfmt_field_at(text, next) {
                debug_assert!(next > end);
                end = next;
                continue;
            }
            structural_close = None;
            candidate_closed = true;
            fail_closed = true;
            continue;
        }
        if structural_close.is_some() && matches!(b, b'}' | b']' | b')') {
            let quote_pos = structural_close.unwrap() + 1;
            if end > quote_pos + 1 {
                // A deferred logfmt suffix reached a structural closer that
                // belongs to the suffix, not to the earlier escaped quote.
                // Advance strictly forward from `end` and accept the deferred
                // closer only at a clean boundary; otherwise fail closed.
                let mut next = end;
                while matches!(bytes.get(next), Some(b'}' | b']' | b')')) {
                    next += 1;
                }
                let next = skip_hspace(bytes, next);
                let clean = match bytes.get(next) {
                    None | Some(b'\r' | b'\n') => true,
                    Some(&q) if q == quote => {
                        classify_even_quote_suffix_with_following_key(
                            text,
                            next,
                            quote,
                            query_field,
                            !enclosed,
                            &mut memo.quote_closer,
                        ) == PlainQuoteDecision::Close
                    }
                    Some(b',') => {
                        let following = skip_hspace(bytes, next + 1);
                        is_complete_following_quoted_key_at_quote_frame(
                            text,
                            following,
                            query_field,
                            !enclosed,
                            &mut memo.quote_closer,
                        ) || is_non_anchor_logfmt_field_at(text, following)
                    }
                    Some(_) => is_non_anchor_logfmt_field_at(text, next),
                };
                if clean {
                    return structural_close.map(|end| (start, end, false));
                }
                structural_close = None;
                candidate_closed = true;
                fail_closed = true;
                continue;
            }
            let mut next = quote_pos + 1;
            while matches!(bytes.get(next), Some(b'}' | b']' | b')')) {
                next += 1;
            }
            next = skip_hspace(bytes, next);
            if bytes.get(next) == Some(&quote) {
                debug_assert!(next > end);
                end = next;
                continue;
            }
            let decision = classify_even_quote_suffix_with_following_key(
                text,
                quote_pos,
                quote,
                query_field,
                !enclosed,
                &mut memo.quote_closer,
            );
            match decision {
                PlainQuoteDecision::Close => {
                    return structural_close.map(|end| (start, end, false));
                }
                PlainQuoteDecision::DeferSafe => {
                    debug_assert!(next > end);
                    end = next;
                    continue;
                }
                PlainQuoteDecision::Content => {
                    structural_close = None;
                    candidate_closed = true;
                    fail_closed = true;
                    continue;
                }
            }
        }
        if structural_close.is_some() && matches!(b, b'"' | b'\'') {
            let decision = classify_even_quote_suffix_with_following_key(
                text,
                end,
                b,
                query_field,
                !enclosed,
                &mut memo.quote_closer,
            );
            if decision == PlainQuoteDecision::Close {
                return structural_close.map(|end| (start, end, false));
            }
            if decision == PlainQuoteDecision::Content {
                structural_close = None;
                candidate_closed = true;
                fail_closed = true;
            }
            end += 1;
            continue;
        }
        if structural_close.is_some() && b == b'\\' {
            structural_close = None;
            candidate_closed = true;
            fail_closed = true;
            continue;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if next == quote {
                let rem = slashes % 4;
                if oauth_anchor_chain_start(text, end + 1, chain_mode, query_field, memo).is_some()
                {
                    structural_close = None;
                    end -= 1;
                    break;
                }
                if rem == 1 && slashes == 1 {
                    structural_close = None;
                    if escaped_quote_is_closing(text, end + 1) {
                        if end - 1 <= start {
                            return None;
                        }
                        let mut decision = classify_even_quote_suffix_with_following_key(
                            text,
                            end,
                            quote,
                            query_field,
                            !enclosed,
                            &mut memo.quote_closer,
                        );
                        if enclosed
                            && decision == PlainQuoteDecision::Content
                            && matches!(bytes.get(end + 1), Some(b' ' | b'\t'))
                        {
                            let next = skip_hspace(bytes, end + 1);
                            if is_complete_following_quoted_key_at_quote_frame(
                                text,
                                next,
                                query_field,
                                false,
                                &mut memo.quote_closer,
                            ) {
                                decision = PlainQuoteDecision::Close;
                            }
                        }
                        if matches!(bytes.get(end + 1), Some(b'"' | b'\'')) {
                            decision = classify_even_quote_suffix_with_following_key(
                                text,
                                end + 1,
                                bytes[end + 1],
                                query_field,
                                !enclosed,
                                &mut memo.quote_closer,
                            );
                            if decision == PlainQuoteDecision::Content {
                                candidate_closed = true;
                                fail_closed = true;
                                end += 1;
                                continue;
                            }
                        }
                        match decision {
                            PlainQuoteDecision::Close => {
                                end -= 1;
                                break;
                            }
                            PlainQuoteDecision::DeferSafe => {
                                structural_close = Some(end - 1);
                                escaped_quote_content = false;
                            }
                            PlainQuoteDecision::Content => {
                                candidate_closed = true;
                                escaped_quote_content = true;
                            }
                        }
                        end += 1;
                        continue;
                    }
                    if matches!(bytes.get(end + 1), Some(b'}' | b']' | b')')) {
                        structural_close = Some(end - 1);
                        escaped_quote_content = false;
                    } else {
                        candidate_closed = true;
                        escaped_quote_content = true;
                    }
                    end += 1;
                    continue;
                }
                if rem == 1 {
                    let decision = classify_even_quote_suffix(
                        text,
                        end,
                        quote,
                        query_field,
                        &mut memo.quote_closer,
                    );
                    if decision != PlainQuoteDecision::Content {
                        structural_close = None;
                        end -= 1;
                        break;
                    }
                    candidate_closed = true;
                    if matches!(bytes.get(end + 1), Some(b'}' | b']' | b')')) {
                        structural_close = Some(end - 1);
                        escaped_quote_content = false;
                    } else {
                        structural_close = None;
                        escaped_quote_content = true;
                    }
                    end += 1;
                    continue;
                }
                if rem == 3 {
                    let decision = classify_even_quote_suffix(
                        text,
                        end,
                        quote,
                        query_field,
                        &mut memo.quote_closer,
                    );
                    if decision == PlainQuoteDecision::Close {
                        structural_close = None;
                        end -= 1;
                        break;
                    }
                    structural_close =
                        (decision == PlainQuoteDecision::DeferSafe).then_some(end - 1);
                    escaped_quote_content = decision == PlainQuoteDecision::Content;
                    end += 1;
                    continue;
                }
                structural_close = None;
                let decision = classify_even_quote_suffix(
                    text,
                    end,
                    quote,
                    query_field,
                    &mut memo.quote_closer,
                );
                if decision == PlainQuoteDecision::Close {
                    break;
                }
                escaped_quote_content = decision == PlainQuoteDecision::Content;
                end += 1;
                continue;
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                end += c.len_utf8();
                continue;
            }
            continue;
        }
        if b == quote {
            if escaped_quote_content
                && !matches!(bytes.get(end + 1), None | Some(b'\r' | b'\n'))
                && !is_json_outer_quote_closer(text, end, &mut memo.quote_closer)
            {
                // A prior escaped quote was credential content, so this plain
                // quote is malformed sibling/content text, not a proven outer
                // closer. Consume it into the fail-closed walk.
                candidate_closed = true;
                fail_closed = true;
                end += 1;
                continue;
            }
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !escaped_quote_content && !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = if fail_closed {
        end
    } else {
        structural_close.unwrap_or(end)
    };
    (final_end > start).then_some((start, final_end, candidate_closed))
}

/// Whole span of a double-escaped OAuth value. An enclosed value continues to
/// its plain outer quote. An unframed canonical closer may defer to a safe
/// logfmt suffix, which is validated in the same forward pass; ambiguous prose,
/// quotes, or escapes fail closed without rescanning the suffix.
fn oauth_value_span_double_escaped(
    text: &str,
    start: usize,
    quote: u8,
    enclosed: bool,
    query_field: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut cur = start + 3;
    let mut deferred_safe: Option<usize> = None;
    let mut fail_closed = false;
    while cur < limit {
        let b = bytes[cur];
        if matches!(b, b'\r' | b'\n') {
            let end = if fail_closed {
                cur
            } else {
                deferred_safe.unwrap_or(cur)
            };
            return (end > start).then_some((start, end));
        }
        if fail_closed {
            cur += text[cur..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if !enclosed && deferred_safe.is_some() && matches!(b, b' ' | b'\t' | b',' | b';' | b'&') {
            let next = if matches!(b, b' ' | b'\t') {
                skip_hspace(bytes, cur)
            } else {
                skip_hspace(bytes, cur + 1)
            };
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return deferred_safe.map(|end| (start, end));
            }
            if is_non_anchor_logfmt_field_at(text, next) {
                cur = next;
                continue;
            }
            deferred_safe = None;
            fail_closed = true;
            continue;
        }
        if !enclosed && deferred_safe.is_some() && matches!(b, b'"' | b'\'') {
            // A plain quote that closes the enclosing JSON object proves the
            // deferred canonical closer was the frame end, so keep the clean
            // suffix and stop before the outer quote. Any other quote leaves
            // the suffix ambiguous and fails closed through the line.
            if b == quote
                && classify_even_quote_suffix_with_following_key(
                    text,
                    cur,
                    quote,
                    false,
                    true,
                    &mut memo.quote_closer,
                ) == PlainQuoteDecision::Close
            {
                return deferred_safe.map(|end| (start, end));
            }
            deferred_safe = None;
            fail_closed = true;
            continue;
        }
        if !enclosed && deferred_safe.is_some() && b == b'\\' {
            deferred_safe = None;
            fail_closed = true;
            continue;
        }
        if b == b'\\' {
            let run_start = cur;
            while cur < limit && bytes[cur] == b'\\' {
                cur += 1;
            }
            let slashes = cur - run_start;
            if cur >= limit {
                return Some((start, limit));
            }
            let next = bytes[cur];
            if next == quote {
                let rem = slashes % 8;
                if oauth_anchor_chain_start(text, cur + 1, chain_mode, query_field, memo).is_some()
                {
                    let end = if rem == 2 { cur + 1 } else { cur };
                    return (end > start).then_some((start, end));
                }
                if rem == 6 {
                    cur += 1;
                    continue;
                }
                if enclosed {
                    if rem != 2
                        && slashes.is_multiple_of(2)
                        && classify_even_quote_suffix_with_following_key(
                            text,
                            cur,
                            quote,
                            false,
                            true,
                            &mut memo.quote_closer,
                        ) == PlainQuoteDecision::Close
                    {
                        return Some((start, cur));
                    }
                    cur += 1;
                    continue;
                }
                let decision = classify_even_quote_suffix_with_following_key(
                    text,
                    cur,
                    quote,
                    false,
                    true,
                    &mut memo.quote_closer,
                );
                if rem == 2 {
                    match decision {
                        PlainQuoteDecision::Close => return Some((start, cur + 1)),
                        PlainQuoteDecision::DeferSafe => deferred_safe = Some(cur + 1),
                        PlainQuoteDecision::Content => {}
                    }
                    cur += 1;
                    continue;
                }
                if slashes.is_multiple_of(2) && decision == PlainQuoteDecision::Close {
                    return Some((start, cur));
                }
                cur += 1;
                continue;
            }
            continue;
        }
        if b == quote {
            if enclosed
                || oauth_anchor_chain_start(text, cur + 1, chain_mode, query_field, memo).is_some()
                || classify_even_quote_suffix_with_following_key(
                    text,
                    cur,
                    quote,
                    false,
                    true,
                    &mut memo.quote_closer,
                ) == PlainQuoteDecision::Close
            {
                return (cur > start).then_some((start, cur));
            }
            fail_closed = true;
            cur += 1;
            continue;
        }
        cur += text[cur..].chars().next().map_or(1, char::len_utf8);
    }
    let end = if fail_closed {
        limit
    } else {
        deferred_safe.unwrap_or(limit)
    };
    (end > start).then_some((start, end))
}

/// Mask the OAuth credential parameters: the ten documented key spellings,
/// case-insensitively, behind a `=` (query or bare) or `:` (bare, JSON,
/// repr, or escaped) delimiter. The key and delimiter are preserved; the
/// value becomes `***`.
fn mask_oauth_tokens_edits(text: &str, anchors: PreservedAnchors) -> Vec<(usize, usize)> {
    mask_oauth_tokens_edits_into(text, None, anchors)
}

/// `mask_oauth_tokens_edits`, additionally recording the spans whose resolved
/// value frame is quoted, escaped-quoted, doubled-escaped, or wrapper-quoted
/// in `containers`.
pub(super) fn mask_oauth_tokens_edits_into(
    text: &str,
    mut containers: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut memo = AnchorScanMemo::default();
    let mut cursor = 0usize;
    for delim in memchr2_iter(b'=', b':', bytes) {
        if delim < cursor {
            continue;
        }
        let mut name_end = skip_hspace_back(bytes, delim, cursor);
        name_end = skip_quote_frame_back(bytes, name_end, cursor);
        name_end = skip_hspace_back(bytes, name_end, cursor);
        let Some(name_start) = oauth_key_names_ending_at(bytes, name_end, cursor)
            .iter()
            .find_map(|name| {
                let start = ends_with_re_ci(text, name_end, name.as_bytes())?;
                (start >= cursor).then_some(start)
            })
        else {
            continue;
        };
        if !HeaderBoundary::WordByte.admits(bytes, name_start) {
            continue;
        }
        let (frame, i) = oauth_value_frame_after(bytes, delim);
        let query_field = bytes[delim] == b'=';
        let before_name = skip_hspace_back(bytes, name_start, cursor);
        // A direct JSON value has its outer quote immediately before the
        // opener; an embedded parameter inherits the quote before its name.
        let frame_enclosed = match frame {
            OAuthValueFrame::DoubleEscapedQuoted(quote) => {
                matches!(
                    quote_frame_before(bytes, i, cursor),
                    Some((QuoteFrame::Plain(q), _)) if q == quote
                ) || matches!(
                    quote_frame_before(bytes, before_name, cursor),
                    Some((QuoteFrame::Plain(q), _)) if q == quote
                )
            }
            OAuthValueFrame::EscapedQuoted(quote) => {
                matches!(
                    quote_frame_before(bytes, before_name, cursor),
                    Some((QuoteFrame::Escaped(q), _)) if q == quote
                )
            }
            OAuthValueFrame::Unquoted
            | OAuthValueFrame::Quoted(_)
            | OAuthValueFrame::EscapedWrapperQuoted(_) => false,
        };

        let chain_mode = if matches!(frame, OAuthValueFrame::EscapedQuoted(_)) {
            OAuthChainMode::ActiveOwners(anchors)
        } else {
            OAuthChainMode::Standalone
        };
        let Some((value_start, end, _)) = oauth_value_span(
            text,
            i,
            frame,
            query_field,
            frame_enclosed,
            chain_mode,
            &mut memo,
        ) else {
            continue;
        };
        cursor = end;
        let Some((value_start, end)) = checked_auth_span(text, (value_start, end)) else {
            continue;
        };
        edits.push((value_start, end));
        if !matches!(frame, OAuthValueFrame::Unquoted)
            && let Some(containers) = containers.as_deref_mut()
        {
            containers.push((value_start, end));
        }
    }
    let edits = except_correlation_tokens(text, edits);
    if let Some(containers) = containers {
        containers.retain(|&(start, end)| {
            !crate::secret_impl::is_secret_correlation_token(&text[start..end])
        });
    }
    edits
}

pub(super) fn mask_oauth_tokens(text: &str, anchors: PreservedAnchors) -> Cow<'_, str> {
    splice_edits(text, &mask_oauth_tokens_edits(text, anchors), "***")
}

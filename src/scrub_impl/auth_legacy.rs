//! Legacy `Authorization` header value spans, acceptance, fail-closed tails,
//! and the basic auth-header mask.

use memchr::memchr;

use crate::char_class_impl::is_python_space;
use crate::pii_impl::starts_with_re_ci;
use crate::secret_impl;

use super::anchors::{anchor_prefix_end, is_pem_private_key_header_at};
use super::auth_frames::{
    LegacyHeaderFrame, SerializedAuthArray, auth_header_value, bare_scheme_value,
    is_auth_candidate_start, legacy_auth_header_frame, legacy_effective_name_start,
    legacy_header_scheme_frame_parts, legacy_value_is_frame_only, serialized_auth_array_at,
};
use super::auth_strict::{
    auth_bare_query_value_end_with_policy, auth_value_frame_at, glued_adjacent_wrapper_opener,
};
use super::auth_tail::{
    frame_run_content_start, is_auth_value_tail_boundary, is_strict_known_scheme_quote_empty,
    is_strict_known_scheme_quoted_tail_boundary,
};
use super::auth_unknown::{auth_param_quote_frame, non_strict_unknown_scheme_credential};
use super::lexical::{is_auth_value_byte, skip_hspace, skip_quote_frame_back, value_end};
use super::names::{AUTH_SCHEMES, auth_header_scheme_suffix_start};
use super::quote_frames::{
    is_frame_json_outer_quote_closer, is_json_outer_quote_closer, scan_auth_quote_closer,
};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, HeaderValueSite,
    StrictCommaMode, StrictScanContext, TailGuardPolicy, WrapperProvenance, auth_frame_closer_len,
    bare_frame_kind_at,
};
use super::serialized_headers::{ArrayLane, ProsePosition, SerializedArrayDriver};
use super::strict_tail::strict_value_end_scan;

/// Whether `pos` opens a known-scheme legacy header with no credential before
/// its clean record or outer-frame boundary. An unclosed earlier quote must
/// not swallow this empty header and manufacture a fallback-only span.
pub(super) fn legacy_empty_known_scheme_header_at(
    text: &str,
    pos: usize,
    memo: &mut AnchorScanMemo,
) -> bool {
    let Some(header) = legacy_auth_header_frame(text, pos, true) else {
        return false;
    };
    let Some(frame) = legacy_header_scheme_frame_parts(text, header) else {
        return false;
    };
    if matches!(
        text.as_bytes().get(frame.val_start),
        None | Some(b'\r' | b'\n')
    ) {
        return true;
    }
    if let Some((quote_frame, open_len)) = auth_param_quote_frame(text.as_bytes(), frame.val_start)
    {
        return is_strict_known_scheme_quote_empty(
            text,
            frame.val_start + open_len,
            quote_frame,
            frame.val_start,
            BareFrameKind::Colon,
            PreservedAnchors::default(),
            memo,
        );
    }
    matches!(
        text.as_bytes().get(frame.val_start),
        Some(b')' | b']' | b'}' | b'>')
    ) && frame_run_content_start(
        text,
        frame.val_start,
        true,
        StrictScanContext::plain(BareFrameKind::Colon, PreservedAnchors::default()),
        memo,
        None,
    )
    .is_none()
}

fn legacy_empty_chain_verdict(memo: &AnchorScanMemo, pos: usize) -> Option<bool> {
    memo.legacy_empty_chain.get(&pos).copied()
}

fn record_legacy_empty_chain_verdicts(
    memo: &mut AnchorScanMemo,
    positions: impl IntoIterator<Item = usize>,
    verdict: bool,
) {
    for pos in positions {
        memo.legacy_empty_chain.insert(pos, verdict);
    }
}

/// Stack-first visited-offset buffer for the nested empty-header chain walk:
/// ordinary single-anchor values stay inline with no heap allocation, and
/// only a real chain spills into `overflow`.
#[derive(Default)]
struct LegacyChainVisited {
    inline: [usize; 4],
    inline_len: usize,
    overflow: Vec<usize>,
}

impl LegacyChainVisited {
    fn push(&mut self, pos: usize) {
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = pos;
            self.inline_len += 1;
        } else {
            self.overflow.push(pos);
        }
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.inline[..self.inline_len]
            .iter()
            .copied()
            .chain(self.overflow.iter().copied())
    }
}

/// Whether `text[start..]` opens a chain of nested legacy known-scheme
/// headers (optionally through leading nested scheme words or quote frames)
/// that ends in an empty credential, such as adjacent
/// `'Authorization: Bearer 'Authorization: Bearer ` frames. Such frames are
/// not credential material and must not manufacture a fallback span. Verdicts
/// are memoized per chain position only for a traversed nested header frame
/// or a multi-scheme chain, so repeated header candidates in one text walk
/// each suffix once (O(N log N)) while an ordinary single-anchor value stays
/// on the stack and leaves the memo empty.
pub(super) fn legacy_quoted_content_is_empty_header_chain(
    text: &str,
    mut pos: usize,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let mut visited = LegacyChainVisited::default();
    let mut entered_nested_header = false;
    let mut scheme_steps = 0usize;
    let verdict = loop {
        if let Some(cached) = legacy_empty_chain_verdict(memo, pos) {
            break cached;
        }
        if pos >= bytes.len() || matches!(bytes.get(pos), Some(b'\r' | b'\n')) {
            break true;
        }
        let mut skipped = pos;
        while let Some(&b) = bytes.get(skipped) {
            if matches!(
                b,
                b' ' | b'\t' | b'\x0b' | b'\x0c' | 0x1c
                    ..=0x1f
                        | b','
                        | b';'
                        | b':'
                        | b'&'
                        | b')'
                        | b']'
                        | b'}'
                        | b'>'
                        | b'"'
                        | b'\''
                        | b'\\'
                        | b'*'
            ) {
                skipped += 1;
            } else {
                break;
            }
        }
        if skipped > pos {
            visited.push(pos);
            if let Some(cached) = legacy_empty_chain_verdict(memo, skipped) {
                break cached;
            }
            pos = skipped;
            continue;
        }
        if let Some(header) = legacy_auth_header_frame(text, pos, true)
            && let Some(frame) = legacy_header_scheme_frame_parts(text, header)
        {
            entered_nested_header = true;
            visited.push(pos);
            let value = frame.val_start;
            if matches!(bytes.get(value), None | Some(b'\r' | b'\n')) {
                break true;
            }
            if let Some((quote_frame, open_len)) = auth_param_quote_frame(bytes, value) {
                visited.push(value);
                if is_strict_known_scheme_quote_empty(
                    text,
                    value + open_len,
                    quote_frame,
                    value,
                    BareFrameKind::Colon,
                    PreservedAnchors::default(),
                    memo,
                ) {
                    break true;
                }
                if value + open_len <= pos {
                    break false;
                }
                pos = value + open_len;
                continue;
            }
            if matches!(bytes.get(value), Some(b')' | b']' | b'}' | b'>'))
                && frame_run_content_start(
                    text,
                    value,
                    true,
                    StrictScanContext::plain(BareFrameKind::Colon, PreservedAnchors::default()),
                    memo,
                    None,
                )
                .is_none()
            {
                break true;
            }
            if value <= pos {
                break false;
            }
            pos = value;
            continue;
        }
        let Some(scheme_end) = AUTH_SCHEMES.iter().find_map(|scheme| {
            let end = starts_with_re_ci(text, pos, scheme)?;
            matches!(bytes.get(end), Some(b' ' | b'\t')).then_some(end)
        }) else {
            break false;
        };
        scheme_steps += 1;
        visited.push(pos);
        let next = skip_hspace(bytes, scheme_end);
        if next <= pos {
            break false;
        }
        pos = next;
    };
    if entered_nested_header || scheme_steps > 1 {
        record_legacy_empty_chain_verdicts(memo, visited.iter(), verdict);
    }
    verdict
}

/// Whether a legacy candidate fragment is only record punctuation, whitespace,
/// quotes, backslashes, or redaction stars, with no credential material of its
/// own.
fn legacy_span_is_structural_only(slice: &str) -> bool {
    slice.chars().all(|c| {
        is_python_space(c)
            || matches!(
                c,
                ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>' | '"' | '\'' | '\\' | '*'
            )
    })
}

/// Check a candidate legacy span against the nested empty-header contract so a
/// punctuation-only prefix ending at an empty known-scheme header stays
/// untouched.
fn legacy_accept_span(
    text: &str,
    start: usize,
    end: usize,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    if end <= start {
        return None;
    }
    if legacy_span_is_structural_only(&text[start..end])
        && legacy_quoted_content_is_empty_header_chain(text, end, memo)
    {
        return None;
    }
    Some((start, end))
}

/// The fail-closed end of a malformed legacy auth value from `scan_from`.
/// Uses the comma-OWS list walker so a quote pair, closer run, or compact list
/// tail is masked whole while a clean field, record tail, or anchor still ends
/// the span.
fn legacy_fail_closed_end(
    text: &str,
    scan_from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    if legacy_empty_known_scheme_header_at(text, scan_from, memo) {
        return scan_from;
    }
    strict_value_end_scan(
        text,
        scan_from,
        StrictCommaMode::LegacyCommaOwsList,
        None,
        None,
        StrictScanContext::plain(BareFrameKind::from_query_field(query_field), anchors),
        memo,
    )
}

/// Continue a malformed legacy quoted/closer tail past a leading quote run so a
/// desynchronized quote cannot stop the fail-closed scan before its content.
pub(super) fn legacy_quoted_fail_closed_end(
    text: &str,
    start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    let end = legacy_fail_closed_end(text, start, query_field, anchors, memo);
    if end != start {
        return end;
    }
    let bytes = text.as_bytes();
    let mut from = start;
    while matches!(bytes.get(from), Some(b'"' | b'\'' | b'\\'))
        && !is_json_outer_quote_closer(text, from, &mut memo.quote_closer)
    {
        from += 1;
    }
    if from > start {
        legacy_fail_closed_end(text, from, query_field, anchors, memo)
    } else {
        end
    }
}

/// Whether the nested-scheme continuation at `start` is an ordinary bare
/// token ending at a clean boundary, so the legacy grammar keeps its historical
/// single-token span instead of extending across a nested scheme's token.
fn legacy_bare_token_ends_cleanly(
    text: &str,
    start: usize,
    query_field: bool,
    stop_at_amp: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    if matches!(
        bytes.get(start),
        None | Some(
            b' ' | b'\t'
                | b'\r'
                | b'\n'
                | b','
                | b';'
                | b'"'
                | b'\''
                | b'\\'
                | b')'
                | b']'
                | b'}'
                | b'>'
                | b'&'
        )
    ) {
        return false;
    }
    let Some((run_start, run_end)) = value_end(text, start, is_auth_value_byte) else {
        return false;
    };
    let Some(mut end) = anchor_prefix_end(text, run_start, run_end, anchors, query_field, memo)
    else {
        return false;
    };
    let clamped = end < run_end;
    if stop_at_amp {
        end = memchr(b'&', &bytes[run_start..end]).map_or(end, |rel| run_start + rel);
    }
    clamped
        || end < run_end
        || is_auth_value_tail_boundary(
            text,
            end,
            BareFrameKind::from_query_field(query_field),
            anchors,
            TailGuardPolicy::None,
            memo,
        )
}

/// The credential value span after a legacy header scheme (or nested scheme) at
/// `start`, or `None` for a genuine empty frame / no credential. A quoted
/// value masks through its clean closer or fails closed when the closer is
/// malformed/glued; a bare single token keeps its clean boundary (ordinary
/// trailing prose, record punctuation, and anchors), while malformed punctuation
/// or quote-led tails mask through the record boundary.
pub(super) fn legacy_auth_value_span(
    text: &str,
    start: usize,
    query_field: bool,
    stop_at_amp: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if legacy_quoted_content_is_empty_header_chain(text, start, memo)
        || (bytes[start..].starts_with(b"***")
            && legacy_quoted_content_is_empty_header_chain(text, start + 3, memo))
    {
        return None;
    }
    let mut current = start;
    let mut nested_scheme_end: Option<usize> = None;
    loop {
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, current) {
            let value = current + open_len;
            if legacy_quoted_content_is_empty_header_chain(text, value, memo) {
                return nested_scheme_end.map(|end| (start, end));
            }
            if is_strict_known_scheme_quote_empty(
                text,
                value,
                frame,
                start,
                BareFrameKind::from_query_field(query_field),
                anchors,
                memo,
            ) {
                return nested_scheme_end.map(|end| (start, end));
            }
            match scan_auth_quote_closer(text, value, frame, query_field, &mut memo.quote_closer) {
                AuthQuoteCloser::Closed(closer) => {
                    let closer_end = closer + auth_frame_closer_len(frame);
                    if is_strict_known_scheme_quoted_tail_boundary(
                        text,
                        closer_end,
                        BareFrameKind::from_query_field(query_field),
                        anchors,
                        memo,
                    ) || is_frame_json_outer_quote_closer(
                        text,
                        closer_end,
                        frame,
                        &mut memo.quote_closer,
                    ) {
                        return (start < closer_end).then_some((start, closer_end));
                    }
                    let end =
                        legacy_quoted_fail_closed_end(text, closer_end, query_field, anchors, memo);
                    return (start < end).then_some((start, end));
                }
                AuthQuoteCloser::MalformedAt(pos)
                    if is_frame_json_outer_quote_closer(
                        text,
                        pos,
                        frame,
                        &mut memo.quote_closer,
                    ) =>
                {
                    return (start < pos).then_some((start, pos));
                }
                _ => {
                    let content = frame_run_content_start(
                        text,
                        value,
                        true,
                        StrictScanContext::plain(
                            BareFrameKind::from_query_field(query_field),
                            anchors,
                        ),
                        memo,
                        None,
                    )
                    .unwrap_or(value);
                    if legacy_quoted_content_is_empty_header_chain(text, content, memo) {
                        return nested_scheme_end.map(|end| (start, end));
                    }
                    let end =
                        legacy_quoted_fail_closed_end(text, content, query_field, anchors, memo);
                    return legacy_accept_span(text, start, end, memo);
                }
            }
        }
        let Some((run_start, run_end)) = value_end(text, current, is_auth_value_byte) else {
            let end = legacy_fail_closed_end(text, current, query_field, anchors, memo);
            return legacy_accept_span(text, start, end, memo);
        };
        let mut end = anchor_prefix_end(text, run_start, run_end, anchors, query_field, memo)?;
        let clamped = end < run_end;
        if stop_at_amp {
            end = memchr(b'&', &bytes[run_start..end]).map_or(end, |rel| run_start + rel);
        }
        if clamped || end < run_end {
            return legacy_accept_span(text, start, end, memo);
        }
        if end < bytes.len()
            && matches!(bytes[end], b' ' | b'\t')
            && let Some(scheme_start) = auth_header_scheme_suffix_start(text, current, end)
            && scheme_start > current
        {
            let end = legacy_fail_closed_end(text, scheme_start, query_field, anchors, memo);
            return legacy_accept_span(text, start, end, memo);
        }
        if end < bytes.len()
            && matches!(bytes[end], b' ' | b'\t')
            && AUTH_SCHEMES
                .iter()
                .any(|scheme| bytes[current..end].eq_ignore_ascii_case(scheme))
        {
            let next = skip_hspace(bytes, end);
            if next < bytes.len() && !matches!(bytes[next], b'\r' | b'\n') {
                let clean_empty_frame = matches!(bytes[next], b')' | b']' | b'}' | b'>' | b'&')
                    && frame_run_content_start(
                        text,
                        next,
                        true,
                        StrictScanContext::plain(
                            BareFrameKind::from_query_field(query_field),
                            anchors,
                        ),
                        memo,
                        None,
                    )
                    .is_none();
                if !clean_empty_frame
                    && !legacy_bare_token_ends_cleanly(
                        text,
                        next,
                        query_field,
                        stop_at_amp,
                        anchors,
                        memo,
                    )
                {
                    nested_scheme_end = Some(end);
                    current = next;
                    continue;
                }
            }
        }
        if legacy_value_is_frame_only(&text[current..end])
            && let Some(content) = frame_run_content_start(
                text,
                current,
                true,
                StrictScanContext::plain(BareFrameKind::from_query_field(query_field), anchors),
                memo,
                None,
            )
        {
            if legacy_quoted_content_is_empty_header_chain(text, content, memo) {
                return None;
            }
            let end = legacy_quoted_fail_closed_end(text, content, query_field, anchors, memo);
            return legacy_accept_span(text, start, end, memo);
        }
        if is_auth_value_tail_boundary(
            text,
            end,
            BareFrameKind::from_query_field(query_field),
            anchors,
            TailGuardPolicy::None,
            memo,
        ) {
            return legacy_accept_span(text, start, end, memo);
        }
        let end = legacy_quoted_fail_closed_end(text, end, query_field, anchors, memo);
        return legacy_accept_span(text, start, end, memo);
    }
}

/// One header frame's credential value at `pos`, or `None`: one of `names`
/// (case-insensitive) behind an optional quote frame, `[ \t]*`, one of
/// `delimiters`, `[ \t]*`, an optional quote frame, one of [`AUTH_SCHEMES`],
/// `[ \t]+`, and the value. A scheme-less `Authorization: ""secret` empty
/// quote frame with glued content also fails closed, while a genuine empty
/// quote frame stays untouched.
pub(super) fn header_scheme_value(
    text: &str,
    header: LegacyHeaderFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let query_field = header.delimiter == b'=';
    if let Some(frame) = legacy_header_scheme_frame_parts(text, header) {
        if is_pem_private_key_header_at(bytes, frame.val_start) {
            return None;
        }
        return legacy_auth_value_span(
            text,
            frame.val_start,
            query_field,
            query_field && !frame.value_is_quoted,
            anchors,
            memo,
        );
    }
    let raw = header.value_raw_start;
    if let Some((frame, open_len)) = auth_param_quote_frame(bytes, raw)
        && let Some((closer_frame, closer_len)) = auth_param_quote_frame(bytes, raw + open_len)
        && closer_frame == frame
    {
        let after_open = raw + open_len;
        if is_strict_known_scheme_quote_empty(
            text,
            after_open,
            frame,
            raw,
            BareFrameKind::from_query_field(query_field),
            anchors,
            memo,
        ) {
            return None;
        }
        let closer_end = after_open + closer_len;
        let end = legacy_quoted_fail_closed_end(text, closer_end, query_field, anchors, memo);
        return (raw < end).then_some((raw, end));
    }
    legacy_unknown_scheme_header_value(text, header, anchors, memo)
}

/// The non-strict unknown-scheme fallback for a legacy `auth_headers` frame.
fn legacy_unknown_scheme_header_value(
    text: &str,
    header: LegacyHeaderFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let name_start = legacy_effective_name_start(bytes, header.name_start);
    let frame_at = auth_value_frame_at(
        text,
        name_start,
        header.delimiter_pos,
        header.key_had_closing_quote,
        memo,
    );
    let bare_kind = bare_frame_kind_at(
        bytes,
        name_start,
        header.delimiter_pos,
        header.key_had_closing_quote,
    );
    let frame_start = if header.key_had_closing_quote {
        skip_quote_frame_back(bytes, name_start, 0)
    } else {
        name_start
    };
    let mut frame = frame_at.frame;
    let mut value_start = frame_at.value_start;
    if let Some((resolved_frame, resolved_start, _)) =
        glued_adjacent_wrapper_opener(text, frame_at, frame_start, bare_kind, anchors, memo)
    {
        frame = resolved_frame;
        value_start = resolved_start;
    } else if frame_at.empty_wrapper_closer {
        return None;
    }
    let site = HeaderValueSite {
        value_start,
        raw_value_start: frame_at.raw_value_start,
        frame_start,
        frame,
        key_had_closing_quote: header.key_had_closing_quote,
        bare_kind,
        wrapper: WrapperProvenance::from_parts(None, frame_at.enclosing_wrapper),
    };
    let (start, end) = non_strict_unknown_scheme_credential(text, site, anchors, memo)?;
    let end = match site.frame {
        AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp() => {
            auth_bare_query_value_end_with_policy(
                text,
                start,
                end,
                kind,
                anchors,
                TailGuardPolicy::None,
                memo,
            )
        }
        _ => end,
    };
    if end <= start || secret_impl::is_secret_correlation_token(&text[start..end]) {
        return None;
    }
    Some((start, end))
}

/// Mask `Authorization` header credentials and standalone
/// `Bearer`/`Token`/`Basic` credentials. One pass; only the value is
/// replaced, so `Authorization: Bearer <jwt>` becomes
/// `Authorization: Bearer ***` (which is also why this rule must run
/// BEFORE `jwt_tokens`).
pub(super) fn mask_auth_headers_edits(
    text: &str,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let mut driver = SerializedArrayDriver::new(ArrayLane::AuthBasic, anchors, false);
    let mut pos = 0usize;
    while pos < text.len() {
        driver.flush_before(pos);
        let prose_pos = driver.step_prose(pos, text);
        let prose_bounds = match prose_pos {
            ProsePosition::Span(span) => Some(span),
            ProsePosition::Jump(next) => {
                pos = next;
                continue;
            }
            ProsePosition::Unbounded | ProsePosition::OutsideUnclosedNested => None,
        };
        let candidate = is_auth_candidate_start(text.as_bytes()[pos]);
        let array_match = if candidate {
            serialized_auth_array_at(text, pos)
        } else {
            None
        };
        if let Some(SerializedAuthArray::Deep {
            mut encoding,
            bracket_pos,
        }) = array_match
            && let Some((active_arity, active_stride)) = prose_bounds
                .map(|span| (span.embedded_arity, span.embedded_stride))
                .filter(|&(arity, _)| arity >= 3)
                .or_else(|| driver.encoded_deep_shape(text, pos))
            && encoding.arity() == active_arity
        {
            encoding.set_stride(active_stride);
            let outcome = driver.deep_array(text, bracket_pos, encoding);
            debug_assert!(!outcome.has_prose_element || ArrayLane::AuthBasic.is_reentry());
            pos = driver.next_cursor(&outcome, bracket_pos, outcome.emitted_any);
            continue;
        }
        if let Some(SerializedAuthArray::Bounded {
            key_frame,
            bracket_pos,
        }) = array_match
        {
            let outcome = driver.legacy_array(text, bracket_pos, key_frame);
            debug_assert!(!outcome.has_prose_element || ArrayLane::AuthBasic.is_reentry());
            pos = driver.next_cursor(&outcome, bracket_pos, true);
            continue;
        }
        if matches!(prose_pos, ProsePosition::OutsideUnclosedNested) {
            pos += 1;
            continue;
        }
        let (scan_text, scan_memo) = driver.scalar_input(text, prose_bounds);
        let scalar_span = if candidate {
            auth_header_value(scan_text, pos, anchors, scan_memo)
                .or_else(|| bare_scheme_value(scan_text, pos, anchors, scan_memo))
        } else {
            None
        };
        if let Some((mut start, mut end)) = scalar_span {
            if let Some(span) = prose_bounds {
                let bytes = text.as_bytes();
                let string_end = if span.encoded {
                    driver
                        .clamp_encoded_frame_end(text, start, pos, prose_bounds)
                        .map_or(span.content_end, |encoded| encoded.min(span.content_end))
                } else {
                    span.content_end
                };
                end = end.min(string_end);
                // Do not detach a trailing escape introducer from its escaped
                // character, or the replacement would leave an unescaped quote.
                if end > start && end < string_end && bytes[end - 1] == b'\\' {
                    end += text[end..].chars().next().map_or(0, char::len_utf8);
                }
                while start > span.content_start && bytes[start - 1] == b'\\' {
                    start -= 1;
                }
            }
            if end > start {
                driver.push_scalar((start, end));
                pos = end;
            } else {
                pos += 1;
            }
        } else {
            pos += 1;
        }
    }
    driver.finish(text, None)
}

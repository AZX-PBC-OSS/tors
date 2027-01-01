//! JSON/quote framing closure: even-quote suffix classification, sibling
//! validation, quote-closer scanning, and quote-closer memo methods.

use crate::char_class_impl::is_python_space;

use super::auth_frames::is_non_anchor_logfmt_field_at;
use super::auth_tail::{
    is_complete_following_quoted_key, is_strict_structural_quoted_tail_boundary,
};
use super::framing::{
    EvenQuoteSuffixMode, WrapperArrayTail, classify_array_element_quote_suffix,
    following_quoted_key_value_start, following_quoted_key_value_starts, is_json_any_quote_tail,
    is_json_element_boundary, is_json_enclosing_quote_tail, is_strict_nonempty_eq_field_at,
    json_number_end, json_string_content_is_valid, wrapper_json_array_tail_with_stride,
    wrapper_json_object_tail_with_stride, wrapper_json_outer_closer_at,
    wrapper_json_string_end_with_stride,
};
use super::lexical::{
    QuoteFrame, quote_frame_at, skip_hspace, skip_json_ws, skip_serialized_json_ws,
};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFrameKind, NextPlainQuoteMemo,
    PlainQuoteDecision, QuoteCloserMemo, QuoteCloserSlot, WrapperArrayTailSlot,
    auth_frame_closer_len, auth_frame_quote,
};

/// Whether `key_pos` opens a quoted sibling key whose value closes cleanly.
pub(super) fn is_complete_following_quoted_key_at_quote_frame(
    text: &str,
    key_pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let Some((frame, len)) = quote_frame_at(bytes, key_pos) else {
        return false;
    };
    if following_key_plain_only && !matches!(frame, QuoteFrame::Plain(_)) {
        return false;
    }
    if memo.in_following_key_lookahead {
        return following_quoted_key_value_start(bytes, key_pos + len).is_some();
    }
    let mut anchor_memo = AnchorScanMemo {
        quote_closer: *memo,
        ..AnchorScanMemo::default()
    };
    let result = is_complete_following_quoted_key(
        text,
        key_pos + len,
        BareFrameKind::from_query_field(query_field),
        &mut anchor_memo,
    );
    *memo = anchor_memo.quote_closer;
    result
}

/// Classify the suffix of a quote that follows an even backslash run.
///
/// The decision separates a true outer container closer from a quote that is
/// inner credential content and from one that is safe only if no later plain
/// quote closes the container.
pub(super) fn classify_even_quote_suffix(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    classify_even_quote_suffix_impl(
        text,
        quote_pos,
        quote,
        query_field,
        false,
        EvenQuoteSuffixMode::Standard,
        memo,
    )
}

/// [`classify_even_quote_suffix`] for an escaped-quote frame that can nest a
/// JSON string inside an outer JSON string, where a bracket run may close the
/// inner element before an enclosing quote of the same spelling.
pub(super) fn classify_escaped_even_quote_suffix(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    classify_even_quote_suffix_impl(
        text,
        quote_pos,
        quote,
        query_field,
        false,
        EvenQuoteSuffixMode::EscapedContainer,
        memo,
    )
}

/// The end offset of a JSON string element opened by the quote frame at `pos`,
/// or `None` when it is escaped-when-plain-is-required, malformed, or unclosed
/// on the line.
pub(super) fn json_quoted_element_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let (quote_frame, len) = quote_frame_at(bytes, pos)?;
    if following_key_plain_only && !matches!(quote_frame, QuoteFrame::Plain(_)) {
        return None;
    }
    let (frame, quote) = match quote_frame {
        QuoteFrame::Plain(quote) => (AuthValueFrame::Quoted(quote), quote),
        QuoteFrame::Escaped(quote) => (AuthValueFrame::EscapedQuoted(quote), quote),
    };
    let previous = memo.in_following_key_lookahead;
    memo.in_following_key_lookahead = true;
    let content_start = pos + len;
    let closer = memo.find(text, content_start, frame, query_field);
    memo.in_following_key_lookahead = previous;
    let closer = closer?;
    json_string_content_is_valid(bytes, content_start, closer, quote)
        .then_some(closer + auth_frame_closer_len(frame))
}

/// Whether the same-arity delimiter ending at `quote_pos` is the wrapper's
/// outermost closer: EOF/EOL, a JSON outer quote closer at the delimiter,
/// or a strictly decreasing chain of shallower closing quote markers reaching
/// a JSON sibling or closing brace.
pub(super) fn wrapper_closer_is_strong(
    text: &str,
    quote_pos: usize,
    quote: u8,
    wrapper_slashes: usize,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    if is_json_outer_quote_closer(text, quote_pos, memo)
        || wrapper_json_outer_closer_at(text, quote_pos, quote, wrapper_slashes, memo)
    {
        return true;
    }
    let mut at = quote_pos + 1;
    let mut arity = wrapper_slashes;
    let mut crossed_closers = false;
    loop {
        if at >= bytes.len() || matches!(bytes[at], b'\r' | b'\n') {
            return !crossed_closers;
        }
        if bytes[at] != b'\\' && bytes[at] != quote {
            if !matches!(bytes[at], b'}' | b']' | b')') {
                return false;
            }
            crossed_closers = true;
            while matches!(bytes.get(at), Some(b'}' | b']' | b')')) {
                at += 1;
            }
            at = skip_serialized_json_ws(bytes, at, arity);
            continue;
        }
        crossed_closers = false;
        let mut run_end = at;
        while run_end < bytes.len() && bytes[run_end] == b'\\' {
            run_end += 1;
        }
        if bytes.get(run_end) != Some(&quote) {
            return false;
        }
        let marker_arity = run_end - at;
        if marker_arity >= arity {
            return false;
        }
        if if marker_arity < 2 {
            is_json_outer_quote_closer(text, run_end, memo)
        } else {
            wrapper_json_outer_closer_at(text, run_end, quote, marker_arity, memo)
        } {
            return true;
        }
        at = run_end + 1;
        arity = marker_arity;
    }
}

/// Start of a validated serialized outer-quote delimiter containing
/// `backslash_pos`, preserving the whole escape run.
pub(super) fn serialized_outer_quote_run_start(
    text: &str,
    backslash_pos: usize,
    floor: usize,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut run_start = backslash_pos;
    while run_start > floor && bytes[run_start - 1] == b'\\' {
        run_start -= 1;
    }
    let mut quote_pos = backslash_pos;
    while bytes.get(quote_pos) == Some(&b'\\') {
        quote_pos += 1;
    }
    let quote = match bytes.get(quote_pos) {
        Some(&quote @ (b'"' | b'\'')) => quote,
        _ => return None,
    };
    let slashes = quote_pos - run_start;
    if slashes.is_multiple_of(2) {
        return None;
    }
    wrapper_closer_is_strong(text, quote_pos, quote, slashes, memo).then_some(run_start)
}

/// The end offset of one complete strict JSON value starting at `pos`, or
/// `None` when it is malformed. Containers use an explicit stack rather than
/// recursion so untrusted nested input cannot exhaust the call stack; scalar
/// values reuse the existing string and number scanners. The caller validates
/// the following tail.
pub(super) fn strict_json_value_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    allow_escaped_ws: bool,
    memo: &mut QuoteCloserMemo,
    mut recorder: Option<&mut StrictSiblingRecorder<'_>>,
) -> Option<usize> {
    let base = recorder
        .as_deref()
        .map_or(0, |recorder| recorder.frame_mark());
    let result = strict_json_value_end_inner(
        text,
        pos,
        query_field,
        following_key_plain_only,
        allow_escaped_ws,
        memo,
        recorder.as_deref_mut(),
    );
    if result.is_none()
        && let Some(recorder) = recorder
    {
        recorder.truncate_frames(base);
    }
    result
}

pub(super) fn strict_json_value_end_inner(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    allow_escaped_ws: bool,
    memo: &mut QuoteCloserMemo,
    mut recorder: Option<&mut StrictSiblingRecorder<'_>>,
) -> Option<usize> {
    const VALUE: u8 = 0;
    const VALUE_OR_CLOSE: u8 = 1;
    const KEY_OR_CLOSE: u8 = 2;
    const KEY: u8 = 3;
    const COMMA_OR_CLOSE: u8 = 5;

    let bytes = text.as_bytes();
    let mut stack: Vec<(u8, usize)> = Vec::new();
    if let Some(recorder) = recorder.as_deref_mut() {
        recorder.record(pos);
    }
    let mut i = skip_json_ws(bytes, pos, allow_escaped_ws);
    let mut state = VALUE;
    loop {
        if let Some(recorder) = recorder.as_deref_mut() {
            recorder.record(i);
        }
        match state {
            VALUE => {
                i = skip_json_ws(bytes, i, allow_escaped_ws);
                match bytes.get(i) {
                    Some(b'{') => {
                        let mark = recorder
                            .as_deref()
                            .map_or(0, |recorder| recorder.frame_mark());
                        stack.push((b'{', mark));
                        i += 1;
                        state = KEY_OR_CLOSE;
                    }
                    Some(b'[') => {
                        let mark = recorder
                            .as_deref()
                            .map_or(0, |recorder| recorder.frame_mark());
                        stack.push((b'[', mark));
                        i += 1;
                        state = VALUE_OR_CLOSE;
                    }
                    Some(b'"' | b'\'' | b'\\') => {
                        let plain_only = following_key_plain_only && stack.is_empty();
                        let end = json_quoted_element_end(text, i, query_field, plain_only, memo)?;
                        i = end;
                        if stack.is_empty() {
                            return Some(i);
                        }
                        state = COMMA_OR_CLOSE;
                    }
                    _ => {
                        let mut end = None;
                        for literal in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
                        {
                            if bytes.get(i..).is_some_and(|tail| tail.starts_with(literal)) {
                                end = Some(i + literal.len());
                                break;
                            }
                        }
                        let end = end.or_else(|| json_number_end(bytes, i))?;
                        i = end;
                        if stack.is_empty() {
                            return Some(i);
                        }
                        state = COMMA_OR_CLOSE;
                    }
                }
            }
            VALUE_OR_CLOSE => {
                i = skip_json_ws(bytes, i, allow_escaped_ws);
                if bytes.get(i) == Some(&b']') {
                    let mark = stack.last().map(|&(_, mark)| mark);
                    if let Some(recorder) = recorder.as_deref_mut() {
                        recorder.record(i);
                        recorder.record_frame_start(i);
                        if let Some(mark) = mark {
                            recorder.close_container(mark, i);
                        }
                    }
                    stack.pop();
                    i += 1;
                    if let Some(recorder) = recorder.as_deref_mut() {
                        recorder.record(i);
                    }
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                } else {
                    state = VALUE;
                }
            }
            KEY_OR_CLOSE => {
                i = skip_json_ws(bytes, i, allow_escaped_ws);
                if bytes.get(i) == Some(&b'}') {
                    let mark = stack.last().map(|&(_, mark)| mark);
                    if let Some(recorder) = recorder.as_deref_mut() {
                        recorder.record(i);
                        recorder.record_frame_start(i);
                        if let Some(mark) = mark {
                            recorder.close_container(mark, i);
                        }
                    }
                    stack.pop();
                    i += 1;
                    if let Some(recorder) = recorder.as_deref_mut() {
                        recorder.record(i);
                    }
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                } else {
                    state = KEY;
                }
            }
            KEY => {
                i = skip_json_ws(bytes, i, allow_escaped_ws);
                let (frame, len) = quote_frame_at(bytes, i)?;
                let plain_only = following_key_plain_only && stack.len() == 1;
                if plain_only && !matches!(frame, QuoteFrame::Plain(_)) {
                    return None;
                }
                let mut found = false;
                following_quoted_key_value_starts(
                    bytes,
                    i + len,
                    allow_escaped_ws,
                    |value_start| {
                        i = value_start;
                        found = true;
                        true
                    },
                );
                if !found {
                    return None;
                }
                state = VALUE;
            }
            COMMA_OR_CLOSE => {
                let raw = i;
                i = skip_json_ws(bytes, i, allow_escaped_ws);
                if let Some(recorder) = recorder.as_deref_mut() {
                    recorder.record_frame_start(raw);
                    if i != raw {
                        recorder.record_frame_start(i);
                    }
                    recorder.record(i);
                }
                match (stack.last().map(|&(open, _)| open), bytes.get(i)) {
                    (Some(b'['), Some(b',')) => {
                        if let Some(recorder) = recorder.as_deref_mut() {
                            recorder.record(i);
                        }
                        i += 1;
                        if let Some(recorder) = recorder.as_deref_mut() {
                            recorder.record(i);
                        }
                        state = VALUE;
                    }
                    (Some(b'['), Some(b']')) | (Some(b'{'), Some(b'}')) => {
                        let mark = stack.last().map(|&(_, mark)| mark);
                        if let Some(recorder) = recorder.as_deref_mut() {
                            recorder.record(i);
                            if let Some(mark) = mark {
                                recorder.close_container(mark, i);
                            }
                        }
                        stack.pop();
                        i += 1;
                        if let Some(recorder) = recorder.as_deref_mut() {
                            recorder.record(i);
                        }
                        if stack.is_empty() {
                            return Some(i);
                        }
                    }
                    (Some(b'{'), Some(b',')) => {
                        if let Some(recorder) = recorder.as_deref_mut() {
                            recorder.record(i);
                        }
                        i += 1;
                        if let Some(recorder) = recorder.as_deref_mut() {
                            recorder.record(i);
                        }
                        state = KEY;
                    }
                    _ => return None,
                }
            }
            _ => unreachable!("strict JSON scanner state"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum QuotedKeyMemberMode {
    PlainOnly,
    Representation,
}

#[derive(Clone, Copy)]
pub(super) struct StrictSiblingFlags {
    pub(super) quoted_key_members: QuotedKeyMemberMode,
    pub(super) allow_escaped_ws: bool,
}

impl StrictSiblingFlags {
    pub(super) const REPRESENTATION: Self = Self {
        quoted_key_members: QuotedKeyMemberMode::Representation,
        allow_escaped_ws: false,
    };
    pub(super) const PLAIN_ONLY: Self = Self {
        quoted_key_members: QuotedKeyMemberMode::PlainOnly,
        allow_escaped_ws: false,
    };
}

/// The end offset of one strict JSON quoted key/value member (`"k": <val>`) at
/// `pos`, or `None`.
pub(super) fn strict_json_quoted_member_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    flags: StrictSiblingFlags,
    memo: &mut QuoteCloserMemo,
    mut recorder: Option<&mut StrictSiblingRecorder<'_>>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let i = skip_json_ws(bytes, pos, flags.allow_escaped_ws);
    let (frame, len) = quote_frame_at(bytes, i)?;
    let allowed = match flags.quoted_key_members {
        QuotedKeyMemberMode::PlainOnly => matches!(frame, QuoteFrame::Plain(_)),
        QuotedKeyMemberMode::Representation => {
            !following_key_plain_only || matches!(frame, QuoteFrame::Plain(_))
        }
    };
    if !allowed {
        return None;
    }
    let mut found = None;
    following_quoted_key_value_starts(bytes, i + len, flags.allow_escaped_ws, |value_start| {
        if let Some(end) = strict_json_value_end(
            text,
            value_start,
            query_field,
            false,
            flags.allow_escaped_ws,
            memo,
            recorder.as_deref_mut(),
        ) {
            found = Some(end);
            true
        } else {
            false
        }
    });
    found
}

/// The end offset of one strict sibling item at `pos`: either a quoted
/// key/value member or one standalone JSON value.
pub(super) fn strict_json_sibling_item_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    flags: StrictSiblingFlags,
    memo: &mut QuoteCloserMemo,
    mut recorder: Option<&mut StrictSiblingRecorder<'_>>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let i = skip_json_ws(bytes, pos, flags.allow_escaped_ws);
    if let Some(end) = strict_json_quoted_member_end(
        text,
        i,
        query_field,
        following_key_plain_only,
        flags,
        memo,
        recorder.as_deref_mut(),
    ) {
        return Some(end);
    }
    strict_json_value_end(
        text,
        i,
        query_field,
        following_key_plain_only,
        flags.allow_escaped_ws,
        memo,
        recorder,
    )
}

/// Whether `pos` after a comma opens a quoted `"key": value` member whose
/// tail is clean. Standalone quoted strings are not siblings here, and inside
/// an unclosed outer wrapper inner quoted key/value pairs are payload rather
/// than outer JSON siblings.
pub(super) fn is_quoted_key_member_sibling(
    text: &str,
    pos: usize,
    query_field: bool,
    plain_only: bool,
    full_sibling_tail: bool,
    wrapper: Option<QuoteFrame>,
    memo: &mut QuoteCloserMemo,
) -> bool {
    if wrapper.is_some() {
        return false;
    }
    let bytes = text.as_bytes();
    let i = skip_hspace(bytes, pos);
    let Some((frame, len)) = quote_frame_at(bytes, i) else {
        return false;
    };
    if plain_only && !matches!(frame, QuoteFrame::Plain(_)) {
        return false;
    }
    let mut member_end = None;
    following_quoted_key_value_starts(bytes, i + len, false, |value_start| {
        if let Some(end) = strict_json_value_end(
            text,
            value_start,
            query_field,
            plain_only,
            false,
            memo,
            None,
        ) {
            member_end = Some(end);
            true
        } else {
            false
        }
    });
    let Some(member_end) = member_end else {
        return false;
    };
    if full_sibling_tail {
        is_strict_json_sibling_sequence_tail(
            text,
            member_end,
            query_field,
            plain_only,
            StrictSiblingFlags::REPRESENTATION,
            false,
            memo,
        )
    } else {
        is_strict_json_sibling_delimiter_tail(text, member_end)
    }
}

/// Whether the completed strict JSON sibling item ending at `end` is
/// followed by a clean sibling delimiter. The following record tail belongs
/// to later fields and is not part of this decision.
pub(super) fn is_strict_json_sibling_delimiter_tail(text: &str, end: usize) -> bool {
    let bytes = text.as_bytes();
    let i = skip_hspace(bytes, end);
    if i >= bytes.len() || matches!(bytes[i], b'\r' | b'\n' | b',') {
        return true;
    }
    match bytes[i] {
        b')' | b']' | b'}' | b'>' => {
            let mut k = i;
            while matches!(bytes.get(k), Some(b')' | b']' | b'}' | b'>')) {
                k += 1;
            }
            let after = skip_hspace(bytes, k);
            after >= bytes.len()
                || matches!(bytes[after], b'\r' | b'\n' | b',')
                || (matches!(bytes[after], b'"' | b'\'') && is_json_any_quote_tail(bytes, after))
        }
        b'"' | b'\'' => is_json_any_quote_tail(bytes, i),
        _ => false,
    }
}

/// Whether `pos` opens one complete strict JSON sibling item followed by a
/// clean sibling delimiter. List-continuation callers use this to decide
/// whether a comma terminates the current header value; the following record
/// tail belongs to later fields and is not part of this decision.
pub(super) fn is_strict_json_sibling_prefix(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let Some(end) = strict_json_sibling_item_end(
        text,
        pos,
        query_field,
        following_key_plain_only,
        StrictSiblingFlags::REPRESENTATION,
        memo,
        None,
    ) else {
        return false;
    };
    is_strict_json_sibling_delimiter_tail(text, end)
}

/// Whether `pos` opens a clean run of unquoted logfmt fields followed by a
/// real record/container boundary. Quoted field values remain ambiguous and
/// are rejected just as they are by the OAuth deferred-suffix scanners.
pub(super) fn is_clean_unquoted_logfmt_tail(
    text: &str,
    pos: usize,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    if !is_non_anchor_logfmt_field_at(text, pos) {
        return false;
    }
    let bytes = text.as_bytes();
    let mut i = pos;
    let mut tail_only = false;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\r' | b'\n' => return true,
            b'&' => {
                let next = skip_hspace(bytes, i + 1);
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                    return true;
                }
                if is_non_anchor_logfmt_field_at(text, next) {
                    i = next;
                    tail_only = false;
                    continue;
                }
                let mut tail_memo = AnchorScanMemo::default();
                return is_strict_structural_quoted_tail_boundary(
                    text,
                    i,
                    query_field,
                    PreservedAnchors::default(),
                    &mut tail_memo,
                );
            }
            b')' | b']' | b'}' | b'>' => {
                let mut tail_memo = AnchorScanMemo::default();
                return is_strict_structural_quoted_tail_boundary(
                    text,
                    i,
                    query_field,
                    PreservedAnchors::default(),
                    &mut tail_memo,
                );
            }
            b'"' | b'\'' => {
                return matches!(bytes.get(i + 1), None | Some(b'\r' | b'\n'))
                    || is_json_outer_quote_closer(text, i, memo);
            }
            b'\\' => return false,
            b',' | b';' => {
                if tail_only {
                    return false;
                }
                let next = skip_hspace(bytes, i + 1);
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                    return true;
                }
                if !is_non_anchor_logfmt_field_at(text, next) {
                    return false;
                }
                i = next;
            }
            _ => {
                let Some(c) = text[i..].chars().next() else {
                    return false;
                };
                if is_python_space(c) {
                    let mut next = i + c.len_utf8();
                    while let Some(c) = text.get(next..).and_then(|tail| tail.chars().next()) {
                        if matches!(c, '\r' | '\n') {
                            return true;
                        }
                        if !is_python_space(c) {
                            break;
                        }
                        next += c.len_utf8();
                    }
                    if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                        return true;
                    }
                    tail_only = !is_non_anchor_logfmt_field_at(text, next);
                    i = next;
                } else {
                    if tail_only {
                        return false;
                    }
                    i += c.len_utf8();
                }
            }
        }
    }
    true
}

/// Whether `pos` opens a complete remaining strict JSON sibling sequence and
/// clean record/container tail. Each item is parsed iteratively; a comma or
/// enclosing quote is consumed as structure, never as proof that the remaining
/// bytes are safe.
pub(super) struct StrictSiblingRecorder<'a> {
    pub(super) allow_logfmt_tail: bool,
    pub(super) starts: Option<&'a mut Vec<usize>>,
    /// Permit a completed closer run to end the record before independent
    /// trailing text, recording that exclusive endpoint for the caller.
    pub(super) allow_independent_tail: bool,
    pub(super) independent_tail_end: Option<&'a mut Option<usize>>,
    /// Post-value tail offsets recorded within currently open containers.
    pub(super) frame_starts: Option<&'a mut Vec<usize>>,
    /// Finalized `(start, inner_close)` pairs for containers that closed
    /// cleanly during this validation.
    pub(super) closed_starts: Option<&'a mut Vec<(usize, usize)>>,
}

impl StrictSiblingRecorder<'_> {
    pub(super) fn record(&mut self, pos: usize) {
        if let Some(starts) = self.starts.as_deref_mut() {
            starts.push(pos);
        }
    }

    pub(super) fn record_frame_start(&mut self, pos: usize) {
        if let Some(frame_starts) = self.frame_starts.as_deref_mut() {
            frame_starts.push(pos);
        }
    }

    pub(super) fn frame_mark(&self) -> usize {
        self.frame_starts.as_deref().map_or(0, Vec::len)
    }

    pub(super) fn close_container(&mut self, mark: usize, closer: usize) {
        let (frame_slot, closed_slot) = (&mut self.frame_starts, &mut self.closed_starts);
        if let (Some(frame_starts), Some(closed_starts)) =
            (frame_slot.as_deref_mut(), closed_slot.as_deref_mut())
        {
            for &start in &frame_starts[mark..] {
                closed_starts.push((start, closer));
            }
        }
        if let Some(frame_starts) = self.frame_starts.as_deref_mut() {
            frame_starts.truncate(mark);
        }
    }

    pub(super) fn truncate_frames(&mut self, len: usize) {
        if let Some(frame_starts) = self.frame_starts.as_deref_mut() {
            frame_starts.truncate(len);
        }
    }
}

pub(super) fn is_strict_json_sibling_sequence(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    flags: StrictSiblingFlags,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let mut recorder = StrictSiblingRecorder {
        allow_logfmt_tail: true,
        starts: None,
        allow_independent_tail: false,
        independent_tail_end: None,
        frame_starts: None,
        closed_starts: None,
    };
    is_strict_json_sibling_sequence_record(
        text,
        pos,
        query_field,
        following_key_plain_only,
        flags,
        memo,
        &mut recorder,
    )
}

/// Validate a strict JSON sibling sequence, reporting every item start and
/// post-item suffix offset visited so a line-scoped caller can memoize their verdicts.
pub(super) fn is_strict_json_sibling_sequence_record(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    flags: StrictSiblingFlags,
    memo: &mut QuoteCloserMemo,
    recorder: &mut StrictSiblingRecorder,
) -> bool {
    recorder.record(pos);
    let Some(end) = strict_json_sibling_item_end(
        text,
        pos,
        query_field,
        following_key_plain_only,
        flags,
        memo,
        Some(recorder),
    ) else {
        return false;
    };
    is_strict_json_sibling_sequence_tail_record(
        text,
        end,
        query_field,
        following_key_plain_only,
        flags,
        memo,
        recorder,
    )
}

/// Validate the sibling sequence after one already-parsed item ending at
/// `end`, so callers that consumed the first member do not reparse it.
pub(super) fn is_strict_json_sibling_sequence_tail(
    text: &str,
    end: usize,
    query_field: bool,
    following_key_plain_only: bool,
    flags: StrictSiblingFlags,
    allow_logfmt_tail: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let mut recorder = StrictSiblingRecorder {
        allow_logfmt_tail,
        starts: None,
        allow_independent_tail: false,
        independent_tail_end: None,
        frame_starts: None,
        closed_starts: None,
    };
    is_strict_json_sibling_sequence_tail_record(
        text,
        end,
        query_field,
        following_key_plain_only,
        flags,
        memo,
        &mut recorder,
    )
}

pub(super) fn is_strict_json_sibling_sequence_tail_record(
    text: &str,
    mut end: usize,
    query_field: bool,
    following_key_plain_only: bool,
    flags: StrictSiblingFlags,
    memo: &mut QuoteCloserMemo,
    recorder: &mut StrictSiblingRecorder,
) -> bool {
    let allow_escaped_ws = flags.allow_escaped_ws;
    let bytes = text.as_bytes();
    let n = bytes.len();
    loop {
        let next_item = loop {
            let i = skip_json_ws(bytes, end, allow_escaped_ws);
            if i >= n || matches!(bytes[i], b'\r' | b'\n') {
                return true;
            }
            match bytes[i] {
                b',' => {
                    let nxt = skip_json_ws(bytes, i + 1, allow_escaped_ws);
                    if nxt >= n || matches!(bytes[nxt], b'\r' | b'\n') {
                        return true;
                    }
                    if recorder.allow_logfmt_tail && is_non_anchor_logfmt_field_at(text, nxt) {
                        return is_clean_unquoted_logfmt_tail(text, nxt, query_field, memo);
                    }
                    break nxt;
                }
                b'&' => {
                    let next = skip_json_ws(bytes, i + 1, allow_escaped_ws);
                    if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                        return true;
                    }
                    if recorder.allow_logfmt_tail && is_non_anchor_logfmt_field_at(text, next) {
                        return is_clean_unquoted_logfmt_tail(text, next, query_field, memo);
                    }
                    let mut tail_memo = AnchorScanMemo::default();
                    return is_strict_structural_quoted_tail_boundary(
                        text,
                        i,
                        query_field,
                        PreservedAnchors::default(),
                        &mut tail_memo,
                    );
                }
                b';' => {
                    let nxt = skip_json_ws(bytes, i + 1, allow_escaped_ws);
                    return nxt >= n
                        || matches!(bytes[nxt], b'\r' | b'\n')
                        || (recorder.allow_logfmt_tail
                            && is_clean_unquoted_logfmt_tail(text, nxt, query_field, memo));
                }
                b')' | b']' | b'}' | b'>' => {
                    let mut k = i;
                    while matches!(bytes.get(k), Some(b')' | b']' | b'}' | b'>')) {
                        k += 1;
                    }
                    let after = skip_json_ws(bytes, k, allow_escaped_ws);
                    if after >= n || matches!(bytes[after], b'\r' | b'\n') {
                        return true;
                    }
                    if recorder.allow_independent_tail
                        && !matches!(bytes[after], b',' | b';' | b'&')
                    {
                        let independent = match bytes[after] {
                            quote @ (b'"' | b'\'') => {
                                wrapper_json_string_end_with_stride(bytes, after, quote, 0, 1)
                                    .is_some_and(|end| {
                                        bytes.get(skip_json_ws(bytes, end, allow_escaped_ws))
                                            != Some(&b':')
                                    })
                            }
                            b'\\' => false,
                            _ => !is_strict_nonempty_eq_field_at(text, after),
                        };
                        if independent {
                            if let Some(end) = recorder.independent_tail_end.as_deref_mut() {
                                *end = Some(k);
                            }
                            return true;
                        }
                    }
                    match bytes[after] {
                        b',' | b';' => {
                            end = after;
                            continue;
                        }
                        b'"' | b'\'' => {
                            end = after + 1;
                            continue;
                        }
                        b'&' => {
                            end = after;
                            continue;
                        }
                        b'\\' => {
                            let mut tail_memo = AnchorScanMemo::default();
                            return is_strict_structural_quoted_tail_boundary(
                                text,
                                after,
                                query_field,
                                PreservedAnchors::default(),
                                &mut tail_memo,
                            );
                        }
                        _ => {
                            return recorder.allow_logfmt_tail
                                && is_clean_unquoted_logfmt_tail(text, after, query_field, memo);
                        }
                    }
                }
                b'"' | b'\'' => {
                    end = i + 1;
                    continue;
                }
                _ => {
                    if recorder.allow_logfmt_tail
                        && i > end
                        && is_non_anchor_logfmt_field_at(text, i)
                    {
                        return is_clean_unquoted_logfmt_tail(text, i, query_field, memo);
                    }
                    let mut tail_memo = AnchorScanMemo::default();
                    return is_strict_structural_quoted_tail_boundary(
                        text,
                        i,
                        query_field,
                        PreservedAnchors::default(),
                        &mut tail_memo,
                    );
                }
            }
        };
        recorder.record(next_item);
        let Some(item_end) = strict_json_sibling_item_end(
            text,
            next_item,
            query_field,
            following_key_plain_only,
            flags,
            memo,
            Some(&mut *recorder),
        ) else {
            return false;
        };
        recorder.record(item_end);
        end = item_end;
    }
}

/// Whether a complete non-array JSON value starts at `pos` and ends at a
/// clean [`is_json_element_boundary`]. Objects keep the flat quoted-key chain
/// when it accepts, then fall back to one complete value so nested container
/// closes and object array elements preserve the sibling boundary.
pub(super) fn is_json_value_at_with(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(pos) {
        Some(&b'{') => {
            let nxt = skip_hspace(bytes, pos + 1);
            if bytes.get(nxt) == Some(&b'}') {
                return is_json_element_boundary(text, nxt + 1);
            }
            if is_complete_following_quoted_key_at_quote_frame(
                text,
                nxt,
                query_field,
                following_key_plain_only,
                memo,
            ) {
                return true;
            }
            strict_json_value_end(
                text,
                pos,
                query_field,
                following_key_plain_only,
                false,
                memo,
                None,
            )
            .is_some_and(|end| is_json_element_boundary(text, end))
        }
        Some(&b'"' | &b'\'' | &b'\\') => {
            json_quoted_element_end(text, pos, query_field, following_key_plain_only, memo)
                .is_some_and(|end| is_json_element_boundary(text, end))
        }
        _ => {
            for literal in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()] {
                if bytes[pos..].starts_with(literal) {
                    return is_json_element_boundary(text, pos + literal.len());
                }
            }
            json_number_end(bytes, pos).is_some_and(|end| is_json_element_boundary(text, end))
        }
    }
}

/// Whether `pos` (the first non-horizontal-space byte after a `,`) opens any
/// valid JSON sibling: a quoted object key, a quoted string element, an
/// object, a boolean/`null`, an RFC 8259 number, or an array nesting any of
/// those (iteratively, so untrusted `[` runs cannot recurse).
pub(super) fn is_following_json_sibling(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    is_following_json_sibling_with(
        text,
        pos,
        query_field,
        following_key_plain_only,
        memo,
        false,
    )
}

pub(super) fn is_following_json_sibling_with(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
    strict_tail: bool,
) -> bool {
    if strict_tail {
        return is_strict_json_sibling_sequence(
            text,
            pos,
            query_field,
            following_key_plain_only,
            StrictSiblingFlags::REPRESENTATION,
            memo,
        );
    }
    let bytes = text.as_bytes();
    if is_complete_following_quoted_key_at_quote_frame(
        text,
        pos,
        query_field,
        following_key_plain_only,
        memo,
    ) {
        return true;
    }
    if bytes.get(pos) == Some(&b'[') {
        let mut i = pos;
        while bytes.get(i) == Some(&b'[') {
            i = skip_hspace(bytes, i + 1);
        }
        if bytes.get(i) == Some(&b']') {
            let mut k = i;
            while bytes.get(k) == Some(&b']') {
                k += 1;
            }
            return is_json_element_boundary(text, k);
        }
        return is_json_value_at_with(text, i, query_field, following_key_plain_only, memo);
    }
    is_json_value_at_with(text, pos, query_field, following_key_plain_only, memo)
}

/// Variant for a double-escaped OAuth value, whose real outer JSON sibling
/// keys are plain quotes; escaped sibling-shaped text remains credential content.
pub(super) fn classify_even_quote_suffix_with_following_key(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    classify_even_quote_suffix_impl(
        text,
        quote_pos,
        quote,
        query_field,
        following_key_plain_only,
        EvenQuoteSuffixMode::OAuth,
        memo,
    )
}

/// Validate a complete scalar/object sequence for an OAuth quote suffix.
/// Other sibling shapes keep the legacy classifier; bare quoted key/value
/// members remain credential content rather than proving a clean boundary.
pub(super) fn is_oauth_json_sibling(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let structural = matches!(bytes.get(pos), Some(b'{'))
        || (following_key_plain_only
            && matches!(bytes.get(pos), Some(b'[' | b'"' | b'\'' | b'\\')))
        || [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
            .iter()
            .any(|literal| {
                bytes
                    .get(pos..)
                    .is_some_and(|tail| tail.starts_with(literal))
            })
        || json_number_end(bytes, pos).is_some();
    if !structural {
        return is_following_json_sibling(text, pos, query_field, following_key_plain_only, memo);
    }
    is_strict_json_sibling_sequence(
        text,
        pos,
        query_field,
        false,
        StrictSiblingFlags::PLAIN_ONLY,
        memo,
    )
}

pub(super) fn classify_even_quote_suffix_impl(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    following_key_plain_only: bool,
    mode: EvenQuoteSuffixMode,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    if mode == EvenQuoteSuffixMode::ArrayElement {
        return classify_array_element_quote_suffix(text, quote_pos);
    }
    let allow_same_enclosing_quote = mode == EvenQuoteSuffixMode::EscapedContainer;
    let strict_structural_tail = mode == EvenQuoteSuffixMode::OAuth;
    let non_close_decision = if mode == EvenQuoteSuffixMode::CookieBare {
        PlainQuoteDecision::Content
    } else {
        PlainQuoteDecision::DeferSafe
    };
    let bytes = text.as_bytes();
    let after = quote_pos + 1;
    let Some(&b) = bytes.get(after) else {
        return PlainQuoteDecision::Close;
    };
    if matches!(b, b'\r' | b'\n') {
        return PlainQuoteDecision::Close;
    }
    match b {
        b',' => {
            let nxt = skip_hspace(bytes, after + 1);
            let sibling = if memo.object_value_tail_only {
                is_complete_following_quoted_key_at_quote_frame(
                    text,
                    nxt,
                    query_field,
                    following_key_plain_only,
                    memo,
                )
            } else if strict_structural_tail {
                is_oauth_json_sibling(text, nxt, query_field, following_key_plain_only, memo)
            } else {
                is_following_json_sibling(text, nxt, query_field, following_key_plain_only, memo)
            };
            if sibling {
                return PlainQuoteDecision::Close;
            }
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, nxt)
            {
                non_close_decision
            } else {
                PlainQuoteDecision::Content
            }
        }
        b'}' | b']' | b')' => {
            let mut k = after;
            while matches!(bytes.get(k), Some(b'}' | b']' | b')')) {
                k += 1;
            }
            let nxt = skip_hspace(bytes, k);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
                return PlainQuoteDecision::Close;
            }
            let other_quote = if quote == b'"' { b'\'' } else { b'"' };
            if is_json_enclosing_quote_tail(bytes, nxt, other_quote)
                || (allow_same_enclosing_quote
                    && matches!(b, b'}' | b']')
                    && is_json_enclosing_quote_tail(bytes, nxt, quote))
            {
                return PlainQuoteDecision::Close;
            }
            if bytes.get(nxt) == Some(&b',') {
                let nxt2 = skip_hspace(bytes, nxt + 1);
                let sibling = if strict_structural_tail {
                    is_oauth_json_sibling(text, nxt2, query_field, following_key_plain_only, memo)
                } else {
                    is_following_json_sibling(
                        text,
                        nxt2,
                        query_field,
                        following_key_plain_only,
                        memo,
                    )
                };
                if sibling {
                    return PlainQuoteDecision::Close;
                }
            }
            if is_non_anchor_logfmt_field_at(text, nxt) {
                non_close_decision
            } else {
                PlainQuoteDecision::Content
            }
        }
        b'>' | b';' => {
            let nxt = skip_hspace(bytes, after + 1);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, nxt)
            {
                non_close_decision
            } else {
                PlainQuoteDecision::Content
            }
        }
        b'&' => {
            // In a query field the `&` ends the value, but the quote before
            // it may be a repr-escaped inner quote rather than the container
            // closer. Defer until a later plain quote proves it was content;
            // at EOL/EOF an undecided quote still closes the container.
            if query_field
                || matches!(bytes.get(after + 1), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, after + 1)
            {
                non_close_decision
            } else {
                PlainQuoteDecision::Content
            }
        }
        b' ' | b'\t' => {
            let nxt = skip_hspace(bytes, after);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, nxt)
            {
                non_close_decision
            } else {
                PlainQuoteDecision::Content
            }
        }
        _ => PlainQuoteDecision::Content,
    }
}

/// Whether the plain quote at `quote_pos` closes an outer JSON string whose
/// remaining tail is a closing bracket run or a complete sibling key.
pub(super) fn is_json_outer_quote_closer(
    text: &str,
    quote_pos: usize,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let Some(&quote) = bytes.get(quote_pos) else {
        return false;
    };
    if !matches!(quote, b'"' | b'\'') {
        return false;
    }
    let after = quote_pos + 1;
    match bytes.get(after) {
        Some(b',') => {
            let nxt = skip_hspace(bytes, after + 1);
            is_following_json_sibling(text, nxt, false, false, memo)
        }
        Some(b'}' | b']' | b')') => {
            let mut k = after;
            while matches!(bytes.get(k), Some(b'}' | b']' | b')')) {
                k += 1;
            }
            let nxt = skip_hspace(bytes, k);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
                return true;
            }
            let other_quote = if quote == b'"' { b'\'' } else { b'"' };
            if is_json_enclosing_quote_tail(bytes, nxt, other_quote) {
                return true;
            }
            if bytes.get(nxt) == Some(&b',') {
                let nxt2 = skip_hspace(bytes, nxt + 1);
                if is_following_json_sibling(text, nxt2, false, false, memo) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// Whether the quote at `quote_pos` closes an enclosing JSON/repr outer
/// string around a value frame. Escaped and double-escaped frames delegate
/// directly; a plain `Quoted(inner)` frame only delegates when the other quote
/// kind closes the wrapper, so a same-quote desynchronization still fails
/// closed while genuine cross-quote nesting survives.
pub(super) fn is_frame_json_outer_quote_closer(
    text: &str,
    quote_pos: usize,
    frame: AuthValueFrame,
    memo: &mut QuoteCloserMemo,
) -> bool {
    match frame {
        AuthValueFrame::EscapedQuoted(_) | AuthValueFrame::DoubleEscapedQuoted(_) => {
            is_json_outer_quote_closer(text, quote_pos, memo)
        }
        AuthValueFrame::Quoted(inner) => {
            matches!(text.as_bytes().get(quote_pos), Some(&outer) if outer != inner)
                && is_json_outer_quote_closer(text, quote_pos, memo)
        }
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => false,
    }
}

/// Single forward pass for a plain-quote header container: returns the true
/// outer quote closer without backtracking, carrying only a deferred safe
/// closer candidate. Backslash escapes and ``\uXXXX`` spellings stay content;
/// a plain unescaped matching quote always closes, superseding any deferred
/// candidate. An even backslash run before a quote is classified by
/// [`classify_even_quote_suffix`], which keeps repr-escaped JSON inner quotes
/// inside the container while closing at a real outer JSON quote or safe
/// trailing boundary.
pub(super) fn scan_header_container_closer(
    text: &str,
    start: usize,
    quote: u8,
    query_field: bool,
    quote_closer_memo: &mut QuoteCloserMemo,
) -> AuthQuoteCloser {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut i = start;
    let mut deferred_safe: Option<usize> = None;
    while i < limit {
        let b = bytes[i];
        if matches!(b, b'\r' | b'\n') {
            return deferred_safe
                .map_or(AuthQuoteCloser::UnclosedAtEol(i), AuthQuoteCloser::Closed);
        }
        if b == quote {
            return AuthQuoteCloser::Closed(i);
        }
        if b == b'\\' {
            let run_start = i;
            while i < limit && bytes[i] == b'\\' {
                i += 1;
            }
            let slashes = i - run_start;
            if i >= limit || bytes[i] != quote {
                continue;
            }
            let quote_pos = i;
            if slashes % 2 == 1 {
                i = quote_pos + 1;
                continue;
            }
            match classify_even_quote_suffix(text, quote_pos, quote, query_field, quote_closer_memo)
            {
                PlainQuoteDecision::Close => {
                    return AuthQuoteCloser::Closed(quote_pos);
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
        i += 1;
    }
    deferred_safe.map_or(
        AuthQuoteCloser::UnclosedAtEol(limit),
        AuthQuoteCloser::Closed,
    )
}

/// Scan forward from `start` for a quoted frame's closer without performing an
/// eager line-end scan on malformed escaped quotes.
///
/// Plain and wrapper frames use [`scan_header_container_closer`]. Nested
/// escaped frames count maximal backslash runs and interpret the run by
/// modular depth: `1 mod 4` is an escaped frame closer, `3 mod 4` an inner
/// escaped quote, and `2 mod 8` / `6 mod 8` the double-escaped closer and
/// inner quote. Noncanonical even runs consult the suffix classifier so a real
/// outer JSON quote still closes cleanly; a plain quote is malformed in a
/// nested frame and is returned as [`AuthQuoteCloser::MalformedAt`].
pub(super) fn scan_auth_quote_closer(
    text: &str,
    start: usize,
    frame: AuthValueFrame,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> AuthQuoteCloser {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let Some(quote) = auth_frame_quote(frame) else {
        return AuthQuoteCloser::UnclosedAtEol(limit);
    };
    match frame {
        AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => {
            scan_header_container_closer(text, start, quote, query_field, memo)
        }
        AuthValueFrame::DoubleEscapedQuoted(_) => {
            let mut i = start;
            while i < limit {
                if matches!(bytes[i], b'\r' | b'\n') {
                    return AuthQuoteCloser::UnclosedAtEol(i);
                }
                if bytes[i] == quote {
                    return AuthQuoteCloser::MalformedAt(i);
                }
                if bytes[i] != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                while i < limit && bytes[i] == b'\\' {
                    i += 1;
                }
                let slashes = i - run_start;
                if i >= limit || bytes[i] != quote {
                    continue;
                }
                let quote_pos = i;
                let rem = slashes % 8;
                if rem == 2 {
                    return AuthQuoteCloser::Closed(quote_pos - 2);
                }
                if rem == 6 {
                    i = quote_pos + 1;
                    continue;
                }
                if slashes.is_multiple_of(2)
                    && classify_even_quote_suffix(text, quote_pos, quote, query_field, memo)
                        == PlainQuoteDecision::Close
                {
                    return AuthQuoteCloser::MalformedAt(quote_pos);
                }
                i = quote_pos + 1;
            }
            AuthQuoteCloser::UnclosedAtEol(limit)
        }
        AuthValueFrame::EscapedQuoted(_) => {
            let mut i = start;
            while i < limit {
                if matches!(bytes[i], b'\r' | b'\n') {
                    return AuthQuoteCloser::UnclosedAtEol(i);
                }
                if bytes[i] == quote {
                    return AuthQuoteCloser::MalformedAt(i);
                }
                if bytes[i] != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                while i < limit && bytes[i] == b'\\' {
                    i += 1;
                }
                let slashes = i - run_start;
                if i >= limit || bytes[i] != quote {
                    continue;
                }
                let quote_pos = i;
                match slashes % 4 {
                    1 => {
                        if slashes == 1
                            || classify_escaped_even_quote_suffix(
                                text,
                                quote_pos,
                                quote,
                                query_field,
                                memo,
                            ) != PlainQuoteDecision::Content
                        {
                            return AuthQuoteCloser::Closed(quote_pos - 1);
                        }
                        i = quote_pos + 1;
                    }
                    3 => {
                        i = quote_pos + 1;
                    }
                    _ => {
                        if classify_even_quote_suffix(text, quote_pos, quote, query_field, memo)
                            == PlainQuoteDecision::Close
                        {
                            return AuthQuoteCloser::MalformedAt(quote_pos);
                        }
                        i = quote_pos + 1;
                    }
                }
            }
            AuthQuoteCloser::UnclosedAtEol(limit)
        }
        AuthValueFrame::Bare { .. } => AuthQuoteCloser::UnclosedAtEol(limit),
    }
}

/// Closer byte offset for a quoted frame when it closes cleanly on the current
/// line, or `None` when unclosed or malformed (returning immediately on a
/// malformed unescaped quote without scanning to EOL).
pub(super) fn find_auth_quote_closer(
    text: &str,
    start: usize,
    frame: AuthValueFrame,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    match scan_auth_quote_closer(text, start, frame, query_field, memo) {
        AuthQuoteCloser::Closed(pos) => Some(pos),
        AuthQuoteCloser::UnclosedAtEol(_) | AuthQuoteCloser::MalformedAt(_) => None,
    }
}

impl QuoteCloserMemo {
    pub(super) fn scan_context(&self) -> u8 {
        u8::from(self.in_following_key_lookahead) | (u8::from(self.object_value_tail_only) << 1)
    }

    pub(super) fn wrapper_array_tail(
        &mut self,
        bytes: &[u8],
        start: usize,
        quote: u8,
        arity: usize,
    ) -> Option<usize> {
        for slot in self.wrapper_array_tails.iter().copied() {
            if !slot.valid || slot.quote != quote || slot.arity != arity {
                continue;
            }
            if slot.complete {
                if start >= slot.start && start < slot.end {
                    return Some(slot.end);
                }
            } else if start >= slot.start && start <= slot.end {
                return None;
            }
        }
        let (complete, end) =
            match wrapper_json_array_tail_with_stride(bytes, start, quote, arity, arity + 1) {
                WrapperArrayTail::Complete(end) => (true, end),
                WrapperArrayTail::Failed(failure) => (false, failure),
            };
        let index = self
            .wrapper_array_tails
            .iter()
            .position(|slot| !slot.valid || (slot.quote == quote && slot.arity == arity))
            .unwrap_or_else(|| {
                let index =
                    usize::from(self.wrapper_array_tail_next) % self.wrapper_array_tails.len();
                self.wrapper_array_tail_next = ((index + 1) % self.wrapper_array_tails.len()) as u8;
                index
            });
        self.wrapper_array_tails[index] = WrapperArrayTailSlot {
            valid: true,
            quote,
            arity,
            start,
            end,
            complete,
        };
        complete.then_some(end)
    }

    pub(super) fn wrapper_object_tail(
        &mut self,
        bytes: &[u8],
        start: usize,
        quote: u8,
        arity: usize,
    ) -> Option<usize> {
        for slot in self.wrapper_object_tails.iter().copied() {
            if !slot.valid || slot.quote != quote || slot.arity != arity {
                continue;
            }
            if slot.complete {
                if start >= slot.start && start < slot.end {
                    return Some(slot.end);
                }
            } else if start >= slot.start && start <= slot.end {
                return None;
            }
        }
        let (complete, end) =
            match wrapper_json_object_tail_with_stride(bytes, start, quote, arity, arity + 1) {
                WrapperArrayTail::Complete(end) => (true, end),
                WrapperArrayTail::Failed(failure) => (false, failure),
            };
        let index = self
            .wrapper_object_tails
            .iter()
            .position(|slot| !slot.valid || (slot.quote == quote && slot.arity == arity))
            .unwrap_or_else(|| {
                let index =
                    usize::from(self.wrapper_object_tail_next) % self.wrapper_object_tails.len();
                self.wrapper_object_tail_next =
                    ((index + 1) % self.wrapper_object_tails.len()) as u8;
                index
            });
        self.wrapper_object_tails[index] = WrapperArrayTailSlot {
            valid: true,
            quote,
            arity,
            start,
            end,
            complete,
        };
        complete.then_some(end)
    }

    pub(super) fn next_plain_quote_before_eol(
        &mut self,
        text: &str,
        from: usize,
        quote: u8,
    ) -> Option<usize> {
        let slot = usize::from(quote == b'\'');
        let cached = self.next_plain_quote[slot];
        if cached.valid && from >= cached.scan_from && from <= cached.scanned_end {
            return cached.found;
        }
        let bytes = text.as_bytes();
        let mut i = from;
        let mut found = None;
        let mut scanned_end = bytes.len();
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, b'\r' | b'\n') {
                scanned_end = i;
                break;
            }
            if b == quote && (i == 0 || bytes[i - 1] != b'\\') {
                found = Some(i);
                scanned_end = i;
                break;
            }
            i += 1;
        }
        if found.is_none() {
            scanned_end = i;
        }
        self.next_plain_quote[slot] = NextPlainQuoteMemo {
            valid: true,
            scan_from: from,
            scanned_end,
            found,
        };
        found
    }

    pub(super) fn slot_index(frame: AuthValueFrame) -> Option<usize> {
        match frame {
            AuthValueFrame::Quoted(b'"') | AuthValueFrame::WrapperQuoted(b'"') => Some(0),
            AuthValueFrame::Quoted(b'\'') | AuthValueFrame::WrapperQuoted(b'\'') => Some(1),
            AuthValueFrame::EscapedQuoted(b'"') => Some(2),
            AuthValueFrame::EscapedQuoted(b'\'') => Some(3),
            AuthValueFrame::Quoted(_)
            | AuthValueFrame::EscapedQuoted(_)
            | AuthValueFrame::DoubleEscapedQuoted(_)
            | AuthValueFrame::WrapperQuoted(_)
            | AuthValueFrame::Bare { .. } => None,
        }
    }

    pub(super) fn find(
        &mut self,
        text: &str,
        start: usize,
        frame: AuthValueFrame,
        query_field: bool,
    ) -> Option<usize> {
        let Some(slot) = Self::slot_index(frame) else {
            return find_auth_quote_closer(text, start, frame, query_field, self);
        };
        let cached = self.slots[slot];
        let context = self.scan_context();
        if cached.valid
            && cached.query_field == query_field
            && cached.context == context
            && start >= cached.scan_from
            && start < cached.scanned_to
        {
            return cached.closer;
        }
        let (stop, closer) = match scan_auth_quote_closer(text, start, frame, query_field, self) {
            AuthQuoteCloser::Closed(pos) => (pos, Some(pos)),
            AuthQuoteCloser::UnclosedAtEol(eol) => (eol, None),
            AuthQuoteCloser::MalformedAt(pos) => (pos, None),
        };
        self.slots[slot] = QuoteCloserSlot {
            valid: true,
            query_field,
            context,
            scan_from: start,
            scanned_to: stop,
            closer,
        };
        closer
    }
}

//! Cookie and Set-Cookie header framing, encoded wrappers, value ends, and
//! the cookie header mask.

use std::borrow::Cow;

use memchr::memchr_iter;

use super::anchors::{
    cookie_name_eq_at, cookie_outer_wrapper_frame, cookie_value_frame_after_colon,
    cookie_wrapper_inner_quote_len,
};
use super::auth_tail::{is_complete_following_quoted_key, is_strict_outer_quote_closer};
use super::framing::{
    EvenQuoteSuffixMode, wrapper_json_array_tail_end_with_stride,
    wrapper_json_object_tail_end_with_stride, wrapper_json_string_end_with_stride,
};
use super::lexical::{
    QuoteFrame, is_ascii_word_byte, quote_frame_at, skip_hspace, skip_hspace_back,
    skip_quote_frame_back, skip_serialized_json_ws,
};
use super::names::{COOKIE_HEADER_NAMES, header_left_boundary_ok, match_name};
use super::quote_frames::{
    classify_even_quote_suffix, classify_even_quote_suffix_impl, is_json_outer_quote_closer,
    is_quoted_key_member_sibling, scan_header_container_closer, wrapper_closer_is_strong,
};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, BareCookieNeutralLayer, BareCookieScanTracker,
    BareCookieTailSlot, BareFrameKind, CookieEncodedFrame, CookieValueFrame, PlainQuoteDecision,
    PlainQuoteSpan, QuoteCloserMemo, WrapperLineIndex, bare_cookie_context_key,
    bare_cookie_interior_start,
};
use super::serialized_headers::{
    ArrayLane, ProsePosition, SerializedArrayDriver, serialized_array_key_before,
    serialized_array_key_with_arity_before,
};
use super::spans::splice_edits;

/// Whether a quote at `quote_pos` closing an encoded string of `arity`
/// backslashes validates as a serialized record boundary. Extends
/// [`wrapper_closer_is_strong`] through complete sibling tails, structural
/// bracket runs, and shallower or plain cross-quote enclosing closers.
fn cookie_encoded_closer_is_strong(
    text: &str,
    quote_pos: usize,
    quote: u8,
    arity: usize,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let mut quote_pos = quote_pos;
    let mut quote = quote;
    let mut arity = arity;
    loop {
        if wrapper_closer_is_strong(text, quote_pos, quote, arity, memo) {
            return true;
        }
        let mut i = skip_serialized_json_ws(bytes, quote_pos + 1, arity);
        if bytes.get(i) == Some(&b',') {
            let key_start = skip_serialized_json_ws(bytes, i + 1, arity);
            let mut tail_end = None;
            for stride in [arity + 1, arity + 2] {
                let mut end = None;
                if let Some(key_end) =
                    wrapper_json_string_end_with_stride(bytes, key_start, quote, arity, stride)
                {
                    let colon = skip_serialized_json_ws(bytes, key_end, arity);
                    if bytes.get(colon) == Some(&b':') {
                        let value_start = skip_serialized_json_ws(bytes, colon + 1, arity);
                        end = wrapper_json_object_tail_end_with_stride(
                            bytes,
                            value_start,
                            quote,
                            arity,
                            stride,
                        );
                    }
                }
                if end.is_none() {
                    end = wrapper_json_array_tail_end_with_stride(
                        bytes, key_start, quote, arity, stride,
                    );
                }
                if end.is_some() {
                    tail_end = end;
                    break;
                }
            }
            let Some(end) = tail_end else {
                return false;
            };
            i = skip_serialized_json_ws(bytes, end, arity);
        }
        while matches!(bytes.get(i), Some(b'}' | b']' | b')')) {
            i += 1;
            i = skip_serialized_json_ws(bytes, i, arity);
        }
        if i >= bytes.len() || matches!(bytes[i], b'\r' | b'\n') {
            return true;
        }
        let run_start = i;
        while bytes.get(i) == Some(&b'\\') {
            i += 1;
        }
        let marker_arity = i - run_start;
        if !matches!(bytes.get(i), Some(b'"' | b'\'')) {
            return false;
        }
        let cross_plain_repr_frame = arity == 0 && marker_arity == 0 && bytes[i] != quote;
        if marker_arity >= arity && !cross_plain_repr_frame {
            return false;
        }
        if cross_plain_repr_frame
            && matches!(bytes.get(i + 1), None | Some(b'\r' | b'\n' | b' ' | b'\t'))
        {
            return true;
        }
        quote_pos = i;
        quote = bytes[i];
        arity = marker_arity;
    }
}

/// The backslash stride between successive raw escape levels for an escaped
/// inner cookie quote opened by `slashes` backslashes, or `None` for a
/// noncanonical run.
fn cookie_inner_quote_step(slashes: usize) -> Option<usize> {
    if slashes == 0 {
        return None;
    }
    let plus_one = slashes.checked_add(1)?;
    if plus_one.is_power_of_two() {
        return Some(plus_one);
    }
    let plus_two = slashes.checked_add(2)?;
    plus_two.is_power_of_two().then_some(plus_two)
}

/// Whether an inner escaped quote run closes an inner quote opened at
/// `baseline` slashes with the given stride: an even number of raw backslashes
/// precedes the quote. Odd raw backslash counts are escaped content.
fn cookie_inner_quote_closes(slashes: usize, baseline: usize, step: usize) -> bool {
    slashes >= baseline
        && (slashes - baseline).is_multiple_of(step)
        && ((slashes - baseline) / step).is_multiple_of(2)
}

fn cookie_inner_quote_boundary(bytes: &[u8], run_start: usize, start: usize) -> bool {
    run_start == start
        || (run_start > 0 && matches!(bytes[run_start - 1], b'=' | b' ' | b'\t' | b',' | b';'))
}

/// Advance the plain (unescaped) quote state over `bytes[from..to]`.
pub(super) fn valid_plain_wrapper_opener(bytes: &[u8], quote_pos: usize) -> bool {
    if quote_pos == 0 {
        return true;
    }
    let prev = bytes[quote_pos - 1];
    if !is_ascii_word_byte(prev) {
        return true;
    }
    matches!(prev, b'r' | b'R') && (quote_pos == 1 || !is_ascii_word_byte(bytes[quote_pos - 2]))
}

/// One validated enclosing serialized-string wrapper around a mid-string
/// header or query parameter.
#[derive(Clone, Copy)]
pub(super) struct EnclosingWrapperInfo {
    pub(super) wrapper: QuoteFrame,
    pub(super) opener_quote: usize,
    pub(super) arity: usize,
    pub(super) closer_start: usize,
    pub(super) closer_end: usize,
}

/// The innermost validated enclosing wrapper before `at` on the same line.
pub(super) fn enclosing_wrapper_at(
    text: &str,
    at: usize,
    memo: &mut AnchorScanMemo,
) -> Option<EnclosingWrapperInfo> {
    let bytes = text.as_bytes();
    ensure_wrapper_index(
        text,
        at,
        &mut memo.cookie_wrapper_index,
        &mut memo.quote_closer,
    );
    let plain = memo
        .cookie_wrapper_index
        .plain_wrapper_info(bytes, at)
        .and_then(|(quote, opener, end)| {
            let closer_start = end - 1;
            (opener < at && at <= closer_start).then_some(EnclosingWrapperInfo {
                wrapper: QuoteFrame::Plain(quote),
                opener_quote: opener,
                arity: 0,
                closer_start,
                closer_end: end,
            })
        });
    let encoded = cookie_enclosing_encoded_frame_record(text, at, memo).and_then(|frame| {
        let opener_quote = frame.opener + frame.arity;
        let run_start = frame.opener;
        let valid_opener = run_start == 0
            || !is_ascii_word_byte(bytes[run_start - 1])
            || matches!(bytes[run_start - 1], b'r' | b'R');
        if !valid_opener || opener_quote >= at || at > frame.closer_run_start {
            return None;
        }
        Some(EnclosingWrapperInfo {
            wrapper: QuoteFrame::Escaped(frame.quote),
            opener_quote,
            arity: frame.arity,
            closer_start: frame.closer_run_start,
            closer_end: frame.closer_run_start + frame.arity + 1,
        })
    });
    match (plain, encoded) {
        (Some(plain), Some(encoded)) => {
            if encoded.opener_quote > plain.opener_quote {
                Some(encoded)
            } else {
                Some(plain)
            }
        }
        (Some(info), None) | (None, Some(info)) => Some(info),
        (None, None) => None,
    }
}

fn ensure_wrapper_index(
    text: &str,
    at: usize,
    index: &mut WrapperLineIndex,
    quote_closer: &mut QuoteCloserMemo,
) {
    let bytes = text.as_bytes();
    let at = at.min(bytes.len());
    if at < index.line_start {
        let line_start = memchr::memrchr2(b'\r', b'\n', &bytes[..at]).map_or(0, |index| index + 1);
        index.reset_line(line_start);
    }
    while index.scanned_to < at {
        let i = index.scanned_to;
        let b = bytes[i];
        if matches!(b, b'\r' | b'\n') {
            index.reset_line(i + 1);
            continue;
        }
        if b == b'\\' {
            let run_start = i;
            let mut run_end = i;
            while run_end < bytes.len() && bytes[run_end] == b'\\' {
                run_end += 1;
            }
            let arity = run_end - run_start;
            let quote_pos = run_end;
            if run_start >= index.encoded_floor
                && arity > 0
                && quote_pos < bytes.len()
                && matches!(bytes[quote_pos], b'"' | b'\'')
            {
                let quote = bytes[quote_pos];
                let plain_enclosing = index.plain_frame_at(run_start).is_some();
                let strides = [arity + 1, arity + 2];
                let mut info: [Option<(usize, bool)>; 2] = [None, None];
                for (slot, stride) in strides.iter().enumerate() {
                    if let Some(end) =
                        wrapper_json_string_end_with_stride(bytes, run_start, quote, arity, *stride)
                    {
                        let closer_quote_pos = end.saturating_sub(1);
                        let closer_run_start = closer_quote_pos.saturating_sub(arity);
                        let valid = plain_enclosing
                            && cookie_encoded_closer_is_strong(
                                text,
                                closer_quote_pos,
                                quote,
                                arity,
                                quote_closer,
                            );
                        info[slot] = Some((closer_run_start, valid));
                    }
                }
                let make_frame = |closer_run_start: usize| CookieEncodedFrame {
                    opener: run_start,
                    closer_run_start,
                    quote,
                    arity,
                };
                let first_start = quote_pos.saturating_add(1);
                if let Some((closer0, valid0)) = info[0]
                    && valid0
                    && first_start < closer0
                {
                    index.assign_encoded_range(first_start, closer0, make_frame(closer0));
                }
                if let Some((closer1, valid1)) = info[1] {
                    let left = match info[0] {
                        Some((closer0, _)) => first_start.max(closer0),
                        None => first_start,
                    };
                    if valid1 && left < closer1 {
                        index.assign_encoded_range(left, closer1, make_frame(closer1));
                    }
                }
            }
            let skipped = arity % 2 == 1
                && quote_pos < bytes.len()
                && !matches!(bytes[quote_pos], b'\r' | b'\n');
            index.scanned_to = if skipped { quote_pos + 1 } else { quote_pos };
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            if let Some(last) = index.plain_spans.last_mut()
                && last.closer == usize::MAX
            {
                if last.quote == b {
                    last.closer = i;
                }
            } else {
                index.plain_spans.push(PlainQuoteSpan {
                    quote: b,
                    opener: i,
                    closer: usize::MAX,
                    plain_end: None,
                    plain_invalid: false,
                    plain_pending_escape: false,
                    plain_next: i + 1,
                    plain_run_start: None,
                });
            }
        }
        index.scanned_to = i + 1;
    }
}

/// The plain (unescaped) quote enclosing `at` on its line, if any. A raw
/// fragment of escaped quotes with no outer serializer string is not a
/// serialized record; its bare cookie headers keep failing closed to EOL.
fn cookie_enclosing_quote_frame_before(
    text: &str,
    at: usize,
    memo: &mut AnchorScanMemo,
) -> Option<(u8, usize)> {
    ensure_wrapper_index(
        text,
        at,
        &mut memo.cookie_wrapper_index,
        &mut memo.quote_closer,
    );
    memo.cookie_wrapper_index.plain_frame_at(at)
}

pub(super) fn cookie_enclosing_quote_before(
    text: &str,
    at: usize,
    memo: &mut AnchorScanMemo,
) -> Option<u8> {
    cookie_enclosing_quote_frame_before(text, at, memo).map(|(quote, _)| quote)
}

/// Whether the plain serialized string enclosing `at` is a JSON string whose
/// complete content is a Python-repr string. That mixed wrapper doubles the
/// escape stride a second time even though the header key has only one raw
/// structural backslash.
pub(super) fn cookie_enclosing_plain_repr_before(
    text: &str,
    at: usize,
    outer_quote: u8,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let Some((quote, opener)) = cookie_enclosing_quote_frame_before(text, at, memo) else {
        return false;
    };
    if quote != outer_quote {
        return false;
    }
    let Some(&repr_quote @ (b'"' | b'\'')) = bytes.get(opener + 1) else {
        return false;
    };
    if quote != b'"' || repr_quote != b'\'' {
        return false;
    }
    if let Some((cached_opener, verdict)) = memo.cookie_plain_repr
        && cached_opener == opener
    {
        return verdict;
    }
    let verdict =
        wrapper_json_string_end_with_stride(bytes, opener, quote, 0, 1).is_some_and(|outer_end| {
            if outer_end < opener + 4 || bytes[outer_end - 2] != repr_quote {
                return false;
            }
            let final_quote = outer_end - 2;
            let mut i = opener + 2;
            while i < final_quote {
                if bytes[i] == repr_quote {
                    return false;
                }
                if bytes[i] != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                while i < final_quote && bytes[i] == b'\\' {
                    i += 1;
                }
                let slashes = i - run_start;
                if i < final_quote && bytes[i] == repr_quote {
                    if slashes % 2 == 1 {
                        return false;
                    }
                    if (slashes / 2) % 2 == 1 {
                        i += 1;
                        continue;
                    }
                    return i == final_quote;
                }
                i += usize::from(slashes % 2 == 1 && i < final_quote);
            }
            true
        });
    memo.cookie_plain_repr = Some((opener, verdict));
    verdict
}

/// The innermost validated escaped serialized-string frame for `start` (at
/// serializer escape depth >= 1), if any. The line index validates each
/// candidate opener once and answers arbitrary-point queries from the stored
/// frame ranges instead of rescanning the line.
fn cookie_enclosing_encoded_frame_record(
    text: &str,
    start: usize,
    memo: &mut AnchorScanMemo,
) -> Option<CookieEncodedFrame> {
    ensure_wrapper_index(
        text,
        start,
        &mut memo.cookie_wrapper_index,
        &mut memo.quote_closer,
    );
    memo.cookie_wrapper_index.encoded_frame_at(start)
}

pub(super) fn cookie_enclosing_encoded_frame(
    text: &str,
    start: usize,
    memo: &mut AnchorScanMemo,
) -> Option<(u8, usize)> {
    cookie_enclosing_encoded_frame_record(text, start, memo).map(|frame| (frame.quote, frame.arity))
}

/// The innermost active escaped serialized string's content end around
/// `start`, provided that string encloses the scalar header field starting at
/// `field_start` rather than being the field's own quoted value delimiter.
pub(super) fn cookie_encoded_frame_content_end(
    text: &str,
    start: usize,
    field_start: usize,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let frame = cookie_enclosing_encoded_frame_record(text, start, memo)?;
    (frame.opener < field_start).then_some(frame.closer_run_start)
}

/// Whether an inner cookie-attribute quote consumed at `after_quote` ends the
/// bare cookie value instead of continuing into comma-joined content. Stops
/// cleanly at EOF, a real newline, a structural `}`/`]`, a complete `)` repr
/// closer, or a complete quoted JSON sibling key after a comma; every other
/// continuation (including an unquoted `name=value` pair or a standalone
/// quoted string element) stays inside the value.
fn cookie_bare_after_inner_quote_stop(
    text: &str,
    after_quote: usize,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let k = skip_hspace(bytes, after_quote);
    match bytes.get(k) {
        None | Some(b'\r' | b'\n') => true,
        Some(b'}' | b']') => true,
        Some(b')') => {
            is_strict_outer_quote_closer(text, k, false, memo, PreservedAnchors::default())
        }
        Some(b',') => {
            let nxt = skip_hspace(bytes, k + 1);
            let Some((_, open_len)) = quote_frame_at(bytes, nxt) else {
                return false;
            };
            is_complete_following_quoted_key(text, nxt + open_len, BareFrameKind::Colon, memo)
        }
        _ => false,
    }
}

/// Scan the remainder of a cookie header value starting right after the
/// leading `<cookie-name>=` token. One unified pass parameterized by `frame`:
/// never crosses real `\r`/`\n`, preserves subsequent headers after escaped
/// newlines (`\n`, `\r`, `\r\n`) in non-quoted frames, preserves enclosing
/// JSON/Python-repr records in bare frames (stopping before an unescaped
/// quote followed, with optional spaces/tabs, by `,`, `}`, `]`, a complete
/// `)` closer tail, or a real newline, while consuming backslash escapes as
/// value content so `\"` inside
/// JSON strings does not terminate early), tracks quotes at cookie/attribute
/// boundaries as inner value delimiters rather than outer closers, and fails
/// closed to EOL/EOF when unclosed or without a structural closer.
/// Whether any doubly escaped quoted cookie element contains a comma. Each
/// candidate is parsed once; a malformed candidate keeps the legacy wrapper.
fn cookie_wrapper_quoted_values_have_comma(bytes: &[u8], start: usize) -> bool {
    let mut cursor = start;
    loop {
        let mut candidate = cursor;
        let mut found = None;
        while candidate + 2 < bytes.len() {
            if bytes[candidate] == b'\\'
                && bytes[candidate + 1] == b'\\'
                && matches!(bytes[candidate + 2], b'"' | b'\'')
                && (candidate == start
                    || matches!(bytes[candidate - 1], b'=' | b' ' | b'\t' | b',' | b';'))
            {
                found = Some(candidate);
                break;
            }
            candidate += 1;
        }
        let Some(candidate) = found else {
            return false;
        };
        let quote = bytes[candidate + 2];
        let mut element_end = None;
        for stride in [3, 4] {
            if let Some(end) =
                wrapper_json_string_end_with_stride(bytes, candidate, quote, 2, stride)
            {
                element_end = Some(end);
                break;
            }
        }
        let Some(end) = element_end else {
            return false;
        };
        if bytes[candidate + 3..end - 3].contains(&b',') {
            return true;
        }
        cursor = end;
    }
}

pub(super) fn cookie_value_end(
    text: &str,
    start: usize,
    frame: CookieValueFrame,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let frame = match frame {
        CookieValueFrame::WrapperQuoted(_)
            if cookie_wrapper_quoted_values_have_comma(bytes, start) =>
        {
            CookieValueFrame::Bare
        }
        _ => frame,
    };
    match frame {
        CookieValueFrame::Quoted(quote) | CookieValueFrame::WrapperQuoted(quote) => {
            match scan_header_container_closer(text, start, quote, false, &mut memo.quote_closer) {
                AuthQuoteCloser::Closed(pos)
                | AuthQuoteCloser::UnclosedAtEol(pos)
                | AuthQuoteCloser::MalformedAt(pos) => pos,
            }
        }
        CookieValueFrame::Bare => {
            let encoded_frame = cookie_enclosing_encoded_frame_record(text, start, memo);
            let enclosing_quote = memo
                .cookie_wrapper_index
                .plain_frame_at(start)
                .map(|(quote, _)| quote);
            let context_key = bare_cookie_context_key(memo);
            let landing_rejected_before = memo.landing_quote_rejected;
            if let Some(end) = memo.bare_cookie_tail_hit(
                bytes,
                start,
                enclosing_quote,
                encoded_frame,
                context_key,
                landing_rejected_before,
            ) {
                return end;
            }
            let interior_start = bare_cookie_interior_start(bytes, start);
            let mut i = start;
            let mut open_quote: Option<u8> = None;
            let mut escaped_open_quote: Option<(u8, usize, usize)> = None;
            let mut tracker = BareCookieScanTracker::default();
            let end = 'scan: {
                while i < limit {
                    let iter_start = i;
                    let neutral = open_quote.is_none() && escaped_open_quote.is_none();
                    if iter_start > start
                        && neutral
                        && let Some(end) = memo.bare_cookie_tail_splice(
                            iter_start,
                            enclosing_quote,
                            encoded_frame,
                            context_key,
                            tracker.last_escaped_quote_run,
                            memo.landing_quote_rejected,
                        )
                    {
                        return end;
                    }
                    tracker.note_iteration_start(
                        iter_start,
                        neutral,
                        iter_start == start && interior_start,
                    );
                    let b = bytes[i];
                    if b == b'\r' || b == b'\n' {
                        break 'scan i;
                    }
                    if b == b'\\' {
                        let run_start = i;
                        while i < limit && bytes[i] == b'\\' {
                            i += 1;
                        }
                        let slashes = i - run_start;
                        if i >= limit {
                            break 'scan limit;
                        }
                        let next = bytes[i];
                        if matches!(next, b'n' | b'r') {
                            if slashes % 2 == 1 {
                                break 'scan i - 1;
                            }
                            continue;
                        }
                        if matches!(next, b'"' | b'\'') {
                            let previous_run_start = tracker.last_run_start;
                            let previous_run = tracker.last_escaped_quote_run.replace(slashes);
                            tracker.last_run_start = Some(run_start);
                            if let Some(previous_run) = previous_run
                                && slashes < previous_run
                            {
                                let after = skip_hspace(bytes, i + 1);
                                if bytes.get(after) == Some(&b',') {
                                    tracker.used_context = true;
                                    if is_quoted_key_member_sibling(
                                        text,
                                        after + 1,
                                        false,
                                        false,
                                        true,
                                        None,
                                        &mut memo.quote_closer,
                                    ) {
                                        tracker.guard_max_safe_start =
                                            Some(previous_run_start.unwrap_or(run_start));
                                        break 'scan i;
                                    }
                                }
                            }
                            if let Some(frame) = encoded_frame
                                && next == frame.quote
                                && run_start == frame.closer_run_start
                            {
                                break 'scan run_start;
                            }
                            if let Some((open_char, baseline, step)) = escaped_open_quote {
                                if next == open_char
                                    && cookie_inner_quote_closes(slashes, baseline, step)
                                {
                                    escaped_open_quote = None;
                                }
                                i += 1;
                                continue;
                            }
                            if slashes % 2 == 1 {
                                if open_quote.is_none()
                                    && cookie_inner_quote_boundary(bytes, run_start, start)
                                    && let Some(step) = cookie_inner_quote_step(slashes)
                                {
                                    escaped_open_quote = Some((next, slashes, step));
                                }
                                i += 1;
                                continue;
                            }
                            if open_quote == Some(next) {
                                open_quote = None;
                                i += 1;
                                tracker.used_context = true;
                                if cookie_bare_after_inner_quote_stop(text, i, memo) {
                                    break 'scan i;
                                }
                                continue;
                            }
                            if open_quote.is_none()
                                && cookie_inner_quote_boundary(bytes, run_start, start)
                                && let Some(step) = cookie_inner_quote_step(slashes)
                            {
                                escaped_open_quote = Some((next, slashes, step));
                                i += 1;
                                continue;
                            }
                            tracker.used_context = true;
                            match classify_even_quote_suffix_impl(
                                text,
                                i,
                                next,
                                false,
                                false,
                                EvenQuoteSuffixMode::CookieBare,
                                &mut memo.quote_closer,
                            ) {
                                PlainQuoteDecision::Close => break 'scan i,
                                PlainQuoteDecision::Content | PlainQuoteDecision::DeferSafe => {
                                    i += 1;
                                    continue;
                                }
                            }
                        }
                        if slashes % 2 == 1 {
                            let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
                            i += ch_len;
                        }
                        tracker.last_escaped_quote_run = Some(slashes);
                        tracker.last_run_start = Some(run_start);
                        continue;
                    }
                    if matches!(b, b'"' | b'\'') {
                        if open_quote == Some(b) {
                            open_quote = None;
                            i += 1;
                            tracker.used_context = true;
                            if cookie_bare_after_inner_quote_stop(text, i, memo) {
                                break 'scan i;
                            }
                            continue;
                        }
                        if open_quote.is_some() {
                            if enclosing_quote == Some(b) {
                                tracker.used_context = true;
                                if is_json_outer_quote_closer(text, i, &mut memo.quote_closer) {
                                    break 'scan i;
                                }
                            }
                            i += 1;
                            continue;
                        }
                        let structural_quote = enclosing_quote == Some(b)
                            || (b == b'"' && enclosing_quote.is_some() && {
                                tracker.used_context = true;
                                is_json_outer_quote_closer(text, i, &mut memo.quote_closer)
                            });
                        let k = skip_hspace(bytes, i + 1);
                        let closer_tail = structural_quote
                            && matches!(
                                bytes.get(k),
                                None | Some(b',' | b'}' | b']' | b'\r' | b'\n')
                            );
                        let sibling_closer =
                            structural_quote && matches!(bytes.get(k), Some(b'"' | b'\'')) && {
                                tracker.used_context = true;
                                is_strict_outer_quote_closer(
                                    text,
                                    k + 1,
                                    false,
                                    memo,
                                    PreservedAnchors::default(),
                                )
                            };
                        if closer_tail || sibling_closer {
                            break 'scan i;
                        }
                        if structural_quote && bytes.get(k) == Some(&b')') && {
                            tracker.used_context = true;
                            is_strict_outer_quote_closer(
                                text,
                                k,
                                false,
                                memo,
                                PreservedAnchors::default(),
                            )
                        } {
                            break 'scan i;
                        }
                        if i == start || matches!(bytes[i - 1], b'=' | b' ' | b'\t' | b',' | b';') {
                            open_quote = Some(b);
                        }
                        i += 1;
                        continue;
                    }
                    i += text[i..].chars().next().map_or(1, char::len_utf8);
                }
                i
            };
            if end > start && !(!landing_rejected_before && memo.landing_quote_rejected) {
                let (ranges, used_context) = tracker.finish(end);
                let new_slot = BareCookieTailSlot {
                    valid: true,
                    enclosing_quote,
                    encoded_frame,
                    scan_start: start,
                    end,
                    primary: BareCookieNeutralLayer {
                        scan_start: start,
                        context_key: used_context.then_some(context_key),
                        landing_flag_set: memo.landing_quote_rejected,
                        ranges,
                    },
                    extra: Vec::new(),
                };
                memo.store_bare_cookie_tail(start, enclosing_quote, encoded_frame, new_slot);
            }
            end
        }
        CookieValueFrame::EscapedQuoted(quote) => {
            let mut i = start;
            while i < limit {
                let b = bytes[i];
                if b == b'\r' || b == b'\n' {
                    break;
                }
                if b == b'\\' {
                    let run_start = i;
                    while i < limit && bytes[i] == b'\\' {
                        i += 1;
                    }
                    let slashes = i - run_start;
                    if i >= limit {
                        break;
                    }
                    let next = bytes[i];
                    if next == quote {
                        if slashes == 1 {
                            return run_start;
                        }
                        if slashes >= 5
                            && slashes % 4 == 1
                            && classify_even_quote_suffix(
                                text,
                                i,
                                quote,
                                false,
                                &mut memo.quote_closer,
                            ) != PlainQuoteDecision::Content
                        {
                            return i - 1;
                        }
                        i += 1;
                        continue;
                    }
                    if matches!(next, b'n' | b'r') {
                        if slashes % 2 == 1 {
                            return i - 1;
                        }
                        continue;
                    }
                    if slashes % 2 == 1 {
                        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                    continue;
                }
                i += text[i..].chars().next().map_or(1, char::len_utf8);
            }
            i
        }
    }
}

/// Mask HTTP `Cookie` and `Set-Cookie` header values whole while preserving
/// the header frame verbatim. The delimiter walk is linear via
/// `memchr_iter(b':')` with monotonic `cursor`; bare-value memo lookups add an
/// O(log K) factor when their inline neutral-range storage spills, and
/// `WrapperLineIndex` spills `plain_spans` to a sorted `Vec` and `encoded` to
/// a `BTreeMap`, with logarithmic lookups past inline capacity. Failed
/// candidates stop at the first non-token byte
/// (never crossing `:`), accepted matches advance `cursor` past the entire
/// value, and non-overlapping backslash runs keep total backward steps in
/// `has_odd_preceding_backslashes` bounded by `text.len()`.
fn mask_cookie_headers_edits(text: &str) -> Vec<(usize, usize)> {
    mask_cookie_headers_edits_into(text, None)
}

/// `mask_cookie_headers_edits`, additionally recording the spans whose resolved
/// value frame is a quoted or wrapper-quoted container in `containers`.
pub(super) fn mask_cookie_headers_edits_into(
    text: &str,
    containers: Option<&mut Vec<(usize, usize)>>,
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let collect_containers = containers.is_some();
    let mut driver = SerializedArrayDriver::new(
        ArrayLane::Cookie,
        PreservedAnchors::default(),
        collect_containers,
    );
    let mut cursor = 0usize;
    for colon in memchr_iter(b':', bytes) {
        if colon < cursor {
            continue;
        }
        driver.flush_before(colon);
        let prose_pos = driver.step_prose(colon, text);
        let active_prose = match prose_pos {
            ProsePosition::Span(span) => Some(span),
            ProsePosition::Jump(next) => {
                cursor = next;
                continue;
            }
            ProsePosition::Unbounded | ProsePosition::OutsideUnclosedNested => None,
        };
        let bracket_pos = skip_hspace(bytes, colon + 1);
        if bytes.get(bracket_pos) == Some(&b'[') {
            let legacy_key =
                serialized_array_key_before(&COOKIE_HEADER_NAMES, bytes, colon, cursor)
                    .filter(|&(name_start, _)| header_left_boundary_ok(bytes, name_start));
            if let Some((_array_name_start, key_frame)) = legacy_key {
                let outcome = driver.legacy_array(text, bracket_pos, key_frame);
                debug_assert!(!outcome.has_prose_element || ArrayLane::Cookie.is_reentry());
                cursor = driver.next_cursor(&outcome, bracket_pos, true);
                continue;
            }
            let expected = active_prose
                .map(|span| (span.embedded_arity, span.embedded_stride))
                .filter(|&(arity, _)| arity >= 3)
                .or_else(|| driver.encoded_deep_shape(text, colon));
            if let Some((expected_arity, expected_stride)) = expected
                && let Some((array_name_start, encoding)) = serialized_array_key_with_arity_before(
                    &COOKIE_HEADER_NAMES,
                    bytes,
                    colon,
                    cursor,
                    expected_arity,
                    expected_stride,
                )
                && header_left_boundary_ok(bytes, array_name_start)
            {
                let outcome = driver.deep_array(text, bracket_pos, encoding);
                debug_assert!(!outcome.has_prose_element || ArrayLane::Cookie.is_reentry());
                cursor = driver.next_cursor(&outcome, bracket_pos, outcome.emitted_any);
                continue;
            }
        }
        if matches!(prose_pos, ProsePosition::OutsideUnclosedNested) {
            continue;
        }
        let before_colon = skip_hspace_back(bytes, colon, cursor);
        let name_end = skip_quote_frame_back(bytes, before_colon, cursor);
        let key_had_closing_quote = name_end != before_colon;
        let Some(name_start) = match_name(&COOKIE_HEADER_NAMES, bytes, name_end, cursor) else {
            continue;
        };
        if !header_left_boundary_ok(bytes, name_start) {
            continue;
        }
        let (scan_text, scan_memo) = driver.scalar_input(text, active_prose);
        let scan_bytes = scan_text.as_bytes();
        let after_colon = skip_hspace(scan_bytes, colon + 1);
        let wrapper = if key_had_closing_quote {
            None
        } else {
            cookie_outer_wrapper_frame(scan_bytes, name_start)
        };
        let (frame, value_start) = cookie_value_frame_after_colon(scan_bytes, after_colon, wrapper);
        // RFC 6265 leading `<cookie-name>=` false-positive guard. A plain
        // wrapper around an escaped or double-escaped inner opener steps past
        // that opener so the whole wrapper interior masks to `***`.
        let guard_start = match frame {
            CookieValueFrame::WrapperQuoted(quote) => {
                value_start + cookie_wrapper_inner_quote_len(scan_bytes, value_start, quote)
            }
            CookieValueFrame::Quoted(_)
            | CookieValueFrame::EscapedQuoted(_)
            | CookieValueFrame::Bare => value_start,
        };
        let Some(eq) = cookie_name_eq_at(scan_bytes, guard_start) else {
            continue;
        };
        let mut value_end = cookie_value_end(scan_text, eq + 1, frame, scan_memo);
        if let Some(span) = active_prose {
            value_end = value_end.min(span.content_end);
        }
        if let Some(encoded_end) =
            driver.clamp_encoded_frame_end(text, eq + 1, name_start, active_prose)
        {
            value_end = value_end.min(encoded_end);
        }
        if value_end > value_start {
            driver.push_cookie_container(
                (value_start, value_end),
                !matches!(frame, CookieValueFrame::Bare),
            );
            cursor = value_end;
        } else {
            cursor = cursor.max(value_end);
        }
    }
    driver.finish(text, containers)
}

pub(super) fn mask_cookie_headers(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_cookie_headers_edits(text), "***")
}

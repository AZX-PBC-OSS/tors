//! JSON, quote, and wrapper framing helpers shared by the scrub scanners.

use crate::char_class_impl::is_python_space;

use super::lexical::{
    QuoteFrame, quote_frame_before, skip_hspace, skip_json_ws, skip_serialized_json_ws,
};
use super::scan_state::{AuthValueFrame, PlainQuoteDecision, QuoteCloserMemo};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EvenQuoteSuffixMode {
    Standard,
    EscapedContainer,
    OAuth,
    /// A bare cookie value never defers to a later plain quote: every
    /// non-closing suffix is credential content.
    CookieBare,
    /// A string element inside a serialized header array: closes only at a
    /// structural boundary or before a plain depth-0 quote after a comma.
    ArrayElement,
}

/// Whether `at` is an enclosing quote followed by a structural tail, so it
/// closes a completed inner container rather than opening another string.
pub(super) fn is_json_enclosing_quote_tail(bytes: &[u8], at: usize, quote: u8) -> bool {
    bytes.get(at) == Some(&quote)
        && matches!(
            bytes.get(at + 1),
            None | Some(b'\r' | b'\n' | b'}' | b']' | b')' | b',' | b' ' | b'\t')
        )
}

/// Whether `at` is any quote followed by a structural tail, for a validated
/// complete JSON element (either quote spelling is a clean continuation).
pub(super) fn is_json_any_quote_tail(bytes: &[u8], at: usize) -> bool {
    is_json_enclosing_quote_tail(bytes, at, b'"') || is_json_enclosing_quote_tail(bytes, at, b'\'')
}

/// Whether `at` begins a clean continuation after a complete JSON element:
/// end of text/line, a closing bracket run at a clean tail, a comma sibling,
/// or the enclosing repr quote that itself closes at a structural boundary.
pub(super) fn is_json_element_boundary(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    let nxt = skip_hspace(bytes, at);
    match bytes.get(nxt) {
        None | Some(b'\r' | b'\n' | b',') => true,
        Some(b']' | b'}' | b')') => {
            let mut k = nxt;
            while matches!(bytes.get(k), Some(b']' | b'}' | b')')) {
                k += 1;
            }
            let after = skip_hspace(bytes, k);
            match bytes.get(after) {
                None | Some(b'\r' | b'\n' | b',') => true,
                Some(b'"' | b'\'') => is_json_any_quote_tail(bytes, after),
                _ => false,
            }
        }
        Some(b'"' | b'\'') => is_json_any_quote_tail(bytes, nxt),
        _ => false,
    }
}

/// The byte after one JSON or Python-repr string escape at `pos` (the byte
/// after the backslash), or `None` when the escape is malformed. Double-quote
/// strings use RFC 8259 escapes plus repr's escaped single quote; single-quote
/// representation strings also admit Python's hex, long-Unicode, and octal escapes.
pub(super) fn json_escape_end(bytes: &[u8], pos: usize, quote: u8, limit: usize) -> Option<usize> {
    let &b = bytes.get(pos)?;
    if pos >= limit {
        return None;
    }
    let simple = match quote {
        b'"' => matches!(
            b,
            b'"' | b'\'' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
        ),
        b'\'' => matches!(
            b,
            b'"' | b'\'' | b'\\' | b'/' | b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v'
        ),
        _ => return None,
    };
    if simple {
        return Some(pos + 1);
    }
    if quote == b'\'' && matches!(b, b'0'..=b'7') {
        let mut end = pos + 1;
        while end < limit && end < pos + 3 && matches!(bytes[end], b'0'..=b'7') {
            end += 1;
        }
        return Some(end);
    }
    let digits = match (quote, b) {
        (_, b'u') => 4,
        (b'\'', b'x') => 2,
        (b'\'', b'U') => 8,
        _ => return None,
    };
    let end = pos + 1 + digits;
    (end <= limit && bytes[pos + 1..end].iter().all(u8::is_ascii_hexdigit)).then_some(end)
}

/// Whether every byte in a closed JSON/repr string's content is valid. Raw
/// control bytes are forbidden; backslash escapes are checked rather than
/// treated as opaque pairs.
pub(super) fn json_string_content_is_valid(
    bytes: &[u8],
    start: usize,
    end: usize,
    quote: u8,
) -> bool {
    let mut i = start;
    while i < end {
        let b = bytes[i];
        if b < 0x20 {
            return false;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        let Some(next) = json_escape_end(bytes, i + 1, quote, end) else {
            return false;
        };
        i = next;
    }
    true
}

/// The end offset of an RFC 8259 JSON number at `pos`, or `None` when `pos`
/// does not open one.
pub(super) fn json_number_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while matches!(bytes.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        _ => return None,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !matches!(bytes.get(i), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(bytes.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        if matches!(bytes.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        if !matches!(bytes.get(j), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(bytes.get(j), Some(b'0'..=b'9')) {
            j += 1;
        }
        i = j;
    }
    Some(i)
}

/// If `key_start` opens a quoted field name followed by `:`, return the offset
/// of the value after the colon.
pub(super) fn following_quoted_key_value_start(bytes: &[u8], key_start: usize) -> Option<usize> {
    let mut found = None;
    following_quoted_key_value_starts(bytes, key_start, false, |value| {
        found = Some(value);
        true
    });
    found
}

/// Iterator over the plausible value offsets after a quoted key's closing
/// frame. `key_start` sits after the opening quote: the scan walks the key's
/// own closing frame instead of applying the bare logfmt-name grammar to JSON
/// key content, which may be empty or contain arbitrary punctuation.
/// Noncanonical even backslash runs can yield several candidates because a
/// quote inside a repr-escaped JSON string is doubled to a run a raw JSON
/// delimiter would also admit; validating the value picks the real key closer
/// without another full parse or allocation.
pub(super) struct FollowingQuotedKeyScan<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) frame: QuoteFrame,
    pub(super) quote: u8,
    pub(super) allow_escaped_ws: bool,
    pub(super) i: usize,
    pub(super) finished: bool,
}

impl<'a> FollowingQuotedKeyScan<'a> {
    pub(super) fn new(bytes: &'a [u8], key_start: usize, allow_escaped_ws: bool) -> Option<Self> {
        let (frame, _) = quote_frame_before(bytes, key_start, 0)?;
        let quote = match frame {
            QuoteFrame::Plain(quote) | QuoteFrame::Escaped(quote) => quote,
        };
        Some(Self {
            bytes,
            frame,
            quote,
            allow_escaped_ws,
            i: key_start,
            finished: false,
        })
    }

    pub(super) fn next_value(&mut self) -> Option<usize> {
        if self.finished {
            return None;
        }
        let bytes = self.bytes;
        while self.i < bytes.len() {
            let i = self.i;
            if bytes[i] < 0x20 {
                self.finished = true;
                return None;
            }
            if bytes[i] == self.quote {
                self.finished = true;
                if matches!(self.frame, QuoteFrame::Plain(_)) {
                    let colon = skip_json_ws(bytes, i + 1, self.allow_escaped_ws);
                    if bytes.get(colon) == Some(&b':') {
                        return Some(skip_json_ws(bytes, colon + 1, self.allow_escaped_ws));
                    }
                }
                return None;
            }
            if bytes[i] != b'\\' {
                self.i = i + 1;
                continue;
            }
            let run_start = i;
            let mut end = i;
            while end < bytes.len() && bytes[end] == b'\\' {
                end += 1;
            }
            if end >= bytes.len() {
                self.finished = true;
                return None;
            }
            if bytes[end] != self.quote {
                if (end - run_start) % 2 == 1 {
                    let Some(escape_end) = json_escape_end(bytes, end, self.quote, bytes.len())
                    else {
                        self.finished = true;
                        return None;
                    };
                    self.i = escape_end;
                } else {
                    self.i = end;
                }
                continue;
            }
            let slashes = end - run_start;
            let closes = match self.frame {
                QuoteFrame::Plain(_) => slashes.is_multiple_of(2),
                QuoteFrame::Escaped(_) => slashes % 4 == 1,
            };
            self.i = end + 1;
            if closes {
                if slashes == 1 && matches!(self.frame, QuoteFrame::Escaped(_)) {
                    self.finished = true;
                }
                let colon = skip_json_ws(bytes, end + 1, self.allow_escaped_ws);
                if bytes.get(colon) == Some(&b':') {
                    return Some(skip_json_ws(bytes, colon + 1, self.allow_escaped_ws));
                }
                if self.finished {
                    return None;
                }
            }
        }
        self.finished = true;
        None
    }
}

/// Try each plausible quoted-key closer after `key_start` (the offset after the
/// opening quote), calling `accept` with the value offset after its colon and
/// continuing when it declines.
pub(super) fn following_quoted_key_value_starts(
    bytes: &[u8],
    key_start: usize,
    allow_escaped_ws: bool,
    mut accept: impl FnMut(usize) -> bool,
) -> bool {
    let Some(mut scan) = FollowingQuotedKeyScan::new(bytes, key_start, allow_escaped_ws) else {
        return false;
    };
    while let Some(value) = scan.next_value() {
        if accept(value) {
            return true;
        }
    }
    false
}

/// Whether a same-arity wrapper delimiter starts at `at`.
pub(super) fn starts_with_wrapper_delimiter(
    bytes: &[u8],
    at: usize,
    quote: u8,
    slashes: usize,
) -> bool {
    let mut pos = at;
    let mut seen = 0usize;
    while bytes.get(pos) == Some(&b'\\') {
        seen += 1;
        pos += 1;
        if seen > slashes {
            return false;
        }
    }
    seen == slashes && bytes.get(pos) == Some(&quote)
}

/// The quote position of a same-arity wrapper delimiter starting at `at`.
pub(super) fn wrapper_marker_at(bytes: &[u8], at: usize, quote: u8, arity: usize) -> Option<usize> {
    starts_with_wrapper_delimiter(bytes, at, quote, arity).then_some(at + arity)
}

pub(super) fn json_unicode_code_unit(bytes: &[u8], pos: usize) -> Option<(u16, usize)> {
    if bytes.get(pos) != Some(&b'u') {
        return None;
    }
    let mut unit = 0u16;
    for &byte in bytes.get(pos + 1..pos + 5)? {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        unit = (unit << 4) | u16::from(digit);
    }
    Some((unit, pos + 5))
}

/// End of an outer serializer's Unicode escape that decodes to inert raw text
/// inside the nested JSON string. Quotes, backslashes, controls, and unpaired
/// surrogates stay rejected because they would change the inner string grammar.
pub(super) fn wrapper_outer_unicode_escape_end(
    bytes: &[u8],
    pos: usize,
    quote: u8,
    slashes: usize,
    arity: usize,
) -> Option<usize> {
    if slashes > arity {
        return None;
    }
    let (first, end) = json_unicode_code_unit(bytes, pos)?;
    if first < 0x20 || first == u16::from(quote) || first == u16::from(b'\\') {
        return None;
    }
    match first {
        0xD800..=0xDBFF => {
            let mut next = end;
            for _ in 0..slashes {
                if bytes.get(next) != Some(&b'\\') {
                    return None;
                }
                next += 1;
            }
            let (second, end) = json_unicode_code_unit(bytes, next)?;
            (0xDC00..=0xDFFF).contains(&second).then_some(end)
        }
        0xDC00..=0xDFFF => None,
        _ => Some(end),
    }
}

/// End of one validated JSON string whose structural quotes use the wrapper's
/// exact escape arity and whose inner escape levels advance by `stride` bytes.
/// An odd inner run escapes a content quote; an even inner run closes the
/// string, so escaped trailing backslashes do not hide the real delimiter.
pub(super) fn wrapper_json_string_end_with_stride(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
    stride: usize,
) -> Option<usize> {
    let open_quote = wrapper_marker_at(bytes, at, quote, arity)?;
    let unit = stride;
    let mut i = open_quote + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 {
            return None;
        }
        if b == quote {
            return (arity == 0).then_some(i + 1);
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && bytes[i] == b'\\' {
            i += 1;
        }
        let slashes = i - run_start;
        if i >= bytes.len() || bytes[i] < 0x20 {
            return None;
        }
        if bytes[i] == quote {
            let inner_bytes = slashes.checked_sub(arity)?;
            if inner_bytes % unit != 0 {
                return None;
            }
            if (inner_bytes / unit).is_multiple_of(2) {
                return Some(i + 1);
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'u'
            && let Some(end) = wrapper_outer_unicode_escape_end(bytes, i, quote, slashes, arity)
        {
            i = end;
            continue;
        }
        if stride == arity + 2 && slashes == 1 && quote == b'"' && bytes[i] == b'\'' {
            // Python repr escapes its outer single quote even though JSON
            // leaves apostrophes alone; this is not an inner escape level.
            i += 1;
            continue;
        }
        if slashes % unit != 0 {
            return None;
        }
        if (slashes / unit) % 2 == 1 {
            i = json_escape_end(bytes, i, quote, bytes.len())?;
        }
    }
    None
}

/// Parse an ordinary JSON-nested string: each inner escape level adds one
/// backslash to the enclosing delimiter's arity.
pub(super) fn wrapper_json_string_end(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
) -> Option<usize> {
    wrapper_json_string_end_with_stride(bytes, at, quote, arity, arity + 1)
}

/// End of one complete JSON value whose structural quotes use the wrapper's
/// exact escape arity. Containers use an explicit stack so deeply nested
/// siblings cannot grow the call stack.
pub(super) fn wrapper_json_value_end_with_stride(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
    stride: usize,
) -> Option<usize> {
    const VALUE: u8 = 0;
    const VALUE_OR_CLOSE: u8 = 1;
    const KEY_OR_CLOSE: u8 = 2;
    const KEY: u8 = 3;
    const COMMA_OR_CLOSE: u8 = 4;

    let mut stack = Vec::new();
    let mut i = at;
    let mut state = VALUE;
    loop {
        i = skip_serialized_json_ws(bytes, i, arity);
        match state {
            VALUE => match bytes.get(i) {
                Some(b'{') => {
                    stack.push(b'{');
                    i += 1;
                    state = KEY_OR_CLOSE;
                }
                Some(b'[') => {
                    stack.push(b'[');
                    i += 1;
                    state = VALUE_OR_CLOSE;
                }
                Some(_) => {
                    if wrapper_marker_at(bytes, i, quote, arity).is_some() {
                        i = wrapper_json_string_end_with_stride(bytes, i, quote, arity, stride)?;
                    } else {
                        let mut end = None;
                        for literal in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
                        {
                            if bytes.get(i..).is_some_and(|tail| tail.starts_with(literal)) {
                                end = Some(i + literal.len());
                                break;
                            }
                        }
                        i = end.or_else(|| json_number_end(bytes, i))?;
                    }
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                }
                None => return None,
            },
            VALUE_OR_CLOSE => {
                if bytes.get(i) == Some(&b']') {
                    stack.pop();
                    i += 1;
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                } else {
                    state = VALUE;
                }
            }
            KEY_OR_CLOSE => {
                if bytes.get(i) == Some(&b'}') {
                    stack.pop();
                    i += 1;
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                } else {
                    state = KEY;
                }
            }
            KEY => {
                let key_end = wrapper_json_string_end_with_stride(bytes, i, quote, arity, stride)?;
                let colon = skip_serialized_json_ws(bytes, key_end, arity);
                if bytes.get(colon) != Some(&b':') {
                    return None;
                }
                i = colon + 1;
                state = VALUE;
            }
            COMMA_OR_CLOSE => match (stack.last().copied(), bytes.get(i)) {
                (Some(b'['), Some(b',')) => {
                    i += 1;
                    state = VALUE;
                }
                (Some(b'{'), Some(b',')) => {
                    i += 1;
                    state = KEY;
                }
                (Some(b'['), Some(b']')) | (Some(b'{'), Some(b'}')) => {
                    stack.pop();
                    i += 1;
                    if stack.is_empty() {
                        return Some(i);
                    }
                }
                _ => return None,
            },
            _ => unreachable!("wrapper JSON scanner state"),
        }
    }
}

/// End of the remaining same-arity JSON object members starting with the
/// value at `at`. A comma is only a boundary when another complete key/value
/// member follows it.
pub(super) fn wrapper_json_object_tail_with_stride(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
    stride: usize,
) -> WrapperArrayTail {
    let mut value_start = at;
    loop {
        let Some(value_end) =
            wrapper_json_value_end_with_stride(bytes, value_start, quote, arity, stride)
        else {
            return WrapperArrayTail::Failed(value_start);
        };
        let after = skip_serialized_json_ws(bytes, value_end, arity);
        match bytes.get(after) {
            None | Some(b'\r' | b'\n') => return WrapperArrayTail::Complete(after),
            Some(b'}' | b']' | b')') => return WrapperArrayTail::Complete(after + 1),
            Some(b',') => {
                let key_start = skip_serialized_json_ws(bytes, after + 1, arity);
                let Some(key_end) =
                    wrapper_json_string_end_with_stride(bytes, key_start, quote, arity, stride)
                else {
                    return WrapperArrayTail::Failed(after);
                };
                let colon = skip_serialized_json_ws(bytes, key_end, arity);
                if bytes.get(colon) != Some(&b':') {
                    return WrapperArrayTail::Failed(after);
                }
                value_start = skip_serialized_json_ws(bytes, colon + 1, arity);
            }
            _ => return WrapperArrayTail::Failed(after),
        }
    }
}

pub(super) fn wrapper_json_object_tail_end_with_stride(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
    stride: usize,
) -> Option<usize> {
    match wrapper_json_object_tail_with_stride(bytes, at, quote, arity, stride) {
        WrapperArrayTail::Complete(end) => Some(end),
        WrapperArrayTail::Failed(_) => None,
    }
}

pub(super) enum WrapperArrayTail {
    /// Validated tail ending after its first closing container (or at EOL/EOF).
    Complete(usize),
    /// Offset where the remaining sibling grammar became invalid.
    Failed(usize),
}

/// Validate a same-arity JSON array's remaining values, including its first
/// closing bracket. Each value is parsed once; commas never skip validation.
pub(super) fn wrapper_json_array_tail_with_stride(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
    stride: usize,
) -> WrapperArrayTail {
    let mut value_start = at;
    loop {
        let Some(value_end) =
            wrapper_json_value_end_with_stride(bytes, value_start, quote, arity, stride)
        else {
            return WrapperArrayTail::Failed(value_start);
        };
        let after = skip_serialized_json_ws(bytes, value_end, arity);
        match bytes.get(after) {
            None | Some(b'\r' | b'\n') => return WrapperArrayTail::Complete(after),
            Some(b'}' | b']' | b')') => return WrapperArrayTail::Complete(after + 1),
            Some(b',') => value_start = skip_serialized_json_ws(bytes, after + 1, arity),
            _ => return WrapperArrayTail::Failed(after),
        }
    }
}

/// End of a same-arity JSON array's remaining values, including its first
/// closing bracket. Each value is parsed once; commas never skip validation.
pub(super) fn wrapper_json_array_tail_end_with_stride(
    bytes: &[u8],
    at: usize,
    quote: u8,
    arity: usize,
    stride: usize,
) -> Option<usize> {
    match wrapper_json_array_tail_with_stride(bytes, at, quote, arity, stride) {
        WrapperArrayTail::Complete(end) => Some(end),
        WrapperArrayTail::Failed(_) => None,
    }
}

/// Whether the same-arity delimiter ending at `quote_pos` closes a JSON
/// string at serializer escape depth >= 1. Validate remaining object members
/// and complete array sibling tails at each strictly shallower enclosing
/// wrapper tail so malformed content after a plausible sibling cannot
/// masquerade as the outer boundary.
pub(super) fn wrapper_json_outer_closer_at(
    text: &str,
    quote_pos: usize,
    quote: u8,
    arity: usize,
    memo: &mut QuoteCloserMemo,
) -> bool {
    if arity == 0 {
        return false;
    }
    let bytes = text.as_bytes();
    let mut after = quote_pos + 1;
    let mut arity = arity;
    let mut crossed_closers = false;
    loop {
        match bytes.get(after) {
            None | Some(b'\r' | b'\n') => return true,
            Some(b',') => {
                let next_start = skip_serialized_json_ws(bytes, after + 1, arity);
                let original_arity = arity;
                let member_arity = if crossed_closers {
                    let mut key_quote = next_start;
                    while bytes.get(key_quote) == Some(&b'\\') {
                        key_quote += 1;
                    }
                    if bytes.get(key_quote) != Some(&quote) {
                        None
                    } else {
                        let key_arity = key_quote - next_start;
                        (key_arity <= arity).then_some(key_arity)
                    }
                } else {
                    Some(arity)
                };
                let mut member_end = member_arity.and_then(|member_arity| {
                    let key_end = wrapper_json_string_end(bytes, next_start, quote, member_arity)?;
                    let colon = skip_serialized_json_ws(bytes, key_end, member_arity);
                    if bytes.get(colon) != Some(&b':') {
                        return None;
                    }
                    let value_start = skip_serialized_json_ws(bytes, colon + 1, member_arity);
                    let end = memo.wrapper_object_tail(bytes, value_start, quote, member_arity)?;
                    Some((member_arity, end))
                });
                // An object member tail must close with `}`; a `]`/`)` terminator
                // is malformed, so fall back to the array-tail validator.
                if let Some((_, end)) = member_end
                    && end > 0
                    && matches!(bytes.get(end - 1), Some(b']' | b')'))
                {
                    member_end = None;
                }
                if let Some((member_arity, end)) = member_end {
                    arity = member_arity;
                    crossed_closers |= end > 0 && bytes.get(end - 1) == Some(&b'}');
                    after = skip_serialized_json_ws(bytes, end, arity);
                    continue;
                } else {
                    let Some(end) =
                        memo.wrapper_array_tail(bytes, next_start, quote, original_arity)
                    else {
                        return false;
                    };
                    crossed_closers |=
                        end > 0 && matches!(bytes.get(end - 1), Some(b'}' | b']' | b')'));
                    after = skip_serialized_json_ws(bytes, end, arity);
                    continue;
                }
            }
            Some(b'}' | b']' | b')') => {
                crossed_closers = true;
                while matches!(bytes.get(after), Some(b'}' | b']' | b')')) {
                    after += 1;
                }
                after = skip_serialized_json_ws(bytes, after, arity);
                continue;
            }
            _ => {}
        }
        if after >= bytes.len() || matches!(bytes[after], b'\r' | b'\n') {
            return true;
        }
        let mut run_end = after;
        while bytes.get(run_end) == Some(&b'\\') {
            run_end += 1;
        }
        if bytes.get(run_end) != Some(&quote) {
            return false;
        }
        let next_arity = run_end - after;
        if next_arity >= arity {
            return false;
        }
        after = run_end + 1;
        arity = next_arity;
        crossed_closers = false;
    }
}

/// Whether `pos` opens a nonempty logfmt `name=value` field, rather than an
/// empty or `=`/`==`-padding-shaped token that only looks like one.
///
/// The value has to be attached for a glued field (`foo=`, `YWJjZGVm=`, and
/// `k2==` are credential material and not boundaries), while a spaced field
/// (`status = 200`) skips the horizontal whitespace after `=` and still needs
/// a nonempty value, so `status = ` is credential material too.
pub(super) fn is_strict_nonempty_eq_field_at(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let Some((name, after)) = strict_field_name_and_after(bytes, pos) else {
        return false;
    };
    if bytes.get(after) != Some(&b'=') {
        return false;
    }
    let val_start = if after > pos + name.len() {
        skip_hspace(bytes, after + 1)
    } else {
        after + 1
    };
    match text[val_start..].chars().next() {
        None => false,
        Some('\\') => !matches!(
            bytes.get(val_start + 1),
            None | Some(b'n' | b'r' | b'\r' | b'\n')
        ),
        Some(c) => {
            !is_python_space(c) && !matches!(c, '=' | ',' | ';' | '&' | ')' | ']' | '}' | '>')
        }
    }
}

pub(super) fn strict_field_name_and_after(
    bytes: &[u8],
    name_start: usize,
) -> Option<(&[u8], usize)> {
    let mut j = name_start;
    match bytes.get(j) {
        Some(b) if b.is_ascii_alphanumeric() => j += 1,
        _ => return None,
    }
    while bytes
        .get(j)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        j += 1;
    }
    Some((&bytes[name_start..j], skip_hspace(bytes, j)))
}

/// Skip structural whitespace at any serializer depth: real spaces, tabs,
/// CR/LF, and literal `\n`/`\r`/`\t` escape runs.
pub(super) fn skip_serialized_array_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'\\' => {
                let mut run_end = i;
                while run_end < bytes.len() && bytes[run_end] == b'\\' {
                    run_end += 1;
                }
                match bytes.get(run_end) {
                    Some(b'n' | b'r' | b't') => i = run_end + 1,
                    _ => break,
                }
            }
            _ => break,
        }
    }
    i
}

pub(super) fn is_serialized_array_ws_at(bytes: &[u8], pos: usize) -> bool {
    match bytes.get(pos) {
        None => false,
        Some(b' ' | b'\t' | b'\r' | b'\n') => true,
        Some(b'\\') => {
            let mut run_end = pos;
            while run_end < bytes.len() && bytes[run_end] == b'\\' {
                run_end += 1;
            }
            matches!(bytes.get(run_end), Some(b'n' | b'r' | b't'))
        }
        _ => false,
    }
}

pub(super) fn is_serialized_scalar_delimiter(bytes: &[u8], pos: usize) -> bool {
    match bytes.get(pos) {
        None => true,
        Some(b',' | b']' | b'}') => true,
        Some(_) => is_serialized_array_ws_at(bytes, pos),
    }
}

/// Classifier for a quote after an even backslash run inside a serialized
/// array string element: closes only at a structural boundary or before a
/// plain depth-0 quote after a comma, never accepting an escaped quote.
pub(super) fn classify_array_element_quote_suffix(
    text: &str,
    quote_pos: usize,
) -> PlainQuoteDecision {
    let bytes = text.as_bytes();
    let after = quote_pos + 1;
    if matches!(bytes.get(after), None | Some(b'\r' | b'\n')) {
        return PlainQuoteDecision::Close;
    }
    let ws = skip_serialized_array_ws(bytes, after);
    match bytes.get(ws) {
        None | Some(b']' | b'}' | b':') => PlainQuoteDecision::Close,
        Some(b',') => {
            let nxt = skip_serialized_array_ws(bytes, ws + 1);
            if nxt >= bytes.len() {
                return PlainQuoteDecision::Close;
            }
            match bytes[nxt] {
                b']' | b'}' | b'{' | b'[' | b'"' | b'\'' => return PlainQuoteDecision::Close,
                _ => {}
            }
            for literal in [
                b"null".as_slice(),
                b"true",
                b"false",
                b"None",
                b"True",
                b"False",
            ] {
                if bytes[nxt..].starts_with(literal) {
                    let end = nxt + literal.len();
                    if is_serialized_scalar_delimiter(bytes, end) {
                        return PlainQuoteDecision::Close;
                    }
                }
            }
            if let Some(end) = json_number_end(bytes, nxt)
                && is_serialized_scalar_delimiter(bytes, end)
            {
                return PlainQuoteDecision::Close;
            }
            PlainQuoteDecision::Content
        }
        _ => PlainQuoteDecision::Content,
    }
}

/// Whether `frame`'s closing delimiter sits exactly at `pos`.
pub(super) fn auth_frame_closer_at(bytes: &[u8], pos: usize, frame: AuthValueFrame) -> bool {
    match frame {
        AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
            bytes.get(pos) == Some(&quote)
        }
        AuthValueFrame::EscapedQuoted(quote) => {
            bytes.get(pos) == Some(&b'\\') && bytes.get(pos + 1) == Some(&quote)
        }
        AuthValueFrame::DoubleEscapedQuoted(quote) => {
            bytes.get(pos) == Some(&b'\\')
                && bytes.get(pos + 1) == Some(&b'\\')
                && bytes.get(pos + 2) == Some(&quote)
        }
        AuthValueFrame::Bare { .. } => false,
    }
}

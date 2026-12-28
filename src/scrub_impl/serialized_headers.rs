//! In-place scrubbing for serialized multi-value HTTP credential header
//! arrays: a quoted header key followed by `:` and `[` in JSON or Python
//! repr logs (`{"x-api-key": ["a", "b"]}`).
//!
//! The tokenizer is iterative (a stack-local root container plus a lazy
//! `nested` vector that stays empty on flat arrays) and handles compact,
//! pretty LF/CRLF, Python `repr`, depth-1 JSON-in-JSON, `repr(json.dumps(...))`,
//! mixed `json.dumps(repr(json.dumps(...)))`, and depth-2 serializers with
//! escape-depth-aware string scanning. Each
//! string element resolves through its concrete [`ArrayLane`], with flat scans
//! streaming mask spans directly into caller-owned buffers without per-array
//! temporary vectors; [`ArrayScanWatermark`] bounds rescans to six inline slots (plus
//! lazily allocated deep encodings for prose reentry), and
//! [`merge_slot_spans`]/[`intersect_sorted_exact_subset`] keep emitted spans
//! sorted, disjoint, and exact-subset synchronized for the redactor's
//! `quoted_containers` walk.
//!
//! Explicit out-of-scope deferrals (not handled here): `oauth_tokens` arrays,
//! Go `fmt.Printf` unquoted bracket syntax and bare unquoted `[` values,
//! Python tuple serialization, closer-led comma lists, the pre-existing scalar
//! Basic `auth_headers` no-op span on `Authorization: Bearer ***`, and
//! arbitrary self-matching custom-replacement idempotence / caller replacement
//! JSON-escaping.

use super::*;

/// The concrete header lane a serialized array's string elements resolve
/// under. Concrete enum dispatch keeps the tokenizer out of five LLVM
/// monomorphizations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ArrayLane {
    Cookie,
    ApiKey,
    AuthBasic,
    AuthExtended,
    AuthStrict,
}

impl ArrayLane {
    /// Lanes whose prose elements can contain another header candidate, so
    /// the lane keeps walking inside a scanned array to reach it. The
    /// non-reentry lanes resolve every string to a mask or preservation and
    /// skip the whole array once scanned.
    pub(super) fn is_reentry(self) -> bool {
        matches!(self, Self::Cookie | Self::AuthBasic | Self::AuthExtended)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElementResolution {
    Masked((usize, usize)),
    Preserved,
    Prose,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ArrayScanOutcome {
    pub(super) scan_end: usize,
    /// Pre-allowlist candidate span emission flag for strict candidate frames.
    pub(super) emitted_any: bool,
    pub(super) has_prose_element: bool,
    pub(super) had_collision: bool,
    /// A walk that entered a nested container and stopped before closing the
    /// root array; prose reentry must still visit structural positions for the
    /// unclosed-nested watermark collision.
    pub(super) unclosed_nested_walk: bool,
}

#[derive(Clone, Copy, Default)]
pub(super) struct ArrayWatermarkSlot {
    pub(super) seen_until: usize,
    pub(super) closed_nested_walk: bool,
}

#[derive(Default)]
pub(super) struct ArrayScanWatermark {
    pub(super) slots: [ArrayWatermarkSlot; 6],
    deep_slots: Vec<(ArrayEncoding, ArrayWatermarkSlot)>,
}

impl ArrayScanWatermark {
    pub(super) fn deep_slot(&self, encoding: ArrayEncoding) -> ArrayWatermarkSlot {
        self.deep_slots
            .iter()
            .find_map(|&(candidate, slot)| (candidate == encoding).then_some(slot))
            .unwrap_or_default()
    }

    pub(super) fn set_deep_slot(&mut self, encoding: ArrayEncoding, slot: ArrayWatermarkSlot) {
        if let Some((_, current)) = self
            .deep_slots
            .iter_mut()
            .find(|(candidate, _)| *candidate == encoding)
        {
            *current = slot;
        } else {
            self.deep_slots.push((encoding, slot));
        }
    }
}

/// The structural quote encoding of one serialized header array: the quote
/// byte, the exact backslash arity before structural quotes, and the
/// per-escape-level backslash stride inside its string elements. Legacy
/// frames retain the bounded depth-0/1/2 scanner rules; deeper frames use the
/// arbitrary-arity wrapper rules without widening the global quote-frame
/// enum.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ArrayEncoding {
    quote: u8,
    arity: usize,
    stride: usize,
    legacy: Option<AuthValueFrame>,
}

impl ArrayEncoding {
    fn from_legacy(
        text: &str,
        bracket_pos: usize,
        frame: AuthValueFrame,
        memo: &mut AnchorScanMemo,
    ) -> Self {
        let stride = array_escape_stride(text, bracket_pos, frame, memo);
        let (quote, arity) = match frame {
            AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => (quote, 0),
            AuthValueFrame::EscapedQuoted(quote) => (quote, 1),
            AuthValueFrame::DoubleEscapedQuoted(quote) => (quote, 2),
            AuthValueFrame::Bare { .. } => (b'"', 0),
        };
        Self {
            quote,
            arity,
            stride,
            legacy: Some(frame),
        }
    }

    pub(super) fn stride_for_arity(arity: usize) -> usize {
        // Odd arities are plain JSON escape levels (`a + 1`); even arities
        // are Python-repr-doubled structural quotes (`a + 2`).
        if arity % 2 == 1 { arity + 1 } else { arity + 2 }
    }

    fn deep(quote: u8, arity: usize, stride: usize) -> Option<Self> {
        if arity < 3 {
            return None;
        }
        Some(Self {
            quote,
            arity,
            stride,
            legacy: None,
        })
    }

    pub(super) fn arity(self) -> usize {
        self.arity
    }

    pub(super) fn set_stride(&mut self, stride: usize) {
        self.stride = stride;
    }

    fn embedded_record_arity(self) -> usize {
        self.arity + self.stride
    }

    fn embedded_record_stride(self) -> usize {
        self.stride * 2
    }
}

/// One prose string element recorded by the array scanner for lane reentry:
/// its content bounds and the structural quote arity of a serialized record
/// embedded one escape level deeper in that content.
#[derive(Clone, Copy)]
pub(super) struct ProseSpan {
    pub(super) content_start: usize,
    pub(super) content_end: usize,
    pub(super) embedded_arity: usize,
    pub(super) embedded_stride: usize,
    pub(super) encoded: bool,
}

/// The array-key watermark slot for a quoted key frame: serializer escape
/// depth (0, 1, or 2) times two plus the quote spelling.
pub(super) fn array_key_slot(frame: AuthValueFrame) -> usize {
    let (depth, quote) = match frame {
        AuthValueFrame::Quoted(quote) => (0usize, quote),
        AuthValueFrame::EscapedQuoted(quote) => (1usize, quote),
        AuthValueFrame::DoubleEscapedQuoted(quote) => (2usize, quote),
        AuthValueFrame::WrapperQuoted(quote) => (0usize, quote),
        AuthValueFrame::Bare { .. } => (0usize, b'"'),
    };
    depth * 2 + usize::from(quote == b'\'')
}

/// Match a quoted header key ending at `colon` within `floor..colon`,
/// bounded to at most three backslashes of quote-escape lookbehind. Returns
/// the key's first name byte and its quote frame.
pub(super) fn serialized_array_key_before(
    names: &[&str],
    bytes: &[u8],
    colon: usize,
    floor: usize,
) -> Option<(usize, AuthValueFrame)> {
    if colon > bytes.len() || floor > colon {
        return None;
    }
    let before = skip_hspace_back(bytes, colon, floor);
    if before <= floor {
        return None;
    }
    let quote_pos = before - 1;
    let quote = *bytes.get(quote_pos)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let mut slashes = 0usize;
    let mut run_start = quote_pos;
    while run_start > 0 && bytes[run_start - 1] == b'\\' {
        if slashes == 3 {
            return None;
        }
        slashes += 1;
        run_start -= 1;
    }
    let (frame, close_len) = match slashes {
        0 => (AuthValueFrame::Quoted(quote), 1),
        1 => (AuthValueFrame::EscapedQuoted(quote), 2),
        2 => (AuthValueFrame::DoubleEscapedQuoted(quote), 3),
        _ => return None,
    };
    let name_end = before.checked_sub(close_len)?;
    if name_end < floor {
        return None;
    }
    let name_start = match_name(names, bytes, name_end, floor)?;
    let open_start = name_start.checked_sub(close_len)?;
    if open_start < floor {
        return None;
    }
    if open_start > 0 && bytes[open_start - 1] == b'\\' {
        return None;
    }
    let opener_matches = match frame {
        AuthValueFrame::Quoted(quote) => bytes.get(open_start) == Some(&quote),
        AuthValueFrame::EscapedQuoted(quote) => {
            bytes.get(open_start) == Some(&b'\\') && bytes.get(open_start + 1) == Some(&quote)
        }
        AuthValueFrame::DoubleEscapedQuoted(quote) => {
            bytes.get(open_start) == Some(&b'\\')
                && bytes.get(open_start + 1) == Some(&b'\\')
                && bytes.get(open_start + 2) == Some(&quote)
        }
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => false,
    };
    if !opener_matches {
        return None;
    }
    if open_start > 0 && is_ascii_word_byte(bytes[open_start - 1]) {
        return None;
    }
    Some((name_start, frame))
}

/// Match a quoted header key at an arbitrary raw backslash arity, bounded to
/// an expected arity derived from the active serialized string encoding.
/// Deliberately separate from the root bounded key recognizer so the global
/// lookbehind ceiling and quote-frame enum stay unchanged.
pub(super) fn serialized_array_key_with_arity_before(
    names: &[&str],
    bytes: &[u8],
    colon: usize,
    floor: usize,
    arity: usize,
    stride: usize,
) -> Option<(usize, ArrayEncoding)> {
    if colon > bytes.len() || floor > colon || arity < 3 {
        return None;
    }
    let before = skip_hspace_back(bytes, colon, floor);
    if before <= floor {
        return None;
    }
    let quote_pos = before - 1;
    let quote = *bytes.get(quote_pos)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let run_start = quote_pos.checked_sub(arity)?;
    if run_start < floor || !bytes[run_start..quote_pos].iter().all(|&b| b == b'\\') {
        return None;
    }
    if run_start > 0 && bytes[run_start - 1] == b'\\' {
        return None;
    }
    let name_end = run_start;
    let name_start = match_name(names, bytes, name_end, floor)?;
    let close_len = arity + 1;
    let open_start = name_start.checked_sub(close_len)?;
    if open_start < floor || bytes[name_start - 1] != quote {
        return None;
    }
    if !bytes[open_start..name_start - 1]
        .iter()
        .all(|&b| b == b'\\')
    {
        return None;
    }
    if open_start > 0 && bytes[open_start - 1] == b'\\' {
        return None;
    }
    if open_start > 0 && is_ascii_word_byte(bytes[open_start - 1]) {
        return None;
    }
    Some((name_start, ArrayEncoding::deep(quote, arity, stride)?))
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

fn is_serialized_array_ws_at(bytes: &[u8], pos: usize) -> bool {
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

fn is_serialized_scalar_delimiter(bytes: &[u8], pos: usize) -> bool {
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

#[derive(Clone, Copy)]
struct ArrayString {
    content_start: usize,
    content_end: usize,
    closer_end: usize,
}

#[derive(Clone, Copy)]
struct ArrayStringScan {
    string: ArrayString,
    closed: bool,
}

fn array_string_opener(bytes: &[u8], pos: usize, depth: usize) -> Option<(AuthValueFrame, usize)> {
    match depth {
        0 => match bytes.get(pos) {
            Some(&quote @ (b'"' | b'\'')) => Some((AuthValueFrame::Quoted(quote), 1)),
            _ => None,
        },
        1 => {
            if bytes.get(pos) == Some(&b'\\')
                && let Some(&quote @ (b'"' | b'\'')) = bytes.get(pos + 1)
            {
                Some((AuthValueFrame::EscapedQuoted(quote), 2))
            } else {
                None
            }
        }
        2 => {
            if bytes.get(pos) == Some(&b'\\')
                && bytes.get(pos + 1) == Some(&b'\\')
                && let Some(&quote @ (b'"' | b'\'')) = bytes.get(pos + 2)
            {
                Some((AuthValueFrame::DoubleEscapedQuoted(quote), 3))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The raw backslashes between successive serializer escape levels for one
/// array's strings. A plain key nested inside an unlike plain quote is a
/// Python-repr wrapper around JSON, so every JSON backslash is doubled.
fn array_escape_stride(
    text: &str,
    bracket_pos: usize,
    key_frame: AuthValueFrame,
    memo: &mut AnchorScanMemo,
) -> usize {
    match key_frame {
        AuthValueFrame::Quoted(quote) => {
            let enclosing = cookie_enclosing_quote_before(text, bracket_pos, memo);
            if matches!(enclosing, Some(wrapper) if wrapper != quote) {
                2
            } else {
                1
            }
        }
        AuthValueFrame::EscapedQuoted(quote) => {
            if cookie_enclosing_plain_repr_before(text, bracket_pos, quote, memo) {
                4
            } else {
                2
            }
        }
        AuthValueFrame::DoubleEscapedQuoted(_) => 4,
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => 1,
    }
}

fn scan_array_string(
    text: &str,
    content_start: usize,
    frame: AuthValueFrame,
    escape_stride: usize,
    memo: &mut AnchorScanMemo,
) -> ArrayStringScan {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let Some(quote) = auth_frame_quote(frame) else {
        return ArrayStringScan {
            string: ArrayString {
                content_start,
                content_end: content_start,
                closer_end: content_start,
            },
            closed: false,
        };
    };
    let mut i = content_start;
    match frame {
        AuthValueFrame::Quoted(_) => {
            while i < limit {
                let b = bytes[i];
                if matches!(b, b'\r' | b'\n') {
                    break;
                }
                if b == quote {
                    return ArrayStringScan {
                        string: ArrayString {
                            content_start,
                            content_end: i,
                            closer_end: i + 1,
                        },
                        closed: true,
                    };
                }
                if b == b'\\' {
                    let run_start = i;
                    let mut run_end = i;
                    while run_end < limit && bytes[run_end] == b'\\' {
                        run_end += 1;
                    }
                    let slashes = run_end - run_start;
                    if run_end >= limit {
                        i = run_end;
                        continue;
                    }
                    if bytes[run_end] == quote {
                        let quote_pos = run_end;
                        if !slashes.is_multiple_of(escape_stride)
                            || (slashes / escape_stride) % 2 == 1
                        {
                            i = quote_pos + 1;
                            continue;
                        }
                        match classify_even_quote_suffix_impl(
                            text,
                            quote_pos,
                            quote,
                            false,
                            false,
                            EvenQuoteSuffixMode::ArrayElement,
                            &mut memo.quote_closer,
                        ) {
                            PlainQuoteDecision::Close => {
                                return ArrayStringScan {
                                    string: ArrayString {
                                        content_start,
                                        content_end: quote_pos,
                                        closer_end: quote_pos + 1,
                                    },
                                    closed: true,
                                };
                            }
                            PlainQuoteDecision::Content | PlainQuoteDecision::DeferSafe => {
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
        }
        AuthValueFrame::EscapedQuoted(_) | AuthValueFrame::DoubleEscapedQuoted(_) => {
            let arity = key_frame_depth(frame);
            while i < limit {
                let b = bytes[i];
                if matches!(b, b'\r' | b'\n') {
                    break;
                }
                if b == b'\\' {
                    let run_start = i;
                    let mut run_end = i;
                    while run_end < limit && bytes[run_end] == b'\\' {
                        run_end += 1;
                    }
                    let slashes = run_end - run_start;
                    if run_end >= limit {
                        i = run_end;
                        continue;
                    }
                    if bytes[run_end] == quote {
                        let quote_pos = run_end;
                        let inner_bytes = slashes
                            .checked_sub(arity)
                            .filter(|inner| inner.is_multiple_of(escape_stride));
                        let Some(inner_bytes) = inner_bytes else {
                            if slashes.is_multiple_of(2) {
                                break;
                            }
                            i = quote_pos + 1;
                            continue;
                        };
                        if (inner_bytes / escape_stride) % 2 == 1 {
                            i = quote_pos + 1;
                            continue;
                        }
                        return ArrayStringScan {
                            string: ArrayString {
                                content_start,
                                content_end: quote_pos - arity,
                                closer_end: quote_pos + 1,
                            },
                            closed: true,
                        };
                    }
                    i = run_end;
                    continue;
                }
                if b == quote {
                    break;
                }
                i += 1;
            }
        }
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => {}
    }
    let stop = i.min(limit);
    ArrayStringScan {
        string: ArrayString {
            content_start,
            content_end: stop,
            closer_end: stop,
        },
        closed: false,
    }
}

fn array_string_opener_encoded(
    bytes: &[u8],
    pos: usize,
    encoding: ArrayEncoding,
) -> Option<(Option<AuthValueFrame>, usize)> {
    if let Some(frame) = encoding.legacy {
        let depth = key_frame_depth(frame);
        return array_string_opener(bytes, pos, depth).map(|(frame, len)| (Some(frame), len));
    }
    let quote_pos = pos.checked_add(encoding.arity)?;
    if quote_pos >= bytes.len()
        || bytes[pos..quote_pos].iter().any(|&b| b != b'\\')
        || bytes[quote_pos] != encoding.quote
    {
        return None;
    }
    Some((None, encoding.arity + 1))
}

fn scan_array_string_encoded(
    text: &str,
    content_start: usize,
    legacy_frame: Option<AuthValueFrame>,
    encoding: ArrayEncoding,
    memo: &mut AnchorScanMemo,
) -> ArrayStringScan {
    if let Some(frame) = legacy_frame {
        return scan_array_string(text, content_start, frame, encoding.stride, memo);
    }
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let quote = encoding.quote;
    let arity = encoding.arity;
    let stride = encoding.stride;
    let mut i = content_start;
    while i < limit {
        let b = bytes[i];
        if b < 0x20 {
            break;
        }
        if b == b'\\' {
            let run_start = i;
            while i < limit && bytes[i] == b'\\' {
                i += 1;
            }
            let slashes = i - run_start;
            if i >= limit || bytes[i] < 0x20 {
                break;
            }
            if bytes[i] == quote {
                let Some(inner_bytes) = slashes.checked_sub(arity) else {
                    break;
                };
                if !inner_bytes.is_multiple_of(stride) {
                    break;
                }
                if (inner_bytes / stride) % 2 == 1 {
                    i += 1;
                    continue;
                }
                let quote_pos = i;
                return ArrayStringScan {
                    string: ArrayString {
                        content_start,
                        content_end: quote_pos - arity,
                        closer_end: quote_pos + 1,
                    },
                    closed: true,
                };
            }
            // Python repr escapes its outer single quote even when the JSON
            // content leaves apostrophes unescaped; remove that repr escape
            // slash before validating the encoded backslash run.
            if stride != arity + 1 && quote == b'"' && bytes[i] == b'\'' {
                i += 1;
                continue;
            }
            if !slashes.is_multiple_of(stride) {
                break;
            }
            if (slashes / stride) % 2 == 1 {
                let Some(end) = json_escape_end(bytes, i, quote, limit) else {
                    break;
                };
                i = end;
            }
            continue;
        }
        if b == quote {
            if arity == 0 {
                return ArrayStringScan {
                    string: ArrayString {
                        content_start,
                        content_end: i,
                        closer_end: i + 1,
                    },
                    closed: true,
                };
            }
            break;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    let stop = i.min(limit);
    ArrayStringScan {
        string: ArrayString {
            content_start,
            content_end: stop,
            closer_end: stop,
        },
        closed: false,
    }
}

fn array_hspace_end(bytes: &[u8], pos: usize, end: usize, escape_stride: usize) -> Option<usize> {
    if pos >= end {
        return None;
    }
    match bytes.get(pos)? {
        b' ' | b'\t' => Some(pos + 1),
        b'\\' => {
            let mut run_end = pos;
            while run_end < end && bytes[run_end] == b'\\' {
                run_end += 1;
            }
            (run_end - pos == escape_stride && run_end < end && bytes[run_end] == b't')
                .then_some(run_end + 1)
        }
        _ => None,
    }
}

fn skip_array_hspace_bounded(
    bytes: &[u8],
    mut from: usize,
    end: usize,
    escape_stride: usize,
) -> usize {
    while let Some(next) = array_hspace_end(bytes, from, end, escape_stride) {
        from = next;
    }
    from
}

fn array_whitespace_end(
    bytes: &[u8],
    pos: usize,
    end: usize,
    escape_stride: usize,
) -> Option<usize> {
    if let Some(next) = array_hspace_end(bytes, pos, end, escape_stride) {
        return Some(next);
    }
    if bytes.get(pos) != Some(&b'\\') {
        return None;
    }
    let mut run_end = pos;
    while run_end < end && bytes[run_end] == b'\\' {
        run_end += 1;
    }
    (run_end - pos == escape_stride
        && run_end < end
        && matches!(bytes[run_end], b'n' | b'r' | b't'))
    .then_some(run_end + 1)
}

fn skip_array_whitespace_bounded(
    bytes: &[u8],
    mut from: usize,
    end: usize,
    escape_stride: usize,
) -> usize {
    while let Some(next) = array_whitespace_end(bytes, from, end, escape_stride) {
        from = next;
    }
    from
}

fn skip_array_hspace_back_bounded(
    bytes: &[u8],
    mut at: usize,
    floor: usize,
    escape_stride: usize,
) -> usize {
    while at > floor {
        if matches!(bytes[at - 1], b' ' | b'\t') {
            at -= 1;
            continue;
        }
        if bytes[at - 1] == b't' {
            let mut run_start = at - 1;
            while run_start > floor && bytes[run_start - 1] == b'\\' {
                run_start -= 1;
            }
            if at - 1 - run_start == escape_stride {
                at = run_start;
                continue;
            }
        }
        break;
    }
    at
}

fn array_credential_is_preserved(text: &str, start: usize, content_end: usize) -> bool {
    let bytes = text.as_bytes();
    if start >= content_end {
        return false;
    }
    if bytes[start..content_end].starts_with(b"***") {
        let end = start + 3;
        return end <= content_end && (end == content_end || is_strict_value_boundary(text, end));
    }
    if let Some(end) = secret_impl::secret_correlation_token_end_at(text, start) {
        return end <= content_end && (end == content_end || is_strict_value_boundary(text, end));
    }
    false
}

fn array_element_tail_is_preserved_credential(
    text: &str,
    from: usize,
    content_end: usize,
    escape_stride: usize,
) -> bool {
    let tail_start = skip_array_hspace_bounded(text.as_bytes(), from, content_end, escape_stride);
    tail_start > from
        && (is_preserved_token_chain(text, tail_start, content_end, Some(escape_stride))
            || array_credential_is_preserved(text, tail_start, content_end))
}

fn bounded_unknown_scheme_array_element(
    text: &str,
    content_start: usize,
    trimmed: usize,
    content_end: usize,
    escape_stride: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<ElementResolution> {
    let bytes = text.as_bytes();
    let start = unknown_scheme_start_stateless(text, trimmed, content_end, Some(escape_stride))?;
    let cred_start = start.credential_start;
    if cred_start >= content_end {
        return None;
    }
    let cred_end = skip_array_hspace_back_bounded(bytes, content_end, cred_start, escape_stride);
    let preserved_chain = is_preserved_token_chain(text, cred_start, cred_end, Some(escape_stride));
    if start.ambiguous_opaque {
        if preserved_chain {
            let span = checked_array_auth_span(text, (trimmed, start.scheme_end))?;
            return Some(ElementResolution::Masked(span));
        }
        if !unknown_scheme_credential_proof(
            text,
            cred_start,
            content_end,
            false,
            Some(escape_stride),
        ) {
            return None;
        }
        return match checked_array_auth_span(text, (content_start, content_end)) {
            Some(span) => Some(ElementResolution::Masked(span)),
            None => Some(ElementResolution::Preserved),
        };
    }
    if preserved_chain {
        return Some(ElementResolution::Preserved);
    }
    if !unknown_scheme_credential_proof(text, cred_start, content_end, false, Some(escape_stride)) {
        return None;
    }
    let end = anchor_prefix_end(text, cred_start, content_end, anchors, false, memo)?;
    match checked_array_auth_span(text, (cred_start, end)) {
        Some(span) => Some(ElementResolution::Masked(span)),
        None => Some(ElementResolution::Preserved),
    }
}

fn checked_array_auth_span(text: &str, span: (usize, usize)) -> Option<(usize, usize)> {
    if span.0 >= span.1 {
        return None;
    }
    let content = &text[span.0..span.1];
    if content == "***" || secret_impl::is_secret_correlation_token(content) {
        return None;
    }
    if is_pem_private_key_header_at(text.as_bytes(), span.0) {
        return None;
    }
    Some(span)
}

fn bounded_legacy_scheme_end(bounded: &str, trimmed: usize, escape_stride: usize) -> Option<usize> {
    let bytes = bounded.as_bytes();
    AUTH_SCHEMES.iter().find_map(|scheme| {
        let end = starts_with_re_ci(bounded, trimmed, scheme)?;
        array_hspace_end(bytes, end, bytes.len(), escape_stride).map(|_| end)
    })
}

fn bounded_known_scheme_end(bounded: &str, trimmed: usize, escape_stride: usize) -> Option<usize> {
    let bytes = bounded.as_bytes();
    AUTH_HEADER_SCHEMES.iter().find_map(|scheme| {
        let end = starts_with_re_ci(bounded, trimmed, scheme.as_bytes())?;
        array_hspace_end(bytes, end, bytes.len(), escape_stride).map(|_| end)
    })
}

fn valid_bounded_cookie_pair(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut eq = start;
    while eq < end && is_cookie_name_byte(bytes[eq]) {
        eq += 1;
    }
    eq > start && eq < end && bytes[eq] == b'='
}

fn array_string_is_preserved(text: &str, string: ArrayString, escape_stride: usize) -> bool {
    let bytes = text.as_bytes();
    let content_start = string.content_start;
    let content_end = string.content_end;
    let content = &text[content_start..content_end];
    if content.is_empty()
        || content.chars().all(is_python_space)
        || skip_array_whitespace_bounded(bytes, content_start, content_end, escape_stride)
            == content_end
        || content == "***"
        || secret_impl::is_secret_correlation_token(content)
        || is_pem_private_key_header_at(bytes, content_start)
    {
        return true;
    }
    let trimmed = skip_hspace(bytes, content_start).min(content_end);
    trimmed > content_start && is_pem_private_key_header_at(bytes, trimmed)
}

fn resolve_array_string_element(
    text: &str,
    string: ArrayString,
    lane: ArrayLane,
    root: bool,
    escape_stride: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> ElementResolution {
    let bytes = text.as_bytes();
    let content_start = string.content_start;
    let content_end = string.content_end;
    if array_string_is_preserved(text, string, escape_stride) {
        return ElementResolution::Preserved;
    }
    let trimmed = skip_array_hspace_bounded(bytes, content_start, content_end, escape_stride);
    match lane {
        ArrayLane::Cookie => {
            if valid_bounded_cookie_pair(bytes, trimmed, content_end) {
                ElementResolution::Masked((content_start, content_end))
            } else {
                ElementResolution::Prose
            }
        }
        ArrayLane::ApiKey => ElementResolution::Masked((content_start, content_end)),
        ArrayLane::AuthBasic => {
            if !root {
                return ElementResolution::Masked((content_start, content_end));
            }
            let bounded = &text[..content_end];
            let Some(scheme_end) = bounded_legacy_scheme_end(bounded, trimmed, escape_stride)
            else {
                return match bounded_unknown_scheme_array_element(
                    text,
                    content_start,
                    trimmed,
                    content_end,
                    escape_stride,
                    anchors,
                    memo,
                ) {
                    Some(ElementResolution::Masked((start, end)))
                        if end < content_end
                            && !array_element_tail_is_preserved_credential(
                                text,
                                end,
                                content_end,
                                escape_stride,
                            ) =>
                    {
                        ElementResolution::Masked((start, content_end))
                    }
                    Some(resolution) => resolution,
                    None => ElementResolution::Prose,
                };
            };
            let cred_start =
                skip_array_hspace_bounded(bytes, scheme_end, content_end, escape_stride);
            if cred_start >= content_end {
                return ElementResolution::Preserved;
            }
            let Some(end) = anchor_prefix_end(text, cred_start, content_end, anchors, false, memo)
            else {
                return ElementResolution::Preserved;
            };
            if end < content_end {
                // A partial credential ends before the element ends (for
                // example a second header record follows): fail closed over
                // the whole remainder instead of leaving it for a prose
                // reentry the legacy array lane never schedules.
                return ElementResolution::Masked((cred_start, content_end));
            }
            match checked_array_auth_span(text, (cred_start, end)) {
                Some(span) => ElementResolution::Masked(span),
                None => ElementResolution::Preserved,
            }
        }
        ArrayLane::AuthExtended => {
            if !root {
                return ElementResolution::Masked((content_start, content_end));
            }
            let bounded = &text[..content_end];
            if let Some(scheme_end) = bounded_known_scheme_end(bounded, trimmed, escape_stride) {
                let cred_start =
                    skip_array_hspace_bounded(bytes, scheme_end, content_end, escape_stride);
                if cred_start >= content_end {
                    return ElementResolution::Preserved;
                }
                let Some(end) =
                    anchor_prefix_end(text, cred_start, content_end, anchors, false, memo)
                else {
                    return ElementResolution::Preserved;
                };
                return match checked_array_auth_span(text, (cred_start, end)) {
                    Some(span) => ElementResolution::Masked(span),
                    None => ElementResolution::Preserved,
                };
            }
            if let Some(resolution) = bounded_unknown_scheme_array_element(
                text,
                content_start,
                trimmed,
                content_end,
                escape_stride,
                anchors,
                memo,
            ) {
                return resolution;
            }
            let trimmed_end =
                skip_array_hspace_back_bounded(bytes, content_end, trimmed, escape_stride);
            if trimmed < trimmed_end
                && let Some((start, end)) = opaque_auth_token(&bytes[..trimmed_end], trimmed)
                && end == trimmed_end
            {
                return match checked_array_auth_span(text, (start, end)) {
                    Some(span) => ElementResolution::Masked(span),
                    None => ElementResolution::Preserved,
                };
            }
            ElementResolution::Prose
        }
        ArrayLane::AuthStrict => {
            if !root {
                return ElementResolution::Masked((content_start, content_end));
            }
            let bounded = &text[..content_end];
            if let Some(scheme_end) = bounded_known_scheme_end(bounded, trimmed, escape_stride) {
                let cred_start =
                    skip_array_hspace_bounded(bytes, scheme_end, content_end, escape_stride);
                if cred_start >= content_end {
                    return ElementResolution::Preserved;
                }
                return match checked_array_auth_span(text, (cred_start, content_end)) {
                    Some(span) => ElementResolution::Masked(span),
                    None => ElementResolution::Preserved,
                };
            }
            match checked_array_auth_span(text, (content_start, content_end)) {
                Some(span) => ElementResolution::Masked(span),
                None => ElementResolution::Preserved,
            }
        }
    }
}

fn key_frame_depth(frame: AuthValueFrame) -> usize {
    match frame {
        AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => 0,
        AuthValueFrame::EscapedQuoted(_) => 1,
        AuthValueFrame::DoubleEscapedQuoted(_) => 2,
        AuthValueFrame::Bare { .. } => 0,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerKind {
    Array,
    Object,
}

#[derive(Clone, Copy)]
struct ContainerState {
    kind: ContainerKind,
    /// Array: 0 = expect value/end, 1 = after value.
    /// Object: 0 = expect key/end, 1 = expect colon, 2 = expect value,
    /// 3 = after value.
    phase: u8,
    last_comma: Option<usize>,
}

impl ContainerState {
    fn root_array() -> Self {
        Self {
            kind: ContainerKind::Array,
            phase: 0,
            last_comma: None,
        }
    }

    fn nested_object() -> Self {
        Self {
            kind: ContainerKind::Object,
            phase: 0,
            last_comma: None,
        }
    }

    fn nested_array() -> Self {
        Self {
            kind: ContainerKind::Array,
            phase: 0,
            last_comma: None,
        }
    }
}

fn current_state(root: ContainerState, nested: &[ContainerState]) -> ContainerState {
    nested.last().copied().unwrap_or(root)
}

fn store_state(root: &mut ContainerState, nested: &mut [ContainerState], state: ContainerState) {
    if let Some(last) = nested.last_mut() {
        *last = state;
    } else {
        *root = state;
    }
}

trait ArrayScanSink {
    fn emit(&mut self, span: (usize, usize), quoted_string: bool);
}

struct EditSink<'a> {
    edits: &'a mut Vec<(usize, usize)>,
    containers: Option<&'a mut Vec<(usize, usize)>>,
}

impl ArrayScanSink for EditSink<'_> {
    fn emit(&mut self, span: (usize, usize), quoted_string: bool) {
        if span.0 >= span.1 {
            return;
        }
        self.edits.push(span);
        if quoted_string && let Some(containers) = self.containers.as_deref_mut() {
            containers.push(span);
        }
    }
}

struct NoopSink;

impl ArrayScanSink for NoopSink {
    fn emit(&mut self, _span: (usize, usize), _quoted_string: bool) {}
}

fn emit_fail_closed_string<S: ArrayScanSink>(
    sink: &mut S,
    text: &str,
    string: ArrayString,
    escape_stride: usize,
    quoted_string: bool,
) -> bool {
    if array_string_is_preserved(text, string, escape_stride) {
        return false;
    }
    sink.emit((string.content_start, string.content_end), quoted_string);
    true
}

enum WalkEvent {
    Prose(ProseSpan),
    Finished(ArrayScanOutcome, bool),
}

struct ArrayWalk {
    root: ContainerState,
    nested: Vec<ContainerState>,
    i: usize,
    walked_nested: bool,
    closed_cleanly: bool,
    emitted_any: bool,
    has_prose_element: bool,
    finished: bool,
}

impl ArrayWalk {
    fn new(text: &str, bracket_pos: usize) -> Self {
        let len = text.len();
        Self {
            root: ContainerState::root_array(),
            nested: Vec::new(),
            i: skip_serialized_array_ws(text.as_bytes(), (bracket_pos + 1).min(len)),
            walked_nested: false,
            closed_cleanly: false,
            emitted_any: false,
            has_prose_element: false,
            finished: false,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one concrete tokenizer stays stack-local without a per-array parameter allocation"
    )]
    fn run<S: ArrayScanSink>(
        &mut self,
        text: &str,
        encoding: ArrayEncoding,
        lane: ArrayLane,
        anchors: PreservedAnchors,
        memo: &mut AnchorScanMemo,
        sink: &mut S,
        stop_at_prose: bool,
    ) -> WalkEvent {
        let mut root = self.root;
        let mut nested = std::mem::take(&mut self.nested);
        let mut i = self.i;
        let mut walked_nested = self.walked_nested;
        let mut closed_cleanly = self.closed_cleanly;
        let mut emitted_any = self.emitted_any;
        let mut has_prose_element = self.has_prose_element;
        let bytes = text.as_bytes();
        let len = bytes.len();
        let mut scan_end = len;
        let mut suspended_prose = None;

        loop {
            i = skip_serialized_array_ws(bytes, i);
            if i >= len {
                scan_end = len;
                break;
            }
            let mut frame = current_state(root, &nested);
            match frame.kind {
                ContainerKind::Array => {
                    if frame.phase == 0 {
                        match bytes[i] {
                            b']' => {
                                if nested.is_empty() {
                                    scan_end = i + 1;
                                    closed_cleanly = true;
                                    break;
                                }
                                nested.pop();
                                i += 1;
                                continue;
                            }
                            b'}' => {
                                scan_end = i;
                                break;
                            }
                            _ => {}
                        }
                        if let Some((string_frame, open_len)) =
                            array_string_opener_encoded(bytes, i, encoding)
                        {
                            let content_start = i + open_len;
                            let scanned = scan_array_string_encoded(
                                text,
                                content_start,
                                string_frame,
                                encoding,
                                memo,
                            );
                            if !scanned.closed {
                                if emit_fail_closed_string(
                                    sink,
                                    text,
                                    scanned.string,
                                    encoding.stride,
                                    true,
                                ) {
                                    emitted_any = true;
                                }
                                scan_end = scanned.string.content_end;
                                break;
                            }
                            let string = scanned.string;
                            let after_ws = skip_serialized_array_ws(bytes, string.closer_end);
                            if nested.is_empty()
                                && frame.last_comma.is_some()
                                && bytes.get(after_ws) == Some(&b':')
                            {
                                scan_end = frame.last_comma.unwrap_or(string.closer_end);
                                break;
                            }
                            match resolve_array_string_element(
                                text,
                                string,
                                lane,
                                nested.is_empty(),
                                encoding.stride,
                                anchors,
                                memo,
                            ) {
                                ElementResolution::Masked(span) => {
                                    sink.emit(span, true);
                                    emitted_any = true;
                                }
                                ElementResolution::Preserved => {}
                                ElementResolution::Prose => {
                                    has_prose_element = true;
                                    if stop_at_prose {
                                        suspended_prose = Some(ProseSpan {
                                            content_start: string.content_start,
                                            content_end: string.content_end,
                                            embedded_arity: encoding.embedded_record_arity(),
                                            embedded_stride: encoding.embedded_record_stride(),
                                            encoded: encoding.arity > 0
                                                || encoding.stride > 1
                                                || encoding.legacy.is_none(),
                                        });
                                        frame.phase = 1;
                                        store_state(&mut root, &mut nested, frame);
                                        i = string.closer_end;
                                        break;
                                    }
                                }
                            }
                            frame.phase = 1;
                            store_state(&mut root, &mut nested, frame);
                            i = string.closer_end;
                            continue;
                        }
                        match bytes[i] {
                            b'{' => {
                                frame.phase = 1;
                                store_state(&mut root, &mut nested, frame);
                                nested.push(ContainerState::nested_object());
                                walked_nested = true;
                                i += 1;
                                continue;
                            }
                            b'[' => {
                                frame.phase = 1;
                                store_state(&mut root, &mut nested, frame);
                                nested.push(ContainerState::nested_array());
                                walked_nested = true;
                                i += 1;
                                continue;
                            }
                            _ => {}
                        }
                        let token_start = i;
                        let token_end = scan_bare_token(bytes, token_start).min(len);
                        if token_start < token_end
                            && !is_bare_preserved_token(bytes, token_start, token_end)
                        {
                            sink.emit((token_start, token_end), false);
                            emitted_any = true;
                        }
                        frame.phase = 1;
                        store_state(&mut root, &mut nested, frame);
                        i = token_end.max(i + 1);
                    } else {
                        match bytes[i] {
                            b',' => {
                                frame.phase = 0;
                                if nested.is_empty() {
                                    frame.last_comma = Some(i);
                                }
                                store_state(&mut root, &mut nested, frame);
                                i += 1;
                            }
                            b']' => {
                                if nested.is_empty() {
                                    scan_end = i + 1;
                                    closed_cleanly = true;
                                    break;
                                }
                                nested.pop();
                                i += 1;
                            }
                            b'}' => {
                                scan_end = i;
                                break;
                            }
                            _ => {
                                // A token glued after a value without a comma is
                                // malformed; mask it fail-closed as an element.
                                let token_start = i;
                                let token_end = scan_bare_token(bytes, token_start).min(len);
                                if !is_bare_preserved_token(bytes, token_start, token_end) {
                                    sink.emit((token_start, token_end), false);
                                    emitted_any = true;
                                }
                                i = token_end.max(i + 1);
                            }
                        }
                    }
                }
                ContainerKind::Object => match frame.phase {
                    0 => match bytes[i] {
                        b'}' => {
                            nested.pop();
                            i += 1;
                        }
                        b']' => {
                            scan_end = i;
                            break;
                        }
                        _ => {
                            if let Some((string_frame, open_len)) =
                                array_string_opener_encoded(bytes, i, encoding)
                            {
                                let scanned = scan_array_string_encoded(
                                    text,
                                    i + open_len,
                                    string_frame,
                                    encoding,
                                    memo,
                                );
                                if !scanned.closed {
                                    if emit_fail_closed_string(
                                        sink,
                                        text,
                                        scanned.string,
                                        encoding.stride,
                                        false,
                                    ) {
                                        emitted_any = true;
                                    }
                                    scan_end = scanned.string.content_end;
                                    break;
                                }
                                let string = scanned.string;
                                let after = skip_serialized_array_ws(bytes, string.closer_end);
                                if bytes.get(after) == Some(&b':') {
                                    frame.phase = 1;
                                } else {
                                    if emit_fail_closed_string(
                                        sink,
                                        text,
                                        string,
                                        encoding.stride,
                                        false,
                                    ) {
                                        emitted_any = true;
                                    }
                                    frame.phase = 3;
                                }
                                store_state(&mut root, &mut nested, frame);
                                i = string.closer_end;
                            } else {
                                let token_start = i;
                                let token_end = scan_bare_token(bytes, token_start).min(len);
                                let after = skip_serialized_array_ws(bytes, token_end);
                                if bytes.get(after) == Some(&b':') {
                                    frame.phase = 1;
                                } else {
                                    if token_start < token_end
                                        && !is_bare_preserved_token(bytes, token_start, token_end)
                                    {
                                        sink.emit((token_start, token_end), false);
                                        emitted_any = true;
                                    }
                                    frame.phase = 3;
                                }
                                store_state(&mut root, &mut nested, frame);
                                i = token_end.max(i + 1);
                            }
                        }
                    },
                    1 => match bytes[i] {
                        b':' => {
                            frame.phase = 2;
                            store_state(&mut root, &mut nested, frame);
                            i += 1;
                        }
                        b'}' => {
                            nested.pop();
                            i += 1;
                        }
                        b']' => {
                            scan_end = i;
                            break;
                        }
                        _ => {
                            if let Some((string_frame, open_len)) =
                                array_string_opener_encoded(bytes, i, encoding)
                            {
                                let scanned = scan_array_string_encoded(
                                    text,
                                    i + open_len,
                                    string_frame,
                                    encoding,
                                    memo,
                                );
                                if !scanned.closed {
                                    if emit_fail_closed_string(
                                        sink,
                                        text,
                                        scanned.string,
                                        encoding.stride,
                                        true,
                                    ) {
                                        emitted_any = true;
                                    }
                                    scan_end = scanned.string.content_end;
                                    break;
                                }
                                if emit_fail_closed_string(
                                    sink,
                                    text,
                                    scanned.string,
                                    encoding.stride,
                                    true,
                                ) {
                                    emitted_any = true;
                                }
                                frame.phase = 3;
                                store_state(&mut root, &mut nested, frame);
                                i = scanned.string.closer_end;
                            } else {
                                let token_start = i;
                                let token_end = scan_bare_token(bytes, token_start).min(len);
                                if token_start < token_end
                                    && !is_bare_preserved_token(bytes, token_start, token_end)
                                {
                                    sink.emit((token_start, token_end), false);
                                    emitted_any = true;
                                }
                                frame.phase = 3;
                                store_state(&mut root, &mut nested, frame);
                                i = token_end.max(i + 1);
                            }
                        }
                    },
                    2 => {
                        if bytes[i] == b']' {
                            scan_end = i;
                            break;
                        }
                        if bytes[i] == b'}' {
                            nested.pop();
                            i += 1;
                            continue;
                        }
                        if let Some((string_frame, open_len)) =
                            array_string_opener_encoded(bytes, i, encoding)
                        {
                            let scanned = scan_array_string_encoded(
                                text,
                                i + open_len,
                                string_frame,
                                encoding,
                                memo,
                            );
                            if !scanned.closed {
                                if emit_fail_closed_string(
                                    sink,
                                    text,
                                    scanned.string,
                                    encoding.stride,
                                    true,
                                ) {
                                    emitted_any = true;
                                }
                                scan_end = scanned.string.content_end;
                                break;
                            }
                            let string = scanned.string;
                            match resolve_array_string_element(
                                text,
                                string,
                                lane,
                                false,
                                encoding.stride,
                                anchors,
                                memo,
                            ) {
                                ElementResolution::Masked(span) => {
                                    sink.emit(span, true);
                                    emitted_any = true;
                                }
                                ElementResolution::Preserved => {}
                                ElementResolution::Prose => {
                                    has_prose_element = true;
                                    if stop_at_prose {
                                        suspended_prose = Some(ProseSpan {
                                            content_start: string.content_start,
                                            content_end: string.content_end,
                                            embedded_arity: encoding.embedded_record_arity(),
                                            embedded_stride: encoding.embedded_record_stride(),
                                            encoded: encoding.arity > 0
                                                || encoding.stride > 1
                                                || encoding.legacy.is_none(),
                                        });
                                        frame.phase = 3;
                                        store_state(&mut root, &mut nested, frame);
                                        i = string.closer_end;
                                        break;
                                    }
                                }
                            }
                            frame.phase = 3;
                            store_state(&mut root, &mut nested, frame);
                            i = string.closer_end;
                            continue;
                        }
                        match bytes[i] {
                            b'{' => {
                                frame.phase = 3;
                                store_state(&mut root, &mut nested, frame);
                                nested.push(ContainerState::nested_object());
                                walked_nested = true;
                                i += 1;
                                continue;
                            }
                            b'[' => {
                                frame.phase = 3;
                                store_state(&mut root, &mut nested, frame);
                                nested.push(ContainerState::nested_array());
                                walked_nested = true;
                                i += 1;
                                continue;
                            }
                            _ => {}
                        }
                        let token_start = i;
                        let token_end = scan_bare_token(bytes, token_start).min(len);
                        if token_start < token_end
                            && !is_bare_preserved_token(bytes, token_start, token_end)
                        {
                            sink.emit((token_start, token_end), false);
                            emitted_any = true;
                        }
                        frame.phase = 3;
                        store_state(&mut root, &mut nested, frame);
                        i = token_end.max(i + 1);
                    }
                    _ => match bytes[i] {
                        b',' => {
                            frame.phase = 0;
                            store_state(&mut root, &mut nested, frame);
                            i += 1;
                        }
                        b'}' => {
                            nested.pop();
                            i += 1;
                        }
                        b']' => {
                            scan_end = i;
                            break;
                        }
                        _ => {
                            if let Some((string_frame, open_len)) =
                                array_string_opener_encoded(bytes, i, encoding)
                            {
                                let scanned = scan_array_string_encoded(
                                    text,
                                    i + open_len,
                                    string_frame,
                                    encoding,
                                    memo,
                                );
                                if !scanned.closed {
                                    if emit_fail_closed_string(
                                        sink,
                                        text,
                                        scanned.string,
                                        encoding.stride,
                                        true,
                                    ) {
                                        emitted_any = true;
                                    }
                                    scan_end = scanned.string.content_end;
                                    break;
                                }
                                if emit_fail_closed_string(
                                    sink,
                                    text,
                                    scanned.string,
                                    encoding.stride,
                                    true,
                                ) {
                                    emitted_any = true;
                                }
                                i = scanned.string.closer_end;
                            } else {
                                let token_start = i;
                                let token_end = scan_bare_token(bytes, token_start).min(len);
                                if token_start < token_end
                                    && !is_bare_preserved_token(bytes, token_start, token_end)
                                {
                                    sink.emit((token_start, token_end), false);
                                    emitted_any = true;
                                }
                                i = token_end.max(i + 1);
                            }
                        }
                    },
                },
            }
        }

        self.root = root;
        self.nested = nested;
        self.i = i;
        self.walked_nested = walked_nested;
        self.closed_cleanly = closed_cleanly;
        self.emitted_any = emitted_any;
        self.has_prose_element = has_prose_element;
        if let Some(prose) = suspended_prose {
            WalkEvent::Prose(prose)
        } else {
            self.finished = true;
            WalkEvent::Finished(
                ArrayScanOutcome {
                    scan_end,
                    emitted_any,
                    has_prose_element,
                    had_collision: false,
                    unclosed_nested_walk: walked_nested && !closed_cleanly,
                },
                walked_nested && closed_cleanly,
            )
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "single concrete tokenizer keeps array state stack-local without a per-array parameter allocation"
)]
pub(super) fn scan_serialized_array_elements_encoded(
    text: &str,
    bracket_pos: usize,
    encoding: ArrayEncoding,
    lane: ArrayLane,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    edits: &mut Vec<(usize, usize)>,
    containers: Option<&mut Vec<(usize, usize)>>,
) -> (ArrayScanOutcome, bool) {
    let mut sink = EditSink { edits, containers };
    let mut walk = ArrayWalk::new(text, bracket_pos);
    match walk.run(text, encoding, lane, anchors, memo, &mut sink, false) {
        WalkEvent::Finished(outcome, closed) => (outcome, closed),
        WalkEvent::Prose(_) => unreachable!("edit scan never suspends on prose"),
    }
}

/// Lazy cursor over one scanned array's prose elements. The cursor owns its
/// tokenizer state and anchor memo so a flat array requires no prose-span
/// vector on the stack or heap.
pub(super) struct ArrayProseCursor {
    walk: ArrayWalk,
    encoding: ArrayEncoding,
    lane: ArrayLane,
    anchors: PreservedAnchors,
    memo: AnchorScanMemo,
}

impl ArrayProseCursor {
    pub(super) fn new(
        text: &str,
        bracket_pos: usize,
        encoding: ArrayEncoding,
        lane: ArrayLane,
        anchors: PreservedAnchors,
    ) -> Self {
        Self {
            walk: ArrayWalk::new(text, bracket_pos),
            encoding,
            lane,
            anchors,
            memo: AnchorScanMemo::default(),
        }
    }

    pub(super) fn next(&mut self, text: &str) -> Option<ProseSpan> {
        if self.walk.finished {
            return None;
        }
        let mut sink = NoopSink;
        match self.walk.run(
            text,
            self.encoding,
            self.lane,
            self.anchors,
            &mut self.memo,
            &mut sink,
            true,
        ) {
            WalkEvent::Prose(span) => Some(span),
            WalkEvent::Finished(..) => None,
        }
    }
}

/// Where a scan position sits relative to the innermost active array's lazily
/// scanned prose elements.
#[derive(Clone, Copy)]
pub(super) enum ProsePosition {
    Unbounded,
    Span(ProseSpan),
    /// Outside any prose span in an unclosed nested walk: structural positions
    /// stay visitable for the watermark collision, but scalar matching is off.
    OutsideUnclosedNested,
    Jump(usize),
}

struct AuthArrayProseContext {
    array_end: usize,
    cursor: ArrayProseCursor,
    current: Option<ProseSpan>,
    unclosed_nested_walk: bool,
}

impl AuthArrayProseContext {
    fn new(array_end: usize, cursor: ArrayProseCursor, unclosed_nested_walk: bool) -> Self {
        Self {
            array_end,
            cursor,
            current: None,
            unclosed_nested_walk,
        }
    }
}

fn push_prose_context(
    root: &mut Option<AuthArrayProseContext>,
    nested: &mut Vec<AuthArrayProseContext>,
    context: AuthArrayProseContext,
) {
    if root.is_none() {
        *root = Some(context);
    } else {
        nested.push(context);
    }
}

fn active_array_context<'a>(
    pos: usize,
    root: &'a mut Option<AuthArrayProseContext>,
    nested: &'a mut Vec<AuthArrayProseContext>,
) -> Option<&'a mut AuthArrayProseContext> {
    while nested
        .last()
        .is_some_and(|context| pos >= context.array_end)
    {
        nested.pop();
    }
    if nested.is_empty()
        && root
            .as_ref()
            .is_some_and(|context| pos >= context.array_end)
    {
        *root = None;
    }
    nested.last_mut().or(root.as_mut())
}

/// Locate `pos` relative to the innermost active array's lazily scanned prose
/// elements, advancing past any prose content that ended before `pos`.
fn active_prose_at(
    pos: usize,
    text: &str,
    root: &mut Option<AuthArrayProseContext>,
    nested: &mut Vec<AuthArrayProseContext>,
    unclosed_nested_collision: bool,
) -> ProsePosition {
    let Some(context) = active_array_context(pos, root, nested) else {
        return ProsePosition::Unbounded;
    };
    loop {
        if context.current.is_none() {
            context.current = context.cursor.next(text);
        }
        let Some(span) = context.current else {
            return if context.unclosed_nested_walk && unclosed_nested_collision {
                ProsePosition::OutsideUnclosedNested
            } else {
                ProsePosition::Jump(context.array_end)
            };
        };
        if span.content_end <= pos {
            context.current = None;
            continue;
        }
        if pos < span.content_start {
            return if context.unclosed_nested_walk && unclosed_nested_collision {
                ProsePosition::OutsideUnclosedNested
            } else {
                ProsePosition::Jump(span.content_start)
            };
        }
        return ProsePosition::Span(span);
    }
}

/// One lane's serialized-array lifecycle: watermark slots, scalar/deep span
/// buffers, lazy prose contexts, pre-bounded scalar memos, and the final
/// linear merge. All array-bearing header lanes drive their array handling
/// through this single owner so per-lane scan bounds cannot drift.
pub(super) struct SerializedArrayDriver {
    array_lane: ArrayLane,
    anchors: PreservedAnchors,
    collect_containers: bool,
    watermark: ArrayScanWatermark,
    scalar_edits: Vec<(usize, usize)>,
    direct_edits: Vec<(usize, usize)>,
    slot_edits: [Vec<(usize, usize)>; 6],
    deep_stream: OrderedSpanStream,
    scalar_containers: Vec<(usize, usize)>,
    slot_containers: [Vec<(usize, usize)>; 6],
    deep_container_stream: OrderedSpanStream,
    root_prose: Option<AuthArrayProseContext>,
    nested_prose: Vec<AuthArrayProseContext>,
    memo: AnchorScanMemo,
    prose_memo: AnchorScanMemo,
    prose_bound_end: Option<usize>,
    clamp_memo: AnchorScanMemo,
    clamp_prose: Option<(usize, usize)>,
}

impl SerializedArrayDriver {
    pub(super) fn new(
        array_lane: ArrayLane,
        anchors: PreservedAnchors,
        collect_containers: bool,
    ) -> Self {
        Self {
            array_lane,
            anchors,
            collect_containers,
            watermark: ArrayScanWatermark::default(),
            scalar_edits: Vec::new(),
            direct_edits: Vec::new(),
            slot_edits: [const { Vec::new() }; 6],
            deep_stream: OrderedSpanStream::default(),
            scalar_containers: Vec::new(),
            slot_containers: [const { Vec::new() }; 6],
            deep_container_stream: OrderedSpanStream::default(),
            root_prose: None,
            nested_prose: Vec::new(),
            memo: AnchorScanMemo::default(),
            prose_memo: AnchorScanMemo::default(),
            prose_bound_end: None,
            clamp_memo: AnchorScanMemo::default(),
            clamp_prose: None,
        }
    }

    pub(super) fn flush_before(&mut self, pos: usize) {
        self.deep_stream.flush_before(pos);
        if self.collect_containers {
            self.deep_container_stream.flush_before(pos);
        }
    }

    pub(super) fn step_prose(&mut self, pos: usize, text: &str) -> ProsePosition {
        // The legacy auth lane already walked reentry prose eagerly before
        // this driver, and jumping an unclosed nested walk is its pinned
        // behavior; the array-key lanes visit structural positions so an
        // unclosed nested walk still produces its watermark collision.
        let unclosed_nested_collision = self.array_lane != ArrayLane::AuthBasic;
        active_prose_at(
            pos,
            text,
            &mut self.root_prose,
            &mut self.nested_prose,
            unclosed_nested_collision,
        )
    }

    pub(super) fn scalar_input<'s, 'm>(
        &'m mut self,
        text: &'s str,
        span: Option<ProseSpan>,
    ) -> (&'s str, &'m mut AnchorScanMemo) {
        if let Some(span) = span {
            if self.prose_bound_end != Some(span.content_end) {
                if self
                    .prose_bound_end
                    .is_some_and(|bound| span.content_end >= bound)
                {
                    self.prose_memo
                        .retain_monotonic_cookie_caches_for_grown_prefix();
                } else {
                    self.prose_memo = AnchorScanMemo::default();
                }
                self.prose_bound_end = Some(span.content_end);
            }
            (&text[..span.content_end], &mut self.prose_memo)
        } else {
            (text, &mut self.memo)
        }
    }

    pub(super) fn encoded_deep_shape(&mut self, text: &str, at: usize) -> Option<(usize, usize)> {
        encoded_deep_array_shape(text, at, &mut self.memo)
    }

    pub(super) fn clamp_encoded_frame_end(
        &mut self,
        text: &str,
        start: usize,
        field_start: usize,
        prose: Option<ProseSpan>,
    ) -> Option<usize> {
        if let Some(span) = prose {
            let bounds = (span.content_start, span.content_end);
            if self.clamp_prose != Some(bounds) {
                let index = &mut self.clamp_memo.cookie_wrapper_index;
                index.encoded_floor = index.encoded_floor.max(span.content_start);
                self.clamp_prose = Some(bounds);
            }
        }
        cookie_encoded_frame_content_end(text, start, field_start, &mut self.clamp_memo)
    }

    pub(super) fn push_scalar(&mut self, span: (usize, usize)) {
        if self.array_lane.is_reentry() {
            self.scalar_edits.push(span);
        } else {
            self.direct_edits.push(span);
        }
    }

    pub(super) fn push_cookie_container(&mut self, span: (usize, usize), quoted: bool) {
        self.scalar_edits.push(span);
        if self.collect_containers && quoted {
            self.scalar_containers.push(span);
        }
    }

    /// Legacy scans always arm their watermark. Deep callers pass
    /// `outcome.emitted_any` because their no-edit scans leave it unarmed and
    /// must skip an unclosed suffix instead of rescanning each nested array.
    pub(super) fn next_cursor(
        &self,
        outcome: &ArrayScanOutcome,
        bracket_pos: usize,
        visit_unclosed_nested: bool,
    ) -> usize {
        if self.array_lane.is_reentry() {
            if outcome.had_collision {
                outcome.scan_end
            } else if outcome.has_prose_element
                || (self.array_lane != ArrayLane::AuthBasic
                    && outcome.unclosed_nested_walk
                    && visit_unclosed_nested)
            {
                bracket_pos + 1
            } else {
                outcome.scan_end
            }
        } else {
            outcome.scan_end.max(bracket_pos + 1)
        }
    }

    pub(super) fn legacy_array(
        &mut self,
        text: &str,
        bracket_pos: usize,
        key_frame: AuthValueFrame,
    ) -> ArrayScanOutcome {
        let slot = array_key_slot(key_frame);
        let entry = self.watermark.slots[slot];
        if bracket_pos >= entry.seen_until {
            let lane = self.array_lane;
            let anchors = self.anchors;
            let reentry = lane.is_reentry();
            let collect = self.collect_containers;
            let encoding = ArrayEncoding::from_legacy(text, bracket_pos, key_frame, &mut self.memo);
            let (outcome, closed_nested_walk) = if reentry {
                let containers = if collect {
                    Some(&mut self.slot_containers[slot])
                } else {
                    None
                };
                scan_serialized_array_elements_encoded(
                    text,
                    bracket_pos,
                    encoding,
                    lane,
                    anchors,
                    &mut self.memo,
                    &mut self.slot_edits[slot],
                    containers,
                )
            } else {
                scan_serialized_array_elements_encoded(
                    text,
                    bracket_pos,
                    encoding,
                    lane,
                    anchors,
                    &mut self.memo,
                    &mut self.direct_edits,
                    None,
                )
            };
            if reentry && outcome.has_prose_element {
                let cursor = ArrayProseCursor::new(text, bracket_pos, encoding, lane, anchors);
                push_prose_context(
                    &mut self.root_prose,
                    &mut self.nested_prose,
                    AuthArrayProseContext::new(
                        outcome.scan_end,
                        cursor,
                        outcome.unclosed_nested_walk,
                    ),
                );
            }
            self.watermark.slots[slot] = ArrayWatermarkSlot {
                seen_until: outcome.scan_end,
                closed_nested_walk,
            };
            outcome
        } else if entry.closed_nested_walk {
            ArrayScanOutcome {
                scan_end: bracket_pos + 1,
                emitted_any: false,
                has_prose_element: false,
                had_collision: false,
                unclosed_nested_walk: false,
            }
        } else {
            let span = (bracket_pos, entry.seen_until);
            if self.array_lane.is_reentry() {
                self.scalar_edits.push(span);
            } else {
                self.direct_edits.push(span);
            }
            ArrayScanOutcome {
                scan_end: entry.seen_until,
                emitted_any: true,
                has_prose_element: false,
                had_collision: true,
                unclosed_nested_walk: false,
            }
        }
    }

    pub(super) fn deep_array(
        &mut self,
        text: &str,
        bracket_pos: usize,
        encoding: ArrayEncoding,
    ) -> ArrayScanOutcome {
        let entry = self.watermark.deep_slot(encoding);
        if bracket_pos >= entry.seen_until {
            let lane = self.array_lane;
            let anchors = self.anchors;
            let reentry = lane.is_reentry();
            let collect = self.collect_containers;
            let (outcome, closed_nested_walk) = if reentry {
                let mut scan_edits = Vec::new();
                let mut scan_containers = Vec::new();
                let (outcome, closed) = scan_serialized_array_elements_encoded(
                    text,
                    bracket_pos,
                    encoding,
                    lane,
                    anchors,
                    &mut self.memo,
                    &mut scan_edits,
                    collect.then_some(&mut scan_containers),
                );
                if !scan_edits.is_empty() && outcome.has_prose_element {
                    let mut order_cursor =
                        ArrayProseCursor::new(text, bracket_pos, encoding, lane, anchors);
                    self.deep_stream
                        .emit_scan(scan_edits, || order_cursor.next(text));
                } else {
                    self.deep_stream.emit_scan(scan_edits, || None);
                }
                if collect {
                    if !scan_containers.is_empty() && outcome.has_prose_element {
                        let mut order_cursor =
                            ArrayProseCursor::new(text, bracket_pos, encoding, lane, anchors);
                        self.deep_container_stream
                            .emit_scan(scan_containers, || order_cursor.next(text));
                    } else {
                        self.deep_container_stream
                            .emit_scan(scan_containers, || None);
                    }
                }
                if outcome.has_prose_element {
                    let cursor = ArrayProseCursor::new(text, bracket_pos, encoding, lane, anchors);
                    push_prose_context(
                        &mut self.root_prose,
                        &mut self.nested_prose,
                        AuthArrayProseContext::new(
                            outcome.scan_end,
                            cursor,
                            outcome.unclosed_nested_walk,
                        ),
                    );
                }
                (outcome, closed)
            } else {
                scan_serialized_array_elements_encoded(
                    text,
                    bracket_pos,
                    encoding,
                    lane,
                    anchors,
                    &mut self.memo,
                    &mut self.direct_edits,
                    None,
                )
            };
            if outcome.emitted_any {
                self.watermark.set_deep_slot(
                    encoding,
                    ArrayWatermarkSlot {
                        seen_until: outcome.scan_end,
                        closed_nested_walk,
                    },
                );
            }
            outcome
        } else if entry.closed_nested_walk {
            ArrayScanOutcome {
                scan_end: bracket_pos + 1,
                emitted_any: false,
                has_prose_element: false,
                had_collision: false,
                unclosed_nested_walk: false,
            }
        } else {
            let span = (bracket_pos, entry.seen_until);
            if self.array_lane.is_reentry() {
                self.scalar_edits.push(span);
            } else {
                self.direct_edits.push(span);
            }
            ArrayScanOutcome {
                scan_end: entry.seen_until,
                emitted_any: true,
                has_prose_element: false,
                had_collision: true,
                unclosed_nested_walk: false,
            }
        }
    }

    pub(super) fn finish(
        self,
        text: &str,
        containers: Option<&mut Vec<(usize, usize)>>,
    ) -> Vec<(usize, usize)> {
        let reentry = self.array_lane.is_reentry();
        let Self {
            scalar_edits,
            direct_edits,
            slot_edits,
            deep_stream,
            scalar_containers,
            slot_containers,
            deep_container_stream,
            ..
        } = self;
        let edits = if reentry {
            let merged = merge_slot_spans(scalar_edits, slot_edits, deep_stream.finish());
            except_correlation_tokens(text, merged)
        } else {
            except_correlation_tokens(text, direct_edits)
        };
        if let Some(containers) = containers {
            let merged_containers = merge_slot_spans(
                scalar_containers,
                slot_containers,
                deep_container_stream.finish(),
            );
            let merged_containers = except_correlation_tokens(text, merged_containers);
            let exact = intersect_sorted_exact_subset(&edits, &merged_containers);
            containers.extend(exact);
        }
        edits
    }
}

fn is_bare_preserved_token(bytes: &[u8], start: usize, end: usize) -> bool {
    let token = &bytes[start..end];
    if token == b"***" {
        return true;
    }
    if matches!(
        token,
        b"null" | b"true" | b"false" | b"None" | b"True" | b"False"
    ) {
        return true;
    }
    json_number_end(bytes, start) == Some(end)
}

fn scan_bare_token(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b',' | b']' | b'}' | b'[' | b'{') {
            break;
        }
        if b == b'\\' {
            let mut run_end = i;
            while run_end < bytes.len() && bytes[run_end] == b'\\' {
                run_end += 1;
            }
            if matches!(bytes.get(run_end), Some(b'n' | b'r' | b't')) {
                break;
            }
            i = run_end;
            continue;
        }
        if is_serialized_array_ws_at(bytes, i) {
            break;
        }
        i += 1;
    }
    i.max(start + 1)
}

/// One lane's deep-array spans in strictly start-sorted order. A deep scan
/// emits spans before and after its prose elements; spans following a prose
/// element wait until that element's content ends so child arrays scanned
/// inside the prose are flattened between the parent's surrounding spans.
#[derive(Default)]
pub(super) struct OrderedSpanStream {
    spans: Vec<(usize, usize)>,
    deferred: Vec<DeferredSpan>,
    scratch: Vec<DeferredSpan>,
}

#[derive(Clone, Copy)]
struct DeferredSpan {
    release_at: usize,
    span: (usize, usize),
}

impl OrderedSpanStream {
    /// Append one scan's ordered spans, deferring spans after each prose
    /// element until that element has been traversed. The prose cursor is
    /// consulted lazily and only when the scan emitted spans.
    pub(super) fn emit_scan(
        &mut self,
        spans: Vec<(usize, usize)>,
        mut next_prose: impl FnMut() -> Option<ProseSpan>,
    ) {
        if spans.is_empty() {
            return;
        }
        let Some(first) = next_prose() else {
            self.spans.extend(spans);
            return;
        };
        let first_release = first.content_end;
        let split = spans.partition_point(|&(start, _)| start < first_release);
        self.spans.extend(spans[..split].iter().copied());
        if split == spans.len() {
            return;
        }
        let mut release_at = first_release;
        let mut next = next_prose();
        self.scratch.clear();
        for &span in &spans[split..] {
            while let Some(prose) = next.filter(|prose| prose.content_end <= span.0) {
                release_at = prose.content_end;
                next = next_prose();
            }
            self.scratch.push(DeferredSpan { release_at, span });
        }
        while let Some(deferred) = self.scratch.pop() {
            self.deferred.push(deferred);
        }
    }

    /// Release deferred spans whose prose content ended at or before `pos`.
    pub(super) fn flush_before(&mut self, pos: usize) {
        while let Some(deferred) = self.deferred.last()
            && deferred.release_at <= pos
        {
            let deferred = *deferred;
            self.deferred.pop();
            self.spans.push(deferred.span);
        }
    }

    pub(super) fn finish(mut self) -> Vec<(usize, usize)> {
        self.flush_before(usize::MAX);
        self.spans
    }
}

/// Merge the scalar-edit buffer with up to six watermark slot buffers and the
/// single ordered deep-array stream in strictly start-sorted linear time,
/// unioning overlaps without sorting. A single non-empty buffer is returned
/// directly with no extra allocation.
pub(super) fn merge_slot_spans(
    scalar_edits: Vec<(usize, usize)>,
    mut slot_edits: [Vec<(usize, usize)>; 6],
    deep_edits: Vec<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let scalar_present = !scalar_edits.is_empty();
    let deep_present = !deep_edits.is_empty();
    let mut count = usize::from(scalar_present) + usize::from(deep_present);
    let mut only_slot: Option<usize> = None;
    for (index, slot) in slot_edits.iter().enumerate() {
        if !slot.is_empty() {
            count += 1;
            if !scalar_present && !deep_present && only_slot.is_none() {
                only_slot = Some(index);
            }
        }
    }
    if count == 0 {
        return Vec::new();
    }
    if count == 1 {
        if scalar_present {
            return scalar_edits;
        }
        if deep_present {
            return deep_edits;
        }
        return std::mem::take(&mut slot_edits[only_slot.unwrap_or(0)]);
    }
    let mut lists: [&[(usize, usize)]; 8] = [&[]; 8];
    let mut list_count = 0usize;
    if scalar_present {
        lists[list_count] = &scalar_edits;
        list_count += 1;
    }
    for slot in &slot_edits {
        if !slot.is_empty() {
            lists[list_count] = slot;
            list_count += 1;
        }
    }
    if deep_present {
        lists[list_count] = &deep_edits;
        list_count += 1;
    }
    merge_overlapping_spans(&lists[..list_count])
}

/// Two-pointer exact-membership intersection: keep only container spans that
/// appear verbatim in the surviving sorted edits list.
pub(super) fn intersect_sorted_exact_subset(
    edits: &[(usize, usize)],
    containers: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut edit_index = 0usize;
    for &container in containers {
        while edit_index < edits.len() && edits[edit_index] < container {
            edit_index += 1;
        }
        if edits.get(edit_index) == Some(&container) {
            out.push(container);
        }
    }
    out
}

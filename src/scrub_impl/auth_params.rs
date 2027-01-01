//! RFC 9110 auth parameter parsing: parameter starts and list ends,
//! known-scheme bare and quoted credentials, and scheme separator geometry.

use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::secret_impl;

use super::anchors::{
    anchor_prefix_end, classify_anchor_at, is_anchor_at, is_delegable_anchor_at,
    is_following_header_anchor_boundary_at, is_pem_private_key_header_at,
    is_reserved_anchor_shape_at, is_strict_field_or_delegable_anchor_at,
    legacy_auth_header_anchor_value_start,
};
use super::auth_frames::{HeaderBoundary, OPAQUE_AUTH_MIN_BYTES, legacy_header_scheme_frame_end};
use super::auth_strict::{
    WrapperClamp, clamp_enclosing_wrapper_end, clamp_wrapper_quote_end,
    is_clean_wrapper_empty_closer_tail, reclassified_empty_wrapper_anchor_span,
    strict_value_derived_glued_tail_span, wrapper_scan_limit,
};
use super::auth_tail::{
    KnownSchemeTail, LandingVerdict, classify_landing_tail, immediate_empty_quote_pair_at,
    is_auth_value_tail_boundary, is_empty_outer_frame_at, is_strict_outer_quote_closer,
    legacy_companion_scheme_at, prose_tail_has_guarded_separator, separator_tail_guard_policy,
    strict_frame_run_glued_content_start, strict_known_scheme_bare_fail_closed_end_with_policy,
    strict_known_scheme_quoted, strict_outer_frame_content_start, tail_guard_rejects,
};
use super::auth_unknown::{
    KnownSchemeSeparator, auth_param_quote_frame, checked_auth_span, is_auth_param_value_stop,
    is_opaque_auth_credential, known_scheme_separator, leading_known_scheme_end,
    non_strict_unknown_scheme_credential, opaque_auth_token, skip_known_scheme_credential_start,
};
use super::cookie::valid_plain_wrapper_opener;
use super::framing::json_escape_end;
use super::lexical::{
    QuoteFrame, is_ascii_word_byte, is_strict_value_boundary, literal_whitespace_escape_end,
    skip_hspace, skip_python_non_eol_space, value_end,
};
use super::names::{AUTH_HEADER_SCHEMES, auth_header_scheme_suffix_start};
use super::quote_frames::{is_json_outer_quote_closer, scan_auth_quote_closer};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorScanMemo, AuthQuoteCloser, AuthValueFrame, BareFailClosedTailMemo, BareFrameKind,
    HeaderValueSite, PlainQuoteSpan, QuoteCloserMemo, StatusTailMode, StrictCommaMode,
    StrictFrameContext, StrictScanContext, StrictValueRole, TailGuardPolicy, TailSuffixMode,
    WrapperLineIndex, WrapperProvenance, auth_frame_closer_len, auth_frame_quote,
};
use super::strict_tail::{
    QueryQuoteResume, StrictValueTailScan, TailMemoKind, is_strict_record_tail, query_quote_resume,
    strict_structural_empty_quote_content_start,
};

impl WrapperLineIndex {
    pub(super) fn plain_wrapper_info(
        &mut self,
        bytes: &[u8],
        at: usize,
    ) -> Option<(u8, usize, usize)> {
        let index = self.plain_spans.partition_point(|span| span.opener < at);
        if index == 0 {
            return None;
        }
        let span = self.plain_spans.get_mut(index - 1)?;
        if span.closer < at || !valid_plain_wrapper_opener(bytes, span.opener) {
            return None;
        }
        advance_plain_wrapper_validation(bytes, span);
        let quote = span.quote;
        let opener = span.opener;
        let end = span.plain_end?;
        (opener < at && at < end).then_some((quote, opener, end))
    }
}

/// Incrementally validate a plain wrapper quote from its opener to the current
/// slice end with the same escape and control-byte rules as
/// [`wrapper_json_string_end_with_stride`] at arity zero. The scan resumes
/// across growing prose slices instead of restarting from the opener, so each
/// byte is inspected once.
pub(super) fn advance_plain_wrapper_validation(bytes: &[u8], span: &mut PlainQuoteSpan) {
    if span.plain_end.is_some() || span.plain_invalid {
        return;
    }
    let quote = span.quote;
    if bytes.get(span.opener) != Some(&quote) {
        span.plain_invalid = true;
        return;
    }
    let mut i = span.plain_next;
    loop {
        if i >= bytes.len() {
            span.plain_next = i;
            return;
        }
        if span.plain_pending_escape {
            let Some(next) = json_escape_end(bytes, i, quote, bytes.len()) else {
                if bytes.len() < i + 9 {
                    span.plain_next = i;
                    return;
                }
                span.plain_invalid = true;
                return;
            };
            span.plain_pending_escape = false;
            i = next;
            continue;
        }
        if let Some(run_start) = span.plain_run_start {
            while i < bytes.len() && bytes[i] == b'\\' {
                i += 1;
            }
            if i >= bytes.len() {
                span.plain_next = i;
                return;
            }
            span.plain_run_start = None;
            let slashes = i - run_start;
            let b = bytes[i];
            if b < 0x20 {
                span.plain_invalid = true;
                return;
            }
            if b == quote {
                if slashes.is_multiple_of(2) {
                    span.plain_end = Some(i + 1);
                    span.plain_next = i + 1;
                    return;
                }
                i += 1;
                continue;
            }
            if slashes % 2 == 1 {
                span.plain_pending_escape = true;
                span.plain_next = i;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if b < 0x20 {
            span.plain_invalid = true;
            return;
        }
        if b == quote {
            span.plain_end = Some(i + 1);
            span.plain_next = i + 1;
            return;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && bytes[i] == b'\\' {
            i += 1;
        }
        if i >= bytes.len() {
            span.plain_next = i;
            span.plain_run_start = Some(run_start);
            return;
        }
        let slashes = i - run_start;
        let b = bytes[i];
        if b < 0x20 {
            span.plain_invalid = true;
            return;
        }
        if b == quote {
            if slashes.is_multiple_of(2) {
                span.plain_end = Some(i + 1);
                span.plain_next = i + 1;
                return;
            }
            i += 1;
            continue;
        }
        if slashes % 2 == 1 {
            span.plain_pending_escape = true;
            span.plain_next = i;
            continue;
        }
        i += 1;
    }
}

/// Whether a quoted value frame closes immediately at `pos`: at EOF, a real
/// newline, a plain quote for `Quoted`/`WrapperQuoted`, a single-backslash
/// escaped quote for `EscapedQuoted`, or a double-escaped quote for
/// `DoubleEscapedQuoted`. Used by the opaque branch to check in O(1) that its
/// token fills the entire frame without scanning ahead on rejected candidates.
pub(super) fn auth_frame_closes_at(bytes: &[u8], pos: usize, frame: AuthValueFrame) -> bool {
    if pos >= bytes.len() || matches!(bytes[pos], b'\r' | b'\n') {
        return true;
    }
    match frame {
        AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => bytes[pos] == quote,
        AuthValueFrame::EscapedQuoted(quote) => {
            bytes[pos] == b'\\' && bytes.get(pos + 1) == Some(&quote)
        }
        AuthValueFrame::DoubleEscapedQuoted(quote) => {
            bytes[pos] == b'\\'
                && bytes.get(pos + 1) == Some(&b'\\')
                && bytes.get(pos + 2) == Some(&quote)
        }
        AuthValueFrame::Bare { .. } => false,
    }
}

/// The single-token value class: everything except Python whitespace, the
/// structural punctuation that ends a header value, quotes, backslashes, and
/// the closing brackets of a rendered frame. `:` is admitted so
/// `ApiKey acct:secret123` masks whole.
pub(super) fn is_auth_ext_token_byte(c: char) -> bool {
    !(is_python_space(c) || matches!(c, ',' | ';' | '"' | '\'' | '\\' | ')' | ']' | '}' | '>'))
}

/// Classification of a bare value start after a known auth scheme.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthParamStart {
    /// Does not open an `#auth-param` list; handle as a single bare token.
    NotParam,
    /// Opens a well-formed `#auth-param` (`name = value`).
    Valid,
    /// Opens a malformed `#auth-param` (empty or invalid value after `=`,
    /// such as `username=, response=...` or Unicode whitespace after `=`),
    /// which must fail closed from the given byte offset.
    Malformed(usize),
}

/// The fail-closed end of a bare header value from `from`: stops at the next
/// real `\r`/`\n`, an unescaped literal `\r`/`\n` header separator, or EOF.
/// When `stop_at_amp` is true (a bare `=`-delimited flattened query field),
/// an unquoted `&` also ends the field while `&` inside a quoted `#auth-param`
/// stays inside the value. Verified suffixes are reused per query policy;
/// positions inside skipped quote frames and backslash pairs never reuse them.
pub(super) fn auth_bare_fail_closed_end(
    text: &str,
    from: usize,
    stop_at_amp: bool,
    memo: &mut AnchorScanMemo,
) -> usize {
    let slot = usize::from(stop_at_amp);
    if let Some(cached) = &memo.bare_fail_closed_tails[slot]
        && from >= cached.scan_start
        && from < cached.end
    {
        let index = cached
            .unsafe_starts
            .partition_point(|&(_, end)| end <= from);
        if index >= cached.unsafe_starts.len() || cached.unsafe_starts[index].0 > from {
            return cached.end;
        }
    }
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut i = from;
    let mut quote_memo = QuoteCloserMemo::default();
    let mut unsafe_starts = Vec::new();
    let end = 'scan: {
        while i < limit {
            if let Some((frame, open_len)) = auth_param_quote_frame(bytes, i)
                && (stop_at_amp || matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_)))
            {
                match scan_auth_quote_closer(
                    text,
                    i + open_len,
                    frame,
                    stop_at_amp,
                    &mut quote_memo,
                ) {
                    AuthQuoteCloser::Closed(closer) => {
                        let skip_start = i;
                        i = closer + auth_frame_closer_len(frame);
                        if skip_start + 1 < i {
                            unsafe_starts.push((skip_start + 1, i));
                        }
                        continue;
                    }
                    AuthQuoteCloser::MalformedAt(pos)
                        if matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_))
                            && is_json_outer_quote_closer(text, pos, &mut quote_memo) =>
                    {
                        unsafe_starts.push((i + 1, pos));
                        break 'scan pos;
                    }
                    AuthQuoteCloser::MalformedAt(pos) => {
                        let end = memchr2_iter(b'\r', b'\n', &bytes[pos..])
                            .next()
                            .map_or(limit, |offset| pos + offset);
                        unsafe_starts.push((i + 1, end));
                        break 'scan end;
                    }
                    AuthQuoteCloser::UnclosedAtEol(eol) => {
                        unsafe_starts.push((i + 1, eol));
                        break 'scan eol;
                    }
                }
            }
            match bytes[i] {
                b'\r' | b'\n' => break 'scan i,
                b'&' if stop_at_amp => break 'scan i,
                b'\\' => match bytes.get(i + 1) {
                    Some(b'n' | b'r') => break 'scan i,
                    Some(b'\\') => {
                        unsafe_starts.push((i + 1, i + 2));
                        i += 2;
                    }
                    _ => i += 1,
                },
                _ => i += 1,
            }
        }
        limit
    };
    if end > from {
        // An interior miss can start inside a skipped frame and find another
        // endpoint. Keep the enclosing range and its complete unsafe-start map.
        let keep_existing = memo.bare_fail_closed_tails[slot]
            .as_ref()
            .is_some_and(|cached| cached.scan_start <= from && from < cached.end);
        if !keep_existing {
            memo.bare_fail_closed_tails[slot] = Some(BareFailClosedTailMemo {
                scan_start: from,
                end,
                unsafe_starts,
            });
        }
    }
    end
}

/// Whether the byte at `i` cleanly follows a closed quoted `#auth-param`
/// value: EOF, Python whitespace, a list/record separator, a structural
/// closer, an outer quote, or a literal `\n`/`\r`/`\"`/`\'` escape. Anything
/// else glued directly to the closing quote (such as `id="unclosed,mac="SECRET`,
/// where the next parameter's opening quote was mistaken for a closer) marks
/// quote desynchronization and fails closed to the bare record end.
pub(super) fn is_auth_param_quoted_tail_boundary(text: &str, i: usize) -> bool {
    match text[i..].chars().next() {
        None => true,
        Some(c) if is_python_space(c) => true,
        Some(',' | ';' | '&' | ')' | ']' | '}' | '>' | '"' | '\'') => true,
        Some('\\') => matches!(text.as_bytes().get(i + 1), Some(b'n' | b'r' | b'"' | b'\'')),
        Some(_) => false,
    }
}

/// Classify whether a bare value starting at `i` opens a structural
/// `#auth-param` (`token [ \t]* = [ \t]* ( token / quoted-string )`), a
/// malformed `#auth-param` whose value is missing or invalid, or a single
/// token. Uses the exact same quote-frame and `is_auth_param_value_stop`
/// classification as [`auth_param_list_end`] so the detector and parser never
/// disagree, while keeping `token68` padding shapes such as `Basic abc==` and
/// `Basic dXNlcjpwYXNz=)` in the single-token branch.
pub(super) fn classify_auth_param_start(text: &str, mut i: usize) -> AuthParamStart {
    let bytes = text.as_bytes();
    if !bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
        return AuthParamStart::NotParam;
    }
    i += 1;
    while bytes
        .get(i)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        i += 1;
    }
    i = skip_hspace(bytes, i);
    if bytes.get(i) != Some(&b'=') {
        return AuthParamStart::NotParam;
    }
    i = skip_hspace(bytes, i + 1);
    if auth_param_quote_frame(bytes, i).is_some() {
        return AuthParamStart::Valid;
    }
    let Some(c) = text[i..].chars().next() else {
        return AuthParamStart::NotParam;
    };
    if !is_auth_param_value_stop(c) && c != ';' {
        return AuthParamStart::Valid;
    }
    // `=` followed by another `=`, a closing frame delimiter, `;`, or a real
    // line break is a single `token68` ending in padding (e.g. `Basic abc==`
    // or `Basic dXNlcjpwYXNz=)`), not a malformed parameter list.
    if matches!(c, '=' | ';' | ')' | ']' | '}' | '>' | '\r' | '\n') {
        return AuthParamStart::NotParam;
    }
    AuthParamStart::Malformed(i)
}

/// The end of the comma/`&`-chained `#auth-param` list starting at `from`,
/// plus whether the list carried a separator or quoted parameter value, or a
/// fail-closed malformed/colliding parameter value.
///
/// Quoted parameter values honour escapes; an unclosed quote, a quote-desynced
/// tail (`id="unclosed,mac="SECRET`), a malformed, empty, or non-parameter
/// element introduced after `,` or `&`, or an unquoted value colliding with `=` fails
/// closed to the bare line/record boundary instead of leaving trailing
/// elements exposed. Trailing log fields that are not comma/`&`-introduced
/// (`status=200` after a space or `; next=ok`) are not part of the list, so
/// the mask stops before them. When `separators` is supplied (the allowlist
/// cold path), each top-level comma transition this parser crosses is recorded
/// directly; [`mask_header_lane_edits`] trims any trailing entry whose next
/// offset extends past the final clamped span end. Each element is inspected a
/// bounded number of times and the walk only moves forward, so the scan stays
/// linear.
pub(super) fn auth_param_list_end_detailed(
    text: &str,
    from: usize,
    stop_at_amp: bool,
    memo: &mut AnchorScanMemo,
    mut separators: Option<&mut Vec<(usize, usize)>>,
) -> (usize, bool) {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut i = from;
    let mut last_value_end = from;
    let mut after_comma = false;
    let mut saw_comma_or_quote = false;
    let mut last_value_was_quoted;
    loop {
        if !bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
            return (
                if after_comma {
                    auth_bare_fail_closed_end(text, i, stop_at_amp, memo)
                } else {
                    last_value_end
                },
                saw_comma_or_quote,
            );
        }
        i += 1;
        while i < limit
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
        {
            i += 1;
        }
        i = skip_hspace(bytes, i);
        if i >= limit || bytes[i] != b'=' {
            return (
                if after_comma {
                    auth_bare_fail_closed_end(text, i, stop_at_amp, memo)
                } else {
                    last_value_end
                },
                saw_comma_or_quote,
            );
        }
        i = skip_hspace(bytes, i + 1);
        if i >= limit {
            return (
                if after_comma {
                    auth_bare_fail_closed_end(text, i, stop_at_amp, memo)
                } else {
                    last_value_end
                },
                saw_comma_or_quote,
            );
        }
        // The parameter value: a literal or escaped quoted string, or one
        // token. The escaped shape must be consumed here, because the
        // structural detector accepts it: stopping on its backslash would
        // mask the parameter name and leave the value.
        match auth_param_quote_frame(bytes, i) {
            Some((frame, open_len)) => {
                last_value_was_quoted = true;
                saw_comma_or_quote = true;
                match scan_auth_quote_closer(
                    text,
                    i + open_len,
                    frame,
                    stop_at_amp,
                    &mut memo.quote_closer,
                ) {
                    AuthQuoteCloser::Closed(closer) => {
                        i = closer + auth_frame_closer_len(frame);
                        if !is_auth_param_quoted_tail_boundary(text, i) {
                            return (auth_bare_fail_closed_end(text, i, stop_at_amp, memo), true);
                        }
                    }
                    AuthQuoteCloser::MalformedAt(pos)
                        if matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_))
                            && is_json_outer_quote_closer(text, pos, &mut memo.quote_closer) =>
                    {
                        return (pos, true);
                    }
                    AuthQuoteCloser::MalformedAt(pos) => {
                        let eol = memchr2_iter(b'\r', b'\n', &bytes[pos..])
                            .next()
                            .map_or(limit, |offset| pos + offset);
                        return (eol, true);
                    }
                    AuthQuoteCloser::UnclosedAtEol(eol) => {
                        return (eol, true); // unclosed value: fail closed at the line end
                    }
                }
            }
            None => {
                last_value_was_quoted = false;
                let value_start = i;
                while let Some(c) = text[i..].chars().next() {
                    if is_auth_param_value_stop(c) || c == '&' {
                        break;
                    }
                    i += c.len_utf8();
                }
                if i == value_start || bytes.get(i) == Some(&b'=') {
                    return (auth_bare_fail_closed_end(text, i, stop_at_amp, memo), true);
                }
            }
        }
        last_value_end = i;
        let after = skip_hspace(bytes, i);
        if after < limit && bytes[after] == b',' {
            i = skip_hspace(bytes, after + 1);
            if i < limit && !matches!(bytes[i], b'\r' | b'\n') {
                after_comma = true;
                saw_comma_or_quote = true;
                if let Some(seps) = separators.as_deref_mut() {
                    seps.push((after, i));
                }
                continue;
            }
        } else if !stop_at_amp && after < limit && bytes[after] == b'&' {
            let next = skip_hspace(bytes, after + 1);
            if next >= limit || matches!(bytes[next], b'\r' | b'\n') {
                if !last_value_was_quoted && i == after {
                    // Preserve the established unquoted terminal-`&` span.
                    last_value_end = after + 1;
                }
                break;
            }
            i = next;
            after_comma = true;
            saw_comma_or_quote = true;
            continue;
        }
        break;
    }
    (last_value_end, saw_comma_or_quote)
}

/// The end of the comma/`&`-chained `#auth-param` list starting at `from`.
pub(super) fn auth_param_list_end(
    text: &str,
    from: usize,
    stop_at_amp: bool,
    memo: &mut AnchorScanMemo,
) -> usize {
    auth_param_list_end_detailed(text, from, stop_at_amp, memo, None).0
}

/// The credential span of one `Authorization`/`Proxy-Authorization` value at
/// `value_start`, or `None`. The structural grammar (RFC 9110 §11.4):
///
/// * a known-table scheme followed by `[ \t]+`: the whole remainder of
///   a quoted frame masks, while a bare value is either a comma-separated
///   `#auth-param` list or one single token;
/// * otherwise an eligible unknown scheme whose proved credential masks in
///   place, or fails closed with its scheme when the candidate is opaque-shaped;
/// * otherwise one scheme-less `token68` run at a clean boundary (the whole
///   value inside a quoted frame) that clears [`OPAQUE_AUTH_MIN_BYTES`] plus a
///   credential tell.
///
/// A span that would re-mask the already-masked `***` is refused, so the pass
/// is a one-round value fixed point. This lane never walks a comma list, so it
/// ignores `separators` and every span stays atomic.
pub(super) fn auth_extended_value(
    text: &str,
    site: HeaderValueSite,
    _separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let HeaderValueSite {
        value_start,
        frame,
        bare_kind,
        ..
    } = site;
    let query_field = bare_kind.stops_at_query_amp();
    // The known-table scheme plus horizontal whitespace is the cheapest
    // accept signal, so it is tested before any frame scan happens.
    if let Some(scheme_end) = leading_known_scheme_end(text, value_start) {
        return known_scheme_credential(
            text,
            scheme_end,
            site,
            KnownSchemeBareMode::SingleToken(anchors),
            memo,
        );
    }
    if let Some(span) = non_strict_unknown_scheme_credential(text, site, anchors, memo) {
        return Some(span);
    }
    // The opaque branch judges the token run and its credential tells, then
    // checks the right frame boundary in O(1), so a rejected candidate costs
    // only its own bytes and never scans the rest of the line.
    let token = opaque_auth_token(bytes, value_start)?;
    let end = token.1;
    let (token, whole_value) = match frame {
        AuthValueFrame::Bare { .. } => {
            let clamped_end =
                anchor_prefix_end(text, token.0, token.1, anchors, query_field, memo)?;
            if clamped_end < token.1 {
                let clamped = &bytes[token.0..clamped_end];
                if clamped.len() < OPAQUE_AUTH_MIN_BYTES || !is_opaque_auth_credential(clamped) {
                    return None;
                }
                ((token.0, clamped_end), true)
            } else {
                let whole = text[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !is_auth_ext_token_byte(c));
                (token, whole)
            }
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            let whole = auth_frame_closes_at(bytes, skip_hspace(bytes, end), frame);
            (token, whole)
        }
    };
    if !whole_value {
        return None;
    }
    checked_auth_span(text, token)
}

/// Skip Python non-EOL whitespace plus literal whitespace escape atoms.
pub(super) fn skip_auth_whitespace(text: &str, mut i: usize) -> usize {
    loop {
        let next = skip_python_non_eol_space(text, i);
        if next > i {
            i = next;
            continue;
        }
        let bytes = text.as_bytes();
        match literal_whitespace_escape_end(bytes, i) {
            Some(end) => {
                i = end;
            }
            None => return i,
        }
    }
}

/// Whether a matched known-scheme separator skipped a literal `\n` or `\r`
/// escape atom, which still marks a record boundary for the nested-scheme
/// walk.
pub(super) fn known_scheme_separator_has_line_break_escape(
    text: &str,
    separator: KnownSchemeSeparator,
) -> bool {
    let bytes = text.as_bytes();
    let mut i = separator.scheme_end;
    while i < separator.credential_start {
        let next = skip_hspace(bytes, i);
        if next > i {
            i = next;
            continue;
        }
        match literal_whitespace_escape_end(bytes, i) {
            Some(end) => {
                if matches!(bytes.get(end - 1), Some(b'n' | b'r')) {
                    return true;
                }
                i = end;
            }
            None => return false,
        }
    }
    false
}

/// The end offset of a scheme-collapsed `scrub_secrets` correlation token
/// opening at `start` whose head is one of [`AUTH_HEADER_SCHEMES`].
pub(super) fn known_scheme_correlation_token_end_at(text: &str, start: usize) -> Option<usize> {
    let (head, end) = secret_impl::secret_correlation_token_at(text, start)?;
    AUTH_HEADER_SCHEMES
        .iter()
        .any(|scheme| head.as_bytes().eq_ignore_ascii_case(scheme.as_bytes()))
        .then_some(end)
}

/// Whether a byte is one of the structural stops, including quote and escape
/// frames, that can separate a bare-token prefix from a nested known-scheme word.
pub(super) fn is_auth_token_stop_punct(b: u8) -> bool {
    matches!(
        b,
        b',' | b';' | b'"' | b'\'' | b'\\' | b')' | b']' | b'}' | b'>'
    )
}

/// Start of a punctuated nested known-scheme word ending at `region_end` when
/// horizontal whitespace follows it, or `None`. The scheme word must start
/// after `region_start` so a space-separated leading scheme word (owned by
/// the single-token grammar or the strict nested-scheme loop) is not treated
/// as a punctuated suffix, and the region never crosses an unquoted `&`
/// query boundary.
pub(super) fn punctuated_nested_scheme_start(
    text: &str,
    region_start: usize,
    region_end: usize,
    query_field: bool,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let separated = matches!(bytes.get(region_end), Some(b' ' | b'\t'))
        || literal_whitespace_escape_end(bytes, region_end).is_some();
    if !separated {
        return None;
    }
    if query_field && bytes[region_start..region_end].contains(&b'&') {
        return None;
    }
    auth_header_scheme_suffix_start(text, region_start, region_end)
        .filter(|&scheme_start| scheme_start > region_start)
}

/// How a bare non-parameter credential after a known scheme is resolved:
/// `SingleToken` (`auth_headers_extended`) stops at the end of one token,
/// while `Strict` (`auth_headers_strict`) resolves the RFC 9110
/// single-credential boundary through [`strict_known_scheme_bare_value`], so
/// trailing log prose survives while nested schemes, unclosed or
/// quote-desynchronized values, and closer-led values fail closed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KnownSchemeBareMode {
    SingleToken(PreservedAnchors),
    Strict(PreservedAnchors),
}

/// The known-scheme arm shared by `auth_headers_extended` and
/// `auth_headers_strict`: the scheme is already matched and followed by
/// horizontal whitespace at `scheme_end`. A bare value is the comma-separated
/// `#auth-param` list or a bare non-parameter credential resolved according to
/// `bare_mode`; a quoted frame masks whole up to its closer. A header with no
/// value before the line/record end is not a mask, so a rejected candidate
/// costs O(1) here rather than a scan of the line.
pub(super) fn known_scheme_credential(
    text: &str,
    scheme_end: usize,
    site: HeaderValueSite,
    bare_mode: KnownSchemeBareMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let HeaderValueSite {
        frame_start,
        frame,
        bare_kind,
        ..
    } = site;
    let delimiter_query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let anchors = match bare_mode {
        KnownSchemeBareMode::SingleToken(anchors) | KnownSchemeBareMode::Strict(anchors) => anchors,
    };
    let start = skip_known_scheme_credential_start(text, scheme_end);
    if start >= bytes.len()
        || matches!(bytes[start], b'\r' | b'\n')
        || is_pem_private_key_header_at(bytes, start)
    {
        return None;
    }
    match frame {
        AuthValueFrame::Bare { kind, .. } => {
            let query_field = kind.stops_at_query_amp();
            if let KnownSchemeBareMode::Strict(anchors) = bare_mode
                && let Some(candidate) = classify_anchor_at(text, start)
            {
                if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                    return None;
                }
                let end = strict_known_scheme_bare_fail_closed_end(
                    text,
                    start,
                    bare_kind,
                    frame_start,
                    site.clamp_wrapper(),
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, end));
            }
            if let KnownSchemeBareMode::SingleToken(anchors) = bare_mode
                && let Some(candidate) = classify_anchor_at(text, start)
                && is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
            {
                return None;
            }
            match classify_auth_param_start(text, start) {
                // Detector and parser share the same value-stop and quote-frame
                // classification: a valid start always parses at least its first
                // parameter and fails closed on any mid-list malformed parameter,
                // while a malformed first parameter fails closed to the bare
                // line/record end rather than masking only `name=` and exposing
                // the remaining credential material.
                AuthParamStart::Valid => checked_auth_span(
                    text,
                    (start, auth_param_list_end(text, start, query_field, memo)),
                ),
                AuthParamStart::Malformed(pos) => checked_auth_span(
                    text,
                    (
                        start,
                        auth_bare_fail_closed_end(text, pos, query_field, memo),
                    ),
                ),
                AuthParamStart::NotParam => match bare_mode {
                    KnownSchemeBareMode::SingleToken(anchors) => {
                        single_token_known_scheme_bare_value(
                            text,
                            start,
                            frame_start,
                            kind,
                            anchors,
                            memo,
                        )
                    }
                    KnownSchemeBareMode::Strict(anchors) => strict_known_scheme_bare_value(
                        text,
                        start,
                        frame_start,
                        kind,
                        anchors,
                        memo,
                        site.clamp_wrapper(),
                    ),
                },
            }
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            let outcome = scan_auth_quote_closer(
                text,
                start,
                frame,
                delimiter_query_field,
                &mut memo.quote_closer,
            );
            if let KnownSchemeBareMode::Strict(anchors) = bare_mode {
                if matches!(
                    frame,
                    AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::EscapedQuoted(_)
                ) && let AuthQuoteCloser::Closed(pos) = outcome
                    && pos == start
                    && !is_clean_wrapper_empty_closer_tail(
                        text,
                        start + auth_frame_closer_len(frame),
                        frame_start,
                        frame,
                        delimiter_query_field,
                        anchors,
                        memo,
                    )
                    && leading_known_scheme_end(text, start + auth_frame_closer_len(frame))
                        .is_none()
                {
                    let wrapper = match frame {
                        AuthValueFrame::WrapperQuoted(quote) => Some(QuoteFrame::Plain(quote)),
                        AuthValueFrame::EscapedQuoted(quote) => Some(QuoteFrame::Escaped(quote)),
                        AuthValueFrame::Quoted(_)
                        | AuthValueFrame::DoubleEscapedQuoted(_)
                        | AuthValueFrame::Bare { .. } => None,
                    };
                    if let Some(wrapper) = wrapper {
                        if let Some(span) = reclassified_empty_wrapper_anchor_span(
                            text,
                            start,
                            wrapper,
                            frame_start,
                            bare_kind,
                            anchors,
                            memo,
                        ) {
                            return Some(span);
                        }
                        let pair = immediate_empty_quote_pair_at(bytes, start);
                        if let Some((_, _, _)) = pair
                            && matches!(frame, AuthValueFrame::WrapperQuoted(_))
                        {
                            let (span_start, _) = strict_known_scheme_bare_value(
                                text,
                                start,
                                frame_start,
                                bare_kind,
                                anchors,
                                memo,
                                site.clamp_wrapper(),
                            )?;
                            let end = clamp_wrapper_quote_end(
                                text,
                                WrapperClamp {
                                    scan_from: start,
                                    limit: text.len(),
                                    wrapper,
                                    frame_start,
                                },
                                bare_kind,
                                anchors,
                                memo,
                            )
                            .unwrap_or_else(|| wrapper_scan_limit(text, start));
                            return checked_auth_span(text, (span_start, end));
                        }
                        let end = clamp_wrapper_quote_end(
                            text,
                            WrapperClamp {
                                scan_from: start,
                                limit: text.len(),
                                wrapper,
                                frame_start,
                            },
                            bare_kind,
                            anchors,
                            memo,
                        )
                        .unwrap_or_else(|| wrapper_scan_limit(text, start));
                        return checked_auth_span(text, (start, end));
                    }
                    return strict_known_scheme_bare_value(
                        text,
                        start,
                        frame_start,
                        bare_kind,
                        anchors,
                        memo,
                        site.clamp_wrapper(),
                    );
                }
                if let Some(span) =
                    strict_value_derived_glued_tail_span(text, site, outcome, anchors, memo)
                {
                    return Some(span);
                }
            }
            // A clean immediate wrapper closer leaves the header value empty
            // and unchanged instead of opening a credential span.
            if matches!(outcome, AuthQuoteCloser::Closed(pos) if pos == start) {
                return None;
            }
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
                clamp_enclosing_wrapper_end(text, site, start, frame_end, anchors, memo);
            if start >= frame_end {
                return None;
            }
            checked_auth_span(text, (start, frame_end))
        }
    }
}

/// The `auth_headers_extended` bare non-parameter credential at `start`: one
/// token, plus a punctuated nested known scheme that would otherwise leak the
/// credential behind the single-token stop. A punctuated nested scheme fails
/// closed through the shared strict tail scanner; every other candidate keeps
/// the original single-token span.
pub(super) fn single_token_known_scheme_bare_value(
    text: &str,
    start: usize,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    if let Some(resolved) = known_scheme_quoted_frame_credential(
        text,
        start,
        start,
        StrictScanContext::new(bare_kind, anchors, frame_start, StrictValueRole::Initial),
        memo,
    ) {
        return resolved;
    }
    let token_end = if let Some((_, end)) = value_end(text, start, is_auth_ext_token_byte) {
        let clamped_end = anchor_prefix_end(text, start, end, anchors, query_field, memo)?;
        if clamped_end < end {
            return checked_auth_span(text, (start, clamped_end));
        }
        if let Some(scheme_start) = punctuated_nested_scheme_start(text, start, end, query_field) {
            let fail_end = single_token_known_scheme_bare_fail_closed_end(
                text,
                scheme_start,
                bare_kind,
                frame_start,
                None,
                anchors,
                memo,
            );
            return checked_auth_span(text, (start, fail_end));
        }
        end
    } else {
        start
    };
    if bytes.get(token_end) == Some(&b'\\') {
        let mut run_end = token_end;
        while bytes.get(run_end) == Some(&b'\\') {
            run_end += 1;
        }
        if matches!(bytes.get(run_end), Some(b'"' | b'\'')) {
            let clean_outer_closer = token_end > start
                && run_end == token_end + 1
                && is_strict_outer_quote_closer(text, run_end + 1, query_field, memo, anchors);
            if !clean_outer_closer {
                let fail_end = single_token_known_scheme_bare_fail_closed_end(
                    text,
                    token_end,
                    bare_kind,
                    frame_start,
                    None,
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, fail_end));
            }
        }
    }
    if query_field && bytes[start..token_end].contains(&b'&') {
        return checked_auth_span(text, (start, token_end));
    }
    if token_end > start
        && bytes.get(token_end - 1) == Some(&b':')
        && matches!(
            classify_landing_tail(
                text,
                token_end - 1,
                bare_kind,
                anchors,
                TailGuardPolicy::StructuralLanding,
                TailSuffixMode::CredentialAware,
                memo,
            ),
            LandingVerdict::Reject
        )
    {
        let fail_end = strict_known_scheme_bare_fail_closed_end_with_policy(
            text,
            token_end - 1,
            KnownSchemeTail {
                bare_kind,
                frame_start,
                wrapper: None,
            },
            anchors,
            TailGuardPolicy::StructuralLanding,
            memo,
        );
        return checked_auth_span(text, (start, fail_end));
    }
    if matches!(bytes.get(token_end), Some(&b) if is_auth_token_stop_punct(b))
        && let Some(fail_end) = stop_punct_nested_scheme_fail_closed_end(
            text,
            start,
            token_end,
            bare_kind,
            frame_start,
            anchors,
            memo,
        )
    {
        return checked_auth_span(text, (start, fail_end));
    }
    checked_auth_span(text, (start, token_end))
}

/// Resolve a punctuated nested known scheme sitting behind a stop-punctuation
/// run at `cursor`: return the fail-closed end of the nested credential when a
/// known-scheme word follows the run and horizontal whitespace, or `None` to
/// keep the original single-token span.
pub(super) fn stop_punct_nested_scheme_fail_closed_end(
    text: &str,
    start: usize,
    cursor: usize,
    bare_kind: BareFrameKind,
    frame_start: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let structural_landing = matches!(bytes.get(cursor), Some(b')' | b']' | b'}' | b'>'));
    let policy = if structural_landing {
        TailGuardPolicy::StructuralLanding
    } else {
        TailGuardPolicy::None
    };
    let fail_end = |scan_from: usize, memo: &mut AnchorScanMemo| {
        strict_known_scheme_bare_fail_closed_end_with_policy(
            text,
            scan_from,
            KnownSchemeTail {
                bare_kind,
                frame_start,
                wrapper: None,
            },
            anchors,
            policy,
            memo,
        )
    };
    let mut at = cursor;
    while matches!(bytes.get(at), Some(&b) if is_auth_token_stop_punct(b)) {
        while matches!(bytes.get(at), Some(&b) if is_auth_token_stop_punct(b))
            && literal_whitespace_escape_end(bytes, at).is_none()
        {
            at += 1;
        }
        at = skip_auth_whitespace(text, at);
        if structural_landing
            && matches!(bytes.get(at), Some(b'"' | b'\''))
            && matches!(
                classify_landing_tail(
                    text,
                    at,
                    bare_kind,
                    anchors,
                    TailGuardPolicy::StructuralLanding,
                    TailSuffixMode::CredentialAware,
                    memo,
                ),
                LandingVerdict::Reject
            )
        {
            return Some(fail_end(at, memo));
        }
        let (_, token_end) = value_end(text, at, is_auth_ext_token_byte)?;
        if query_field && bytes[at..token_end].contains(&b'&') {
            return None;
        }
        if anchor_prefix_end(text, at, token_end, anchors, query_field, memo)
            .is_none_or(|clamped| clamped < token_end)
        {
            return None;
        }
        if let Some(scheme_start) =
            punctuated_nested_scheme_start(text, start, token_end, query_field)
        {
            return Some(fail_end(scheme_start, memo));
        }
        at = token_end;
    }
    None
}

/// Resolve a quote, escaped-quote, or double-escaped-quote credential frame at
/// `cur` through the shared strict quoted grammar. Returns `None` when `cur`
/// does not open one of those frames, and `Some(resolved)` otherwise so an
/// empty outer quote frame (which resolves to `None`) is not retried as a bare
/// token.
pub(super) fn known_scheme_quoted_frame_credential(
    text: &str,
    start: usize,
    cur: usize,
    scan: StrictScanContext,
    memo: &mut AnchorScanMemo,
) -> Option<Option<(usize, usize)>> {
    let (frame, open_len) = auth_param_quote_frame(text.as_bytes(), cur)?;
    let site = HeaderValueSite {
        value_start: cur + open_len,
        raw_value_start: cur,
        frame_start: scan.frame_start,
        frame,
        key_had_closing_quote: false,
        bare_kind: scan.bare_kind,
        wrapper: WrapperProvenance::from_parts(None, scan.clamp_wrapper()),
    };
    Some(strict_known_scheme_quoted(
        text,
        start,
        site,
        scan.anchors,
        memo,
    ))
}

/// The bare non-parameter credential after a known scheme, resolved at the
/// RFC 9110 single-credential boundary so trailing log prose survives.
///
/// A nested known scheme (`Bearer Token <value>`) is unwrapped with one
/// monotonic cursor, so the whole credential from `start` masks as one value.
/// A punctuated nested scheme suffix (`/Token <value>`, `abc,Token <value>`)
/// fails closed through the shared strict tail scanner instead of letting the
/// token boundary leave the nested credential visible.
/// The walk stops at end of line, a following header or PEM anchor, an
/// `#auth-param` list (which then owns the span), or a byte that closes an
/// enclosing frame or flattened field. The credential itself is one ordinary
/// token, one quoted string closed at a clean tail boundary, or a closer-led
/// run that fails closed to the record end. An exact `***` or correlation
/// token is the already-redacted form and stays (see [`checked_auth_span`] and
/// [`except_correlation_tokens`]), as does the prose after a resolved
/// credential. The cursor only moves forward and each byte is inspected a
/// bounded number of times, so the scan is O(N).
pub(super) fn strict_known_scheme_bare_value(
    text: &str,
    start: usize,
    frame_start: usize,
    bare_kind: BareFrameKind,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    wrapper: Option<QuoteFrame>,
) -> Option<(usize, usize)> {
    let query_field = bare_kind.stops_at_query_amp();
    let bytes = text.as_bytes();
    let initial_cur = skip_python_non_eol_space(text, start);
    let mut cur = initial_cur;
    if cur >= bytes.len() || matches!(bytes[cur], b'\r' | b'\n') {
        return None;
    }
    if let Some(candidate) = classify_anchor_at(text, cur) {
        if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
            return None;
        }
        let end = strict_known_scheme_bare_fail_closed_end(
            text,
            cur,
            bare_kind,
            frame_start,
            wrapper,
            anchors,
            memo,
        );
        return checked_auth_span(text, (start, end));
    }
    if legacy_auth_header_anchor_value_start(text, cur, true).is_some() {
        let end = strict_known_scheme_bare_fail_closed_end(
            text,
            cur,
            bare_kind,
            frame_start,
            wrapper,
            anchors,
            memo,
        );
        return checked_auth_span(text, (start, end));
    }
    if is_anchor_at(text, cur, anchors, query_field, memo) {
        return None;
    }
    // Unwrap nested known schemes. Every step advances `cur` past its own
    // scheme word and separator, and the anchor, frame, and `#auth-param`
    // tests run at most `MAX_STRICT_ANCHOR_LEN` bytes and one token ahead, so
    // the walk inspects each byte only a bounded number of times.
    while let Some(separator) = known_scheme_separator(text, cur) {
        if known_scheme_separator_has_line_break_escape(text, separator) {
            break;
        }
        let next = skip_python_non_eol_space(text, separator.credential_start);
        if next < bytes.len() && !matches!(bytes[next], b'\r' | b'\n') {
            if let Some(candidate) = classify_anchor_at(text, next) {
                if !is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                    let end = strict_known_scheme_bare_fail_closed_end(
                        text,
                        next,
                        bare_kind,
                        frame_start,
                        wrapper,
                        anchors,
                        memo,
                    );
                    return checked_auth_span(text, (start, end));
                }
            } else if legacy_auth_header_anchor_value_start(text, next, true).is_some() {
                let end = strict_known_scheme_bare_fail_closed_end(
                    text,
                    next,
                    bare_kind,
                    frame_start,
                    wrapper,
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, end));
            }
        }
        if next >= bytes.len()
            || matches!(bytes[next], b'\r' | b'\n')
            || is_anchor_at(text, next, anchors, query_field, memo)
            || is_anchor_separator_at(text, next, anchors, query_field, memo)
            || is_empty_outer_frame_at(text, next, frame_start, bare_kind, anchors, memo)
            || matches!(
                bytes.get(next),
                Some(b'\\')
                    if matches!(bytes.get(next + 1), None | Some(b'n' | b'r'))
                        || (bytes.get(next + 1) == Some(&b't')
                            && is_anchor_at(text, next + 2, anchors, query_field, memo))
            )
        {
            // The inner scheme word is the credential: the ordinary
            // single-token arm below masks it and the anchor or empty frame
            // that follows survives untouched.
            break;
        }
        match classify_auth_param_start(text, next) {
            AuthParamStart::Valid => {
                return checked_auth_span(
                    text,
                    (start, auth_param_list_end(text, next, query_field, memo)),
                );
            }
            AuthParamStart::Malformed(pos) => {
                return checked_auth_span(
                    text,
                    (
                        start,
                        auth_bare_fail_closed_end(text, pos, query_field, memo),
                    ),
                );
            }
            AuthParamStart::NotParam => cur = next,
        }
    }
    if let Some(resolved) = known_scheme_quoted_frame_credential(
        text,
        start,
        cur,
        StrictScanContext {
            bare_kind,
            anchors,
            frame_start,
            role: StrictValueRole::Initial,
            wrapper: WrapperProvenance::from_parts(None, wrapper),
            tail_guard_policy: TailGuardPolicy::None,
            status_tail: StatusTailMode::Consume,
        },
        memo,
    ) {
        return resolved;
    }
    if auth_param_quote_frame(bytes, cur).is_none()
        && let Some((frame, _, closer_end)) = immediate_empty_quote_pair_at(bytes, cur)
    {
        let context = StrictFrameContext::initial(frame_start, StrictCommaMode::RecordTail);
        if let Some(content) = strict_structural_empty_quote_content_start(
            text,
            closer_end,
            frame,
            query_field,
            anchors,
            memo,
            context,
        ) {
            let fail_end = strict_known_scheme_bare_fail_closed_end(
                text,
                content,
                bare_kind,
                frame_start,
                wrapper,
                anchors,
                memo,
            );
            let end = match wrapper {
                Some(wrapper) => clamp_wrapper_quote_end(
                    text,
                    WrapperClamp {
                        scan_from: closer_end,
                        limit: fail_end,
                        wrapper,
                        frame_start,
                    },
                    bare_kind,
                    anchors,
                    memo,
                )
                .unwrap_or(fail_end),
                None => {
                    // The pair's frame describes its marker depth, not the
                    // enclosing string. Clamp at an escaped outer closer
                    // without consuming it.
                    let outer_frame = AuthValueFrame::EscapedQuoted(auth_frame_quote(frame)?);
                    let outcome = scan_auth_quote_closer(
                        text,
                        closer_end,
                        outer_frame,
                        query_field,
                        &mut memo.quote_closer,
                    );
                    let outer_end = match outcome {
                        AuthQuoteCloser::Closed(pos)
                            if is_json_outer_quote_closer(
                                text,
                                pos + 1,
                                &mut memo.quote_closer,
                            ) || is_json_outer_quote_closer(
                                text,
                                pos + 2,
                                &mut memo.quote_closer,
                            ) =>
                        {
                            Some(pos)
                        }
                        AuthQuoteCloser::MalformedAt(pos)
                            if is_json_outer_quote_closer(text, pos, &mut memo.quote_closer) =>
                        {
                            Some(pos)
                        }
                        _ => None,
                    };
                    outer_end.map_or(fail_end, |pos| fail_end.min(pos))
                }
            };
            return checked_auth_span(text, (start, end));
        }
    }
    if bytes.get(cur) == Some(&b'\\') {
        return match bytes.get(cur + 1) {
            None | Some(b'n' | b'r') => None,
            Some(_) => checked_auth_span(
                text,
                (
                    start,
                    strict_known_scheme_bare_fail_closed_end(
                        text,
                        cur,
                        bare_kind,
                        frame_start,
                        wrapper,
                        anchors,
                        memo,
                    ),
                ),
            ),
        };
    }
    if matches!(bytes.get(cur), Some(b'&' | b')' | b']' | b'}' | b'>')) {
        let context = (cur == initial_cur)
            .then(|| StrictFrameContext::initial(frame_start, StrictCommaMode::RecordTail));
        let content =
            strict_outer_frame_content_start(text, cur, query_field, anchors, memo, context)?;
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, content) {
            let site = HeaderValueSite {
                value_start: content + open_len,
                raw_value_start: content,
                frame_start,
                frame,
                key_had_closing_quote: false,
                bare_kind,
                wrapper: WrapperProvenance::from_parts(None, wrapper),
            };
            return strict_known_scheme_quoted(text, start, site, anchors, memo);
        }
        let end = strict_known_scheme_bare_fail_closed_end(
            text,
            content,
            bare_kind,
            frame_start,
            wrapper,
            anchors,
            memo,
        );
        return checked_auth_span(text, (start, end));
    }
    if bytes[cur..].starts_with(b"***") && is_anchor_at(text, cur + 3, anchors, query_field, memo) {
        return checked_auth_span(text, (start, cur + 3));
    }
    let mut end = cur;
    let mut legacy_name_start: Option<usize> = None;
    let mut legacy_name_separator: Option<usize> = None;
    while let Some(c) = text[end..].chars().next() {
        if !is_auth_ext_token_byte(c)
            || c == '&'
            || is_anchor_separator_at(text, end, anchors, query_field, memo)
        {
            break;
        }
        let next_index = end + c.len_utf8();
        let is_separator = if c.is_ascii() {
            !is_ascii_word_byte(c as u8) && !matches!(c, '-' | '"' | '\'' | '\\')
        } else {
            true
        };
        if is_separator
            && is_reserved_anchor_shape_at(text, next_index)
            && !is_following_header_anchor_boundary_at(text, next_index, anchors, query_field, memo)
        {
            let fail_end = strict_known_scheme_bare_fail_closed_end(
                text,
                end,
                bare_kind,
                frame_start,
                wrapper,
                anchors,
                memo,
            );
            return checked_auth_span(text, (start, fail_end));
        }
        if c == '-'
            && let Some(name_start) = legacy_name_start
            && name_start < end
            && legacy_header_scheme_frame_end(
                text,
                end + 1,
                &["authorization"],
                b":",
                Some(HeaderBoundary::WordByte),
            )
            .is_some()
        {
            if anchors.auth_legacy {
                if name_start == cur + 3 && bytes[cur..].starts_with(b"***") {
                    return checked_auth_span(text, (start, cur + 3));
                }
                let anchor_start = legacy_name_separator.unwrap_or(name_start);
                if anchor_start == cur {
                    return None;
                }
                return checked_auth_span(text, (start, anchor_start));
            }
            let fail_end = strict_known_scheme_bare_fail_closed_end(
                text,
                end,
                bare_kind,
                frame_start,
                wrapper,
                anchors,
                memo,
            );
            return checked_auth_span(text, (start, fail_end));
        }
        if c.is_ascii_alphanumeric() {
            if legacy_name_start.is_none() {
                legacy_name_start = Some(end);
            }
        } else if !matches!(c, '_' | '.' | '-') {
            legacy_name_start = None;
            legacy_name_separator = Some(end);
        }
        end += c.len_utf8();
    }
    if end == cur {
        if cur == initial_cur && matches!(bytes.get(cur), Some(b',' | b';')) {
            let semicolon_query_guard = bytes.get(cur) == Some(&b';')
                && !query_field
                && bytes.get(cur + 1) == Some(&b'&')
                && is_strict_field_or_delegable_anchor_at(
                    text,
                    cur + 2,
                    anchors,
                    query_field,
                    memo,
                );
            if !semicolon_query_guard {
                let context = Some(StrictFrameContext::initial(
                    frame_start,
                    StrictCommaMode::RecordTail,
                ));
                let content = strict_outer_frame_content_start(
                    text,
                    cur,
                    query_field,
                    anchors,
                    memo,
                    context,
                )?;
                if let Some((frame, open_len)) = auth_param_quote_frame(bytes, content) {
                    let site = HeaderValueSite {
                        value_start: content + open_len,
                        raw_value_start: content,
                        frame_start,
                        frame,
                        key_had_closing_quote: false,
                        bare_kind,
                        wrapper: WrapperProvenance::from_parts(None, wrapper),
                    };
                    return strict_known_scheme_quoted(text, start, site, anchors, memo);
                }
                let end = strict_known_scheme_bare_fail_closed_end(
                    text,
                    content,
                    bare_kind,
                    frame_start,
                    wrapper,
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, end));
            }
        }
        // `,` and `;` cannot open an RFC 9110 token, so a punctuation-led
        // remainder is malformed and fails closed to its strict terminator
        // (a following record tail or owned anchor still ends it there).
        return checked_auth_span(
            text,
            (
                start,
                strict_known_scheme_bare_fail_closed_end(
                    text,
                    cur,
                    bare_kind,
                    frame_start,
                    wrapper,
                    anchors,
                    memo,
                ),
            ),
        );
    }
    if let Some(scheme_start) = punctuated_nested_scheme_start(text, cur, end, query_field) {
        let fail_end = strict_known_scheme_bare_fail_closed_end(
            text,
            scheme_start,
            bare_kind,
            frame_start,
            wrapper,
            anchors,
            memo,
        );
        return checked_auth_span(text, (start, fail_end));
    }
    let canonical_residual = (bytes
        .get(cur..)
        .is_some_and(|rest| rest.starts_with(b"***"))
        && is_strict_value_boundary(text, cur + 3))
        || secret_impl::secret_correlation_token_end_at(text, cur)
            .is_some_and(|token_end| is_strict_value_boundary(text, token_end));
    let suffix_mode = if canonical_residual {
        TailSuffixMode::LegacyResidual
    } else {
        TailSuffixMode::CredentialAware
    };
    let boundary_policy = if canonical_residual {
        TailGuardPolicy::InactiveReservedAnchor
    } else {
        TailGuardPolicy::SchemeCorrelation
    };
    let legacy_companion_tail = memo.legacy_auth_companion
        && !canonical_residual
        && (matches!(bytes.get(end), Some(b' ' | b'\t'))
            || literal_whitespace_escape_end(bytes, end).is_some())
        && {
            let next = skip_auth_whitespace(text, end);
            leading_known_scheme_end(text, next)
                .is_some_and(|scheme_end| legacy_companion_scheme_at(text, next, scheme_end))
        };
    let guarded_prose_tail = if legacy_companion_tail {
        false
    } else {
        match bytes.get(end) {
            Some(b',' | b';') => {
                prose_tail_has_guarded_separator(text, end, bare_kind, anchors, suffix_mode, memo)
            }
            Some(_) if text[end..].chars().next().is_some_and(is_python_space) => {
                prose_tail_has_guarded_separator(
                    text,
                    skip_python_non_eol_space(text, end),
                    bare_kind,
                    anchors,
                    suffix_mode,
                    memo,
                )
            }
            _ => false,
        }
    };
    let final_end = if legacy_companion_tail
        || (is_auth_value_tail_boundary(text, end, bare_kind, anchors, boundary_policy, memo)
            && !guarded_prose_tail)
    {
        end
    } else {
        let scan_from = if guarded_prose_tail && bytes.get(end) == Some(&b',') {
            end + 1
        } else {
            end
        };
        strict_known_scheme_bare_fail_closed_end_with_policy(
            text,
            scan_from,
            KnownSchemeTail {
                bare_kind,
                frame_start,
                wrapper,
            },
            anchors,
            boundary_policy,
            memo,
        )
    };
    checked_auth_span(text, (start, final_end))
}

/// Whether `i` is an ASCII non-word, non-`-` separator (other than quotes and
/// backslashes, which have their own framing rules) or a non-ASCII scalar
/// immediately before an anchor enabled in `anchors`. Non-ASCII scalars use
/// the same left-boundary rule as [`header_left_boundary_ok`].
pub(super) fn is_anchor_separator_at(
    text: &str,
    i: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let Some(&b) = bytes.get(i) else {
        return false;
    };
    if b < 0x80 {
        return !is_ascii_word_byte(b)
            && !matches!(b, b'-' | b'"' | b'\'' | b'\\')
            && is_anchor_at(text, i + 1, anchors, query_field, memo);
    }
    let Some(c) = text.get(i..).and_then(|tail| tail.chars().next()) else {
        return false;
    };
    is_anchor_at(text, i + c.len_utf8(), anchors, query_field, memo)
}

/// The fail-closed end of a malformed bare auth value from `scan_from`,
/// shared by the strict and legacy single-token grammars. Advances with
/// [`strict_value_end_scan`], continuing across glued quotes, non-query `&`
/// separators without a following anchor, or structural runs that do not
/// cleanly close an outer frame, while stopping at clean outer closers, query
/// `&` separators, record tails, fields, and recognized anchors. Each step
/// moves strictly forward, so the scan is O(N).
pub(super) fn auth_fail_closed_end(
    text: &str,
    scan_from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    policy: TailGuardPolicy,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let bare_kind = BareFrameKind::from_query_field(query_field);
    let mut scan = StrictScanContext::plain(bare_kind, anchors);
    scan.tail_guard_policy = policy;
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
            let clean_record_tail = is_strict_record_tail(text, end + 1)
                && !tail_guard_rejects(
                    text,
                    skip_python_non_eol_space(text, end + 1),
                    bare_kind,
                    anchors,
                    separator_tail_guard_policy(policy),
                    memo,
                );
            if query_field
                || clean_record_tail
                || is_strict_field_or_delegable_anchor_at(text, end + 1, anchors, query_field, memo)
            {
                break;
            }
            end = tail.run(end + 1, None, memo);
            continue;
        }
        if matches!(byte, b'"' | b'\'') {
            if is_strict_outer_quote_closer(text, end + 1, query_field, memo, anchors) {
                break;
            }
            match query_quote_resume(text, end, query_field, memo) {
                QueryQuoteResume::Resume(resume) => {
                    end = tail.run(resume, None, memo);
                }
                QueryQuoteResume::BlankFrame(after) => {
                    end = tail.run_after_blank_quote(after, memo);
                }
                QueryQuoteResume::FailClosed(line_end) => return line_end,
            }
            continue;
        }
        if matches!(byte, b')' | b']' | b'}' | b'>')
            && let Some(content) =
                strict_frame_run_glued_content_start(text, end, query_field, anchors, memo)
        {
            end = tail.run(content, None, memo);
            continue;
        }
        break;
    }
    end
}

/// The strict known-scheme wrapper over the shared fail-closed tail scanner.
pub(super) fn strict_known_scheme_bare_fail_closed_end(
    text: &str,
    scan_from: usize,
    bare_kind: BareFrameKind,
    frame_start: usize,
    wrapper: Option<QuoteFrame>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    let policy = TailGuardPolicy::SchemeCorrelation;
    strict_known_scheme_bare_fail_closed_end_with_policy(
        text,
        scan_from,
        KnownSchemeTail {
            bare_kind,
            frame_start,
            wrapper,
        },
        anchors,
        policy,
        memo,
    )
}

/// Fail-closed end for the legacy single-token grammar, whose established
/// boundary contract keeps `TailGuardPolicy::None`.
pub(super) fn single_token_known_scheme_bare_fail_closed_end(
    text: &str,
    scan_from: usize,
    bare_kind: BareFrameKind,
    frame_start: usize,
    wrapper: Option<QuoteFrame>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    strict_known_scheme_bare_fail_closed_end_with_policy(
        text,
        scan_from,
        KnownSchemeTail {
            bare_kind,
            frame_start,
            wrapper,
        },
        anchors,
        TailGuardPolicy::None,
        memo,
    )
}

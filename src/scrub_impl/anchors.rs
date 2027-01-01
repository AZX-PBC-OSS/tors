//! Anchor classification, resolution, preservation, and frame geometry shared
//! by the scrub scanners.

use crate::char_class_impl::is_python_space;

use super::auth_frames::{
    HeaderBoundary, is_non_anchor_logfmt_field_at, legacy_auth_header_frame,
    legacy_header_scheme_frame, legacy_header_scheme_frame_end,
};
use super::auth_params::is_anchor_separator_at;
use super::auth_strict::{
    auth_bare_query_value_end, auth_value_frame_at, glued_adjacent_wrapper_opener,
    reclassify_glued_empty_wrapper_frame, strict_auth_value, strict_opaque_value,
    strict_preserved_prefix_end,
};
use super::auth_tail::{
    handoff_punctuation_tail, is_complete_following_quoted_key, is_strict_outer_quote_closer,
};
use super::auth_unknown::known_scheme_separator;
use super::cookie::cookie_value_end;
use super::framing::{is_strict_nonempty_eq_field_at, strict_field_name_and_after};
use super::lexical::{
    QuoteFrame, is_ascii_word_byte, is_cookie_name_byte, is_strict_value_boundary, quote_frame_at,
    quote_frame_before, skip_hspace, skip_hspace_back, skip_python_non_eol_space,
};
use super::names::{
    header_left_boundary_ok, is_api_key_header_name, is_auth_header_name, is_cookie_header_name,
    is_oauth_key_name,
};
use super::oauth::{OAuthChainMode, oauth_value_span, redacted_auth_value_final_end};
use super::rules::PreservedAnchors;
use super::scan_state::{
    AnchorProbeMode, AnchorScanMemo, AuthValueFrame, BareFrameKind, CookieValueFrame,
    HeaderValueSite, OAuthValueFrame, TailDecision, UnquotedOAuthSpanMemo, WrapperProvenance,
    bare_cookie_context_key, bare_frame_kind_at,
};
use super::strict_tail::is_strict_record_tail;

/// Longest header/key name across [`AUTH_HEADER_NAMES`], [`COOKIE_HEADER_NAMES`],
/// [`API_KEY_HEADER_NAMES`], and [`OAUTH_KEY_NAMES`] (`proxy-authorization` /
/// `proxy_authorization`, 19 bytes). Bounding anchor-name scans here keeps
/// [`is_anchor_at`] O(1) on arbitrary separator-dense words.
pub(super) const MAX_STRICT_ANCHOR_LEN: usize = 19;

/// Whether `pos` opens a `name=` token whose glued `=` is `token68` padding
/// followed by spaced log prose rather than a field separator: the `=` must sit
/// directly after the name, then SP or HTAB, then a non-horizontal-whitespace
/// byte that is neither a `,` nor an opening quote frame.
///
/// This is the shape a padded credential takes when it runs into the next log
/// field (`YWJjZGVm== value`), which must fail closed instead of being read as
/// a `#auth-param` or a following field. A genuine glued field (`status=200`),
/// a spaced field (`status = 200`), and a token68 padding run with nothing
/// after it are not padding.
pub(super) fn is_glued_eq_padding_before_hspace(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let Some((name, after)) = strict_field_name_and_after(bytes, pos) else {
        return false;
    };
    if after != pos + name.len() || bytes.get(after) != Some(&b'=') {
        return false;
    }
    if !matches!(bytes.get(after + 1), Some(b' ' | b'\t')) {
        return false;
    }
    let value_start = skip_hspace(bytes, after + 1);
    match bytes.get(value_start) {
        None | Some(b',' | b'"' | b'\'') => false,
        Some(b'\\') => !matches!(bytes.get(value_start + 1), Some(b'"' | b'\'')),
        Some(_) => !matches!(text[value_start..].chars().next(), Some(c) if is_python_space(c)),
    }
}

/// Whether `pos` opens a syntactically valid PEM private-key header
/// (`-----BEGIN PRIVATE KEY-----` or
/// `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`) owned by `secret_tokens` /
/// `pem_key_truncated`. Non-private-key or malformed `-----BEGIN ` prefixes
/// return `false` so outer auth/API-key lanes fail closed instead of
/// delegating to a lane that will decline the payload.
pub(super) fn is_pem_private_key_header_at(bytes: &[u8], pos: usize) -> bool {
    pem_private_key_header_end(bytes, pos).is_some()
}

/// One past a syntactically valid PEM private-key header at `pos`, or `None`.
/// The single bounds check shared by the anchor predicate and the anchor span
/// scanner.
pub(super) fn pem_private_key_header_end(bytes: &[u8], pos: usize) -> Option<usize> {
    const PEM_BEGIN_HEAD: &[u8] = b"-----BEGIN ";
    let tail = bytes.get(pos..)?;
    if !tail.starts_with(PEM_BEGIN_HEAD) {
        return None;
    }
    crate::pii_impl::pem_marker_end(bytes, pos + PEM_BEGIN_HEAD.len()).map(|(_, end)| end)
}

/// The quote that wraps a whole cookie header before its name, unless the
/// name already carries its own key quote.
pub(super) fn cookie_outer_wrapper_frame(bytes: &[u8], name_start: usize) -> Option<QuoteFrame> {
    let (frame, len) = quote_frame_before(bytes, name_start, 0)?;
    (name_start == len || !is_ascii_word_byte(bytes[name_start - len - 1])).then_some(frame)
}

/// Resolve the cookie value frame immediately after `colon`, shared by the
/// masking scanner, anchor classification, and partial-anchor delegation so
/// all three agree on wrapper, quote, and bare frames.
pub(super) fn cookie_value_frame_after_colon(
    bytes: &[u8],
    after_colon: usize,
    wrapper: Option<QuoteFrame>,
) -> (CookieValueFrame, usize) {
    match quote_frame_at(bytes, after_colon) {
        Some((QuoteFrame::Escaped(quote), _)) if matches!(wrapper, Some(QuoteFrame::Plain(w)) if w == quote) => {
            (CookieValueFrame::WrapperQuoted(quote), after_colon)
        }
        Some((QuoteFrame::Plain(quote), len)) => {
            (CookieValueFrame::Quoted(quote), after_colon + len)
        }
        Some((QuoteFrame::Escaped(quote), len)) => {
            (CookieValueFrame::EscapedQuoted(quote), after_colon + len)
        }
        None => {
            let frame = match wrapper {
                Some(QuoteFrame::Plain(quote)) => CookieValueFrame::WrapperQuoted(quote),
                Some(QuoteFrame::Escaped(quote)) => CookieValueFrame::EscapedQuoted(quote),
                None => CookieValueFrame::Bare,
            };
            (frame, after_colon)
        }
    }
}

/// The byte length of an escaped or double-escaped inner opener spelling
/// matching a plain wrapper quote immediately at `at` (`\"` is 2, `\\"` is
/// 3), or 0 when `at` opens an ordinary value.
pub(super) fn cookie_wrapper_inner_quote_len(bytes: &[u8], at: usize, wrapper_quote: u8) -> usize {
    if bytes.get(at) != Some(&b'\\') {
        return 0;
    }
    if bytes.get(at + 1) == Some(&wrapper_quote) {
        return 2;
    }
    if bytes.get(at + 1) == Some(&b'\\') && bytes.get(at + 2) == Some(&wrapper_quote) {
        return 3;
    }
    0
}

/// The index of the `=` closing a non-empty RFC 6265 `<cookie-name>=` prefix
/// at `value_start`, or `None` when the value does not open with a valid
/// cookie name-value pair. Shared by `mask_cookie_headers_edits` and
/// `is_cookie_header_anchor_at`.
pub(super) fn cookie_name_eq_at(bytes: &[u8], value_start: usize) -> Option<usize> {
    let mut eq = value_start;
    while eq < bytes.len() && is_cookie_name_byte(bytes[eq]) {
        eq += 1;
    }
    (eq > value_start && bytes.get(eq) == Some(&b'=')).then_some(eq)
}

/// Whether the `:` at `colon` introduces a `Cookie`/`Set-Cookie` value that
/// `cookie_headers` accepts (or has already redacted to `***` at a real
/// `cookie_value_end` terminator so round 2 stays a 1-round fixed point).
pub(super) fn is_cookie_header_value_start_valid(
    text: &str,
    name_start: usize,
    colon: usize,
) -> bool {
    let bytes = text.as_bytes();
    let after_colon = skip_hspace(bytes, colon + 1);
    let wrapper = cookie_outer_wrapper_frame(bytes, name_start);
    let (cookie_frame, value_start) = cookie_value_frame_after_colon(bytes, after_colon, wrapper);
    let (quote_frame, guard_start) = match cookie_frame {
        CookieValueFrame::Quoted(q) => (Some(QuoteFrame::Plain(q)), value_start),
        CookieValueFrame::EscapedQuoted(q) => (Some(QuoteFrame::Escaped(q)), value_start),
        CookieValueFrame::WrapperQuoted(q) => (
            None,
            value_start + cookie_wrapper_inner_quote_len(bytes, value_start, q),
        ),
        CookieValueFrame::Bare => (None, value_start),
    };
    if cookie_name_eq_at(bytes, guard_start).is_some() {
        return true;
    }
    if bytes[guard_start..].starts_with(b"***") {
        let end = guard_start + 3;
        return match quote_frame {
            Some(QuoteFrame::Plain(q)) => bytes.get(end) == Some(&q),
            Some(QuoteFrame::Escaped(q)) => {
                bytes.get(end) == Some(&b'\\') && bytes.get(end + 1) == Some(&q)
            }
            None => {
                matches!(bytes.get(end), None | Some(b'\r' | b'\n'))
                    || (bytes.get(end) == Some(&b'\\')
                        && matches!(bytes.get(end + 1), Some(b'n' | b'r' | b'"' | b'\'')))
                    || (matches!(bytes.get(end), Some(b'"' | b'\''))
                        && is_strict_value_boundary(text, end + 1))
            }
        };
    }
    false
}

/// Resolve the OAuth value frame and content start immediately after `delim`
/// (`:` or `=`). Shared by `mask_oauth_tokens_edits` and active-owner anchor
/// delegation so the strict anchor predicate and the OAuth lane cannot drift
/// on opening quotes.
pub(super) fn oauth_value_frame_after(bytes: &[u8], delim: usize) -> (OAuthValueFrame, usize) {
    let value = skip_hspace(bytes, delim + 1);
    if bytes.get(value) == Some(&b'\\')
        && bytes.get(value + 1) == Some(&b'\\')
        && bytes.get(value + 2) == Some(&b'\\')
        && let Some(&quote @ (b'"' | b'\'')) = bytes.get(value + 3)
    {
        return (OAuthValueFrame::EscapedWrapperQuoted(quote), value + 4);
    }
    if bytes.get(value) == Some(&b'\\')
        && bytes.get(value + 1) == Some(&b'\\')
        && let Some(&quote @ (b'"' | b'\'')) = bytes.get(value + 2)
    {
        return (OAuthValueFrame::DoubleEscapedQuoted(quote), value);
    }
    match quote_frame_at(bytes, value) {
        Some((QuoteFrame::Plain(quote), len)) => (OAuthValueFrame::Quoted(quote), value + len),
        Some((QuoteFrame::Escaped(quote), len)) => {
            (OAuthValueFrame::EscapedQuoted(quote), value + len)
        }
        None => (OAuthValueFrame::Unquoted, value),
    }
}

/// The reserved anchor family one candidate name belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AnchorFamily {
    Pem,
    Cookie,
    OAuth,
    ApiKey,
    AuthStrict,
}

/// A reserved anchor spelling recognized at a byte offset regardless of active
/// owners or tail completeness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AnchorCandidate {
    pub(super) family: AnchorFamily,
    pub(super) start: usize,
    /// Byte offset of `:` or `=`, or `None` for a PEM header.
    pub(super) delimiter: Option<usize>,
}

/// Recognize any reserved anchor at `pos` regardless of active owners or tail
/// completeness. Bounded by `MAX_STRICT_ANCHOR_LEN`.
pub(super) fn classify_anchor_at(text: &str, pos: usize) -> Option<AnchorCandidate> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() {
        return None;
    }
    if is_pem_private_key_header_at(bytes, pos) {
        return Some(AnchorCandidate {
            family: AnchorFamily::Pem,
            start: pos,
            delimiter: None,
        });
    }
    let mut j = pos;
    match bytes.get(j) {
        Some(b) if b.is_ascii_alphanumeric() => j += 1,
        _ => return None,
    }
    let cap = (pos + MAX_STRICT_ANCHOR_LEN + 1).min(bytes.len());
    while j < cap && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-')) {
        j += 1;
    }
    if j - pos > MAX_STRICT_ANCHOR_LEN {
        return None;
    }
    let name = &bytes[pos..j];
    let after = skip_hspace(bytes, j);
    let (family, delimiter) = match bytes.get(after) {
        Some(b':') => (
            if is_auth_header_name(name) {
                AnchorFamily::AuthStrict
            } else if is_api_key_header_name(name) {
                AnchorFamily::ApiKey
            } else if is_cookie_header_name(name)
                && is_cookie_header_value_start_valid(text, pos, after)
            {
                AnchorFamily::Cookie
            } else if is_oauth_key_name(name) {
                AnchorFamily::OAuth
            } else {
                return None;
            },
            after,
        ),
        Some(b'=') => (
            if is_auth_header_name(name) {
                AnchorFamily::AuthStrict
            } else if is_api_key_header_name(name) {
                AnchorFamily::ApiKey
            } else if is_oauth_key_name(name) {
                AnchorFamily::OAuth
            } else {
                return None;
            },
            after,
        ),
        _ => return None,
    };
    Some(AnchorCandidate {
        family,
        start: pos,
        delimiter: Some(delimiter),
    })
}

/// One stateless unquoted OAuth span recorded while a chain resolves.
#[derive(Clone, Copy)]
pub(super) struct HopSpan {
    pub(super) start: usize,
    pub(super) raw_end: usize,
}

pub(super) enum PartialStep {
    Verdict {
        delegable: bool,
        record: Option<HopSpan>,
    },
    Continue {
        hop: Option<HopSpan>,
        next_pos: usize,
    },
}

pub(super) enum HandoffStep {
    Advance(usize),
    Done(TailDecision),
}

/// One preserved anchor family bitmask bit.
pub(crate) const ANCHOR_FAMILY_COOKIE: u8 = 1 << 0;
pub(crate) const ANCHOR_FAMILY_OAUTH: u8 = 1 << 1;
pub(crate) const ANCHOR_FAMILY_API_KEY: u8 = 1 << 2;
pub(crate) const ANCHOR_FAMILY_AUTH_STRICT: u8 = 1 << 3;
pub(crate) const ANCHOR_FAMILY_AUTH_LEGACY: u8 = 1 << 4;
pub(crate) const ANCHOR_FAMILY_PEM: u8 = 1 << 5;

/// One owner-valid anchor frame: its protected byte range plus the bitmask of
/// anchor families that contributed to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnchorFrame {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) families: u8,
}

pub(super) fn anchor_family_mask_at(text: &str, pos: usize) -> u8 {
    if pem_private_key_header_end(text.as_bytes(), pos).is_some() {
        return ANCHOR_FAMILY_PEM;
    }
    match classify_anchor_at(text, pos) {
        Some(candidate) => match candidate.family {
            AnchorFamily::Pem => ANCHOR_FAMILY_PEM,
            AnchorFamily::Cookie => ANCHOR_FAMILY_COOKIE,
            AnchorFamily::OAuth => ANCHOR_FAMILY_OAUTH,
            AnchorFamily::ApiKey => ANCHOR_FAMILY_API_KEY,
            AnchorFamily::AuthStrict => ANCHOR_FAMILY_AUTH_STRICT,
        },
        None => ANCHOR_FAMILY_AUTH_LEGACY,
    }
}

/// The start of the anchor `pos` protects when `pos` is already known to open
/// an owner-valid anchor: an immediately preceding quote frame (plain one byte,
/// escaped two bytes) or the separator immediately before the anchor name when
/// one introduces it, mirroring [`is_anchor_separator_at`].
pub(super) fn anchor_protect_start_known_anchor(text: &str, pos: usize) -> usize {
    if let Some((_, len)) = quote_frame_before(text.as_bytes(), pos, 0) {
        return pos - len;
    }
    let Some((prev, c)) = text[..pos].char_indices().next_back() else {
        return 0;
    };
    let is_sep = !c.is_ascii()
        || (!is_ascii_word_byte(c as u8) && !matches!(c as u8, b'-' | b'"' | b'\'' | b'\\'));
    if is_sep { prev } else { pos }
}

pub(crate) enum PreparedFoldedAnchors {
    Empty,
    Shared(Vec<AnchorFrame>),
    Split {
        raw: Vec<AnchorFrame>,
        folded: Vec<AnchorFrame>,
    },
}

pub(super) fn push_anchor_frame(
    frames: &mut Vec<AnchorFrame>,
    start: usize,
    end: usize,
    families: u8,
) {
    frames.push(AnchorFrame {
        start,
        end,
        families,
    });
}

/// Whether `pos` opens a recognized anchor spelling for fail-closed shadowing:
/// any canonical reserved family plus the legacy hyphen/Unicode auth frames.
/// Strict and API-key lanes never delegate legacy frames, so they treat them
/// as reserved content instead of plain tokens.
pub(super) fn is_reserved_anchor_shape_at(text: &str, pos: usize) -> bool {
    classify_anchor_at(text, pos).is_some()
        || legacy_auth_header_anchor_value_start(text, pos, true).is_some()
}

/// End of one non-anchor logfmt field's unquoted value, leaving its delimiter
/// for the handoff tail walk. Quoted values and escapes are not consumed here:
/// the ordinary tail classifier must prove those boundaries instead of letting
/// one valid field prefix hide an arbitrary quoted suffix.
fn non_anchor_logfmt_unquoted_value_end(text: &str, pos: usize) -> Option<usize> {
    if !is_non_anchor_logfmt_field_at(text, pos) {
        return None;
    }
    let bytes = text.as_bytes();
    let (name, after_name) = strict_field_name_and_after(bytes, pos)?;
    let value_start = if after_name > pos + name.len() {
        skip_hspace(bytes, after_name + 1)
    } else {
        after_name + 1
    };
    let mut end = value_start;
    while let Some(c) = text[end..].chars().next() {
        if is_python_space(c)
            || matches!(
                c,
                ',' | ';' | '&' | ')' | ']' | '}' | '>' | '"' | '\'' | '\\'
            )
        {
            break;
        }
        end += c.len_utf8();
    }
    Some(end)
}

/// Classify an outer quote during handoff validation without recursively
/// delegating the next anchor. Anchor-led suffixes join the iterative chain;
/// anchor-free suffixes use the structural predicate with every owner disabled.
fn handoff_outer_quote_transition(
    text: &str,
    after_quote: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailDecision {
    if classify_anchor_at(text, after_quote).is_some() {
        return TailDecision::Continue(after_quote);
    }
    if let Some(c) = text[after_quote..].chars().next() {
        let next = after_quote + c.len_utf8();
        let separator = if c.is_ascii() {
            !is_ascii_word_byte(c as u8) && !matches!(c as u8, b'-' | b'"' | b'\'' | b'\\')
        } else {
            true
        };
        if separator && classify_anchor_at(text, next).is_some() && (c != '&' || !query_field) {
            return TailDecision::Continue(next);
        }
    }
    if matches!(text.as_bytes().get(after_quote), Some(b',' | b';')) {
        let next = skip_hspace(text.as_bytes(), after_quote + 1);
        if is_non_anchor_logfmt_field_at(text, next) {
            return TailDecision::Continue(next);
        }
        return handoff_punctuation_tail(text, after_quote, query_field, memo);
    }
    if text[after_quote..]
        .chars()
        .next()
        .is_some_and(is_python_space)
        || is_non_anchor_logfmt_field_at(text, after_quote)
        || matches!(
            text.as_bytes().get(after_quote),
            Some(b')' | b']' | b'}' | b'>' | b'&')
        )
    {
        return TailDecision::Continue(after_quote);
    }
    let mut scratch = AnchorScanMemo::default();
    if is_strict_outer_quote_closer(
        text,
        after_quote,
        query_field,
        &mut scratch,
        PreservedAnchors::default(),
    ) {
        TailDecision::Accept
    } else {
        TailDecision::Reject
    }
}

/// Classify one step of the tail after a partial owner's accepted value span.
fn handoff_tail_step(
    text: &str,
    after: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> HandoffStep {
    let bytes = text.as_bytes();
    if classify_anchor_at(text, after).is_some() {
        return HandoffStep::Done(TailDecision::Continue(after));
    }
    // Consume each clean unquoted logfmt field before judging its tail.
    // Accepting only the field's `name=value` prefix would leave a later
    // quoted or prose suffix unexamined; advancing iteratively preserves
    // clean multi-field tails and lets a following anchor join the chain
    // without recursive field-by-field delegation.
    if is_non_anchor_logfmt_field_at(text, after) {
        let Some(end) = non_anchor_logfmt_unquoted_value_end(text, after) else {
            return HandoffStep::Done(TailDecision::Reject);
        };
        return HandoffStep::Advance(end);
    }
    let Some(&b) = bytes.get(after) else {
        return HandoffStep::Done(TailDecision::Accept);
    };
    match b {
        b'\r' | b'\n' => HandoffStep::Done(TailDecision::Accept),
        b')' | b']' | b'}' | b'>' => {
            let mut k = after;
            while matches!(bytes.get(k), Some(b')' | b']' | b'}' | b'>')) {
                k += 1;
            }
            let nxt = skip_hspace(bytes, k);
            match bytes.get(nxt) {
                None | Some(b'\r' | b'\n') => HandoffStep::Done(TailDecision::Accept),
                Some(b'"' | b'\'') => {
                    match handoff_outer_quote_transition(text, nxt + 1, query_field, memo) {
                        TailDecision::Accept => HandoffStep::Done(TailDecision::Accept),
                        TailDecision::Reject => HandoffStep::Done(TailDecision::Reject),
                        TailDecision::Continue(next) => HandoffStep::Advance(next),
                    }
                }
                Some(b',') => {
                    let n2 = skip_hspace(bytes, nxt + 1);
                    if is_complete_following_quoted_key(
                        text,
                        n2,
                        BareFrameKind::from_query_field(query_field),
                        memo,
                    ) {
                        return HandoffStep::Done(TailDecision::Accept);
                    }
                    if is_non_anchor_logfmt_field_at(text, n2) {
                        return HandoffStep::Advance(n2);
                    }
                    if classify_anchor_at(text, n2).is_some() {
                        return HandoffStep::Done(TailDecision::Continue(n2));
                    }
                    if let Some(&b) = bytes.get(n2)
                        && b < 0x80
                        && !is_ascii_word_byte(b)
                        && !matches!(b, b'-' | b'"' | b'\'' | b'\\')
                        && classify_anchor_at(text, n2 + 1).is_some()
                    {
                        return HandoffStep::Done(TailDecision::Continue(n2 + 1));
                    }
                    HandoffStep::Done(TailDecision::Reject)
                }
                _ => {
                    if is_non_anchor_logfmt_field_at(text, nxt) {
                        return HandoffStep::Advance(nxt);
                    }
                    if classify_anchor_at(text, nxt).is_some() {
                        return HandoffStep::Done(TailDecision::Continue(nxt));
                    }
                    if is_strict_record_tail(text, nxt) {
                        return HandoffStep::Done(TailDecision::Accept);
                    }
                    HandoffStep::Done(TailDecision::Reject)
                }
            }
        }
        b'"' | b'\'' => match handoff_outer_quote_transition(text, after + 1, query_field, memo) {
            TailDecision::Accept => HandoffStep::Done(TailDecision::Accept),
            TailDecision::Reject => HandoffStep::Done(TailDecision::Reject),
            TailDecision::Continue(next) => HandoffStep::Advance(next),
        },
        b'\\' => match bytes.get(after + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => HandoffStep::Done(TailDecision::Accept),
            Some(b'"' | b'\'') => {
                match handoff_outer_quote_transition(text, after + 2, query_field, memo) {
                    TailDecision::Accept => HandoffStep::Done(TailDecision::Accept),
                    TailDecision::Reject => HandoffStep::Done(TailDecision::Reject),
                    TailDecision::Continue(next) => HandoffStep::Advance(next),
                }
            }
            Some(b't') => HandoffStep::Done(if classify_anchor_at(text, after + 2).is_some() {
                TailDecision::Continue(after + 2)
            } else {
                TailDecision::Reject
            }),
            _ => HandoffStep::Done(TailDecision::Reject),
        },
        b'&' => {
            if query_field || is_strict_record_tail(text, after + 1) {
                return HandoffStep::Done(TailDecision::Accept);
            }
            if is_non_anchor_logfmt_field_at(text, after + 1) {
                return HandoffStep::Advance(after + 1);
            }
            HandoffStep::Done(if classify_anchor_at(text, after + 1).is_some() {
                TailDecision::Continue(after + 1)
            } else {
                TailDecision::Reject
            })
        }
        b',' | b';' => {
            let next = skip_hspace(bytes, after + 1);
            if is_non_anchor_logfmt_field_at(text, next) {
                return HandoffStep::Advance(next);
            }
            match handoff_punctuation_tail(text, after, query_field, memo) {
                TailDecision::Accept => HandoffStep::Done(TailDecision::Accept),
                TailDecision::Reject => HandoffStep::Done(TailDecision::Reject),
                TailDecision::Continue(next) => HandoffStep::Advance(next),
            }
        }
        b' ' | b'\t' => {
            let next = skip_hspace(bytes, after);
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return HandoffStep::Done(TailDecision::Accept);
            }
            HandoffStep::Advance(next)
        }
        _ if text[after..].chars().next().is_some_and(is_python_space) => {
            let next = skip_python_non_eol_space(text, after);
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return HandoffStep::Done(TailDecision::Accept);
            }
            HandoffStep::Advance(next)
        }
        b if b < 0x80 && !is_ascii_word_byte(b) && b != b'-' => {
            HandoffStep::Done(if classify_anchor_at(text, after + 1).is_some() {
                TailDecision::Continue(after + 1)
            } else {
                TailDecision::Reject
            })
        }
        _ => HandoffStep::Done(TailDecision::Reject),
    }
}

/// Validate the tail after a partial owner's accepted value span. Every step
/// either accepts a safe record/logfmt/outer-closer boundary, rejects an
/// uncovered suffix, or continues an iterative chain at a following anchor.
/// Multi-step chains memoize every visited offset's final verdict so repeated
/// handoffs on the same line stay `O(N log N)` instead of rescanning the tail.
pub(super) fn handoff_tail_transition(
    text: &str,
    mut after: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailDecision {
    let context_key = bare_cookie_context_key(memo) | (u8::from(query_field) << 5);
    if !memo.handoff_tails.is_empty()
        && let Some(&decision) = memo.handoff_tails.get(&(after, context_key))
    {
        return decision;
    }
    let start = after;
    let mut visited: Vec<usize> = Vec::new();
    let mut tracking = false;
    let decision = loop {
        if tracking {
            visited.push(after);
        }
        match handoff_tail_step(text, after, query_field, memo) {
            HandoffStep::Advance(next) => {
                if !tracking {
                    tracking = true;
                    visited.push(start);
                }
                after = next;
            }
            HandoffStep::Done(decision) => break decision,
        }
    };
    if tracking {
        for pos in visited {
            memo.handoff_tails.insert((pos, context_key), decision);
        }
    }
    decision
}

fn evaluate_partial_anchor(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> PartialStep {
    let bytes = text.as_bytes();
    let Some(delim) = candidate.delimiter else {
        return PartialStep::Verdict {
            delegable: false,
            record: None,
        };
    };
    match candidate.family {
        AnchorFamily::Cookie => {
            if !anchors.cookie {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let after = skip_hspace(bytes, delim + 1);
            let wrapper = cookie_outer_wrapper_frame(bytes, candidate.start);
            let (frame, value_start) = cookie_value_frame_after_colon(bytes, after, wrapper);
            let guard_start = match frame {
                CookieValueFrame::WrapperQuoted(q) => {
                    value_start + cookie_wrapper_inner_quote_len(bytes, value_start, q)
                }
                _ => value_start,
            };
            let scan_start = cookie_name_eq_at(bytes, guard_start)
                .map(|eq| eq + 1)
                .or_else(|| {
                    bytes[guard_start..]
                        .starts_with(b"***")
                        .then_some(guard_start + 3)
                })
                .unwrap_or(guard_start);
            let val_end = cookie_value_end(text, scan_start, frame, memo);
            let final_end = match frame {
                // A bare frame can still end at a quote inside its cookie
                // pair. Prove the suffix instead of assuming total ownership.
                CookieValueFrame::Bare => Some(val_end),
                CookieValueFrame::EscapedQuoted(quote) => {
                    if val_end + 2 <= bytes.len()
                        && bytes[val_end] == b'\\'
                        && bytes[val_end + 1] == quote
                    {
                        Some(val_end + 2)
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        Some(val_end)
                    } else {
                        None
                    }
                }
                CookieValueFrame::Quoted(quote) | CookieValueFrame::WrapperQuoted(quote) => {
                    if bytes.get(val_end) == Some(&quote) {
                        Some(val_end + 1)
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        Some(val_end)
                    } else {
                        None
                    }
                }
            };
            let Some(final_end) = final_end else {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            };
            match handoff_tail_transition(text, final_end, query_field, memo) {
                TailDecision::Accept => PartialStep::Verdict {
                    delegable: true,
                    record: None,
                },
                TailDecision::Reject => PartialStep::Verdict {
                    delegable: false,
                    record: None,
                },
                TailDecision::Continue(next_pos) => PartialStep::Continue {
                    hop: None,
                    next_pos,
                },
            }
        }
        AnchorFamily::OAuth => {
            if !anchors.oauth {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let (frame, val_start) = oauth_value_frame_after(bytes, delim);
            let context_key = anchors.cache_key(query_field);
            if matches!(frame, OAuthValueFrame::Unquoted) {
                let entry = memo.unquoted_oauth_spans[usize::from(query_field)];
                if entry.context_key == context_key
                    && val_start >= entry.start
                    && val_start < entry.raw_end
                {
                    return PartialStep::Verdict {
                        delegable: entry.delegable,
                        record: None,
                    };
                }
            }
            let before_name = skip_hspace_back(bytes, candidate.start, 0);
            let frame_enclosed = match frame {
                OAuthValueFrame::DoubleEscapedQuoted(quote) => {
                    matches!(
                        quote_frame_before(bytes, val_start, 0),
                        Some((QuoteFrame::Plain(q), _)) if q == quote
                    ) || matches!(
                        quote_frame_before(bytes, before_name, 0),
                        Some((QuoteFrame::Plain(q), _)) if q == quote
                    )
                }
                OAuthValueFrame::EscapedQuoted(quote) => {
                    matches!(
                        quote_frame_before(bytes, before_name, 0),
                        Some((QuoteFrame::Escaped(q), _)) if q == quote
                    )
                }
                OAuthValueFrame::Unquoted
                | OAuthValueFrame::Quoted(_)
                | OAuthValueFrame::EscapedWrapperQuoted(_) => false,
            };
            let Some((_, val_end, escaped_candidate_closed)) = oauth_value_span(
                text,
                val_start,
                frame,
                query_field,
                frame_enclosed,
                OAuthChainMode::Handoff,
                memo,
            ) else {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            };
            let record = |_final_end: usize| {
                matches!(frame, OAuthValueFrame::Unquoted).then_some(HopSpan {
                    start: val_start,
                    raw_end: val_end,
                })
            };
            if escaped_candidate_closed {
                return PartialStep::Verdict {
                    delegable: false,
                    record: record(val_end),
                };
            }
            let final_end = match frame {
                OAuthValueFrame::Unquoted => val_end,
                OAuthValueFrame::Quoted(quote) => {
                    if bytes.get(val_end) == Some(&quote) {
                        val_end + 1
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        val_end
                    } else {
                        return PartialStep::Verdict {
                            delegable: false,
                            record: record(val_end),
                        };
                    }
                }
                OAuthValueFrame::EscapedQuoted(quote) => {
                    if val_end + 2 <= bytes.len()
                        && bytes[val_end] == b'\\'
                        && bytes[val_end + 1] == quote
                    {
                        val_end + 2
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        val_end
                    } else {
                        return PartialStep::Verdict {
                            delegable: false,
                            record: record(val_end),
                        };
                    }
                }
                OAuthValueFrame::DoubleEscapedQuoted(_)
                | OAuthValueFrame::EscapedWrapperQuoted(_) => val_end,
            };
            let hop = record(final_end);
            match handoff_tail_transition(text, final_end, query_field, memo) {
                TailDecision::Accept => PartialStep::Verdict {
                    delegable: true,
                    record: hop,
                },
                TailDecision::Reject => PartialStep::Verdict {
                    delegable: false,
                    record: hop,
                },
                TailDecision::Continue(next_pos) => PartialStep::Continue { hop, next_pos },
            }
        }
        AnchorFamily::AuthStrict | AnchorFamily::ApiKey => {
            let is_api_key = matches!(candidate.family, AnchorFamily::ApiKey);
            let owned = if is_api_key {
                anchors.api_key
            } else {
                anchors.auth_strict
            };
            if !owned {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let frame_at = auth_value_frame_at(text, candidate.start, delim, false, memo);
            let inner_bare_kind = bare_frame_kind_at(
                bytes,
                candidate.start,
                delim,
                frame_at.key_had_closing_quote,
            );
            let mut frame = frame_at.frame;
            let val_start = frame_at.value_start;
            let enclosing_wrapper = frame_at.enclosing_wrapper;
            let mut empty_wrapper_closer = frame_at.empty_wrapper_closer;
            let mut reclassified_wrapper = None;
            if empty_wrapper_closer {
                let mut probe_memo = memo.probe_local_state(AnchorProbeMode::Owner);
                (frame, _, empty_wrapper_closer, reclassified_wrapper) =
                    reclassify_glued_empty_wrapper_frame(
                        text,
                        val_start,
                        candidate.start,
                        frame,
                        AuthValueFrame::Bare {
                            kind: inner_bare_kind,
                            key_quoted: frame_at.key_had_closing_quote,
                        },
                        PreservedAnchors::default(),
                        &mut probe_memo,
                    );
            }
            let wrapper = WrapperProvenance::from_parts(reclassified_wrapper, enclosing_wrapper);
            if empty_wrapper_closer {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            // A nested anchor at the value start (or after a leading known
            // scheme in a bare value, or a PEM block) hands off iteratively:
            // the owner lane preserves a delegable anchor and fails closed on
            // a declined one.
            let scheme_cred_start = if is_api_key {
                val_start
            } else {
                known_scheme_separator(text, val_start)
                    .map_or(val_start, |separator| separator.credential_start)
            };
            let cred_probe = if !is_api_key && matches!(frame, AuthValueFrame::Bare { .. }) {
                scheme_cred_start
            } else {
                val_start
            };
            if classify_anchor_at(text, cred_probe).is_some() {
                return PartialStep::Continue {
                    hop: None,
                    next_pos: cred_probe,
                };
            }
            // An already-redacted `***` value emits no owner span (the owner
            // refuses to re-mask it), but the anchor still owns a fixed-point
            // value: accept it with the same tail validation. The proof runs
            // with anchor probing stopped so a following anchor is a boundary
            // on the iterative chain instead of recursively evaluating its
            // ownership.
            let redacted_end = if scheme_cred_start < bytes.len()
                && bytes[scheme_cred_start..].starts_with(b"***")
            {
                let previous_probe_stop = memo.anchor_probe_stop;
                memo.anchor_probe_stop = true;
                let end = redacted_auth_value_final_end(
                    text,
                    scheme_cred_start,
                    frame,
                    wrapper.wrap(),
                    anchors,
                    inner_bare_kind,
                    memo,
                );
                memo.anchor_probe_stop = previous_probe_stop;
                end
            } else {
                None
            };
            if let Some(final_end) = redacted_end {
                return match handoff_tail_transition(text, final_end, query_field, memo) {
                    TailDecision::Accept => PartialStep::Verdict {
                        delegable: true,
                        record: None,
                    },
                    TailDecision::Reject => PartialStep::Verdict {
                        delegable: false,
                        record: None,
                    },
                    TailDecision::Continue(next_pos) => PartialStep::Continue {
                        hop: None,
                        next_pos,
                    },
                };
            }
            // An empty value frame carries no credential to cover; its tail
            // still has to be a safe boundary or a following anchor, but an
            // absent credential must not make back-to-back empty headers fail
            // closed across the rest of the record.
            let empty_final_end = match frame {
                AuthValueFrame::Bare { .. }
                    if val_start >= bytes.len() || matches!(bytes[val_start], b'\r' | b'\n') =>
                {
                    Some(val_start)
                }
                AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote)
                    if bytes.get(val_start) == Some(&quote) =>
                {
                    Some(val_start + 1)
                }
                AuthValueFrame::EscapedQuoted(quote)
                    if bytes.get(val_start) == Some(&b'\\')
                        && bytes.get(val_start + 1) == Some(&quote) =>
                {
                    Some(val_start + 2)
                }
                AuthValueFrame::DoubleEscapedQuoted(quote)
                    if bytes.get(val_start) == Some(&b'\\')
                        && bytes.get(val_start + 1) == Some(&b'\\')
                        && bytes.get(val_start + 2) == Some(&quote) =>
                {
                    Some(val_start + 3)
                }
                _ => None,
            };
            if let Some(empty_end) = empty_final_end {
                return match handoff_tail_transition(text, empty_end, query_field, memo) {
                    TailDecision::Accept => PartialStep::Verdict {
                        delegable: true,
                        record: None,
                    },
                    TailDecision::Reject | TailDecision::Continue(_) => PartialStep::Verdict {
                        delegable: false,
                        record: None,
                    },
                };
            }
            // Run the owning lane's value scanner with every anchor disabled so
            // the proof stays non-recursive; the tail transition below defers
            // any following anchor back to the iterative chain. The nested
            // scan gets its own last-anchor cache so default-policy verdicts
            // never masquerade as real-policy ones.
            let (span, landing_quote_rejected) = {
                let mut owner_memo = memo.probe_local_state(AnchorProbeMode::Owner);
                let disabled = PreservedAnchors::default();
                let site = HeaderValueSite {
                    value_start: val_start,
                    raw_value_start: frame_at.raw_value_start,
                    frame_start: candidate.start,
                    frame,
                    key_had_closing_quote: frame_at.key_had_closing_quote,
                    bare_kind: inner_bare_kind,
                    wrapper,
                };
                let span = if is_api_key {
                    strict_opaque_value(text, site, None, disabled, &mut owner_memo)
                } else {
                    strict_auth_value(text, site, None, disabled, &mut owner_memo)
                };
                (span, owner_memo.landing_quote_rejected)
            };
            let Some((start, mut end)) = span else {
                if matches!(frame, AuthValueFrame::Bare { .. })
                    && matches!(
                        bytes.get(scheme_cred_start),
                        Some(b')' | b']' | b'}' | b'>')
                    )
                {
                    return match handoff_tail_transition(text, scheme_cred_start, query_field, memo)
                    {
                        TailDecision::Accept => PartialStep::Verdict {
                            delegable: true,
                            record: None,
                        },
                        TailDecision::Reject => PartialStep::Verdict {
                            delegable: false,
                            record: None,
                        },
                        TailDecision::Continue(next_pos) => PartialStep::Continue {
                            hop: None,
                            next_pos,
                        },
                    };
                }
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            };
            if matches!(frame, AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp()) {
                end = auth_bare_query_value_end(text, start, end, memo);
            }
            if end <= start {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            if landing_quote_rejected {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let final_end = match frame {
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
            };
            match handoff_tail_transition(text, final_end, query_field, memo) {
                TailDecision::Accept => PartialStep::Verdict {
                    delegable: true,
                    record: None,
                },
                TailDecision::Reject => PartialStep::Verdict {
                    delegable: false,
                    record: None,
                },
                TailDecision::Continue(next_pos) => PartialStep::Continue {
                    hop: None,
                    next_pos,
                },
            }
        }
        AnchorFamily::Pem => PartialStep::Verdict {
            delegable: false,
            record: None,
        },
    }
}

/// True only when `candidate` is owned by an active rule in `anchors` and its
/// owning lane covers the complete credential suffix through a safe suffix or
/// clean iterative multi-hop chain. Exact-position verdicts bound multi-hop
/// chain expansion, and the interval slot is restricted to the stateless
/// unquoted OAuth frame, so every byte is expanded at most once.
pub(super) fn is_delegable_anchor_at(
    text: &str,
    mut candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if !anchors.any() {
        return matches!(candidate.family, AnchorFamily::Pem);
    }
    let start_pos = candidate.start;
    let context_key = anchors.cache_key(query_field);
    if let Some((pos, key, delegable)) = memo.last_anchor
        && pos == start_pos
        && key == context_key
    {
        return delegable;
    }
    if let Some(&delegable) = memo.anchor_verdicts.get(&(start_pos, context_key)) {
        memo.last_anchor = Some((start_pos, context_key, delegable));
        return delegable;
    }
    let mut hop_index = 0usize;
    let mut hop0: Option<HopSpan> = None;
    let mut hop1: Option<HopSpan> = None;
    let mut extra_hops: Vec<HopSpan> = Vec::new();
    let mut chain_positions: Vec<usize> = Vec::new();
    let verdict;
    'chain: loop {
        if candidate.start != start_pos
            && let Some(&cached) = memo.anchor_verdicts.get(&(candidate.start, context_key))
        {
            verdict = cached;
            break 'chain;
        }
        match candidate.family {
            AnchorFamily::Pem => {
                verdict = true;
                break 'chain;
            }
            AnchorFamily::Cookie
            | AnchorFamily::OAuth
            | AnchorFamily::AuthStrict
            | AnchorFamily::ApiKey => {
                match evaluate_partial_anchor(text, candidate, anchors, query_field, memo) {
                    PartialStep::Verdict {
                        delegable, record, ..
                    } => {
                        if let Some(hop) = record {
                            if hop_index == 0 {
                                hop0 = Some(hop);
                            } else if hop_index == 1 {
                                hop1 = Some(hop);
                            } else {
                                extra_hops.push(hop);
                            }
                        }
                        verdict = delegable;
                        break 'chain;
                    }
                    PartialStep::Continue { hop, next_pos } => {
                        if let Some(hop) = hop {
                            if hop_index == 0 {
                                hop0 = Some(hop);
                            } else if hop_index == 1 {
                                hop1 = Some(hop);
                            } else {
                                extra_hops.push(hop);
                            }
                        }
                        let Some(next_candidate) = classify_anchor_at(text, next_pos) else {
                            verdict = false;
                            break 'chain;
                        };
                        if hop_index == 0 {
                            chain_positions.push(start_pos);
                        }
                        chain_positions.push(next_pos);
                        hop_index += 1;
                        candidate = next_candidate;
                    }
                }
            }
        }
    }
    if hop_index > 0 {
        for pos in chain_positions {
            memo.anchor_verdicts.insert((pos, context_key), verdict);
        }
    } else if let Some((prev_pos, prev_key, prev_verdict)) = memo.last_anchor
        && (prev_pos != start_pos || prev_key != context_key)
    {
        memo.anchor_verdicts
            .insert((prev_pos, prev_key), prev_verdict);
        memo.anchor_verdicts
            .insert((start_pos, context_key), verdict);
    }
    for hop in hop0.into_iter().chain(hop1).chain(extra_hops) {
        memo.unquoted_oauth_spans[usize::from(query_field)] = UnquotedOAuthSpanMemo {
            start: hop.start,
            raw_end: hop.raw_end,
            context_key,
            delegable: verdict,
        };
    }
    memo.last_anchor = Some((start_pos, context_key, verdict));
    verdict
}

/// Whether a canonical header anchor at `pos` owns a non-empty credential
/// span, ignoring prose after it. A known-scheme credential may stop before a
/// following header even when that header's own trailing log prose is not a
/// handoff-safe suffix, because the outer credential has already ended and
/// the following header lane owns its value.
pub(super) fn is_following_header_anchor_boundary_at(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if is_anchor_at(text, pos, anchors, query_field, memo) {
        return true;
    }
    let Some(candidate) = classify_anchor_at(text, pos) else {
        return false;
    };
    let is_api_key = match candidate.family {
        AnchorFamily::AuthStrict if anchors.auth_strict => false,
        AnchorFamily::ApiKey if anchors.api_key => true,
        _ => return false,
    };
    let Some(delim) = candidate.delimiter else {
        return false;
    };
    let frame_at = auth_value_frame_at(text, candidate.start, delim, false, memo);
    let inner_bare_kind = bare_frame_kind_at(
        text.as_bytes(),
        candidate.start,
        delim,
        frame_at.key_had_closing_quote,
    );
    let mut frame = frame_at.frame;
    let val_start = frame_at.value_start;
    let enclosing_wrapper = frame_at.enclosing_wrapper;
    let mut empty_wrapper_closer = frame_at.empty_wrapper_closer;
    let mut reclassified_wrapper = None;
    if empty_wrapper_closer {
        let mut probe_memo = memo.probe_local_state(AnchorProbeMode::Owner);
        (frame, _, empty_wrapper_closer, reclassified_wrapper) =
            reclassify_glued_empty_wrapper_frame(
                text,
                val_start,
                candidate.start,
                frame,
                AuthValueFrame::Bare {
                    kind: inner_bare_kind,
                    key_quoted: frame_at.key_had_closing_quote,
                },
                PreservedAnchors::default(),
                &mut probe_memo,
            );
    }
    let wrapper = WrapperProvenance::from_parts(reclassified_wrapper, enclosing_wrapper);
    if empty_wrapper_closer {
        return false;
    }
    let disabled = PreservedAnchors::default();
    let mut owner_memo = memo.probe_local_state(AnchorProbeMode::Boundary);
    let cred_start = if is_api_key || !matches!(frame, AuthValueFrame::Bare { .. }) {
        val_start
    } else {
        known_scheme_separator(text, val_start)
            .map_or(val_start, |separator| separator.credential_start)
    };
    if text.as_bytes()[cred_start..].starts_with(b"***") {
        let after = cred_start + 3;
        let closed = match frame {
            AuthValueFrame::Bare { kind, .. } => strict_preserved_prefix_end(
                text,
                cred_start,
                disabled,
                kind.stops_at_query_amp(),
                &mut owner_memo,
            )
            .is_some(),
            AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
                text.as_bytes().get(after) == Some(&quote)
            }
            AuthValueFrame::EscapedQuoted(quote) => {
                text.as_bytes().get(after) == Some(&b'\\')
                    && text.as_bytes().get(after + 1) == Some(&quote)
            }
            AuthValueFrame::DoubleEscapedQuoted(quote) => {
                text.as_bytes().get(after) == Some(&b'\\')
                    && text.as_bytes().get(after + 1) == Some(&b'\\')
                    && text.as_bytes().get(after + 2) == Some(&quote)
            }
        };
        if closed {
            return true;
        }
    }
    let site = HeaderValueSite {
        value_start: val_start,
        raw_value_start: frame_at.raw_value_start,
        frame_start: candidate.start,
        frame,
        key_had_closing_quote: frame_at.key_had_closing_quote,
        bare_kind: inner_bare_kind,
        wrapper,
    };
    let span = if is_api_key {
        strict_opaque_value(text, site, None, disabled, &mut owner_memo)
    } else {
        strict_auth_value(text, site, None, disabled, &mut owner_memo)
    };
    let Some((start, mut end)) = span else {
        return false;
    };
    if matches!(frame, AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp()) {
        end = auth_bare_query_value_end(text, start, end, &mut owner_memo);
    }
    end > start
}

/// Whether `pos` opens an owner-valid header/key anchor or PEM private-key
/// block header enabled by `anchors`, so a bare value stops before the
/// preceding separator instead of overwriting the anchor and re-exposing its
/// credential while still failing closed on payloads the owning lane would
/// decline. PEM private-key headers are always preserved.
pub(super) fn is_anchor_at(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    is_anchor_at_with_boundary(text, pos, anchors, query_field, memo, true)
}

fn is_anchor_at_with_boundary(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
    check_legacy_boundary: bool,
) -> bool {
    if memo.anchor_probe_stop {
        return classify_anchor_at(text, pos).is_some();
    }
    if let Some(candidate) = classify_anchor_at(text, pos)
        && is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
    {
        return true;
    }
    anchors.auth_legacy
        && legacy_auth_header_anchor_value_start(text, pos, check_legacy_boundary).is_some()
}

/// Whether `pos` opens either an active delegable anchor or a plain non-anchor
/// nonempty logfmt field. A reserved anchor rejected by its owner shadows the
/// generic logfmt boundary so the outer lane masks it fail-closed.
pub(super) fn is_strict_field_or_delegable_anchor_at(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if memo.anchor_probe_stop && classify_anchor_at(text, pos).is_some() {
        return true;
    }
    if let Some(candidate) = classify_anchor_at(text, pos) {
        if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
            return true;
        }
        if anchors.auth_legacy && legacy_auth_header_anchor_value_start(text, pos, true).is_some() {
            return true;
        }
        return false;
    }
    if anchors.auth_legacy && legacy_auth_header_anchor_value_start(text, pos, true).is_some() {
        return true;
    }
    is_strict_nonempty_eq_field_at(text, pos)
}

/// The value-frame start (scheme offset) of a hyphen-prefixed legacy
/// `*Authorization:` anchor whose `-` sits at `hyphen_pos`, or `None`.
pub(crate) fn legacy_hyphen_suffix_frame_end(text: &str, hyphen_pos: usize) -> Option<usize> {
    legacy_header_scheme_frame_end(
        text,
        hyphen_pos + 1,
        &["authorization"],
        b":",
        Some(HeaderBoundary::WordByte),
    )
}

/// The value-frame start (scheme offset) of an owner-valid legacy `auth_headers`
/// anchor at `pos`, or `None`: `Authorization:` behind its historical word-byte
/// boundary, `proxy_authorization:` behind the shared header-name boundary, any
/// shared auth name behind `=`, or a hyphen-prefixed `*Authorization:` suffix
/// such as `X-Authorization:` (each with CPython-IGNORECASE name matching,
/// one of [`AUTH_SCHEMES`] or an eligible unknown scheme, horizontal
/// whitespace, and a non-empty, proved, or redacted value).
///
/// Pass `check_boundary: false` only when the caller has already validated the
/// anchor's left boundary (for example, on the original text before a
/// fold-deleted separator).
pub(super) fn legacy_auth_header_anchor_value_start(
    text: &str,
    pos: usize,
    check_boundary: bool,
) -> Option<usize> {
    if let Some(header) = legacy_auth_header_frame(text, pos, check_boundary)
        && let Some(frame) = legacy_header_scheme_frame(text, header)
    {
        return Some(frame.value_frame_start);
    }
    let bytes = text.as_bytes();
    let end = (pos + MAX_STRICT_ANCHOR_LEN + 1).min(bytes.len());
    let mut j = pos;
    while j < end {
        let b = bytes[j];
        if b == b'-'
            && j > pos
            && let Some(val_start) = legacy_hyphen_suffix_frame_end(text, j)
        {
            return Some(val_start);
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
            return None;
        }
        j += 1;
    }
    None
}

/// The byte index where the value frame after an anchor at `pos` begins, or
/// `None` when `pos` does not spell a canonical header frame (a PEM header's
/// own marker end is its value boundary). Mirrors [`is_anchor_at`]'s canonical
/// name and delimiter grammar, so the two cannot disagree about where an
/// anchor ends.
fn anchor_frame_value_start(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if let Some(end) = pem_private_key_header_end(bytes, pos) {
        return Some(end);
    }
    let mut j = pos;
    bytes.get(j).filter(|b| b.is_ascii_alphanumeric())?;
    j += 1;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-'))
    {
        j += 1;
    }
    if j - pos > MAX_STRICT_ANCHOR_LEN {
        return None;
    }
    let after = skip_hspace(bytes, j);
    if !matches!(bytes.get(after), Some(b':' | b'=')) {
        return None;
    }
    let name = &bytes[pos..j];
    if is_oauth_key_name(name) {
        Some(oauth_value_frame_after(bytes, after).1)
    } else {
        let frame_at = auth_value_frame_at(text, pos, after, false, memo);
        if frame_at.empty_wrapper_closer {
            let bare_kind = bare_frame_kind_at(bytes, pos, after, false);
            if let Some((_, resolved_start, _)) =
                glued_adjacent_wrapper_opener(text, frame_at, pos, bare_kind, anchors, memo)
            {
                return Some(resolved_start);
            }
        }
        Some(frame_at.value_start)
    }
}

/// The value-frame start of a preserved anchor frame at `pos`, or `None` when
/// `pos` is not an owner-valid anchor frame under `anchors` and `include_pem`.
/// Its left boundary is the caller's responsibility:
/// [`preserved_anchor_spans_split`] requires a folded boundary, while
/// folded-scan preparation pairs it with the original source boundary before a
/// fold-deleted separator.
pub(crate) fn preserved_anchor_frame_end_with_memo(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    include_pem: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    if !include_pem && pem_private_key_header_end(text.as_bytes(), pos).is_some() {
        return None;
    }
    if is_anchor_at_with_boundary(text, pos, anchors, false, memo, false) {
        anchor_frame_value_start(text, pos, anchors, memo).or_else(|| {
            anchors
                .auth_legacy
                .then(|| legacy_auth_header_anchor_value_start(text, pos, false))
                .flatten()
        })
    } else {
        None
    }
}

/// Whether a folded anchor frame projected onto the raw input may still
/// protect its span from a raw-lane candidate: every canonical reserved anchor
/// in the frame must be delegable in the raw text. Fold-only frames whose name
/// is not recognizable in the raw text stay protected.
pub(crate) fn preserved_anchor_raw_frame_valid(
    text: &str,
    frame: AnchorFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let mut i = frame.start;
    while i < frame.end {
        let run_start = i == frame.start || !is_name_byte(bytes[i.saturating_sub(1)]);
        if run_start && header_left_boundary_ok(bytes, i) {
            if anchors.auth_legacy && legacy_auth_header_anchor_value_start(text, i, true).is_some()
            {
                // Legacy auth frames are always preserved for non-strict lanes.
            } else if let Some(candidate) = classify_anchor_at(text, i) {
                let query_field = candidate
                    .delimiter
                    .is_some_and(|at| bytes.get(at) == Some(&b'='));
                if !is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                    return false;
                }
            }
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    true
}

/// Every active canonical named anchor frame in `text`, including frames an
/// owner lane would decline to delegate because their tail is incomplete. Used by the
/// redactor to recognize when an earlier surviving log-builtin candidate masks
/// a nested anchor before its own lane could scan it.
pub(crate) fn active_anchor_frames(text: &str, anchors: PreservedAnchors) -> Vec<AnchorFrame> {
    if !anchors.any() {
        return Vec::new();
    }
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let bytes = text.as_bytes();
    let mut frames = Vec::new();
    let mut scan_memo = AnchorScanMemo::default();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_name_byte(bytes[i]) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let run_start = i == 0 || !is_name_byte(bytes[i - 1]);
        if run_start
            && header_left_boundary_ok(bytes, i)
            && let Some(candidate) = classify_anchor_at(text, i)
        {
            let accepted = match candidate.family {
                AnchorFamily::Cookie => anchors.cookie,
                AnchorFamily::OAuth => anchors.oauth,
                AnchorFamily::ApiKey => anchors.api_key,
                AnchorFamily::AuthStrict => {
                    anchors.auth_strict || anchors.auth_extended || anchors.auth_legacy
                }
                AnchorFamily::Pem => false,
            };
            if accepted
                && let Some(end) = anchor_frame_value_start(text, i, anchors, &mut scan_memo)
            {
                frames.push(AnchorFrame {
                    start: anchor_protect_start_known_anchor(text, i),
                    end,
                    families: anchor_family_mask_at(text, i),
                });
                i = end.max(i + 1);
                continue;
            }
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    frames
}

/// Collect owner-valid anchor frames for the raw and folded lanes in ONE linear
/// pass over `text`, sharing one buffer unless `raw_include_pem !=
/// folded_include_pem` and a valid PEM private-key header is actually
/// encountered.
pub(crate) fn preserved_anchor_spans_split(
    text: &str,
    anchors: PreservedAnchors,
    raw_include_pem: bool,
    folded_include_pem: bool,
) -> PreparedFoldedAnchors {
    debug_assert!(!folded_include_pem || raw_include_pem);
    let include_any_pem = raw_include_pem || folded_include_pem;
    if !include_any_pem && !anchors.any() {
        return PreparedFoldedAnchors::Empty;
    }
    let split_pem = raw_include_pem != folded_include_pem;
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let bytes = text.as_bytes();
    let mut shared: Vec<AnchorFrame> = Vec::new();
    let mut folded_only: Option<Vec<AnchorFrame>> = None;
    let mut memo = AnchorScanMemo::default();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_name_byte(bytes[i]) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let run_start = i == 0 || !is_name_byte(bytes[i - 1]);
        if run_start
            && header_left_boundary_ok(bytes, i)
            && let Some(end) =
                preserved_anchor_frame_end_with_memo(text, i, anchors, include_any_pem, &mut memo)
        {
            let start = anchor_protect_start_known_anchor(text, i);
            let families = anchor_family_mask_at(text, i);
            let is_pem = families == ANCHOR_FAMILY_PEM;
            if is_pem && split_pem {
                if folded_only.is_none() {
                    folded_only = Some(shared.clone());
                }
                push_anchor_frame(&mut shared, start, end, families);
            } else {
                push_anchor_frame(&mut shared, start, end, families);
                if let Some(folded) = &mut folded_only {
                    push_anchor_frame(folded, start, end, families);
                }
            }
            i = end.max(i + 1);
            continue;
        }
        let check_long_legacy = anchors.auth_legacy
            && run_start
            && bytes[i].is_ascii_alphanumeric()
            && header_left_boundary_ok(bytes, i);
        let mut j = i;
        let mut matched_long_legacy = false;
        while j < bytes.len() && is_name_byte(bytes[j]) {
            if check_long_legacy
                && bytes[j] == b'-'
                && j > i
                && let Some(end) = legacy_hyphen_suffix_frame_end(text, j)
            {
                let start = anchor_protect_start_known_anchor(text, i);
                push_anchor_frame(&mut shared, start, end, ANCHOR_FAMILY_AUTH_LEGACY);
                if let Some(folded) = &mut folded_only {
                    push_anchor_frame(folded, start, end, ANCHOR_FAMILY_AUTH_LEGACY);
                }
                i = end.max(i + 1);
                matched_long_legacy = true;
                break;
            }
            j += 1;
        }
        if !matched_long_legacy {
            i = j;
        }
    }
    if shared.is_empty() && folded_only.as_ref().is_none_or(Vec::is_empty) {
        PreparedFoldedAnchors::Empty
    } else if let Some(folded) = folded_only {
        PreparedFoldedAnchors::Split {
            raw: shared,
            folded,
        }
    } else {
        PreparedFoldedAnchors::Shared(shared)
    }
}

/// Clamp a bare candidate value `(start, end)` so it never overwrites a valid
/// PEM private-key header or any anchor enabled in `anchors`.
///
/// Returns `None` when `start` opens such an anchor, when an already-redacted
/// `***` prefix sits immediately before one (preventing `***Cookie:` from
/// clamping at the third `*` into `**` and growing once to `****Cookie:`), or
/// when an anchor-introducing separator sits at `start`.
pub(super) fn anchor_prefix_end(
    text: &str,
    start: usize,
    end: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    if is_anchor_at(text, start, anchors, query_field, memo) {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes[start..end].starts_with(b"***")
        && is_anchor_at(text, start + 3, anchors, query_field, memo)
    {
        return None;
    }
    let mut i = start;
    let mut legacy_name_start = None;
    let mut legacy_name_separator = None;
    while i < end {
        let c = text[i..end].chars().next().map_or(1, char::len_utf8);
        if anchors.auth_legacy {
            // The legacy grammar accepts an arbitrarily long hyphen-prefixed
            // `*Authorization:` name. Recognize its bounded suffix while this
            // forward walk already crosses the prefix instead of scanning
            // ahead at every byte (which would make long values quadratic).
            if bytes[i] == b'-'
                && let Some(name_start) = legacy_name_start
                && name_start < i
                && legacy_header_scheme_frame_end(
                    text,
                    i + 1,
                    &["authorization"],
                    b":",
                    Some(HeaderBoundary::WordByte),
                )
                .is_some()
            {
                if name_start == start + 3 && bytes[start..end].starts_with(b"***") {
                    return None;
                }
                let anchor_start = legacy_name_separator.unwrap_or(name_start);
                return (anchor_start > start).then_some(anchor_start);
            }
            if bytes[i].is_ascii_alphanumeric() {
                if legacy_name_start.is_none() {
                    legacy_name_start = Some(i);
                }
            } else if !matches!(bytes[i], b'_' | b'.' | b'-') {
                legacy_name_start = None;
                legacy_name_separator = Some(i);
            }
        }
        if is_anchor_separator_at(text, i, anchors, query_field, memo) {
            return (i > start).then_some(i);
        }
        i += c;
    }
    Some(end)
}

/// Whether the horizontal-whitespace run at `i` opens a following boundary
/// that a bare strict value must stop before:
///
/// * an owner-valid header/key anchor or PEM private-key block header
///   (`is_anchor_at`), or
/// * a nonempty `name = value` field (`is_strict_nonempty_eq_field_at`).
pub(super) fn is_strict_field_start(
    text: &str,
    i: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    let name_start = skip_hspace(text.as_bytes(), i);
    is_strict_field_or_delegable_anchor_at(text, name_start, anchors, query_field, memo)
}

//! Bare and strict `Bearer` token shape, guards, and masks.

use crate::char_class_impl::is_python_space;
use crate::pii_impl::starts_with_re_ci;

use super::anchors::is_pem_private_key_header_at;
use super::auth_frames::{HeaderBoundary, value_spans};
use super::lexical::{
    QuoteFrame, except_correlation_tokens, is_ascii_word_byte, is_b64token_byte, quote_frame_at,
    quote_frame_before, skip_hspace, skip_quote_frame,
};
use super::names::{
    API_KEY_HEADER_NAMES, AUTH_HEADER_NAMES, COOKIE_HEADER_NAMES, OAUTH_KEY_NAMES, PARAM_NAMES,
};

/// Whether the byte at `pos` opens a literal escaped whitespace spelling:
/// `\n`, `\r`, or `\t`, the way a flattened repr or JSON dump carries a line
/// break or a tab. Only `\n`, `\r`, and `\t` count (never a general `\`), so
/// arbitrary backslash escapes and non-`n`/`r`/`t` path segments do not become
/// delimiters.
fn is_escaped_whitespace_at(bytes: &[u8], pos: usize) -> bool {
    bytes.get(pos) == Some(&b'\\') && matches!(bytes.get(pos + 1), Some(b'n' | b'r' | b't'))
}

/// The clean right boundary a `bare_bearer` token run must end at: end of
/// text, Python whitespace, a structural closer, one of the punctuation
/// delimiters that terminate a credential in prose (`!`, `?`, `#`, `&`, `|`),
/// or a literal escaped whitespace spelling. A plain quote is already in the
/// closer set; a singly escaped `\"`/`\'` is not, so the scanner consults
/// [`quote_frame_at`] first and the closing-quote guards judge that case. A
/// direct `:` is judged separately by [`is_bare_bearer_colon_terminator`],
/// because it also opens key and header frames that must keep their name.
///
/// `end` is a char boundary by construction: the caller's byte walk only ever
/// steps over ASCII `b64token` bytes, so it stops on an ASCII byte, on the
/// lead byte of a multi-byte char, or at end of text.
fn is_bare_bearer_right_boundary(text: &str, end: usize) -> bool {
    if is_escaped_whitespace_at(text.as_bytes(), end) {
        return true;
    }
    match text[end..].chars().next() {
        None => true,
        Some(c) => {
            is_python_space(c)
                || matches!(
                    c,
                    ',' | ';' | '\'' | '"' | ')' | ']' | '}' | '>' | '!' | '?' | '#' | '&' | '|'
                )
        }
    }
}

/// Whether a direct `:` at `end` closes the phrase: end of text, Python
/// whitespace, or a literal escaped whitespace spelling follows it. A colon
/// surrounded by token material (`Bearer host:8080`, `Bearer
/// https://example.com`, `Bearer user:pass`, `Bearer key:"val"`) belongs to
/// the value and stays rejected.
fn is_bare_bearer_colon_terminator(text: &str, end: usize) -> bool {
    let after = end + 1;
    let terminates = match text[after..].chars().next() {
        None => true,
        Some(c) => is_python_space(c),
    };
    terminates || is_escaped_whitespace_at(text.as_bytes(), after)
}

/// The shortest token the `bare_bearer` STRONG shape accepts: below it the
/// rule would mask ordinary words.
const BARE_BEARER_MIN_STRONG_BYTES: usize = 6;

/// The shortest token the `bare_bearer` HYPHENATED shape accepts. Longer
/// than the strong floor because `a-b`-shaped prose ("co-signer",
/// "non-transferable") is common, so the hyphen only earns its keep on
/// longer hyphenated identifiers.
const BARE_BEARER_MIN_HYPHENATED_BYTES: usize = 8;

/// Whether the token carries both cases past its first byte: a capitalised
/// opening letter is ordinary prose ("Bearer Non-transferable"), while a
/// case switch inside the token is the base64/identifier tell.
fn has_internal_mixed_case(token: &[u8]) -> bool {
    let tail = &token[1..];
    tail.iter().any(u8::is_ascii_lowercase) && tail.iter().any(u8::is_ascii_uppercase)
}

/// Whether a `bare_bearer` token candidate is credential-shaped: it must
/// carry an ASCII letter and clear one of the two shape guards. See the
/// module docs for the exact grammar and the prose tradeoffs each guard
/// makes.
fn is_bare_bearer_token(token: &[u8], upper_b_scheme: bool) -> bool {
    if !token.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    let strong = token.len() >= BARE_BEARER_MIN_STRONG_BYTES
        && (token.iter().any(u8::is_ascii_digit)
            || token
                .iter()
                .any(|b| matches!(b, b'_' | b'.' | b'+' | b'/' | b'=' | b'~'))
            || has_internal_mixed_case(token));
    let hyphenated = upper_b_scheme
        && token.len() >= BARE_BEARER_MIN_HYPHENATED_BYTES
        && token
            .windows(3)
            .any(|w| w[1] == b'-' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphanumeric());
    strong || hyphenated
}

/// Whether `key` equals or ends with one of `names` (ASCII case-insensitively)
/// at a `boundary`-clean left edge. One suffix test serves both bare-Bearer
/// anchor guards: their tables differ, but a name that is the tail of a longer
/// one is only an anchor when the boundary rule of the lane that owns the name
/// admits it.
fn ends_with_reserved_name(key: &[u8], names: &[&str], boundary: HeaderBoundary) -> bool {
    names.iter().any(|name| {
        let n = name.len();
        key.len() >= n
            && key[key.len() - n..].eq_ignore_ascii_case(name.as_bytes())
            && boundary.admits(key, key.len() - n)
    })
}

/// Whether `key` equals or ends with one of the module's canonical
/// `=`-anchored credential key names (ASCII case-insensitively) at the left
/// boundary the lane that scrubs the value keeps: the OAuth and query
/// parameter names under the word-byte rule, and the auth and API-key header
/// names under the shared header-name rule (so `Bearer x-api-key=!secret` and
/// `Bearer api_key= secret` keep their anchor for `api_key_headers`).
/// Overwriting such an anchor with `***` would stop those passes from
/// scrubbing the value behind it. `EXTENDED_PARAM_NAMES` is omitted because
/// query-only `[?&]` and byte-0 anchors cannot occur after `Bearer ` and short
/// names like `key` would spare padded tokens.
fn is_bare_bearer_reserved_eq_key(key: &[u8]) -> bool {
    ends_with_reserved_name(key, &OAUTH_KEY_NAMES, HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &PARAM_NAMES, HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &AUTH_HEADER_NAMES, HeaderBoundary::HeaderName)
        || ends_with_reserved_name(key, &API_KEY_HEADER_NAMES, HeaderBoundary::HeaderName)
}

/// Whether `key` is the name of a `key:` frame the bare-Bearer token must not
/// overwrite. Only the colon-anchored header and OAuth tables are here, each
/// behind the left boundary the lane that scans it keeps: `authorization` and
/// the OAuth key names under the word-byte rule (so `x-proxy-authorization:` is
/// spared while `x-proxy_authorization:` is not), and the auth, cookie, and
/// API-key header names under the shared header-name rule. The query-parameter
/// table is deliberately absent: its two- and three-letter names would spare a
/// real base64 token ending in `/pw` or `-key`.
fn is_bare_bearer_reserved_colon_key(key: &[u8]) -> bool {
    ends_with_reserved_name(key, &["authorization"], HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &OAUTH_KEY_NAMES, HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &AUTH_HEADER_NAMES, HeaderBoundary::HeaderName)
        || ends_with_reserved_name(key, &COOKIE_HEADER_NAMES, HeaderBoundary::HeaderName)
        || ends_with_reserved_name(key, &API_KEY_HEADER_NAMES, HeaderBoundary::HeaderName)
}

/// Whether the text just past a closing quote ends the value cleanly: end of
/// text, Python whitespace, or a non-quote structural closer. Inside a frame
/// that matches the quote the scheme opened, a punctuation delimiter, a
/// literal escaped whitespace spelling, and the enclosing outer quote
/// (`'"Bearer token"'`, `"\"Bearer token\""`) are clean ends too. The frame
/// gate is what keeps an unframed challenge parameter (`WWW-Authenticate:
/// Bearer realm="#1"`) intact.
fn is_bare_bearer_post_quote_boundary(
    text: &str,
    after_quote: usize,
    close_quote: QuoteFrame,
    frame_matches: bool,
) -> bool {
    let Some(c) = text[after_quote..].chars().next() else {
        return true;
    };
    if is_python_space(c) || matches!(c, ',' | ';' | ')' | ']' | '}' | '>') {
        return true;
    }
    if !frame_matches {
        return false;
    }
    if matches!(c, '!' | '?' | '#' | '&' | '|')
        || is_escaped_whitespace_at(text.as_bytes(), after_quote)
    {
        return true;
    }
    match close_quote {
        QuoteFrame::Escaped(_) => matches!(c, '"' | '\''),
        QuoteFrame::Plain(b'"') => c == '\'',
        QuoteFrame::Plain(_) => c == '"',
    }
}

/// The shape a `bare_bearer` family token must clear. Both shapes reuse every
/// boundary, guard, and frame rule; only the value's own shape predicate (and
/// the strict shape's nested-scheme guard) differ.
#[derive(Clone, Copy)]
enum BareBearerShape {
    /// `bare_bearer`: the strong or hyphenated guard, which keeps prose and
    /// single words out.
    Token,
    /// `bare_bearer_strict`: any uniform class of at least
    /// [`BARE_BEARER_MIN_STRONG_BYTES`] carrying one alphanumeric byte, which
    /// catches uniform credentials (`1234567890`, `SECRETTOKENVALUE`) while
    /// sparing a punctuation-only run (`Bearer ------`).
    Strict,
}

impl BareBearerShape {
    /// Whether `token` is credential-shaped for this lane. A strict token also
    /// needs the run to be the credential, not a second scheme: `Bearer Bearer
    /// <token>` masks the inner token, never the outer one.
    fn admits(self, token: &[u8], bytes: &[u8], end: usize, upper_b_scheme: bool) -> bool {
        match self {
            Self::Token => is_bare_bearer_token(token, upper_b_scheme),
            Self::Strict => {
                token.len() >= BARE_BEARER_MIN_STRONG_BYTES
                    && token.iter().any(u8::is_ascii_alphanumeric)
                    && !is_nested_bare_bearer_scheme(token, bytes, end)
            }
        }
    }
}

/// Whether a run that ended at `end` is a second `Bearer` scheme introducing
/// its own credential (`Bearer Bearer <token|***>`), which the strict lane must
/// let the inner scan mask rather than masking the scheme word.
fn is_nested_bare_bearer_scheme(token: &[u8], bytes: &[u8], end: usize) -> bool {
    if !token.eq_ignore_ascii_case(b"Bearer") {
        return false;
    }
    let after = skip_hspace(bytes, end);
    after > end
        && (bytes.get(after).is_some_and(|b| is_b64token_byte(*b))
            || bytes[after..].starts_with(b"***"))
}

/// The `bare_bearer` value span at `pos`, or `None`: a token-shaped bare
/// `Bearer <token>` run (the exact matching contract is in the module docs).
fn bare_bearer_value(text: &str, pos: usize) -> Option<(usize, usize)> {
    bare_bearer_shaped_value(text, pos, BareBearerShape::Token)
}

fn bare_bearer_strict_value(text: &str, pos: usize) -> Option<(usize, usize)> {
    bare_bearer_shaped_value(text, pos, BareBearerShape::Strict)
}

fn bare_bearer_shaped_value(
    text: &str,
    pos: usize,
    shape: BareBearerShape,
) -> Option<(usize, usize)> {
    const SCHEME: &[u8] = b"Bearer";
    let bytes = text.as_bytes();
    if pos > 0 && is_ascii_word_byte(bytes[pos - 1]) {
        return None;
    }
    let scheme_end = starts_with_re_ci(text, pos, SCHEME)?;
    if !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
        return None;
    }
    let start = skip_hspace(bytes, scheme_end);
    if is_pem_private_key_header_at(bytes, start) {
        return None;
    }
    let mut end = start;
    let mut mid_token_pem_end: Option<usize> = None;
    while bytes.get(end).is_some_and(|b| is_b64token_byte(*b)) {
        if mid_token_pem_end.is_none()
            && bytes[end] == b'-'
            && end > start
            && !is_ascii_word_byte(bytes[end - 1])
            && bytes[end - 1] != b'-'
            && is_pem_private_key_header_at(bytes, end)
        {
            mid_token_pem_end = Some(end - 1);
        }
        end += 1;
    }
    if end == start {
        return None;
    }
    let pad_start = end;
    while bytes.get(end) == Some(&b'=') {
        end += 1;
    }
    let pad_len = end - pad_start;
    // Padding ends the unpadded b64token walk before a PEM separator. Recognize
    // that separator here as well, then validate the clamped credential below.
    if mid_token_pem_end.is_none()
        && matches!(bytes.get(end), Some(b'.' | b'~' | b'+' | b'/'))
        && is_pem_private_key_header_at(bytes, end + 1)
    {
        mid_token_pem_end = Some(end);
    }
    // The right boundary: a quote starting here is a candidate frame, checked
    // by the guards below; a direct `:` is a phrase terminator only when it
    // really closes the phrase and the run is not itself a `key:` anchor;
    // anything else must be a clean end (EOF, Python whitespace, a structural
    // closer, a punctuation delimiter, or a literal escaped whitespace
    // spelling).
    let quote_at_end = quote_frame_at(bytes, end);
    let colon_ends_phrase = bytes.get(end) == Some(&b':')
        && is_bare_bearer_colon_terminator(text, end)
        && (pad_len > 0 || !is_bare_bearer_reserved_colon_key(&bytes[start..pad_start]));
    if mid_token_pem_end.is_none()
        && quote_at_end.is_none()
        && !colon_ends_phrase
        && !is_bare_bearer_right_boundary(text, end)
    {
        return None;
    }
    // Guard 1: a spaced or quoted `=`/`:` after the run is a key/header frame
    // (`Bearer key = value`, `{"Bearer access_token": "secret"}`), so the run
    // is an assignment anchor and must keep it. A direct delimiter at `end` is
    // the boundary rule's call, never this guard's.
    let after_hspace = skip_hspace(bytes, end);
    let after_opt_quote = skip_hspace(bytes, skip_quote_frame(bytes, after_hspace));
    if after_opt_quote > end && matches!(bytes.get(after_opt_quote), Some(b'=' | b':')) {
        return None;
    }
    // Guard 2: a reserved `=`-anchored credential key stays an anchor, so the
    // plaintext `LOG_RULES_DEFAULT` scrubs is still scrubbed once this lane is
    // added. Every `=` after the first is value content to the default
    // grammars, so a longer padding run must preserve the anchor too.
    // `&` is excluded because the value grammars stop at the query separator,
    // so no value follows it.
    if pad_len > 0
        && is_bare_bearer_reserved_eq_key(&bytes[start..pad_start])
        && text[after_hspace..]
            .chars()
            .next()
            .is_some_and(|c| !is_python_space(c) && c != '&')
    {
        return None;
    }
    match quote_at_end {
        // Guard 3: a closing quote must end at a clean boundary; a matching
        // opening frame also accepts its enclosing outer quote.
        Some((close_quote, quote_len)) => {
            if pad_len > 0 || matches!(close_quote, QuoteFrame::Escaped(_)) {
                let after_quote = end + quote_len;
                let frame_matches =
                    quote_frame_before(bytes, pos, 0).map(|(frame, _)| frame) == Some(close_quote);
                if !is_bare_bearer_post_quote_boundary(
                    text,
                    after_quote,
                    close_quote,
                    frame_matches,
                ) {
                    return None;
                }
                // An unframed value whose leading space is content
                // (`WWW-Authenticate: Bearer realm=" admin"`) is a KV pair:
                // a real quoted token has no reason to open with a space.
                if pad_len > 0
                    && !frame_matches
                    && matches!(bytes.get(after_quote), Some(b' ' | b'\t'))
                {
                    let rhs = skip_hspace(bytes, after_quote);
                    if bytes.get(rhs).is_some_and(|b| {
                        !matches!(b, b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'}' | b'>')
                    }) {
                        return None;
                    }
                }
            }
        }
        // Guard 4: a spaced quote after the `=` is a spaced assignment
        // (`Bearer realm= "admin"`), not a quoted token.
        None => {
            if pad_len == 1
                && matches!(bytes.get(end), Some(b' ' | b'\t'))
                && quote_frame_at(bytes, after_hspace).is_some()
            {
                return None;
            }
        }
    }
    let token_end = mid_token_pem_end.unwrap_or(end);
    shape
        .admits(
            &bytes[start..token_end],
            bytes,
            token_end,
            bytes[pos] == b'B',
        )
        .then_some((start, token_end))
}

pub(super) fn mask_bare_bearer_edits(text: &str) -> Vec<(usize, usize)> {
    except_correlation_tokens(text, value_spans(text, |pos| bare_bearer_value(text, pos)))
}

pub(super) fn mask_bare_bearer_strict_edits(text: &str) -> Vec<(usize, usize)> {
    except_correlation_tokens(
        text,
        value_spans(text, |pos| bare_bearer_strict_value(text, pos)),
    )
}

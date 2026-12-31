//! Low-level lexical helpers shared by the scrub scanners: byte classes,
//! authority and host checks, whitespace skips, quote frames, and value
//! predicates.

use crate::char_class_impl::{is_python_space, is_python_word, is_scheme_byte};
use crate::secret_impl;

// The composed-token seam.
//
// `scrub_secrets` emits a correlation token (`<head>~<digest>`) for every
// credential it redacts: the value that says which vendor row fired while the
// secret itself is gone. A token is therefore already the redacted form, and a
// value-masking lane that overwrites it destroys the correlation id the caller
// composed the two calls to keep. Every value-masking lane applies one of the
// two rules of this seam: drop a span that is exactly one token
// (`except_correlation_tokens`), or resume past a token a lane's narrower value
// class would otherwise cut through.

/// Drop the spans that are exactly one composed correlation token, leaving the
/// value verbatim. A span holding a token AND other material is never dropped:
/// the composite-container rule, `https://user:<token>@host` under
/// `uri_userinfo_full` and multi-pair cookie values included. In place, so a
/// span-heavy text pays no second allocation.
pub(super) fn except_correlation_tokens(
    text: &str,
    mut spans: Vec<(usize, usize)>,
) -> Vec<(usize, usize)> {
    spans.retain(|&(start, end)| !secret_impl::is_secret_correlation_token(&text[start..end]));
    spans
}

/// Whether `rest` is the canonical trailing punctuation a masked (`***`) or
/// preserved (correlation token) value may keep: one `,`/`;`, or one or more
/// `)`/`]`/`}` closers optionally followed by one `,`/`;`.
///
/// The conninfo value class runs to whitespace or `&`, so it would swallow that
/// punctuation from a repr or a comma-delimited record
/// (`dict(password=***)`, `access_token=***, next=1`) and re-emit a different
/// value on the next round. Anything else after the mask (`>`, a quote, a glued
/// payload such as `***,next=1`) is value content, so the whole run masks and
/// the pass fails closed.
pub(super) fn is_canonical_value_suffix(rest: &[u8]) -> bool {
    match rest {
        // The plain `***` fixed point itself.
        [] => true,
        [b',' | b';'] => true,
        _ => {
            let closers = rest
                .iter()
                .take_while(|&&b| matches!(b, b')' | b']' | b'}'))
                .count();
            closers > 0
                && (rest.len() == closers
                    || (rest.len() == closers + 1 && matches!(rest[closers], b',' | b';')))
        }
    }
}

/// The index of the scheme run's first letter for a `://` anchor at `anchor`,
/// when that letter sits behind a Python `\b` word boundary: the backward
/// scheme run, the letter candidates inside it, and the boundary rule are
/// documented on [`mask_uri_userinfo_edits`]. Shared by both userinfo
/// scanners, so the password and full-userinfo modes cannot disagree about
/// which `://` is a scheme.
pub(super) fn scheme_start(text: &str, bytes: &[u8], anchor: usize) -> Option<usize> {
    let mut run_start = anchor;
    while run_start > 0 && is_scheme_byte(bytes[run_start - 1]) {
        run_start -= 1;
    }
    (run_start..anchor).find(|&cand| {
        bytes[cand].is_ascii_alphabetic()
            && if cand == run_start {
                run_start == 0
                    || !text[..run_start]
                        .chars()
                        .next_back()
                        .is_some_and(is_python_word)
            } else {
                matches!(bytes[cand - 1], b'+' | b'-' | b'.')
            }
    })
}

/// The unconditional authority terminator set: the RFC 3986 §3.2 authority
/// terminators (`/`, `?`, `#`, and Python whitespace) plus the
/// RFC 3986-illegal unencoded userinfo framing characters (`"`, `<`, `>`,
/// `{`, `}`, `[`, `]`). An escaped `DETAIL:` marker is another conditional
/// boundary the authority scans carry.
///
/// Because they are RFC 3986-illegal inside userinfo, the fail-safe direction
/// is to leave such a password alone: `postgres://user:p[a]ss@host` ends the
/// authority at the `[` before any `@` and stays unmasked. Percent-encode the
/// character (`p%5Ba%5Dss`) as for a pre-colon delimiter. The alternative, not
/// stopping at a framing character, is what let `https://[::1]:8080` read as
/// a masked password.
pub(super) fn is_authority_hard_terminator(c: char) -> bool {
    is_python_space(c) || matches!(c, '/' | '?' | '#' | '"' | '<' | '>' | '{' | '}' | '[' | ']')
}

/// The log/record delimiter set: the RFC 3986 `sub-delims` that separate the
/// fields of a query string, a semicolon-delimited log line, a comma-delimited
/// record, or a Python `repr`. They end an authority only before its first
/// `:`, so a password keeps every sub-delimiter
/// (`postgres://user:p&ss;w=d@host`) while a bare URL followed by a field
/// (`url=https://example.test&email=ada@example.test`) does not swallow the
/// next field's `@`.
///
/// Disclosed lexical boundary: an unencoded `&`/`;`/`,`/`'`/`(`/`)` in a
/// username or a bare authority token is read as a log delimiter. A real
/// credential carrying one before the `:` must percent-encode it (`%26`,
/// `%3B`, and so on).
///
/// After the first `:` only a narrower set ends the authority: a canonical
/// port followed immediately by `&`, `;`, or `,` and a `key=` field
/// ([`post_port_log_boundary`]). The full set above is deliberately not reused
/// there, so a password keeps `'`, `(`, and `)` and a single-quoted repr of a
/// ported URL still fails closed.
pub(super) fn is_authority_log_delimiter(c: char) -> bool {
    matches!(c, '&' | ';' | ',' | '\'' | '(' | ')')
}

/// A byte of the host class `[A-Za-z0-9._-]`. The shared spelling, so the
/// ported-origin boundary below and the `url` rule's registered-name walk
/// classify a host byte the same way.
pub(crate) fn is_host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Whether `slice` reads as the host part of an authority: non-empty, every
/// byte a host byte, and at least one ASCII alphanumeric.
///
/// The alphanumeric requirement rejects punctuation-only runs (`.`, `-`, `._`)
/// that no host can be, while the class admits single-label names
/// (`localhost`, `pg_primary`), dotted names (`example.test`), IPv4 literals,
/// punycode, and a trailing-dot FQDN.
pub(crate) fn is_valid_host_prefix(slice: &[u8]) -> bool {
    !slice.is_empty()
        && slice.iter().all(|&b| is_host_byte(b))
        && slice.iter().any(u8::is_ascii_alphanumeric)
}

/// The `[A-Za-z0-9_]` left-anchor class the protocol rules spell: a
/// candidate may not start in the middle of an identifier.
pub(super) fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// `[ \t]*` forward: the horizontal whitespace these grammars allow
/// (never a newline, so no arm crosses a line).
pub(super) fn skip_hspace(bytes: &[u8], mut i: usize) -> usize {
    while matches!(bytes.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    i
}

/// If `pos` begins a maximal backslash run whose odd parity ends in a literal
/// whitespace escape letter (`t`/`n`/`r`), return the end of that escape atom.
/// Even runs such as `\\t` are literal content, not whitespace.
pub(super) fn literal_whitespace_escape_end(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'\\') || (pos > 0 && bytes[pos - 1] == b'\\') {
        return None;
    }
    let mut run_end = pos;
    while bytes.get(run_end) == Some(&b'\\') {
        run_end += 1;
    }
    let run_len = run_end - pos;
    (run_len % 2 == 1 && matches!(bytes.get(run_end), Some(b't' | b'n' | b'r')))
        .then_some(run_end + 1)
}

/// Skip consecutive Python whitespace other than `\r`/`\n` starting at `i`.
pub(super) fn skip_python_non_eol_space(text: &str, mut i: usize) -> usize {
    while let Some(c) = text[i..].chars().next() {
        if c == '\r' || c == '\n' || !is_python_space(c) {
            break;
        }
        i += c.len_utf8();
    }
    i
}

/// Skip leading Python non-EOL whitespace plus odd-run literal whitespace
/// escapes at a URI-query value start. Even backslash runs are value content.
pub(super) fn skip_uri_query_leading_space(text: &str, mut i: usize) -> usize {
    loop {
        let next = skip_python_non_eol_space(text, i);
        if next > i {
            i = next;
        }
        let bytes = text.as_bytes();
        if let Some(end) = literal_whitespace_escape_end(bytes, i) {
            i = end;
            continue;
        }
        return i;
    }
}

/// Horizontal whitespace plus, when `allow_escaped_ws` is set, the two-byte
/// repr whitespace escapes (`\n`, `\r`, `\t`) that flattened pretty JSON uses
/// between tokens inside a repr-wrapped record.
pub(super) fn skip_json_ws(bytes: &[u8], mut i: usize, allow_escaped_ws: bool) -> usize {
    loop {
        match bytes.get(i) {
            Some(b' ' | b'\t') => i += 1,
            Some(b'\\')
                if allow_escaped_ws && matches!(bytes.get(i + 1), Some(b'n' | b'r' | b't')) =>
            {
                i += 2;
            }
            _ => return i,
        }
    }
}

/// JSON whitespace inside a serialized string. Outer serializer levels can
/// spell one decoded newline with different backslash-run lengths; a run at
/// or below the structural quote's own arity is an outer escape. Mixed
/// JSON/repr wrappers can double whitespace beyond that quote arity, so their
/// power-of-two runs are outer escapes too.
pub(super) fn skip_serialized_json_ws(bytes: &[u8], mut i: usize, arity: usize) -> usize {
    loop {
        match bytes.get(i) {
            Some(b' ' | b'\t') => i += 1,
            Some(b'\\') => {
                let run_start = i;
                while bytes.get(i) == Some(&b'\\') {
                    i += 1;
                }
                let slashes = i - run_start;
                let outer_escape = slashes <= arity || (arity > 0 && slashes.is_power_of_two());
                if outer_escape && matches!(bytes.get(i), Some(b'n' | b'r' | b't')) {
                    i += 1;
                } else {
                    return run_start;
                }
            }
            _ => return i,
        }
    }
}

/// The quote class at a key or value boundary: a plain `"`/`'` or a singly
/// escaped `\"`/`\'` (the JSON/repr spellings).
///
/// In `bare_bearer`, matching opening and closing frames widens post-quote
/// boundary acceptance to enclosing outer quotes (`'"Bearer token"'`,
/// `"\"Bearer token\""`) and distinguishes framed padded tokens from unframed
/// KV pairs (`"Bearer dG9rZW4=" next` vs `Bearer dG9rZW4=" next`); a matching
/// opening frame is not a precondition for closing at ordinary clean
/// boundaries (such as `{"msg": "failed Bearer dG9rZW4="}`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum QuoteFrame {
    Plain(u8),
    Escaped(u8),
}

/// Whether `pos` is preceded (down to `floor`) by an odd run of `\` bytes.
pub(super) fn has_odd_preceding_backslashes_since(bytes: &[u8], pos: usize, floor: usize) -> bool {
    let mut count = 0usize;
    let mut i = pos;
    while i > floor && bytes[i - 1] == b'\\' {
        count += 1;
        i -= 1;
    }
    count % 2 == 1
}

/// The quote frame starting at `index` with the bytes it spans: a plain
/// `"`/`'` (length 1) or a singly escaped `\"`/`\'` (length 2). A
/// double-escaped `\\"` returns `None`.
pub(super) fn quote_frame_at(bytes: &[u8], index: usize) -> Option<(QuoteFrame, usize)> {
    match bytes.get(index) {
        Some(&quote) if matches!(quote, b'"' | b'\'') => Some((QuoteFrame::Plain(quote), 1)),
        Some(b'\\') if matches!(bytes.get(index + 1), Some(b'"' | b'\'')) => {
            Some((QuoteFrame::Escaped(bytes[index + 1]), 2))
        }
        _ => None,
    }
}

/// The quote frame ending at `at` (bounded below by `floor`) with the bytes it
/// spans: `Plain` (length 1) when an even number of backslashes precede the
/// quote (including `\\"`), or `Escaped` (length 2) when an odd number of
/// backslashes precede it (such as `\"` or `\\\"`).
pub(super) fn quote_frame_before(
    bytes: &[u8],
    at: usize,
    floor: usize,
) -> Option<(QuoteFrame, usize)> {
    if at <= floor {
        return None;
    }
    let quote = bytes[at - 1];
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    if has_odd_preceding_backslashes_since(bytes, at - 1, floor) {
        Some((QuoteFrame::Escaped(quote), 2))
    } else {
        Some((QuoteFrame::Plain(quote), 1))
    }
}

/// An optional quote frame `(?:\\?["'])?` after a key or separator: the
/// index past it. The JSON/repr spellings put the key or value in quotes,
/// and an escaped repr puts a literal backslash in front of them.
pub(super) fn skip_quote_frame(bytes: &[u8], i: usize) -> usize {
    quote_frame_at(bytes, i).map_or(i, |(_, len)| i + len)
}

/// The quote frame backwards, bounded by `floor` (the scan cursor): the
/// index of the key's last byte.
pub(super) fn skip_quote_frame_back(bytes: &[u8], at: usize, floor: usize) -> usize {
    quote_frame_before(bytes, at, floor).map_or(at, |(_, len)| at - len)
}

/// The quote that wraps a whole header before its name, unless the name
/// already has its own closing quote (the JSON/repr key frame).
pub(super) fn wrapper_quote_frame(
    bytes: &[u8],
    name_start: usize,
    key_had_closing_quote: bool,
) -> Option<QuoteFrame> {
    if key_had_closing_quote {
        return None;
    }
    let (frame, len) = quote_frame_before(bytes, name_start, 0)?;
    (name_start == len || !is_ascii_word_byte(bytes[name_start - len - 1])).then_some(frame)
}

/// The quote that wraps a whole header after a Python raw-string prefix
/// (`r'...'`, `R"..."`). The prefix letter is a word byte, so this wrapper is
/// not a key quote frame; it still bounds the header value scan.
pub(super) fn raw_string_wrapper_quote_frame(
    bytes: &[u8],
    name_start: usize,
    key_had_closing_quote: bool,
) -> Option<QuoteFrame> {
    if key_had_closing_quote || name_start < 2 {
        return None;
    }
    let quote = bytes[name_start - 1];
    let prefix = name_start - 2;
    (matches!(quote, b'"' | b'\'')
        && matches!(bytes[prefix], b'r' | b'R')
        && (prefix == 0 || !is_ascii_word_byte(bytes[prefix - 1])))
    .then_some(QuoteFrame::Plain(quote))
}

/// The `Authorization` value class: everything up to whitespace or the
/// structural punctuation that ends a header value.
pub(super) fn is_auth_value_byte(c: char) -> bool {
    !(is_python_space(c) || matches!(c, ',' | ';' | '"' | '\'' | '\\'))
}

/// The OAuth token value class: as [`is_auth_value_byte`], plus `&` (the
/// query-string separator that would otherwise be swallowed as token
/// material). Backslashes are escapes, not delimiters — see
/// [`oauth_value_span`].
pub(super) fn is_oauth_value_byte(c: char) -> bool {
    is_auth_value_byte(c) && c != '&'
}

/// The span of a non-empty value run at `i`, or `None` when the class does
/// not accept the first char (an empty value is not a mask).
pub(super) fn value_end(text: &str, i: usize, accepts: fn(char) -> bool) -> Option<(usize, usize)> {
    let start = i;
    let mut end = i;
    while let Some(c) = text[end..].chars().next() {
        if !accepts(c) {
            break;
        }
        end += c.len_utf8();
    }
    (end > start).then_some((start, end))
}

/// Whether `at` closes a preserved value (`***` or a correlation token): end
/// of text, Python whitespace, `&`, or a structural closer.
pub(super) fn is_strict_value_boundary(text: &str, at: usize) -> bool {
    match text[at..].chars().next() {
        None => true,
        Some(c) => is_python_space(c) || matches!(c, '&' | ',' | ';' | ')' | ']' | '}' | '>'),
    }
}

/// An RFC 6750 §2.1 `b64token` byte other than its trailing `=` padding:
/// `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`.
pub(super) fn is_b64token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

/// RFC 6265 leading `<cookie-name>` token alphabet (`[A-Za-z0-9_.\-$~+]`).
/// Stops immediately on the first non-token byte so prose misses never scan
/// to end of line and `Cookie: ***` stays a strict 1-round fixed point.
pub(super) fn is_cookie_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'$' | b'~' | b'+')
}

/// Whether `i` sits just past a literal whitespace escape atom that began at
/// or after `start`, so the atom's trailing letter is not a word byte.
pub(super) fn preceded_by_literal_whitespace_atom(bytes: &[u8], i: usize, start: usize) -> bool {
    if i == 0 || i <= start || !matches!(bytes[i - 1], b't' | b'n' | b'r') {
        return false;
    }
    let letter = i - 1;
    if letter == 0 || bytes[letter - 1] != b'\\' {
        return false;
    }
    let mut run_start = letter - 1;
    while run_start > start && bytes[run_start - 1] == b'\\' {
        run_start -= 1;
    }
    (letter - run_start) % 2 == 1
}

/// Whether byte `i` starts a word after `start`, treating a preceding literal
/// whitespace escape as whitespace rather than a word byte.
pub(super) fn is_auth_word_boundary_at(bytes: &[u8], i: usize, start: usize) -> bool {
    i == start
        || preceded_by_literal_whitespace_atom(bytes, i, start)
        || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'.' | b'-'))
}

/// Whether `pos` is preceded by an odd run of `\` bytes.
///
/// Called only on delimiter-anchored header candidates whose non-`\` header-name
/// bytes strictly separate distinct `pos` values, so the backward `\` runs
/// are pairwise disjoint and total backward steps stay <= `bytes.len()`.
pub(super) fn has_odd_preceding_backslashes(bytes: &[u8], pos: usize) -> bool {
    has_odd_preceding_backslashes_since(bytes, pos, 0)
}

/// `[ \t]*` backwards: the index of the last non-horizontal-whitespace
/// byte at or before `at`, bounded by `floor`.
pub(super) fn skip_hspace_back(bytes: &[u8], at: usize, floor: usize) -> usize {
    let mut i = at;
    while i > floor && matches!(bytes[i - 1], b' ' | b'\t') {
        i -= 1;
    }
    i
}

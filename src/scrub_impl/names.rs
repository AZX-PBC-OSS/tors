//! Published and internal credential name tables, header-name predicates, and
//! scheme suffix matching for the scrub scanners.

use crate::pii_impl::ends_with_re_ci;

use super::lexical::{has_odd_preceding_backslashes, is_ascii_word_byte, is_auth_word_boundary_at};

/// Start of an [`AUTH_HEADER_SCHEMES`] word ending at `region_end` inside
/// `text[region_start..region_end]`, using the same CPython-IGNORECASE folds
/// as the legacy scheme parser. The scheme must start at `region_start` or
/// behind a non-word, non-hyphen separator, so a longer word cannot be
/// mistaken for a scheme suffix.
pub(super) fn auth_header_scheme_suffix_start(
    text: &str,
    region_start: usize,
    region_end: usize,
) -> Option<usize> {
    let bytes = text.as_bytes();
    AUTH_HEADER_SCHEMES.iter().find_map(|scheme| {
        let scheme_start = ends_with_re_ci(text, region_end, scheme.as_bytes())?;
        if scheme_start < region_start {
            return None;
        }
        (scheme_start == region_start
            || is_auth_word_boundary_at(bytes, scheme_start, region_start))
        .then_some(scheme_start)
    })
}

/// The three schemes an `Authorization` header may carry, and the heads a
/// standalone credential may open with. Behind the header name the scheme
/// alone is enough; standalone, ordinary prose ("token revocation",
/// "bearer of bad news") is the common case, so the value must also clear
/// [`BARE_AUTH_MIN_VALUE_BYTES`] and carry an ASCII digit.
pub(super) const AUTH_SCHEMES: [&[u8]; 3] = [b"Bearer", b"Token", b"Basic"];

/// The shortest value a bare `<scheme> <value>` run may mask: a real
/// credential is long and carries a digit, while the words that follow a
/// scheme word in prose are neither.
pub(super) const BARE_AUTH_MIN_VALUE_BYTES: usize = 16;

/// The header spellings the auth-header family frames, longest first. Shared
/// by [`auth_header_value`] and every delimiter-driven auth lane, so those
/// lanes cannot disagree about which names are credentials.
/// `proxy_authorization` is the flattened dump's underscore spelling of
/// `Proxy-Authorization`; its last 13 bytes are `authorization`, so the
/// longest-first order is what keeps the full name the one that matches.
/// Never `WWW-Authenticate`, `Proxy-Authenticate`, or `Authentication-Info`:
/// those carry a challenge or metadata, not a caller's credential.
pub(super) const AUTH_HEADER_NAMES: [&str; 3] = [
    "proxy-authorization",
    "proxy_authorization",
    "authorization",
];

/// The known HTTP authentication scheme table the `auth_headers_extended`
/// and `auth_headers_strict` lanes recognize, in canonical display casing,
/// matched ASCII case-insensitively and stored in longest-first scanner order.
/// Its nineteen entries combine the fourteen IANA HTTP Authentication Scheme
/// registry entries (RFC 9110 §16.4.1) and five non-IANA de facto schemes seen
/// in telemetry (`AWS4-HMAC-SHA256`, `ApiKey`, `Token`, `NTLM`, `Hawk`).
/// The default `auth_headers` lane recognizes known `Bearer`, `Token`, and
/// `Basic` plus the eligible unknown-scheme arm. A known-table scheme keeps
/// its prefix in every non-strict lane, while an unknown opaque-shaped
/// candidate outside the table fails closed across the whole value. There is
/// deliberately no per-scheme parser table: the value grammar is structural
/// for every entry (RFC 9110 §11.4).
///
/// Published, not private: it is the single source of the scheme table every
/// surface spells (the Python `AUTH_HEADER_SCHEMES` tuple and the TypeScript
/// `AUTH_HEADER_SCHEMES` constant are checked against this one at runtime),
/// and `&[&str]` rather than a fixed-size array so extending the table is not
/// a breaking Rust change.
pub const AUTH_HEADER_SCHEMES: &[&str] = &[
    "AWS4-HMAC-SHA256",
    "SCRAM-SHA-256",
    "PrivateToken",
    "SCRAM-SHA-1",
    "Concealed",
    "Negotiate",
    "Bearer",
    "Digest",
    "ApiKey",
    "Mutual",
    "OAuth",
    "Basic",
    "Token",
    "vapid",
    "DPoP",
    "GNAP",
    "HOBA",
    "NTLM",
    "Hawk",
];

/// The six header names `api_key_headers` frames, longest first (matched ASCII
/// case-insensitively) so `x-goog-api-key` is not claimed by `api-key`. The
/// `-` and `_` spellings are the HTTP header and flattened-dump spellings of
/// the same credential; the `header_left_boundary_ok` rule is
/// what keeps `my_api_key: val` from being a frame.
pub(super) const API_KEY_HEADER_NAMES: [&str; 6] = [
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
];

pub(super) fn is_auth_header_name(name: &[u8]) -> bool {
    AUTH_HEADER_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

pub(super) fn is_api_key_header_name(name: &[u8]) -> bool {
    API_KEY_HEADER_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

pub(super) fn is_cookie_header_name(name: &[u8]) -> bool {
    COOKIE_HEADER_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

pub(super) fn is_oauth_key_name(name: &[u8]) -> bool {
    OAUTH_KEY_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

/// The HTTP cookie header names, longest first (matched ASCII
/// case-insensitively).
pub(super) const COOKIE_HEADER_NAMES: [&str; 2] = ["set-cookie", "cookie"];

/// Left boundary for a header name in the cookie, `auth_headers`
/// (`HeaderBoundary::HeaderName`), extended/strict auth, and API-key lanes:
/// rejects ASCII word bytes and `-` (blocking `my-cookie:`, `X-Cookie:`,
/// `X-Authorization:`, `accept_cookie:`, and preventing a failed
/// `Set-Cookie:` from re-matching `Cookie:`), while recognizing repr/JSON-escaped
/// line breaks and tabs (`\n`, `\r`, `\t` with odd backslash parity) as header
/// boundaries in flattened HTTP dumps.
pub(crate) fn header_left_boundary_ok(bytes: &[u8], name_start: usize) -> bool {
    if name_start == 0 {
        return true;
    }
    let prev = bytes[name_start - 1];
    if !(is_ascii_word_byte(prev) || prev == b'-') {
        return true;
    }
    matches!(prev, b'n' | b'r' | b't') && has_odd_preceding_backslashes(bytes, name_start - 1)
}

/// The OAuth/OIDC credential-parameter names, longest first: RFC 6749's
/// `access_token`/`refresh_token`, OpenID Connect's `id_token`, RFC 6749
/// §2.3.1's `client_secret`, RFC 7523 §2.2's `client_assertion`, and the
/// camelCase spellings that JSON APIs (and JSON-shaped log lines) use.
pub(super) const OAUTH_KEY_NAMES: [&str; 10] = [
    "client_assertion",
    "clientAssertion",
    "refresh_token",
    "client_secret",
    "refreshToken",
    "access_token",
    "clientSecret",
    "accessToken",
    "id_token",
    "idToken",
];

/// The `OAUTH_KEY_NAMES` entries whose final literal byte folds to `n`,
/// preserving the table's longest-first order.
pub(super) const OAUTH_KEY_NAMES_BY_FINAL_N: [&str; 8] = [
    "client_assertion",
    "clientAssertion",
    "refresh_token",
    "refreshToken",
    "access_token",
    "accessToken",
    "id_token",
    "idToken",
];

/// The `OAUTH_KEY_NAMES` entries whose final literal byte folds to `t`,
/// preserving the table's longest-first order.
pub(super) const OAUTH_KEY_NAMES_BY_FINAL_T: [&str; 2] = ["client_secret", "clientSecret"];

/// The OAuth names worth testing at a delimiter whose candidate key ends at
/// `name_end`. ASCII final bytes select a pre-bucketed slice; non-ASCII final
/// bytes fall back to the full table because Unicode case folding can map them
/// to an ASCII literal (for example `K` or `ſ`).
#[inline]
pub(super) fn oauth_key_names_ending_at(
    bytes: &[u8],
    name_end: usize,
    cursor: usize,
) -> &'static [&'static str] {
    if name_end <= cursor {
        return &[];
    }
    let Some(&last) = bytes.get(name_end - 1) else {
        return &[];
    };
    if last >= 0x80 {
        return &OAUTH_KEY_NAMES;
    }
    match last.to_ascii_lowercase() {
        b'n' => &OAUTH_KEY_NAMES_BY_FINAL_N,
        b't' => &OAUTH_KEY_NAMES_BY_FINAL_T,
        _ => &[],
    }
}

/// The shared credential parameter names, lowercased. Matching is
/// CASE-INSENSITIVE (libpq parameter names are case-insensitive, and
/// psql, ORMs and operator-typed DSNs echo back whatever casing was
/// written, so exact lowercase matching would miss mixed-case keys). Suffix
/// overlap: `password` is a trailing substring of `sslpassword` — the
/// scanner resolves a candidate `=` by the longest name first, which is
/// the live chain's leftmost-match preference (the longer name's match
/// starts earlier; the shorter suffix can never fire when the longer
/// one's anchor fails, the char between them being a word char by
/// construction). No name is a PREFIX of another and they diverge by the
/// 6th char at the latest (`pwd` diverges at the 2nd, `passphrase` at
/// the 5th, `password` vs `passwd` at the 6th), so at most one name can
/// match at any one position and the order among equals is free.
///
/// Case folding is ASCII-only (`eq_ignore_ascii_case`), matching the
/// reference oracle's `(?a:...)`-scoped name alternations: Unicode case
/// folds such as `ſ` (U+017F), `İ` (U+0130), `ı` (U+0131), and `K`
/// (U+212A) do not match credential parameter names.
pub(super) const PARAM_NAMES: [&str; 6] = [
    "aws_secret_access_key",
    "sslpassword",
    "passphrase",
    "password",
    "passwd",
    "pwd",
];

/// The EXTENDED credential-key set for the `uri_query_creds_extended`
/// rule: the six shared names plus the ops-standard query-parameter
/// names (the module docs carry the sources and the judicious cuts).
/// Longest first, the same discipline `PARAM_NAMES` keeps — the set's
/// suffix overlaps (`key` inside `api_key`/`access_key`/`private_key`/
/// `account_key`/`secret_key`/`shared_key`, `token` inside
/// `sas_token`/`access_token`/`refresh_token`/`oauth_token`/`auth_token`/
/// `bearer_token`/`session_token`/`aws_session_token`, `password` inside
/// `sslpassword`, and `secret_access_key`/`access_key` inside
/// `aws_secret_access_key`)
/// resolve to the longest name at each `=`, whose anchor check then
/// decides; a shorter suffix's anchor position would sit on a name char
/// (a word byte) and fail either anchor's check anyway. The reference
/// regex's alternation is spelled in this same longest-first order (it
/// backtracks either way, but the order keeps each documented prefix
/// pair's longer name tried first — `pwd` before its prefix `pw`,
/// `secret_access_key`/`secret_key` before their prefix `secret`,
/// `auth_token` before its prefix `auth`, `signing_secret` before its
/// prefix `sig` — the detect-secrets `pw`/`pwd` spelling the set's
/// oldest pair). No OTHER name is a prefix of another.
pub(super) const EXTENDED_PARAM_NAMES: [&str; 33] = [
    "aws_secret_access_key",
    "aws_session_token",
    "secret_access_key",
    "client_assertion",
    "signing_secret",
    "webhook_secret",
    "client_secret",
    "session_token",
    "refresh_token",
    "access_token",
    "bearer_token",
    "oauth_token",
    "private_key",
    "account_key",
    "sslpassword",
    "passphrase",
    "access_key",
    "secret_key",
    "shared_key",
    "auth_token",
    "sas_token",
    "password",
    "api_key",
    "passkey",
    "apikey",
    "secret",
    "passwd",
    "token",
    "auth",
    "key",
    "sig",
    "pwd",
    "pw",
];

/// Final-byte buckets for `PARAM_NAMES`, each preserving the table's
/// longest-first order.
pub(super) const PARAM_NAMES_BY_FINAL_D: [&str; 4] = ["sslpassword", "password", "passwd", "pwd"];
pub(super) const PARAM_NAMES_BY_FINAL_E: [&str; 1] = ["passphrase"];
pub(super) const PARAM_NAMES_BY_FINAL_Y: [&str; 1] = ["aws_secret_access_key"];

/// Final-byte buckets for `EXTENDED_PARAM_NAMES`, each preserving the
/// table's longest-first order.
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_D: [&str; 4] =
    ["sslpassword", "password", "passwd", "pwd"];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_E: [&str; 1] = ["passphrase"];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_G: [&str; 1] = ["sig"];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_H: [&str; 1] = ["auth"];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_N: [&str; 10] = [
    "aws_session_token",
    "client_assertion",
    "session_token",
    "refresh_token",
    "access_token",
    "bearer_token",
    "oauth_token",
    "auth_token",
    "sas_token",
    "token",
];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_T: [&str; 4] = [
    "signing_secret",
    "webhook_secret",
    "client_secret",
    "secret",
];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_W: [&str; 1] = ["pw"];
pub(super) const EXTENDED_PARAM_NAMES_BY_FINAL_Y: [&str; 11] = [
    "aws_secret_access_key",
    "secret_access_key",
    "private_key",
    "account_key",
    "access_key",
    "secret_key",
    "shared_key",
    "api_key",
    "passkey",
    "apikey",
    "key",
];

/// Shared credential names bucketed by the candidate key's final ASCII byte;
/// non-ASCII final bytes fall back to the full table for Unicode case folds.
#[inline]
pub(super) fn shared_param_names_ending_at(
    bytes: &[u8],
    name_end: usize,
    cursor: usize,
) -> &'static [&'static str] {
    if name_end <= cursor {
        return &[];
    }
    let Some(&last) = bytes.get(name_end - 1) else {
        return &[];
    };
    if last >= 0x80 {
        return &PARAM_NAMES;
    }
    match last.to_ascii_lowercase() {
        b'd' => &PARAM_NAMES_BY_FINAL_D,
        b'e' => &PARAM_NAMES_BY_FINAL_E,
        b'y' => &PARAM_NAMES_BY_FINAL_Y,
        _ => &[],
    }
}

/// Extended credential names bucketed by the candidate key's final ASCII byte;
/// non-ASCII final bytes fall back to the full table for Unicode case folds.
#[inline]
pub(super) fn extended_param_names_ending_at(
    bytes: &[u8],
    name_end: usize,
    cursor: usize,
) -> &'static [&'static str] {
    if name_end <= cursor {
        return &[];
    }
    let Some(&last) = bytes.get(name_end - 1) else {
        return &[];
    };
    if last >= 0x80 {
        return &EXTENDED_PARAM_NAMES;
    }
    match last.to_ascii_lowercase() {
        b'd' => &EXTENDED_PARAM_NAMES_BY_FINAL_D,
        b'e' => &EXTENDED_PARAM_NAMES_BY_FINAL_E,
        b'g' => &EXTENDED_PARAM_NAMES_BY_FINAL_G,
        b'h' => &EXTENDED_PARAM_NAMES_BY_FINAL_H,
        b'n' => &EXTENDED_PARAM_NAMES_BY_FINAL_N,
        b't' => &EXTENDED_PARAM_NAMES_BY_FINAL_T,
        b'w' => &EXTENDED_PARAM_NAMES_BY_FINAL_W,
        b'y' => &EXTENDED_PARAM_NAMES_BY_FINAL_Y,
        _ => &[],
    }
}

/// The longest name in `names` that ends exactly at `name_end`
/// (case-insensitively, the IGNORECASE grammar) and starts at or after
/// `cursor` (a name may not reach back into a consumed value). `names`
/// is longest-first, so the first hit IS the longest match.
pub(super) fn match_name(
    names: &[&str],
    bytes: &[u8],
    name_end: usize,
    cursor: usize,
) -> Option<usize> {
    for name in names {
        if name_end >= name.len() {
            let start = name_end - name.len();
            if start >= cursor && bytes[start..name_end].eq_ignore_ascii_case(name.as_bytes()) {
                return Some(start);
            }
        }
    }
    None
}

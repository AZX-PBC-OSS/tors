//! Named-rule log and exception-text scrubbing, the pure-Rust core of
//! `tors.scrub_log_text`: a hand-rolled scanner over a documented named-rule
//! grammar for scrubbing `str(exc)`, `repr(exc)`, and rendered tracebacks
//! before any of them reaches a log line, a span, or an exported attribute.
//!
//! # Rule set
//!
//! Twenty rules, one name each. `RuleSet::DEFAULT` (`LOG_RULES_DEFAULT`,
//! `rules=None`) enables the eleven high-precision rules; `RuleSet::ALL`
//! (`LOG_RULES_ALL`) adds the nine opt-in lanes.
//!
//! Default rules:
//!
//! * `uri_userinfo`: masks the password in `scheme://user:password@host` to
//!   `***`, preserving scheme and username. The authority ends at hard
//!   terminators (Python whitespace, `/`, `?`, `#`, and the unencoded
//!   framing characters `"`, `<`, `>`, `{`, `}`, `[`, `]`) and, before the
//!   first `:`, at log delimiters (`&`, `;`, `,`, `'`, `(`, `)`). An inline
//!   repr-escaped PostgreSQL `DETAIL:` marker acts as a fail-closed boundary.
//! * `pg_detail_lines`: drops PostgreSQL `DETAIL:` lines, both real-newline
//!   lines (`^[ \t|+]*DETAIL:.*$`, newline kept) and repr-flattened runs with
//!   literal `\n`/`\r\n` separators, preserving a repr's trailing closers.
//!   Escaped runs with unsafe or missing delimiters scrub through end of line.
//! * `auth_headers`: masks credentials in `Authorization`,
//!   `Proxy-Authorization`, and `proxy_authorization` headers and guarded
//!   standalone `Bearer`/`Token`/`Basic` credentials. Header name, scheme, and
//!   framing stay; only the credential becomes `***`. It honors quoted,
//!   escaped, wrapper, and bare frames, query-field boundaries, PEM and
//!   active-owner anchors, known schemes in [`AUTH_HEADER_SCHEMES`], eligible
//!   unknown schemes, and exact `***` or `scrub_secrets` correlation tokens.
//!   Ambiguous opaque values fail closed while clean trailing diagnostics
//!   survive. `Bearer`, `Token`, and `Basic` keep the single-token grammar;
//!   the extended and strict lanes add full RFC 9110 `#auth-param` framing.
//! * `cookie_headers`: masks the whole value of `Cookie` and `Set-Cookie`
//!   headers when the value begins with an RFC 6265 `<cookie-name>=` pair.
//!   Quoted comma lists and attributes mask together; a quoted-key record
//!   sibling stays; unparseable suffixes fail closed.
//! * `oauth_tokens`: masks RFC 6749 `access_token`, `refresh_token`, and
//!   `client_secret`, OpenID Connect `id_token`, RFC 7523
//!   `client_assertion`, and their camelCase spellings behind `=` or `:`,
//!   treating backslash-escaped sequences as credential content.
//! * `jwt_tokens`: masks a bare JWS compact token (two `eyJ`-led base64url
//!   segments plus a signature segment) at word boundaries.
//! * `presigned_url_sigs`: masks `X-Amz-Signature`, `X-Amz-Security-Token`,
//!   `X-Goog-Signature`, `signature`, and `sig` values behind `=`, preserving
//!   an existing correlation token.
//! * `secret_tokens`: applies the high-precision `secret_impl` vendor
//!   grammars and complete PEM blocks, splicing each span to `***`.
//! * `uri_query_creds`: masks `[?&]name=value` for the six shared credential
//!   parameter names (`aws_secret_access_key`, `password`, `passphrase`,
//!   `passwd`, `pwd`, `sslpassword`) case-insensitively.
//! * `uri_query_creds_extended`: the same `[?&]` anchor over the closed
//!   extended credential-key set (the shared six plus ops, cloud, webhook,
//!   OAuth, and signing names such as `sig`, `api_key`, `sas_token`,
//!   `token`, `secret`, and `auth`).
//! * `libpq_conninfo_creds`: the keyword/value anchor of the query pass
//!   (`name=value` not preceded by a word byte), covering libpq conninfo,
//!   env, INI, and logfmt assignments. Values may be unquoted (stopping at
//!   whitespace or `&`, never at `@`), single-quoted, or double-quoted,
//!   honoring backslash escapes and SQL quote doubling. The query and
//!   conninfo anchors share one leftmost-first pass, so a spliced mask never
//!   becomes an anchor for another grammar in the same round.
//!
//! Opt-in rules:
//!
//! * `pem_key_truncated`: masks a PEM BEGIN header whose matching END never
//!   arrives through end of text, failing closed. It runs inside the unified
//!   secret pass.
//! * `uri_userinfo_full`: masks the whole userinfo segment of
//!   `scheme://userinfo@host` to `***`, covering passwordless authorities too.
//! * `uri_userinfo_passwordless`: masks a passwordless
//!   `scheme://token@host` userinfo to `***`.
//! * `bare_bearer`: masks token-shaped bare `Bearer <token>` spans that the
//!   default `auth_headers` bare-scheme guard deliberately spares, under a
//!   strong shape guard or a hyphenated shape guard.
//! * `bare_bearer_strict`: the same lane with a length-plus-alphanumeric
//!   shape predicate, masking any plain word of six or more bytes after
//!   `Bearer`.
//! * `uri_query_creds_bare`: the extended query key set with byte 0 admitted
//!   alongside `?` and `&`, so an unanchored leading `key=value` field masks.
//! * `auth_headers_extended`: extends the structural RFC 9110 §11.4 value
//!   grammar, including scheme-less opaque tokens; known schemes in
//!   [`AUTH_HEADER_SCHEMES`] keep their prefix.
//! * `auth_headers_strict`: the same header names, framings, and delimiter
//!   scan, preserving prefixes for known schemes in [`AUTH_HEADER_SCHEMES`]
//!   and preserving exact `***` or `scrub_secrets` correlation tokens;
//!   unknown and ambiguous values fail closed. It subsumes
//!   `auth_headers_extended` and pairs with `auth_headers`' legacy complement.
//! * `api_key_headers`: masks the values of the six `*api-key` / `api_key`
//!   header spellings behind `:` or `=`, including comma and quoted lists,
//!   preserving complete active-owner anchors and clean field tails.
//!
//! # Order and composition
//!
//! The canonical application order is the chain's own, not a caller choice:
//! the userinfo pass (`uri_userinfo`, or widest-mode-wins
//! `uri_userinfo_full`; `uri_userinfo_passwordless` fuses with it when both
//! are selected), then `pg_detail_lines` (real-newline then escaped pass),
//! then the protocol rules (`auth_headers` and family, `cookie_headers`,
//! `api_key_headers` as its own pass, `oauth_tokens`, `jwt_tokens`,
//! `presigned_url_sigs`), then the combined conninfo credential pass
//! (`uri_query_creds`, `uri_query_creds_extended`, `uri_query_creds_bare`,
//! `libpq_conninfo_creds`), then the unified secret pass (`secret_tokens` plus
//! the opt-in `pem_key_truncated` lane) last. The order is a contract: for
//! example, `uri_userinfo` precedes `pg_detail_lines` so a DETAIL deletion
//! cannot consume the `@` a userinfo mask anchors on, and `auth_headers`
//! precedes `jwt_tokens` so `Authorization: Bearer <jwt>` keeps its frame.
//!
//! Each pass never rescans its own output. A rule that fires and splices to an
//! equal value returns a fresh string, while `tors.scrub_log_text` repeats the
//! chain until a round leaves the value unchanged (capped at
//! `MAX_SCRUB_ROUNDS`), failing closed to `***` if the value is still changing
//! at the cap. The `Cow` identity convention holds across the call: the
//! original object is returned exactly when no rule fired in any round.
//!
//! Serialized multi-value header arrays (a quoted header key followed by `:`
//! and `[`) mask per string element in place across the HTTP credential
//! headers and their lanes, preserving JSON/Python scalars, exact `***`,
//! correlation tokens, and valid PEM headers while bare unquoted tokens fail
//! closed. `oauth_tokens` arrays, Go unquoted bracket syntax, tuple
//! serialization, and caller-supplied custom-replacement idempotence are
//! explicit out-of-scope deferrals.
//!
//! # Grammar seams and complexity
//!
//! Two classification seams between CPython's `re` and Rust's `std` are
//! closed by hand for byte-identity: `\w`/`\b` via `WORD_DEMOTE_RANGES` (the
//! Other_Alphabetic codepoints Rust's `is_alphanumeric` includes but Python's
//! `\w` excludes), and `\s` via `is_python_space` (adding the four
//! file-separator controls `U+001C..U+001F` Python accepts). ASCII-only
//! case folding is the one accepted classification seam for the regex chain's
//! `re.IGNORECASE`.
//!
//! No regex engine is used at runtime: scanners use `memchr`/`memmem` and
//! small class walks. Every non-memo pass is linear in its input. Multi-anchor
//! handoff memos, certified-tail memory spills, deferred `api_key` owner
//! suppression sorting, and composed strict-auth frame canonicalization add
//! `O(log)`/`O(N log N)` lookup factors on cold paths; ordinary single-anchor
//! paths allocate nothing for the memo, and cleanup fixed points that take a
//! rule-free `Cow::Borrowed` path allocate nothing. Conninfo line container
//! views are bounded to escape arities `0..=8`, with `O(log K)` active lookup
//! and fail-closed behavior above arity 8; container-index work is bounded by
//! the furthest queried offset on the active line. The escaped DETAIL pass
//! memoizes per-line scan state across the needle run to keep its linear
//! contract.

mod anchors;
mod api_key;
mod auth_frames;
mod auth_lanes;
mod auth_legacy;
mod auth_params;
mod auth_strict;
mod auth_tail;
mod auth_unknown;
mod bearer;
mod chain;
mod conninfo;
mod cookie;
mod framing;
mod jwt;
mod lexical;
mod names;
mod oauth;
mod pg_detail;
mod presigned;
mod quote_frames;
mod rules;
mod scan_state;
mod serialized_headers;
mod spans;
mod strict_tail;
mod uri_userinfo;

pub(crate) use anchors::{
    ANCHOR_FAMILY_API_KEY, ANCHOR_FAMILY_AUTH_LEGACY, ANCHOR_FAMILY_AUTH_STRICT,
    ANCHOR_FAMILY_COOKIE, ANCHOR_FAMILY_OAUTH, ANCHOR_FAMILY_PEM, AnchorFrame,
    PreparedFoldedAnchors, active_anchor_frames, legacy_hyphen_suffix_frame_end,
    preserved_anchor_frame_end_with_memo, preserved_anchor_raw_frame_valid,
    preserved_anchor_spans_split,
};
pub use chain::{scrub_log_text, scrub_log_text_with_limit};
pub(crate) use lexical::{is_host_byte, is_valid_host_prefix};
pub(crate) use names::header_left_boundary_ok;
pub use rules::{
    AUTH_HEADER_SCHEMES, LOG_RULES_ALL_NAMES, LOG_RULES_DEFAULT_NAMES, LogRule, RuleSet,
};
pub(crate) use rules::{AllowMatch, PreservedAnchors, RuleSpans};
pub(crate) use scan_state::AnchorScanMemo;
pub(crate) use spans::{is_inside_exempt_region, merge_exempt_regions};

#[cfg(test)]
mod tests;

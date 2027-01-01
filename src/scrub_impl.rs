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

use std::borrow::Cow;

use crate::limit_impl::{self, LimitPolicy};
use crate::redactor_error::RedactorError;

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

use api_key::{
    canonicalize_provenance_spans, mask_api_key_headers, mask_api_key_headers_edits,
    mask_api_key_headers_edits_with_bare_lists, rewrite_allowlist_spans,
    split_list_exempt_elements,
};
use auth_lanes::{AuthLaneScan, mask_auth_lanes, scan_auth_lanes};
use conninfo::{mask_conninfo_creds, mask_conninfo_creds_edits};
use cookie::{mask_cookie_headers, mask_cookie_headers_edits_into};
use jwt::{mask_jwt_tokens, mask_jwt_tokens_edits};
use oauth::{mask_oauth_tokens, mask_oauth_tokens_edits_into};
use pg_detail::{
    drop_detail_escaped, drop_detail_escaped_edits, drop_detail_lines, drop_detail_lines_edits,
};
use presigned::{mask_presigned_url_sigs, mask_presigned_url_sigs_edits};
use spans::{LaneIndices, merge_indexed_lanes, merge_owned_lane_spans, push_lane};
use uri_userinfo::{
    mask_uri_userinfo, mask_uri_userinfo_edits, mask_uri_userinfo_full,
    mask_uri_userinfo_full_edits, mask_uri_userinfo_passwordless,
    mask_uri_userinfo_passwordless_edits, mask_uri_userinfo_with_passwordless,
};

pub(crate) use lexical::{is_host_byte, is_valid_host_prefix};
pub(crate) use names::header_left_boundary_ok;
pub use rules::{
    AUTH_HEADER_SCHEMES, LOG_RULES_ALL_NAMES, LOG_RULES_DEFAULT_NAMES, LogRule, RuleSet,
};
pub(crate) use rules::{AllowMatch, PreservedAnchors, RuleSpans};
pub(crate) use spans::{is_inside_exempt_region, merge_exempt_regions};

use rules::{AuthHeaderLane, AuthLanes, BareListSpans, FusedLanes, QueryNames, UserinfoLane};

pub(crate) use scan_state::AnchorScanMemo;

pub(crate) use anchors::{
    ANCHOR_FAMILY_API_KEY, ANCHOR_FAMILY_AUTH_LEGACY, ANCHOR_FAMILY_AUTH_STRICT,
    ANCHOR_FAMILY_COOKIE, ANCHOR_FAMILY_OAUTH, ANCHOR_FAMILY_PEM, AnchorFrame,
    PreparedFoldedAnchors, active_anchor_frames, legacy_hyphen_suffix_frame_end,
    preserved_anchor_frame_end_with_memo, preserved_anchor_raw_frame_valid,
    preserved_anchor_spans_split,
};

impl RuleSet {
    /// Whether the whole canonical chain for this selection is proven to reach
    /// a value fixed point in one round, so [`scrub_log_text`] may answer with
    /// one [`scrub_log_text_once`] call instead of entering the bounded
    /// fixed-point loop.
    ///
    /// The identity selection and any selection whose only enabled pass is
    /// structurally value-idempotent qualify ([`ChainPass::is_value_idempotent`]).
    /// `PG_DETAIL_LINES` also qualifies: its two line-scoped deletions leave
    /// their own newlines behind, so neither deletion can synthesize a
    /// surviving `DETAIL:` line or escaped marker for the other to consume.
    fn is_one_round_fixed_point(self) -> bool {
        let lanes = self.fused_lanes();
        let mut enabled = 0usize;
        let mut only = None;
        for pass in CHAIN_PASSES {
            if pass.enabled(&lanes) {
                enabled += 1;
                only = Some(pass);
            }
        }
        match enabled {
            0 => true,
            1 => only.is_some_and(|pass| pass.is_value_idempotent(&lanes)),
            _ => self == Self::PG_DETAIL_LINES,
        }
    }

    /// The input byte spans this selection redacts, as ONE fused single-pass
    /// scan: every active lane scans `text` once, and the start-ordered lane
    /// streams are merged by `(start asc, end desc, lane asc)` with exact
    /// duplicate spans dropped. Overlapping spans stay separate here; the
    /// redactor unions them when it splices, exactly as it does for any other
    /// rule.
    ///
    /// The lanes are the fused spellings [`scrub_log_text_once`] runs, not the
    /// individual [`LogRule`] scanners: the userinfo family is one lane in its
    /// widest selected mode (or the fused password + passwordless union), plus
    /// the narrower password candidate an exempt full span must leave visible, the
    /// conninfo family is one pass over the widest selected query key set plus
    /// the libpq lookbehind, and the secret family is one scan over the union
    /// of the selected secret rules. This is the single source of truth for a
    /// `log:<rule>` builtin too: [`LogRule::spans`] delegates here with the
    /// rule's one-rule selection.
    ///
    /// This is deliberately NOT [`scrub_log_text`]: the preset scans the
    /// original stage text once, while the chain applies its passes in
    /// canonical order to each pass's output and repeats to a fixed point. On
    /// `https://u:p@h\nDETAIL:secret` (an escaped newline), the userinfo mask
    /// and DETAIL deletion stay adjacent here and splice to `https://******`;
    /// the chain masks userinfo first, then deletes the whole remainder and
    /// answers `https://***`.
    pub(crate) fn spans(self, text: &str) -> Vec<(usize, usize)> {
        self.spans_with_allowlist(text, None, PreservedAnchors::default(), false, false)
            .spans
    }

    /// Whether this selection owns the legacy or extended auth-header lane
    /// without owning `auth_headers_strict`, so a same-stage strict builtin
    /// must subsume it (and fall back to it when the strict candidate is
    /// exempt).
    pub(crate) fn is_strict_auth_companion(self) -> bool {
        !self.auth_headers_strict() && (self.auth_headers() || self.auth_headers_extended())
    }

    /// Whether this one fused selection owns strict auth and its companion.
    pub(crate) fn has_internal_strict_auth_companion(self) -> bool {
        self.auth_headers_strict() && (self.auth_headers() || self.auth_headers_extended())
    }

    /// Whether this selection owns the `api_key_headers` lane, including its
    /// `[?&]api_key=` query delegation.
    pub(crate) fn owns_api_key_headers(self) -> bool {
        self.api_key_headers()
    }

    /// Whether this selection owns any conninfo-based query or libpq lane.
    pub(crate) fn has_conninfo_lane(self) -> bool {
        self.uri_query_creds()
            || self.uri_query_creds_extended()
            || self.uri_query_creds_bare()
            || self.libpq_conninfo_creds()
    }

    /// The owner-valid anchor families whose owning lane is active in this
    /// selection, so non-strict auth scanners preserve those anchors instead
    /// of overwriting them and stranding the trailing credential.
    pub(crate) fn owned_anchors(self) -> PreservedAnchors {
        PreservedAnchors {
            cookie: self.cookie_headers(),
            oauth: self.oauth_tokens(),
            api_key: self.api_key_headers(),
            auth_strict: self.auth_headers_strict(),
            auth_extended: self.auth_headers_extended(),
            auth_legacy: self.auth_headers(),
        }
    }

    /// Anchor frames whose active lanes own a header/key spelling. The folded
    /// scan restores deleted source boundaries before these frames so a
    /// separator fold-deleted between a value and a header cannot glue the
    /// name to the preceding value. Auth headers include the basic and
    /// extended lanes' canonical frames even though nested Authorization
    /// delegation still gates on `auth_strict`.
    pub(crate) fn folded_scan_anchors(self) -> PreservedAnchors {
        let mut anchors = self.owned_anchors();
        if self.auth_headers() || self.auth_headers_extended() || self.auth_headers_strict() {
            anchors.auth_strict = true;
        }
        anchors
    }

    /// Resolve this rule selection into the single fused lane plan shared by
    /// both [`Self::spans_with_allowlist`] and [`scrub_log_text_once`].
    fn fused_lanes(self) -> FusedLanes {
        let userinfo = if self.uri_userinfo_full() {
            UserinfoLane::Full {
                retain_nested_password: self.uri_userinfo(),
            }
        } else if self.uri_userinfo() && self.uri_userinfo_passwordless() {
            UserinfoLane::PasswordAndPasswordless
        } else if self.uri_userinfo() {
            UserinfoLane::PasswordOnly
        } else if self.uri_userinfo_passwordless() {
            UserinfoLane::PasswordlessOnly
        } else {
            UserinfoLane::None
        };
        let query = if self.uri_query_creds_bare() {
            QueryNames::BareExtended
        } else if self.uri_query_creds_extended() {
            QueryNames::Extended
        } else if self.uri_query_creds() {
            QueryNames::Shared
        } else {
            QueryNames::None
        };
        let mut secret_rules = crate::secret_impl::SecretRules::EMPTY;
        if self.secret_tokens() {
            secret_rules |= crate::secret_impl::SECRET_RULES_DEFAULT;
        }
        if self.pem_key_truncated() {
            secret_rules |= crate::secret_impl::SecretRules::PEM_KEY_TRUNCATED;
        }
        let headers = if self.auth_headers_strict() {
            AuthHeaderLane::Strict {
                with_legacy_complement: self.auth_headers(),
            }
        } else if self.auth_headers_extended() {
            AuthHeaderLane::Extended {
                with_auth_headers: self.auth_headers(),
            }
        } else if self.auth_headers() {
            AuthHeaderLane::Basic
        } else {
            AuthHeaderLane::None
        };
        FusedLanes {
            userinfo,
            pg_detail_lines: self.pg_detail_lines(),
            auth: AuthLanes {
                headers,
                bare_bearer: self.bare_bearer(),
                bare_bearer_strict: self.bare_bearer_strict(),
                anchors: self.owned_anchors(),
            },
            cookie_headers: self.cookie_headers(),
            api_key_headers: self.api_key_headers(),
            oauth_tokens: self.oauth_tokens(),
            jwt_tokens: self.jwt_tokens(),
            presigned_url_sigs: self.presigned_url_sigs(),
            query,
            libpq_conninfo_creds: self.libpq_conninfo_creds(),
            secret_rules,
        }
    }

    /// [`Self::spans`] with the enclosing builtin's exemption predicate.
    /// `None` keeps the no-exemption path on the widest lane alone.
    /// An exempt full userinfo span leaves its narrower password candidate
    /// enumerable, and a prefix-exempt bare comma-OWS list on either the API-key
    /// lane or the strict auth-header lane splits its non-exempt elements while
    /// an exact whole-list exemption and every atomic span stay whole.
    ///
    /// The exemption predicate is the only reason a lane records bare spans at
    /// all, so `None` allocates nothing for them. `extra_anchors` carries the
    /// anchor owners other compiled builtins contribute to the same redactor;
    /// it is ORed with this selection's own owners before the auth lanes run.
    /// `strict_companion` marks a legacy/extended companion in a stage with a
    /// strict auth builtin, so it scans only outside the strict frames plus
    /// fallback spans inside them for the redactor to subsume only when a
    /// strict survivor remains after that rule's own filters.
    pub(crate) fn spans_with_allowlist(
        self,
        text: &str,
        mut allow: Option<&mut dyn FnMut(usize, usize) -> AllowMatch>,
        extra_anchors: PreservedAnchors,
        strict_companion: bool,
        defer_api_key_delegation: bool,
    ) -> RuleSpans {
        let FusedLanes {
            userinfo,
            pg_detail_lines,
            auth,
            cookie_headers,
            api_key_headers,
            oauth_tokens,
            jwt_tokens,
            presigned_url_sigs,
            query,
            libpq_conninfo_creds,
            secret_rules,
        } = self.fused_lanes();
        let anchor_aware_all = self.single_anchor_aware_rule();
        let mut lanes: Vec<Vec<(usize, usize)>> = Vec::new();
        let mut strict_auth_indices = LaneIndices::new();
        let mut anchor_aware_indices = LaneIndices::new();
        let mut companion_indices = LaneIndices::new();
        let mut api_key_owner_indices = LaneIndices::new();
        // The full mask contains the password span, so ordinary resolution
        // suppresses the narrower duplicate. Retain that duplicate only under
        // an exempt full span. The passwordless lane shares the full span and
        // needs no duplicate.
        match userinfo {
            UserinfoLane::Full {
                retain_nested_password,
            } => {
                let full = mask_uri_userinfo_full_edits(text);
                if retain_nested_password && let Some(allow_fn) = allow.as_deref_mut() {
                    let mut nested = Vec::new();
                    let mut full_index = 0;
                    for candidate in mask_uri_userinfo_edits(text) {
                        while full
                            .get(full_index)
                            .is_some_and(|span| span.1 < candidate.1)
                        {
                            full_index += 1;
                        }
                        if let Some(span) = full.get(full_index)
                            && span.0 <= candidate.0
                            && candidate.1 <= span.1
                            && allow_fn(span.0, span.1).is_allowed()
                        {
                            nested.push(candidate);
                        }
                    }
                    if !nested.is_empty() {
                        lanes.push(nested);
                    }
                }
                lanes.push(full);
            }
            UserinfoLane::PasswordAndPasswordless => {
                lanes.push(mask_uri_userinfo_edits(text));
                lanes.push(mask_uri_userinfo_passwordless_edits(text));
            }
            UserinfoLane::PasswordOnly => {
                lanes.push(mask_uri_userinfo_edits(text));
            }
            UserinfoLane::PasswordlessOnly => {
                lanes.push(mask_uri_userinfo_passwordless_edits(text));
            }
            UserinfoLane::None => {}
        }
        if pg_detail_lines {
            lanes.push(drop_detail_lines_edits(text));
            lanes.push(drop_detail_escaped_edits(text));
        }
        let anchors = auth.anchors | extra_anchors;
        let AuthLaneScan {
            lists: auth_lists,
            count: auth_list_count,
            strict_candidate_frames,
            companion_list_count,
            strict_bare_lists,
            strict_list,
        } = scan_auth_lanes(text, auth, extra_anchors, strict_companion, allow.is_some());
        let legacy_free_anchors = anchors.without_legacy();
        let mut container_lanes: Vec<Vec<(usize, usize)>> = Vec::new();
        let mut exempt_regions: Vec<(usize, usize)> = Vec::new();
        if let Some(bare_lists) = &strict_bare_lists
            && let Some(allow_fn) = allow.as_deref_mut()
        {
            let split = split_list_exempt_elements(text, bare_lists, allow_fn, legacy_free_anchors);
            exempt_regions.extend_from_slice(&split.exempt);
            if !split.masked.is_empty() {
                let idx = push_lane(&mut lanes, split.masked);
                strict_auth_indices.push(idx);
                if !anchor_aware_all {
                    anchor_aware_indices.push(idx);
                }
            }
        }
        for (list_index, list) in auth_lists.into_iter().enumerate().take(auth_list_count) {
            if list.is_empty() {
                continue;
            }
            let idx = push_lane(&mut lanes, list);
            if strict_list == Some(list_index) {
                strict_auth_indices.push(idx);
            }
            if list_index < companion_list_count {
                companion_indices.push(idx);
            }
            if !anchor_aware_all {
                anchor_aware_indices.push(idx);
            }
        }
        if cookie_headers {
            let mut containers: Vec<(usize, usize)> = Vec::new();
            lanes.push(mask_cookie_headers_edits_into(text, Some(&mut containers)));
            if !containers.is_empty() {
                container_lanes.push(containers);
            }
        }
        let mut api_key_query_fallback_spans: Vec<(usize, usize)> = Vec::new();
        if api_key_headers {
            if let Some(allow_fn) = allow.as_deref_mut() {
                let mut bare_lists = BareListSpans::default();
                let spans =
                    mask_api_key_headers_edits_with_bare_lists(text, &mut bare_lists, anchors);
                let split =
                    split_list_exempt_elements(text, &bare_lists, allow_fn, legacy_free_anchors);
                exempt_regions.extend_from_slice(&split.exempt);
                if !split.masked.is_empty() {
                    let idx = push_lane(&mut lanes, split.masked);
                    api_key_owner_indices.push(idx);
                    if !anchor_aware_all {
                        anchor_aware_indices.push(idx);
                    }
                }
                if !spans.is_empty() {
                    let idx = push_lane(&mut lanes, spans);
                    api_key_owner_indices.push(idx);
                    if !anchor_aware_all {
                        anchor_aware_indices.push(idx);
                    }
                }
            } else {
                let spans = mask_api_key_headers_edits(text, anchors);
                if !spans.is_empty() {
                    let idx = push_lane(&mut lanes, spans);
                    api_key_owner_indices.push(idx);
                    if !anchor_aware_all {
                        anchor_aware_indices.push(idx);
                    }
                }
            }
        }
        if oauth_tokens {
            let mut containers: Vec<(usize, usize)> = Vec::new();
            lanes.push(mask_oauth_tokens_edits_into(
                text,
                Some(&mut containers),
                anchors,
            ));
            if !containers.is_empty() {
                container_lanes.push(containers);
            }
        }
        if jwt_tokens {
            lanes.push(mask_jwt_tokens_edits(text));
        }
        if presigned_url_sigs {
            lanes.push(mask_presigned_url_sigs_edits(text));
        }
        if query != QueryNames::None || libpq_conninfo_creds {
            lanes.push(mask_conninfo_creds_edits(
                text,
                query,
                libpq_conninfo_creds,
                anchors,
                defer_api_key_delegation,
                &mut api_key_query_fallback_spans,
            ));
        }
        if secret_rules != crate::secret_impl::SecretRules::EMPTY {
            if let Some(allow_fn) = allow {
                let spans = crate::secret_impl::scan_secrets_with_allowlist(
                    text,
                    secret_rules,
                    |start, end| allow_fn(start, end).is_allowed(),
                );
                lanes.push(
                    spans
                        .into_iter()
                        .map(|span| (span.start, span.end))
                        .collect(),
                );
            } else {
                lanes.push(secret_spans(text, secret_rules));
            }
        }
        let merged_exempt_regions = if exempt_regions.is_empty() {
            Vec::new()
        } else {
            merge_exempt_regions(exempt_regions)
        };
        // Auth companion fallbacks may be credential-only spans that overlap
        // a preserved strict list element. Subtract the exempt regions from
        // those fallback spans so the preserved element stays untouched
        // while any non-exempt credential outside it still masks. Every
        // provenance list is derived from the same lane buffers after that
        // rewrite, so it stays an ordered subset of the emitted spans.
        let companion_before = if merged_exempt_regions.is_empty() {
            None
        } else {
            Some(merge_indexed_lanes(&lanes, &companion_indices))
        };
        if let Some(companion_before) = companion_before.as_ref() {
            for lane in &mut lanes {
                rewrite_allowlist_spans(text, lane, companion_before, &merged_exempt_regions);
            }
            for lane in &mut container_lanes {
                rewrite_allowlist_spans(text, lane, companion_before, &merged_exempt_regions);
                canonicalize_provenance_spans(lane);
            }
            rewrite_allowlist_spans(
                text,
                &mut api_key_query_fallback_spans,
                companion_before,
                &merged_exempt_regions,
            );
            canonicalize_provenance_spans(&mut api_key_query_fallback_spans);
        }
        let mut strict_auth_spans = merge_indexed_lanes(&lanes, &strict_auth_indices);
        let mut auth_companion_spans = merge_indexed_lanes(&lanes, &companion_indices);
        let mut api_key_owner_spans = merge_indexed_lanes(&lanes, &api_key_owner_indices);
        if !merged_exempt_regions.is_empty() {
            canonicalize_provenance_spans(&mut strict_auth_spans);
            canonicalize_provenance_spans(&mut auth_companion_spans);
            canonicalize_provenance_spans(&mut api_key_owner_spans);
        }
        let anchor_aware = if anchor_aware_all {
            Vec::new()
        } else {
            merge_indexed_lanes(&lanes, &anchor_aware_indices)
        };
        RuleSpans {
            spans: merge_owned_lane_spans(lanes),
            strict_auth: strict_auth_spans,
            strict_candidate_frames,
            auth_companion: auth_companion_spans,
            api_key_owner: api_key_owner_spans,
            api_key_query_fallback: api_key_query_fallback_spans,
            anchor_aware_all,
            anchor_aware,
            quoted_containers: merge_owned_lane_spans(container_lanes),
            exempt_regions: merged_exempt_regions,
        }
    }

    /// True when this selection is exactly one log rule whose own scanner
    /// already consults preserved anchors, so every span it emits is
    /// anchor-aware without a provenance list.
    fn single_anchor_aware_rule(self) -> bool {
        [
            LogRule::AuthHeaders,
            LogRule::AuthHeadersExtended,
            LogRule::AuthHeadersStrict,
            LogRule::ApiKeyHeaders,
            LogRule::BareBearer,
            LogRule::BareBearerStrict,
        ]
        .into_iter()
        .any(|rule| self == Self::from_rule(rule))
    }
}

/// The most whole-chain rounds one [`scrub_log_text`] call may run. Each
/// round is one complete chain over the current text, so a firing input is
/// bounded to this many chains' worth of work; the deepest documented
/// cross-rule interaction needs two value-changing rounds
/// (`x://u:p&pwd='a'/b&x@h`, pinned in the tests below), and the fast-path
/// lane needs one.
const MAX_SCRUB_ROUNDS: usize = 32;

/// The fail-closed output when [`MAX_SCRUB_ROUNDS`] is exhausted while the
/// value is still changing: an unstable, partly redacted string never
/// leaves the call, and `***` is itself a fixed point under every rule.
const FAIL_CLOSED_SCRUB: &str = "***";

/// One pass of a canonical whole-chain round, in canonical order.
///
/// Both [`scrub_log_text_once`] and [`scrub_log_text_bounded`] drive the chain
/// through this one dispatch, so a round's pass order and splice behavior
/// cannot drift between the single-round and fixed-point paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum ChainPass {
    Userinfo = 0,
    PgDetailLines = 1,
    PgDetailEscaped = 2,
    Auth = 3,
    CookieHeaders = 4,
    ApiKeyHeaders = 5,
    OauthTokens = 6,
    JwtTokens = 7,
    PresignedUrlSigs = 8,
    Conninfo = 9,
    SecretTokens = 10,
}

const CHAIN_PASS_COUNT: usize = 11;
const CHAIN_PASSES: [ChainPass; CHAIN_PASS_COUNT] = [
    ChainPass::Userinfo,
    ChainPass::PgDetailLines,
    ChainPass::PgDetailEscaped,
    ChainPass::Auth,
    ChainPass::CookieHeaders,
    ChainPass::ApiKeyHeaders,
    ChainPass::OauthTokens,
    ChainPass::JwtTokens,
    ChainPass::PresignedUrlSigs,
    ChainPass::Conninfo,
    ChainPass::SecretTokens,
];

impl ChainPass {
    /// Whether this pass runs for the resolved lane plan.
    fn enabled(self, lanes: &FusedLanes) -> bool {
        match self {
            Self::Userinfo => lanes.userinfo != UserinfoLane::None,
            Self::PgDetailLines | Self::PgDetailEscaped => lanes.pg_detail_lines,
            Self::Auth => lanes.auth.any(),
            Self::CookieHeaders => lanes.cookie_headers,
            Self::ApiKeyHeaders => lanes.api_key_headers,
            Self::OauthTokens => lanes.oauth_tokens,
            Self::JwtTokens => lanes.jwt_tokens,
            Self::PresignedUrlSigs => lanes.presigned_url_sigs,
            Self::Conninfo => lanes.query != QueryNames::None || lanes.libpq_conninfo_creds,
            Self::SecretTokens => lanes.secret_rules != crate::secret_impl::SecretRules::EMPTY,
        }
    }

    /// Run this pass over `text`, borrowing when nothing fired.
    fn run<'t>(self, lanes: &FusedLanes, text: &'t str) -> Cow<'t, str> {
        match self {
            Self::Userinfo => match lanes.userinfo {
                UserinfoLane::None => Cow::Borrowed(text),
                UserinfoLane::Full { .. } => mask_uri_userinfo_full(text),
                UserinfoLane::PasswordAndPasswordless => mask_uri_userinfo_with_passwordless(text),
                UserinfoLane::PasswordOnly => mask_uri_userinfo(text),
                UserinfoLane::PasswordlessOnly => mask_uri_userinfo_passwordless(text),
            },
            Self::PgDetailLines => drop_detail_lines(text),
            Self::PgDetailEscaped => drop_detail_escaped(text),
            Self::Auth => mask_auth_lanes(text, lanes.auth),
            Self::CookieHeaders => mask_cookie_headers(text),
            Self::ApiKeyHeaders => mask_api_key_headers(text, lanes.auth.anchors),
            Self::OauthTokens => mask_oauth_tokens(text, lanes.auth.anchors),
            Self::JwtTokens => mask_jwt_tokens(text),
            Self::PresignedUrlSigs => mask_presigned_url_sigs(text),
            Self::Conninfo => mask_conninfo_creds(
                text,
                lanes.query,
                lanes.libpq_conninfo_creds,
                lanes.auth.anchors,
            ),
            Self::SecretTokens => crate::secret_impl::mask_secret_tokens(text, lanes.secret_rules),
        }
    }

    /// Whether running this pass on its own output is a value fixed point.
    ///
    /// Only passes with a structural reason are marked: the userinfo masks
    /// re-match their own `***` userinfo/password to itself while preserving
    /// the `://` and `@` anchors; the DETAIL deletions are line-scoped and
    /// leave their own newlines, so no deletion can synthesize a surviving
    /// marker; the cookie, JWT, and presigned masks splice `***` over each
    /// value's full grammar extent and reject `***` as a fresh value; the
    /// truncated-PEM scan consumes every matched marker through its end (or
    /// EOF) and leaves no marker to re-match. The auth-header family, the
    /// OAuth pass, the conninfo/query pass, the api-key lane, the fused
    /// password+passwordless pass, and the unified secret-token pass are
    /// deliberately NOT marked: a masked value can change the boundary for
    /// another glued match (for example a `***` replacing a word-final token
    /// frees a following boundary-gated token), so they must rerun on their
    /// own output. In particular, an escaped-quoted OAuth value re-matches its
    /// own `***` together with a trailing escaped closer and `&` tail, so a
    /// one-round skip would leave that tail visible.
    fn is_value_idempotent(self, lanes: &FusedLanes) -> bool {
        match self {
            Self::Userinfo => matches!(
                lanes.userinfo,
                UserinfoLane::Full { .. }
                    | UserinfoLane::PasswordOnly
                    | UserinfoLane::PasswordlessOnly
            ),
            Self::PgDetailLines | Self::PgDetailEscaped => true,
            Self::CookieHeaders | Self::JwtTokens | Self::PresignedUrlSigs => true,
            Self::SecretTokens => {
                lanes.secret_rules == crate::secret_impl::SecretRules::PEM_KEY_TRUNCATED
            }
            Self::Auth | Self::ApiKeyHeaders | Self::Conninfo | Self::OauthTokens => false,
        }
    }
}

/// Scrub `text` under `rules` to its bounded fixed point: one call returns
/// the stable value, so callers never reapply the scrub and never see an
/// intermediate redaction.
///
/// One round is `scrub_log_text_once`, the canonical chain (no pass
/// rescans another's output). A round's replacements can arm a later
/// round's anchor (a param mask deleting the `/` that capped a userinfo
/// password run is the documented case), so the whole chain repeats until a
/// round leaves the value unchanged, capped at `MAX_SCRUB_ROUNDS` rounds.
/// A value still changing at the cap fails closed to `***`.
///
/// Identity-return contract: the original object comes back exactly when no
/// rule fired in any round. A firing round keeps the result owned even when
/// its replacement is value-equal, so a `***` fixed point returns a fresh,
/// equal string.
pub fn scrub_log_text(text: &str, rules: RuleSet) -> Cow<'_, str> {
    if rules.is_one_round_fixed_point() {
        return scrub_log_text_once(text, rules);
    }
    scrub_log_text_bounded(text, rules, MAX_SCRUB_ROUNDS)
}

/// Scrub `text` under an input cap and a fail-closed overflow policy.
///
/// The additive, fallible sibling of [`scrub_log_text`] for callers that
/// bound the text they accept: `max_input_chars` caps Unicode scalar values
/// and `limit_policy` decides what a text past the cap answers. `None` for
/// `max_input_chars` is exactly [`scrub_log_text`], the unbounded default.
///
/// The cap is enforced before the rule chain runs, so a selection that would
/// have matched nothing (`rules=[]`, the identity lane) still refuses an
/// oversized text rather than echoing it back. Past the cap under
/// [`LimitPolicy::Redact`] the answer is the policy's own replacement, owned
/// and never borrowed from the argument: no rule examined that text, so the
/// identity-return contract cannot claim it.
pub fn scrub_log_text_with_limit<'a>(
    text: &'a str,
    rules: RuleSet,
    max_input_chars: Option<usize>,
    limit_policy: &LimitPolicy,
) -> Result<Cow<'a, str>, RedactorError> {
    limit_impl::scrub_with_limit(text, max_input_chars, limit_policy, |text| {
        scrub_log_text(text, rules)
    })
}

/// Run whole-chain rounds until the value stops changing, at most
/// `round_limit` of them, and fail closed to [`FAIL_CLOSED_SCRUB`] if the
/// value is still changing when the budget runs out. The limit is a
/// parameter — [`scrub_log_text`] passes [`MAX_SCRUB_ROUNDS`] — so the
/// fail-closed path is directly testable without a pathological fixture.
///
/// Each pass remembers the text value it last scanned: a value-equal edit
/// keeps the version, so a pass that already saw the current value and made no
/// value change is not rescanned, and a proven value-idempotent pass whose own
/// edit produced the current value is not rescanned either. Rounds, changed
/// values, `Cow` identity, and the fail-closed budget are byte-identical to
/// applying the whole [`scrub_log_text_once`] chain round by round: a skipped
/// pass is one that could not have changed the value.
fn scrub_log_text_bounded<'a>(text: &'a str, rules: RuleSet, round_limit: usize) -> Cow<'a, str> {
    let lanes = rules.fused_lanes();
    let mut current: Cow<'a, str> = Cow::Borrowed(text);
    // A value-equal splice does not advance the version: the text every pass
    // scans is the same value, so prior "made no value change" observations
    // stay valid.
    let mut version = 0usize;
    let mut scanned = [usize::MAX; CHAIN_PASS_COUNT];
    for _ in 0..round_limit {
        let mut changed = false;
        for pass in CHAIN_PASSES {
            if !pass.enabled(&lanes) {
                continue;
            }
            let index = pass as usize;
            if scanned[index] == version {
                continue;
            }
            let src: &str = current.as_ref();
            match pass.run(&lanes, src) {
                Cow::Borrowed(_) => {
                    scanned[index] = version;
                }
                Cow::Owned(out) => {
                    // Compare by value, never by `Cow` variant: an equal `***`
                    // replacement is a fixed point, and a same-length edit is
                    // not. An equal edit still makes the result owned, exactly
                    // as `scrub_log_text_once` does.
                    if out == src {
                        current = Cow::Owned(out);
                        scanned[index] = version;
                    } else {
                        let previous_version = version;
                        version += 1;
                        current = Cow::Owned(out);
                        changed = true;
                        scanned[index] = if pass.is_value_idempotent(&lanes) {
                            version
                        } else {
                            previous_version
                        };
                    }
                }
            }
        }
        if !changed {
            return current;
        }
    }
    Cow::Owned(FAIL_CLOSED_SCRUB.to_owned())
}

/// One whole-chain round, in canonical order (caller selection order is
/// irrelevant): the userinfo mask (`uri_userinfo_full`'s widest mode when
/// selected, since it subsumes `uri_userinfo` and `uri_userinfo_passwordless`,
/// or the fused `uri_userinfo` + `uri_userinfo_passwordless` union when both
/// are selected), the DETAIL rule's two passes, then the protocol rules
/// (the auth-header family, where `auth_headers_strict` subsumes
/// `auth_headers_extended` and pairs with `auth_headers`' legacy complement
/// outside strict-owned frames while `bare_bearer` and `bare_bearer_strict`
/// stay independent overlap-union lanes, before `cookie_headers`,
/// `api_key_headers`, `oauth_tokens`, and `jwt_tokens`, so an
/// `Authorization: Bearer <jwt>` keeps its header and scheme and masks whole,
/// `Cookie: sid=1; x-api-key=secret` masks whole before `api_key_headers`
/// runs, and `oauth_tokens` runs before the conninfo/signature passes whose
/// anchors it would otherwise compete with),
/// the signature rule, the combined conninfo pass, and LAST the unified
/// secret-token pass (the `secret_impl` high-precision grammars plus, when
/// selected, the fused truncated-PEM lane in one scan over the union). Each
/// pass runs over the current text and no pass rescans another's output. A
/// pass that fires moves the chain onto its owned output; a pass that does
/// not fire returns the borrow, and the chain stays where it was. The result
/// is borrowed (the identity lane) exactly when no rule fired in this round.
///
/// One round is not a value fixed point: a round's replacements can arm a
/// later round's anchor, which is why the public [`scrub_log_text`] runs
/// bounded rounds over this function.
fn scrub_log_text_once(text: &str, rules: RuleSet) -> Cow<'_, str> {
    let lanes = rules.fused_lanes();
    let mut owned: Option<String> = None;
    for pass in CHAIN_PASSES {
        if !pass.enabled(&lanes) {
            continue;
        }
        let src: &str = owned.as_deref().unwrap_or(text);
        if let Cow::Owned(out) = pass.run(&lanes, src) {
            owned = Some(out);
        }
    }
    owned.map_or(Cow::Borrowed(text), Cow::Owned)
}

impl LogRule {
    /// The input byte spans this rule alone redacts, ordered by start. One
    /// rule's selection is one [`RuleSet`], so the single-rule and preset
    /// span paths share the fused scanner in `RuleSet::spans`.
    /// `pg_detail_lines` still reports both of its segmenters' deletions
    /// against the input; the fused merge keeps them start-ordered and drops
    /// exact duplicates, and a caller resolving overlaps unions what remains.
    pub fn spans(self, text: &str) -> Vec<(usize, usize)> {
        RuleSet::from_rule(self).spans(text)
    }
}

/// [`crate::secret_impl::scan_secrets`]'s spans as plain byte ranges.
fn secret_spans(text: &str, rules: crate::secret_impl::SecretRules) -> Vec<(usize, usize)> {
    crate::secret_impl::scan_secrets(text, rules)
        .into_iter()
        .map(|span| (span.start, span.end))
        .collect()
}

#[cfg(test)]
mod tests {

    use super::anchors::{
        MAX_STRICT_ANCHOR_LEN, anchor_prefix_end, anchor_protect_start_known_anchor,
        classify_anchor_at, handoff_tail_transition, is_delegable_anchor_at,
    };
    use super::auth_frames::legacy_effective_name_start;
    use super::auth_legacy::{
        legacy_auth_value_span, legacy_quoted_content_is_empty_header_chain,
        mask_auth_headers_edits,
    };
    use super::auth_params::auth_bare_fail_closed_end;
    use super::auth_strict::{
        StrictFrameBuf, auth_bare_query_value_end, auth_bare_query_value_has_fail_closed_quote,
        mask_auth_headers_strict_edits_with_bare_lists,
        mask_auth_headers_strict_edits_with_frames_and_candidates,
    };
    use super::auth_tail::prose_tail_clean_end;
    use super::names::{
        API_KEY_HEADER_NAMES, AUTH_HEADER_NAMES, COOKIE_HEADER_NAMES, EXTENDED_PARAM_NAMES,
        OAUTH_KEY_NAMES, PARAM_NAMES, extended_param_names_ending_at, oauth_key_names_ending_at,
        shared_param_names_ending_at,
    };
    use super::scan_state::{
        AnchorProbeMode, AuthValueFrame, BareFrameKind, ConninfoLineMemo,
        DIRECT_BRACKET_STACK_CAPACITY, DirectBracketStore, LineBracketTracker, MAX_CONNINFO_ARITY,
        QuoteCloserMemo, TailDecision, TailSuffixMode, scan_bracket_line,
    };
    use super::spans::{merge_lane_spans, merge_overlapping_spans, merge_span_cmp, splice_edits};
    use super::*;

    fn scrub(text: &str, rules: RuleSet) -> String {
        scrub_log_text(text, rules).into_owned()
    }

    fn all_anchors() -> PreservedAnchors {
        PreservedAnchors {
            cookie: true,
            oauth: true,
            api_key: true,
            auth_strict: true,
            auth_extended: true,
            auth_legacy: false,
        }
    }

    fn assert_fixed_point(text: &str, rules: RuleSet, want: &str) {
        assert_eq!(scrub(text, rules), want, "{rules:?} on {text:?}");
        assert_eq!(
            scrub(want, rules),
            want,
            "two-call fixed point failed for {rules:?} on {text:?}"
        );
        assert_eq!(
            scrub_log_text_once(want, rules).as_ref(),
            want,
            "one-round fixed point failed for {rules:?} on {text:?}"
        );
    }

    fn assert_unchanged(text: &str, rules: RuleSet) {
        assert_eq!(scrub(text, rules), text, "{rules:?} on {text:?}");
        let once = scrub_log_text_once(text, rules);
        assert_eq!(once.as_ref(), text, "{rules:?} on {text:?}");
        assert!(
            matches!(once, Cow::Borrowed(_)),
            "{rules:?} on {text:?} must stay borrowed"
        );
    }

    #[test]
    fn prose_tail_rejection_stays_consistent_across_candidate_scopes() {
        let text = "!! Bearer tok12345678";
        let anchors = PreservedAnchors::default();
        let mut memo = AnchorScanMemo::default();
        let expected = {
            let mut fresh = AnchorScanMemo::default();
            prose_tail_clean_end(
                text,
                0,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut fresh,
            )
        };
        assert_eq!(expected, None);
        assert_eq!(
            prose_tail_clean_end(
                text,
                0,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut memo,
            ),
            expected
        );
        assert_eq!(
            prose_tail_clean_end(
                text,
                1,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut memo,
            ),
            expected
        );
        {
            let mut probe = memo.probe_local_state(AnchorProbeMode::Owner);
            assert_eq!(
                prose_tail_clean_end(
                    text,
                    0,
                    BareFrameKind::FlattenedEq,
                    anchors,
                    TailSuffixMode::CredentialAware,
                    &mut probe,
                ),
                expected
            );
        }
        assert_eq!(
            prose_tail_clean_end(
                text,
                0,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut memo,
            ),
            expected
        );
    }

    #[test]
    fn prose_tail_cache_does_not_reuse_backslash_split_starts() {
        let text = r"\\tBearer tok12345678";
        let anchors = PreservedAnchors::default();
        let mut cached = AnchorScanMemo::default();
        assert_eq!(
            prose_tail_clean_end(
                text,
                0,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut cached,
            ),
            Some(text.len())
        );
        for start in [1, 2] {
            let mut fresh = AnchorScanMemo::default();
            let expected = prose_tail_clean_end(
                text,
                start,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut fresh,
            );
            assert_eq!(
                prose_tail_clean_end(
                    text,
                    start,
                    BareFrameKind::FlattenedEq,
                    anchors,
                    TailSuffixMode::CredentialAware,
                    &mut cached,
                ),
                expected,
                "start {start} must not reuse the cached clean tail"
            );
        }
        let mut fresh = AnchorScanMemo::default();
        assert_eq!(
            prose_tail_clean_end(
                text,
                1,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut fresh,
            ),
            None
        );
    }

    #[test]
    fn bare_fail_closed_tail_memo_matches_fresh_scans() {
        for text in [
            r#"key=b\"quoted value\" mid=1\\tail&next=2"#,
            r#"key=b\\\"quoted value\\\" mid=1\\tail&next=2"#,
        ] {
            for stop_at_amp in [false, true] {
                let mut shared = AnchorScanMemo::default();
                for from in 0..text.len() {
                    let mut fresh = AnchorScanMemo::default();
                    let expected = auth_bare_fail_closed_end(text, from, stop_at_amp, &mut fresh);
                    let actual = auth_bare_fail_closed_end(text, from, stop_at_amp, &mut shared);
                    assert_eq!(
                        actual,
                        expected,
                        "from {from} (byte {:?}), stop_at_amp {stop_at_amp}, text {text:?}",
                        text.as_bytes()[from]
                    );
                }
            }
        }
    }

    #[test]
    fn auth_bare_query_value_tail_memo_matches_fresh_scans() {
        for text in [
            r#"a"x&y""#,
            r#"key="quoted value" mid=1&next=2"#,
            r#"a\"x&y\" b&c"#,
            r#"a\\"x&y\\"&z"#,
            r#"key="unclosed & secret tail"#,
            r#"{"hdr": "a\\"x&y\\"", "next": "safe"}"#,
        ] {
            for ascending in [true, false] {
                let mut shared = AnchorScanMemo::default();
                let mut pairs: Vec<(usize, usize)> = Vec::new();
                for start in 0..=text.len() {
                    for end in start..=text.len() {
                        pairs.push((start, end));
                    }
                }
                if !ascending {
                    pairs.reverse();
                }
                for (start, end) in pairs {
                    let mut fresh = AnchorScanMemo::default();
                    let expected_fail_closed =
                        auth_bare_query_value_has_fail_closed_quote(text, start, end, &mut fresh);
                    let actual_fail_closed =
                        auth_bare_query_value_has_fail_closed_quote(text, start, end, &mut shared);
                    assert_eq!(
                        actual_fail_closed, expected_fail_closed,
                        "fail-closed stop at start {start}, end {end}, ascending {ascending}, text {text:?}"
                    );
                    let mut fresh = AnchorScanMemo::default();
                    let expected = auth_bare_query_value_end(text, start, end, &mut fresh);
                    let actual = auth_bare_query_value_end(text, start, end, &mut shared);
                    assert_eq!(
                        actual, expected,
                        "start {start}, end {end}, ascending {ascending}, text {text:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn handoff_tail_cache_isolates_anchor_probe_stop_context() {
        let mut saw_accept = false;
        let mut saw_reject = false;
        for text in ["), key=b) ", r#"), key=b), "k": "v"x-api-key: z"#] {
            let mut memo = AnchorScanMemo::default();
            for query_field in [false, true] {
                let mut fresh_outer = AnchorScanMemo::default();
                let expected_outer =
                    handoff_tail_transition(text, 0, query_field, &mut fresh_outer);
                let mut fresh_probe = AnchorScanMemo::default();
                let expected_probe = {
                    let mut probe = fresh_probe.probe_local_state(AnchorProbeMode::Owner);
                    handoff_tail_transition(text, 0, query_field, &mut probe)
                };
                assert_eq!(
                    handoff_tail_transition(text, 0, query_field, &mut memo),
                    expected_outer,
                    "outer memo must match fresh on {text:?} query_field {query_field}"
                );
                {
                    let mut probe = memo.probe_local_state(AnchorProbeMode::Owner);
                    assert_eq!(
                        handoff_tail_transition(text, 0, query_field, &mut probe),
                        expected_probe,
                        "owner probe must match fresh on {text:?} query_field {query_field}"
                    );
                }
                saw_accept |= expected_outer == TailDecision::Accept
                    || expected_probe == TailDecision::Accept;
                saw_reject |= expected_outer == TailDecision::Reject
                    || expected_probe == TailDecision::Reject;
            }
        }
        assert!(
            saw_accept && saw_reject,
            "the fixed cases must cover both cached Accept and Reject transitions"
        );
    }

    #[test]
    fn active_owner_anchor_handoffs_are_coverage_complete() {
        for (text, want) in [
            (
                "x-api-key: access_token=secret123",
                "x-api-key: access_token=***",
            ),
            ("x-api-key: access_token=prefix secret123", "x-api-key: ***"),
            ("x-api-key: refresh_token=tok1 tok2", "x-api-key: ***"),
            (
                "x-api-key: access_token: prefix secret123",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=\"tok1 secret2\"", "x-api-key: ***"),
            ("x-api-key: access_token=\"tok1\" secret2", "x-api-key: ***"),
            (
                "x-api-key: access_token=\\\"tok1\\\" secret2",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=tok1, k2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1,k2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1;secret2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1\"secret2", "x-api-key: ***"),
            ("x-api-key: access_token=, secret123", "x-api-key: ***"),
            (
                "x-api-key: k1, access_token=prefix secret123",
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1 access_token=prefix secret123",
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1|access_token=prefix secret123",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2 secret3",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2 request failed",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1;refresh_token=t2 secret3",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=tok&secret2", "x-api-key: ***"),
            (
                "x-api-key: access_token=tok&status=200",
                "x-api-key: access_token=***&status=200",
            ),
            (
                "x-api-key: access_token=tok&refresh_token=tok2",
                "x-api-key: access_token=***&refresh_token=***",
            ),
            (
                "x_api_key=access_token=tok&next=1",
                "x_api_key=access_token=***&next=1",
            ),
            (
                "x-api-key: access_token=\"secret123\"",
                "x-api-key: access_token=\"***\"",
            ),
            (
                "x-api-key: access_token=secret123 status=200",
                "x-api-key: access_token=*** status=200",
            ),
            (
                "x-api-key: access_token=secret123, status=200",
                "x-api-key: access_token=***, status=200",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2",
                "x-api-key: access_token=*** refresh_token=***",
            ),
            (
                "x-api-key: access_token=t1 Cookie: sid=secret2",
                "x-api-key: access_token=*** Cookie: ***",
            ),
            (
                "{\"msg\": \"x-api-key: access_token=secret123\", \"next\": \"safe\"}",
                "{\"msg\": \"x-api-key: access_token=***\", \"next\": \"safe\"}",
            ),
            (
                "Authorization: opaque_tok&next=1",
                "Authorization: ***&next=1",
            ),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            (
                "Authorization: access_token=prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: access_token: prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer access_token=prefix secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer access_token=prefix",
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: CustomScheme access_token=prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "Authorization: *** access_token=***",
            ),
            (
                "Authorization: opaque_tok|access_token=tok1 tok2",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok|access_token=tok",
                "Authorization: ***|access_token=***",
            ),
            ("x-api-key: Cookie: \"sid=tok1\" secret2", "x-api-key: ***"),
            (
                "Authorization: Cookie: \"sid=tok1\" secret2",
                "Authorization: ***",
            ),
            ("x-api-key: Cookie: \"sid=tok1\", k2", "x-api-key: ***"),
            (
                "Authorization: Cookie: \\\"sid=tok1\\\" secret2",
                "Authorization: ***",
            ),
            (
                "x-api-key: Cookie: \"sid=a\" access_token=b c",
                "x-api-key: ***",
            ),
            (
                "x-api-key: Cookie: \"sid=tok1\"",
                "x-api-key: Cookie: \"***\"",
            ),
            (
                "Authorization: Cookie: \"sid=tok1\" status=200",
                "Authorization: Cookie: \"***\" status=200",
            ),
            (
                "x-api-key: Cookie: \"sid=a\" access_token=b",
                "x-api-key: Cookie: \"***\" access_token=***",
            ),
            ("x-api-key: Cookie: sid=secret123", "x-api-key: Cookie: ***"),
            (
                "x-api-key: Authorization: Custom secret123",
                "x-api-key: Authorization: ***",
            ),
            (
                "Authorization: x-api-key: secret123",
                "Authorization: x-api-key: ***",
            ),
            (
                "Authorization: Cookie: sid=secret123",
                "Authorization: Cookie: ***",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
            assert!(!scrub(text, RuleSet::ALL).contains("secret"));
        }
    }

    #[test]
    fn active_owner_gating_follows_the_rule_matrix() {
        let cases: &[(&[&str], &str, &str)] = &[
            (
                &["api_key_headers"],
                "x-api-key: Authorization: Custom secret123",
                "x-api-key: ***",
            ),
            (
                &[
                    "api_key_headers",
                    "oauth_tokens",
                    "auth_headers",
                    "auth_headers_extended",
                ],
                "x-api-key: Authorization: Bearer secret123",
                "x-api-key: ***",
            ),
            (
                &["api_key_headers", "cookie_headers"],
                "x-api-key: Cookie: sid=secret123",
                "x-api-key: Cookie: ***",
            ),
            (
                &["api_key_headers", "auth_headers_strict"],
                "x-api-key: Authorization: Bearer secret123",
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                &["auth_headers_strict"],
                "x-api-key: Cookie: sid=secret123",
                "x-api-key: Cookie: sid=secret123",
            ),
            (
                &["auth_headers_strict"],
                "Authorization: Cookie: sid=secret123",
                "Authorization: ***",
            ),
            (
                &["auth_headers_strict"],
                "Authorization: Authorization: Bearer tok",
                "Authorization: Authorization: Bearer ***",
            ),
            (
                &["auth_headers_strict", "cookie_headers"],
                "Authorization: Cookie: sid=secret123",
                "Authorization: Cookie: ***",
            ),
        ];
        for &(names, text, want) in cases {
            let rules = names.iter().fold(RuleSet::EMPTY, |acc, &name| {
                acc | RuleSet::from_name(name).expect("known rule name")
            });
            assert_fixed_point(text, rules, want);
        }
        assert_fixed_point(
            "x-api-key: k1, x-api-key: k2",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***, x-api-key: ***",
        );
        assert_fixed_point(
            "x-api-key: access_token=secret123",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        );
        // Every API-key, OAuth, and Authorization spelling gates the same way
        // under standalone and paired rule selections.
        for name in API_KEY_HEADER_NAMES {
            assert_fixed_point(
                &format!("{name}: secret123"),
                RuleSet::API_KEY_HEADERS,
                &format!("{name}: ***"),
            );
            assert_fixed_point(
                &format!("Authorization: {name}: secret123"),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            );
            assert_fixed_point(
                &format!("Authorization: {name}: secret123"),
                RuleSet::AUTH_HEADERS_STRICT | RuleSet::API_KEY_HEADERS,
                &format!("Authorization: {name}: ***"),
            );
        }
        for name in OAUTH_KEY_NAMES {
            assert_fixed_point(
                &format!("Authorization: {name}=secret"),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            );
            assert_fixed_point(
                &format!("Authorization: {name}=secret"),
                RuleSet::AUTH_HEADERS_STRICT | RuleSet::OAUTH_TOKENS,
                &format!("Authorization: {name}=***"),
            );
        }
        for name in AUTH_HEADER_NAMES {
            assert_fixed_point(
                &format!("{name}: secret123"),
                RuleSet::AUTH_HEADERS_STRICT,
                &format!("{name}: ***"),
            );
            assert_fixed_point(
                &format!("x-api-key: {name}: secret123"),
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            );
            assert_fixed_point(
                &format!("x-api-key: {name}: secret123"),
                RuleSet::API_KEY_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
                &format!("x-api-key: {name}: ***"),
            );
        }
    }

    #[test]
    fn non_strict_default_preserves_prose_after_complete_anchors() {
        for (text, want) in [
            (
                "Authorization: Bearer access_token=tok db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer x-api-key:tok request failed",
                "Authorization: Bearer *** request failed",
            ),
            (
                "Authorization: Bearer access_token=tok",
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
        ] {
            assert_fixed_point(text, RuleSet::DEFAULT, want);
        }
    }

    #[test]
    fn anchor_scan_memo_subsumes_interval_and_failed_chain_floods() {
        let flood = format!("x-api-key: {}{} secret", "access_token=a|".repeat(64), "");
        assert_eq!(
            scrub(&flood, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: ***"
        );
        let nested = format!("x-api-key: {}{}", "access_token=".repeat(64), "tok");
        assert_eq!(
            scrub(&nested, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: access_token=***"
        );
        let chain = format!("x-api-key: {}{} secret", "access_token=t;".repeat(64), "");
        assert_eq!(
            scrub(&chain, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: ***"
        );
        let cookie_chain = format!("x-api-key: {}{}secret", "Cookie: \"sid=a\" ".repeat(32), "");
        assert_eq!(
            scrub(
                &cookie_chain,
                RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS
            ),
            "x-api-key: ***"
        );
        let structural_chain = format!(
            "x-api-key: {}{} secret",
            "access_token=\"a\"}".repeat(400),
            ""
        );
        assert_eq!(
            scrub(
                &structural_chain,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS
            ),
            "x-api-key: ***"
        );
        let quote_chain = format!("x-api-key: {}secret", "access_token=a\"&".repeat(400));
        assert_eq!(
            scrub(
                &quote_chain,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS
            ),
            "x-api-key: ***"
        );
        let mut memo = AnchorScanMemo::default();
        let anchors = PreservedAnchors {
            oauth: true,
            ..PreservedAnchors::default()
        };
        let text = "x-api-key: access_token=a|access_token=b| secret";
        let second_pos = text[12..].find("access_token").expect("second anchor") + 12;
        let first = classify_anchor_at(text, 11).expect("oauth anchor");
        assert!(!is_delegable_anchor_at(
            text, first, anchors, false, &mut memo
        ));
        let second = classify_anchor_at(text, second_pos).expect("second oauth anchor");
        assert!(!is_delegable_anchor_at(
            text, second, anchors, false, &mut memo
        ));
        assert_eq!(
            scrub(text, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: ***"
        );
    }

    #[test]
    fn repeated_two_hop_failures_answer_the_same_as_fresh_candidates() {
        let text = "access_token=t;refresh_token=u secret";
        let first = classify_anchor_at(text, 0).expect("first OAuth anchor");
        let anchors = PreservedAnchors {
            oauth: true,
            ..PreservedAnchors::default()
        };
        let mut memo = AnchorScanMemo::default();
        for _ in 0..3 {
            let mut fresh = AnchorScanMemo::default();
            assert_eq!(
                is_delegable_anchor_at(text, first, anchors, false, &mut memo),
                is_delegable_anchor_at(text, first, anchors, false, &mut fresh)
            );
            assert!(!is_delegable_anchor_at(
                text, first, anchors, false, &mut memo
            ));
        }
    }

    #[test]
    fn quoted_legacy_auth_values_return_the_same_span_repeatedly() {
        // Zero heap allocation for ordinary single-anchor values is proved
        // through the public entry point by tests/redaction_alloc_scaling.rs.
        for text in [
            r#"Authorization: Bearer "secret""#,
            "Authorization: Bearer 'secret'",
            r#"Authorization: Bearer \"secret\""#,
            "Authorization: Bearer Token secret",
            r#"Authorization: Bearer "Token secret""#,
        ] {
            let value_start = text.find("Bearer ").expect("scheme") + "Bearer ".len();
            let mut fresh = AnchorScanMemo::default();
            let expected = legacy_auth_value_span(
                text,
                value_start,
                false,
                false,
                PreservedAnchors::default(),
                &mut fresh,
            );
            assert!(expected.is_some(), "expected legacy span for {text:?}");
            let mut memo = AnchorScanMemo::default();
            for _ in 0..2 {
                assert_eq!(
                    legacy_auth_value_span(
                        text,
                        value_start,
                        false,
                        false,
                        PreservedAnchors::default(),
                        &mut memo,
                    ),
                    expected,
                    "legacy span drifted for {text:?}"
                );
            }
        }
    }

    #[test]
    fn nested_empty_bearer_header_chains_are_recognized_consistently() {
        let text = "'Authorization: Bearer 'Authorization: Bearer ";
        let value_start = text.find("Bearer ").expect("scheme") + "Bearer ".len();
        let mut memo = AnchorScanMemo::default();
        for _ in 0..2 {
            assert!(legacy_quoted_content_is_empty_header_chain(
                text,
                value_start,
                &mut memo
            ));
        }
        let mut fresh = AnchorScanMemo::default();
        assert!(legacy_quoted_content_is_empty_header_chain(
            text,
            value_start,
            &mut fresh
        ));
    }

    #[test]
    fn the_input_limit_sibling_bounds_the_identity_lane_and_answers_owned() {
        let text = "a://u:pw@h";
        let policy = LimitPolicy::Redact("***".to_owned());
        // Unbounded is the existing function, bit for bit.
        assert_eq!(
            scrub_log_text_with_limit(text, RuleSet::DEFAULT, None, &LimitPolicy::Throw)
                .expect("unbounded"),
            scrub_log_text(text, RuleSet::DEFAULT)
        );
        // The cap is enforced before the chain, so the identity lane (an empty
        // selection) refuses rather than echoing the text back.
        let error = scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(4), &LimitPolicy::Throw)
            .expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
        assert_eq!(
            scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(text.chars().count()), &policy)
                .expect("fits the cap")
                .into_owned(),
            text
        );
        let answer = scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(4), &policy)
            .expect("the policy answers");
        assert!(
            matches!(answer, Cow::Owned(_)),
            "an unread input is never borrowed"
        );
        assert_eq!(answer, "***");
    }

    #[test]
    fn the_token_query_family_masks_under_the_extended_set() {
        // The evidenced `_token` family: `access_token=` is the canonical
        // CWE-598 leak shape, `refresh_token=`/`oauth_token=`/`auth_token=`
        // its OAuth and session siblings, and `session_token=`,
        // `aws_session_token=`, `bearer_token=` the cloud spellings.
        assert_eq!(
            scrub(
                "https://idp.example.com/sso?client_id=abc&access_token=supersecret123",
                RuleSet::ALL
            ),
            "https://idp.example.com/sso?client_id=abc&access_token=***"
        );
        assert_eq!(
            scrub(
                "https://x/?refresh_token=rt99&oauth_token=ot77",
                RuleSet::ALL
            ),
            "https://x/?refresh_token=***&oauth_token=***"
        );
        assert_eq!(
            scrub("https://x/?auth_token=at55", RuleSet::ALL),
            "https://x/?auth_token=***"
        );
        assert_eq!(
            scrub(
                "https://x/?session_token=st1&aws_session_token=st2",
                RuleSet::ALL
            ),
            "https://x/?session_token=***&aws_session_token=***"
        );
    }

    #[test]
    fn log_presets_name_the_union_of_their_rule_bits() {
        assert_eq!(RuleSet::from_preset("default"), Some(RuleSet::DEFAULT));
        assert_eq!(RuleSet::from_preset("all"), Some(RuleSet::ALL));
        // A preset is a selection, never a rule name, so the two spellings
        // cannot silently shadow each other.
        for preset in ["default", "all"] {
            assert_eq!(RuleSet::from_name(preset), None, "{preset}");
        }
        for alias in ["none", "structured", "rules", ""] {
            assert_eq!(RuleSet::from_preset(alias), None, "{alias}");
        }
        let union = |rules: &[LogRule]| {
            rules
                .iter()
                .fold(RuleSet::EMPTY, |set, rule| set | RuleSet::from_rule(*rule))
        };
        assert_eq!(union(&LogRule::ALL[..11]), RuleSet::DEFAULT);
        assert_eq!(union(LogRule::ALL), RuleSet::ALL);
    }

    #[test]
    fn lane_spans_merge_start_end_lane_order_and_drop_exact_duplicates() {
        let first: &[(usize, usize)] = &[(0, 3), (4, 6)];
        let second: &[(usize, usize)] = &[(0, 5), (4, 6)];
        let third: &[(usize, usize)] = &[(1, 2)];
        assert_eq!(
            merge_lane_spans(&[first, second, third]),
            vec![(0, 5), (0, 3), (1, 2), (4, 6)]
        );
        assert_eq!(merge_lane_spans(&[]), Vec::<(usize, usize)>::new());
        // A single non-empty owned lane is returned from its own buffer.
        let single = vec![(1, 3), (5, 8)];
        let expected = single.clone();
        assert_eq!(merge_owned_lane_spans(vec![Vec::new(), single]), expected);
    }

    #[test]
    fn preset_spans_fuse_each_lane_once_and_contain_the_single_rule_spans() {
        // A text every family fires somewhere in.
        let text = "postgres://u:pw@h/db\nDETAIL: row\n\
                    Authorization: Bearer abcdef123456\n\
                    Proxy-Authorization: Basic dXNlcjpwYXNz\n\
                    Cookie: sid=abc; theme=dark\n\
                    access_token=abc\n\
                    eyJabcdefghij.eyJabcdefghij.abcdefghij\n\
                    ?X-Amz-Signature=abcdef&password=p1\n\
                    host=h password=p2 AKIAABCDEFGHIJKLMNOP\n\
                    -----BEGIN PRIVATE KEY-----\nabc\n\
                    https://token@host key=abc";
        let spans = RuleSet::ALL.spans(text);
        assert!(!spans.is_empty());
        assert!(spans.windows(2).all(|pair| pair[0].0 <= pair[1].0));
        assert!(
            spans.windows(2).all(|pair| pair[0] != pair[1]),
            "exact duplicates are reported once: {spans:?}"
        );
        assert!(
            spans
                .iter()
                .all(|&(start, end)| start <= end && end <= text.len())
        );
        // The fused lanes are the same scanners the single rules run, so every
        // single-rule span survives inside (or as) a preset span. The widest
        // userinfo mode and the combined conninfo pass can only widen.
        for &rule in LogRule::ALL {
            for (start, end) in RuleSet::from_rule(rule).spans(text) {
                assert!(
                    spans.iter().any(|&(outer_start, outer_end)| {
                        outer_start <= start && end <= outer_end
                    }),
                    "{rule:?}: ({start}, {end}) not covered by {spans:?}"
                );
            }
        }
        // Adjacent lanes stay distinct: the userinfo mask ends where the
        // escaped-newline DETAIL deletion starts, so one splice emits two
        // replacement runs.
        let divergent = "https://u:p@h\\nDETAIL:secret";
        assert_eq!(
            RuleSet::ALL.spans(divergent),
            vec![(8, 13), (13, 28)],
            "the single-stage report keeps adjacent spans separate"
        );
        // Both auth grammars report the same value span on this header, and
        // the merge emits it once.
        let shared = "Proxy-Authorization: Basic dXNlcjpwYXNz";
        let auth = RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED;
        assert_eq!(
            RuleSet::from_rule(LogRule::AuthHeaders).spans(shared),
            RuleSet::from_rule(LogRule::AuthHeadersExtended).spans(shared)
        );
        assert_eq!(auth.spans(shared), vec![(27, 39)]);
    }

    #[test]
    fn log_default_and_all_preset_spans_match_scrub_log_text_and_per_family_lanes() {
        fn splice_unioned(text: &str, spans: &[(usize, usize)]) -> String {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for &(start, end) in spans {
                if let Some(last) = merged.last_mut()
                    && start < last.1
                {
                    last.1 = last.1.max(end);
                } else {
                    merged.push((start, end));
                }
            }
            let mut out = String::with_capacity(text.len());
            let mut emitted = 0;
            for (start, end) in merged {
                out.push_str(&text[emitted..start]);
                out.push_str("***");
                emitted = end;
            }
            out.push_str(&text[emitted..]);
            out
        }

        // Representative multi-family fixtures (excluding DETAIL deletion,
        // whose replacement is empty in `scrub_log_text`), plus nested-anchor
        // interactions between auth, userinfo, query, and secret lanes.
        let fixtures = [
            "postgres://u:pw@h/db?api_key=s1&password=p1",
            "Authorization: Bearer abcdef123456 Cookie: sid=abc; theme=dark",
            "Proxy-Authorization: Basic dXNlcjpwYXNz access_token=tok1",
            "eyJabcdefghij.eyJabcdefghij.abcdefghij ?X-Amz-Signature=abcdef",
            "host=h password=p2 AKIAABCDEFGHIJKLMNOP",
            "Bearer status-secret https://token@host key=bare-secret",
            "Authorization: SCRAM-SHA-256 secret123 -----BEGIN PRIVATE KEY-----\nabc",
            "Authorization: Bearer https://'@h",
            "https://u:p@h/path?token=t1&secret=s2",
        ];

        let presets: [(&str, RuleSet, &[&str]); 2] = [
            ("log:default", RuleSet::DEFAULT, &LOG_RULES_DEFAULT_NAMES),
            ("log:all", RuleSet::ALL, LOG_RULES_ALL_NAMES),
        ];

        for (label, rules, names) in presets {
            let active_rules: Vec<LogRule> = names
                .iter()
                .map(|name| LogRule::from_name(name).expect("exported name parses"))
                .collect();
            for text in fixtures {
                let spans = rules.spans(text);
                // Splicing the preset's unioned spans with `***` matches
                // `scrub_log_text` on every non-DETAIL, single-round fixture.
                assert_eq!(
                    splice_unioned(text, &spans),
                    scrub_log_text(text, rules).as_ref(),
                    "{label} vs scrub_log_text on {text:?}"
                );
                // Every individual rule in the preset's exported tuple is
                // covered by the preset's fused spans. Strict and API-key
                // lanes are active-owner gated: standalone they fail closed
                // over foreign anchors that the preset delegates to the
                // owning lanes, so their standalone span is intentionally
                // wider than the preset's own span.
                for &rule in &active_rules {
                    if matches!(rule, LogRule::AuthHeadersStrict | LogRule::ApiKeyHeaders) {
                        continue;
                    }
                    for (start, end) in RuleSet::from_rule(rule).spans(text) {
                        assert!(
                            spans.iter().any(|&(os, oe)| os <= start && end <= oe),
                            "{label} missing {rule:?} span ({start}, {end}) on {text:?}: {spans:?}"
                        );
                    }
                }
            }
        }
        // Opt-in lanes fire under `log:all` and stay untouched under `log:default`.
        let opt_in = "key=bare-secret Bearer status-secret https://token@host";
        assert!(RuleSet::DEFAULT.spans(opt_in).is_empty());
        assert_eq!(RuleSet::ALL.spans(opt_in).len(), 3);
    }

    #[test]
    fn every_log_rule_reports_the_spans_the_chain_splices() {
        assert_eq!(LogRule::ALL.len(), LOG_RULES_ALL_NAMES.len());
        for (index, name) in LOG_RULES_ALL_NAMES.iter().enumerate() {
            assert_eq!(
                LogRule::from_name(name),
                Some(LogRule::ALL[index]),
                "{name}"
            );
        }
        assert_eq!(LogRule::from_name("not_a_rule"), None);
        // One text every rule fires somewhere in.
        let text = "postgres://u:pw@h/db\nDETAIL: row\n\
                    Authorization: Bearer abcdef123456\n\
                    Proxy-Authorization: Basic dXNlcjpwYXNz\n\
                    x-api-key: sk-live-abcdef123456\n\
                    Cookie: sid=abc; theme=dark\n\
                    access_token=abc\n\
                    eyJabcdefghij.eyJabcdefghij.abcdefghij\n\
                    ?X-Amz-Signature=abcdef&password=p1\n\
                    host=h password=p2 AKIAABCDEFGHIJKLMNOP\n\
                    -----BEGIN PRIVATE KEY-----\nabc\n\
                    https://token@host key=abc";
        for &rule in LogRule::ALL {
            let set = RuleSet::from_rule(rule);
            let fired = scrub_log_text(text, set) != text;
            let spans = rule.spans(text);
            assert!(fired, "{rule:?} should fire on the fixture");
            assert!(
                fired == !spans.is_empty(),
                "{rule:?}: spans disagree with the chain"
            );
            assert!(
                spans.windows(2).all(|pair| pair[0].0 <= pair[1].0),
                "{rule:?}: ordered"
            );
        }
    }

    #[test]
    fn detail_lines_drop_content_keep_newline() {
        assert_eq!(
            scrub("duplicate key\nDETAIL:  Key (id)=(9) exists.", RuleSet::ALL),
            "duplicate key\n"
        );
        assert_eq!(
            scrub("duplicate key\r\nDETAIL: v\r\nHINT: x", RuleSet::ALL),
            "duplicate key\r\n\nHINT: x"
        );
        assert_eq!(scrub("\t DETAIL: v\nnext", RuleSet::ALL), "\nnext");
        assert_eq!(scrub("DETAIL: x\ny", RuleSet::ALL), "\ny");
        assert_eq!(scrub("x\nDETAIL: tail", RuleSet::ALL), "x\n");
        assert_eq!(
            scrub("detail: v\nDETAILX: w", RuleSet::ALL),
            "detail: v\nDETAILX: w"
        );
    }

    #[test]
    fn detail_escaped_pinned_edges() {
        assert_eq!(
            scrub(
                "PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')",
                RuleSet::ALL
            ),
            "PostgresError('msg')"
        );
        assert_eq!(
            scrub("PostgresError('msg\\r\\nDETAIL: secret')", RuleSet::ALL),
            "PostgresError('msg')"
        );
        assert_eq!(
            scrub("E('a\\nDETAIL: one\\nDETAIL: two')", RuleSet::ALL),
            "E('a')"
        );
        assert_eq!(
            scrub("E('a\\nDETAIL: Key (x)=('val') exists.')", RuleSet::ALL),
            "E('a')"
        );
        // The fail-closed leg: a delimiter miss scrubs THROUGH END OF LINE —
        // both unterminated cases (no closing quote; real-newline termination
        // without a quote) are subsumed by the bare `$` lookahead leg.
        assert_eq!(scrub("E('a\\nDETAIL: leaks", RuleSet::ALL), "E('a");
        assert_eq!(
            scrub("E('a\\nDETAIL: leaks\nnext", RuleSet::ALL),
            "E('a\nnext"
        );
        // A quote not at end of line is not a terminator either — the run
        // continues past it and the fail-closed leg takes the line end.
        assert_eq!(scrub("E('a\\nDETAIL: v')  tail", RuleSet::ALL), "E('a");
        // The `)`/`]` closer RUN a nested repr ends with (`')` plain,
        // `')])` inside an ExceptionGroup's list, one more `])` per
        // nesting level); a `]` before the quote is payload, consumed.
        assert_eq!(scrub("E('m\\nDETAIL: v')])", RuleSet::ALL), "E('m')])");
        assert_eq!(scrub("E('m\\nDETAIL: v]')", RuleSet::ALL), "E('m')");
        assert_eq!(scrub("E('m\\nDETAIL: v)]')", RuleSet::ALL), "E('m')");
        assert_eq!(scrub("E('m\\nDETAIL: v')])')", RuleSet::ALL), "E('m')");
        // Trailing gutter text inside the payload does not terminate it,
        // and with no quote-closer at EOL the fail-closed leg takes the
        // line end.
        assert_eq!(scrub("E('m\\nDETAIL: v|x", RuleSet::ALL), "E('m");
        // Real tab prefix consumed; literal `\t` is not a prefix.
        assert_eq!(scrub("E('a\\n\tDETAIL: v')", RuleSet::ALL), "E('a')");
        assert_eq!(
            scrub("E('a\\n\\tDETAIL: v')", RuleSet::ALL),
            "E('a\\n\\tDETAIL: v')"
        );
        // Trailing-whitespace and real-newline terminations.
        assert_eq!(
            scrub("E('a\\nDETAIL: v')  \nnext", RuleSet::ALL),
            "E('a')  \nnext"
        );
        assert_eq!(
            scrub("E('a\\nDETAIL: v')\nnext", RuleSet::ALL),
            "E('a')\nnext"
        );
    }

    #[test]
    fn detail_lines_absorb_the_exception_group_gutters() {
        // The `(?:[ \t]*[|+][ \t]*)*` gutter group — one `| `/`+ `
        // layer per ExceptionGroup nesting level.
        assert_eq!(scrub("    +   | DETAIL: row-848", RuleSet::ALL), "");
        assert_eq!(scrub("  | DETAIL: v\nnext", RuleSet::ALL), "\nnext");
        assert_eq!(scrub("+\t+ DETAIL: v", RuleSet::ALL), "");
        assert_eq!(scrub("||DETAIL: v", RuleSet::ALL), "");
        assert_eq!(scrub("\t | \t + DETAIL: v", RuleSet::ALL), "");
        // A header line that is not a DETAIL line is untouched; an interior
        // gutter with no whitespace before it is not a prefix.
        assert_eq!(
            scrub("  | ExceptionGroup: x\n", RuleSet::ALL),
            "  | ExceptionGroup: x\n"
        );
        assert_eq!(scrub("DETAIL: a|b", RuleSet::ALL), "");
        assert_eq!(scrub("x | DETAIL: v", RuleSet::ALL), "x | DETAIL: v");
    }

    #[test]
    fn the_escaped_pass_absorbs_the_exception_group_gutters() {
        // The repr()-flattened twin of the gutter rule: a grouped
        // exception's DETAIL run sits behind the same `| `/`+ ` layers,
        // so the escaped pass must skip them too or the whole run (and
        // the secret it quotes) survives.
        assert_eq!(
            scrub("E('a\\n| | DETAIL: row-848')", RuleSet::ALL),
            "E('a')"
        );
        assert_eq!(scrub("E('a\\n+ DETAIL: v')", RuleSet::ALL), "E('a')");
        assert_eq!(
            scrub(
                "E('a\\n    +   | DETAIL: Key (k)=(v) exists.')",
                RuleSet::ALL
            ),
            "E('a')"
        );
        // The CRLF spelling consumes the `\r` with the separator, the
        // gutter run after it.
        assert_eq!(scrub("E('a\\r\\n  | DETAIL: v')", RuleSet::ALL), "E('a')");
        // A gutter run with no `DETAIL:` behind it is prose, untouched.
        assert_eq!(
            scrub("E('a\\n  | not-a-detail')", RuleSet::ALL),
            "E('a\\n  | not-a-detail')"
        );
    }

    #[test]
    fn userinfo_full_masks_the_whole_userinfo_segment() {
        // The widest mode: every userinfo shape masks whole, `@host` kept.
        for (text, want) in [
            // Passwordless: the token `uri_userinfo` leaves alone.
            ("https://token@host", "https://***@host"),
            ("postgres://user:pass@host", "postgres://***@host"),
            ("https://user:@host", "https://***@host"),
            ("https://:pass@host", "https://***@host"),
            // The last `@` in the authority ends the userinfo (RFC 3986
            // §3.2.1), so an unencoded `@` inside a password masks whole.
            ("https://user@contoso.com:p@ss@host", "https://***@host"),
            (
                "postgresql://worker:hunter2@db/prod",
                "postgresql://***@db/prod",
            ),
            (
                "http://u:p@192.168.1.1:8080/x",
                "http://***@192.168.1.1:8080/x",
            ),
            // The scheme grammar and the `\b` before it are `uri_userinfo`'s.
            ("-st://u:pw@h", "-st://***@h"),
            ("DB+sql-x.9://u:pw@h", "DB+sql-x.9://***@h"),
        ] {
            let masked = scrub(text, RuleSet::URI_USERINFO_FULL);
            assert_eq!(masked, want, "{text:?}");
            assert_eq!(
                scrub(&masked, RuleSet::URI_USERINFO_FULL),
                masked,
                "{text:?} is a fixed point"
            );
        }
    }

    #[test]
    fn userinfo_full_leaves_authorities_without_userinfo_bytes_alone() {
        // Empty and colon-only userinfo carry no credential bytes; a text
        // with no `@` in its authority is a host (or `host:port`), never
        // userinfo; `@` in a path, query, or fragment is not authority text.
        for text in [
            "https://@host",
            "https://:@host",
            "https://example.com",
            "https://example.com:8080/api",
            "mailto:a@b",
            "https://host/path/alice@example.com",
            "https://host?email=alice@example.com",
            "https://host#section@2",
            "a://u/v:pw@h",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "a://u:pw host",
            "a://u:p/q@h",
            "1st://u:pw@h",
            "0https://u:pw@h",
            "_https://u:pw@h",
            "plain text",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::URI_USERINFO_FULL),
                    Cow::Borrowed(_)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn userinfo_full_fails_closed_on_authority_inline_escaped_detail() {
        // The marker is never an independent match anchor: it truncates the
        // mask only after a real candidate, and the mask then runs THROUGH
        // it (fail-closed: text after an `@` may be a password tail).
        for (text, want) in [
            (
                "postgres://user:secret\\nDETAIL:connection refused",
                "postgres://***\\nDETAIL:connection refused",
            ),
            ("https://u:p@ss\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://token@h\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://:pass\\r\\nDETAIL:x", "https://***\\r\\nDETAIL:x"),
            (
                "https://u:p\\n    +   | DETAIL:x",
                "https://***\\n    +   | DETAIL:x",
            ),
        ] {
            let masked = scrub(text, RuleSet::URI_USERINFO_FULL);
            assert_eq!(masked, want, "{text:?}");
            assert_eq!(
                scrub(&masked, RuleSet::URI_USERINFO_FULL),
                masked,
                "{text:?}"
            );
        }
        // No candidate before the marker: a host, an empty userinfo, and an
        // empty username plus password are not credentials, so the marker
        // cannot create a mask out of them.
        for text in [
            "https://example.com\\nDETAIL:x",
            "https://@host\\nDETAIL:x",
            "https://:\\nDETAIL:x",
            "https://::\\nDETAIL:x",
            "https://:@host\\nDETAIL:x",
            "https://example.com:8080/api\\nDETAIL:x",
        ] {
            assert_eq!(scrub(text, RuleSet::URI_USERINFO_FULL), text, "{text:?}");
        }
    }

    #[test]
    fn userinfo_full_and_userinfo_fuse_into_one_widest_mode_pass() {
        let text = "https://token@h postgres://u:pw@db/x";
        let widest = scrub(text, RuleSet::URI_USERINFO_FULL);
        assert_eq!(widest, "https://***@h postgres://***@db/x");
        assert_eq!(
            scrub(text, RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL),
            widest,
            "the password-only rule does not narrow the widest mode"
        );
        assert_eq!(
            LogRule::UriUserinfoFull.spans(text),
            vec![(8, 13), (27, 31)],
            "the per-rule spans agree with the chain"
        );
        // Order-independent, and byte-identical to the file's own output.
        for rules in [
            RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL | RuleSet::ALL,
        ] {
            assert_eq!(scrub(text, rules), widest);
        }
    }

    #[test]
    fn userinfo_full_pinned_edges() {
        assert_eq!(
            scrub(
                "redact https://user:hunter2@db/app now",
                RuleSet::URI_USERINFO_FULL
            ),
            "redact https://***@db/app now"
        );
        assert_eq!(
            scrub("a://u:p@h://u2:p2@h2", RuleSet::URI_USERINFO_FULL),
            "a://***@h://***@h2"
        );
        assert_eq!(
            scrub("a://u:abc://u2:p2@h2", RuleSet::URI_USERINFO_FULL),
            "a://u:abc://***@h2"
        );
        // A nested `scheme://userinfo@host` inside the first authority is
        // its own scheme: the full mode masks its userinfo too, where the
        // password-only mode needs a `:` before the terminator.
        assert_eq!(
            scrub("a://u:p://q@h", RuleSet::URI_USERINFO_FULL),
            "a://u:p://***@h"
        );
        assert_eq!(
            scrub("\u{093e}https://u:pw@h", RuleSet::URI_USERINFO_FULL),
            "\u{093e}https://***@h"
        );
        // The `@` flood stays linear and converges in one round.
        let flood = format!("postgresql://{}@host/db", "@".repeat(4_000));
        assert_eq!(
            scrub(&flood, RuleSet::URI_USERINFO_FULL),
            "postgresql://***@host/db"
        );
    }

    #[test]
    fn userinfo_pinned_edges() {
        assert_eq!(
            scrub("postgresql://worker:hunter2@db/prod", RuleSet::URI_USERINFO),
            "postgresql://worker:***@db/prod"
        );
        assert_eq!(
            scrub("postgresql://:SECRET@host/db", RuleSet::URI_USERINFO),
            "postgresql://:***@host/db"
        );
        assert_eq!(scrub("a://u:p@ss@h", RuleSet::URI_USERINFO), "a://u:***@h");
        assert_eq!(
            scrub("postgresql://user:p@ss@host/db", RuleSet::URI_USERINFO),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            scrub("postgresql://user:@hunter2@host/db", RuleSet::URI_USERINFO),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            scrub("postgresql://user:@@host/db", RuleSet::URI_USERINFO),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            scrub("postgresql://:@SECRET@host/db", RuleSet::URI_USERINFO),
            "postgresql://:***@host/db"
        );
        // Authority terminators (`/`, `?`, `#`, whitespace) keep path/query/
        // fragment `@` outside userinfo.
        assert_eq!(
            scrub(
                "postgresql://user:pass@host/path/alice@example.com",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user:***@host/path/alice@example.com"
        );
        assert_eq!(
            scrub(
                "postgresql://user:pass@host?email=alice@example.com",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user:***@host?email=alice@example.com"
        );
        assert_eq!(
            scrub(
                "postgresql://user:pass@host#section@2",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user:***@host#section@2"
        );
        assert_eq!(
            scrub("a://u:p@h://u2:p2@h2", RuleSet::URI_USERINFO),
            "a://u:***@h://u2:***@h2"
        );
        assert_eq!(
            scrub("a://u:abc://u2:p2@h2", RuleSet::URI_USERINFO),
            "a://u:abc://u2:***@h2"
        );
        assert_eq!(scrub("a://u:p:q@h", RuleSet::URI_USERINFO), "a://u:***@h");
        assert_eq!(
            scrub("postgresql://user:p@ss:word@host", RuleSet::URI_USERINFO),
            "postgresql://user:***@host"
        );
        // Email-shaped usernames (`@` inside the username before `:`).
        assert_eq!(
            scrub(
                "postgresql://user@contoso.com:pass@host/db",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user@contoso.com:***@host/db"
        );
        assert_eq!(
            scrub(
                "postgresql://user@tenant:p@ss@host/db",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user@tenant:***@host/db"
        );
        assert_eq!(
            scrub("-st://u:pw@h", RuleSet::URI_USERINFO),
            "-st://u:***@h"
        );
        // No matches: empty password, digit-led run, word char before,
        // email-shaped user without password (`user@host:port`), or authority
        // terminator (`/`, `?`, `#`) before `:` or `@`.
        for text in [
            "postgresql://user:@host/db",
            "https://user@example.com:443",
            "1st://u:pw@h",
            "0https://u:pw@h",
            "éhttps://u:pw@h",
            "_https://u:pw@h",
            "a://u/v:pw@h",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "a://u\u{a0}v:pw@h",
            "a://u\x1cv:pw@h",
            "a://u:pw host",
            "a://u:p://q@h",
            "a://u:p/q@h",
            "a://u:p?q@h",
            "a://u:p#q@h",
        ] {
            assert_eq!(scrub(text, RuleSet::URI_USERINFO), text, "{text:?}");
        }
        // The demote seam: a mark before the scheme IS a boundary.
        assert_eq!(
            scrub("\u{093e}https://u:pw@h", RuleSet::URI_USERINFO),
            "\u{093e}https://u:***@h"
        );
        // Uppercase/IP/port shape: host grammar is untouched by the mask.
        assert_eq!(
            scrub("http://u:p@192.168.1.1:8080/x", RuleSet::URI_USERINFO),
            "http://u:***@192.168.1.1:8080/x"
        );
        // Adversarial `@` flood stays linear and converges in one round.
        let flood = format!("postgresql://u:{}host/db", "@".repeat(4_000));
        let masked = scrub(&flood, RuleSet::URI_USERINFO);
        assert_eq!(masked, "postgresql://u:***@host/db");
        assert_eq!(scrub(&masked, RuleSet::URI_USERINFO), masked);
    }

    /// Log-line shapes a bare origin leaves untouched under the password and
    /// widest userinfo modes: with no `:` before a log delimiter, or with a
    /// hard terminator at the frame boundary, there is no userinfo candidate.
    const AUTHORITY_DELIMITER_UNCHANGED: &[&str] = &[
        "url=https://example.test&email=ada@example.test",
        "url=https://example.test;email=ada@example.test",
        "url=https://example.test,email=ada@example.test",
        "https://example.test&email=ada@example.test",
        "url=https://example.test&ts=10:00:00&email=ada@example.test",
        "url=https://example.test;ts=10:00:00;email=ada@example.test",
        "{\"url\":\"https://example.test\",\"email\":\"ada@example.test\"}",
        "{\"url\":\"https://example.test:8080\",\"email\":\"ada@example.test\"}",
        "{'url':'https://example.test','email':'ada@example.test'}",
        "https://[::1]:8080\\nDETAIL:x",
        "https://token&x@host",
        "a://user&name:pass@host",
        "a://user;name:pass@host",
        "a://user,name:pass@host",
        "a://u'x:y@h",
        "a://u(x:y@h",
        "a://u)x:y@h",
        "pg://u&x:hunter2\\nDETAIL:y@h",
    ];

    /// The delimiter matrix's selected-mode outcomes: password sub-delimiters
    /// and unencoded `@` mask whole, the full and passwordless tokens mask
    /// before a log field, and the passwordless lane spares a passworded IPv6
    /// authority.
    const AUTHORITY_DELIMITER_OUTCOMES: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "postgres://user:p&ss;w=d@host",
            "postgres://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "postgres://user:p@ss&word@host",
            "postgres://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "postgresql://user@contoso.com:p&ss@host",
            "postgresql://user@contoso.com:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "postgres://user:p'q,r(s)t@host",
            "postgres://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "http://u:p@[::1]:8080/x",
            "http://u:***@[::1]:8080/x",
        ),
        (
            RuleSet::URI_USERINFO,
            "{\"dsn\":\"postgres://u:pw@db\",\"email\":\"ada@example.test\"}",
            "{\"dsn\":\"postgres://u:***@db\",\"email\":\"ada@example.test\"}",
        ),
        (
            RuleSet::URI_USERINFO,
            "<https://u:pw@h> <mailto:ada@example.test>",
            "<https://u:***@h> <mailto:ada@example.test>",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "postgres://user:p&ss;w=d@host",
            "postgres://***@host",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "postgres://user:p@ss&word@host",
            "postgres://***@host",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://token@host&email=ada@example.test",
            "https://***@host&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "http://u:p@[::1]:8080/x",
            "http://***@[::1]:8080/x",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "https://token@host&email=ada@example.test",
            "https://***@host&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "http://u:p@[::1]:8080/x",
            "http://u:p@[::1]:8080/x",
        ),
        // Earlier `@` before an unencoded Tier 1 framing character: the scan
        // stops at `[`, so only the prefix before the earlier `@` masks.
        (
            RuleSet::URI_USERINFO,
            "postgres://svc:Xk9@m2[Qz@db.internal/prod",
            "postgres://svc:***@m2[Qz@db.internal/prod",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "postgres://svc:Xk9@m2[Qz@db.internal/prod",
            "postgres://***@m2[Qz@db.internal/prod",
        ),
        (
            RuleSet::DEFAULT,
            "postgres://svc:Xk9@m2[Qz@db.internal/prod",
            "postgres://svc:***@m2[Qz@db.internal/prod",
        ),
        // Pre-colon log delimiter preempts an escaped `DETAIL:` boundary;
        // post-colon log delimiter stays inside the password and does not.
        (
            RuleSet::URI_USERINFO,
            "pg://u&x:hunter2\\nDETAIL:y@h",
            "pg://u&x:hunter2\\nDETAIL:y@h",
        ),
        (
            RuleSet::DEFAULT,
            "pg://u&x:hunter2\\nDETAIL:y@h",
            "pg://u&x:hunter2",
        ),
        (
            RuleSet::ALL,
            "pg://u&x:hunter2\\nDETAIL:y@h",
            "pg://u&x:hunter2",
        ),
        (
            RuleSet::URI_USERINFO,
            "pg://u:hunter2&x\\nDETAIL:y@h",
            "pg://u:***\\nDETAIL:y@h",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "pg://u:hunter2&x\\nDETAIL:y@h",
            "pg://***\\nDETAIL:y@h",
        ),
        (
            RuleSet::DEFAULT,
            "pg://u:hunter2&x\\nDETAIL:y@h",
            "pg://u:***",
        ),
        (RuleSet::ALL, "pg://u:hunter2&x\\nDETAIL:y@h", "pg://***"),
    ];

    /// The shapes a bare ported origin can carry and still stop at the glued
    /// `key=` log field: the host forms the canonical-port boundary accepts
    /// (dotted name, IPv4, single label, underscore), every post-port
    /// delimiter, a timestamped middle field, an empty value, a doubled `=`,
    /// and a key body carrying every accepted key character.
    const AUTHORITY_PORT_BOUNDARY_UNCHANGED: &[&str] = &[
        "url=https://example.test:8080&email=ada@example.test",
        "url=https://example.test:8080;email=ada@example.test",
        "url=https://example.test:8080,email=ada@example.test",
        "url=https://127.0.0.1:8080&email=ada@example.test",
        "url=https://localhost:8080;email=ada@example.test",
        "url=https://pg_primary:5432,email=ada@example.test",
        "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
        "url=https://example.test:8080&a=&email=ada@example.test",
        "url=https://example.test:8080&op==1&email=ada@example.test",
        "url=https://example.test:8080&_x=1&email=ada@example.test",
        "url=https://example.test:8080&a.b-c_d=1&email=ada@example.test",
    ];

    /// Port spellings the boundary reads as a canonical port.
    const AUTHORITY_PORT_BOUNDARY_PORTS: &[&str] = &["1", "80", "443", "5432", "65535"];

    /// Port spellings that are password bytes, not a canonical port: zero,
    /// leading zeros, out-of-range values, and a too-long digit run. They keep
    /// the fail-closed whole mask.
    const PASSWORD_SHAPED_PORTS: &[&str] = &["0", "00", "007", "08080", "65536", "99999", "100000"];

    /// Near-miss and disclosed-ambiguity outcomes: invalid hosts and tails,
    /// ported passworded DSNs, and passwords carrying `@` keep their whole
    /// mask; the two ambiguities keep their specified per-mode outcomes; and
    /// percent-encoding the delimiter restores the credential reading.
    const AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "url=https://:8080&email=ada@example.test",
            "url=https://:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://user@:8080&email=ada@example.test",
            "url=https://user@:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://.:8080&email=ada@example.test",
            "url=https://.:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://-:8080&email=ada@example.test",
            "url=https://-:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://user+tag:8080&email=ada@example.test",
            "url=https://user+tag:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://a$b:8080&email=ada@example.test",
            "url=https://a$b:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://example.test:8080&=ada@example.test",
            "url=https://example.test:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://example.test:8080&1=2@host",
            "url=https://example.test:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://example.test:8080&ada@example.test",
            "url=https://example.test:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
            "dsn=postgres://user:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
            "dsn=postgres://***@example.test",
        ),
        // A password carrying `@` keeps the whole mask: the authority's first
        // colon is followed by `p`, so the canonical-port rule never arms.
        (
            RuleSet::URI_USERINFO,
            "https://u:p@ss:8080&k=v@host",
            "https://u:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "https://user:p@S3CRET:8080&k=v@host",
            "https://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "https://user:8080@host",
            "https://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user:8080@host",
            "https://***@host",
        ),
        // Disclosed ambiguity: a port-shaped password before a `key=` field
        // reads as a bare origin, so every userinfo mode leaves it alone.
        (
            RuleSet::URI_USERINFO,
            "https://user:8080&email=ada@example.test",
            "https://user:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user:8080&email=ada@example.test",
            "https://user:8080&email=ada@example.test",
        ),
        // Percent-encoding the delimiter restores the mask in both ambiguities.
        (
            RuleSet::URI_USERINFO,
            "https://user:8080%26email=ada@example.test",
            "https://user:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user@contoso.com:8080%26email=ada@example.test",
            "https://***@example.test",
        ),
    ];

    /// A ported passwordless authority: the password-only lane spares it, the
    /// wider lanes mask the token and keep `@host:port` plus the log field.
    const AUTHORITY_PORTED_USERINFO_OUTCOMES: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "https://token@host:8080&email=ada@example.test",
            "https://token@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::DEFAULT,
            "https://token@host:8080&email=ada@example.test",
            "https://token@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::ALL,
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        // The boundary leaves a `key=` field to the conninfo lane, so the
        // presets still mask a credential-shaped value after the port.
        (
            RuleSet::DEFAULT,
            "https://example.test:8080&key=1@h",
            "https://example.test:8080&key=***",
        ),
        (
            RuleSet::ALL,
            "https://example.test:8080&key=1@h",
            "https://example.test:8080&key=***",
        ),
        // Disclosed ambiguity: an email-shaped username before a port is
        // lexically a passwordless token, so the wider lanes mask it.
        (
            RuleSet::URI_USERINFO,
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://user@contoso.com:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://***@contoso.com:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://***@contoso.com:8080&email=ada@example.test",
        ),
        // The last `@` before the first colon ends the userinfo, so a
        // multi-`@` username masks whole up to that earlier `@`.
        (
            RuleSet::URI_USERINFO_FULL,
            "https://a@b@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        // Escaped `DETAIL:` retains precedence over the widened authority.
        (
            RuleSet::URI_USERINFO,
            "https://token@host:8080&email=ada@example.test\\nDETAIL:x",
            "https://token@host:***\\nDETAIL:x",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://token@host:8080&email=ada@example.test\\nDETAIL:x",
            "https://***\\nDETAIL:x",
        ),
    ];

    /// The retained fail-closed shapes: a compact single-quoted repr of a
    /// ported URL masks to the last `@`. Its `'` is a log delimiter only before
    /// the first `:`, and the post-port delimiter set is strictly `&`, `;`, and
    /// `,`, so the boundary does not arm and the tail masks whole.
    const AUTHORITY_DELIMITER_FAIL_CLOSED: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "{'url':'https://example.test:8080','email':'ada@example.test'}",
            "{'url':'https://example.test:***@example.test'}",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "{'url':'https://example.test:8080','email':'ada@example.test'}",
            "{'url':'https://***@example.test'}",
        ),
    ];

    /// Passwords carrying an RFC 3986-illegal unencoded framing character
    /// before any `@`: the authority ends at that character, so the credential
    /// stays unmasked unless the character is percent-encoded (JSON escaping
    /// like `\"` does not percent-encode `"` for the URI scanner). Includes
    /// one unpaired row per Tier 1 framing character (`[ ] { } < > "`) so
    /// every member of the framing set is individually exercised.
    const FRAMING_CHARACTER_PASSWORD_TEXTS: &[&str] = &[
        "postgres://user:p[a]ss@host",
        "postgres://user:p{a}ss@host",
        "postgres://user:p\"q@host",
        "postgres://user:p<q>ss@host",
        "postgres://user:p[qss@host",
        "postgres://user:p]qss@host",
        "postgres://user:p{qss@host",
        "postgres://user:p}qss@host",
        "postgres://user:p<qss@host",
        "postgres://user:p>qss@host",
        "postgres://user:p\"qss@host",
        "{\"dsn\":\"postgres://svc:Xk9\\\"m2@db.internal/prod\"}",
    ];

    #[test]
    fn authority_log_delimiters_end_a_bare_origin_before_a_log_field() {
        // A bare URL followed by a query, semicolon, or comma field no longer
        // swallows that field's `@`, so the contact-email pass receives the
        // whole address. The `[` of an IPv6 host and the `"`/`}` of a JSON
        // frame or a portless repr stop at the frame boundary, so those shapes
        // are untouched too.
        for &text in AUTHORITY_DELIMITER_UNCHANGED {
            for rules in [RuleSet::URI_USERINFO, RuleSet::URI_USERINFO_FULL] {
                assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
            }
        }
    }

    #[test]
    fn authority_delimiters_hold_each_selected_modes_outcome() {
        // The password scan stops only at a hard terminator, so every RFC 3986
        // sub-delimiter, an unencoded `@`, and a framed or bracketed tail
        // redact whole with no partial password or email local part left
        // behind; the full and passwordless lanes mask their token and spare
        // what belongs to a sibling mode.
        for &(rules, text, want) in AUTHORITY_DELIMITER_OUTCOMES {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
    }

    #[test]
    fn authority_grammar_fails_toward_masking_a_colon_bearing_tail() {
        // Retained disclosure: a compact single-quoted repr of a ported URL has
        // no hard terminator before the field, and its `'` is a log delimiter
        // only before the first `:`; after the canonical port the delimiter set
        // is strictly `&`, `;`, and `,`, so the boundary never arms and the
        // mask runs to the last `@` instead of leaving a partial password. The
        // double-quoted JSON frame and the portless repr in
        // `AUTHORITY_DELIMITER_UNCHANGED` carry a hard terminator or a
        // pre-colon delimiter before the field and stop cleanly.
        for &(rules, text, want) in AUTHORITY_DELIMITER_FAIL_CLOSED {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
    }

    #[test]
    fn authority_port_boundary_stops_a_bare_origin_at_a_glued_log_field() {
        // A canonical port followed immediately by `&`, `;`, or `,` and a
        // `key=` field is a glued log field, not a password, so every userinfo
        // mode and the presets leave the field's `@` for the contact-email pass.
        for &text in AUTHORITY_PORT_BOUNDARY_UNCHANGED {
            for rules in [
                RuleSet::URI_USERINFO,
                RuleSet::URI_USERINFO_FULL,
                RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ] {
                assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
            }
        }
    }

    #[test]
    fn authority_port_boundary_accepts_only_canonical_ports() {
        for &port in AUTHORITY_PORT_BOUNDARY_PORTS {
            let text = format!("url=https://example.test:{port}&email=ada@example.test");
            for rules in [
                RuleSet::URI_USERINFO,
                RuleSet::URI_USERINFO_FULL,
                RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ] {
                assert_eq!(scrub(&text, rules), text, "{text:?} {rules:?}");
            }
        }
        // Zero, leading zeros, out-of-range values, and a too-long run are
        // password bytes, so the authority keeps the fail-closed whole mask.
        for &port in PASSWORD_SHAPED_PORTS {
            let text = format!("url=https://example.test:{port}&email=ada@example.test");
            assert_eq!(
                scrub(&text, RuleSet::URI_USERINFO),
                "url=https://example.test:***@example.test",
                "{text:?}"
            );
            assert_eq!(
                scrub(&text, RuleSet::URI_USERINFO_FULL),
                "url=https://***@example.test",
                "{text:?}"
            );
            assert_eq!(
                scrub(&text, RuleSet::DEFAULT),
                "url=https://example.test:***@example.test",
                "{text:?}"
            );
            assert_eq!(
                scrub(&text, RuleSet::ALL),
                "url=https://***@example.test",
                "{text:?}"
            );
        }
    }

    #[test]
    fn authority_port_boundary_preserves_near_miss_and_ambiguity_outcomes() {
        // Invalid hosts and tails, a ported passworded DSN, and a password
        // carrying `@` keep the whole mask. The two disclosed ambiguities have
        // their own per-mode outcomes, and percent-encoding restores masking.
        for &(rules, text, want) in AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
    }

    #[test]
    fn authority_port_boundary_masks_a_ported_passwordless_token() {
        // The password-only lane spares a passwordless authority, and the
        // wider lanes must not let the field's later `@` skip the token: the
        // boundary records the `@` before the port as the userinfo end.
        for &(rules, text, want) in AUTHORITY_PORTED_USERINFO_OUTCOMES {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
        // The same across `;` and `,`, which the wider lanes must also keep out
        // of the token.
        for field in ['&', ';', ','] {
            let text = format!("https://token@host:8080{field}email=ada@example.test");
            let want = format!("https://***@host:8080{field}email=ada@example.test");
            for rules in [
                RuleSet::URI_USERINFO_FULL,
                RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::ALL,
            ] {
                assert_eq!(scrub(&text, rules), want, "{text:?} {rules:?}");
            }
        }
    }

    #[test]
    fn an_unencoded_framing_character_in_a_password_needs_percent_encoding() {
        // The Tier 1 framing characters are RFC 3986-illegal inside userinfo,
        // so the fail-safe boundary keeps an IPv6 host from reading as
        // userinfo at the cost of leaving such a password unmasked. Encoding
        // the character restores the mask.
        for &text in FRAMING_CHARACTER_PASSWORD_TEXTS {
            for rules in [
                RuleSet::URI_USERINFO,
                RuleSet::URI_USERINFO_FULL,
                RuleSet::DEFAULT,
            ] {
                assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
            }
        }
        assert_eq!(
            scrub("postgres://user:p%5Ba%5Dss@host", RuleSet::URI_USERINFO),
            "postgres://user:***@host"
        );
    }

    #[test]
    fn userinfo_modes_reach_stable_public_values_over_the_delimiter_matrix() {
        // Every individual userinfo mode (`URI_USERINFO`, `URI_USERINFO_FULL`,
        // `URI_USERINFO_PASSWORDLESS`) and any widest-mode combination carrying
        // `URI_USERINFO_FULL` settles in a single round over the delimiter
        // matrix (`public == once`, and one more round is a value fixed point).
        // Only the fused password-plus-passwordless selection without
        // `URI_USERINFO_FULL` needs a second bounded round on the escaped
        // `DETAIL:` case, where round 1's password mask exposes the leading
        // token for round 2's passwordless scan.
        let fused_password_and_passwordless =
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS;
        let mut texts: Vec<String> = AUTHORITY_DELIMITER_UNCHANGED
            .iter()
            .map(|text| (*text).to_owned())
            .collect();
        texts.extend(
            AUTHORITY_DELIMITER_OUTCOMES
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        texts.extend(
            AUTHORITY_DELIMITER_FAIL_CLOSED
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        texts.extend(
            FRAMING_CHARACTER_PASSWORD_TEXTS
                .iter()
                .map(|t| (*t).to_owned()),
        );
        texts.extend(
            AUTHORITY_PORT_BOUNDARY_UNCHANGED
                .iter()
                .map(|t| (*t).to_owned()),
        );
        texts.extend(
            AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        texts.extend(
            AUTHORITY_PORTED_USERINFO_OUTCOMES
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        for &port in AUTHORITY_PORT_BOUNDARY_PORTS
            .iter()
            .chain(PASSWORD_SHAPED_PORTS)
        {
            texts.push(format!(
                "url=https://example.test:{port}&email=ada@example.test"
            ));
        }
        for rules in [
            RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS,
        ] {
            for text in &texts {
                let public = scrub_log_text(text, rules);
                assert_eq!(
                    scrub_log_text(public.as_ref(), rules),
                    public,
                    "{text:?} {rules:?}"
                );
                if rules != fused_password_and_passwordless {
                    let once = scrub_log_text_once(text, rules);
                    assert_eq!(public, once, "{text:?} {rules:?}");
                    assert_eq!(
                        scrub_log_text_once(once.as_ref(), rules),
                        once,
                        "{text:?} {rules:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn query_creds_pinned_edges() {
        assert_eq!(
            scrub("?password=x&passphrase=y&passwd=z&pwd=w", RuleSet::ALL),
            "?password=***&passphrase=***&passwd=***&pwd=***"
        );
        // The value class does not stop at `@` (a password may legally contain
        // an unencoded `@`), names are CASE-INSENSITIVE, and `sslpassword` is
        // part of the shared name set.
        assert_eq!(
            scrub("?password=a b?pwd=c@d&passwd=e", RuleSet::ALL),
            "?password=*** b?pwd=***&passwd=***"
        );
        assert_eq!(scrub("?password=a@b", RuleSet::ALL), "?password=***");
        assert_eq!(
            scrub("?password=a@b@c&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?Password=x&PASSWORD=y&passwords=z", RuleSet::ALL),
            "?Password=***&PASSWORD=***&passwords=z"
        );
        assert_eq!(
            scrub("postgresql://h/db?sslpassword=p", RuleSet::ALL),
            "postgresql://h/db?sslpassword=***"
        );
        // `key=` is NOT one of the six shared names: the base rule (and
        // the libpq anchor) leave it alone. The FULL chain runs the
        // extended key set (`uri_query_creds_extended`, the deliberate
        // widening — see the module docs), where it masks.
        assert_eq!(
            scrub("?SSLPassword=s&key=k", RuleSet::URI_QUERY_CREDS),
            "?SSLPassword=***&key=k"
        );
        assert_eq!(
            scrub("?SSLPassword=s&key=k", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?SSLPassword=***&key=***"
        );
        assert_eq!(scrub("?password=a=b?c", RuleSet::ALL), "?password=***");
        assert_eq!(scrub("a?password=1?pwd=2", RuleSet::ALL), "a?password=***");
        assert_eq!(
            scrub("?password=a\x1cb", RuleSet::ALL),
            "?password=***\x1cb"
        );
        // The libpq conninfo keyword anchor (the named rule's
        // grammar): no `?`/`&` needed, a non-`[A-Za-z0-9_]` char (or text
        // start) before the name, single-quoted values carrying spaces,
        // `cpwd=` not mistaken for `pwd=` (a longer-word tail is not an
        // anchor).
        assert_eq!(
            scrub("host=h password=p", RuleSet::ALL),
            "host=h password=***"
        );
        assert_eq!(
            scrub("host=db PASSWORD='hun ter2'", RuleSet::ALL),
            "host=db PASSWORD=***"
        );
        assert_eq!(
            scrub("host='db host' password='p w' user=u", RuleSet::ALL),
            "host='db host' password=*** user=u"
        );
        assert_eq!(scrub("cpwd=x pwd=y", RuleSet::ALL), "cpwd=x pwd=***");
        assert_eq!(scrub("apassword=x", RuleSet::ALL), "apassword=x");
        assert_eq!(scrub("_password=x", RuleSet::ALL), "_password=x");
        // The lookbehind class is explicitly ASCII: a Unicode letter before
        // the name does NOT block the anchor.
        assert_eq!(scrub("épassword=x", RuleSet::ALL), "épassword=***");
        // Quoted values: escaped quotes and backslashes consumed whole, an
        // unterminated quote falls back to the unquoted token (which keeps
        // the leading quote in the mask), a real newline inside the quotes
        // rides along.
        assert_eq!(
            scrub("?password='a b'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?password='a\\'b'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?password='a\\\\'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?password='unterminated", RuleSet::ALL),
            "?password=***"
        );
        assert_eq!(
            scrub("?password='unterminated &password=x", RuleSet::ALL),
            "?password=*** &password=***"
        );
        assert_eq!(
            scrub("?password='multi\nline real-nl'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("password='a\\'\\'' x", RuleSet::ALL),
            "password=*** x"
        );
        // Anchor-grammar selection: the keyword rule alone reaches
        // lookbehind-anchored names — and a `?` before a name is itself a
        // non-word char, so the lookbehind grammar masks that shape too;
        // the `[?&]` rule alone masks only its anchor grammar.
        assert_eq!(
            scrub(
                "host=h password=p ?password=q",
                RuleSet::LIBPQ_CONNINFO_CREDS
            ),
            "host=h password=*** ?password=***"
        );
        assert_eq!(
            scrub("host=h password=p ?password=q", RuleSet::URI_QUERY_CREDS),
            "host=h password=p ?password=***"
        );
        for text in ["?password=&x=1", "?pwd="] {
            assert_eq!(scrub(text, RuleSet::ALL), text, "{text:?}");
        }
    }

    #[test]
    fn param_names_are_prefix_free() {
        for (i, a) in PARAM_NAMES.iter().enumerate() {
            for (j, b) in PARAM_NAMES.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
        }
    }

    #[test]
    fn extended_param_names_is_a_superset_of_shared_param_names() {
        for name in PARAM_NAMES {
            assert!(
                EXTENDED_PARAM_NAMES.contains(&name),
                "PARAM_NAMES entry {name:?} missing from EXTENDED_PARAM_NAMES"
            );
        }
    }

    #[test]
    fn credential_name_buckets_partition_each_table_in_longest_first_order() {
        fn check(table: &[&str], lookup: impl Fn(&[u8], usize, usize) -> &'static [&'static str]) {
            for last in 0u8..=u8::MAX {
                let bytes = [b'x', last];
                let got = lookup(&bytes, bytes.len(), 0);
                if last >= 0x80 {
                    assert_eq!(got, table, "non-ASCII final byte must use the full table");
                } else {
                    let expected: Vec<&str> = table
                        .iter()
                        .copied()
                        .filter(|name| name.as_bytes()[name.len() - 1].eq_ignore_ascii_case(&last))
                        .collect();
                    assert_eq!(got, expected.as_slice(), "final byte {last:#x}");
                }
            }
            assert!(lookup(b"x", 1, 1).is_empty());
        }
        check(&OAUTH_KEY_NAMES, oauth_key_names_ending_at);
        check(&PARAM_NAMES, shared_param_names_ending_at);
        check(&EXTENDED_PARAM_NAMES, extended_param_names_ending_at);
    }

    #[test]
    fn extended_param_names_are_longest_first_with_documented_prefix_pairs() {
        // The scanner's first-hit-is-longest contract needs the sorted
        // order. Prefix-freedom holds for every pair but the documented
        // ones — the detect-secrets spelling `pw` inside `pwd`, `secret`
        // inside `secret_access_key`/`secret_key`, `auth` inside
        // `auth_token`, and `sig` inside `signing_secret`. The scanner
        // never confuses a prefix with its longer name (a name matches
        // only its own full text ending at the `=`), and the reference
        // regex resolves each pair because its alternation is spelled
        // longest-first too — the longer name is always tried before its
        // prefix. Both pins travel with the table.
        const PREFIX_PAIRS: [(&str, &str); 5] = [
            ("pw", "pwd"),
            ("secret", "secret_access_key"),
            ("secret", "secret_key"),
            ("auth", "auth_token"),
            ("sig", "signing_secret"),
        ];
        for (i, a) in EXTENDED_PARAM_NAMES.iter().enumerate() {
            for (j, b) in EXTENDED_PARAM_NAMES.iter().enumerate() {
                if i != j && !PREFIX_PAIRS.contains(&(*a, *b)) && !PREFIX_PAIRS.contains(&(*b, *a))
                {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
            for (j, b) in EXTENDED_PARAM_NAMES.iter().enumerate() {
                if i < j {
                    assert!(
                        b.len() <= a.len(),
                        "{:?} (pos {i}) is shorter than {:?} (pos {j}): the table must stay longest-first",
                        a,
                        b
                    );
                }
            }
        }
    }

    #[test]
    fn extended_rule_covers_the_ops_standard_names() {
        // Per-name vectors, one per key the adoption verdict flagged and
        // its set carries (the shared six ride along as a superset).
        for name in [
            "sig",
            "api_key",
            "apikey",
            "key",
            "access_key",
            "sas_token",
            "token",
            "secret",
            "passkey",
            "auth",
            "pw",
            "password",
            "passphrase",
            "passwd",
            "pwd",
            "sslpassword",
            // The evidenced cloud, webhook, OAuth, and signing credential
            // names (the closed-set widening).
            "aws_secret_access_key",
            "aws_session_token",
            "secret_access_key",
            "client_assertion",
            "signing_secret",
            "webhook_secret",
            "client_secret",
            "session_token",
            "bearer_token",
            "private_key",
            "account_key",
            "secret_key",
            "shared_key",
            "auth_token",
        ] {
            assert_eq!(
                scrub(&format!("?{name}=v&x=1"), RuleSet::URI_QUERY_CREDS_EXTENDED),
                format!("?{name}=***&x=1"),
                "{name}"
            );
            // Case-insensitive, the shared grammar's own rule.
            let upper = name.to_ascii_uppercase();
            assert_eq!(
                scrub(&format!("?{upper}=v"), RuleSet::URI_QUERY_CREDS_EXTENDED),
                format!("?{upper}=***"),
                "{name} uppercase"
            );
        }
    }

    #[test]
    fn extended_rule_respects_the_anchor_and_value_boundaries() {
        // The anchor: only `?`/`&` immediately before the name fires; a
        // longer name's tail does not (the longest-first resolution puts
        // the anchor check on the right char).
        assert_eq!(
            scrub("foo?key=v&next=1", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "foo?key=***&next=1"
        );
        assert_eq!(
            scrub("&&key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "&&key=***"
        );
        assert_eq!(
            scrub("??key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "??key=***"
        );
        // A word char between the anchor and the name blocks the mask.
        assert_eq!(
            scrub("?xkey=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?xkey=v"
        );
        assert_eq!(scrub("xkey=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "xkey=v");
        // Suffix discipline: the anchor sits before the WHOLE name.
        assert_eq!(
            scrub("?api_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?api_key=***"
        );
        assert_eq!(
            scrub("?access_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?access_key=***"
        );
        assert_eq!(
            scrub("?sas_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?sas_token=***"
        );
        // The documented prefix pairs: `pw` inside `pwd`, `secret`
        // inside `secret_access_key`/`secret_key`, `auth` inside
        // `auth_token`, and `sig` inside `signing_secret`. Each name
        // matches only its own full text at the `=`, so each masks as
        // itself, while a word-char tail (`pwx=`) or head (`xpw=`) is a
        // near miss, never a mask.
        assert_eq!(scrub("?pw=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "?pw=***");
        assert_eq!(
            scrub("?pwd=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?pwd=***"
        );
        assert_eq!(scrub("?pwx=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "?pwx=v");
        assert_eq!(scrub("xpw=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "xpw=v");
        assert_eq!(
            scrub("?secret=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?secret=***"
        );
        assert_eq!(
            scrub("?secret_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?secret_key=***"
        );
        assert_eq!(
            scrub("?auth=v&auth_token=w", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?auth=***&auth_token=***"
        );
        // The multi-step suffix chain `aws_secret_access_key` ->
        // `secret_access_key` -> `access_key` -> `key` resolves to the
        // longest name, whose anchor sits before the whole name.
        assert_eq!(
            scrub(
                "?aws_secret_access_key=v",
                RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "?aws_secret_access_key=***"
        );
        assert_eq!(
            scrub(
                "?xaws_secret_access_key=v",
                RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "?xaws_secret_access_key=v"
        );
        // POSTURE CHANGE (the closed-set widening): `oauth_token=` was
        // the documented non-masking seam; the evidenced `_token` family
        // joined the set and every member masks now.
        assert_eq!(
            scrub("?oauth_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?oauth_token=***"
        );
        assert_eq!(
            scrub("?auth_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?auth_token=***"
        );
        // The value grammar is the shared one: to whitespace or `&`, the
        // libpq quoted legs included, and a value may run to end of text.
        assert_eq!(
            scrub("?key=a b?key=c", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=*** b?key=***"
        );
        assert_eq!(
            scrub("?key=a=b", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=***"
        );
        assert_eq!(scrub("?sig=", RuleSet::URI_QUERY_CREDS_EXTENDED), "?sig=");
        assert_eq!(scrub("?sig", RuleSet::URI_QUERY_CREDS_EXTENDED), "?sig");
        assert_eq!(
            scrub("?key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=***"
        );
        // End-of-text values (the `#` fragment case is the caller's URL
        // splitting, the grammar sees only the query string).
        assert_eq!(
            scrub("https://h/p?sig=abc", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "https://h/p?sig=***"
        );
        // Quoted values, the libpq legs.
        assert_eq!(
            scrub("?key='a b'&x=1", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=***&x=1"
        );
        // The extended set is a SUPERSET lane: the shared six keep their
        // exact vectors under the extended rule too, and the lookbehind
        // grammar still answers to `libpq_conninfo_creds` only.
        assert_eq!(
            scrub(
                "host=h api_key=k password=p",
                RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "host=h api_key=k password=p"
        );
        assert_eq!(
            scrub("host=h api_key=k password=p", RuleSet::LIBPQ_CONNINFO_CREDS),
            "host=h api_key=k password=***"
        );
        // The lookbehind grammar's name set stays the SHARED six: the
        // ops-standard names are URI-query keys (`key=k` at text start is
        // a libpq keyword shape no source names), so only the query
        // anchor extends.
        assert_eq!(
            scrub(
                "key=k password=p",
                RuleSet::LIBPQ_CONNINFO_CREDS | RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "key=k password=***"
        );
    }

    #[test]
    fn the_six_shared_names_keep_their_vectors_under_every_lane() {
        // The byte-identity discipline, spelled: the base rule's and the
        // libpq rule's pinned vectors do not move when the extended rule
        // exists alongside them.
        for text in [
            "?password=x&passphrase=y&passwd=z&pwd=w",
            "?password=a b?pwd=c@d&passwd=e",
            "?password=a@b@c&x=1",
            "host=db PASSWORD='hun ter2'",
            "postgresql://h/db?sslpassword=p",
            "?aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY&x=1",
        ] {
            let base = scrub(
                text,
                RuleSet::URI_QUERY_CREDS | RuleSet::LIBPQ_CONNINFO_CREDS,
            );
            let extended = scrub(
                text,
                RuleSet::URI_QUERY_CREDS_EXTENDED | RuleSet::LIBPQ_CONNINFO_CREDS,
            );
            assert_eq!(base, extended, "{text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), base, "{text:?}");
        }
    }

    #[test]
    fn canonical_order_runs_userinfo_before_detail_with_escaped_detail_boundary() {
        // `uri_userinfo` runs before `pg_detail_lines` so DETAIL deletion cannot
        // eat the `@` anchor and leak the password, while the unconditional
        // fail-closed escaped-DETAIL boundary (shared with `pg_detail_lines`)
        // stops the mask before any accepted escaped `DETAIL:` marker —
        // plain, CRLF, double-`\r`, ExceptionGroup-guttered, or no-`@` — so
        // `pg_detail_lines` still drops the DETAIL payload in full.
        for (text, want_default, want_userinfo_only) in [
            (
                "pg://u:p\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:x@h')",
            ),
            (
                "pg://u:p\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:p\\n||+DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n||+DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\n    +   | DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n    +   | DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\n\t| DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n\t| DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\nDETAIL:no-at')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:no-at')",
            ),
            (
                "pg://u:foo\\r\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:foo\\r\\nbar\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:email=a@b,ssn=123')",
            ),
            (
                "pg://u:p@ss\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:  Key (email)=(a@b)')",
            ),
            (
                "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
                "pg://u:***@db:5432/app')",
                "pg://u:***@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            ),
            (
                "pg://u:\\nDETAIL:x@h')",
                "pg://u:')",
                "pg://u:\\nDETAIL:x@h')",
            ),
            (
                "pg://u:\\n    +   | DETAIL:x@h')",
                "pg://u:')",
                "pg://u:\\n    +   | DETAIL:x@h')",
            ),
            // Deliberately fail-closed when pathless `host:port` is glued
            // directly to an escaped `DETAIL:` marker; a path `/` ends the
            // authority before `\nDETAIL:` and preserves host and port.
            (
                "https://example.com:8080\\nDETAIL:connection refused')",
                "https://example.com:***')",
                "https://example.com:***\\nDETAIL:connection refused')",
            ),
            (
                "https://example.com:8080/api\\nDETAIL:connection refused')",
                "https://example.com:8080/api')",
                "https://example.com:8080/api\\nDETAIL:connection refused')",
            ),
            // Authority terminators (`/`, `?`, `#`, whitespace) end the
            // authority scan before `\nDETAIL:`: masking still requires a
            // genuine `@` before the terminator, while text without `@` ends
            // cleanly at the terminator.
            (
                "pg://u:pw@db?x=1\\nDETAIL:x@h')",
                "pg://u:***@db?x=1')",
                "pg://u:***@db?x=1\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@db#f\\nDETAIL:x@h')",
                "pg://u:***@db#f')",
                "pg://u:***@db#f\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h \\nDETAIL:x@h')",
                "pg://u:***@h ')",
                "pg://u:***@h \\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw/app\\nDETAIL:x@h')",
                "pg://u:pw/app')",
                "pg://u:pw/app\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw?x=1\\nDETAIL:x@h')",
                "pg://u:pw?x=1')",
                "pg://u:pw?x=1\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw#f\\nDETAIL:x@h')",
                "pg://u:pw#f')",
                "pg://u:pw#f\\nDETAIL:x@h')",
            ),
            (
                "pg://u:s3cret \\nDETAIL:x@h')",
                "pg://u:s3cret ')",
                "pg://u:s3cret \\nDETAIL:x@h')",
            ),
        ] {
            // The default chain, not `LOG_RULES_ALL`: the opt-in
            // full-userinfo lane is a different (wider) userinfo mode with
            // its own pinned tests below.
            let full = scrub(text, RuleSet::DEFAULT);
            assert_eq!(full, want_default, "DEFAULT: {text:?}");
            assert_eq!(
                scrub(&full, RuleSet::DEFAULT),
                full,
                "DEFAULT idempotent: {text:?}"
            );

            let pair = scrub(text, RuleSet::URI_USERINFO | RuleSet::PG_DETAIL_LINES);
            assert_eq!(
                pair, want_default,
                "URI_USERINFO | PG_DETAIL_LINES: {text:?}"
            );
            assert_eq!(
                scrub(&pair, RuleSet::URI_USERINFO | RuleSet::PG_DETAIL_LINES),
                pair,
                "pair idempotent: {text:?}"
            );

            let uinfo = scrub(text, RuleSet::URI_USERINFO);
            assert_eq!(uinfo, want_userinfo_only, "URI_USERINFO: {text:?}");
            assert_eq!(
                scrub(&uinfo, RuleSet::URI_USERINFO),
                uinfo,
                "URI_USERINFO idempotent: {text:?}"
            );
        }
        // `pg_detail_lines` alone still drops the DETAIL run without touching userinfo.
        assert_eq!(
            scrub("pg://u:p\\nDETAIL:x@h')", RuleSet::PG_DETAIL_LINES),
            "pg://u:p')"
        );
    }

    #[test]
    fn identity_is_borrowed_exactly_when_nothing_fires() {
        assert!(matches!(
            scrub_log_text("plain text", RuleSet::ALL),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            scrub_log_text("plain", RuleSet::EMPTY),
            Cow::Borrowed(_)
        ));
        for rules in [
            RuleSet::PG_DETAIL_LINES,
            RuleSet::URI_USERINFO,
            RuleSet::COOKIE_HEADERS,
            RuleSet::URI_QUERY_CREDS,
            RuleSet::URI_QUERY_CREDS_EXTENDED,
            RuleSet::LIBPQ_CONNINFO_CREDS,
        ] {
            assert!(matches!(
                scrub_log_text("plain text", rules),
                Cow::Borrowed(_)
            ));
        }
        // The *** fixed points fire (and allocate) even though the spliced
        // output equals the input.
        assert_eq!(
            scrub_log_text("a://u:***@h", RuleSet::DEFAULT),
            "a://u:***@h"
        );
        assert!(matches!(
            scrub_log_text("a://u:***@h", RuleSet::DEFAULT),
            Cow::Owned(_)
        ));
        // The exact fast path must preserve the same fired-is-owned rule;
        // it bypasses the outer loop that enforces ownership elsewhere.
        assert!(matches!(
            scrub_log_text("a://u:***@h", RuleSet::URI_USERINFO),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("a://***@h", RuleSet::URI_USERINFO_FULL),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("plain text", RuleSet::URI_USERINFO_FULL),
            Cow::Borrowed(_)
        ));
        let both_userinfo = RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL;
        assert!(matches!(
            scrub_log_text("a://***@h", both_userinfo),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("plain text", both_userinfo),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn conninfo_line_views_cover_supported_arities_and_refuse_deeper_escapes() {
        let text = "{\"u\":\"?password=secret\"}";
        let mut memo = ConninfoLineMemo::default();
        for arity in 0..=MAX_CONNINFO_ARITY {
            assert!(memo.view_mut(text, 0, arity).is_some(), "arity {arity}");
        }
        #[cfg(feature = "python")]
        let ((), cached_views) = crate::counting_alloc::measure_allocations(|| {
            for arity in 0..=MAX_CONNINFO_ARITY {
                assert!(
                    memo.view_mut(text, 0, arity).is_some(),
                    "cached arity {arity}"
                );
            }
        });
        #[cfg(not(feature = "python"))]
        for arity in 0..=MAX_CONNINFO_ARITY {
            assert!(
                memo.view_mut(text, 0, arity).is_some(),
                "cached arity {arity}"
            );
        }
        #[cfg(feature = "python")]
        assert_eq!(
            cached_views.calls, 0,
            "cached conninfo views were rebuilt: {cached_views:?}"
        );
        assert!(memo.view_mut(text, 0, MAX_CONNINFO_ARITY + 1).is_none());
        for arity in 0..=MAX_CONNINFO_ARITY {
            assert!(
                memo.view_mut(text, 0, arity).is_some(),
                "arity {arity} after refusal"
            );
        }
    }

    #[test]
    fn conninfo_sibling_validation_finalizes_inner_container_before_outer_error() {
        let text = r#"["ok", ["x"], broken]"#;
        let outer_tail = text.find(',').expect("outer tail comma");
        let outer_close = text.rfind(']').expect("outer closer");
        let inner_after_x = text.find("\"x\"").expect("inner value") + 3;
        assert_eq!(text.as_bytes()[inner_after_x], b']');
        let mut memo = AnchorScanMemo::default();

        assert!(!memo.conninfo_sibling_tail_valid(text, outer_tail, outer_close, false));
        assert!(memo.conninfo_sibling_tail_valid(text, inner_after_x, inner_after_x, false));
        assert!(!memo.conninfo_sibling_tail_valid(text, outer_tail, outer_close, false));
    }

    #[test]
    fn conninfo_line_and_wrapper_credential_key_scans_stay_isolated() {
        let text = "{\"password\": \"outer\", \"nested\": \
                    '{\"msg\": \"password=secret\", \"password\": \"sibling\"}'}";
        let wrapper_opener = text.find('\'').expect("wrapper opener");
        let closer_start = text.rfind('\'').expect("wrapper closer");
        let child_key = text.find("\"password\": \"sibling\"").expect("child key");
        let tail_start = text[..child_key].rfind(',').expect("tail comma");
        let mut memo = ConninfoLineMemo::default();

        for _ in 0..2 {
            assert!(memo.has_credential_key_in_range(
                text,
                wrapper_opener + 1,
                closer_start,
                tail_start,
                closer_start - 1,
                true
            ));
            assert!(!memo.has_credential_key_in(text, tail_start, closer_start - 1));
        }
        let mut fresh = ConninfoLineMemo::default();
        assert!(fresh.has_credential_key_in_range(
            text,
            wrapper_opener + 1,
            closer_start,
            tail_start,
            closer_start - 1,
            true
        ));
        assert!(!fresh.has_credential_key_in(text, tail_start, closer_start - 1));
    }

    #[test]
    fn uri_query_header_values_stop_at_query_boundaries_for_every_name() {
        let api_rules = RuleSet::API_KEY_HEADERS;
        for name in API_KEY_HEADER_NAMES {
            for prefix in ["?", "&"] {
                let text = format!("GET https://x/v1{prefix}{name}=tok_secret rejected");
                let expected = format!("GET https://x/v1{prefix}{name}=*** rejected");
                let out = scrub_log_text(&text, api_rules);
                assert_eq!(out, expected, "{text:?}");
                assert_eq!(scrub_log_text(out.as_ref(), api_rules), out);
            }
        }
        let auth_rules = RuleSet::AUTH_HEADERS_STRICT;
        for name in AUTH_HEADER_NAMES {
            for prefix in ["?", "&"] {
                let text = format!("GET https://x/v1{prefix}{name}=tok_secret rejected");
                let expected = format!("GET https://x/v1{prefix}{name}=***");
                let out = scrub_log_text(&text, auth_rules);
                assert_eq!(out, expected, "{text:?}");
                assert_eq!(scrub_log_text(out.as_ref(), auth_rules), out);
                let known = format!("GET https://x/v1{prefix}{name}=Bearer tok123 rejected");
                let known_expected = format!("GET https://x/v1{prefix}{name}=Bearer *** rejected");
                let known_out = scrub_log_text(&known, auth_rules);
                assert_eq!(known_out, known_expected, "{known:?}");
                assert_eq!(scrub_log_text(known_out.as_ref(), auth_rules), known_out);
            }
        }
        for (text, want) in [
            (
                "GET https://x/v1?api_key=tok_secret (401 Unauthorized)",
                "GET https://x/v1?api_key=*** (401 Unauthorized)",
            ),
            (
                "GET https://x/v1?api_key=S \"401 Unauthorized\"",
                "GET https://x/v1?api_key=*** \"401 Unauthorized\"",
            ),
            (
                "GET https://x/v1?authorization=Bearer%20tok_secret rejected",
                "GET https://x/v1?authorization=***",
            ),
            (
                "GET https://x/v1?authorization=Bearer tok123 rejected",
                "GET https://x/v1?authorization=Bearer *** rejected",
            ),
            (
                r"GET https://x/v1?authorization=Bearer tok123\trejected",
                r"GET https://x/v1?authorization=Bearer ***\trejected",
            ),
            (
                r"GET https://x/v1?authorization=Bearer tok123 :: 401\trejected",
                r"GET https://x/v1?authorization=Bearer *** :: 401\trejected",
            ),
            (
                r#"GET https://x/v1?authorization=Bearer "tok123" :: 401\trejected"#,
                r#"GET https://x/v1?authorization=Bearer *** :: 401\trejected"#,
            ),
            (
                r#"GET https://x/v1?authorization="Bearer tok123" :: 401\trejected"#,
                r#"GET https://x/v1?authorization="Bearer ***" :: 401\trejected"#,
            ),
            (
                r#"curl -H 'GET https://x/v1?authorization=Bearer tok123 :: 401'\trejected"#,
                r#"curl -H 'GET https://x/v1?authorization=Bearer *** :: 401'\trejected"#,
            ),
            (
                "GET https://x?api_key=tok, retrying",
                "GET https://x?api_key=***, retrying",
            ),
            (
                "GET https://x?api_key=tok; retrying",
                "GET https://x?api_key=***; retrying",
            ),
            (
                "GET https://x?api_key=tok1,tok2 rejected",
                "GET https://x?api_key=*** rejected",
            ),
            ("(...?api_key=tok) rejected", "(...?api_key=***) rejected"),
            (
                "?api_key=\u{00a0}secret trailing",
                "?api_key=\u{00a0}*** trailing",
            ),
            (
                "?authorization=\u{00a0}Bearer tok123 rejected",
                "?authorization=\u{00a0}Bearer *** rejected",
            ),
            (
                "GET https://x?api_key=\u{00a0}\"secret\" rejected",
                "GET https://x?api_key=\u{00a0}\"***\" rejected",
            ),
            (
                "curl -H 'GET https://x?api_key=\u{00a0}secret' https://y",
                "curl -H 'GET https://x?api_key=\u{00a0}***' https://y",
            ),
            ("?api_key=)secret rejected", "?api_key=*** rejected"),
            ("?api_key=;secret rejected", "?api_key=*** rejected"),
            ("?api_key=***,secret rejected", "?api_key=***,*** rejected"),
            ("?api_key=***)secret rejected", "?api_key=***)*** rejected"),
            ("?api_key=*** rejected", "?api_key=*** rejected"),
            ("?api_key=&next=1", "?api_key=&next=1"),
            ("?api_key=) rejected", "?api_key=) rejected"),
            ("?api_key=; rejected", "?api_key=; rejected"),
            ("?api_key=, rejected", "?api_key=, rejected"),
            ("?api_key=***\"secret\" rejected", "?api_key=*** rejected"),
        ] {
            let out = scrub_log_text(text, RuleSet::ALL);
            assert_eq!(out, want, "{text:?}");
            assert_eq!(scrub_log_text(out.as_ref(), RuleSet::ALL), out);
        }
    }

    #[test]
    fn strict_auth_query_spelled_unknown_scheme_and_punctuation_fail_closed() {
        for (text, want_strict, want_all) in [
            (
                "X-Api-Key=k1&Authorization=CustomScheme SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "GET /v1/x?api_key=k1&Authorization=CustomScheme SECRETVALUE HTTP/1.1",
                "GET /v1/x?api_key=k1&Authorization=***",
                "GET /v1/x?api_key=***&Authorization=***",
            ),
            (
                "upstream 401: X-Api-Key=k1&Authorization=;Custom SECRETVALUE",
                "upstream 401: X-Api-Key=k1&Authorization=***",
                "upstream 401: X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Proxy-Authorization=CustomScheme SECRETVALUE",
                "X-Api-Key=k1&Proxy-Authorization=***",
                "X-Api-Key=***&Proxy-Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=CustomScheme SECRETVALUE&next=safe",
                "X-Api-Key=k1&Authorization=***&next=safe",
                "X-Api-Key=***&Authorization=***&next=safe",
            ),
            (
                "X-Api-Key=k1&proxy_authorization=CustomScheme SECRETVALUE",
                "X-Api-Key=k1&proxy_authorization=***",
                "X-Api-Key=***&proxy_authorization=***",
            ),
            (
                r#"X-Api-Key=k1&Authorization=CustomScheme key=SECRETVALUE, realm="x""#,
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=(Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=[Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=)Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=,Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=\"tok1\", tok2",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=\"tok1\"SECRETVALUE MORE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
        ] {
            let strict_out = scrub_log_text(text, RuleSet::AUTH_HEADERS_STRICT);
            assert_eq!(strict_out, want_strict, "strict: {text:?}");
            assert!(
                !strict_out.contains("SECRETVALUE"),
                "strict leaked: {text:?}"
            );
            assert_eq!(
                scrub_log_text(strict_out.as_ref(), RuleSet::AUTH_HEADERS_STRICT),
                strict_out
            );

            let all_out = scrub_log_text(text, RuleSet::ALL);
            assert_eq!(all_out, want_all, "all: {text:?}");
            assert!(!all_out.contains("SECRETVALUE"), "all leaked: {text:?}");
            assert_eq!(scrub_log_text(all_out.as_ref(), RuleSet::ALL), all_out);
        }
    }

    #[test]
    fn uri_query_api_key_ownership_borrows_and_preserves_json_framing() {
        for text in [
            "?api_key=***",
            "?api_key=*** rejected",
            "{\"url\":\"https://x?api_key=***\"}",
            r#"{"msg":"{\"url\":\"https://x?api_key=***\",\"ok\":1}"}"#,
        ] {
            for rules in [
                RuleSet::API_KEY_HEADERS,
                RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED,
                RuleSet::ALL,
            ] {
                let out = scrub_log_text(text, rules);
                assert_eq!(out, text);
                assert!(
                    matches!(out, Cow::Borrowed(_)),
                    "owned {text:?} under {rules:?}"
                );
            }
        }
        assert!(matches!(
            scrub_log_text("?api_key=***", RuleSet::DEFAULT),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("?api_key=***", RuleSet::URI_QUERY_CREDS_EXTENDED),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("?api_key=***", RuleSet::URI_QUERY_CREDS_BARE),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("?password=***", RuleSet::ALL),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("a://u:***@h", RuleSet::ALL),
            Cow::Owned(_)
        ));
        for (text, want) in [
            (
                "{\"url\": \"https://x?api_key=tok\", \"status\": 401}",
                "{\"url\": \"https://x?api_key=***\", \"status\": 401}",
            ),
            (
                "{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}",
                "{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}",
            ),
            (
                r#"{"msg":"{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}"}"#,
                r#"{"msg":"{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}"}"#,
            ),
            (
                "{\"url\":\"https://x?api_key=abc;password=secret\", \"status\": 401}",
                "{\"url\":\"https://x?api_key=***\", \"status\": 401}",
            ),
            (
                "curl -H 'GET https://x/v1?api_key=tok_secret' https://y",
                "curl -H 'GET https://x/v1?api_key=***' https://y",
            ),
            (
                "GET https://x?api_key=\"tok_secret\" rejected",
                "GET https://x?api_key=\"***\" rejected",
            ),
            (
                "GET https://x?api_key=\"a&token=secret\" rejected",
                "GET https://x?api_key=\"***\" rejected",
            ),
            (
                "GET https://x?api_key=\"tok_secret\"SECRETMARK rejected",
                "GET https://x?api_key=*** rejected",
            ),
            (
                "GET https://x?api_key=\"a\"SECRETMARK;password=secret\", \"status\": 401",
                "GET https://x?api_key=***\", \"status\": 401",
            ),
            (
                "Authorization: &api_key=secret1 secret2",
                "Authorization: ***",
            ),
            (
                "x-api-key: k1&api_key=secret1 status=200",
                "x-api-key: ***&api_key=*** status=200",
            ),
            (
                "x-api-key: k1, api_key=secret1 secret2",
                "x-api-key: ***, api_key=***",
            ),
        ] {
            let out = scrub_log_text(text, RuleSet::ALL);
            assert_eq!(out, want, "{text:?}");
            assert_eq!(scrub_log_text(out.as_ref(), RuleSet::ALL), out);
        }
    }

    #[test]
    fn one_call_returns_the_bounded_fixed_point() {
        for text in [
            "a\nDETAIL: v\npg://u:pw@h/db?password=x",
            "E('x\\nDETAIL: K=(v)')",
            "pg://u:p\\nDETAIL:x@h')",
            "a://u:***@h",
            "?password=***",
        ] {
            let once = scrub(text, RuleSet::ALL);
            assert_eq!(scrub(&once, RuleSet::ALL), once, "{text:?}");
        }
    }

    #[test]
    fn a_param_mask_can_unblock_a_userinfo_match_on_a_later_round() {
        // Cross-rule multi-pass convergence: the first pass's conninfo value
        // eats the `/` capping the userinfo password run, so a later pass's
        // password span reaches the `@` and the userinfo rule fires; the next
        // pass re-matches the already-`***` password to itself, the fixed
        // point. The public call absorbs every pass, so its first result is
        // already stable.
        let text = "x://u:p&pwd=a/b&x@h";
        assert_eq!(
            scrub_log_text_once(text, RuleSet::DEFAULT),
            "x://u:p&pwd=***&x@h"
        );
        let out = scrub_log_text(text, RuleSet::DEFAULT);
        assert_eq!(out, "x://u:***@h");
        assert!(matches!(out, Cow::Owned(_)), "a firing call stays owned");
        assert_eq!(scrub_log_text(out.as_ref(), RuleSet::DEFAULT), out);
    }

    #[test]
    fn one_call_absorbs_two_value_changing_rounds() {
        // The quoted conninfo value masks its non-canonical glued tail in one
        // round, which deletes the `/` that capped the userinfo password run;
        // the userinfo rule fires on the next round. Two value-changing
        // rounds, pinned so a future one-round "optimization" cannot silently
        // ship a partially redacted value.
        let text = "x://u:p&pwd='a'/b&x@h";
        assert_eq!(
            scrub_log_text_once(text, RuleSet::DEFAULT),
            "x://u:p&pwd=***&x@h"
        );
        let second = scrub_log_text_once("x://u:p&pwd=***&x@h", RuleSet::DEFAULT);
        assert_eq!(second, "x://u:***@h");
        let out = scrub_log_text(text, RuleSet::DEFAULT);
        assert_eq!(out, second);
        assert_eq!(scrub_log_text(out.as_ref(), RuleSet::DEFAULT), out);
    }

    fn reference_scrub_log_text_bounded<'a>(
        text: &'a str,
        rules: RuleSet,
        round_limit: usize,
    ) -> Cow<'a, str> {
        let mut current: Cow<'a, str> = Cow::Borrowed(text);
        for _ in 0..round_limit {
            match scrub_log_text_once(current.as_ref(), rules) {
                Cow::Borrowed(_) => return current,
                Cow::Owned(next) => {
                    if next == current.as_ref() {
                        return Cow::Owned(next);
                    }
                    current = Cow::Owned(next);
                }
            }
        }
        Cow::Owned(FAIL_CLOSED_SCRUB.to_owned())
    }

    #[expect(
        clippy::ptr_arg,
        reason = "the helper asserts the Cow identity variant as well as the value"
    )]
    fn assert_same_cow(got: &Cow<'_, str>, want: &Cow<'_, str>, context: &str) {
        assert_eq!(got.as_ref(), want.as_ref(), "{context}");
        assert_eq!(
            matches!(got, Cow::Owned(_)),
            matches!(want, Cow::Owned(_)),
            "Cow identity variant differs for {context}"
        );
    }

    fn bounded_parity_texts() -> Vec<String> {
        [
            "",
            "plain log line status=200",
            "?pwd='a b'c&x=1",
            "x://u:p&pwd='a'/b&x@h",
            "x://u:p&pwd=***&x@h",
            "a\nDETAIL: v\npg://u:pw@h/db?password=x",
            "E('x\\nDETAIL: K=(v)')",
            "x://u:p\\nDETAIL:x@h'",
            "https://token@h postgres://u:p@db",
            "https://***@host",
            "AKIAABCDEFGHIJKLMNOPxoxb-1234-abcd,-----BEGIN RSA PRIVATE KEY-----",
            "AKIAABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789access_token=secret123",
            "AKIAABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789x-api-key: secret123",
            "Proxy-Authorization: 1234567890'Proxy-Authorization: ",
            "Authorization: Bearer \"secret\"&status=200",
            "\"authorization=Bearer \"\":: 401 \" authorization=Bearer \"\"=b&tail &Bearer SECRETMARK42",
            "access_token=\"***\"} status=200",
            r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
            r"\\password/x-api-key: pwdToken \'",
            "Authorization: SSWS tok123",
            "Authorization: SSWS ***",
            "Authorization: CustomScheme secretword",
            "?authorization=unable to&next=1",
            "{\"Authorization\": \"Unsupported token expired 401\"}",
            "Cookie: sid=secret123; theme=dark",
            "access_token=secret123&refresh_token=second",
            r#"{"hdr": "access_token=\"secret\\\\\"&"}"#,
            "X-Amz-Signature=abc123",
            "-----BEGIN RSA PRIVATE KEY-----\nabc",
            "https://token@host",
            "https://u:pass@host",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    fn bounded_parity_rulesets() -> Vec<RuleSet> {
        let mut rulesets: Vec<RuleSet> = LogRule::ALL
            .iter()
            .copied()
            .map(RuleSet::from_rule)
            .collect();
        rulesets.extend([
            RuleSet::EMPTY,
            RuleSet::DEFAULT,
            RuleSet::ALL,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_QUERY_CREDS_EXTENDED | RuleSet::LIBPQ_CONNINFO_CREDS,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::COOKIE_HEADERS | RuleSet::OAUTH_TOKENS,
            RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED,
            RuleSet::SECRET_TOKENS | RuleSet::PEM_KEY_TRUNCATED,
        ]);
        rulesets
    }

    #[test]
    fn proven_one_round_selections_match_a_single_chain_round() {
        let both_userinfo = RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL;
        let full_passwordless = RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS;
        let cases: &[(RuleSet, &[&str])] = &[
            (RuleSet::EMPTY, &["plain", "?password=secret"]),
            (
                RuleSet::URI_USERINFO,
                &["pg://u:p\\nDETAIL:x@h'", "https://u:p@host"],
            ),
            (
                RuleSet::URI_USERINFO_FULL,
                &[
                    "https://token@h postgres://u:p@db",
                    "https://u:p@ss\\nDETAIL:x",
                ],
            ),
            (
                both_userinfo,
                &[
                    "https://token@h postgres://u:p@db",
                    "https://u:p@ss\\nDETAIL:x",
                ],
            ),
            (
                RuleSet::URI_USERINFO_PASSWORDLESS,
                &["https://token@host", "https://***@host"],
            ),
            (
                full_passwordless,
                &["https://token@host", "https://u:p@host"],
            ),
            (
                RuleSet::PG_DETAIL_LINES,
                &[
                    "a\nDETAIL: v\nb",
                    "a\n    +   | DETAIL: v\nb",
                    "E('x\\nDETAIL: K=(v)')",
                ],
            ),
            (
                RuleSet::COOKIE_HEADERS,
                &["Cookie: sid=secret123; theme=dark"],
            ),
            (
                RuleSet::JWT_TOKENS,
                &["Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"],
            ),
            (
                RuleSet::PRESIGNED_URL_SIGS,
                &["?X-Amz-Signature=abc123&x=1", "?sig=abc123"],
            ),
            (
                RuleSet::PEM_KEY_TRUNCATED,
                &["-----BEGIN RSA PRIVATE KEY-----\nabc"],
            ),
        ];
        for &(rules, texts) in cases {
            assert!(
                rules.is_one_round_fixed_point(),
                "{rules:?} should take the one-round path"
            );
            for text in texts {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(once.as_ref(), rules).as_ref(),
                    once.as_ref(),
                    "not a one-round value fixed point: {rules:?} on {text:?}"
                );
                assert_same_cow(
                    &scrub_log_text(text, rules),
                    &once,
                    &format!("single-round fast path: {rules:?} on {text:?}"),
                );
            }
        }
    }

    #[test]
    fn non_idempotent_selections_stay_on_the_bounded_loop() {
        let cases: &[(RuleSet, &str)] = &[
            (
                RuleSet::SECRET_TOKENS,
                "AKIAABCDEFGHIJKLMNOPxoxb-1234-abcd,-----BEGIN RSA PRIVATE KEY-----",
            ),
            (
                RuleSet::AUTH_HEADERS,
                "\"authorization=Bearer \"\":: 401 \" authorization=Bearer \"\"=b&tail &Bearer SECRETMARK42",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED,
                "Authorization: Bearer \"secret\"&status=200",
            ),
            (
                RuleSet::AUTH_HEADERS_STRICT,
                "Proxy-Authorization: 1234567890'Proxy-Authorization: ",
            ),
            (
                RuleSet::OAUTH_TOKENS,
                r#"{"hdr": "access_token=\"secret\\\\\"&"}"#,
            ),
            (
                RuleSet::API_KEY_HEADERS,
                r"\\password/x-api-key: pwdToken \'",
            ),
            (
                RuleSet::URI_QUERY_CREDS,
                r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
            ),
            (
                RuleSet::URI_QUERY_CREDS_EXTENDED,
                r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
            ),
            (
                RuleSet::LIBPQ_CONNINFO_CREDS,
                r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
            ),
            (
                RuleSet::URI_QUERY_CREDS_BARE,
                r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
            ),
        ];
        for &(rules, text) in cases {
            assert!(
                !rules.is_one_round_fixed_point(),
                "{rules:?} must not take the one-round path"
            );
            let once = scrub_log_text_once(text, rules).into_owned();
            let twice = scrub_log_text_once(&once, rules).into_owned();
            assert_ne!(
                once, twice,
                "{rules:?} fixture must exercise a second round on {text:?}"
            );
            let want = reference_scrub_log_text_bounded(text, rules, MAX_SCRUB_ROUNDS);
            assert_same_cow(
                &scrub_log_text(text, rules),
                &want,
                &format!("bounded convergence: {rules:?} on {text:?}"),
            );
        }
    }

    #[test]
    fn bounded_fixed_point_matches_full_chain_round_reference() {
        let texts = bounded_parity_texts();
        let rulesets = bounded_parity_rulesets();
        for text in &texts {
            for &rules in &rulesets {
                let public = scrub_log_text(text, rules);
                let want = reference_scrub_log_text_bounded(text, rules, MAX_SCRUB_ROUNDS);
                assert_same_cow(
                    &public,
                    &want,
                    &format!("public fixed point: {rules:?} on {text:?}"),
                );
                for limit in 0..=4 {
                    let got = scrub_log_text_bounded(text, rules, limit);
                    let want = reference_scrub_log_text_bounded(text, rules, limit);
                    assert_same_cow(
                        &got,
                        &want,
                        &format!("bounded fixed point: {rules:?} limit {limit} on {text:?}"),
                    );
                }
            }
        }
    }

    #[test]
    fn bounded_fixed_point_matches_full_chain_reference_on_glued_frames() {
        const FRAGMENTS: &[&str] = &[
            "Authorization: ",
            "Proxy-Authorization: ",
            "CustomScheme ",
            "SSWS ",
            "Bearer ",
            "Basic ",
            "Cookie: ",
            "Set-Cookie: ",
            "x-api-key: ",
            "?password=",
            "&password=",
            "password=",
            "access_token=",
            "sig=",
            "DETAIL:",
            "\\n",
            "\\r",
            "://",
            "https://",
            "user",
            ":pass",
            "@host",
            "/",
            "'",
            "\"",
            "\\",
            "***",
            "(",
            ")",
            "{",
            "}",
            "[",
            "]",
            "\n",
            " ",
            ";",
            ",",
            "AKIAABCDEFGHIJKLMNOP",
            "xoxb-1234-abcd",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
            "-----BEGIN RSA PRIVATE KEY-----",
        ];
        let rulesets = bounded_parity_rulesets();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state
        };
        for _ in 0..128 {
            let count = (next() % 6 + 1) as usize;
            let mut text = String::new();
            for _ in 0..count {
                let fragment = FRAGMENTS[(next() as usize) % FRAGMENTS.len()];
                text.push_str(fragment);
            }
            for &rules in &rulesets {
                for limit in [1usize, 2, 3, 4] {
                    let got = scrub_log_text_bounded(&text, rules, limit);
                    let want = reference_scrub_log_text_bounded(&text, rules, limit);
                    assert_same_cow(
                        &got,
                        &want,
                        &format!(
                            "bounded parity on glued frame: {rules:?} limit {limit} on {text:?}"
                        ),
                    );
                }
            }
        }
    }

    #[test]
    fn fast_path_and_bounded_paths_keep_the_owned_equal_mask_identity() {
        for (rules, text) in [
            (RuleSet::URI_USERINFO_PASSWORDLESS, "https://***@host"),
            (RuleSet::URI_USERINFO, "https://u:***@host"),
            (RuleSet::URI_USERINFO_FULL, "https://***@host"),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert!(
                matches!(once, Cow::Owned(_)),
                "an equal mask edit still fires: {rules:?} on {text:?}"
            );
            assert_eq!(once.as_ref(), text);
            assert!(
                rules.is_one_round_fixed_point(),
                "{rules:?} should use the one-round path"
            );
            let public = scrub_log_text(text, rules);
            assert_eq!(public.as_ref(), text);
            assert!(
                matches!(public, Cow::Owned(_)),
                "the fast path must preserve Owned on an equal edit: {rules:?}"
            );
        }
    }

    #[test]
    fn the_fail_closed_value_is_a_fixed_point_under_every_lane() {
        for rules in [RuleSet::ALL, RuleSet::DEFAULT]
            .into_iter()
            .chain(LogRule::ALL.iter().copied().map(RuleSet::from_rule))
        {
            assert_eq!(scrub_log_text(FAIL_CLOSED_SCRUB, rules), FAIL_CLOSED_SCRUB);
        }
    }

    #[test]
    fn cap_exhaustion_fails_closed() {
        // Two rounds of the two-value-changing-round input leave it still
        // changing, so the bounded helper returns the fail-closed value
        // rather than the unstable partial redaction.
        let text = "x://u:p&pwd='a'/b&x@h";
        let capped = scrub_log_text_bounded(text, RuleSet::DEFAULT, 2);
        assert!(matches!(capped, Cow::Owned(_)));
        assert_eq!(capped, FAIL_CLOSED_SCRUB);
        // Two changes followed by a confirming third round: two rounds
        // exhaust while still changing, while three return the fixed point.
        assert_eq!(
            scrub_log_text_bounded(text, RuleSet::DEFAULT, 3),
            "x://u:***@h"
        );
        assert_eq!(
            scrub_log_text_bounded(text, RuleSet::DEFAULT, 4),
            "x://u:***@h"
        );
        // The production budget absorbs the same input to its true fixed
        // point, so the fallback is a cap artifact, not a policy on input.
        assert_eq!(
            scrub_log_text_bounded(text, RuleSet::DEFAULT, MAX_SCRUB_ROUNDS),
            "x://u:***@h"
        );
        // A single-rule non-idempotent selection has the same budget: two
        // value-changing secret-token rounds exhaust a two-round cap.
        let adjacency = "AKIAABCDEFGHIJKLMNOPxoxb-1234-abcd,-----BEGIN RSA PRIVATE KEY-----";
        assert_eq!(
            scrub_log_text_bounded(adjacency, RuleSet::SECRET_TOKENS, 2),
            FAIL_CLOSED_SCRUB
        );
        let settled = scrub_log_text_bounded(adjacency, RuleSet::SECRET_TOKENS, 3);
        assert_eq!(
            scrub_log_text(adjacency, RuleSet::SECRET_TOKENS).as_ref(),
            settled.as_ref()
        );
    }

    #[test]
    fn empty_input_is_identity() {
        assert!(matches!(scrub_log_text("", RuleSet::ALL), Cow::Borrowed(_)));
    }

    #[test]
    fn the_rule_presets_select_the_documented_sets() {
        // The default is exactly the eleven high-precision bits; ALL adds the
        // nine opt-in lanes and nothing else.
        let default_bits = RuleSet::URI_USERINFO.0
            | RuleSet::PG_DETAIL_LINES.0
            | RuleSet::AUTH_HEADERS.0
            | RuleSet::COOKIE_HEADERS.0
            | RuleSet::OAUTH_TOKENS.0
            | RuleSet::JWT_TOKENS.0
            | RuleSet::PRESIGNED_URL_SIGS.0
            | RuleSet::URI_QUERY_CREDS.0
            | RuleSet::URI_QUERY_CREDS_EXTENDED.0
            | RuleSet::LIBPQ_CONNINFO_CREDS.0
            | RuleSet::SECRET_TOKENS.0;
        assert_eq!(RuleSet::DEFAULT.0, default_bits);
        assert_eq!(
            RuleSet::ALL.0,
            default_bits
                | RuleSet::PEM_KEY_TRUNCATED.0
                | RuleSet::URI_USERINFO_FULL.0
                | RuleSet::BARE_BEARER.0
                | RuleSet::URI_QUERY_CREDS_BARE.0
                | RuleSet::AUTH_HEADERS_EXTENDED.0
                | RuleSet::URI_USERINFO_PASSWORDLESS.0
                | RuleSet::AUTH_HEADERS_STRICT.0
                | RuleSet::BARE_BEARER_STRICT.0
                | RuleSet::API_KEY_HEADERS.0
        );
        assert_eq!(LOG_RULES_DEFAULT_NAMES.len(), 11);
        assert_eq!(LOG_RULES_ALL_NAMES.len(), 20);
        assert_eq!(LOG_RULES_ALL_NAMES[..11], LOG_RULES_DEFAULT_NAMES);
        assert_eq!(
            LOG_RULES_ALL_NAMES[11..],
            [
                "pem_key_truncated",
                "uri_userinfo_full",
                "bare_bearer",
                "uri_query_creds_bare",
                "auth_headers_extended",
                "uri_userinfo_passwordless",
                "auth_headers_strict",
                "bare_bearer_strict",
                "api_key_headers",
            ],
            "the opt-in lanes are appended last"
        );
        for &name in LOG_RULES_ALL_NAMES {
            assert_eq!(
                RuleSet::from_name(name),
                LogRule::from_name(name).map(RuleSet::from_rule)
            );
        }
        assert_eq!(RuleSet::from_name("not_a_rule"), None);
    }

    #[test]
    fn the_all_preset_composes_optin_lanes_with_the_default_chain() {
        // One assembled payload through the real entry point: a passwordless
        // authority, an escaped DETAIL run, a framed Authorization header, a
        // bare short Bearer token, a JWT, query credentials, and a vendor
        // secret. The default chain spares the opt-in shapes.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
        let text = format!(
            "provision failed: postgres://worker@db.internal:5432/prod\n\
             JobError('duplicate key\\nDETAIL:  Key (email)=(a@b) exists.')\n\
             Authorization: Bearer framed-token-1234567890\n\
             Bearer status-secret and token {jwt}\n\
             GET https://api.internal/v1?access_token=t1&password=hunter2\n\
             AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
        assert_eq!(
            scrub(&text, RuleSet::ALL),
            "provision failed: postgres://***@db.internal:5432/prod\n\
             JobError('duplicate key')\n\
             Authorization: Bearer ***\n\
             Bearer *** and token ***\n\
             GET https://api.internal/v1?access_token=***&password=***\n\
             AWS_SECRET_ACCESS_KEY=***"
        );
        assert_eq!(
            scrub(&text, RuleSet::DEFAULT),
            "provision failed: postgres://worker@db.internal:5432/prod\n\
             JobError('duplicate key')\n\
             Authorization: Bearer ***\n\
             Bearer status-secret and token ***\n\
             GET https://api.internal/v1?access_token=***&password=***\n\
             AWS_SECRET_ACCESS_KEY=***"
        );
    }

    #[test]
    fn cookie_headers_mask_entire_values_and_ignore_prose() {
        for (text, want) in [
            ("Cookie: sid=abc; theme=dark", "Cookie: ***"),
            (
                "Set-Cookie: sid=\"abc\"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly",
                "Set-Cookie: ***",
            ),
            ("cookie: __Host-sid=xyz; a=1", "cookie: ***"),
            ("SET-COOKIE: empty=; sid=secret", "SET-COOKIE: ***"),
            ("\"Cookie\": \"sid=abc; b=2\"", "\"Cookie\": \"***\""),
            ("\"set-cookie\": \"sid=abc\"", "\"set-cookie\": \"***\""),
            ("'Cookie': 'sid=abc; b=2'", "'Cookie': '***'"),
            (r#"\"Cookie\": \"sid=abc; b=2\""#, r#"\"Cookie\": \"***\""#),
            (
                r#"\'Set-Cookie\': \'sid=abc; Path=/\'"#,
                r#"\'Set-Cookie\': \'***\'"#,
            ),
            (
                "curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com",
                "curl -H 'Cookie: ***' https://example.com",
            ),
            ("Error('Cookie: sid=abc')", "Error('Cookie: ***')"),
            (
                "Cookie: a=1; b=2\r\nNext-Header: ok",
                "Cookie: ***\r\nNext-Header: ok",
            ),
            (
                r"'Host: a\r\nCookie: sid=abc\r\nUA: b'",
                r"'Host: a\r\nCookie: ***\r\nUA: b'",
            ),
            // JSON and Python-repr structured records preserve the enclosing
            // closing quote and sibling fields (including optional spaces/tabs
            // before `,`/`}`/`]` or pretty-printed newlines), while escaped
            // quotes inside JSON strings stay consumed as part of the cookie value.
            (
                r#"{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}"#,
                r#"{"msg":"request had cookie: ***","level":"INFO","request_id":"r1"}"#,
            ),
            (
                r#"{"ts":"2026-06-01T00:00:00Z","msg":"inbound headers: Cookie: sid=abc; theme=dark","level":"INFO","request_id":"r1"}"#,
                r#"{"ts":"2026-06-01T00:00:00Z","msg":"inbound headers: Cookie: ***","level":"INFO","request_id":"r1"}"#,
            ),
            (
                r#"{"msg":"Cookie: sid=\"abc\"; theme=dark","level":"INFO"}"#,
                r#"{"msg":"Cookie: ***","level":"INFO"}"#,
            ),
            (
                r#"{"msg":"hdr Cookie: sid=\"abc\"; theme=dark","level":"INFO"}"#,
                r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            ),
            (
                r#"{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}"#,
                r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            ),
            (r#"{"msg":"Cookie: sid=abc"}"#, r#"{"msg":"Cookie: ***"}"#),
            (
                r#"{"msg":"req Cookie: sid=abc"}"#,
                r#"{"msg":"req Cookie: ***"}"#,
            ),
            (
                r#"{"msg": "hdr Cookie: sid=abc" }"#,
                r#"{"msg": "hdr Cookie: ***" }"#,
            ),
            (
                r#"{"msg": "hdr Cookie: sid=abc"  ,"level":"INFO"}"#,
                r#"{"msg": "hdr Cookie: ***"  ,"level":"INFO"}"#,
            ),
            (
                "{\n  \"msg\": \"hdr Cookie: sid=abc\"\n}",
                "{\n  \"msg\": \"hdr Cookie: ***\"\n}",
            ),
            (
                "{\r\n  \"msg\": \"hdr Cookie: sid=abc\"  \r\n}",
                "{\r\n  \"msg\": \"hdr Cookie: ***\"  \r\n}",
            ),
            (
                r#"["Cookie: sid=abc", "other"]"#,
                r#"["Cookie: ***", "other"]"#,
            ),
            (
                r#"["req Cookie: sid=abc", "other"]"#,
                r#"["req Cookie: ***", "other"]"#,
            ),
            (r#"["req Cookie: sid=abc"]"#, r#"["req Cookie: ***"]"#),
            (
                "{'msg': 'Cookie: sid=abc', 'level': 'INFO'}",
                "{'msg': 'Cookie: ***', 'level': 'INFO'}",
            ),
            (
                "{'msg': 'req Cookie: sid=abc', 'level': 'INFO'}",
                "{'msg': 'req Cookie: ***', 'level': 'INFO'}",
            ),
            (
                r#"{"msg": "curl -H \"Cookie: sid=abc\" https://api.example.com/v1", "status": 401}"#,
                r#"{"msg": "curl -H \"Cookie: ***\" https://api.example.com/v1", "status": 401}"#,
            ),
            (
                r#"{"msg": "curl -H \'Cookie: sid=abc\' https://api.example.com/v1"}"#,
                r#"{"msg": "curl -H \'Cookie: ***\' https://api.example.com/v1"}"#,
            ),
            (
                r#"\\"Cookie: sid=abc" trailing"#,
                r#"\\"Cookie: ***" trailing"#,
            ),
            (
                r#"{\"msg\":\"Cookie: sid=abc\",\"level\":\"INFO\"}"#,
                r#"{\"msg\":\"Cookie: ***\",\"level\":\"INFO\"}"#,
            ),
            // Raw HTTP headers, bare headers inside double-escaped strings,
            // mid-field space-separated logfmt, and genuinely unterminated bare
            // headers fail closed to EOL/EOF.
            ("Cookie: sid=\"abc\"; theme=dark", "Cookie: ***"),
            ("Cookie: sid=abc; raw=\"unterminated", "Cookie: ***"),
            (r"Cookie: sid=abc\rNext: ok", r"Cookie: ***\rNext: ok"),
            (
                r#"{\"msg\":\"hdr Cookie: sid=abc\",\"level\":\"INFO\"}"#,
                r#"{\"msg\":\"hdr Cookie: ***"#,
            ),
            (
                r#"level=info msg="hdr Cookie: sid=abc" request_id=r1"#,
                r#"level=info msg="hdr Cookie: ***"#,
            ),
        ] {
            let masked = scrub(text, RuleSet::COOKIE_HEADERS);
            assert_eq!(masked, want, "{text:?}");
            // Strict 1-round fixed point and identity borrow on masked output.
            assert!(
                matches!(
                    scrub_log_text(&masked, RuleSet::COOKIE_HEADERS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow after masking {text:?} -> {masked:?}"
            );
        }
        // Benign prose, non-cookie header names, and already-masked headers stay untouched.
        for text in [
            "cookie: chocolate chip",
            "No cookie: retrying",
            "baked a cookie: delicious",
            "{\"cookie\": \"enabled\"}",
            "accept_cookie: sid=abc",
            "my-cookie: sid=abc",
            "X-Cookie: sid=abc",
            "X-Set-Cookie: sid=abc",
            "Cookie2: sid=abc",
            "Cookie: ***",
            "Set-Cookie: ***",
            "Cookie:\nsid=abc",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::COOKIE_HEADERS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow for {text:?}"
            );
            assert!(
                LogRule::CookieHeaders.spans(text).is_empty(),
                "expected no spans for {text:?}"
            );
        }
    }

    #[test]
    fn quoted_cookie_commas_stay_inside_repr_serialized_values() {
        let text = r#"'{"msg": "Cookie: theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'"#;
        let expected = r#"'{"msg": "Cookie: ***", "user": "ada"}'"#;
        assert_eq!(scrub_log_text_once(text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);

        let later_text = r#"'{"msg": "Cookie: a=\\"1\\", theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'"#;
        assert_eq!(
            scrub_log_text_once(later_text, RuleSet::COOKIE_HEADERS),
            expected
        );
        assert_eq!(scrub(later_text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
    }

    #[test]
    fn quoted_cookie_unclosed_inner_quote_preserves_repr_siblings() {
        // The odd credential backslash run leaves the inner cookie quote open;
        // the enclosing JSON sibling must still terminate the mask.
        let text = format!(
            "'{{\"hdr\": \"Cookie: sid={}raw-secret,{}{}\", \"next\": \"safe\"}}'",
            "\\".repeat(2) + "\"",
            "\\".repeat(38) + "\"",
            "\\".repeat(4),
        );
        let expected = r#"'{"hdr": "Cookie: ***", "next": "safe"}'"#;
        assert_eq!(
            scrub_log_text_once(&text, RuleSet::COOKIE_HEADERS),
            expected
        );
        assert_eq!(scrub(&text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
        assert!(RuleSet::COOKIE_HEADERS.spans(expected).is_empty());
    }

    #[test]
    fn quoted_cookie_high_backslash_runs_preserve_repr_siblings() {
        let text =
            r#"'{"hdr": "Cookie: sid=\\"raw-secret,\\\\\\\\\\\\\\\\\\"\\\\", "next": "safe"}'"#;
        let expected = r#"'{"hdr": "Cookie: ***", "next": "safe"}'"#;
        assert_eq!(scrub_log_text_once(text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);

        let higher_text = r#"'{"hdr": "Cookie: sid=\\"raw-secret,\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"\\\\", "next": "safe"}'"#;
        assert_eq!(
            scrub_log_text_once(higher_text, RuleSet::COOKIE_HEADERS),
            expected
        );
        assert_eq!(scrub(higher_text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(higher_text, RuleSet::ALL), expected);
        assert_eq!(scrub(expected, RuleSet::ALL), expected);
    }

    #[test]
    fn quoted_cookie_trailing_backslashes_preserve_repr_siblings() {
        let text =
            r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\\\\\"\\\\", "next": "safe"}'}"#;
        let expected = r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#;
        assert_eq!(scrub_log_text_once(text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(text, RuleSet::COOKIE_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
    }

    #[test]
    fn cookie_headers_mask_comma_joined_quoted_values_to_record_boundaries() {
        for (text, want) in [
            ("Cookie: theme=\"dark\", session=SECRETVALUE", "Cookie: ***"),
            (
                "Cookie: theme=\"dark\", session=\"SECRETVALUE\"",
                "Cookie: ***",
            ),
            (
                "Cookie: theme=\"dark\", \"session=SECRETVALUE\"",
                "Cookie: ***",
            ),
            ("Cookie: a=\"1\", b=\"SECRET\", c=SECRET2", "Cookie: ***"),
            ("Cookie: a=\"\", b=SECRET", "Cookie: ***"),
            ("Cookie: a=\"foo', bar\", b=SECRET", "Cookie: ***"),
            ("Cookie: a=\"foo\\\"bar\", b=SECRET", "Cookie: ***"),
            (
                "Cookie: prefs=\"v1\", \"opaque_cookie_val\", session=SECRETVALUE",
                "Cookie: ***",
            ),
            ("Cookie: theme=\"dark\", \"other\"", "Cookie: ***"),
            ("Cookie: theme=\"dark\", status=500", "Cookie: ***"),
            ("Cookie: theme=\"a\\\\\", session=SECRET", "Cookie: ***"),
            ("Cookie: theme=\"a\\\\\", \"other\"", "Cookie: ***"),
            (
                "Cookie: theme=\"dark\", \"user\": \"ada\"",
                "Cookie: ***, \"user\": \"ada\"",
            ),
            (
                "Cookie: theme=\"a\\\\\", \"user\": \"ada\"",
                "Cookie: ***, \"user\": \"ada\"",
            ),
            (
                "Cookie: theme=\"dark\"\r\nHost: example.com",
                "Cookie: ***\r\nHost: example.com",
            ),
            (
                "Cookie: theme=\"a\\\\\"\r\nHost: example.com",
                "Cookie: ***\r\nHost: example.com",
            ),
            ("Cookie: theme=\"dark\"\nNext: ok", "Cookie: ***\nNext: ok"),
            (
                "Set-Cookie: a=\"1\", b=\"SECRET\"; Path=/",
                "Set-Cookie: ***",
            ),
            (
                "{\"msg\": \"hdr Cookie: theme='dark', session=SECRET\", \"user\": \"ada\"}",
                "{\"msg\": \"hdr Cookie: ***\", \"user\": \"ada\"}",
            ),
            (
                "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}",
                "{'msg': 'hdr Cookie: ***', 'user': 'ada'}",
            ),
            (
                "{'msg': 'hdr Cookie: theme=dark\", session=SECRET', 'next': 'safe'}",
                "{'msg': 'hdr Cookie: ***', 'next': 'safe'}",
            ),
            (
                "{\"msg\": \"hdr Cookie: theme='unclosed\", \"user\": \"ada\"}",
                "{\"msg\": \"hdr Cookie: ***\", \"user\": \"ada\"}",
            ),
            (
                r#"{"payload": "{\"hdr\": \"hdr Cookie: theme=\\\"dark\\\", session=SECRETVALUE\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"hdr Cookie: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"'{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRETVALUE", "next": "safe"}"'"#,
                r#"'{"msg": "hdr Cookie: ***", "next": "safe"}"'"#,
            ),
            (
                r#"'"{\\"msg\\": \\"hdr Cookie: theme=\\\\\\"dark\\\\\\", session=SECRETVALUE\\", \\"next\\": \\"safe\\"}"'"#,
                r#"'"{\\"msg\\": \\"hdr Cookie: ***\\", \\"next\\": \\"safe\\"}"'"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"hdr Cookie: theme='unclosed, session=SECRETVALUE\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"hdr Cookie: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "[\"hdr Cookie: theme=\\\"dark\\\", \\\"user\\\": \\\"ada\\\", session=SECRETVALUE\", \"hdr Cookie: theme=\\\"dark\\\", session=OTHERSECRET\"]}"}"#,
                r#"{"payload": "[\"hdr Cookie: ***\", \"hdr Cookie: ***\"]}"}"#,
            ),
            (
                r#""\"hdr Cookie: theme=\\\"dark\\\", session=SECRETVALUE\"""#,
                r#""\"hdr Cookie: ***\"""#,
            ),
            (
                "[\"req Cookie: sid=abc\", \"other\"]",
                "[\"req Cookie: ***\", \"other\"]",
            ),
            (
                "[\"req Cookie: theme='dark'\", \"other\"]",
                "[\"req Cookie: ***\", \"other\"]",
            ),
            (
                "[\"req Cookie: theme='unclosed\", \"other\"]",
                "[\"req Cookie: ***\", \"other\"]",
            ),
            (
                "[\"req Cookie: name=O'Brien\", \"other\"]",
                "[\"req Cookie: ***\", \"other\"]",
            ),
            (
                "[\"hdr Cookie: sid=foo\\\\\", \"safe\"]",
                "[\"hdr Cookie: ***\", \"safe\"]",
            ),
            (
                "{\"msg\":\"hdr Cookie: sid=abc\\\\\",\"level\":\"INFO\"}",
                "{\"msg\":\"hdr Cookie: ***\",\"level\":\"INFO\"}",
            ),
            (
                "msg=\"hdr Cookie: sid=abc\", status=500",
                "msg=\"hdr Cookie: ***\", status=500",
            ),
            (
                "Cookie: \"theme=dark\", status=500",
                "Cookie: \"***\", status=500",
            ),
            (
                "Error('hdr Cookie: theme=\"dark\"')",
                "Error('hdr Cookie: ***')",
            ),
            ("log(Cookie: theme=\"dark\")", "log(Cookie: ***)"),
            ("Cookie: theme='a\", \"session=SECRETVALUE\"", "Cookie: ***"),
            (
                "msg=\"x\" Cookie: theme='a\", \"session=SECRETVALUE\"",
                "msg=\"x\" Cookie: ***",
            ),
            ("Cookie: sid=abc')secret", "Cookie: ***"),
            ("Cookie: theme=\"dark\")secret", "Cookie: ***"),
            (
                r#"{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET"#,
                r#"{'payload': '{"msg": "hdr Cookie: ***"#,
            ),
            ("Cookie: theme=\"dark\"; session=SECRETVALUE", "Cookie: ***"),
        ] {
            let masked = scrub(text, RuleSet::COOKIE_HEADERS);
            assert_eq!(masked, want, "{text:?}");
            for marker in ["SECRET", "opaque_cookie_val"] {
                assert!(
                    !masked.contains(marker),
                    "{marker:?} leaked from {text:?} into {masked:?}"
                );
            }
            let once = scrub_log_text_once(&masked, RuleSet::COOKIE_HEADERS);
            assert_eq!(once.as_ref(), masked, "second pass changed {masked:?}");
            assert!(
                matches!(once, Cow::Borrowed(_)),
                "expected identity borrow after masking {masked:?}"
            );
            assert!(
                RuleSet::COOKIE_HEADERS.spans(&masked).is_empty(),
                "resolved second-pass spans for {masked:?}"
            );
        }
        let handoff = scrub(
            "x-api-key: Cookie: theme=\"dark\", session=SECRETVALUE",
            RuleSet::ALL,
        );
        assert_eq!(handoff, "x-api-key: Cookie: ***");
        assert!(!handoff.contains("SECRET"));
        assert_eq!(
            scrub_log_text_once(&handoff, RuleSet::ALL).as_ref(),
            handoff,
            "handoff must stay a one-round fixed point"
        );
    }

    #[test]
    fn aws_secret_access_key_masks_in_shared_query_and_conninfo_lanes() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        for (text, rules, want) in [
            (
                format!("AWS_SECRET_ACCESS_KEY={secret}"),
                RuleSet::LIBPQ_CONNINFO_CREDS,
                "AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                format!("export AWS_SECRET_ACCESS_KEY={secret}+a="),
                RuleSet::DEFAULT,
                "export AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                format!("aws_secret_access_key = \"{secret}\""),
                RuleSet::LIBPQ_CONNINFO_CREDS,
                "aws_secret_access_key = ***",
            ),
            (
                format!("?aws_secret_access_key={secret}&ok=1"),
                RuleSet::URI_QUERY_CREDS,
                "?aws_secret_access_key=***&ok=1",
            ),
        ] {
            assert_eq!(scrub(&text, rules), want, "{text:?}");
        }
        for untouched in [
            "xaws_secret_access_key=secret",
            r#"{"aws_secret_access_key": "secret123"}"#,
            "aws_secret_access_key: secret123",
        ] {
            for rules in [
                RuleSet::URI_QUERY_CREDS,
                RuleSet::LIBPQ_CONNINFO_CREDS,
                RuleSet::DEFAULT,
            ] {
                assert!(
                    matches!(scrub_log_text(untouched, rules), Cow::Borrowed(_)),
                    "expected identity borrow for {untouched:?} under {rules:?}"
                );
            }
        }
    }

    #[test]
    fn auth_headers_preserve_the_frame_and_mask_the_value() {
        for (text, want) in [
            ("Authorization: Bearer abc.def", "Authorization: Bearer ***"),
            ("Authorization: Token abc", "Authorization: Token ***"),
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "Authorization: Basic ***",
            ),
            ("aUTHORIZATION: bEaReR abc", "aUTHORIZATION: bEaReR ***"),
            ("sent bearer a123456789012345 ok", "sent bearer *** ok"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), want, "{text:?}");
        }
        // The quoted and escaped frames keep their own punctuation.
        for (text, want) in [
            (
                "\"Authorization\": \"Bearer abc\"",
                "\"Authorization\": \"Bearer ***\"",
            ),
            (
                "'Authorization': 'Bearer abc'",
                "'Authorization': 'Bearer ***'",
            ),
            (
                "\\\"Authorization\\\": \\\"Bearer abc\\\"",
                "\\\"Authorization\\\": \\\"Bearer ***\\\"",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), want, "{text:?}");
        }
        // A bare value that fails the guards is prose, not a credential, and
        // the separator may not cross a newline.
        for text in [
            "Basic information follows",
            "Token rotation is due",
            "Authorization: Bearer\nabc",
            "Bearer",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), text, "{text:?}");
        }
    }

    #[test]
    fn bare_auth_schemes_require_length_and_digit_guards() {
        for text in [
            "bearer bond custodian",
            "bearer of bad news",
            "token revocation service",
            "token rate-limiting-algorithm",
            "basic authentication reviewer",
            "Bearer abcdefghijklmnop",
            "Token abcdefghijklmnop",
            "Basic abcdefghijklmnop",
            "Bearer a12345678901234",
            "Token a12345678901234",
            "Basic a12345678901234",
            "Bearer ***",
            "Token ***",
            "Basic ***",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::AUTH_HEADERS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow for {text:?}"
            );
            assert!(
                LogRule::AuthHeaders.spans(text).is_empty(),
                "expected no spans for {text:?}"
            );
        }
        for (text, want) in [
            ("Bearer a123456789012345", "Bearer ***"),
            ("Token ghp_0123456789abcdef", "Token ***"),
            ("Basic dXNlcjpwYXNzMTIzNDU2", "Basic ***"),
            ("basic\tdXNlcjpwYXNzMTIzNDU2", "basic\t***"),
            ("Bearer Basic dXNlcjpwYXNzMTIzNDU2", "Bearer Basic ***"),
            (
                "Bearer Authorization: Bearer short",
                "Bearer Authorization: Bearer ***",
            ),
            ("Authorization: Bearer short", "Authorization: Bearer ***"),
            (
                "Authorization: Token abcdefghijklmnop",
                "Authorization: Token ***",
            ),
            ("Authorization: Basic short", "Authorization: Basic ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_masks_the_strong_and_hyphenated_shapes() {
        for (text, want) in [
            // The strong shape (len >= 6, any scheme case): an ASCII digit.
            ("Bearer ab1234", "Bearer ***"),
            ("bearer ab1234", "bearer ***"),
            ("BEARER ab1234", "BEARER ***"),
            // ... a non-hyphen token punctuation byte.
            ("Bearer abc.def", "Bearer ***"),
            ("Bearer abc_def", "Bearer ***"),
            ("Bearer abc+def", "Bearer ***"),
            ("Bearer abc/def", "Bearer ***"),
            ("Bearer abcde=", "Bearer ***"),
            ("Bearer abc~de", "Bearer ***"),
            // ... or internal mixed case.
            ("Bearer abCdef", "Bearer ***"),
            // The hyphenated shape (len >= 8, uppercase-B scheme).
            ("Bearer status-secret", "Bearer ***"),
            ("BEARER api-token", "BEARER ***"),
            // Only the token span masks; the frame and a structural closer stay.
            ("curl -H 'Bearer status-secret'", "curl -H 'Bearer ***'"),
            ("(Bearer ab1234)", "(Bearer ***)"),
            ("Bearer ab1234, next", "Bearer ***, next"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(text, RuleSet::BARE_BEARER),
                want,
                "{text:?} is a one-round value"
            );
        }
    }

    #[test]
    fn bare_bearer_leaves_prose_and_malformed_candidates_alone() {
        for text in [
            // Lowercase hyphenated prose: the hyphenated shape needs the
            // uppercase-B scheme, so financial prose keeps its words.
            "bearer non-transferable",
            "bearer co-signer",
            "bearer status-secret",
            // A plain single word carries no shape tell.
            "Bearer secretword",
            "bearer secretword",
            // Below the strong floor, and below the hyphenated floor when the
            // hyphen is the only tell.
            "Bearer ab12",
            "Bearer ab-cd",
            "Bearer ab-cdef",
            // Digits and punctuation with no ASCII letter.
            "Bearer 123456",
            "Bearer 12-34-56-78",
            "Bearer ...",
            // Only `Bearer` opens this rule.
            "Token ab1234",
            "Basic ab1234",
            // Horizontal whitespace only: a newline is not a separator.
            "Bearer\nab1234",
            // A reserved `key:` anchor whose name must survive for the
            // downstream rules.
            "Bearer Authorization: Bearer short",
            "Bearer access_token: secret123",
            "Bearer Set-Cookie: sid=secret123",
            "Bearer accessToken: secret123",
            // No valid token run at all (the `***` fixed point included).
            "Bearer ***",
            "Bearer ",
            "Bearer",
            // Hyphens that no alphanumeric pair flanks.
            "Bearer -abcdefg",
            "Bearer abcdefg-",
            "Bearer ab--cdefg",
            // The left anchor blocks a mid-word scheme.
            "fooBearer ab1234",
            "abBearer ab1234",
            "_Bearer ab1234",
        ] {
            assert!(
                matches!(scrub_log_text(text, RuleSet::BARE_BEARER), Cow::Borrowed(_)),
                "expected identity borrow for {text:?}"
            );
            assert!(
                LogRule::BareBearer.spans(text).is_empty(),
                "expected no spans for {text:?}"
            );
        }
    }

    #[test]
    fn bare_bearer_masks_punctuation_and_escaped_whitespace_delimited_tokens() {
        // Every delimiter this lane admits after the run: the value masks
        // whole, the delimiter stays, and neither shape keeps any of the
        // secret. The first three rows are the reported shapes and the fourth
        // is the query-string one, whose `?auth=` value the query pass then
        // masks once the surviving `Bearer` keyword stops hiding it.
        for (text, want) in [
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=Bearer ***&",
            ),
            ("Bearer abc123secret?", "Bearer ***?"),
            ("Bearer abc123secret|", "Bearer ***|"),
            ("Bearer abc123secret!", "Bearer ***!"),
            ("Bearer abc123secret&next=1", "Bearer ***&next=1"),
            // A direct `:` ends the phrase before end of text, whitespace, or
            // a literal escaped whitespace spelling.
            ("Bearer abc123secret:", "Bearer ***:"),
            ("Bearer abc123secret: ", "Bearer ***: "),
            ("Bearer abc123secret:\t", "Bearer ***:\t"),
            ("Bearer abc123secret:\n", "Bearer ***:\n"),
            ("Bearer abc123secret:\\n", "Bearer ***:\\n"),
            ("Bearer abc123secret\\n", "Bearer ***\\n"),
            ("Bearer abc123secret\\r", "Bearer ***\\r"),
            ("Bearer abc123secret\\t", "Bearer ***\\t"),
            // A padded run is never a key anchor, so its colon needs no
            // reserved-name check.
            ("Bearer YWJjMTIz==:", "Bearer ***:"),
            ("Bearer YWJjMTIz==: expired", "Bearer ***: expired"),
            ("Bearer YWJjMTIz==!", "Bearer ***!"),
            ("Bearer abc123secret!!", "Bearer ***!!"),
            // Framed quotes carry the same delimiters: a plain closer needs no
            // guard, an escaped one is admitted inside its matching frame.
            ("\"Bearer abc123secret\"!", "\"Bearer ***\"!"),
            ("\"Bearer abc123secret\"&k=v", "\"Bearer ***\"&k=v"),
            ("'Bearer abc123secret'#frag", "'Bearer ***'#frag"),
            ("\\\"Bearer abc123secret\\\"\\n", "\\\"Bearer ***\\\"\\n"),
            (
                "{\"msg\": \"retry with Bearer abc123secret!\"}",
                "{\"msg\": \"retry with Bearer ***!\"}",
            ),
        ] {
            for shape in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                let out = scrub(text, shape);
                assert_eq!(out, want, "{text:?} under {shape:?}");
                assert!(
                    !out.contains("abc123secret") && !out.contains("YWJjMTIz"),
                    "{text:?} leaked under {shape:?}: {out:?}"
                );
                assert_eq!(
                    scrub(&out, shape),
                    out,
                    "{text:?} is a one-round fixed point"
                );
                assert_eq!(
                    scrub_log_text_once(text, shape),
                    want,
                    "{text:?} is a one-round value"
                );
            }
            let all_out = scrub(text, RuleSet::ALL);
            assert!(
                !all_out.contains("abc123secret") && !all_out.contains("YWJjMTIz"),
                "{text:?} leaked under RuleSet::ALL: {all_out:?}"
            );
        }
    }

    #[test]
    fn bare_bearer_reported_shapes_mask_exactly_under_all_rules() {
        for (text, want) in [
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=*** ***&",
            ),
        ] {
            let out = scrub(text, RuleSet::ALL);
            assert_eq!(out, want, "{text:?}");
            assert!(!out.contains("abc123secret"), "{text:?} leaked: {out:?}");
        }
    }

    #[test]
    fn bare_bearer_punctuation_keeps_urls_key_frames_and_challenges_whole() {
        // The widened boundary must not turn token material, a reserved
        // `key:` anchor, or an unframed challenge parameter into a credential.
        for text in [
            // A colon inside token material is value content.
            "Bearer host123:8080",
            "Bearer https123://example.com",
            "Bearer user123:pass",
            "Bearer key123:\"val\"",
            "Bearer abc123secret:expired",
            "{\"msg\":\"Bearer abc123secret:\"}",
            // Reserved `key:` anchors keep their names instead of being
            // overwritten as token values.
            "Bearer Authorization: secret",
            "Bearer proxy_authorization: secret",
            "Bearer x-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
            "Bearer Set-Cookie: sid=secret",
            "Bearer x-api-key: secret",
            "Bearer access_token: secret",
            // Bytes this lane still rejects: an email, percent-encoding, a
            // pre-masked value, function/indexing/template syntax, a
            // backtick, and a general backslash.
            "Bearer abc123secret@example.com",
            "Bearer abc123secret%20bar",
            "Bearer ab1234***",
            "Bearer abc123secret(x)",
            "Bearer abc123secret[0]",
            "Bearer abc123secret{obj}",
            "Bearer abc123secret<tag>",
            "Bearer abc123secret$var",
            "Bearer abc123secret^caret",
            "Bearer realm=`cmd`",
            "Bearer abc123secret\\q",
            // An unframed challenge parameter keeps its quote and delimiters.
            "Bearer realm=\"!admin\"",
            "Bearer realm=\"#1\"",
            "Bearer realm=\"&all\"",
            "Bearer realm=\"\\nval\"",
            // New post-quote delimiters still require a matching opening frame.
            "Bearer abc123secret\\\"!",
            "\\\"Bearer abc123secret\\'\\n",
        ] {
            for shape in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                assert_eq!(scrub(text, shape), text, "{text:?} under {shape:?}");
                assert!(
                    LogRule::BareBearer.spans(text).is_empty(),
                    "expected no spans for {text:?}"
                );
            }
        }
        // An underscore blocks the word-byte rule, so these names are not
        // anchors: the run is a credential and the colon closes its phrase.
        for (text, want) in [
            ("Bearer x-proxy_authorization: secret", "Bearer ***: secret"),
            ("Bearer my_authorization: secret", "Bearer ***: secret"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_punctuation_stays_monotonic_and_preserves_correlation_tokens() {
        // Admitting `!`/`?`/`#`/`|` must not regress the header names whose
        // `=`-anchored values `api_key_headers` and `auth_headers` scrub.
        for (text, want) in [
            ("Bearer x-api-key=!secret", "Bearer x-api-key=***"),
            ("Bearer api_key= secret", "Bearer api_key= ***"),
            ("Bearer authorization= secret", "Bearer authorization= ***"),
            ("Bearer password=!secret", "Bearer password=***"),
            ("Bearer x_goog_api_key=!secret", "Bearer x_goog_api_key=***"),
        ] {
            let out = scrub(text, RuleSet::ALL);
            assert_eq!(out, want, "{text:?}");
            assert!(!out.contains("secret"), "{text:?} leaked: {out:?}");
        }
        // Sweep every reserved header and OAuth name so none of them can be
        // overwritten by either bare lane and all of them scrub their value
        // under `RuleSet::ALL`.
        let mut reserved_cases = Vec::new();
        for name in AUTH_HEADER_NAMES.iter().chain(API_KEY_HEADER_NAMES.iter()) {
            reserved_cases.push(format!("Bearer {name}=!SECRETVALUE"));
            reserved_cases.push(format!("Bearer {name}= SECRETVALUE"));
            reserved_cases.push(format!("Bearer {name}: SECRETVALUE"));
        }
        for name in COOKIE_HEADER_NAMES {
            reserved_cases.push(format!("Bearer {name}: sid=SECRETVALUE"));
        }
        for name in OAUTH_KEY_NAMES {
            reserved_cases.push(format!("Bearer {name}: SECRETVALUE"));
        }
        for text in &reserved_cases {
            for bare in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                assert_eq!(scrub(text, bare), *text, "{text:?} under {bare:?}");
            }
            let out = scrub(text, RuleSet::ALL);
            assert!(!out.contains("SECRETVALUE"), "{text:?} leaked: {out:?}");
        }
        // A composed correlation token is already the redacted form, so the
        // bare lanes leave it while the wider `auth_headers` arm in
        // `LOG_RULES_ALL` masks the whole value.
        for token in ["AKIA~d46f248e6407!", "AKIA~d46f248e6407&"] {
            let text = format!("Bearer {token}");
            for shape in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                assert_eq!(scrub(&text, shape), text, "{text:?} under {shape:?}");
            }
            assert_eq!(scrub(&text, RuleSet::ALL), "Bearer ***", "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_preserves_assignment_anchors_and_escaped_frames() {
        // The four guards, one row per documented decision: the bare lane may
        // never overwrite an assignment anchor or a header frame, and it must
        // accept the singly escaped quote frames it used to miss. Every row
        // also pins that one round already reaches its final value.
        for (text, want) in [
            // Guard 1: a spaced or quoted `=`/`:` keeps the key/header name.
            ("Bearer access_token = val", "Bearer access_token = val"),
            ("Bearer access_token : val", "Bearer access_token : val"),
            (
                "{\"Bearer access_token\": \"secret123\"}",
                "{\"Bearer access_token\": \"secret123\"}",
            ),
            (
                "{\"Bearer access_token \": \"secret123\"}",
                "{\"Bearer access_token \": \"secret123\"}",
            ),
            (
                "{\"Bearer Set-Cookie\": \"sid=secret123\"}",
                "{\"Bearer Set-Cookie\": \"sid=secret123\"}",
            ),
            (
                "\\\"Bearer access_token\\\": \\\"secret123\\\"",
                "\\\"Bearer access_token\\\": \\\"secret123\\\"",
            ),
            // Guard 2: a reserved `=`-anchored credential key keeps its anchor.
            (
                "Bearer password=\"my-real-db-password\"",
                "Bearer password=\"my-real-db-password\"",
            ),
            ("Bearer password=\")secret\"", "Bearer password=\")secret\""),
            ("Bearer password=)secret", "Bearer password=)secret"),
            ("Bearer password==>secret", "Bearer password==>secret"),
            (
                "Bearer access_token==>secret",
                "Bearer access_token==>secret",
            ),
            ("Bearer password= mysecret", "Bearer password= mysecret"),
            ("Bearer access_token= ***", "Bearer access_token= ***"),
            (
                "\"Bearer password=\" my secret\"",
                "\"Bearer password=\" my secret\"",
            ),
            // Suffix-anchored reserved keys keep their anchor just as the
            // OAuth and conninfo passes anchor them.
            (
                "Bearer db.access_token= SECRETVALUE",
                "Bearer db.access_token= SECRETVALUE",
            ),
            (
                "Bearer svc/password= SECRETVALUE",
                "Bearer svc/password= SECRETVALUE",
            ),
            (
                "Bearer prod-client_secret= SECRETVALUE",
                "Bearer prod-client_secret= SECRETVALUE",
            ),
            (
                "Bearer x~id_token= SECRETVALUE",
                "Bearer x~id_token= SECRETVALUE",
            ),
            ("Bearer a+pwd= SECRETVALUE", "Bearer a+pwd= SECRETVALUE"),
            (
                "Bearer .password= SECRETVALUE",
                "Bearer .password= SECRETVALUE",
            ),
            // Uppercase and mixed-case reserved keys preserve their anchor too.
            (
                "Bearer PASSWORD= SECRETVALUE",
                "Bearer PASSWORD= SECRETVALUE",
            ),
            (
                "Bearer Access_Token= SECRETVALUE",
                "Bearer Access_Token= SECRETVALUE",
            ),
            (
                "Bearer CLIENTSECRET= SECRETVALUE",
                "Bearer CLIENTSECRET= SECRETVALUE",
            ),
            (
                "Bearer db.ACCESS_TOKEN= SECRETVALUE",
                "Bearer db.ACCESS_TOKEN= SECRETVALUE",
            ),
            // ASCII-word-preceded names are not anchored credential keys, and
            // `&` ends the value before any secret can follow.
            (
                "Bearer myaccess_token= SECRETVALUE",
                "Bearer *** SECRETVALUE",
            ),
            ("Bearer notpassword= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer db_password= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer password= &x=1", "Bearer *** &x=1"),
            ("Bearer db.access_token= &x=1", "Bearer *** &x=1"),
            // ... while a non-reserved padded token still masks.
            ("Bearer dG9rZW4= next", "Bearer *** next"),
            ("Bearer dG9rZW4= rejected", "Bearer *** rejected"),
            ("Bearer dG9rZW4==>secret", "Bearer ***>secret"),
            // Guard 3: a closing quote must end at a clean boundary; a
            // matching opening frame also accepts its enclosing outer quote.
            (
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
            ),
            ("Bearer realm=\" admin\"", "Bearer realm=\" admin\""),
            ("Bearer realm=\"\"", "Bearer realm=\"\""),
            ("Bearer dG9rZW4=\" next", "Bearer dG9rZW4=\" next"),
            ("\"Bearer dG9rZW4=\" next", "\"Bearer ***\" next"),
            (
                "curl -H 'Bearer dG9rZW4=' https://x",
                "curl -H 'Bearer ***' https://x",
            ),
            (
                "{\"msg\": \"failed Bearer dG9rZW4=\"}",
                "{\"msg\": \"failed Bearer ***\"}",
            ),
            (
                "{\"msg\": \"failed Bearer dG9rZW4=\" , \"k\": 1}",
                "{\"msg\": \"failed Bearer ***\" , \"k\": 1}",
            ),
            // The escaped repr/JSON frames the boundary set used to miss.
            ("\\\"Bearer dG9rZW4=\\\"", "\\\"Bearer ***\\\""),
            ("\\'Bearer dG9rZW4=\\'", "\\'Bearer ***\\'"),
            ("\\\"Bearer ab1234\\\"", "\\\"Bearer ***\\\""),
            // Even backslash parity before an opening quote is a plain quote:
            // it pairs with a plain closer and does not pair with an escaped
            // closer before an outer quote or content.
            (r#"\\"Bearer dG9rZW4=" next"#, r#"\\"Bearer ***" next"#),
            (r#"\\"Bearer dG9rZW4=\"""#, r#"\\"Bearer dG9rZW4=\"""#),
            (
                r#"\\"Bearer dG9rZW4=\" next"#,
                r#"\\"Bearer dG9rZW4=\" next"#,
            ),
            // ... and an enclosing outer quote after a matching frame.
            ("'\"Bearer dG9rZW4=\"'", "'\"Bearer ***\"'"),
            ("\"\\\"Bearer dG9rZW4=\\\"\"", "\"\\\"Bearer ***\\\"\""),
            // Guard 4: a spaced quote after the `=` is a spaced assignment.
            ("Bearer abc.def= \"val\"", "Bearer abc.def= \"val\""),
            ("Bearer abc.def= \\\"val\\\"", "Bearer abc.def= \\\"val\\\""),
            // The shape guard still fires on a padded token whose padding is
            // token content.
            ("Bearer abcde=", "Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(text, RuleSet::BARE_BEARER),
                want,
                "{text:?} is a one-round value"
            );
        }
    }

    #[test]
    fn bare_bearer_stays_monotonic_over_the_default_chain() {
        // Each row is text `LOG_RULES_DEFAULT` already scrubs: enabling the
        // opt-in lane (or `RuleSet::ALL`) must never re-expose that secret.
        for (text, want) in [
            (
                "Bearer access_token=\"my-real-oauth-secret-value\"",
                "Bearer access_token=\"***\"",
            ),
            (
                "Bearer password=\"my-real-db-password\"",
                "Bearer password=***",
            ),
            (
                "Bearer access_token = \"secret123\"",
                "Bearer access_token = \"***\"",
            ),
            (
                "{\"Bearer access_token\": \"secret123\"}",
                "{\"Bearer access_token\": \"***\"}",
            ),
            ("Bearer password= mysecret", "Bearer password= ***"),
            ("Bearer password=)secret", "Bearer password=***"),
            ("Bearer password==>secret", "Bearer password=***"),
            ("Bearer access_token==>secret", "Bearer access_token=***"),
            (
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::DEFAULT), want, "{text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
        }
        // Every reserved key, every separator spelling, and every value framing
        // the conninfo/OAuth grammars accept: the planted secret never survives
        // `RuleSet::ALL`, whose bare lane must leave the anchor intact.
        // Digit-free: `auth_headers`' standalone guard must not mask the whole
        // value and make this guard's verification vacuous.
        const SECRET: &str = "SECRETVALUE";
        for key in OAUTH_KEY_NAMES.iter().chain(PARAM_NAMES.iter()) {
            for variant in [
                (*key).to_string(),
                key.to_ascii_uppercase(),
                format!("db.{key}"),
                format!("svc/{key}"),
                format!("prod-{key}"),
                format!("x~{key}"),
                format!("a+{key}"),
            ] {
                for shape in [
                    format!("Bearer {variant}={SECRET}"),
                    format!("Bearer {variant}= {SECRET}"),
                    format!("Bearer {variant}=\t{SECRET}"),
                    format!("Bearer {variant} = {SECRET}"),
                    format!("Bearer {variant}=\"{SECRET}\""),
                    format!("Bearer {variant}= \"{SECRET}\""),
                    format!("Bearer {variant}==>{SECRET}"),
                ] {
                    let default_out = scrub(shape.as_str(), RuleSet::DEFAULT);
                    assert!(
                        !default_out.contains(SECRET),
                        "default chain should scrub {shape:?} -> {default_out:?}"
                    );
                    let all_out = scrub(shape.as_str(), RuleSet::ALL);
                    assert!(!all_out.contains(SECRET), "{shape:?} -> {all_out:?}");
                }
            }
        }
    }

    #[test]
    fn a_rejected_bare_bearer_candidate_never_consumes_a_later_credential() {
        for (text, want) in [
            (
                "Bearer Authorization: Bearer ab1234",
                "Bearer Authorization: Bearer ***",
            ),
            ("Bearer short Bearer ab1234", "Bearer short Bearer ***"),
            ("Bearer a:b Bearer ab1234", "Bearer a:b Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_combines_with_auth_headers_before_jwt_tokens() {
        // One pass, both rules: the header's own verdict masks the short
        // value it always masked, and the arm masks the token it would not.
        let text = "Authorization: Bearer short Bearer ab1234";
        assert_eq!(
            scrub(text, RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER),
            "Authorization: Bearer *** Bearer ***"
        );
        assert_eq!(
            LogRule::AuthHeaders.spans(text),
            vec![(22, 27)],
            "the header arm keeps its pinned span"
        );
        // The pass runs before `jwt_tokens`: a padded JWT masks whole under
        // `bare_bearer`, while `jwt_tokens` alone would stop before its `=`.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
        let padded = format!("Bearer {jwt}=");
        assert_eq!(scrub(&padded, RuleSet::JWT_TOKENS), "Bearer ***=");
        assert_eq!(
            scrub(&padded, RuleSet::BARE_BEARER | RuleSet::JWT_TOKENS),
            "Bearer ***"
        );
        // The combined output stays an `auth_headers` fixed point, and the
        // standalone rule's spans agree with its own chain lane.
        for text in [
            "Authorization: Bearer short Bearer ab1234",
            "Bearer a:b Bearer status-secret",
            "Bearer ab1234 Authorization: Bearer abc.def",
            "Authorization: Bearer Bearer ab1234",
            "Authorization: Token Bearer status-secret",
            "Authorization: Basic Bearer ab1234",
            "Bearer ab1234)abcdefghijklmnop",
        ] {
            let combined = scrub(text, RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER);
            assert_eq!(
                scrub(&combined, RuleSet::AUTH_HEADERS),
                combined,
                "{text:?}: the combined output is an `auth_headers` fixed point"
            );
            assert_eq!(
                splice_edits(text, &LogRule::BareBearer.spans(text), "***"),
                scrub(text, RuleSet::BARE_BEARER),
                "{text:?}: `LogRule::BareBearer` agrees with its own lane"
            );
        }
        // Doubled-scheme headers and wide overlaps: both grammars scan the
        // input independently and union overlapping spans, so a framed header
        // value never hides a following bare-Bearer credential while shared
        // matches keep `auth_headers`' wider span; under `RuleSet::ALL`,
        // `auth_headers_strict` resolves punctuated nested schemes atomically
        // while space-separated inner schemes keep their separate mask spans.
        for (text, want_combined, want_all) in [
            (
                "Authorization: Bearer Bearer ab1234",
                "Authorization: Bearer *** ***",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Token Bearer status-secret",
                "Authorization: Token *** ***",
                "Authorization: Token ***",
            ),
            (
                "Authorization: Basic Bearer ab1234",
                "Authorization: Basic *** ***",
                "Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer (Bearer ab1234)",
                "Authorization: Bearer ***)",
                "Authorization: Bearer ***)",
            ),
            ("Bearer ab1234)abcdefghijklmnop", "Bearer ***", "Bearer ***"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER),
                want_combined,
                "{text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "{text:?}");
        }
        // A reserved `key:` anchor keeps key/header names intact so downstream
        // `cookie_headers` and `oauth_tokens` mask their secrets under
        // `RuleSet::ALL`.
        for (text, want) in [
            ("Bearer access_token: secret123", "Bearer access_token: ***"),
            ("Bearer Set-Cookie: sid=secret123", "Bearer Set-Cookie: ***"),
            ("Bearer accessToken: secret123", "Bearer accessToken: ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
        }
        // `merge_overlapping_spans` unions strict overlaps and keeps adjacent
        // spans distinct, over any number of sorted span lists.
        assert_eq!(
            merge_overlapping_spans(&[&[(0, 5), (10, 15)], &[(5, 10)]]),
            vec![(0, 5), (5, 10), (10, 15)]
        );
        assert_eq!(
            merge_overlapping_spans(&[&[(0, 8)], &[(4, 12)]]),
            vec![(0, 12)]
        );
        assert_eq!(
            merge_overlapping_spans(&[&[(2, 10)], &[(2, 6), (12, 16)]]),
            vec![(2, 10), (12, 16)]
        );
        assert_eq!(
            merge_overlapping_spans(&[&[(0, 4)], &[(2, 6)], &[(10, 12), (12, 14)]]),
            vec![(0, 6), (10, 12), (12, 14)]
        );
    }

    #[test]
    fn bare_bearer_is_opt_in() {
        let text = "Bearer status-secret";
        assert!(matches!(
            scrub_log_text(text, RuleSet::DEFAULT),
            Cow::Borrowed(_)
        ));
        assert_eq!(scrub(text, RuleSet::ALL), "Bearer ***");
        assert_eq!(scrub(text, RuleSet::BARE_BEARER), "Bearer ***");
        assert!(!RuleSet::DEFAULT.bare_bearer());
        assert!(RuleSet::ALL.bare_bearer());
    }

    #[test]
    fn oauth_token_parameters_mask_under_every_key_and_delimiter() {
        for key in [
            "access_token",
            "refresh_token",
            "id_token",
            "accessToken",
            "refreshToken",
            "idToken",
            "client_secret",
            "client_assertion",
            "clientSecret",
            "clientAssertion",
        ] {
            for (text, want) in [
                (format!("?{key}=tok1&x=1"), format!("?{key}=***&x=1")),
                (format!("&{key}=tok1"), format!("&{key}=***")),
                (format!("{key}=tok1"), format!("{key}=***")),
                (format!("{key}: tok1"), format!("{key}: ***")),
                (
                    format!("\"{key}\": \"tok1\""),
                    format!("\"{key}\": \"***\""),
                ),
            ] {
                assert_eq!(scrub(&text, RuleSet::OAUTH_TOKENS), want, "{text:?}");
            }
        }
        // Case-insensitive keys, a mid-word prefix is not an anchor, and
        // an empty value is not a mask.
        assert_eq!(
            scrub("?ACCESS_TOKEN=t1", RuleSet::OAUTH_TOKENS),
            "?ACCESS_TOKEN=***"
        );
        for text in [
            "?xaccess_token=v",
            "?xclient_secret=v",
            "xclientAssertion=v",
            "?access_token=",
            "access_token",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::OAUTH_TOKENS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow for {text:?}"
            );
        }
    }

    #[test]
    fn oauth_token_values_consume_backslash_escapes() {
        for (text, want) in [
            // A JSON escape at the value's head no longer stops the scan.
            (
                r#""access_token": "\u005asecret123""#,
                r#""access_token": "***""#,
            ),
            (
                r#""access_token": "abc\/def\u002fghi""#,
                r#""access_token": "***""#,
            ),
            // An escaped backslash is content, so a value ending in one still
            // closes at the quote that follows it.
            (r#""access_token": "secret\\""#, r#""access_token": "***""#),
            // The escaped-JSON closing quote ends the value BEFORE its
            // backslash, so the framing survives.
            (
                r#"\"access_token\": \"secret\""#,
                r#"\"access_token\": \"***\""#,
            ),
            (
                r#"\'refresh_token\': \'abc\/def\'"#,
                r#"\'refresh_token\': \'***\'"#,
            ),
            // A doubly escaped quote inside an escaped-JSON value is
            // content, including at the value's head; a closing escape
            // followed by a structural closer still ends the value.
            (
                r#"\"client_secret\": \"se\\\"cret\""#,
                r#"\"client_secret\": \"***\""#,
            ),
            (
                r#"\"client_secret\": \"\\\"secret\""#,
                r#"\"client_secret\": \"***\""#,
            ),
            (
                r#"\'client_secret\': \'se\\\'cret\'"#,
                r#"\'client_secret\': \'***\'"#,
            ),
            (
                r#"\"access_token\": \"secret\\\"}"#,
                r#"\"access_token\": \"***\"}"#,
            ),
            // A structural char after an inner quote is credential content,
            // not necessarily the object's closer. The later escaped quote
            // resolves the saved closing candidate without a second scan.
            (
                r#"\"client_secret\": \"se\\\"}cret\"}"#,
                r#"\"client_secret\": \"***\"}"#,
            ),
            (
                r#"\"client_secret\": \"\\\"]secret\"}"#,
                r#"\"client_secret\": \"***\"}"#,
            ),
            // Unquoted values consume escapes too, and still stop at an
            // unescaped query separator.
            (
                r"access_token=abc\/def\u002fghi&expires_in=3600",
                "access_token=***&expires_in=3600",
            ),
            (
                r"client_secret=\u005aabc\\&scope=read",
                "client_secret=***&scope=read",
            ),
            (
                r#""client_assertion": "\u005aabc\\\\""#,
                r#""client_assertion": "***""#,
            ),
            // A quote-bearing escape inside a normal quoted value is
            // content, not an escaped-JSON closing frame.
            (
                r#""client_secret": "se\"cret""#,
                r#""client_secret": "***""#,
            ),
            (r#"'access_token': 'se\'cret'"#, r#"'access_token': '***'"#),
            (
                r#""client_secret": "\"secret""#,
                r#""client_secret": "***""#,
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::OAUTH_TOKENS), want, "{text:?}");
        }
    }

    #[test]
    fn jwt_tokens_mask_the_compact_shape_only() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
        assert_eq!(
            scrub(&format!("token {jwt} end"), RuleSet::JWT_TOKENS),
            "token *** end"
        );
        // Three-label hostnames and short/two-segment shapes never match.
        for text in [
            "a.eyJhbGciOiJIUzI1NiJ9.c.example",
            "eyJa.b.c",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ] {
            assert_eq!(scrub(text, RuleSet::JWT_TOKENS), text, "{text:?}");
        }
        // A word char glued to the head kills the leading `\b`.
        assert_eq!(
            scrub(&format!("x{jwt}"), RuleSet::JWT_TOKENS),
            format!("x{jwt}")
        );
        // A dash-led tail ends the match before the dash's boundary, and a
        // long near-miss flood terminates (no rescan of the walked run).
        let flood = format!("eyJ{}", "a".repeat(50_000));
        assert_eq!(scrub(&flood, RuleSet::JWT_TOKENS), flood);
    }

    #[test]
    fn presigned_signature_parameters_mask_their_values() {
        for name in [
            "X-Amz-Signature",
            "X-Amz-Security-Token",
            "X-Goog-Signature",
            "signature",
            "sig",
        ] {
            for (text, want) in [
                (format!("?{name}=abc123&x=1"), format!("?{name}=***&x=1")),
                (format!("&{name}=abc123"), format!("&{name}=***")),
                (format!("{name}=abc123"), format!("{name}=***")),
            ] {
                assert_eq!(scrub(&text, RuleSet::PRESIGNED_URL_SIGS), want, "{text:?}");
            }
        }
        assert_eq!(
            scrub("?sig=a%2Bb_c-d", RuleSet::PRESIGNED_URL_SIGS),
            "?sig=***"
        );
        // A suffix name is not an anchor target and a plain key/value is
        // not a signature.
        for text in ["?signaturex=abc", "?xsig=abc", "ok=1&user=abc"] {
            assert_eq!(scrub(text, RuleSet::PRESIGNED_URL_SIGS), text, "{text:?}");
        }
        // Raw base64 credentials (+, /, and interior/trailing =) mask whole
        // without crossing structural delimiters or non-ASCII bytes.
        for (text, want) in [
            (
                "?X-Amz-Security-Token=QUJD+REVG/R0hJ==&next=1",
                "?X-Amz-Security-Token=***&next=1",
            ),
            (
                "?X-Amz-Security-Token=/path/to/cred==&next=1",
                "?X-Amz-Security-Token=***&next=1",
            ),
            ("?X-Goog-Signature=+leading/plus=", "?X-Goog-Signature=***"),
            ("?X-Goog-Signature=QUJD+REVG/R0hJ", "?X-Goog-Signature=***"),
            (
                r#"{"url": "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ=="}"#,
                r#"{"url": "https://s3/k?X-Amz-Security-Token=***"}"#,
            ),
            (
                "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ==#fragment",
                "https://s3/k?X-Amz-Security-Token=***#fragment",
            ),
            ("Signature=abc\u{017f}", "Signature=***\u{017f}"),
        ] {
            assert_eq!(scrub(text, RuleSet::PRESIGNED_URL_SIGS), want, "{text:?}");
            assert_eq!(scrub(text, RuleSet::DEFAULT), want, "{text:?}");
        }
        // A leading `=` or `*` is rejected on byte 0 so comparisons and
        // already-masked values stay untouched with zero allocation.
        for text in ["if sig==1:", "signature==None"] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::PRESIGNED_URL_SIGS),
                    Cow::Borrowed(s) if s == text
                ),
                "{text:?}"
            );
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::DEFAULT),
                    Cow::Borrowed(s) if s == text
                ),
                "{text:?}"
            );
        }
        assert!(matches!(
            scrub_log_text("?sig=***", RuleSet::PRESIGNED_URL_SIGS),
            Cow::Borrowed("?sig=***")
        ));
        assert_eq!(scrub("?sig=***", RuleSet::DEFAULT), "?sig=***");
    }

    #[test]
    fn the_conninfo_pass_accepts_spaces_and_every_quote_leg() {
        // `[ \t]*` around the `=`, and the libpq quoted, SQL-doubled,
        // double-quoted and unquoted value legs.
        for (text, want) in [
            ("host=db pwd = 'my''pass'", "host=db pwd = ***"),
            ("password = \"secret\"", "password = ***"),
            ("password = spaced", "password = ***"),
            ("host=db pwd='a\\'b'", "host=db pwd=***"),
            ("password =  'a b'", "password =  ***"),
            ("host=db pwd = ''", "host=db pwd = ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::LIBPQ_CONNINFO_CREDS), want, "{text:?}");
        }
    }

    #[test]
    fn the_log_secret_pass_uses_the_high_precision_set_and_the_opt_in_lane() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let ghp = concat!("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij");
        // The default secret lane masks the prefixed token and leaves the
        // bare-40-hex SHA alone.
        assert_eq!(
            scrub(&format!("{sha} {ghp}"), RuleSet::SECRET_TOKENS),
            format!("{sha} ***")
        );
        // The truncated-PEM lane redacts an unterminated block through EOF,
        // and joins the secret lane in one scan.
        let open = "key -----BEGIN RSA PRIVATE KEY-----\nMIIB";
        assert_eq!(
            scrub(open, RuleSet::SECRET_TOKENS),
            open,
            "the lane is opt-in"
        );
        assert_eq!(
            scrub(open, RuleSet::PEM_KEY_TRUNCATED | RuleSet::SECRET_TOKENS),
            "key ***"
        );
        // The opt-in bare-hex lane is not part of the log chain's set.
        assert_eq!(scrub(sha, RuleSet::ALL), sha);
    }

    #[test]
    fn bare_query_credentials_mask_at_byte_zero_and_nowhere_else() {
        // The extended key set at a byte-0 anchor: an index-0 parameter of a
        // query-shaped log field masks, and the `?`/`&` anchors keep working.
        for (text, want) in [
            ("key=x", "key=***"),
            ("token=x&auth=y", "token=***&auth=***"),
            ("AUTH=x", "AUTH=***"),
            ("?key=x", "?key=***"),
            ("a=1&key=x", "a=1&key=***"),
            // The extended value grammar still applies: `[ \t]*` around the
            // `=`, quoted and unquoted legs, and `;` is value content, never a
            // parameter separator.
            ("key = 'a b'", "key = ***"),
            ("key=x;token=y", "key=***"),
            // An HTML-escaped separator is not a `&` anchor: `&amp;token` is
            // value tail, so only the byte-0 name masks.
            ("key=x&amp;token=y", "key=***&amp;token=y"),
        ] {
            assert_eq!(scrub(text, RuleSet::URI_QUERY_CREDS_BARE), want, "{text:?}");
        }
        // Byte 0, `?`, and `&` are the only anchors: never after whitespace or
        // a newline, no percent-decoding, no `&amp;` or `;` splitting, and an
        // empty value is not a mask.
        for text in [" key=x", "\nkey=x", "x=1 key=x", "%6bey=x", "key="] {
            assert_eq!(scrub(text, RuleSet::URI_QUERY_CREDS_BARE), text, "{text:?}");
        }
        // The narrow lanes stay byte-pinned and the bare lane is opt-in; the
        // widest selected query mode wins the whole pass, so selecting the bare
        // lane never re-exposes a name a narrower lane scrubs.
        assert_eq!(scrub("key=x", RuleSet::URI_QUERY_CREDS_EXTENDED), "key=x");
        assert_eq!(scrub("key=x", RuleSet::DEFAULT), "key=x");
        assert_eq!(scrub("key=x", RuleSet::ALL), "key=***");
        assert_eq!(
            scrub(
                "key=x",
                RuleSet::URI_QUERY_CREDS | RuleSet::URI_QUERY_CREDS_BARE
            ),
            "key=***"
        );
    }

    #[test]
    fn passwordless_userinfo_distinguishes_tokens_from_passworded_authorities() {
        for (text, want) in [
            ("https://token@host", "https://***@host"),
            (
                "postgres://worker@db.internal:5432/prod",
                "postgres://***@db.internal:5432/prod",
            ),
            ("https://token@h/path?x=1", "https://***@h/path?x=1"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::URI_USERINFO_PASSWORDLESS),
                want,
                "{text:?}"
            );
        }
        // Every `user:password@host` shape keeps its colon before the
        // userinfo-ending `@`, so the password rule owns it and this lane adds nothing; an empty
        // authority has no userinfo byte at all.
        for text in [
            "https://user:pass@host",
            "https://u:p@ss@host",
            "https://user@contoso.com:pass@host",
            "https://:@host",
            "https://@host",
            "https://example.com:8080/api",
        ] {
            assert_eq!(
                scrub(text, RuleSet::URI_USERINFO_PASSWORDLESS),
                text,
                "{text:?}"
            );
        }
        // Opt-in, and fused with the password rule into one chain stage when
        // both are selected.
        assert_eq!(
            scrub("https://token@host", RuleSet::DEFAULT),
            "https://token@host"
        );
        assert_eq!(
            scrub("https://token@host", RuleSet::ALL),
            "https://***@host"
        );
        assert_eq!(
            scrub(
                "https://token@h postgres://u:pw@h",
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS
            ),
            "https://***@h postgres://u:***@h"
        );
        // Every non-empty selection of the three userinfo modes settles in
        // one round, including the fused and widest-mode combinations.
        let password = RuleSet::URI_USERINFO;
        let full = RuleSet::URI_USERINFO_FULL;
        let passwordless = RuleSet::URI_USERINFO_PASSWORDLESS;
        for rules in [
            password,
            full,
            passwordless,
            password | full,
            password | passwordless,
            full | passwordless,
            password | full | passwordless,
        ] {
            for text in [
                "https://token@h postgres://u:pw@db",
                "https://u:p@ss@h https://user@contoso.com:pass@h",
                "https://token@h\\nDETAIL:x@h",
                "https://user:pass\\nDETAIL:x@h",
                "https://@h https://:@h https://example.com:8080/api",
            ] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(scrub_log_text_once(&once, rules), once, "{text:?}");
            }
        }
    }

    #[test]
    fn auth_headers_extended_parses_the_structural_value_grammar() {
        // The known scheme table, both header names, and the structural
        // `#auth-param` / single-token / opaque value arms.
        for (text, want) in [
            (
                "Authorization: Bearer abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Proxy-Authorization: Basic dXNlcjpwYXNz",
                "Proxy-Authorization: Basic ***",
            ),
            (
                "Authorization: SCRAM-SHA-256 abcdef123456",
                "Authorization: SCRAM-SHA-256 ***",
            ),
            (
                "Authorization: vapid abcdef123456",
                "Authorization: vapid ***",
            ),
            // `Hawk` is a known scheme: the RFC 9110 single-token or
            // `#auth-param` grammar applies and the scheme prefix survives.
            (
                "Authorization: Hawk mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: haWk mac=SECRETMARKER123",
                "Authorization: haWk ***",
            ),
            (
                r#"Authorization: Hawk id="abc",mac="SECRETMARKER123""#,
                "Authorization: Hawk ***",
            ),
            (
                r#"Authorization=Hawk id="a&b",mac="SECRET"&next=1"#,
                "Authorization=Hawk ***&next=1",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range, Signature=abc",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest username=\"Mufasa\", realm=\"x\", response=\"abc\"",
                "Authorization: Digest ***",
            ),
            // The flattened-log spelling: escaped quotes in a BARE parameter
            // list. The structural detector accepts the escaped opening quote,
            // so the parser must consume that value or the parameter's content
            // would survive. The same holds for a later escaped parameter
            // after an unquoted one, for an inner escaped quote, and for an
            // unclosed value (which fails closed at the line end).
            (
                r#"Authorization: Digest username=\"Mufasa\", realm=\"x\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest algo=MD5, username=\"bob\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"a\\\"b\", realm=\"x\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"bob"#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"abcdef", realm=\"x\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"bob\" status=200"#,
                "Authorization: Digest *** status=200",
            ),
            // A token68 run (`abc==`) or padding before a closing frame
            // delimiter (`dXNlcjpwYXNz=)`) stays in the single-token branch.
            ("Authorization: Basic abc==", "Authorization: Basic ***"),
            (
                "Authorization: Basic dXNlcjpwYXNz=)",
                "Authorization: Basic ***)",
            ),
            // Malformed or empty `#auth-param` values (first-list, mid-list,
            // Unicode whitespace after `=`, or unquoted `=` collision) fail
            // closed to the bare line/record boundary without over-consuming
            // valid comma-less trailing fields.
            (
                "Authorization: Digest realm=\"x\", username=, response=\"deadbeef\"",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA1234567890/aws4_request, SignedHeaders=, Signature=fe5f1024",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest username=, response=\"deadbeef\"",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Digest realm=\u{00a0}secret123456",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Digest realm=\"x\", response=\"abc\" status=401",
                "Authorization: Digest *** status=401",
            ),
            (
                "Authorization: Digest realm=\"x\", response=\"abc\"; next=ok",
                "Authorization: Digest ***; next=ok",
            ),
            // `:` is admitted in a bare token so an account-scoped key masks.
            (
                "Authorization: ApiKey acct:secret123",
                "Authorization: ApiKey ***",
            ),
            // The opaque scheme-less branch needs the whole quoted value.
            ("Authorization: abcdefghijklmnop1234", "Authorization: ***"),
            (
                "Authorization: Bearer abcdef123456 status=200",
                "Authorization: Bearer *** status=200",
            ),
            // All four value frames.
            (
                "\"Authorization\": \"Bearer abcdef123456\"",
                "\"Authorization\": \"Bearer ***\"",
            ),
            (
                "'Authorization': 'Bearer abcdef123456'",
                "'Authorization': 'Bearer ***'",
            ),
            (
                "\\\"Authorization\\\": \\\"Bearer abcdef123456\\\"",
                "\\\"Authorization\\\": \\\"Bearer ***\\\"",
            ),
            (
                "curl -H 'Authorization: Bearer abcdef'",
                "curl -H 'Authorization: Bearer ***'",
            ),
            // Escaped wrapper quotes classify as `EscapedQuoted` (preserving
            // trailing record content), while even backslash runs stay plain
            // `WrapperQuoted`.
            (
                r#"{"msg": "curl -H \"Authorization: Bearer abcdef\" https://api.example.com/v1", "status": 401}"#,
                r#"{"msg": "curl -H \"Authorization: Bearer ***\" https://api.example.com/v1", "status": 401}"#,
            ),
            (
                r#"{"msg": "curl -H \'Authorization: Bearer abcdef\' https://api.example.com/v1"}"#,
                r#"{"msg": "curl -H \'Authorization: Bearer ***\' https://api.example.com/v1"}"#,
            ),
            (
                r#"\\"Authorization: Bearer abcdef" trailing"#,
                r#"\\"Authorization: Bearer ***" trailing"#,
            ),
            // The one-round fixed point: an already-masked value is left alone.
            ("Authorization: Bearer ***", "Authorization: Bearer ***"),
            (
                r#"body="{\"Authorization\": \"tok1234567890123 ""#,
                r#"body="{\"Authorization\": \"***"#,
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_EXTENDED),
                want,
                "{text:?}"
            );
        }
        // Spared: prose, 2-word PascalCase enums, a hyphen-prefixed header
        // name, and a challenge header whose parameters are not a credential.
        for text in [
            "Authorization: unable to authenticate",
            "Authorization: InvalidSignature",
            "Authorization: PermissionDenied",
            "X-Authorization: Bearer abcdef123456",
            "WWW-Authenticate: Bearer realm=\"admin\"",
            "Authorization: Bearer",
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_EXTENDED),
                text,
                "{text:?}"
            );
        }
        // Opt-in; the standalone `auth_headers` lane keeps its narrower span.
        assert_eq!(
            scrub("Authorization: Bearer abcdef123456", RuleSet::DEFAULT),
            "Authorization: Bearer ***"
        );
        assert_eq!(
            scrub("Authorization: abcdefghijklmnop1234", RuleSet::AUTH_HEADERS),
            "Authorization: abcdefghijklmnop1234"
        );
        assert_eq!(
            scrub("Authorization: abcdefghijklmnop1234", RuleSet::ALL),
            "Authorization: ***"
        );
        // The three lanes merge by overlap union in one chain stage, and the
        // extended grammar's quoted value masks whole.
        assert_eq!(
            scrub(
                "Authorization: Bearer Bearer ab1234",
                RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER
            ),
            "Authorization: Bearer *** ***"
        );
        assert_eq!(
            scrub(
                "\"Authorization\": \"Bearer Bearer ab1234\"",
                RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER | RuleSet::AUTH_HEADERS_EXTENDED
            ),
            "\"Authorization\": \"Bearer ***\""
        );
    }

    #[test]
    fn the_minted_gateway_tokens_compose_and_survive_the_log_secret_lane() {
        // The composition contract for the guarded `w-`/`wa-` bands: a
        // `scrub_secrets` match becomes `<head>~<12 lowercase hex>`, and that
        // already-redacted form passes the log secret lane verbatim, while a
        // value lane keeps it rather than masking it again.
        for head in ["w-", "wa-"] {
            let raw = format!("{head}{}", "aA1z".repeat(8));
            let token =
                crate::secret_impl::scrub_secrets(&raw, crate::secret_impl::SecretRules::ALL, "")
                    .into_owned();
            assert!(
                token.starts_with(head) && token.len() == head.len() + 1 + 12,
                "{token}"
            );
            assert!(crate::secret_impl::is_secret_correlation_token(&token));
            // The log lane masks the raw value and leaves the composed form.
            assert_eq!(scrub(&raw, RuleSet::SECRET_TOKENS), "***");
            assert_eq!(scrub(&token, RuleSet::SECRET_TOKENS), token);
            assert_eq!(scrub(&token, RuleSet::ALL), token);
            // A value lane preserves it too: the composing caller keeps its
            // correlation id across both chains.
            let composed = format!("password={token}");
            assert_eq!(scrub(&composed, RuleSet::ALL), composed);
        }
    }

    #[test]
    fn a_mask_that_is_already_a_composed_token_is_preserved_by_every_value_lane() {
        // The composition contract: a value that is exactly one
        // `scrub_secrets` token is already redacted, so no value-masking rule
        // overwrites it.
        for text in [
            "Authorization: Bearer AKIA~d46f248e6407",
            "Authorization: AKIA~d46f248e6407",
            "Bearer AKIA~d46f248e6407",
            "access_token=AKIA~d46f248e6407",
            "?sig=AKIA~d46f248e6407&next=1",
            "password=AKIA~d46f248e6407",
            "password='AKIA~d46f248e6407'",
            "https://AKIA~d46f248e6407@h",
            "Cookie: _gitlab_session=~0123456789ab",
            "authorization=Bearer AKIA~d46f248e6407&next=1",
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), text);
        }
        // The composite and glued shapes are never exempt.
        assert_eq!(
            scrub("https://u:AKIA~d46f248e6407@h", RuleSet::URI_USERINFO_FULL),
            "https://***@h"
        );
        assert_eq!(
            scrub("https://u:AKIA~d46f248e6407@h", RuleSet::URI_USERINFO),
            "https://u:AKIA~d46f248e6407@h"
        );
        assert_eq!(
            scrub("access_token=AKIA~d46f248e6407x", RuleSet::OAUTH_TOKENS),
            "access_token=***"
        );
        assert_eq!(
            scrub("Cookie: sid=AKIA~d46f248e6407", RuleSet::COOKIE_HEADERS),
            "Cookie: ***"
        );
    }

    #[test]
    fn a_masked_conninfo_value_keeps_only_its_canonical_suffix() {
        for text in [
            "access_token=***, next=1",
            "?pwd=***,&x=1",
            "?pwd=***;&x=1",
            "[password=***]",
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), text);
        }
        for (text, expected) in [
            ("dict(password='secret')", "dict(password=***)"),
            (
                "dict(password='secret'), next=1",
                "dict(password=***), next=1",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), expected);
        }

        for text in ["?pwd=***,next=1", "?pwd=***),secret", "?pwd=***,\"next=1\""] {
            assert_eq!(scrub(text, RuleSet::ALL), "?pwd=***");
        }
        // A real unmasked value keeps the unchanged class, so the `;`-joined
        // field is still value content.
        assert_eq!(
            scrub("key=x;token=y", RuleSet::URI_QUERY_CREDS_BARE),
            "key=***"
        );
    }

    #[test]
    fn the_auth_header_family_admits_the_proxy_spellings_behind_either_delimiter() {
        for (text, expected) in [
            (
                "proxy_authorization: Bearer abc",
                "proxy_authorization: Bearer ***",
            ),
            (
                "proxy_authorization=Bearer abc",
                "proxy_authorization=Bearer ***",
            ),
            (
                "Proxy-Authorization=Bearer abc",
                "Proxy-Authorization=Bearer ***",
            ),
            ("Authorization=Bearer abc", "Authorization=Bearer ***"),
            ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
            (
                r"\nAuthorization: Bearer abc",
                r"\nAuthorization: Bearer ***",
            ),
            (
                r"\rAuthorization: Bearer abc",
                r"\rAuthorization: Bearer ***",
            ),
            (
                r"\tAuthorization: Bearer abc",
                r"\tAuthorization: Bearer ***",
            ),
            ("Authorization: Bearer abc&def", "Authorization: Bearer ***"),
            (
                "authorization=Bearer abc&next=1",
                "authorization=Bearer ***&next=1",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), expected, "{text:?}");
        }
        for text in [
            "my_proxy_authorization: Bearer abc",
            "my_authorization=Bearer abc",
            "my_authorization: Bearer abc",
            r"\\nAuthorization: Bearer abc",
            "X-Authorization=Bearer abc",
            "x-proxy_authorization: Bearer abc",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), text, "{text:?}");
        }
    }

    #[test]
    fn the_published_scheme_table_is_longest_first_and_ascii() {
        // The table is the single source every surface mirrors, so its own
        // invariants are the surface checks' premise: ASCII, unique, and
        // longest-first (the order `find_map` needs to prefer the longest
        // scheme at a shared prefix).
        assert!(AUTH_HEADER_SCHEMES.iter().all(|scheme| scheme.is_ascii()));
        let lengths: Vec<usize> = AUTH_HEADER_SCHEMES.iter().map(|s| s.len()).collect();
        assert!(
            lengths.windows(2).all(|pair| pair[0] >= pair[1]),
            "longest first: {lengths:?}"
        );
        let mut unique: Vec<String> = AUTH_HEADER_SCHEMES
            .iter()
            .map(|scheme| scheme.to_ascii_lowercase())
            .collect();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), AUTH_HEADER_SCHEMES.len());
        for scheme in ["Bearer", "Basic", "Digest", "NTLM", "Hawk", "vapid"] {
            assert!(
                AUTH_HEADER_SCHEMES.contains(&scheme),
                "{scheme} is a scheme the lanes must keep"
            );
        }
    }

    #[test]
    fn auth_headers_strict_fails_closed_on_values_no_scheme_vouches_for() {
        for (text, want) in [
            ("Authorization: opaque_tok", "Authorization: ***"),
            ("Authorization=opaque_tok", "Authorization=***"),
            (
                "Authorization=opaque_tok&next=1",
                "Authorization=***&next=1",
            ),
            (
                r#"{"authorization": "short_tok"}"#,
                r#"{"authorization": "***"}"#,
            ),
            (
                r#"\"authorization\": \"short_tok\""#,
                r#"\"authorization\": \"***\""#,
            ),
            (
                "Authorization: CustomScheme secret-value",
                "Authorization: ***",
            ),
            // No exemption for an unknown `<word> ***`: an opaque scheme
            // word is credential material too.
            ("Authorization: my_secret_token ***", "Authorization: ***"),
            ("authorization: granted", "authorization: ***"),
            (
                "Proxy-Authorization: opaque_tok",
                "Proxy-Authorization: ***",
            ),
            ("proxy_authorization=opaque_tok", "proxy_authorization=***"),
            // A bare value stops at the next flattened field rather than at
            // the end of the line.
            (
                "Authorization: opaque_tok status = 200",
                "Authorization: ***",
            ),
            ("Authorization: opaque_tok status=200", "Authorization: ***"),
            ("Authorization: opaque_tok status=500", "Authorization: ***"),
            (
                r#"{"msg": "failed Authorization: opaque_tok", "level": "INFO"}"#,
                r#"{"msg": "failed Authorization: ***", "level": "INFO"}"#,
            ),
            (
                "Authorization: opaque_tok, next=1",
                "Authorization: ***, next=1",
            ),
            ("Authorization: opaque_tok)", "Authorization: ***)"),
            // Unknown-scheme RFC 9110 `#auth-param` lists (quoted, comma-chained,
            // or malformed/quote-desynced) fail closed whole to `***`, while
            // bare-`=` fields still respect `&` outside quotes.
            (
                r#"Authorization: Signature keyId="k",signature="SECRETMARKER123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme id="abc",mac="SECRETMARKER123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme token="SECRETMARKER123""#,
                "Authorization: ***",
            ),
            (
                "Authorization: Signature keyId=k, signature=SECRETMARKER123",
                "Authorization: ***",
            ),
            (
                r#"Authorization: Signature id="abc",mac="SECRET" status=500"#,
                "Authorization: *** status=500",
            ),
            (
                r#"Authorization: CustomScheme id="unclosed,mac="SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization=Signature id="a&b",mac="SECRET"&next=1"#,
                "Authorization=***&next=1",
            ),
            (
                "Authorization: Signature id=, mac=SECRETMARKER123",
                "Authorization: ***",
            ),
            // A padded `token68` is credential material on either lane, so an
            // empty or `=`-padding-shaped `name` never terminates a value.
            (
                "Authorization: CustomScheme dXNlcjpwYXNz==",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme dXNlcjpwYXNz=",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme abc== (invalid)",
                "Authorization: ***)",
            ),
            ("Authorization: ) abc==", "Authorization: ***"),
            (
                "Authorization: ) abc== status=200",
                "Authorization: *** status=200",
            ),
            ("Authorization: &abc==", "Authorization: ***"),
            (
                "Authorization: Bearer \"unclosed abc==",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \"unclosed abc== status=200",
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer abcdef123456)abc==",
                "Authorization: Bearer ***",
            ),
            ("Authorization: *** abc==", "Authorization: *** ***"),
            (
                r#"Authorization: *** abc== msg="ok""#,
                r#"Authorization: *** *** msg="ok""#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
        }
    }

    #[test]
    fn auth_headers_strict_unknown_scheme_lists_mask_whole_and_keep_trailing_logfmt() {
        // An unknown scheme introduces one credential, so a comma-chained
        // parameter list belongs to it and masks whole, while a logfmt field
        // that follows the credential survives. A comma-only value has no
        // credential and stays untouched.
        for (text, want) in [
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            (
                "Authorization: CustomScheme k1, token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, status=200",
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, msg="ok""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1,msg="ok""#,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret abc==",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, token=secret abc==",
                "Authorization: ***",
            ),
            (
                "Authorization=CustomScheme k1, token=secret abc==&next=1",
                "Authorization=***&next=1",
            ),
            (
                r#"Authorization: CustomScheme token="secret" abc=="#,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomScheme k1, status=200 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k2=v2, k3=v3 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2, secret request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, secret request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2, abc== request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc== request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc= request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, access_token=secret",
                "Authorization: ***",
            ),
            ("Authorization: opaque_tok, k2", "Authorization: ***"),
            (
                "Authorization: ***, , k2 request_id=abc",
                "Authorization: ***, , *** request_id=abc",
            ),
            // Unusual but valid `tchar` scheme words are schemes too.
            ("Authorization: Custom! abcdef", "Authorization: ***"),
            ("Authorization: 123 abcdef", "Authorization: ***"),
            ("Authorization: + abcdef", "Authorization: ***"),
            ("Authorization: ~ abcdef", "Authorization: ***"),
            ("Authorization: ,,", "Authorization: ,,"),
            (
                "Authorization: opaque_tok, next=1",
                "Authorization: ***, next=1",
            ),
            (
                "Authorization: Bearer k1, k2",
                "Authorization: Bearer ***, k2",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
            // The masked value is a one-round fixed point: the next round
            // re-matches the same shape but emits no edit.
            let fixed = scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT);
            assert!(matches!(fixed, Cow::Borrowed(_)), "fixed point: {want:?}");
            assert_eq!(fixed, want);
        }
    }

    /// The enclosing builtin's exemption predicate for one rule: an exact match
    /// wins over a prefix, exactly as the compiled allowlist resolves them.
    fn allowlist<'a>(
        text: &'a str,
        exact: &'a [&'a str],
        prefixes: &'a [&'a str],
    ) -> impl FnMut(usize, usize) -> AllowMatch + 'a {
        move |start, end| {
            let subject = &text[start..end];
            if exact.contains(&subject) {
                AllowMatch::Exact
            } else if prefixes.iter().any(|prefix| subject.starts_with(prefix)) {
                AllowMatch::Prefix
            } else {
                AllowMatch::None
            }
        }
    }

    #[test]
    fn bare_list_spans_record_the_separator_their_walk_crossed() {
        // A span is recorded as a splittable list only when its walk actually
        // crossed a list separator, so a `#auth-param` list, a frame-led or
        // quoted value, a known scheme's credential, and a single opaque token
        // stay atomic and an exemption can never take one credential apart.
        for (text, want) in [
            (
                "Authorization: CustomScheme public-a, secret-b",
                Some((15, 46, vec![(36, 38)])),
            ),
            (
                "Authorization: CustomScheme k1, token=secret",
                Some((15, 44, vec![(30, 32)])),
            ),
            ("Authorization: CustomScheme \"a\", b", None),
            (
                "Authorization: public-a, secret-b",
                Some((15, 33, vec![(23, 25)])),
            ),
            // A single opaque token, a quote-led value, a `#auth-param` list,
            // and a known scheme's credential record no separators.
            ("Authorization: opaque_tok", None),
            ("Authorization: CustomScheme \"public-a, secret-b\"", None),
            ("Authorization: CustomScheme public-a=1, secret-b=2", None),
            ("Authorization: Bearer k1, k2", None),
        ] {
            let mut bare = BareListSpans::default();
            mask_auth_headers_strict_edits_with_bare_lists(text, &mut bare, all_anchors());
            let resolved: Vec<_> = bare
                .spans
                .iter()
                .map(|span| {
                    (
                        span.start,
                        span.end,
                        bare.separators[span.sep_start..span.sep_end].to_vec(),
                    )
                })
                .collect();
            assert_eq!(resolved, want.into_iter().collect::<Vec<_>>(), "{text:?}");
        }
        // The API-key lane resolves the same list shapes scheme-lessly, and a
        // single token or quoted frame records no splittable list at all.
        for (text, want) in [
            ("x-api-key: k1, k2", Some((11, 17, vec![(13, 15)]))),
            ("x-api-key: k1", None),
            ("x-api-key: \"k1, k2\"", None),
        ] {
            let mut bare = BareListSpans::default();
            mask_api_key_headers_edits_with_bare_lists(text, &mut bare, all_anchors());
            let resolved: Vec<_> = bare
                .spans
                .iter()
                .map(|span| {
                    (
                        span.start,
                        span.end,
                        bare.separators[span.sep_start..span.sep_end].to_vec(),
                    )
                })
                .collect();
            assert_eq!(resolved, want.into_iter().collect::<Vec<_>>(), "{text:?}");
        }
    }

    #[test]
    fn prefix_exempt_lists_split_their_non_exempt_elements() {
        // The splitter walks the exact separators the lane's own walk crossed,
        // so escaped commas stay inside an element, quoted `#auth-param`
        // values stay intact, and commas crossed inside glued quotes still
        // split instead of hiding a later credential.
        for (text, prefixes, want) in [
            (
                "Authorization: CustomScheme public-a, secret-b",
                &["CustomScheme public-"][..],
                &[(38usize, 46usize)][..],
            ),
            (
                "Authorization: CustomScheme public-a, token=secret",
                &["CustomScheme public-"][..],
                &[(38usize, 50usize)][..],
            ),
            (
                "Authorization: public-a, secret-b",
                &["public-"][..],
                &[(25usize, 33usize)][..],
            ),
            (
                "Authorization: CustomScheme public-\"a,b\"x, secret",
                &["CustomScheme public-"][..],
                &[(38usize, 41usize), (43usize, 49usize)][..],
            ),
            (
                "x-api-key: public-a\\,private-b, secret-c",
                &["public-"][..],
                &[(32usize, 40usize)][..],
            ),
            (
                "x-api-key: public-a, *** , private-secret request_id=abc",
                &["public-"][..],
                &[(27usize, 41usize)][..],
            ),
            // An unclosed escaped quote has no known end, so it never
            // suppresses a later separator.
            (
                "x-api-key: public-a\\\", secret-c",
                &["public-"][..],
                &[(23usize, 31usize)][..],
            ),
            // A comma inside a quoted `#auth-param` value is not crossed as a
            // list separator, while a following parameter comma is.
            (
                "Authorization: CustomScheme public-a,token=\"a,b\",other=secret",
                &["CustomScheme public-"][..],
                &[(37usize, 48usize), (49usize, 61usize)][..],
            ),
        ] {
            let mut bare = BareListSpans::default();
            let edits = if text.starts_with("x-api-key") {
                mask_api_key_headers_edits_with_bare_lists(text, &mut bare, all_anchors())
            } else {
                mask_auth_headers_strict_edits_with_bare_lists(text, &mut bare, all_anchors())
            };
            assert!(!edits.is_empty(), "{text:?}");
            let mut allow = allowlist(text, &[], prefixes);
            assert_eq!(
                split_list_exempt_elements(text, &bare, &mut allow, all_anchors()).masked,
                want,
                "{text:?}"
            );
        }
    }

    #[test]
    fn auth_headers_strict_param_list_fails_closed_on_malformed_comma_tail() {
        // Any non-parameter element after a comma inside an unknown-scheme
        // `#auth-param` list fails closed to the bare line/record boundary so
        // later list elements or secrets never survive.
        for (text, want_strict, want_all) in [
            (
                "Authorization: CustomScheme id=1, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: Signature keyId=\"abc\", \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=\"abc\", ) ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "authorization=CustomScheme id=1, \"ZK9SECRETZK9\"",
                "authorization=***",
                "authorization=***",
            ),
            (
                r#"Authorization: CustomScheme id=1, \"ZK9SECRETZK9\""#,
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme id=1, \\" ZK9SECRETZK9""#,
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, &ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1,) ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1,\" ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1,; ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, \u{00a0}ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, , \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, k2, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, [a, \"ZK9SECRETZK9\"]",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, k2; ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=x, k2, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, id=1, k2, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                r"Authorization: CustomScheme id=1, \nZK9SECRETZK9",
                r"Authorization: ***\nZK9SECRETZK9",
                r"Authorization: ***\nZK9SECRETZK9",
            ),
            (
                "authorization=CustomScheme id=1, &next=1",
                "authorization=***&next=1",
                "authorization=***&next=1",
            ),
            (
                "Authorization: CustomScheme id=1, Cookie: sid=1",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, |Cookie: sid=1",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***\nMIIB",
                "Authorization: ***\nMIIB",
            ),
            (
                r"Authorization: CustomScheme id=1, \nNext: val",
                r"Authorization: ***\nNext: val",
                r"Authorization: ***\nNext: val",
            ),
            (
                "Authorization: CustomScheme k2=v2, secret request_id=abc",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc== request_id=abc",
                "Authorization: ***",
                "Authorization: ***",
            ),
        ] {
            for (rules, want) in [
                (RuleSet::AUTH_HEADERS_STRICT, want_strict),
                (RuleSet::ALL, want_all),
            ] {
                assert_eq!(
                    scrub_log_text_once(text, rules),
                    want,
                    "one round ({rules:?}): {text:?}"
                );
                assert_eq!(
                    scrub_log_text_once(want, rules),
                    want,
                    "second round ({rules:?}): {want:?}"
                );
            }
        }
    }

    #[test]
    fn auth_headers_strict_unknown_scheme_detection_keeps_enclosing_frames_and_anchors() {
        // The unknown-scheme scan excludes the quote and `&` bytes that frame
        // an enclosing Python/repr string or a flattened query field, never
        // consumes an inline header or PEM anchor, and leaves a recognized
        // anchor for its own lane.
        for (text, want) in [
            (
                "Error('failed Authorization: opaque_tok' status=200)",
                "Error('failed Authorization: ***' status=200)",
            ),
            ("Authorization: & status=200", "Authorization: & status=200"),
            (
                "Authorization=foo&bar token=secret",
                "Authorization=***&bar token=secret",
            ),
            (
                "Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            ),
            (
                "Authorization: opaque_tok Authorization=Bearer secret",
                "Authorization: *** Authorization=Bearer ***",
            ),
            (
                "Authorization: opaque_tok x-api-key=k1 k2",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok Cookie: sid=1",
                "Authorization: ***",
            ),
            // Preserved prefixes are the already-redacted form, not schemes.
            (
                "Authorization: *** status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: github~abc1234def56 status=200",
                "Authorization: github~abc1234def56 status=200",
            ),
            // A rejected reserved anchor after a preserved prefix fails
            // closed as credential content.
            ("Authorization: *** x-api-key=", "Authorization: *** ***"),
            ("Authorization: opaque_tok x-api-key=", "Authorization: ***"),
            ("Authorization: *** abc=", "Authorization: *** ***"),
            // A desynchronized quote owns its glued tail, while an outer JSON
            // or repr quote still frames the record.
            (
                "Authorization: CustomScheme \"secret\"",
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme )secret", "Authorization: ***"),
            (
                "Authorization: CustomScheme \"a\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \") \"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"\"\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"token=secret",
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme \"abc==", "Authorization: ***"),
            (
                "Authorization: CustomScheme \"a\"\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=a)secret",
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            (
                "Authorization: CustomScheme token=\"a\"&secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"a\"|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            ),
            (
                r#"{"msg": "failed Authorization: CustomScheme 'a'secret", "level": "INFO"}"#,
                r#"{"msg": "failed Authorization: ***", "level": "INFO"}"#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
            // The masked value is a one-round fixed point: the next round
            // re-matches the same shape but emits no edit.
            let fixed = scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT);
            assert!(matches!(fixed, Cow::Borrowed(_)), "fixed point: {want:?}");
            assert_eq!(fixed, want);
        }
    }

    #[test]
    fn auth_headers_strict_keeps_the_known_scheme_and_the_already_masked_forms() {
        // Known schemes keep their scheme prefix and `#auth-param` / quoted
        // spans, while a bare non-parameter credential resolves one RFC 9110
        // credential so nested schemes fail closed and trailing prose
        // survives.
        for (text, want) in [
            (
                "Authorization: Bearer abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Digest username=\"Mufasa\", realm=\"x\"",
                "Authorization: Digest ***",
            ),
            ("Authorization: Bearer ***", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer Bearer 1234567890",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Bearer 1234567890 status=500",
                "Authorization: Bearer *** status=500",
            ),
            (
                "Authorization: Bearer abc status=500",
                "Authorization: Bearer *** status=500",
            ),
            // `Hawk` is in the known table, so it keeps its scheme prefix and
            // masks only the credential like every other known scheme.
            (
                "Authorization: Hawk mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: hAwK mac=SECRETMARKER123",
                "Authorization: hAwK ***",
            ),
            (
                r#"Authorization: Hawk id="abc",mac="SECRETMARKER123""#,
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: Hawk id=abc, mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                r#"Authorization: Hawk id="unclosed,mac="SECRET"#,
                "Authorization: Hawk ***",
            ),
            (
                r#"Authorization=Hawk id="a&b",mac="SECRET"&next=1"#,
                "Authorization=Hawk ***&next=1",
            ),
            ("Authorization: Hawk status=500", "Authorization: Hawk ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), want, "{text:?}");
        }
        // A `scrub_secrets` correlation token and already-masked forms are
        // one-round borrowed fixed points without re-emitting no-op `***` edits.
        for text in [
            "Authorization: github~abc1234def56",
            "Authorization: github~abc1234def56  ",
            "Authorization: Bearer github~abc1234def56",
            "Authorization: Bearer github~abc1234def56 trailing",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** ***",
            "Authorization: Bearer *** secretmaterial",
            r#"Authorization: Bearer *** "secret""#,
            "Authorization: *** ***",
            "Authorization: \u{a0}",
            "\"Authorization\": \"\u{1c}\"",
            "Authorization: ***",
            "Authorization:   ",
            "Authorization:",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), text, "{text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{text:?} must stay borrowed in one round"
            );
        }
        assert_eq!(
            scrub(
                "Authorization: github~abc1234def56 trailing",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: github~abc1234def56 ***"
        );
    }

    #[test]
    fn scheme_collapsed_correlation_and_http_status_diagnostics_keep_clean_tails() {
        const TOKEN: &str = "Bearer~2cfeea2142b1";
        let literal = "Authorization: Bearer super_secret_token_987654321 :: 401";
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::ALL,
        ] {
            assert_eq!(
                scrub(literal, rules),
                "Authorization: Bearer *** :: 401",
                "{rules:?}"
            );
        }
        assert_unchanged("Authorization: Bearer *** :: 401", RuleSet::ALL);

        let strict_and_all = [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL];
        for rules in strict_and_all {
            for tail in [
                " :: 401",
                " :: 401 Unauthorized",
                " :: 401, retrying",
                " :: 401; retrying",
                " :: 401 (Unauthorized)",
                " :: 401 \"Unauthorized\"",
                " :: 401 :: 502",
                " rejected",
                " status=401",
                " (401)",
                ", retrying",
                "; retrying",
                " :: status=401",
                "\trejected",
            ] {
                assert_unchanged(&format!("Authorization: {TOKEN}{tail}"), rules);
            }
            assert_unchanged(&format!("Authorization: {TOKEN}&next=1"), rules);
        }
        for rules in strict_and_all {
            for (text, want) in [
                (
                    format!("Authorization: {TOKEN}&hunter2secret"),
                    format!("Authorization: {TOKEN}&***"),
                ),
                (
                    format!("Authorization: {TOKEN},hunter2secret"),
                    format!("Authorization: {TOKEN},***"),
                ),
                (
                    format!("Authorization: {TOKEN};hunter2secret"),
                    format!("Authorization: {TOKEN};***"),
                ),
                (
                    format!("Authorization: {TOKEN})hunter2secret"),
                    format!("Authorization: {TOKEN})***"),
                ),
            ] {
                assert_fixed_point(&text, rules, &want);
            }
        }
        assert_unchanged(
            &format!("?authorization={TOKEN}&hunter2secret"),
            RuleSet::AUTH_HEADERS_STRICT,
        );
        assert_unchanged(
            &format!("?authorization={TOKEN}&hunter2secret"),
            RuleSet::ALL,
        );

        for rules in strict_and_all {
            for text in [
                format!("Authorization: {TOKEN}::401"),
                format!("Authorization: {TOKEN}secret"),
                format!("Authorization: {TOKEN}github~0123456789ab&hunter2secret"),
                format!("Authorization: {TOKEN}\\trejected"),
            ] {
                assert_fixed_point(&text, rules, "Authorization: ***");
            }
            for tail in [
                " ::401",
                " : 401",
                " ::: 401",
                " :: 099",
                " :: 999",
                " :: 401SECRET",
                " :: 4010",
                " :: SECRETMARK42",
                " :: \"SECRETMARK42\"",
                " : ) )SECRETMARK42",
                " :&&SECRETMARK42",
                " :: 401 : ) )SECRETMARK42",
                " :: 401)SECRETMARK42",
                " :: 401\"SECRETMARK42",
                " Bearer secret_token_123456",
                " github~0123456789ab&hunter2secret",
                " ***secret",
            ] {
                let want = format!("Authorization: {TOKEN} ***");
                assert_fixed_point(&format!("Authorization: {TOKEN}{tail}"), rules, &want);
            }
            for tail in [
                " :: 401SECRET",
                " :: 999",
                " :: SECRETMARK42",
                " Bearer secret_token_123456",
                " ***secret",
                " :: 401 : ) )SECRETMARK42",
            ] {
                let text = format!("?authorization={TOKEN}{tail}");
                let want = format!("?authorization={TOKEN} ***");
                assert_fixed_point(&text, rules, &want);
            }
            assert_fixed_point(
                "Authorization: AKIA~0123456789ab aws_secret",
                rules,
                "Authorization: AKIA~0123456789ab ***",
            );
            assert_fixed_point(
                "Authorization: github~0123456789ab trailing",
                rules,
                "Authorization: github~0123456789ab ***",
            );
            assert_fixed_point(
                "?authorization=AKIA~0123456789ab aws_secret",
                rules,
                "?authorization=AKIA~0123456789ab ***",
            );
            assert_fixed_point(
                "?authorization=github~0123456789ab trailing",
                rules,
                "?authorization=github~0123456789ab ***",
            );
            assert_fixed_point(
                "?authorization=AKIA~0123456789ab, hunter2secret",
                rules,
                "?authorization=AKIA~0123456789ab, ***",
            );
            assert_fixed_point(
                "?authorization=AKIA~0123456789ab; hunter2secret",
                rules,
                "?authorization=AKIA~0123456789ab;***",
            );
            assert_fixed_point(
                "Authorization: Basic~0123456789ab :: 401",
                rules,
                "Authorization: ***",
            );
            assert_fixed_point(
                "Authorization: Token~0123456789ab :: 401",
                rules,
                "Authorization: ***",
            );
            assert_unchanged("Authorization: bearer~2cfeea2142b1 :: 401", rules);
            assert_unchanged("Authorization: BEARER~2cfeea2142b1 :: 401", rules);
            assert_unchanged(&format!("Proxy-Authorization: {TOKEN} :: 401"), rules);
            assert_unchanged(&format!("proxy_authorization={TOKEN} :: 401"), rules);
            assert_unchanged(
                &format!("{{'msg': 'failed Authorization: {TOKEN} :: 401', 'ok': 1}}"),
                rules,
            );
            assert_fixed_point(
                &format!("{{\"Authorization\": \"{TOKEN} :: 401\"}}"),
                rules,
                "{\"Authorization\": \"***\"}",
            );
            assert_fixed_point(
                &format!("curl -H 'Authorization: {TOKEN} :: 401' https://x"),
                rules,
                "curl -H 'Authorization: ***' https://x",
            );
        }
        assert_fixed_point(
            &format!("Authorization: {TOKEN} Cookie: sid=secret123"),
            RuleSet::AUTH_HEADERS_STRICT,
            &format!("Authorization: {TOKEN} ***"),
        );
        assert_fixed_point(
            &format!("Authorization: {TOKEN} Cookie: sid=secret123"),
            RuleSet::ALL,
            &format!("Authorization: {TOKEN} Cookie: ***"),
        );
        for (text, rules, want) in [
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer :&&SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: : ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer tok : SECRETMARK42",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer tok :: SECRETMARK42",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer access_token : secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn scheme_collapsed_correlation_frames_stay_out_of_strict_candidates() {
        let clean = "Authorization: Bearer~2cfeea2142b1 :: 401";
        let token_end = "Authorization: ".len() + "Bearer~2cfeea2142b1".len();
        let mut strict_frames = StrictFrameBuf::new();
        let mut candidates = Vec::new();
        let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            clean,
            &mut strict_frames,
            &mut candidates,
            all_anchors(),
        );
        assert!(edits.is_empty());
        assert_eq!(strict_frames.as_slice(), &[(0, token_end)]);
        assert!(candidates.is_empty());

        let guarded = "Authorization: Bearer~2cfeea2142b1 Bearer secret_token_123456";
        let mut strict_frames = StrictFrameBuf::new();
        let mut candidates = Vec::new();
        let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            guarded,
            &mut strict_frames,
            &mut candidates,
            all_anchors(),
        );
        assert_eq!(edits.len(), 1);
        assert_eq!(strict_frames.as_slice().len(), 1);
        assert_eq!(candidates.len(), 1);
        assert_eq!(strict_frames.as_slice(), candidates.as_slice());
    }

    #[test]
    fn strict_known_scheme_values_stop_at_the_single_credential_boundary() {
        // A known scheme introduces one RFC 9110 credential, so trailing log
        // prose after the credential survives while a nested scheme, an
        // unclosed or quote-desynchronized quote, and a closer-led value fail
        // closed. Each resolved value is a one-round fixed point.
        for (text, want_strict, want_all) in [
            (
                "Authorization: Bearer super-secret-jwt db connection dropped",
                "Authorization: Bearer *** db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "authorization=Bearer super-secret-jwt db prose&next=1",
                "authorization=Bearer *** db prose&next=1",
                "authorization=Bearer *** db prose&next=1",
            ),
            (
                "Proxy-Authorization: Digest dXNlcjpwYXNz api_\u{212a}ey=hunter2",
                "Proxy-Authorization: Digest *** api_\u{212a}ey=hunter2",
                "Proxy-Authorization: Digest *** api_\u{212a}ey=hunter2",
            ),
            (
                r#"Authorization: Hawk id="abc", mac="secret" db connection dropped"#,
                "Authorization: Hawk *** db connection dropped",
                "Authorization: Hawk *** db connection dropped",
            ),
            (
                "Authorization: Digest response=deadbeef db connection dropped",
                "Authorization: Digest *** db connection dropped",
                "Authorization: Digest *** db connection dropped",
            ),
            (
                r#"Authorization: Bearer "secret" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer ":secret" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer Token ":secret" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer "; " db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer \"secret\" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer " " db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer \" \" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            // A nested scheme fails closed, and the header or PEM anchor that
            // ends the walk survives for its own rule.
            (
                "Authorization: Bearer Token Authorization: Bearer abcdef",
                "Authorization: Bearer *** Authorization: Bearer ***",
                "Authorization: Bearer *** Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** Cookie: ***",
            ),
            (
                "Authorization: Bearer Token Bearer: abcdef",
                "Authorization: Bearer *** abcdef",
                "Authorization: Bearer *** abcdef",
            ),
            (
                r#"Authorization: Bearer Token """#,
                r#"Authorization: Bearer *** """#,
                r#"Authorization: Bearer *** """#,
            ),
            (
                r#"Authorization: Bearer Token \"\" db prose"#,
                r#"Authorization: Bearer *** \"\" db prose"#,
                r#"Authorization: Bearer *** \"\" db prose"#,
            ),
            (
                "Authorization: Bearer Token )",
                "Authorization: Bearer *** )",
                "Authorization: Bearer *** )",
            ),
            (
                "Authorization: Bearer Token\nNext: ok",
                "Authorization: Bearer ***\nNext: ok",
                "Authorization: Bearer ***\nNext: ok",
            ),
            (
                r"Authorization: Bearer Token \nNext: ok",
                r"Authorization: Bearer *** \nNext: ok",
                r"Authorization: Bearer *** \nNext: ok",
            ),
            (
                r"Authorization: Bearer Token \rNext: ok",
                r"Authorization: Bearer *** \rNext: ok",
                r"Authorization: Bearer *** \rNext: ok",
            ),
            (
                r"Authorization: Bearer Token \",
                r"Authorization: Bearer *** \",
                r"Authorization: Bearer *** \",
            ),
            (
                "Authorization: Bearer Token",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
            // Clean record tails, recognized anchors, outer closers, and
            // embedded JSON/query boundaries survive without over-masking.
            (
                "Authorization: Bearer abcdef123456, mac=secret",
                "Authorization: Bearer ***, mac=secret",
                "Authorization: Bearer ***, mac=secret",
            ),
            (
                "Authorization: Bearer abcdef123456,Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***,Cookie: ***",
            ),
            (
                "(Authorization: Bearer abcdef123456)",
                "(Authorization: Bearer ***)",
                "(Authorization: Bearer ***)",
            ),
            (
                "(Authorization: Bearer abcdef123456) db prose",
                "(Authorization: Bearer ***) db prose",
                "(Authorization: Bearer ***) db prose",
            ),
            (
                "Authorization=Bearer abcdef123456&next=1",
                "Authorization=Bearer ***&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                r#"Authorization=Bearer "secret"&tenant=acme"#,
                "Authorization=Bearer ***&tenant=acme",
                "Authorization=Bearer ***&tenant=acme",
            ),
            (
                "Authorization: Bearer Token |Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** |Cookie: ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\tCookie: sid=secret",
                "Authorization: Bearer ***",
                r"Authorization: Bearer ***\tCookie: ***",
            ),
            (
                r#"Authorization: Bearer "abc"\tCookie: sid=secret"#,
                "Authorization: Bearer ***",
                r"Authorization: Bearer ***\tCookie: ***",
            ),
            (
                r#"{"msg": "failed Authorization: Bearer abcdef123456"}"#,
                r#"{"msg": "failed Authorization: Bearer ***"}"#,
                r#"{"msg": "failed Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg":"failed Authorization: Bearer abcdef123456","level":"INFO","code":500}"#,
                r#"{"msg":"failed Authorization: Bearer ***","level":"INFO","code":500}"#,
                r#"{"msg":"failed Authorization: Bearer ***","level":"INFO","code":500}"#,
            ),
            (
                r#"{\"msg\": \"failed Authorization: Bearer abcdef123456\", \"next\": 1}"#,
                r#"{\"msg\": \"failed Authorization: Bearer ***\", \"next\": 1}"#,
                r#"{\"msg\": \"failed Authorization: Bearer ***\", \"next\": 1}"#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "one round: {text:?}"
            );
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(want_strict, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{want_strict:?} must stay borrowed in one round"
            );
        }
        // A structural closer or anchor-introducing separator before a
        // flattened record separator or an owned header anchor is an outer
        // boundary, not glued credential content.
        for (text, want_strict, want_with_cookie) in [
            (
                r#"Authorization: Bearer "secret")\nNext: ok"#,
                r#"Authorization: Bearer ***)\nNext: ok"#,
                r#"Authorization: Bearer ***)\nNext: ok"#,
            ),
            (
                r#"Authorization: Bearer "secret")\tAuthorization: Bearer abcdef"#,
                r#"Authorization: Bearer ***)\tAuthorization: Bearer ***"#,
                r#"Authorization: Bearer ***)\tAuthorization: Bearer ***"#,
            ),
            (
                r#"Authorization: Bearer "secret")|Authorization: Bearer abcdef"#,
                r#"Authorization: Bearer ***)|Authorization: Bearer ***"#,
                r#"Authorization: Bearer ***)|Authorization: Bearer ***"#,
            ),
            (
                r#"Authorization: Bearer "secret"|Cookie: sid=secret"#,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***|Cookie: ***",
            ),
            (
                r#"Authorization: Bearer "secret"&Cookie: sid=secret"#,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***&Cookie: ***",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "one round: {text:?}"
            );
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert!(
                matches!(
                    scrub_log_text_once(want_strict, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{want_strict:?} must stay borrowed in one round"
            );
            assert_eq!(
                scrub(
                    text,
                    RuleSet(RuleSet::AUTH_HEADERS_STRICT.0 | RuleSet::COOKIE_HEADERS.0)
                ),
                want_with_cookie,
                "strict+cookie: {text:?}"
            );
        }
        // The fail-closed shapes: an unclosed quote, a closer-led value,
        // a nested scheme, and an already-masked token glued to more
        // material all mask the whole credential.
        for (text, want) in [
            (
                r#"Authorization: Bearer "unclosed secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer " status=secret"#,
                "Authorization: Bearer *** status=secret",
            ),
            (
                r#"Authorization: Bearer " secret status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                r#"Authorization: Bearer "})secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "&secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token "})secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret"glued status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                r#"Authorization: Bearer "secret"next": 1"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ", "next": "secretmaterial"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ", "next": "safe"secretmaterial"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \", \"next\": \"secretmaterial"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"secret"glued"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret'glued"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"\"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer """secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "public""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"public\"\"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret")secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ") "secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token ") "secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \") \"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret",secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"secret\")secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token ""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token \"\"secret"#,
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer )secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer ]secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer }secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer >secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer &secret", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer Bearer 1234567890",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token expired",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token status=500",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer github~abc1234def56secret",
                "Authorization: Bearer ***",
            ),
            // A `,`/`;`-led value cannot open an RFC 9110 token, so it is
            // malformed credential material and fails closed too.
            (
                "Authorization: Bearer ,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ;hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token ,hunter2secret",
                "Authorization: Bearer ***",
            ),
            // Glued compact `,`/`;`, closer, quote, and backslash tails on an
            // ordinary bare token or closed quote fail closed while still
            // respecting query `&` and clean outer JSON/repr closers.
            (
                "Authorization: Bearer abcdef123456,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token abcdef123456,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456,mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456;mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Hawk abcdef123456,hunter2secret",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: Bearer abcdef123456)hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456]hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456}hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456>hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer abcdef123456"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer abcdef123456\"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret",mac=secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret";mac=secret"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***)hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ***"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer github~abc1234def56,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization=Bearer abcdef123456,hunter2secret&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                "Authorization=Bearer abcdef123456)hunter2secret&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                r#"{"msg": "failed Authorization: Bearer abcdef123456,hunter2secret"}"#,
                r#"{"msg": "failed Authorization: Bearer ***"}"#,
            ),
            (
                r#"Authorization: Bearer "secret"&foo"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer tok&tenant=acme",
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                "Authorization: Bearer ***&db=1",
                "Authorization: Bearer ***&db=1",
            ),
            (
                "Authorization: Bearer github~0123456789ab&db=1",
                "Authorization: Bearer github~0123456789ab&db=1",
            ),
            (
                "Authorization: Bearer )secret&tenant=acme",
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                r#"Authorization: Bearer "unclosed&tenant=acme"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization=Bearer "unclosed&tenant=acme"#,
                "Authorization=Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\tsecretmaterial",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "abc"\tsecretmaterial"#,
                "Authorization: Bearer ***",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want, "all: {text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{want:?} must stay borrowed in one round"
            );
        }
        // A closed known-scheme credential ends before a non-query `&` and
        // its non-anchor logfmt sibling under both the strict lane and all rules.
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_eq!(
                scrub(r#"Authorization: Bearer "secret"&tenant=acme"#, rules),
                "Authorization: Bearer ***&tenant=acme",
                "{rules:?}"
            );
        }
        // The exact `***` and a correlation token are already the redacted
        // form, and the prose or clean record tail after them is not part of
        // the credential, so the lane borrows the input in one round.
        for text in [
            "Authorization: Bearer *** db prose",
            "Authorization: Bearer ***, next=1",
            "(Authorization: Bearer ***)",
            "Authorization=Bearer ***&next=1",
            "Authorization=Bearer ***&tenant=acme",
            "Authorization=Bearer github~0123456789ab&db=1",
            "Authorization: Bearer github~abc1234def56 db prose",
            "Authorization: Bearer github~abc1234def56, next=1",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), text, "{text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{text:?} must stay borrowed in one round"
            );
        }
        // An unowned foreign anchor after an already-masked credential fails
        // closed across the record under the strict lane.
        for text in [
            "Authorization: Bearer ***,Cookie: sid=secret",
            "Authorization: Bearer ***|Cookie: sid=secret",
            "Authorization: Bearer ***&Cookie: sid=secret",
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                "Authorization: Bearer ***",
                "{text:?}"
            );
        }
        // Disclosed residuals: material after a resolved credential is prose
        // to this lane, so it stays visible rather than over-masking, and the
        // strict lane keeps its own boundary on the already-masked forms.
        for (text, want_strict, want_all) in [
            (
                "Authorization: Bearer secret1 secret2",
                "Authorization: Bearer *** secret2",
                "Authorization: Bearer *** secret2",
            ),
            (
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
            ),
            (
                r#"Authorization: Bearer *** "secret""#,
                r#"Authorization: Bearer *** "secret""#,
                r#"Authorization: Bearer *** "secret""#,
            ),
            (
                "Authorization: Bearer Token ,Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** ,Cookie: ***",
            ),
            (
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer ***",
            ),
            (
                "Authorization: Bearer CustomScheme secret-value",
                "Authorization: Bearer *** secret-value",
                "Authorization: Bearer *** secret-value",
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
        }
        // The asymmetry controls: an unknown top-level scheme and an api-key
        // value keep the strict bare scanner, which masks the whole value and
        // preserves only a leading correlation token or an already-masked
        // query-delimited value.
        assert_eq!(
            scrub(
                "Authorization: CustomScheme secret-value",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: ***"
        );
        assert_eq!(
            scrub(
                "Authorization: opaque_tok&next=1",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: ***&next=1"
        );
        assert_eq!(
            scrub(
                "Authorization: github~abc1234def56 trailing",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: github~abc1234def56 ***"
        );
        assert_eq!(
            scrub(
                "x-api-key: github~abc1234def56 trailing",
                RuleSet::API_KEY_HEADERS
            ),
            "x-api-key: github~abc1234def56 ***"
        );
        assert!(matches!(
            scrub_log_text_once("x-api-key: ***&db=1", RuleSet::API_KEY_HEADERS),
            Cow::Borrowed("x-api-key: ***&db=1")
        ));
        // A quoted header frame still owns its whole value, including prose.
        assert_eq!(
            scrub(
                r#"{"Authorization": "Bearer *** secret"}"#,
                RuleSet::AUTH_HEADERS_STRICT
            ),
            r#"{"Authorization": "Bearer ***"}"#
        );
        for empty in [
            r#"Authorization: Bearer "" db prose"#,
            r#"Authorization: Bearer \"\" db prose"#,
        ] {
            assert_eq!(scrub(empty, RuleSet::AUTH_HEADERS_STRICT), empty);
        }
    }

    #[test]
    fn bare_bearer_strict_masks_uniform_credentials_and_spares_punctuation() {
        for (text, want) in [
            ("Bearer 1234567890", "Bearer ***"),
            ("Bearer SECRETTOKENVALUE", "Bearer ***"),
            ("Bearer abcdefghijklmnop", "Bearer ***"),
            // The strict shape is the length floor plus one alphanumeric, so
            // a punctuation-only run stays visible.
            ("Bearer ------", "Bearer ------"),
            ("Bearer ......", "Bearer ......"),
            ("Bearer terser", "Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER_STRICT), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_strict_masks_the_inner_token_of_a_nested_scheme() {
        // A second `Bearer` is a scheme introducing its own credential, so the
        // inner token masks and the outer scheme word stays.
        for (text, want) in [
            ("Bearer Bearer 1234567890", "Bearer Bearer ***"),
            ("Bearer bEaReR 1234567890", "Bearer bEaReR ***"),
            ("Bearer Bearer ***", "Bearer Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER_STRICT), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_strict_keeps_the_auth_headers_guards_and_prose() {
        for text in [
            // `auth_headers`' guards are reused verbatim: an assignment anchor,
            // a reserved `=`-anchored key, and an auth-param list stay put.
            "Bearer access_token= secret1234",
            "Bearer realm= \"admin\"",
            "WWW-Authenticate: Bearer realm=\"admin\"",
            "Bearer access_token: secret",
            "Bearer Set-Cookie: sid=secret",
            // The two-byte word after the scheme is below the strict floor.
            "bearer of bad news",
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER_STRICT), text, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_strict_is_opt_in_and_preserves_basic_non_pem_behavior() {
        // `log:bare_bearer` alone keeps its non-PEM contract: the strict
        // shape is a separate named rule, never a parameter of it.
        for text in [
            "Bearer 1234567890",
            "Bearer SECRETTOKENVALUE",
            "Bearer ------",
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), text, "{text:?}");
            assert_eq!(
                scrub_log_text_once(text, RuleSet::BARE_BEARER),
                text,
                "{text:?}"
            );
        }
        assert!(RuleSet::DEFAULT.spans("Bearer SECRETTOKENVALUE").is_empty());
        assert_eq!(scrub("Bearer SECRETTOKENVALUE", RuleSet::ALL), "Bearer ***");
    }

    #[test]
    fn api_key_headers_masks_the_six_spellings_and_their_frames() {
        for (text, want) in [
            ("x-api-key: sk-example-token-value", "x-api-key: ***"),
            (
                "x-goog-api-key: AIzaSyExampleTokenValue",
                "x-goog-api-key: ***",
            ),
            ("api-key: short_tok", "api-key: ***"),
            ("X-API-KEY: short_tok", "X-API-KEY: ***"),
            ("x_api_key=val&next=1", "x_api_key=***&next=1"),
            ("x_goog_api_key=val", "x_goog_api_key=***"),
            (
                r#"{"x-goog-api-key": "example-token-value"}"#,
                r#"{"x-goog-api-key": "***"}"#,
            ),
            (
                "curl -H 'x-api-key: abc123' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            // The already-masked value and the correlation token are fixed
            // points.
            ("x-api-key: ***", "x-api-key: ***"),
            (
                "x-api-key: github~abc1234def56",
                "x-api-key: github~abc1234def56",
            ),
            // A padded `token68` is credential material, not a boundary.
            ("x-api-key: prefix abc==", "x-api-key: ***"),
            ("x-api-key: prefix dXNlcjpwYXNz=", "x-api-key: ***"),
            (
                "x-api-key: prefix abc== status=200",
                "x-api-key: *** status=200",
            ),
            (
                "x-api-key: prefix abc== status = 200",
                "x-api-key: *** status = 200",
            ),
            ("x-api-key: *** abc==", "x-api-key: *** ***"),
            (
                r#"x-api-key: *** abc== msg="ok""#,
                r#"x-api-key: *** *** msg="ok""#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
                want,
                "one round: {text:?}"
            );
        }
    }

    #[test]
    fn api_key_headers_ignores_a_name_that_is_the_tail_of_a_longer_one() {
        for text in [
            "my_api_key: val",
            "some-api-key: val",
            "not_an_api_key=val",
            "x-api-keys: val",
        ] {
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), text, "{text:?}");
        }
    }

    #[test]
    fn api_key_headers_runs_after_cookie_headers_in_its_own_pass() {
        // The cookie value masks whole first, so the api-key text inside it is
        // never rescanned; the two lanes stay independent.
        let both = RuleSet::COOKIE_HEADERS | RuleSet::API_KEY_HEADERS;
        assert_eq!(
            scrub("Cookie: sid=1; x-api-key=secret", both),
            "Cookie: ***"
        );
        assert_eq!(
            scrub("Cookie: sid=1; x-api-key=secret", RuleSet::API_KEY_HEADERS),
            "Cookie: sid=1; x-api-key=***"
        );
        // An independent lane in the span path too, so a `CompiledRedactor`
        // allowlist can exempt one header without exempting the other.
        let text = "x-api-key: abc123\nCookie: sid=1";
        assert_eq!(
            RuleSet::from_rule(LogRule::ApiKeyHeaders).spans(text),
            vec![(11, 17)]
        );
        assert!(
            RuleSet::COOKIE_HEADERS
                .spans(text)
                .iter()
                .all(|&(start, _)| start >= 18)
        );
    }

    #[test]
    fn api_key_headers_mask_rfc_9110_comma_ows_lists() {
        // The lane's whole comma-OWS contract: every element of a multi-value
        // list masks, while trailing logfmt fields, header and PEM anchors,
        // query fields, outer closers, and already-redacted prefixes survive.
        // A row whose expected output equals its input is a preserved value:
        // the lane must leave it untouched and borrowed.
        for (text, want) in [
            // Compact commas and the comma-OWS control spellings.
            ("x-api-key: k1,k2", "x-api-key: ***"),
            ("x-api-key: k1, k2", "x-api-key: ***"),
            (r"x-api-key: k1, \tk2", "x-api-key: ***"),
            ("x-api-key: k1,\tk2", "x-api-key: ***"),
            ("x-api-key: k1, k2, k3", "x-api-key: ***"),
            (
                "x-api-key: k1, k2 request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            (
                "x-api-key=k1, k2 request_id=abc",
                "x-api-key=*** request_id=abc",
            ),
            ("x-api-key=k1, k2&next=1", "x-api-key=***&next=1"),
            ("X-API-KEY: k1, k2", "X-API-KEY: ***"),
            ("x-api-key missing, retrying", "x-api-key missing, retrying"),
            // Compact commas, empty elements, and pre-comma OWS.
            ("x-api-key: k1,,request_id=abc", "x-api-key: ***"),
            ("x-api-key: k1,,k2=1", "x-api-key: ***"),
            ("x-api-key: id=1,sig=secret", "x-api-key: ***"),
            ("x-api-key: k1, ,request_id=abc", "x-api-key: ***"),
            (
                "x-api-key: k1,, request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            (
                "x-api-key: k1, , request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            ("x-api-key: k1, , k2", "x-api-key: ***"),
            ("x-api-key: k1,, k2", "x-api-key: ***"),
            ("x-api-key: k1 , k2", "x-api-key: ***"),
            (
                "x-api-key: k1 , request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            ("x-api-key: k1 , ", "x-api-key: ***, "),
            ("x-api-key: k1,, ", "x-api-key: ***, "),
            ("x-api-key: k1, , ", "x-api-key: ***, "),
            // No credential at all, so no fabricated `***`.
            ("x-api-key: ,", "x-api-key: ,"),
            ("x-api-key: ,,", "x-api-key: ,,"),
            ("x-api-key: , , ", "x-api-key: , , "),
            ("x-api-key: ,, ", "x-api-key: ,, "),
            ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
            (
                "x-api-key: , , request_id=abc",
                "x-api-key: , , request_id=abc",
            ),
            // OWS-local semicolons, closers, quotes, and escapes.
            ("x-api-key: k1,;b", "x-api-key: ***"),
            ("x-api-key: k1,;", "x-api-key: ***;"),
            ("x-api-key: k1, ;next=1", "x-api-key: ***, ;next=1"),
            ("x-api-key: k1,)", "x-api-key: ***)"),
            ("x-api-key: k1, )", "x-api-key: ***, )"),
            ("(x-api-key: k1, k2)", "(x-api-key: ***)"),
            ("x-api-key: \"k1\", k2", "x-api-key: ***"),
            ("x-api-key: k1, \"k2\"", "x-api-key: ***"),
            ("x-api-key: k1, \"k2\", k3", "x-api-key: ***"),
            ("x-api-key: \"KEY_ONE\", \"KEY_TWO\"", "x-api-key: ***"),
            ("x-api-key: \"KEY_ONE\", KEY_TWO", "x-api-key: ***"),
            (
                "x-api-key: \"KEY_ONE\", status=500",
                "x-api-key: \"***\", status=500",
            ),
            (
                "x-api-key: \"KEY_ONE\", \"KEY_TWO\" status=500",
                "x-api-key: *** status=500",
            ),
            (
                "x-api-key: \"KEY_ONE\", \"KEY_TWO\", status=500",
                "x-api-key: ***, status=500",
            ),
            ("x-api-key: 'KEY_ONE', 'KEY_TWO'", "x-api-key: ***"),
            (
                "x-api-key: \"KEY_\\\"ONE\\\"\", \"KEY_TWO\"",
                "x-api-key: ***",
            ),
            ("x-api-key: k1, \" secret\"", "x-api-key: ***"),
            ("x-api-key: k1, \" status=SECRET", "x-api-key: ***"),
            ("x-api-key=k1, \"&status=500\"", "x-api-key=***"),
            ("x-api-key=k1, \"&SECRET", "x-api-key=***"),
            ("x-api-key: k1, \"&status=500\"", "x-api-key: ***"),
            ("x-api-key: k1, \", status=500\"", "x-api-key: ***"),
            ("x-api-key: k1, \"}\", \"SECRET\"", "x-api-key: ***"),
            (r#"x-api-key: k1, "\nSECRET""#, "x-api-key: ***"),
            ("x-api-key=\"KEY_ONE\", \"&SECRET\"", "x-api-key=***"),
            ("x-api-key: Cookie: bad, \"k2\"", "x-api-key: ***"),
            ("x-api-key: \"***\", \"KEY_TWO\"", "x-api-key: \"***\", ***"),
            (
                "x-api-key: ***, \"***\", \"k2\"",
                "x-api-key: ***, \"***\", ***",
            ),
            ("x-api-key: , , \"k2\"", "x-api-key: ***"),
            ("x-api-key: ***, , \"k2\"", "x-api-key: ***, , ***"),
            ("x-api-key: \"***\", , \"k2\"", "x-api-key: \"***\", , ***"),
            (
                "x-api-key: \"***\", , \"***\"",
                "x-api-key: \"***\", , \"***\"",
            ),
            (
                "x-api-key: \"github~abc1234def56\", \"k2\"",
                "x-api-key: \"github~abc1234def56\", ***",
            ),
            (
                "{\"hdr\": \"x-api-key: 'a', 'sibling': 'safe', 'c': 'raw-secret'\", \"user\": \"ada\"}",
                "{\"hdr\": \"x-api-key: ***\", \"user\": \"ada\"}",
            ),
            (
                "{\"detail\": \"failed x-api-key: \\\"KEY_ONE\\\", \\\"KEY_TWO\\\"\", \"user\": \"ada\"}",
                "{\"detail\": \"failed x-api-key: ***\", \"user\": \"ada\"}",
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\"extra' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            (
                r#"curl -H 'x-api-key: "k1"x\\'SECRET"#,
                r#"curl -H 'x-api-key: ***"#,
            ),
            ("x-api-key: k1, (k2), k3", "x-api-key: ***), k3"),
            // Mid-value quotes open and close within a bare element (resetting
            // across list separators) while stopping at trailing fields and
            // owner-valid anchors.
            ("x-api-key: msg=\"ok\"", "x-api-key: ***"),
            ("x-api-key: k1 \"a, b\"", "x-api-key: ***"),
            (
                "x-api-key: msg=\"ok\" request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            (
                "x-api-key: k1 \"a, b\" request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            ("x-api-key: k1 \"a\"Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1 \"a\" Cookie: sid=1", "x-api-key: ***"),
            (r#"x-api-key: k1,\"k2\""#, "x-api-key: ***"),
            (r#"x-api-key: k1, \"k2\""#, "x-api-key: ***"),
            (r#"x-api-key: k1, \""#, r#"x-api-key: ***, \""#),
            (r#"r'x-api-key: k1, \"k2\"'"#, "r'x-api-key: ***'"),
            (r#"r'x-api-key: k1, \"secret'"#, "r'x-api-key: ***'"),
            (r#"r'x-api-key: k1, \"'"#, r#"r'x-api-key: ***, \"'"#),
            (r"x-api-key: k1, \'k2\'", "x-api-key: ***"),
            ("x-api-key: k1, \\", "x-api-key: ***, \\"),
            (r"x-api-key: k1, \nk2", r"x-api-key: ***, \nk2"),
            (r"x-api-key: k1,\nk2", r"x-api-key: ***\nk2"),
            (r"x-api-key: k1, \tCookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, Authorization: Bearer tok", "x-api-key: ***"),
            ("x-api-key: k1, Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, |Cookie: sid=1", "x-api-key: ***"),
            (
                "x-api-key: k1, x-api-key: k2",
                "x-api-key: ***, x-api-key: ***",
            ),
            (
                "x-api-key: k1, -----BEGIN PRIVATE KEY-----",
                "x-api-key: ***, -----BEGIN PRIVATE KEY-----",
            ),
            ("x-api-key: k1,\u{a0}k2", "x-api-key: ***,\u{a0}k2"),
            // Padding-aware fields and preserved chains.
            (
                "x-api-key: YWJjZGVm==, Z2hpamts== request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            ("x-api-key: k1, YWJjZGVm=", "x-api-key: ***"),
            ("x-api-key: k1, YWJjZGVm==", "x-api-key: ***"),
            (
                "x-api-key: k1, YWJjZGVm= request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            ("x-api-key: k1, YWJjZGVm= retrying", "x-api-key: ***"),
            (r"x-api-key: k1, YWJjZGVm=\nk2", r"x-api-key: ***\nk2"),
            ("x-api-key: k1, foo=", "x-api-key: ***"),
            ("x-api-key: k1, k2==", "x-api-key: ***"),
            ("x-api-key: k1, foo= bar", "x-api-key: ***"),
            ("x-api-key: k1, empty= next=1", "x-api-key: *** next=1"),
            (
                "x-api-key: k1, request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            (
                "x-api-key: k1, status = 200",
                "x-api-key: ***, status = 200",
            ),
            ("x-api-key: k1, msg=\"ok\"", "x-api-key: ***, msg=\"ok\""),
            (
                r#"x-api-key: k1, msg=\"ok\""#,
                r#"x-api-key: ***, msg=\"ok\""#,
            ),
            ("x-api-key: k1, status = ", "x-api-key: ***"),
            ("x-api-key: k1, k2=pad", "x-api-key: ***, k2=pad"),
            ("x-api-key: ***, k2", "x-api-key: ***, ***"),
            ("x-api-key: ***, ***, k2", "x-api-key: ***, ***, ***"),
            ("x-api-key: ***, k2, k3", "x-api-key: ***, ***"),
            (
                "x-api-key: ***, , request_id=abc",
                "x-api-key: ***, , request_id=abc",
            ),
            (
                "x-api-key: ***, , github~0123456789ab",
                "x-api-key: ***, , github~0123456789ab",
            ),
            (
                "x-api-key: ***, , , github~0123456789ab",
                "x-api-key: ***, , , github~0123456789ab",
            ),
            ("x-api-key: ***, , k2", "x-api-key: ***, , ***"),
            ("x-api-key: ***, , ***", "x-api-key: ***, , ***"),
            ("x-api-key: ***, ,request_id=abc", "x-api-key: ***, ,***"),
            (
                "x-api-key: *** , request_id=abc",
                "x-api-key: *** , request_id=abc",
            ),
            ("x-api-key: *** , ", "x-api-key: *** , "),
            (
                "x-api-key: github~abc1234def56, ***, k2",
                "x-api-key: github~abc1234def56, ***, ***",
            ),
            (
                "x-api-key: github~abc1234def56, github~fedcba987654",
                "x-api-key: github~abc1234def56, github~fedcba987654",
            ),
            ("x-api-key: k1, github~fedcba987654", "x-api-key: ***"),
            ("x-api-key: openai~0123456789ab, k2", "x-api-key: ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), want, "{text:?}");
            // The preserved value is the input itself; a masked value is the
            // output that must no longer change on the next round.
            let fixed = want;
            let once = scrub_log_text_once(fixed, RuleSet::API_KEY_HEADERS);
            assert!(matches!(once, Cow::Borrowed(_)), "fixed point: {fixed:?}");
            assert_eq!(once, fixed);
        }
        for text in [r#"x-api-key: "***", "***""#, r#"x-api-key: ***, "***""#] {
            assert!(
                matches!(
                    scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
                    Cow::Borrowed(_)
                ),
                "preserved quoted list must stay borrowed: {text:?}"
            );
        }
    }

    #[test]
    fn api_key_headers_masks_every_spelling_within_the_comma_ows_geometry() {
        for name in API_KEY_HEADER_NAMES {
            let text = format!("{name}: k1, k2 request_id=abc");
            let want = format!("{name}: *** request_id=abc");
            assert_eq!(scrub(&text, RuleSet::API_KEY_HEADERS), want, "{name}");
            assert_eq!(
                scrub(&format!("{name}=k1, k2&next=1"), RuleSet::API_KEY_HEADERS),
                format!("{name}=***&next=1"),
                "{name}"
            );
            for (delimiter, want) in [(": ", format!("{name}: ***")), ("=", format!("{name}=***"))]
            {
                let quoted = format!("{name}{delimiter}\"KEY_ONE\", \"KEY_TWO\"");
                let out = scrub(&quoted, RuleSet::API_KEY_HEADERS);
                assert_eq!(out, want, "{quoted:?}");
                assert_eq!(
                    scrub(&out, RuleSet::API_KEY_HEADERS),
                    out,
                    "fixed point: {quoted:?}"
                );
            }
        }
    }

    #[test]
    fn quoted_lists_preserve_json_in_json_sibling_boundaries() {
        let expected = r#""{\"detail\": \"failed x-api-key: ***\", \"user\": \"ada\"}""#;
        for text in [
            r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"B\\\"\", \"user\": \"ada\"}""#,
            r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"'\\\"\", \"user\": \"ada\"}""#,
            r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"='\\\"\", \"user\": \"ada\"}""#,
            r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"]0=\\\"\", \"user\": \"ada\"}""#,
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
                expected
            );
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), expected);
            assert_eq!(scrub(expected, RuleSet::API_KEY_HEADERS), expected);
            assert!(RuleSet::API_KEY_HEADERS.spans(expected).is_empty());
        }
    }

    #[test]
    fn api_key_header_masks_enclosing_json_closer_after_glued_tail() {
        let text = r#"{"hdr": "x-api-key: \"raw-secret\"><\")", "next": "safe"}"#;
        let expected = r#"{"hdr": "x-api-key: ***", "next": "safe"}"#;
        assert_eq!(
            scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
            expected
        );
        // Same shape without the trailing `)`: the bare scan already reached
        // the enclosing JSON quote without the resume-tail clamp.
        let control = r#"{"hdr": "x-api-key: \"raw-secret\"><\"", "next": "safe"}"#;
        assert_eq!(
            scrub_log_text_once(control, RuleSet::API_KEY_HEADERS),
            expected
        );
    }

    #[test]
    fn api_key_headers_comma_ows_edits_name_their_exact_spans() {
        // The edit geometry, not just the spliced value: a comma classified as
        // record punctuation keeps the original span, pre-comma OWS included,
        // and an OWS list separator never splits the mask.
        for (text, want) in [
            ("x-api-key: k1, k2", vec![(11, 17)]),
            ("x-api-key: k1, k2 request_id=abc", vec![(11, 17)]),
            ("x-api-key: k1,, request_id=abc", vec![(11, 14)]),
            ("x-api-key: k1, , request_id=abc", vec![(11, 15)]),
            ("x-api-key: k1 , request_id=abc", vec![(11, 14)]),
            ("x-api-key: k1, )", vec![(11, 13)]),
            ("x-api-key: k1, Authorization: Bearer tok", vec![(11, 40)]),
            ("x-api-key: k1, |Cookie: sid=1", vec![(11, 29)]),
            ("x-api-key: ***, , k2", vec![(18, 20)]),
            ("x-api-key: k1, x-api-key: k2", vec![(11, 13), (26, 28)]),
        ] {
            assert_eq!(RuleSet::API_KEY_HEADERS.spans(text), want, "{text:?}");
        }
    }

    #[test]
    fn api_key_headers_comma_ows_stays_opt_in_and_leaves_the_strict_lane_alone() {
        for spelling in ["k1, k2", "k1, k2 request_id=abc", "***, k2 request_id=abc"] {
            let text = format!("x-api-key: {spelling}");
            assert_eq!(scrub(&text, RuleSet::DEFAULT), text, "{text:?}");
            assert!(matches!(
                scrub_log_text_once(&text, RuleSet::DEFAULT),
                Cow::Borrowed(_)
            ));
            assert_ne!(scrub(&text, RuleSet::ALL), text, "{text:?}");
        }
        assert_eq!(
            scrub("x-api-key: k1, k2 request_id=abc", RuleSet::ALL),
            "x-api-key: *** request_id=abc"
        );
        // `auth_headers_strict` keeps the known-scheme single-credential
        // boundary byte for byte, masks an unknown scheme's whole credential
        // list, and leaves a comma-only value alone because there is no
        // credential to redact.
        for (text, want) in [
            (
                "Authorization: Bearer k1, k2",
                "Authorization: Bearer ***, k2",
            ),
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            ("Authorization: ,,", "Authorization: ,,"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), want, "{text:?}");
        }
    }

    #[test]
    fn strict_bare_values_mask_leading_quoted_and_closer_led_credentials_and_preserve_empty_frames()
    {
        for (text, want) in [
            (
                r#"Authorization: Bearer "eyJabc.eyJdef.sig""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Digest "abcdef123456""#,
                "Authorization: Digest ***",
            ),
            ("Authorization: Bearer 'ab12'", "Authorization: Bearer ***"),
            (
                r#"Authorization: Bearer "unclosed_secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret" status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                r#"Authorization: Bearer " SECRETMARK42""#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ' SECRETMARK42'",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer " SECRETMARK42" status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                "Authorization: Bearer ) SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer )abcdef123456",
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer ]secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer }secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer >secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer &secret", "Authorization: Bearer ***"),
            ("Authorization: )sk-live-1", "Authorization: ***"),
            ("Authorization: *** )secret", "Authorization: *** ***"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "fixed point strict: {want:?}"
            );
            assert_eq!(
                scrub_log_text_once(want, RuleSet::ALL),
                want,
                "fixed point all: {want:?}"
            );
        }
        for (text, want) in [
            ("x-api-key: )sk-live-1", "x-api-key: ***"),
            ("x-api-key: ) SECRETMARK42", "x-api-key: ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), want, "{text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(want, RuleSet::API_KEY_HEADERS),
                want,
                "fixed point api_key: {want:?}"
            );
            assert_eq!(
                scrub_log_text_once(want, RuleSet::ALL),
                want,
                "fixed point all: {want:?}"
            );
        }
        for empty in [
            "Authorization: ",
            "(Authorization: )",
            "(Authorization: ) status=200",
            "[Authorization: ]",
            "{Authorization: }",
            "<Authorization: >",
            r#"{"msg": "Authorization: "}"#,
            r#"{"msg": "Authorization: " }"#,
            r#"{"msg": "Authorization: Bearer "}"#,
            r#"{"msg": "failed Authorization: Bearer "}"#,
            r#"{"msg": "Authorization: ", "next": 1}"#,
            r#"{"msg": "failed Authorization: Bearer ", "next": 1}"#,
            r#"{\"msg\": \"failed Authorization: Bearer \", \"next\": 1}"#,
            "Authorization=&next=1",
            "Authorization=Bearer &next=1",
            r#"Authorization: Bearer ", "next": 1"#,
            r#"Authorization: Bearer ", "next": "safe""#,
            r#"Authorization: Bearer \", \"next\": \"safe\""#,
            r#"Authorization: Bearer """#,
            "Authorization: ***",
            "Authorization: Bearer ***",
            "Authorization: github~abc1234def56",
        ] {
            assert_eq!(
                scrub(empty, RuleSet::AUTH_HEADERS_STRICT),
                empty,
                "{empty:?}"
            );
            assert!(
                matches!(
                    scrub_log_text_once(empty, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{empty:?} must stay borrowed"
            );
        }
        assert_eq!(
            scrub(
                "(Authorization: ) Cookie: sid=1",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "(Authorization: ***"
        );
        assert_eq!(
            scrub("(Authorization: ) Cookie: sid=1", RuleSet::ALL),
            "(Authorization: ) Cookie: ***"
        );
        for empty_api in [
            "(x-api-key: )",
            "(x-api-key: ) status=200",
            "x_api_key=&next=1",
        ] {
            assert_eq!(
                scrub(empty_api, RuleSet::API_KEY_HEADERS),
                empty_api,
                "{empty_api:?}"
            );
        }
    }

    #[test]
    fn closer_and_quote_led_strict_frames_fail_closed_without_breaking_empty_outer_frames() {
        for (text, rules, want) in [
            (
                "Authorization: Bearer }]abcdef123456",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer }]abcdef123456",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Basic }]dXNlcjpwYXNz",
                RuleSet::ALL,
                "Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer ),secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) }abcdef123456",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer }"secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ", }secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token )]secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme )]secret",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            ("x-api-key: )]sk-live-1", RuleSet::ALL, "x-api-key: ***"),
            (
                "x-api-key: )]sk-live-1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: &]secret",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ) , secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) ; secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) ) secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) } abcdef123456",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \", }secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \\", }secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: CustomScheme \"\"secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme \\"\\"secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme \""secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer '',secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &]secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: k1 )]sk-live-1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: """"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: """ secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: \\" secret1234567890"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: ""secret, k3"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: ""secret, k3"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: ""secret, next=1"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***, next=1",
            ),
            (
                r#"x-api-key: *** ",secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: *** ***",
            ),
            (
                r#"Authorization: Bearer ), "secret""#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ), "next": "unclosed"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "next": 1"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] trailing",
                RuleSet::ALL,
                "[(Authorization: Bearer ), (x-api-key: ***",
            ),
            (
                "Authorization: Bearer , )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token", )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: , )SECRETMARK42",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: , )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1, )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ,&SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , &SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: ,&SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1,&SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer , \"SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"x-api-key: , \"SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "" )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: "" )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: "" )SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer abcdef123456 )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token" )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: , ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer "",SECRETMARK42"#,
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: , & )SECRETMARK42",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: , & )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ; ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: ; ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: : ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer abcdef123456 ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer :&&SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" "SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "" "SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"x-api-key: ) "" "SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" ""SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"x-api-key: ) "safe" ""SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(once, want, "one round: rules={rules:?} text={text:?}");
            let got = scrub(text, rules);
            assert_eq!(got, want, "rules={rules:?} text={text:?}");
            assert_eq!(
                scrub_log_text_once(&got, rules),
                got,
                "fixed point: {got:?}"
            );
        }

        for (text, rules, prefix, secret) in [
            (
                r#"Authorization: Bearer ) "secret""#,
                RuleSet::ALL,
                "Authorization: Bearer ",
                "secret",
            ),
            (
                r#"x-api-key: ""secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
            (
                r#"x-api-key: ""secret"#,
                RuleSet::ALL,
                "x-api-key: ",
                "secret",
            ),
            (
                r#"Authorization: ""secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ",
                "secret",
            ),
            (
                r#"Authorization: ""secret"#,
                RuleSet::ALL,
                "Authorization: ",
                "secret",
            ),
            (
                r#"x-api-key: *** ""secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: *** ",
                "secret",
            ),
            (
                r#"Authorization: *** ""secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: *** ",
                "secret",
            ),
            (
                r#"Authorization: Bearer ) " secret""#,
                RuleSet::ALL,
                "Authorization: Bearer ",
                "secret",
            ),
            (
                "x-api-key: ''secret",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
            (
                "Authorization: ''secret",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ",
                "secret",
            ),
            (
                r#"x-api-key: \"\"secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
            (
                r#"x-api-key: """secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert!(once.starts_with(prefix), "one-round prefix lost: {once:?}");
            assert!(
                !once.contains(secret),
                "one-round credential leak under {rules:?}: {text:?} -> {once:?}"
            );
            assert_eq!(
                scrub_log_text_once(&once, rules),
                once,
                "one-round fixed point: {once:?}"
            );
            let got = scrub(text, rules);
            assert!(got.starts_with(prefix), "prefix lost: {got:?}");
            assert!(
                !got.contains(secret),
                "credential leaked under {rules:?}: {text:?} -> {got:?}"
            );
            assert!(got.contains("***"), "missing mask: {text:?} -> {got:?}");
            assert_eq!(
                scrub_log_text_once(&got, rules),
                got,
                "fixed point: {got:?}"
            );
        }

        for (text, want) in [
            ("(Authorization: Bearer )", "(Authorization: Bearer )"),
            ("((Authorization: Bearer ))", "((Authorization: Bearer ))"),
            (
                r#"{"msg": "Authorization: Bearer "}"#,
                r#"{"msg": "Authorization: Bearer "}"#,
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                "(Authorization: ) Cookie: ***",
            ),
            (r#"{"x-api-key": ""}"#, r#"{"x-api-key": ""}"#),
            (
                r#"{"Authorization": "", "next": "safe"}"#,
                r#"{"Authorization": "", "next": "safe"}"#,
            ),
            (
                r#"Authorization: Bearer ), "next": 1"#,
                r#"Authorization: Bearer ), "next": 1"#,
            ),
            (
                r#"Authorization: Bearer ), "next": "safe""#,
                r#"Authorization: Bearer ), "next": "safe""#,
            ),
            (
                r#"Authorization: Bearer ), "next": "safe", "other": 1"#,
                r#"Authorization: Bearer ), "next": "safe", "other": 1"#,
            ),
            (
                r#"Authorization: Bearer ", "next": "safe", "other": 1"#,
                r#"Authorization: Bearer ", "next": "safe", "other": 1"#,
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )]",
                "[(Authorization: Bearer ), (x-api-key: )]",
            ),
            (
                "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
                "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
            ),
            (
                r#"{"k": "v", "msg": "(Authorization: Bearer )", "next": "safe"}"#,
                r#"{"k": "v", "msg": "(Authorization: Bearer )", "next": "safe"}"#,
            ),
            ("Authorization: Bearer , )", "Authorization: Bearer , )"),
            ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
            ("x-api-key: , , ", "x-api-key: , , "),
            (r#"x-api-key: , "k2""#, r#"x-api-key: ***"#),
            ("x-api-key: k1, )", "x-api-key: ***, )"),
            ("x-api-key: k1,&status=200", "x-api-key: ***,&status=200"),
            (
                "Authorization=Bearer abcdef123456,&status=200",
                "Authorization=Bearer ***,&status=200",
            ),
            (r#"x-api-key: , \"k2\""#, r#"x-api-key: ***"#),
            (
                r#"Authorization: Bearer "" )"#,
                r#"Authorization: Bearer "" )"#,
            ),
            (r#"x-api-key: "" )"#, r#"x-api-key: "" )"#),
            (
                "Authorization: Bearer abcdef123456 )",
                "Authorization: Bearer *** )",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), want, "control: {text:?}");
        }

        for flock in [
            format!("Authorization: Bearer {}", ") ".repeat(2_000)),
            format!("x-api-key: {}", ")]".repeat(2_000)),
        ] {
            let rules = if flock.starts_with("x-api-key:") {
                RuleSet::API_KEY_HEADERS
            } else {
                RuleSet::ALL
            };
            assert_eq!(scrub(&flock, rules), flock);
        }
        let closer_quote_flock = format!("Authorization: Bearer {}", "}, \"".repeat(500));
        let once = scrub(&closer_quote_flock, RuleSet::ALL);
        assert_eq!(scrub_log_text_once(&once, RuleSet::ALL), once);

        let empty_chain = format!(
            "[{}(Authorization: Bearer )]",
            "(Authorization: Bearer ), ".repeat(2_000)
        );
        assert_eq!(scrub_log_text_once(&empty_chain, RuleSet::ALL), empty_chain);
        assert_eq!(scrub(&empty_chain, RuleSet::ALL), empty_chain);
    }

    #[test]
    fn adjacent_empty_bearer_frames_do_not_create_fallback_spans() {
        for text in [
            "'Authorization: Bearer 'Authorization: Bearer ",
            "'Authorization: Bearer 'Bearer Authorization: Bearer ",
            "'Authorization: Bearer 'Authorization: Bearer '",
            "'Authorization: Bearer 'Authorization: Bearer 'Authorization: Bearer ",
        ] {
            assert!(RuleSet::ALL.spans(text).is_empty(), "all spans: {text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), text, "all scrub: {text:?}");
        }
        let legacy_auth = RuleSet::from_rule(LogRule::AuthHeaders);
        for text in [
            "'Authorization: Bearer 'Authorization: Bearer ",
            "'Authorization: Bearer 'Bearer Authorization: Bearer ",
            "'Authorization: Bearer 'Authorization: Bearer '",
            "'Authorization: Bearer 'Authorization: Bearer 'Authorization: Bearer ",
            "Authorization: Bearer ,Authorization: Bearer ",
            "Authorization: Bearer ***Authorization: Bearer ",
        ] {
            assert!(
                mask_auth_headers_edits(text, all_anchors()).is_empty(),
                "legacy edits: {text:?}"
            );
            assert!(
                legacy_auth.spans(text).is_empty(),
                "standalone auth_headers spans: {text:?}"
            );
            assert_eq!(
                scrub_log_text_once(text, legacy_auth).as_ref(),
                text,
                "standalone auth_headers one-round fixed point: {text:?}"
            );
            assert_eq!(
                scrub(text, legacy_auth),
                text,
                "standalone auth_headers fixed point: {text:?}"
            );
        }
    }

    #[test]
    fn strict_clean_frame_tail_stops_before_following_query_field() {
        for (text, rules, want) in [
            (
                "x-api-key: Cookie:\"sid=SECRETMARK42\"&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key: :&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key: :\"sid\"&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key: ;&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "Authorization: Bearer :&next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***&next=1",
            ),
        ] {
            assert_eq!(scrub_log_text_once(text, rules).as_ref(), want, "{text:?}");
            assert_eq!(scrub(text, rules), want, "{text:?}");
            assert_eq!(scrub_log_text_once(want, rules).as_ref(), want, "{text:?}");
        }
    }

    #[test]
    fn strict_colon_glued_ampersands_and_multi_amp_prefixes_fail_closed() {
        for (text, rules, want) in [
            (
                "Authorization: &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: &next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &status=200",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: &mac=TOPSECRET123&next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***&next=1",
            ),
            (
                "Authorization: &mac=TOPSECRET123 status=200",
                RuleSet::ALL,
                "Authorization: *** status=200",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u{a0}&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme , \"safe\" mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme , \"safe\" mac=TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &;mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: )&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ,&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: , &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: ; &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "authorization=; TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "authorization=***",
            ),
            (
                "authorization=; TOPSECRET123",
                RuleSet::ALL,
                "authorization=***",
            ),
            (
                "Authorization: && status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer ,&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: opaque_tok&next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***&next=1",
            ),
            (
                "x-api-key: &mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: &mac=TOPSECRET123",
                RuleSet::ALL,
                "x-api-key: ***",
            ),
            (
                "x-api-key: , &mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1,&status=200",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***,&status=200",
            ),
            (
                "Authorization: Bearer Token &next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** &next=1",
            ),
            (
                "Authorization: Bearer Token &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: Bearer *** &mac=TOPSECRET123",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for (text, rules) in [
            ("Authorization: & status=200", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: & next=1", RuleSet::ALL),
            (
                "Authorization: \"\"& status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "Authorization: *** &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("authorization=&next=1", RuleSet::ALL),
            ("authorization=&mac=TOPSECRET123", RuleSet::ALL),
            ("authorization=&verbose", RuleSet::ALL),
            ("Authorization=\"\"&next=1", RuleSet::ALL),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn strict_semicolon_query_field_residual_is_characterized() {
        for (text, rules, want) in [
            (
                "x-api-key: ;&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "Authorization: ;&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***&mac=TOPSECRET123",
            ),
            (
                "x-api-key: ;&mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&mac=TOPSECRET123",
            ),
            (
                "Authorization: Bearer ;&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***&mac=TOPSECRET123",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn strict_container_brackets_separate_structural_closers_from_orphans() {
        for (text, rules, want) in [
            (
                "Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] status=200",
                RuleSet::ALL,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] mac=TOPSECRET123 status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Proxy-Authorization: *** status=200",
            ),
            (
                "Authorization: ) mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: ] mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: ] status=200",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: , ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; ] mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer ; ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "[2026-12-18] Proxy-Authorization: ***",
            ),
            (
                "error=\"expected [\" Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "error=\"expected [\" Proxy-Authorization: ***",
            ),
            (
                "{\"note\": \"[\"} Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "{\"note\": \"[\"} Authorization: ***",
            ),
            (
                "{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ] mac=TOPSECRET123\"}",
                RuleSet::AUTH_HEADERS_STRICT,
                "{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ***\"}",
            ),
            (
                "path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "path=/api/v1/[bad Proxy-Authorization: ***",
            ),
            (
                "if a < b then Authorization: > mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "if a < b then Authorization: ***",
            ),
            (
                "if a < b, Proxy-Authorization: > mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "if a < b, Proxy-Authorization: ***",
            ),
            (
                "note=(unclosed prose, Authorization: ) mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "note=(unclosed prose, Authorization: ***",
            ),
            (
                "log=[warn; Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "log=[warn; Proxy-Authorization: ***",
            ),
            (
                "log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "log=[(ok); Proxy-Authorization: ***",
            ),
            (
                "(Authorization: )) status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "(Authorization: ***",
            ),
            (
                "(Authorization: )) mac=TOPSECRET123",
                RuleSet::ALL,
                "(Authorization: ***",
            ),
            (
                "(Authorization: ) \"safe\" ) mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "(Authorization: ***",
            ),
            (
                "Authorization: ) \"safe\" mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: && \"safe\" mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Error(failed Authorization: ) status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Error(failed Authorization: ***",
            ),
            (
                "[(Authorization: ), \"safe\" ] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "[(Authorization: ***] status=200",
            ),
            (
                "[(Authorization: Bearer secret), (x-api-key: )] status=200",
                RuleSet::ALL,
                "[(Authorization: Bearer ***), (x-api-key: )] status=200",
            ),
            (
                "Authorization: Bearer Token ] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** ] status=200",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "(Authorization: ***",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                RuleSet::ALL,
                "(Authorization: ) Cookie: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for (text, rules) in [
            ("(Authorization: ) status=200", RuleSet::AUTH_HEADERS_STRICT),
            (
                "[Proxy-Authorization: ] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("[Proxy-Authorization: ] mac=TOPSECRET123", RuleSet::ALL),
            ("{Authorization: } status=200", RuleSet::AUTH_HEADERS_STRICT),
            ("<Authorization: > status=200", RuleSet::AUTH_HEADERS_STRICT),
            (
                "headers={Authorization: } status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("((x-api-key: )) status=200", RuleSet::API_KEY_HEADERS),
            (
                "[(Authorization: )] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "can't (Authorization: ) status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "{\"msg\": \"(Authorization: ) status=200\"}",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                RuleSet::ALL,
            ),
            ("(Authorization: ))", RuleSet::AUTH_HEADERS_STRICT),
            ("Proxy-Authorization: ]", RuleSet::AUTH_HEADERS_STRICT),
            (
                "Error(failed Authorization: )",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn strict_known_scheme_leading_comma_and_empty_semicolon_routes() {
        for scheme in AUTH_HEADER_SCHEMES {
            let text = format!("Authorization: {scheme} , TOPSECRET123");
            let want = format!("Authorization: {scheme} ***");
            assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, &want);
            assert_fixed_point(&text, RuleSet::ALL, &want);
        }
        for (text, rules, want) in [
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                RuleSet::ALL,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u{a0}, TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
                RuleSet::ALL,
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
                RuleSet::ALL,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer Token , TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***, TOPSECRET123",
            ),
            (
                "Authorization: ; &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: ; ] mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "x-api-key: ; ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        assert_fixed_point(
            "Authorization: abc ; ; ;",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***;",
        );
        assert_fixed_point(
            "x-api-key: , \"k2\"",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        );
        for (text, rules) in [
            ("Authorization: Bearer ,", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: Bearer , )", RuleSet::ALL),
            (
                "Authorization: Bearer , next=1",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("Authorization: ; status=200", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: ;;", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: ;;", RuleSet::ALL),
            ("x-api-key: ;;", RuleSet::API_KEY_HEADERS),
            ("x-api-key: ;;", RuleSet::ALL),
            ("Authorization: ;, status=200", RuleSet::ALL),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn strict_empty_wrapper_quotes_and_empty_quote_tails_fail_closed() {
        for (text, rules, want) in [
            (
                r#"{"msg": "Authorization: ""Zq9SecretMarker"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: ""Zq9SecretMarker"}"#,
                RuleSet::ALL,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: ""Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"curl -H "Authorization: ""Zq9SecretMarker""#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"curl -H "Authorization: ***""#,
            ),
            (
                "curl -H 'Authorization: ''Zq9SecretMarker'",
                RuleSet::AUTH_HEADERS_STRICT,
                "curl -H 'Authorization: ***'",
            ),
            (
                r#"{"msg": "x-api-key: ""Zq9SecretMarker"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"msg": "x-api-key: ***"}"#,
            ),
            (
                r#"{"msg": "x-api-key: ""Zq9SecretMarker"}"#,
                RuleSet::ALL,
                r#"{"msg": "x-api-key: ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: ""&mac=TOPSECRET123"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
                RuleSet::ALL,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
                RuleSet::DEFAULT,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer ""&mac=TOPSECRET123"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"Authorization: ""&mac=TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: ""&mac=TOPSECRET123"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer ""&mac=TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: ) "" TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: ) "" TOPSECRET123"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer ) "" TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: ) "" status=200"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: ) "" mac=TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: ) "" status=200"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: ) "" mac=TOPSECRET123"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: *** "" TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: *** ***",
            ),
            (
                r#"x-api-key: *** "" TOPSECRET123"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: *** ***",
            ),
            (
                r#"Authorization: CustomScheme "" TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme """#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme "" status=200"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: *** status=200",
            ),
            (
                r#"Authorization: CustomScheme "" mac=TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: *** mac=TOPSECRET123",
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert_eq!(
                scrub_log_text_once(text, rules).as_ref(),
                want,
                "one-round output: {rules:?} on {text:?}"
            );
        }
        for (text, rules, want) in [
            (
                r#""Authorization: "Authorization: Bearer SECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#""Authorization: "Authorization: Bearer ***"#,
            ),
            (
                r#""Authorization: "Authorization: Bearer SECRET123"#,
                RuleSet::ALL,
                r#""Authorization: "Authorization: Bearer ***"#,
            ),
            (
                "\"Authorization: \"Authorization: Bearer SECRET123\nnext=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "\"Authorization: \"Authorization: Bearer ***\nnext=1",
            ),
            (
                "\"Authorization: \"Authorization: Bearer SECRET123\nnext=1",
                RuleSet::ALL,
                "\"Authorization: \"Authorization: Bearer ***\nnext=1",
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert_eq!(
                scrub_log_text_once(text, rules).as_ref(),
                want,
                "one-round output: {rules:?} on {text:?}"
            );
            assert_unchanged(want, rules);
        }
        for (text, rules) in [
            (
                r#"{"msg": "Authorization: "}"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"{"msg": "Authorization: ", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"{"msg": "Authorization: ""}"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"{"msg": "Authorization: Bearer "}"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"(Authorization: ) "" status=200"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (r#"Authorization: ) """#, RuleSet::AUTH_HEADERS_STRICT),
            (
                r#"Authorization: *** "" status=200"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"Authorization: "" TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"Authorization: Bearer "" db prose"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                r#"Authorization: ""& status=200"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn strict_undoubled_empty_wrapper_preserves_enclosing_quotes_and_siblings() {
        for (text, rules, want) in [
            (
                r#"{"msg": "Authorization: "Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"msg": "Authorization: "Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"msg": "Authorization: "Zq9SecretMarker"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: "Zq9SecretMarker"}"#,
                RuleSet::ALL,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                r#"curl -H "Authorization: "TOPSECRET123" --next"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"curl -H "Authorization: ***" --next"#,
            ),
            (
                "curl -H 'Authorization: 'TOPSECRET123' --next",
                RuleSet::AUTH_HEADERS_STRICT,
                "curl -H 'Authorization: ***' --next",
            ),
            (
                r#"{"msg": "x-api-key: "Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"msg": "x-api-key: ***", "next": "safe"}"#,
            ),
            (
                r#"{"msg": "x-api-key: "Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"msg": "x-api-key: ***", "next": "safe"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer "Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer "Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer "Zq9SecretMarker"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: "CustomScheme Zq9SecretMarker", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: \"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"x-api-key: \"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"outer": "{\"msg\": \"x-api-key: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: Bearer \"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: Bearer ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: \"\"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"x-api-key: \"\"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"outer": "{\"msg\": \"x-api-key: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: Bearer \"\"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: Bearer ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer "Zq9SecretMarker tail"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer "Zq9SecretMarker tail", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: Bearer \"Zq9SecretMarker tail\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: Bearer ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"msg": "Authorization: "CustomScheme &mac=TOPSECRET123", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme &mac=TOPSECRET123\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"msg": "Authorization: "CustomScheme ] mac=TOPSECRET123", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme ] mac=TOPSECRET123\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"msg": "Authorization: "CustomScheme ; &mac=TOPSECRET123", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme ; &mac=TOPSECRET123\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"msg": "Authorization: "CustomScheme "" TOPSECRET123", "next": "safe"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme \"\" TOPSECRET123\", \"next\": \"safe\"}"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert_eq!(
                scrub_log_text_once(text, rules).as_ref(),
                want,
                "one-round output: {rules:?} on {text:?}"
            );
            assert_unchanged(want, rules);
        }
    }

    #[test]
    fn nested_escaped_empty_quote_bare_tail_fails_closed() {
        let empty_quote = "\\".repeat(6) + "\"";
        for (prefix, masked) in [("Bearer ) ", "Bearer ***"), ("CustomScheme ", "***")] {
            let text = [
                r#"{'payload': '{"hdr": "(Authorization: "#,
                prefix,
                &empty_quote,
                &empty_quote,
                r#" TOPSECRET123", "next": "safe"}'}"#,
            ]
            .concat();
            let expected = [
                r#"{'payload': '{"hdr": "(Authorization: "#,
                masked,
                r#"", "next": "safe"}'}"#,
            ]
            .concat();

            assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, &expected);
            assert_eq!(
                scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
                expected
            );
        }
    }

    #[test]
    fn serialized_empty_quote_known_scheme_prose_fails_closed() {
        let raw = r#"{"hdr": "(Authorization: Bearer \\\"\\\" db prose", "next": "safe"}"#;
        let raw_expected = r#"{"hdr": "(Authorization: Bearer ***", "next": "safe"}"#;
        assert_fixed_point(raw, RuleSet::AUTH_HEADERS_STRICT, raw_expected);
        assert_eq!(
            scrub_log_text_once(raw, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            raw_expected
        );

        let empty_quote = "\\".repeat(6) + "\"";
        let nested = [
            r#"{'payload': '{"hdr": "(Authorization: Bearer "#,
            &empty_quote,
            &empty_quote,
            r#" db prose", "next": "safe"}'}"#,
        ]
        .concat();
        let nested_expected =
            r#"{'payload': '{"hdr": "(Authorization: Bearer ***", "next": "safe"}'}"#;
        assert_fixed_point(&nested, RuleSet::AUTH_HEADERS_STRICT, nested_expected);
        assert_eq!(
            scrub_log_text_once(&nested, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            nested_expected
        );
    }

    #[test]
    fn serialized_empty_quote_known_scheme_glued_tail_fails_closed() {
        let empty_quote = "\\".repeat(6) + "\"";
        let text = [
            r#"{'payload': '{"hdr": "(Authorization: Bearer "#,
            &empty_quote,
            &empty_quote,
            r#"TOPSECRET123", "next": "safe"}'}"#,
        ]
        .concat();
        let expected = r#"{'payload': '{"hdr": "(Authorization: Bearer ***", "next": "safe"}'}"#;

        assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, expected);
        assert_eq!(
            scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            expected
        );

        let empty_quote = "\\".repeat(7) + "\"";
        let nested_json = [
            r#"{"payload": "{\"hdr\": \"(Authorization: Bearer "#,
            &empty_quote,
            &empty_quote,
            r#"TOPSECRET123\", \"next\": \"safe\"}"}"#,
        ]
        .concat();
        let nested_expected =
            r#"{"payload": "{\"hdr\": \"(Authorization: Bearer ***\", \"next\": \"safe\"}"}"#;
        assert_fixed_point(&nested_json, RuleSet::AUTH_HEADERS_STRICT, nested_expected);
        assert_eq!(
            scrub_log_text_once(&nested_json, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            nested_expected
        );
    }

    #[test]
    fn unwrapped_deep_backslash_quote_credential_fails_closed() {
        for slash_count in [3usize, 4, 6, 7] {
            let empty_quote = "\\".repeat(slash_count) + "\"";
            let text = format!("Authorization: Bearer {empty_quote}{empty_quote} TOPSECRET123");
            assert_fixed_point(
                &text,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            );
            assert_eq!(
                scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
                "Authorization: Bearer ***"
            );
        }

        let empty_quote = "\\".repeat(3) + "\"";
        let text = format!(
            "Authorization: Bearer {empty_quote}{empty_quote} TOPSECRET123\", \"next\": \"safe\""
        );
        let expected = "Authorization: Bearer ***\", \"next\": \"safe\"";
        assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, expected);
        assert_eq!(
            scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            expected
        );
    }

    #[test]
    fn strict_empty_wrapper_known_scheme_tail_masks_in_standalone_lane() {
        for (text, want) in [
            (
                r#""Authorization: "Basic secret123"#,
                r#""Authorization: "Basic ***"#,
            ),
            (
                "'Authorization: 'Basic secret123",
                "'Authorization: 'Basic ***",
            ),
            (
                r#"\"Authorization: \"Basic secret123"#,
                r#"\"Authorization: \"Basic ***"#,
            ),
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS_STRICT, want);
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
                want,
                "one-round output: {text:?}"
            );
        }
    }

    #[test]
    fn strict_empty_wrapper_delegates_only_to_fully_covered_active_anchors() {
        for (text, rules, want) in [
            (
                r#"{"msg": "Authorization: "Cookie: sid=secret123"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                "{'msg': 'Authorization: 'Cookie: sid=secret123'}",
                RuleSet::AUTH_HEADERS_STRICT,
                "{'msg': 'Authorization: ***'}",
            ),
            (
                r#"{\"msg\": \"Authorization: \"Cookie: sid=secret123\"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{\"msg\": \"Authorization: ***\"}"#,
            ),
            (
                r#"{"msg": "x-api-key: "Cookie: sid=secret123"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"msg": "x-api-key: ***"}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        assert_fixed_point(
            r#"{"msg": "Authorization: "Cookie: sid=secret123"}"#,
            RuleSet::ALL,
            r#"{"msg": "Authorization: "Cookie: ***"}"#,
        );
        for (text, want) in [
            (
                r#"{"msg": "Authorization: "access_token=secret123,TOPSECRET456"}"#,
                r#"{"msg": "Authorization: ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: Bearer "access_token=secret123,TOPSECRET456"}"#,
                r#"{"msg": "Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg": "Authorization: "Authorization: "access_token=secret123,TOPSECRET456"}"#,
                r#"{"msg": "Authorization: ***"}"#,
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
        }
    }

    #[test]
    fn strict_standalone_closer_pair_pins_mask_without_all_preset() {
        for (text, rules, want) in [
            (
                "Authorization: Digest &&Zq9SecretMarker",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Hawk &:Zq9SecretMarker",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 &;Zq9SecretMarker",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest ))Zq9SecretMarker",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                "Authorization: CustomScheme &&Zq9SecretMarker",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &&Zq9SecretMarker",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: &&Zq9SecretMarker",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: ))Zq9SecretMarker",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn legacy_auth_headers_malformed_closer_and_quote_tails_fail_closed() {
        for (text, want) in [
            (
                "Authorization: Bearer }]abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Basic }]dXNlcjpwYXNz",
                "Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer ),secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) }abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "secret""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer }"secret"#,
                "Authorization: Bearer ***",
            ),
            (r#"Authorization: ""secret"#, "Authorization: ***"),
            (
                r#"Authorization: Bearer ", }secret"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token )]secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"authorization=""raw-secret&status=200"#,
                "authorization=***&status=200",
            ),
            (
                r#"proxy_authorization: ""raw-secret"#,
                "proxy_authorization: ***",
            ),
            (
                r#"Proxy-Authorization=Bearer "raw-secret"&status=200"#,
                "Proxy-Authorization=Bearer ***&status=200",
            ),
            (
                r#"Authorization=Bearer token="raw-secret"&status=200"#,
                "Authorization=Bearer ***&status=200",
            ),
            (
                r#"Authorization: Bearer ''raw-secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"raw-secret\""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \\"raw-secret\\""#,
                "Authorization: Bearer ***",
            ),
            (r#"Bearer abcdef1234567890"raw-secret"#, "Bearer ***"),
            ("Bearer abcdef1234567890,raw-secret", "Bearer ***"),
            (
                "Bearer abcdef1234567890 db connection dropped",
                "Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer abcdef123456,raw-secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456;raw-secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer abcdef123456"raw-secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, status=200",
                "Authorization: Bearer ***, status=200",
            ),
            (
                "Authorization: Bearer abcdef123456; status=200",
                "Authorization: Bearer ***; status=200",
            ),
            (
                r#"Authorization: Bearer token="raw-secret""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret""#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer super-secret-jwt db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer , )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token", )SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, db prose",
                "Authorization: Bearer ***, db prose",
            ),
            (
                "Authorization: Bearer ,&SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , &SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer , \"SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "" )SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (r#"Authorization: "" )SECRETMARK42"#, "Authorization: ***"),
            (
                "Authorization: Bearer abcdef123456 )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token" )SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "",SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ; ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" "SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "" "SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" ""SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer , )", "Authorization: Bearer , )"),
            (
                r#"Authorization: Bearer "" )"#,
                r#"Authorization: Bearer "" )"#,
            ),
            (
                "Authorization: Bearer abcdef123456 )",
                "Authorization: Bearer *** )",
            ),
            (
                r#"Authorization: Bearer "" db prose"#,
                r#"Authorization: Bearer "" db prose"#,
            ),
            (r#"Authorization: """#, r#"Authorization: """#),
        ] {
            let once = scrub_log_text_once(text, RuleSet::DEFAULT);
            assert_eq!(once, want, "one round: {text:?}");
            assert_eq!(scrub(text, RuleSet::DEFAULT), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(&once, RuleSet::DEFAULT),
                once,
                "fixed point: {once:?}"
            );
        }
    }

    #[test]
    fn strict_bare_values_preserve_following_header_and_pem_anchors_across_separators() {
        // MAX_STRICT_ANCHOR_LEN must stay at least the longest anchor name.
        let longest = AUTH_HEADER_NAMES
            .iter()
            .chain(COOKIE_HEADER_NAMES.iter())
            .chain(API_KEY_HEADER_NAMES.iter())
            .chain(OAUTH_KEY_NAMES.iter())
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        assert_eq!(MAX_STRICT_ANCHOR_LEN, longest);

        for (text, want_strict, want_all) in [
            (
                "Authorization: opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/",
                "Authorization: ***",
                "Authorization: ***;Set-Cookie: ***",
            ),
            (
                "Authorization: opaque_tok,Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***,Cookie: ***",
            ),
            (
                "Authorization: opaque_tok|Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***|Cookie: ***",
            ),
            (
                "Authorization: opaque_tok=Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***=Cookie: ***",
            ),
            (
                "Authorization: opaque_tok\u{00a0}Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***\u{00a0}Cookie: ***",
            ),
            (
                "Authorization=opaque_tok;Set-Cookie: session=secret123",
                "Authorization=***",
                "Authorization=***;Set-Cookie: ***",
            ),
            (
                r#"{"msg":"hdr Authorization: opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/"}"#,
                r#"{"msg":"hdr Authorization: ***"}"#,
                r#"{"msg":"hdr Authorization: ***;Set-Cookie: ***"}"#,
            ),
            (
                "Authorization: opaque_tok Cookie: sid=abc123",
                "Authorization: ***",
                "Authorization: *** Cookie: ***",
            ),
            (
                "Authorization: opaque_tok -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: *** -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: *** ***",
            ),
            (
                "Authorization: opaque_tok -----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----",
                "Authorization: *** -----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----",
                "Authorization: *** ***",
            ),
            (
                "Authorization: opaque_tok;-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***;-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***;***",
            ),
            (
                "Authorization: opaque_tok;x-api-key: sk-live-1",
                "Authorization: ***",
                "Authorization: ***;x-api-key: ***",
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
        }
        // Non-anchor comma/semicolon content inside an opaque value still masks whole.
        assert_eq!(
            scrub("authorization=a,b;c", RuleSet::AUTH_HEADERS_STRICT),
            "authorization=***"
        );
        assert_eq!(
            scrub(
                "Authorization: opaque_tok;v=2",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: ***"
        );
    }

    #[test]
    fn oauth_tokens_recognize_escaped_line_breaks_and_tabs_as_left_boundaries() {
        for (text, want_default, want_all) in [
            (
                r"Request(headers='Cookie: sid=1\naccess_token: SECRETMARK42')",
                r"Request(headers='Cookie: ***')",
                r"Request(headers='Cookie: ***')",
            ),
            (
                r"Request(headers='Cookie: sid=1\raccess_token: SECRETMARK42')",
                r"Request(headers='Cookie: ***')",
                r"Request(headers='Cookie: ***')",
            ),
            (
                r"Request(headers='ok\taccess_token: SECRETMARK42')",
                r"Request(headers='ok\taccess_token: ***')",
                r"Request(headers='ok\taccess_token: ***')",
            ),
            (
                r"Authorization: opaque_tok\taccess_token: SECRETMARK42",
                r"Authorization: opaque_tok\taccess_token: ***",
                r"Authorization: ***\taccess_token: ***",
            ),
            (
                "Bearer prod-client_secret= SECRETMARK42",
                "Bearer prod-client_secret= ***",
                "Bearer prod-client_secret= ***",
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
        }
        for negative in [
            "my_access_token: ok",
            r"Request(headers='ok\\naccess_token: ok')",
            r"Request(headers='ok\\raccess_token: ok')",
            r"Request(headers='ok\\taccess_token: ok')",
        ] {
            assert_eq!(
                scrub(negative, RuleSet::OAUTH_TOKENS),
                negative,
                "{negative:?}"
            );
            assert_eq!(scrub(negative, RuleSet::DEFAULT), negative, "{negative:?}");
            assert_eq!(scrub(negative, RuleSet::ALL), negative, "{negative:?}");
        }
    }

    #[test]
    fn the_new_optin_lanes_are_value_fixed_points() {
        for rules in [
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::BARE_BEARER_STRICT,
            RuleSet::API_KEY_HEADERS,
            RuleSet::ALL,
        ] {
            for text in [
                "Authorization: opaque_tok",
                "Authorization: my_secret_token ***",
                "Authorization: Bearer abcdef123456",
                "Bearer Bearer 1234567890",
                "Bearer SECRETTOKENVALUE",
                "x-api-key: sk-live-123456",
                r#"{"x-goog-api-key": "example-token-value"}"#,
                "Cookie: sid=1; x-api-key=secret",
            ] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "{rules:?} {text:?}"
                );
            }
        }
    }

    #[test]
    fn strict_lanes_preserve_anchors_at_value_start() {
        assert!(classify_anchor_at("abc", 3).is_none());
        assert!(classify_anchor_at("abc", 10).is_none());

        let pem = "-----BEGIN RSA PRIVATE KEY-----\n\
                   MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n\
                   -----END RSA PRIVATE KEY-----";
        let auth_pem = format!("Authorization: {pem}");
        let auth_bearer_pem = format!("Authorization: Bearer {pem}");
        let bare_bearer_pem = format!("Bearer {pem}");
        let api_key_pem = format!("x-api-key: {pem}");
        let quoted_auth_pem = format!("Authorization: \"{pem}\"");
        let quoted_api_key_pem = format!("x-api-key: \"{pem}\"");

        let cases: &[(&str, RuleSet, &str, &str, &str)] = &[
            (
                "Authorization: Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: Cookie: ***",
                "Authorization: Cookie: ***",
            ),
            (
                "x-api-key: Cookie: sid=secret123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
                "x-api-key: Cookie: ***",
                "x-api-key: Cookie: ***",
            ),
            (
                "Authorization: Cookie : sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: Cookie : ***",
                "Authorization: Cookie : ***",
            ),
            (
                "Authorization: x-api-key : secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: x-api-key : ***",
                "Authorization: x-api-key : secret123",
            ),
            (
                "Authorization: access_token = secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: access_token = ***",
                "Authorization: access_token = ***",
            ),
            (
                "Authorization: access_token=\"secret123\"",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: access_token=\"***\"",
                "Authorization: access_token=\"***\"",
            ),
            (
                r#"Authorization: access_token=\"secret123\""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                r#"Authorization: access_token=\"***\""#,
                r#"Authorization: access_token=\"***\""#,
            ),
            (
                "Authorization: Authorization : Bearer secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Authorization : Bearer ***",
                "Authorization: Authorization : Bearer ***",
                "Authorization: Authorization : Bearer ***",
            ),
            (
                auth_pem.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_pem.as_str(),
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                auth_bearer_pem.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_bearer_pem.as_str(),
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
            (
                bare_bearer_pem.as_str(),
                RuleSet::BARE_BEARER_STRICT,
                bare_bearer_pem.as_str(),
                "Bearer ***",
                "Bearer ***",
            ),
            (
                api_key_pem.as_str(),
                RuleSet::API_KEY_HEADERS,
                api_key_pem.as_str(),
                "x-api-key: ***",
                "x-api-key: ***",
            ),
            (
                quoted_auth_pem.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                quoted_auth_pem.as_str(),
                "Authorization: \"***\"",
                "Authorization: \"***\"",
            ),
            (
                quoted_api_key_pem.as_str(),
                RuleSet::API_KEY_HEADERS,
                quoted_api_key_pem.as_str(),
                "x-api-key: \"***\"",
                "x-api-key: \"***\"",
            ),
            (
                "Authorization: Bearer tok\"Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***\"Cookie: ***",
                "Authorization: Bearer ***\"Cookie: ***",
            ),
            (
                "Authorization: CustomScheme \"a\"Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***Cookie: ***",
                "Authorization: CustomScheme ***Cookie: ***",
            ),
            (
                "Authorization: CustomScheme tok\"Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***\"Cookie: ***",
                "Authorization: CustomScheme tok\"Cookie: ***",
            ),
        ];

        for &(text, lane, want_lane, want_all, want_default) in cases {
            assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default text={text:?}"
            );
            for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "1-round fixed point failed for {rules:?} on {text:?}"
                );
                let out = scrub(text, rules);
                assert_eq!(scrub(&out, rules), out, "fixed point failed for {rules:?}");
            }
        }
        assert_eq!(
            scrub(auth_bearer_pem.as_str(), RuleSet::BARE_BEARER_STRICT),
            auth_bearer_pem
        );
        let pkcs8_pem = "-----BEGIN PRIVATE KEY-----\n\
                         MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n\
                         -----END PRIVATE KEY-----";
        let pgp_pem = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\
                       lQOYBF6xK7sBCADZ2r4\n\
                       -----END PGP PRIVATE KEY BLOCK-----";
        let auth_pkcs8 = format!("Authorization: {pkcs8_pem}");
        let auth_pgp = format!("Authorization: {pgp_pem}");

        let extra_valid_cases: &[(&str, RuleSet, &str, &str, &str)] = &[
            (
                "Authorization: Cookie: \"sid=secret123\"",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: Cookie: \"***\"",
                "Authorization: Cookie: \"***\"",
            ),
            (
                r#"Authorization: Cookie: \"sid=secret123\""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                r#"Authorization: Cookie: \"***\""#,
                r#"Authorization: Cookie: \"***\""#,
            ),
            (
                r#"{"msg": "req Authorization: Cookie: sid=secret123"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "req Authorization: ***"}"#,
                r#"{"msg": "req Authorization: Cookie: ***"}"#,
                r#"{"msg": "req Authorization: Cookie: ***"}"#,
            ),
            (
                "Authorization: Bearer tok'Cookie: sid=secret123'",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***'",
                "Authorization: Bearer ***'Cookie: ***'",
                "Authorization: Bearer ***'Cookie: ***'",
            ),
            (
                "Error('Authorization: Cookie: sid=secret123')",
                RuleSet::AUTH_HEADERS_STRICT,
                "Error('Authorization: ***')",
                "Error('Authorization: Cookie: ***')",
                "Error('Authorization: Cookie: ***')",
            ),
            (
                auth_pkcs8.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_pkcs8.as_str(),
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                auth_pgp.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_pgp.as_str(),
                "Authorization: ***",
                "Authorization: ***",
            ),
        ];

        for &(text, lane, want_lane, want_all, want_default) in extra_valid_cases {
            assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default text={text:?}"
            );
            for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "1-round fixed point failed for {rules:?} on {text:?}"
                );
            }
        }
    }

    #[test]
    fn strict_lanes_fail_closed_on_owner_declined_anchors() {
        let cases: &[(&str, RuleSet, &str, &str, &str)] = &[
            (
                "Authorization: Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: plainsecretvalue",
            ),
            (
                "Authorization: Set-Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Set-Cookie: plainsecretvalue",
            ),
            (
                "Authorization: Cookie: \"plainsecretvalue\"",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: \"plainsecretvalue\"",
            ),
            (
                "Authorization: Cookie: =secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: =secret123",
            ),
            (
                "Authorization: Cookie: *** secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: *** secret123",
            ),
            (
                "x-api-key: Cookie: plainsecretvalue",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
                "x-api-key: ***",
                "x-api-key: Cookie: plainsecretvalue",
            ),
            (
                "Authorization: tok Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: tok Cookie: plainsecretvalue",
            ),
            (
                "Authorization: -----BEGIN secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: -----BEGIN secret123",
            ),
            (
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***\nsecret",
                "Authorization: ***\nsecret",
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
            ),
            (
                "x-api-key: \"-----BEGIN secret123\"",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: \"***\"",
                "x-api-key: \"***\"",
                "x-api-key: \"-----BEGIN secret123\"",
            ),
            (
                "x-api-key: \"-----BEGIN secret123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: \"***",
                "x-api-key: \"***",
                "x-api-key: \"-----BEGIN secret123",
            ),
            (
                "Authorization: Bearer -----BEGIN secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** secret123",
                "Authorization: Bearer *** secret123",
                "Authorization: Bearer *** secret123",
            ),
            (
                "Bearer -----BEGIN secret123",
                RuleSet::BARE_BEARER_STRICT,
                "Bearer *** secret123",
                "Bearer *** secret123",
                "Bearer -----BEGIN secret123",
            ),
            (
                "Authorization: access_token=, secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: access_token=, secret123",
            ),
            (
                "Authorization: access_token=\"\" secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: access_token=\"\" secret123",
            ),
            (
                r#"Authorization: access_token=\"\" secret123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                r#"Authorization: access_token=\"\" secret123"#,
            ),
            (
                "Authorization: opaque_tok access_token=",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: opaque_tok ***",
            ),
            (
                "x-api-key: opaque_tok access_token=",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
                "x-api-key: ***",
                "x-api-key: opaque_tok access_token=",
            ),
            (
                "Authorization: Bearer tok\"Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
        ];

        for &(text, lane, want_lane, want_all, want_default) in cases {
            assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default text={text:?}"
            );
            for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "1-round fixed point failed for {rules:?} on {text:?}"
                );
            }
        }
    }

    #[test]
    fn strict_auth_subsumption_preserves_active_owner_anchors() {
        let owners = RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS | RuleSet::OAUTH_TOKENS;
        let combos = [
            RuleSet::ALL,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT | owners,
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::AUTH_HEADERS_STRICT | owners,
        ];
        for rules in combos {
            for scheme in ["Bearer", "Token", "Basic", "DPoP"] {
                for (anchor, secret, want_tail) in [
                    ("x-api-key: ", "secret123", "x-api-key: ***"),
                    ("Cookie: ", "sid=secret123", "Cookie: ***"),
                ] {
                    let text = format!("Authorization: {scheme} {anchor}{secret}");
                    let want = format!("Authorization: {scheme} {want_tail}");
                    let out = scrub(&text, rules);
                    assert_fixed_point(&text, rules, &want);
                    assert!(
                        !out.contains(secret),
                        "{rules:?} leaked {secret} in {text:?}"
                    );
                }
            }
            for scheme in AUTH_HEADER_SCHEMES {
                for (anchor, secret, want_tail) in [
                    ("x-api-key: ", "secret123", "x-api-key: ***"),
                    ("Cookie: ", "sid=secret123", "Cookie: ***"),
                ] {
                    let text = format!("Authorization: {scheme} {anchor}{secret}");
                    let want = format!("Authorization: {scheme} {want_tail}");
                    assert_fixed_point(&text, rules, &want);
                }
            }
            for name in AUTH_HEADER_NAMES {
                assert_fixed_point(
                    &format!("{name}: Bearer x-api-key: secret123"),
                    rules,
                    &format!("{name}: Bearer x-api-key: ***"),
                );
                assert_fixed_point(
                    &format!("{name}=Bearer x-api-key: secret123&next=1"),
                    rules,
                    &format!("{name}=Bearer x-api-key: ***&next=1"),
                );
            }
            for (text, want) in [
                (
                    "Authorization: x-api-key : secret123",
                    "Authorization: x-api-key : ***",
                ),
                (
                    "Authorization: access_token = secret123",
                    "Authorization: access_token = ***",
                ),
                (
                    "Authorization: proxy_authorization : secret123",
                    "Authorization: proxy_authorization : ***",
                ),
                (
                    "Authorization: Authorization: opaque_tok",
                    "Authorization: Authorization: ***",
                ),
                (
                    "Authorization: Bearer Authorization: opaque_tok",
                    "Authorization: Bearer Authorization: ***",
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
            for name in API_KEY_HEADER_NAMES {
                assert_fixed_point(
                    &format!("Authorization: {name}: secret123"),
                    rules,
                    &format!("Authorization: {name}: ***"),
                );
                assert_fixed_point(
                    &format!("Authorization: {name}=secret123"),
                    rules,
                    &format!("Authorization: {name}=***"),
                );
                assert_fixed_point(
                    &format!("Authorization: Bearer {name}: secret123"),
                    rules,
                    &format!("Authorization: Bearer {name}: ***"),
                );
            }
            for name in OAUTH_KEY_NAMES {
                assert_fixed_point(
                    &format!("Authorization: {name}: secret123"),
                    rules,
                    &format!("Authorization: {name}: ***"),
                );
                assert_fixed_point(
                    &format!("Authorization: {name}=secret123"),
                    rules,
                    &format!("Authorization: {name}=***"),
                );
                assert_fixed_point(
                    &format!("Authorization: Bearer {name}: secret123"),
                    rules,
                    &format!("Authorization: Bearer {name}: ***"),
                );
            }
        }
        for (text, want) in [
            ("Authorization: Cookie: sid=secret123", "Authorization: ***"),
            (
                "Authorization: Bearer x-api-key: secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: access_token = secret123",
                "Authorization: ***",
            ),
        ] {
            let strict_alone = scrub(text, RuleSet::AUTH_HEADERS_STRICT);
            assert_eq!(strict_alone, want, "strict alone fails closed");
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT),
                strict_alone
            );
        }
    }

    #[test]
    fn standalone_auth_lanes_keep_masking_anchor_shaped_values() {
        for text in [
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer access_token:secret123",
            "Authorization: Bearer access_token=secret123",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer Authorization=opaque_tok",
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS, "Authorization: Bearer ***");
            assert_fixed_point(
                text,
                RuleSet::AUTH_HEADERS_EXTENDED,
                "Authorization: Bearer ***",
            );
        }
        for text in [
            "Authorization: DPoP Cookie:sid=secret123",
            "Authorization: DPoP access_token:secret123",
            "Authorization: DPoP x-api-key:secret123",
        ] {
            assert_fixed_point(
                text,
                RuleSet::AUTH_HEADERS_EXTENDED,
                "Authorization: DPoP ***",
            );
        }
        for text in [
            "Bearer Cookie:sid=secret123",
            "Bearer access_token:secret123",
            "Bearer access_token=secret123",
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS, "Bearer ***");
        }
        for (rules, text, want) in [
            (
                RuleSet::AUTH_HEADERS | RuleSet::COOKIE_HEADERS,
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Authorization: Bearer access_token:secret123",
                "Authorization: Bearer access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Authorization: Bearer access_token=secret123",
                "Authorization: Bearer access_token=***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer x-api-key:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer x-api-key=***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::COOKIE_HEADERS,
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
                "Authorization: Bearer access_token:secret123",
                "Authorization: Bearer access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::API_KEY_HEADERS,
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer x-api-key:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::COOKIE_HEADERS,
                "Authorization: DPoP Cookie:sid=secret123",
                "Authorization: DPoP Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
                "Authorization: DPoP access_token:secret123",
                "Authorization: DPoP access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::API_KEY_HEADERS,
                "Authorization: DPoP x-api-key:secret123",
                "Authorization: DPoP x-api-key:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::COOKIE_HEADERS,
                "Bearer Cookie:sid=secret123",
                "Bearer Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Bearer access_token:secret123",
                "Bearer access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Bearer access_token=secret123",
                "Bearer access_token=***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn default_chain_preserves_cookie_oauth_and_mid_value_pem_anchors() {
        for (text, want) in [
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                "Authorization: Bearer Set-Cookie: sid=secret123",
                "Authorization: Bearer Set-Cookie: ***",
            ),
            (
                "Authorization: Bearer access_token : secret123",
                "Authorization: Bearer access_token : ***",
            ),
            (
                "Authorization: Bearer access_token = secret123",
                "Authorization: Bearer access_token = ***",
            ),
            (
                "Authorization: \"Bearer Cookie: sid=secret123\"",
                "Authorization: \"Bearer Cookie: ***\"",
            ),
            (
                "Authorization: Bearer tok|Cookie: sid=secret123",
                "Authorization: Bearer ***|Cookie: ***",
            ),
            (
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Authorization=opaque_tok",
                "Authorization: Bearer ***",
            ),
        ] {
            let out = scrub(text, RuleSet::DEFAULT);
            assert_eq!(out, want, "{text:?}");
            assert_eq!(scrub(&out, RuleSet::DEFAULT), want, "2-call fixed point");
            assert_eq!(
                scrub_log_text_once(&out, RuleSet::DEFAULT).as_ref(),
                want,
                "1-round fixed point"
            );
        }
        let pem = "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
        let once = scrub_log_text_once(pem, RuleSet::DEFAULT).into_owned();
        assert_eq!(once, "Authorization: Bearer ***/***");
        let out = scrub(pem, RuleSet::DEFAULT);
        assert!(!out.contains("BODY"));
        assert_eq!(scrub(&out, RuleSet::DEFAULT), out);
        assert_eq!(scrub_log_text_once(&out, RuleSet::DEFAULT).as_ref(), out);
    }

    #[test]
    fn mid_value_anchor_and_star_run_semantics_stay_fixed_points() {
        for (text, rules, want) in [
            (
                "Authorization: Bearer tok1234567890|x-api-key: secret123",
                RuleSet::ALL,
                "Authorization: Bearer ***|x-api-key: ***",
            ),
            (
                "Authorization: Bearer Token tok1234567890|x-api-key: secret123",
                RuleSet::ALL,
                "Authorization: Bearer ***|x-api-key: ***",
            ),
            (
                "Authorization: Bearer x-api-key=secret123, secret456",
                RuleSet::ALL,
                "Authorization: Bearer x-api-key=***",
            ),
            (
                "Authorization: CustomScheme Bearer x-api-key=secret123, secret456",
                RuleSet::ALL,
                "Authorization: *** x-api-key=***",
            ),
            (
                "Authorization: client_assertion = secret123",
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
                "Authorization: client_assertion = ***",
            ),
            (
                "Authorization: proxy_authorization : secret123",
                RuleSet::ALL,
                "Authorization: proxy_authorization : ***",
            ),
            (
                "Authorization: Bearer ***Cookie: sid=secret123",
                RuleSet::ALL,
                "Authorization: Bearer ***Cookie: ***",
            ),
            (
                "Authorization: Bearer ***Cookie: sid=secret123",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***Cookie: ***",
            ),
            ("**Cookie: sid=secret123", RuleSet::ALL, "**Cookie: ***"),
            ("****Cookie: sid=secret123", RuleSet::ALL, "****Cookie: ***"),
            ("***x-api-key: secret123", RuleSet::ALL, "***x-api-key: ***"),
        ] {
            assert_fixed_point(text, rules, want);
            assert!(!want.contains("secret123") && !want.contains("secret456"));
            assert!(!want.contains("*****"), "star run grew in {want:?}");
        }
        for rules in [
            RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
            RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
            RuleSet::ALL,
        ] {
            assert_fixed_point(
                "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
                rules,
                "Bearer ***/***",
            );
        }
        assert_fixed_point(
            "Bearer abc/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
            RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
            "Bearer abc/***",
        );
    }

    #[test]
    fn legacy_complement_covers_hyphen_unicode_and_outer_closers() {
        for (text, want) in [
            ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
            (
                "X-Authorization: Bearer x-api-key: secret123",
                "X-Authorization: Bearer x-api-key: ***",
            ),
            ("Authorİzation: Bearer abc", "Authorİzation: Bearer ***"),
            ("Authorızation: Bearer abc", "Authorızation: Bearer ***"),
            (
                "proxy_authorızation: Bearer abc",
                "proxy_authorızation: Bearer ***",
            ),
            (
                "Proxy-Authorization: Bearer x-api-key: secret123",
                "Proxy-Authorization: Bearer x-api-key: ***",
            ),
            (
                "X-Authorization: Bearer abc|Authorization: Bearer opaque_tok",
                "X-Authorization: Bearer ***|Authorization: Bearer ***",
            ),
            (
                "Bearer abcdefghijklmnop1|Authorization: Bearer opaque_tok",
                "Bearer ***|Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer ***",
            ),
            (
                "Authorization: Bearer *** Token a123456789012345",
                "Authorization: Bearer *** Token ***",
            ),
            ("bearer foo-bearer ab1234", "bearer *** ***"),
            (
                "(Authorization: Bearer abcdef123456)",
                "(Authorization: Bearer ***)",
            ),
            (
                "(Authorization: Bearer abcdef1234567890)",
                "(Authorization: Bearer ***)",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
        }
    }

    #[test]
    fn legacy_auth_prefilter_admits_unicode_folded_scheme_starts() {
        for (text, want) in [
            (
                "Authorization: Ba\u{17f}ic dXNlcjpwYXNz",
                "Authorization: Ba\u{17f}ic ***",
            ),
            (
                "Authorization: To\u{212a}en dXNlcjpwYXNz",
                "Authorization: To\u{212a}en ***",
            ),
            ("Ba\u{17f}ic abcdef1234567890", "Ba\u{17f}ic ***"),
            ("To\u{212a}en abcdef1234567890", "To\u{212a}en ***"),
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS, want);
        }
    }

    #[test]
    fn mid_value_pem_headers_are_preserved_across_auth_and_bare_bearer_lanes() {
        let pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
        let header = format!("Authorization: Bearer tok1234567890/{pem}");
        for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
            let out = scrub(&header, rules);
            assert_eq!(out, format!("Authorization: Bearer ***/{pem}"));
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
        for rules in [
            RuleSet::AUTH_HEADERS | RuleSet::SECRET_TOKENS,
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::SECRET_TOKENS,
        ] {
            let out = scrub(&header, rules);
            assert!(
                !out.contains("BODY"),
                "{rules:?} leaked PEM body in {out:?}"
            );
            assert!(
                !out.contains("tok1234567890"),
                "{rules:?} leaked the prefix token in {out:?}"
            );
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
        for prefix in ["abcdef123456", "abcdef123456=="] {
            let bare = format!("Bearer {prefix}/{pem}");
            for rules in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                let out = scrub(&bare, rules);
                assert_eq!(out, format!("Bearer ***/{pem}"));
                assert_eq!(scrub(&out, rules), out);
                assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
            }
            for rules in [
                RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
                RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
            ] {
                let out = scrub(&bare, rules);
                assert!(
                    !out.contains("BODY"),
                    "{rules:?} leaked PEM body in {out:?}"
                );
                assert!(
                    !out.contains(prefix),
                    "{rules:?} leaked the prefix token in {out:?}"
                );
                assert_eq!(scrub(&out, rules), out);
                assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
            }
        }
        let no_owner = format!("Authorization: Bearer tok/{pem}");
        assert_eq!(
            scrub(&no_owner, RuleSet::AUTH_HEADERS_EXTENDED),
            format!("Authorization: Bearer ***/{pem}")
        );
    }

    #[test]
    fn legacy_complement_preserves_strict_frame_after_unicode_boundary() {
        for (text, want) in [
            (
                "Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
                "Bearer ***éAuthorization: Bearer ***",
            ),
            (
                "X-Authorization: Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
                "X-Authorization: Bearer ***éAuthorization: Bearer ***",
            ),
            (
                "Bearer abc1éAuthorization: Bearer opaque_tok",
                "Bearer ***éAuthorization: Bearer ***",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
        }
    }

    #[test]
    fn strict_scheme_less_value_preserves_owner_anchor_after_unicode_boundary() {
        assert_fixed_point(
            "Authorization: opaqueéCookie: sid=secret123",
            RuleSet::ALL,
            "Authorization: ***éCookie: ***",
        );
    }

    #[test]
    fn active_legacy_auth_headers_preserve_owner_valid_nested_legacy_anchors() {
        for (text, legacy_want) in [
            (
                "Authorization: Bearer X-Authorization: Basic secret123",
                "Authorization: Bearer X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer Author\u{0130}zation: Basic secret123",
                "Authorization: Bearer Author\u{0130}zation: Basic ***",
            ),
            (
                "Authorization: Bearer Author\u{0131}zation: Basic secret123",
                "Authorization: Bearer Author\u{0131}zation: Basic ***",
            ),
            (
                "Authorization: Bearer X-Custom-Authorization: Basic secret123",
                "Authorization: Bearer X-Custom-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic secret123",
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer tok|X-Authorization: Basic secret123",
                "Authorization: Bearer ***|X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer tok|Author\u{0130}zation: Basic secret123",
                "Authorization: Bearer ***|Author\u{0130}zation: Basic ***",
            ),
        ] {
            for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS] {
                assert_fixed_point(text, rules, legacy_want);
                assert!(!scrub(text, rules).contains("secret123"));
            }
            // Strict and API-key lanes never delegate to the legacy lane;
            // they fail closed across legacy anchor shapes.
            assert_fixed_point(text, RuleSet::ALL, "Authorization: Bearer ***");
            assert_fixed_point(
                text,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            );
        }
        // Canonical nested Authorization is owned by strict itself and keeps
        // its scheme frame.
        for rules in [RuleSet::DEFAULT, RuleSet::ALL, RuleSet::AUTH_HEADERS] {
            assert_fixed_point(
                "Authorization: Bearer Authorization: Basic secret123",
                rules,
                "Authorization: Bearer Authorization: Basic ***",
            );
        }

        // API-key headers never delegate to legacy auth anchors.
        for rules in [RuleSet::ALL, RuleSet::API_KEY_HEADERS] {
            assert_fixed_point(
                "x-api-key: X-Authorization: Basic secret123",
                rules,
                "x-api-key: ***",
            );
            assert_fixed_point(
                "x-api-key: X-Authorization: opaque_tok",
                rules,
                "x-api-key: ***",
            );
        }

        // Fail-closed negative pins: without a legacy scheme, nested legacy
        // headers must not be treated as anchors and leak an opaque token.
        for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS] {
            assert_fixed_point(
                "Authorization: Bearer Authorization=opaque_tok",
                rules,
                "Authorization: Bearer ***",
            );
            assert_fixed_point(
                "Authorization: Bearer X-Authorization:opaque_tok",
                rules,
                "Authorization: Bearer ***",
            );
        }
        assert_fixed_point(
            "Authorization: Bearer Authorization=opaque_tok",
            RuleSet::ALL,
            "Authorization: Bearer Authorization=***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization:opaque_tok",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "Authorization: X-Authorization: opaque_tok",
            RuleSet::ALL,
            "Authorization: ***",
        );

        // Without `auth_headers` active, strict fails closed across a legacy
        // anchor shape instead of leaving its trailing scheme visible.
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: Basic secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        );

        // Word-glued legacy frames fail their left-boundary check and must not
        // act as anchors that truncate a preceding strict or API-key walk.
        assert_fixed_point(
            "Authorization: Bearer \\cAuthor\u{0131}zation=Basic Basic secret123",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "x-api-key: x\\cauthorization\": Token Bearer secret123",
            RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        );
        assert_fixed_point(
            "x-api-key: x\\cauthorization\": Token Bearer secret123",
            RuleSet::ALL,
            "x-api-key: ***",
        );
    }

    #[test]
    fn empty_wrapper_quoted_auth_header_does_not_suppress_legacy_complement() {
        for (text, want) in [
            (
                "\"Authorization: \"Basic secret123",
                "\"Authorization: \"Basic ***",
            ),
            (
                "\"Proxy-Authorization: \"Basic secret123",
                "\"Proxy-Authorization: \"Basic ***",
            ),
            (
                "\"proxy_authorization: \"Basic secret123",
                "\"proxy_authorization: \"Basic ***",
            ),
            (
                "\"Authorization= \"Basic secret123",
                "\"Authorization= \"Basic ***",
            ),
            (
                "\\\"Authorization: \\\"Basic secret123",
                "\\\"Authorization: \\\"Basic ***",
            ),
            (
                "'Authorization: 'Basic secret123",
                "'Authorization: 'Basic ***",
            ),
        ] {
            for rules in [
                RuleSet::ALL,
                RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            ] {
                let out = scrub(text, rules);
                assert!(!out.contains("secret123"), "{rules:?} on {text:?}: {out:?}");
                assert_fixed_point(text, rules, want);
            }
        }

        // Under `RuleSet::ALL`, the non-empty quoted API-key value with a
        // glued suffix fails closed whole.
        let nested_api_key = "x-api-key: \"Authorization: \"Basic secret123";
        assert_fixed_point(nested_api_key, RuleSet::ALL, "x-api-key: ***");
        assert_fixed_point(
            nested_api_key,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            "x-api-key: \"Authorization: \"Basic ***",
        );

        // Empty wrapper-quoted header strings with no credential after the
        // closing quote remain unchanged.
        for unchanged in [
            r#"{"msg": "Authorization: "}"#,
            r#"{"msg": "Authorization: "} Basic secret123"#,
        ] {
            for rules in [
                RuleSet::ALL,
                RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            ] {
                assert_fixed_point(unchanged, rules, unchanged);
            }
        }
    }

    #[test]
    fn nested_embedded_oauth_quoted_values_preserve_subframe_and_sibling() {
        for (text, want) in [
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\\\\\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\\\\\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\\\\\"b\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\\\\\\\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"failed access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"failed access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\", \\\"sibling\\\": \\\"safe\\\", \\\"c\\\": \\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\"b\\\" top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"top-secret\\\" status=200\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\" status=200\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\"&secret2=\\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\", status=200, c=\\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\" status=200 top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
        ] {
            for rules in [RuleSet::OAUTH_TOKENS, RuleSet::ALL] {
                assert_fixed_point(text, rules, want);
            }
        }
    }

    #[test]
    fn repr_escaped_containers_and_nested_escape_depths_mask_across_all_lanes() {
        for (text, rules, want) in [
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\""}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme \\"\\\\", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"a\\"b\\" secret2", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme (token=\\"a\\") secret2", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme {token=\\"a\\"} secret2", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"a\\"&secret2=\\"val\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"a\\\\\\"b\\", c=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"[{"hdr": "Authorization: foo\\"}, {"next": "safe"}]"#,
                RuleSet::ALL,
                r#"[{"hdr": "Authorization: ***"}, {"next": "safe"}]"#,
            ),
            (
                r#"{"hdr": "Authorization: foo\\", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"hdr": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"hdr": "access_token=raw-secret\\", "next": "safe"}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{"hdr": "access_token=***", "next": "safe"}"#,
            ),
            (
                r#"{'payload': '{"hdr": "access_token=raw-secret\\\\", "next": "safe"}'}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            ),
            (
                r#"{"hdr":"Authorization: foo\\","next":"safe"}"#,
                RuleSet::ALL,
                r#"{"hdr":"Authorization: ***","next":"safe"}"#,
            ),
            (
                r#"{"Authorization": "foo\\", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"Authorization": "***", "next": "safe"}"#,
            ),
            (
                r#"{"Authorization": "foo\\"}"#,
                RuleSet::ALL,
                r#"{"Authorization": "***"}"#,
            ),
            (
                r#"{"p": "{\"hdr\": \"Authorization: foo\\\\\", \"next\": \"safe\"}"}"#,
                RuleSet::ALL,
                r#"{"p": "{\"hdr\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#""Authorization: foo\\" status=200"#,
                RuleSet::ALL,
                r#""Authorization: ***" status=200"#,
            ),
            (
                r#"{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}"#,
                RuleSet::ALL,
                r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            ),
            (
                r#""access_token": "secret\\"""#,
                RuleSet::ALL,
                r#""access_token": "***"""#,
            ),
            (
                r#""client_assertion": "\u005aabc\\\\"""#,
                RuleSet::ALL,
                r#""client_assertion": "***"""#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"a\\\\", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: Bearer \\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: Bearer ***", "next": "safe"}'}"#,
            ),
            (
                r#"Authorization=CustomScheme token=\\"a&b\\"&next=1"#,
                RuleSet::ALL,
                r#"Authorization=***&next=1"#,
            ),
            (
                r#"Authorization: Digest username=\\"abcdef", realm=\\"x\\""#,
                RuleSet::ALL,
                r#"Authorization: Digest ***"#,
            ),
            (
                r#"{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"x-api-key": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"x-api-key": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"; HttpOnly; auth=\\"secret2\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "hdr Cookie: sid=\\"a\\", b=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "hdr Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}"#,
                RuleSet::ALL,
                r#"{\"Cookie\": \"***\"}"#,
            ),
            (
                r#"{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"access_token": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"access_token": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\""}'}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{'payload': '{"hdr": "Authorization: ***"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::AUTH_HEADERS_EXTENDED,
                r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"x-api-key": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"x-api-key": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"; HttpOnly; auth=\\"secret2\\"", "next": "safe"}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "hdr Cookie: sid=\\"a\\", b=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"msg": "hdr Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"access_token": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"access_token": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{\"Cookie\": \"***\"}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key: client_assertion:\\"SECRETMARK42\\" status=200", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"msg": "x-api-key: client_assertion:*** status=200", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key: client_assertion:\\\\\\"SECRETMARK42\\\\\\" status=200", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"msg": "x-api-key: client_assertion:*** status=200", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key=client_assertion:\\"SECRETMARK42\\"&next=1", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"msg": "x-api-key=***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key=client_assertion:\\\\\\"SECRETMARK42\\\\\\"&next=1", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"msg": "x-api-key=***", "next": "safe"}'}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn quote_closer_memo_does_not_reuse_later_scan_for_earlier_start() {
        let sample = r#"xxabc"zzzzzzzzzzzzzzzz"yy"#;
        let frame = AuthValueFrame::Quoted(b'"');
        let mut memo = QuoteCloserMemo::default();
        assert_eq!(memo.find(sample, 10, frame, false), Some(22));
        let fresh = QuoteCloserMemo::default().find(sample, 2, frame, false);
        assert_eq!(fresh, Some(5));
        assert_eq!(memo.find(sample, 2, frame, false), fresh);
    }

    #[test]
    fn following_quoted_key_tail_chains_do_not_overflow_small_stack() {
        let cases = [
            (
                "default_semicolon_quoted_key",
                format!(
                    "Authorization: Bearer tok; {}",
                    ";\"k\":\"v\", ".repeat(600)
                ),
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "strict_semicolon_quoted_key",
                format!("Authorization: tok; {}", ";\"k\":\"v\", ".repeat(600)),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "api_key_semicolon_quoted_key",
                format!("x-api-key: tok; {}", ";\"k\":\"v\", ".repeat(600)),
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "escaped_after_comma_quoted_key",
                format!(
                    "Authorization: Bearer tok; {}",
                    ", ;, \\\"k\\\":\\\"v\\\"".repeat(600)
                ),
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "whitespace_tail_quoted_key",
                format!(
                    "Authorization: Bearer tok; {}",
                    " ;\";\"k\":\"v\"".repeat(600)
                ),
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "semicolon_tail_quoted_key",
                format!(
                    "Authorization: Bearer tok; {}",
                    ";, \"k\":\"v\"; ".repeat(600)
                ),
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
        ];
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                for (label, text, rules, prefix) in cases {
                    let out = scrub(&text, rules);
                    assert!(out.starts_with(prefix), "{label}: {text:?} -> {out:?}");
                    assert!(!out.contains("tok"), "{label}: {out:?}");
                    assert_eq!(scrub(&out, rules), out, "{label}: not a fixed point");
                }
            })
            .expect("small-stack worker thread");
        handle
            .join()
            .expect("following-key tail chains overflowed the stack");
    }

    #[test]
    fn glued_quoted_auth_headers_do_not_overflow_small_stack() {
        let cases = [
            (
                "strict_empty_quotes",
                "Authorization: \"\"".repeat(1_200),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "all_empty_quotes",
                "Authorization: \"\"".repeat(1_200),
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "strict_escaped_empty_quotes",
                "Authorization: \\\"\\\"".repeat(1_200),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "api_key_empty_quotes",
                "x-api-key: \"\"".repeat(1_200),
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "strict_nonempty_quotes",
                "Authorization: \"x\"".repeat(1_200),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: \"***\"Authorization: ***\"",
            ),
        ];
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                for (label, text, rules, expected) in cases {
                    let out = scrub(&text, rules);
                    assert_eq!(out, expected, "{label}");
                    assert_eq!(scrub(&out, rules), out, "{label}: not a fixed point");
                }
            })
            .expect("small-stack worker thread");
        handle
            .join()
            .expect("glued quoted auth headers overflowed the stack");
    }

    #[test]
    fn redacted_strict_header_chains_do_not_overflow_small_stack() {
        let raw = "Authorization: Bearer abc,".repeat(600) + "Authorization: Bearer \"abc\" tail";
        let expected = "Authorization: Bearer ***,".repeat(600) + "Authorization: Bearer *** tail";
        let cases = [
            ("raw_strict_header_chain", raw, RuleSet::AUTH_HEADERS_STRICT),
            (
                "redacted_strict_header_chain",
                expected.clone(),
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("redacted_all_header_chain", expected.clone(), RuleSet::ALL),
        ];
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                for (label, text, rules) in cases {
                    let out = scrub(&text, rules);
                    assert_eq!(out, expected, "{label}");
                    assert_eq!(scrub(&out, rules), out, "{label}: not a fixed point");
                }
            })
            .expect("small-stack worker thread");
        handle
            .join()
            .expect("redacted strict header chains overflowed the stack");
    }

    #[test]
    fn unknown_scheme_mid_element_and_trailing_comma_quoted_lists_fail_closed() {
        let cases = [
            (
                r#"Authorization: CustomScheme k1, x "k2" TOPSECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, x "k2" y TOPSECRET&status=200"#,
                "Authorization: ***&status=200",
            ),
            (
                r#"Authorization: CustomScheme k1, \\"k2\\" TOPSECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, \\\\"k2\\\\" TOPSECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, "k2", SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1,"k2", SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, \"k2\", SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, \"\" TOPSECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, "k2", token=SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"authorization=CustomScheme k1, "k2", SECRET&status=200"#,
                "authorization=***&status=200",
            ),
            (
                r#"Authorization: CustomScheme k1, x "k2" status=200"#,
                "Authorization: *** status=200",
            ),
            (
                r#"Authorization: CustomScheme k1, "value""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, \"value\""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, "next": "safe"}"#,
                r#"Authorization: ***, "next": "safe"}"#,
            ),
            (
                r#"Authorization: "KEY_ONE", "KEY_TWO""#,
                "Authorization: ***",
            ),
            (r#"Authorization: k1, "k2""#, "Authorization: ***"),
            (
                r#"Authorization: CustomScheme k1, "k2""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme "k1", "k2""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, "a status=SECRET""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, " status=SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"authorization=CustomScheme k1, "&SECRET""#,
                "authorization=***",
            ),
            (r#"authorization="KEY_ONE", "KEY_TWO""#, "authorization=***"),
        ];
        for (text, expected) in cases {
            for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(once.as_ref(), expected, "{text:?} ({rules:?})");
                let out = scrub(text, rules);
                assert_eq!(out, expected, "{text:?} ({rules:?})");
                assert_eq!(scrub(&out, rules), out, "fixed point: {text:?}");
            }
        }
        for name in AUTH_HEADER_NAMES {
            for (delimiter, want) in [(": ", format!("{name}: ***")), ("=", format!("{name}=***"))]
            {
                let text = format!("{name}{delimiter}\"KEY_ONE\", \"KEY_TWO\"");
                let out = scrub(&text, RuleSet::AUTH_HEADERS_STRICT);
                assert_eq!(out, want, "{text:?}");
                assert_eq!(
                    scrub(&out, RuleSet::AUTH_HEADERS_STRICT),
                    out,
                    "fixed point: {text:?}"
                );
            }
        }
    }

    #[test]
    fn line_bracket_tracker_matches_the_direct_scan_for_every_closer() {
        let lines = [
            "(log line [ok] {k: v}) status",
            r#"error="expected [\" Proxy-Authorization: ] mac"#,
            r#"('Authorization: Bearer ) text")"#,
            r#"a\\\"b (x) c"#,
        ];
        for line in lines {
            let mut tracker = LineBracketTracker::default();
            for pos in 0..=line.len() {
                for &closer in b")]}>" {
                    let direct_cursor = tracker.snapshot_at(line, pos);
                    let direct = tracker.direct_match_closer(line, pos, &direct_cursor, closer);
                    let mut persistent_cursor = tracker.snapshot_at(line, pos);
                    let persistent =
                        tracker.match_closer(line, pos, &mut persistent_cursor, closer);
                    assert_eq!(persistent, direct, "closer mismatch at {pos} in {line:?}");
                }
            }
        }
        let at_capacity = "(".repeat(DIRECT_BRACKET_STACK_CAPACITY - 1);
        let mut store = DirectBracketStore::default();
        assert_eq!(
            scan_bracket_line(&mut store, at_capacity.as_bytes(), at_capacity.len()),
            Some(DIRECT_BRACKET_STACK_CAPACITY as u32 - 1)
        );
        let over_capacity = "(".repeat(DIRECT_BRACKET_STACK_CAPACITY);
        let mut store = DirectBracketStore::default();
        assert_eq!(
            scan_bracket_line(&mut store, over_capacity.as_bytes(), over_capacity.len()),
            None
        );
    }

    #[test]
    fn line_bracket_tracker_cursor_revalidation_replays_popped_hops() {
        let line_b = "[other line]]";
        let line_a = "((Authorization: ))) status";
        let text = format!("{line_b}\n{line_a}");
        let line_start = line_b.len() + 1;
        let frame_start = line_start + 2;
        let mut tracker = LineBracketTracker::default();
        let mut cursor = tracker.snapshot_at(&text, frame_start);
        assert!(tracker.match_closer(&text, frame_start, &mut cursor, b')'));
        let _ = tracker.snapshot_at(&text, 0);
        assert!(tracker.match_closer(&text, frame_start, &mut cursor, b')'));
        assert!(!tracker.match_closer(&text, frame_start, &mut cursor, b')'));

        let mut fresh = LineBracketTracker::default();
        let mut fresh_cursor = fresh.snapshot_at(&text, frame_start);
        assert!(fresh.match_closer(&text, frame_start, &mut fresh_cursor, b')'));
        assert!(fresh.match_closer(&text, frame_start, &mut fresh_cursor, b')'));
        assert!(!fresh.match_closer(&text, frame_start, &mut fresh_cursor, b')'));
    }
    #[test]
    fn serialized_header_arrays_mask_rows_and_preserve_controls() {
        let cases: &[(&str, RuleSet, &str)] = &[
            (
                r#"{"x-api-key": ["TOPSECRET1231", "TOPSECRET1232"], "user": "ada"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["***", "***"], "user": "ada"}"#,
            ),
            (
                r#"{"set-cookie": ["session=TOPSECRET123; Path=/"], "user": "ada"}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{"set-cookie": ["***"], "user": "ada"}"#,
            ),
            (
                r#"{'set-cookie': ['session=TOPSECRET123; Path=/'], 'user': 'ada'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'set-cookie': ['***'], 'user': 'ada'}"#,
            ),
            (
                r#"{"cookie": ["a=1", "b=2"], "user": "ada"}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{"cookie": ["***", "***"], "user": "ada"}"#,
            ),
            (
                r#"{"cookie": ["analytics", "session=SECRET"], "user": "ada"}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{"cookie": ["analytics", "***"], "user": "ada"}"#,
            ),
            (
                r#"{"cookie": ["failed to parse Cookie: sid=SECRET", "a=1"]}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{"cookie": ["failed to parse Cookie: ***", "***"]}"#,
            ),
            (
                r#"{"cookie": ["analytics", {"cookie": ["msg: Cookie: sid=SECRET"]}]}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{"cookie": ["analytics", {"cookie": ["msg: Cookie: ***"]}]}"#,
            ),
            (
                r#"{'payload': '{"set-cookie": ["theme=\\"dark\\", \\"other\\""]}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"set-cookie": ["***"]}'}"#,
            ),
            (
                r#"{"authorization": ["Bearer A", "Bearer B"], "user": "ada"}"#,
                RuleSet::AUTH_HEADERS,
                r#"{"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}"#,
            ),
            (
                r#"{"proxy-authorization": ["Bearer A", "Bearer B"], "user": "ada"}"#,
                RuleSet::AUTH_HEADERS_EXTENDED,
                r#"{"proxy-authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}"#,
            ),
            (
                r#"{"proxy_authorization": ["Bearer A", "Bearer B"], "user": "ada"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"proxy_authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}"#,
            ),
            (
                r#"{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"authorization": ["Bearer ***", "***"], "user": "ada"}"#,
            ),
            (
                r#"{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}"#,
                RuleSet::AUTH_HEADERS,
                r#"{"authorization": ["Bearer ***", "Custom ***"], "user": "ada"}"#,
            ),
            (
                r#"{"authorization": ["DPoP t1", "prose"], "user": "ada"}"#,
                RuleSet::AUTH_HEADERS_EXTENDED,
                r#"{"authorization": ["DPoP ***", "prose"], "user": "ada"}"#,
            ),
            (
                r#"{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}"#,
                RuleSet::AUTH_HEADERS,
                r#"{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}"#,
            ),
            (
                r#"{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}"#,
                RuleSet::AUTH_HEADERS_EXTENDED,
                r#"{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}"#,
            ),
            (
                r#"{"authorization": ["msg: \"authorization\": [\"inner: Authorization: Bearer S1\", \"Bearer S2\"]", "Bearer S3"]}"#,
                RuleSet::AUTH_HEADERS,
                r#"{"authorization": ["msg: \"authorization\": [\"inner: Authorization: Bearer ***\", \"Bearer ***\"]", "Bearer ***"]}"#,
            ),
            (
                r#"{"authorization": ["msg: Authorization: Bearer ***"]}"#,
                RuleSet::AUTH_HEADERS,
                r#"{"authorization": ["msg: Authorization: Bearer ***"]}"#,
            ),
            (
                r#"{"x-api-key": [123, null, true, false, "secret"], "user": "ada"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [123, null, true, false, "***"], "user": "ada"}"#,
            ),
            (
                r#"{"x-api-key": [{"token": "x"}], "user": "ada"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [{"token": "***"}], "user": "ada"}"#,
            ),
            (
                r#"{"x-api-key": ["a\\", {"token": "x"}]}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["***", {"token": "***"}]}"#,
            ),
            (
                r#"{"x-api-key": ["github~abc1234def56", "SECRET"], "user": "ada"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["github~abc1234def56", "***"], "user": "ada"}"#,
            ),
            (
                r#"{"x-api-key": ["A", "B""#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["***", "***""#,
            ),
            (
                r#"{"x-api-key": ["A", "user": "ada"}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["***", "user": "ada"}"#,
            ),
            (
                r#"{"x-api-key": ["A"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["***"#,
            ),
            (
                r#"{"x-api-key": ["A",}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": ["***",}"#,
            ),
            (
                r#"pré 😀 {"set-cookie": ["session=😀SECRET; Path=/"], "user": "ada"}"#,
                RuleSet::COOKIE_HEADERS,
                r#"pré 😀 {"set-cookie": ["***"], "user": "ada"}"#,
            ),
        ];
        for &(text, rules, want) in cases {
            assert_fixed_point(text, rules, want);
        }
        for &(text, rules) in &[
            (
                r#"{"cookie": ["analytics", "functional"]}"#,
                RuleSet::COOKIE_HEADERS,
            ),
            (r#"{"cookie": ["enabled"]}"#, RuleSet::COOKIE_HEADERS),
            (r#"{"set-cookie": ["enabled"]}"#, RuleSet::COOKIE_HEADERS),
            (
                r#"{"cookie": ["analytics", {"cookie": ["functional"]}]}"#,
                RuleSet::COOKIE_HEADERS,
            ),
            (
                r#"{"authorization": ["Bearer ***"]}"#,
                RuleSet::AUTH_HEADERS,
            ),
            (
                r#"{"authorization": ["Bearer ***"]}"#,
                RuleSet::AUTH_HEADERS_EXTENDED,
            ),
            (
                r#"{"authorization": ["Bearer ***"]}"#,
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (r#"{"x-api-key": []}"#, RuleSet::API_KEY_HEADERS),
            (
                r#"{"x-api-key": ["***", "", "  "]}"#,
                RuleSet::API_KEY_HEADERS,
            ),
            (r#"map[Set-Cookie:[x=1]]"#, RuleSet::ALL),
            (
                r#"{"cookie": ["alpha", {"cookie": ["msg: Cookie: sid=SECRET"]}]}"#,
                RuleSet::API_KEY_HEADERS,
            ),
        ] {
            assert_unchanged(text, rules);
        }
        assert_fixed_point(
            r#"x-api-key: [k1]"#,
            RuleSet::API_KEY_HEADERS,
            r#"x-api-key: ***]"#,
        );
        assert_fixed_point(
            r#"{"authorization": ["Bearer Cookie: sid=SECRET"]}"#,
            RuleSet::DEFAULT,
            r#"{"authorization": ["Bearer Cookie: ***"]}"#,
        );
        assert_fixed_point(
            r#"{"authorization": ["Bearer Cookie: sid=SECRET"]}"#,
            RuleSet::ALL,
            r#"{"authorization": ["Bearer ***"]}"#,
        );
        assert_fixed_point(
            r#"{"cookie": ["analytics", {"cookie": ["a=1"]}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{"cookie": ["analytics", {"cookie": ***"#,
        );
    }

    #[test]
    fn serialized_header_arrays_cover_every_header_lane_and_serializer() {
        let cookie_headers = ["set-cookie", "cookie"];
        let api_headers = [
            "x-goog-api-key",
            "x_goog_api_key",
            "x-api-key",
            "x_api_key",
            "api-key",
            "api_key",
        ];
        let auth_headers = [
            "proxy-authorization",
            "proxy_authorization",
            "authorization",
        ];
        let cases: Vec<(&str, RuleSet, [&str; 2], Vec<String>)> = {
            let mut cases = Vec::new();
            for header in cookie_headers {
                cases.push((
                    header,
                    RuleSet::COOKIE_HEADERS,
                    ["session=SECRETA123; Path=/", "session=SECRETB456; Path=/"],
                    vec!["***".to_owned(), "***".to_owned()],
                ));
            }
            for header in api_headers {
                cases.push((
                    header,
                    RuleSet::API_KEY_HEADERS,
                    ["SECRETA123", "SECRETB456"],
                    vec!["***".to_owned(), "***".to_owned()],
                ));
            }
            for header in auth_headers {
                cases.push((
                    header,
                    RuleSet::AUTH_HEADERS,
                    ["Bearer SECRETA123", "Bearer SECRETB456"],
                    vec!["Bearer ***".to_owned(), "Bearer ***".to_owned()],
                ));
                cases.push((
                    header,
                    RuleSet::AUTH_HEADERS_EXTENDED,
                    ["Bearer SECRETA123", "Bearer SECRETB456"],
                    vec!["Bearer ***".to_owned(), "Bearer ***".to_owned()],
                ));
                cases.push((
                    header,
                    RuleSet::AUTH_HEADERS_STRICT,
                    ["Bearer SECRETA123", "Custom SECRETB456"],
                    vec!["Bearer ***".to_owned(), "***".to_owned()],
                ));
            }
            cases
        };
        for (header, rules, elements, masked) in cases {
            let compact = format!(
                "{{\"{}\": [\"{}\", \"{}\"], \"user\": \"ada\"}}",
                header, elements[0], elements[1]
            );
            let pretty_lf = format!(
                "{{\n  \"{}\": [\n    \"{}\",\n    \"{}\"\n  ],\n  \"user\": \"ada\"\n}}",
                header, elements[0], elements[1]
            );
            let pretty_crlf = pretty_lf.replace('\n', "\r\n");
            let depth1 = format!("\"{}\"", compact.replace('"', "\\\""));
            let repr_dumps = format!("'{}'", compact);
            let depth2 = format!("{{'payload': '{}'}}", pretty_lf.replace('\n', "\\n"));
            let repr_single = format!(
                "{{'{}': ['{}', '{}'], 'user': 'ada'}}",
                header, elements[0], elements[1]
            );
            let serializers = [
                compact,
                pretty_lf,
                pretty_crlf,
                depth1,
                repr_dumps,
                depth2,
                repr_single,
            ];
            for text in serializers {
                let want = text
                    .replace(elements[0], &masked[0])
                    .replace(elements[1], &masked[1]);
                assert_fixed_point(&text, rules, &want);
                for secret in ["SECRETA123", "SECRETB456"] {
                    assert!(
                        !want.contains(secret),
                        "{rules:?} leaked {secret} in {text:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn repr_wrapped_serialized_header_arrays_preserve_quoted_structural_suffixes() {
        fn repr_single(value: &str) -> String {
            let mut out = String::with_capacity(value.len() + 2);
            out.push('\'');
            for ch in value.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '\'' => out.push_str("\\'"),
                    _ => out.push(ch),
                }
            }
            out.push('\'');
            out
        }

        let cases = [
            (
                "set-cookie",
                RuleSet::COOKIE_HEADERS,
                r#"session=\"]SECRETMARK; Path=/"#,
                "***",
            ),
            (
                "x-api-key",
                RuleSet::API_KEY_HEADERS,
                r#"\"]SECRETMARK"#,
                "***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS,
                r#"Bearer \"]SECRETMARK"#,
                "Bearer ***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS_EXTENDED,
                r#"Bearer \"]SECRETMARK"#,
                "Bearer ***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS_STRICT,
                r#"Bearer \"]SECRETMARK"#,
                "Bearer ***",
            ),
        ];
        for (header, rules, element, masked) in cases {
            let compact = format!("{{\"{header}\": [\"{element}\"], \"user\": \"ada\"}}");
            let want_compact = format!("{{\"{header}\": [\"{masked}\"], \"user\": \"ada\"}}");
            let repr_dumps = repr_single(&compact);
            let want_repr_dumps = repr_single(&want_compact);
            let repr_payload = format!("{{'payload': {}}}", repr_single(&compact));
            let want_repr_payload = format!("{{'payload': {}}}", repr_single(&want_compact));
            for (text, want) in [
                (repr_dumps, want_repr_dumps),
                (repr_payload, want_repr_payload),
            ] {
                assert_fixed_point(&text, rules, &want);
                assert!(!want.contains("SECRETMARK"));
            }
        }
        assert_fixed_point(
            r#"{"x-api-key": ["TRAILING\\"], "user": "ada"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***"], "user": "ada"}"#,
        );
        for (element, masked) in [
            (
                r#"Bearer SECRETALPHA1234567890\"]SECRETMARK"#,
                r#"Bearer ***"#,
            ),
            (
                r#"msg: Authorization: Bearer SECRETALPHA1234567890\"]SECRETMARK"#,
                r#"msg: Authorization: Bearer ***"#,
            ),
        ] {
            let compact = format!("{{\"authorization\": [\"{element}\"], \"user\": \"ada\"}}");
            let compact_masked =
                format!("{{\"authorization\": [\"{masked}\"], \"user\": \"ada\"}}");
            for (text, want) in [
                (repr_single(&compact), repr_single(&compact_masked)),
                (
                    format!("{{'payload': {}}}", repr_single(&compact)),
                    format!("{{'payload': {}}}", repr_single(&compact_masked)),
                ),
            ] {
                assert_fixed_point(&text, RuleSet::AUTH_HEADERS, &want);
                assert!(!want.contains("SECRETMARK"));
            }
        }
    }

    #[test]
    fn depth_one_serialized_prose_arrays_mask_nested_header_elements() {
        fn json_string_content(value: &str) -> String {
            let mut out = String::with_capacity(value.len() + 2);
            out.push('"');
            for ch in value.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    _ => out.push(ch),
                }
            }
            out.push('"');
            out
        }

        let cases = [
            (
                "cookie",
                RuleSet::COOKIE_HEADERS,
                ["a=INNER1234567890", "b=SECOND1234567890"],
                "c=OUTER1234567890",
                ["***", "***"],
                "***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS,
                [
                    "inner: Authorization: Bearer INNER1234567890",
                    "Bearer SECOND1234567890",
                ],
                "Bearer OUTER1234567890",
                ["inner: Authorization: Bearer ***", "Bearer ***"],
                "Bearer ***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS_EXTENDED,
                [
                    "inner: Authorization: Bearer INNER1234567890",
                    "Bearer SECOND1234567890",
                ],
                "Bearer OUTER1234567890",
                ["inner: Authorization: Bearer ***", "Bearer ***"],
                "Bearer ***",
            ),
        ];
        for (header, rules, inner_elements, outer, masked_inner, masked_outer) in cases {
            let inner = format!(
                "{{\"{header}\": [\"{}\", \"{}\"]}}",
                inner_elements[0], inner_elements[1]
            );
            let compact = format!(
                "{{\"{header}\": [{}, \"{outer}\"], \"user\": \"ada\"}}",
                json_string_content(&format!("msg: {inner}"))
            );
            let masked_inner_json = format!(
                "{{\"{header}\": [\"{}\", \"{}\"]}}",
                masked_inner[0], masked_inner[1]
            );
            let want_compact = format!(
                "{{\"{header}\": [{}, \"{masked_outer}\"], \"user\": \"ada\"}}",
                json_string_content(&format!("msg: {masked_inner_json}"))
            );
            let text = json_string_content(&compact);
            let want = json_string_content(&want_compact);
            assert_fixed_point(&text, rules, &want);
            assert!(want.contains(r#"\"user\": \"ada\""#));
            for secret in ["INNER1234567890", "SECOND1234567890", "OUTER1234567890"] {
                assert!(!want.contains(secret), "{rules:?} leaked {secret}");
            }
        }
    }

    #[test]
    fn deep_serialized_prose_arrays_flatten_many_sibling_records() {
        fn json_string_content(value: &str) -> String {
            let mut out = String::with_capacity(value.len() + 2);
            out.push('"');
            for ch in value.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    _ => out.push(ch),
                }
            }
            out.push('"');
            out
        }

        let count = 32usize;
        let mut elements = Vec::with_capacity(count * 2);
        let mut masked_elements = Vec::with_capacity(count * 2);
        for index in 0..count {
            let record = format!(r#"{{"cookie": ["a=SECRET{index:03}"]}}"#);
            let masked_record = r#"{"cookie": ["***"]}"#;
            elements.push(json_string_content(&format!("msg: {record}")));
            masked_elements.push(json_string_content(&format!("msg: {masked_record}")));
            elements.push(format!(r#""c{index}=OUTER{index:03}""#));
            masked_elements.push(r#""***""#.to_owned());
        }
        let outer = format!(r#"{{"cookie": [{}], "user": "ada"}}"#, elements.join(", "));
        let masked_outer = format!(
            r#"{{"cookie": [{}], "user": "ada"}}"#,
            masked_elements.join(", ")
        );
        let text = json_string_content(&json_string_content(&outer));
        let want = json_string_content(&json_string_content(&masked_outer));

        assert_fixed_point(&text, RuleSet::COOKIE_HEADERS, &want);
        assert!(!want.contains("SECRET"));
        assert!(!want.contains("OUTER"));
        assert!(want.contains("user") && want.contains("ada"));

        // A deep parent whose prose child and resolved sibling exercise the
        // deferred post-prose ordering of the deep span stream.
        let nested_cases = [
            (
                "cookie",
                RuleSet::COOKIE_HEADERS,
                "a=CHILD1234567890",
                "b=SECOND1234567890",
                "c=OUTER1234567890",
                "***",
                "***",
                "***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS,
                "inner: Authorization: Bearer CHILD1234567890",
                "Bearer SECOND1234567890",
                "Bearer OUTER1234567890",
                "inner: Authorization: Bearer ***",
                "Bearer ***",
                "Bearer ***",
            ),
            (
                "authorization",
                RuleSet::AUTH_HEADERS_EXTENDED,
                "inner: Authorization: Bearer CHILD1234567890",
                "Bearer SECOND1234567890",
                "Bearer OUTER1234567890",
                "inner: Authorization: Bearer ***",
                "Bearer ***",
                "Bearer ***",
            ),
        ];
        for (header, rules, child, sibling, outer, masked_child, masked_sibling, masked_outer) in
            nested_cases
        {
            let child_obj = format!(r#"{{"{header}": ["{child}"]}}"#);
            let parent_obj = format!(
                r#"{{"{header}": [{}, "{sibling}"]}}"#,
                json_string_content(&format!("msg: {child_obj}"))
            );
            let root_obj = format!(
                r#"{{"{header}": [{}, "{outer}"], "user": "ada"}}"#,
                json_string_content(&format!("msg: {parent_obj}"))
            );
            let masked_child_obj = format!(r#"{{"{header}": ["{masked_child}"]}}"#);
            let masked_parent_obj = format!(
                r#"{{"{header}": [{}, "{masked_sibling}"]}}"#,
                json_string_content(&format!("msg: {masked_child_obj}"))
            );
            let masked_root_obj = format!(
                r#"{{"{header}": [{}, "{masked_outer}"], "user": "ada"}}"#,
                json_string_content(&format!("msg: {masked_parent_obj}"))
            );
            let nested_text = json_string_content(&json_string_content(&root_obj));
            let nested_want = json_string_content(&json_string_content(&masked_root_obj));
            assert_fixed_point(&nested_text, rules, &nested_want);
            for secret in ["CHILD1234567890", "SECOND1234567890", "OUTER1234567890"] {
                assert!(!nested_want.contains(secret), "{rules:?} leaked {secret}");
            }
            assert!(nested_want.contains("ada"));
        }
    }

    #[test]
    fn serialized_header_array_strict_frames_and_cookie_containers_stay_consistent() {
        let text = r#"{"authorization": ["Bearer SECRETA123", "Custom SECRETB456"], "set-cookie": ["session=SECRETC789; Path=/"]}"#;
        let anchors = all_anchors();
        let mut strict_frames = StrictFrameBuf::new();
        let mut candidate_frames = Vec::new();
        let strict_edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            text,
            &mut strict_frames,
            &mut candidate_frames,
            anchors,
        );
        assert!(!strict_edits.is_empty());
        assert!(
            strict_frames
                .as_slice()
                .windows(2)
                .all(|pair| pair[0].1 <= pair[1].0)
        );
        assert!(
            candidate_frames
                .windows(2)
                .all(|pair| pair[0].1 <= pair[1].0)
        );
        assert_eq!(strict_frames.as_slice().len(), candidate_frames.len());

        let mut empty_strict_frames = StrictFrameBuf::new();
        let mut empty_candidates = Vec::new();
        let empty_edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            r#"{"authorization": ["***"]}"#,
            &mut empty_strict_frames,
            &mut empty_candidates,
            anchors,
        );
        assert!(empty_edits.is_empty());
        assert!(!empty_strict_frames.as_slice().is_empty());
        assert!(empty_candidates.is_empty());

        for cookie_text in [
            r#"{"set-cookie": ["session=SECRETC789; Path=/"], "cookie": "a=1"}"#,
            r#"Cookie: "theme=dark", status=500"#,
            r#"{"cookie": ["analytics", "functional"]}"#,
        ] {
            let mut containers = Vec::new();
            let edits = mask_cookie_headers_edits_into(cookie_text, Some(&mut containers));
            assert!(
                edits.windows(2).all(|pair| pair[0].1 <= pair[1].0),
                "edits sorted/disjoint for {cookie_text:?}"
            );
            assert!(
                containers.windows(2).all(|pair| pair[0].1 <= pair[1].0),
                "containers sorted/disjoint for {cookie_text:?}"
            );
            assert!(
                containers.iter().all(|span| edits.contains(span)),
                "containers must be an exact subset of edits for {cookie_text:?}: {containers:?} vs {edits:?}"
            );
        }
    }

    #[test]
    fn malformed_escaped_quoted_strict_lists_fail_closed_and_keep_json_siblings() {
        for (text, want) in [
            (
                r#"Authorization: CustomScheme public-a,\"SECRETM7RK00, "OTHER""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme public-a,\\"SECRETM7RK00, "OTHER""#,
                "Authorization: ***",
            ),
            (
                r#"{"hdr": "Authorization: CustomScheme \"unclosed", "next": "safe"}"#,
                r#"{"hdr": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"authorization": ["A", "user": "ada"}"#,
                r#"{"authorization": ["***", "user": "ada"}"#,
            ),
            (
                r#"{"authorization": ["A",}"#,
                r#"{"authorization": ["***",}"#,
            ),
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS_STRICT, want);
        }
    }

    #[test]
    fn malformed_nested_object_containers_fail_closed() {
        for (text, rules, want) in [
            (
                r#"{"x-api-key": [{"token": "SECRETALPHA" "SECRETBETA"}]}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [{"token": "***" "***"}]}"#,
            ),
            (
                r#"{"x-api-key": [{"token" "SECRETALPHA"}]}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [{"***" "***"}]}"#,
            ),
            (
                r#"{"x-api-key": [{SECRETALPHA}]}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [{***}]}"#,
            ),
            (
                r#"{"x-api-key": [{"token": "SECRETALPHA"} "SECRETBETA"]}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [{"token": "***"} ***]}"#,
            ),
            (
                r#"{"x-api-key": [{"token": "SECRETALPHA", "user": "ada"}]}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{"x-api-key": [{"token": "***", "user": "***"}]}"#,
            ),
            (
                r#"{"authorization": [{"token": "SECRETALPHA" "SECRETBETA"}]}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"authorization": [{"token": "***" "***"}]}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert!(!want.contains("SECRETALPHA"));
            assert!(!want.contains("SECRETBETA"));
        }
    }

    #[test]
    fn conninfo_preserves_serialized_json_repr_records_and_siblings() {
        for (text, want) in [
            (
                "{\n  \"msg\": \"password=SECRETMARK42\",\n  \"user\": \"ada\"\n}",
                "{\n  \"msg\": \"password=***\",\n  \"user\": \"ada\"\n}",
            ),
            (
                "{\r\n  \"msg\": \"password=SECRETMARK42\",\r\n  \"user\": \"ada\"\r\n}",
                "{\r\n  \"msg\": \"password=***\",\r\n  \"user\": \"ada\"\r\n}",
            ),
            (
                "{\n  \"msg\": \"password=SECRETMARK42\", \"user\": \"ada\"\n}",
                "{\n  \"msg\": \"password=***\", \"user\": \"ada\"\n}",
            ),
            (
                "{\n  \"msg\": \"password=SECRETMARK42\", \"user\": {\"token\": \"ok\"}\n}",
                "{\n  \"msg\": \"password=***\", \"user\": {\"token\": \"ok\"}\n}",
            ),
            (
                "{\n  \"items\": [\n    \"safe\", \"password=SECRETMARK42\", \"safe2\"\n  ]\n}",
                "{\n  \"items\": [\n    \"safe\", \"password=***\", \"safe2\"\n  ]\n}",
            ),
            (
                "{\n  \"outer\": {\n    \"msg\": \"password=SECRETMARK42\"}, \"user\": \"ada\"\n}",
                "{\n  \"outer\": {\n    \"msg\": \"password=***\"}, \"user\": \"ada\"\n}",
            ),
            (
                "{\n  \"items\": [\n    \"password=SECRETMARK42\"], \"user\": \"ada\"\n}",
                "{\n  \"items\": [\n    \"password=***\"], \"user\": \"ada\"\n}",
            ),
            (
                "{\n  \"msg\": \"password=SECRETMARK42\"} tail",
                "{\n  \"msg\": \"password=***\"} tail",
            ),
            (
                "{\n  \"msg\": \"password=SECRETMARK42\"} \" extra\"",
                "{\n  \"msg\": \"password=***\"} \" extra\"",
            ),
            (
                "{\n  \"outer\": {\n    \"msg\": \"password=SECRETMARK42\"}, \"token\": \"SECRETMARK42\"\n}",
                "{\n  \"outer\": {\n    \"msg\": \"password=***\n}",
            ),
            (
                "{\n  \"outer\": {\n    \"msg\": \"password=SECRETMARK42\"} \"token\": \"SECRETMARK42\"\n}",
                "{\n  \"outer\": {\n    \"msg\": \"password=***\n}",
            ),
            (
                "{\n  \"msg\": \"password=SECRETMARK42\", \"token\": \"SECRETMARK42\"\n}",
                "{\n  \"msg\": \"password=***\n}",
            ),
            (
                r#"{"msg": "password=SECRETMARK42"} " extra""#,
                r#"{"msg": "password=***"} " extra""#,
            ),
            (
                r#"{"msg": "password=SECRETMARK42", "user": "ada"} tail"#,
                r#"{"msg": "password=***", "user": "ada"} tail"#,
            ),
            (
                r#"'{"msg": "password=SECRETMARK42", "user": "ada"}'"#,
                r#"'{"msg": "password=***", "user": "ada"}'"#,
            ),
            (
                r#"'["password=SECRETMARK42", "ada"]'"#,
                r#"'["password=***", "ada"]'"#,
            ),
            (r#"'"password=SECRETMARK42"'"#, r#"'"password=***"'"#),
        ] {
            assert!(!want.contains("SECRETMARK42"));
            assert_fixed_point(text, RuleSet::DEFAULT, want);
        }
    }

    #[test]
    fn conninfo_absent_value_resume_masks_nested_credentials() {
        for (text, want) in [
            (r#""password="password=S"#, r#""password="password=***"#),
            (r#""pwd="password=S"#, r#""pwd="password=***"#),
            (
                r#"{"url":"https://x?password="password=S"","ok":1}"#,
                r#"{"url":"https://x?password="password=***"#,
            ),
            (r#"\"password="foo\"bar""#, r#"\"password=***"#),
        ] {
            assert!(!want.contains("=S"));
            assert_fixed_point(text, RuleSet::DEFAULT, want);
        }
    }

    #[test]
    fn non_strict_unknown_scheme_arm_applies_scheme_eligibility_and_structural_proof() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                ("Authorization: SSWS tok123", "Authorization: SSWS ***"),
                (
                    "Authorization: CustomScheme tok123",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: Custom! tok123",
                    "Authorization: Custom! ***",
                ),
                ("Authorization: vapid tok123", "Authorization: vapid ***"),
                ("Authorization: hawk tok123", "Authorization: hawk ***"),
                ("Authorization: hAwK tok123", "Authorization: hAwK ***"),
                (
                    "Authorization: AWS4-HMAC-SHA256 tok123",
                    "Authorization: AWS4-HMAC-SHA256 ***",
                ),
                (
                    "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
                    "Authorization: aws4-hmac-sha256 ***",
                ),
                ("Authorization: OAuth2 tok123", "Authorization: OAuth2 ***"),
                ("Authorization: oauth2 tok123", "Authorization: oauth2 ***"),
                (
                    "Authorization: X-Auth2 tok123",
                    "Authorization: X-Auth2 ***",
                ),
                (
                    "Authorization: x-auth2 tok123",
                    "Authorization: x-auth2 ***",
                ),
                (
                    "Authorization: myAuthScheme tok123",
                    "Authorization: myAuthScheme ***",
                ),
                (
                    "Authorization: CustomScheme token=secret",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme token=secret status=200",
                    "Authorization: CustomScheme *** status=200",
                ),
                (
                    "Authorization: CustomScheme k1, k2",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme k1, k2 request_id=abc",
                    "Authorization: CustomScheme *** request_id=abc",
                ),
                (
                    "Authorization: CustomScheme k1, status=200 request_id=abc",
                    "Authorization: CustomScheme *** request_id=abc",
                ),
                (
                    "Authorization: CustomScheme \"secret\"",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme \"k1\", \"k2\"",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme Bearer SECRETMARK42",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: SSWS tok123 :: 401",
                    "Authorization: SSWS *** :: 401",
                ),
                (
                    "Authorization: CustomScheme tok123 db connection dropped",
                    "Authorization: CustomScheme *** db connection dropped",
                ),
                (
                    "Authorization: CustomScheme tok123 db connection dropped status=200",
                    "Authorization: CustomScheme *** db connection dropped status=200",
                ),
                (
                    "Authorization: CustomScheme dXNlcjpwYXNz==",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization=SSWS tok123&next=1",
                    "Authorization=SSWS ***&next=1",
                ),
                (
                    "?authorization=SSWS tok123&next=1",
                    "?authorization=SSWS ***&next=1",
                ),
                (
                    "curl -H 'Proxy-Authorization: CustomScheme k1, k2' https://x",
                    "curl -H 'Proxy-Authorization: CustomScheme ***' https://x",
                ),
                (
                    "{\"authorization\": [\"SSWS tok123\", \"CustomScheme k1, k2\", \"SSWS ***\"]}",
                    "{\"authorization\": [\"SSWS ***\", \"CustomScheme ***\", \"SSWS ***\"]}",
                ),
                (
                    "{\"authorization\": [\"CustomScheme \\\"secret\\\"\"]}",
                    "{\"authorization\": [\"CustomScheme ***\"]}",
                ),
                (
                    "Authorization: sk-proj-abc123 tok123",
                    "Authorization: sk-proj-abc123 ***",
                ),
                (
                    "Authorization: CustomSchemeSignature tok123",
                    "Authorization: ***",
                ),
                (
                    "Authorization: CustomSchemeSignature token=secret",
                    "Authorization: ***",
                ),
                (
                    "Authorization: CustomSchemeSignature token=secret status=200",
                    "Authorization: *** status=200",
                ),
                (
                    "Authorization: CustomSchemeSignature tok123 :: 401",
                    "Authorization: *** :: 401",
                ),
                (
                    "Authorization: AbcdefGhijKlmnop status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: AbCdEfGhIjKlMnOp status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: aBcDeFgHiJkLmNoP status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: AbcdefGhijKlmnop token=secret",
                    "Authorization: ***",
                ),
                (
                    "Authorization: F47AC10B-58CC-4372-A567-0E02B2C3D479 status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: SharedAccessSignature sr=ns&sig=SECRET",
                    "Authorization: ***",
                ),
                (
                    "Authorization: X-Custom-Auth-v2 tok123",
                    "Authorization: ***",
                ),
                (
                    "Authorization: x-custom-auth-v2 tok123",
                    "Authorization: ***",
                ),
                (
                    "Authorization: CustomAuthSchemeV2 token=secret",
                    "Authorization: ***",
                ),
                (
                    "Authorization: AKIAIOSFODNN7EXAMPLE status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: abcdefghijklmnop1234 status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: TOKEN_ABC_12345678 status=200",
                    "Authorization: ***",
                ),
                (
                    "Authorization: AbcdefGhijKlmnop ***",
                    "Authorization: *** ***",
                ),
                (
                    "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
                    "Authorization: *** Bearer~2cfeea2142b1",
                ),
                (
                    "?authorization=AbcdefGhijKlmnop status=200&next=1",
                    "?authorization=***&next=1",
                ),
                (
                    "Authorization=AbcdefGhijKlmnop status=200&next=1",
                    "Authorization=***&next=1",
                ),
                (
                    "Authorization: \"AbcdefGhijKlmnop status=200\"",
                    "Authorization: \"***\"",
                ),
                (
                    "curl -H 'Authorization: AbcdefGhijKlmnop status=200' https://x",
                    "curl -H 'Authorization: ***' https://x",
                ),
                (
                    "{\"Authorization\": \"AbcdefGhijKlmnop status=200\"}",
                    "{\"Authorization\": \"***\"}",
                ),
                (
                    "{\"authorization\": [\"AbcdefGhijKlmnop status=200\"]}",
                    "{\"authorization\": [\"***\"]}",
                ),
                (
                    "{\"authorization\": [\"AbcdefGhijKlmnop ***\"]}",
                    "{\"authorization\": [\"*** ***\"]}",
                ),
                (
                    "{\"authorization\": [\"AbcdefGhijKlmnop Bearer~2cfeea2142b1\"]}",
                    "{\"authorization\": [\"*** Bearer~2cfeea2142b1\"]}",
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
            for benign in [
                "Authorization: SSWS unable to authenticate",
                "Authorization: CustomScheme secretword",
                "Authorization: SSWS ***",
                "Authorization: -----BEGIN secret123",
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
                "?authorization=unable to&next=1",
                "{\"Authorization\": \"unable to authenticate\"}",
                "{\"Authorization\": \"HTTP 401 Unauthorized\"}",
            ] {
                assert_unchanged(benign, rules);
            }
            for (text, want, canaries) in [
                (
                    "Authorization: AbcdefGhijKlmnop token=SECRETMARK42",
                    "Authorization: ***",
                    &["AbcdefGhijKlmnop", "SECRETMARK42"][..],
                ),
                (
                    "Authorization: CustomSchemeSignature token=SECRETMARK42 status=200",
                    "Authorization: *** status=200",
                    &["CustomSchemeSignature", "SECRETMARK42"][..],
                ),
                (
                    "Authorization: SharedAccessSignature sr=ns&sig=SECRETMARK42",
                    "Authorization: ***",
                    &["SharedAccessSignature", "SECRETMARK42"][..],
                ),
                (
                    "{\"Authorization\": \"AbcdefGhijKlmnop token=SECRETMARK42\"}",
                    "{\"Authorization\": \"***\"}",
                    &["AbcdefGhijKlmnop", "SECRETMARK42"][..],
                ),
            ] {
                assert_fixed_point(text, rules, want);
                for canary in canaries {
                    assert!(!want.contains(canary), "{rules:?} leaked {canary}");
                }
            }
        }
        assert_fixed_point(
            "Authorization: CustomScheme \"unclosed SECRETMARK42\nnext=ok",
            RuleSet::DEFAULT,
            "Authorization: CustomScheme ***\nnext=ok",
        );
        assert_fixed_point(
            "Authorization: CustomScheme public-a, ***",
            RuleSet::DEFAULT,
            "Authorization: CustomScheme ***",
        );
        for (text, want) in [
            (
                "Authorization: opaque_tok_with_digit_123456 :: 401",
                "Authorization: *** :: 401",
            ),
            (
                "Authorization: AbcdefGhijKlmnop :: 401",
                "Authorization: *** :: 401",
            ),
            (
                "Authorization: abcdefghijklmnop1234, status=200",
                "Authorization: ***, status=200",
            ),
            (
                r"Authorization: abcdefghijklmnop1234\nHost: example",
                r"Authorization: ***\nHost: example",
            ),
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS_EXTENDED, want);
        }
        for text in [
            "Authorization: opaque_tok_with_digit_123456 :: 401",
            "Authorization: AbcdefGhijKlmnop :: 401",
        ] {
            assert_unchanged(text, RuleSet::DEFAULT);
        }
        assert_fixed_point(
            "Authorization: sk-proj-abc123 tok123",
            RuleSet::DEFAULT,
            "Authorization: sk-proj-abc123 ***",
        );
        for (text, want) in [
            ("Authorization: SSWS tok123", "Authorization: ***"),
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            (
                "Authorization: CustomSchemeSignature token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: AbcdefGhijKlmnop status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomSchemeSignature token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomSchemeSignature tok123 :: 401",
                "Authorization: ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 tok123",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
                "Authorization: aws4-hmac-sha256 ***",
            ),
            (
                "{\"Authorization\": \"Unsupported token expired 401\"}",
                "{\"Authorization\": \"***\"}",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
        }
    }

    #[test]
    fn legacy_unknown_scheme_anchors_respect_quoted_value_frames() {
        for rules in [RuleSet::AUTH_HEADERS, RuleSet::DEFAULT] {
            for (text, want) in [
                (
                    r#"Authorization: ""Authorization": "BearerBearer ""#,
                    r#"Authorization: ***""#,
                ),
                (
                    r#"Authorization: ""Authorization": "BearerBearer "Authorization": "SECRETALPHA123""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: ""Authorization": "CustomScheme ""#,
                    r#"Authorization: ***""#,
                ),
                (
                    r#"Authorization: ""Authorization": "CustomScheme "Authorization": "SECRETALPHA123""#,
                    "Authorization: ***",
                ),
            ] {
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert!(
                    !got.contains("SECRETALPHA123"),
                    "{rules:?} exposed canary on {text:?}: {got:?}"
                );
                assert_fixed_point(text, rules, want);
            }
        }
        for (text, want) in [
            (
                r#"Authorization: ""Authorization": "CustomScheme tok123""#,
                r#"Authorization: ""Authorization": "CustomScheme ***""#,
            ),
            (
                r#"Authorization: ""Authorization": "BearerBearer tok123""#,
                r#"Authorization: ""Authorization": "BearerBearer ***""#,
            ),
        ] {
            for rules in [
                RuleSet::AUTH_HEADERS,
                RuleSet::AUTH_HEADERS_EXTENDED,
                RuleSet::DEFAULT,
            ] {
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert_fixed_point(text, rules, want);
            }
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            for (text, want) in [
                (
                    r#"Authorization: ""Authorization": "BearerBearer ""#,
                    r#"Authorization: ***""#,
                ),
                (
                    r#"Authorization: ""Authorization": "BearerBearer "Authorization": "SECRETALPHA123""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: ""Authorization": "CustomScheme ""#,
                    r#"Authorization: ***""#,
                ),
                (
                    r#"Authorization: ""Authorization": "CustomScheme "Authorization": "SECRETALPHA123""#,
                    "Authorization: ***",
                ),
            ] {
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert!(
                    !got.contains("SECRETALPHA123"),
                    "{rules:?} exposed canary on {text:?}: {got:?}"
                );
            }
        }
    }

    #[test]
    fn non_strict_unknown_scheme_nested_known_scheme_requires_credential_proof() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            assert_unchanged("Authorization: Unsupported token expired 401", rules);
            assert_fixed_point(
                "Authorization: CustomScheme Bearer SECRETMARK42",
                rules,
                "Authorization: CustomScheme ***",
            );
        }
    }

    #[test]
    fn non_strict_unknown_scheme_masks_json_nested_quoted_array_credentials() {
        let text = r#"{"payload": "{\"authorization\": [\"CustomScheme \\\"secret\\\"\"]}"}"#;
        let want = r#"{"payload": "{\"authorization\": [\"CustomScheme ***\"]}"}"#;
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn non_strict_unknown_scheme_masks_glued_redaction_prefixes() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            assert_fixed_point(
                "Authorization: SSWS ***secret",
                rules,
                "Authorization: SSWS ***",
            );
        }
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: SSWS ***secret",
            RuleSet::DEFAULT,
            "Authorization: Bearer X-Authorization: SSWS ***",
        );
    }

    #[test]
    fn non_strict_unknown_scheme_does_not_trust_preserved_credential_prefixes() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for preserved in ["***", "Bearer~2cfeea2142b1"] {
                for (suffix, serialized_suffix) in [
                    ("SECRETALPHA123", "SECRETALPHA123"),
                    ("\"SECRETALPHA123\"", "\\\"SECRETALPHA123\\\""),
                    ("Bearer SECRETALPHA123", "Bearer SECRETALPHA123"),
                ] {
                    let text = format!("Authorization: SSWS {preserved} {suffix}");
                    assert_fixed_point(&text, rules, "Authorization: SSWS ***");
                    let text =
                        format!(r#"{{"authorization": ["SSWS {preserved} {serialized_suffix}"]}}"#);
                    assert_fixed_point(&text, rules, r#"{"authorization": ["SSWS ***"]}"#);
                }
                let text = format!("?authorization=SSWS {preserved} SECRETALPHA123&next=1");
                assert_fixed_point(&text, rules, "?authorization=SSWS ***&next=1");
            }
        }
    }

    #[test]
    fn non_strict_unknown_scheme_rescans_suffix_after_preserved_prefix() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    "Authorization: *** AbcdefGhijKlmnop SECRETMARK42",
                    "Authorization: *** ***",
                ),
                (
                    r#"Authorization: *** CustomScheme token="SECRETMARK42""#,
                    "Authorization: *** CustomScheme ***",
                ),
                (
                    "Authorization: Bearer~2cfeea2142b1 AbcdefGhijKlmnop SECRETMARK42",
                    "Authorization: Bearer~2cfeea2142b1 ***",
                ),
            ] {
                assert_fixed_point(text, rules, want);
                assert_eq!(
                    scrub_log_text_once(text, rules).as_ref(),
                    want,
                    "one-shot: {rules:?} on {text:?}"
                );
                assert!(
                    !scrub(text, rules).contains("SECRETMARK42"),
                    "{rules:?} exposed canary on {text:?}"
                );
            }
        }
        let text = "Authorization: AKIAIOSFODNN7EXAMPLE SSWS SECRETMARK42";
        assert_eq!(
            scrub_log_text_once(text, RuleSet::DEFAULT).as_ref(),
            "Authorization: *** SSWS SECRETMARK42"
        );
        assert_fixed_point(text, RuleSet::DEFAULT, "Authorization: *** SSWS ***");
        assert!(!scrub(text, RuleSet::DEFAULT).contains("SECRETMARK42"));
    }

    #[test]
    fn non_strict_unknown_scheme_does_not_trust_a_glued_correlation_prefix() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            assert_fixed_point(
                "Authorization: Bearer~2cfeea2142b1secret tok123",
                rules,
                "Authorization: ***",
            );
            assert_fixed_point(
                r#"{"authorization": ["Bearer~2cfeea2142b1secret tok123"]}"#,
                rules,
                r#"{"authorization": ["***"]}"#,
            );
        }
    }

    #[test]
    fn non_strict_unknown_scheme_single_token_proof_does_not_outrun_its_span() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    "Authorization: CustomScheme tok\"SECRETMARK42",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme tok)SECRETMARK42",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme Bearer tok\"SECRETMARK42",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "?authorization=CustomScheme tok\"a\"SECRETMARK42&next=1",
                    "?authorization=CustomScheme ***&next=1",
                ),
            ] {
                assert_fixed_point(text, rules, want);
                assert_eq!(scrub_log_text_once(text, rules).as_ref(), want);
                assert!(!scrub(text, rules).contains("SECRETMARK42"));
            }
        }
    }

    #[test]
    fn non_strict_unknown_scheme_accepts_unambiguous_tchar_punctuation() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for scheme in [
                "custom_scheme",
                "custom.scheme",
                "custom+scheme",
                "custom~scheme",
            ] {
                let text = format!("Authorization: {scheme} tok123");
                let want = format!("Authorization: {scheme} ***");
                assert_fixed_point(&text, rules, &want);
                assert_eq!(scrub_log_text_once(&text, rules).as_ref(), want);
                assert_fixed_point(
                    &format!("?authorization={scheme} tok123&next=1"),
                    rules,
                    &format!("?authorization={scheme} ***&next=1"),
                );
                assert_fixed_point(
                    &format!("{{\"authorization\": [\"{scheme} tok123\"]}}"),
                    rules,
                    &format!("{{\"authorization\": [\"{scheme} ***\"]}}"),
                );
            }
        }
    }

    #[test]
    fn non_strict_unknown_scheme_opaque_punctuation_does_not_leave_a_second_credential() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for scheme in ["opaque_tok_with_digit_123456", "TOKEN_ABC_12345678"] {
                let text = format!("Authorization: {scheme} tok123");
                assert_fixed_point(&text, rules, "Authorization: ***");
                assert_eq!(
                    scrub_log_text_once(&text, rules).as_ref(),
                    "Authorization: ***"
                );
                assert_fixed_point(
                    &format!("?authorization={scheme} tok123&next=1"),
                    rules,
                    "?authorization=***&next=1",
                );
                assert_fixed_point(
                    &format!("{{\"authorization\": [\"{scheme} tok123\"]}}"),
                    rules,
                    "{\"authorization\": [\"***\"]}",
                );
            }
        }
    }

    #[test]
    fn non_strict_unknown_scheme_arm_fails_closed_ambiguous_opaque_candidates() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for text in [
                "Authorization: AbCdEfGhIjKlMnOp status=200",
                "Authorization: aBcDeFgHiJkLmNoP status=200",
                "Authorization: AbcdefGhijKlmnop status=200",
                "Authorization: F47AC10B-58CC-4372-A567-0E02B2C3D479 status=200",
                "Authorization: CustomSchemeSignature token=secret",
                "Authorization: SharedAccessSignature sr=ns&sig=SECRET",
            ] {
                assert_fixed_point(text, rules, "Authorization: ***");
                assert!(!scrub(text, rules).contains("status=200"));
                assert!(!scrub(text, rules).contains("token=secret"));
                assert!(!scrub(text, rules).contains("sig=SECRET"));
            }
            assert_fixed_point(
                "Authorization: CustomSchemeSignature token=secret status=200",
                rules,
                "Authorization: *** status=200",
            );
            assert_fixed_point(
                "Authorization: CustomSchemeSignature tok123 :: 401",
                rules,
                "Authorization: *** :: 401",
            );
            assert_fixed_point(
                "Authorization: AbcdefGhijKlmnop ***",
                rules,
                "Authorization: *** ***",
            );
            assert_fixed_point(
                "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
                rules,
                "Authorization: *** Bearer~2cfeea2142b1",
            );
            for preserved in ["***", "Bearer~2cfeea2142b1"] {
                for (suffix, serialized_suffix) in [
                    ("SECRETALPHA123", "SECRETALPHA123"),
                    ("\"SECRETALPHA123\"", "\\\"SECRETALPHA123\\\""),
                    ("Bearer SECRETALPHA123", "Bearer SECRETALPHA123"),
                ] {
                    let text = format!("Authorization: AbcdefGhijKlmnop {preserved} {suffix}");
                    assert_fixed_point(&text, rules, "Authorization: ***");
                    let text = format!(
                        r#"{{"authorization": ["opaque_tok_with_digit_123456 {preserved} {serialized_suffix}"]}}"#
                    );
                    assert_fixed_point(&text, rules, r#"{"authorization": ["***"]}"#);
                }
            }
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_fixed_point(
                "Authorization: CustomSchemeSignature token=secret",
                rules,
                "Authorization: ***",
            );
            assert_fixed_point(
                "Authorization: AbcdefGhijKlmnop status=200",
                rules,
                "Authorization: ***",
            );
            assert_fixed_point(
                "Authorization: CustomSchemeSignature token=secret status=200",
                rules,
                "Authorization: *** status=200",
            );
            assert_fixed_point(
                "Authorization: AbcdefGhijKlmnop ***",
                rules,
                "Authorization: ***",
            );
        }
    }

    #[test]
    fn non_strict_unknown_scheme_lanes_stay_monotonic() {
        fn spans_cover(upper: &[(usize, usize)], lower: &[(usize, usize)]) -> bool {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            let mut sorted = upper.to_vec();
            sorted.sort_unstable();
            for (start, end) in sorted {
                if let Some(last) = merged.last_mut()
                    && start <= last.1
                {
                    last.1 = last.1.max(end);
                } else {
                    merged.push((start, end));
                }
            }
            lower.iter().all(|&(start, end)| {
                merged
                    .iter()
                    .any(|&(upper_start, upper_end)| upper_start <= start && end <= upper_end)
            })
        }
        for text in [
            "Authorization: SSWS tok123",
            "Authorization: CustomScheme k1, k2",
            "Authorization: CustomScheme token=secret status=200",
            "Authorization: CustomScheme \"secret\"",
            "Authorization: AWS4-HMAC-SHA256 tok123",
            "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
            "Authorization: OAuth2 tok123",
            "Authorization: X-Auth2 tok123",
            "Authorization: AbcdefGhijKlmnop status=200",
            "Authorization: CustomSchemeSignature token=secret status=200",
            "Authorization: CustomSchemeSignature tok123 :: 401",
            "Authorization: AbcdefGhijKlmnop ***",
            "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
            "?authorization=AbcdefGhijKlmnop status=200&next=1",
            "{\"authorization\": [\"AbcdefGhijKlmnop status=200\"]}",
            "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret",
        ] {
            let basic = RuleSet::AUTH_HEADERS.spans(text);
            let extended = (RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED).spans(text);
            let strict = (RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT).spans(text);
            let all = RuleSet::ALL.spans(text);
            assert!(
                spans_cover(&extended, &basic),
                "extended unmasked basic on {text:?}: {basic:?} -> {extended:?}"
            );
            assert!(
                spans_cover(&strict, &extended),
                "strict unmasked extended on {text:?}: {extended:?} -> {strict:?}"
            );
            assert!(
                spans_cover(&all, &strict),
                "all unmasked strict on {text:?}: {strict:?} -> {all:?}"
            );
        }
    }

    #[test]
    fn non_strict_unknown_scheme_arm_keeps_cross_lane_anchors_and_strict_subsumption() {
        assert_fixed_point(
            "X-Authorization: SSWS tok123",
            RuleSet::DEFAULT,
            "X-Authorization: SSWS ***",
        );
        assert_fixed_point(
            "X-Authorization: SSWS tok123",
            RuleSet::ALL,
            "X-Authorization: SSWS ***",
        );
        assert_fixed_point(
            "X-Authorization: AbcdefGhijKlmnop status=200",
            RuleSet::DEFAULT,
            "X-Authorization: ***",
        );
        assert_fixed_point(
            "X-Authorization: AbcdefGhijKlmnop status=200",
            RuleSet::ALL,
            "X-Authorization: ***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: SSWS tok123",
            RuleSet::DEFAULT,
            "Authorization: Bearer X-Authorization: SSWS ***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: SSWS tok123",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret",
            RuleSet::DEFAULT,
            "Authorization: Bearer X-Authorization: ***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "Authorization: CustomScheme X-Authorization: CustomScheme k1, k2",
            RuleSet::ALL,
            "Authorization: ***, ***",
        );
    }

    #[test]
    fn non_strict_unknown_scheme_masks_escaped_tab_credentials() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            assert_fixed_point(
                r"Authorization: SSWS\ttok123",
                rules,
                r"Authorization: SSWS\t***",
            );
            assert_fixed_point(
                r#"{"Authorization": "SSWS\ttok123"}"#,
                rules,
                r#"{"Authorization": "SSWS\t***"}"#,
            );
            assert_unchanged(r"Authorization: SSWS\ntok123", rules);
        }
    }

    #[test]
    fn non_strict_auth_headers_mask_unknown_scheme_credentials_while_preserving_prose() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                ("Authorization: SSWS tok123", "Authorization: SSWS ***"),
                (
                    "Authorization: CustomScheme tok123",
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Proxy-Authorization: SSWS tok123",
                    "Proxy-Authorization: SSWS ***",
                ),
                (
                    "?authorization=SSWS tok123&next=1",
                    "?authorization=SSWS ***&next=1",
                ),
                (
                    r#"{"authorization": ["SSWS tok123", "CustomScheme k1, k2"], "user": "ada"}"#,
                    r#"{"authorization": ["SSWS ***", "CustomScheme ***"], "user": "ada"}"#,
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
            for benign in [
                "authorization: failed",
                "Authorization: unable to authenticate",
                "Bearer expired",
            ] {
                assert_unchanged(benign, rules);
            }
        }
    }

    #[test]
    fn ambiguous_unknown_scheme_quoted_auth_param_masks_whole_value() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: CustomSchemeSignature token="SECRETMARK42""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: AbcdefGhijKlmnop token="SECRETMARK42""#,
                    "Authorization: ***",
                ),
                (
                    "Authorization: CustomSchemeSignature token='SECRETMARK42'",
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: CustomSchemeSignature token=\"SECRETMARK42\""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: CustomSchemeSignature token= "SECRETMARK42""#,
                    "Authorization: ***",
                ),
                (
                    r#"?authorization=AbcdefGhijKlmnop token="SECRETMARK42"&next=1"#,
                    "?authorization=***&next=1",
                ),
                (
                    r#"authorization=AbcdefGhijKlmnop token="SECRETMARK42""#,
                    "authorization=***",
                ),
            ] {
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert!(
                    !got.contains("SECRETMARK42"),
                    "{rules:?} exposed canary on {text:?}: {got:?}"
                );
            }
        }
        for rules in [RuleSet::AUTH_HEADERS, RuleSet::DEFAULT] {
            let text = r#"X-Authorization: CustomSchemeSignature token="SECRETMARK42""#;
            let got = scrub(text, rules);
            assert_eq!(got, "X-Authorization: ***", "{rules:?} on {text:?}");
            assert!(
                !got.contains("SECRETMARK42"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
        }
    }

    #[test]
    fn unknown_scheme_quoted_auth_param_amp_chain_masks_second_credential() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: SharedAccessSignature sr="ns"&sig="SECRETMARK42""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: AbcdefGhijKlmnop sr="ns"&sig="SECRETMARK42""#,
                    "Authorization: ***",
                ),
            ] {
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert!(
                    !got.contains("SECRETMARK42"),
                    "{rules:?} exposed canary on {text:?}: {got:?}"
                );
            }
        }
        for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
            let text = r#"Authorization: CustomScheme sr="ns"&sig="SECRETMARK42""#;
            let got = scrub(text, rules);
            assert_eq!(
                got, "Authorization: CustomScheme ***",
                "{rules:?} on {text:?}"
            );
            assert!(
                !got.contains("SECRETMARK42"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
        }
    }

    #[test]
    fn ambiguous_unknown_scheme_preserves_chained_markers_and_correlation_tokens() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    "Authorization: AbcdefGhijKlmnop *** ***",
                    "Authorization: *** *** ***",
                ),
                (
                    "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1 Bearer~2cfeea2142b1",
                    "Authorization: *** Bearer~2cfeea2142b1 Bearer~2cfeea2142b1",
                ),
                (
                    r#"{"Authorization": "AbcdefGhijKlmnop *** ***"}"#,
                    r#"{"Authorization": "*** *** ***"}"#,
                ),
                ("Authorization: SSWS *** ***", "Authorization: SSWS *** ***"),
            ] {
                assert_fixed_point(text, rules, want);
            }
        }
    }

    #[test]
    fn unknown_scheme_quoted_and_comma_list_credentials_preserve_status_diagnostics() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: CustomScheme "tok123" :: 401"#,
                    "Authorization: CustomScheme *** :: 401",
                ),
                (
                    "Authorization: CustomScheme public-a, tok123 :: 401",
                    "Authorization: CustomScheme *** :: 401",
                ),
                (
                    r#"Authorization: CustomSchemeSignature "tok123" :: 401"#,
                    "Authorization: *** :: 401",
                ),
                (
                    "Authorization: CustomSchemeSignature public-a, tok123 :: 401",
                    "Authorization: *** :: 401",
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
        }
    }

    #[test]
    fn unknown_scheme_status_tails_stop_cleanly_and_fail_closed_on_live_material() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: CustomSchemeSignature tok123 "SECRETMARK42""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: CustomSchemeSignature token="tok123" :: 401"#,
                    "Authorization: *** :: 401",
                ),
                (
                    r#"Authorization: CustomSchemeSignature tok123 :: 401, SECRETMARK42"#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: CustomScheme "tok123" :: 999"#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme "tok123" :: 401 "SECRETMARK42""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme "tok123" :: 401, retrying"#,
                    "Authorization: CustomScheme *** :: 401, retrying",
                ),
                (
                    "Authorization: CustomScheme public-a, tok123 :: 401; retrying",
                    "Authorization: CustomScheme *** :: 401; retrying",
                ),
                (
                    r#"(Authorization: CustomSchemeSignature "tok123" :: 401)"#,
                    "(Authorization: *** :: 401)",
                ),
                (
                    r#"Authorization: CustomScheme "tok123 :: 401""#,
                    "Authorization: CustomScheme ***",
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT] {
            for (text, want) in [
                (
                    r#"Authorization: CustomScheme "tok123" :: 401"#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: CustomSchemeSignature "tok123" :: 401"#,
                    "Authorization: ***",
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
        }
    }

    #[test]
    fn auth_param_amp_chains_mask_across_known_unknown_and_wrapped_frames() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: Digest sr="ns"&sig="SECRETMARK42""#,
                    "Authorization: Digest ***",
                ),
                (
                    r#"Authorization: Digest username="alice" & response="SECRETMARK42""#,
                    "Authorization: Digest ***",
                ),
                (
                    r#"Authorization: Digest sr=ns&sig = "SECRETMARK42""#,
                    "Authorization: Digest ***",
                ),
                (
                    r#"Authorization: Digest sr=ns&sig = "SECRETMARK42" status=200"#,
                    "Authorization: Digest *** status=200",
                ),
                (
                    r#"Authorization: Digest sr=ns&sig "SECRETMARK42""#,
                    "Authorization: Digest ***",
                ),
                (
                    r#"Authorization: CustomScheme sr="ns" & sig="SECRETMARK42""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme sr=ns&sig = "SECRETMARK42""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme sr=ns&sig = "SECRETMARK42" status=200"#,
                    "Authorization: CustomScheme *** status=200",
                ),
                (
                    r#"Authorization: CustomScheme sr="ns" &sig="SECRETMARK42""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"{"msg": "failed Authorization: CustomScheme sr=\"ns\"&sig=\"SECRETMARK42\"", "ok": 1}"#,
                    r#"{"msg": "failed Authorization: CustomScheme ***", "ok": 1}"#,
                ),
            ] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(once.as_ref(), want, "one round: {rules:?} on {text:?}");
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert!(
                    !got.contains("SECRETMARK42"),
                    "{rules:?} exposed canary on {text:?}: {got:?}"
                );
            }
        }
        for (text, rules, want) in [
            (
                r#"Authorization: Digest sr="ns"&sig="SECRETMARK42""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: CustomScheme sr="ns"&sig="SECRETMARK42""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: Digest sr=ns&sig = "SECRETMARK42""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest sr=ns&sig = "SECRETMARK42" status=200"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest *** status=200",
            ),
            (
                r#"Authorization: Digest sr=ns&sig "SECRETMARK42""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization=Bearer token="raw-secret"&status=200"#,
                RuleSet::AUTH_HEADERS,
                "Authorization=Bearer ***&status=200",
            ),
            (
                r#"Authorization: Bearer "secret"&tenant=acme"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                "Authorization: CustomScheme abc&",
                RuleSet::ALL,
                "Authorization: ***&",
            ),
            (
                "Authorization: Digest token=abc&",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Digest token=abc& next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: CustomScheme sr="ns"&"#,
                RuleSet::AUTH_HEADERS,
                "Authorization: CustomScheme ***&",
            ),
            (
                "Authorization: Bearer Token &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS,
                "Authorization: Bearer *** &mac=TOPSECRET123",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, rules).as_ref(),
                want,
                "one round: {rules:?} on {text:?}"
            );
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn preserved_token_chains_guard_mixed_live_material_across_frames() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    "Authorization: AbcdefGhijKlmnop *** SECRETMARK42",
                    "Authorization: ***",
                ),
                (
                    r#"{"Authorization": "AbcdefGhijKlmnop *** SECRETMARK42"}"#,
                    r#"{"Authorization": "***"}"#,
                ),
                (
                    r#"{"authorization": ["AbcdefGhijKlmnop *** ***"]}"#,
                    r#"{"authorization": ["*** *** ***"]}"#,
                ),
                (
                    r#"{"authorization": ["AbcdefGhijKlmnop *** SECRETMARK42"]}"#,
                    r#"{"authorization": ["***"]}"#,
                ),
                (
                    "Authorization: SSWS *** SECRETMARK42",
                    "Authorization: SSWS ***",
                ),
                (
                    r"Authorization: AbcdefGhijKlmnop ***\tSECRETALPHA123",
                    "Authorization: ***",
                ),
                (
                    r"Authorization: SSWS ***\tSECRETALPHA123",
                    "Authorization: SSWS ***",
                ),
                (
                    r#"{"authorization": ["AbcdefGhijKlmnop ***\tSECRETALPHA123"]}"#,
                    r#"{"authorization": ["***"]}"#,
                ),
                (
                    r#"{"authorization": ["SSWS ***\tSECRETALPHA123"]}"#,
                    r#"{"authorization": ["SSWS ***"]}"#,
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
        }
    }

    #[test]
    fn unknown_scheme_eligibility_keeps_strict_and_non_strict_lane_policies() {
        assert_unchanged(
            "Authorization: 123tok tok123 status=200",
            RuleSet::AUTH_HEADERS,
        );
        assert_fixed_point(
            "Authorization: 123tok tok123 status=200",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: *** status=200",
        );
        assert_unchanged(
            "Authorization: 123tok\ttok123 status=200",
            RuleSet::AUTH_HEADERS,
        );
        assert_fixed_point(
            "Authorization: 123tok\ttok123 status=200",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: *** status=200",
        );
        assert_fixed_point(
            r"Authorization: SSWS\ttok123",
            RuleSet::AUTH_HEADERS,
            r"Authorization: SSWS\t***",
        );
        assert_fixed_point(
            r"Authorization: SSWS\ttok123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        );
        for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
            assert_fixed_point(
                r#"{"authorization": ["SSWS\ttok123"]}"#,
                rules,
                r#"{"authorization": ["SSWS\t***"]}"#,
            );
        }
    }

    #[test]
    fn unknown_scheme_logfmt_tails_do_not_hide_live_credentials() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: CustomScheme tok123 status=200 "SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme tok123 status=200,"SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme tok123 status=200"SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme tok123 status=&SECRETBETA123",
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme tok123 note=\"alpha\",SECRETMARK42"#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme "tok123" status=200 "SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme token=SECRETMARK42 status=200 "SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomSchemeSignature "tok123" status=200 "SECRETBETA123""#,
                    "Authorization: ***",
                ),
                (
                    r#"Authorization: SSWS *** status=200 "SECRETBETA123""#,
                    "Authorization: SSWS ***",
                ),
                (
                    r#"Authorization: AbcdefGhijKlmnop *** status=200 "SECRETBETA123""#,
                    "Authorization: ***",
                ),
                (
                    r#"{"authorization": ["CustomScheme token=SECRETMARK42 status=200 \"SECRETBETA123\""]}"#,
                    r#"{"authorization": ["CustomScheme ***"]}"#,
                ),
                (
                    r#"{"authorization": ["SSWS *** status=200 \"SECRETBETA123\""]}"#,
                    r#"{"authorization": ["SSWS ***"]}"#,
                ),
                (
                    "Authorization: CustomScheme tok123 status=200 request_id=abc",
                    "Authorization: CustomScheme *** status=200 request_id=abc",
                ),
                (
                    r#"Authorization: CustomScheme tok123 status=200,note="alpha,beta""#,
                    r#"Authorization: CustomScheme *** status=200,note="alpha,beta""#,
                ),
            ] {
                assert_fixed_point(text, rules, want);
                let once = scrub_log_text_once(text, rules);
                assert_eq!(once.as_ref(), want, "one round: {rules:?} on {text:?}");
                assert!(
                    !once.contains("SECRETBETA123"),
                    "{rules:?} exposed a field-hidden credential on {text:?}: {once:?}"
                );
            }
        }
    }

    #[test]
    fn unknown_scheme_preserved_chains_accept_escaped_horizontal_whitespace() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r"Authorization: AbcdefGhijKlmnop ***\t***",
                    r"Authorization: *** ***\t***",
                ),
                (
                    r"Authorization: SSWS ***\t***",
                    r"Authorization: SSWS ***\t***",
                ),
                (
                    r#"{"Authorization": "AbcdefGhijKlmnop ***\t***"}"#,
                    r#"{"Authorization": "*** ***\t***"}"#,
                ),
                (
                    r#"{"authorization": ["AbcdefGhijKlmnop ***\t***"]}"#,
                    r#"{"authorization": ["*** ***\t***"]}"#,
                ),
            ] {
                assert_fixed_point(text, rules, want);
                assert_eq!(
                    scrub_log_text_once(text, rules).as_ref(),
                    want,
                    "one round: {rules:?} on {text:?}"
                );
            }
        }
    }

    #[test]
    fn unknown_scheme_auth_param_suffixes_fail_closed_on_live_credentials() {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            for (text, want) in [
                (
                    r#"Authorization: CustomScheme token=SECRETMARK42 "SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme token="SECRETMARK42" :: 401 "SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme Bearer token=SECRETMARK42 "SECRETBETA123""#,
                    "Authorization: CustomScheme ***",
                ),
                (
                    "Authorization: CustomScheme token=SECRETMARK42 :: 999",
                    "Authorization: CustomScheme ***",
                ),
                (
                    r#"Authorization: CustomScheme token="SECRETMARK42" :: 401"#,
                    "Authorization: CustomScheme *** :: 401",
                ),
            ] {
                assert_fixed_point(text, rules, want);
                let once = scrub_log_text_once(text, rules);
                assert_eq!(once.as_ref(), want, "one round: {rules:?} on {text:?}");
                assert!(
                    !once.contains("SECRETBETA123"),
                    "{rules:?} exposed a second credential on {text:?}: {once:?}"
                );
            }
        }
    }

    #[test]
    fn allowlist_companion_spans_keep_merge_order_and_subtract_exempt_regions() {
        let rules =
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::AUTH_HEADERS_STRICT;
        let text = "Authorization: Bearer ::401::,::";
        let mut allow = allowlist(text, &[], &["::401::,::"]);
        let spans = rules.spans_with_allowlist(
            text,
            Some(&mut allow),
            PreservedAnchors::default(),
            false,
            false,
        );
        assert_eq!(spans.auth_companion, vec![(22, 32), (22, 29)]);
        assert!(
            spans
                .auth_companion
                .windows(2)
                .all(|window| merge_span_cmp(window[0], window[1]).is_lt())
        );
        let mut companion_index = 0usize;
        for &span in &spans.spans {
            if spans.auth_companion.get(companion_index) == Some(&span) {
                companion_index += 1;
            }
        }
        assert_eq!(companion_index, spans.auth_companion.len());

        let text = "Authorization: CustomScheme public-a, secret-b, public-c";
        let mut allow = allowlist(text, &[], &["CustomScheme public-", "public-"]);
        let spans = rules.spans_with_allowlist(
            text,
            Some(&mut allow),
            PreservedAnchors::default(),
            false,
            false,
        );
        assert_eq!(spans.exempt_regions, vec![(15, 36), (48, 56)]);
        assert_eq!(spans.auth_companion, vec![(38, 48)]);
        assert_provenance_is_ordered_subset(&spans);

        let text = "Authorization: AbcdefGhijKlmnop public-a, secret-b";
        let mut allow = allowlist(text, &[], &["AbcdefGhijKlmnop public-"]);
        let spans = rules.spans_with_allowlist(
            text,
            Some(&mut allow),
            PreservedAnchors::default(),
            false,
            false,
        );
        assert_eq!(spans.spans, vec![(42, 50)]);
        assert_eq!(spans.auth_companion, vec![(42, 50)]);
        assert_eq!(spans.strict_auth, vec![(42, 50)]);
        assert_provenance_is_ordered_subset(&spans);
    }

    fn assert_provenance_is_ordered_subset(spans: &RuleSpans) {
        for lineage in [
            &spans.strict_auth,
            &spans.auth_companion,
            &spans.api_key_owner,
            &spans.api_key_query_fallback,
            &spans.anchor_aware,
            &spans.quoted_containers,
        ] {
            assert!(
                lineage
                    .windows(2)
                    .all(|window| merge_span_cmp(window[0], window[1]).is_lt()),
                "provenance list is not strictly ordered: {lineage:?}"
            );
            let mut index = 0usize;
            for &span in &spans.spans {
                if lineage.get(index) == Some(&span) {
                    index += 1;
                }
            }
            assert_eq!(
                index,
                lineage.len(),
                "provenance {lineage:?} is not an ordered subset of {:?}",
                spans.spans
            );
        }
    }

    #[test]
    fn frame_ownership_masks_glued_adjacent_wrappers_in_every_owning_lane() {
        let auth = "\"Authorization: \"CustomScheme SECRETALPHA123\"";
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ] {
            assert_fixed_point(auth, rules, "\"Authorization: \"CustomScheme ***\"");
            assert_eq!(rules.spans(auth), vec![(30, 44)]);
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_fixed_point(auth, rules, "\"Authorization: ***\"");
            assert_eq!(rules.spans(auth), vec![(16, 44)]);
        }
        let basic = "\"Authorization: \"Basic SECRETALPHA123\"";
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::ALL,
        ] {
            assert_fixed_point(basic, rules, "\"Authorization: \"Basic ***\"");
            assert_eq!(rules.spans(basic), vec![(23, 37)]);
        }
        let x_auth = "\"X-Authorization: \"CustomScheme SECRETALPHA123\"";
        for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS, RuleSet::ALL] {
            assert_fixed_point(x_auth, rules, "\"X-Authorization: \"CustomScheme ***\"");
            assert_eq!(rules.spans(x_auth), vec![(32, 46)]);
        }
        for rules in [RuleSet::AUTH_HEADERS_EXTENDED, RuleSet::AUTH_HEADERS_STRICT] {
            assert_unchanged(x_auth, rules);
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_fixed_point(
                "\"Authorization: \"CustomScheme SECRETALPHA123\"",
                rules,
                "\"Authorization: ***\"",
            );
        }
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::ALL,
        ] {
            assert_unchanged("{\"msg\": \"Authorization: \"}", rules);
            assert_unchanged("{\"msg\": \"Authorization: \"} Basic secret123", rules);
        }
    }

    #[test]
    fn frame_ownership_masks_plain_wrapper_escaped_value_quotes() {
        let auth = "{\"msg\": \"Authorization: \\\"CustomScheme SECRET123\\\"\"}";
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ] {
            assert_fixed_point(
                auth,
                rules,
                "{\"msg\": \"Authorization: \\\"CustomScheme ***\\\"\"}",
            );
            assert_eq!(rules.spans(auth), vec![(39, 48)]);
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_fixed_point(auth, rules, "{\"msg\": \"Authorization: \\\"***\\\"\"}");
            assert_eq!(rules.spans(auth), vec![(26, 48)]);
        }
        let x_auth = "{\"msg\": \"X-Authorization: \\\"CustomScheme SECRET123\\\"\"}";
        for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS, RuleSet::ALL] {
            assert_fixed_point(
                x_auth,
                rules,
                "{\"msg\": \"X-Authorization: \\\"CustomScheme ***\\\"\"}",
            );
            assert_eq!(rules.spans(x_auth), vec![(41, 50)]);
        }
        for rules in [RuleSet::AUTH_HEADERS_EXTENDED, RuleSet::AUTH_HEADERS_STRICT] {
            assert_unchanged(x_auth, rules);
        }
        let canonical = "{\"msg\": \"Authorization: CustomScheme SECRET123\"}";
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ] {
            assert_fixed_point(
                canonical,
                rules,
                "{\"msg\": \"Authorization: CustomScheme ***\"}",
            );
            assert_eq!(rules.spans(canonical), vec![(37, 46)]);
        }
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_fixed_point(canonical, rules, "{\"msg\": \"Authorization: ***\"}");
            assert_eq!(rules.spans(canonical), vec![(24, 46)]);
        }
        // Known escaped-wrapper frames are reconciled: extended now masks,
        // and strict preserves the escaped opener and scheme.
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::ALL,
        ] {
            assert_fixed_point(
                "{\"msg\": \"Authorization: \\\"Bearer SECRET123\\\"\"}",
                rules,
                "{\"msg\": \"Authorization: \\\"Bearer ***\"}",
            );
        }
    }

    #[test]
    fn legacy_effective_name_start_stops_before_literal_escape_letters() {
        for (text, default_want, encoded_want, strict_want, all_want) in [
            (
                "\\nAuthorization: CustomScheme SECRETALPHA123",
                "\\nAuthorization: CustomScheme ***",
                "\\nAuthorization: CustomScheme ***",
                "\\nAuthorization: ***",
                "\\nAuthorization: ***",
            ),
            (
                "\\rX-Authorization: CustomScheme SECRETALPHA123",
                "\\rX-Authorization: CustomScheme ***",
                "\\rX-Authorization: CustomScheme SECRETALPHA123",
                "\\rX-Authorization: CustomScheme SECRETALPHA123",
                "\\rX-Authorization: CustomScheme ***",
            ),
            (
                "\\tProxy-Authorization: CustomScheme SECRETALPHA123",
                "\\tProxy-Authorization: CustomScheme ***",
                "\\tProxy-Authorization: CustomScheme ***",
                "\\tProxy-Authorization: ***",
                "\\tProxy-Authorization: ***",
            ),
        ] {
            for (rules, want) in [
                (RuleSet::DEFAULT, default_want),
                (RuleSet::AUTH_HEADERS, default_want),
                (RuleSet::AUTH_HEADERS_EXTENDED, encoded_want),
                (RuleSet::AUTH_HEADERS_STRICT, strict_want),
                (RuleSet::ALL, all_want),
            ] {
                let got = scrub(text, rules);
                assert_eq!(got, want, "{rules:?} on {text:?}");
                assert_eq!(scrub(&got, rules), got);
            }
        }
        assert_eq!(legacy_effective_name_start(b"X-Authorization", 2), 0);
        assert_eq!(legacy_effective_name_start(b"\\nAuthorization", 2), 2);
        assert_eq!(legacy_effective_name_start(b"\\\\nAuthorization", 3), 2);
    }

    #[test]
    fn strict_frame_ownership_includes_quotes_and_redacted_frames() {
        let text = "X-Authorization: CustomScheme \"Authorization\": \"SECRETALPHA123\"";
        let mut frames = StrictFrameBuf::new();
        let mut candidates = Vec::new();
        let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            text,
            &mut frames,
            &mut candidates,
            all_anchors(),
        );
        assert_eq!(edits, vec![(48, 62)]);
        assert_eq!(frames.as_slice(), &[(30, 63)]);
        assert_eq!(candidates.as_slice(), &[(30, 63)]);

        for redacted in [
            "X-Authorization: CustomScheme \"Authorization\": \"***\"",
            "X-Authorization: Basic \"Authorization\": \"***\"",
        ] {
            let mut frames = StrictFrameBuf::new();
            let mut candidates = Vec::new();
            let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
                redacted,
                &mut frames,
                &mut candidates,
                all_anchors(),
            );
            assert!(edits.is_empty());
            let owned_start = redacted.find("\"Authorization\"").expect("nested quote");
            assert_eq!(frames.as_slice(), &[(owned_start, redacted.len())]);
            assert!(candidates.is_empty());
        }
        for fixed in [
            text,
            "X-Authorization: CustomScheme \"Authorization\": \"***\"",
            "\"X-Authorization: CustomScheme \"Authorization\": \"SECRETALPHA123\"\"",
        ] {
            for rules in [
                RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
                RuleSet::ALL,
            ] {
                let out = scrub(fixed, rules);
                assert!(!out.contains("SECRETALPHA123"), "{rules:?} on {fixed:?}");
                assert_eq!(scrub(&out, rules), out);
                assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
            }
        }
    }

    #[test]
    fn anchor_protection_includes_quote_frames_and_keeps_prefix_walk() {
        assert_eq!(
            anchor_protect_start_known_anchor("\"Authorization: x", 1),
            0
        );
        assert_eq!(
            anchor_protect_start_known_anchor("\\\"Authorization: x", 2),
            0
        );
        assert_eq!(
            anchor_protect_start_known_anchor("X \"Authorization: x", 3),
            2
        );
        let text = "Outer: payload \"X-Authorization\": \"Bearer secret123\" tail";
        let start = text.find("payload").expect("payload present");
        let anchors = PreservedAnchors {
            auth_legacy: true,
            auth_strict: true,
            ..PreservedAnchors::default()
        };
        let mut memo = AnchorScanMemo::default();
        let clamped = anchor_prefix_end(text, start, text.len(), anchors, false, &mut memo)
            .expect("payload prefix clamps");
        assert_eq!(
            clamped,
            text.find("\"X-Authorization\"")
                .expect("anchor quote present")
        );
    }

    #[test]
    fn strict_frame_owned_bounds_skip_a_shared_quote_with_the_next_header() {
        let text = "\"Authorization: ***\"Authorization: ***\"Authorization: ***\" ";
        let mut frames = StrictFrameBuf::new();
        let mut candidates = Vec::new();
        let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            text,
            &mut frames,
            &mut candidates,
            all_anchors(),
        );
        assert!(edits.is_empty());
        assert!(!frames.as_slice().is_empty());
        assert!(
            frames
                .as_slice()
                .windows(2)
                .all(|pair| pair[0].1 <= pair[1].0),
            "strict frames overlap: {:?}",
            frames.as_slice()
        );
    }

    #[test]
    fn truncated_escaped_wrapper_header_does_not_panic_or_mask() {
        let text = "\\'Authorization: ";
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ] {
            assert_fixed_point(text, rules, text);
        }
    }

    #[test]
    fn non_strict_unknown_scheme_masks_tail_after_empty_wrapper_credential() {
        let text = "\\\\\"Authorization: CustomScheme \"secret\"\"";
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED,
        ] {
            assert_fixed_point(text, rules, "\\\\\"Authorization: CustomScheme ***\"");
        }
        assert_fixed_point(
            text,
            RuleSet::AUTH_HEADERS_STRICT,
            "\\\\\"Authorization: ***\"",
        );
    }

    #[test]
    fn non_strict_unknown_scheme_remains_monotonic_across_reconciled_frames() {
        fn spans_cover(upper: &[(usize, usize)], lower: &[(usize, usize)]) -> bool {
            lower.iter().all(|&(start, end)| {
                upper
                    .iter()
                    .any(|&(u_start, u_end)| u_start <= start && end <= u_end)
            })
        }
        for text in [
            "\"Authorization: \"CustomScheme SECRETALPHA123\"",
            "\"X-Authorization: \"CustomScheme SECRETALPHA123\"",
            "{\"msg\": \"Authorization: \\\"CustomScheme SECRET123\\\"\"}",
            "{\"msg\": \"X-Authorization: \\\"CustomScheme SECRET123\\\"\"}",
        ] {
            let basic = RuleSet::AUTH_HEADERS.spans(text);
            let extended = (RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED).spans(text);
            let strict = (RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT).spans(text);
            let all = RuleSet::ALL.spans(text);
            assert!(
                spans_cover(&extended, &basic),
                "extended unmasked basic on {text:?}: {basic:?} -> {extended:?}"
            );
            assert!(
                spans_cover(&strict, &extended),
                "strict unmasked extended on {text:?}: {extended:?} -> {strict:?}"
            );
            assert!(
                spans_cover(&all, &strict),
                "all unmasked strict on {text:?}: {strict:?} -> {all:?}"
            );
        }
    }
}

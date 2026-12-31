//! Log-rule selection bit set, rule table, and per-pass lane plan types.

pub use super::names::AUTH_HEADER_SCHEMES;

/// Define one log rule in the canonical rule table. Every public spelling of
/// a log rule (its `RuleSet` bit constant, its `LogRule` variant, its name,
/// its default/opt-in membership, and the preset/name lookups) derives from
/// this single table.
macro_rules! define_log_rules {
    (
        default_count = $default_count:literal,
        default: [
            $( ( $(#[$dmeta:meta])* $dv:ident => ($dc:ident, $db:expr, $dname:literal) ) ),* $(,)?
        ],
        opt_in: [
            $( ( $(#[$ometa:meta])* $ov:ident => ($oc:ident, $ob:expr, $oname:literal) ) ),* $(,)?
        ],
    ) => {
        impl RuleSet {
            $( $(#[$dmeta])* pub const $dc: Self = Self($db); )*
            $( $(#[$ometa])* pub const $oc: Self = Self($ob); )*
            /// `rules=None` / `LOG_RULES_DEFAULT`: the eleven high-precision rules.
            pub const DEFAULT: Self = Self($(Self::$dc.0)|*);
            /// `LOG_RULES_ALL`: the default plus the nine opt-in lanes (truncated
            /// PEM, full and passwordless userinfo, bare and strict bare bearer, bare
            /// query credentials, and the extended, strict, and api-key header
            /// grammars).
            pub const ALL: Self = Self($(Self::$dc.0)|* $(| Self::$oc.0)*);

            /// The single-rule selection one [`LogRule`] names: the per-rule view of
            /// the bit set the bindings' `rules=` parsers read.
            pub(crate) fn from_rule(rule: LogRule) -> Self {
                match rule {
                    $( LogRule::$dv => Self::$dc, )*
                    $( LogRule::$ov => Self::$oc, )*
                }
            }
        }

        /// One log rule by identity: the per-rule view of [`RuleSet`]. The chain
        /// folds a selection of these into one ordered pass sequence, and a
        /// `CompiledRedactor` `builtin` rule names one of them to get the byte
        /// spans it would redact. [`ALL`](Self::ALL) is index-aligned with
        /// [`LOG_RULES_ALL_NAMES`], so a name parse and the error message's
        /// accepted set cannot drift.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum LogRule {
            $( $dv, )*
            $( $ov, )*
        }

        impl LogRule {
            /// Every rule, in name order: the index-aligned twin of
            /// [`LOG_RULES_ALL_NAMES`], so a name parse cannot drift from the
            /// published tuple. Exposed as `&[LogRule]` rather than a fixed-size array
            /// so extending the rule set is not a breaking Rust change.
            pub const ALL: &[LogRule] = &[
                $( LogRule::$dv, )*
                $( LogRule::$ov, )*
            ];

            /// The rule one of [`LOG_RULES_ALL_NAMES`] names.
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $( $dname => Some(Self::$dv), )*
                    $( $oname => Some(Self::$ov), )*
                    _ => None,
                }
            }
        }

        /// The `LOG_RULES_DEFAULT` tuple: the eleven high-precision rules, in
        /// canonical pass order (the extended query key set rides in the single
        /// conninfo pass after the protocol rules). The `rules=` error message
        /// prints [`LOG_RULES_ALL_NAMES`], which is this tuple plus the opt-in
        /// lanes, so the accepted set a caller sees is the same order the docs use.
        pub const LOG_RULES_DEFAULT_NAMES: [&str; $default_count] = [
            $( $dname, )*
        ];

        /// The `LOG_RULES_ALL` tuple: the default rules plus the nine opt-in lanes,
        /// appended after them so
        /// `LOG_RULES_ALL_NAMES[..LOG_RULES_DEFAULT_NAMES.len()]` stays the default
        /// tuple. Exposed as `&[&str]` rather than a fixed-size array so extending the
        /// rule set is not a breaking Rust change.
        pub const LOG_RULES_ALL_NAMES: &[&str] = &[
            $( $dname, )*
            $( $oname, )*
        ];
    };
}

/// The selected rules, as a bit set. Construction is the py layer's
/// (name parsing and validation happen under the GIL); the core only
/// consults membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleSet(pub(super) u32);

define_log_rules! {
    default_count = 11,
    default: [
        (
            /// Mask `scheme://user:password@host` userinfo passwords.
            UriUserinfo => (URI_USERINFO, 1 << 1, "uri_userinfo")
        ),
        (
            /// Drop PostgreSQL DETAIL lines (both spellings of the separator).
            PgDetailLines => (PG_DETAIL_LINES, 1, "pg_detail_lines")
        ),
        (
            /// Mask `Authorization:` credentials (raw, JSON/repr quoted, or
            /// escaped) and guarded standalone `Bearer`/`Token`/`Basic`
            /// credentials.
            AuthHeaders => (AUTH_HEADERS, 1 << 6, "auth_headers")
        ),
        (
            /// Mask HTTP `Cookie` and `Set-Cookie` header values whole (raw,
            /// JSON/repr quoted, escaped, or wrapper-quoted), guarded on a leading
            /// RFC 6265 `<cookie-name>=` token.
            CookieHeaders => (COOKIE_HEADERS, 1 << 11, "cookie_headers")
        ),
        (
            /// Mask the OAuth credential parameters (`access_token`,
            /// `refresh_token`, `id_token`, `client_secret`, `client_assertion` and
            /// their camelCase spellings), backslash escapes included.
            OauthTokens => (OAUTH_TOKENS, 1 << 7, "oauth_tokens")
        ),
        (
            /// Mask bare JWS compact tokens (two `eyJ`-led base64url segments
            /// plus a signature segment, dot-separated).
            JwtTokens => (JWT_TOKENS, 1 << 8, "jwt_tokens")
        ),
        (
            /// Mask presigned-URL signature parameters (`X-Amz-Signature`,
            /// `X-Amz-Security-Token`, `X-Goog-Signature`, `signature`, `sig`).
            PresignedUrlSigs => (PRESIGNED_URL_SIGS, 1 << 9, "presigned_url_sigs")
        ),
        (
            /// Mask shared credential query parameters (`[?&]`-anchored, the six
            /// shared credential names).
            UriQueryCreds => (URI_QUERY_CREDS, 1 << 2, "uri_query_creds")
        ),
        (
            /// Mask the EXTENDED credential-key set under the same `[?&]` anchor
            /// (the shared six plus the ops-standard query-parameter names; see
            /// the module docs for the set's sources and the new-name-not-
            /// parameter decision).
            UriQueryCredsExtended => (
                URI_QUERY_CREDS_EXTENDED,
                1 << 5,
                "uri_query_creds_extended"
            )
        ),
        (
            /// Mask shared credential conninfo keywords (libpq lookbehind-anchored;
            /// see the module docs: the two conninfo names select the two anchor
            /// grammars of ONE pass).
            LibpqConninfoCreds => (LIBPQ_CONNINFO_CREDS, 1 << 3, "libpq_conninfo_creds")
        ),
        (
            /// Mask secret-token material (the `secret_impl` high-precision
            /// grammars: AWS access keys, Slack tokens, Stripe keys, prefixed
            /// GitHub tokens and PATs, PEM private-key blocks and the
            /// major-service vendor grammars), each span spliced to `***`.
            SecretTokens => (SECRET_TOKENS, 1 << 4, "secret_tokens")
        ),
    ],
    opt_in: [
        (
            /// Mask a PEM BEGIN header whose matching END never arrives (opt-in:
            /// through end of text, the fail-closed direction).
            PemKeyTruncated => (PEM_KEY_TRUNCATED, 1 << 10, "pem_key_truncated")
        ),
        (
            /// Mask the whole userinfo segment of `scheme://userinfo@host`
            /// (`uri_userinfo`'s widest mode, covering passwordless authorities
            /// too).
            UriUserinfoFull => (URI_USERINFO_FULL, 1 << 12, "uri_userinfo_full")
        ),
        (
            /// Mask token-shaped bare `Bearer <token>` spans (opt-in: the wider
            /// shape `auth_headers`' bare-scheme guard deliberately spares).
            BareBearer => (BARE_BEARER, 1 << 13, "bare_bearer")
        ),
        (
            /// Mask the EXTENDED credential-key set at a byte-0, `?`, or `&` anchor
            /// (opt-in: `uri_query_creds_extended`'s wider anchor, so an index-0
            /// `key=`, `token=`, `auth=`, `pw=`, or `secret=` masks too).
            UriQueryCredsBare => (URI_QUERY_CREDS_BARE, 1 << 14, "uri_query_creds_bare")
        ),
        (
            /// Mask `Authorization`/`Proxy-Authorization` credentials under the known
            /// [`AUTH_HEADER_SCHEMES`] table, eligible unknown schemes, and the
            /// structural RFC 9110 §11.4 value grammar, including scheme-less opaque
            /// tokens (opt-in: `auth_headers`' wider header, scheme, and value set).
            AuthHeadersExtended => (AUTH_HEADERS_EXTENDED, 1 << 15, "auth_headers_extended")
        ),
        (
            /// Mask the userinfo of a passwordless `scheme://token@host` authority
            /// (opt-in: `uri_userinfo` masks only the password of a `user:password`
            /// authority).
            UriUserinfoPasswordless => (
                URI_USERINFO_PASSWORDLESS,
                1 << 16,
                "uri_userinfo_passwordless"
            )
        ),
        (
            /// Mask every non-empty `Authorization`/`Proxy-Authorization` value that
            /// the known scheme table does not vouch for, failing closed to the
            /// whole value (opt-in: `auth_headers_extended` spares a scheme-less
            /// value it cannot classify).
            AuthHeadersStrict => (AUTH_HEADERS_STRICT, 1 << 17, "auth_headers_strict")
        ),
        (
            /// Mask token-shaped bare `Bearer` runs whose only credential tell is
            /// their length and a single alphanumeric byte (opt-in: `bare_bearer`
            /// additionally requires one of its two shape guards).
            BareBearerStrict => (BARE_BEARER_STRICT, 1 << 18, "bare_bearer_strict")
        ),
        (
            /// Mask the values of the six `*api-key`/`api_key` header names (opt-in:
            /// no default rule frames those names).
            ApiKeyHeaders => (API_KEY_HEADERS, 1 << 19, "api_key_headers")
        ),
    ],
}

impl RuleSet {
    /// The empty selection: `rules=[]`, the identity.
    pub const EMPTY: Self = Self(0);

    pub(super) fn pg_detail_lines(self) -> bool {
        self.0 & Self::PG_DETAIL_LINES.0 != 0
    }

    pub(super) fn uri_userinfo(self) -> bool {
        self.0 & Self::URI_USERINFO.0 != 0
    }

    pub(super) fn uri_userinfo_full(self) -> bool {
        self.0 & Self::URI_USERINFO_FULL.0 != 0
    }

    pub(super) fn uri_query_creds(self) -> bool {
        self.0 & Self::URI_QUERY_CREDS.0 != 0
    }

    pub(super) fn uri_query_creds_extended(self) -> bool {
        self.0 & Self::URI_QUERY_CREDS_EXTENDED.0 != 0
    }

    pub(super) fn uri_query_creds_bare(self) -> bool {
        self.0 & Self::URI_QUERY_CREDS_BARE.0 != 0
    }

    pub(super) fn auth_headers_extended(self) -> bool {
        self.0 & Self::AUTH_HEADERS_EXTENDED.0 != 0
    }

    pub(super) fn auth_headers_strict(self) -> bool {
        self.0 & Self::AUTH_HEADERS_STRICT.0 != 0
    }

    pub(super) fn bare_bearer_strict(self) -> bool {
        self.0 & Self::BARE_BEARER_STRICT.0 != 0
    }

    pub(super) fn api_key_headers(self) -> bool {
        self.0 & Self::API_KEY_HEADERS.0 != 0
    }

    pub(super) fn uri_userinfo_passwordless(self) -> bool {
        self.0 & Self::URI_USERINFO_PASSWORDLESS.0 != 0
    }

    pub(super) fn libpq_conninfo_creds(self) -> bool {
        self.0 & Self::LIBPQ_CONNINFO_CREDS.0 != 0
    }

    pub(super) fn secret_tokens(self) -> bool {
        self.0 & Self::SECRET_TOKENS.0 != 0
    }

    pub(super) fn auth_headers(self) -> bool {
        self.0 & Self::AUTH_HEADERS.0 != 0
    }

    pub(super) fn bare_bearer(self) -> bool {
        self.0 & Self::BARE_BEARER.0 != 0
    }

    pub(super) fn cookie_headers(self) -> bool {
        self.0 & Self::COOKIE_HEADERS.0 != 0
    }

    pub(super) fn oauth_tokens(self) -> bool {
        self.0 & Self::OAUTH_TOKENS.0 != 0
    }

    pub(super) fn jwt_tokens(self) -> bool {
        self.0 & Self::JWT_TOKENS.0 != 0
    }

    pub(super) fn presigned_url_sigs(self) -> bool {
        self.0 & Self::PRESIGNED_URL_SIGS.0 != 0
    }

    pub(super) fn pem_key_truncated(self) -> bool {
        self.0 & Self::PEM_KEY_TRUNCATED.0 != 0
    }

    /// The rule set one of [`LOG_RULES_ALL_NAMES`] names, `None` for an
    /// unknown spelling. The name table lives on [`LogRule`], so the
    /// bindings' `rules=` parsers and the error message's accepted set read
    /// the same table as `LogRule::from_name`, and a new rule is one entry
    /// there.
    pub fn from_name(name: &str) -> Option<Self> {
        LogRule::from_name(name).map(Self::from_rule)
    }

    /// The preset one of the namespace-preset names (`"default"`, `"all"`)
    /// this namespace publishes, `None` for an unknown spelling: the `log:`
    /// builtin preset string's closed set.
    /// [`BuiltinRule::PRESET_SPECS`](crate::redactor_impl::BuiltinRule::PRESET_SPECS)
    /// is the namespaced list the bindings' refusal messages read.
    pub fn from_preset(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::DEFAULT),
            "all" => Some(Self::ALL),
            _ => None,
        }
    }
}

/// One fused selection's spans plus strict and basic/extended auth provenance.
/// The redactor uses those subsets to subsume companion candidates only after
/// each rule's own exemptions have run.
pub(crate) struct RuleSpans {
    pub(crate) spans: Vec<(usize, usize)>,
    pub(crate) strict_auth: Vec<(usize, usize)>,
    /// Strict-owned frames that produced a strict credential candidate. Both
    /// strict and companion candidates use these to resolve post-filter
    /// ownership without relying on span overlap.
    pub(crate) strict_candidate_frames: Vec<(usize, usize)>,
    /// Basic/extended auth spans that a same-stage strict survivor may
    /// subsume. Other lanes in the same builtin are deliberately excluded.
    pub(crate) auth_companion: Vec<(usize, usize)>,
    /// All `api_key_headers` spans, used to suppress conninfo fallbacks that
    /// overlap a surviving header-lane owner at the same or an earlier stage.
    pub(crate) api_key_owner: Vec<(usize, usize)>,
    /// Conninfo fallback spans emitted for a deferred `[?&]api_key=` value
    /// whose separate `api_key_headers` rule carries its own filters.
    pub(crate) api_key_query_fallback: Vec<(usize, usize)>,
    /// Whether every emitted span came from an anchor-aware lane.
    pub(crate) anchor_aware_all: bool,
    /// Anchor-aware lane spans when the selection mixes lanes.
    pub(crate) anchor_aware: Vec<(usize, usize)>,
    /// Cookie/OAuth spans whose scanner resolved a quoted or wrapper-quoted
    /// value frame.
    pub(crate) quoted_containers: Vec<(usize, usize)>,
    /// Prefix-exempt list elements preserved by this rule's allowlist, merged
    /// into disjoint ascending intervals. The redactor maps these to original
    /// stage coordinates so another lane of the same rule cannot mask a
    /// preserved list element when only one lane saw the enclosing header.
    pub(crate) exempt_regions: Vec<(usize, usize)>,
}

/// How an enclosing rule's allowlist judged one candidate span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllowMatch {
    None,
    Exact,
    Prefix,
}

impl AllowMatch {
    pub(crate) fn is_allowed(self) -> bool {
        self != Self::None
    }
}

/// One bare header value span whose walk crossed at least one RFC 9110 list
/// separator, indexing into [`BareListSpans::separators`]. Only a span with
/// recorded separators can be split by a prefix exemption; quoted frames,
/// `#auth-param` lists, known schemes, and frame-led bare values never record
/// separators and stay atomic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SplittableListSpan {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) sep_start: usize,
    pub(super) sep_end: usize,
    pub(super) query_field: bool,
}

/// Flat CSR storage of splittable bare list spans and the exact `(comma_pos,
/// next_elem_start)` separators their own walk crossed. Allocated only on the
/// allowlist cold path (`allow.is_some()` in [`RuleSet::spans_with_allowlist`]);
/// the normal hot path passes `None` and allocates nothing.
#[derive(Default)]
pub(super) struct BareListSpans {
    pub(super) spans: Vec<SplittableListSpan>,
    pub(super) separators: Vec<(usize, usize)>,
}

/// The resolved userinfo lane for a [`RuleSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserinfoLane {
    None,
    Full { retain_nested_password: bool },
    PasswordAndPasswordless,
    PasswordOnly,
    PasswordlessOnly,
}

/// Single-source-of-truth lane selection shared between
/// [`RuleSet::spans_with_allowlist`] and [`scrub_log_text_once`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FusedLanes {
    pub(super) userinfo: UserinfoLane,
    pub(super) pg_detail_lines: bool,
    pub(super) auth: AuthLanes,
    pub(super) cookie_headers: bool,
    pub(super) api_key_headers: bool,
    pub(super) oauth_tokens: bool,
    pub(super) jwt_tokens: bool,
    pub(super) presigned_url_sigs: bool,
    pub(super) query: QueryNames,
    pub(super) libpq_conninfo_creds: bool,
    pub(super) secret_rules: crate::secret_impl::SecretRules,
}

/// Owner-valid anchor families whose owning lane is active in the current
/// `RuleSet` or `CompiledRedactor`, so non-strict auth scanners preserve those
/// anchors instead of overwriting them and stranding the trailing credential.
///
/// Valid PEM private-key headers (`-----BEGIN PRIVATE KEY-----` /
/// `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`) are preserved unconditionally
/// (matching the existing value-start PEM guard) because the constant PEM
/// header label is never credential material.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PreservedAnchors {
    pub(crate) cookie: bool,
    pub(crate) oauth: bool,
    pub(crate) api_key: bool,
    pub(crate) auth_strict: bool,
    /// Extended auth headers are canonical-anchor owners for direct OAuth
    /// handoffs without becoming strict owners in the other auth lanes.
    pub(crate) auth_extended: bool,
    /// Legacy `auth_headers` header forms: hyphen-prefixed `*Authorization:`
    /// suffixes, CPython-IGNORECASE Unicode-folded header names, and
    /// `Authorization:` / `proxy_authorization:` / `=` frames carrying one of
    /// [`AUTH_SCHEMES`] (`Bearer`/`Token`/`Basic`), an eligible unknown scheme,
    /// or an already-redacted value.
    /// Enabled whenever `auth_headers` is active in the selection or compiled
    /// redactor. Strict and API-key lanes clear this flag and never delegate
    /// legacy auth headers; nested `Authorization`/`Proxy-Authorization`/
    /// `proxy_authorization` delegation gates strictly on `auth_strict`.
    pub(crate) auth_legacy: bool,
}

impl PreservedAnchors {
    pub(crate) fn any(self) -> bool {
        self.cookie
            || self.oauth
            || self.api_key
            || self.auth_strict
            || self.auth_extended
            || self.auth_legacy
    }

    /// Pack the six owner flags and the query-field context into one cache
    /// key, so memoized anchor verdicts and spans never leak across probes
    /// with different active owners.
    pub(crate) const fn cache_key(self, query_field: bool) -> u8 {
        (self.cookie as u8)
            | ((self.oauth as u8) << 1)
            | ((self.api_key as u8) << 2)
            | ((self.auth_strict as u8) << 3)
            | ((self.auth_extended as u8) << 4)
            | ((self.auth_legacy as u8) << 5)
            | ((query_field as u8) << 6)
    }

    /// The same active owners with the legacy auth-lane flag cleared, for
    /// strict and API-key lanes whose nested Authorization delegation gates on
    /// `auth_strict` only.
    pub(crate) const fn without_legacy(mut self) -> Self {
        self.auth_legacy = false;
        self
    }

    /// The active owners with strict auth delegation disabled, used when a
    /// companion lane must enumerate its own fallback inside strict frames.
    pub(crate) const fn without_strict(mut self) -> Self {
        self.auth_strict = false;
        self
    }
}

impl std::ops::BitOrAssign for PreservedAnchors {
    fn bitor_assign(&mut self, rhs: Self) {
        self.cookie |= rhs.cookie;
        self.oauth |= rhs.oauth;
        self.api_key |= rhs.api_key;
        self.auth_strict |= rhs.auth_strict;
        self.auth_extended |= rhs.auth_extended;
        self.auth_legacy |= rhs.auth_legacy;
    }
}

impl std::ops::BitOr for PreservedAnchors {
    type Output = Self;

    fn bitor(mut self, rhs: Self) -> Self {
        self |= rhs;
        self
    }
}

/// How the auth-header family resolves its header lanes: `auth_headers_strict`
/// completely subsumes `auth_headers_extended`, while `auth_headers` pairs with
/// it as a legacy complement outside strict-owned header frames. `bare_bearer`
/// and `bare_bearer_strict` remain independent lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AuthHeaderLane {
    None,
    /// `auth_headers` only.
    Basic,
    /// `auth_headers_extended`, optionally paired with `auth_headers`.
    Extended {
        with_auth_headers: bool,
    },
    /// `auth_headers_strict` (completely subsumes `auth_headers_extended`),
    /// optionally paired with `auth_headers`' strict-complement scan for
    /// standalone `Bearer`/`Token`/`Basic`, hyphen-prefixed `*Authorization:`
    /// (`X-Authorization:`), and Unicode-folded header names (`Authorİzation:`)
    /// outside strict-owned header frames.
    Strict {
        with_legacy_complement: bool,
    },
}

/// The resolved auth-header lanes plus the active owners whose anchors every
/// non-strict scanner preserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AuthLanes {
    pub(super) headers: AuthHeaderLane,
    pub(super) bare_bearer: bool,
    pub(super) bare_bearer_strict: bool,
    pub(super) anchors: PreservedAnchors,
}

impl AuthLanes {
    /// Whether the family runs at all this round.
    pub(super) fn any(self) -> bool {
        self.headers != AuthHeaderLane::None || self.bare_bearer || self.bare_bearer_strict
    }
}

/// The most span lists the auth family can contribute: strict values, legacy
/// complement, basic and extended strict-frame fallbacks, `bare_bearer`, and
/// `bare_bearer_strict`.
pub(super) const AUTH_LANE_CAPACITY: usize = 6;

impl std::ops::BitOrAssign for RuleSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitOr for RuleSet {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// Which name list and anchor the URI-query arm matches: `None` (the arm not
/// selected), `Shared` (`uri_query_creds`, the six shared credential names at
/// a `?`/`&` anchor), `Extended` (`uri_query_creds_extended`, the ops-standard
/// superset at the same anchor), or `BareExtended` (`uri_query_creds_bare`,
/// the extended set ALSO at byte 0, the un-anchored leading parameter of a
/// query-shaped log field such as `key=...`). The modes are ordered by width
/// and the widest selected one wins for the whole pass, so enabling a wider
/// lane can never re-expose what a narrower one scrubs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QueryNames {
    None,
    Shared,
    Extended,
    BareExtended,
}

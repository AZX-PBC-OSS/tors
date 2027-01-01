//! Canonical whole-chain scrub orchestration: pass order, bounded fixed-point
//! rounds, and the per-rule span entry point.

use std::borrow::Cow;

use crate::limit_impl::{self, LimitPolicy};
use crate::redactor_error::RedactorError;

use super::api_key::{
    canonicalize_provenance_spans, mask_api_key_headers, mask_api_key_headers_edits,
    mask_api_key_headers_edits_with_bare_lists, rewrite_allowlist_spans,
    split_list_exempt_elements,
};
use super::auth_lanes::{AuthLaneScan, mask_auth_lanes, scan_auth_lanes};
use super::conninfo::{mask_conninfo_creds, mask_conninfo_creds_edits};
use super::cookie::{mask_cookie_headers, mask_cookie_headers_edits_into};
use super::jwt::{mask_jwt_tokens, mask_jwt_tokens_edits};
use super::oauth::{mask_oauth_tokens, mask_oauth_tokens_edits_into};
use super::pg_detail::{
    drop_detail_escaped, drop_detail_escaped_edits, drop_detail_lines, drop_detail_lines_edits,
};
use super::presigned::{mask_presigned_url_sigs, mask_presigned_url_sigs_edits};
use super::rules::{
    AllowMatch, AuthHeaderLane, AuthLanes, BareListSpans, FusedLanes, LogRule, PreservedAnchors,
    QueryNames, RuleSet, RuleSpans, UserinfoLane,
};
use super::spans::{
    LaneIndices, merge_exempt_regions, merge_indexed_lanes, merge_owned_lane_spans, push_lane,
};
use super::uri_userinfo::{
    mask_uri_userinfo, mask_uri_userinfo_edits, mask_uri_userinfo_full,
    mask_uri_userinfo_full_edits, mask_uri_userinfo_passwordless,
    mask_uri_userinfo_passwordless_edits, mask_uri_userinfo_with_passwordless,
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
    pub(super) fn is_one_round_fixed_point(self) -> bool {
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
pub(super) const MAX_SCRUB_ROUNDS: usize = 32;

/// The fail-closed output when [`MAX_SCRUB_ROUNDS`] is exhausted while the
/// value is still changing: an unstable, partly redacted string never
/// leaves the call, and `***` is itself a fixed point under every rule.
pub(super) const FAIL_CLOSED_SCRUB: &str = "***";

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
pub(super) fn scrub_log_text_bounded<'a>(
    text: &'a str,
    rules: RuleSet,
    round_limit: usize,
) -> Cow<'a, str> {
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
pub(super) fn scrub_log_text_once(text: &str, rules: RuleSet) -> Cow<'_, str> {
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

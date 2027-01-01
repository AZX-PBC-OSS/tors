//! Compiled rule model, builtin span scanning, KV value framing, allowlists,
//! and candidate spans.

use aho_corasick::AhoCorasick;

use crate::key_matcher_impl::CompiledKeyMatcher;
use crate::pii_impl;
use crate::scrub_impl::{
    ANCHOR_FAMILY_API_KEY, ANCHOR_FAMILY_AUTH_LEGACY, ANCHOR_FAMILY_AUTH_STRICT,
    ANCHOR_FAMILY_COOKIE, ANCHOR_FAMILY_OAUTH, AllowMatch, LogRule, PreservedAnchors, RuleSet,
};
use crate::url_scan_impl::{UrlScanner, UrlSpan};

use super::schema::{Anchor, BuiltinRule, KeyMatch, QuoteMode, Replace};
use super::segments::{
    CompiledBoundary, CompiledCharset, CompiledSeg, segments_can_contain_comma, segments_unbounded,
};
use super::validators::Validator;

impl Validator {
    /// The spec field a nestable rule must bound for this validator to stay
    /// linear, or `None` when the rule shape already keeps it linear.
    ///
    /// Only `geo_coordinates` can fail this: its verdict is a scan of a
    /// comma-separated decimal pair, which is not composable across a
    /// capture's suffixes, so a *nestable* capture (a prefix tail, a context
    /// value, a segment rule's last captured segment or whole match) that may
    /// be both unbounded and comma-bearing can present Theta(n) overlapping
    /// captures of length Theta(n). A bounded capture costs a configured
    /// constant per candidate, and a comma-free one is answered by a single
    /// suffix pass.
    ///
    /// A `kv` capture needs no bound. A comma-bearing one is quoted (the
    /// unquoted class stops at `,`), and a quoted capture is the inner value
    /// of a quote run, so the delimiters inside it do not re-validate the
    /// run: a scan reads the quoted captures' bytes a constant number of
    /// times, total O(n). An unquoted capture is comma-free, and nested ones
    /// are answered by one suffix pass. A `literals` capture is one configured
    /// literal, so its length is a compile-time constant and a scan of it is
    /// bounded by construction.
    pub(super) fn capture_needs_a_bound(self, kind: &RuleKind) -> Option<&'static str> {
        if self != Self::GeoCoordinates {
            return None;
        }
        match kind {
            RuleKind::Prefix {
                tail_charset,
                max_tail,
                ..
            } => (max_tail.is_none() && tail_charset.contains(b',')).then_some(
                "geo_coordinates needs a bounded or comma-free capture: the tail charset can \
                 contain ',', so set max_tail",
            ),
            RuleKind::Context { value_segments, .. } => {
                // A context rule's capture is always the whole value. A
                // marked segment does not narrow validator targeting.
                (segments_can_contain_comma(value_segments) && segments_unbounded(value_segments))
                    .then_some(
                        "geo_coordinates needs a bounded or comma-free capture: the value can \
                     contain ',' and has an unbounded run; give every run a max",
                    )
            }
            RuleKind::Segment { segments, .. } => {
                // A segment rule's capture is its last capture-marked
                // segment, or the whole match when none is marked
                // (`match_segments`). Those candidates used to be disjoint,
                // which is what allowed an unbounded capture here; a
                // rejected candidate now resumes one scalar in instead of
                // spending its span (so it cannot hide an overlapping
                // candidate), and distinct starts can share one capture end
                // — Theta(n) overlapping comma-bearing captures of length
                // Theta(n), each needing its own decimal-pair scan. Bound it
                // exactly as the two shapes above.
                let capture = segments
                    .iter()
                    .rev()
                    .find(|segment| segment.capture())
                    .map_or(segments.as_slice(), std::slice::from_ref);
                (segments_can_contain_comma(capture) && segments_unbounded(capture)).then_some(
                    "geo_coordinates needs a bounded or comma-free capture: the last captured \
                 segment can contain ',' and has an unbounded run; give every run a max",
                )
            }
            // No nestable capture: a built-in rule's spans are its own, a `kv`
            // capture is bounded by its quote run (see above), a `literals`
            // capture is one configured literal, and a `url` rule reports
            // whole tokens with no capture at all.
            RuleKind::Builtin(_) | RuleKind::Kv(_) | RuleKind::Literals(_) | RuleKind::Url(_) => {
                None
            }
        }
    }
}

impl BuiltinRule {
    /// The owner-valid anchors this builtin's lanes preserve, folded into a
    /// literal `CompiledRedactor`'s compile-time ownership metadata.
    pub(super) fn owned_anchors(self) -> PreservedAnchors {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).owned_anchors(),
            Self::LogPreset(rules) => rules.owned_anchors(),
            Self::Secret(_) | Self::Pii(_) => PreservedAnchors::default(),
        }
    }

    /// Whether this builtin's strict or API-key lanes must reconcile folded
    /// candidates without legacy auth anchors. Other log lanes retain the
    /// legacy anchors their own delegation contract preserves.
    pub(super) fn uses_legacy_free_anchor_frames(self) -> bool {
        let owned = self.owned_anchors();
        owned.auth_strict || owned.api_key
    }

    /// The active header/key anchors whose folded scan boundaries may need
    /// restoring after a separator fold deletion.
    pub(super) fn folded_scan_anchors(self) -> PreservedAnchors {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).folded_scan_anchors(),
            Self::LogPreset(rules) => rules.folded_scan_anchors(),
            Self::Secret(_) | Self::Pii(_) => PreservedAnchors::default(),
        }
    }

    /// Whether this builtin must be subsumed by a same-stage
    /// `auth_headers_strict` builtin: the legacy/extended auth lanes without
    /// owning strict themselves. A preset that already selects strict resolves
    /// its own lanes and is not a companion.
    pub(super) fn is_strict_auth_companion(self) -> bool {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).is_strict_auth_companion(),
            Self::LogPreset(rules) => rules.is_strict_auth_companion(),
            Self::Secret(_) | Self::Pii(_) => false,
        }
    }

    /// Whether one fused selection owns strict auth and its basic/extended
    /// companion. With an allowlist, that selection emits fallback spans which
    /// need the same post-filter suppression as separately expanded rules.
    pub(super) fn has_internal_strict_auth_companion(self) -> bool {
        let rules = match self {
            Self::Log(rule) => RuleSet::from_rule(rule),
            Self::LogPreset(rules) => rules,
            Self::Secret(_) | Self::Pii(_) => return false,
        };
        rules.has_internal_strict_auth_companion()
    }

    /// Whether this builtin owns an `api_key_headers` lane.
    pub(super) fn owns_api_key_headers(self) -> bool {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).owns_api_key_headers(),
            Self::LogPreset(rules) => rules.owns_api_key_headers(),
            Self::Secret(_) | Self::Pii(_) => false,
        }
    }

    /// Whether this builtin owns any conninfo-based query or libpq lane.
    pub(super) fn has_conninfo_lane(self) -> bool {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).has_conninfo_lane(),
            Self::LogPreset(rules) => rules.has_conninfo_lane(),
            Self::Secret(_) | Self::Pii(_) => false,
        }
    }

    /// The spans this rule alone redacts, in input byte coordinates. `allow`
    /// receives a candidate's span and decides whether its substitution
    /// applies; callers map that span onto the original lane before answering.
    /// `extra_anchors` carries the companion owners compiled into the same
    /// redactor, so separately composed builtins preserve each other's anchors.
    /// `strict_auth` lists the spans that came from the strict auth lane so the
    /// redactor can subsume legacy/extended siblings after filtering.
    pub(super) fn spans(
        self,
        text: &str,
        salt: &str,
        allow: Option<&mut dyn FnMut(usize, usize) -> AllowMatch>,
        extra_anchors: PreservedAnchors,
        strict_companion: bool,
        defer_api_key_delegation: bool,
    ) -> BuiltinSpans {
        let from_rule = |spans: crate::scrub_impl::RuleSpans| BuiltinSpans {
            spans: spans.spans,
            strict_auth: spans.strict_auth,
            strict_candidate_frames: spans.strict_candidate_frames,
            auth_companion: spans.auth_companion,
            api_key_owner: spans.api_key_owner,
            api_key_query_fallback: spans.api_key_query_fallback,
            anchor_aware_all: spans.anchor_aware_all,
            anchor_aware: spans.anchor_aware,
            quoted_containers: spans.quoted_containers,
            exempt_regions: spans.exempt_regions,
        };
        match self {
            Self::Log(rule) => from_rule(RuleSet::from_rule(rule).spans_with_allowlist(
                text,
                allow,
                extra_anchors,
                strict_companion,
                defer_api_key_delegation,
            )),
            Self::LogPreset(rules) => from_rule(rules.spans_with_allowlist(
                text,
                allow,
                extra_anchors,
                strict_companion,
                defer_api_key_delegation,
            )),
            Self::Secret(rules) => {
                let spans = if let Some(allow_fn) = allow {
                    crate::secret_impl::scan_secrets_with_allowlist(text, rules, |start, end| {
                        allow_fn(start, end).is_allowed()
                    })
                } else {
                    crate::secret_impl::scan_secrets(text, rules)
                };
                BuiltinSpans {
                    spans: spans
                        .into_iter()
                        .map(|span| (span.start, span.end))
                        .collect(),
                    strict_auth: Vec::new(),
                    strict_candidate_frames: Vec::new(),
                    auth_companion: Vec::new(),
                    api_key_owner: Vec::new(),
                    api_key_query_fallback: Vec::new(),
                    anchor_aware_all: false,
                    anchor_aware: Vec::new(),
                    quoted_containers: Vec::new(),
                    exempt_regions: Vec::new(),
                }
            }
            // The span-only PII scan applies exemptions during its internal
            // passes, so an exempt candidate cannot consume text a nested or
            // later candidate needs, and returns original-coordinate spans
            // without rendering report text, counts, or ordinary digests.
            Self::Pii(rules) => {
                let spans = if let Some(allow_fn) = allow {
                    let mut allow_pii = |start, end| allow_fn(start, end).is_allowed();
                    pii_impl::scrub_pii_spans(text, rules, salt, Some(&mut allow_pii))
                } else {
                    pii_impl::scrub_pii_spans(text, rules, salt, None)
                };
                BuiltinSpans {
                    spans,
                    strict_auth: Vec::new(),
                    strict_candidate_frames: Vec::new(),
                    auth_companion: Vec::new(),
                    api_key_owner: Vec::new(),
                    api_key_query_fallback: Vec::new(),
                    anchor_aware_all: false,
                    anchor_aware: Vec::new(),
                    quoted_containers: Vec::new(),
                    exempt_regions: Vec::new(),
                }
            }
        }
    }
}

/// Whether a builtin rule owns PEM private-key blocks and masks their headers.
pub(super) fn builtin_owns_pem(builtin: &BuiltinRule) -> bool {
    match builtin {
        BuiltinRule::Log(LogRule::SecretTokens | LogRule::PemKeyTruncated)
        | BuiltinRule::LogPreset(_) => true,
        BuiltinRule::Secret(rules) => rules.pem_key() || rules.pem_key_truncated(),
        BuiltinRule::Log(_) | BuiltinRule::Pii(_) => false,
    }
}

/// One builtin rule's raw scan result. `strict_auth` is the sorted subset of
/// `spans` owned by the strict auth-header lane; a candidate built from one of
/// those spans can subsume a same-stage legacy/extended companion after that
/// companion's own exemptions have already been applied.
#[derive(Default)]
pub(super) struct BuiltinSpans {
    pub(super) spans: Vec<(usize, usize)>,
    pub(super) strict_auth: Vec<(usize, usize)>,
    /// Strict-owned frames with a strict credential candidate, in the scanned
    /// lane's coordinates. Used to suppress companion fallback by frame after
    /// each rule's own filters have run.
    pub(super) strict_candidate_frames: Vec<(usize, usize)>,
    /// The basic/extended auth subset eligible for strict subsumption. This
    /// is span-level provenance because a preset also emits independent lanes.
    pub(super) auth_companion: Vec<(usize, usize)>,
    /// All `api_key_headers` spans, used to suppress conninfo fallbacks that
    /// overlap a surviving header-lane owner at the same or an earlier stage.
    pub(super) api_key_owner: Vec<(usize, usize)>,
    /// Conninfo fallback spans for a deferred `[?&]api_key=` value.
    pub(super) api_key_query_fallback: Vec<(usize, usize)>,
    /// Whether every emitted span came from an anchor-aware lane.
    pub(super) anchor_aware_all: bool,
    /// Anchor-aware lane spans when the selection mixes lanes.
    pub(super) anchor_aware: Vec<(usize, usize)>,
    /// Cookie/OAuth spans whose scanner resolved a quoted value frame.
    pub(super) quoted_containers: Vec<(usize, usize)>,
    /// Prefix-exempt list elements preserved by this builtin's allowlist, in
    /// the scanned lane's coordinates.
    pub(super) exempt_regions: Vec<(usize, usize)>,
}

impl QuoteMode {
    /// The value at `start`: where its closing framing ends and the inner
    /// span the credential occupies, or `None`.
    pub(super) fn value_span(self, bytes: &[u8], start: usize) -> Option<ValueSpan> {
        match self {
            Self::Single => quoted_span(bytes, start, b'\'', b'\\'),
            Self::Double => quoted_span(bytes, start, b'"', b'\\'),
            Self::JsonEscaped => {
                if bytes.get(start) == Some(&b'\\') {
                    json_escaped_span(bytes, start)
                } else {
                    quoted_span(bytes, start, b'"', b'\\')
                }
            }
            Self::LibpqSingle => libpq_span(bytes, start),
            Self::Unquoted => {
                let mut i = start;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\n' | b'\r' | b'&' | b';' | b',' | b'"' | b'\''
                    )
                {
                    i += 1;
                }
                (i > start).then_some(ValueSpan {
                    end: i,
                    inner: (start, i),
                })
            }
        }
    }
}

/// One parsed `kv` value: where the value ends (surrounding quotes included)
/// and the inner span a capture-preserving replacement, validator, or allowlist
/// targets.
#[derive(Clone, Copy)]
pub(super) struct ValueSpan {
    /// Just past the value's closing quote, when it has one.
    pub(super) end: usize,
    /// The credential between the quotes; the run itself when unquoted.
    pub(super) inner: (usize, usize),
}

/// The memo of the last `unquoted` value run. An unquoted value ends where
/// the non-value class begins, so every start inside one run answers the
/// same end — which is what a rejected candidate asks for when the scan
/// resumes inside the value it declined.
#[derive(Default)]
pub(super) struct UnquotedRuns(Option<(usize, usize)>);

impl UnquotedRuns {
    pub(super) fn span(&mut self, bytes: &[u8], start: usize) -> Option<ValueSpan> {
        if let Some((run_start, run_end)) = self.0
            && run_start <= start
            && start < run_end
        {
            return Some(ValueSpan {
                end: run_end,
                inner: (start, run_end),
            });
        }
        let span = QuoteMode::Unquoted.value_span(bytes, start)?;
        self.0 = Some((start, span.end));
        Some(span)
    }
}

/// A JSON string encoded inside another JSON string. The outer `\"` (or
/// repr-escaped `\'`) opens the inner quote. Decoding one outer escape at a
/// time tracks the inner escape state, so an escaped inner quote stays
/// content and only the inner closing quote terminates the value.
fn json_escaped_span(bytes: &[u8], start: usize) -> Option<ValueSpan> {
    let quote = match bytes.get(start..start + 2) {
        Some(b"\\\"") => b'"',
        Some(b"\\'") => b'\'',
        _ => return None,
    };
    let mut i = start + 2;
    let mut inner_escaped = false;
    while i < bytes.len() {
        let (decoded, next) = if bytes[i] == b'\\' && i + 1 < bytes.len() {
            (bytes[i + 1], i + 2)
        } else {
            (bytes[i], i + 1)
        };
        if inner_escaped {
            inner_escaped = false;
        } else if decoded == b'\\' {
            inner_escaped = true;
        } else if decoded == quote {
            return Some(ValueSpan {
                end: next,
                inner: (start + 2, i),
            });
        }
        i = next;
    }
    None
}

/// A quoted run opening at `start`: the index just past its closing `quote`,
/// with `escape`-prefixed bytes skipped, and the inner span between them.
fn quoted_span(bytes: &[u8], start: usize, quote: u8, escape: u8) -> Option<ValueSpan> {
    if bytes.get(start) != Some(&quote) {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b if b == escape => i += 2,
            b if b == quote => {
                return Some(ValueSpan {
                    end: i + 1,
                    inner: (start + 1, i),
                });
            }
            _ => i += 1,
        }
    }
    None
}

/// A libpq `'…'` run: `''` doubling and `\` escapes are content, the first
/// other `'` closes it.
fn libpq_span(bytes: &[u8], start: usize) -> Option<ValueSpan> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => {
                return Some(ValueSpan {
                    end: i + 1,
                    inner: (start + 1, i),
                });
            }
            _ => i += 1,
        }
    }
    None
}

/// The compiled form of one rule kind.
pub(super) enum RuleKind {
    Builtin(BuiltinRule),
    Prefix {
        prefixes: AhoCorasick,
        min_tail: usize,
        max_tail: Option<usize>,
        maximal: bool,
        tail_charset: CompiledCharset,
        left: CompiledBoundary,
        right: CompiledBoundary,
        escape_carveouts: bool,
    },
    Segment {
        segments: Vec<CompiledSeg>,
        run_slots: Vec<CompiledCharset>,
        left: CompiledBoundary,
        right: CompiledBoundary,
    },
    Context {
        phrases: AhoCorasick,
        sep_chars: Vec<char>,
        max_sep_bytes: usize,
        value_segments: Vec<CompiledSeg>,
        run_slots: Vec<CompiledCharset>,
        left: CompiledBoundary,
        right: CompiledBoundary,
    },
    /// A `key = value` shape: the key is read backwards from each
    /// `=`/`:` delimiter, the value forwards. [`KvScan`] carries the compiled
    /// key engine and the value's quote grammar. Boxed so the largest rule
    /// variant does not set the size of every compiled rule.
    Kv(Box<KvScan>),
    /// A runtime set of literal strings matched by one automaton.
    Literals(LiteralScan),
    /// Every whole URL token over the rule's schemes, with host exemptions.
    Url(UrlScanner),
}

/// One compiled `literals` rule: the shared literal automaton, the longest
/// literal (which bounds how far a start's matches can lag behind the scan,
/// see [`literal_candidates`]), and the two anchors each occurrence holds.
pub(super) struct LiteralScan {
    pub(super) automaton: AhoCorasick,
    pub(super) max_literal_bytes: usize,
    pub(super) left: CompiledBoundary,
    pub(super) right: CompiledBoundary,
}

/// One compiled `kv` rule: the shared key engine, the boundary and anchor
/// vocabulary the enclosing key token is read with, and the value grammar.
pub(super) struct KvScan {
    /// The shared key-matching engine, compiled for the delimiter-shaped
    /// question (`CompiledKeyMatcher::compile_for_kv`).
    pub(super) matcher: CompiledKeyMatcher,
    pub(super) key_match: KeyMatch,
    /// The configured `separators`, as written: the enclosing-token walk and
    /// (with `folded_separators` off) the key boundary read these literal
    /// bytes.
    pub(super) separators: String,
    /// In `segment` matching, whether the boundary reads the engine's folded
    /// separator mask instead of the literal bytes, which is what
    /// `case_fold="unicode"` and `separator_equivalence` ask for.
    pub(super) folded_separators: bool,
    pub(super) anchors: Vec<Anchor>,
    pub(super) allow_spaces: bool,
    pub(super) quote_modes: Vec<QuoteMode>,
}

// --- the compiled redactor -------------------------------------------------

pub(super) struct CompiledRule {
    pub(super) name: String,
    pub(super) label: String,
    /// This rule's `label` as an index into
    /// [`CompiledRedactor::distinct_labels`], assigned at compile time so a
    /// label-set scan addresses its bitset directly.
    pub(super) label_id: u8,
    pub(super) priority: i16,
    pub(super) stage: u8,
    pub(super) validator: Option<Validator>,
    pub(super) allowlist: AllowList,
    pub(super) replace: Replace,
    /// Source-independent replacement bytes: a literal's length, a template's
    /// expanded length, a token's framed digest length, or a capture mask's
    /// length. Computed once so a later-round growth check never renders to
    /// learn how large the replacement will be.
    pub(super) replacement_len: usize,
    /// Whether `replace` targets the capture span for literal/template/token
    /// (`kv`'s `preserve_key`).
    pub(super) replace_capture: bool,
    /// Whether this rule's replacement targets its capture sub-span, derived
    /// once at compile time from `replace`, `replace_capture`, and `kind`.
    pub(super) targets_capture: bool,
    /// Whether this builtin's strict or API-key lanes reconcile folded
    /// candidates without legacy auth anchors.
    pub(super) legacy_free_anchor_frames: bool,
    /// Anchor families this log builtin's own lanes protect.
    pub(super) log_anchor_families: u8,
    pub(super) kind: RuleKind,
}

impl CompiledRule {
    /// Whether this rule declares an allowlist. Allowlist checks need the
    /// candidate projected back to the original text; validator checks do not.
    pub(super) fn has_allowlist(&self) -> bool {
        !self.allowlist.is_empty()
    }

    /// Whether filtering needs the candidate projected onto the original
    /// stage text for an allowlist or URL host exemption.
    pub(super) fn needs_original_projection(&self) -> bool {
        self.has_allowlist() || matches!(&self.kind, RuleKind::Url(scan) if scan.has_allow_hosts())
    }

    /// Whether this rule is a legacy/extended auth builtin that a same-stage
    /// strict auth builtin must subsume after filters run.
    pub(super) fn is_strict_auth_companion(&self) -> bool {
        matches!(&self.kind, RuleKind::Builtin(builtin) if builtin.is_strict_auth_companion())
    }

    pub(super) fn has_internal_strict_auth_companion(&self) -> bool {
        matches!(&self.kind, RuleKind::Builtin(builtin) if builtin.has_internal_strict_auth_companion())
    }

    /// The text `allow_exact`/`allow_prefixes` are matched against: a `kv`
    /// candidate's unquoted value (the same target as its validator), the
    /// full match for every other kind. An exempt `kv` match still spends
    /// its whole `key=value` span during enumeration.
    pub(super) fn allowlist_subject<'t>(&self, candidate: &Candidate, text: &'t str) -> &'t str {
        match (&self.kind, candidate.cap) {
            (RuleKind::Kv(_), Some((start, end))) => &text[start..end],
            _ => &text[candidate.start..candidate.end],
        }
    }

    /// Whether a `url` rule's host exemptions cover this candidate, read from
    /// the candidate projected onto the original stage text.
    ///
    /// The projection is what makes the exemption safe: a folded lane never
    /// reads its own bytes for the host, so an invisible or lookalike scalar
    /// cannot spell a host the operator allowlisted.
    pub(super) fn host_exempts(&self, candidate: &Candidate, text: &str) -> bool {
        match &self.kind {
            RuleKind::Url(scan) if scan.has_allow_hosts() => scan.exempts_candidate(
                text,
                UrlSpan {
                    start: candidate.start,
                    end: candidate.end,
                },
            ),
            _ => false,
        }
    }
}

/// Does `rule` preserve a frame around its capture when it owns an unexpanded
/// span? Derived once at compile time into `CompiledRule::targets_capture`.
pub(super) fn rule_targets_capture(rule: &CompiledRule) -> bool {
    match &rule.replace {
        Replace::MaskCapture(_) => true,
        // KV's Drop deliberately removes the whole pair; a context Drop
        // still honours its independent value/full target.
        Replace::Drop => rule.replace_capture && matches!(rule.kind, RuleKind::Context { .. }),
        Replace::Literal(_) | Replace::Template(_) | Replace::Token(_) => rule.replace_capture,
    }
}

/// The anchor families a log builtin's own lanes protect. Non-log, secret,
/// PII, and builtin rules without an anchor namespace return zero and take no
/// part in nested-anchor ownership.
pub(super) fn log_builtin_anchor_families(rule: &CompiledRule) -> u8 {
    let RuleKind::Builtin(builtin) = &rule.kind else {
        return 0;
    };
    if !matches!(builtin, BuiltinRule::Log(_) | BuiltinRule::LogPreset(_)) {
        return 0;
    }
    let owned = builtin.owned_anchors();
    let mut families = 0u8;
    if owned.cookie {
        families |= ANCHOR_FAMILY_COOKIE;
    }
    if owned.oauth {
        families |= ANCHOR_FAMILY_OAUTH;
    }
    if owned.api_key {
        families |= ANCHOR_FAMILY_API_KEY;
    }
    if owned.auth_strict {
        families |= ANCHOR_FAMILY_AUTH_STRICT;
    }
    if owned.auth_legacy {
        families |= ANCHOR_FAMILY_AUTH_LEGACY;
    }
    families
}

/// One rule's `allow_exact`/`allow_prefixes` lists, in the shape the scan
/// tests them in: sorted, deduplicated, prefix-free, and folded once at
/// compilation so a candidate costs no allocation and at most one binary
/// search per list.
///
/// ASCII folding (`allow_case_insensitive`) lowercases `A-Z` only, exactly
/// like the RFC 9110 auth scheme vocabulary it exists for (`Bearer ***`,
/// `bAsIc ***`, `Token ***`), and preserves UTF-8 boundaries because an
/// ASCII byte can never be part of a multi-byte scalar.
pub(super) struct AllowList {
    /// The exempt whole values, sorted and deduplicated.
    pub(super) exact: Vec<Box<str>>,
    /// The exempt value prefixes, sorted and prefix-free: no entry is a
    /// prefix of another, so only the last entry sorting at or before a
    /// candidate can be its prefix.
    pub(super) prefixes: Vec<Box<str>>,
    pub(super) case_insensitive: bool,
}

impl AllowList {
    pub(super) fn new(
        allow_exact: &[String],
        allow_prefixes: &[String],
        case_insensitive: bool,
    ) -> Self {
        let folded = |entries: &[String]| -> Vec<Box<str>> {
            let mut out: Vec<Box<str>> = entries
                .iter()
                .map(|entry| {
                    if case_insensitive {
                        entry.to_ascii_lowercase().into_boxed_str()
                    } else {
                        Box::from(entry.as_str())
                    }
                })
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        };
        let exact = folded(allow_exact);
        let mut prefixes = folded(allow_prefixes);
        // Keep only the entries no earlier (shorter, therefore smaller) entry
        // already covers: `a`, `ab`, `b` keeps `a` and `b`.
        let mut pruned: Vec<Box<str>> = Vec::with_capacity(prefixes.len());
        for entry in prefixes.drain(..) {
            if pruned
                .last()
                .is_some_and(|kept| entry.starts_with(kept.as_ref()))
            {
                continue;
            }
            pruned.push(entry);
        }
        Self {
            exact,
            prefixes: pruned,
            case_insensitive,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty()
    }

    /// How `subject` matches this allowlist. Exact matches are checked first
    /// so an explicit whole-value exemption wins over a prefix match. One
    /// binary search per list, no allocation.
    pub(super) fn match_kind(&self, subject: &str) -> AllowMatch {
        if self
            .exact
            .binary_search_by(|entry| self.compare(entry, subject))
            .is_ok()
        {
            AllowMatch::Exact
        } else if self.matches_prefix(subject) {
            AllowMatch::Prefix
        } else {
            AllowMatch::None
        }
    }

    /// Is `subject` exempt? One binary search per list, no allocation.
    pub(super) fn allows(&self, subject: &str) -> bool {
        self.match_kind(subject).is_allowed()
    }

    /// In the prefix-free list, the last entry at or before `subject` is the
    /// only one that can be a prefix of it (see [`Self::new`]).
    pub(super) fn matches_prefix(&self, subject: &str) -> bool {
        let position = self
            .prefixes
            .partition_point(|entry| self.compare(entry, subject) != std::cmp::Ordering::Greater);
        self.prefixes
            .get(position.wrapping_sub(1))
            .is_some_and(|entry| {
                subject.len() >= entry.len()
                    && self.equal_span(entry, &subject.as_bytes()[..entry.len()])
            })
    }

    /// Sort order for `binary_search_by`/`partition_point`: the stored entries
    /// are already folded, so only the candidate side is folded here.
    pub(super) fn compare(&self, entry: &str, subject: &str) -> std::cmp::Ordering {
        if self.case_insensitive {
            entry
                .bytes()
                .cmp(subject.bytes().map(|byte| byte.to_ascii_lowercase()))
        } else {
            entry.as_bytes().cmp(subject.as_bytes())
        }
    }

    pub(super) fn equal_span(&self, entry: &str, span: &[u8]) -> bool {
        if self.case_insensitive {
            span.eq_ignore_ascii_case(entry.as_bytes())
        } else {
            span == entry.as_bytes()
        }
    }
}

/// Which detection lane a rule walk is reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lane {
    /// The input's own bytes.
    Raw,
    /// A mutated fold's bytes, projected back onto the input for allowlists.
    Folded,
    /// A folded candidate with a raw same-value alternative. Resolution uses
    /// this provenance to preserve ordinary alternatives without treating a
    /// different match frame as an exact raw twin for capture overrides.
    FoldedRawValue,
}

/// One candidate span, in the current stage text's byte coordinates.
#[derive(Clone, Copy, Debug)]
pub(super) struct Candidate {
    pub(super) start: usize,
    /// Exclusive end.
    pub(super) end: usize,
    /// The rule's capture sub-span, when it defines one.
    pub(super) cap: Option<(usize, usize)>,
    /// The rule index.
    pub(super) rule: usize,
    /// Whether this candidate came from a strict auth-header lane and can
    /// subsume a same-stage legacy/extended companion candidate.
    pub(super) strict_auth: bool,
    /// Whether this candidate came from the basic/extended auth subset of a
    /// companion builtin, rather than an independent lane in that builtin.
    pub(super) auth_companion: bool,
    /// Whether this candidate is an `api_key_headers` query owner.
    pub(super) api_key_owner: bool,
    /// Whether this candidate is a deferred conninfo fallback for an
    /// `[?&]api_key=` value owned by a separately filtered rule.
    pub(super) api_key_query_fallback: bool,
    /// Whether the producing lane's own scanner already consulted preserved
    /// anchors.
    pub(super) anchor_aware: bool,
    /// Whether the producing scanner resolved a quoted or wrapper-quoted value
    /// container for this span.
    pub(super) quoted_container: bool,
    /// Which detection lane produced this candidate.
    pub(super) lane: Lane,
    /// Whether a raw-shadow projection injected this candidate to cover a
    /// later-stage or later-round obligation. Synthetic obligations poison
    /// same-value narrowing and same-span capture overrides so a fold-only
    /// candidate cannot narrow away a required raw redaction.
    pub(super) synthetic_obligation: bool,
}

impl Candidate {
    pub(super) fn new(start: usize, end: usize, cap: Option<(usize, usize)>, rule: usize) -> Self {
        Self {
            start,
            end,
            cap,
            rule,
            strict_auth: false,
            auth_companion: false,
            api_key_owner: false,
            api_key_query_fallback: false,
            anchor_aware: false,
            quoted_container: false,
            lane: Lane::Raw,
            synthetic_obligation: false,
        }
    }
}

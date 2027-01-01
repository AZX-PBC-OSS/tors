//! Redactor spec compilation: budgets, labels, segments, and automata.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};

use crate::key_matcher_impl::{CompiledKeyMatcher, KeyCaseFold, KeyMatcherOptions, KeyMode};
use crate::limit_impl::{self, LimitPolicy};
use crate::redactor_error::{MAX_SPEC_BYTES, RedactorError, Result};
use crate::scrub_impl::{
    ANCHOR_FAMILY_API_KEY, ANCHOR_FAMILY_AUTH_LEGACY, ANCHOR_FAMILY_AUTH_STRICT,
    ANCHOR_FAMILY_COOKIE, ANCHOR_FAMILY_OAUTH, ANCHOR_FAMILY_PEM, LogRule, PreservedAnchors,
};
use crate::url_scan_impl::UrlScanner;

use super::engine::CompiledRedactor;
use super::rules::{
    AllowList, CompiledRule, KvScan, LiteralScan, RuleKind, builtin_owns_pem,
    log_builtin_anchor_families, rule_targets_capture,
};
use super::schema::{
    BuiltinRule, CompiledRedactorOptions, KeyMatch, MAX_ALLOWLIST, MAX_REPEAT, MAX_ROUNDS,
    MAX_RULES, MAX_SEGMENTS, MAX_SEP_BYTES, REDACTOR_DEFAULT_SALT, RedactTarget, Replace, RuleSpec,
    RuleSpecKind, Seg,
};
use super::segments::{CompiledBoundary, CompiledCharset, CompiledSeg};

impl CompiledRedactor {
    /// Compile `specs`. `salt` follows the `Replace.token` contract
    /// (`None` = [`REDACTOR_DEFAULT_SALT`], `""` = unsalted).
    pub fn compile(
        specs: Vec<RuleSpec>,
        salt: Option<String>,
        max_spans: Option<usize>,
    ) -> Result<Self> {
        Self::compile_with_options(
            specs,
            CompiledRedactorOptions {
                salt,
                max_spans,
                ..CompiledRedactorOptions::default()
            },
        )
    }

    /// Compile `specs` with the full option set: token salt, `max_spans`,
    /// `max_input_chars`, `max_rounds`, and the limit overflow policy.
    pub fn compile_with_options(
        specs: Vec<RuleSpec>,
        options: CompiledRedactorOptions,
    ) -> Result<Self> {
        let CompiledRedactorOptions {
            salt,
            max_spans,
            max_input_chars,
            limit_policy,
            max_rounds,
        } = options;
        if max_rounds == 0 || max_rounds > MAX_ROUNDS {
            return Err(RedactorError::new(format!(
                "max_rounds must be in 1..={MAX_ROUNDS}, not {max_rounds}"
            )));
        }
        if specs.len() > MAX_RULES {
            return Err(RedactorError::new(format!(
                "too many rules: {} (maximum {MAX_RULES})",
                specs.len()
            )));
        }
        // The policy's own budget first (a replacement no standalone answer
        // could carry), then the spec budget, which charges it again beside
        // the rules: every fail-closed scrub answer clones it, so an
        // unbounded one would be an unbounded per-scan allocation.
        limit_impl::validate_limit_policy(&limit_policy)?;
        let mut spec_bytes = match &limit_policy {
            LimitPolicy::Redact(replacement) => replacement.len(),
            LimitPolicy::Throw => 0,
        };
        check_spec_budget(spec_bytes)?;
        let mut rules = Vec::with_capacity(specs.len());
        let mut preserved_anchors = PreservedAnchors::default();
        let mut folded_scan_anchors = PreservedAnchors::default();
        let mut strict_auth_stages = 0u8;
        let mut populated_stages = 0u8;
        let mut has_unfiltered_api_key_headers = false;
        let mut has_separate_conninfo_rule = false;
        for (index, spec) in specs.into_iter().enumerate() {
            let (rule, bytes) = compile_rule(spec, index)?;
            populated_stages |= 1 << rule.stage;
            if let RuleKind::Builtin(builtin) = &rule.kind {
                let owned = builtin.owned_anchors();
                preserved_anchors |= owned;
                folded_scan_anchors |= builtin.folded_scan_anchors();
                if owned.auth_strict {
                    strict_auth_stages |= 1 << rule.stage;
                }
                if builtin.owns_api_key_headers() && !rule.has_allowlist() {
                    has_unfiltered_api_key_headers = true;
                }
                if !builtin.owns_api_key_headers() && builtin.has_conninfo_lane() {
                    has_separate_conninfo_rule = true;
                }
            }
            spec_bytes = spec_bytes.saturating_add(bytes);
            check_spec_budget(spec_bytes)?;
            rules.push(rule);
        }
        let distinct_labels = number_labels(&mut rules);
        let fire_order = stage_fire_order(&rules);
        let has_strict_subsumed_auth =
            has_strict_subsumed_auth_composition(&rules, strict_auth_stages);
        let has_pem_owner = rules_have_pem_owner(&rules);
        let has_pem_preserving_lane = rules_have_pem_preserving_lane(&rules);
        debug_assert!(!preserved_anchors.any() || folded_scan_anchors.any());
        let needs_folded_anchor_reconciliation =
            folded_scan_anchors.any() || has_pem_preserving_lane;
        let later_stage_anchor_families =
            std::array::from_fn(|stage| later_stage_anchor_families(&rules, stage as u8));
        Ok(Self {
            rules,
            distinct_labels,
            fire_order,
            salt: salt.unwrap_or_else(|| REDACTOR_DEFAULT_SALT.to_owned()),
            preserved_anchors,
            folded_scan_anchors,
            strict_auth_stages,
            has_strict_subsumed_auth,
            has_pem_owner,
            has_pem_preserving_lane,
            needs_folded_anchor_reconciliation,
            later_stage_anchor_families,
            has_deferred_api_key_query_composition: preserved_anchors.api_key
                && !has_unfiltered_api_key_headers
                && has_separate_conninfo_rule,
            populated_stages,
            max_spans,
            max_input_chars,
            limit_policy,
            max_rounds,
        })
    }
}

/// Whether a redactor has a same-stage strict auth builtin paired with a
/// legacy/extended auth companion, so candidate collection needs the
/// post-filter strict-subsumption pass. A fused strict preset needs it only with
/// an allowlist, the sole path that emits its internal fallback spans.
fn has_strict_subsumed_auth_composition(rules: &[CompiledRule], strict_auth_stages: u8) -> bool {
    strict_auth_stages != 0
        && rules.iter().any(|rule| {
            strict_auth_stages & (1 << rule.stage) != 0
                && (rule.is_strict_auth_companion()
                    || (rule.has_allowlist() && rule.has_internal_strict_auth_companion()))
        })
}

/// Whether a compiled builtin owns PEM private-key blocks and therefore masks
/// their headers as well as their bodies.
fn rules_have_pem_owner(rules: &[CompiledRule]) -> bool {
    rules.iter().any(|rule| match &rule.kind {
        RuleKind::Builtin(builtin) => builtin_owns_pem(builtin),
        _ => false,
    })
}

/// Whether a compiled log lane preserves PEM headers for a separate owner.
fn rules_have_pem_preserving_lane(rules: &[CompiledRule]) -> bool {
    rules.iter().any(|rule| {
        matches!(
            &rule.kind,
            RuleKind::Builtin(
                BuiltinRule::Log(
                    LogRule::AuthHeaders
                        | LogRule::AuthHeadersExtended
                        | LogRule::AuthHeadersStrict
                        | LogRule::BareBearer
                        | LogRule::BareBearerStrict
                        | LogRule::ApiKeyHeaders,
                ) | BuiltinRule::LogPreset(_),
            )
        )
    })
}

/// Anchor family bitmask owned by unconditional rules in stages after `stage`.
fn later_stage_anchor_families(rules: &[CompiledRule], stage: u8) -> u8 {
    let mut mask = 0u8;
    for rule in rules {
        // A later stage's allowlist can exempt the value this trim would leave
        // behind. Only an unconditional owner proves coverage; otherwise keep
        // the earlier stage's fail-closed raw geometry.
        if rule.stage <= stage || rule.has_allowlist() {
            continue;
        }
        if let RuleKind::Builtin(builtin) = &rule.kind {
            let anchors = builtin.owned_anchors();
            if anchors.cookie {
                mask |= ANCHOR_FAMILY_COOKIE;
            }
            if anchors.oauth {
                mask |= ANCHOR_FAMILY_OAUTH;
            }
            if anchors.api_key {
                mask |= ANCHOR_FAMILY_API_KEY;
            }
            if anchors.auth_strict {
                mask |= ANCHOR_FAMILY_AUTH_STRICT;
            }
            if anchors.auth_legacy {
                mask |= ANCHOR_FAMILY_AUTH_LEGACY;
            }
            if builtin_owns_pem(builtin) {
                mask |= ANCHOR_FAMILY_PEM;
            }
        }
    }
    mask
}

/// The compile-time spec budget: refuse once the accumulated spec bytes pass
/// [`MAX_SPEC_BYTES`]. The caller accumulates with `saturating_add`, so a
/// 32-bit target cannot wrap a huge spec past this check.
fn check_spec_budget(used: usize) -> Result<()> {
    if used > MAX_SPEC_BYTES {
        return Err(RedactorError::new(format!(
            "the compiled spec exceeds the {MAX_SPEC_BYTES}-byte budget"
        )));
    }
    Ok(())
}

/// Assign every rule its distinct-label id and return the labels sorted by
/// `str::cmp`, one entry per id: rule `n`'s label is `labels[rule.label_id]`.
///
/// Two rules may share a label (a caller classifying by kind rather than by
/// name), so the ids are per distinct label, not per rule. Sorting here is
/// what lets [`CompiledRedactor::matched_labels`] answer in `str::cmp` order
/// without sorting at scan time.
fn number_labels(rules: &mut [CompiledRule]) -> Vec<Box<str>> {
    let mut order: Vec<usize> = (0..rules.len()).collect();
    order.sort_unstable_by(|&a, &b| rules[a].label.cmp(&rules[b].label));
    let mut labels: Vec<Box<str>> = Vec::new();
    for index in order {
        if labels
            .last()
            .is_none_or(|last| last.as_ref() != rules[index].label.as_str())
        {
            labels.push(Box::from(rules[index].label.as_str()));
        }
        // Compilation refuses more than `MAX_RULES` rules, so the last id is
        // at most `MAX_RULES - 1`, which fits `u8` and the scan's bitset.
        rules[index].label_id = u8::try_from(labels.len() - 1)
            .expect("a compiled redactor has at most MAX_RULES distinct labels");
    }
    labels
}

/// Return rule indices in `(stage, declaration index)` order so fire walks
/// (`contains`, `contains_folded`, `matched_labels`, `matched_labels_folded`)
/// consult earlier stages before later ones.
fn stage_fire_order(rules: &[CompiledRule]) -> Vec<usize> {
    let mut order = Vec::with_capacity(rules.len());
    for stage in 0..=3u8 {
        for (index, rule) in rules.iter().enumerate() {
            if rule.stage == stage {
                order.push(index);
            }
        }
    }
    order
}

/// Exact bytes `append_rendered_template` appends, without rendering it.
/// Compilation validates the placeholders; the fallback cases mirror the
/// renderer's verbatim suffix handling so the two length calculations agree.
fn rendered_template_len(template: &str, label: &str, rule: &str) -> usize {
    let mut len = template.len();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return len;
        };
        let replacement_len = match &after[..close] {
            "label" => label.len(),
            "rule" => rule.len(),
            _ => return len,
        };
        len = len
            .saturating_sub(close + 2)
            .saturating_add(replacement_len);
        rest = &after[close + 1..];
    }
    len
}

// --- compilation -----------------------------------------------------------

/// Compile one rule, returning it and its spec-byte weight.
fn compile_rule(spec: RuleSpec, index: usize) -> Result<(CompiledRule, usize)> {
    let RuleSpec {
        name,
        label,
        priority,
        stage,
        validator,
        allow_prefixes,
        allow_exact,
        allow_case_insensitive,
        replace,
        kind,
    } = spec;
    let context = |field: &str| format!("rule {index} ({name}): {field}");
    if name.is_empty() {
        return Err(RedactorError::new(context("name must be non-empty")));
    }
    if stage > 3 {
        return Err(RedactorError::new(context("stage must be in 0..=3")));
    }
    let label = label.unwrap_or_else(|| name.clone());
    let mut spec_bytes = name.len().saturating_add(label.len());
    spec_bytes =
        spec_bytes.saturating_add(check_allowlist(&allow_prefixes, "allow_prefixes", &name)?);
    spec_bytes = spec_bytes.saturating_add(check_allowlist(&allow_exact, "allow_exact", &name)?);
    let replace = replace.unwrap_or(Replace::Literal("***".to_owned()));
    replace
        .validate()
        .map_err(|err| RedactorError::new(context(err.message())))?;
    let replacement_len = match &replace {
        Replace::Literal(value) => value.len(),
        Replace::Template(template) => rendered_template_len(template, &label, &name),
        Replace::Token(prefix) => prefix.as_deref().unwrap_or("").len() + 13,
        Replace::Drop => 0,
        Replace::MaskCapture(mask) => mask.len(),
    };
    spec_bytes = spec_bytes.saturating_add(replace.spec_bytes());

    let (kind, has_capture, replace_capture) = compile_kind(kind, &name, &mut spec_bytes)?;
    if matches!(replace, Replace::MaskCapture(_)) && !has_capture {
        return Err(RedactorError::new(context(
            "mask_capture requires a rule that defines a capture (prefix/context/kv, or a segment marked capture)",
        )));
    }
    if validator.is_some() && matches!(kind, RuleKind::Builtin(_)) {
        return Err(RedactorError::new(context(
            "validator is not allowed on a builtin rule",
        )));
    }
    // A URL is redacted as a whole token, and every generic validator asks a
    // question about a narrower capture than that, so `validator="ipv4"` on a
    // URL rule would validate nothing a caller means.
    if validator.is_some() && matches!(kind, RuleKind::Url(_)) {
        return Err(RedactorError::new(context(
            "validator is not allowed on a url rule",
        )));
    }
    if let Some(validator) = validator
        && let Some(refusal) = validator.capture_needs_a_bound(&kind)
    {
        return Err(RedactorError::new(context(refusal)));
    }
    let mut rule = CompiledRule {
        name,
        label,
        // Assigned by `number_labels` once every rule has compiled.
        label_id: 0,
        priority,
        stage,
        validator,
        allowlist: AllowList::new(&allow_exact, &allow_prefixes, allow_case_insensitive),
        replace,
        replacement_len,
        replace_capture,
        targets_capture: false,
        legacy_free_anchor_frames: false,
        log_anchor_families: 0,
        kind,
    };
    rule.targets_capture = rule_targets_capture(&rule);
    rule.legacy_free_anchor_frames = matches!(&rule.kind,
        RuleKind::Builtin(builtin) if builtin.uses_legacy_free_anchor_frames());
    rule.log_anchor_families = log_builtin_anchor_families(&rule);
    Ok((rule, spec_bytes))
}

fn check_allowlist(entries: &[String], field: &str, name: &str) -> Result<usize> {
    if entries.len() > MAX_ALLOWLIST {
        return Err(RedactorError::new(format!(
            "rule {name}: {field} has {} entries (maximum {MAX_ALLOWLIST})",
            entries.len()
        )));
    }
    let mut bytes = 0usize;
    for entry in entries {
        if entry.is_empty() {
            return Err(RedactorError::new(format!(
                "rule {name}: {field} entries must be non-empty"
            )));
        }
        bytes = bytes.saturating_add(entry.len());
    }
    Ok(bytes)
}

fn compile_kind(
    kind: RuleSpecKind,
    name: &str,
    spec_bytes: &mut usize,
) -> Result<(RuleKind, bool, bool)> {
    let context = |field: &str| format!("rule {name}: {field}");
    match kind {
        RuleSpecKind::Builtin { builtin } => Ok((RuleKind::Builtin(builtin), false, false)),
        RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left,
            right,
            escape_carveouts,
        } => {
            if prefixes.is_empty() {
                return Err(RedactorError::new(context("prefixes must be non-empty")));
            }
            for prefix in &prefixes {
                if prefix.is_empty() {
                    return Err(RedactorError::new(context(
                        "prefix entries must be non-empty",
                    )));
                }
                *spec_bytes = spec_bytes.saturating_add(prefix.len());
            }
            if min_tail == 0 {
                return Err(RedactorError::new(context("min_tail must be >= 1")));
            }
            if max_tail.is_some_and(|max| max < min_tail) {
                return Err(RedactorError::new(context("max_tail must be >= min_tail")));
            }
            *spec_bytes = (*spec_bytes).saturating_add(tail_charset.spec_bytes());
            let tail_charset = CompiledCharset::compile(&tail_charset, &context("tail_charset"))?;
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let automaton = build_automaton(&prefixes, case_insensitive)
                .map_err(|err| RedactorError::new(context(&err)))?;
            Ok((
                RuleKind::Prefix {
                    prefixes: automaton,
                    min_tail,
                    max_tail,
                    maximal,
                    tail_charset,
                    left,
                    right,
                    escape_carveouts,
                },
                true,
                false,
            ))
        }
        RuleSpecKind::Segment {
            segments,
            case_insensitive,
            left,
            right,
        } => {
            let segments =
                compile_segments(segments, name, "segments", case_insensitive, spec_bytes)?;
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let captures = segments.iter().filter(|segment| segment.capture()).count();
            if captures > 1 {
                return Err(RedactorError::new(context(
                    "at most one segment may set capture",
                )));
            }
            let run_slots = run_charsets(&segments);
            Ok((
                RuleKind::Segment {
                    segments,
                    run_slots,
                    left,
                    right,
                },
                captures == 1,
                false,
            ))
        }
        RuleSpecKind::Context {
            phrases,
            value_segments,
            sep_chars,
            max_sep_bytes,
            case_insensitive,
            left,
            right,
            target,
        } => {
            if phrases.is_empty() {
                return Err(RedactorError::new(context("phrases must be non-empty")));
            }
            for phrase in &phrases {
                if phrase.is_empty() {
                    return Err(RedactorError::new(context(
                        "phrase entries must be non-empty",
                    )));
                }
                *spec_bytes = spec_bytes.saturating_add(phrase.len());
            }
            if max_sep_bytes == 0 || max_sep_bytes > MAX_SEP_BYTES {
                return Err(RedactorError::new(format!(
                    "rule {name}: max_sep_bytes must be in 1..={MAX_SEP_BYTES}"
                )));
            }
            if sep_chars.len() > MAX_SEP_BYTES {
                return Err(RedactorError::new(format!(
                    "rule {name}: sep_chars is longer than {MAX_SEP_BYTES} bytes"
                )));
            }
            let sep: Vec<char> = sep_chars.chars().collect();
            if sep.iter().any(|&c| c == '\n' || c == '\r') {
                return Err(RedactorError::new(context(
                    "sep_chars must not contain a newline or carriage return",
                )));
            }
            *spec_bytes = (*spec_bytes).saturating_add(sep_chars.len());
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let value_segments = compile_segments(
                value_segments,
                name,
                "value_segments",
                case_insensitive,
                spec_bytes,
            )?;
            if value_segments
                .iter()
                .filter(|segment| segment.capture())
                .count()
                > 1
            {
                return Err(RedactorError::new(context(
                    "at most one segment may set capture",
                )));
            }
            let automaton = build_automaton(&phrases, case_insensitive)
                .map_err(|err| RedactorError::new(context(&err)))?;
            let replace_capture = target == RedactTarget::Value;
            let run_slots = run_charsets(&value_segments);
            Ok((
                RuleKind::Context {
                    phrases: automaton,
                    sep_chars: sep,
                    max_sep_bytes,
                    value_segments,
                    run_slots,
                    left,
                    right,
                },
                true,
                replace_capture,
            ))
        }
        RuleSpecKind::Kv {
            keys,
            key_match,
            separators,
            anchors,
            allow_spaces,
            quote_modes,
            case_insensitive,
            split_camel_case,
            separator_equivalence,
            case_fold,
            preserve_key,
        } => {
            if keys.is_empty() {
                return Err(RedactorError::new(context("keys must be non-empty")));
            }
            for key in &keys {
                if key.is_empty() {
                    return Err(RedactorError::new(context("key entries must be non-empty")));
                }
                *spec_bytes = spec_bytes.saturating_add(key.len());
            }
            if quote_modes.is_empty() {
                return Err(RedactorError::new(context("quote_modes must be non-empty")));
            }
            if separators.len() > MAX_SEP_BYTES {
                return Err(RedactorError::new(context(&format!(
                    "separators is longer than {MAX_SEP_BYTES} bytes"
                ))));
            }
            *spec_bytes = spec_bytes.saturating_add(separators.len());
            // The key lookup is the shared engine's, so every option it
            // shares with `CompiledKeyMatcher` is validated once there; the
            // rule context is added back here.
            let folded_separators = separator_equivalence || case_fold == KeyCaseFold::Unicode;
            let matcher = CompiledKeyMatcher::compile_for_kv(
                keys,
                KeyMatcherOptions {
                    mode: match key_match {
                        KeyMatch::Exact => KeyMode::Exact,
                        KeyMatch::Segment => KeyMode::Segment,
                        KeyMatch::Substring => KeyMode::Substring,
                    },
                    separators: separators.clone(),
                    case_insensitive,
                    case_fold,
                    split_camel_case,
                    separator_equivalence,
                },
            )
            .map_err(|err| RedactorError::new(context(err.message())))?;
            Ok((
                RuleKind::Kv(Box::new(KvScan {
                    matcher,
                    key_match,
                    separators,
                    folded_separators,
                    anchors,
                    allow_spaces,
                    quote_modes,
                })),
                true,
                preserve_key,
            ))
        }
        RuleSpecKind::Literals {
            literals,
            case_insensitive,
            left,
            right,
        } => {
            if literals.is_empty() {
                return Err(RedactorError::new(context("literals must be non-empty")));
            }
            for literal in &literals {
                if literal.is_empty() {
                    return Err(RedactorError::new(context(
                        "literal entries must be non-empty",
                    )));
                }
                // Charge every spelling as written, before deduplication:
                // the budget bounds what the caller configured, not what
                // survived the union.
                *spec_bytes = spec_bytes.saturating_add(literal.len());
            }
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let mut literals = literals;
            literals.sort_unstable();
            literals.dedup();
            let max_literal_bytes = literals.iter().map(String::len).max().unwrap_or(0);
            let automaton = build_literals_automaton(&literals, case_insensitive)
                .map_err(|err| RedactorError::new(context(&err)))?;
            Ok((
                RuleKind::Literals(LiteralScan {
                    automaton,
                    max_literal_bytes,
                    left,
                    right,
                }),
                false,
                false,
            ))
        }
        RuleSpecKind::Url {
            schemes,
            allow_hosts,
        } => {
            let (scanner, bytes) = UrlScanner::compile(&schemes, &allow_hosts)
                .map_err(|err| RedactorError::new(context(err.message())))?;
            *spec_bytes = spec_bytes.saturating_add(bytes);
            // A URL is redacted whole: there is no capture for a frame
            // replacement to preserve.
            Ok((RuleKind::Url(scanner), false, false))
        }
    }
}

/// The distinct charsets a segment sequence resolves runs for, in first-use
/// order: every `Run`/`Delimited` charset (`RunMemo`'s slots). Equivalent
/// normalized charsets share one slot.
fn run_charsets(segments: &[CompiledSeg]) -> Vec<CompiledCharset> {
    fn collect(seg: &CompiledSeg, out: &mut Vec<CompiledCharset>) {
        match seg {
            CompiledSeg::Run { charset, .. } | CompiledSeg::Delimited { charset, .. } => {
                if !out.contains(charset) {
                    out.push(*charset);
                }
            }
            CompiledSeg::Repeat { item, .. } => collect(item, out),
            CompiledSeg::Literal { .. } => {}
        }
    }
    let mut out = Vec::new();
    for segment in segments {
        collect(segment, &mut out);
    }
    out
}

/// Validate, charge as written, and normalize one spec segment into its
/// compiled form. `field` names the offending field on a refusal.
pub(super) fn compile_seg(
    segment: Seg,
    field: &str,
    case_insensitive: bool,
    remaining: &mut usize,
    spec_bytes: &mut usize,
) -> Result<CompiledSeg> {
    // Repeat items are segments of this rule too. Charge every nesting
    // level before recursing so a config cannot bypass the segment budget
    // (or exhaust the native stack) through a chain of Repeat items.
    if *remaining == 0 {
        return Err(RedactorError::new(format!(
            "segments must hold at most {MAX_SEGMENTS} entries, including nested repeat items"
        )));
    }
    *remaining -= 1;
    match segment {
        Seg::Literal {
            value,
            case_insensitive: own_case,
            capture,
        } => {
            if value.is_empty() {
                return Err(RedactorError::new("segment literal must be non-empty"));
            }
            *spec_bytes = (*spec_bytes).saturating_add(value.len());
            Ok(CompiledSeg::Literal {
                value,
                case_insensitive: own_case || case_insensitive,
                capture,
            })
        }
        Seg::Run {
            charset,
            min,
            max,
            maximal,
            capture,
        } => {
            if max.is_some_and(|max| max < min) {
                return Err(RedactorError::new("run max must be >= min"));
            }
            *spec_bytes = (*spec_bytes).saturating_add(charset.spec_bytes());
            let charset = CompiledCharset::compile(&charset, &format!("{field}.charset"))?;
            Ok(CompiledSeg::Run {
                charset,
                min,
                max,
                maximal,
                capture,
            })
        }
        Seg::Delimited {
            delim,
            charset,
            min_parts,
            max_parts,
            min_part_len,
            max_part_len,
            trailing_delim,
            capture,
        } => {
            if min_parts == 0 {
                return Err(RedactorError::new("delimited min_parts must be >= 1"));
            }
            if min_part_len == 0 {
                return Err(RedactorError::new("delimited min_part_len must be >= 1"));
            }
            if max_parts.is_some_and(|max| max < min_parts) {
                return Err(RedactorError::new(
                    "delimited max_parts must be >= min_parts",
                ));
            }
            if let Some(max) = max_part_len
                && max < min_part_len
            {
                return Err(RedactorError::new(
                    "delimited max_part_len must be >= min_part_len",
                ));
            }
            *spec_bytes = (*spec_bytes).saturating_add(charset.spec_bytes());
            let charset = CompiledCharset::compile(&charset, &format!("{field}.charset"))?;
            Ok(CompiledSeg::Delimited {
                delim,
                charset,
                min_parts,
                max_parts,
                min_part_len,
                max_part_len,
                trailing_delim,
                capture,
            })
        }
        Seg::Repeat {
            item,
            min,
            max,
            sep,
            capture,
        } => {
            if max == 0 || max > MAX_REPEAT {
                return Err(RedactorError::new(format!(
                    "repeat max must be in 1..={MAX_REPEAT}"
                )));
            }
            if min > max {
                return Err(RedactorError::new("repeat min must be <= max"));
            }
            let item = compile_seg(
                *item,
                &format!("{field}.item"),
                case_insensitive,
                remaining,
                spec_bytes,
            )?;
            if item.has_capture() {
                return Err(RedactorError::new(
                    "repeat items must not set capture; capture the repeat itself",
                ));
            }
            *spec_bytes = (*spec_bytes).saturating_add(sep.as_ref().map_or(0, String::len));
            Ok(CompiledSeg::Repeat {
                item: Box::new(item),
                min,
                max,
                sep,
                capture,
            })
        }
    }
}

/// Validate, charge, and normalize a segment list. `field` is the spec field
/// name used in a charset refusal.
fn compile_segments(
    segments: Vec<Seg>,
    name: &str,
    field: &str,
    case_insensitive: bool,
    spec_bytes: &mut usize,
) -> Result<Vec<CompiledSeg>> {
    if segments.is_empty() || segments.len() > MAX_SEGMENTS {
        return Err(RedactorError::new(format!(
            "rule {name}: segments must hold 1..={MAX_SEGMENTS} entries"
        )));
    }
    let mut remaining = MAX_SEGMENTS;
    let mut compiled = Vec::with_capacity(segments.len());
    for (index, segment) in segments.into_iter().enumerate() {
        let path = format!("{field}[{index}]");
        let compiled_seg =
            compile_seg(segment, &path, case_insensitive, &mut remaining, spec_bytes)
                .map_err(|err| RedactorError::new(format!("rule {name}: {}", err.message())))?;
        compiled.push(compiled_seg);
    }
    Ok(compiled)
}

fn build_automaton(
    patterns: &[String],
    case_insensitive: bool,
) -> std::result::Result<AhoCorasick, String> {
    AhoCorasickBuilder::new()
        // Overlapping iteration must see every configured alternative: a
        // leftmost-longest hit can fail its tail while a shorter one fires.
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(case_insensitive)
        .build(patterns)
        .map_err(|err| format!("could not build the pattern automaton: {err}"))
}

/// The one automaton a `literals` rule drives.
///
/// A literal set is runtime data (known secrets, hostnames, customer
/// identifiers), so its entropy and its size are both caller-controlled. The
/// engine's auto-selector would build a dense DFA for a small set, whose
/// transition table is sized for every byte in every state; the contiguous NFA
/// is the lean representation of the same language, so the kind is pinned.
/// `MAX_SPEC_BYTES` keeps every legal literal set well below the contiguous
/// NFA's state-id ceiling.
fn build_literals_automaton(
    literals: &[String],
    case_insensitive: bool,
) -> std::result::Result<AhoCorasick, String> {
    let mut builder = AhoCorasickBuilder::new();
    builder
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(case_insensitive)
        .kind(Some(AhoCorasickKind::ContiguousNFA));
    builder
        .build(literals)
        .map_err(|err| format!("could not build the literal automaton: {err}"))
}

//! Candidate generation, ordering, same-value alternatives, cluster
//! resolution, rendering, and the unresolved folded report accumulator.

use std::collections::{BTreeMap, HashMap, HashSet};

use memchr::memchr2_iter;

use crate::key_matcher_impl::{KeyScanScratch, KvSuffixHit, is_key_continue};
use crate::pii_impl;
use crate::redactor_error::{RedactorError, Result};
use crate::scrub_impl::{PreservedAnchors, active_anchor_frames};

use super::engine::CompiledRedactor;
use super::folded_map::{FoldedCache, MutatedFold, map_sorted_folded_anchor_value_frames};
use super::rules::{
    BuiltinSpans, Candidate, CompiledRule, KvScan, Lane, LiteralScan, RuleKind, UnquotedRuns,
};
use super::schema::{KeyMatch, QuoteMode, Replace};
use super::segments::{RunMemo, floor_char_boundary, match_segments, next_char};
use super::state::{InputSpan, ObligationKey, OrigToCurCursor, OriginMap, Resolved, order_by_key};

/// The unresolved folded report's accumulator. It charges the span budget as
/// each unique span is reported, so a flood aborts at `max_spans + 1` instead
/// of after its lane, and deduplicates only exact projected
/// `(start, end, rule)` ties — the one repeat two lanes can produce.
pub(super) struct UnresolvedSpans<'a> {
    redactor: &'a CompiledRedactor,
    /// Whether a second lane was scanned, and so whether a repeat is possible.
    dedupe: bool,
    reported: HashSet<(usize, usize, usize)>,
    pub(super) spans: Vec<InputSpan>,
    pub(super) overflow: Option<RedactorError>,
}

impl<'a> UnresolvedSpans<'a> {
    pub(super) fn new(redactor: &'a CompiledRedactor, dedupe: bool) -> Self {
        Self {
            redactor,
            dedupe,
            reported: HashSet::new(),
            spans: Vec::new(),
            overflow: None,
        }
    }

    /// Record one surviving candidate; `Stop` ends the lane at the first span
    /// past the budget.
    pub(super) fn keep(&mut self, candidate: Candidate) -> Verdict {
        let tie = (candidate.start, candidate.end, candidate.rule);
        if self.dedupe && !self.reported.insert(tie) {
            return Verdict::Keep;
        }
        self.spans.push(InputSpan {
            start: candidate.start,
            end: candidate.end,
            rule: candidate.rule,
        });
        match self.redactor.check_spans(self.spans.len()) {
            Ok(()) => Verdict::Keep,
            Err(error) => {
                self.overflow = Some(error);
                Verdict::Stop
            }
        }
    }
}

/// Concrete survivor consumer shared by every lane walk so
/// [`CompiledRedactor::collect_lane_survivors`] compiles once.
pub(super) enum SurvivorSink<'a, 'r> {
    Candidates(&'a mut Vec<Candidate>),
    Unresolved(&'a mut UnresolvedSpans<'r>),
    FirstHit(&'a mut bool),
}

impl SurvivorSink<'_, '_> {
    pub(super) fn push(&mut self, candidate: Candidate) -> Verdict {
        match self {
            Self::Candidates(out) => {
                out.push(candidate);
                Verdict::Keep
            }
            Self::Unresolved(report) => report.keep(candidate),
            Self::FirstHit(fired) => {
                **fired = true;
                Verdict::Stop
            }
        }
    }
}

/// What the enumeration does with one candidate, as the caller's verdict.
///
/// `Keep` and `Drop` are ordinary filters; `Skip` exempts a whole segment
/// region without emitting it; `Stop` is `contains`'s early exit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Verdict {
    /// Emit it. Contained matches are suppressed by the caller; a partial
    /// overlap must still reach fail-closed resolution.
    Keep,
    /// Drop it but keep walking: a rejected validator verdict is not a
    /// licence to spend the span.
    Drop,
    /// Do not emit it, but spend the span of a segment/kv match: the operator
    /// declared this region exempt, including anything nested inside it. For
    /// `prefix`/`context`/`builtin`/`literals` a `Skip` is non-consuming, so
    /// only that candidate is dropped and a nested one stays enumerable.
    Skip,
    /// Emit it and end the walk; nothing later can change the answer.
    Stop,
}

/// What a lane walk needs from its candidates.
///
/// Every collect-style caller wants the full survivor list in source order.
/// The fire predicate (`contains*`) answers at its first surviving candidate
/// and its closure returns [`Verdict::Stop`], so a rule whose enumeration has
/// to order candidates may skip that ordering for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CandidateWalk {
    /// Every surviving candidate, in the rule's enumeration order.
    All,
    /// The first surviving candidate is the whole answer.
    FirstSurvivor,
}

#[cfg(test)]
thread_local! {
    /// Expanded template bytes produced by the render under test.
    pub(super) static TEMPLATE_RENDERED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The byte slice a single candidate asks to redact on its own.
fn candidate_window(rule: &CompiledRule, candidate: &Candidate) -> (usize, usize) {
    match candidate.cap {
        Some(cap) if rule.targets_capture => cap,
        _ => (candidate.start, candidate.end),
    }
}

/// Is a candidate's non-empty redaction window contained in `cap`?
pub(super) fn candidate_window_covered(
    rule: &CompiledRule,
    candidate: &Candidate,
    cap: (usize, usize),
) -> bool {
    let (start, end) = candidate_window(rule, candidate);
    start >= end || (start >= cap.0 && end <= cap.1)
}

/// The source window a rule replaces, shared by rendering and the exact
/// rendered-length calculation.
fn render_window(rule: &CompiledRule, span: &Resolved) -> (usize, usize) {
    let winner = span.winner;
    let expanded = span.start != winner.start || span.end != winner.end;
    // Frame-preserving rules replace only their capture. A fail-closed merge
    // beyond the winning candidate, or an uncovered loser outside the winner's
    // capture, makes the whole union the window instead.
    let targets_capture = !expanded && span.capture_covers_cluster && rule.targets_capture;
    match winner.cap {
        Some(cap) if targets_capture => cap,
        _ => (span.start, span.end),
    }
}

/// Whether two resolved stage outputs would splice the same bytes: same
/// geometry, rule, and actual redaction window for every span.
pub(super) fn same_resolved_splices(
    rules: &[CompiledRule],
    a: &[Resolved],
    b: &[Resolved],
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(left, right)| {
            left.start == right.start
                && left.end == right.end
                && left.winner.rule == right.winner.rule
                && render_window(&rules[left.winner.rule], left)
                    == render_window(&rules[right.winner.rule], right)
        })
}

/// Map candidate geometry into the shared pre-divergence coordinates. Starts
/// and ends are ordered independently, so overlapping candidates still cost
/// one linear boundary walk rather than a search per candidate.
fn candidate_keys_in_origin(candidates: &[Candidate], map: &OriginMap) -> Vec<ObligationKey> {
    fn boundaries(
        candidates: &[Candidate],
        map: &OriginMap,
        captures: bool,
    ) -> Vec<(usize, usize)> {
        let window = |candidate: &Candidate| {
            if captures {
                candidate.cap.unwrap_or((candidate.start, candidate.end))
            } else {
                (candidate.start, candidate.end)
            }
        };
        let starts: Vec<usize> = candidates.iter().map(|c| window(c).0).collect();
        let ends: Vec<usize> = candidates.iter().map(|c| window(c).1).collect();
        let mut mapped_starts = vec![0usize; candidates.len()];
        let mut mapped_ends = vec![0usize; candidates.len()];
        let mut start_cursor = 0usize;
        for index in order_by_key(&starts) {
            mapped_starts[index] = map.map_pos(&mut start_cursor, starts[index]);
        }
        let mut end_cursor = 0usize;
        for index in order_by_key(&ends) {
            mapped_ends[index] = map.map_end_pos(&mut end_cursor, ends[index]);
        }
        mapped_starts.into_iter().zip(mapped_ends).collect()
    }

    let spans = boundaries(candidates, map, false);
    let captures = boundaries(candidates, map, true);
    candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            (
                spans[index].0,
                spans[index].1,
                candidate.cap.map(|_| captures[index]),
                candidate.rule,
            )
        })
        .collect()
}

/// Deduplicate exact candidate twins across detection lanes. A folded candidate
/// with a raw twin is an ordinary raw alternative; one without it is fold-only
/// and must not narrow a raw candidate's redaction window. Context and KV raw
/// twins use their value geometry because a fold-deleted leading scalar can
/// legitimately widen the match frame without changing the alternative value.
fn canonicalize_candidates(
    candidates: &mut Vec<Candidate>,
    rules: &[CompiledRule],
) -> HashMap<ObligationKey, usize> {
    let mut raw_context_values: HashMap<(usize, usize), usize> = HashMap::new();
    let mut raw_kv_values: HashMap<(usize, usize, usize), usize> = HashMap::new();
    for candidate in candidates.iter().filter(|c| c.lane != Lane::Folded) {
        let rule = &rules[candidate.rule];
        let Some((cap_start, cap_end)) = candidate.cap else {
            continue;
        };
        match &rule.kind {
            RuleKind::Context { .. } if rule.replace_capture => {
                raw_context_values
                    .entry((candidate.rule, cap_start))
                    .and_modify(|end| *end = (*end).min(cap_end))
                    .or_insert(cap_end);
            }
            RuleKind::Kv(_) if rule.targets_capture => {
                raw_kv_values
                    .entry((candidate.rule, cap_start, candidate.end))
                    .and_modify(|end| *end = (*end).min(cap_end))
                    .or_insert(cap_end);
            }
            _ => {}
        }
    }
    let mut indices: HashMap<ObligationKey, usize> = HashMap::with_capacity(candidates.len());
    let mut canonical: Vec<Candidate> = Vec::with_capacity(candidates.len());
    for mut candidate in candidates.drain(..) {
        if candidate.lane == Lane::Folded {
            let rule = &rules[candidate.rule];
            let has_raw_value_twin = match (&rule.kind, candidate.cap) {
                (RuleKind::Context { .. }, Some((cap_start, cap_end))) if rule.replace_capture => {
                    raw_context_values
                        .get(&(candidate.rule, cap_start))
                        .is_some_and(|raw_end| cap_end >= *raw_end)
                }
                (RuleKind::Kv(_), Some((cap_start, cap_end))) if rule.targets_capture => {
                    raw_kv_values
                        .get(&(candidate.rule, cap_start, candidate.end))
                        .is_some_and(|raw_end| cap_end >= *raw_end)
                }
                _ => false,
            };
            if has_raw_value_twin {
                candidate.lane = Lane::FoldedRawValue;
            }
        }
        let key = (
            candidate.start,
            candidate.end,
            candidate.cap,
            candidate.rule,
        );
        if let Some(&index) = indices.get(&key) {
            if candidate.lane == Lane::Raw {
                canonical[index].lane = Lane::Raw;
            } else if candidate.lane == Lane::FoldedRawValue
                && canonical[index].lane == Lane::Folded
            {
                canonical[index].lane = Lane::FoldedRawValue;
            }
            canonical[index].synthetic_obligation |= candidate.synthetic_obligation;
        } else {
            indices.insert(key, canonical.len());
            canonical.push(candidate);
        }
    }
    *candidates = canonical;
    indices
}

/// Project each resolved raw edit's actual redaction window into the folded
/// stage text and append a fail-closed obligation wherever any of that window
/// remains verbatim in the folded text. Exact duplicates are canonicalized and
/// overlap resolution merges covered obligations into the final folded edits.
/// Obligations carry `cap = None` unless the raw match frame and capture both
/// survive wholly verbatim and affinely, so an earlier folded edit that
/// consumed a later anchor cannot leave the remaining secret bytes behind.
#[expect(
    clippy::too_many_arguments,
    reason = "forwards borrowed raw-shadow maps and stage FoldedCache without allocating a wrapper"
)]
pub(super) fn project_raw_obligations(
    rules: &[CompiledRule],
    resolved_r: &[Resolved],
    raw_candidates: &[Candidate],
    raw_map: &OriginMap,
    fold_map: &OriginMap,
    fold_text: &str,
    cache: &FoldedCache,
    surviving: &mut Vec<Candidate>,
) -> Result<()> {
    let mut raw_window_cursor = 0usize;
    let mut raw_span_cursor = 0usize;
    let mut fold_window_cursor = OrigToCurCursor::new(fold_map);
    let mut fold_span_cursor = OrigToCurCursor::new(fold_map);
    let mut existing: Option<HashMap<ObligationKey, usize>> = None;
    for span_r in resolved_r {
        let rule = &rules[span_r.winner.rule];
        let (window_start, window_end) = render_window(rule, span_r);
        if window_start >= window_end {
            continue;
        }
        let (orig_window_start, orig_window_end, _) =
            raw_map.map_span_with_verbatim(&mut raw_window_cursor, window_start, window_end);
        if orig_window_start >= orig_window_end
            || !fold_window_cursor.has_verbatim_in(orig_window_start, orig_window_end)
        {
            continue;
        }
        let (orig_start, orig_end, raw_all_verbatim) =
            raw_map.map_span_with_verbatim(&mut raw_span_cursor, span_r.start, span_r.end);
        let (fold_start, fold_end, fold_all_verbatim) =
            fold_span_cursor.project_span(orig_start, orig_end);
        if fold_start > fold_end
            || fold_end > fold_text.len()
            || !fold_text.is_char_boundary(fold_start)
            || !fold_text.is_char_boundary(fold_end)
        {
            return Err(RedactorError::new(format!(
                "folded provenance projection produced an invalid span {fold_start}..{fold_end}"
            )));
        }
        // Respect cross-lane allowlist exemptions established by the folded
        // stage before initializing the dedup table or injecting an obligation.
        if cache.is_exempt_span(span_r.winner.rule, fold_start, fold_end) {
            continue;
        }
        let expanded = span_r.start != span_r.winner.start || span_r.end != span_r.winner.end;
        let raw_targeted_capture = !expanded
            && span_r.capture_covers_cluster
            && rule.targets_capture
            && span_r.winner.cap.is_some();
        let cap = if raw_all_verbatim
            && fold_all_verbatim
            && raw_targeted_capture
            && orig_window_start < orig_window_end
        {
            Some((
                fold_start + (orig_window_start - orig_start),
                fold_start + (orig_window_end - orig_start),
            ))
        } else {
            None
        };
        if let Some((cap_start, cap_end)) = cap
            && (cap_start > cap_end
                || cap_end > fold_text.len()
                || !fold_text.is_char_boundary(cap_start)
                || !fold_text.is_char_boundary(cap_end))
        {
            return Err(RedactorError::new(format!(
                "folded provenance projection produced an invalid capture {cap_start}..{cap_end}"
            )));
        }
        let seen = existing.get_or_insert_with(|| {
            // A raw scan of the diverged folded text is not necessarily a
            // candidate the raw shadow saw: an earlier folded edit may have
            // created its boundary or anchor. Preserve same-value narrowing
            // only for exact original-geometry candidates present in the raw
            // shadow; every other candidate is fold-only for poisoning.
            let raw_keys: HashSet<ObligationKey> =
                candidate_keys_in_origin(raw_candidates, raw_map)
                    .into_iter()
                    .collect();
            let folded_keys = candidate_keys_in_origin(surviving, fold_map);
            for (candidate, key) in surviving.iter_mut().zip(folded_keys) {
                if candidate.lane == Lane::Raw && !raw_keys.contains(&key) {
                    candidate.lane = Lane::Folded;
                }
            }
            // An exact raw twin makes a folded candidate an ordinary raw
            // alternative, not a fold-only candidate that may narrow a raw
            // obligation. Canonicalize those duplicates before resolution.
            canonicalize_candidates(surviving, rules)
        });
        let key = (fold_start, fold_end, cap, span_r.winner.rule);
        if let Some(&index) = seen.get(&key) {
            // Deduplication must not strip the obligation's poisoning: this
            // exact candidate still has to resist a fold-only alternative.
            surviving[index].synthetic_obligation = true;
        } else {
            seen.insert(key, surviving.len());
            let mut candidate = Candidate::new(fold_start, fold_end, cap, span_r.winner.rule);
            candidate.synthetic_obligation = true;
            surviving.push(candidate);
        }
    }
    Ok(())
}

/// Exact rendered bytes for `span`, including any preserved frame but without
/// allocating the replacement. Template expansion was measured at compile
/// time, so this is arithmetic over the rule and the render window.
pub(super) fn rendered_span_len(rules: &[CompiledRule], span: &Resolved) -> usize {
    let rule = &rules[span.winner.rule];
    let (window_start, window_end) = render_window(rule, span);
    (window_start - span.start)
        .saturating_add(rule.replacement_len)
        .saturating_add(span.end - window_end)
}

pub(super) fn render_span(
    rules: &[CompiledRule],
    salt: &str,
    span: &Resolved,
    text: &str,
    out: &mut String,
) -> (usize, usize) {
    let rule = &rules[span.winner.rule];
    let (window_start, window_end) = render_window(rule, span);
    out.push_str(&text[span.start..window_start]);
    #[cfg(test)]
    let rendered_start = out.len();
    match &rule.replace {
        Replace::MaskCapture(mask) => out.push_str(mask),
        Replace::Literal(value) => out.push_str(value),
        Replace::Template(template) => {
            append_rendered_template(template, &rule.label, &rule.name, out)
        }
        Replace::Token(prefix) => {
            if let Some(prefix) = prefix.as_deref() {
                out.push_str(prefix);
            }
            out.push('~');
            pii_impl::write_token_digest(out, salt, &text[window_start..window_end]);
        }
        Replace::Drop => {}
    }
    #[cfg(test)]
    if matches!(&rule.replace, Replace::Template(_)) {
        TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(out.len() - rendered_start));
    }
    out.push_str(&text[window_end..span.end]);
    (window_start, window_end)
}

/// Append placeholders recognized in the template directly to `out`. Metadata
/// is copied verbatim: a label such as `{rule}` is data, not another
/// substitution pass.
fn append_rendered_template(template: &str, label: &str, rule: &str, out: &mut String) {
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            // Compilation rejects this shape; retaining it verbatim keeps
            // this renderer total even for a future direct caller.
            out.push_str(&rest[open..]);
            return;
        };
        match &after[..close] {
            "label" => out.push_str(label),
            "rule" => out.push_str(rule),
            // Compilation rejects unknown placeholders. Copy an unknown one
            // rather than silently deleting metadata if this helper changes.
            _ => {
                out.push_str(&rest[open..]);
                return;
            }
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
}

/// Are `a` and `b` mutually compatible same-value alternative recognizers?
///
/// Both clauses require a non-empty value capture and define disjoint
/// equivalence keys:
/// - `Context` with `redact_target="value"` (`replace_capture == true`) and a
///   non-empty value capture sharing `cap.start` (alternative value grammars
///   for the same field, including nested trigger phrases and folded
///   leading-invisible alignments);
/// - `Kv` with capture-targeting replacement (`preserve_key=true` or
///   `MaskCapture`, excluding `Drop` and `preserve_key=false`) sharing the same
///   non-empty value capture `cap` and closing boundary `end` (nested key
///   suffixes or folded leading-invisible alignments with identical unquoted
///   value and closing framing, zero tail-drop risk).
pub(super) fn same_value_alternative(a: &Candidate, b: &Candidate, rules: &[CompiledRule]) -> bool {
    // Exact raw twins and raw same-value alternatives are canonicalized before
    // resolution. Only a candidate with no raw provenance may not narrow a raw
    // candidate, whether that candidate came from the stage scan or a shadow.
    if (a.lane == Lane::Folded && b.lane != Lane::Folded)
        || (b.lane == Lane::Folded && a.lane != Lane::Folded)
        || (a.synthetic_obligation && b.lane == Lane::Folded)
        || (b.synthetic_obligation && a.lane == Lane::Folded)
    {
        return false;
    }
    let rule_a = &rules[a.rule];
    let rule_b = &rules[b.rule];
    let compatible = match (&rule_a.kind, &rule_b.kind) {
        (RuleKind::Context { .. }, RuleKind::Context { .. })
            if rule_a.replace_capture && rule_b.replace_capture =>
        {
            matches!((a.cap, b.cap), (Some((sa, ea)), Some((sb, eb))) if sa < ea && sb < eb && sa == sb)
        }
        (RuleKind::Kv(_), RuleKind::Kv(_)) if rule_a.targets_capture && rule_b.targets_capture => {
            matches!(a.cap, Some((s, e)) if s < e) && a.cap == b.cap && a.end == b.end
        }
        _ => false,
    };
    if !compatible {
        return false;
    }
    let capture_covers = |winner: &Candidate, loser: &Candidate| match (winner.cap, loser.cap) {
        (Some((ws, we)), Some((ls, le))) => ws <= ls && we >= le,
        _ => false,
    };
    if a.synthetic_obligation || b.synthetic_obligation {
        let (synthetic, other) = if a.synthetic_obligation {
            (a, b)
        } else {
            (b, a)
        };
        // The shadow already resolved the raw alternatives. Its winner keeps
        // that authority; any candidate displacing it must cover the obligation.
        return beats(synthetic, other, rules) || capture_covers(other, synthetic);
    }
    let a_folded_value = a.lane == Lane::FoldedRawValue;
    let b_folded_value = b.lane == Lane::FoldedRawValue;
    if !a_folded_value && !b_folded_value {
        return true;
    }
    if rule_a.priority != rule_b.priority {
        // Priority outranks geometry, so folding cannot change this relative
        // ranking or the raw pipeline's chosen alternative.
        return true;
    }
    // Equal-priority alternatives use span geometry before rule order. A fold
    // can widen that geometry and elect a narrower capture than the raw scan;
    // permit the changed ranking only when it preserves the loser's coverage.
    let (winner, loser) = if beats(a, b, rules) { (a, b) } else { (b, a) };
    capture_covers(winner, loser)
}

/// For an unexpanded non-alternative cluster with a frame-preserving winner,
/// verify that every non-empty candidate redaction window in `cluster` is
/// covered by `winner.cap` (or is an exact same-span full-match priority
/// override against a non-empty capture).
fn cluster_capture_covers(
    candidates: &[Candidate],
    cluster: &[usize],
    rules: &[CompiledRule],
    winner: Candidate,
) -> bool {
    let winner_rule = &rules[winner.rule];
    let Some((cap_start, cap_end)) = winner.cap.filter(|_| winner_rule.targets_capture) else {
        return false;
    };
    if cluster.len() <= 1 || (cap_start == winner.start && cap_end == winner.end) {
        return true;
    }
    for &idx in cluster {
        let c = candidates[idx];
        let c_rule = &rules[c.rule];
        let covered = candidate_window_covered(c_rule, &c, (cap_start, cap_end))
            || (!c_rule.targets_capture
                && !c.synthetic_obligation
                && c.lane == winner.lane
                && c.start == winner.start
                && c.end == winner.end
                && cap_start < cap_end);
        if !covered {
            return false;
        }
    }
    true
}

/// Active overlap cluster tracked during `resolve`.
struct ActiveCluster {
    union_start: usize,
    union_end: usize,
    winner: Candidate,
    cluster_lo: usize,
    alternatives_only: bool,
}

fn emit_cluster(
    cluster: ActiveCluster,
    cluster_hi: usize,
    candidates: &[Candidate],
    order: &[usize],
    rules: &[CompiledRule],
) -> Resolved {
    if cluster.alternatives_only {
        debug_assert!(
            cluster_hi - cluster.cluster_lo <= 1 || cluster.winner.cap.is_some_and(|(s, e)| s < e),
            "multi-candidate same-value alternative cluster must have a non-empty winner capture",
        );
        return Resolved {
            start: cluster.winner.start,
            end: cluster.winner.end,
            winner: cluster.winner,
            capture_covers_cluster: true,
        };
    }
    let expanded =
        cluster.union_start != cluster.winner.start || cluster.union_end != cluster.winner.end;
    let capture_covers_cluster = !expanded
        && cluster_capture_covers(
            candidates,
            &order[cluster.cluster_lo..cluster_hi],
            rules,
            cluster.winner,
        );
    Resolved {
        start: cluster.union_start,
        end: cluster.union_end,
        winner: cluster.winner,
        capture_covers_cluster,
    }
}

/// The name offset of an anchor frame whose protected start may include the
/// separator immediately before the key name.
fn anchor_name_start(text: &str, frame_start: usize) -> usize {
    match text[frame_start..].chars().next() {
        Some(c) if c.is_ascii_alphanumeric() => frame_start,
        Some(c) => frame_start + c.len_utf8(),
        None => frame_start,
    }
}

/// Drop a builtin candidate whose anchor name and delimiter another surviving
/// log-builtin candidate masks. The earlier lane's replacement erases the
/// nested anchor before its scanner could fire in the canonical pass chain;
/// without this, a fail-closed nested span can extend past its own anchor to
/// swallow a safe query sibling in failure resolution's union.
///
/// Runs only when two log-builtin candidates overlap and only for candidates
/// whose span starts at an owner-valid anchor frame's value boundary. Every
/// candidate's own filters have already run, so an exempted or rejected owner
/// never suppresses a surviving nested credential.
fn suppress_nested_builtin_anchors(
    candidates: &[Candidate],
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
    folded: Option<&MutatedFold>,
) -> Option<Vec<bool>> {
    if candidates.len() < 2 || !anchors.any() {
        return None;
    }
    let families: Vec<u8> = candidates
        .iter()
        .map(|candidate| rules[candidate.rule].log_anchor_families)
        .collect();
    let candidate_starts: Vec<usize> = candidates.iter().map(|c| c.start).collect();
    let mut order = order_by_key(&candidate_starts);
    order.retain(|&index| families[index] != 0);
    if order.len() < 2 {
        return None;
    }
    let mut max_end = 0usize;
    let mut overlapping = false;
    for &index in &order {
        let candidate = candidates[index];
        if candidate.start < max_end {
            overlapping = true;
            break;
        }
        max_end = max_end.max(candidate.end);
    }
    if !overlapping {
        return None;
    }
    let mut frames = active_anchor_frames(text, anchors);
    if let Some(folded) = folded
        && let Some(origins) = folded.origins.as_deref()
    {
        let mut projected = active_anchor_frames(&folded.text, anchors);
        map_sorted_folded_anchor_value_frames(text, &folded.text, origins, &mut projected);
        if !projected.is_empty() {
            frames.extend_from_slice(&projected);
            frames.sort_unstable_by_key(|frame| (frame.end, frame.start, frame.families));
        }
    }
    if frames.is_empty() {
        return None;
    }
    let mut suppressed = vec![false; candidates.len()];
    let mut active_survivors: Vec<usize> = Vec::new();
    let mut any = false;
    for &index in &order {
        let candidate = candidates[index];
        active_survivors.retain(|&survivor| candidates[survivor].end > candidate.start);
        let frame_start = frames.partition_point(|frame| frame.end < candidate.start);
        let mut nested = false;
        for frame in &frames[frame_start..] {
            if frame.end != candidate.start {
                break;
            }
            if frame.families & families[index] == 0 {
                continue;
            }
            let anchor_start = anchor_name_start(text, frame.start);
            let suppressed_by = active_survivors.iter().any(|&survivor_index| {
                let survivor = candidates[survivor_index];
                survivor.start <= anchor_start
                    && (survivor.end >= candidate.end
                        || text.as_bytes().get(survivor.end) == Some(&b'&'))
                    && beats(&survivor, &candidate, rules)
            });
            if suppressed_by {
                suppressed[index] = true;
                any = true;
                nested = true;
                break;
            }
        }
        if !nested {
            active_survivors.push(index);
        }
    }
    any.then_some(suppressed)
}

/// Group overlapping candidates within one stage into resolved disjoint spans.
///
/// Cluster membership always uses the provisional match union `[min(start),
/// max(end))`. If every candidate in the cluster is a compatible same-value
/// alternative, the ranked winner's own match geometry is emitted; otherwise
/// the provisional match union is emitted with capture coverage verified before
/// any frame-preserving render.
pub(super) fn resolve_raw(
    candidates: &[Candidate],
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
) -> Vec<Resolved> {
    resolve_raw_with_fold(candidates, rules, text, anchors, None)
}

fn resolve_raw_with_fold(
    candidates: &[Candidate],
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
    folded: Option<&MutatedFold>,
) -> Vec<Resolved> {
    let suppressed = suppress_nested_builtin_anchors(candidates, rules, text, anchors, folded);
    let filtered = suppressed.map(|suppressed| {
        candidates
            .iter()
            .enumerate()
            .filter(|(index, _)| !suppressed[*index])
            .map(|(_, candidate)| *candidate)
            .collect::<Vec<_>>()
    });
    let candidates = filtered.as_deref().unwrap_or(candidates);
    // Start order only: the cluster below merges every equal-start and
    // overlapping candidate, and `beats` breaks ties fail-closed down to
    // capture width (`order_by_key` is also a stable sort, so identical-rank
    // candidates stay deterministic).
    let starts: Vec<usize> = candidates.iter().map(|c| c.start).collect();
    let order = order_by_key(&starts);
    let mut out: Vec<Resolved> = Vec::new();
    let mut cluster: Option<ActiveCluster> = None;
    for (pos, &index) in order.iter().enumerate() {
        let candidate = candidates[index];
        match &mut cluster {
            Some(active) if candidate.start < active.union_end => {
                if active.alternatives_only {
                    active.alternatives_only =
                        same_value_alternative(&candidate, &active.winner, rules);
                }
                active.union_end = active.union_end.max(candidate.end);
                active.union_start = active.union_start.min(candidate.start);
                if beats(&candidate, &active.winner, rules) {
                    active.winner = candidate;
                }
            }
            _ => {
                if let Some(finished) = cluster.take() {
                    out.push(emit_cluster(finished, pos, candidates, &order, rules));
                }
                cluster = Some(ActiveCluster {
                    union_start: candidate.start,
                    union_end: candidate.end,
                    winner: candidate,
                    cluster_lo: pos,
                    alternatives_only: true,
                });
            }
        }
    }
    if let Some(finished) = cluster {
        out.push(emit_cluster(
            finished,
            order.len(),
            candidates,
            &order,
            rules,
        ));
    }
    out
}

/// Canonicalize mixed-lane candidates, then resolve them.
pub(super) fn resolve(
    mut candidates: Vec<Candidate>,
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
    folded: Option<&MutatedFold>,
) -> Vec<Resolved> {
    let has_raw = candidates.iter().any(|c| c.lane != Lane::Folded);
    let has_folded_capture = candidates
        .iter()
        .any(|c| c.lane == Lane::Folded && rules[c.rule].targets_capture);
    // Shadow projection has already deduplicated and classified its candidates.
    let already_canonical = candidates.iter().any(|c| c.synthetic_obligation);
    if has_raw && has_folded_capture && !already_canonical {
        canonicalize_candidates(&mut candidates, rules);
    }
    resolve_raw_with_fold(&candidates, rules, text, anchors, folded)
}

/// The winning candidate's ranking: priority desc, original span length
/// desc, original start asc, rule index asc, capture length desc.
/// Capture length breaks exact `(span, rule)` ties between the folded and
/// raw lanes fail-closed: whichever lane's capture covers more original
/// bytes wins (whether the folded lane absorbed a fold-dropped separator or
/// the raw lane kept a scalar that NFKC folded into a separator).
fn beats(candidate: &Candidate, current: &Candidate, rules: &[CompiledRule]) -> bool {
    let cap_len = |c: &Candidate| {
        c.cap
            .map_or(c.end - c.start, |(start, end)| end.saturating_sub(start))
    };
    let a = &rules[candidate.rule];
    let b = &rules[current.rule];
    let rank_a = (
        a.priority,
        candidate.end - candidate.start,
        std::cmp::Reverse(candidate.start),
        std::cmp::Reverse(candidate.rule),
        cap_len(candidate),
    );
    let rank_b = (
        b.priority,
        current.end - current.start,
        std::cmp::Reverse(current.start),
        std::cmp::Reverse(current.rule),
        cap_len(current),
    );
    rank_a > rank_b
}

/// One rule's candidate enumeration for `text`.
///
/// `keep` is the caller's verdict on a candidate: the enumeration emits
/// only what the caller keeps. For `segment` and `kv`, only an EXEMPT match
/// consumes its span: any other match can have a partial overlap that extends
/// beyond it, and spending the span here would hide the tail the fail-closed
/// union exists to redact (`docs/api.md`, the rule mapping). Every caller
/// passes the same predicate its own post-pass would apply; the folded lane
/// reads its candidates in folded coordinates, and the predicate validates
/// the folded capture while it allowlists the candidate projected back onto
/// the original stage text. `builtin_spans` carries builtin spans whose
/// internal exemptions already used that projection; every other kind passes
/// an empty `BuiltinSpans`.
pub(super) fn rule_candidates<F: FnMut(&Candidate) -> Verdict>(
    rule: &CompiledRule,
    index: usize,
    walk: CandidateWalk,
    text: &str,
    keep: &mut F,
    builtin_spans: &BuiltinSpans,
) {
    match &rule.kind {
        RuleKind::Builtin(_) => {
            // Provenance lists are deduplicated subsets of `spans` in the same
            // merge order, so membership needs no per-candidate binary search.
            // A wider independent lane can contain a strict span; carry that
            // ownership on the wider candidate because per-rule containment
            // will suppress the nested strict candidate before cross-rule
            // strict subsumption runs.
            let mut strict_index = 0usize;
            let mut companion_index = 0usize;
            let mut api_key_owner_index = 0usize;
            let mut api_key_fallback_index = 0usize;
            let mut anchor_index = 0usize;
            let mut quoted_index = 0usize;
            for &span in &builtin_spans.spans {
                let (start, end) = span;
                let strict_span = builtin_spans.strict_auth.get(strict_index);
                let strict_auth = strict_span.is_some_and(|&(strict_start, strict_end)| {
                    start <= strict_start && strict_end <= end
                });
                let strict_exact = strict_span == Some(&span);
                // A wider fallback can contain a strict span which is also
                // emitted next. Advance only past the strict span itself so
                // the nested candidate retains its ownership for suppression.
                strict_index += usize::from(strict_exact);
                let companion_span =
                    builtin_spans.auth_companion.get(companion_index) == Some(&span);
                companion_index += usize::from(companion_span);
                // An exact strict/fallback duplicate is the strict survivor,
                // not a companion that may suppress itself. Only a wider
                // fallback remains companion-eligible.
                let auth_companion = companion_span && !strict_exact;
                let api_key_owner =
                    builtin_spans.api_key_owner.get(api_key_owner_index) == Some(&span);
                api_key_owner_index += usize::from(api_key_owner);
                let api_key_query_fallback = builtin_spans
                    .api_key_query_fallback
                    .get(api_key_fallback_index)
                    == Some(&span);
                api_key_fallback_index += usize::from(api_key_query_fallback);
                let anchor_aware_span = !builtin_spans.anchor_aware_all
                    && builtin_spans.anchor_aware.get(anchor_index) == Some(&span);
                let anchor_aware = builtin_spans.anchor_aware_all || anchor_aware_span;
                anchor_index += usize::from(anchor_aware_span);
                let quoted_container =
                    builtin_spans.quoted_containers.get(quoted_index) == Some(&span);
                quoted_index += usize::from(quoted_container);
                let mut candidate = Candidate::new(start, end, None, index);
                candidate.strict_auth = strict_auth;
                candidate.auth_companion = auth_companion;
                candidate.api_key_owner = api_key_owner;
                candidate.api_key_query_fallback = api_key_query_fallback;
                candidate.anchor_aware = anchor_aware;
                candidate.quoted_container = quoted_container;
                if matches!(keep(&candidate), Verdict::Stop) {
                    break;
                }
            }
        }
        RuleKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            left,
            right,
            escape_carveouts,
        } => {
            let bytes = text.as_bytes();
            let mut memo = RunMemo::new(std::slice::from_ref(tail_charset), text);
            for hit in prefixes.find_overlapping_iter(text) {
                let start = hit.start();
                let tail_start = hit.end();
                // A failed left boundary rejects the candidate UNLESS the
                // glue before it is a complete escape sequence (`%2F`,
                // `\u0022`, a CSI span): then the marker starts fresh
                // behind formatting rather than inside a longer token.
                let escape_glue = *escape_carveouts
                    && start > 0
                    && (pii_impl::escape_ends_before(bytes, start)
                        || pii_impl::ansi_csi_ends_before(bytes, start));
                if !left.holds_before(text, start) && !escape_glue {
                    continue;
                }
                // The tail is one charset run from `tail_start`; the memo
                // resolves its end in O(1) after the run's first walk, so a
                // flood of repeated prefixes sharing one long tail stays
                // linear.
                let available = memo.end(tail_charset, tail_start) - tail_start;
                let count = match max_tail {
                    Some(limit) => available.min(*limit),
                    None => available,
                };
                if count < *min_tail {
                    continue;
                }
                let mut end = tail_start + count;
                if !*maximal {
                    end = tail_start + *min_tail;
                }
                if !text.is_char_boundary(end) {
                    if !*maximal {
                        continue;
                    }
                    end = floor_char_boundary(text, end);
                    if end - tail_start < *min_tail {
                        continue;
                    }
                }
                if !right.holds_after(text, end) {
                    continue;
                }
                let candidate = Candidate::new(start, end, Some((tail_start, end)), index);
                if matches!(keep(&candidate), Verdict::Stop) {
                    break;
                }
            }
        }
        RuleKind::Segment {
            segments,
            run_slots,
            left,
            right,
        } => {
            let bytes = text.as_bytes();
            let mut memo = RunMemo::new(run_slots, text);
            let mut pos = 0usize;
            while pos < text.len() {
                if left.holds_before(text, pos)
                    && let Some((end, cap)) = match_segments(segments, bytes, pos, &mut memo)
                    && end > pos
                    && right.holds_after(text, end)
                {
                    let candidate = Candidate::new(pos, end, cap, index);
                    // A contained survivor is redundant and the caller
                    // suppresses it, but a later match can extend beyond this
                    // one (`aba` in `ababa`). Resume one scalar in so that
                    // partial overlap reaches the fail-closed union instead
                    // of leaving its tail behind. An exempt region alone
                    // spends its span. One attempt per position plus the run
                    // memo keep that linear.
                    match keep(&candidate) {
                        Verdict::Keep | Verdict::Drop => {}
                        Verdict::Skip => {
                            pos = end;
                            continue;
                        }
                        Verdict::Stop => break,
                    }
                }
                pos += next_char(text, pos).map_or(1, char::len_utf8);
            }
        }
        RuleKind::Context {
            phrases,
            sep_chars,
            max_sep_bytes,
            value_segments,
            run_slots,
            left,
            right,
        } => {
            let bytes = text.as_bytes();
            let mut memo = RunMemo::new(run_slots, text);
            for hit in phrases.find_overlapping_iter(text) {
                let phrase_start = hit.start();
                let phrase_end = hit.end();
                if !left.holds_before(text, phrase_start) {
                    continue;
                }
                // The horizontal separator: at most `max_sep_bytes`, never
                // crossing a line (compile refuses `\n`/`\r` in the set).
                let mut value_start = phrase_end;
                let mut sep_bytes = 0usize;
                while sep_bytes < *max_sep_bytes {
                    match next_char(text, value_start) {
                        Some(c)
                            if sep_chars.contains(&c)
                                && sep_bytes + c.len_utf8() <= *max_sep_bytes =>
                        {
                            sep_bytes += c.len_utf8();
                            value_start += c.len_utf8();
                        }
                        _ => break,
                    }
                }
                // The separator is what makes a trigger a context: zero
                // separator bytes is `mrnabc`, an identifier, not a field.
                if sep_bytes == 0 {
                    continue;
                }
                let Some((value_end, _)) =
                    match_segments(value_segments, bytes, value_start, &mut memo)
                else {
                    continue;
                };
                if !right.holds_after(text, value_end) {
                    continue;
                }
                // The match is always the full phrase..value frame (so a
                // report names what the rule matched and `mask_capture`
                // can preserve the frame); `redact_target` decides whether
                // a literal/template/token replacement replaces only the
                // value (`replace_capture`) or the whole frame.
                let candidate = Candidate::new(
                    phrase_start,
                    value_end,
                    Some((value_start, value_end)),
                    index,
                );
                if matches!(keep(&candidate), Verdict::Stop) {
                    break;
                }
            }
        }
        RuleKind::Kv(scan) => {
            kv_candidates(index, text, scan, keep);
        }
        RuleKind::Literals(scan) => {
            literal_candidates(
                scan,
                text,
                index,
                walk == CandidateWalk::FirstSurvivor,
                keep,
            );
        }
        RuleKind::Url(scan) => {
            // A URL token is whole and never overlaps the next one, so the
            // walk needs no ordering and the first survivor stops it.
            scan.find_spans(text, |span| {
                let candidate = Candidate::new(span.start, span.end, None, index);
                match keep(&candidate) {
                    Verdict::Stop => std::ops::ControlFlow::Break(()),
                    _ => std::ops::ControlFlow::Continue(()),
                }
            });
        }
    }
}

/// One `literals` rule's candidate spans.
///
/// Aho-Corasick reports matches in ascending END order. For nested literals
/// that can present a shorter spelling before the longer one that contains it
/// (`foo` before `foo_bar` in `foo_bar`), so an unresolved span report would
/// list the nested spelling beside the longer literal and overlap resolution
/// would see a redundant candidate. This walk groups matches by START and
/// presents each start longest first, which makes the caller's containment
/// suppression deterministic: the longest literal at a start wins, and only a
/// match that extends past it survives. A match the allowlist or validator
/// rejects does not spend its span, so a shorter literal nested inside a
/// rejected longer one is still enumerated.
///
/// Grouping costs a bounded buffer. A match starting at `s` ends no later than
/// `s + max_literal_bytes`, and the spec budget bounds that at
/// [`MAX_SPEC_BYTES`], so a start has reported every match it has once a hit
/// ends past `s + max_literal_bytes`. Starts are drained at that horizon and
/// the rest at end of input, so only the active window is buffered whatever
/// the literal set's shape.
///
/// `first_survivor` is the fire predicate's walk: order is irrelevant to it,
/// so it scans the automaton directly and stops at the first candidate the
/// caller keeps, with no buffer at all.
fn literal_candidates<F: FnMut(&Candidate) -> Verdict>(
    scan: &LiteralScan,
    text: &str,
    index: usize,
    first_survivor: bool,
    keep: &mut F,
) {
    literal_candidates_with_pending_hook(scan, text, index, first_survivor, keep, |_| {});
}

pub(super) fn literal_candidates_with_pending_hook<F: FnMut(&Candidate) -> Verdict>(
    scan: &LiteralScan,
    text: &str,
    index: usize,
    first_survivor: bool,
    keep: &mut F,
    mut on_pending: impl FnMut(usize),
) {
    let bounded = |hit: &aho_corasick::Match| {
        scan.left.holds_before(text, hit.start()) && scan.right.holds_after(text, hit.end())
    };
    if first_survivor {
        for hit in scan.automaton.find_overlapping_iter(text) {
            if !bounded(&hit) {
                continue;
            }
            let candidate = Candidate::new(hit.start(), hit.end(), None, index);
            if matches!(keep(&candidate), Verdict::Stop) {
                return;
            }
        }
        return;
    }
    let mut pending: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for hit in scan.automaton.find_overlapping_iter(text) {
        if !bounded(&hit) {
            continue;
        }
        pending.entry(hit.start()).or_default().push(hit.end());
        on_pending(pending.len());
        while let Some((&start, _)) = pending.first_key_value() {
            // Every match starting at `start` has ended by
            // `start + max_literal_bytes`; once this hit ends past that, the
            // start is complete.
            if start.saturating_add(scan.max_literal_bytes) >= hit.end() {
                break;
            }
            let ends = pending.remove(&start).expect("the first key is present");
            if drain_literal_start(ends, start, index, keep) {
                return;
            }
        }
    }
    for (start, ends) in pending {
        if drain_literal_start(ends, start, index, keep) {
            return;
        }
    }
}

/// Present one start's literal ends longest first, and report whether the
/// caller asked the walk to stop. A literal match is one literal, never a
/// region, so its exemptions and rejections spend nothing (`Skip` is
/// non-consuming, matching `builtin`/`prefix`/`context`).
fn drain_literal_start<F: FnMut(&Candidate) -> Verdict>(
    mut ends: Vec<usize>,
    start: usize,
    index: usize,
    keep: &mut F,
) -> bool {
    ends.sort_unstable_by(|a, b| b.cmp(a));
    ends.dedup();
    for end in ends {
        let candidate = Candidate::new(start, end, None, index);
        if matches!(keep(&candidate), Verdict::Stop) {
            return true;
        }
    }
    false
}

fn kv_candidates(
    index: usize,
    text: &str,
    scan: &KvScan,
    keep: &mut impl FnMut(&Candidate) -> Verdict,
) {
    let KvScan {
        matcher,
        key_match,
        separators,
        folded_separators,
        anchors,
        allow_spaces,
        quote_modes,
    } = scan;
    let (allow_spaces, folded_separators) = (*allow_spaces, *folded_separators);
    let bytes = text.as_bytes();
    // One reusable buffer for the whole delimiter loop: resolving a key costs
    // no per-delimiter allocation.
    let mut scratch = KeyScanScratch::new();
    let mut consumed = 0usize;
    // A rejected candidate does not spend its value, so the delimiters
    // inside it are enumerated too and each asks for the end of the run it
    // starts in. Nested `unquoted` candidates share one run end (the class
    // excludes whitespace and separators but neither `=` nor `:`). Each quote
    // grammar's walks are disjoint, and the closed mode set bounds re-reads
    // across grammars. The memo keeps a delimiter-dense rejection linear: a
    // walk is only performed at a start at or past the memoized run's end, so
    // the unquoted walks are disjoint too.
    let mut unquoted = UnquotedRuns::default();
    for delim in memchr2_iter(b'=', b':', bytes) {
        if delim < consumed {
            continue;
        }
        let mut key_end = delim;
        if allow_spaces {
            while key_end > consumed && matches!(bytes[key_end - 1], b' ' | b'\t') {
                key_end -= 1;
            }
        }
        // A quoted key's closing quote is framing, not part of the key.
        // `Anchor::Json` checks it at `key_end`, after this adjustment.
        if key_end > consumed && matches!(bytes[key_end - 1], b'"' | b'\'') {
            key_end -= 1;
            if key_end > consumed && bytes[key_end - 1] == b'\\' {
                key_end -= 1;
            }
        }
        // Compile rejects empty keys, so when `key_end` sits exactly at
        // `consumed` no key fits between them and nothing can match; this
        // also keeps `key_end - 1` in bounds when both are zero.
        if key_end == consumed {
            continue;
        }
        let (key_start, token_start) = match key_match {
            KeyMatch::Substring => {
                let Some((key_start, token_start)) =
                    matcher.substring_key(text, key_end, consumed, &mut scratch)
                else {
                    continue;
                };
                (key_start, token_start)
            }
            KeyMatch::Exact | KeyMatch::Segment => {
                // The suffix geometry `kv` has always had: the longest
                // registered key ending at the delimiter whose left boundary
                // holds, falling through to a shorter suffix when the longer
                // one starts inside a word. The engine resolves the keys in
                // canonical space (folding, camelCase, separator equivalence)
                // and this loop keeps the boundary rule.
                let segment = *key_match == KeyMatch::Segment;
                let key_start = matcher.suffix_key(
                    text,
                    key_end,
                    consumed,
                    &mut scratch,
                    &mut |hit: KvSuffixHit| {
                        let mut boundary = hit.start == 0 || hit.camel_boundary;
                        if !boundary {
                            let previous = bytes[hit.start - 1];
                            boundary = !is_key_continue(previous);
                            if !boundary && segment {
                                boundary = if folded_separators {
                                    matcher.is_separator(previous)
                                } else {
                                    separators.as_bytes().contains(&previous)
                                };
                            }
                        }
                        boundary
                    },
                );
                let Some(key_start) = key_start else {
                    continue;
                };
                // Anchors judge the start of the enclosing key token, not the
                // matched suffix: `?api_key=1` under `Anchor::Query` is
                // anchored at the `?` before `api`, not at the `_` before `key`.
                let token_start = if anchors.is_empty() || !segment {
                    key_start
                } else {
                    segment_token_start(bytes, key_start, consumed, separators)
                };
                (key_start, token_start)
            }
        };
        // Anchors judge the start of the enclosing key token (`token_start`);
        // replacement geometry still starts at `key_start`.
        if !anchors.is_empty()
            && !anchors
                .iter()
                .any(|anchor| anchor.holds(bytes, token_start, key_end))
        {
            continue;
        }
        let mut value_start = delim + 1;
        if allow_spaces {
            while value_start < bytes.len() && matches!(bytes[value_start], b' ' | b'\t') {
                value_start += 1;
            }
        }
        // Overlapping quote grammars must not make caller order a secrecy
        // decision: ordinary `single` closes on the first half of a libpq
        // doubled quote, while `libpq_single` consumes the whole value. The
        // longest full value wins, and its inner span is the one the
        // replacement and filters target.
        let Some(value) = quote_modes
            .iter()
            .filter_map(|mode| match mode {
                QuoteMode::Unquoted => unquoted.span(bytes, value_start),
                mode => mode.value_span(bytes, value_start),
            })
            .max_by_key(|span| span.end)
        else {
            continue;
        };
        // An empty quoted value is not a credential: mask nothing rather
        // than rewriting `""` to `"***"`.
        if value.inner.0 == value.inner.1 {
            continue;
        }
        let candidate = Candidate::new(key_start, value.end, Some(value.inner), index);
        // An allowlisted pair is the operator declaring the region safe and
        // spends its value. Every other verdict leaves later delimiters
        // visible: a nested pair inside this value is its own candidate (an
        // unquoted value even ends at its opening quote), so consuming a
        // survivor would hide that tail. The caller suppresses contained
        // survivors; resolution unions the partial overlaps.
        match keep(&candidate) {
            Verdict::Keep | Verdict::Drop => {}
            Verdict::Skip => consumed = value.end,
            Verdict::Stop => return,
        }
    }
}

/// The start of the key token enclosing a `Segment`-matched key suffix, which
/// is what an anchor judges (`Candidate.start` stays at the suffix).
///
/// Both `is_key_continue` and `separators` are ASCII, so stepping back from
/// the valid UTF-8 boundary `key_start` keeps a valid boundary. Neither
/// crosses `=`/`:`, so walks across delimiters stay disjoint and bounded at
/// `consumed` (out of any allowlisted value).
fn segment_token_start(bytes: &[u8], key_start: usize, consumed: usize, separators: &str) -> usize {
    let mut start = key_start;
    while start > consumed {
        let b = bytes[start - 1];
        let part_of_token =
            is_key_continue(b) || (!matches!(b, b'=' | b':') && separators.as_bytes().contains(&b));
        if !part_of_token {
            break;
        }
        start -= 1;
    }
    start
}

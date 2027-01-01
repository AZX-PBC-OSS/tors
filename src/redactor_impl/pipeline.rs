//! Raw scanning pipeline, candidate filtering, fire labels, limits, and stage
//! splicing shared by the raw and folded execution paths.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::fold_impl::PrintabilityMask;
use crate::limit_impl::{self, LimitPolicy};
use crate::redactor_error::{RedactorError, Result};
use crate::scrub_impl::{
    AnchorFrame, AnchorScanMemo, PreparedFoldedAnchors, preserved_anchor_raw_frame_valid,
    preserved_anchor_spans_split,
};

use super::engine::CompiledRedactor;
use super::folded_map::{
    AnchorCursor, FoldedCache, LaneMapper, MutatedFold, anchor_spans_for_lane, carried_mask,
    coalesce_anchor_frames, lane_mapper, map_sorted_folded_anchor_frames,
    reconcile_candidate_anchors, strict_candidate_frame_index,
};
use super::report::{FiredLabels, report_spans};
use super::resolve::{
    CandidateWalk, SurvivorSink, UnresolvedSpans, Verdict, candidate_window_covered, render_span,
    rendered_span_len, resolve_raw, rule_candidates, same_value_alternative,
};
use super::round_state::{
    GrowthCeiling, RoundCaps, RoundLedger, StageSplice, extend_owner_claims,
    map_claims_through_windows, suppress_api_key_fallbacks_over_claims,
};
use super::rules::{BuiltinSpans, Candidate, CompiledRule, Lane, RuleKind};
use super::schema::{Report, SpanInfo};
use super::state::{InputSpan, OwnerClaim, Resolved, WindowEdit, order_by_key};
use super::validators::ValidatorScan;

impl CompiledRedactor {
    /// Redact `text`. `Cow::Borrowed` exactly when the output is the input
    /// (no rule fired, a replacement reproduced the matched text, or the
    /// overflow replacement equals the input).
    pub fn scrub<'a>(&self, text: &'a str) -> Result<Cow<'a, str>> {
        self.limit_answer(
            self.raw_pipeline::<false>(text).map(|(out, _)| out),
            |replacement| overflow_cow(replacement, text),
        )
    }

    /// Does at least one rule fire? Ordinary compositions stop at the first
    /// surviving candidate, so a hit costs one rule's scan. A same-stage
    /// strict-auth composition or a deferred `api_key` owner/fallback
    /// composition may scan additional rules because companion labels,
    /// owner claims, and fallback suppression are known only after per-rule
    /// filters and post-filter resolution. This is the fire
    /// predicate, not a text-difference predicate: a replacement that
    /// happens to reproduce the matched text still answers `true` while
    /// [`Self::scrub`] returns the input unchanged. Under
    /// [`LimitPolicy::Redact`] an input past `max_input_chars` answers `true`
    /// (fail-closed) instead of refusing.
    ///
    /// `max_rounds` does not change this answer: the predicate inspects
    /// `text` itself, never the text a later round would produce.
    pub fn contains(&self, text: &str) -> Result<bool> {
        self.limit_answer(self.contains_body(text), |_| true)
    }

    fn contains_body(&self, text: &str) -> Result<bool> {
        self.check_input_chars(text)?;
        let mut fired = FiredLabels::stop_after_first();
        self.fire_labels(text, None, &mut fired);
        Ok(!fired.is_empty())
    }

    /// The sorted, deduplicated labels of the rules that fire on `text`.
    ///
    /// A rule's label is its `label`, or its `name` when the spec set none, so
    /// this is a classification (which kinds of sensitive data are present)
    /// rather than a rule list: two rules can share one label, and it is
    /// distinct from [`Self::scrub_report`]'s `counts`, which is keyed on the
    /// rule name.
    ///
    /// It answers the same unresolved, no-splice scan as
    /// `find_spans(text, false)`. When the compared calls complete within
    /// their configured budgets, it is non-empty exactly when
    /// [`Self::contains`] is true and equal to that report's label set, sorted.
    /// Outside same-stage strict-auth compositions and deferred `api_key`
    /// owner/fallback compositions, each rule stops at its first surviving
    /// candidate, a rule whose label already fired is not scanned at all, and
    /// the scan stops once every distinct label has fired. Those collected
    /// paths gather candidates before recording labels so suppressed
    /// companions or later-stage `api_key` fallbacks cannot fire. The outer
    /// walk collects no report
    /// span list, performs no per-scan label sort, and allocates no Rust label
    /// strings (builtin detectors still run their own scan internally).
    ///
    /// A limit overflow always refuses, whatever the [`LimitPolicy`]: a
    /// classification that could not be completed must never look clean (even
    /// where [`Self::contains`] answers `true` under [`LimitPolicy::Redact`]).
    /// Classification emits no span list, so `max_spans` is never consulted
    /// (which means `find_spans(text, false)` can refuse with
    /// `SpanLimitExceeded` on inputs that `matched_labels` classifies).
    pub fn matched_labels(&self, text: &str) -> Result<Vec<&str>> {
        self.check_input_chars(text)?;
        let mut fired = FiredLabels::new(self.distinct_labels.len());
        self.fire_labels(text, None, &mut fired);
        Ok(fired.labels(&self.distinct_labels))
    }

    /// The candidate spans. With `resolve_overlaps`, the staged convergence
    /// pipeline is replayed (each stage splices before the next scans) and
    /// each stage's resolved spans are mapped back to the input. They are
    /// disjoint within one stage of one round; spans from different stages or
    /// rounds can overlap when a later edit matches an earlier replacement.
    /// Without it, every rule's surviving candidates are reported against the
    /// input text, unresolved.
    ///
    /// A limit overflow always refuses, whatever the [`LimitPolicy`]: a
    /// report that cannot be completed must never look clean.
    pub fn find_spans(&self, text: &str, resolve_overlaps: bool) -> Result<Vec<SpanInfo>> {
        if !resolve_overlaps {
            self.check_input_chars(text)?;
            let mut scan = ValidatorScan::new(text);
            let mut cache = FoldedCache::default();
            let mut report = UnresolvedSpans::new(self, false);
            if self.has_strict_subsumed_auth || self.has_deferred_api_key_query_composition {
                let mut candidates = Vec::new();
                for index in 0..self.rules.len() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Raw,
                        None,
                        &mut cache,
                        text,
                        &mut scan,
                        &mut SurvivorSink::Candidates(&mut candidates),
                        None,
                    );
                }
                self.suppress_strict_subsumed_auth(&mut candidates, &cache.strict_candidate_frames);
                self.suppress_subsumed_api_key_query(&mut candidates);
                for candidate in candidates {
                    report.keep(candidate);
                    if report.overflow.is_some() {
                        break;
                    }
                }
            } else {
                for index in 0..self.rules.len() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Raw,
                        None,
                        &mut cache,
                        text,
                        &mut scan,
                        &mut SurvivorSink::Unresolved(&mut report),
                        None,
                    );
                    if report.overflow.is_some() {
                        break;
                    }
                }
            }
            if let Some(error) = report.overflow {
                return Err(error);
            }
            return Ok(report_spans(&self.rules, text, &report.spans));
        }
        // `raw_pipeline` reports each stage's spans in start order, so one
        // extra pass puts the whole report in order without a comparison sort.
        let (_, collected) = self.raw_pipeline::<true>(text)?;
        Ok(report_spans(&self.rules, text, &collected))
    }

    /// Redact `text` and account for every redaction. The text and the
    /// spans come from ONE convergence scan, so `report.text == scrub(text)`
    /// is true by construction. A limit overflow always refuses, whatever the
    /// [`LimitPolicy`]: a report that cannot be completed must never look
    /// clean.
    pub fn scrub_report(&self, text: &str) -> Result<Report> {
        let (scrubbed, collected) = self.raw_pipeline::<true>(text)?;
        // Counts are one entry per distinct rule name, in the order each name
        // first fires, with rules that share a name merging into one entry. A
        // report that redacted nothing builds neither lookup table.
        let mut counts: Vec<(String, usize)> = Vec::new();
        if !collected.is_empty() {
            // Resolve each rule's slot once, so the per-span work is a push
            // after the first hit rather than a scan of the counts so far.
            let mut slot_by_rule: Vec<Option<usize>> = vec![None; self.rules.len()];
            let mut slot_by_name: HashMap<&str, usize> = HashMap::new();
            for span in &collected {
                let slot = match slot_by_rule[span.rule] {
                    Some(slot) => slot,
                    None => {
                        let name = self.rules[span.rule].name.as_str();
                        let slot = *slot_by_name.entry(name).or_insert_with(|| {
                            counts.push((name.to_owned(), 0));
                            counts.len() - 1
                        });
                        slot_by_rule[span.rule] = Some(slot);
                        slot
                    }
                };
                counts[slot].1 += 1;
            }
        }
        Ok(Report {
            text: scrubbed.into_owned(),
            counts,
            spans: report_spans(&self.rules, text, &collected),
        })
    }

    /// Run the staged pipeline over `text` until a round makes no changing
    /// edits, returning the stitched text and, when `COLLECT`, every resolved
    /// span mapped back to INPUT byte coordinates (with its rule index).
    ///
    /// `COLLECT = false` is [`Self::scrub`], which needs only the text: its
    /// provenance walk and span buffer are monomorphized away rather than
    /// merely left empty. `COLLECT = true` is [`Self::scrub_report`] and the
    /// resolved [`Self::find_spans`], so a report and the redaction come out
    /// of ONE convergence scan and cannot disagree.
    ///
    /// One round is one pass over stages `0..=3`, exactly as before
    /// `max_rounds` existed. A later round runs only when the previous one
    /// changed bytes, and a round with no changing edits ends the scan
    /// immediately.
    pub(super) fn raw_pipeline<'a, const COLLECT: bool>(
        &self,
        text: &'a str,
    ) -> Result<(Cow<'a, str>, Vec<InputSpan>)> {
        self.check_input_chars(text)?;
        if self.is_empty() {
            return Ok((Cow::Borrowed(text), Vec::new()));
        }
        let mut ledger = RoundLedger::new::<COLLECT>(text.len());
        let Some((out, round_changed)) = self.raw_round(text, RoundCaps::Initial, &mut ledger)?
        else {
            return Ok((Cow::Borrowed(text), ledger.into_spans()));
        };
        let mut current: Cow<'a, str> = Cow::Owned(out);
        if self.max_rounds > 1 && round_changed {
            // Only a round that changed bytes can grow the text, so the
            // ceiling is derived here rather than on the single-pass path.
            let ceiling = GrowthCeiling::new(text.len(), current.len())?;
            let caps = RoundCaps::Later(&ceiling);
            let mut changed_rounds = 1usize;
            loop {
                if changed_rounds >= self.max_rounds {
                    // The round budget is spent on rounds that changed bytes.
                    // One non-recording pass proves the text is a fixed point;
                    // anything else is the round-limit refusal.
                    self.confirm_raw(&current, self.max_rounds, &ceiling)?;
                    break;
                }
                let Some((next, _)) = self.raw_round(&current, caps, &mut ledger)? else {
                    break;
                };
                current = Cow::Owned(next);
                changed_rounds += 1;
            }
        }
        // Reports consume the text by value and do not need the scrub's
        // borrow restoration comparison.
        let out = if COLLECT {
            current
        } else {
            borrowed_if_unchanged(current, text)
        };
        Ok((out, ledger.into_spans()))
    }

    /// Run the four stages once over `text`, returning the round's text and
    /// whether any stage changed bytes. `None` means no stage needed a splice.
    /// Net equality at the round boundary does not clear the change flag when
    /// one stage undid another stage's edit.
    ///
    /// The first round (`caps.record_all()`) is exactly the single pass: every
    /// resolved span is rendered, recorded, and charged, so the accounting and
    /// the recorded spans match the release that had no rounds at all. Later
    /// rounds keep only the spans whose replacement changes bytes, so a
    /// self-idempotent rule leaves its region verbatim and charges nothing a
    /// second time.
    fn raw_round(
        &self,
        text: &str,
        caps: RoundCaps<'_>,
        ledger: &mut RoundLedger,
    ) -> Result<Option<(String, bool)>> {
        let mut spliced: Option<String> = None;
        let mut changed = false;
        let deferred = self.has_deferred_api_key_query_composition;
        let mut owner_claims: Vec<OwnerClaim> = Vec::new();
        for stage in 0..=3u8 {
            let source = spliced.as_deref().unwrap_or(text);
            let mut candidates = self.candidates(stage, source);
            if candidates.is_empty() {
                continue;
            }
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut candidates, &owner_claims);
                if candidates.is_empty() {
                    continue;
                }
            }
            if deferred {
                extend_owner_claims(&mut owner_claims, &candidates);
            }
            let resolved = resolve_raw(&candidates, &self.rules, source, self.preserved_anchors);
            let mut windows = Vec::new();
            let splice_result = self.splice_stage(
                source,
                stage,
                &resolved,
                &[],
                caps,
                Some(&mut *ledger),
                deferred.then_some(&mut windows),
            )?;
            if deferred && !windows.is_empty() {
                owner_claims = map_claims_through_windows(&owner_claims, &windows);
            }
            let Some(splice) = splice_result else {
                continue;
            };
            // A stage can undo an earlier stage's bytes, and disjoint edits
            // can cancel within one stage. The splice tracks each edit rather
            // than inferring convergence from the final text.
            if splice.changed {
                changed = true;
            }
            spliced = Some(splice.text);
        }
        Ok(spliced.map(|out| (out, changed)))
    }

    /// One non-recording confirmation pass over `text`: does any rule still
    /// change bytes? It records no span, charges no budget, allocates no stage
    /// output, and stops at the first changing resolved span.
    ///
    /// Every stage is scanned against `text` itself rather than against a
    /// spliced copy: the pass stops at the first stage that would change
    /// anything, and in a real round every stage before that one splices
    /// nothing, so the text it would have scanned is this same `text`.
    fn confirm_raw(&self, text: &str, rounds: usize, ceiling: &GrowthCeiling) -> Result<()> {
        let deferred = self.has_deferred_api_key_query_composition;
        let mut owner_claims: Vec<OwnerClaim> = Vec::new();
        for stage in 0..=3u8 {
            let mut candidates = self.candidates(stage, text);
            if candidates.is_empty() {
                continue;
            }
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut candidates, &owner_claims);
                if candidates.is_empty() {
                    continue;
                }
                extend_owner_claims(&mut owner_claims, &candidates);
            }
            let resolved = resolve_raw(&candidates, &self.rules, text, self.preserved_anchors);
            self.confirm_unchanged(text, &resolved, stage, rounds, ceiling)?;
        }
        Ok(())
    }

    /// Reconcile every builtin candidate in `candidates` against its lane's
    /// prepared anchor frames in original byte coordinates.
    pub(super) fn reconcile_folded_anchors(
        &self,
        candidates: &mut Vec<Candidate>,
        cache: &FoldedCache,
    ) {
        if candidates.is_empty() {
            return;
        }
        let later_masks = self.later_stage_anchor_families;
        let has_pem_owner = self.has_pem_owner;
        let starts: Vec<usize> = candidates.iter().map(|c| c.start).collect();
        let all_spans: Vec<(usize, usize)> = order_by_key(&starts)
            .into_iter()
            .map(|index| {
                let candidate = candidates[index];
                (candidate.start, candidate.end)
            })
            .collect();
        let aware_candidates: Vec<(usize, usize)> = candidates
            .iter()
            .filter(|c| c.anchor_aware)
            .map(|c| (c.start, c.end))
            .collect();
        let aware_keys: Vec<usize> = aware_candidates.iter().map(|&(start, _)| start).collect();
        let aware_spans: Vec<(usize, usize)> = order_by_key(&aware_keys)
            .into_iter()
            .map(|index| aware_candidates[index])
            .collect();
        // Candidates are collected rule-by-rule, and each builtin rule's spans
        // are start-ordered, so the folded survivors already arrive in
        // `(rule, start)` order. A rule owns a bounded lane count, so deriving
        // the running maximum here avoids sorting the input-sized candidate
        // set while preserving the lookup order `folded_rule_covers` expects.
        let mut folded_entries: Vec<(usize, usize, usize)> = Vec::with_capacity(candidates.len());
        for candidate in candidates.iter().filter(|c| {
            c.lane == Lane::Folded && matches!(self.rules[c.rule].kind, RuleKind::Builtin(_))
        }) {
            let (rule, start, end) = (candidate.rule, candidate.start, candidate.end);
            debug_assert!(
                folded_entries
                    .last()
                    .is_none_or(|&(last_rule, last_start, _)| {
                        rule > last_rule || (rule == last_rule && last_start <= start)
                    }),
                "folded survivors must arrive in (rule, start) order"
            );
            let max_end = match folded_entries.last() {
                Some(&(last_rule, _, max_end)) if last_rule == rule => max_end.max(end),
                _ => end,
            };
            folded_entries.push((rule, start, max_end));
        }
        let mut write = 0usize;
        for read in 0..candidates.len() {
            let mut candidate = candidates[read];
            let keep = match &self.rules[candidate.rule].kind {
                RuleKind::Builtin(_) => {
                    let without_legacy =
                        self.anchor_policy_without_legacy(&self.rules[candidate.rule]);
                    let prepared = if without_legacy {
                        cache.anchors_without_legacy.as_ref()
                    } else {
                        cache.anchors.as_ref()
                    };
                    let anchors = prepared.map_or(&[][..], |prepared| {
                        anchor_spans_for_lane(prepared, candidate.lane)
                    });
                    let stage = usize::from(self.rules[candidate.rule].stage).min(3);
                    reconcile_candidate_anchors(
                        &mut candidate,
                        anchors,
                        later_masks[stage],
                        has_pem_owner,
                        &folded_entries,
                        &all_spans,
                        &aware_spans,
                    )
                }
                _ => true,
            };
            if keep && candidate.end > candidate.start {
                candidates[write] = candidate;
                write += 1;
            }
        }
        candidates.truncate(write);
    }

    /// Per-rule, per-lane contained-candidate suppression, run after anchor
    /// reconciliation so contained spans collapse identically to the single-lane
    /// raw scan, except for nested strict/fallback pairs retained for ownership.
    pub(super) fn contain_stage_candidates(&self, candidates: &mut Vec<Candidate>) {
        if candidates.is_empty() {
            return;
        }
        let mut write = 0usize;
        let mut current: Option<(usize, Lane)> = None;
        let mut covered: Option<Candidate> = None;
        for read in 0..candidates.len() {
            let candidate = candidates[read];
            if current != Some((candidate.rule, candidate.lane)) {
                current = Some((candidate.rule, candidate.lane));
                covered = None;
            }
            if let Some(covering) = covered
                // A fused companion fallback may contain the strict
                // credential or an independent candidate whose survival
                // decides whether that fallback is needed. Keep both until
                // post-filter suppression.
                && !(covering.auth_companion && !candidate.auth_companion)
                && self.contained_by_covered(&self.rules[candidate.rule], candidate, covering)
            {
                continue;
            }
            if covered.is_none_or(|current| {
                candidate.end > current.end
                    || (candidate.end == current.end && candidate.start < current.start)
            }) {
                covered = Some(candidate);
            }
            candidates[write] = candidate;
            write += 1;
        }
        candidates.truncate(write);
    }

    /// Drop candidates whose span lies inside a prefix-exempt list element
    /// that the same rule preserved in either folded lane. Local lane spans
    /// already exclude their own exemptions inside `spans_with_allowlist`; this
    /// pass carries the provenance across the raw and folded lanes so a header
    /// visible only after folding still protects its exempt element from the
    /// other lane's nested match.
    pub(super) fn retain_cross_lane_exempt_candidates(
        &self,
        candidates: &mut Vec<Candidate>,
        cache: &FoldedCache,
    ) {
        if candidates.is_empty() || cache.exempt_regions.is_empty() {
            return;
        }
        candidates.retain(|candidate| !cache.is_exempt(candidate));
    }

    /// Whether a mutated fold has an allowlisted builtin whose folded lane can
    /// report list-exemption provenance for cross-lane reconciliation.
    pub(super) fn has_folded_builtin_allowlist(&self, folded: Option<&MutatedFold>) -> bool {
        folded.is_some_and(|folded| folded.origins.is_some())
            && self
                .rules
                .iter()
                .any(|rule| matches!(rule.kind, RuleKind::Builtin(_)) && rule.has_allowlist())
    }

    /// Drop companion legacy/extended auth candidates whose strict-owned
    /// frame still has a surviving strict candidate. This runs AFTER every
    /// rule's allowlist and validator filters, so an exempt strict candidate
    /// leaves its companion fallback available. Frame-aware suppression also
    /// covers a companion span disjoint from the strict value span; overlap
    /// alone cannot represent that ownership. Ordered candidate walks and
    /// indexed frame lookups keep suppression O(N log N); only the mark pass
    /// reorders indices, leaving the candidate vector's resolution and
    /// reporting order unchanged.
    pub(super) fn suppress_strict_subsumed_auth(
        &self,
        candidates: &mut Vec<Candidate>,
        frames: &[(usize, usize)],
    ) {
        if !self.has_strict_subsumed_auth
            || !candidates.iter().any(|candidate| candidate.strict_auth)
        {
            return;
        }
        let mut strict = std::array::from_fn::<_, 4, _>(|_| Vec::new());
        let mut companions = std::array::from_fn::<_, 4, _>(|_| Vec::new());
        for (index, candidate) in candidates.iter().enumerate() {
            let stage = usize::from(self.rules[candidate.rule].stage);
            if candidate.auth_companion {
                companions[stage].push(index);
            } else if candidate.strict_auth {
                strict[stage].push(index);
            }
        }
        let mut suppressed = vec![false; candidates.len()];
        for stage in 0..4 {
            if companions[stage].is_empty() || strict[stage].is_empty() {
                continue;
            }
            let mut active_frames = vec![false; frames.len()];
            for &strict_index in &strict[stage] {
                if let Some(frame_index) =
                    strict_candidate_frame_index(frames, &candidates[strict_index])
                {
                    active_frames[frame_index] = true;
                }
            }
            let strict_order = order_by_key(
                &strict[stage]
                    .iter()
                    .map(|&index| candidates[index].start)
                    .collect::<Vec<_>>(),
            );
            let companion_order = order_by_key(
                &companions[stage]
                    .iter()
                    .map(|&index| candidates[index].start)
                    .collect::<Vec<_>>(),
            );
            let mut strict_cursor = 0usize;
            let mut max_strict_end = 0usize;
            for companion_position in companion_order {
                let companion_index = companions[stage][companion_position];
                let companion = candidates[companion_index];
                while strict_cursor < strict_order.len() {
                    let strict_index = strict[stage][strict_order[strict_cursor]];
                    let strict = candidates[strict_index];
                    if strict.start > companion.start {
                        break;
                    }
                    max_strict_end = max_strict_end.max(strict.end);
                    strict_cursor += 1;
                }
                let active_frame_owner = strict_candidate_frame_index(frames, &companion)
                    .is_some_and(|frame_index| active_frames[frame_index]);
                suppressed[companion_index] = active_frame_owner || max_strict_end >= companion.end;
            }
        }
        let mut index = 0usize;
        candidates.retain(|_| {
            let keep = !suppressed[index];
            index += 1;
            keep
        });
    }

    /// Drop conninfo fallback candidates for a deferred `[?&]api_key=` value
    /// when a surviving `api_key_headers` owner at the same or an earlier stage
    /// overlaps them. Because every rule's own allowlist and validator filters
    /// have already run, an exempt or rejected owner emits no surviving owner
    /// candidate and leaves the fallback to mask the secret. Owners are indexed
    /// per stage with a prefix-max-end table so overlap checks stay O(log N)
    /// per fallback across the four stages.
    pub(super) fn suppress_subsumed_api_key_query(&self, candidates: &mut Vec<Candidate>) {
        if !self.has_deferred_api_key_query_composition
            || !candidates.iter().any(|c| c.api_key_query_fallback)
            || !candidates.iter().any(|c| c.api_key_owner)
        {
            return;
        }
        let mut owners: [Vec<(usize, usize)>; 4] = std::array::from_fn(|_| Vec::new());
        for candidate in candidates.iter().filter(|c| c.api_key_owner) {
            let stage = usize::from(self.rules[candidate.rule].stage);
            owners[stage].push((candidate.start, candidate.end));
        }
        let mut prefix_max_end: [Vec<usize>; 4] = std::array::from_fn(|_| Vec::new());
        for (stage, list) in owners.iter_mut().enumerate() {
            list.sort_unstable();
            let mut max_end = 0usize;
            prefix_max_end[stage] = list
                .iter()
                .map(|&(_, end)| {
                    max_end = max_end.max(end);
                    max_end
                })
                .collect();
        }
        let mut suppressed = vec![false; candidates.len()];
        for (index, candidate) in candidates.iter().enumerate() {
            if !candidate.api_key_query_fallback {
                continue;
            }
            let stage = usize::from(self.rules[candidate.rule].stage);
            for owner_stage in 0..=stage {
                let list = &owners[owner_stage];
                let partition = list.partition_point(|&(start, _)| start < candidate.end);
                if partition > 0 && prefix_max_end[owner_stage][partition - 1] > candidate.start {
                    suppressed[index] = true;
                    break;
                }
            }
        }
        let mut index = 0usize;
        candidates.retain(|_| {
            let keep = !suppressed[index];
            index += 1;
            keep
        });
    }

    /// Collect one rule's survivors from one lane. Candidates are enumerated
    /// over `scan.text` (so a validator reads the exact bytes the rule matched)
    /// and projected via `lane` / `cache` into `text`'s byte coordinates for
    /// allowlist checks, containment, anchor reconciliation, and
    /// `CandidateWalk::All` survivors (while `CandidateWalk::FirstSurvivor`
    /// passes the unprojected candidate to `survivor` when no anchor
    /// reconciliation applies, so fire predicates without an allowlist skip
    /// projection). When `raw_divergence` is supplied for a raw-lane walk, the
    /// same filtered matches are also collected with inline raw containment
    /// for the independent raw divergence comparison. Both `LaneMapper` and
    /// `SurvivorSink` are concrete enums so this walk compiles once across
    /// every caller.
    #[expect(
        clippy::too_many_arguments,
        reason = "single concrete walk collapses 12 WASM monomorphizations into 1"
    )]
    pub(super) fn collect_lane_survivors(
        &self,
        index: usize,
        walk: CandidateWalk,
        lane: Lane,
        folded: Option<&MutatedFold>,
        cache: &mut FoldedCache,
        text: &str,
        scan: &mut ValidatorScan<'_>,
        survivor: &mut SurvivorSink<'_, '_>,
        mut raw_divergence: Option<&mut Vec<Candidate>>,
    ) {
        let rule = &self.rules[index];
        let source = scan.text;
        let strict_companion = self.strict_auth_stages & (1 << rule.stage) != 0;
        let is_builtin = matches!(rule.kind, RuleKind::Builtin(_));
        let without_legacy = rule.legacy_free_anchor_frames && self.preserved_anchors.auth_legacy;
        // A builtin's internal passes need the same original-text exemption
        // decision as the outer filter. Compute their spans before `keep`
        // borrows the mapper for validation, containment, and collection.
        let builtin_spans = match &rule.kind {
            RuleKind::Builtin(builtin) => {
                let defer_api_key_delegation =
                    self.has_deferred_api_key_query_composition && !builtin.owns_api_key_headers();
                if rule.has_allowlist() {
                    let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
                    let mut allow = |start, end| {
                        let mapped = map.map(&Candidate::new(start, end, None, index));
                        rule.allowlist.match_kind(&text[mapped.start..mapped.end])
                    };
                    builtin.spans(
                        source,
                        &self.salt,
                        Some(&mut allow),
                        self.preserved_anchors,
                        strict_companion,
                        defer_api_key_delegation,
                    )
                } else {
                    builtin.spans(
                        source,
                        &self.salt,
                        None,
                        self.preserved_anchors,
                        strict_companion,
                        defer_api_key_delegation,
                    )
                }
            }
            _ => BuiltinSpans::default(),
        };
        if folded.is_some() && !builtin_spans.exempt_regions.is_empty() {
            let mapped: Vec<(usize, usize)> = {
                let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
                builtin_spans
                    .exempt_regions
                    .iter()
                    .map(|&(start, end)| map.map_span(start, end))
                    .collect()
            };
            cache.record_exempt_regions(index, mapped);
        }
        if self.has_strict_subsumed_auth && !builtin_spans.strict_candidate_frames.is_empty() {
            let frames: Vec<(usize, usize)> = {
                let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
                builtin_spans
                    .strict_candidate_frames
                    .iter()
                    .map(|&(start, end)| map.map_span(start, end))
                    .collect()
            };
            cache.record_strict_candidate_frames(&frames);
            if lane == Lane::Raw && raw_divergence.is_some() {
                cache.record_raw_strict_candidate_frames(&frames);
            }
        }
        let anchor_spans: &[AnchorFrame] = if is_builtin
            && !builtin_spans.spans.is_empty()
            && self.needs_folded_anchor_reconciliation
            && let Some(folded) = folded
            && let Some(origins) = folded.origins.as_deref()
        {
            let prepared = if without_legacy {
                cache.anchors_without_legacy.get_or_insert_with(|| {
                    self.prepare_folded_anchors(text, &folded.text, origins, true)
                })
            } else {
                cache.anchors.get_or_insert_with(|| {
                    self.prepare_folded_anchors(text, &folded.text, origins, false)
                })
            };
            anchor_spans_for_lane(prepared, lane)
        } else {
            &[]
        };
        let folded_anchors_active = folded.is_some_and(|folded| folded.origins.is_some())
            && self.needs_folded_anchor_reconciliation;
        let defer_containment = walk == CandidateWalk::All && folded_anchors_active;
        let mut anchor_cursor = AnchorCursor::new(anchor_spans);
        let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
        let mut covered: Option<Candidate> = None;
        let mut raw_covered: Option<Candidate> = None;
        debug_assert!(raw_divergence.is_none() || walk == CandidateWalk::All);
        let mut keep = |candidate: &Candidate| match self.filter(candidate, scan, text, &mut map) {
            Verdict::Keep => {
                if walk == CandidateWalk::FirstSurvivor {
                    // The fire predicate stops at the first survivor and does
                    // not project spans when no rule carries an allowlist or
                    // folded anchor reconciliation.
                    let candidate = if is_builtin && !anchor_spans.is_empty() {
                        let mapped = map.map(candidate);
                        if mapped.anchor_aware && lane == Lane::Folded {
                            mapped
                        } else {
                            match anchor_cursor.trim(mapped) {
                                Some(trimmed) => trimmed,
                                None => return Verdict::Drop,
                            }
                        }
                    } else {
                        *candidate
                    };
                    return survivor.push(candidate);
                }
                // Containment is a mapped-original question: a candidate an
                // earlier survivor of this rule already covered is redundant.
                // Check both ends because `AhoCorasick::find_overlapping_iter`
                // (used by `Prefix` and `Context`) emits in ascending end order,
                // so an inner pattern ending earlier (`e1 < e2`, `s2 < s1`) can
                // reach the same match end before the enclosing match arrives.
                let mapped = map.map(candidate);
                if let Some(raw_out) = raw_divergence.as_deref_mut() {
                    // The independent raw scan has no folded-lane projection,
                    // anchor partner, or deferred containment: it keeps raw
                    // containment inline and never consults folded frames or
                    // cross-lane exemption regions.
                    let redundant = raw_covered.is_some_and(|covering| {
                        !(covering.auth_companion && !mapped.auth_companion)
                            && self.contained_by_covered(rule, mapped, covering)
                    });
                    if !redundant {
                        if raw_covered.is_none_or(|current| {
                            mapped.end > current.end
                                || (mapped.end == current.end && mapped.start < current.start)
                        }) {
                            raw_covered = Some(mapped);
                        }
                        raw_out.push(mapped);
                    }
                }
                if defer_containment {
                    return survivor.push(mapped);
                }
                let mapped = if is_builtin && !anchor_spans.is_empty() {
                    match anchor_cursor.trim(mapped) {
                        Some(trimmed) => trimmed,
                        None => return Verdict::Drop,
                    }
                } else {
                    mapped
                };
                if let Some(covering) = covered
                    // A fused companion fallback may contain the strict
                    // credential or an independent candidate whose survival
                    // decides whether that fallback is needed. Keep both until
                    // post-filter suppression.
                    && !(covering.auth_companion && !mapped.auth_companion)
                    && self.contained_by_covered(rule, mapped, covering)
                {
                    return Verdict::Drop;
                }
                if covered.is_none_or(|current| {
                    mapped.end > current.end
                        || (mapped.end == current.end && mapped.start < current.start)
                }) {
                    covered = Some(mapped);
                }
                survivor.push(mapped)
            }
            verdict => verdict,
        };
        rule_candidates(rule, index, walk, source, &mut keep, &builtin_spans);
    }

    /// Whether a candidate is redundant because an earlier survivor of the
    /// same rule covers its redaction window without changing alternative
    /// poisoning.
    fn contained_by_covered(
        &self,
        rule: &CompiledRule,
        mapped: Candidate,
        covering: Candidate,
    ) -> bool {
        if mapped.start < covering.start || mapped.end > covering.end {
            return false;
        }
        let capture_covered = match covering.cap {
            Some(cap) if rule.targets_capture => candidate_window_covered(rule, &mapped, cap),
            _ => true,
        };
        let can_form_alternatives = match &rule.kind {
            RuleKind::Context { .. } => rule.replace_capture,
            RuleKind::Kv(_) => rule.targets_capture,
            _ => false,
        };
        let alternative_compatible =
            !can_form_alternatives || same_value_alternative(&mapped, &covering, &self.rules);
        capture_covered && alternative_compatible
    }

    /// Whether a mutated fold currently needs cross-lane anchor
    /// reconciliation for this redactor.
    pub(super) fn folded_anchor_reconciliation_active(&self, folded: Option<&MutatedFold>) -> bool {
        folded.is_some_and(|folded| folded.origins.is_some())
            && self.needs_folded_anchor_reconciliation
    }

    /// Which anchor cache entry a rule's builtin reconciles against.
    fn anchor_policy_without_legacy(&self, rule: &CompiledRule) -> bool {
        rule.legacy_free_anchor_frames && self.preserved_anchors.auth_legacy
    }

    /// Scan `folded_text` once for owner-valid and PEM anchor frames and
    /// project them onto `text`'s byte coordinates without building a
    /// [`FoldedMapper`]. Called lazily by [`Self::collect_lane_survivors`]
    /// only when a builtin actually produces spans on a mutated fold.
    fn prepare_folded_anchors(
        &self,
        text: &str,
        folded_text: &str,
        origins: &[usize],
        without_legacy: bool,
    ) -> PreparedFoldedAnchors {
        let raw_include_pem = self.has_pem_preserving_lane;
        let folded_include_pem = raw_include_pem && !self.has_pem_owner;
        // `without_legacy` selects the strict/API-key reconciliation policy:
        // those lanes fail closed across legacy auth frames instead of carving
        // them out. Non-strict reconciliation and boundary restoration retain
        // the full anchor set their delegation contract preserves.
        let anchor_frames = if without_legacy {
            self.preserved_anchors.without_legacy()
        } else {
            self.preserved_anchors
        };
        let mut anchors = preserved_anchor_spans_split(
            folded_text,
            anchor_frames,
            raw_include_pem,
            folded_include_pem,
        );
        let mut raw_memo = AnchorScanMemo::default();
        anchors = match anchors {
            PreparedFoldedAnchors::Empty => PreparedFoldedAnchors::Empty,
            PreparedFoldedAnchors::Shared(mut spans) => {
                map_sorted_folded_anchor_frames(text, folded_text, origins, &mut spans);
                if spans.iter().all(|&frame| {
                    preserved_anchor_raw_frame_valid(text, frame, anchor_frames, &mut raw_memo)
                }) {
                    coalesce_anchor_frames(&mut spans);
                    PreparedFoldedAnchors::Shared(spans)
                } else {
                    let mut folded = spans.clone();
                    coalesce_anchor_frames(&mut folded);
                    let mut write = 0usize;
                    for read in 0..spans.len() {
                        let frame = spans[read];
                        if preserved_anchor_raw_frame_valid(
                            text,
                            frame,
                            anchor_frames,
                            &mut raw_memo,
                        ) {
                            spans[write] = frame;
                            write += 1;
                        }
                    }
                    spans.truncate(write);
                    coalesce_anchor_frames(&mut spans);
                    PreparedFoldedAnchors::Split { raw: spans, folded }
                }
            }
            PreparedFoldedAnchors::Split {
                mut raw,
                mut folded,
            } => {
                map_sorted_folded_anchor_frames(text, folded_text, origins, &mut raw);
                map_sorted_folded_anchor_frames(text, folded_text, origins, &mut folded);
                coalesce_anchor_frames(&mut folded);
                let mut write = 0usize;
                for read in 0..raw.len() {
                    let frame = raw[read];
                    if preserved_anchor_raw_frame_valid(text, frame, anchor_frames, &mut raw_memo) {
                        raw[write] = frame;
                        write += 1;
                    }
                }
                raw.truncate(write);
                coalesce_anchor_frames(&mut raw);
                PreparedFoldedAnchors::Split { raw, folded }
            }
        };
        anchors
    }

    /// The surviving candidates of one stage, filters applied.
    pub(super) fn candidates(&self, stage: u8, text: &str) -> Vec<Candidate> {
        let mut scan = ValidatorScan::new(text);
        let mut cache = FoldedCache::default();
        let mut out = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.stage != stage {
                continue;
            }
            self.collect_lane_survivors(
                index,
                CandidateWalk::All,
                Lane::Raw,
                None,
                &mut cache,
                text,
                &mut scan,
                &mut SurvivorSink::Candidates(&mut out),
                None,
            );
        }
        self.suppress_strict_subsumed_auth(&mut out, &cache.strict_candidate_frames);
        self.suppress_subsumed_api_key_query(&mut out);
        out
    }

    /// The allowlist and validator filters, applied BEFORE overlap
    /// resolution so an excluded candidate cannot suppress another rule's
    /// secret. The allowlist and a `url` rule's host exemptions read the
    /// candidate projected into `text`'s coordinates: an exempt region is a
    /// deliberately exempt region of the
    /// original text, so an invisible or compatibility lookalike cannot spoof
    /// it. The validator reads the capture in `scan`'s lane, the bytes the
    /// rule actually matched. An exemption runs first, so an exempt match is
    /// reported as `Skip` rather than left open by a validator rejection
    /// (`Drop`); the enumeration then decides whether `Skip` spends a region
    /// (`segment`/`kv`, and `url` always advances past its whole token) or only
    /// that candidate (`prefix`/`context`/`literals`).
    ///
    /// `map` projects a lane candidate into `text`'s coordinates. The filter
    /// calls it only for an allowlist check or a `url` rule's host exemption.
    fn filter(
        &self,
        candidate: &Candidate,
        scan: &mut ValidatorScan<'_>,
        text: &str,
        map: &mut LaneMapper<'_>,
    ) -> Verdict {
        if candidate.end <= candidate.start {
            return Verdict::Drop;
        }
        let rule = &self.rules[candidate.rule];
        if rule.needs_original_projection() {
            // Both exemptions are mapped-original questions, so both read the
            // same projection and neither reads a folded lane's own bytes.
            let mapped = map.map(candidate);
            if rule.allowlist.allows(rule.allowlist_subject(&mapped, text))
                || rule.host_exempts(&mapped, text)
            {
                return Verdict::Skip;
            }
        }
        let Some(validator) = rule.validator else {
            return Verdict::Keep;
        };
        let (start, end) = candidate.cap.unwrap_or((candidate.start, candidate.end));
        if scan.validate(candidate.rule, validator, start, end) {
            Verdict::Keep
        } else {
            Verdict::Drop
        }
    }

    /// Record the label of every rule that fires on `text`, and on `folded`'s
    /// text when the fold mutated it, in `fired`. This is the one fire walk
    /// behind [`Self::contains`], [`Self::contains_folded`],
    /// [`Self::matched_labels`], and [`Self::matched_labels_folded`]: a rule
    /// whose label already fired is not rescanned, and the walk stops as soon
    /// as `fired` is complete (which [`FiredLabels::stop_after_first`] makes
    /// the first survivor).
    ///
    /// The raw lane runs first without building [`FoldedMapper`] or running
    /// the folded candidate lane (raw builtin hits still project folded anchors
    /// lazily for trimming when a mutated fold carries them), so a raw hit
    /// returns before the folded candidate lane runs. Within each lane, rules
    /// run in `fire_order` (`(stage, declaration index)`), so earlier stages
    /// can stop `contains` / `contains_folded` before later stages run without
    /// repeating stage scans.
    ///
    /// The collected path covers same-stage strict-auth composition, deferred
    /// `api_key` owner/fallback composition, and mutated folds with allowlisted
    /// builtins: it collects both lanes before cross-lane suppression,
    /// owner-stage fallback suppression, and list-exemption reconciliation;
    /// the ordinary path keeps the early exits above.
    pub(super) fn fire_labels(
        &self,
        text: &str,
        folded: Option<&MutatedFold>,
        fired: &mut FiredLabels,
    ) {
        if self.has_strict_subsumed_auth
            || self.has_deferred_api_key_query_composition
            || self.has_folded_builtin_allowlist(folded)
        {
            self.fire_labels_collected(text, folded, fired);
            return;
        }
        let mut cache = FoldedCache::default();
        let mut raw_scan = ValidatorScan::new(text);
        let mut folded_scan = folded.map(|folded| ValidatorScan::new(folded.text.as_str()));
        for lane in [Lane::Raw, Lane::Folded] {
            let scan = match lane {
                Lane::Raw => &mut raw_scan,
                Lane::Folded | Lane::FoldedRawValue => {
                    let Some(scan) = folded_scan.as_mut() else {
                        return;
                    };
                    scan
                }
            };
            for &index in &self.fire_order {
                self.fire_label(index, fired, lane, folded, &mut cache, text, scan);
                if fired.is_complete() {
                    return;
                }
            }
        }
    }

    /// The [`Self::fire_labels`] path for strict-auth compositions, deferred
    /// `api_key` owner/fallback compositions, and folded builtin allowlists:
    /// collect every rule's surviving candidates across both lanes, reconcile
    /// folded anchors and cross-lane list exemptions, apply strict subsumption
    /// and owner-stage `api_key` fallback suppression after per-rule filters,
    /// then record surviving labels.
    fn fire_labels_collected(
        &self,
        text: &str,
        folded: Option<&MutatedFold>,
        fired: &mut FiredLabels,
    ) {
        let mut cache = FoldedCache::default();
        let mut raw_scan = ValidatorScan::new(text);
        let mut folded_scan = folded.map(|folded| ValidatorScan::new(folded.text.as_str()));
        let mut candidates = Vec::new();
        for lane in [Lane::Raw, Lane::Folded] {
            let scan = match lane {
                Lane::Raw => &mut raw_scan,
                Lane::Folded | Lane::FoldedRawValue => {
                    let Some(scan) = folded_scan.as_mut() else {
                        break;
                    };
                    scan
                }
            };
            for index in 0..self.rules.len() {
                self.collect_lane_survivors(
                    index,
                    CandidateWalk::All,
                    lane,
                    folded,
                    &mut cache,
                    text,
                    scan,
                    &mut SurvivorSink::Candidates(&mut candidates),
                    None,
                );
            }
        }
        if self.folded_anchor_reconciliation_active(folded) {
            self.reconcile_folded_anchors(&mut candidates, &cache);
            self.contain_stage_candidates(&mut candidates);
        }
        self.retain_cross_lane_exempt_candidates(&mut candidates, &cache);
        self.suppress_strict_subsumed_auth(&mut candidates, &cache.strict_candidate_frames);
        self.suppress_subsumed_api_key_query(&mut candidates);
        for candidate in candidates {
            fired.insert(self.rules[candidate.rule].label_id.into());
            if fired.is_complete() {
                return;
            }
        }
    }

    /// Does rule `index` have a surviving candidate in `scan`'s lane? This is
    /// the shared fire predicate: `FirstSurvivor` stops at the rule's first
    /// surviving candidate, so a hit costs one rule's scan, and projection is
    /// consulted only when the rule declares an allowlist, URL host exemption,
    /// or folded anchor reconciliation.
    fn rule_fires(
        &self,
        index: usize,
        lane: Lane,
        folded: Option<&MutatedFold>,
        cache: &mut FoldedCache,
        text: &str,
        scan: &mut ValidatorScan<'_>,
    ) -> bool {
        let mut fired = false;
        self.collect_lane_survivors(
            index,
            CandidateWalk::FirstSurvivor,
            lane,
            folded,
            cache,
            text,
            scan,
            &mut SurvivorSink::FirstHit(&mut fired),
            None,
        );
        fired
    }

    /// Record rule `index`'s label in `fired` when it fires, skipping the scan
    /// entirely when an earlier rule already fired the same label.
    #[expect(
        clippy::too_many_arguments,
        reason = "forwards lane and shared FoldedCache without allocating a wrapper"
    )]
    fn fire_label(
        &self,
        index: usize,
        fired: &mut FiredLabels,
        lane: Lane,
        folded: Option<&MutatedFold>,
        cache: &mut FoldedCache,
        text: &str,
        scan: &mut ValidatorScan<'_>,
    ) {
        let id = usize::from(self.rules[index].label_id);
        if !fired.has(id) && self.rule_fires(index, lane, folded, cache, text, scan) {
            fired.insert(id);
        }
    }

    pub(super) fn check_spans(&self, count: usize) -> Result<()> {
        match self.max_spans {
            Some(max) if count > max => Err(RedactorError::span_limit_exceeded(max)),
            _ => Ok(()),
        }
    }

    /// Refuse a text longer than the compiled `max_input_chars`, measured in
    /// Unicode scalar values by the shared guard
    /// ([`limit_impl::over_input_chars`]) the standalone scrubbers run too.
    pub(super) fn check_input_chars(&self, text: &str) -> Result<()> {
        let Some(max) = self.max_input_chars else {
            return Ok(());
        };
        if limit_impl::over_input_chars(text, max) {
            return Err(RedactorError::input_limit_exceeded(max));
        }
        Ok(())
    }

    /// Apply the compiled [`LimitPolicy`] to a scan outcome. Under
    /// `LimitPolicy::Redact`, a limit overflow is answered with `on_limit`
    /// instead of propagating; every other refusal still propagates, so a
    /// bad argument is never reported as a redaction.
    pub(super) fn limit_answer<T>(
        &self,
        outcome: Result<T>,
        on_limit: impl FnOnce(&str) -> T,
    ) -> Result<T> {
        match (outcome, &self.limit_policy) {
            (Err(error), LimitPolicy::Redact(replacement)) if error.is_limit_exceeded() => {
                Ok(on_limit(replacement))
            }
            (outcome, _) => outcome,
        }
    }

    /// Append one resolved span's replacement for the current stage text,
    /// returning the source window actually replaced. Frame-preserving rules
    /// replace only their capture, not the whole resolved span.
    fn render(&self, span: &Resolved, text: &str, out: &mut String) -> (usize, usize) {
        render_span(&self.rules, &self.salt, span, text, out)
    }

    /// Splice one stage's `resolved` spans into `text`, under the round's
    /// [`RoundCaps`].
    ///
    /// The first round renders every resolved span into the stage output,
    /// exactly as the single-pass engine did. A later round renders each span
    /// into a reused scratch buffer first and keeps it only when the bytes
    /// differ from the slice it replaces: a self-idempotent rule therefore
    /// leaves its region verbatim, so it records no span, charges no budget,
    /// and keeps the [`PrintabilityMask`] positions around it intact. `None`
    /// means no span changed bytes, so the caller keeps its current text.
    ///
    /// The stage is charged and, on the reporting paths, recorded here, so the
    /// kept edits never leave this function and a scrub buffers none of them.
    /// Two measures per edit, never interchangeable: `lengths` feeds the
    /// provenance walk each replacement's rendered byte length, while the
    /// carried mask needs the scalar counts of the narrow window `render`
    /// actually replaced. A frame-preserving replacement (`kv` value-only,
    /// `context` target, `mask_capture`) makes the two differ, and mixing them
    /// corrupts every offset after it.
    #[expect(
        clippy::too_many_arguments,
        reason = "stage driver threads borrowed round state without allocating a wrapper"
    )]
    pub(super) fn splice_stage(
        &self,
        text: &str,
        stage: u8,
        resolved: &[Resolved],
        mask: PrintabilityMask<'_>,
        caps: RoundCaps<'_>,
        mut ledger: Option<&mut RoundLedger>,
        mut windows: Option<&mut Vec<WindowEdit>>,
    ) -> Result<Option<StageSplice>> {
        if resolved.is_empty() {
            return Ok(None);
        }
        let collect = ledger.as_deref().is_some_and(RoundLedger::collects_trail);
        let record_all = caps.record_all();
        let ceiling = caps.ceiling();
        if record_all {
            // The first round keeps every resolved span, so its whole stage
            // charge is known before the output allocation, as it was in the
            // single-pass engine.
            if let Some(ledger) = ledger.as_mut() {
                ledger.charge(self, resolved.len())?;
            }
        }
        let mut out = String::with_capacity(if record_all { text.len() } else { 0 });
        let mut edits: Vec<Resolved> = Vec::new();
        let mut lengths: Vec<usize> = if collect {
            Vec::with_capacity(resolved.len())
        } else {
            Vec::new()
        };
        let mut replaced_windows: Vec<(usize, usize)> = Vec::new();
        let mut replacement_chars: Vec<usize> = Vec::new();
        let mut scratch = String::new();
        let mut kept = 0usize;
        let mut changed = false;
        let mut cursor = 0usize;
        let mut growth_rule: Option<&str> = None;
        let mut last_rule: Option<&str> = None;
        for span in resolved {
            let rule_name = self.rules[span.winner.rule].name.as_str();
            let rendered_start;
            let window;
            let edit_changed;
            if record_all && self.max_rounds == 1 {
                // Keep the single-pass path's direct render and allocation
                // shape. Multi-round scans render through scratch below so
                // they can detect edits that cancel within one stage.
                push_stage_slice(
                    &mut out,
                    &text[cursor..span.start],
                    ceiling,
                    rule_name,
                    stage,
                )?;
                rendered_start = out.len();
                window = self.render(span, text, &mut out);
                edit_changed =
                    out.as_bytes()[rendered_start..] != text.as_bytes()[span.start..span.end];
                changed |= edit_changed;
            } else {
                let source_len = span.end - span.start;
                let rendered_len = rendered_span_len(&self.rules, span);
                let projected_len = out
                    .len()
                    .saturating_add(span.start - cursor)
                    .saturating_add(rendered_len);
                let mut checked = false;
                if !record_all && rendered_len != source_len {
                    // Different lengths prove a changing edit, so preserve the
                    // span budget's precedence before checking growth. The
                    // length check itself allocates nothing.
                    if let Some(ledger) = ledger.as_mut() {
                        ledger.charge(self, 1)?;
                    }
                    checked = true;
                    if let Some(ceiling) = ceiling {
                        ceiling.check(projected_len, rule_name, stage)?;
                    }
                }
                scratch.clear();
                window = self.render(span, text, &mut scratch);
                let differs = scratch.as_bytes() != &text.as_bytes()[span.start..span.end];
                if !record_all {
                    if !differs {
                        continue;
                    }
                    if !checked {
                        // Equal-length replacements are bounded by the source
                        // span, so rendering cannot run away. Charge and check
                        // only now that the bytes prove a real edit.
                        if let Some(ledger) = ledger.as_mut() {
                            ledger.charge(self, 1)?;
                        }
                        if let Some(ceiling) = ceiling {
                            ceiling.check(projected_len, rule_name, stage)?;
                        }
                    }
                }
                changed |= differs;
                edit_changed = differs;
                if rendered_len > source_len {
                    growth_rule = Some(rule_name);
                }
                push_stage_slice(
                    &mut out,
                    &text[cursor..span.start],
                    ceiling,
                    rule_name,
                    stage,
                )?;
                rendered_start = out.len();
                push_stage_slice(&mut out, &scratch, ceiling, rule_name, stage)?;
            }
            if edit_changed && let Some(windows) = windows.as_deref_mut() {
                windows.push(WindowEdit {
                    start: window.0,
                    end: window.1,
                    rep_len: self.rules[span.winner.rule].replacement_len,
                });
            }
            if !mask.is_empty() {
                replaced_windows.push(window);
                let rendered_chars = out[rendered_start..].chars().count();
                let preserved_chars = text[span.start..window.0].chars().count()
                    + text[window.1..span.end].chars().count();
                replacement_chars.push(rendered_chars - preserved_chars);
            }
            if collect {
                // Round zero already has the complete resolved slice. Only a
                // later round needs a separate buffer for its changing edits.
                if !record_all {
                    edits.push(*span);
                }
                lengths.push(out.len() - rendered_start);
            }
            last_rule = Some(rule_name);
            kept += 1;
            cursor = span.end;
        }
        if kept == 0 {
            debug_assert!(!record_all, "the first round keeps every resolved span");
            return Ok(None);
        }
        let tail_rule = growth_rule
            .or(last_rule)
            .unwrap_or_else(|| self.rules[resolved[0].winner.rule].name.as_str());
        push_stage_slice(&mut out, &text[cursor..], ceiling, tail_rule, stage)?;
        let carried = if mask.is_empty() {
            Vec::new()
        } else {
            carried_mask(text, &replaced_windows, &replacement_chars, mask)
        };
        if let Some(ledger) = ledger.as_mut() {
            ledger.record_stage(kept, if record_all { resolved } else { &edits }, &lengths);
        }
        Ok(Some(StageSplice {
            text: out,
            mask: carried,
            changed,
        }))
    }

    /// Refuse `rounds` when any of `resolved` still changes bytes in `text`.
    ///
    /// The confirmation pass behind a spent round budget: it records nothing
    /// and charges nothing, and stops at the first changing span. A different
    /// rendered length proves change without rendering. Equal-length
    /// replacements render into one reused scratch buffer bounded by the source
    /// span.
    pub(super) fn confirm_unchanged(
        &self,
        text: &str,
        resolved: &[Resolved],
        stage: u8,
        rounds: usize,
        ceiling: &GrowthCeiling,
    ) -> Result<()> {
        let mut scratch = String::new();
        for span in resolved {
            let source_len = span.end - span.start;
            let replacement_len = rendered_span_len(&self.rules, span);
            let rule_name = self.rules[span.winner.rule].name.as_str();
            if replacement_len != source_len {
                ceiling.check(
                    text.len()
                        .saturating_sub(source_len)
                        .saturating_add(replacement_len),
                    rule_name,
                    stage,
                )?;
                return Err(RedactorError::round_limit_exceeded(
                    rounds, rule_name, stage,
                ));
            }
            scratch.clear();
            self.render(span, text, &mut scratch);
            if scratch.as_bytes() != &text.as_bytes()[span.start..span.end] {
                return Err(RedactorError::round_limit_exceeded(
                    rounds, rule_name, stage,
                ));
            }
        }
        Ok(())
    }
}

/// A limit overflow's answer under [`LimitPolicy::Redact`]: the replacement,
/// borrowed from the input exactly when it is the input, so a caller can
/// still rely on `Cow::Borrowed` meaning `is`.
pub(super) fn overflow_cow<'a>(replacement: &str, text: &'a str) -> Cow<'a, str> {
    if replacement == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(replacement.to_owned())
    }
}

/// Keep the `Cow::Borrowed` identity invariant: a scan that reproduced its
/// input borrows it again instead of owning an equal copy.
pub(super) fn borrowed_if_unchanged<'a>(out: Cow<'a, str>, text: &'a str) -> Cow<'a, str> {
    match out {
        Cow::Owned(out) if out == text => Cow::Borrowed(text),
        other => other,
    }
}

/// Append one slice of a stage output after proving the result stays inside
/// the round's growth ceiling.
///
/// The guard runs BEFORE the bytes are copied, so a runaway round refuses
/// without first allocating past the bound it is about to breach.
/// `saturating_add` keeps the check total: a sum this side of the address
/// space would saturate far above any representable ceiling and so fail closed
/// rather than wrap into an apparently small length.
fn push_stage_slice(
    out: &mut String,
    chunk: &str,
    ceiling: Option<&GrowthCeiling>,
    rule: &str,
    stage: u8,
) -> Result<()> {
    if let Some(ceiling) = ceiling {
        ceiling.check(out.len().saturating_add(chunk.len()), rule, stage)?;
    }
    out.push_str(chunk);
    Ok(())
}

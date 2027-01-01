//! Folded scanning pipeline: folded public methods, detection folds, folded
//! stages and rounds, and the raw-shadow divergence driver.

use std::borrow::Cow;

use crate::char_class_impl::is_python_space;
use crate::fold_impl::{self, PrintabilityMask};
use crate::redactor_error::{RedactorError, Result};
// Doc-link targets that live outside this module.
#[cfg(doc)]
use crate::limit_impl::LimitPolicy;
use crate::scrub_impl::{
    AnchorScanMemo, header_left_boundary_ok, legacy_hyphen_suffix_frame_end,
    preserved_anchor_frame_end_with_memo,
};

use super::engine::CompiledRedactor;
use super::folded_map::{FoldedCache, MutatedFold, StageCandidates};
use super::pipeline::{borrowed_if_unchanged, overflow_cow};
use super::report::{FiredLabels, report_spans};
use super::resolve::{
    CandidateWalk, SurvivorSink, UnresolvedSpans, project_raw_obligations, resolve, resolve_raw,
    same_resolved_splices,
};
use super::round_state::{
    FoldArgs, FoldedRoundOutcome, GrowthCeiling, RawShadow, RoundCaps, RoundFold, RoundLedger,
    extend_owner_claims, map_claims_through_windows, suppress_api_key_fallbacks_over_claims,
};
use super::rules::{Candidate, CompiledRule, Lane};
use super::schema::SpanInfo;
use super::state::{InputSpan, OriginMap, OwnerClaim, Resolved};
use super::validators::ValidatorScan;

impl CompiledRedactor {
    /// [`Self::matched_labels`] after folding: the labels of the rules that
    /// fire over the raw text OR the folded text, in `str::cmp` order. The
    /// fold arguments mean what they mean in [`Self::scrub_folded`].
    ///
    /// When the compared calls complete within their configured budgets, it is
    /// non-empty exactly when [`Self::contains_folded`] is true and equal to
    /// `find_spans_folded(text, ..., false)`'s label set, sorted, because both
    /// scan the same two lanes: the raw lane and, for a mutated fold, the
    /// folded lane projected back onto the original text. A limit overflow
    /// always refuses, whatever the [`LimitPolicy`] (even where
    /// [`Self::contains_folded`] answers `true` under [`LimitPolicy::Redact`]),
    /// and `max_spans` is never consulted because classification emits no span
    /// list.
    pub fn matched_labels_folded(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
    ) -> Result<Vec<&str>> {
        self.matched_labels_folded_masked(text, mode, fold_fullstop, max_chars, &[])
    }

    /// [`Self::matched_labels_folded`] over text carrying a
    /// [`PrintabilityMask`], the label set of [`Self::scrub_folded_masked`].
    /// Printability-sensitive modes fold masked positions as non-printable, so
    /// a secret behind a neutralized lone surrogate is classified where it sits.
    pub fn matched_labels_folded_masked(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Vec<&str>> {
        let folded = self.detection_fold(text, mode, fold_fullstop, max_chars, mask)?;
        // A rule-free redactor has nothing to fire; the fold above already
        // enforced the fold arguments, exactly as in
        // `find_spans_folded_unresolved`.
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut fired = FiredLabels::new(self.distinct_labels.len());
        self.fire_labels(text, folded.as_ref(), &mut fired);
        Ok(fired.labels(&self.distinct_labels))
    }

    /// Run each stage as fold → detect → unfold → filter → resolve → splice.
    /// Later stages see the previous stage's output exactly as they do in
    /// [`Self::scrub`]; an unrelated non-ASCII scalar therefore cannot turn
    /// off stage ordering. Every splice targets the stage's input text, so an
    /// evasion fold can reveal a secret but can never rewrite other bytes.
    ///
    /// Detection unions the folded lane with a direct scan of the same stage
    /// input, and a lazy raw shadow tracks the raw pipeline whenever more
    /// stages or rounds can follow a divergence. Every match the raw scan
    /// finds therefore survives the fold across all stages and rounds: an
    /// earlier folded edit that consumes a later anchor yields a fail-closed
    /// obligation over the remaining secret window, so a fold can only reveal
    /// more and never uncovers a raw redaction.
    pub fn scrub_folded<'a>(
        &self,
        text: &'a str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
    ) -> Result<Cow<'a, str>> {
        self.scrub_folded_masked(text, mode, fold_fullstop, max_chars, &[])
    }

    /// [`Self::scrub_folded`] over text carrying a [`PrintabilityMask`]:
    /// printability-sensitive modes treat masked positions (neutralized lone
    /// surrogates) as non-printable in every stage, so a secret hidden behind
    /// one is revealed exactly as it is by `fold_with_offsets_masked`.
    ///
    /// The mask follows the splice: a masked character outside a redacted span
    /// keeps its position in that stage's output, so later stages retain its
    /// original printability classification. An ordinary
    /// surrogate-free input carries no mask and pays none of that bookkeeping.
    pub fn scrub_folded_masked<'a>(
        &self,
        text: &'a str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Cow<'a, str>> {
        self.limit_answer(
            self.folded_pipeline::<false>(text, mode, fold_fullstop, max_chars, mask)
                .map(|(out, _)| borrowed_if_unchanged(out, text)),
            |replacement| overflow_cow(replacement, text),
        )
    }

    /// The candidate spans [`Self::scrub_folded`] replaces, in codepoint
    /// indices of `text`. With `resolve_overlaps`, they are exactly the spans
    /// the convergence pipeline replaced, mapped back to the input; without
    /// it, every lane's surviving candidates are reported against the input
    /// text. The fold arguments mean what they mean in [`Self::scrub_folded`].
    ///
    /// A limit overflow always refuses, whatever the [`LimitPolicy`]: a
    /// report that cannot be completed must never look clean.
    pub fn find_spans_folded(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        resolve_overlaps: bool,
    ) -> Result<Vec<SpanInfo>> {
        self.find_spans_folded_masked(text, mode, fold_fullstop, max_chars, resolve_overlaps, &[])
    }

    /// [`Self::find_spans_folded`] over text carrying a [`PrintabilityMask`],
    /// the span report of [`Self::scrub_folded_masked`]. Masked positions are
    /// scanned as non-printable in every stage and follow the splice, so a
    /// secret behind a neutralized surrogate is reported where it sits in the
    /// input.
    pub fn find_spans_folded_masked(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        resolve_overlaps: bool,
        mask: PrintabilityMask<'_>,
    ) -> Result<Vec<SpanInfo>> {
        if !resolve_overlaps {
            return self.find_spans_folded_unresolved(text, mode, fold_fullstop, max_chars, mask);
        }
        let (_, spans) =
            self.folded_pipeline::<true>(text, mode, fold_fullstop, max_chars, mask)?;
        Ok(report_spans(&self.rules, text, &spans))
    }

    /// The unresolved fold report: the input folded ONCE, then both lanes
    /// scanned rule by rule with their own contained-candidate cursors. Each
    /// lane keeps its allowlist, validator, and containment verdicts, so an
    /// overlapping candidate in the other lane survives instead of resolving
    /// through the same-value alternative and fail-closed union rules the
    /// resolved report applies.
    fn find_spans_folded_unresolved(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Vec<SpanInfo>> {
        // See `folded_pipeline`: the fold arguments win over the input cap.
        fold_impl::check_fold_options(mode, fold_fullstop).map_err(RedactorError::from_fold)?;
        self.check_input_chars(text)?;
        let folded =
            fold_impl::fold_with_offsets_masked(text, mode, fold_fullstop, max_chars, true, mask)
                .map_err(RedactorError::from_fold)?;
        // A rule-free redactor has nothing to report; the fold above already
        // enforced the fold arguments, exactly as in `folded_pipeline`.
        if self.is_empty() {
            return Ok(Vec::new());
        }
        // An identity fold's own bytes are the raw bytes, so only a mutated
        // fold has a second lane to scan, and only two lanes can project the
        // same candidate twice.
        let folded = self.detach_prepared_fold(text, folded);
        let folded_text = folded.as_ref().map(|folded| folded.text.as_str());
        let mut cache = FoldedCache::default();
        // Each lane keeps its own validator memo: the folded and raw texts
        // share byte offsets but not bytes, so one lane's cached verdict must
        // never answer the other's capture.
        let mut folded_scan = ValidatorScan::new(folded_text.unwrap_or(text));
        let mut raw_scan = ValidatorScan::new(text);
        let mut report = UnresolvedSpans::new(self, folded.is_some());
        let reconcile_active = self.folded_anchor_reconciliation_active(folded.as_ref());
        let cross_lane_exemptions = self.has_folded_builtin_allowlist(folded.as_ref());
        if reconcile_active
            || self.has_strict_subsumed_auth
            || self.has_deferred_api_key_query_composition
            || cross_lane_exemptions
        {
            let mut candidates = Vec::new();
            for index in 0..self.rules.len() {
                if folded.is_some() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Folded,
                        folded.as_ref(),
                        &mut cache,
                        text,
                        &mut folded_scan,
                        &mut SurvivorSink::Candidates(&mut candidates),
                        None,
                    );
                }
                self.collect_lane_survivors(
                    index,
                    CandidateWalk::All,
                    Lane::Raw,
                    folded.as_ref(),
                    &mut cache,
                    text,
                    &mut raw_scan,
                    &mut SurvivorSink::Candidates(&mut candidates),
                    None,
                );
            }
            if reconcile_active {
                self.reconcile_folded_anchors(&mut candidates, &cache);
                self.contain_stage_candidates(&mut candidates);
            }
            self.retain_cross_lane_exempt_candidates(&mut candidates, &cache);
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
                if folded.is_some() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Folded,
                        folded.as_ref(),
                        &mut cache,
                        text,
                        &mut folded_scan,
                        &mut SurvivorSink::Unresolved(&mut report),
                        None,
                    );
                }
                if report.overflow.is_none() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Raw,
                        folded.as_ref(),
                        &mut cache,
                        text,
                        &mut raw_scan,
                        &mut SurvivorSink::Unresolved(&mut report),
                        None,
                    );
                }
                if report.overflow.is_some() {
                    break;
                }
            }
        }
        match report.overflow {
            Some(error) => Err(error),
            None => Ok(report_spans(&self.rules, text, &report.spans)),
        }
    }

    /// Run the folded stages over `text` until a round makes no changing edits,
    /// returning the stitched result and, when `COLLECT`, every resolved span
    /// mapped back to INPUT byte coordinates.
    ///
    /// `COLLECT = false` is [`Self::scrub_folded_masked`], which needs only
    /// the text: its provenance walk and span buffer are monomorphized away
    /// rather than merely left empty. `COLLECT = true` is the resolved
    /// [`Self::find_spans_folded_masked`], so the report and the redaction
    /// come out of ONE convergence scan and cannot disagree.
    ///
    /// Each round is one pass over stages `0..=3`, with the fold and the
    /// [`PrintabilityMask`] carried from the previous round, so a masked
    /// position keeps its index across rounds exactly as it does across
    /// stages.
    fn folded_pipeline<'a, const COLLECT: bool>(
        &self,
        text: &'a str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<(Cow<'a, str>, Vec<InputSpan>)> {
        // The fold arguments are checked BEFORE the input cap so an
        // incoherent `fold_fullstop` is always `Refused`, never reported as
        // (or swallowed by the policy as) a limit overflow.
        fold_impl::check_fold_options(mode, fold_fullstop).map_err(RedactorError::from_fold)?;
        self.check_input_chars(text)?;
        // Stage 0 always folds, even with no rules: `max_chars` and
        // `fold_fullstop` must fire on a rule-free redactor exactly as they
        // do on a compiled one.
        let fold_args = FoldArgs {
            mode,
            fullstop: fold_fullstop,
            max_chars,
        };
        let fold = self.detach_prepared_fold(text, fold_args.apply(text, mask)?);
        // A rule-free redactor cannot match, so no stage can splice: the fold
        // above is the whole scan, and it already enforced the fold arguments.
        if self.is_empty() {
            return Ok((Cow::Borrowed(text), Vec::new()));
        }
        let mut ledger = RoundLedger::new::<COLLECT>(text.len());
        let mut shadow = if self.needs_raw_shadow() {
            RawShadow::Synchronized
        } else {
            RawShadow::Disabled
        };
        let outcome = self.folded_round(
            text,
            fold,
            mask,
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            self.max_rounds > 1,
        )?;
        let mut fold_changed = outcome.fold_changed;
        let mut raw_changed = outcome.raw_changed;
        if self.max_rounds == 1 || (!fold_changed && !raw_changed) {
            let current = outcome
                .next
                .map_or(Cow::Borrowed(text), |(out, _)| Cow::Owned(out));
            return Ok((current, ledger.into_spans()));
        }
        let mut current: Cow<'a, str>;
        let mut next_mask: Vec<usize>;
        match outcome.next {
            Some((out, mask_out)) => {
                current = Cow::Owned(out);
                next_mask = mask_out;
            }
            None => {
                current = Cow::Borrowed(text);
                next_mask = mask.to_vec();
            }
        }
        let mut next_fold = outcome.fold;
        if !raw_changed && matches!(shadow, RawShadow::Diverged { .. }) {
            shadow = RawShadow::Converged;
        } else if let RawShadow::Diverged {
            raw_text,
            raw_ceiling,
            ..
        } = &mut shadow
        {
            *raw_ceiling = Some(GrowthCeiling::new(text.len(), raw_text.len())?);
        }
        if self.max_rounds > 1 && (fold_changed || raw_changed) {
            let ceiling = GrowthCeiling::new(text.len(), current.len())?;
            let caps = RoundCaps::Later(&ceiling);
            let mut changed_rounds = 1usize;
            loop {
                let fold = match next_fold {
                    RoundFold::Ready(prepared) => prepared,
                    RoundFold::NeedsRefold => {
                        self.detach_prepared_fold(&current, fold_args.apply(&current, &next_mask)?)
                    }
                };
                if changed_rounds >= self.max_rounds {
                    self.confirm_folded(
                        &current,
                        fold.as_ref(),
                        self.max_rounds,
                        &ceiling,
                        &shadow,
                    )?;
                    break;
                }
                let outcome = self.folded_round(
                    &current,
                    fold,
                    &next_mask,
                    caps,
                    fold_args,
                    &mut ledger,
                    &mut shadow,
                    true,
                )?;
                fold_changed = outcome.fold_changed;
                raw_changed = outcome.raw_changed;
                next_fold = outcome.fold;
                if let Some((next, mask_next)) = outcome.next {
                    current = Cow::Owned(next);
                    next_mask = mask_next;
                }
                if !raw_changed && matches!(shadow, RawShadow::Diverged { .. }) {
                    shadow = RawShadow::Converged;
                }
                if !fold_changed && !raw_changed {
                    break;
                }
                changed_rounds += 1;
            }
        }
        Ok((current, ledger.into_spans()))
    }

    /// One folded round: every stage spliced in order, refolding after each
    /// splice so the next stage sees the text a single-pass scan would. The
    /// raw shadow advances alongside once it diverges from the folded lane,
    /// and its obligations are projected back onto the folded candidates before
    /// each stage resolves. Returns the folded output when any stage spliced,
    /// whether the folded lane changed bytes, and whether the raw lane did.
    #[expect(
        clippy::too_many_arguments,
        reason = "round driver threads borrowed round state without allocating a wrapper"
    )]
    pub(super) fn folded_round(
        &self,
        text: &str,
        mut fold: Option<MutatedFold>,
        mask: &[usize],
        caps: RoundCaps<'_>,
        fold_args: FoldArgs,
        ledger: &mut RoundLedger,
        shadow: &mut RawShadow,
        has_later_round: bool,
    ) -> Result<FoldedRoundOutcome> {
        let mut spliced: Option<String> = None;
        let mut carried: Vec<usize> = mask.to_vec();
        let mut fold_changed = false;
        let mut raw_changed = false;
        let mut fold_ready = true;
        let mut cache = FoldedCache::default();
        let deferred = self.has_deferred_api_key_query_composition;
        let mut folded_claims: Vec<OwnerClaim> = Vec::new();
        let mut raw_claims: Vec<OwnerClaim> = match shadow {
            RawShadow::Diverged { raw_claims, .. } => std::mem::take(raw_claims),
            _ => Vec::new(),
        };
        for stage in 0..=3u8 {
            if !self.has_stage(stage) {
                continue;
            }
            let source = spliced.as_deref().unwrap_or(text);
            let divergence_possible = matches!(shadow, RawShadow::Synchronized)
                && fold.is_some()
                && (self.has_later_stage(stage) || has_later_round);
            let StageCandidates {
                mut surviving,
                may_diverge,
                mut raw_divergence,
            } = self.stage_candidates_with_meta(
                source,
                stage,
                fold.as_ref(),
                divergence_possible,
                &mut cache,
            );

            let raw_stage_resolved = self.diverged_raw_stage(
                stage,
                source,
                shadow,
                &cache,
                &mut surviving,
                deferred.then_some(&mut raw_claims),
            )?;
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut surviving, &folded_claims);
            }
            let requires_claim_merge =
                deferred && surviving.iter().any(|candidate| candidate.api_key_owner);
            let mut current_claims: Vec<OwnerClaim> = Vec::new();
            if requires_claim_merge {
                current_claims = folded_claims.clone();
                extend_owner_claims(&mut current_claims, &surviving);
            }
            let resolved_f = if surviving.is_empty() {
                Vec::new()
            } else {
                resolve(
                    surviving,
                    &self.rules,
                    source,
                    self.preserved_anchors,
                    fold.as_ref(),
                )
            };

            let mut just_diverged = false;
            if divergence_possible && may_diverge {
                // The raw lane was already scanned once for this stage; its
                // independent raw-only survivors come from that same scan.
                let mut raw_cands = raw_divergence
                    .take()
                    .expect("divergence tracking collects the raw-lane survivors");
                if deferred {
                    suppress_api_key_fallbacks_over_claims(&mut raw_cands, &folded_claims);
                }
                let resolved_r = if raw_cands.is_empty() {
                    Vec::new()
                } else {
                    resolve_raw(&raw_cands, &self.rules, source, self.preserved_anchors)
                };
                if !same_resolved_splices(&self.rules, &resolved_f, &resolved_r) {
                    // Stages before this divergence had identical raw and
                    // folded splices, so their changes belong to the raw
                    // round's convergence state too.
                    raw_changed |= fold_changed;
                    let raw_ceiling = caps.ceiling().cloned();
                    if deferred {
                        raw_claims = if requires_claim_merge {
                            current_claims.clone()
                        } else {
                            folded_claims.clone()
                        };
                    }
                    let (raw_text, raw_map, changed) = self.init_diverged_raw(
                        source,
                        stage,
                        &resolved_r,
                        caps,
                        deferred.then_some(&mut raw_claims),
                    )?;
                    raw_changed |= changed;
                    *shadow = RawShadow::Diverged {
                        raw_text,
                        raw_map,
                        fold_map: OriginMap::identity(source.len()),
                        raw_ceiling,
                        raw_claims: raw_claims.clone(),
                    };
                    just_diverged = true;
                }
            }

            if deferred && requires_claim_merge {
                folded_claims = current_claims.clone();
            }
            if !resolved_f.is_empty() {
                let need_windows = deferred || matches!(shadow, RawShadow::Diverged { .. });
                let mut fold_windows = Vec::new();
                if let Some(splice) = self.splice_stage(
                    source,
                    stage,
                    &resolved_f,
                    &carried,
                    caps,
                    Some(&mut *ledger),
                    need_windows.then_some(&mut fold_windows),
                )? {
                    if deferred && !fold_windows.is_empty() {
                        let base = if requires_claim_merge {
                            &current_claims
                        } else {
                            &folded_claims
                        };
                        folded_claims = map_claims_through_windows(base, &fold_windows);
                    }
                    if splice.changed {
                        fold_changed = true;
                    }
                    if let RawShadow::Diverged { fold_map, .. } = shadow {
                        *fold_map = fold_map.splice_windows(&fold_windows);
                    }
                    // The last populated stage's output is folded by the next
                    // round's driver when needed, so a single-round scan never
                    // folds a text no later stage reads.
                    if self.has_later_stage(stage) {
                        fold = self.detach_prepared_fold(
                            &splice.text,
                            fold_args.apply(&splice.text, &splice.mask)?,
                        );
                    } else {
                        fold = None;
                        fold_ready = false;
                    }
                    cache = FoldedCache::default();
                    spliced = Some(splice.text);
                    carried = splice.mask;
                }
            }

            if !just_diverged
                && let Some(resolved_r) = raw_stage_resolved
                && let RawShadow::Diverged {
                    raw_text,
                    raw_map,
                    raw_ceiling,
                    ..
                } = shadow
            {
                debug_assert_eq!(caps.record_all(), raw_ceiling.is_none());
                let raw_caps = raw_ceiling.as_ref().map_or(caps, RoundCaps::Later);
                let mut raw_windows = Vec::new();
                let raw_splice = self.splice_stage(
                    raw_text,
                    stage,
                    &resolved_r,
                    &[],
                    raw_caps,
                    None,
                    Some(&mut raw_windows),
                )?;
                if let Some(splice) = raw_splice {
                    *raw_text = splice.text;
                    *raw_map = raw_map.splice_windows(&raw_windows);
                    if deferred && !raw_windows.is_empty() {
                        raw_claims = map_claims_through_windows(&raw_claims, &raw_windows);
                    }
                    raw_changed |= splice.changed;
                }
            }

            if !self.has_later_stage(stage) {
                break;
            }
        }
        if deferred
            && let RawShadow::Diverged {
                raw_claims: stored, ..
            } = shadow
        {
            *stored = raw_claims;
        }
        if matches!(shadow, RawShadow::Synchronized) {
            raw_changed = fold_changed;
        }
        Ok(FoldedRoundOutcome {
            next: spliced.map(|out| (out, carried)),
            fold: if fold_ready {
                RoundFold::Ready(fold)
            } else {
                RoundFold::NeedsRefold
            },
            fold_changed,
            raw_changed,
        })
    }

    /// Initialize the diverged shadow from the shared stage input `source` and
    /// advance its raw lane through this stage's raw edits. The stage that
    /// caused divergence is not re-injected into itself.
    fn init_diverged_raw(
        &self,
        source: &str,
        stage: u8,
        resolved_r: &[Resolved],
        caps: RoundCaps<'_>,
        claims: Option<&mut Vec<OwnerClaim>>,
    ) -> Result<(String, OriginMap, bool)> {
        let identity = OriginMap::identity(source.len());
        let mut windows = Vec::new();
        let splice = self.splice_stage(
            source,
            stage,
            resolved_r,
            &[],
            caps,
            None,
            Some(&mut windows),
        )?;
        if let Some(claims) = claims
            && !windows.is_empty()
        {
            *claims = map_claims_through_windows(claims, &windows);
        }
        let Some(splice) = splice else {
            return Ok((source.to_owned(), identity, false));
        };
        let raw_map = identity.splice_windows(&windows);
        Ok((splice.text, raw_map, splice.changed))
    }

    /// Scan the diverged raw shadow's copy of the stage input and project its
    /// raw edits onto the folded candidates. Returns the resolved raw edits
    /// when the shadow has any for this stage.
    fn diverged_raw_stage(
        &self,
        stage: u8,
        fold_text: &str,
        shadow: &RawShadow,
        cache: &FoldedCache,
        surviving: &mut Vec<Candidate>,
        claims: Option<&mut Vec<OwnerClaim>>,
    ) -> Result<Option<Vec<Resolved>>> {
        let RawShadow::Diverged {
            raw_text,
            raw_map,
            fold_map,
            ..
        } = shadow
        else {
            return Ok(None);
        };
        let mut raw_cands = self.candidates(stage, raw_text);
        if raw_cands.is_empty() {
            return Ok(None);
        }
        if let Some(claims) = claims {
            suppress_api_key_fallbacks_over_claims(&mut raw_cands, claims);
            if raw_cands.is_empty() {
                return Ok(None);
            }
            extend_owner_claims(claims, &raw_cands);
        }
        let resolved_r = resolve_raw(&raw_cands, &self.rules, raw_text, self.preserved_anchors);
        project_raw_obligations(
            &self.rules,
            &resolved_r,
            &raw_cands,
            raw_map,
            fold_map,
            fold_text,
            cache,
            surviving,
        )?;
        Ok(Some(resolved_r))
    }

    /// One non-recording confirmation pass over `text` under `fold`: does any
    /// surviving candidate still change bytes on either the folded lane or a
    /// diverged raw lane? It records no span, charges no budget, allocates no
    /// stage output, and stops at the first changing resolved span.
    ///
    /// As in `confirm_raw`, every stage reads the same `text` and the same
    /// fold, which is the text and fold a real round would hand it up to the
    /// first stage that changes anything.
    fn confirm_folded(
        &self,
        text: &str,
        fold: Option<&MutatedFold>,
        rounds: usize,
        ceiling: &GrowthCeiling,
        shadow: &RawShadow,
    ) -> Result<()> {
        let mut cache = FoldedCache::default();
        let deferred = self.has_deferred_api_key_query_composition;
        let mut folded_claims: Vec<OwnerClaim> = Vec::new();
        let mut raw_claims: Vec<OwnerClaim> = match shadow {
            RawShadow::Diverged { raw_claims, .. } => raw_claims.clone(),
            _ => Vec::new(),
        };
        for stage in 0..=3u8 {
            if !self.has_stage(stage) {
                continue;
            }
            let StageCandidates { mut surviving, .. } =
                self.stage_candidates_with_meta(text, stage, fold, false, &mut cache);
            if let Some(resolved_r) = self.diverged_raw_stage(
                stage,
                text,
                shadow,
                &cache,
                &mut surviving,
                deferred.then_some(&mut raw_claims),
            )? {
                let RawShadow::Diverged {
                    raw_text,
                    raw_ceiling,
                    ..
                } = shadow
                else {
                    unreachable!("diverged_raw_stage returns Some only for a diverged shadow");
                };
                let raw_limit = raw_ceiling.as_ref().unwrap_or(ceiling);
                self.confirm_unchanged(raw_text, &resolved_r, stage, rounds, raw_limit)?;
            }
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut surviving, &folded_claims);
                extend_owner_claims(&mut folded_claims, &surviving);
            }
            if !surviving.is_empty() {
                let resolved_f =
                    resolve(surviving, &self.rules, text, self.preserved_anchors, fold);
                self.confirm_unchanged(text, &resolved_f, stage, rounds, ceiling)?;
            }
        }
        Ok(())
    }

    /// One stage's surviving candidates, in ORIGINAL `text` byte coordinates:
    /// the union of the folded lane and the raw lane, plus whether a folded
    /// lane survivor or exemption could make this stage's resolution differ
    /// from the raw pipeline. `track_divergence` is false when no transition
    /// is possible, avoiding an extra survivor buffer on the disabled fast
    /// path; when true, the raw lane is collected once and its separate
    /// divergence survivors are derived from that same scan.
    ///
    /// A mutated fold is lossy — it drops whitespace, controls, and invisible
    /// scalars and expands NFKC sequences — so it can destroy the token
    /// boundary, rule separator, or validator-clean span the raw text relied
    /// on (`"x\t<jwt>"`, `"™<jwt>"`, `"\t4111111111111111"` under
    /// `renderless`). Scanning only the folded text would let a fold hide a
    /// match `scrub` finds; running both lanes is what makes the folded scans
    /// monotonic over the raw ones. An identity fold runs one lane only: its
    /// own bytes are the raw bytes.
    fn stage_candidates_with_meta(
        &self,
        text: &str,
        stage: u8,
        folded: Option<&MutatedFold>,
        track_divergence: bool,
        cache: &mut FoldedCache,
    ) -> StageCandidates {
        // Each lane validates against its own bytes. Projection and anchor
        // state live in `cache` and are built lazily only when needed, then
        // reused across unchanged stages of the same round.
        let mut folded_scan =
            ValidatorScan::new(folded.map_or(text, |folded| folded.text.as_str()));
        let mut raw_scan = ValidatorScan::new(text);
        let mut surviving = Vec::new();
        let mut raw_divergence = track_divergence.then(Vec::new);
        // Raw-only strict frames track this stage alone, matching the fresh
        // cache an independent raw stage scan starts from.
        cache.raw_strict_candidate_frames.clear();
        let reconcile_active = self.folded_anchor_reconciliation_active(folded);
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.stage != stage {
                continue;
            }
            if folded.is_some() {
                self.collect_lane_survivors(
                    index,
                    CandidateWalk::All,
                    Lane::Folded,
                    folded,
                    cache,
                    text,
                    &mut folded_scan,
                    &mut SurvivorSink::Candidates(&mut surviving),
                    None,
                );
            }
            // Raw lane with its own contained-candidate cursor: a later-offset
            // folded survivor must not suppress an earlier-offset raw match, or
            // vice versa. Exact `(span, rule)` ties between the two lanes are
            // broken by capture width in `beats`, independent of lane order.
            self.collect_lane_survivors(
                index,
                CandidateWalk::All,
                Lane::Raw,
                folded,
                cache,
                text,
                &mut raw_scan,
                &mut SurvivorSink::Candidates(&mut surviving),
                raw_divergence.as_mut(),
            );
        }
        if reconcile_active {
            self.reconcile_folded_anchors(&mut surviving, cache);
            self.contain_stage_candidates(&mut surviving);
        }
        self.retain_cross_lane_exempt_candidates(&mut surviving, cache);
        self.suppress_strict_subsumed_auth(&mut surviving, &cache.strict_candidate_frames);
        self.suppress_subsumed_api_key_query(&mut surviving);
        if let Some(raw) = raw_divergence.as_mut() {
            self.suppress_strict_subsumed_auth(raw, &cache.raw_strict_candidate_frames);
            self.suppress_subsumed_api_key_query(raw);
        }
        let may_diverge = track_divergence
            && (surviving
                .iter()
                .any(|candidate| candidate.lane == Lane::Folded)
                || reconcile_active
                || !cache.exempt_regions.is_empty());
        StageCandidates {
            surviving,
            may_diverge,
            raw_divergence,
        }
    }

    /// Does at least one rule fire after folding? [`Self::scrub_folded`]'s
    /// fire predicate without the splice: `fold_fullstop` and `max_chars` are
    /// enforced exactly as there, and the first surviving candidate answers.
    ///
    /// The fold runs once, and no stage splice decides whether a rule fires,
    /// so each rule is walked once. The candidate projection table is built
    /// only when a rule with an exemption produces a candidate or a builtin
    /// rule needs folded owner-anchor coordinates, and the exemption reads the
    /// candidate projected onto the ORIGINAL `text`; the validator reads the
    /// folded capture the rule matched, so the two agree with `scrub_folded`. An identity fold answers from the raw lane alone,
    /// and a mutated fold asks the raw lane first: a raw match answers before
    /// the folded lane runs, and only a clean raw scan pays for the
    /// fold-revealed lane.
    pub fn contains_folded(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
    ) -> Result<bool> {
        self.contains_folded_masked(text, mode, fold_fullstop, max_chars, &[])
    }

    /// [`Self::contains_folded`] over text carrying a [`PrintabilityMask`], the
    /// fire predicate of [`Self::scrub_folded_masked`]. The fold runs once
    /// with the mask, so printability-sensitive modes classify masked
    /// positions as non-printable in the folded lane's scan.
    pub fn contains_folded_masked(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<bool> {
        self.limit_answer(
            self.contains_folded_body(text, mode, fold_fullstop, max_chars, mask),
            |_| true,
        )
    }

    fn contains_folded_body(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<bool> {
        let folded = self.detection_fold(text, mode, fold_fullstop, max_chars, mask)?;
        let mut fired = FiredLabels::stop_after_first();
        // A raw match answers before the folded lane runs, and an identity
        // fold's own bytes ARE the raw bytes, so its lane cannot answer.
        self.fire_labels(text, folded.as_ref(), &mut fired);
        Ok(!fired.is_empty())
    }

    /// Fold `text` for a detection-only scan, the preparation
    /// [`Self::contains_folded`] and [`Self::matched_labels_folded`] share.
    ///
    /// The fold arguments are checked BEFORE the input cap, so an incoherent
    /// `fold_fullstop` is always `Refused`, never reported as (or swallowed by
    /// the policy as) a limit overflow. Offsets are requested only when an
    /// allowlist, URL host exemption, same-stage strict-auth composition, or a
    /// builtin that reconciles or restores folded owner or PEM anchors needs
    /// them; a validator reads its own lane's bytes and needs none.
    pub(super) fn detection_fold(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Option<MutatedFold>> {
        fold_impl::check_fold_options(mode, fold_fullstop).map_err(RedactorError::from_fold)?;
        self.check_input_chars(text)?;
        let need_offsets = self.has_strict_subsumed_auth
            || self.needs_folded_anchor_reconciliation
            || self
                .rules
                .iter()
                .any(CompiledRule::needs_original_projection);
        let folded = fold_impl::fold_with_offsets_masked(
            text,
            mode,
            fold_fullstop,
            max_chars,
            need_offsets,
            mask,
        )
        .map_err(RedactorError::from_fold)?;
        Ok(self.detach_prepared_fold(text, folded))
    }

    /// Detach a mutated fold from its borrowed input lifetime and prepare its
    /// scan text. Identity folds return `None`; a mutated fold without offset
    /// tables (only possible for a rule set that never projects a folded
    /// candidate) keeps its raw folded bytes.
    pub(super) fn detach_prepared_fold(
        &self,
        original: &str,
        folded: fold_impl::Folded<'_>,
    ) -> Option<MutatedFold> {
        if matches!(folded.text, Cow::Borrowed(_)) {
            return None;
        }
        let text = folded.text.into_owned();
        let (text, origins) = match folded.origins {
            Some(origins) => {
                debug_assert_eq!(origins.len(), text.chars().count());
                let (text, origins) = self.restore_folded_boundaries(original, text, origins);
                (text, Some(origins))
            }
            None => (text, None),
        };
        Some(MutatedFold { text, origins })
    }

    /// Restore fold-deleted source scalars before every active header/key
    /// anchor frame whose original left boundary the fold erased (or insert a
    /// synthetic space when NFKC gluing deleted nothing), so folded owner
    /// scans see the boundary and stop a preceding value before the anchor.
    /// Each restored scalar keeps its original source identity for projection.
    fn restore_folded_boundaries(
        &self,
        original: &str,
        folded_text: String,
        origins: Vec<usize>,
    ) -> (String, Vec<usize>) {
        let anchors = self.folded_scan_anchors;
        // A secret-owning rule masks the PEM block, so its folded candidate
        // also consumes a deleted preceding separator to keep the redacted
        // output a fixed point. Without such an owner, an auth or bare-Bearer
        // lane still needs that separator restored so it cannot consume the
        // preserved PEM header. Other builtin-only redactors need no PEM scan.
        let restore_pem_boundaries = self.has_pem_preserving_lane && !self.has_pem_owner;
        if origins.is_empty() || (!anchors.any() && !restore_pem_boundaries) {
            return (folded_text, origins);
        }
        debug_assert_eq!(origins.len(), folded_text.chars().count());
        // Origins are nondecreasing, so one forward source cursor answers byte
        // offsets without allocating a second full-text index table.
        let mut source_chars = original.char_indices();
        let mut next_source = 0usize;
        let mut source_byte = 0usize;
        let mut source_byte_at = |char_index: usize| {
            while next_source <= char_index {
                next_source += 1;
                source_byte = source_chars.next().map_or(original.len(), |(byte, _)| byte);
            }
            source_byte
        };
        let bytes = folded_text.as_bytes();
        // (folded byte, source char start/end, original byte start/end, prev origin).
        // A non-empty source range restores the original fold-deleted scalars
        // byte for byte (so newlines keep their line semantics); an empty range
        // inserts a synthetic space for NFKC gluing that deleted nothing.
        let mut insertions: Vec<(usize, usize, usize, usize, usize, usize)> = Vec::new();
        // Strictly monotonic run tracker for >19-byte hyphen-prefixed legacy
        // auth anchors so each ASCII name run is scanned at most once even
        // under zero-width-interleaved inputs.
        let mut legacy_run_end = 0usize;
        let mut legacy_run_match: Option<(usize, usize)> = None;
        let mut byte = 0usize;
        let mut k = 0usize;
        let mut anchor_memo = AnchorScanMemo::default();
        while byte < bytes.len() {
            let ch = folded_text[byte..]
                .chars()
                .next()
                .expect("byte index is a char boundary");
            if bytes[byte].is_ascii_alphanumeric()
                || (restore_pem_boundaries && bytes[byte] == b'-')
            {
                let origin_gap = k > 0 && origins[k] > origins[k - 1].saturating_add(1);
                let folded_boundary_ok = header_left_boundary_ok(bytes, byte);
                let needs_restore = !folded_boundary_ok
                    || (origin_gap
                        && !folded_text[..byte]
                            .chars()
                            .next_back()
                            .is_some_and(is_python_space));
                if needs_restore {
                    let source = origins[k];
                    let (start, end) = if origin_gap {
                        (origins[k - 1].saturating_add(1), source)
                    } else {
                        (source, source)
                    };
                    let from = source_byte_at(start);
                    let to = source_byte_at(end);
                    if header_left_boundary_ok(original.as_bytes(), to) {
                        let frame_end = preserved_anchor_frame_end_with_memo(
                            &folded_text,
                            byte,
                            anchors,
                            restore_pem_boundaries,
                            &mut anchor_memo,
                        )
                        .or_else(|| {
                            if !(anchors.auth_legacy && bytes[byte].is_ascii_alphanumeric()) {
                                return None;
                            }
                            if byte >= legacy_run_end {
                                let mut run_end = byte;
                                let mut found = None;
                                while run_end < bytes.len()
                                    && (bytes[run_end].is_ascii_alphanumeric()
                                        || matches!(bytes[run_end], b'_' | b'.' | b'-'))
                                {
                                    if found.is_none()
                                        && bytes[run_end] == b'-'
                                        && run_end > byte
                                        && let Some(end) =
                                            legacy_hyphen_suffix_frame_end(&folded_text, run_end)
                                    {
                                        found = Some((run_end, end));
                                    }
                                    run_end += 1;
                                }
                                legacy_run_end = run_end;
                                legacy_run_match = found;
                            }
                            legacy_run_match.and_then(|(h, end)| (h > byte).then_some(end))
                        });
                        if let Some(frame_end) = frame_end {
                            let prev_origin = if k > 0 { origins[k - 1] } else { 0 };
                            insertions.push((byte, start, end, from, to, prev_origin));
                            k += folded_text[byte..frame_end].chars().count();
                            byte = frame_end;
                            continue;
                        }
                    }
                }
            }
            byte += ch.len_utf8();
            k += 1;
        }
        if insertions.is_empty() {
            return (folded_text, origins);
        }
        let restored: usize = insertions
            .iter()
            .map(|&(_, start, end, _, _, _)| (end - start).max(1))
            .sum();
        let mut text = String::with_capacity(folded_text.len().saturating_add(restored));
        let mut prepared_origins = Vec::with_capacity(origins.len().saturating_add(restored));
        let mut next_insertion = insertions.into_iter().peekable();
        for ((position, ch), origin) in folded_text.char_indices().zip(origins) {
            while next_insertion
                .peek()
                .is_some_and(|&(at, _, _, _, _, _)| at == position)
            {
                let (_, start, end, from, to, prev_origin) =
                    next_insertion.next().expect("peeked insertion exists");
                if start < end {
                    let mut source = start;
                    for restored_char in original[from..to].chars() {
                        text.push(restored_char);
                        prepared_origins.push(source);
                        source += 1;
                    }
                    debug_assert_eq!(source, end);
                } else {
                    text.push(' ');
                    prepared_origins.push(prev_origin);
                }
            }
            text.push(ch);
            prepared_origins.push(origin);
        }
        (text, prepared_origins)
    }
}

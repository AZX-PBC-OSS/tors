//! Round convergence state: splice caps, growth ceiling, raw shadow, fold
//! arguments, owner claims, and the convergence ledger.

use crate::fold_impl::{self, PrintabilityMask};
use crate::redactor_error::{RedactorError, Result};

use super::engine::CompiledRedactor;
use super::folded_map::MutatedFold;
use super::rules::Candidate;
use super::state::{InputSpan, OriginMap, OwnerClaim, Resolved, SpanTrail, WindowEdit};

/// What one convergence round's splice is allowed to do.
#[derive(Clone, Copy)]
pub(super) enum RoundCaps<'a> {
    /// The first round keeps every resolved span, exactly as one pass always
    /// did, with no multi-round growth ceiling.
    Initial,
    /// Later rounds keep only the spans whose replacement changes bytes and
    /// enforce the multi-round growth ceiling before every append.
    Later(&'a GrowthCeiling),
}

impl<'a> RoundCaps<'a> {
    pub(super) fn record_all(self) -> bool {
        matches!(self, Self::Initial)
    }

    pub(super) fn ceiling(self) -> Option<&'a GrowthCeiling> {
        match self {
            Self::Initial => None,
            Self::Later(ceiling) => Some(ceiling),
        }
    }
}

/// Fold state returned by [`CompiledRedactor::folded_round`] so the multi-round
/// driver reuses an already-valid fold on raw-only rounds or quiet trailing
/// stages and refolds only when the last populated stage spliced.
pub(super) enum RoundFold {
    Ready(Option<MutatedFold>),
    NeedsRefold,
}

/// One folded round's result: the folded output when any stage spliced,
/// whether the fold still matches that output, and whether each lane changed
/// bytes.
pub(super) struct FoldedRoundOutcome {
    pub(super) next: Option<(String, Vec<usize>)>,
    pub(super) fold: RoundFold,
    pub(super) fold_changed: bool,
    pub(super) raw_changed: bool,
}

/// Sort and merge owner claims into sorted, disjoint ranges in place.
pub(super) fn normalize_owner_claims_in_place(claims: &mut Vec<OwnerClaim>) {
    claims.retain(|&(start, end)| start < end);
    if claims.len() <= 1 {
        return;
    }
    claims.sort_unstable();
    let mut write = 1usize;
    for read in 1..claims.len() {
        let (start, end) = claims[read];
        if start <= claims[write - 1].1 {
            claims[write - 1].1 = claims[write - 1].1.max(end);
        } else {
            claims[write] = (start, end);
            write += 1;
        }
    }
    claims.truncate(write);
}

/// Extend normalized owner claims with any owner-flagged candidates, keeping
/// the sorted disjoint invariant. No allocation or work when none are present.
pub(super) fn extend_owner_claims(claims: &mut Vec<OwnerClaim>, candidates: &[Candidate]) {
    if !candidates.iter().any(|candidate| candidate.api_key_owner) {
        return;
    }
    claims.extend(owner_claims_from_candidates(candidates));
    normalize_owner_claims_in_place(claims);
}

/// Owner claims from surviving candidates that carry the `api_key_owner` flag.
fn owner_claims_from_candidates(candidates: &[Candidate]) -> Vec<OwnerClaim> {
    candidates
        .iter()
        .filter(|candidate| candidate.api_key_owner)
        .map(|candidate| (candidate.start, candidate.end))
        .collect()
}

/// Whether `(start, end)` overlaps any range in sorted, disjoint `claims`.
fn claims_overlap(claims: &[OwnerClaim], start: usize, end: usize) -> bool {
    let partition = claims.partition_point(|&(claim_start, _)| claim_start < end);
    partition > 0 && claims[partition - 1].1 > start
}

/// Suppress deferred `api_key` fallback candidates that overlap an owner claim
/// carried from an earlier stage.
pub(super) fn suppress_api_key_fallbacks_over_claims(
    candidates: &mut Vec<Candidate>,
    claims: &[OwnerClaim],
) {
    if claims.is_empty() || !candidates.iter().any(|c| c.api_key_query_fallback) {
        return;
    }
    candidates.retain(|candidate| {
        !candidate.api_key_query_fallback || !claims_overlap(claims, candidate.start, candidate.end)
    });
}

/// Carry owner claims across one stage splice in one forward sweep. A claim
/// boundary inside a replaced window collapses to the replacement's start (for
/// a claim start) or expands to its end (for a claim end).
pub(super) fn map_claims_through_windows(
    claims: &[OwnerClaim],
    windows: &[WindowEdit],
) -> Vec<OwnerClaim> {
    debug_assert!(
        claims.windows(2).all(|pair| pair[0].1 < pair[1].0),
        "owner claims must be sorted and disjoint"
    );
    if claims.is_empty() || windows.is_empty() {
        return claims.to_vec();
    }
    let mut mapped: Vec<OwnerClaim> = Vec::with_capacity(claims.len());
    let mut window_index = 0usize;
    let mut delta = 0isize;
    for &(start, end) in claims {
        while window_index < windows.len() && windows[window_index].end <= start {
            let window = windows[window_index];
            delta += window.rep_len as isize - (window.end - window.start) as isize;
            window_index += 1;
        }
        let mapped_start = if window_index < windows.len() && windows[window_index].start < start {
            (windows[window_index].start as isize + delta) as usize
        } else {
            (start as isize + delta) as usize
        };
        while window_index < windows.len() && windows[window_index].end <= end {
            let window = windows[window_index];
            delta += window.rep_len as isize - (window.end - window.start) as isize;
            window_index += 1;
        }
        let mapped_end = if window_index < windows.len() && windows[window_index].start < end {
            ((windows[window_index].start as isize + delta) as usize)
                .saturating_add(windows[window_index].rep_len)
        } else {
            (end as isize + delta) as usize
        };
        if mapped_start >= mapped_end {
            continue;
        }
        if let Some(last) = mapped.last_mut()
            && mapped_start <= last.1
        {
            last.1 = last.1.max(mapped_end);
        } else {
            mapped.push((mapped_start, mapped_end));
        }
    }
    mapped
}

/// Lazy raw-pipeline shadow state for multi-stage and multi-round folded
/// scans. A single-stage, single-round redactor never allocates one.
pub(super) enum RawShadow {
    /// Single-stage, single-round scan: no later stage or round can consume a
    /// raw obligation, so the shadow is permanently disabled.
    Disabled,
    /// The raw lane's output is byte-identical to the folded output.
    Synchronized,
    /// The raw and folded lanes diverged after a shared stage input `B`; both
    /// maps anchor their current text back to `B`.
    Diverged {
        raw_text: String,
        raw_map: OriginMap,
        fold_map: OriginMap,
        raw_ceiling: Option<GrowthCeiling>,
        raw_claims: Vec<OwnerClaim>,
    },
    /// The raw lane reached its fixed point; its buffers are dropped and it is
    /// not scanned again.
    Converged,
}

/// The multi-round growth ceiling: `max(8N, 64 KiB, 2 * L0)` for `N` input
/// bytes and `L0` bytes after the first round.
///
/// A multi-round scan can expand without bound (`a -> aa` doubles the text
/// every round), so a later round proves the next append keeps its output
/// inside this fixed budget BEFORE the bytes are copied. The 64 KiB floor
/// leaves ordinary label expansions room; the proportional terms scale with
/// the input and with what the first round already produced.
#[derive(Clone)]
pub(super) struct GrowthCeiling {
    limit: usize,
    input_bytes: usize,
    round0_bytes: usize,
}

impl GrowthCeiling {
    pub(super) fn new(input_bytes: usize, round0_bytes: usize) -> Result<Self> {
        match (input_bytes.checked_mul(8), round0_bytes.checked_mul(2)) {
            (Some(eight_n), Some(two_l0)) => Ok(Self {
                limit: eight_n.max(64 * 1024).max(two_l0),
                input_bytes,
                round0_bytes,
            }),
            // A bound this arithmetic cannot represent is no bound at all, so
            // no later round may run: refuse instead of scanning unbounded.
            _ => Err(RedactorError::growth_ceiling_overflow(
                input_bytes,
                round0_bytes,
            )),
        }
    }

    pub(super) fn check(&self, len: usize, rule: &str, stage: u8) -> Result<()> {
        if len > self.limit {
            return Err(RedactorError::growth_ceiling_exceeded(
                self.input_bytes,
                self.round0_bytes,
                self.limit,
                rule,
                stage,
            ));
        }
        Ok(())
    }
}

/// One stage's splice: the stage's new text and the [`PrintabilityMask`] that
/// follows it. The edits it kept are already charged and, on the reporting
/// paths, already recorded, so only the text, mask, and change flag outlive
/// the splice.
pub(super) struct StageSplice {
    pub(super) text: String,
    /// The carried mask, empty when the stage carried none.
    pub(super) mask: Vec<usize>,
    /// Whether any kept edit changed its own source bytes. This is not
    /// derivable from the stage's final text because disjoint edits can
    /// cancel one another within the stage.
    pub(super) changed: bool,
}

/// The fold one folded pipeline applies to every stage and every round: the
/// mode, whether `fold_fullstop` runs, and the folded output's own cap.
#[derive(Clone, Copy)]
pub(super) struct FoldArgs {
    pub(super) mode: fold_impl::Mode,
    pub(super) fullstop: bool,
    pub(super) max_chars: Option<usize>,
}

impl FoldArgs {
    /// Fold `text` under `mask`, keeping the offset maps a candidate needs to
    /// be projected back onto the stage text.
    pub(super) fn apply<'t>(
        &self,
        text: &'t str,
        mask: PrintabilityMask<'_>,
    ) -> Result<fold_impl::Folded<'t>> {
        fold_impl::fold_with_offsets_masked(
            text,
            self.mode,
            self.fullstop,
            self.max_chars,
            true,
            mask,
        )
        .map_err(RedactorError::from_fold)
    }
}

/// What one convergence accumulates across its stages and rounds: the
/// cumulative `max_spans` charge every round shares, and on the reporting
/// paths the provenance trail that maps each recorded span back to the input.
/// A scrub collects no trail, so it pays for none.
pub(super) struct RoundLedger {
    charged: usize,
    trail: Option<SpanTrail>,
}

impl RoundLedger {
    pub(super) fn new<const COLLECT: bool>(input_len: usize) -> Self {
        Self {
            charged: 0,
            trail: if COLLECT {
                Some(SpanTrail::new(input_len))
            } else {
                None
            },
        }
    }

    /// Whether this scan walks the kept edits, which is the only reason to
    /// retain them past their splice.
    pub(super) fn collects_trail(&self) -> bool {
        self.trail.is_some()
    }

    /// Charge edits against `max_spans` before their output is built. The
    /// counter is cumulative across rounds, so a later round cannot spend a
    /// budget an earlier one already used.
    pub(super) fn charge(&mut self, redactor: &CompiledRedactor, additional: usize) -> Result<()> {
        self.charged = self.charged.saturating_add(additional);
        redactor.check_spans(self.charged)
    }

    /// Record one stage's kept edits on the reporting paths.
    pub(super) fn record_stage(&mut self, kept: usize, edits: &[Resolved], lengths: &[usize]) {
        debug_assert!(
            !self.collects_trail() || kept == edits.len(),
            "a scan that walks the kept edits buffers every one of them"
        );
        if let Some(trail) = &mut self.trail {
            trail.record(edits, lengths);
        }
    }

    pub(super) fn into_spans(self) -> Vec<InputSpan> {
        self.trail.map_or_else(Vec::new, |trail| trail.spans)
    }
}

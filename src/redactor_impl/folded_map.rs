//! Folded coordinate projection, lazy folded-lane caches, and anchor-frame
//! reconciliation.

use crate::fold_impl::PrintabilityMask;
use crate::scrub_impl::{
    ANCHOR_FAMILY_API_KEY, ANCHOR_FAMILY_COOKIE, ANCHOR_FAMILY_OAUTH, ANCHOR_FAMILY_PEM,
    AnchorFrame, PreparedFoldedAnchors, is_inside_exempt_region, merge_exempt_regions,
};

use super::rules::{Candidate, Lane};

/// Source Unicode scalar index for a folded start boundary `index`, or `None`
/// when `index` is at folded EOF (`origins.len()`).
///
/// A deletion immediately before the first kept scalar may itself be
/// credential material (`ascii_printable` drops printable non-ASCII too). Start
/// after the previous kept source scalar, not at the current one, so that gap
/// cannot survive redaction. Repeated origins are an NFKC expansion, not a
/// deletion gap: taking the minimum keeps the whole expanded source scalar.
fn folded_start_origin(origins: &[usize], index: usize) -> Option<usize> {
    let current = *origins.get(index)?;
    let previous_end = if index == 0 {
        0
    } else {
        origins[index - 1].saturating_add(1)
    };
    Some(previous_end.min(current))
}

/// Source Unicode scalar index for a folded end boundary `index`, or `None`
/// when `index` is at a non-empty fold's EOF (`origins.len()`).
///
/// Extends through a deletion gap to the next kept scalar, and through
/// trailing deletions at EOF. Repeated origins still collapse an NFKC
/// expansion to its one source scalar.
fn folded_end_origin(origins: &[usize], index: usize) -> Option<usize> {
    if index == 0 {
        return Some(0);
    }
    let next = *origins.get(index)?;
    let last_end = origins[index - 1].saturating_add(1);
    Some(last_end.max(next))
}

/// O(1) candidate-boundary mapping after one linear table construction.
/// The tables are built lazily by the folded lane, only when a candidate
/// exists on a mutated fold.
pub(super) struct FoldedMapper {
    boundaries: Vec<(usize, usize)>,
}

impl FoldedMapper {
    pub(super) fn new(original: &str, folded_text: &str, origins: &[usize]) -> Self {
        let folded_chars = origins.len();
        debug_assert_eq!(folded_text.chars().count(), folded_chars);
        let mut original_offsets: Vec<usize> =
            original.char_indices().map(|(index, _)| index).collect();
        original_offsets.push(original.len());
        let original_chars = original_offsets.len() - 1;
        let map_start = |index: usize| {
            folded_start_origin(origins, index).map_or(original_offsets[original_chars], |origin| {
                original_offsets[origin.min(original_chars)]
            })
        };
        let map_end = |index: usize| {
            folded_end_origin(origins, index).map_or(original_offsets[original_chars], |origin| {
                original_offsets[origin.min(original_chars)]
            })
        };
        let mut boundaries = vec![(0, 0); folded_text.len() + 1];
        for (index, (byte, _)) in folded_text.char_indices().enumerate() {
            boundaries[byte] = (map_start(index), map_end(index));
        }
        boundaries[folded_text.len()] = (map_start(folded_chars), map_end(folded_chars));
        Self { boundaries }
    }

    pub(super) fn map(&self, candidate: &Candidate) -> Candidate {
        let cap = candidate.cap.map(|(start, end)| {
            if start == end {
                // An empty capture has no final character of its own. Map
                // both sides through the preceding character so deletion
                // folds cannot invert it.
                let offset = self.boundaries[start].1;
                (offset, offset)
            } else {
                (self.boundaries[start].0, self.boundaries[end].1)
            }
        });
        Candidate {
            start: self.boundaries[candidate.start].0,
            end: self.boundaries[candidate.end].1,
            cap,
            ..*candidate
        }
    }

    /// Project any folded byte span `[start, end)` of step boundaries onto the
    /// stage text, using the same boundary map as [`Self::map`].
    pub(super) fn map_span(&self, start: usize, end: usize) -> (usize, usize) {
        (self.boundaries[start].0, self.boundaries[end].1)
    }
}

/// Forward-only cursor mapping nondecreasing Unicode scalar indices in
/// `original` to byte offsets without allocating a full-text offset table.
struct SourceByteCursor<'a> {
    chars: std::str::CharIndices<'a>,
    original_len: usize,
    char_index: usize,
    byte: usize,
}

impl<'a> SourceByteCursor<'a> {
    fn new(original: &'a str) -> Self {
        let mut chars = original.char_indices();
        let byte = chars.next().map_or(original.len(), |(b, _)| b);
        Self {
            chars,
            original_len: original.len(),
            char_index: 0,
            byte,
        }
    }

    fn byte_at(&mut self, target_char: usize) -> usize {
        debug_assert!(target_char >= self.char_index);
        while self.char_index < target_char {
            self.char_index += 1;
            self.byte = self.chars.next().map_or(self.original_len, |(b, _)| b);
        }
        self.byte
    }
}

/// Forward-only cursor mapping nondecreasing folded byte boundaries to folded
/// Unicode scalar indices without allocating a table.
struct FoldedByteCursor<'a> {
    chars: std::str::CharIndices<'a>,
    len: usize,
    char_index: usize,
    byte: usize,
}

impl<'a> FoldedByteCursor<'a> {
    fn new(folded: &'a str) -> Self {
        let mut chars = folded.char_indices();
        let byte = chars.next().map_or(folded.len(), |(b, _)| b);
        Self {
            chars,
            len: folded.len(),
            char_index: 0,
            byte,
        }
    }

    fn char_at(&mut self, target_byte: usize) -> usize {
        debug_assert!(target_byte >= self.byte);
        while self.byte < target_byte {
            self.char_index += 1;
            self.byte = self.chars.next().map_or(self.len, |(b, _)| b);
        }
        debug_assert_eq!(self.byte, target_byte);
        self.char_index
    }
}

/// Project folded byte spans in place onto `original`'s byte coordinates,
/// matching [`FoldedMapper::map_span`] byte-for-byte without allocating a
/// [`FoldedMapper`] table.
///
/// Uses independent monotonic cursors for start and end boundaries on both
/// sides: `origins` is nondecreasing, so `min(origins[k - 1] + 1, origins[k])`
/// and `max(origins[k - 1] + 1, origins[k])` are individually nondecreasing,
/// and spans may touch or overlap (as adjacent unmerged anchor frames do) while
/// their starts and ends stay monotonic.
struct FoldedSpanProjector<'a> {
    origins: &'a [usize],
    folded_len: usize,
    original_len: usize,
    folded_start: FoldedByteCursor<'a>,
    folded_end: FoldedByteCursor<'a>,
    original_start: SourceByteCursor<'a>,
    original_end: SourceByteCursor<'a>,
}

impl<'a> FoldedSpanProjector<'a> {
    fn new(original: &'a str, folded_text: &'a str, origins: &'a [usize]) -> Self {
        debug_assert_eq!(folded_text.chars().count(), origins.len());
        debug_assert!(origins.windows(2).all(|pair| pair[0] <= pair[1]));
        Self {
            origins,
            folded_len: folded_text.len(),
            original_len: original.len(),
            folded_start: FoldedByteCursor::new(folded_text),
            folded_end: FoldedByteCursor::new(folded_text),
            original_start: SourceByteCursor::new(original),
            original_end: SourceByteCursor::new(original),
        }
    }

    fn map_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        debug_assert!(start <= end && end <= self.folded_len);
        let start_idx = self.folded_start.char_at(start);
        let end_idx = self.folded_end.char_at(end);
        let orig_start = folded_start_origin(self.origins, start_idx)
            .map_or(self.original_len, |origin| {
                self.original_start.byte_at(origin)
            });
        let orig_end = folded_end_origin(self.origins, end_idx)
            .map_or(self.original_len, |origin| {
                self.original_end.byte_at(origin)
            });
        (orig_start, orig_end)
    }

    /// Project a folded anchor frame used as a value-boundary marker. `end`
    /// follows the start-boundary convention of [`FoldedMapper::map`], so it
    /// lands exactly where the folded candidate's start does. `start` names the
    /// kept scalar that opens the frame or its preceding delimiter; pulling it
    /// back over a fold-deleted scalar would make anchor-name recovery skip
    /// onto the delimiter instead of the name.
    fn map_value_boundary_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        debug_assert!(start <= end && end <= self.folded_len);
        let start_idx = self.folded_start.char_at(start);
        let end_idx = self.folded_end.char_at(end);
        let orig_start = self
            .origins
            .get(start_idx)
            .copied()
            .map_or(self.original_len, |origin| {
                self.original_start.byte_at(origin)
            });
        let orig_end = folded_start_origin(self.origins, end_idx)
            .map_or(self.original_len, |origin| {
                self.original_end.byte_at(origin)
            });
        (orig_start, orig_end)
    }
}

#[cfg(all(test, feature = "fold"))]
pub(super) fn map_sorted_folded_spans(
    original: &str,
    folded_text: &str,
    origins: &[usize],
    spans: &mut [(usize, usize)],
) {
    if spans.is_empty() {
        return;
    }
    let mut projector = FoldedSpanProjector::new(original, folded_text, origins);
    for span in spans {
        let (start, end) = *span;
        *span = projector.map_span(start, end);
    }
}

pub(super) fn map_sorted_folded_anchor_frames(
    original: &str,
    folded_text: &str,
    origins: &[usize],
    frames: &mut [AnchorFrame],
) {
    if frames.is_empty() {
        return;
    }
    let mut projector = FoldedSpanProjector::new(original, folded_text, origins);
    for frame in frames {
        let (start, end) = projector.map_span(frame.start, frame.end);
        frame.start = start;
        frame.end = end;
    }
}

/// Project folded anchor frames whose `end` is a value-boundary marker matched
/// against a projected candidate start, using the same start-boundary
/// convention for both endpoints.
pub(super) fn map_sorted_folded_anchor_value_frames(
    original: &str,
    folded_text: &str,
    origins: &[usize],
    frames: &mut [AnchorFrame],
) {
    if frames.is_empty() {
        return;
    }
    let mut projector = FoldedSpanProjector::new(original, folded_text, origins);
    for frame in frames {
        let (start, end) = projector.map_value_boundary_span(frame.start, frame.end);
        frame.start = start;
        frame.end = end;
    }
}

/// One stage's merged survivors plus, when divergence tracking is active, the
/// independent raw-lane survivor list the raw/folded comparison resolves.
pub(super) struct StageCandidates {
    /// Folded and raw lane survivors merged, reconciled, and suppressed.
    pub(super) surviving: Vec<Candidate>,
    /// Whether this stage's folded and raw resolution can differ.
    pub(super) may_diverge: bool,
    /// Raw-lane-only survivors matching an independent raw stage scan, or
    /// `None` when divergence tracking is disabled.
    pub(super) raw_divergence: Option<Vec<Candidate>>,
}

/// Request-scoped lazy folded-lane projection and anchor state, shared across
/// unchanged stages of one round and reset whenever a stage splices and
/// refolds.
#[derive(Default)]
pub(super) struct FoldedCache {
    pub(super) mapper: Option<FoldedMapper>,
    pub(super) anchors: Option<PreparedFoldedAnchors>,
    pub(super) anchors_without_legacy: Option<PreparedFoldedAnchors>,
    /// Strict candidate frames in original stage coordinates, collected from
    /// the same builtin scans that produced the candidates being suppressed.
    pub(super) strict_candidate_frames: Vec<(usize, usize)>,
    /// Raw-lane-only strict candidate frames for the divergence snapshot, kept
    /// apart from the merged folded+raw frames so a folded-only strict frame
    /// cannot suppress a raw-lane companion in the raw comparison.
    pub(super) raw_strict_candidate_frames: Vec<(usize, usize)>,
    /// Per-rule original-coordinate intervals preserved by a prefix-exempt
    /// list split in either lane. Empty unless an allowlisted builtin produced
    /// a splittable list exemption on a mutated fold.
    pub(super) exempt_regions: Vec<Vec<(usize, usize)>>,
}

impl FoldedCache {
    pub(super) fn record_strict_candidate_frames(&mut self, frames: &[(usize, usize)]) {
        merge_strict_candidate_frames(&mut self.strict_candidate_frames, frames);
    }

    pub(super) fn record_raw_strict_candidate_frames(&mut self, frames: &[(usize, usize)]) {
        merge_strict_candidate_frames(&mut self.raw_strict_candidate_frames, frames);
    }

    pub(super) fn record_exempt_regions(&mut self, rule: usize, regions: Vec<(usize, usize)>) {
        if regions.is_empty() {
            return;
        }
        if self.exempt_regions.len() <= rule {
            self.exempt_regions.resize(rule + 1, Vec::new());
        }
        let existing = &mut self.exempt_regions[rule];
        if existing.is_empty() {
            *existing = merge_exempt_regions(regions);
        } else {
            let mut merged = std::mem::take(existing);
            merged.extend(regions);
            *existing = merge_exempt_regions(merged);
        }
    }

    pub(super) fn is_exempt(&self, candidate: &Candidate) -> bool {
        self.is_exempt_span(candidate.rule, candidate.start, candidate.end)
    }

    pub(super) fn is_exempt_span(&self, rule: usize, start: usize, end: usize) -> bool {
        self.exempt_regions
            .get(rule)
            .is_some_and(|regions| is_inside_exempt_region((start, end), regions))
    }
}

fn merge_strict_candidate_frames(dst: &mut Vec<(usize, usize)>, frames: &[(usize, usize)]) {
    if frames.is_empty() {
        return;
    }
    if frames.windows(2).all(|pair| pair[0].1 <= pair[1].0)
        && dst.last().is_none_or(|&(_, end)| end <= frames[0].0)
    {
        dst.extend_from_slice(frames);
        return;
    }
    dst.extend_from_slice(frames);
    dst.sort_unstable();
    dst.dedup();
    // Raw and folded projections of one logical header can have different
    // start offsets after a deleted separator. Nested strict frames also
    // overlap by construction. Canonicalize those overlapping projections
    // to their shared owner so exact frame comparisons remain meaningful;
    // adjacent headers stay distinct.
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(dst.len());
    for &(start, end) in dst.iter() {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    *dst = merged;
}

pub(super) fn strict_candidate_frame_index(
    frames: &[(usize, usize)],
    candidate: &Candidate,
) -> Option<usize> {
    let index = frames
        .partition_point(|&(start, _)| start <= candidate.start)
        .checked_sub(1)?;
    frames
        .get(index)
        .is_some_and(|&(start, end)| start <= candidate.start && candidate.end <= end)
        .then_some(index)
}

/// Concrete candidate-projection dispatch shared by every lane walk so
/// [`CompiledRedactor::collect_lane_survivors`] compiles once instead of
/// monomorphizing per closure shape.
pub(super) enum LaneMapper<'a> {
    Raw,
    Folded {
        original: &'a str,
        folded: &'a str,
        origins: Option<&'a [usize]>,
        mapper: &'a mut Option<FoldedMapper>,
    },
}

impl LaneMapper<'_> {
    pub(super) fn map(&mut self, candidate: &Candidate) -> Candidate {
        match self {
            Self::Raw => Candidate {
                lane: Lane::Raw,
                ..*candidate
            },
            Self::Folded {
                original,
                folded,
                origins,
                mapper,
            } => {
                let origins = origins
                    .expect("folded candidate projection requires a mutated fold with offsets");
                let mut mapped = mapper
                    .get_or_insert_with(|| FoldedMapper::new(original, folded, origins))
                    .map(candidate);
                mapped.lane = Lane::Folded;
                mapped
            }
        }
    }

    pub(super) fn map_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        match self {
            Self::Raw => (start, end),
            Self::Folded {
                original,
                folded,
                origins,
                mapper,
            } => {
                let origins = origins
                    .expect("folded candidate projection requires a mutated fold with offsets");
                mapper
                    .get_or_insert_with(|| FoldedMapper::new(original, folded, origins))
                    .map_span(start, end)
            }
        }
    }
}

pub(super) fn lane_mapper<'a>(
    lane: Lane,
    original: &'a str,
    folded: Option<&'a MutatedFold>,
    mapper: &'a mut Option<FoldedMapper>,
) -> LaneMapper<'a> {
    match lane {
        Lane::Raw => LaneMapper::Raw,
        Lane::Folded | Lane::FoldedRawValue => {
            let folded = folded.expect("folded lane requires a mutated fold");
            LaneMapper::Folded {
                original,
                folded: folded.text.as_str(),
                origins: folded.origins.as_deref(),
                mapper,
            }
        }
    }
}

pub(super) fn anchor_spans_for_lane(anchors: &PreparedFoldedAnchors, lane: Lane) -> &[AnchorFrame] {
    match anchors {
        PreparedFoldedAnchors::Empty => &[],
        PreparedFoldedAnchors::Shared(spans) => spans,
        PreparedFoldedAnchors::Split { raw, folded } => match lane {
            Lane::Raw => raw,
            Lane::Folded | Lane::FoldedRawValue => folded,
        },
    }
}

pub(super) fn coalesce_anchor_frames(frames: &mut Vec<AnchorFrame>) {
    let mut write = 0usize;
    for read in 0..frames.len() {
        let frame = frames[read];
        if write > 0 && frame.start <= frames[write - 1].end {
            let last = &mut frames[write - 1];
            last.end = last.end.max(frame.end);
            last.families |= frame.families;
        } else {
            frames[write] = frame;
            write += 1;
        }
    }
    frames.truncate(write);
}

/// Whether a folded survivor of `rule` either starts at `x` or earlier with
/// end at least `y`, using the running max end over `(rule, start)` order.
fn folded_rule_covers(
    folded_entries: &[(usize, usize, usize)],
    rule: usize,
    x: usize,
    y: usize,
) -> bool {
    let hi = folded_entries.partition_point(|&(r, s, _)| r < rule || (r == rule && s <= x));
    hi > 0 && {
        let (r, _, max_end) = folded_entries[hi - 1];
        r == rule && max_end >= y
    }
}

/// Whether an independent surviving candidate covers the entire suffix a
/// trim would discard. Non-auth anchors need that survivor to start exactly at
/// the anchor's value start; auth anchors accept an anchor-aware survivor
/// anywhere between the value start and the next anchor (or the candidate
/// end). In both cases, mere prefix coverage is not ownership: the survivor
/// must reach the crossing candidate's end so no credential tail is abandoned.
fn independent_survivor_owns(
    anchor: AnchorFrame,
    candidate: &Candidate,
    anchors: &[AnchorFrame],
    anchor_idx: usize,
    all_spans: &[(usize, usize)],
    aware_spans: &[(usize, usize)],
) -> bool {
    if anchor.families & (ANCHOR_FAMILY_COOKIE | ANCHOR_FAMILY_OAUTH | ANCHOR_FAMILY_API_KEY) != 0 {
        let pos = all_spans.partition_point(|&(start, _)| start < anchor.end);
        return all_spans[pos..]
            .iter()
            .take_while(|&&(start, _)| start == anchor.end)
            .any(|&(_, end)| end >= candidate.end);
    }
    let mut bound = candidate.end;
    if let Some(next) = anchors.get(anchor_idx + 1)
        && next.start < bound
    {
        bound = next.start;
    }
    let pos = aware_spans.partition_point(|&(start, _)| start < anchor.end);
    pos < aware_spans.len()
        && aware_spans[pos].0 >= anchor.end
        && aware_spans[pos].0 < bound
        && aware_spans[pos].1 >= candidate.end
}

/// Reconcile one candidate against its lane's coalesced anchor frames.
pub(super) fn reconcile_candidate_anchors(
    candidate: &mut Candidate,
    anchors: &[AnchorFrame],
    later_stage_anchors: u8,
    has_pem_owner: bool,
    folded_entries: &[(usize, usize, usize)],
    all_spans: &[(usize, usize)],
    aware_spans: &[(usize, usize)],
) -> bool {
    if anchors.is_empty() {
        return true;
    }
    if candidate.anchor_aware && candidate.lane == Lane::Folded {
        // The anchor-aware folded scanner already preserved every anchor its
        // grammar declined to cross, so value-crossing cuts are off; only a
        // candidate ending inside an anchor's own frame (a projection artifact
        // around NFKC expansion or a restored separator) trims without
        // dropping value bytes.
        for anchor in anchors {
            if anchor.start >= candidate.end {
                break;
            }
            if candidate.start < anchor.start && candidate.end <= anchor.end {
                candidate.end = anchor.start;
                break;
            }
        }
        return candidate.end > candidate.start;
    }
    let mut idx = anchors.partition_point(|anchor| anchor.end <= candidate.start);
    while idx < anchors.len() {
        let anchor = anchors[idx];
        if anchor.start >= candidate.end {
            break;
        }
        if candidate.anchor_aware {
            if folded_rule_covers(folded_entries, candidate.rule, anchor.start, anchor.end)
                || folded_rule_covers(
                    folded_entries,
                    candidate.rule,
                    candidate.start,
                    candidate.end,
                )
            {
                idx += 1;
                continue;
            }
            if candidate.start < anchor.start {
                candidate.end = anchor.start;
                break;
            }
            if candidate.end <= anchor.end {
                return false;
            }
            candidate.start = anchor.end;
            idx += 1;
            continue;
        }
        if candidate.quoted_container {
            return true;
        }
        if candidate.start < anchor.start {
            if candidate.end <= anchor.end {
                candidate.end = anchor.start;
                break;
            }
            let owned = if anchor.families & ANCHOR_FAMILY_PEM != 0 && !has_pem_owner {
                true
            } else {
                later_stage_anchors & anchor.families != 0
                    || independent_survivor_owns(
                        anchor,
                        candidate,
                        anchors,
                        idx,
                        all_spans,
                        aware_spans,
                    )
            };
            if owned {
                candidate.end = anchor.start;
                break;
            }
            idx += 1;
            continue;
        }
        if candidate.end <= anchor.end {
            return false;
        }
        candidate.start = anchor.end;
        if candidate.start >= candidate.end {
            return false;
        }
        idx += 1;
    }
    candidate.end > candidate.start
}

/// A linear merge over the folded scan's sorted, non-overlapping anchor spans
/// across one rule lane's start-ordered candidates. The cursor advances only
/// past anchors already ended at the candidate start; candidate spans never
/// rewrite an anchor. A candidate starting before an anchor keeps its prefix,
/// one starting inside an anchor keeps only the suffix past it, and one wholly
/// inside an anchor is dropped.
pub(super) struct AnchorCursor<'a> {
    anchors: &'a [AnchorFrame],
    next: usize,
}

impl<'a> AnchorCursor<'a> {
    pub(super) fn new(anchors: &'a [AnchorFrame]) -> Self {
        Self { anchors, next: 0 }
    }

    pub(super) fn trim(&mut self, mut candidate: Candidate) -> Option<Candidate> {
        while self.next < self.anchors.len() && self.anchors[self.next].end <= candidate.start {
            self.next += 1;
        }
        let mut index = self.next;
        while index < self.anchors.len() {
            let (anchor_start, anchor_end) = {
                let anchor = self.anchors[index];
                (anchor.start, anchor.end)
            };
            if candidate.end <= anchor_start {
                self.next = index;
                return (candidate.end > candidate.start).then_some(candidate);
            }
            if candidate.start < anchor_start {
                candidate.end = anchor_start;
                self.next = index;
                return (candidate.end > candidate.start).then_some(candidate);
            }
            if candidate.end <= anchor_end {
                self.next = index;
                return None;
            }
            candidate.start = anchor_end;
            index += 1;
        }
        self.next = index;
        (candidate.end > candidate.start).then_some(candidate)
    }
}

/// A mutated fold detached from its input lifetime, carrying the origin map
/// required to project folded candidates back to stage byte coordinates.
pub(super) struct MutatedFold {
    /// The folded scan text, with fold-deleted source separators restored
    /// before active header/key anchors whose left boundary they supplied (or
    /// a synthetic space when NFKC gluing deleted nothing).
    pub(super) text: String,
    /// Per scan-text scalar source scalar index, when offsets were requested.
    /// Restored separators carry their original source indices; a synthetic
    /// space maps to the preceding source scalar whose NFKC expansion glued
    /// the anchor to a word, keeping that scalar outside the redacted span.
    pub(super) origins: Option<Vec<usize>>,
}

/// Carry a [`PrintabilityMask`] across one folded stage's splice: every masked
/// source character outside a replaced window keeps its index in the spliced
/// output, so later stages fold it as the non-printable scalar it originally
/// was. A masked character inside a replaced window leaves with the secret it
/// hid. The windows can be narrower than the resolved spans: a context or KV
/// replacement preserves its frame, including any masked characters there.
/// `replacement_chars[k]` is the k-th window's replacement length in
/// characters, so the output index is tracked without re-measuring the splice.
/// Runs only on the surrogate lane; an ordinary input's empty mask returns
/// immediately.
pub(super) fn carried_mask(
    text: &str,
    replaced_windows: &[(usize, usize)],
    replacement_chars: &[usize],
    mask: PrintabilityMask<'_>,
) -> Vec<usize> {
    debug_assert_eq!(
        replacement_chars.len(),
        replaced_windows.len(),
        "one replacement length per replaced window"
    );
    let mut carried = Vec::with_capacity(mask.len());
    let mut masked = mask.iter().peekable();
    let mut cursor = 0usize;
    let mut text_chars = 0usize;
    let mut out_chars = 0usize;
    for (index, &(start, end)) in replaced_windows.iter().enumerate() {
        let run = &text[cursor..start];
        let kept = carry_run(run, text_chars, out_chars, &mut masked, &mut carried);
        text_chars += kept + text[start..end].chars().count();
        out_chars += kept + replacement_chars[index];
        cursor = end;
    }
    carry_run(
        &text[cursor..],
        text_chars,
        out_chars,
        &mut masked,
        &mut carried,
    );
    carried
}

/// One untouched run of [`carried_mask`]'s walk: each masked source character
/// in `run` (whose first character is source index `run_start`) lands at
/// `out_start + offset`. Returns the run's character count.
fn carry_run(
    run: &str,
    run_start: usize,
    out_start: usize,
    masked: &mut std::iter::Peekable<std::slice::Iter<'_, usize>>,
    carried: &mut Vec<usize>,
) -> usize {
    let mut chars = 0usize;
    for (offset, _) in run.chars().enumerate() {
        let source = run_start + offset;
        while masked.next_if(|&&next| next < source).is_some() {}
        if masked.next_if(|&&next| next == source).is_some() {
            carried.push(out_start + offset);
        }
        chars = offset + 1;
    }
    chars
}

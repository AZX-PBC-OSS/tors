//! Pure span helpers for the scrub scanners: splice, overlap merging, and
//! exempt-region containment.

use std::borrow::Cow;

/// Merge exempt element spans into disjoint, ascending intervals so a lane-span
/// containment check costs one binary search.
pub(crate) fn merge_exempt_regions(mut regions: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    regions.retain(|&(start, end)| start < end);
    regions.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(regions.len());
    for (start, end) in regions {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

pub(crate) fn is_inside_exempt_region(span: (usize, usize), regions: &[(usize, usize)]) -> bool {
    let position = regions.partition_point(|&(start, _)| start <= span.0);
    position > 0 && span.1 <= regions[position - 1].1
}

/// Splice one pass's sorted, non-overlapping byte spans, replacing each
/// with `replacement`: the single splice every rule pass performs, so each
/// pass's scanner only has to report the spans it redacts.
pub(super) fn splice_edits<'a>(
    text: &'a str,
    edits: &[(usize, usize)],
    replacement: &str,
) -> Cow<'a, str> {
    if edits.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for &(start, end) in edits {
        debug_assert!(
            start >= cursor && start <= end && end <= text.len(),
            "edits must be in-bounds, valid, sorted, and non-overlapping"
        );
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Cow::Owned(out)
}

/// Canonical companion-span ordering: start ascending, end descending.
pub(super) fn merge_span_cmp(a: (usize, usize), b: (usize, usize)) -> std::cmp::Ordering {
    a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1))
}

/// Upper bound on lane streams passed to one k-way merge: the canonical
/// chain can emit at most one lane per log-rule family plus its split
/// provenance lanes. Keeping the cursor and reference scratch on the stack
/// avoids heap allocations on the merge hot path.
pub(super) const MAX_MERGE_LANES: usize = 32;

/// A bounded set of lane indices into one owned lane buffer, used for the
/// provenance groups of [`RuleSet::spans_with_allowlist`].
#[derive(Clone, Copy)]
pub(super) struct LaneIndices {
    indices: [usize; MAX_MERGE_LANES],
    len: usize,
}

impl LaneIndices {
    pub(super) const fn new() -> Self {
        Self {
            indices: [0; MAX_MERGE_LANES],
            len: 0,
        }
    }

    pub(super) fn push(&mut self, index: usize) {
        debug_assert!(
            self.len < MAX_MERGE_LANES,
            "lane provenance exceeds merge bound"
        );
        self.indices[self.len] = index;
        self.len += 1;
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.indices[..self.len].iter().copied()
    }
}

#[inline]
pub(super) fn push_lane(lanes: &mut Vec<Vec<(usize, usize)>>, lane: Vec<(usize, usize)>) -> usize {
    let index = lanes.len();
    lanes.push(lane);
    index
}

/// Merge start-ordered lane span streams for [`RuleSet::spans`]: each output
/// position is the lane head with the smallest `(start asc, end desc, lane
/// asc)` key, so the result is start-ordered, longest-first at a shared
/// start, and deterministic on a tie. Exact duplicate spans across lanes are
/// emitted once (a single lane is one scanner's own non-overlapping output).
/// Overlapping spans stay separate: a consumer resolving overlaps unions them,
/// and an adjacency such as `https://` beside `'` is two distinct redactions.
///
/// Each lane is start-ordered; the linear scan for the smallest head is
/// O(active lanes) per emitted span and the lane count is bounded by the
/// twenty log rules, so the merge is linear in the buffered spans.
pub(super) fn merge_lane_spans(lanes: &[&[(usize, usize)]]) -> Vec<(usize, usize)> {
    for lane in lanes {
        debug_assert!(
            lane.iter().all(|&(start, end)| start <= end)
                && lane.windows(2).all(|pair| pair[0].0 <= pair[1].0),
            "lane spans must be valid and start-ordered"
        );
    }
    let mut non_empty: [&[(usize, usize)]; MAX_MERGE_LANES] = [&[]; MAX_MERGE_LANES];
    let mut lane_count = 0usize;
    for lane in lanes {
        if !lane.is_empty() {
            debug_assert!(
                lane_count < MAX_MERGE_LANES,
                "lane count exceeds merge bound"
            );
            non_empty[lane_count] = lane;
            lane_count += 1;
        }
    }
    if lane_count == 0 {
        return Vec::new();
    }
    if lane_count == 1 {
        return non_empty[0].to_vec();
    }
    let total: usize = non_empty[..lane_count].iter().map(|lane| lane.len()).sum();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(total);
    let mut cursors = [0usize; MAX_MERGE_LANES];
    loop {
        let mut next: Option<(usize, (usize, usize))> = None;
        for (lane, spans) in non_empty[..lane_count].iter().enumerate() {
            let Some(&span) = spans.get(cursors[lane]) else {
                continue;
            };
            let better = next.is_none_or(|(_, current)| merge_span_cmp(span, current).is_lt());
            if better {
                next = Some((lane, span));
            }
        }
        let Some((lane, span)) = next else { break };
        cursors[lane] += 1;
        if merged.last() != Some(&span) {
            merged.push(span);
        }
    }
    merged
}

/// Merge owned lane buffers, moving a single non-empty lane out without a
/// copy (the common single-rule builtin path).
pub(super) fn merge_owned_lane_spans(mut lanes: Vec<Vec<(usize, usize)>>) -> Vec<(usize, usize)> {
    lanes.retain(|lane| !lane.is_empty());
    if lanes.len() <= 1 {
        return lanes.pop().unwrap_or_default();
    }
    let mut refs: [&[(usize, usize)]; MAX_MERGE_LANES] = [&[]; MAX_MERGE_LANES];
    debug_assert!(
        lanes.len() <= MAX_MERGE_LANES,
        "lane count exceeds merge bound"
    );
    for (index, lane) in lanes.iter().enumerate() {
        refs[index] = lane.as_slice();
    }
    merge_lane_spans(&refs[..lanes.len()])
}

/// Merge a selected subset of owned lane buffers by index without cloning the
/// lane buffers themselves.
pub(super) fn merge_indexed_lanes(
    lanes: &[Vec<(usize, usize)>],
    indices: &LaneIndices,
) -> Vec<(usize, usize)> {
    let mut refs: [&[(usize, usize)]; MAX_MERGE_LANES] = [&[]; MAX_MERGE_LANES];
    let mut count = 0usize;
    for index in indices.iter() {
        let lane = lanes[index].as_slice();
        if !lane.is_empty() {
            debug_assert!(count < MAX_MERGE_LANES, "lane count exceeds merge bound");
            refs[count] = lane;
            count += 1;
        }
    }
    if count == 0 {
        Vec::new()
    } else {
        merge_lane_spans(&refs[..count])
    }
}

/// Merge start-sorted, non-overlapping span lists in O(total spans), unioning
/// strictly overlapping spans (`span.0 < last.1`) while keeping adjacent spans
/// (`span.0 == last.1`) distinct. A k-way merge over a bounded number of scan
/// lists so a lane combination never folds pairwise.
pub(super) fn merge_overlapping_spans(lists: &[&[(usize, usize)]]) -> Vec<(usize, usize)> {
    for list in lists {
        debug_assert!(
            list.iter().all(|&(s, e)| s <= e) && list.windows(2).all(|w| w[0].1 <= w[1].0),
            "spans must be valid, start-sorted, and non-overlapping"
        );
    }
    let total: usize = lists.iter().map(|list| list.len()).sum();
    if total == 0 {
        return Vec::new();
    }
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(total);
    let mut cursors = vec![0usize; lists.len()];
    loop {
        let mut next: Option<(usize, (usize, usize))> = None;
        for (index, list) in lists.iter().enumerate() {
            if let Some(&span) = list.get(cursors[index])
                && next.is_none_or(|best| span.0 < best.1.0)
            {
                next = Some((index, span));
            }
        }
        let Some((index, span)) = next else { break };
        cursors[index] += 1;
        if let Some(last) = merged.last_mut()
            && span.0 < last.1
        {
            last.1 = last.1.max(span.1);
            continue;
        }
        merged.push(span);
    }
    merged
}

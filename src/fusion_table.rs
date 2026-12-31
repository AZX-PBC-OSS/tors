//! The crate-private dense per-document fusion table shared by
//! `rank_fusion_impl` and `score_fusion_impl`.
//!
//! Both fusion cores accumulate a score per dedup index and stamp each
//! document's earliest appearance during their scoring walks, then emit
//! one `(index, score)` pair per voted document, sorted by score
//! descending with ties broken by first appearance.
//! This module owns that shared tail: sizing the dense tables from the
//! data's own largest index, stamping first appearances, filtering
//! unvoted slots while keeping every voted document (including
//! underflowed `0.0` scores), and the sort comparator. Each core keeps
//! its own per-list scoring math and any post-pass.

/// The dense accumulation state both fusion cores build: a score and a
/// first-appearance stamp per dedup index, plus the running count of
/// stamped documents.
pub(crate) struct FusionTable {
    scores: Vec<f64>,
    first_seen: Vec<u32>,
    seen_count: u32,
}

impl FusionTable {
    /// Size the table from the data's own largest dedup index, with one
    /// slot per index up to that maximum and no caller-supplied document
    /// count. Unvoted gaps in a sparse numbering occupy slots but are
    /// filtered again at emission.
    pub(crate) fn sized_for<I: IntoIterator<Item = u32>>(indices: I) -> Self {
        let width = indices.into_iter().max().map_or(0, |max| max as usize + 1);
        Self {
            scores: vec![0.0; width],
            first_seen: vec![u32::MAX; width],
            seen_count: 0,
        }
    }

    /// Slots in the dense tables (the data's largest dedup index plus
    /// one, or zero for empty data).
    pub(crate) fn width(&self) -> usize {
        self.scores.len()
    }

    /// Record one vote for `doc`: add `delta` to its accumulated score
    /// and stamp its first appearance in walk order on the first visit.
    pub(crate) fn vote(&mut self, doc: u32, delta: f64) {
        let doc = doc as usize;
        self.scores[doc] += delta;
        if self.first_seen[doc] == u32::MAX {
            self.first_seen[doc] = self.seen_count;
            self.seen_count += 1;
        }
    }

    /// Mutable access to the accumulated scores, for a method's
    /// post-pass over the whole table (the CombMNZ consensus
    /// multiplier).
    pub(crate) fn scores_mut(&mut self) -> &mut [f64] {
        &mut self.scores
    }

    /// Emit one `(index, score)` pair per voted document, sorted by
    /// score descending with ties broken by earliest first appearance.
    ///
    /// Emission is vote existence, never score positivity: a document
    /// whose every vote underflowed to `0.0` still emits, ordered last
    /// by score and among its `0.0` ties by first appearance. Only an
    /// index no list ever voted for (a sparse numbering's gap) is
    /// dropped.
    pub(crate) fn into_ranked(self) -> Vec<(u32, f64)> {
        let Self {
            scores, first_seen, ..
        } = self;
        let mut ranked: Vec<(u32, f64)> = scores
            .into_iter()
            .enumerate()
            .filter(|(i, _)| first_seen[*i] != u32::MAX)
            .map(|(i, score)| (i as u32, score))
            .collect();
        ranked.sort_by(|(a_idx, a_score), (b_idx, b_score)| {
            b_score
                .partial_cmp(a_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(first_seen[*a_idx as usize].cmp(&first_seen[*b_idx as usize]))
        });
        ranked
    }
}

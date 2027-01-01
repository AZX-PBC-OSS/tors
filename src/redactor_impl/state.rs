//! Shared coordinate, origin-map, and ordering state for redactor scans.

use super::rules::Candidate;

/// One resolved span mapped back to the input text's byte coordinates, with
/// the index of the rule that owns its metadata.
#[derive(Clone, Copy, Debug)]
pub(super) struct InputSpan {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) rule: usize,
}

/// A resolved (disjoint) span plus the candidate that owns its metadata.
///
/// `capture_covers_cluster` permits a frame-preserving winner to render only
/// `winner.cap` (checked alongside `!expanded` and the compiled
/// `targets_capture` flag in `render_window`): true for a singleton, a non-empty same-value alternative
/// group, or an unexpanded cluster where every non-empty loser redaction window
/// is covered by `winner.cap` (or is an exact same-span full-match override
/// against a non-empty capture).
#[derive(Clone, Copy, Debug)]
pub(super) struct Resolved {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) winner: Candidate,
    pub(super) capture_covers_cluster: bool,
}

/// Where a folded scan records what each stage replaced, in the input text's
/// byte coordinates. Only a span report builds one: `scrub_folded` has none,
/// so it never pays for the provenance walk or the span buffer.
pub(super) struct SpanTrail {
    /// The current stage text → input text map, re-anchored per splice.
    pub(super) map: OriginMap,
    pub(super) spans: Vec<InputSpan>,
}

impl SpanTrail {
    pub(super) fn new(input_len: usize) -> Self {
        Self {
            map: OriginMap::identity(input_len),
            spans: Vec::new(),
        }
    }

    /// Record one stage's resolved spans, in that stage text's coordinates,
    /// with each span's rendered byte length in the stage output.
    pub(super) fn record(&mut self, resolved: &[Resolved], rendered_lens: &[usize]) {
        let (mapped, next) = self.map.splice(resolved, rendered_lens);
        self.spans.extend(mapped);
        self.map = next;
    }
}

/// One raw obligation candidate's deduplication key.
pub(super) type ObligationKey = (usize, usize, Option<(usize, usize)>, usize);

/// One actual redaction window spliced into a text: the current-text byte
/// range a rule replaced and the replacement's own byte length.
#[derive(Clone, Copy, Debug)]
pub(super) struct WindowEdit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) rep_len: usize,
}

/// One earlier-stage `api_key_headers` owner claim in current text coordinates.
pub(super) type OwnerClaim = (usize, usize);

/// The radix width of [`order_by_key`]: eleven bits per pass, so a 64-bit
/// key is ordered in six stable counting passes.
pub(super) const ORDER_RADIX_BITS: usize = 11;
pub(super) const ORDER_RADIX: usize = 1 << ORDER_RADIX_BITS;

/// Up to this many keys a comparison sort beats setting up the radix buffers,
/// and its stability is exactly what the radix passes give.
pub(super) const ORDER_SORT_MAX_KEYS: usize = 128;

#[cfg(test)]
thread_local! {
    /// Radix passes on this test thread; synchronous calls cannot interleave.
    pub(super) static ORDER_RADIX_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The ascending order of `keys`, in linear time: a stable LSD radix sort
/// over eleven-bit digits, skipping the passes a bounded key range cannot
/// reach. Every key the engine orders is a position in a text whose length
/// bounds it, and a dense report has as many keys as bytes, so the comparison
/// sort this replaces would be the only superlinear step left in a scan.
pub(super) fn order_by_key(keys: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..keys.len()).collect();
    if keys.len() <= ORDER_SORT_MAX_KEYS {
        order.sort_by_key(|&index| keys[index]);
        return order;
    }
    let max_key = keys.iter().copied().max().expect("at least one key");
    let mut buffer = vec![0usize; keys.len()];
    let mut counts = [0usize; ORDER_RADIX];
    let mut shift = 0;
    while shift < usize::BITS as usize && max_key >> shift != 0 {
        #[cfg(test)]
        ORDER_RADIX_PASSES.with(|passes| passes.set(passes.get() + 1));
        counts.fill(0);
        for &index in &order {
            counts[(keys[index] >> shift) & (ORDER_RADIX - 1)] += 1;
        }
        let mut position = 0;
        for count in &mut counts {
            let next = position + *count;
            *count = position;
            position = next;
        }
        for &index in &order {
            let digit = (keys[index] >> shift) & (ORDER_RADIX - 1);
            buffer[counts[digit]] = index;
            counts[digit] += 1;
        }
        std::mem::swap(&mut order, &mut buffer);
        shift += ORDER_RADIX_BITS;
    }
    order
}

/// The original position of `pos` in a stitched text: verbatim stretches
/// map affinely, replaced stretches collapse to their source span.
#[derive(Clone, Copy, Debug)]
pub(super) struct Piece {
    pub(super) cur_start: usize,
    pub(super) cur_end: usize,
    pub(super) orig_start: usize,
    pub(super) orig_end: usize,
    pub(super) verbatim: bool,
}

pub(super) struct OriginMap {
    pub(super) pieces: Vec<Piece>,
    pub(super) len: usize,
}

/// Append a piece to a window-exact map, coalescing it with the previous
/// non-verbatim piece only when their source ranges overlap or both are
/// zero-width insertions at the same source position.
pub(super) fn push_coalesced(pieces: &mut Vec<Piece>, piece: Piece) {
    if let Some(last) = pieces.last_mut()
        && !last.verbatim
        && !piece.verbatim
        && (last.orig_end > piece.orig_start
            || (last.orig_start == last.orig_end
                && piece.orig_start == piece.orig_end
                && last.orig_start == piece.orig_start))
    {
        debug_assert_eq!(last.cur_end, piece.cur_start);
        last.cur_end = piece.cur_end;
        last.orig_start = last.orig_start.min(piece.orig_start);
        last.orig_end = last.orig_end.max(piece.orig_end);
        return;
    }
    pieces.push(piece);
}

/// A forward-only cursor projecting nondecreasing original-coordinate spans
/// into a current text through an [`OriginMap`], with a one-entry memo so a
/// dense sequence of matches inside one replaced stretch stays linear.
pub(super) struct OrigToCurCursor<'a> {
    pub(super) pieces: &'a [Piece],
    pub(super) idx: usize,
    pub(super) last_verbatim: Option<(usize, usize, bool)>,
    pub(super) last_projection: Option<(usize, usize, (usize, usize, bool))>,
}

impl<'a> OrigToCurCursor<'a> {
    pub(super) fn new(map: &'a OriginMap) -> Self {
        Self {
            pieces: &map.pieces,
            idx: 0,
            last_verbatim: None,
            last_projection: None,
        }
    }

    /// True iff a verbatim piece intersects `[orig_start, orig_end)`.
    pub(super) fn has_verbatim_in(&mut self, orig_start: usize, orig_end: usize) -> bool {
        if orig_start >= orig_end || self.pieces.is_empty() {
            return false;
        }
        if let Some((last_start, last_end, result)) = self.last_verbatim
            && last_start == orig_start
            && last_end == orig_end
        {
            return result;
        }
        while self.idx + 1 < self.pieces.len() && self.pieces[self.idx].orig_end <= orig_start {
            self.idx += 1;
        }
        let mut piece_index = self.idx;
        let mut found = false;
        while piece_index < self.pieces.len() {
            let piece = self.pieces[piece_index];
            if piece.orig_start >= orig_end {
                break;
            }
            if piece.verbatim && piece.orig_end > orig_start && piece.orig_start < orig_end {
                found = true;
                break;
            }
            piece_index += 1;
        }
        self.last_verbatim = Some((orig_start, orig_end, found));
        found
    }

    /// Project `[orig_start, orig_end)` into `(cur_start, cur_end,
    /// all_verbatim)`. The start skips leading zero-width insertions, the end
    /// stops before trailing ones, and any interior non-verbatim piece clears
    /// `all_verbatim`.
    pub(super) fn project_span(
        &mut self,
        orig_start: usize,
        orig_end: usize,
    ) -> (usize, usize, bool) {
        if let Some((last_start, last_end, result)) = self.last_projection
            && last_start == orig_start
            && last_end == orig_end
        {
            return result;
        }
        if self.pieces.is_empty() {
            return (0, 0, false);
        }
        while self.idx + 1 < self.pieces.len() && self.pieces[self.idx].orig_end <= orig_start {
            self.idx += 1;
        }
        let first = self.pieces[self.idx];
        let cur_start = if first.verbatim {
            first.cur_start + (orig_start - first.orig_start)
        } else {
            first.cur_start
        };
        let mut last = self.idx;
        let mut all_verbatim = first.verbatim;
        while last + 1 < self.pieces.len() && self.pieces[last + 1].orig_start < orig_end {
            last += 1;
            all_verbatim &= self.pieces[last].verbatim;
        }
        let tail = self.pieces[last];
        let cur_end = if tail.verbatim {
            tail.cur_start + (orig_end - tail.orig_start)
        } else {
            tail.cur_end
        };
        all_verbatim &= cur_end.saturating_sub(cur_start) == orig_end.saturating_sub(orig_start);
        let result = (cur_start, cur_end, all_verbatim);
        self.last_projection = Some((orig_start, orig_end, result));
        result
    }
}

impl OriginMap {
    pub(super) fn identity(len: usize) -> Self {
        Self {
            pieces: vec![Piece {
                cur_start: 0,
                cur_end: len,
                orig_start: 0,
                orig_end: len,
                verbatim: true,
            }],
            len,
        }
    }

    /// Splice this stage's `spans` (current coordinates, start ordered and
    /// disjoint) into three pieces per span, and report them in input
    /// coordinates. Every position asked of the map is non-decreasing, so
    /// both sweeps below advance their piece cursor forward only: the
    /// staged report stays linear, where a per-position binary search
    /// would make it O(spans log pieces).
    pub(super) fn splice(&self, spans: &[Resolved], lengths: &[usize]) -> (Vec<InputSpan>, Self) {
        let mut pieces = Vec::with_capacity(self.pieces.len() + spans.len() + 1);
        let mut mapped = Vec::with_capacity(spans.len());
        let mut new_len = 0usize;
        let mut map_cursor = 0usize;
        let mut copy_cursor = 0usize;
        let mut cursor = 0usize;
        for (span, &length) in spans.iter().zip(lengths) {
            let start = self.map_pos(&mut map_cursor, span.start);
            let end = self.map_end_pos(&mut map_cursor, span.end);
            mapped.push(InputSpan {
                start,
                end,
                rule: span.winner.rule,
            });
            self.copy(
                &mut copy_cursor,
                cursor,
                span.start,
                &mut pieces,
                &mut new_len,
                false,
            );
            pieces.push(Piece {
                cur_start: new_len,
                cur_end: new_len + length,
                orig_start: start,
                orig_end: end,
                verbatim: false,
            });
            new_len += length;
            cursor = span.end;
        }
        self.copy(
            &mut copy_cursor,
            cursor,
            self.len,
            &mut pieces,
            &mut new_len,
            false,
        );
        (
            mapped,
            Self {
                pieces,
                len: new_len,
            },
        )
    }

    /// The original position of a span start, advancing `cursor` (a piece
    /// index) forward. Callers ask in non-decreasing order. At a zero-length
    /// replacement, a start belongs to the text after the replacement.
    pub(super) fn map_pos(&self, cursor: &mut usize, pos: usize) -> usize {
        self.map_boundary(cursor, pos, false)
    }

    /// The original position of a span end. Unlike a start, an end exactly
    /// before a zero-length replacement must stay before the dropped source
    /// bytes rather than expanding the reported span through them.
    pub(super) fn map_end_pos(&self, cursor: &mut usize, pos: usize) -> usize {
        self.map_boundary(cursor, pos, true)
    }

    pub(super) fn map_boundary(&self, cursor: &mut usize, pos: usize, is_end: bool) -> usize {
        if pos >= self.len {
            if is_end {
                // Trailing drops have no current-text width. An end at the
                // current EOF belongs before those drops, not after them.
                let mut index = self.pieces.len().saturating_sub(1);
                while index > 0 && self.pieces[index].cur_start == self.pieces[index].cur_end {
                    index -= 1;
                }
                *cursor = index;
                return self.pieces[index].orig_end;
            }
            return self.pieces.last().map_or(pos, |piece| piece.orig_end);
        }
        while *cursor + 1 < self.pieces.len() {
            let piece = &self.pieces[*cursor];
            // An END belongs to the piece that ends at this boundary. For a
            // verbatim piece that is naturally before any following drop;
            // for a replacement it retains the replacement's whole source
            // interval. A START instead belongs to the piece after every
            // replacement/drop ending here.
            if piece.cur_end < pos || (!is_end && piece.cur_end == pos) {
                *cursor += 1;
            } else {
                break;
            }
        }
        let piece = &self.pieces[*cursor];
        if piece.verbatim {
            piece.orig_start + (pos - piece.cur_start)
        } else if !is_end || pos <= piece.cur_start {
            // A later span that STARTS inside this replacement still
            // derives from the replacement's whole source span. Mapping
            // that start to orig_end would collapse a span contained in
            // the replacement to zero width.
            piece.orig_start
        } else {
            piece.orig_end
        }
    }

    /// Splice actual redaction windows, disjoint and start-ordered in current
    /// coordinates, into a window-exact coalesced map. Preserved frames
    /// outside each window stay verbatim. Empty captures and drops are legal
    /// and leave every piece non-inverting.
    pub(super) fn splice_windows(&self, edits: &[WindowEdit]) -> Self {
        let mut pieces = Vec::with_capacity(self.pieces.len() + edits.len() * 2 + 1);
        let mut new_len = 0usize;
        let mut map_cursor = 0usize;
        let mut copy_cursor = 0usize;
        let mut cursor = 0usize;
        for edit in edits {
            let (orig_start, orig_end) = if edit.start == edit.end {
                let origin = self.map_pos(&mut map_cursor, edit.start);
                (origin, origin)
            } else {
                let start = self.map_pos(&mut map_cursor, edit.start);
                let end = self.map_end_pos(&mut map_cursor, edit.end);
                (start, end)
            };
            self.copy(
                &mut copy_cursor,
                cursor,
                edit.start,
                &mut pieces,
                &mut new_len,
                true,
            );
            push_coalesced(
                &mut pieces,
                Piece {
                    cur_start: new_len,
                    cur_end: new_len + edit.rep_len,
                    orig_start,
                    orig_end,
                    verbatim: false,
                },
            );
            new_len += edit.rep_len;
            cursor = edit.end;
        }
        self.copy(
            &mut copy_cursor,
            cursor,
            self.len,
            &mut pieces,
            &mut new_len,
            true,
        );
        let orig_len = self.pieces.last().map_or(0, |piece| piece.orig_end);
        debug_assert!(pieces.len() <= 2 * orig_len + 1);
        Self {
            pieces,
            len: new_len,
        }
    }

    /// Map a non-empty current-text range `[start, end)` to its original
    /// range and whether every piece it touches is verbatim.
    pub(super) fn map_span_with_verbatim(
        &self,
        cursor: &mut usize,
        start: usize,
        end: usize,
    ) -> (usize, usize, bool) {
        let orig_start = self.map_pos(cursor, start);
        let start_piece = *cursor;
        let orig_end = self.map_end_pos(cursor, end);
        let end_piece = *cursor;
        let all_verbatim = start_piece <= end_piece
            && !self.pieces.is_empty()
            && self.pieces[start_piece..=end_piece]
                .iter()
                .all(|piece| piece.verbatim)
            && orig_end.saturating_sub(orig_start) == end.saturating_sub(start);
        (orig_start, orig_end, all_verbatim)
    }

    /// Append the map of the current-text range `[from, to)` as pieces,
    /// advancing `cursor` forward (callers pass non-decreasing ranges).
    /// Zero-width pieces at either boundary are retained: a later span END at
    /// that boundary must still stop before the source bytes they replaced.
    pub(super) fn copy(
        &self,
        cursor: &mut usize,
        from: usize,
        to: usize,
        out: &mut Vec<Piece>,
        new_len: &mut usize,
        coalesce: bool,
    ) {
        while *cursor < self.pieces.len() {
            let piece = &self.pieces[*cursor];
            if piece.cur_end < from || (piece.cur_end == from && piece.cur_start < piece.cur_end) {
                *cursor += 1;
            } else {
                break;
            }
        }
        while *cursor < self.pieces.len() {
            let piece = &self.pieces[*cursor];
            if piece.cur_start > to
                || (piece.cur_start == to && piece.cur_start < piece.cur_end)
                || (from == to && piece.cur_start < piece.cur_end)
            {
                break;
            }
            let start = piece.cur_start.max(from);
            let end = piece.cur_end.min(to);
            let (orig_start, orig_end) = if piece.verbatim {
                (
                    piece.orig_start + (start - piece.cur_start),
                    piece.orig_start + (end - piece.cur_start),
                )
            } else {
                (piece.orig_start, piece.orig_end)
            };
            let copied = Piece {
                cur_start: *new_len,
                cur_end: *new_len + (end - start),
                orig_start,
                orig_end,
                verbatim: piece.verbatim,
            };
            if coalesce {
                push_coalesced(out, copied);
            } else {
                out.push(copied);
            }
            *new_len += end - start;
            if end < piece.cur_end {
                // The range ends inside this piece: a later range resumes
                // here, so leave the cursor on it.
                break;
            }
            *cursor += 1;
        }
    }
}

/// Byte offsets to codepoint offsets, in one pass over the text (the
/// offsets may arrive unsorted and duplicated).
pub(super) fn byte_offsets_to_chars(text: &str, offsets: Vec<usize>) -> Vec<usize> {
    let order = order_by_key(&offsets);
    let mut out = vec![0usize; offsets.len()];
    let mut byte = 0usize;
    let mut chars = 0usize;
    for index in order {
        let target = offsets[index].min(text.len());
        chars += text[byte..target].chars().count();
        byte = target;
        out[index] = chars;
    }
    out
}

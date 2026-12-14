//! The repair parser's mutable input buffer: a gap buffer over codepoints.
//!
//! The port indexes its input exactly like Python indexes a `str` (by
//! codepoint) and, like upstream, rewrites that same string in place when a
//! heuristic fires: `_split_object_on_duplicate_key` inserts a `{` at the
//! cursor and `_repair_empty_object_result` replaces an attempted object's
//! span with its normalized text. Over a `Vec<char>` each of those edits is
//! an `O(remaining)` move, so a document made of such fragments costs
//! `O(n²)` (the shapes `deadline_ms` exists to bound).
//!
//! A gap buffer answers that: the text is stored as the prefix before an
//! edit position (`front`, in order) and the suffix after it (`back`,
//! reversed, so both halves grow and shrink at their `Vec` ends). An edit
//! moves the gap to its own position: the cost is the distance moved, not
//! the buffer length, and that distance is reported back to the caller so
//! the deadline meter can charge it. The repair parser's edits happen at
//! the cursor and its cursor moves forward, so the distances telescope to
//! `O(n)` per pass; the only backward jumps are the reparses a nesting
//! level deep, which `MAX_NESTING` bounds.
//!
//! Reads never pay for the gap's existence in the unedited case: with no
//! edit yet, `front` holds the whole text and `back` is empty, so every
//! accessor below is the same contiguous slice walk a `Vec<char>` gives.
//! After an edit, the accessors take their two halves directly instead of
//! materializing a contiguous copy, so an edited buffer still scans in
//! `O(traversed)` rather than `O(remaining)` per call.

use std::ops::Index;

/// A codepoint buffer split at an edit position.
///
/// Positions `[0, front.len())` live in `front` in order; positions
/// `[front.len(), len())` live in `back` in reverse order, so the last
/// entry of `back` is the first character after the gap.
#[derive(Default)]
pub(crate) struct CharBuffer {
    front: Vec<char>,
    back: Vec<char>,
}

impl CharBuffer {
    /// Build the buffer from a `&str`. One exact allocation instead of
    /// `collect`'s realloc ladder: `chars()`' size hint floors at a quarter
    /// of the byte length, so a multi-MiB document paid two to three
    /// reallocations (each a full-buffer memmove) before reaching its final
    /// size. `is_ascii` is one early-exit scan (the overwhelmingly common
    /// JSON case) and gives the char count exactly; otherwise a counting
    /// pass buys the exact size at a fraction of a realloc's cost.
    pub(crate) fn from_str(s: &str) -> CharBuffer {
        let capacity = if s.is_ascii() {
            s.len()
        } else {
            s.chars().count()
        };
        let mut front = Vec::with_capacity(capacity);
        front.extend(s.chars());
        CharBuffer {
            front,
            back: Vec::new(),
        }
    }

    /// The buffer's length in codepoints.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.front.len() + self.back.len()
    }

    /// The character at `index`, or `None` when out of range. The reference
    /// shape every index-taking accessor is built on.
    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<&char> {
        match index.checked_sub(self.front.len()) {
            None => self.front.get(index),
            Some(tail) => self.back.get(self.back.len().checked_sub(1 + tail)?),
        }
    }

    /// The gap position, for tests and for the buffer's own invariants.
    #[cfg(test)]
    pub(crate) fn gap(&self) -> usize {
        self.front.len()
    }

    /// All characters in buffer order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &char> {
        self.front.iter().chain(self.back.iter().rev())
    }

    /// The characters at `[from, to)` in buffer order (empty when the range
    /// is empty or reversed).
    pub(crate) fn iter_range(&self, from: usize, to: usize) -> impl Iterator<Item = char> + '_ {
        let to = to.min(self.len());
        let from = from.min(to);
        let gap = self.front.len();
        let head_end = to.min(gap);
        let tail_from = from.max(gap);
        // Positions `gap..to` are the tail slots ending at the last entry.
        let (tail_lo, tail_hi) = if to > tail_from {
            (
                self.back.len() - (to - gap),
                self.back.len() - (tail_from - gap),
            )
        } else {
            (0, 0)
        };
        self.front[from.min(head_end)..head_end]
            .iter()
            .copied()
            .chain(self.back[tail_lo..tail_hi].iter().rev().copied())
    }

    /// The first position at or after `from` whose character satisfies
    /// `matches`, scanning forward: `None` when the rest of the buffer has
    /// none. Contiguous slice walks on both halves, so no copy is made.
    pub(crate) fn position_from(
        &self,
        from: usize,
        matches: impl Fn(char) -> bool,
    ) -> Option<usize> {
        let gap = self.front.len();
        if from < gap {
            if let Some(offset) = self.front[from..].iter().position(|&c| matches(c)) {
                return Some(from + offset);
            }
            // The first match in the tail is the LAST one in `back`.
            return self
                .back
                .iter()
                .rposition(|&c| matches(c))
                .map(|slot| gap + (self.back.len() - 1 - slot));
        }
        // Positions `from..len` are the tail slots below this bound; the
        // first of them is the last slot that matches.
        let end = self.back.len().checked_sub(from - gap)?;
        self.back[..end]
            .iter()
            .rposition(|&c| matches(c))
            .map(|slot| gap + (self.back.len() - 1 - slot))
    }

    /// The last position before `before` whose character satisfies
    /// `matches`, scanning backward: `None` when the prefix has none.
    pub(crate) fn rposition_before(
        &self,
        before: usize,
        matches: impl Fn(char) -> bool,
    ) -> Option<usize> {
        let gap = self.front.len();
        if before > gap {
            // Positions gap..before are the tail-range slots ending at the
            // last entry of `back`; the largest position wins, so the
            // smallest slot does.
            let start = self.back.len().saturating_sub(before - gap);
            if let Some(offset) = self.back[start..].iter().position(|&c| matches(c)) {
                return Some(gap + (self.back.len() - 1 - (start + offset)));
            }
        }
        self.front[..before.min(gap)]
            .iter()
            .rposition(|&c| matches(c))
    }

    /// Whether every character at `[from, to)` satisfies `matches` (vacuously
    /// true for an empty or reversed range).
    pub(crate) fn range_all(&self, from: usize, to: usize, matches: impl Fn(char) -> bool) -> bool {
        let to = to.min(self.len());
        let from = from.min(to);
        self.iter_range(from, to).all(matches)
    }

    /// The characters at `[from, to)` as an owned `String` (the span copy
    /// the object repair's classifiers ask for).
    pub(crate) fn substring(&self, from: usize, to: usize) -> String {
        self.iter_range(from, to).collect()
    }

    /// Whether the characters at `pos..pos + needle.len()` equal `needle`
    /// (false when the tail is too short).
    pub(crate) fn starts_with_at(&self, pos: usize, needle: &[char]) -> bool {
        needle
            .iter()
            .enumerate()
            .all(|(offset, expected)| self.get(pos + offset) == Some(expected))
    }

    /// Insert `ch` at `pos`, returning how many characters the gap moved.
    /// A `pos` past the end appends (the clamp `splice` uses).
    pub(crate) fn insert(&mut self, pos: usize, ch: char) -> usize {
        let moved = self.move_gap(pos.min(self.len()));
        if self.front.capacity() == self.front.len() {
            self.back.shrink_to_fit();
            self.front.reserve(1);
        }
        self.front.push(ch);
        self.reclaim_excess_capacity();
        moved
    }

    /// Replace `[from, to)` with `text`, returning how many characters the
    /// gap moved. Clamps like Python's slice assignment (the repair sites
    /// clamp the cursor-past-the-end case explicitly).
    pub(crate) fn splice(&mut self, from: usize, to: usize, text: &str) -> usize {
        let len = self.len();
        let to = to.min(len);
        let from = from.min(to);
        let moved = self.move_gap(from);
        // Positions from..to are the last `to - from` entries of `back`.
        let keep = self.back.len() - (to - from);
        self.back.truncate(keep);
        let additional = text.chars().count();
        if self.front.capacity() - self.front.len() < additional {
            self.back.shrink_to_fit();
            self.front.reserve(additional);
        }
        self.front.extend(text.chars());
        self.reclaim_excess_capacity();
        moved
    }

    /// Keep the two allocations within the buffer's compactness contract.
    /// Growth is geometric; this reclaims only when an edit (including a
    /// shrinking splice) ends with more than twice the live length allocated.
    fn reclaim_excess_capacity(&mut self) {
        if self.front.capacity() + self.back.capacity() > 2 * self.len() {
            self.front.shrink_to_fit();
            self.back.shrink_to_fit();
        }
    }

    /// Move the gap to `pos`, shifting only the characters between the old
    /// and the new position (either Vec end absorbs them), and report the
    /// distance. A growing half releases the other half's spare capacity
    /// before reserving, keeping growth geometric and amortized; the edit
    /// boundary then enforces the twice-live-length allocation bound.
    fn move_gap(&mut self, pos: usize) -> usize {
        let gap = self.front.len();
        if pos > gap {
            let moved = pos - gap;
            if self.front.capacity() - self.front.len() < moved {
                self.back.shrink_to_fit();
                self.front.reserve(moved);
            }
            let start = self.back.len() - moved;
            // Positions gap..pos are the tail slots `start..`, reversed
            // back into buffer order.
            self.front.extend(self.back[start..].iter().rev());
            self.back.truncate(start);
            moved
        } else if pos < gap {
            let moved = gap - pos;
            if self.back.capacity() - self.back.len() < moved {
                self.front.shrink_to_fit();
                self.back.reserve(moved);
            }
            self.back.extend(self.front[pos..].iter().rev());
            self.front.truncate(pos);
            moved
        } else {
            0
        }
    }
}

impl Index<usize> for CharBuffer {
    type Output = char;

    /// The character at `index`: the `Vec<char>`-indexing contract the port
    /// is written against (out of range panics, with the range named).
    #[inline]
    fn index(&self, index: usize) -> &char {
        self.get(index)
            .unwrap_or_else(|| panic!("CharBuffer index {index} out of range {}", self.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_chars(text: &str) -> CharBuffer {
        CharBuffer::from_str(text)
    }

    /// The buffer must read exactly like the `Vec<char>` it replaces, before
    /// and after any sequence of edits: the differential below is the
    /// contract every parser read site depends on.
    fn assert_matches_vec(buffer: &CharBuffer, oracle: &[char]) {
        assert_eq!(buffer.len(), oracle.len());
        for (index, expected) in oracle.iter().enumerate() {
            assert_eq!(buffer.get(index), Some(expected), "get({index})");
            assert_eq!(buffer[index], *expected, "[{index}]");
        }
        assert_eq!(buffer.get(oracle.len()), None);
        assert!(buffer.iter().eq(oracle.iter()), "iter");
        assert!(
            buffer.front.capacity() + buffer.back.capacity() <= 2 * buffer.len(),
            "allocated capacity {} exceeds twice the live length {}",
            buffer.front.capacity() + buffer.back.capacity(),
            buffer.len()
        );
        for from in 0..=oracle.len() {
            assert!(
                buffer
                    .iter_range(from, oracle.len())
                    .eq(oracle[from..].iter().copied()),
                "iter_range({from}..)"
            );
            assert_eq!(
                buffer.position_from(from, |c| c == 'x'),
                oracle[from..]
                    .iter()
                    .position(|&c| c == 'x')
                    .map(|i| from + i),
                "position_from({from})"
            );
            assert_eq!(
                buffer.rposition_before(from, |c| c == 'x'),
                oracle[..from].iter().rposition(|&c| c == 'x'),
                "rposition_before({from})"
            );
            for to in from..=oracle.len() {
                assert_eq!(
                    buffer.substring(from, to),
                    oracle[from..to].iter().collect::<String>(),
                    "substring({from}, {to})"
                );
                assert_eq!(
                    buffer.range_all(from, to, |c| c.is_ascii_alphabetic()),
                    oracle[from..to].iter().all(|c| c.is_ascii_alphabetic()),
                    "range_all({from}, {to})"
                );
            }
            let needle: Vec<char> = oracle.iter().copied().skip(from).take(3).collect();
            assert!(
                buffer.starts_with_at(from, &needle),
                "starts_with_at({from})"
            );
        }
    }

    #[test]
    fn unedited_buffer_matches_the_vec_it_replaces() {
        for text in ["", "a", "abc", "axbxc", "é😀x", "{{\"k\":1}}"] {
            let buffer = from_chars(text);
            let oracle: Vec<char> = text.chars().collect();
            assert_eq!(buffer.gap(), oracle.len());
            assert_matches_vec(&buffer, &oracle);
        }
    }

    #[test]
    fn edits_match_slice_assignment_semantics() {
        let mut buffer = from_chars("{\"a\":1 \"b\":2}");
        let mut oracle: Vec<char> = "{\"a\":1 \"b\":2}".chars().collect();
        // The duplicate-key insert: a `{` at an arbitrary position.
        for (pos, ch) in [(8, '{'), (0, 'X'), (oracle.len(), 'Y')] {
            buffer.insert(pos, ch);
            oracle.insert(pos, ch);
            assert_matches_vec(&buffer, &oracle);
        }
        // The escaped-object normalization splice, including the cursor
        // past the end clamp both the start and the end rely on.
        buffer.splice(2, 6, "replacement");
        oracle.splice(2..6, "replacement".chars());
        assert_matches_vec(&buffer, &oracle);
        buffer.splice(3, 3, "");
        oracle.splice(3..3, std::iter::empty());
        assert_matches_vec(&buffer, &oracle);
        buffer.splice(4, oracle.len() + 5, "z");
        oracle.splice(4..oracle.len(), "z".chars());
        assert_matches_vec(&buffer, &oracle);
        // Out-of-range positions clamp like Python's slice assignment rather
        // than panicking: the repair sites compute the span from a cursor that
        // can sit past the end.
        let mut clamped = from_chars("ab");
        assert_eq!(clamped.insert(9, 'c'), 0);
        assert_eq!(clamped.iter().collect::<String>(), "abc");
    }

    #[test]
    fn gap_movement_costs_the_distance_moved() {
        // The property the O(n) edit bound rests on: an edit reports the
        // distance the gap travelled, not the buffer length, so the caller
        // can charge exactly the work done. The repair parser's cursor moves
        // forward, so those distances telescope over a document.
        let mut buffer = from_chars("0123456789");
        for pos in [4usize, 5, 3, 9, 0] {
            let gap = buffer.gap();
            assert_eq!(
                buffer.insert(pos, '{'),
                gap.abs_diff(pos),
                "insert at {pos}"
            );
            assert_eq!(buffer.gap(), pos + 1);
        }
        let gap = buffer.gap();
        assert_eq!(buffer.splice(2, 4, ""), gap.abs_diff(2));
        assert_eq!(buffer.gap(), 2);
        // An adjacent edit moves nothing: the gap is already there.
        assert_eq!(buffer.insert(2, '{'), 0);
        assert_eq!(buffer.gap(), 3);
        assert_eq!(buffer.iter().collect::<String>(), "{0{{3{{45{6789");
    }

    #[test]
    fn forward_edits_stay_linear_and_compact() {
        // The shapes the old Vec<char> splices made quadratic: n edits at
        // successive positions cost O(n) gap movement in total (one pass
        // over the buffer plus the initial jump), never O(n²). An early
        // first edit also leaves a large reserved tail, so the final growth
        // proves that spare capacity is reclaimed within the 2x bound.
        let mut buffer = from_chars(&"a".repeat(10_000));
        let mut moved = buffer.insert(0, 'b');
        for pos in (5_000..10_000).step_by(2) {
            moved += buffer.insert(pos, 'b');
        }
        let final_edit = buffer.len() - 1;
        moved += buffer.insert(final_edit, 'b');
        assert_eq!(buffer.iter().filter(|&&c| c == 'b').count(), 2_502);
        assert!(
            moved <= 20_000,
            "{moved} characters moved for 2502 edits over 10000: more than the initial jump plus one pass"
        );
        assert_eq!(buffer.len(), 12_502);
        assert!(
            buffer.front.capacity() + buffer.back.capacity() <= 2 * buffer.len(),
            "allocated capacity {} exceeds twice the live length {}",
            buffer.front.capacity() + buffer.back.capacity(),
            buffer.len()
        );
    }

    #[test]
    fn index_out_of_range_panics_with_the_range_named() {
        let buffer = from_chars("ab");
        let panic = std::panic::catch_unwind(|| buffer[2]).unwrap_err();
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(
            message.contains("CharBuffer index 2 out of range 2"),
            "{message}"
        );
    }
}

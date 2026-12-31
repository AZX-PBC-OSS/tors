//! Intrinsic chunk-quality metrics: the pure-Rust core of
//! `tors.chunk_quality`.
//!
//! Two intrinsic (no gold labels, no embeddings, no retrieval loop)
//! measures of how well a caller's own chunk spans
//! (`chunk_text`/`chunk_hierarchical`/`chunk_by_*`'s `(start, end)`
//! tuples, or any hand-built spans) respect the text's structure, from
//! the adaptive-chunking metrics study (de Moura Júnior, Lelong &
//! Blangero, "Adaptive Chunking: Optimizing Chunking-Method Selection
//! for RAG", LREC 2026, arXiv 2603.25333, the
//! reference implementation's metric suite):
//!
//! - **integrity**: the study's Block Integrity (BI), the fraction of
//!   gold blocks NOT crossed by a chunk boundary. The gold blocks here
//!   are the suite's own UAX #29 sentence spans (`grounding_impl`'s
//!   segmentation, the same bounds `sentence_bounds` publishes), not a
//!   human-annotated block set: a chunk boundary "crosses" a sentence
//!   when it falls strictly inside the sentence's span, farther than the
//!   tolerance `tau` (codepoints, default 0) from BOTH edges. A boundary
//!   within `tau` of an edge is snapped-close-enough, the tolerance the
//!   study's metric carries for segmenter jitter. No sentence, no
//!   crossing, no damage: the score is the fraction of sentences with
//!   zero crossing boundaries.
//! - **cohesion**: the study's Intra-Chunk Cohesion (ICC), the mean
//!   within-chunk sentence-to-chunk similarity. The paper's ICC scores
//!   each sentence against its chunk with EMBEDDING cosine similarity;
//!   tors's version is the dependency-free LEXICAL PROXY: the Dice
//!   coefficient (`shingle_dice`'s exact quantity, 2|A ∩ B| / (|A| + |B|)
//!   over the width-3 word-shingle sets the near-duplicate family
//!   defines, the same UAX #29 tokenization and case-fold+NFC matching
//!   form) between the sentence's shingle set and its containing chunk's.
//!   That is a different, weaker signal than the paper's embeddings: it
//!   rewards chunks whose sentences share surface vocabulary and
//!   penalizes chunks that stitch unrelated sentences together, but it
//!   cannot see topical continuity that shares no words (a pronoun-heavy
//!   continuation scores low), and a sentence shorter than the shingle
//!   width has an empty shingle set (the shingle family's own convention:
//!   exactly-one-empty scores 0.0, two empty sets 1.0). A sentence is
//!   assigned to a chunk by CONTAINMENT (the chunk's span covers the
//!   sentence's span); a sentence no chunk contains (the mid-sentence
//!   cuts `integrity` already penalized) contributes to neither metric's
//!   numerator, and a text with no (sentence, chunk) pair at all pins
//!   cohesion to the conservative 0.0, the same 0/0 convention
//!   `grounding_coverage` pins.
//!
//! Both metrics are pure functions of (chunks, text): no model, no
//! network, no dependencies beyond the crate's own segmenters and
//! shingle hashes, so a caller can gate a chunking-config sweep on them
//! the way the study's selector does, per document, in milliseconds.
//! The scans are a sort + binary-search sweep, O((S + C) log(S + C)) in
//! the sentence and chunk counts — the first cut's per-sentence and
//! per-chunk full rescans were O(S * C) and measured 8.1x growth for a
//! 3x input at document scale (802 ms -> 6530 ms); the sweep measures
//! ~3x on the same shape, the linear class the "milliseconds" claim
//! needs.

use crate::char_class_impl::char_count;
use crate::grounding_impl::sentence_spans;
use crate::near_dup_impl::{set_dice, shingle_hashes};

/// The shingle width for the cohesion proxy: the near-duplicate family's
/// own documented default (`shingle_jaccard`/`shingle_dice`'s
/// `width=3`), so the proxy scores with exactly the quantity those
/// surfaces publish. Deliberately not a parameter: one number, one
/// convention, no second knob to drift against `shingle_dice`.
const SHINGLE_WIDTH: usize = 3;

/// The two metrics over one chunk set, both in `[0.0, 1.0]`, both always
/// present (the house result-object style; the binding marshals the
/// pair as a dict with exactly these keys).
#[derive(Debug, Clone, PartialEq)]
pub struct ChunkQuality {
    pub integrity: f64,
    pub cohesion: f64,
}

/// Codepoint-to-byte offset resolver for chunk spans: ASCII text needs no
/// table at all (byte offsets equal codepoint offsets), while non-ASCII
/// text stores one compact `u32` byte offset per codepoint plus the
/// trailing length, falling back to `usize` only past `u32::MAX` bytes.
/// Built lazily only when a valid chunk contains a sentence.
enum CharOffsets {
    Ascii,
    Compact(Vec<u32>),
    Wide(Vec<usize>),
}

impl CharOffsets {
    fn build(text: &str, text_chars: usize) -> Self {
        if text.is_ascii() {
            return Self::Ascii;
        }
        if u32::try_from(text.len()).is_ok() {
            let mut grid = Vec::with_capacity(text_chars + 1);
            for (byte, _) in text.char_indices() {
                grid.push(byte as u32);
            }
            grid.push(text.len() as u32);
            Self::Compact(grid)
        } else {
            let mut grid = Vec::with_capacity(text_chars + 1);
            for (byte, _) in text.char_indices() {
                grid.push(byte);
            }
            grid.push(text.len());
            Self::Wide(grid)
        }
    }

    fn byte_at(&self, char_index: usize) -> usize {
        match self {
            Self::Ascii => char_index,
            Self::Compact(grid) => grid[char_index] as usize,
            Self::Wide(grid) => grid[char_index],
        }
    }

    fn slice<'a>(&self, text: &'a str, start: usize, end: usize) -> &'a str {
        &text[self.byte_at(start)..self.byte_at(end)]
    }
}

/// The two metrics over the caller's `chunks` (codepoint spans into
/// `text`) and `text`, `tau` the crossing tolerance in codepoints. Never
/// panics on any input: an empty text or an empty chunk list returns the
/// pinned degenerate shape (integrity 1.0: no chunk boundary crosses any
/// sentence, vacuously; cohesion 0.0: no (sentence, chunk) pair exists to
/// average). A token-free span that is contained follows the shingle
/// family's two-empty-sets convention and scores 1.0. A span out of range
/// is SKIPPED by the defensive guard in both metrics, not indexed: the
/// guard compares against the CODEPOINT count (`char_count`), so a
/// byte-valid-but-over-the-chars span (("é")'s (0, 2)) is a skip, not a
/// panic.
pub fn chunk_quality(chunks: &[(usize, usize)], text: &str, tau: usize) -> ChunkQuality {
    // The gold blocks: the suite's own UAX #29 sentence spans. Built
    // once; the same segmentation every grounding surface publishes.
    let sentences = sentence_spans(text);
    let n = sentences.len();
    if n == 0 {
        return ChunkQuality {
            integrity: 1.0,
            cohesion: 0.0,
        };
    }

    // The defensive guard's units: the spans are CODEPOINT offsets, so
    // the bound is the codepoint count (`char_count`), never
    // `text.len()`'s bytes. An out-of-range or reversed span is skipped
    // by both metrics, the core's contract for a pub module of an rlib.
    let text_chars = char_count(text);

    // --- integrity: the fraction of sentences (gold blocks) no chunk
    // boundary crosses. A boundary p (either edge of any valid chunk)
    // crosses the sentence spanning (s, e) iff s < p < e and p sits
    // farther than tau from both edges, exactly the integer window p in
    // [s + tau + 1, e - tau - 1] (p > s + tau and p < e - tau; the
    // saturating_sub keeps e - tau from underflowing when tau >= e,
    // where the window is empty). Invalid spans are filtered before
    // building the boundary set, so they cannot lower integrity. The
    // boundary set is sorted and deduped ONCE, each sentence then asks
    // one pair of binary searches: the question is "does any boundary
    // fall in the window", so duplicates are free and the pass is
    // O((S + C) log C).
    let integrity = {
        let mut bounds: Vec<usize> = Vec::with_capacity(chunks.len() * 2);
        for &(cs, ce) in chunks {
            if cs > ce || ce > text_chars {
                continue;
            }
            bounds.push(cs);
            bounds.push(ce);
        }
        bounds.sort_unstable();
        bounds.dedup();
        let crossed = sentences
            .iter()
            .filter(|&&(s, e, _, _)| {
                let lo = s.saturating_add(tau).saturating_add(1);
                let hi = e.saturating_sub(tau);
                lo < hi
                    && bounds.partition_point(|&p| p < lo) != bounds.partition_point(|&p| p < hi)
            })
            .count();
        1.0 - crossed as f64 / n as f64
    };

    // --- cohesion: the mean Dice similarity between each contained
    // sentence's shingle set and its containing chunk's. A sentence
    // contained in several chunks of an overlapping caller's set
    // contributes once per containing chunk, the honest mean over the
    // (sentence, chunk) pairs that exist.
    //
    // The containment lookup is the sweep that keeps the pass linear in
    // the pair count rather than quadratic in it: the segmentation's
    // spans are sorted and non-overlapping (UAX #29 emits them in text
    // order), so their starts AND ends are non-decreasing (for i < j:
    // e_i <= s_j < e_j), which makes the sentences a chunk (cs, ce)
    // contains exactly the contiguous index range [lo, hi): lo the
    // first span with start >= cs, hi the count of spans with end <= ce.
    //
    // The pairs are still enumerated in the SAME order the naive scan
    // produced them: chunks in caller order, each chunk's contained
    // sentences in sentence order, so the f64 accumulation is
    // bit-identical, not merely equal-to-last-ulp (the binding's
    // exact-equality differential gate rides on it).
    let containment = |cs: usize, ce: usize| {
        if cs > ce || ce > text_chars {
            return None;
        }
        let lo = sentences.partition_point(|&(s, _, _, _)| s < cs);
        let hi = sentences.partition_point(|&(_, e, _, _)| e <= ce);
        (lo < hi).then_some((lo, hi))
    };
    let has_pair = chunks.iter().any(|&(cs, ce)| containment(cs, ce).is_some());
    let cohesion = if !has_pair {
        0.0
    } else {
        // Both the char-to-byte grid and every sentence shingle set are
        // paid only once a valid contained (sentence, chunk) pair exists.
        let offsets = CharOffsets::build(text, text_chars);
        let sentence_sets: Vec<Vec<u64>> = sentences
            .iter()
            .map(|&(_, _, bs, be)| shingle_hashes(&text[bs..be], SHINGLE_WIDTH))
            .collect();
        let mut total = 0.0f64;
        let mut count = 0usize;
        for &(cs, ce) in chunks {
            let Some((lo, hi)) = containment(cs, ce) else {
                continue;
            };
            let chunk_set = shingle_hashes(offsets.slice(text, cs, ce), SHINGLE_WIDTH);
            for set in sentence_sets[lo..hi].iter() {
                total += set_dice(set, &chunk_set);
                count += 1;
            }
        }
        total / count as f64
    };

    ChunkQuality {
        integrity,
        cohesion,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentence_sized_chunks_score_perfect_on_both() {
        let text = "One two three. Four five six. Seven eight nine.";
        // The exact sentence spans, one chunk per sentence: every
        // boundary lands on a sentence edge (nothing crossed) and every
        // chunk IS its sentence (Dice 1.0).
        let chunks: Vec<(usize, usize)> = sentence_spans(text)
            .iter()
            .map(|&(s, e, _, _)| (s, e))
            .collect();
        assert_eq!(chunks.len(), 3);
        let q = chunk_quality(&chunks, text, 0);
        assert_eq!(q.integrity, 1.0);
        assert_eq!(q.cohesion, 1.0);
    }

    #[test]
    fn the_hand_built_known_answer_vector() {
        // Three 3-word sentences, one chunk covering everything: no
        // boundary inside any sentence (integrity 1.0), and each
        // sentence's shingle set rides entirely inside the chunk's. The
        // shingle tokenizer keeps punctuation segments (only whitespace
        // is filtered: `real_word_segments`' documented filter), so each
        // sentence is 4 tokens (3 words + the period) -> 2 width-3
        // shingles, the chunk is 12 tokens -> 10 shingles, and every
        // sentence shingle is one of them: Dice = 2*2/(2+10) = 1/3 per
        // sentence, cohesion 1/3. (Integrity stays 1.0: the one big
        // chunk's edges are the text's own edges, no sentence is cut.)
        let text = "One two three. Four five six. Seven eight nine.";
        let q = chunk_quality(&[(0, text.chars().count())], text, 0);
        assert_eq!(q.integrity, 1.0);
        assert!((q.cohesion - 1.0 / 3.0).abs() < 1e-12, "got {}", q.cohesion);
    }

    #[test]
    fn mid_sentence_cuts_damage_integrity_and_tau_forgives_edge_cuts() {
        // Sentence spans (UAX #29 attaches the terminator's trailing
        // space to the preceding sentence): (0, 15) and (15, 29).
        let text = "One two three. Four five six.";
        // A boundary 4 codepoints inside the first sentence (past
        // "One t|wo"): crossed at tau 0 and still crossed at tau 3 (4
        // and 11 codepoints from the two edges).
        let q0 = chunk_quality(&[(0, 4), (4, text.len())], text, 0);
        assert_eq!(q0.integrity, 0.5);
        let q3 = chunk_quality(&[(0, 4), (4, text.len())], text, 3);
        assert_eq!(q3.integrity, 0.5);
        // A boundary exactly at the second sentence's start edge (15):
        // not a crossing at any tau.
        let q_edge = chunk_quality(&[(0, 15), (15, text.len())], text, 0);
        assert_eq!(q_edge.integrity, 1.0);
        // A boundary 1 codepoint past that edge: crossed at tau 0,
        // forgiven once tau reaches 1.
        let q_strict = chunk_quality(&[(0, 16), (16, text.len())], text, 0);
        assert_eq!(q_strict.integrity, 0.5);
        let q_tol = chunk_quality(&[(0, 16), (16, text.len())], text, 1);
        assert_eq!(q_tol.integrity, 1.0);
    }

    #[test]
    fn degenerate_inputs_pin_their_shapes() {
        let text = "One two three. Four five six.";
        // No chunks: no boundary crosses anything (integrity 1.0, the
        // vacuous reading), no (sentence, chunk) pair exists (cohesion
        // 0.0, the conservative 0/0 pin).
        let q = chunk_quality(&[], text, 0);
        assert_eq!(
            q,
            ChunkQuality {
                integrity: 1.0,
                cohesion: 0.0
            }
        );
        // Empty text: no sentences either.
        assert_eq!(
            chunk_quality(&[(0, 0)], "", 0),
            ChunkQuality {
                integrity: 1.0,
                cohesion: 0.0
            }
        );
        // Token-free text: one sentence span exists (a whitespace run
        // segments), contained, and both shingle sets are empty, so the
        // shingle family's own two-empty-sets convention scores the pair
        // 1.0 (two token-free spans are duplicates of each other), the
        // same answer `shingle_dice("    ", "    ")` publishes.
        assert_eq!(
            chunk_quality(&[(0, 4)], "    ", 0),
            ChunkQuality {
                integrity: 1.0,
                cohesion: 1.0
            }
        );
        // A single chunk exactly covering the text's single sentence:
        // cohesion 1.0 (the chunk's shingle set IS the sentence's).
        let one = chunk_quality(&[(0, 14)], "One two three.", 0);
        assert_eq!(one.cohesion, 1.0);
    }

    #[test]
    fn a_byte_valid_but_past_the_chars_span_is_skipped_not_panicked() {
        // "é" is 1 codepoint, 2 UTF-8 bytes. The span (0, 2) is valid
        // in BYTES and passes a byte-typed range guard (2 > 2 is
        // false), but the char-to-byte grid has chars + 1 = 2 entries, so
        // indexing it at 2 panicked inside the function documented "never
        // panics on any input" — the guard must compare against the
        // CODEPOINT count and SKIP the span (the "skip rather than
        // panic" contract): no (sentence, chunk) pair exists, so the
        // pinned degenerate shape comes back, never a panic.
        let q = chunk_quality(&[(0, 2)], "é", 0);
        assert_eq!(
            q,
            ChunkQuality {
                integrity: 1.0,
                cohesion: 0.0
            }
        );
        // Same guard, the start edge: a span opening past the char
        // count is skipped too (and one byte-valid on both ends but
        // reversed — cs > ce — stays skipped, the guard's first arm).
        assert_eq!(
            chunk_quality(&[(3, 4)], "é", 0),
            ChunkQuality {
                integrity: 1.0,
                cohesion: 0.0
            }
        );
    }

    #[test]
    fn invalid_spans_are_skipped_by_both_metrics() {
        let text = "One two three. Four five six.";
        // A boundary at 4 crosses the first sentence when counted; the
        // reversed span and the one past the codepoint count are both
        // skipped, so neither integrity nor cohesion sees them.
        assert_eq!(
            chunk_quality(&[(5, 2)], text, 0),
            ChunkQuality {
                integrity: 1.0,
                cohesion: 0.0
            }
        );
        assert_eq!(
            chunk_quality(&[(4, 999)], text, 0),
            ChunkQuality {
                integrity: 1.0,
                cohesion: 0.0
            }
        );
        let valid = chunk_quality(&[(0, 29)], text, 0);
        assert_eq!(chunk_quality(&[(0, 29), (4, 999)], text, 0), valid);
    }

    #[test]
    fn multibyte_sentence_sized_chunks_score_perfect_on_both() {
        for text in ["éé. üü. ßß.", "東京。大阪。京都。", "🦀. 🐙. 🐠."] {
            let chunks: Vec<(usize, usize)> = sentence_spans(text)
                .iter()
                .map(|&(s, e, _, _)| (s, e))
                .collect();
            assert!(!chunks.is_empty(), "no sentences in {text:?}");
            let q = chunk_quality(&chunks, text, 0);
            assert_eq!(q.integrity, 1.0, "{text:?}");
            assert_eq!(q.cohesion, 1.0, "{text:?}");
        }
    }
}

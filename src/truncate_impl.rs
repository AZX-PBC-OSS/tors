//! Boundary-safe truncation, the pure-Rust core of `tors.truncate_to_bounds`,
//! `tors.truncate_to_bytes`, and `tors.truncate_suffix_to_bounds`.
//!
//! Composes the crate's own segmentation tables (`segmentation_impl::word_bounds`/
//! `sentence_bounds`, the UAX #29 machinery already shipped) rather than
//! reimplementing any boundary logic: cut at the last word/sentence boundary
//! at or before `max_chars`, so a context-window budget is never enforced by
//! slicing a codepoint out of the middle of a word or sentence. No new
//! dependency, no new algorithm: a composition of two primitives already in
//! the crate, for the LLM context-window/token-budget fitting case, where
//! the naive `text[:max_chars]` a pipeline reaches for today risks cutting
//! mid-word.
//!
//! A word/sentence boundary is not automatically a grapheme-cluster boundary:
//! `word_bounds` gives some combining sequences (e.g. Thai SARA AM, U+0E33)
//! their own word-segment even though `unicode-segmentation`'s grapheme rules
//! join them to the preceding base character into one cluster: cutting at
//! such a word boundary would silently split the cluster and drop/mangle the
//! combining mark. Every cut point below is additionally intersected with
//! grapheme-cluster boundaries (`unicode_segmentation::graphemes`, the same
//! table backing `grapheme_count`), including the hard-cut fallback, so the
//! result never ends mid-cluster regardless of which boundary kind is asked
//! for.
//!
//! This module is also the crate's shared home for the boundary-set
//! machinery the chunking family builds on: `char_count` (the
//! allocation-free codepoint count), `GraphemeIndex` (the boundary set
//! as one bit per codepoint: membership, largest-at-or-before, and
//! first-after queries without the usize grid or hash set a
//! document-scale input would otherwise pay for), and
//! `cluster_safe_ends` (the single-ended intersection `chunk_text`
//! filters its cuts through).

use std::borrow::Cow;

use unicode_segmentation::UnicodeSegmentation;

use crate::segmentation_impl::is_ascii_grapheme_boundary;

#[cfg(test)]
use crate::segmentation_impl;

/// The codepoint-index starts of every grapheme cluster in `text`, plus one
/// final entry at `text`'s total codepoint length (the end-of-text
/// boundary): the complete, sorted-ascending set of positions a cut is
/// allowed to land on without splitting a cluster. One forward pass over
/// `text.graphemes(true)`, O(n) total (each codepoint is counted exactly
/// once across all clusters), not O(n) per cluster.
///
/// Test-only since the [`GraphemeIndex`] bitmap replaced every production
/// consumer: this Vec spelling is the differential oracle the bitmap (and
/// `chunk_impl::grapheme_safe_hard_cut`'s rule via
/// `GraphemeIndex::hard_cut`) is pinned against: the semantic definition
/// in entries, the bitmap the compressed production spelling.
#[cfg(test)]
pub(crate) fn grapheme_boundary_chars(text: &str) -> Vec<usize> {
    let mut boundaries = Vec::new();
    let mut char_idx = 0usize;
    for cluster in text.graphemes(true) {
        boundaries.push(char_idx);
        char_idx += cluster.chars().count();
    }
    boundaries.push(char_idx);
    boundaries
}

/// Where `truncate_to_bounds` is allowed to cut: at a word boundary (UAX #29
/// WB1-WB999) or a sentence boundary (UAX #29 SB1-SB999), the same two
/// segmenters `word_bounds`/`sentence_bounds` already expose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    Word,
    Sentence,
}

/// Whether `text` has strictly more than `max_chars` Unicode scalar values,
/// stopping as soon as the limit is exceeded (`O(min(len, max_chars))`).
///
/// Every UTF-8 codepoint takes at least one byte, so `text.len() <= max_chars`
/// proves the input fits in `O(1)` without scanning.
fn exceeds_max_chars(text: &str, max_chars: usize) -> bool {
    if text.len() <= max_chars {
        return false;
    }
    text.chars().nth(max_chars).is_some()
}

/// Byte offset of the largest grapheme-cluster boundary at or before
/// `max_chars` codepoints. Zero allocations, `O(max_chars)` prefix-only walk.
fn last_grapheme_byte_within(text: &str, max_chars: usize) -> usize {
    let mut char_idx = 0usize;
    let mut byte_idx = 0usize;
    for cluster in text.graphemes(true) {
        let next_chars = char_idx + cluster.chars().count();
        if next_chars > max_chars {
            break;
        }
        char_idx = next_chars;
        byte_idx += cluster.len();
    }
    byte_idx
}

/// Byte offset of the largest grapheme-cluster boundary at or before
/// `max_bytes` bytes. Pure-ASCII text in the budget uses the GB3 shortcut
/// (CRLF is the only cluster join in ASCII, checked by
/// [`is_ascii_grapheme_boundary`]); the ASCII probe reads only the bytes up to
/// and including the budget, so a small budget on a huge text never scans the
/// tail. Non-ASCII text in the budget runs the `O(max_bytes)` prefix walk.
fn last_grapheme_byte_within_bytes(text: &str, max_bytes: usize) -> usize {
    let cut = max_bytes.min(text.len());
    let ascii_prefix = &text.as_bytes()[..cut.saturating_add(1).min(text.len())];
    if ascii_prefix.is_ascii() {
        return if is_ascii_grapheme_boundary(text.as_bytes(), cut) {
            cut
        } else {
            cut - 1
        };
    }
    let mut byte_idx = 0usize;
    for cluster in text.graphemes(true) {
        let next = byte_idx + cluster.len();
        if next > max_bytes {
            break;
        }
        byte_idx = next;
    }
    byte_idx
}

/// Unit used to bound a prefix grapheme-boundary walk.
#[derive(Clone, Copy)]
enum BudgetUnit {
    Chars,
    Bytes,
}

/// Every grapheme-cluster boundary at or before `limit` (in codepoints or
/// UTF-8 bytes, per `unit`), in both index units at once: parallel ascending
/// arrays of each boundary's codepoint index and byte offset, from one forward
/// pass that stops at the budget.
///
/// Every position a prefix cut can land on (a cluster-safe segment end, the
/// hard-cut fallback, and the byte offset the final slice needs) is a cluster
/// boundary inside that range, so the walk never passes it: a small budget on
/// a huge corpus walks only the prefix instead of the whole text. The caller
/// has already established the text exceeds `limit`, so the walk always stops
/// at the first cluster boundary past the budget; 0 always records.
#[inline]
fn grapheme_boundary_offsets_within(
    text: &str,
    limit: usize,
    unit: BudgetUnit,
) -> (Vec<usize>, Vec<usize>) {
    let cap = limit.saturating_add(1).min(text.len().saturating_add(1));
    let mut char_starts = Vec::with_capacity(cap);
    let mut byte_starts = Vec::with_capacity(cap);
    let mut char_idx = 0usize;
    let mut byte_idx = 0usize;
    for cluster in text.graphemes(true) {
        let pos = match unit {
            BudgetUnit::Chars => char_idx,
            BudgetUnit::Bytes => byte_idx,
        };
        if pos > limit {
            break;
        }
        char_starts.push(char_idx);
        byte_starts.push(byte_idx);
        char_idx += cluster.chars().count();
        byte_idx += cluster.len();
    }
    (char_starts, byte_starts)
}

/// The word/sentence segment ends that are also grapheme-cluster
/// boundaries (the cluster-safety intersection every cut in this module
/// and `chunk_impl` filters through), as one ascending `Vec<usize>`:
/// `bounds`'s ends merged against `grapheme_starts`, both ascending, one
/// two-pointer pass. This is the shared helper behind both modules' cut
/// machinery (one copy, owned here with the rest of the boundary/cut
/// rule, imported by `chunk_impl`), and it replaces the `HashSet<usize>`
/// both spellings formerly built: a 12 MiB prose input holds millions of
/// boundaries, where a multi-million-entry hash set costs an order of
/// magnitude more memory than this flat `Vec<usize>` while answering the
/// same membership question; the callers that need a range (the largest
/// end at or before a budget) binary-search it with `partition_point`,
/// O(log n) per cut. `grapheme_starts` chooses the range: `chunk_text`
/// passes every boundary of the text, `truncate_to_bounds` only those at
/// or before its budget, which bounds the merge output exactly where its
/// own `<= max_chars` filter would have cut anyway.
pub(crate) fn cluster_safe_ends(
    bounds: &[(usize, usize)],
    grapheme_starts: &[usize],
) -> Vec<usize> {
    let mut ends = Vec::with_capacity(bounds.len());
    let mut gi = 0usize;
    for &(_, end) in bounds {
        while gi < grapheme_starts.len() && grapheme_starts[gi] < end {
            gi += 1;
        }
        if gi < grapheme_starts.len() && grapheme_starts[gi] == end {
            ends.push(end);
        }
    }
    ends
}

/// Allocation-free UTF-8 codepoint count over arbitrary bytes (counts
/// non-continuation bytes, `(b & 0xC0) != 0x80`).
#[inline]
fn count_utf8_chars(text: &str) -> usize {
    text.as_bytes()
        .iter()
        .filter(|&b| (b & 0xC0) != 0x80)
        .count()
}

/// A text's codepoint count, ASCII-first: pure-ASCII text answers its
/// own byte length (every ASCII byte is the one-byte UTF-8 encoding of
/// exactly one codepoint, so bytes are codepoints there), and
/// non-ASCII text pays the branchless byte pass: every UTF-8 codepoint
/// begins at a byte that is not a continuation byte (`0b10xxxxxx`), so
/// counting non-continuation bytes is counting codepoints. The
/// allocation-free spelling of `text.chars().count()`'s answer for the
/// callers that need the count without the `Vec<char>`-class
/// whole-text materialization a collect would pay (`chunk_hierarchical`'s
/// budget arithmetic, the chunkers' grapheme index below): one pass,
/// zero allocation.
///
/// Why the split, when the predicate count already answers every case:
/// the two passes are not the same speed on the input that dominates
/// the callers' real traffic. `str::is_ascii` early-exits at the first
/// non-ASCII byte, so pure-ASCII text (the overwhelming case: logs,
/// transcripts, source code) pays one pass that LLVM vectorizes
/// outright and returns the byte length, the same shape as std's own
/// `chars().count()` ASCII path, which measures ~43 GB/s where the
/// filter-and-count predicate measures ~5.1 GB/s (the per-byte
/// `(b & 0xC0) != 0x80` test defeats the auto-vectorizer's lane
/// packing), and
/// `chunk_hierarchical` needs this count on every document-scale text
/// before its real work, so the count was a measurable fixed tax on exactly
/// the fastest-input case (the word and sentence chunkers need it only on
/// their non-ASCII path, before building their grapheme bitmap).
/// Non-ASCII text pays a short prefix scan up to its first non-ASCII
/// byte and then the existing exact predicate, so its cost is
/// unchanged to within ~4% (the one extra failed `is_ascii` pass).
/// The same `is_ascii()` fast-path idiom the neighboring
/// [`GraphemeIndex::build`] already uses for its bitmap (with its own
/// exhaustive table-level pin, the 128×128 adjacency test below); the
/// correctness pin here is `char_count_matches_chars_count_over_the_corpus`,
/// whose corpus carries the non-ASCII shapes that would expose a
/// miscount (Thai SARA AM, CJK, astral emoji, mixed-script soup).
pub(crate) fn char_count(text: &str) -> usize {
    if text.is_ascii() {
        text.len()
    } else {
        count_utf8_chars(text)
    }
}

/// A text's grapheme-cluster boundary set as one bit per codepoint: bit
/// `i` set iff codepoint index `i` begins a cluster, bit 0 always set, and
/// the end-of-text boundary `total` set too: exactly the entry set
/// [`grapheme_boundary_chars`] materializes as a `Vec<usize>` (~8 bytes
/// per codepoint), here as `total / 64 + 1` words of `u64` (~1.6 MB at a
/// 12 MiB document, two orders of magnitude less) with O(1) cache-friendly
/// membership instead of a hash. That set is the membership question
/// every cut-safety filter in the chunking family asks, and the two
/// positional queries (largest boundary at or before `x`, first boundary
/// after `x`) are word scans over the same bits. Shared by
/// `chunk_hierarchical` (its cut filter, raw-cut fallback, and overlap
/// snap: built lazily, at most once per call) and `chunk_by_segment`
/// (the mid-cluster merge its non-ASCII word and sentence streams apply),
/// replacing the `HashSet<usize>` both
/// formerly built from the whole `Vec<usize>`: a 12 MiB document holds
/// ~12.6M boundaries, and ~12.6M hashed inserts cost ~1.2 s while being
/// superlinear on top of it.
///
/// Why a bitmap when [`cluster_safe_ends`] spells the cluster-safety
/// intersection as a two-pointer merge over the `Vec<usize>`: that helper
/// answers one question shape, which single-ended bounds are
/// cluster-safe, while the chunkers' cuts are `(end, next_start)` pairs
/// and their merge edges need arbitrary membership, and one bitmap
/// answers every question those callers ask without the ~100 MB usize
/// grid a 12 MiB document would materialize. `grapheme_safe_hard_cut`
/// (in `chunk_impl`) stays the Vec spelling's home; the rule it encodes
/// is replicated (and differential-pinned against it) here as
/// [`GraphemeIndex::hard_cut`].
pub(crate) struct GraphemeIndex {
    /// Bit `i` = "codepoint index `i` is a grapheme-cluster boundary".
    /// `words.len() == total / 64 + 1`: one word past bit `total`'s own
    /// word, so the end-of-text boundary bit is always representable
    /// (`total.div_ceil(64)` would be one word short whenever `total` is
    /// an exact multiple of 64, since bit `total` lives in word
    /// `total >> 6`, not `total - 1 >> 6`).
    words: Vec<u64>,
    /// The text's codepoint count: the highest boundary index there is.
    total: usize,
}

impl GraphemeIndex {
    /// One `graphemes(true)` walk setting a bit per cluster start plus the
    /// final end-of-text bit (the same entries `grapheme_boundary_chars`
    /// pushes, as bits instead of usizes). `total` is the caller's
    /// independently-computed codepoint count ([`char_count`]); the debug
    /// asserts pin the two countings and the fast path's claim to each
    /// other.
    ///
    /// Pure-ASCII text skips the segmentation walk: GB3 (CRLF) is the only
    /// grapheme rule that joins two ASCII codepoints: no ASCII byte is
    /// Extend/ZWJ/SpacingMark/Prepend/Regional-Indicator, so every
    /// codepoint starts a cluster except the LF of each CRLF pair, which
    /// makes the bitmap all-ones with the CRLF LF bits cleared, buildable
    /// from one `is_ascii` pass plus one SIMD `\r` scan (char index and
    /// byte index coincide in ASCII). The sufficiency claim is pinned
    /// exhaustively against the real segmenter by the 128×128 adjacency
    /// test in this module's tests, so a unicode-segmentation table
    /// change that ever touched ASCII clustering fails loudly instead of
    /// silently mis-bitting.
    pub(crate) fn build(text: &str, total: usize) -> Self {
        if text.is_ascii() {
            let mut words = vec![u64::MAX; total / 64 + 1];
            let bytes = text.as_bytes();
            let mut crlf_pairs = 0usize;
            for cr in memchr::memchr_iter(b'\r', bytes) {
                // A trailing CR has no LF to join and clears nothing.
                if cr + 1 < bytes.len() && bytes[cr + 1] == b'\n' {
                    let lf = cr + 1;
                    words[lf >> 6] &= !(1u64 << (lf & 63));
                    crlf_pairs += 1;
                }
            }
            // The all-ones fill sets bits above `total` in the top word:
            // mask to the representable range, bits `0..=total & 63` of
            // word `total >> 6` (the `r == 63` case avoids a shift past
            // `u64`'s width).
            let r = total & 63;
            words[total >> 6] &= if r == 63 {
                u64::MAX
            } else {
                (1u64 << (r + 1)) - 1
            };
            debug_assert_eq!(
                text.graphemes(true).count(),
                total - crlf_pairs,
                "ASCII fast path diverged from the grapheme tables"
            );
            Self { words, total }
        } else {
            let mut words = vec![0u64; total / 64 + 1];
            let mut char_idx = 0usize;
            for cluster in text.graphemes(true) {
                words[char_idx >> 6] |= 1u64 << (char_idx & 63);
                char_idx += cluster.chars().count();
            }
            // The end-of-text boundary, the Vec spelling's final entry.
            words[char_idx >> 6] |= 1u64 << (char_idx & 63);
            debug_assert_eq!(char_idx, total);
            Self { words, total }
        }
    }

    /// Is codepoint index `i` a cluster boundary? `false` past `total`
    /// (a defensive answer, not an indexing panic: no cut past `total`
    /// can exist in the callers' arithmetic, and dropping one only falls
    /// through to a finer level or the raw cut, never an unsafe output).
    pub(crate) fn is_boundary(&self, i: usize) -> bool {
        i <= self.total && (self.words[i >> 6] >> (i & 63)) & 1 == 1
    }

    /// The largest cluster boundary `<= x`. Bit 0 is always set, so the
    /// backward scan always terminates; `x` is clamped to `total`, at or
    /// past which the answer is `total` itself.
    pub(crate) fn last_at_or_before(&self, x: usize) -> usize {
        let x = x.min(self.total);
        let r = x & 63;
        let mut wi = x >> 6;
        // Bits `0..=r` of word `wi`; the `r == 63` case spelled out to
        // avoid shifting past `u64`'s width.
        let mut bits = self.words[wi]
            & if r == 63 {
                u64::MAX
            } else {
                (1u64 << (r + 1)) - 1
            };
        loop {
            if bits != 0 {
                return (wi << 6) + (63 - bits.leading_zeros()) as usize;
            }
            wi -= 1;
            bits = self.words[wi];
        }
    }

    /// The smallest cluster boundary strictly `> x`. The caller guarantees
    /// `x < total` (the chunk loop's `start < total` invariant), and bit
    /// `total` is always set, so the forward scan always terminates within
    /// the words.
    pub(crate) fn first_after(&self, x: usize) -> usize {
        debug_assert!(x < self.total);
        let r = x & 63;
        let mut wi = x >> 6;
        let mut bits = self.words[wi] & if r == 63 { 0 } else { !((1u64 << (r + 1)) - 1) };
        loop {
            if bits != 0 {
                return (wi << 6) + bits.trailing_zeros() as usize;
            }
            wi += 1;
            bits = self.words[wi];
        }
    }

    /// The raw-cut fallback's end for the window `[start, limit]`:
    /// `chunk_impl::grapheme_safe_hard_cut`'s exact rule against the
    /// bitmap: the largest boundary `<= limit` when that is genuine
    /// forward progress past `start`, otherwise the first boundary after
    /// `start` (a single cluster wider than the whole remaining budget is
    /// kept whole rather than split, the same documented exception
    /// `chunk_text`'s hard cut carries: one chunk may exceed `max_chars`).
    /// `start < total` and `limit < total` are the chunk loop's own
    /// invariants.
    pub(crate) fn hard_cut(&self, start: usize, limit: usize) -> usize {
        let candidate = self.last_at_or_before(limit);
        if candidate > start {
            candidate
        } else {
            self.first_after(start)
        }
    }
}

/// Truncate `text` to at most `max_chars` codepoints, cutting at the last
/// `boundary` at or before `max_chars` rather than mid-word/mid-sentence,
/// and never mid-grapheme-cluster either (see the module docs).
///
/// * If `text` already has `<= max_chars` codepoints, it comes back
///   unchanged, per the crate's `Cow` identity convention:
///   `tors.truncate_to_bounds(s, n) is s` exactly when no truncation
///   happens.
/// * Otherwise the cut point is the largest `word_bounds`/`sentence_bounds`
///   segment end `<= max_chars` that is also a grapheme-cluster boundary
///   (a segment end that would split a cluster, e.g. a combining mark
///   `word_bounds` scores as its own word-segment, is not a valid cut
///   point, even if it's otherwise `<= max_chars`); if no such boundary
///   exists (a single word/sentence/cluster longer than `max_chars`, or
///   `max_chars == 0`), the cut falls back to the largest grapheme
///   boundary `<= max_chars`. This is a hard cut in codepoint terms, but
///   still cluster-safe, so a lone combining mark is never separated from
///   its base character. The one invariant that never breaks either way:
///   the result never exceeds `max_chars` codepoints (it can fall short of
///   the budget when respecting a cluster boundary requires backing off
///   further; correctness takes priority over filling the last codepoint).
/// * The result is then trimmed of trailing Unicode whitespace at the cut
///   point. Cutting exactly after a word boundary would otherwise leave a
///   dangling separator space (word boundaries include the inter-word space
///   as its own segment; sentence boundaries carry a trailing space on the
///   preceding sentence per UAX #29 SB9-SB11: see
///   `segmentation_impl::sentence_bounds`'s docs), which this trims away.
///   The trim is cluster-safe (`trim_end_grapheme_safe`, not
///   `str::trim_end`: the stdlib trim strips whitespace codepoint by
///   codepoint, so a cut landing on a whole whitespace-carrying cluster
///   (a Prepend plus a no-break space, one cluster per GB9b) would strip
///   the cluster's whitespace half and end the result mid-cluster,
///   violating the never-mid-cluster invariant above). Trimming can only
///   ever shrink the result further, so it cannot violate the `max_chars`
///   invariant above.
///
/// Largest word/sentence segment end `<= max_chars` that is also in
/// `grapheme_starts`, computed without segmenting past the prefix.
///
/// * `Boundary::Word`: no ASCII byte is WB4 (`Extend | Format | ZWJ`), and
///   every UAX #29 WB rule looks at most two non-WB4 codepoints ahead
///   (WB6/WB7b/WB12). When the two bytes starting at `last_byte` are both
///   ASCII, slicing `text` at `last_byte + 2` preserves every word boundary in
///   `0..=max_chars` identically to full-text segmentation while keeping a
///   single giant ASCII word strictly `O(max_chars)`. Otherwise,
///   `split_word_bounds()` runs lazily and stops as soon as `cp_end > max_chars`.
/// * `Boundary::Sentence`: in UAX #29 SB1-SB998, an interior sentence break
///   only fires after `ParaSep`, `ATerm`, or `STerm` (SB4/SB11). When
///   `text[..last_byte]` is pure ASCII with none of `\r`, `\n`, `.`, `!`, `?`,
///   no sentence boundary can exist in `1..=max_chars`. Otherwise,
///   `split_sentence_bounds()` runs lazily and stops as soon as
///   `cp_end > max_chars`.
fn last_cluster_safe_segment_end(
    text: &str,
    max_chars: usize,
    boundary: Boundary,
    grapheme_starts: &[usize],
    last_byte: usize,
) -> Option<usize> {
    let mut cp_end = 0usize;
    let mut gi = 0usize;
    let mut last_safe_end = None;
    let mut consider = |segment: &str| -> bool {
        cp_end += segment.chars().count();
        if cp_end > max_chars {
            return false;
        }
        while gi < grapheme_starts.len() && grapheme_starts[gi] < cp_end {
            gi += 1;
        }
        if gi < grapheme_starts.len() && grapheme_starts[gi] == cp_end {
            last_safe_end = Some(cp_end);
        }
        true
    };
    match boundary {
        Boundary::Word => {
            let slice = match text.as_bytes().get(last_byte..last_byte + 2) {
                Some(&[a, b]) if a.is_ascii() && b.is_ascii() => &text[..last_byte + 2],
                _ => text,
            };
            for segment in slice.split_word_bounds() {
                if !consider(segment) {
                    break;
                }
            }
        }
        Boundary::Sentence => {
            let prefix_bytes = &text.as_bytes()[..last_byte];
            if prefix_bytes.is_ascii()
                && !prefix_bytes
                    .iter()
                    .any(|&b| matches!(b, b'\r' | b'\n' | b'.' | b'!' | b'?'))
            {
                return None;
            }
            for segment in text.split_sentence_bounds() {
                if !consider(segment) {
                    break;
                }
            }
        }
    }
    last_safe_end
}

pub fn truncate_to_bounds(text: &str, max_chars: usize, boundary: Boundary) -> Cow<'_, str> {
    if !exceeds_max_chars(text, max_chars) {
        return Cow::Borrowed(text);
    }
    if max_chars == 0 {
        return Cow::Owned(String::new());
    }
    // The text exceeds the budget, so the boundary walk below stops at
    // the first cluster boundary past it and never touches the rest of
    // the text.
    let (grapheme_starts, byte_starts) =
        grapheme_boundary_offsets_within(text, max_chars, BudgetUnit::Chars);
    if grapheme_starts.len() <= 1 {
        return Cow::Owned(String::new());
    }
    let last_byte = *byte_starts.last().expect("0 always records");
    let cut_chars =
        match last_cluster_safe_segment_end(text, max_chars, boundary, &grapheme_starts, last_byte)
        {
            Some(end) => end,
            None => {
                // No word/sentence boundary is also cluster-safe within budget
                // (or none fit at all): fall back to the largest grapheme
                // boundary <= max_chars, the bounded walk's last recorded start
                // (0 always records, so this always exists).
                *grapheme_starts.last().expect("0 always records")
            }
        };
    // The cut is one of the walk's recorded boundaries by construction
    // (an end that survived the cluster-safety merge, or the fallback's
    // own last record), so its byte offset is the parallel array's entry
    // at the same index: no `char_indices` re-walk of the text to turn a
    // codepoint index back into a byte offset.
    let cut_idx = grapheme_starts.partition_point(|&g| g < cut_chars);
    let byte_cut = byte_starts[cut_idx];
    Cow::Owned(trim_end_grapheme_safe(&text[..byte_cut]).to_string())
}

/// Truncate `text` to at most `max_chars` codepoints at the largest extended
/// grapheme-cluster boundary `<= max_chars` (UAX #29 GB1-GB999): a positional,
/// cluster-safe hard cut with no marker and no trailing-whitespace trim.
///
/// * If `text` already has `<= max_chars` codepoints, returns `Cow::Borrowed(text)`
///   (`tors.truncate_to_bounds(s, n, "grapheme") is s`).
/// * Otherwise walks only the prefix up to `max_chars` codepoints (`O(max_chars)`
///   time, zero intermediate allocations) so combining marks, ZWJ emoji chains,
///   and regional-indicator flag pairs are never split mid-cluster.
pub fn truncate_to_grapheme_bounds(text: &str, max_chars: usize) -> Cow<'_, str> {
    if !exceeds_max_chars(text, max_chars) {
        return Cow::Borrowed(text);
    }
    if max_chars == 0 {
        return Cow::Owned(String::new());
    }
    let byte_cut = last_grapheme_byte_within(text, max_chars);
    Cow::Owned(text[..byte_cut].to_string())
}

/// Which boundary a byte-budget prefix cut lands on: a positional
/// grapheme-cluster cut, or one of the word/sentence boundaries.
#[derive(Clone, Copy)]
enum PrefixMode {
    Grapheme,
    Bounded(Boundary),
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes, cutting the prefix at
/// the last word (or sentence) boundary at or before the byte budget left by
/// the caller's marker, and never mid-grapheme-cluster.
///
/// `max_bytes` counts UTF-8 bytes, not codepoints: the wire/storage budget
/// shape (`str::len()` on the Rust side, `utf8_byte_len` on the Python one),
/// so the identity fast path is `text.len() <= max_bytes` and the result
/// never exceeds `max_bytes` bytes. A non-ASCII text that fits its codepoint
/// budget can still be truncated here: three CJK codepoints are nine bytes.
///
/// * If `text` already fits, it comes back unchanged (the crate's `Cow`
///   identity convention), even when `ellipsis` is non-empty or itself
///   longer than `max_bytes`.
/// * Otherwise `ellipsis` is appended verbatim after the cut prefix, so the
///   prefix budget is `max_bytes - ellipsis.len()`. An `ellipsis` longer
///   than `max_bytes` leaves no result that can fit, so the answer is empty
///   (the same total answer `truncate_ellipsis(s, 0)` gives). An `ellipsis`
///   of exactly `max_bytes` is returned on its own (the prefix budget is
///   zero).
/// * The cut is the largest `word_bounds`/`sentence_bounds` segment end
///   whose byte offset is `<=` the prefix budget and that is also a
///   grapheme-cluster boundary (a segment end inside a cluster is never
///   used); if none fits, the fallback is the largest grapheme-cluster
///   boundary `<=` the prefix budget. The cut therefore never splits a
///   combining mark, Thai SARA AM, ZWJ emoji sequence, or regional-indicator
///   flag pair. Trailing whitespace is then trimmed at cluster granularity
///   (`trim_end_grapheme_safe`, never `str::trim_end`), so a dangling
///   separator space does not survive and the trim itself cannot end the
///   prefix mid-cluster.
/// * The cluster-safety guarantee covers the prefix in the original text.
///   `ellipsis` is appended byte for byte without normalization or
///   re-segmentation, so a bare combining mark or ZWJ can join the final kept
///   cluster rather than standing alone; the caller owns the marker's shape.
pub fn truncate_to_bytes<'a>(
    text: &'a str,
    max_bytes: usize,
    boundary: Boundary,
    ellipsis: &str,
) -> Cow<'a, str> {
    truncate_prefix_bytes(text, max_bytes, ellipsis, PrefixMode::Bounded(boundary))
}

/// The `boundary="grapheme"` spelling of [`truncate_to_bytes`]: a positional
/// cluster-safe byte-budget cut with the same identity, marker-overflow, and
/// never-exceeds-`max_bytes` contract, but **no** word/sentence awareness and
/// **no** trailing-whitespace trim. The byte-budget twin of
/// [`truncate_to_grapheme_bounds`].
pub fn truncate_to_grapheme_bytes<'a>(
    text: &'a str,
    max_bytes: usize,
    ellipsis: &str,
) -> Cow<'a, str> {
    truncate_prefix_bytes(text, max_bytes, ellipsis, PrefixMode::Grapheme)
}

/// The shared body of the byte-budget prefix truncations: identity, the
/// marker-overflow edges, the mode's cut, the mode's trim, and the verbatim
/// marker.
fn truncate_prefix_bytes<'a>(
    text: &'a str,
    max_bytes: usize,
    ellipsis: &str,
    mode: PrefixMode,
) -> Cow<'a, str> {
    if text.len() <= max_bytes {
        return Cow::Borrowed(text);
    }
    if ellipsis.len() > max_bytes {
        return Cow::Owned(String::new());
    }
    let budget = max_bytes - ellipsis.len();
    if budget == 0 {
        return Cow::Owned(ellipsis.to_string());
    }
    let (cut, trim) = match mode {
        PrefixMode::Grapheme => (last_grapheme_byte_within_bytes(text, budget), false),
        PrefixMode::Bounded(boundary) => {
            (byte_prefix_cut_at_boundary(text, budget, boundary), true)
        }
    };
    let kept = if trim {
        trim_end_grapheme_safe(&text[..cut])
    } else {
        &text[..cut]
    };
    let mut out = String::with_capacity(kept.len() + ellipsis.len());
    out.push_str(kept);
    out.push_str(ellipsis);
    debug_assert!(out.len() <= max_bytes);
    Cow::Owned(out)
}

/// The largest word/sentence segment end at or before `budget` bytes that is
/// also a grapheme-cluster boundary, as a byte offset. When no such end fits,
/// this falls back to the largest grapheme-cluster boundary within budget.
///
/// Reuses [`last_cluster_safe_segment_end`] unchanged by translating the byte
/// budget into the codepoint index of the last cluster boundary that fits:
/// both indices increase strictly along cluster boundaries, so the
/// cluster-safe segment ends with a byte offset `<= budget` are exactly those
/// with a codepoint index `<= last_cp`. The returned codepoint end maps back
/// through the same parallel arrays, with no second codepoint-to-byte walk.
fn byte_prefix_cut_at_boundary(text: &str, budget: usize, boundary: Boundary) -> usize {
    let (char_starts, byte_starts) =
        grapheme_boundary_offsets_within(text, budget, BudgetUnit::Bytes);
    let last_cp = *char_starts.last().expect("0 always records");
    let last_byte = *byte_starts.last().expect("0 always records");
    match last_cluster_safe_segment_end(text, last_cp, boundary, &char_starts, last_byte) {
        Some(cp_end) => byte_starts[char_starts.partition_point(|&cp| cp < cp_end)],
        None => last_byte,
    }
}

/// The trailing-whitespace trim of a cut point, cluster-safe: whole
/// trailing grapheme clusters that are entirely Unicode whitespace are
/// removed, and the first mixed/non-whitespace cluster stops the trim.
/// `str::trim_end`'s codepoint-by-codepoint strip is not valid here: it can
/// split a cluster whose whitespace member trails a non-whitespace one
/// (GB9b's Prepend × All: `"؀\u{a0}"` is ONE cluster, and `trim_end`
/// strips the no-break space, leaving the Prepend half dangling). This
/// trim only ever removes complete clusters, so its answer still ends at
/// a cluster boundary of the original text: the never-mid-cluster
/// invariant [`truncate_to_bounds`] promises survives the trim. The
/// predicate is `char::is_whitespace` over the whole cluster, exactly
/// `str::trim_end`'s class lifted to the cluster granularity: a
/// pure-whitespace cluster ("\r\n", a lone no-break space) trims away; a
/// cluster with any non-whitespace member (the Prepend pair, " " +
/// combining accent) stays whole.
fn trim_end_grapheme_safe(text: &str) -> &str {
    let mut end = text.len();
    for cluster in text.graphemes(true).rev() {
        if !cluster.chars().all(char::is_whitespace) {
            break;
        }
        end -= cluster.len();
    }
    &text[..end]
}

/// The leading-whitespace mirror of [`trim_end_grapheme_safe`]: strips whole
/// leading grapheme clusters whose every scalar is `char::is_whitespace`, and
/// stops at the first cluster containing any non-whitespace scalar (keeping
/// `" \u{0301}"` or `"\u{0600}\u{00a0}"` whole rather than splitting them as
/// `str::trim_start` would).
fn trim_start_grapheme_safe(text: &str) -> &str {
    let mut start = 0usize;
    for cluster in text.graphemes(true) {
        if !cluster.chars().all(char::is_whitespace) {
            break;
        }
        start += cluster.len();
    }
    &text[start..]
}

/// Smallest grapheme-cluster boundary `>= min_start` in pure ASCII text, where
/// `1 <= min_start < bytes.len()`.
#[inline]
fn ascii_grapheme_ceil(bytes: &[u8], min_start: usize) -> usize {
    if is_ascii_grapheme_boundary(bytes, min_start) {
        min_start
    } else {
        min_start + 1
    }
}

/// Truncate `text` from the left to a suffix of at most `max_chars` codepoints,
/// cutting at the earliest cluster-safe `boundary` at or after
/// `total - max_chars` rather than mid-word/mid-sentence, and never
/// mid-grapheme-cluster.
///
/// * If `text` already has `<= max_chars` codepoints, returns
///   `Cow::Borrowed(text)` (`tors.truncate_suffix_to_bounds(s, n) is s`).
/// * Otherwise the cut point is the smallest `word_bounds`/`sentence_bounds`
///   segment start `cp_start` in `[total - max_chars, last_non_ws_end)` that is
///   also a grapheme-cluster boundary. Requiring `cp_start < last_non_ws_end`
///   ensures a trailing whitespace segment (such as a final `"\n"` after an
///   oversized word) is not accepted only to trim down to `""` when a hard cut
///   preserves non-whitespace characters within budget.
/// * If no such boundary exists, falls back to the smallest grapheme-cluster
///   boundary `>= total - max_chars` (still cluster-safe; an oversized final
///   cluster that cannot fit yields `""`).
/// * Leading pure-whitespace grapheme clusters at the cut point are then
///   trimmed via `trim_start_grapheme_safe` so cutting before a separator
///   never leaves dangling leading whitespace while mixed clusters (e.g.
///   `" \u{0301}"`) survive whole.
///
/// Complexity: `Boundary::Word` runs in strictly `O(N)` time (forward-only
/// segmentation — never calls `split_word_bounds().rev()`, whose `next_back()`
/// re-scans Regional Indicator runs quadratically in `unicode-segmentation`;
/// pure-ASCII inputs slice at `min_start.saturating_sub(2)` after the ASCII
/// check for `O(max_chars)` segmentation work) and `O(max_chars)` auxiliary
/// memory. `Boundary::Sentence` delegates to `unicode-segmentation`'s forward
/// UAX #29 sentence iterator from byte 0 (because SB8 has unbounded left
/// context): linear on normal prose, inheriting upstream SB8's quadratic scan
/// on pathological long space/close runs after `.` / `ATerm`. (Grapheme-only
/// suffix truncation lives in [`truncate_suffix_to_grapheme_bounds`] and is
/// strictly `O(N)` with zero intermediate allocations.)
pub fn truncate_suffix_to_bounds(text: &str, max_chars: usize, boundary: Boundary) -> Cow<'_, str> {
    if text.len() <= max_chars {
        return Cow::Borrowed(text);
    }
    if text.is_ascii() {
        if max_chars == 0 {
            return Cow::Owned(String::new());
        }
        let bytes = text.as_bytes();
        let total = bytes.len();
        let min_start = total - max_chars;
        let Some(rel_last) = bytes[min_start..]
            .iter()
            .rposition(|&b| !char::from(b).is_whitespace())
        else {
            return Cow::Owned(String::new());
        };
        let last_non_ws_end = min_start + rel_last + 1;
        let chosen = match boundary {
            Boundary::Word => {
                // UAX #29 ASCII word rules (WB3/WB7/WB11) look at most 2 bytes
                // left and never carry unbounded state (no WB4 or Regional
                // Indicators in ASCII).
                let slice_start = min_start.saturating_sub(2);
                let mut pos = slice_start;
                let mut found = None;
                for segment in text[slice_start..].split_word_bounds() {
                    if pos >= last_non_ws_end {
                        break;
                    }
                    if pos >= min_start && is_ascii_grapheme_boundary(bytes, pos) {
                        found = Some(pos);
                        break;
                    }
                    pos += segment.len();
                }
                found.unwrap_or_else(|| ascii_grapheme_ceil(bytes, min_start))
            }
            Boundary::Sentence => {
                // SB8 has unbounded left context, so sentence segmentation
                // walks forward from byte 0.
                let mut pos = 0usize;
                let mut found = None;
                for segment in text.split_sentence_bounds() {
                    if pos >= last_non_ws_end {
                        break;
                    }
                    if pos >= min_start && is_ascii_grapheme_boundary(bytes, pos) {
                        found = Some(pos);
                        break;
                    }
                    pos += segment.len();
                }
                found.unwrap_or_else(|| ascii_grapheme_ceil(bytes, min_start))
            }
        };
        return Cow::Owned(trim_start_grapheme_safe(&text[chosen..]).to_string());
    }

    let total = count_utf8_chars(text);
    if total <= max_chars {
        return Cow::Borrowed(text);
    }
    if max_chars == 0 {
        return Cow::Owned(String::new());
    }
    let min_start = total - max_chars;

    // Pass 1: one forward grapheme pass recording only tail boundaries
    // (`char_idx >= min_start`) plus the end-of-text sentinel, and the end
    // index of the last non-whitespace cluster in that tail.
    let cap = max_chars
        .saturating_add(1)
        .min(text.len().saturating_add(1));
    let mut tail_chars = Vec::with_capacity(cap);
    let mut tail_bytes = Vec::with_capacity(cap);
    let mut last_non_ws_end = 0usize;
    let mut char_idx = 0usize;
    let mut byte_idx = 0usize;
    for cluster in text.graphemes(true) {
        let next_chars = char_idx + char_count(cluster);
        if char_idx >= min_start {
            tail_chars.push(char_idx);
            tail_bytes.push(byte_idx);
            if !cluster.chars().all(char::is_whitespace) {
                last_non_ws_end = next_chars;
            }
        }
        char_idx = next_chars;
        byte_idx += cluster.len();
    }
    if last_non_ws_end == 0 {
        return Cow::Owned(String::new());
    }
    tail_chars.push(total);
    tail_bytes.push(text.len());

    // Pass 2: one forward word/sentence pass merged monotonically against
    // `tail_chars` to find the first cluster-safe segment start in
    // `[min_start, last_non_ws_end)`. Fallback is `tail_bytes[0]`, the
    // smallest grapheme-cluster boundary >= min_start.
    let mut cp_start = 0usize;
    let mut gi = 0usize;
    let mut chosen_byte = tail_bytes[0];
    let mut consider = |segment: &str| -> bool {
        if cp_start >= last_non_ws_end {
            return false;
        }
        if cp_start >= min_start {
            while gi < tail_chars.len() && tail_chars[gi] < cp_start {
                gi += 1;
            }
            if gi < tail_chars.len() && tail_chars[gi] == cp_start {
                chosen_byte = tail_bytes[gi];
                return false;
            }
        }
        cp_start += char_count(segment);
        true
    };
    match boundary {
        Boundary::Word => {
            for segment in text.split_word_bounds() {
                if !consider(segment) {
                    break;
                }
            }
        }
        Boundary::Sentence => {
            for segment in text.split_sentence_bounds() {
                if !consider(segment) {
                    break;
                }
            }
        }
    }

    Cow::Owned(trim_start_grapheme_safe(&text[chosen_byte..]).to_string())
}

/// Truncate `text` from the left to a suffix of at most `max_chars` codepoints
/// at the smallest extended grapheme-cluster boundary `>= total - max_chars`
/// (UAX #29 GB1-GB999): a positional, cluster-safe hard cut with no marker and
/// no leading-whitespace trim.
///
/// * If `text` already has `<= max_chars` codepoints, returns
///   `Cow::Borrowed(text)` (`tors.truncate_suffix_to_bounds(s, n, "grapheme") is s`).
/// * Pure ASCII uses an `O(1)` GB3 (`\r\n`) check; non-ASCII runs a single
///   forward `text.graphemes(true)` pass (zero intermediate allocations) so
///   combining marks, Thai SARA AM, ZWJ emoji chains, and regional-indicator
///   flag runs (including odd vs even lengths) are never split mid-cluster.
pub fn truncate_suffix_to_grapheme_bounds(text: &str, max_chars: usize) -> Cow<'_, str> {
    if text.len() <= max_chars {
        return Cow::Borrowed(text);
    }
    if text.is_ascii() {
        if max_chars == 0 {
            return Cow::Owned(String::new());
        }
        let min_start = text.len() - max_chars;
        let cut = ascii_grapheme_ceil(text.as_bytes(), min_start);
        return Cow::Owned(text[cut..].to_string());
    }
    let total = count_utf8_chars(text);
    if total <= max_chars {
        return Cow::Borrowed(text);
    }
    if max_chars == 0 {
        return Cow::Owned(String::new());
    }
    let min_start = total - max_chars;
    let mut char_idx = 0usize;
    let mut byte_idx = 0usize;
    for cluster in text.graphemes(true) {
        if char_idx >= min_start {
            return Cow::Owned(text[byte_idx..].to_string());
        }
        char_idx += char_count(cluster);
        byte_idx += cluster.len();
    }
    Cow::Owned(String::new())
}

/// The marker `truncate_ellipsis` appends to a cut value: U+2026 HORIZONTAL
/// ELLIPSIS, one codepoint. The same marker `ta_sync`'s column-bound
/// `truncate` uses (`value[:limit - 1] + "…"`, stored length exactly the
/// bound), so adopting the tors spelling keeps stored values byte-identical
/// on every input where the naive cut does not land mid-cluster.
pub const ELLIPSIS: char = '\u{2026}';

/// Truncate `text` to at most `max_chars` codepoints with an ellipsis
/// marker: a hard cut (no word/sentence awareness, unlike
/// `truncate_to_bounds`: this is the DB-column shape, where the bound is a
/// storage limit, not a reading break), made grapheme-cluster-safe.
///
/// * If `text` already has `<= max_chars` codepoints, it comes back
///   unchanged, per the crate's `Cow` identity convention:
///   `tors.truncate_ellipsis(s, n) is s` exactly when no truncation
///   happens.
/// * Otherwise the kept prefix is the largest grapheme-cluster boundary at
///   or before `max_chars - 1` codepoints (one codepoint of budget is the
///   marker itself), plus `ELLIPSIS`. The result never exceeds `max_chars`
///   codepoints; it falls short when cluster backoff requires it (a cut
///   landing inside a ZWJ sequence or combining cluster snaps back past
///   the whole cluster), correctness over filling the last codepoint.
/// * `max_chars == 0` yields empty (there is no room for even the marker;
///   the naive `value[:0] + "…"` spelling answers `"…"` here, exceeding a
///   zero bound: this does not repeat that).
/// * No trailing-whitespace trim: the cut is positional, not semantic, and
///   the caller asked for exactly the bound. `"abc   "` at `max_chars=5`
///   keeps its spaces then the marker.
///
/// Composes the same `last_grapheme_byte_within` prefix walk
/// `truncate_to_grapheme_bounds` uses (prefix-only: a small bound on a huge
/// value walks only the prefix), no new dependency, no new algorithm.
pub fn truncate_ellipsis(text: &str, max_chars: usize) -> Cow<'_, str> {
    if !exceeds_max_chars(text, max_chars) {
        return Cow::Borrowed(text);
    }
    if max_chars == 0 {
        return Cow::Owned(String::new());
    }
    let byte_cut = last_grapheme_byte_within(text, max_chars - 1);
    let mut out = String::with_capacity(byte_cut + ELLIPSIS.len_utf8());
    out.push_str(&text[..byte_cut]);
    out.push(ELLIPSIS);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cluster shapes the boundary machinery has to get right: plain
    /// ASCII, CRLF and lone-CR (the ASCII fast path's one join rule and
    /// its near miss), Thai SARA AM (the combining sequence UAX #29
    /// word/sentence bounds split but grapheme rules join), ZWJ emoji
    /// chains, regional-indicator pairs, decomposed accents, CJK, and the
    /// repeated-character runs that stress positional queries. Shared by
    /// the `GraphemeIndex` tests below.
    fn boundary_corpus() -> Vec<String> {
        vec![
            "a".to_string(),
            "hello world".to_string(),
            "Short one.\n\nShort two.".to_string(),
            "a\r\nb\r\n\r\nc".to_string(),
            "a\rb".to_string(),
            "\r".to_string(),
            "\r\n".to_string(),
            "x".repeat(62) + "\r\n",
            "q".repeat(128),
            "0\u{0E33}".repeat(32),
            "ab 0\u{0E33} cd ef 0\u{0E33} gh ij 0\u{0E33} kl".to_string(),
            "e\u{0301}e\u{0301}e\u{0301} ".to_string(),
            "thumbs up \u{1F44D}\u{200D}\u{1F3FB} flag \u{1F1FA}\u{1F1F8}".to_string(),
            "q".repeat(200),
            "abcdefghijklmnopqrstuvwxyz".repeat(8),
            "\u{4E2D}\u{6587}\u{6587}\u{672C}\u{FF0C}\u{6D4B}\u{8BD5}".to_string(),
            "mixed 0\u{0E33} ascii \u{1F600} \u{4E2D}\u{6587} tail".to_string(),
        ]
    }

    #[test]
    fn grapheme_index_answers_every_query_the_vec_spelling_does() {
        for text in boundary_corpus() {
            let total = text.chars().count();
            let starts = grapheme_boundary_chars(&text);
            let index = GraphemeIndex::build(&text, total);
            for x in 0..=total {
                assert_eq!(
                    index.is_boundary(x),
                    starts.contains(&x),
                    "is_boundary({x}) on {text:?}"
                );
                let expected = starts.iter().rev().find(|&&g| g <= x).copied().unwrap();
                assert_eq!(
                    index.last_at_or_before(x),
                    expected,
                    "last_at_or_before({x}) on {text:?}"
                );
                if x < total {
                    let expected = starts.iter().find(|&&g| g > x).copied().unwrap();
                    assert_eq!(
                        index.first_after(x),
                        expected,
                        "first_after({x}) on {text:?}"
                    );
                }
            }
            // Past-the-end clamping and the defensive membership answer.
            assert_eq!(index.last_at_or_before(total + 12345), total);
            assert!(!index.is_boundary(total + 1));
        }
        // A 66-codepoint run of two-codepoint clusters ("0" + SARA AM),
        // so boundaries sit at every even index only: the multi-word
        // arithmetic (mask edges, the r == 63 seam, forward/backward
        // scans crossing a word boundary) is exercised on its own shape.
        // The 64-codepoint variant pins the exact-multiple-of-64 seam
        // where bit `total` lives one word past the last cluster's own
        // word (a `div_ceil` length is one word short there, and this
        // test is what catches that class).
        for clustered in ["0\u{0E33}".repeat(33), "0\u{0E33}".repeat(32)] {
            let total = clustered.chars().count();
            let index = GraphemeIndex::build(&clustered, total);
            for x in 0..=total {
                let expected_last = if x % 2 == 0 { x } else { x - 1 };
                assert_eq!(index.last_at_or_before(x), expected_last);
                assert_eq!(index.is_boundary(x), x % 2 == 0);
                if x < total {
                    let expected_next = if x % 2 == 0 { x + 2 } else { x + 1 };
                    assert_eq!(index.first_after(x), expected_next);
                }
            }
        }
    }

    #[test]
    fn ascii_fast_path_condition_is_exhaustively_the_grapheme_tables_answer() {
        // `GraphemeIndex::build`'s ASCII fast path rests on one claim: GB3
        // (CRLF) is the only grapheme rule that joins two ASCII
        // codepoints, so a break between adjacent ASCII chars happens
        // everywhere except between \r and \n. Prove it exhaustively
        // against the actual unicode-segmentation tables in use: every
        // ordered pair of ASCII bytes, embedded in fixed ASCII context
        // (the context bytes cannot join anything themselves, so the only
        // possible cluster spanning the pair's seam is the pair itself):
        // so a future table change that ever touched ASCII clustering
        // fails here loudly instead of silently mis-bitting the fast
        // path.
        for a in 0u8..128 {
            for b in 0u8..128 {
                let text = format!("xy{}{}zw", a as char, b as char);
                let starts = grapheme_boundary_chars(&text);
                let joined = a == b'\r' && b == b'\n';
                // Position 3 is b's own index: a cluster spanning the
                // a/b seam would have to be the pair itself.
                assert_eq!(
                    starts.contains(&3usize),
                    !joined,
                    "ASCII pair ({a:#04x}, {b:#04x}) {} the tables' answer",
                    if joined {
                        "joined but tables say break at"
                    } else {
                        "breaks but tables join at"
                    }
                );
                // And the fast-path-built index answers every query the
                // same way on this input.
                let index = GraphemeIndex::build(&text, text.chars().count());
                for x in 0..=text.chars().count() {
                    assert_eq!(index.is_boundary(x), starts.contains(&x));
                }
                // The public list spelling takes the same GB3 shortcut, so
                // its spans must be the tables' spans: the boundary set as
                // consecutive pairs (the Vec spelling carries the final
                // end-of-text entry, so its windows are exactly the
                // clusters).
                let expected: Vec<(usize, usize)> =
                    starts.windows(2).map(|w| (w[0], w[1])).collect();
                assert_eq!(
                    segmentation_impl::grapheme_bounds(&text),
                    expected,
                    "grapheme_bounds diverged from the tables for ASCII pair ({a:#04x}, {b:#04x})"
                );
            }
        }
    }

    #[test]
    fn char_count_matches_chars_count_over_the_corpus() {
        // The byte pass's answer is the decode's answer, pinned over every
        // corpus shape (the multi-byte entries are the ones a broken
        // continuation-byte mask would miscount).
        for text in boundary_corpus() {
            assert_eq!(char_count(&text), text.chars().count(), "{text:?}");
        }
        // And a deterministic pseudo-random byte soup: mixed ASCII and
        // multi-byte sequences in every alignment, so the mask's
        // auto-vectorized lane boundaries get crossed too.
        let mut state = 0x2545F4914F6CDD1Du64;
        let mut soup = String::new();
        for _ in 0..2000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            soup.push(match state % 7 {
                0..=2 => char::from((state >> 8) as u8 % 128), // ASCII lane
                3 => '\u{0E33}',                               // 2-byte SARA AM
                4 => '\u{4E2D}',                               // 3-byte CJK
                5 => '\u{1F600}',                              // 4-byte emoji
                _ => '\u{0301}',                               // 2-byte combining
            });
        }
        assert_eq!(char_count(&soup), soup.chars().count());
    }

    #[test]
    fn grapheme_index_survives_a_deterministic_soup_sweep() {
        // Pseudo-random mixed-script text (the LCG from char_count's
        // soup test), so the index is checked against the Vec spelling on
        // inputs no hand-written corpus anticipates: every position,
        // every query, plus the hard-cut rule against
        // chunk_impl::grapheme_safe_hard_cut where its preconditions hold.
        use crate::chunk_impl::grapheme_safe_hard_cut;
        let mut state = 0x9E3779B97F4A7C15u64;
        let mut alphabet: Vec<char> = ('a'..='z').collect();
        alphabet.extend([
            '\r',
            '\n',
            ' ',
            '.',
            '0',
            '\u{0E33}',
            '\u{0301}',
            '\u{1F600}',
        ]);
        for _ in 0..40 {
            let mut text = String::new();
            for _ in 0..(state % 200 + 1) as usize {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                text.push(alphabet[(state >> 33) as usize % alphabet.len()]);
            }
            let total = char_count(&text);
            let starts = grapheme_boundary_chars(&text);
            let index = GraphemeIndex::build(&text, total);
            for x in 0..=total {
                assert_eq!(index.is_boundary(x), starts.contains(&x), "{text:?}@{x}");
                assert_eq!(
                    index.last_at_or_before(x),
                    starts.iter().rev().find(|&&g| g <= x).copied().unwrap(),
                    "{text:?}@{x}"
                );
                if x < total {
                    assert_eq!(
                        index.first_after(x),
                        starts.iter().find(|&&g| g > x).copied().unwrap(),
                        "{text:?}@{x}"
                    );
                }
            }
            // The hard-cut rule is grapheme_safe_hard_cut's rule: pin it
            // against the original over a strided (start, limit) window
            // sweep (dense enough to hit every seam class: cluster
            // interiors, tight windows, wide windows: without the full
            // O(total^2) cross product).
            for start in (0..total).step_by(3) {
                for limit in (start..total).step_by(5).chain([total - 1]) {
                    assert_eq!(
                        index.hard_cut(start, limit),
                        grapheme_safe_hard_cut(&starts, start, limit),
                        "{text:?}@({start},{limit})"
                    );
                }
            }
        }
    }

    fn word(text: &str, max_chars: usize) -> String {
        truncate_to_bounds(text, max_chars, Boundary::Word).into_owned()
    }

    fn sentence(text: &str, max_chars: usize) -> String {
        truncate_to_bounds(text, max_chars, Boundary::Sentence).into_owned()
    }

    #[test]
    fn no_op_when_already_within_budget() {
        let text = "short text";
        assert!(matches!(
            truncate_to_bounds(text, text.chars().count(), Boundary::Word),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            truncate_to_bounds(text, 1000, Boundary::Word),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn cuts_at_the_last_word_boundary_and_trims_the_dangling_space() {
        // "cats are cute" word-segments as cats/ /are/ /cute (WB-space
        // segments included); cutting at max_chars=9 lands exactly after
        // the "are" + following-space segment, which trim_end removes.
        assert_eq!(word("cats are cute", 9), "cats are");
        assert_eq!(word("cats are cute", 13), "cats are cute");
        assert_eq!(word("cats are cute", 100), "cats are cute");
    }

    #[test]
    fn falls_back_to_a_hard_cut_when_no_boundary_fits() {
        // A single word far longer than the budget: no word-boundary end is
        // <= max_chars, so the hard-cut fallback applies. The result must
        // never exceed max_chars codepoints.
        let text = "Supercalifragilisticexpialidocious";
        let got = word(text, 10);
        assert_eq!(got.chars().count(), 10);
        assert_eq!(got, &text[..10]);
    }

    #[test]
    fn max_chars_zero_is_empty() {
        assert_eq!(word("hello", 0), "");
        assert_eq!(sentence("hello", 0), "");
    }

    #[test]
    fn empty_input_is_identity() {
        assert!(matches!(
            truncate_to_bounds("", 5, Boundary::Word),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn sentence_boundary_cuts_whole_sentences() {
        let text = "One. Two. Three.";
        // "One. " (5) + "Two. " would be 10, but only a full sentence
        // boundary end counts, so max_chars=8 (mid "Two.") falls back to a
        // hard cut, never exceeding 8 chars; max_chars=10 lands exactly on
        // the "Two." sentence boundary end and keeps the whole thing.
        assert_eq!(sentence(text, 10), "One. Two.");
        assert!(sentence(text, 8).chars().count() <= 8);
    }

    #[test]
    fn never_splits_a_thai_sara_am_combining_cluster() {
        // U+0E33 (SARA AM) combines with the preceding base into one
        // grapheme cluster, but word_bounds scores it as its own
        // word-segment. Budget 1 can't fit the 2-codepoint cluster at all,
        // so the correct, cluster-safe answer is empty; a codepoint-only
        // fallback would instead silently mangle the cluster by keeping
        // just its base character.
        let text = "0\u{0E33}";
        assert_eq!(word(text, 1), "");
        // Budget 2 fits the whole cluster.
        assert_eq!(word(text, 2), text);
    }

    #[test]
    fn hard_cut_fallback_backs_off_rather_than_splitting_a_combining_accent() {
        // "ab" + COMBINING ACUTE ACCENT + "cd", no spaces: word_bounds
        // treats it as one long word-segment (no boundary end <= 2), so
        // the hard-cut fallback applies, and must land on a grapheme
        // boundary (0 or 1, since "b́" is one cluster spanning chars
        // 1-3), never splitting the accent from "b". The safe answer at
        // max_chars=2 is "a" (char 1 is inside the b+accent cluster).
        let text = "ab\u{0301}cd";
        assert_eq!(word(text, 2), "a");
        // A budget landing exactly on a cluster boundary still works.
        assert_eq!(word(text, 3), "ab\u{0301}");
    }

    #[test]
    fn never_splits_a_zwj_emoji_sequence() {
        // WOMAN + ZWJ + MICROSCOPE is one grapheme cluster (4 codepoints);
        // word_bounds may or may not agree, but the cluster must never be
        // split regardless. A tight budget backs off to before it.
        let text = "hi \u{1f469}\u{200d}\u{1f52c} there".to_string();
        for max_chars in 0..=text.chars().count() {
            let got = word(&text, max_chars);
            assert!(
                got.chars().count() <= max_chars,
                "exceeded budget for {max_chars}: {got:?}"
            );
            // The cluster is 3 codepoints wide as a `char` count (surrogate
            // pairs aren't a Rust `char` concern); if it appears at all in
            // `got`, it must appear whole (never just the ZWJ or just one
            // endpoint).
            let has_zwj = got.contains('\u{200d}');
            let has_woman = got.contains('\u{1f469}');
            let has_scope = got.contains('\u{1f52c}');
            assert_eq!(
                has_zwj,
                has_woman && has_scope,
                "ZWJ sequence split for max_chars={max_chars}: {got:?}"
            );
        }
    }

    #[test]
    fn never_splits_a_regional_indicator_flag_pair() {
        // Two regional-indicator codepoints (e.g. the US flag) are one
        // grapheme cluster; a budget landing between them must back off.
        let text = "a\u{1f1fa}\u{1f1f8}b";
        for max_chars in 0..=text.chars().count() {
            let got = word(text, max_chars);
            let has_first = got.contains('\u{1f1fa}');
            let has_second = got.contains('\u{1f1f8}');
            assert_eq!(
                has_first, has_second,
                "regional-indicator pair split for max_chars={max_chars}: {got:?}"
            );
        }
    }

    #[test]
    fn never_exceeds_max_chars_over_a_battery() {
        let cases = [
            "",
            "a",
            "hello world",
            "One. Two. Three.",
            "supercalifragilistic",
        ];
        for text in cases {
            for max_chars in 0..=text.chars().count() + 2 {
                for boundary in [Boundary::Word, Boundary::Sentence] {
                    let got = truncate_to_bounds(text, max_chars, boundary);
                    assert!(
                        got.chars().count() <= max_chars,
                        "exceeded max_chars={max_chars} for {text:?}/{boundary:?}: {got:?}"
                    );
                }
            }
        }
    }

    fn ellipsis(text: &str, max_chars: usize) -> String {
        truncate_ellipsis(text, max_chars).into_owned()
    }

    #[test]
    fn ellipsis_no_op_when_already_within_budget() {
        let text = "short text";
        assert!(matches!(
            truncate_ellipsis(text, text.chars().count()),
            Cow::Borrowed(_)
        ));
        assert!(matches!(truncate_ellipsis(text, 1000), Cow::Borrowed(_)));
        assert!(matches!(truncate_ellipsis("", 0), Cow::Borrowed(_)));
    }

    #[test]
    fn ellipsis_cuts_to_exact_bound_plus_marker() {
        // The ta_sync column-bound shape: kept prefix of max_chars - 1 plus
        // U+2026, stored length exactly the bound on plain text.
        assert_eq!(ellipsis("hello world", 6), "hello\u{2026}");
        assert_eq!(ellipsis("hello world", 11), "hello world");
        assert_eq!(ellipsis("abcdef", 1), "\u{2026}");
    }

    #[test]
    fn ellipsis_max_chars_zero_is_empty() {
        // Not "…": the marker alone would exceed a zero bound.
        assert_eq!(ellipsis("hello", 0), "");
    }

    #[test]
    fn ellipsis_does_not_trim_trailing_whitespace() {
        // Positional cut, not semantic: spaces survive, then the marker.
        assert_eq!(ellipsis("abc   def", 5), "abc \u{2026}");
    }

    #[test]
    fn ellipsis_backs_off_a_combining_cluster() {
        // "ab" + COMBINING ACUTE + "cd": budget 3 (prefix 2) lands inside
        // the b+accent cluster, so the cut snaps back to "a".
        assert_eq!(ellipsis("ab\u{0301}cd", 3), "a\u{2026}");
        assert_eq!(ellipsis("ab\u{0301}cd", 4), "ab\u{0301}\u{2026}");
    }

    #[test]
    fn ellipsis_never_splits_a_zwj_sequence_or_flag() {
        let text = "hi \u{1f469}\u{200d}\u{1f52c} there";
        for max_chars in 0..=text.chars().count() + 2 {
            let got = ellipsis(text, max_chars);
            assert!(
                got.chars().count() <= max_chars,
                "exceeded {max_chars}: {got:?}"
            );
            // Marker excluded, the kept prefix must hold whole clusters.
            let kept = got.strip_suffix('\u{2026}').unwrap_or(&got);
            let has_zwj = kept.contains('\u{200d}');
            let has_woman = kept.contains('\u{1f469}');
            let has_scope = kept.contains('\u{1f52c}');
            assert_eq!(
                has_zwj,
                has_woman && has_scope,
                "ZWJ sequence split for max_chars={max_chars}: {got:?}"
            );
        }
        let flag = "a\u{1f1fa}\u{1f1f8}b";
        for max_chars in 0..=flag.chars().count() {
            let got = ellipsis(flag, max_chars);
            assert!(got.chars().count() <= max_chars);
            let kept = got.strip_suffix('\u{2026}').unwrap_or(&got);
            assert_eq!(
                kept.contains('\u{1f1fa}'),
                kept.contains('\u{1f1f8}'),
                "flag split for max_chars={max_chars}: {got:?}"
            );
        }
    }

    #[test]
    fn ellipsis_never_exceeds_max_chars_over_a_battery() {
        let cases = [
            "",
            "a",
            "hello world",
            "caf\u{e9} \u{1f600}",
            "\u{2026}\u{2026}\u{2026}",
        ];
        for text in cases {
            for max_chars in 0..=text.chars().count() + 2 {
                let got = ellipsis(text, max_chars);
                assert!(
                    got.chars().count() <= max_chars,
                    "exceeded max_chars={max_chars} for {text:?}: {got:?}"
                );
                // Either untouched, or cut with the marker at the end (the
                // kept prefix may itself contain U+2026; only the suffix
                // is pinned here).
                if got != text {
                    assert!(
                        max_chars == 0 || got.ends_with('\u{2026}'),
                        "marker shape wrong for {text:?}/{max_chars}: {got:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn ascii_bytes_are_never_wb4_extend_format_or_zwj() {
        // Exhaustively prove the ASCII fast-slice precondition for
        // `Boundary::Word`: no ASCII byte is WB4 (`Extend | Format | ZWJ`),
        // because `"$" + c + "$"` always segments into three separate bounds
        // (WB4 would glue `c` onto the leading `"$"`).
        for b in 0u8..128 {
            let text = format!("${}$", b as char);
            assert_eq!(
                segmentation_impl::word_bounds(&text),
                [(0, 1), (1, 2), (2, 3)],
                "ASCII byte {b:#04x} attached to '$' in word_bounds"
            );
        }
    }

    #[test]
    fn ascii_sentence_break_set_is_exhaustively_cr_lf_dot_bang_question() {
        // Exhaustively prove the ASCII fast-exit precondition for
        // `Boundary::Sentence`: among all 128 ASCII bytes, only `\r`, `\n`,
        // `.`, `!`, `?` can induce an interior sentence break before a
        // following sentence.
        for b in 0u8..128 {
            let ch = b as char;
            let text = format!("foo{ch} Bar");
            let can_break = matches!(b, b'\r' | b'\n' | b'.' | b'!' | b'?');
            let bounds = segmentation_impl::sentence_bounds(&text);
            assert_eq!(
                bounds.len() > 1,
                can_break,
                "ASCII byte {b:#04x} ({ch:?}) sentence_bounds={bounds:?}"
            );
        }
    }

    #[test]
    fn prefix_truncate_matches_full_segmentation_oracle() {
        // Naive full-text reference oracle: computes whole-text word/sentence
        // bounds and intersects with grapheme boundaries.
        fn oracle(text: &str, max_chars: usize, boundary: Boundary) -> String {
            if text.chars().count() <= max_chars {
                return text.to_string();
            }
            let (grapheme_starts, byte_starts) =
                grapheme_boundary_offsets_within(text, max_chars, BudgetUnit::Chars);
            let bounds = match boundary {
                Boundary::Word => segmentation_impl::word_bounds(text),
                Boundary::Sentence => segmentation_impl::sentence_bounds(text),
            };
            let ends = cluster_safe_ends(&bounds, &grapheme_starts);
            let hi = ends.partition_point(|&end| end <= max_chars);
            let cut_chars = if hi > 0 {
                ends[hi - 1]
            } else {
                *grapheme_starts.last().unwrap()
            };
            let cut_idx = grapheme_starts.partition_point(|&g| g < cut_chars);
            trim_end_grapheme_safe(&text[..byte_starts[cut_idx]]).to_string()
        }

        let mut cases = boundary_corpus();
        cases.extend([
            String::new(),
            "can't stop won't stop".to_string(),
            "3.14 and 1,234.56".to_string(),
            "etc. and so on. Next!".to_string(),
            "a'\u{0301}b c'\u{0301}d".to_string(),
            "a\u{00AD}b c".to_string(),
            "He said \"stop.\" Now go.".to_string(),
            "a ".repeat(40),
            "a".repeat(40),
            "\u{0600}\u{00A0}bbbb".to_string(),
            "hi \u{1f469}\u{200d}\u{1f52c} there".to_string(),
        ]);

        for text in &cases {
            let total = text.chars().count();
            for max_chars in 0..=total + 2 {
                for boundary in [Boundary::Word, Boundary::Sentence] {
                    assert_eq!(
                        truncate_to_bounds(text, max_chars, boundary).as_ref(),
                        oracle(text, max_chars, boundary),
                        "oracle mismatch for {text:?} max_chars={max_chars} boundary={boundary:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn grapheme_bounds_preserves_clusters_and_identity() {
        let text = "short";
        assert!(matches!(
            truncate_to_grapheme_bounds(text, 5),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            truncate_to_grapheme_bounds(text, 100),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            truncate_to_grapheme_bounds("", 0),
            Cow::Borrowed(_)
        ));
        assert_eq!(truncate_to_grapheme_bounds("hello", 0), "");
        // Positional hard cut: cuts inside words and keeps trailing whitespace.
        assert_eq!(truncate_to_grapheme_bounds("cats are cute", 6), "cats a");
        assert_eq!(truncate_to_grapheme_bounds("abc   def", 5), "abc  ");
        // Combining marks, Thai SARA AM, ZWJ emoji, regional-indicator flags.
        assert_eq!(truncate_to_grapheme_bounds("ab\u{0301}cd", 2), "a");
        assert_eq!(truncate_to_grapheme_bounds("ab\u{0301}cd", 3), "ab\u{0301}");
        assert_eq!(truncate_to_grapheme_bounds("0\u{0E33}x", 1), "");
        assert_eq!(truncate_to_grapheme_bounds("0\u{0E33}x", 2), "0\u{0E33}");
        let zwj = "hi \u{1f469}\u{200d}\u{1f52c} there";
        for max_chars in 0..=zwj.chars().count() {
            let got = truncate_to_grapheme_bounds(zwj, max_chars);
            assert!(got.chars().count() <= max_chars);
            assert_eq!(
                got.contains('\u{200d}'),
                got.contains('\u{1f469}') && got.contains('\u{1f52c}'),
                "ZWJ split at max_chars={max_chars}: {got:?}"
            );
        }
        let flag = "a\u{1f1fa}\u{1f1f8}b";
        for max_chars in 0..=flag.chars().count() {
            let got = truncate_to_grapheme_bounds(flag, max_chars);
            assert!(got.chars().count() <= max_chars);
            assert_eq!(
                got.contains('\u{1f1fa}'),
                got.contains('\u{1f1f8}'),
                "flag split at max_chars={max_chars}: {got:?}"
            );
        }
    }

    #[test]
    fn suffix_truncate_edge_vectors() {
        let word = |t: &str, n: usize| truncate_suffix_to_bounds(t, n, Boundary::Word).into_owned();
        let sent =
            |t: &str, n: usize| truncate_suffix_to_bounds(t, n, Boundary::Sentence).into_owned();
        let graph = |t: &str, n: usize| truncate_suffix_to_grapheme_bounds(t, n).into_owned();

        // Identity & zero budget.
        assert!(matches!(
            truncate_suffix_to_bounds("", 0, Boundary::Word),
            Cow::Borrowed("")
        ));
        assert!(matches!(
            truncate_suffix_to_bounds("", 5, Boundary::Word),
            Cow::Borrowed("")
        ));
        assert!(matches!(
            truncate_suffix_to_grapheme_bounds("", 0),
            Cow::Borrowed("")
        ));
        assert!(matches!(
            truncate_suffix_to_bounds("short", 5, Boundary::Word),
            Cow::Borrowed("short")
        ));
        assert!(matches!(
            truncate_suffix_to_bounds("short", 100, Boundary::Sentence),
            Cow::Borrowed("short")
        ));
        assert!(matches!(
            truncate_suffix_to_grapheme_bounds("caf\u{00e9}", 4),
            Cow::Borrowed("caf\u{00e9}")
        ));
        assert_eq!(word("hello", 0), "");
        assert_eq!(sent("hello", 0), "");
        assert_eq!(graph("hello", 0), "");

        // Core word-boundary vectors.
        assert_eq!(word("cats are cute", 3), "ute");
        assert_eq!(word("cats are cute", 4), "cute");
        assert_eq!(word("cats are cute", 5), "cute");
        assert_eq!(word("cats are cute", 9), "are cute");
        assert_eq!(word("Supercalifragilistic\n", 10), "agilistic\n");
        assert_eq!(word("hello, world!", 5), "!");
        assert_eq!(word("don't stop", 8), "stop");

        // Combining marks, Thai SARA AM, GB9b Prepend, space+combining.
        assert_eq!(word("a \u{0301}hi", 4), " \u{0301}hi");
        assert_eq!(word("ab\u{0301}cd", 3), "cd");
        assert_eq!(word("ab\u{0301}cd", 4), "b\u{0301}cd");
        assert_eq!(graph("ab\u{0301}cd", 3), "cd");
        assert_eq!(graph("ab\u{0301}cd", 4), "b\u{0301}cd");
        assert_eq!(word("0\u{0E33}x", 2), "x");
        assert_eq!(graph("0\u{0E33}x", 2), "x");
        assert_eq!(word("x\u{0600}\u{00A0}", 2), "\u{0600}\u{00A0}");

        // Regional indicators (including odd vs even runs).
        let us = "\u{1F1FA}\u{1F1F8}";
        assert_eq!(word(us, 1), "");
        assert_eq!(graph(us, 1), "");
        let odd_ri = "\u{1F1FA}".repeat(101);
        let even_ri = "\u{1F1FA}".repeat(102);
        assert_eq!(word(&odd_ri, 2), "\u{1F1FA}");
        assert_eq!(graph(&odd_ri, 2), "\u{1F1FA}");
        assert_eq!(word(&even_ri, 2), "\u{1F1FA}\u{1F1FA}");
        assert_eq!(graph(&even_ri, 2), "\u{1F1FA}\u{1F1FA}");

        // ZWJ emoji sequence.
        let zwj = "a \u{1F469}\u{200D}\u{1F52C}";
        assert_eq!(word(zwj, 2), "");
        assert_eq!(graph(zwj, 2), "");
        assert_eq!(word(zwj, 3), "\u{1F469}\u{200D}\u{1F52C}");
        assert_eq!(graph(zwj, 3), "\u{1F469}\u{200D}\u{1F52C}");

        // CJK & Katakana.
        assert_eq!(
            word("\u{4E2D}\u{6587}\u{6D4B}\u{8BD5}", 2),
            "\u{6D4B}\u{8BD5}"
        );
        assert_eq!(
            word(
                "\u{30AB}\u{30BF}\u{30AB}\u{30CA} \u{30C6}\u{30B9}\u{30C8}",
                4
            ),
            "\u{30C6}\u{30B9}\u{30C8}"
        );

        // All-whitespace: trimmed in word/sentence, preserved in grapheme.
        assert_eq!(word("     ", 3), "");
        assert_eq!(sent("     ", 3), "");
        assert_eq!(graph("     ", 3), "   ");

        // CRLF (GB3).
        assert_eq!(graph("a\r\n", 1), "");
        assert_eq!(graph("a\r\n", 2), "\r\n");
        assert_eq!(graph("a\r\nb", 2), "b");
        assert_eq!(word("a\r\nb", 2), "b");
        assert_eq!(word("foo\r\n", 1), "");
        assert_eq!(word("foo\r\n", 3), "o\r\n");

        // Sentence mode.
        assert_eq!(sent("One. Two. Three.", 12), "Two. Three.");
        assert_eq!(sent("One. Two. Three.", 10), "Three.");
        assert_eq!(sent("One. Two. Three.", 5), "hree.");
    }

    #[test]
    fn suffix_truncate_matches_full_segmentation_oracle() {
        // Independent naive full-text reference oracle for suffix truncation:
        // computes all grapheme boundaries `(char_idx, byte_idx)`, full-text
        // word/sentence bounds, and the last non-whitespace cluster end.
        fn oracle(text: &str, max_chars: usize, boundary: Boundary) -> String {
            let total = text.chars().count();
            if total <= max_chars {
                return text.to_string();
            }
            if max_chars == 0 {
                return String::new();
            }
            let min_start = total - max_chars;
            let mut grapheme_starts = Vec::new();
            let mut byte_starts = Vec::new();
            let mut last_non_ws_end = 0usize;
            let mut char_idx = 0usize;
            let mut byte_idx = 0usize;
            for cluster in text.graphemes(true) {
                let next_chars = char_idx + cluster.chars().count();
                grapheme_starts.push(char_idx);
                byte_starts.push(byte_idx);
                if !cluster.chars().all(char::is_whitespace) {
                    last_non_ws_end = next_chars;
                }
                char_idx = next_chars;
                byte_idx += cluster.len();
            }
            grapheme_starts.push(total);
            byte_starts.push(text.len());

            let bounds = match boundary {
                Boundary::Word => segmentation_impl::word_bounds(text),
                Boundary::Sentence => segmentation_impl::sentence_bounds(text),
            };
            let cut_chars = bounds
                .iter()
                .map(|&(start, _)| start)
                .find(|&start| {
                    start >= min_start
                        && start < last_non_ws_end
                        && grapheme_starts.binary_search(&start).is_ok()
                })
                .unwrap_or_else(|| {
                    let idx = grapheme_starts.partition_point(|&g| g < min_start);
                    grapheme_starts[idx]
                });
            let cut_idx = grapheme_starts.binary_search(&cut_chars).unwrap();
            trim_start_grapheme_safe(&text[byte_starts[cut_idx]..]).to_string()
        }

        fn grapheme_oracle(text: &str, max_chars: usize) -> String {
            let total = text.chars().count();
            if total <= max_chars {
                return text.to_string();
            }
            if max_chars == 0 {
                return String::new();
            }
            let min_start = total - max_chars;
            let mut char_idx = 0usize;
            let mut byte_idx = 0usize;
            for cluster in text.graphemes(true) {
                if char_idx >= min_start {
                    return text[byte_idx..].to_string();
                }
                char_idx += cluster.chars().count();
                byte_idx += cluster.len();
            }
            String::new()
        }

        let mut cases = boundary_corpus();
        cases.extend([
            String::new(),
            "can't stop won't stop".to_string(),
            "don't stop".to_string(),
            "3.14 and 1,234.56; foo:bar_baz".to_string(),
            "etc. and so on. Next!".to_string(),
            "e.g.       lowercase still same sentence. Next.".to_string(),
            "a.  \" (  b. Next.".to_string(),
            "Supercalifragilistic\n".to_string(),
            "hello, world!".to_string(),
            "a \u{0301}hi".to_string(),
            "a'\u{0301}b c'\u{0301}d".to_string(),
            "a\u{00AD}b c".to_string(),
            "He said \"stop.\" Now go.".to_string(),
            "a ".repeat(40),
            " ".repeat(10),
            "a\x0b\x0c\t\r\n b".to_string(),
            "foo   ".to_string(),
            "   bar".to_string(),
            "x\u{0600}\u{00A0}bbbb".to_string(),
            "x\u{0600}\u{00A0}".to_string(),
            "x\u{00A0}\u{0301}hi".to_string(),
            "hi \u{1f469}\u{200d}\u{1f52c} there".to_string(),
            "a \u{1f469}\u{200d}\u{1f52c}".to_string(),
            "\u{1F1FA}".repeat(15),
            "\u{1F1FA}".repeat(16),
            "\u{30AB}\u{30BF}\u{30AB}\u{30CA} \u{30C6}\u{30B9}\u{30C8}".to_string(),
        ]);

        for text in &cases {
            let total = text.chars().count();
            let total_graphemes = text.graphemes(true).count();
            for max_chars in 0..=total + 2 {
                for boundary in [Boundary::Word, Boundary::Sentence] {
                    let res = truncate_suffix_to_bounds(text, max_chars, boundary);
                    let got = res.as_ref();
                    assert_eq!(
                        matches!(res, Cow::Borrowed(_)),
                        total <= max_chars,
                        "Borrowed invariant for {text:?} max_chars={max_chars} boundary={boundary:?}"
                    );
                    assert_eq!(
                        got,
                        oracle(text, max_chars, boundary),
                        "oracle mismatch for {text:?} max_chars={max_chars} boundary={boundary:?}"
                    );
                    assert!(got.chars().count() <= max_chars);
                    assert!(text.ends_with(got));
                    if !got.is_empty() {
                        let prefix = &text[..text.len() - got.len()];
                        assert_eq!(
                            prefix.graphemes(true).count() + got.graphemes(true).count(),
                            total_graphemes,
                            "cluster additivity failed for {text:?} max_chars={max_chars} boundary={boundary:?}: {got:?}"
                        );
                    }
                }
                let gres = truncate_suffix_to_grapheme_bounds(text, max_chars);
                let ggot = gres.as_ref();
                assert_eq!(matches!(gres, Cow::Borrowed(_)), total <= max_chars);
                assert_eq!(
                    ggot,
                    grapheme_oracle(text, max_chars),
                    "grapheme oracle mismatch for {text:?} max_chars={max_chars}"
                );
                assert!(ggot.chars().count() <= max_chars);
                assert!(text.ends_with(ggot));
                if !ggot.is_empty() {
                    let prefix = &text[..text.len() - ggot.len()];
                    assert_eq!(
                        prefix.graphemes(true).count() + ggot.graphemes(true).count(),
                        total_graphemes,
                        "grapheme cluster additivity failed for {text:?} max_chars={max_chars}: {ggot:?}"
                    );
                }
            }
        }
    }

    fn byte_truncate(text: &str, max_bytes: usize, boundary: Boundary, ellipsis: &str) -> String {
        truncate_to_bytes(text, max_bytes, boundary, ellipsis).into_owned()
    }

    fn grapheme_byte_truncate(text: &str, max_bytes: usize, ellipsis: &str) -> String {
        truncate_to_grapheme_bytes(text, max_bytes, ellipsis).into_owned()
    }

    #[test]
    fn byte_budget_counts_bytes_not_codepoints() {
        // Two CJK codepoints are six UTF-8 bytes: a five-byte budget is
        // not the identity even though the text is only two codepoints.
        let text = "\u{4E2D}\u{6587}";
        assert_eq!(text.len(), 6);
        assert!(matches!(
            truncate_to_grapheme_bytes(text, 6, ""),
            Cow::Borrowed(_)
        ));
        assert_eq!(grapheme_byte_truncate(text, 5, ""), "\u{4E2D}");
        assert_eq!(grapheme_byte_truncate(text, 2, ""), "");
    }

    #[test]
    fn byte_budget_marker_edges_are_total() {
        let text = "abcdef";
        // The marker fits exactly: it is the whole answer.
        assert_eq!(byte_truncate(text, 3, Boundary::Word, "..."), "...");
        // The marker alone is over budget: total, like truncate_ellipsis(s, 0).
        assert_eq!(byte_truncate(text, 2, Boundary::Word, "..."), "");
        assert_eq!(grapheme_byte_truncate(text, 1, "..."), "");
        // Identity wins over an oversized marker: no truncation happens.
        assert!(matches!(
            truncate_to_bytes(text, 6, Boundary::Word, "...."),
            Cow::Borrowed(_)
        ));
        // Otherwise the marker is appended verbatim after the byte budget.
        assert_eq!(grapheme_byte_truncate(text, 4, "\u{2026}"), "a\u{2026}");
        assert_eq!(grapheme_byte_truncate(text, 5, "\u{0301}"), "abc\u{0301}");
    }

    #[test]
    fn byte_budget_word_and_sentence_trim_but_grapheme_does_not() {
        assert_eq!(
            byte_truncate("cats are cute", 9, Boundary::Word, ""),
            "cats are"
        );
        assert_eq!(
            byte_truncate("One. Two. Three.", 10, Boundary::Sentence, ""),
            "One. Two."
        );
        // Grapheme mode is positional: trailing whitespace stays.
        assert_eq!(grapheme_byte_truncate("abc   def", 5, ""), "abc  ");
        // Word mode trims the dangling separator the cut landed after.
        assert_eq!(byte_truncate("abc   def", 5, Boundary::Word, ""), "abc");
    }

    #[test]
    fn byte_budget_never_splits_a_cluster_or_exceeds_it() {
        // Thai SARA AM is one two-codepoint, four-byte cluster: a three-byte
        // budget cannot hold it, so the answer is empty rather than "0".
        assert_eq!(grapheme_byte_truncate("0\u{0E33}", 3, ""), "");
        assert_eq!(grapheme_byte_truncate("0\u{0E33}", 4, ""), "0\u{0E33}");
        // A combining accent extends "b" to three bytes: back off to "a".
        assert_eq!(grapheme_byte_truncate("ab\u{0301}cd", 2, ""), "a");
        // A flag pair is eight bytes: four cannot split it.
        let flag = "\u{1F1FA}\u{1F1F8}";
        assert_eq!(flag.len(), 8);
        assert_eq!(grapheme_byte_truncate(flag, 4, ""), "");
        assert_eq!(grapheme_byte_truncate(flag, 7, ""), "");
        assert_eq!(grapheme_byte_truncate(flag, 8, ""), flag);
        // CRLF is one cluster on the pure-ASCII path too.
        assert_eq!(grapheme_byte_truncate("a\r\nb", 2, ""), "a");
        assert_eq!(grapheme_byte_truncate("a\r\nb", 3, ""), "a\r\n");
        // The ASCII shortcut reads the byte at the budget too: a combining
        // mark starting there joins the preceding base, so the cut backs off.
        assert_eq!(grapheme_byte_truncate("a\u{0301}b", 1, ""), "");
        assert_eq!(grapheme_byte_truncate("a\u{0301}b", 3, ""), "a\u{0301}");
        for text in [
            "0\u{0E33}abc",
            "a\u{0301}b c",
            "\u{1F1FA}\u{1F1F8}x",
            "a\r\nb",
        ] {
            for max_bytes in 0..=text.len() + 2 {
                let got = grapheme_byte_truncate(text, max_bytes, "");
                assert!(got.len() <= max_bytes, "{text:?}@{max_bytes}: {got:?}");
                assert!(text.starts_with(&got), "{text:?}@{max_bytes}: {got:?}");
            }
        }
    }

    #[test]
    fn byte_truncate_matches_the_full_segmentation_oracle() {
        // Naive full-text reference: whole-text word/sentence bounds
        // intersected with whole-text grapheme boundaries, filtered by the
        // byte budget. The implementation walks only the fitting prefix, so
        // this is a genuine differential over the same contract.
        fn oracle(text: &str, max_bytes: usize, ellipsis: &str, mode: PrefixMode) -> String {
            if text.len() <= max_bytes {
                return text.to_string();
            }
            if ellipsis.len() > max_bytes {
                return String::new();
            }
            let budget = max_bytes - ellipsis.len();
            let char_starts = grapheme_boundary_chars(text);
            let byte_starts: Vec<usize> = text
                .grapheme_indices(true)
                .map(|(byte, _)| byte)
                .chain(std::iter::once(text.len()))
                .collect();
            let fitting = byte_starts.partition_point(|&byte| byte <= budget);
            let last_cp = char_starts[fitting - 1];
            let (cut_byte, trim) = match mode {
                PrefixMode::Grapheme => (byte_starts[fitting - 1], false),
                PrefixMode::Bounded(boundary) => {
                    let bounds = match boundary {
                        Boundary::Word => segmentation_impl::word_bounds(text),
                        Boundary::Sentence => segmentation_impl::sentence_bounds(text),
                    };
                    let ends = cluster_safe_ends(&bounds, &char_starts);
                    let hi = ends.partition_point(|&end| end <= last_cp);
                    let cut_cp = if hi > 0 { ends[hi - 1] } else { last_cp };
                    let index = char_starts.partition_point(|&cp| cp < cut_cp);
                    (byte_starts[index], true)
                }
            };
            let kept = if trim {
                trim_end_grapheme_safe(&text[..cut_byte])
            } else {
                &text[..cut_byte]
            };
            format!("{kept}{ellipsis}")
        }

        let mut cases = boundary_corpus();
        cases.extend([
            String::new(),
            "a".repeat(40),
            "a ".repeat(40),
            "\u{4E2D}\u{6587}\u{6587}\u{672C}".to_string(),
            "hi \u{1F469}\u{200D}\u{1F52C} there".to_string(),
            "\u{0600}\u{00A0}bbbb".to_string(),
        ]);
        for text in &cases {
            for max_bytes in 0..=text.len() + 3 {
                for ellipsis in ["", "\u{2026}", "..", "...."] {
                    for boundary in [Boundary::Word, Boundary::Sentence] {
                        let mode = PrefixMode::Bounded(boundary);
                        assert_eq!(
                            byte_truncate(text, max_bytes, boundary, ellipsis),
                            oracle(text, max_bytes, ellipsis, mode),
                            "oracle mismatch for {text:?} max_bytes={max_bytes} ellipsis={ellipsis:?} boundary={boundary:?}"
                        );
                    }
                    assert_eq!(
                        grapheme_byte_truncate(text, max_bytes, ellipsis),
                        oracle(text, max_bytes, ellipsis, PrefixMode::Grapheme),
                        "grapheme oracle mismatch for {text:?} max_bytes={max_bytes} ellipsis={ellipsis:?}"
                    );
                }
            }
        }
    }
}

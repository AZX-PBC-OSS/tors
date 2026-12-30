//! UAX #29 text segmentation, the pure-Rust core of `tors.grapheme_count`,
//! `tors.grapheme_bounds`, `tors.word_bounds`, `tors.sentence_bounds`, plus the count spellings of
//! those two list surfaces, `tors.word_count` and `tors.sentence_count`, via
//! the `unicode-segmentation` crate (1.14.0, Unicode 18.0.0 tables): extended
//! grapheme clusters (rules GB1-GB999), word boundaries (rules WB1-WB999),
//! and sentence boundaries (rules SB1-SB999). The stdlib has no equivalent
//! for any of the three; the sentence rules are the same stdlib gap filled
//! by the same crate, and the gap is the point of this surface.
//!
//! There is no stdlib oracle to parity-pin against, so the pins are
//! hand-derived. The Python-side contract gate (tests/test_segmentation.py)
//! pins the grapheme/word table of the tricky cases (ZWJ emoji sequences,
//! combining-mark chains, CRLF as one cluster, regional-indicator pairing,
//! Hangul jamo) plus structural properties over hypothesis text: monotonic,
//! covering, round-tripping, and the additivity of grapheme counts over word
//! segments wherever that holds (all text except the codepoints where the
//! normative property files split the two segmenters: the GB9b Prepend marks,
//! the SARA AM spacing marks, and the Indic prepend and letter signs). The
//! sentence side is pinned here, in this module's tests, as a battery whose
//! every row was derived from its cited UAX #29 rule before running, then
//! verified against the crate, plus the same structural properties (monotonic,
//! covering, round-tripping) over mixed non-ASCII text.
//!
//! One known sentence presentation quirk, verified against the rules and
//! pinned by the tests: per SB9-SB11 the boundary after a terminator only
//! lands after the terminator's trailing Close* Sp* (SB9/SB10 keep the
//! closing punctuation and spaces attached, SB11 then breaks), so trailing
//! spaces after a sentence terminator belong to the preceding sentence:
//! "One. Two." segments as "One. " + "Two.", the first sentence carrying
//! the inter-sentence space. Callers wanting trimmed sentences must strip
//! their own ends; this function reports what UAX #29 says the boundary is.
//!
//! The offsets are Python str indices (codepoints), not Rust byte offsets:
//! `grapheme_bounds`, `word_bounds`, and `sentence_bounds` each convert the
//! segment byte spans to codepoint spans so Python `text[start:end]` is the
//! segment. Slicing a non-ASCII text with byte offsets would silently
//! mis-segment for every Python caller.
//!
//! Pure Rust, no pyo3 types: the pyo3 wrapper in `src/py/segmentation.rs`
//! adds only the argument borrow and the return marshalling. That marshalling
//! is documented in the crate GIL model and docs/performance.md: the full
//! bounds list is built through the shared GIL-yielding `slice_to_list`
//! helper (the `grapheme_bounds` precedent), which releases the GIL roughly
//! every 7 ms on large lists, and the count spellings return a single int
//! with no marshalling class at all. `tors.word_bounds_iter` (the
//! pyo3 iterator in `src/py/segmentation.rs`) drives this
//! function under one detach at construction and yields the same sequence with
//! µs-scale GIL holds per item, pinned to sequence-parity with the list API by
//! tests/test_segmentation.py, with its GIL band pinned by
//! tests/test_gil_release.py (worst gap 15.4ms at 12 MiB, inside the
//! suite's shared budgets). What the iterator removes is retention, not GIL
//! release: it never materializes the Python tuple list (12 MiB of prose is
//! 3.67M spans, hundreds of MB of Python tuples on top of the ~59 MB native
//! bounds vector it does retain) and CPython never frees one on the caller's
//! thread in a teardown pass. The list API stays for small inputs and batch
//! work. The sentence surface reuses the detached-core/list/iterator shape:
//! the pyo3 layer exposes `tors.sentence_bounds` (list) and
//! `tors.sentence_bounds_iter` (streaming, the same sequence), both driving
//! `sentence_bounds` below, one core shared by both spellings. Its list keeps
//! plain `Vec` marshalling rather than `slice_to_list`: sentences are far
//! sparser than words in prose, so the list API's GIL residue is
//! proportionally smaller, but the iterator exists for symmetry
//! and the same whole-file case. The count spellings (`tors.word_count`,
//! `tors.sentence_count`, driven by the cores below) close the memory
//! story at the other end of the same families: counting is the common
//! question, and the count cores answer it in O(1) memory with a single
//! int return. No per-item marshalling exists, so there is no
//! iterator/count split to ship and no GIL residue to budget; the pyo3
//! layer detaches once and returns a number.

use unicode_segmentation::UnicodeSegmentation;

/// Whether byte/codepoint offset `pos` is a grapheme-cluster boundary in pure
/// ASCII text. GB3 (`\r\n`) is the only multi-codepoint grapheme cluster in
/// ASCII, so every position is a boundary except between `\r` and `\n`.
///
/// Caller must pass `pos <= bytes.len()`; larger indices panic.
///
/// Shared by the whole-ASCII fast paths in this module and in
/// [`crate::truncate_impl`], so the GB3 answer is written once: the
/// exhaustive ASCII pair oracle in `truncate_impl`'s tests pins it against
/// the `unicode-segmentation` tables for every ordered pair of ASCII bytes.
#[inline]
pub(crate) fn is_ascii_grapheme_boundary(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || pos == bytes.len() || !(bytes[pos - 1] == b'\r' && bytes[pos] == b'\n')
}

/// The codepoint length of one UAX #29 segment or cluster: a one-byte
/// segment is exactly one codepoint, so single-byte ASCII segments inside mixed
/// text skip the decode walk `chars().count()` would make. One pass over
/// the segment, so accumulating it across a whole text stays O(text).
#[inline]
pub(crate) fn codepoint_len(segment: &str) -> usize {
    if segment.len() == 1 {
        1
    } else {
        segment.chars().count()
    }
}

/// The number of extended grapheme clusters in `text` (UAX #29 GB1-GB999,
/// `is_extended=true`, the only spelling anyone means by "grapheme"
/// post-Unicode 11).
pub fn grapheme_count(text: &str) -> usize {
    text.graphemes(true).count()
}

/// The extended grapheme clusters of `text` (UAX #29 GB1-GB999,
/// `is_extended=true`, the same tables [`grapheme_count`] counts) as
/// `(start, end)` pairs in Python str index (codepoint) units, the same
/// convention as [`word_bounds`] and [`sentence_bounds`]: Python
/// `text[start:end]` is the cluster, the bounds cover [0, codepoint_len)
/// contiguously, and joining the slices reproduces the input. The list has one
/// entry per cluster, so `grapheme_bounds(text).len() == grapheme_count(text)` for
/// every input.
///
/// Pure-ASCII text takes the GB3 shortcut (one byte per codepoint, only `\r\n`
/// joins) and reserves `bytes.len()` directly because the cluster count is
/// bounded in `[bytes.len() / 2, bytes.len()]`, avoiding exponential growth
/// overshoot. At whole-file sizes the bounds vector's own writes dominate the
/// call, so the `prose` and `crlf` `grapheme_bounds` cells in `benches/text.rs`
/// are the throughput reference.
///
/// Every other text walks `text.graphemes(true)` and accumulates each cluster's
/// codepoint length in one pass (each codepoint is counted once across all
/// clusters, keeping the total work O(text)). That path reserves
/// `(text.len() / 2).min(1 << 20)` tuples (16 MiB cap) so a single-cluster
/// combining-mark flood cannot over-reserve.
pub fn grapheme_bounds(text: &str) -> Vec<(usize, usize)> {
    if text.is_ascii() {
        let bytes = text.as_bytes();
        let mut bounds = Vec::with_capacity(bytes.len());
        let mut start = 0usize;
        for end in 1..=bytes.len() {
            if is_ascii_grapheme_boundary(bytes, end) {
                bounds.push((start, end));
                start = end;
            }
        }
        return bounds;
    }
    let mut bounds = Vec::with_capacity((text.len() / 2).min(1 << 20));
    let mut cp_start = 0usize;
    for cluster in text.graphemes(true) {
        let cp_len = codepoint_len(cluster);
        bounds.push((cp_start, cp_start + cp_len));
        cp_start += cp_len;
    }
    bounds
}

/// Which UAX #29 word-boundary segments [`word_bounds_filtered`] and
/// [`word_count_filtered`] select.
///
/// Every mode runs the identical UAX #29 WB1-WB999 segmentation from
/// `unicode-segmentation` (Unicode 18.0.0 tables) over the whole input and
/// differs only in which segments it keeps, so the offsets always index the
/// original `text`: the filtered modes leave gaps where a segment was
/// dropped, and the surviving spans keep their order and never overlap.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WordFilter {
    /// Every segment: the contiguous partition of `[0, codepoint_len)` that
    /// [`word_bounds`] and [`word_count`] report. The default, and exactly
    /// the results those two spellings have always returned.
    #[default]
    All,
    /// Every segment carrying at least one non-whitespace codepoint: the
    /// real-word rule the term-frequency surfaces (`tf_idf`, `bm25_rank`,
    /// `simhash`, `minhash`, `apply_pipeline`) apply to raw segments.
    ///
    /// "Whitespace" is Rust's `char::is_whitespace` (the Unicode
    /// `White_Space` property), the definition the crate's real-word tokenizers share.
    /// Punctuation, emoji, non-whitespace controls, ZWSP (`U+200B`), BOM
    /// (`U+FEFF`), and the ASCII information separators `U+001C..=U+001F` all count as real
    /// words. That last set is one difference from Python's
    /// `str.isspace()`, which treats those four C0 controls as space, and
    /// the four are kept here precisely because they are not
    /// `White_Space`. `U+000B` (VT) is whitespace in both spellings.
    NonWhitespace,
    /// Every segment the crate's `unicode_words` walk keeps: at least one
    /// codepoint with the Unicode 18.0.0 `Alphabetic` property or
    /// `General_Category=Number` (`Nd`, `Nl`, or `No`), retained whole with
    /// the punctuation the WB rules join into it (internal apostrophes,
    /// decimal points, commas, colons, underscores) and the combining marks
    /// they attach. A hyphen is a WB boundary, so `well-known` is two words,
    /// not one.
    ///
    /// This is the segmentation crate's own word selection, not
    /// `std::char::is_alphanumeric`: the standard library answers from the
    /// rustc toolchain's Unicode tables, which on MSRV `1.90.0` are UCD
    /// 16.0.0, and those tables disagree with Unicode 18.0.0 on thousands
    /// of scalars. Delegating keeps every supported toolchain identical,
    /// and on ASCII input it runs the crate's `AsciiWordBoundIter` fast
    /// path.
    ///
    /// It is also not Python's `str.isalnum()`: `Other_Alphabetic`
    /// combining marks (`U+0345` COMBINING GREEK YPOGEGRAMMENI, `U+05B0`
    /// HEBREW POINT SHEVA, `U+093A` DEVANAGARI VOWEL SIGN OE) are words in
    /// this mode but not alphanumeric to Python, whose answer reads the `L*`
    /// categories rather than the `Alphabetic` property. The `Nd`/`Nl`/`No`
    /// numerals (`U+2163` ROMAN NUMERAL FOUR, `U+00B2` SUPERSCRIPT TWO,
    /// `U+00BD` VULGAR FRACTION ONE HALF, `U+2463` CIRCLED DIGIT FOUR) agree
    /// with Python's answer, and a bare `_`, punctuation-only segments, and
    /// every emoji scalar carrying neither property are excluded by both.
    Alphanumeric,
}

impl WordFilter {
    /// Every mode, in [`NAMES`](Self::NAMES) order.
    const MODES: [Self; 3] = [Self::All, Self::NonWhitespace, Self::Alphanumeric];

    /// The accepted filter names, in documentation order. A slice rather
    /// than three accessors so a future mode can arrive additively.
    pub const NAMES: &'static [&'static str] = &[
        Self::All.as_str(),
        Self::NonWhitespace.as_str(),
        Self::Alphanumeric.as_str(),
    ];

    /// The mode named `name`, or `None` when the name is not one of
    /// [`NAMES`](Self::NAMES). An untrusted boundary turns `None` into its
    /// own fail-closed error rather than defaulting.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::MODES.into_iter().find(|mode| mode.as_str() == name)
    }

    /// The canonical name of this mode: its element of
    /// [`NAMES`](Self::NAMES).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::NonWhitespace => "non_whitespace",
            Self::Alphanumeric => "alphanumeric",
        }
    }
}

/// Whether `segment` carries at least one non-whitespace codepoint: the
/// real-word rule [`WordFilter::NonWhitespace`] selects on and every
/// term-frequency tokenizer in this crate shares.
///
/// [`segment_cp_len_and_non_ws`] answers the same question while it
/// accumulates a segment's codepoint length, which the span builders and
/// [`crate::chunk_by_segment_impl::chunk_by_words`] need anyway. This
/// spelling stops at the first non-whitespace codepoint, because its
/// callers (the token walks in this module and the `pipeline_impl` word
/// pass) only ask the question and never want the length. The filtered
/// differential tests below hold the two spellings together.
#[inline]
pub(crate) fn is_non_whitespace_segment(segment: &str) -> bool {
    segment.chars().any(|ch| !ch.is_whitespace())
}

/// Whether the single ASCII byte `b` is `White_Space` as Rust's
/// `char::is_whitespace` defines it: `U+0009..=U+000D` (TAB, LF, VT, FF, CR)
/// plus `U+0020` (SPACE).
///
/// `u8::is_ascii_whitespace` is the near miss: it omits `0x0B` (VT), which
/// is `White_Space`, so the `\t..=\r` range keeps VT and FF with the CR/LF
/// pair. The exhaustive ASCII pin in the tests below holds the two spellings
/// together.
#[inline]
pub(crate) fn is_ascii_unicode_whitespace(b: u8) -> bool {
    matches!(b, b'\t'..=b'\r' | b' ')
}

/// Streaming `(start, end)` spans of every non-whitespace UAX #29 word segment
/// in pure-ASCII `text`.
///
/// Caller must ensure `text.is_ascii()`: byte offsets equal codepoint offsets
/// 1:1 and every ASCII word boundary is already a grapheme-cluster boundary
/// (WB3 matches GB3 on `\r\n`). Shared by [`non_whitespace_word_bounds`] and
/// [`crate::chunk_by_segment_impl::chunk_by_words`] so the ASCII segment
/// enumeration and whitespace filter have one definition and stay allocation-free.
#[inline]
pub(crate) fn ascii_non_whitespace_word_bounds(
    text: &str,
) -> impl Iterator<Item = (usize, usize)> + '_ {
    debug_assert!(text.is_ascii());
    text.split_word_bound_indices()
        .filter_map(|(byte_start, segment)| {
            let bytes = segment.as_bytes();
            bytes
                .iter()
                .any(|&b| !is_ascii_unicode_whitespace(b))
                .then_some((byte_start, byte_start + bytes.len()))
        })
}

/// Streaming `(start, end)` spans of every UAX #29 sentence segment in
/// pure-ASCII `text`.
///
/// Caller must ensure `text.is_ascii()`: byte offsets equal codepoint offsets
/// 1:1 and every ASCII sentence boundary is already a grapheme-cluster boundary
/// (SB3 matches GB3 on `\r\n`). Shared by [`sentence_bounds`] and
/// [`crate::chunk_by_segment_impl::chunk_by_sentences`] so the ASCII sentence
/// enumeration has one definition and stays allocation-free.
#[inline]
pub(crate) fn ascii_sentence_bounds(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    debug_assert!(text.is_ascii());
    text.split_sentence_bound_indices()
        .map(|(byte_start, segment)| (byte_start, byte_start + segment.len()))
}

/// One UAX #29 segment's codepoint length and whether it carries at least
/// one non-whitespace codepoint, from a single decode pass: the two answers
/// the non-whitespace word paths need, so a segmenter walk pays one pass
/// instead of a count plus a separate filter scan. A one-byte segment is
/// exactly one codepoint and the ASCII test answers its whitespace question
/// directly, so short ASCII segments inside mixed text skip the decode walk entirely.
///
/// [`is_non_whitespace_segment`] asks the same whitespace question on its
/// own for the callers that never want the length, and
/// [`crate::chunk_by_segment_impl::chunk_by_words`] accumulates both halves
/// across its non-ASCII segment stream.
#[inline]
pub(crate) fn segment_cp_len_and_non_ws(segment: &str) -> (usize, bool) {
    let bytes = segment.as_bytes();
    if bytes.len() == 1 {
        return (1, !is_ascii_unicode_whitespace(bytes[0]));
    }
    let mut cp_len = 0usize;
    let mut has_non_ws = false;
    for ch in segment.chars() {
        cp_len += 1;
        has_non_ws |= !ch.is_whitespace();
    }
    (cp_len, has_non_ws)
}

/// The word-boundary segments of `text` (UAX #29 WB1-WB999) as
/// `(start, end)` pairs in Python str index (codepoint) units: Python
/// `text[start:end]` is the segment, the bounds cover [0, codepoint_len), and
/// joining the slices reproduces the input.
///
/// This is [`word_bounds_filtered`] with [`WordFilter::All`]: every segment,
/// the contiguous covering partition. Callers wanting real words ask for
/// `WordFilter::NonWhitespace` or `WordFilter::Alphanumeric` there.
pub fn word_bounds(text: &str) -> Vec<(usize, usize)> {
    word_bounds_filtered(text, WordFilter::All)
}

/// The word-boundary segments of `text` (UAX #29 WB1-WB999) that `filter`
/// selects, as `(start, end)` pairs in Python str index (codepoint) units.
///
/// The offsets always index the original `text`, never a trimmed copy, so a
/// Python caller reads the segment as `text[start:end]`. Every span is
/// non-empty (`start < end`), the spans are ordered and never overlap, and
/// [`WordFilter::All`] additionally covers `[0, codepoint_len)` contiguously.
/// The filtered modes leave gaps over the segments they drop, so joining
/// their slices reproduces only the kept content.
///
/// `word_bounds_filtered(text, WordFilter::All)` is exactly [`word_bounds`],
/// and the modes nest: every `Alphanumeric` span is also a `NonWhitespace`
/// span, and every `NonWhitespace` span is also an `All` span, at the same
/// offsets.
pub fn word_bounds_filtered(text: &str, filter: WordFilter) -> Vec<(usize, usize)> {
    match filter {
        WordFilter::All => all_word_bounds(text),
        WordFilter::NonWhitespace => non_whitespace_word_bounds(text),
        WordFilter::Alphanumeric => alphanumeric_word_bounds(text),
    }
}

/// [`WordFilter::All`]: the full contiguous partition.
fn all_word_bounds(text: &str) -> Vec<(usize, usize)> {
    // Capacity heuristic: prose measures ~3.4 bytes per segment (12 MiB ->
    // 3.67M segments), so len/4 lands close to the final count. Measured on
    // this box (Linux/glibc) at parity, ±0.5% (p>0.1, criterion 12 MiB
    // cells): glibc realloc serves the multi-MiB growth via mremap, so the
    // exponential-growth copying the heuristic targets is already near-free
    // here. mremap is a Linux allocator behavior, not a guarantee though
    // (heap growth on other allocators pays real copies), and the
    // reservation removes ~21 grow reallocations regardless. Kept as the
    // standard reservation idiom with the parity recorded, not claimed as a
    // measured win: some reservations in this crate measurably reduce
    // allocation cost, others are merely neutral, and this one is neutral.
    // Capped at 1<<20 tuples (16 MiB of 16-byte tuples): an uncapped len/4
    // reserve of a single-token input is 4x its byte size in reserved
    // tuples (a 500MB
    // one-token string would reserve ~2GB for one bound), while the cap
    // costs ordinary inputs nothing: 12 MiB of prose needs 3.67M tuples
    // (~59MB), so the cap only trades ~21 saved reallocs for standard
    // exponential growth past 16 MiB of bounds, the same growth every
    // un-reserved Vec pays everywhere. Empty input reserves nothing, the
    // `Vec::new()` case.
    // Shared by the list API and `word_bounds_iter`, whose construction pass
    // calls this.
    let mut bounds = Vec::with_capacity((text.len() / 4).min(1 << 20));
    if text.is_ascii() {
        // One byte is one codepoint, so the byte span is already the
        // codepoint span and no conversion pass runs at all.
        for (byte_start, segment) in text.split_word_bound_indices() {
            bounds.push((byte_start, byte_start + segment.len()));
        }
        return bounds;
    }
    let mut cp_start = 0usize;
    for segment in text.split_word_bounds() {
        let cp_len = codepoint_len(segment);
        bounds.push((cp_start, cp_start + cp_len));
        cp_start += cp_len;
    }
    bounds
}

/// [`WordFilter::NonWhitespace`]: the segments
/// [`is_non_whitespace_segment`] keeps, in codepoint offsets.
///
/// Starts unallocated: whitespace-only or otherwise fully filtered input
/// returns an empty list without reserving tuples it will never push, which
/// is also what keeps a sparse input (one word followed by ten megabytes of
/// spaces) from over-reserving.
fn non_whitespace_word_bounds(text: &str) -> Vec<(usize, usize)> {
    let mut bounds = Vec::new();
    if text.is_ascii() {
        bounds.extend(ascii_non_whitespace_word_bounds(text));
        return bounds;
    }
    let mut cp_start = 0usize;
    for segment in text.split_word_bounds() {
        let (cp_len, keep) = segment_cp_len_and_non_ws(segment);
        if keep {
            bounds.push((cp_start, cp_start + cp_len));
        }
        cp_start += cp_len;
    }
    bounds
}

/// [`WordFilter::Alphanumeric`]: the segmentation crate's `unicode_words`
/// selection, in codepoint offsets.
///
/// The selection is the crate's (its `Alphabetic` and `Number` tables,
/// Unicode 18.0.0), never a re-derivation from the toolchain's tables. On
/// whole-ASCII input the crate serves the same selection from its
/// `AsciiWordBoundIter` fast path.
///
/// Starts unallocated (see [`non_whitespace_word_bounds`]) and on mixed
/// text scans only the gaps between retained segments: each skipped gap is
/// walked once by the codepoint cursor, and the gap after the last word is
/// never walked at all.
fn alphanumeric_word_bounds(text: &str) -> Vec<(usize, usize)> {
    let mut bounds = Vec::new();
    if text.is_ascii() {
        for (byte_start, segment) in text.unicode_word_indices() {
            bounds.push((byte_start, byte_start + segment.len()));
        }
        return bounds;
    }
    let mut byte_cursor = 0usize;
    let mut cp_cursor = 0usize;
    for (byte_start, segment) in text.unicode_word_indices() {
        cp_cursor += codepoint_len(&text[byte_cursor..byte_start]);
        let cp_len = codepoint_len(segment);
        bounds.push((cp_cursor, cp_cursor + cp_len));
        cp_cursor += cp_len;
        byte_cursor = byte_start + segment.len();
    }
    bounds
}

/// The number of word segments in `text` (UAX #29 WB1-WB999), the count
/// spelling of [`word_bounds`]: the same `unicode-segmentation` word
/// tables, the same single pass the pyo3 layer runs under one detach, and
/// a single int return, the `grapheme_count` precedent applied to the
/// word family. Why its own spelling: counting is the common question,
/// and `word_bounds(text).len()` answers it only by materializing the
/// full answer (the 12 MiB document cell builds ~3.67M tuples, ~59 MB,
/// just to have a number taken off its `len()`); counting the same
/// segmentation keeps none of it: O(1) memory, O(text) time, one number.
///
/// This is [`word_count_filtered`] with [`WordFilter::All`], the count
/// spelling of [`word_bounds_filtered`] for every filter.
///
/// # Invariant
///
/// `word_count(text) == word_bounds(text).len()` for every input: the
/// two spellings run the identical UAX #29 word segmentation, so a
/// disagreement is a bug, not a tolerance; pinned over the mixed battery
/// by the tests below.
pub fn word_count(text: &str) -> usize {
    word_count_filtered(text, WordFilter::All)
}

/// The number of word segments `filter` selects in `text`, the count
/// spelling of [`word_bounds_filtered`]: the same segmentation walk, the
/// same filter rule, a single int return. Counting never materializes the
/// bounds, so auxiliary memory stays O(1) and nothing is heap allocated.
///
/// # Invariant
///
/// `word_count_filtered(text, filter) == word_bounds_filtered(text, filter).len()`
/// for every input and every filter: the two spellings run the identical
/// segmentation and the identical selection, so a disagreement is a bug,
/// not a tolerance; pinned by the tests below.
pub fn word_count_filtered(text: &str, filter: WordFilter) -> usize {
    match filter {
        // `split_word_bounds` is the same segmentation walk `word_bounds`
        // drives via its `_indices` sibling (same tables, same rules), with
        // the segment strings yielded instead of (byte offset, segment)
        // pairs; counting needs neither the offsets nor the spans, so this
        // is the cheapest spelling of the identical pass.
        WordFilter::All => text.split_word_bounds().count(),
        WordFilter::NonWhitespace => real_word_segments(text).count(),
        // The same selection `alphanumeric_word_bounds` walks, without the
        // offsets.
        WordFilter::Alphanumeric => text.unicode_words().count(),
    }
}

/// The raw "real word segment" walk shared by every term-frequency-style
/// primitive in this crate: UAX #29 word segments (`split_word_bounds`, the
/// same walk `word_bounds`/`word_count` drive), restricted by
/// [`is_non_whitespace_segment`], the rule's single definition. A "word" is
/// a real token, not a raw `word_bounds` segment (which gives an inter-word
/// whitespace run its own segment, per the WSegSpace rule). Exposed
/// separately so `tokenize_impl`'s richer, opt-in-normalizing tokenizer
/// (accent-folding, stemming) can build on the same segment walk without
/// re-deriving it. The offsets of the same selection are
/// [`word_bounds_filtered`] with [`WordFilter::NonWhitespace`].
pub(crate) fn real_word_segments(text: &str) -> impl Iterator<Item = &str> {
    text.split_word_bounds()
        .filter(|segment| is_non_whitespace_segment(segment))
}

/// `real_word_segments`, each lowercased via Rust's Unicode-correct
/// `str::to_lowercase` (not an ASCII-only fold), the near-universal
/// term-matching convention: `"Cat"` and `"cat"` are the same term.
/// `simhash64` does not reuse this (its bag-of-words
/// fingerprint leaves case folding to the caller).
///
/// Production code now calls `tokenize_impl::normalized_word_tokens(text,
/// false, None, None)` instead (the richer, opt-in-normalizing tokenizer
/// `tf_idf`/`bm25_rank` share, with accent-folding/stemming/lemma
/// substitution all off). This simpler, independent implementation is kept
/// `#[cfg(test)]`-only as the reference oracle proving the defaults
/// reproduce it exactly.
#[cfg(all(test, feature = "retrieval"))]
pub(crate) fn lowercased_word_tokens(text: &str) -> Vec<String> {
    real_word_segments(text).map(str::to_lowercase).collect()
}

/// The sentence-boundary segments of `text` (UAX #29 SB1-SB999) as
/// `(start, end)` pairs in Python str index (codepoint) units, the same
/// convention as `word_bounds`: Python `text[start:end]` is the sentence,
/// the bounds cover [0, codepoint_len), and joining the slices reproduces the
/// input. The crate yields byte spans; pure-ASCII text answers its own
/// codepoint spans directly (one byte per codepoint, the same fast path
/// `all_word_bounds` takes) and every other text accumulates each
/// segment's codepoint length in one pass across the whole text, so both
/// stay O(text). One presentation quirk the caller must know, pinned by
/// the tests below: SB9-SB11 attach a terminator's trailing Close* Sp* to
/// the preceding sentence (the boundary lands only before the next
/// non-space), so segments may carry trailing spaces: "One. Two." is
/// `"One. "` + `"Two."`. That is what the rules say the boundary is, not a
/// crate artifact; trim at the call site if trimmed sentences are wanted.
pub fn sentence_bounds(text: &str) -> Vec<(usize, usize)> {
    // Capacity heuristic: sentences are far sparser than words. Prose runs
    // on the order of 30+ bytes per sentence, so len/24 lands in the right
    // decade where word_bounds uses len/4 (its ~3.4 bytes/segment cell).
    // Unlike word_bounds' heuristic this is not a measured parity (no
    // sentence benchmark cells exist yet); it follows the word_bounds
    // precedent as a heuristic, capped at 1<<20 tuples (16 MiB of 16-byte
    // tuples) so a degenerate single-sentence input never reserves a
    // multiple of its own byte size, and needle-neutral at worst: a wrong
    // guess only pays the standard exponential growth every un-reserved Vec
    // pays everywhere. Kept as the standard reservation idiom, not claimed
    // as a measured win.
    // Shared by the list API and the streaming iterator spelling, whose
    // construction pass calls this, the same word_bounds pattern.
    let mut bounds = Vec::with_capacity((text.len() / 24).min(1 << 20));
    if text.is_ascii() {
        // One byte is one codepoint (and, as for words, every ASCII
        // sentence boundary is also a cluster boundary), so the byte span
        // is already the codepoint span and no conversion pass runs at all.
        bounds.extend(ascii_sentence_bounds(text));
        return bounds;
    }
    let mut cp_start = 0usize;
    for (_byte_start, segment) in text.split_sentence_bound_indices() {
        let cp_len = codepoint_len(segment);
        bounds.push((cp_start, cp_start + cp_len));
        cp_start += cp_len;
    }
    bounds
}

/// The number of sentence segments in `text` (UAX #29 SB1-SB999), the
/// count spelling of [`sentence_bounds`]: the same `unicode-segmentation`
/// sentence tables, the same single pass the pyo3 layer runs under one
/// detach, and a single int return, the `grapheme_count` precedent
/// applied to the sentence family. Why its own spelling: the same
/// memory-efficiency argument as [`word_count`] (a count answered by
/// `sentence_bounds(text).len()` materializes the full bounds list to
/// have a number taken), one degree sparser: sentences are the sparsest
/// of the three families, but the waste is proportional, not different in
/// kind. The SB9-SB11 trailing-space quirk documented on
/// [`sentence_bounds`] does not affect a count: it shapes where the
/// boundaries land, and the count only asks how many landed.
///
/// # Invariant
///
/// `sentence_count(text) == sentence_bounds(text).len()` for every input:
/// the two spellings run the identical UAX #29 sentence segmentation,
/// so a disagreement is a bug, not a tolerance; pinned over the mixed
/// battery by the tests below.
pub fn sentence_count(text: &str) -> usize {
    // The same sentence segmentation walk `sentence_bounds` drives via
    // its `_indices` sibling; counting needs neither offsets nor spans.
    text.split_sentence_bounds().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZWJ: &str = "\u{200d}";
    const WOMAN: &str = "\u{1f469}";
    const MICROSCOPE: &str = "\u{1f52c}";
    const RI_U: &str = "\u{1f1fa}";
    const RI_S: &str = "\u{1f1f8}";

    /// Assert that `bounds` partition `text` exactly: contiguous from
    /// codepoint 0 (each start is the previous end, which is stronger than
    /// non-overlap), no empty segment, the last end at the codepoint length
    /// (covering), and joining the codepoint slices reproduces the input, the
    /// Python contract that `text[start:end]` is the segment.
    fn assert_exact_partition(bounds: &[(usize, usize)], text: &str) {
        let cp: Vec<char> = text.chars().collect();
        let mut prev_end = 0usize;
        for &(a, b) in bounds {
            assert!(a == prev_end && b > a, "structure broke for {text:?}");
            prev_end = b;
        }
        assert_eq!(prev_end, cp.len(), "coverage broke for {text:?}");
        let joined: String = bounds
            .iter()
            .map(|&(a, b)| cp[a..b].iter().collect::<String>())
            .collect();
        assert_eq!(joined, text, "round trip broke for {text:?}");
    }

    #[test]
    fn sentence_bounds_matches_the_cited_uax29_rules() {
        // Every row's expected value was derived from the cited rule before
        // running, then pinned to the crate's verified split (see the module
        // docs). No row disagreed with its derivation.
        // SB3: CR × LF; the CRLF never splits. SB4 then breaks after the
        // LF, so the separator rides the first sentence and "b." is its own.
        assert_eq!(sentence_bounds("a\r\nb."), [(0, 3), (3, 5)]);
        // SB4: a break after each paragraph separator (CR, LF, Sep). The
        // separator stays with the preceding text, no terminator required.
        assert_eq!(sentence_bounds("a\rb."), [(0, 2), (2, 4)]);
        assert_eq!(sentence_bounds("line one\nline two"), [(0, 9), (9, 17)]);
        assert_eq!(sentence_bounds("one\u{2029}two"), [(0, 4), (4, 7)]);
        // SB6: ATerm × Numeric; the '.' before a digit is a decimal point.
        assert_eq!(sentence_bounds("3.4 percent"), [(0, 11)]);
        // SB7: (Upper | Lower) ATerm × Upper; initials stay inside the word.
        assert_eq!(sentence_bounds("U.S.A"), [(0, 5)]);
        // SB8: ATerm Close* Sp* × (¬(OLetter|Upper|Lower|ParaSep|SATerm))*
        // Lower: an ambiguous '.' before lowercase continues the sentence.
        assert_eq!(sentence_bounds("etc. and so on"), [(0, 14)]);
        // SB9/SB10/SB11: the terminator's Close (plain quote and the U+201D
        // RIGHT DOUBLE QUOTATION MARK, Line_Break=Quotation) and Sp* attach
        // to the preceding sentence; SB11 breaks before "Now" (Upper, so
        // SB8's lowercase continuation does not apply).
        assert_eq!(
            sentence_bounds("He said \"stop.\" Now go."),
            [(0, 16), (16, 23)]
        );
        assert_eq!(
            sentence_bounds("He said \u{201d}stop.\u{201d} Now go."),
            [(0, 16), (16, 23)]
        );
        // The trailing-space presentation quirk, rule-derived and pinned:
        // SB10 keeps the inter-sentence space with sentence 1, and SB11
        // breaks only before the non-space "T": "One. " + "Two.". The
        // first segment carries the space; that is the rule, not a bug.
        assert_eq!(sentence_bounds("One. Two."), [(0, 5), (5, 9)]);
        // SB11 over an ideographic terminator: U+3002 is STerm
        // (Sentence_Terminal=Yes), so each 。 ends its sentence in place.
        assert_eq!(
            sentence_bounds("\u{6771}\u{4eac}\u{3002}\u{5927}\u{962a}\u{3002}"),
            [(0, 3), (3, 6)]
        );
        // SB8a: SATerm Close* Sp* × (SContinue | SATerm): "?!" is one
        // terminator run, not two sentences; SB10/SB11 then attach the
        // space and break before "Yes".
        assert_eq!(sentence_bounds("Wow?! Yes."), [(0, 6), (6, 10)]);
        assert_eq!(sentence_bounds("Stop! Go."), [(0, 6), (6, 9)]);
        // Degenerates: empty is empty; spaces-only and terminator-free text
        // are each one segment: SB998 joins Any × Any, and no interior
        // rule ever fires, so only SB1/SB2 bound the text.
        assert_eq!(sentence_bounds(""), Vec::<(usize, usize)>::new());
        assert_eq!(sentence_bounds("   "), [(0, 3)]);
        assert_eq!(sentence_bounds("no terminator here"), [(0, 18)]);
    }

    #[test]
    fn sentence_bounds_round_trip_and_structure_hold_on_a_mixed_battery() {
        let cases = [
            "",
            "   ",
            "no terminator here",
            "One. Two. Three.",
            "He said \"stop.\" Now go.",
            "U.S.A is not three sentences",
            "etc. and so on",
            "Wow?! Yes. 3.4 percent.",
            "a\r\nb. c\r d\ne",
            &format!(
                "caf\u{e9} \u{6771}\u{4eac}\u{3002} \u{5927}\u{962a}\u{3002} {WOMAN}{ZWJ}{MICROSCOPE}"
            ),
            &format!("{RI_U}{RI_S} \u{1100}\u{1161}\u{11a8}\u{3002} e\u{0301}\u{0301}?"),
        ];
        for case in cases {
            assert_exact_partition(&sentence_bounds(case), case);
        }
    }

    #[test]
    fn grapheme_bounds_matches_the_cited_uax29_rules() {
        // Every row's expected spans were derived from the cited rule before
        // running. Offsets are codepoint indices, so a one-codepoint astral
        // cluster spans one index even though it occupies four bytes.
        // GB1/GB2: no cluster before the first or after the last codepoint.
        assert_eq!(grapheme_bounds(""), Vec::<(usize, usize)>::new());
        // GB999: Any ÷ Any, the plain ASCII break between unrelated scalars.
        assert_eq!(grapheme_bounds("abc"), [(0, 1), (1, 2), (2, 3)]);
        assert_eq!(
            grapheme_bounds("plain text"),
            (0..10).map(|i| (i, i + 1)).collect::<Vec<_>>()
        );
        // GB3: CR × LF joins, so CRLF is one cluster and CR CR is two. The
        // "\r\r\n" row is both at once: the first CR breaks, then the pair
        // joins.
        assert_eq!(grapheme_bounds("\r\n"), [(0, 2)]);
        assert_eq!(grapheme_bounds("\r\r"), [(0, 1), (1, 2)]);
        assert_eq!(grapheme_bounds("\r\r\n"), [(0, 1), (1, 3)]);
        assert_eq!(grapheme_bounds("a\r\nb"), [(0, 1), (1, 3), (3, 4)]);
        // Multi-byte UTF-8 in codepoint units: "café" is 5 bytes and 4
        // clusters, so a byte-indexed answer would end at 5.
        assert_eq!(
            grapheme_bounds("caf\u{e9}"),
            [(0, 1), (1, 2), (2, 3), (3, 4)]
        );
        // GB9: × (Extend | ZWJ). Combining marks and emoji modifiers join
        // their base, including the bare ZWJ after a non-pictograph.
        assert_eq!(grapheme_bounds("e\u{0301}\u{0301}"), [(0, 3)]);
        assert_eq!(grapheme_bounds("\u{1f44d}\u{1f3fd}"), [(0, 2)]);
        // GB9a: × SpacingMark. U+093E is the Devanagari AA vowel sign.
        assert_eq!(grapheme_bounds("\u{0915}\u{093e}"), [(0, 2)]);
        // GB9b: Prepend × Any. U+0600 is the Arabic number sign.
        assert_eq!(grapheme_bounds("\u{0600}a"), [(0, 2)]);
        // GB11: ExtPict Extend* ZWJ × ExtPict, so a ZWJ emoji sequence is one
        // cluster while a ZWJ between letters only joins to its left.
        assert_eq!(
            grapheme_bounds(&format!("{WOMAN}{ZWJ}{MICROSCOPE}")),
            [(0, 3)]
        );
        assert_eq!(grapheme_bounds("a\u{200d}b"), [(0, 2), (2, 3)]);
        // GB12/GB13: RI pairs join, and an odd run pairs left to right so the
        // trailing RI is its own cluster.
        assert_eq!(grapheme_bounds(&format!("{RI_U}{RI_S}")), [(0, 2)]);
        assert_eq!(
            grapheme_bounds(&format!("{RI_U}{RI_S}{RI_U}")),
            [(0, 2), (2, 3)]
        );
        // GB6/GB7/GB8: Hangul. L × V (GB6), LV × T (GB7), LVT × T (GB8), and
        // the L V T run GB6/GB7 join into the one syllable.
        assert_eq!(grapheme_bounds("\u{1100}\u{1161}"), [(0, 2)]);
        assert_eq!(grapheme_bounds("\u{ac00}\u{11a8}"), [(0, 2)]);
        assert_eq!(grapheme_bounds("\u{ac01}\u{11a8}"), [(0, 2)]);
        assert_eq!(grapheme_bounds("\u{1100}\u{1161}\u{11a8}"), [(0, 3)]);
        // GB9c: Consonant [Extend Linker]* Linker [Extend Linker]* ×
        // Consonant, the Indic conjunct rule. U+0915 KA, U+094D virama
        // (InCB=Linker), U+0937 SSA is one cluster; dropping the linker
        // leaves two.
        assert_eq!(grapheme_bounds("\u{0915}\u{094d}\u{0937}"), [(0, 3)]);
        assert_eq!(grapheme_bounds("\u{0915}\u{0937}"), [(0, 1), (1, 2)]);
        // Astral offsets: U+1F600 is one codepoint (four bytes) and one
        // cluster, so the following "a" starts at codepoint 1.
        assert_eq!(grapheme_bounds("\u{1f600}a"), [(0, 1), (1, 2)]);
    }

    #[test]
    fn grapheme_bounds_covers_and_round_trips_on_a_mixed_battery() {
        let cases = [
            "",
            "plain text",
            "a\r\nb\r\r\nc",
            "caf\u{e9}",
            "e\u{0301}\u{0301}\u{0301}",
            "\u{0915}\u{094d}\u{0937} \u{0915}\u{093e}",
            "\u{0600}a\u{1f44d}\u{1f3fd}",
            &format!("{WOMAN}{ZWJ}{MICROSCOPE}"),
            &format!("{RI_U}{RI_S}{RI_U}"),
            &format!("\u{1100}\u{1161}\u{11a8} {RI_U}{RI_S} \u{1f600}"),
        ];
        for case in cases {
            let bounds = grapheme_bounds(case);
            assert_exact_partition(&bounds, case);
            // Parity: one bound per cluster, the count spelling's answer.
            assert_eq!(
                bounds.len(),
                grapheme_count(case),
                "count parity broke for {case:?}"
            );
        }
    }

    #[test]
    fn grapheme_count_counts_the_tricky_sequences() {
        // GB9: combining marks join their base.
        assert_eq!(grapheme_count("e\u{0301}\u{0301}\u{0301}"), 1);
        // GB3: CRLF is one cluster; CR CR is two.
        assert_eq!(grapheme_count("\r\n"), 1);
        assert_eq!(grapheme_count("\r\r"), 2);
        assert_eq!(grapheme_count("a\r\nb"), 3);
        // GB12/GB13: regional indicators pair.
        assert_eq!(grapheme_count(&format!("{RI_U}{RI_S}")), 1);
        assert_eq!(grapheme_count(&format!("{RI_U}{RI_S}{RI_U}")), 2);
        // GB11: ZWJ emoji sequences are one cluster; ZWJ between letters is not.
        assert_eq!(grapheme_count(&format!("{WOMAN}{ZWJ}{MICROSCOPE}")), 1);
        assert_eq!(grapheme_count(&format!("a{ZWJ}b")), 2);
        // GB9: emoji modifiers are Extend (Emoji_Modifier=Yes is in the
        // Extend property value; the old GB10/E_Base/E_Modifier classes are
        // obsolete in current UAX #29).
        assert_eq!(grapheme_count("\u{1f44d}\u{1f3fd}"), 1);
        // GB6/GB7/GB8: Hangul; GB8 is a join: (LVT | T) x T, the
        // trailing T is part of the syllable term L*(V+|LV V*|LVT)T*.
        assert_eq!(grapheme_count("\u{1100}\u{1161}\u{11a8}"), 1);
        assert_eq!(grapheme_count("\u{ac00}\u{11a8}"), 1); // GB7: LV x T
        assert_eq!(grapheme_count("\u{ac01}\u{11a8}"), 1); // GB8: LVT x T joins
        assert_eq!(grapheme_count(""), 0);
        assert_eq!(grapheme_count("plain text"), 10);
    }

    #[test]
    fn word_bounds_uses_codepoint_indices_and_covers_the_text() {
        // ASCII: byte == codepoint, so this row also pins the segment shapes.
        assert_eq!(
            word_bounds("Hello, world!"),
            [(0, 5), (5, 6), (6, 7), (7, 12), (12, 13)]
        );
        assert_eq!(word_bounds("can't"), [(0, 5)]);
        assert_eq!(word_bounds("3.14"), [(0, 4)]);
        assert_eq!(word_bounds(""), Vec::<(usize, usize)>::new());
        // CRLF is one segment (WB3), in codepoint units.
        assert_eq!(word_bounds("a\r\nb"), [(0, 1), (1, 3), (3, 4)]);
        // Non-ASCII: codepoint indices, not byte indices. The emoji row is
        // 3 codepoints (0..3), where the byte span would be 0..11.
        assert_eq!(word_bounds(&format!("{WOMAN}{ZWJ}{MICROSCOPE}")), [(0, 3)]);
        assert_eq!(
            word_bounds(&format!("caf\u{e9} {RI_U}{RI_S}")),
            [(0, 4), (4, 5), (5, 7)]
        );
        // GB12/GB13 odd-count regional-indicator run (WB15/WB16): pairs as
        // (RI RI)(RI); a 3rd, unpaired RI must not merge into the prior
        // pair or split off wrong; grapheme_count's sibling test pins this
        // count (2 clusters), this pins the actual word-segment shape.
        assert_eq!(
            word_bounds(&format!("{RI_U}{RI_S}{RI_U}")),
            [(0, 2), (2, 3)]
        );
    }

    #[test]
    fn word_bounds_round_trip_and_additivity_hold_on_a_mixed_battery() {
        let cases = [
            "",
            "plain text",
            "Hello, world!",
            "can't stop 3.14 a\r\nb",
            &format!("{WOMAN}{ZWJ}{MICROSCOPE}\u{30c6}\u{30b9}\u{30c8}"),
            &format!("\u{1100}\u{1161}\u{11a8} {RI_U}{RI_S} e\u{0301}"),
        ];
        for case in cases {
            let bounds = word_bounds(case);
            assert_exact_partition(&bounds, case);
            // Additivity: cluster counts of the segments sum to the whole.
            let cp: Vec<char> = case.chars().collect();
            let per_segment: usize = bounds
                .iter()
                .map(|&(a, b)| grapheme_count(&cp[a..b].iter().collect::<String>()))
                .sum();
            assert_eq!(
                per_segment,
                grapheme_count(case),
                "additivity broke for {case:?}"
            );
        }
    }

    #[test]
    fn word_count_and_sentence_count_are_the_bounds_lengths_over_the_battery() {
        // The count/list invariants over the two mixed batteries above:
        // every count row is checked against its own bounds spelling, the
        // invariant the two pub docs pin (a disagreement here is a bug in
        // one of the two spellings, not a tolerance to adjust).
        let word_cases = [
            "",
            "plain text",
            "Hello, world!",
            "can't stop 3.14 a\r\nb",
            &format!("{WOMAN}{ZWJ}{MICROSCOPE}\u{30c6}\u{30b9}\u{30c8}"),
            &format!("\u{1100}\u{1161}\u{11a8} {RI_U}{RI_S} e\u{0301}"),
        ];
        for case in word_cases {
            assert_eq!(
                word_count(case),
                word_bounds(case).len(),
                "word count/list disagreement for {case:?}"
            );
        }
        let sentence_cases = [
            "",
            "   ",
            "no terminator here",
            "One. Two. Three.",
            "He said \"stop.\" Now go.",
            "U.S.A is not three sentences",
            "etc. and so on",
            "Wow?! Yes. 3.4 percent.",
            "a\r\nb. c\r d\ne",
            &format!(
                "caf\u{e9} \u{6771}\u{4eac}\u{3002} \u{5927}\u{962a}\u{3002} {WOMAN}{ZWJ}{MICROSCOPE}"
            ),
            &format!("{RI_U}{RI_S} \u{1100}\u{1161}\u{11a8}\u{3002} e\u{0301}\u{0301}?"),
        ];
        for case in sentence_cases {
            assert_eq!(
                sentence_count(case),
                sentence_bounds(case).len(),
                "sentence count/list disagreement for {case:?}"
            );
        }
        // Named degenerates, values derived from the rules before running:
        // empty input has no segments (SB1/SB2 and WB1/WB2 bound nothing
        // when there is nothing to bound); whitespace-only is one word
        // segment (the WSegSpace rule, WSegSpace × WSegSpace, joins
        // consecutive spaces) and one sentence (SB998, Any × Any);
        // "Hello, world!" is 5 word segments (Hello, comma, space, world,
        // bang; the word battery's own row); "One. Two." is 2 sentences
        // (the sentence battery's own row).
        assert_eq!(word_count(""), 0);
        assert_eq!(sentence_count(""), 0);
        assert_eq!(word_count("   "), 1);
        assert_eq!(sentence_count("   "), 1);
        assert_eq!(word_count("Hello, world!"), 5);
        assert_eq!(sentence_count("One. Two."), 2);
    }

    const FILTERS: [WordFilter; 3] = [
        WordFilter::All,
        WordFilter::NonWhitespace,
        WordFilter::Alphanumeric,
    ];

    /// The naive spelling the filtered paths are differentially pinned
    /// against: walk the full UAX #29 byte split, count every segment's
    /// codepoints from the start of the text (so a dropped segment's weight
    /// still advances the offset), and keep the spans its filter selects.
    ///
    /// The `Alphanumeric` row asks the segmentation crate for its own
    /// per-segment word selection instead of `char::is_alphanumeric`: the
    /// standard library answers from the rustc toolchain's Unicode tables,
    /// which on MSRV `1.90.0` are older than the crate's Unicode 18.0.0
    /// tables, so the shortcut would make the oracle disagree with itself
    /// across toolchains.
    fn naive_filtered_bounds(text: &str, filter: WordFilter) -> Vec<(usize, usize)> {
        let mut bounds = Vec::new();
        let mut cp_start = 0usize;
        for (_byte_start, segment) in text.split_word_bound_indices() {
            let cp_len = segment.chars().count();
            let keep = match filter {
                WordFilter::All => true,
                WordFilter::NonWhitespace => segment.chars().any(|ch| !ch.is_whitespace()),
                WordFilter::Alphanumeric => segment.unicode_words().next().is_some(),
            };
            if keep {
                bounds.push((cp_start, cp_start + cp_len));
            }
            cp_start += cp_len;
        }
        bounds
    }

    /// Assert `subset` is an ordered subsequence of `superset`: every span
    /// appears in both lists at the same offsets, in the same order.
    fn assert_narrower_filter_is_an_ordered_subset(
        subset: &[(usize, usize)],
        superset: &[(usize, usize)],
        text: &str,
    ) {
        let mut remaining = superset.iter();
        for span in subset {
            assert!(
                remaining.any(|candidate| candidate == span),
                "span {span:?} is missing from the wider filter for {text:?}"
            );
        }
    }

    /// The invariants every filter must satisfy on one input: the exact
    /// spans the naive oracle derives, the count spelling's agreement, the
    /// default spellings' agreement with `All`, and the ordered narrowing
    /// `Alphanumeric`, then `NonWhitespace`, then `All` at identical
    /// offsets.
    fn assert_filter_invariants(text: &str) {
        for filter in FILTERS {
            let bounds = word_bounds_filtered(text, filter);
            assert_eq!(
                bounds,
                naive_filtered_bounds(text, filter),
                "{filter:?} bounds for {text:?}"
            );
            assert_eq!(
                word_count_filtered(text, filter),
                bounds.len(),
                "{filter:?} count for {text:?}"
            );
            assert!(
                bounds.iter().all(|&(start, end)| start < end),
                "{filter:?} emitted an empty span for {text:?}"
            );
        }
        assert_narrower_filter_is_an_ordered_subset(
            &word_bounds_filtered(text, WordFilter::Alphanumeric),
            &word_bounds_filtered(text, WordFilter::NonWhitespace),
            text,
        );
        assert_narrower_filter_is_an_ordered_subset(
            &word_bounds_filtered(text, WordFilter::NonWhitespace),
            &word_bounds_filtered(text, WordFilter::All),
            text,
        );
        assert_eq!(
            word_bounds(text),
            word_bounds_filtered(text, WordFilter::All)
        );
        assert_eq!(word_count(text), word_count_filtered(text, WordFilter::All));
    }

    #[test]
    fn ascii_whitespace_helper_matches_char_is_whitespace_on_every_ascii_byte() {
        for b in 0u8..=127u8 {
            assert_eq!(
                is_ascii_unicode_whitespace(b),
                (b as char).is_whitespace(),
                "ASCII byte {b:#04x}"
            );
        }
        // The two named traps. VT is White_Space even though
        // `u8::is_ascii_whitespace` omits it, which is why the helper spells
        // the range out instead of calling that method.
        assert!(is_ascii_unicode_whitespace(0x0b));
        assert!(!(0x0b_u8).is_ascii_whitespace());
        // FS/GS/RS/US are controls, not White_Space, so they are content:
        // Python's str.isspace() disagrees, Rust's `char::is_whitespace`
        // does not.
        for b in 0x1c..=0x1fu8 {
            assert!(
                !is_ascii_unicode_whitespace(b),
                "U+{b:04X} is not White_Space"
            );
            assert!(!(b as char).is_whitespace());
        }
    }

    #[test]
    fn filter_names_round_trip_through_the_public_api() {
        assert_eq!(WordFilter::NAMES, ["all", "non_whitespace", "alphanumeric"]);
        for name in WordFilter::NAMES {
            let filter = WordFilter::from_name(name).expect("every advertised name parses");
            assert_eq!(filter.as_str(), *name);
        }
        assert_eq!(WordFilter::default(), WordFilter::All);
        // Unknown and mis-cased names are absent rather than defaulted, so
        // an untrusted boundary can fail closed on them.
        assert_eq!(WordFilter::from_name("words"), None);
        assert_eq!(WordFilter::from_name(""), None);
        assert_eq!(WordFilter::from_name("All"), None);
    }

    #[test]
    fn empty_filtered_results_do_not_allocate_a_bounds_buffer() {
        for filter in FILTERS {
            let bounds = word_bounds_filtered("", filter);
            assert!(bounds.is_empty());
            assert_eq!(bounds.capacity(), 0, "{filter:?} allocated for empty input");
        }
        let cases = [
            (WordFilter::NonWhitespace, " \t\r\n\u{b}\u{c}"),
            (WordFilter::NonWhitespace, "\u{85}\u{a0}\u{3000}\u{2007}"),
            (WordFilter::Alphanumeric, "... - ___"),
            (
                WordFilter::Alphanumeric,
                "\u{1f469}\u{200d}\u{1f52c} \u{301}",
            ),
        ];
        for (filter, text) in cases {
            let bounds = word_bounds_filtered(text, filter);
            assert!(bounds.is_empty(), "{filter:?} kept part of {text:?}");
            assert_eq!(
                bounds.capacity(),
                0,
                "{filter:?} allocated although no segment matched {text:?}"
            );
        }
    }

    #[test]
    fn filtered_bounds_do_not_reserve_from_sparse_input_length() {
        let whitespace = " ".repeat(1 << 20);
        for filter in [WordFilter::NonWhitespace, WordFilter::Alphanumeric] {
            for (text, expected) in [
                (format!("a{whitespace}"), (0, 1)),
                (
                    format!("{whitespace}a"),
                    (whitespace.len(), whitespace.len() + 1),
                ),
            ] {
                let bounds = word_bounds_filtered(&text, filter);
                assert_eq!(bounds, [expected], "{filter:?} spans for sparse input");
                assert!(
                    bounds.capacity() < 1024,
                    "{filter:?} reserved {} tuples for one span over {} bytes",
                    bounds.capacity(),
                    text.len()
                );
            }
        }
    }

    #[test]
    fn all_word_bounds_cap_the_initial_reservation() {
        let text = "a".repeat(8 * (1 << 20));
        let bounds = word_bounds(&text);
        assert_eq!(bounds, [(0, text.len())]);
        // `Vec::with_capacity` may allocate more than requested. This range
        // still rejects both an unreserved vector and the uncapped len/4
        // reservation without depending on the allocator's exact rounding.
        let capacity = bounds.capacity();
        assert!(capacity >= 1 << 20, "initial reservation was removed");
        assert!(capacity < text.len() / 4, "reservation cap was removed");
    }

    #[test]
    fn filtered_bounds_match_the_naive_oracle_on_ascii_text() {
        // Whole-ASCII input takes the byte-span fast path in all three
        // filters, so every case here stays ASCII; the assertion keeps a
        // future non-ASCII addition from silently moving coverage to the
        // general path.
        let cases = [
            "",
            "   ",
            "\t\r\n\u{b}\u{c}",
            "\u{1c}\u{1d}\u{1e}\u{1f}",
            "Hello, world!",
            "don't",
            "3.14",
            "1,000",
            "foo_bar",
            "_",
            "___",
            "well-known",
            "$100",
            "... - |",
            "a\r\nb",
            "a\tb\u{b}c\u{c}d",
            "  spaced  out  ",
            "   leading",
            "trailing   ",
            "0",
        ];
        assert!(cases.iter().all(|case| case.is_ascii()));
        for case in cases {
            assert_filter_invariants(case);
        }
        // The contract's worked example: five raw segments (two words, a
        // comma, the inter-word space run, and the bang), four
        // non-whitespace segments, and two alphanumeric words.
        assert_eq!(word_count("Hello, world!"), 5);
        assert_eq!(
            word_count_filtered("Hello, world!", WordFilter::NonWhitespace),
            4
        );
        assert_eq!(
            word_count_filtered("Hello, world!", WordFilter::Alphanumeric),
            2
        );
        // Whitespace-only text selects nothing and, starting unallocated,
        // returns an empty list rather than reserving tuples it never uses.
        assert!(word_bounds_filtered("   ", WordFilter::NonWhitespace).is_empty());
        assert!(word_bounds_filtered("   ", WordFilter::Alphanumeric).is_empty());
        assert_eq!(word_count_filtered("   ", WordFilter::NonWhitespace), 0);
        assert_eq!(word_count_filtered("   ", WordFilter::Alphanumeric), 0);
        // The four information separators are not White_Space, so the
        // non-whitespace mode keeps each as its own segment.
        assert_eq!(
            word_bounds_filtered("\u{1c}\u{1d}\u{1e}\u{1f}", WordFilter::NonWhitespace),
            [(0, 1), (1, 2), (2, 3), (3, 4)]
        );
        // VT and FF are White_Space, so the non-whitespace mode drops them.
        assert!(word_bounds_filtered("\u{b}\u{c}", WordFilter::NonWhitespace).is_empty());
        // Sparse leading and trailing whitespace leaves the word's offsets
        // anchored to the original text, never to a trimmed copy.
        assert_eq!(
            word_bounds_filtered("   leading", WordFilter::NonWhitespace),
            [(3, 10)]
        );
        assert_eq!(
            word_bounds_filtered("trailing   ", WordFilter::Alphanumeric),
            [(0, 8)]
        );
        // Beyond the named rows, sweep every string of up to three bytes
        // over the ASCII classes the word rules distinguish (space, tab, CR,
        // LF, VT, underscore, the infix marks, a letter, and a digit). That
        // is 3.6k inputs pinning the whole-ASCII fast path against the naive
        // byte split, including the segmentation crate's separate
        // `AsciiWordBoundIter` selection behind the alphanumeric mode.
        const ALPHABET: &[u8] = b" \t\r\n\x0b_:.,';-a1";
        let mut buffer = Vec::new();
        for len in 0..=3u32 {
            for mut code in 0..ALPHABET.len().pow(len) {
                buffer.clear();
                for _ in 0..len {
                    buffer.push(ALPHABET[code % ALPHABET.len()]);
                    code /= ALPHABET.len();
                }
                let case = std::str::from_utf8(&buffer).expect("the alphabet is ASCII");
                assert_filter_invariants(case);
            }
        }
    }

    #[test]
    fn filtered_bounds_match_the_naive_oracle_on_mixed_unicode_text() {
        // Every case carries a non-ASCII codepoint, so it takes the general
        // path and these rows pin the codepoint-offset bookkeeping rather
        // than the whole-ASCII byte spans.
        let cases = [
            "caf\u{e9}",
            "e\u{301}",
            "\u{301}",
            " \u{301}",
            "\u{345}",
            "\u{5b0}",
            "\u{93a}",
            " \u{345}",
            "\u{1f469}\u{200d}\u{1f52c}",
            "\u{1f1fa}\u{1f1f8}",
            "1\u{fe0f}\u{20e3}",
            "\u{24c2}",
            "\u{b2} \u{bd} \u{2163} \u{2463} \u{663}",
            "\u{6771}\u{4eac} \u{30c6}\u{30b9}\u{30c8} \u{d55c}\u{ae00} \u{3164}",
            "\u{200b}",
            "\u{feff}",
            "\u{ad}",
            "\u{558}",
            "\u{88f}",
            "\u{85}\u{a0}\u{3000}\u{2007}",
            "  caf\u{e9}  ",
            "\u{a0}\u{a0}caf\u{e9}\u{a0}\u{a0}",
            "\u{1f469}\u{200d}\u{1f52c}  --  caf\u{e9} \u{b2} \u{200b} foo_bar",
            "\u{1100}\u{1161}\u{11a8} \u{558}\u{88f}",
        ];
        assert!(cases.iter().all(|case| !case.is_ascii()));
        for case in cases {
            assert_filter_invariants(case);
        }
        // An alphanumeric segment is retained whole, so a combining mark
        // attached to its base stays inside the span.
        assert_eq!(
            word_bounds_filtered("e\u{301}", WordFilter::Alphanumeric),
            [(0, 2)]
        );
        // A bare combining mark is content for the non-whitespace mode but
        // not a word for the alphanumeric one.
        assert_eq!(
            word_bounds_filtered("\u{301}", WordFilter::NonWhitespace),
            [(0, 1)]
        );
        assert!(word_bounds_filtered("\u{301}", WordFilter::Alphanumeric).is_empty());
        // Other_Alphabetic marks carry the Alphabetic property, so the
        // alphanumeric mode keeps them even though Python's str.isalnum()
        // does not.
        for mark in ["\u{345}", "\u{5b0}", "\u{93a}"] {
            assert_eq!(
                word_bounds_filtered(mark, WordFilter::Alphanumeric),
                [(0, 1)],
                "U+{:04X}",
                mark.chars().next().expect("a one-codepoint case") as u32
            );
        }
        // Numerals: a superscript and a vulgar fraction are words, and the
        // space between them is a gap, not part of either span.
        assert_eq!(
            word_bounds_filtered("\u{b2} \u{bd}", WordFilter::Alphanumeric),
            [(0, 1), (2, 3)]
        );
        // A ZWJ emoji sequence is one non-whitespace segment of three
        // codepoints, not eleven bytes, and it is not a word for the
        // alphanumeric mode.
        assert_eq!(
            word_bounds_filtered("\u{1f469}\u{200d}\u{1f52c}", WordFilter::NonWhitespace),
            [(0, 3)]
        );
        assert!(
            word_bounds_filtered("\u{1f469}\u{200d}\u{1f52c}", WordFilter::Alphanumeric).is_empty()
        );
        // A wide-whitespace-only input selects nothing even though every
        // codepoint is multi-byte.
        assert!(
            word_bounds_filtered("\u{85}\u{a0}\u{3000}\u{2007}", WordFilter::NonWhitespace)
                .is_empty()
        );
    }

    #[test]
    fn alphanumeric_keeps_scalars_the_msrv_toolchain_tables_do_not_know() {
        // U+0558 ARMENIAN LETTER LYUN and U+088F ARABIC LETTER are
        // Alphabetic in Unicode 18.0.0 but were unassigned in UCD 16.0.0,
        // the table rustc 1.90.0 ships, so `char::is_alphanumeric` denies
        // both there. Answering from the segmentation crate's 18.0.0 tables
        // (the documented reason this mode delegates to `unicode_words`) is
        // what keeps current stable and MSRV identical; this row runs under
        // both toolchains.
        for scalar in ['\u{558}', '\u{88f}'] {
            let text = scalar.to_string();
            for filter in FILTERS {
                assert_eq!(
                    word_bounds_filtered(&text, filter),
                    [(0, 1)],
                    "{filter:?} dropped U+{:04X}",
                    scalar as u32
                );
                assert_eq!(
                    word_count_filtered(&text, filter),
                    1,
                    "{filter:?} count dropped U+{:04X}",
                    scalar as u32
                );
            }
        }
    }

    #[cfg(feature = "retrieval")]
    #[test]
    fn the_real_word_rule_is_shared_by_the_term_frequency_consumers() {
        // Three segments: two words and a whitespace-only VT run. Every
        // consumer of the shared rule must treat the VT run as a non-word.
        let text = "cats\u{b}dogs";
        let words: Vec<&str> = real_word_segments(text).collect();
        assert_eq!(words, ["cats", "dogs"]);
        // simhash: the VT run never votes, so the fingerprint is the same as
        // for the two words separated by a plain space.
        assert_eq!(
            crate::simhash_impl::simhash64(text),
            crate::simhash_impl::simhash64("cats dogs")
        );
        // apply_pipeline: the VT run is passed through verbatim, never
        // handed to the lemma step, even when the caller's dictionary has an
        // entry keyed on it.
        let mut lemma_dict = std::collections::HashMap::new();
        lemma_dict.insert("\u{b}".to_string(), "WRONG".to_string());
        lemma_dict.insert("cats".to_string(), "felines".to_string());
        let out = crate::pipeline_impl::apply_pipeline(
            &[text],
            false,
            false,
            false,
            None,
            Some(&lemma_dict),
            false,
        );
        assert_eq!(out[0], "felines\u{b}dogs");
    }
}

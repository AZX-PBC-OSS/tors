use pyo3::exceptions::PyValueError;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList, PyString, PyTuple};

use crate::EagerIter;
use crate::chunk_by_segment_impl;
use crate::chunk_hierarchical_impl;
use crate::chunk_impl;
use crate::chunk_markdown_impl::{self, MarkdownChunk, PythonChunkMarkdown};
use crate::chunk_quality_impl;
use crate::parse_boundary;
use crate::py::_borrow::{
    MAX_QUALITY_SPANS, bounded_str_list, bounded_str_list_capped, convert_str_arg, extract_index,
    validate_count_overlap,
};
use crate::py::{ChunkedYield, eager_iter_class, new_untracked_list, track_filled_list};

/// `tors.chunk_cdc(data: bytes, *, min_size=4096, avg_size=16384,
/// max_size=65534) -> list[tuple[int, int]]`: FastCDC 2020 content-defined
/// chunking. Produces `(start, end)` byte-offset spans (not codepoints; this
/// is a byte-level primitive, unlike `word_bounds`/`sentence_bounds`)
/// partitioning `data` exactly, in one GIL-released native pass.
/// Content-defined chunking's advantage over fixed-size chunking: a small
/// edit near the start of `data` only perturbs the 1-2 chunks nearest the
/// edit, not every boundary after it, which makes it the natural upstream of
/// `merkle_root`/`merkle_diff`'s `list[bytes]` for a byte-level
/// dedup/incremental-sync pipeline. Empty input returns `[]`; input shorter
/// than `min_size` returns one chunk covering the whole input. Deterministic:
/// the same bytes at the same parameters always cut at the same offsets.
///
/// `min_size`/`avg_size`/`max_size` must satisfy `fastcdc`'s own documented
/// bounds (each even; `min_size` in `[64, 1_048_576]`, `avg_size` in
/// `[256, 4_194_304]`, `max_size` in `[1024, 16_777_216]`) and
/// `min_size <= avg_size <= max_size`. Violating any of this raises
/// `ValueError` before any chunking runs (the crate itself only
/// `debug_assert!`s these, a no-op in a release build, so tors validates
/// them itself rather than risk silent misbehavior on an out-of-range call).
/// A negative `min_size`/`avg_size`/`max_size` raises `ValueError` too, the
/// same error type and message style as every other size/count argument in
/// this family: not `OverflowError` (a raw `usize` parameter would let
/// pyo3's own negative-to-unsigned conversion raise that instead, breaking
/// the family's shared error-contract). Defaults are the crate's own
/// documented example values.
///
/// GIL model: the whole scan runs under one `py.detach`; the return
/// marshalling is O(chunks) 2-tuples of ints.
#[pyfunction(signature = (data, *, min_size = 4096, avg_size = 16384, max_size = 65534))]
pub fn chunk_cdc(
    py: Python<'_>,
    data: &[u8],
    min_size: i64,
    avg_size: i64,
    max_size: i64,
) -> PyResult<Vec<(usize, usize)>> {
    if min_size < 0 {
        return Err(PyValueError::new_err(format!(
            "min_size must be >= 0, got {min_size}"
        )));
    }
    if avg_size < 0 {
        return Err(PyValueError::new_err(format!(
            "avg_size must be >= 0, got {avg_size}"
        )));
    }
    if max_size < 0 {
        return Err(PyValueError::new_err(format!(
            "max_size must be >= 0, got {max_size}"
        )));
    }
    let min_size = min_size as usize;
    let avg_size = avg_size as usize;
    let max_size = max_size as usize;
    py.detach(|| chunk_impl::chunk_cdc(data, min_size, avg_size, max_size))
        .map_err(|err| PyValueError::new_err(err.0))
}

/// `tors.chunk_text(text, max_chars, *, overlap=0, boundary="word")`:
/// boundary-aware chunking of text into `(start, end)` pairs in Python
/// str index (codepoint) units, each chunk at most `max_chars`
/// codepoints, cut at word or sentence boundaries wherever the budget
/// allows. This is the context-window/RAG packing primitive: it cuts a
/// document at a safe boundary under a token-proxy budget instead of the
/// naive mid-word slice. The cut rule is `truncate_to_bounds`'s own,
/// applied repeatedly: the largest boundary end within the budget, with a
/// grapheme-safe hard cut when a single word/sentence exceeds it. Every
/// cut is also grapheme-cluster-safe, so `max_chars` can be exceeded only
/// in the pathological case of a single cluster (e.g. an oversized ZWJ
/// emoji chain) wider than the remaining budget; ordinary text never hits
/// this.
///
/// `overlap=0` (the default): the original lossless-partition contract,
/// byte-for-byte unchanged. Chunks are non-empty, contiguous, strictly
/// increasing, cover `[0, len(text))`, and joining the slices reproduces
/// the input exactly (interior-cut trailing whitespace rides the next
/// chunk's head rather than being dropped; the final chunk runs to the
/// end untrimmed). See `src/chunk_impl.rs` for the full contract.
///
/// `overlap > 0`: each chunk after the first starts `overlap` codepoints
/// before the previous chunk's end, snapped to the nearest `boundary`,
/// never mid-word/mid-sentence: the RAG-retrieval shape where a fact
/// split across a cut is still whole in at least one chunk. This trades
/// the lossless-join guarantee for genuine overlap; every chunk's own
/// `<= max_chars` and boundary-safety invariants still hold. `overlap`
/// must be `< max_chars` (no forward progress otherwise), which raises
/// `ValueError`; the overlap is declined for a transition when it would
/// not buy new context — a snapped start whose own chunk would end at or
/// before the previous chunk's end (the same text re-embedded), or a
/// chunk shorter than the requested overlap — silently degrading to zero
/// overlap for just that one transition rather than stall, emit a chunk
/// strictly inside its predecessor, or violate the budget (documented on
/// `chunk_impl::chunk_text_overlapping`).
///
/// `max_chars < 1` or `overlap < 0` raise `ValueError`; an unrecognized
/// `boundary` raises `ValueError` (the `truncate_to_bounds` spelling).
///
/// GIL model: the same shape as `word_bounds`/`chunk_by_words`: the
/// whole-text bounds computed once under one `py.detach`, the return
/// marshalling O(chunks) 2-tuples of ints under the GIL.
#[pyfunction(signature = (text, max_chars, *, overlap = 0, boundary = "word"))]
pub fn chunk_text(
    py: Python<'_>,
    text: &str,
    max_chars: i64,
    overlap: i64,
    boundary: &str,
) -> PyResult<Vec<(usize, usize)>> {
    validate_count_overlap("max_chars", max_chars, overlap)?;
    let boundary = parse_boundary(boundary)?;
    let max_chars = max_chars as usize;
    let overlap = overlap as usize;
    let chunks =
        py.detach(|| chunk_impl::chunk_text_overlapping(text, max_chars, overlap, boundary));
    Ok(chunks)
}

eager_iter_class! {
    /// The streaming twin of [`chunk_text`]: same `(start, end)` sequence, same
    /// argument contract, the `EagerIter` shape (whole scan under one
    /// `py.detach` at construction, one 2-tuple per `__next__`) `word_bounds_iter`
    /// already established. Avoids materializing a `list` and retaining every
    /// Python tuple for documents that chunk into the hundreds of thousands of
    /// pieces.
    ChunkTextIter, (usize, usize);
}

/// `tors.chunk_text_iter(text, max_chars, *, overlap=0, boundary="word")`:
/// [`chunk_text`]'s streaming spelling; see [`ChunkTextIter`]. Error
/// precedence is [`chunk_text`]'s exactly, in the same order on every
/// input, for conversion errors and validation errors alike: the iter
/// twin's pyo3 wrapper converts `text` with the same `&str` conversion
/// the list spelling's wrapper applies to its own `text` argument (the
/// shared `convert_str_arg` walk, in the same argument-0 slot, so a
/// lone-surrogate `str` raises `UnicodeEncodeError` ahead of every
/// other argument's error), then `max_chars`, then `overlap`, then
/// `boundary`, in signature order (the same conversions, in the same
/// order, the list spelling's wrapper performs), and the body then
/// validates in the list spelling's own order (the count/overlap
/// `ValueError`s, then `parse_boundary`'s). The two spellings cannot
/// disagree on which error a bad call raises (family-wide contract,
/// pinned by tests/test_chunk_text.py::TestErrorPrecedence).
#[pyfunction(signature = (text, max_chars, *, overlap = 0, boundary = "word"))]
pub fn chunk_text_iter(
    py: Python<'_>,
    #[pyo3(from_py_with = convert_str_arg)] text: Bound<'_, PyString>,
    max_chars: i64,
    overlap: i64,
    boundary: &str,
) -> PyResult<Py<ChunkTextIter>> {
    // The text's UTF-8 was already forced by the wrapper's from_py_with
    // walk (argument-0 position, the list spelling's own extraction
    // slot), and every other argument was likewise pyo3-converted in
    // signature order ahead of the body, exactly the list spelling's
    // wrapper, so this re-borrow of the cached UTF-8 cannot fail and
    // the checks below run in the list spelling's body order.
    let s = text.to_str()?;
    validate_count_overlap("max_chars", max_chars, overlap)?;
    let boundary_kind = parse_boundary(boundary)?;
    let max_chars = max_chars as usize;
    let overlap = overlap as usize;
    let chunks =
        py.detach(|| chunk_impl::chunk_text_overlapping(s, max_chars, overlap, boundary_kind));
    Py::new(py, ChunkTextIter(EagerIter::new(py, text, chunks)))
}

/// `tors.chunk_by_words(text, words_per_chunk, *, overlap=0)`:
/// word-count-windowed chunking. Each chunk spans `words_per_chunk`
/// consecutive real word tokens, not `word_bounds`' raw segment count:
/// `word_bounds` gives an inter-word space run its own segment, so
/// grouping raw segments would silently mean "words_per_chunk roughly
/// halved" on ordinary prose (see `chunk_by_segment_impl::chunk_by_words`'s doc for
/// the full reasoning). `(start, end)` codepoint offsets span the first
/// included token's start through the last's end, not through any
/// trailing whitespace after it, so unlike `chunk_text` this is not a
/// covering partition (chunks are not necessarily contiguous). `overlap`
/// words repeat at the start of the next chunk: the semantic-chunking
/// RAG shape, measured in units rather than a character budget. The
/// final chunk may hold fewer than `words_per_chunk` tokens when the
/// total doesn't divide evenly. Empty text, or text with no word tokens
/// at all, returns `[]`.
///
/// `words_per_chunk < 1` or `overlap < 0` raise `ValueError`; `overlap >=
/// words_per_chunk` raises `ValueError` (no forward progress: each
/// chunk's stride is `words_per_chunk - overlap` tokens, and unlike
/// `chunk_text`'s character-granularity overlap this stride is always
/// `>= 1` by construction once validated, so no runtime snap-fallback
/// is needed).
///
/// GIL model: the whole segment + window pass runs under one
/// `py.detach`; the return marshalling is O(chunks) 2-tuples of ints.
#[pyfunction(signature = (text, words_per_chunk, *, overlap = 0))]
pub fn chunk_by_words(
    py: Python<'_>,
    text: &str,
    words_per_chunk: i64,
    overlap: i64,
) -> PyResult<Vec<(usize, usize)>> {
    validate_count_overlap("words_per_chunk", words_per_chunk, overlap)?;
    let words_per_chunk = words_per_chunk as usize;
    let overlap = overlap as usize;
    Ok(py.detach(|| chunk_by_segment_impl::chunk_by_words(text, words_per_chunk, overlap)))
}

eager_iter_class! {
    /// The streaming twin of [`chunk_by_words`]: same shape as [`ChunkTextIter`].
    ChunkByWordsIter, (usize, usize);
}

/// `tors.chunk_by_words_iter(text, words_per_chunk, *, overlap=0)`:
/// [`chunk_by_words`]'s streaming spelling; see [`ChunkByWordsIter`].
/// Error precedence is [`chunk_by_words`]'s exactly, for conversion
/// errors and validation errors alike: the iter twin's pyo3 wrapper
/// converts `text` with the same `&str` conversion the list spelling's
/// wrapper applies to its own `text` argument (the shared
/// `convert_str_arg` walk, in the same argument-0 slot, so a
/// lone-surrogate `str` raises `UnicodeEncodeError` ahead of every
/// other argument's error), then `words_per_chunk`, then `overlap`, in
/// signature order (the same conversions, in the same order, the
/// list spelling's wrapper performs), and the body then validates in
/// the list spelling's own order (the count/overlap `ValueError`s),
/// the list spelling's left-to-right argument extraction order,
/// family-wide, pinned by tests/test_chunk_text.py::TestErrorPrecedence.
#[pyfunction(signature = (text, words_per_chunk, *, overlap = 0))]
pub fn chunk_by_words_iter(
    py: Python<'_>,
    #[pyo3(from_py_with = convert_str_arg)] text: Bound<'_, PyString>,
    words_per_chunk: i64,
    overlap: i64,
) -> PyResult<Py<ChunkByWordsIter>> {
    // The wrapper already ran the text's &str conversion in the list
    // spelling's argument-0 slot (see chunk_text_iter's comment for the
    // full rationale); this re-borrow of the cached UTF-8 cannot fail.
    let s = text.to_str()?;
    validate_count_overlap("words_per_chunk", words_per_chunk, overlap)?;
    let words_per_chunk = words_per_chunk as usize;
    let overlap = overlap as usize;
    let chunks = py.detach(|| chunk_by_segment_impl::chunk_by_words(s, words_per_chunk, overlap));
    Py::new(py, ChunkByWordsIter(EagerIter::new(py, text, chunks)))
}

/// `tors.chunk_by_sentences(text, sentences_per_chunk, *, overlap=0)`:
/// [`chunk_by_words`]'s sentence-count twin. Each chunk spans
/// `sentences_per_chunk` consecutive UAX #29 sentence segments
/// (`sentence_bounds`), `overlap` sentences repeated. Same argument
/// contract, same empty-input answer, same forward-progress-by-
/// construction guarantee.
///
/// GIL model: identical to [`chunk_by_words`].
#[pyfunction(signature = (text, sentences_per_chunk, *, overlap = 0))]
pub fn chunk_by_sentences(
    py: Python<'_>,
    text: &str,
    sentences_per_chunk: i64,
    overlap: i64,
) -> PyResult<Vec<(usize, usize)>> {
    validate_count_overlap("sentences_per_chunk", sentences_per_chunk, overlap)?;
    let sentences_per_chunk = sentences_per_chunk as usize;
    let overlap = overlap as usize;
    Ok(py.detach(|| chunk_by_segment_impl::chunk_by_sentences(text, sentences_per_chunk, overlap)))
}

eager_iter_class! {
    /// The streaming twin of [`chunk_by_sentences`]: same shape as [`ChunkTextIter`].
    ChunkBySentencesIter, (usize, usize);
}

/// `tors.chunk_by_sentences_iter(text, sentences_per_chunk, *,
/// overlap=0)`: [`chunk_by_sentences`]'s streaming spelling; see
/// [`ChunkBySentencesIter`]. Error precedence is
/// [`chunk_by_sentences`]'s exactly, for conversion errors and
/// validation errors alike: the iter twin's pyo3 wrapper converts
/// `text` with the same `&str` conversion the list spelling's wrapper
/// applies to its own `text` argument (the shared `convert_str_arg`
/// walk, in the same argument-0 slot, so a lone-surrogate `str`
/// raises `UnicodeEncodeError` ahead of every other argument's
/// error), then `sentences_per_chunk`, then `overlap`, in signature
/// order (the same conversions, in the same order, the list
/// spelling's wrapper performs), and the body then validates in the
/// list spelling's own order (the count/overlap `ValueError`s),
/// the list spelling's left-to-right argument extraction order,
/// family-wide, pinned by tests/test_chunk_text.py::TestErrorPrecedence.
#[pyfunction(signature = (text, sentences_per_chunk, *, overlap = 0))]
pub fn chunk_by_sentences_iter(
    py: Python<'_>,
    #[pyo3(from_py_with = convert_str_arg)] text: Bound<'_, PyString>,
    sentences_per_chunk: i64,
    overlap: i64,
) -> PyResult<Py<ChunkBySentencesIter>> {
    // The wrapper already ran the text's &str conversion in the list
    // spelling's argument-0 slot (see chunk_text_iter's comment for the
    // full rationale); this re-borrow of the cached UTF-8 cannot fail.
    let s = text.to_str()?;
    validate_count_overlap("sentences_per_chunk", sentences_per_chunk, overlap)?;
    let sentences_per_chunk = sentences_per_chunk as usize;
    let overlap = overlap as usize;
    let chunks =
        py.detach(|| chunk_by_segment_impl::chunk_by_sentences(s, sentences_per_chunk, overlap));
    Py::new(py, ChunkBySentencesIter(EagerIter::new(py, text, chunks)))
}

/// `tors.chunk_by_paragraphs(text, paragraphs_per_chunk, *, overlap=0)`:
/// [`chunk_by_words`]/[`chunk_by_sentences`]'s paragraph-count twin. Each
/// chunk spans `paragraphs_per_chunk` consecutive paragraphs, `overlap`
/// paragraphs repeated. A paragraph boundary here is a run of 2+
/// consecutive newline characters (`\r\n` counts as one unit, matching
/// `tors.normalize`'s own CR/CRLF folding), the same "2+ newlines is the
/// surviving paragraph gap" convention `normalize` already establishes.
/// This is a heuristic, not a Unicode Standard segmentation (there is no
/// UAX for paragraphs, unlike UAX #29 for words/sentences): a single `\n`
/// is ordinary content, not a break. Same argument contract, same
/// empty-input answer, same forward-progress-by-construction guarantee
/// as its siblings.
///
/// GIL model: identical to [`chunk_by_words`].
#[pyfunction(signature = (text, paragraphs_per_chunk, *, overlap = 0))]
pub fn chunk_by_paragraphs(
    py: Python<'_>,
    text: &str,
    paragraphs_per_chunk: i64,
    overlap: i64,
) -> PyResult<Vec<(usize, usize)>> {
    validate_count_overlap("paragraphs_per_chunk", paragraphs_per_chunk, overlap)?;
    let paragraphs_per_chunk = paragraphs_per_chunk as usize;
    let overlap = overlap as usize;
    Ok(py
        .detach(|| chunk_by_segment_impl::chunk_by_paragraphs(text, paragraphs_per_chunk, overlap)))
}

eager_iter_class! {
    /// The streaming twin of [`chunk_by_paragraphs`]: same shape as
    /// [`ChunkTextIter`], and the same rationale as every other `_iter`
    /// spelling: the list retains every Python tuple at once. `word_bounds`
    /// on 12 MiB of prose produces 3.67M spans; its shared chunked
    /// marshalling yields the GIL during construction but does not reduce
    /// that peak memory. A paragraph-heavy corpus (a multi-MiB article dump
    /// or report batch, one blank line per record) is in that piece-count
    /// class, chunking into hundreds of thousands of pieces.
    ChunkByParagraphsIter, (usize, usize);
}

/// `tors.chunk_by_paragraphs_iter(text, paragraphs_per_chunk, *,
/// overlap=0)`: [`chunk_by_paragraphs`]'s streaming spelling; see
/// [`ChunkByParagraphsIter`]. Same `(start, end)` sequence, same
/// argument contract, the `EagerIter` shape (whole scan under one
/// `py.detach` at construction, one 2-tuple per `__next__`). Error
/// precedence is [`chunk_by_paragraphs`]'s exactly, for conversion
/// errors and validation errors alike: the iter twin's pyo3 wrapper
/// converts `text` with the same `&str` conversion the list spelling's
/// wrapper applies to its own `text` argument (the shared
/// `convert_str_arg` walk, in the same argument-0 slot, so a
/// lone-surrogate `str` raises `UnicodeEncodeError` ahead of every
/// other argument's error), then `paragraphs_per_chunk`, then
/// `overlap`, in signature order (the same conversions, in the same
/// order, the list spelling's wrapper performs), and the body then
/// validates in the list spelling's own order (the count/overlap
/// `ValueError`s), the list spelling's left-to-right argument
/// extraction order, family-wide, pinned by
/// tests/test_chunk_text.py::TestErrorPrecedence.
#[pyfunction(signature = (text, paragraphs_per_chunk, *, overlap = 0))]
pub fn chunk_by_paragraphs_iter(
    py: Python<'_>,
    #[pyo3(from_py_with = convert_str_arg)] text: Bound<'_, PyString>,
    paragraphs_per_chunk: i64,
    overlap: i64,
) -> PyResult<Py<ChunkByParagraphsIter>> {
    // The wrapper already ran the text's &str conversion in the list
    // spelling's argument-0 slot (see chunk_text_iter's comment for the
    // full rationale); this re-borrow of the cached UTF-8 cannot fail.
    let s = text.to_str()?;
    validate_count_overlap("paragraphs_per_chunk", paragraphs_per_chunk, overlap)?;
    let paragraphs_per_chunk = paragraphs_per_chunk as usize;
    let overlap = overlap as usize;
    let chunks =
        py.detach(|| chunk_by_segment_impl::chunk_by_paragraphs(s, paragraphs_per_chunk, overlap));
    Py::new(py, ChunkByParagraphsIter(EagerIter::new(py, text, chunks)))
}

/// `tors.chunk_hierarchical(text, max_chars, separators=None, *,
/// overlap=0, overlap_boundary="grapheme")`: priority-ordered fallback
/// chunking. Produces `(start, end)`
/// codepoint pairs, each chunk at most `max_chars` codepoints, cut at the
/// coarsest separator level that fits within budget, falling back to
/// progressively finer levels only when a coarser one has no in-budget
/// cut over the current window. This is the same pattern LangChain's
/// `RecursiveCharacterTextSplitter` popularized (default separators
/// `["\n\n", "\n", " ", ""]`), except tors's default hierarchy uses its
/// own accurate UAX #29 segmenters instead of literal guesses.
///
/// `separators=None` (the default): heading → paragraph → sentence →
/// word → a grapheme-safe raw cut, always the final, unconditional
/// fallback that never fails to produce a chunk. The heading level
/// bounds chunks at ATX markdown heading lines: a section's
/// content never merges across a heading of higher rank, each cut lands
/// BEFORE the heading (the heading rides with the section that follows
/// it; the newline run before it is dropped, the paragraph gap's own
/// convention), and a whole-document budget over a heading-bearing
/// document comes back as its sections, not one giant chunk. The level
/// is ATX-only — verified against the documents engines' emitters
/// (pdf_oxide, anydoc, html-to-markdown-rs all emit ATX; setext
/// underlines are excluded) — tracks fenced code blocks (`# comment`
/// inside a fence is code, not a heading), and is gated: text with no
/// `#` byte never realizes it, so heading-free input skips it entirely.
/// Precedence: budget > heading > paragraph > sentence > word (a section
/// wider than `max_chars` still splits at finer levels).
///
/// `separators=[...]`: a caller-supplied
/// list of literal strings (not regex; a documented scope line, see
/// `src/chunk_hierarchical_impl.rs`), coarsest first, e.g.
/// `["\n## ", "\n\n", ". ", " "]` for markdown-header-aware chunking.
/// This replaces the default hierarchy for the levels it specifies, but the
/// grapheme-safe raw cut is still always appended as the final fallback
/// regardless (unlike LangChain, no trailing `""` sentinel is required).
/// The reserved literal `"heading"` is the heading level itself (the
/// explicit opt-in for custom hierarchies), not a split on the word.
/// A `None` entry in an otherwise-literal list splices the default
/// hierarchy's accurate levels in at that position:
/// `["\n", None]` is line → heading → paragraph → sentence → word → raw
/// cut: the
/// line-oriented-text shape (a chat thread, one message per line, never
/// split mid-line) whose oversized-line fallback is the real UAX #29
/// segmenter rather than the `". "`/`" "` literal guesses an all-literal
/// list would pin it to. `[None]` is identical to `separators=None`.
///
/// Unlike `chunk_text`, this is not a lossless covering partition: at
/// every level except the raw cut, the separator itself is dropped
/// between chunks (the same convention `chunk_by_paragraphs` already
/// applies to blank-line runs), since a caller splitting on a marker wants
/// it gone, not duplicated. `overlap` snaps the next chunk's start backward
/// to the nearest grapheme boundary (not necessarily a semantic
/// paragraph/sentence/word boundary; a documented simplification of the
/// single-hierarchy overlap snap `chunk_text_overlapping` uses), with the
/// same decline-the-snap degradation when the overlap would not buy new
/// context: a grapheme-snapped target reaching the chunk's own start (a
/// too-short chunk, or one whose overlap window is consumed by a
/// multi-codepoint cluster such as `\r\n`), or a snapped start whose own
/// chunk would end at or before the previous chunk's end (a span strictly
/// inside its predecessor, the same text re-embedded). Either way the
/// transition silently degrades to zero overlap rather than stall or
/// violate the invariants.
///
/// `overlap_boundary="word"` opts the snap into word-aware tails:
/// the composition order is grapheme snap, then word snap, then the
/// decline-the-snap lookahead. The grapheme candidate lands first (never
/// mid-cluster), then the snap moves further back to the nearest UAX #29
/// word boundary at or before it — the same word-bounds level the default
/// hierarchy already builds, realized lazily at the first snap that
/// consults it and shared with any window that descends to it (a
/// hierarchy with no word level at all — an all-literal custom list —
/// builds the same one-off word-bounds level at the first snap). A
/// mid-word overlap tail therefore starts at its word's first codepoint
/// instead; when the word level has no boundary in the snap-back range
/// (dense CJK/Thai runs, one long token) the plain grapheme candidate is
/// kept, and at `overlap=0` the mode is accepted and is a no-op (no snap
/// site ever runs). The word-snapped candidate then goes through the
/// decline-the-snap lookahead unchanged — it may land at or before the
/// previous chunk's start, in which case the transition degrades to zero
/// overlap exactly as a grapheme candidate reaching that far would; no
/// chunk is ever contained in (or duplicated across) its predecessor.
/// Unknown values raise `ValueError` naming the closed set
/// `('grapheme', 'word')`, unconditionally at the argument boundary (an
/// irrelevant knob never errors late).
///
/// `max_chars < 1` or `overlap < 0` raise `ValueError`. Empty `text`
/// returns `[]`. An empty `separators` list is legal and skips straight to
/// the raw-cut fallback for every chunk.
///
/// Cost at document scale is the levels your budget actually consults:
/// each level's scan runs at most once per call, at its first
/// consultation, so a budget that never falls past the paragraph level
/// never pays the sentence or word walks at all, and duplicate entries
/// (`None` or a repeated literal) are deduped: `[None] * 100` and
/// `[" "] * 100` cost what the single entry does.
///
/// GIL model: identical to `chunk_by_words`. The whole multi-level scan
/// runs under one `py.detach`; the return marshalling is O(chunks)
/// 2-tuples of ints.
#[pyfunction(signature = (text, max_chars, separators = None, *, overlap = 0, overlap_boundary = "grapheme"))]
pub fn chunk_hierarchical(
    py: Python<'_>,
    text: &str,
    max_chars: i64,
    separators: Option<Bound<'_, PyAny>>,
    overlap: i64,
    overlap_boundary: &str,
) -> PyResult<Vec<(usize, usize)>> {
    validate_count_overlap("max_chars", max_chars, overlap)?;
    // The closed-set knob, validated unconditionally at the argument
    // boundary (an irrelevant knob never errors late — the same discipline
    // scrub_pii's `families=` applies), with the accepted set named in the
    // message so the error is its own documentation.
    let boundary = match overlap_boundary {
        "grapheme" => chunk_hierarchical_impl::OverlapBoundary::Grapheme,
        "word" => chunk_hierarchical_impl::OverlapBoundary::Word,
        other => {
            return Err(PyValueError::new_err(format!(
                "overlap_boundary must be one of ('grapheme', 'word'), not {other:?}"
            )));
        }
    };
    let max_chars = max_chars as usize;
    let overlap = overlap as usize;
    // Extract through the bounded manual walk (`bounded_str_list`,
    // src/py/_borrow.rs) so a lying `__len__` cannot trigger an
    // uncatchable Vec capacity overflow. None stays None: an empty
    // `separators` list is a distinct selection (raw cut only) from the
    // `None` default hierarchy.
    let separators: Option<Vec<Option<String>>> = match separators {
        None => None,
        Some(any) => {
            let mut list: Vec<Option<String>> = Vec::new();
            bounded_str_list("chunk_hierarchical", "separators", &any, |handle| {
                list.push(handle.extract::<Option<String>>()?);
                Ok(())
            })?;
            Some(list)
        }
    };
    // The one intermediate materialization pyo3's borrowed-Vec
    // limitation forces (`Option<Vec<Option<&str>>>` cannot be extracted
    // directly: FromPyObject is not general enough over the borrowed
    // element lifetime): O(list) transient, owned Strings freed with the
    // call. The slot list the core builds from it is O(distinct entries)
    // after the dedup, so the pathological `[None] * N` spellings pay
    // this pass and nothing beyond it.
    let seps: Option<Vec<Option<&str>>> = separators
        .as_ref()
        .map(|v| v.iter().map(|entry| entry.as_deref()).collect());
    Ok(py.detach(|| {
        chunk_hierarchical_impl::chunk_hierarchical(
            text,
            max_chars,
            seps.as_deref(),
            overlap,
            boundary,
        )
    }))
}

/// Extract one chunking budget argument through the shared `__index__` protocol
/// (`bool` rejected, int-likes accepted), then enforce its floor. Values past
/// `usize::MAX` map to `ValueError`, matching the crate's size-argument
/// convention.
fn extract_budget(obj: &Bound<'_, PyAny>, name: &str, minimum: usize) -> PyResult<usize> {
    let index = extract_index(obj, name)?;
    if index.lt(minimum)? {
        // Format the offending value only when it fits an i64: calling
        // str() on an arbitrarily huge negative int would hit CPython's
        // integer-string digit limit and replace this diagnostic.
        let message = match index.extract::<i64>() {
            Ok(value) => format!("{name} must be >= {minimum}, got {value}"),
            Err(_) => format!("{name} must be >= {minimum}"),
        };
        return Err(PyValueError::new_err(message));
    }
    index
        .extract::<usize>()
        .map_err(|_| PyValueError::new_err(format!("{name} is out of range")))
}

fn extract_max_chars(obj: &Bound<'_, PyAny>) -> PyResult<usize> {
    extract_budget(obj, "max_chars", 1)
}

fn extract_overlap(obj: &Bound<'_, PyAny>) -> PyResult<usize> {
    extract_budget(obj, "overlap", 0)
}

/// Rewrite strictly ascending UTF-8 byte offsets into Python codepoint offsets
/// in one forward pass over `text`, with O(1) extra space. The core emits
/// starts and ends as two strictly increasing streams, so merging their next
/// offsets visits every byte once without backtracking.
fn to_codepoint_offsets(text: &str, chunks: &mut [MarkdownChunk]) {
    if text.is_ascii() || chunks.is_empty() {
        return;
    }
    let mut byte = 0usize;
    let mut chars = 0usize;
    let mut start_idx = 0usize;
    let mut end_idx = 0usize;
    while start_idx < chunks.len() || end_idx < chunks.len() {
        let next_start = chunks
            .get(start_idx)
            .map_or(usize::MAX, |chunk| chunk.start);
        let next_end = chunks.get(end_idx).map_or(usize::MAX, |chunk| chunk.end);
        let target = next_start.min(next_end);
        while byte < target {
            let Some(ch) = text[byte..].chars().next() else {
                break;
            };
            byte += ch.len_utf8();
            chars += 1;
        }
        if next_start == target {
            chunks[start_idx].start = chars;
            start_idx += 1;
        }
        if next_end == target {
            chunks[end_idx].end = chars;
            end_idx += 1;
        }
    }
}

/// Marshal the core's chunks as offset-only dicts: interned keys, one cached
/// Python string per unique heading title, one cached tuple per section path,
/// and chunked GIL-yielding fills through the crate's shared cadence.
fn marshal_chunks(py: Python<'_>, output: PythonChunkMarkdown) -> PyResult<Py<PyList>> {
    let PythonChunkMarkdown {
        chunks,
        titles,
        section_title_ids,
    } = output;
    if chunks.is_empty() {
        return Ok(PyList::empty(py).unbind());
    }
    let list = new_untracked_list(py, chunks.len())?;
    let start_key = intern!(py, "start");
    let end_key = intern!(py, "end");
    let section_path_key = intern!(py, "section_path");
    let mut cadence = ChunkedYield::over(chunks.len());
    let mut title_strings: Vec<Option<Py<PyString>>> = titles.iter().map(|_| None).collect();
    let mut section_tuples: Vec<Option<Py<PyTuple>>> =
        section_title_ids.iter().map(|_| None).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        cadence.at(py, index);
        let section_id = chunk.section_id;
        let section_tuple =
            if let Some(cached) = section_tuples.get(section_id).and_then(Option::as_ref) {
                cached.clone_ref(py)
            } else {
                let title_ids = section_title_ids
                    .get(section_id)
                    .expect("every chunk's section id has a title-id path");
                let mut elements: Vec<Py<PyString>> = Vec::with_capacity(title_ids.len());
                for &title_id in title_ids.iter() {
                    let slot = title_strings
                        .get_mut(title_id)
                        .expect("every title id indexes the title table");
                    if slot.is_none() {
                        let title = titles
                            .get(title_id)
                            .expect("every title id has an interned title");
                        *slot = Some(PyString::new(py, title.as_ref()).unbind());
                    }
                    elements.push(
                        slot.as_ref()
                            .expect("the title slot was populated above")
                            .clone_ref(py),
                    );
                }
                let tuple = PyTuple::new(py, elements)?.unbind();
                *section_tuples
                    .get_mut(section_id)
                    .expect("every chunk's section id indexes the tuple table") =
                    Some(tuple.clone_ref(py));
                tuple
            };
        let dict = PyDict::new(py);
        dict.set_item(start_key, chunk.start)?;
        dict.set_item(end_key, chunk.end)?;
        dict.set_item(section_path_key, &section_tuple)?;
        list.set_item(index, dict)?;
    }
    track_filled_list(&list);
    Ok(list.unbind())
}

/// `tors.chunk_markdown(text, max_chars, *, overlap=0) -> list[MarkdownChunk]`:
/// section-aware Markdown chunking into offset-only `MarkdownChunk` dicts.
///
/// Each dict carries `start` and `end` as Python str index (codepoint) offsets
/// whose slice `text[start:end]` is the verbatim chunk, plus `section_path` as
/// the enclosing ATX heading titles outermost first (`()` for preamble
/// content). Fenced code blocks and GFM pipe tables stay atomic; an atomic
/// block wider than `max_chars` is emitted alone as one oversized chunk (the
/// documented single-block budget exception), and a single oversized grapheme
/// cluster is kept whole. Overlap is word-aligned, confined to one section,
/// never taken from an atomic block or heading line, and declines whenever it
/// would stall or pull a chunk past its budget. Empty or whitespace-only text
/// returns `[]` after the budget arguments are validated.
///
/// `max_chars` and `overlap` follow the shared `__index__` protocol (`bool`
/// rejected with `TypeError`); `max_chars < 1`, `overlap < 0`, and
/// `overlap >= max_chars` raise `ValueError` before any chunking runs.
///
/// GIL model: scanning, block segmentation, packing, and the byte-to-codepoint
/// offset conversion run under one `py.detach`; the return marshalling yields
/// the GIL at the shared [`ChunkedYield`] cadence and builds each offset-only
/// dict with interned keys and cached per-title strings and per-section path
/// tuples.
#[pyfunction(signature = (text, max_chars, *, overlap = 0))]
pub fn chunk_markdown(
    py: Python<'_>,
    text: &str,
    #[pyo3(from_py_with = extract_max_chars)] max_chars: usize,
    #[pyo3(from_py_with = extract_overlap)] overlap: usize,
) -> PyResult<Py<PyList>> {
    if overlap >= max_chars {
        return Err(PyValueError::new_err(format!(
            "overlap must be < max_chars, got overlap={overlap}, max_chars={max_chars}"
        )));
    }
    let output = py
        .detach(|| {
            let mut output =
                chunk_markdown_impl::chunk_markdown_for_python(text, max_chars, overlap)?;
            to_codepoint_offsets(text, &mut output.chunks);
            Ok::<_, chunk_markdown_impl::ChunkMarkdownError>(output)
        })
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    marshal_chunks(py, output)
}

/// `tors.chunk_by_lines(text, lines_per_chunk, *, overlap=0)`:
/// [`chunk_by_words`]/[`chunk_by_sentences`]/[`chunk_by_paragraphs`]'s
/// line-count twin. Each chunk spans `lines_per_chunk` consecutive lines,
/// `overlap` lines repeated at the start of the next chunk. A line break
/// is a `\n`, a lone `\r`, or a `\r\n` pair counted as one unit (the same
/// CR/CRLF folding convention `chunk_by_paragraphs` and `normalize`'s own
/// pipeline use; `str.splitlines`' exotic separators (`\v`, `\f`, NEL,
/// LS, PS) are not breaks here). A line counts as a line only when it
/// carries at least one non-whitespace codepoint, the same real-token
/// discipline `chunk_by_words` applies to word segments: blank lines
/// neither count toward `lines_per_chunk` nor split a chunk's interior
/// (they ride along inside a chunk's span exactly as inter-word
/// whitespace rides along in `chunk_by_words`), so a caller reaching for
/// `lines_per_chunk=200` gets 200 content lines. "Non-whitespace" is
/// definitional here: the Unicode `White_Space` property
/// (`char::is_whitespace`), under which an NBSP-only line is blank and
/// U+001C–U+001F (FS/GS/RS/US) count as line content, diverging from
/// Python's `str.isspace()` (which treats those four as whitespace) and
/// from `str.splitlines` (which even breaks on them; tors does not).
/// `(start, end)` offsets span the first included line's start through
/// the last included line's end (not through the trailing break after
/// it: non-overlapping chunks are not necessarily contiguous). The final
/// chunk may hold fewer lines when the total doesn't divide evenly.
/// Empty text, or text with no content lines at all, returns `[]`. A
/// trailing break at end of text yields no trailing empty line.
///
/// `lines_per_chunk < 1` or `overlap < 0` raise `ValueError`; `overlap >=
/// lines_per_chunk` raises `ValueError` (no forward progress: each
/// chunk's stride is `lines_per_chunk - overlap` lines, always `>= 1` by
/// construction once validated, so no runtime snap-fallback is needed).
///
/// GIL model: identical to [`chunk_by_words`].
#[pyfunction(signature = (text, lines_per_chunk, *, overlap = 0))]
pub fn chunk_by_lines(
    py: Python<'_>,
    text: &str,
    lines_per_chunk: i64,
    overlap: i64,
) -> PyResult<Vec<(usize, usize)>> {
    validate_count_overlap("lines_per_chunk", lines_per_chunk, overlap)?;
    let lines_per_chunk = lines_per_chunk as usize;
    let overlap = overlap as usize;
    Ok(py.detach(|| chunk_by_segment_impl::chunk_by_lines(text, lines_per_chunk, overlap)))
}

eager_iter_class! {
    /// The streaming twin of [`chunk_by_lines`]: same shape as
    /// [`ChunkTextIter`], and the same rationale as every other `_iter`
    /// spelling: the list retains every Python tuple at once. `word_bounds`
    /// on 12 MiB of prose produces 3.67M spans; its shared chunked
    /// marshalling yields the GIL during construction but does not reduce
    /// that peak memory. A line-oriented corpus (a multi-MiB log or
    /// transcript) is in that piece-count class, chunking into hundreds of
    /// thousands of pieces.
    ChunkByLinesIter, (usize, usize);
}

/// `tors.chunk_by_lines_iter(text, lines_per_chunk, *, overlap=0)`:
/// [`chunk_by_lines`]'s streaming spelling; see [`ChunkByLinesIter`].
/// Error precedence is [`chunk_by_lines`]'s exactly, for conversion
/// errors and validation errors alike: the iter twin's pyo3 wrapper
/// converts `text` with the same `&str` conversion the list spelling's
/// wrapper applies to its own `text` argument (the shared
/// `convert_str_arg` walk, in the same argument-0 slot, so a
/// lone-surrogate `str` raises `UnicodeEncodeError` ahead of every
/// other argument's error), then `lines_per_chunk`, then `overlap`, in
/// signature order (the same conversions, in the same order, the
/// list spelling's wrapper performs), and the body then validates in
/// the list spelling's own order (the count/overlap `ValueError`s),
/// the list spelling's left-to-right argument extraction order,
/// family-wide, pinned by tests/test_chunk_text.py::TestErrorPrecedence.
#[pyfunction(signature = (text, lines_per_chunk, *, overlap = 0))]
pub fn chunk_by_lines_iter(
    py: Python<'_>,
    #[pyo3(from_py_with = convert_str_arg)] text: Bound<'_, PyString>,
    lines_per_chunk: i64,
    overlap: i64,
) -> PyResult<Py<ChunkByLinesIter>> {
    // The wrapper already ran the text's &str conversion in the list
    // spelling's argument-0 slot (see chunk_text_iter's comment for the
    // full rationale); this re-borrow of the cached UTF-8 cannot fail.
    let s = text.to_str()?;
    validate_count_overlap("lines_per_chunk", lines_per_chunk, overlap)?;
    let lines_per_chunk = lines_per_chunk as usize;
    let overlap = overlap as usize;
    let chunks = py.detach(|| chunk_by_segment_impl::chunk_by_lines(s, lines_per_chunk, overlap));
    Py::new(py, ChunkByLinesIter(EagerIter::new(py, text, chunks)))
}

/// `tors.chunk_overlap_cost(overlap) -> float`: the index-inflation factor
/// `1 / (1 - overlap)` for an overlap ratio in `[0.0, 1.0)`, the cost side
/// of the chunk family's overlap knobs. The 2026 systematic chunking
/// study (Bennani & Moslonka 2026, "A Systematic Analysis of Chunking
/// Strategies for Reliable Question Answering", arXiv 2601.14123,
/// Finding F1) measured that adding 10-20% overlap did NOT improve
/// retrieval (`|Delta BERTScore| <= 0.004`, EM differences `<= 0.001`)
/// while chunk count and index size inflate by exactly `1 / (1 - r)`
/// (their example: `r = 0.2` is 1.25x more chunks, ingestion time and
/// storage), so the study's recommendation is `overlap = 0` unless you
/// have evidence your retriever benefits from boundary redundancy, which
/// is why every member of this family defaults to `overlap=0`. This
/// function prices that knob: what a given `overlap` costs the index.
///
/// `overlap` must be a finite float in `[0.0, 1.0)`: negative values and
/// values at or past 1.0 raise `ValueError` (the factor diverges as
/// `overlap` approaches 1: the asymptote IS the answer, an `overlap = 1`
/// chunker never advances and an index built from it is infinite, so the
/// error names the asymptote rather than returning `inf`; `NaN` is
/// rejected with the other out-of-range values). Pure float arithmetic:
/// no detach (the `simhash_distance`/`lsh_probability` zero-detach class,
/// the work is strictly less than the argument extraction around it), no
/// aio twin.
#[pyfunction(signature = (overlap))]
pub fn chunk_overlap_cost(_py: Python<'_>, overlap: f64) -> PyResult<f64> {
    // One rejection message covering every out-of-range shape (negative,
    // NaN, at-or-past the asymptote), the asymptote named because it is
    // the mathematical answer the caller may be probing for.
    if !overlap.is_finite() || overlap < 0.0 || overlap >= 1.0 {
        return Err(PyValueError::new_err(format!(
            "overlap must be in [0.0, 1.0): 1/(1-overlap) inflates without bound as overlap \
             approaches 1 (the asymptote), got {overlap}"
        )));
    }
    Ok(1.0 / (1.0 - overlap))
}

/// `tors.chunk_quality(chunks, text, *, tau=0) -> dict`: the two intrinsic
/// chunk-quality metrics of the LREC 2026 adaptive-chunking study
/// (de Moura Júnior, Lelong & Blangero, "Adaptive Chunking",
/// arXiv 2603.25333, `ekimetrics/adaptive-chunking`) over the caller's
/// own chunk spans: the
/// `(start, end)` tuples any member of the chunk family returns, or any
/// hand-built spans. See `src/chunk_quality_impl.rs` for the metrics'
/// definitions and their study.
///
/// Returns `{"integrity": float, "cohesion": float}`, both in `[0.0,
/// 1.0]`, both keys always present. `integrity` is the study's Block
/// Integrity: the fraction of the text's UAX #29 sentences (the suite's
/// own segmentation standing in for the study's gold blocks) that NO
/// chunk boundary crosses, a boundary crossing when it falls strictly
/// inside a sentence's span farther than `tau` codepoints (the tolerance,
/// default 0, for segmenter jitter) from both edges. `cohesion` is the
/// study's Intra-Chunk Cohesion as tors's DEPENDENCY-FREE LEXICAL PROXY:
/// the mean Dice coefficient over the width-3 word-shingle sets
/// (`shingle_dice`'s exact quantity, the suite's own shingle primitives)
/// of each sentence and its containing chunk. The honest caveat: the
/// study's ICC uses embedding cosine similarity; tors's proxy is a
/// different, weaker, but usable signal (it rewards vocabulary-sharing
/// chunks, cannot see wordless topical continuity, and inherits the
/// shingle family's empty-set conventions), not the paper's number, and
/// the two must never be compared as if interchangeable.
///
/// Degenerate inputs are pinned shapes, never errors: an empty chunk
/// list or empty text gives `{"integrity": 1.0, "cohesion": 0.0}` (no
/// boundary crosses anything, vacuously; no sentence-chunk pair exists,
/// the conservative 0/0 pin). A span out of `text`'s range or with
/// `start > end` raises `ValueError`; `tau < 0` raises `ValueError`.
/// The `chunks` walk is capped at `MAX_QUALITY_SPANS` (2,000,000 spans,
/// the documents-scale bound — a 9.9 MB document at a 50-codepoint
/// budget is ~220,000 spans, well inside it): past the cap the walk
/// refuses with a catchable `ValueError`, the DoS backstop, not a
/// config-list ceiling (the 100,000-item config-list cap is sized for
/// caller-typed rule/separator lists, not document-scale chunk output).
///
/// GIL model: the `chunks` walk and the `tau` validation under the GIL,
/// the whole segment/shingle/score pass under one `py.detach`, the
/// residue a two-key dict.
#[pyfunction(signature = (chunks, text, *, tau = 0))]
pub fn chunk_quality(
    py: Python<'_>,
    chunks: Bound<'_, PyAny>,
    text: &str,
    tau: i64,
) -> PyResult<Py<PyAny>> {
    if tau < 0 {
        return Err(PyValueError::new_err(format!(
            "tau must be >= 0, got {tau}"
        )));
    }
    // Bounded manual walk (`bounded_str_list_capped`): never extract via
    // `Vec<(i64, i64)>`, which would size from a lying `__len__`, and
    // refuse bare `str` up front (it would otherwise iterate as single-char
    // sequences). The cap is the documents-scale `MAX_QUALITY_SPANS`, not
    // the config-list `MAX_LIST_ITEMS`.
    // a 50-codepoint budget is ~220,000 spans), and the walk itself
    // never reads `__len__` nor reserves from one — the DoS class the
    // config-list cap exists for does not apply to a push-one-at-a-time
    // data walk, only the runaway-iterator backstop does.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    // The spans are codepoint offsets (the chunk family's units), so the
    // range bound is the char count, never the byte length.
    let text_len = text.chars().count();
    bounded_str_list_capped(
        "chunk_quality",
        "chunks",
        &chunks,
        MAX_QUALITY_SPANS,
        |handle| {
            let (start, end) = handle.extract::<(i64, i64)>()?;
            if start < 0 || end < start || end as usize > text_len {
                return Err(PyValueError::new_err(format!(
                    "chunk_quality: every chunk span must satisfy 0 <= start <= end <= \
                 len(text) (len {text_len}), got ({start}, {end})"
                )));
            }
            spans.push((start as usize, end as usize));
            Ok(())
        },
    )?;
    let quality = py.detach(|| chunk_quality_impl::chunk_quality(&spans, text, tau as usize));
    let out = PyDict::new(py);
    out.set_item("integrity", quality.integrity)?;
    out.set_item("cohesion", quality.cohesion)?;
    Ok(out.into_any().unbind())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_offsets_convert_to_codepoint_offsets_preserving_slices() {
        let text = "# Séction 😀\n\nVoilà le contenu: é😀中.";
        let mut chunks =
            chunk_markdown_impl::chunk_markdown(text, 12, 3).expect("the budget is valid");
        let byte_slices: Vec<&str> = chunks
            .iter()
            .map(|chunk| &text[chunk.start..chunk.end])
            .collect();
        to_codepoint_offsets(text, &mut chunks);
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        for (chunk, expected) in chunks.iter().zip(byte_slices) {
            let start = chars.get(chunk.start).map_or(text.len(), |&(byte, _)| byte);
            let end = chars.get(chunk.end).map_or(text.len(), |&(byte, _)| byte);
            assert_eq!(&text[start..end], expected);
            assert!(chunk.start < chunk.end);
            assert!(chunk.end <= text.chars().count());
        }
        // The ASCII fast path leaves offsets untouched.
        let mut ascii =
            chunk_markdown_impl::chunk_markdown("alpha beta", 5, 0).expect("the budget is valid");
        let before: Vec<(usize, usize)> =
            ascii.iter().map(|chunk| (chunk.start, chunk.end)).collect();
        to_codepoint_offsets("alpha beta", &mut ascii);
        let after: Vec<(usize, usize)> =
            ascii.iter().map(|chunk| (chunk.start, chunk.end)).collect();
        assert_eq!(before, after);
    }
}

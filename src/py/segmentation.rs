use pyo3::Py;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyList, PyString};

use crate::EagerIter;
use crate::py::_borrow::quoted_names;
use crate::py::eager_iter_class;
use crate::py::slice_to_list;
use crate::segmentation_impl::{self, WordFilter};

/// The `filter=` parameter's closed set for the word segmentation family:
/// an untrusted boundary turns an unknown name into a fail-closed
/// `ValueError` naming the accepted set, never a silent default.
fn parse_word_filter(filter: &str) -> PyResult<WordFilter> {
    WordFilter::from_name(filter).ok_or_else(|| {
        PyValueError::new_err(format!(
            "filter must be one of ({}), not {filter:?}",
            quoted_names(WordFilter::NAMES)
        ))
    })
}

/// `tors.grapheme_count`: the number of UAX #29 extended grapheme clusters
/// (the stdlib has no segmenter at all, which is the gap this fills). Backed
/// by `unicode-segmentation` (Unicode 18.0.0 tables) and pinned by the
/// hand-derived table plus structural properties in
/// tests/test_segmentation.py; see `src/segmentation_impl.rs` for the rules
/// cited per case.
///
/// GIL model: whole scan under `py.detach`; the argument borrow is the
/// standard str-in zero-copy alias (or the one-time O(input) UTF-8
/// materialization for the first non-ASCII call); the return is a single
/// int: no list marshalling at all.
#[pyfunction]
pub fn grapheme_count(py: Python<'_>, text: &str) -> usize {
    py.detach(|| segmentation_impl::grapheme_count(text))
}

/// `tors.grapheme_bounds`: the UAX #29 extended grapheme clusters as
/// `(start, end)` pairs in Python str index (codepoint) units, so
/// `text[start:end]` is the cluster; bounds cover `[0, len(text))`
/// contiguously and joining the slices reproduces the input. The list has one
/// entry per cluster, so `len(grapheme_bounds(text)) == grapheme_count(text)`.
/// Pinned by the rule-cited table plus structural properties in
/// tests/test_segmentation.py; see `src/segmentation_impl.rs` for the rules
/// cited per case.
///
/// GIL model: the whole scan under `py.detach`, then the shared
/// `slice_to_list` marshalling (one 2-tuple of ints per cluster, checking
/// every `GIL_YIELD_CHUNK` items and releasing the GIL once per
/// `GIL_YIELD_INTERVAL` on large lists). Clusters are denser than word
/// segments on the same text, so this list is the segmentation family's
/// largest; `grapheme_bounds_iter` is the streaming answer.
#[pyfunction]
pub fn grapheme_bounds(py: Python<'_>, text: &str) -> PyResult<Py<PyList>> {
    let bounds = py.detach(|| segmentation_impl::grapheme_bounds(text));
    slice_to_list(py, &bounds)
}

eager_iter_class! {
    /// The streaming spelling of `grapheme_bounds`: the same `(start, end)`
    /// pairs, in the same order, as the list API (pinned to sequence parity by
    /// tests/test_segmentation.py over every UAX #29 tricky row and hypothesis
    /// text), with the whole segmentation in one detached pass when the
    /// iterator is constructed and one 2-tuple of ints per `__next__` under
    /// the GIL. The design, the eager-at-construction choice (a whole-text
    /// pass avoids carrying segmentation context across mid-text resumes),
    /// and the tradeoff against the list API are [`WordBoundsIter`]'s; the
    /// buffer is the same `EagerIter` core.
    GraphemeBoundsIter, (usize, usize);
}

/// `tors.grapheme_bounds_iter(text)`: the streaming grapheme-cluster surface;
/// see [`GraphemeBoundsIter`]'s docs for the GIL model and [`WordBoundsIter`]'s
/// for the measured tradeoff against the list API.
#[pyfunction]
pub fn grapheme_bounds_iter(
    py: Python<'_>,
    text: Bound<'_, PyString>,
) -> PyResult<Py<GraphemeBoundsIter>> {
    let s = text.to_str()?;
    let bounds = py.detach(|| segmentation_impl::grapheme_bounds(s));
    Py::new(py, GraphemeBoundsIter(EagerIter::new(py, text, bounds)))
}

/// `tors.word_bounds(text, *, filter="all")`: the UAX #29 word-boundary
/// segments as `(start, end)` pairs in Python str index (codepoint) units, so
/// `text[start:end]` is the segment. `filter="all"` (the default) is the
/// contiguous partition covering `[0, len(text))` that joins back to the
/// input; `"non_whitespace"` and `"alphanumeric"` keep the real-word subsets
/// instead, whose spans keep their order and leave gaps where a segment was
/// dropped (see `segmentation_impl::WordFilter` for each mode's exact rule).
/// The full contract is pinned in tests/test_segmentation.py. Offsets, never
/// string lists: marshalling thousands of small PyStrings under the GIL
/// would eat the win.
///
/// GIL model: the whole segmentation runs under `py.detach`, then the shared
/// `slice_to_list` marshalling builds the list of 2-tuples of ints,
/// checking every `GIL_YIELD_CHUNK` items and releasing the GIL once per
/// `GIL_YIELD_INTERVAL` on large lists, with each tuple untracked by the
/// cyclic GC (a 2-tuple of ints is atomic and cannot participate in a
/// reference cycle). `word_bounds_iter` remains the streaming answer for the
/// whole-file case, where it never materializes the Python tuple list.
#[pyfunction(signature = (text, *, filter = "all"))]
pub fn word_bounds(py: Python<'_>, text: &str, filter: &str) -> PyResult<Py<PyList>> {
    let filter = parse_word_filter(filter)?;
    let bounds = py.detach(|| segmentation_impl::word_bounds_filtered(text, filter));
    slice_to_list(py, &bounds)
}

eager_iter_class! {
    /// The streaming spelling of `tors.word_bounds` (v0.4): a lazy iterator
    /// yielding the same `(start, end)` pairs, in the same order, as the list
    /// API, pinned to sequence-parity by tests/test_segmentation.py over every
    /// UAX #29 tricky row and hypothesis text.
    ///
    /// GIL model: the whole segmentation, the same detached core pass the list
    /// API runs, fills an internal bounds buffer under one `py.detach` when the
    /// iterator is constructed and stays GIL-free for its full duration (the
    /// buffer is 16 bytes per segment against the list shape's Python tuples).
    /// Each `__next__` then holds the GIL only to construct one 2-tuple of
    /// ints, µs-scale, so the worst heartbeat gap stays in the ping-floor band
    /// every str-in cell sits in. The list API now marshals through the shared
    /// `slice_to_list`, which also releases the GIL once per
    /// `GIL_YIELD_INTERVAL` on large lists, so the two differ in peak memory,
    /// not in whether the GIL is ever released: the list holds every tuple at
    /// once, the iterator only the tuple being yielded. The iterator stays the
    /// whole-file shape, and the list stays right for small inputs and one-shot
    /// batch work.
    ///
    /// Eager-at-construction is a design requirement: UAX #29 word boundaries are not
    /// safely resumable mid-text (word-class runs span arbitrary distances, so
    /// a chunk-restart would mis-boundary at every cut that lands mid-word, and
    /// the crate exposes no safe-restart points), so the buffer is filled by one
    /// whole-text pass up front rather than per-batch re-segmentation.
    ///
    /// The iterator machinery itself is the shared `EagerIter` core (below).
    /// `sentence_bounds_iter` (v0.8) and `find_patterns_iter` (v0.9) use the
    /// same design over UAX #29 sentence boundaries and search matches; the
    /// eager-at-construction argument holds identically for both (SB6/SB7/SB8
    /// lookahead classes and leftmost-longest resume-at-match-end state span
    /// arbitrary distances, so per-batch restarts would mis-segment).
    WordBoundsIter, (usize, usize);
}

eager_iter_class! {
    /// The streaming sentence segmentation (v0.8): the same iterator design and
    /// GIL model as [`WordBoundsIter`] over `sentence_bounds`, with the same
    /// sequence as the list API (pinned to sequence-parity), one detached
    /// whole-text pass at construction, one 2-tuple of ints per `__next__`.
    /// Sentence counts are far below word counts on the same text (measured
    /// ~1/22nd on 12 MiB prose), so the streaming shape matters less here than
    /// for `word_bounds`; it exists for symmetry and for whole-corpus sweeps
    /// that never materialize the list.
    SentenceBoundsIter, (usize, usize);
}

/// `tors.word_bounds_iter(text, *, filter="all")`: the streaming
/// segmentation surface, yielding the same `(start, end)` sequence the list
/// API returns for the same `filter`; see [`WordBoundsIter`]'s docs for the
/// GIL model and the tradeoff against the list API.
#[pyfunction(signature = (text, *, filter = "all"))]
pub fn word_bounds_iter(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    filter: &str,
) -> PyResult<Py<WordBoundsIter>> {
    // The text borrow comes first so a lone surrogate in `text` raises its
    // UnicodeEncodeError before an unknown `filter` reaches its ValueError.
    // pyo3 extracts every argument before the body runs, so the list and
    // count spellings get the same order from extraction alone.
    let s = text.to_str()?;
    let filter = parse_word_filter(filter)?;
    let bounds = py.detach(|| segmentation_impl::word_bounds_filtered(s, filter));
    Py::new(py, WordBoundsIter(EagerIter::new(py, text, bounds)))
}

/// `tors.sentence_bounds(text)`: the UAX #29 sentence-boundary segments as
/// `(start, end)` pairs in Python str index (codepoint) units, so
/// `text[start:end]` is the sentence; bounds cover `[0, len(text))` and
/// joining the slices reproduces the input. The stdlib has no sentence
/// segmenter either, the same gap `word_bounds` fills, over the same
/// `unicode-segmentation` tables (rules SB1-SB999), pinned the same way: a
/// hand-derived table of the tricky rows (each derived from the cited rule)
/// plus structural properties, in tests/test_sentence_bounds.py; see
/// `src/segmentation_impl.rs` for the rows cited per case. One presentation
/// quirk to know (UAX #29 itself, pinned): trailing spaces after a sentence
/// terminator belong to the preceding sentence, so segments may carry
/// trailing whitespace. Rule-based UAX #29 only, with no dictionary
/// segmentation for spaceless scripts (Thai/Khmer/Burmese/Japanese word
/// breaks are a different, dictionary-based problem; ICU4X is the
/// heavyweight alternative); a limitations note shared with `word_bounds`.
///
/// GIL model: the whole segmentation under `py.detach`, then the plain `Vec`
/// return marshalling (one 2-tuple of ints per sentence, far sparser than
/// words); `sentence_bounds_iter` is the streaming answer.
#[pyfunction]
pub fn sentence_bounds(py: Python<'_>, text: &str) -> Vec<(usize, usize)> {
    py.detach(|| segmentation_impl::sentence_bounds(text))
}

/// `tors.word_count(text, *, filter="all")`: the number of word segments
/// `filter` selects, as a single int: the `grapheme_count` precedent for the
/// second segmenter (v0.9). Why a separate function: `len(word_bounds(text))`
/// materializes the full bounds list (millions of tuples at whole-file scale)
/// to answer a number: the count core runs the same single segmentation pass
/// and allocates nothing. `word_count(t) == len(word_bounds(t))` holds for
/// every filter and is pinned in tests/test_segmentation.py.
///
/// GIL model: `grapheme_count`'s extreme point: whole scan under
/// `py.detach`, the standard str-in argument borrow, a single int return
/// (no marshalling class at all).
#[pyfunction(signature = (text, *, filter = "all"))]
pub fn word_count(py: Python<'_>, text: &str, filter: &str) -> PyResult<usize> {
    let filter = parse_word_filter(filter)?;
    Ok(py.detach(|| segmentation_impl::word_count_filtered(text, filter)))
}

/// `tors.sentence_count(text)`: the number of UAX #29 sentences, as a
/// single int: the `grapheme_count` precedent for the third segmenter
/// (v0.9), the same O(1)-memory argument as `word_count`
/// (`len(sentence_bounds(text))` builds the tuple list to answer a number).
/// The invariant `sentence_count(t) == len(sentence_bounds(t))` is pinned
/// in tests/test_sentence_bounds.py.
///
/// GIL model: `grapheme_count`'s extreme point (single int, no marshalling
/// class, whole scan under `py.detach`).
#[pyfunction]
pub fn sentence_count(py: Python<'_>, text: &str) -> usize {
    py.detach(|| segmentation_impl::sentence_count(text))
}

/// `tors.sentence_bounds_iter(text)`: the streaming spelling of
/// `sentence_bounds` (v0.8); see [`SentenceBoundsIter`]'s docs for the
/// design and the GIL model (the `word_bounds_iter` precedent, shared
/// `EagerIter` core).
#[pyfunction]
pub fn sentence_bounds_iter(
    py: Python<'_>,
    text: Bound<'_, PyString>,
) -> PyResult<Py<SentenceBoundsIter>> {
    let s = text.to_str()?;
    let bounds = py.detach(|| segmentation_impl::sentence_bounds(s));
    Py::new(py, SentenceBoundsIter(EagerIter::new(py, text, bounds)))
}

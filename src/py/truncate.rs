use crate::detached_transform;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::truncate_impl;

#[derive(Clone, Copy)]
enum TruncateBoundary {
    Word,
    Sentence,
    Grapheme,
}

fn parse_truncate_boundary(boundary: &str) -> PyResult<TruncateBoundary> {
    match boundary {
        "word" => Ok(TruncateBoundary::Word),
        "sentence" => Ok(TruncateBoundary::Sentence),
        "grapheme" => Ok(TruncateBoundary::Grapheme),
        _ => Err(PyValueError::new_err(format!(
            "boundary must be one of ('word', 'sentence', 'grapheme'), not {boundary:?}"
        ))),
    }
}

/// `tors.truncate_to_bounds(text, max_chars, boundary="word")`: truncate to
/// at most `max_chars` codepoints, cutting at the last word (default),
/// sentence (`boundary="sentence"`), or extended grapheme-cluster
/// (`boundary="grapheme"`) boundary at or before `max_chars`.
///
/// * `"word"` and `"sentence"` cut at the largest cluster-safe UAX #29
///   word/sentence boundary `<= max_chars` (falling back to the largest
///   grapheme-cluster boundary `<= max_chars` when no word/sentence boundary
///   fits), then trim trailing pure-whitespace grapheme clusters so cutting
///   after a boundary never leaves a dangling separator space.
/// * `"grapheme"` is a positional, cluster-safe hard cut at the largest
///   extended grapheme-cluster boundary `<= max_chars` (no marker, no
///   trailing-whitespace trim), so combining accents, Thai SARA AM, ZWJ emoji
///   sequences, and regional-indicator flag pairs are never split mid-cluster.
///
/// All three modes never exceed `max_chars` codepoints. `"grapheme"` and
/// `"word"` stop once the budget is exceeded (`O(max_chars)` prefix work on
/// `"grapheme"` and pure-ASCII `"word"`); `"sentence"` skips segmentation on
/// terminator-free ASCII prefixes and otherwise delegates to
/// `unicode-segmentation`'s forward UAX #29 sentence iterator (linear on normal
/// prose, inheriting upstream SB8's quadratic scan on pathological long
/// space/close runs after `.` / `ATerm`).
///
/// Identity-return contract: `tors.truncate_to_bounds(s, n, boundary) is s`
/// exactly when `s` already has `<= n` codepoints (no truncation happens).
///
/// `max_chars < 0` and an unrecognized `boundary` both raise `ValueError`
/// before any work runs.
///
/// GIL model: `detached_transform`'s shape. The str-in argument borrow, the
/// prefix segmentation scan and cut under `py.detach`, then either the
/// original object back (zero marshalling) or the O(output) truncated string.
#[pyfunction(signature = (text, max_chars, boundary = "word"))]
pub fn truncate_to_bounds(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    max_chars: i64,
    boundary: &str,
) -> PyResult<Py<PyAny>> {
    if max_chars < 0 {
        return Err(PyValueError::new_err("max_chars must be >= 0"));
    }
    let boundary = parse_truncate_boundary(boundary)?;
    let max_chars = max_chars as usize;
    detached_transform(py, text, move |s| match boundary {
        TruncateBoundary::Word => {
            truncate_impl::truncate_to_bounds(s, max_chars, truncate_impl::Boundary::Word)
        }
        TruncateBoundary::Sentence => {
            truncate_impl::truncate_to_bounds(s, max_chars, truncate_impl::Boundary::Sentence)
        }
        TruncateBoundary::Grapheme => truncate_impl::truncate_to_grapheme_bounds(s, max_chars),
    })
}

/// `tors.truncate_suffix_to_bounds(text, max_chars, boundary="word")`: truncate
/// from the left to a suffix of at most `max_chars` codepoints, cutting at the
/// earliest word (default), sentence (`boundary="sentence"`), or extended
/// grapheme-cluster (`boundary="grapheme"`) boundary at or after
/// `len(text) - max_chars`.
///
/// * `"word"` and `"sentence"` cut at the smallest cluster-safe UAX #29
///   word/sentence boundary at or after `len(text) - max_chars` and before the
///   end of the last non-whitespace cluster (falling back to the smallest
///   grapheme-cluster boundary `>= len(text) - max_chars` when none fits), then
///   trim leading pure-whitespace grapheme clusters so cutting before a
///   separator never leaves dangling leading whitespace while mixed clusters
///   survive whole.
/// * `"grapheme"` is a positional, cluster-safe hard cut at the smallest
///   extended grapheme-cluster boundary `>= len(text) - max_chars` (no marker,
///   no leading-whitespace trim), so combining accents, Thai SARA AM, ZWJ emoji
///   sequences, and regional-indicator flag runs are never split mid-cluster.
///
/// Complexity: `"grapheme"` and `"word"` run in strictly `O(N)` time
/// (`O(max_chars)` segmentation on pure-ASCII `"word"`), while `"sentence"`
/// delegates to `unicode-segmentation`'s forward UAX #29 sentence iterator
/// (linear on normal prose, inheriting upstream SB8's quadratic scan on
/// pathological long space/close runs after `.` / `ATerm`).
///
/// Identity-return contract: `tors.truncate_suffix_to_bounds(s, n, boundary) is s`
/// exactly when `s` already has `<= n` codepoints (no truncation happens).
///
/// `max_chars < 0` and an unrecognized `boundary` both raise `ValueError`
/// before any work runs.
///
/// GIL model: `detached_transform`'s shape, identical to `truncate_to_bounds`.
#[pyfunction(signature = (text, max_chars, boundary = "word"))]
pub fn truncate_suffix_to_bounds(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    max_chars: i64,
    boundary: &str,
) -> PyResult<Py<PyAny>> {
    if max_chars < 0 {
        return Err(PyValueError::new_err("max_chars must be >= 0"));
    }
    let boundary = parse_truncate_boundary(boundary)?;
    let max_chars = max_chars as usize;
    detached_transform(py, text, move |s| match boundary {
        TruncateBoundary::Word => {
            truncate_impl::truncate_suffix_to_bounds(s, max_chars, truncate_impl::Boundary::Word)
        }
        TruncateBoundary::Sentence => truncate_impl::truncate_suffix_to_bounds(
            s,
            max_chars,
            truncate_impl::Boundary::Sentence,
        ),
        TruncateBoundary::Grapheme => {
            truncate_impl::truncate_suffix_to_grapheme_bounds(s, max_chars)
        }
    })
}

/// `tors.truncate_ellipsis(text, max_chars)`: the DB-column truncation
/// shape: hard cut to at most `max_chars` codepoints plus a U+2026
/// `…` marker, never mid-grapheme-cluster. Unlike `truncate_to_bounds`
/// there is no word/sentence awareness: a storage bound is positional, not
/// semantic, and the marker tells the reader the value continues.
///
/// Contract (`src/truncate_impl.rs`): `<= max_chars` codepoints comes back
/// unchanged (identity return, `is s` exactly when no truncation happens);
/// otherwise the kept prefix is the largest cluster boundary at or before
/// `max_chars - 1` plus the marker, so the result never exceeds
/// `max_chars` (it falls short when cluster backoff requires it).
/// `max_chars == 0` yields `""` (there is no room for even the marker)
/// and `max_chars < 0` raises `ValueError` before any work runs. No
/// trailing-whitespace trim: the cut is positional.
///
/// GIL model: `detached_transform`'s shape, the same as
/// `truncate_to_bounds`.
#[pyfunction(signature = (text, max_chars))]
pub fn truncate_ellipsis(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    max_chars: i64,
) -> PyResult<Py<PyAny>> {
    if max_chars < 0 {
        return Err(PyValueError::new_err("max_chars must be >= 0"));
    }
    let max_chars = max_chars as usize;
    detached_transform(py, text, move |s| {
        truncate_impl::truncate_ellipsis(s, max_chars)
    })
}

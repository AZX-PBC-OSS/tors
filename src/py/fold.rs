//! The pyo3 binding layer for the evasion-resistant folding surface:
//! `tors.has_visible_ink`, `tors.strip_invisible`, `tors.fold_with_offsets`,
//! and `tors.unfold_spans` over `crate::fold_impl`'s cores.
//!
//! See `fold_impl`'s module docs for the mode tables, the offset map's
//! contract, and the expansion-cap discipline; this layer adds the argument
//! parsing (the closed mode-name sets), the GIL handling, and the return
//! marshalling.
//!
//! Offset residue: `fold_with_offsets` marshals one `str` (or reuses the
//! original) and stores the requested O(output) index vector on the result.
//! Each `.origins` read clones that vector into a fresh Python list under the
//! GIL — the same list-shape class as `word_bounds`, paid only when a map
//! exists — so the frozen object's internal map cannot be mutated.
//! `unfold_spans` is an O(spans) walk with no O(input) work (the folded
//! text's character count travels with the object, so no second walk is
//! needed), so it keeps the GIL and its residue is the size of its argument.

use std::borrow::Cow;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString, PyTuple};
use pyo3::{Py, PyAny};

use crate::detached_transform;
use crate::fold_impl::{self, Mode, StripMode};

/// Render a closed name set as the error message's accepted list
/// (`('renderless', 'default_ignorable', 'minimal')`), the
/// `scrub_log_text`/`boundary=` convention.
fn quoted_names(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The `mode=` parameter's closed set for `strip_invisible`.
fn parse_strip_mode(mode: &str) -> PyResult<StripMode> {
    StripMode::from_name(mode).ok_or_else(|| {
        PyValueError::new_err(format!(
            "mode must be one of ({}), not {mode:?}",
            quoted_names(fold_impl::STRIP_MODE_NAMES)
        ))
    })
}

/// The `mode=` parameter's closed set for `fold_with_offsets`.
fn parse_mode(mode: &str) -> PyResult<Mode> {
    Mode::from_name(mode).ok_or_else(|| {
        PyValueError::new_err(format!(
            "mode must be one of ({}), not {mode:?}",
            quoted_names(fold_impl::MODE_NAMES)
        ))
    })
}

/// A folded text plus its offset map back to the source string.
///
/// Frozen and not constructible from Python: the only producer is
/// `tors.fold_with_offsets`, which guarantees the invariants the fields
/// describe (`.text` is `.original` folded under the requested mode,
/// `.origins` is the per-output-character source index or `None` when the
/// fold is the identity or offsets were not requested).
#[pyclass(name = "FoldedText", frozen)]
pub struct FoldedText {
    /// The folded string's source, kept alive for `.original` and for the
    /// identity case's shared-object return.
    original: Py<PyString>,
    /// The folded text: the original object itself when the fold is the
    /// identity, a fresh string otherwise.
    text: Py<PyString>,
    /// Per output character, its source character index; `None` when the
    /// fold is the identity or `with_offsets=False` was requested.
    origins: Option<Vec<usize>>,
    /// The folded text's length in characters, so `unfold_spans` can
    /// validate span bounds without walking the text again.
    chars: usize,
}

#[pymethods]
impl FoldedText {
    /// The input string, unchanged.
    #[getter]
    fn original(&self, py: Python<'_>) -> Py<PyString> {
        self.original.clone_ref(py)
    }

    /// The folded string.
    #[getter]
    fn text(&self, py: Python<'_>) -> Py<PyString> {
        self.text.clone_ref(py)
    }

    /// Per folded character, the index of the original character it came
    /// from — a fresh list each access — or `None` when the fold is the
    /// identity (folded indices would all be their own position, so the map
    /// carries no information) or `with_offsets=False` was requested.
    #[getter]
    fn origins(&self) -> Option<Vec<usize>> {
        self.origins.clone()
    }
}

/// `tors.has_visible_ink(text)`: does `text` hold a scalar that renders as
/// something other than whitespace? `True` iff any scalar satisfies
/// `!is_renderless(c) && !c.is_whitespace()`, so blank-width fillers, zero
/// width characters, and every whitespace scalar answer `False`.
///
/// GIL model: the argument borrow (the standard str-in class) and the
/// `bool` return, nothing else — the whole scan runs under one `py.detach`,
/// and there is no marshalling class at all (the `grapheme_count` shape).
#[pyfunction]
pub fn has_visible_ink(py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<bool> {
    let s = text.to_str()?;
    Ok(py.detach(|| fold_impl::has_visible_ink(s)))
}

/// `tors.strip_invisible(text, *, mode="renderless")`: delete every scalar
/// the mode's table marks as invisible.
///
/// Identity-return contract: `tors.strip_invisible(s) is s` exactly when
/// nothing was stripped (the `detached_transform` shape), so a clean string
/// costs one borrow and no copy. `mode` is one of `'renderless'`,
/// `'default_ignorable'`, `'minimal'`; anything else is a `ValueError`
/// naming the accepted set.
///
/// GIL model: the argument borrow and the mode parse under the GIL, the
/// whole strip under one `py.detach`, and then the original object (identity
/// lane) or one O(output) string.
#[pyfunction(signature = (text, *, mode = "renderless"))]
pub fn strip_invisible(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    mode: &str,
) -> PyResult<Py<PyAny>> {
    let mode = parse_strip_mode(mode)?;
    detached_transform(py, text, move |s| fold_impl::strip_invisible(s, mode))
}

/// `tors.fold_with_offsets(text, *, mode="nfkc_invisible",
/// fold_fullstop=None, max_chars=None, with_offsets=True)`: fold `text` under
/// the mode and (by default) report every output character's source index.
///
/// `fold_fullstop=None` resolves to the mode's own default — `True` for the
/// NFKC modes (`'nfkc_invisible'`, `'nfkc_renderless'`), which exist to fold
/// the ideographic full stop to `.`, and `False` for every other mode;
/// passing `True` explicitly with a non-NFKC mode is a `ValueError` rather
/// than an ignored argument.
///
/// `max_chars` bounds the folded output's character count: exceeding it
/// raises `ValueError` at the cap (checked before the pure-ASCII fast path
/// returns and inside the per-scalar NFKC expansion loop), so an 18x
/// `U+FDFA` expansion bomb aborts instead of being materialized.
///
/// A pure-ASCII input whose mode drops nothing is folded to itself with zero
/// text allocation: `.text` is the argument object and `.origins` is `None`.
///
/// GIL model: the argument borrow, the mode parse, and the `fold_fullstop`
/// resolution under the GIL, the whole fold under one `py.detach`, then one
/// string (or the original object). Requested non-identity offsets stay a Rust
/// vector on the result; the `.origins` getter clones and marshals that vector
/// as a fresh list under the GIL.
#[pyfunction(signature = (text, *, mode = "nfkc_invisible", fold_fullstop = None, max_chars = None, with_offsets = true))]
pub fn fold_with_offsets(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    mode: &str,
    fold_fullstop: Option<bool>,
    max_chars: Option<usize>,
    with_offsets: bool,
) -> PyResult<FoldedText> {
    let mode = parse_mode(mode)?;
    let fold_fullstop = fold_fullstop.unwrap_or_else(|| mode.folds_fullstop());
    let s = text.to_str()?;
    let folded = py
        .detach(|| fold_impl::fold_with_offsets(s, mode, fold_fullstop, max_chars, with_offsets))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    let fold_impl::Folded {
        text: folded_text,
        origins,
        chars,
    } = folded;
    let folded_text = match folded_text {
        // The identity lane reuses the argument as the output text: zero text
        // allocation, zero copy, and `folded.text is text` holds.
        Cow::Borrowed(_) => text.clone().unbind(),
        Cow::Owned(owned) => PyString::new(py, &owned).unbind(),
    };
    Ok(FoldedText {
        original: text.unbind(),
        text: folded_text,
        origins,
        chars,
    })
}

/// Map one validated folded span back to the original string's span.
fn map_span(
    start: i64,
    end: i64,
    chars: usize,
    origins: Option<&[usize]>,
) -> PyResult<(usize, usize)> {
    let start = usize::try_from(start)
        .map_err(|_| PyValueError::new_err("span start must be a non-negative int"))?;
    let end = usize::try_from(end)
        .map_err(|_| PyValueError::new_err("span end must be a non-negative int"))?;
    if start >= end {
        return Err(PyValueError::new_err(format!(
            "span must be non-empty (start < end), got ({start}, {end})"
        )));
    }
    if end > chars {
        return Err(PyValueError::new_err(format!(
            "span ({start}, {end}) is out of bounds for folded text of {chars} characters"
        )));
    }
    match origins {
        None => Ok((start, end)),
        // Non-decreasing by construction (folding is a stable left-to-right
        // rewrite), so a non-empty folded span maps to a non-empty original
        // one: `origins[start] <= origins[end - 1]`.
        Some(origins) => Ok((origins[start], origins[end - 1] + 1)),
    }
}

/// `tors.unfold_spans(folded, spans)`: map spans found in
/// `folded.text` back to spans in `folded.original`.
///
/// Accepts `(start, end)` tuples and `{"start": int, "end": int, ...}`
/// dicts, preserving each dict's extra keys (`type`, `rule`, `label`, ...);
/// every span must be non-empty (`start < end`) and inside the folded text.
/// Spans pass through unchanged whenever `origins` is `None` (an identity fold
/// or `with_offsets=False`), so source-coordinate callers must request offsets.
/// Anything else in the sequence is a `TypeError`.
#[pyfunction]
pub fn unfold_spans(
    py: Python<'_>,
    folded: PyRef<'_, FoldedText>,
    spans: Bound<'_, PyAny>,
) -> PyResult<Py<PyList>> {
    let origins = folded.origins.as_deref();
    let chars = folded.chars;
    let out = PyList::empty(py);
    for item in spans.try_iter()? {
        let item = item?;
        if let Ok(tuple) = item.cast::<PyTuple>() {
            if tuple.len() != 2 {
                return Err(PyTypeError::new_err(
                    "each span tuple must be exactly (start, end)",
                ));
            }
            let start: i64 = tuple.get_item(0)?.extract()?;
            let end: i64 = tuple.get_item(1)?.extract()?;
            let (start, end) = map_span(start, end, chars, origins)?;
            out.append(PyTuple::new(py, [start, end])?)?;
        } else if let Ok(dict) = item.cast::<PyDict>() {
            let start = dict
                .get_item("start")?
                .ok_or_else(|| PyValueError::new_err("span dict must carry 'start' and 'end'"))?;
            let end = dict
                .get_item("end")?
                .ok_or_else(|| PyValueError::new_err("span dict must carry 'start' and 'end'"))?;
            let (start, end) = map_span(start.extract()?, end.extract()?, chars, origins)?;
            // A fresh dict with the argument's keys in their original order:
            // setting the two present keys replaces their values in place, so
            // every extra key (`type`, `rule`, `label`) survives untouched.
            let mapped = PyDict::new(py);
            for (key, value) in dict.iter() {
                mapped.set_item(key, value)?;
            }
            mapped.set_item("start", start)?;
            mapped.set_item("end", end)?;
            out.append(mapped)?;
        } else {
            return Err(PyTypeError::new_err(
                "each span must be a (start, end) tuple or a {'start', 'end', ...} dict",
            ));
        }
    }
    Ok(out.unbind())
}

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
//! original) and stores the requested O(output) index vectors on the result.
//! Each `.origins` / `.origin_ends` read builds a fresh Python list directly
//! from the stored slice without cloning the Rust vector, yielding the GIL
//! across chunks on multi-million-entry maps so concurrent threads stay
//! responsive while the frozen object's internal map cannot be mutated.
//! `unfold_spans` extracts caller spans under a data-scale cap, refuses a
//! changed fold that was made without offsets (there is no map to answer with),
//! maps every span in a detached Rust pass, and marshals the output list in
//! GIL-yielding chunks.
//!
//! The fold's own argument and output refusals are `ValueError`s carrying the
//! engine's shared `.kind` classification: `char_limit_exceeded` for a
//! `max_chars` overflow, and `refused` for a mode or option combination the
//! fold will not carry. Wrong Python argument types remain `TypeError`s.

use std::borrow::Cow;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList, PyString, PyTuple};
use pyo3::{Py, PyAny};

use crate::fold_impl::{self, FoldError, FoldMode, FoldOptions, FoldOptionsError, StripMode};
use crate::py::_borrow::{
    MAX_QUALITY_SPANS, UsizeFloor, borrow_str_surrogate_safe, detached_transform_surrogate_safe,
    extract_optional_usize_with_kind, quoted_names,
};
use crate::py::_limit::with_refused_kind;
use crate::py::GIL_YIELD_CHUNK;
use crate::redactor_error::RedactorErrorKind;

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
fn parse_fold_mode(py: Python<'_>, mode: &str) -> PyResult<FoldMode> {
    FoldMode::from_name(mode)
        .ok_or_else(|| {
            PyValueError::new_err(format!(
                "mode must be one of ({}), not {mode:?}",
                quoted_names(fold_impl::FOLD_MODE_NAMES)
            ))
        })
        .map_err(|err| with_refused_kind(py, err))
}

/// The `ValueError` a fold refusal lands as, carrying the shared `.kind`
/// classification: the output cap keeps the redactor's `char_limit_exceeded`,
/// and every option refusal is `refused`.
fn fold_error(py: Python<'_>, error: FoldOptionsError) -> PyErr {
    let kind = match &error {
        FoldOptionsError::Legacy(FoldError::MaxCharsExceeded { .. }) => {
            RedactorErrorKind::CharLimitExceeded
        }
        FoldOptionsError::Legacy(FoldError::FullstopRequiresNfkc)
        | FoldOptionsError::IncompatibleOption { .. } => RedactorErrorKind::Refused,
    };
    let err = PyValueError::new_err(error.to_string());
    let _ = err.value(py).setattr("kind", kind.as_str());
    err
}

/// A folded text plus its offset maps back to the source string.
///
/// Frozen and not constructible from Python: the only producer is
/// `tors.fold_with_offsets`, which guarantees the invariants the fields
/// describe (`.text` is `.original` folded under the requested mode,
/// `.origins` is the per-output-character source index or `None` when the
/// fold reused the argument object or offsets were not requested, and
/// `.origin_ends` extends those entries over collapsed whitespace runs).
#[pyclass(name = "FoldedText", frozen)]
pub struct FoldedText {
    /// The folded string's source, kept alive for `.original` and for the
    /// identity case's shared-object return.
    original: Py<PyString>,
    /// The folded text: the original object itself when the fold reused it,
    /// a fresh string otherwise.
    text: Py<PyString>,
    /// Per output character, its source character index; `None` when the fold
    /// reused the argument object or `with_offsets=False` was requested.
    origins: Option<Vec<usize>>,
    /// Per output character, one past the last source character it covers;
    /// `None` unless a collapsed whitespace run spanned several scalars.
    origin_ends: Option<Vec<usize>>,
    /// The folded text's length in characters, so `unfold_spans` can
    /// validate span bounds without walking the text again.
    chars: usize,
    /// Whether `unfold_spans` may map this result: true when offsets were
    /// requested, or when the fold is the identity (folded indices are then
    /// source indices).
    mapping_available: bool,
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
    /// from — a fresh list each access — or `None` when the fold reused the
    /// argument object (folded indices would all be their own position, so
    /// the map would carry no information) or `with_offsets=False` was
    /// requested. A neutralized lone-surrogate input carries the 1:1 map
    /// whenever offsets are requested: its text is a fresh string, not the
    /// argument, so `None` would no longer mean "same text, same indices".
    #[getter]
    fn origins(&self, py: Python<'_>) -> PyResult<Option<Py<PyList>>> {
        let Some(origins) = self.origins.as_deref() else {
            return Ok(None);
        };
        offsets_to_list(py, origins).map(Some)
    }

    /// Per folded character, one past the last original character it covers
    /// — a fresh list each access — or `None` when every entry is already its
    /// `.origins` entry plus one (no collapsed whitespace run spanned several
    /// scalars).
    #[getter]
    fn origin_ends(&self, py: Python<'_>) -> PyResult<Option<Py<PyList>>> {
        let Some(origin_ends) = self.origin_ends.as_deref() else {
            return Ok(None);
        };
        offsets_to_list(py, origin_ends).map(Some)
    }
}

/// Marshal one offset vector as a fresh list, yielding the GIL across chunks
/// on multi-million-entry maps.
fn offsets_to_list(py: Python<'_>, offsets: &[usize]) -> PyResult<Py<PyList>> {
    if offsets.len() <= GIL_YIELD_CHUNK {
        return Ok(PyList::new(py, offsets)?.unbind());
    }
    let list = PyList::empty(py);
    for (idx, chunk) in offsets.chunks(GIL_YIELD_CHUNK).enumerate() {
        if idx > 0 {
            py.detach(std::thread::yield_now);
        }
        for &offset in chunk {
            list.append(offset)?;
        }
    }
    Ok(list.unbind())
}

/// `tors.has_visible_ink(text)`: does `text` hold a scalar that renders as
/// something other than whitespace? `True` iff any scalar satisfies
/// `!is_renderless(c) && !c.is_whitespace()`, so blank-width fillers, zero
/// width characters, and every whitespace scalar answer `False`.
///
/// Lone surrogates (legal in a Python `str`, unencodable as UTF-8) are not
/// ink: the boundary neutralizes each 1:1 and classifies its position as
/// non-printable, so `has_visible_ink("\ud800")` is `False` while a literal
/// `U+FFFD` stays printable.
///
/// GIL model: the argument borrow (the standard str-in class) and the
/// `bool` return, nothing else — the whole scan runs under one `py.detach`,
/// and there is no marshalling class at all (the `grapheme_count` shape).
#[pyfunction]
pub fn has_visible_ink(py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<bool> {
    let view = borrow_str_surrogate_safe(&text)?;
    Ok(py.detach(|| fold_impl::has_visible_ink_masked(view.text(), view.nonprintable())))
}

/// `tors.strip_invisible(text, *, mode="renderless")`: delete every scalar
/// the mode's table marks as invisible.
///
/// Identity-return contract: `tors.strip_invisible(s) is s` exactly when `s`
/// is surrogate-free and nothing was stripped (the
/// `detached_transform_surrogate_safe` shape), so a clean string costs one
/// borrow and no copy. `mode` is one of `'renderless'`,
/// `'default_ignorable'`, `'minimal'`; anything else is a `ValueError`
/// naming the accepted set. A lone surrogate is dropped by `renderless` (it
/// is not printable) and kept as `U+FFFD` by the other two modes; either way
/// an input holding one returns valid UTF-8, never the surrogate-bearing
/// object.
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
    detached_transform_surrogate_safe(py, text, move |s, nonprintable| {
        fold_impl::strip_invisible_masked(s, mode, nonprintable)
    })
}

/// `tors.fold_with_offsets(text, mode="nfkc_invisible", *, fold_fullstop=None,
/// max_chars=None, with_offsets=True, casefold=False, collapse_whitespace=False,
/// fold_typographic=False)`: fold `text` under the mode and (by default) report
/// every output character's source index.
///
/// `fold_fullstop=None` resolves to the mode's own default — `True` for the
/// NFKC modes (`'nfkc_invisible'`, `'nfkc_default_ignorable'`,
/// `'nfkc_renderless'`), which exist to fold the ideographic full stop to `.`,
/// and `False` for every other mode; passing `True` explicitly with a mode that
/// does not own it is a `ValueError` rather than an ignored argument.
///
/// Three optional stage flags run after a base mode's own filtering and (for
/// the NFKC modes) normalization, in this fixed order: `fold_typographic` (the
/// unambiguous dashes and quotes), `casefold` (Unicode default full case
/// folding), and `collapse_whitespace` (runs of Python whitespace to one ASCII
/// space, without trimming). The separate `compact_alnum` search mode performs
/// no base normalization (fullwidth letters stay fullwidth and `Nl` numerals
/// like `Ⅰ` are dropped rather than normalized), allows `casefold`, and runs
/// its letter-and-digit filter after `casefold` so `İ`'s combining dot is
/// dropped. An option the mode cannot carry is `ValueError` with
/// `.kind == "refused"`.
///
/// `max_chars` bounds the folded output's character count: exceeding it
/// raises `ValueError` with `.kind == "char_limit_exceeded"` at the cap (checked
/// before every emitted scalar, including each NFKC expansion product), so an
/// 18x `U+FDFA` expansion bomb aborts instead of being materialized.
///
/// A pure-ASCII input whose mode drops nothing is folded to itself with zero
/// text allocation: `.text` is the argument object and `.origins` is `None`.
/// A lone surrogate is neutralized to one `U+FFFD` (its index preserved) and
/// folds as non-printable under `renderless`/`nfkc_renderless` and is dropped
/// by `ascii_printable`; `nfkc_invisible`, `nfkc_default_ignorable`, and
/// `minimal`/`default_ignorable` keep it as that `U+FFFD`. `.text` is then
/// always valid UTF-8 and never the surrogate-bearing argument.
///
/// GIL model: the argument borrow, the mode parse, and the `fold_fullstop`
/// resolution under the GIL, the whole fold under one `py.detach`, then one
/// string (or the original object). Requested non-identity offsets stay a Rust
/// vector on the result; the `.origins` and `.origin_ends` getters clone and
/// marshal those vectors as fresh lists under the GIL.
#[pyfunction(signature = (text, mode = "nfkc_invisible", *, fold_fullstop = None, max_chars = None, with_offsets = true, casefold = false, collapse_whitespace = false, fold_typographic = false))]
// The Python signature names every parameter individually, so the pyo3
// `signature` must spell them all; grouping them would rename the published
// keywords.
#[allow(
    clippy::too_many_arguments,
    reason = "the pyo3 signature mirrors the published Python keywords"
)]
pub fn fold_with_offsets(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    mode: &str,
    fold_fullstop: Option<bool>,
    max_chars: Option<Bound<'_, PyAny>>,
    with_offsets: bool,
    casefold: bool,
    collapse_whitespace: bool,
    fold_typographic: bool,
) -> PyResult<FoldedText> {
    let mode = parse_fold_mode(py, mode)?;
    let max_chars = extract_optional_usize_with_kind(
        max_chars,
        "max_chars",
        UsizeFloor::NonNegative,
        RedactorErrorKind::Refused.as_str(),
    )?;
    let options = FoldOptions {
        fold_fullstop,
        casefold,
        collapse_whitespace,
        fold_typographic,
        max_chars,
        with_offsets,
    };
    let view = borrow_str_surrogate_safe(&text)?;
    let folded = py
        .detach(|| {
            fold_impl::fold_with_options_masked(view.text(), mode, &options, view.nonprintable())
        })
        .map_err(|err| fold_error(py, err))?;
    let fold_impl::FoldedWithEnds {
        text: folded_text,
        origins,
        origin_ends,
        chars,
    } = folded;
    // A fold that changed nothing hands back the input by construction; only
    // then may `unfold_spans` pass spans through unmapped (a neutralized input
    // is still 1:1, so its `U+FFFD` copy maps index for index too).
    let mapping_available = with_offsets || matches!(folded_text, Cow::Borrowed(_));
    // A neutralized input makes even the identity fold observable: the folded
    // text is not `.original` (`U+FFFD` stands where the surrogate was), so the
    // documented "origins is None only for the true identity" contract needs
    // the explicit 1:1 map. Neutralization is 1:1, so it is `0..chars`.
    let origins = match origins {
        None if with_offsets && !view.is_borrowed() => Some((0..chars).collect()),
        other => other,
    };
    let folded_text = match folded_text {
        Cow::Owned(owned) => PyString::new(py, &owned).unbind(),
        // The identity lane reuses the argument as the output text: zero text
        // allocation, zero copy, and `folded.text is text` holds. A neutralized
        // input cannot: its copy is the valid UTF-8 output, the original still
        // holds the surrogates.
        Cow::Borrowed(_) if view.is_borrowed() => text.clone().unbind(),
        Cow::Borrowed(_) => PyString::new(py, view.text()).unbind(),
    };
    Ok(FoldedText {
        original: text.unbind(),
        text: folded_text,
        origins,
        origin_ends,
        chars,
        mapping_available,
    })
}

/// Map one validated folded span back to the original string's span.
fn map_span(
    start: i64,
    end: i64,
    chars: usize,
    origins: Option<&[usize]>,
    origin_ends: Option<&[usize]>,
) -> Result<(usize, usize), String> {
    let start =
        usize::try_from(start).map_err(|_| "span start must be a non-negative int".to_owned())?;
    let end = usize::try_from(end).map_err(|_| "span end must be a non-negative int".to_owned())?;
    if start >= end {
        return Err(format!(
            "span must be non-empty (start < end), got ({start}, {end})"
        ));
    }
    if end > chars {
        return Err(format!(
            "span ({start}, {end}) is out of bounds for folded text of {chars} characters"
        ));
    }
    match origins {
        None => Ok((start, end)),
        // Non-decreasing by construction (folding is a stable left-to-right
        // rewrite), so a non-empty folded span maps to a non-empty original
        // one: `origins[start] <= origins[end - 1]`. A collapsed whitespace
        // run's last output scalar covers several source scalars, which is
        // exactly what `origin_ends` records.
        Some(origins) => {
            let source_end = origin_ends.map_or(origins[end - 1] + 1, |ends| ends[end - 1]);
            Ok((origins[start], source_end))
        }
    }
}

/// Pure-Rust batch mapping of raw `(start, end)` bounds, run detached from the GIL.
fn map_all_spans(
    raw: &[(i64, i64)],
    chars: usize,
    origins: Option<&[usize]>,
    origin_ends: Option<&[usize]>,
) -> Result<Vec<(usize, usize)>, String> {
    let mut mapped = Vec::with_capacity(raw.len());
    for &(start, end) in raw {
        mapped.push(map_span(start, end, chars, origins, origin_ends)?);
    }
    Ok(mapped)
}

/// Extract one span coordinate, refusing `bool` even though Python's `bool` is
/// an `int` subclass: `True` silently becoming offset 1 would map a typo'd
/// span onto a real one.
fn span_coordinate(value: &Bound<'_, PyAny>, name: &str) -> PyResult<i64> {
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "span {name} must be an int, not bool"
        )));
    }
    value.extract::<i64>()
}

/// `tors.unfold_spans(folded, spans)`: map spans found in
/// `folded.text` back to spans in `folded.original`.
///
/// Accepts `(start, end)` tuples and `{"start": int, "end": int, ...}`
/// dicts, preserving each dict's extra keys (`type`, `rule`, `label`, ...);
/// every span must be non-empty (`start < end`) and inside the folded text,
/// with integer coordinates (`bool` is refused, since Python's `True` is an
/// `int`). A collapsed whitespace run maps onto the whole source run through
/// `origin_ends`.
///
/// Spans pass through unchanged for an identity fold (or a 1:1
/// neutralized-surrogate copy that kept every scalar unchanged): a fold that
/// changed the text and was made with `with_offsets=False` has no map, so this
/// raises `ValueError` (`.kind == "refused"`) rather than returning coordinates
/// that silently point at the wrong source text. Anything else in the sequence
/// is a `TypeError`.
#[pyfunction]
pub fn unfold_spans(
    py: Python<'_>,
    folded: PyRef<'_, FoldedText>,
    spans: Bound<'_, PyAny>,
) -> PyResult<Py<PyList>> {
    if !folded.mapping_available {
        return Err(with_refused_kind(
            py,
            PyValueError::new_err(
                "unfold_spans() needs an origin map: this fold was made with with_offsets=False and changed the text",
            ),
        ));
    }
    let mut raw_bounds: Vec<(i64, i64)> = Vec::new();
    let mut dicts: Vec<(usize, Py<PyDict>)> = Vec::new();
    for item in spans.try_iter()? {
        if raw_bounds.len() == MAX_QUALITY_SPANS {
            return Err(PyValueError::new_err(
                "unfold_spans() spans sequence yielded too many items: refusing an unbounded batch",
            ));
        }
        if !raw_bounds.is_empty() && raw_bounds.len().is_multiple_of(GIL_YIELD_CHUNK) {
            py.detach(std::thread::yield_now);
        }
        let item = item?;
        if let Ok(tuple) = item.cast::<PyTuple>() {
            if tuple.len() != 2 {
                return Err(PyTypeError::new_err(
                    "each span tuple must be exactly (start, end)",
                ));
            }
            let start = span_coordinate(&tuple.get_item(0)?, "start")?;
            let end = span_coordinate(&tuple.get_item(1)?, "end")?;
            raw_bounds.push((start, end));
        } else if let Ok(dict) = item.cast::<PyDict>() {
            let start = dict
                .get_item("start")?
                .ok_or_else(|| PyValueError::new_err("span dict must carry 'start' and 'end'"))?;
            let end = dict
                .get_item("end")?
                .ok_or_else(|| PyValueError::new_err("span dict must carry 'start' and 'end'"))?;
            let start = span_coordinate(&start, "start")?;
            let end = span_coordinate(&end, "end")?;
            let idx = raw_bounds.len();
            raw_bounds.push((start, end));
            dicts.push((idx, dict.clone().unbind()));
        } else {
            return Err(PyTypeError::new_err(
                "each span must be a (start, end) tuple or a {'start', 'end', ...} dict",
            ));
        }
    }

    let origins = folded.origins.as_deref();
    let origin_ends = folded.origin_ends.as_deref();
    let chars = folded.chars;
    let mapped = py
        .detach(|| map_all_spans(&raw_bounds, chars, origins, origin_ends))
        .map_err(PyValueError::new_err)?;

    let out = PyList::empty(py);
    let mut dict_cursor = 0usize;
    for (idx, (start, end)) in mapped.into_iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(GIL_YIELD_CHUNK) {
            py.detach(std::thread::yield_now);
        }
        if dict_cursor < dicts.len() && dicts[dict_cursor].0 == idx {
            let dict = dicts[dict_cursor].1.bind(py);
            dict_cursor += 1;
            // A fresh dict with the argument's keys in their original order:
            // setting the two present keys replaces their values in place, so
            // every extra key (`type`, `rule`, `label`) survives untouched.
            let mapped_dict = PyDict::new(py);
            for (key, value) in dict.iter() {
                mapped_dict.set_item(key, value)?;
            }
            mapped_dict.set_item("start", start)?;
            mapped_dict.set_item("end", end)?;
            out.append(mapped_dict)?;
        } else {
            out.append(PyTuple::new(py, [start, end])?)?;
        }
    }
    Ok(out.unbind())
}

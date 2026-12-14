//! `tors.CompiledRegex`: one pattern compiled once through `crate::regex_impl`
//! and reused across calls and threads.
//!
//! See `regex_impl`'s module docs for the compile-time ceilings, the
//! `O(m * n)` search bound, the codepoint `start` offset, and the
//! fail-closed match and output limits; this layer adds the argument parsing,
//! the GIL release, and the return marshalling.
//!
//! GIL model: compilation and every scan run under one `py.detach` over a
//! `regex::Regex` clone (a refcount bump, never a rebuild). The GIL-held
//! residue is pyo3's argument borrow plus the return marshalling: nothing for
//! a `bool` or an int pair, one 2-tuple per span for `find_spans` (built in
//! GIL-yielding chunks on large lists, the fold family's marshalling shape),
//! and either the argument object itself or one string for `replace_all`.
//!
//! Surrogate boundary: `text` is total over every Python `str` (the shared
//! 1:1 `U+FFFD` neutralization keeps character offsets exact), while
//! `pattern` and `replacement` are strict UTF-8 and raise
//! `UnicodeEncodeError` on a lone surrogate. A contract refusal from the core
//! is a `ValueError` carrying a machine-readable `.kind` from
//! `regex_impl::RegexError::kind`; a wrong argument type stays a
//! `TypeError`, the crate-wide integer-argument contract.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyList, PyString};

use crate::py::_borrow::{
    UsizeFloor, borrow_str_surrogate_safe, detached_try_transform_surrogate_safe,
    extract_optional_usize_with_kind, extract_usize_with_kind,
};
use crate::py::GIL_YIELD_CHUNK;
use crate::regex_impl::{self, CompiledRegex as RegexCore, RegexError, RegexOptions};

/// The pattern shown in a `__repr__` before truncation, in characters.
const REPR_PATTERN_CHARS: usize = 64;

/// Map a core refusal onto the Python `ValueError` with its `.kind`.
fn regex_into_pyerr(py: Python<'_>, err: RegexError) -> PyErr {
    let py_err = PyValueError::new_err(err.to_string());
    let _ = py_err.value(py).setattr("kind", err.kind());
    py_err
}

/// `start=` extraction: a codepoint offset that cannot be negative. The core
/// checks it against the text's length, where the length is known.
fn extract_offset(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    extract_usize_with_kind(
        value,
        "start",
        UsizeFloor::NonNegative,
        regex_impl::KIND_INVALID_ARGUMENT,
    )
}

/// `max_matches=` extraction: a positive match count. The core also enforces
/// its data-scale ceiling, with the same tag.
fn extract_max_matches(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    extract_usize_with_kind(
        value,
        "max_matches",
        UsizeFloor::Positive,
        regex_impl::KIND_INVALID_ARGUMENT,
    )
}

/// `tors.CompiledRegex(pattern, *, case_insensitive=False, multi_line=False,
/// dot_matches_new_line=False, size_limit=None, dfa_size_limit=None)`: a
/// caller-supplied pattern compiled once through the Rust `regex` crate.
///
/// Frozen and immutable: every scan clones the compiled program (a refcount
/// bump) and runs detached, so one instance is shareable across calls and
/// threads. Capture groups are accepted in patterns but not exposed, and there
/// is no template expansion. Neither backreferences nor lookaround exist in
/// the accepted syntax: the engine refuses them at parse time because they are
/// the constructs a backtracking engine is exploited with.
///
/// `size_limit` and `dfa_size_limit` are ceilings as well as settings: the
/// default is the documented maximum (10 MiB and 2 MiB), a larger value is a
/// `ValueError` with `.kind == "invalid_argument"`, and `0` keeps the
/// engine's own meaning. The pattern's own UTF-8 encoding is capped at
/// 64 KiB before parsing.
#[pyclass(name = "CompiledRegex", frozen)]
pub struct CompiledRegex {
    core: RegexCore,
}

#[pymethods]
impl CompiledRegex {
    #[new]
    #[pyo3(signature = (
        pattern,
        *,
        case_insensitive = false,
        multi_line = false,
        dot_matches_new_line = false,
        size_limit = None,
        dfa_size_limit = None
    ))]
    fn new(
        py: Python<'_>,
        pattern: &str,
        case_insensitive: bool,
        multi_line: bool,
        dot_matches_new_line: bool,
        size_limit: Option<Bound<'_, PyAny>>,
        dfa_size_limit: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let size_limit = extract_optional_usize_with_kind(
            size_limit,
            "size_limit",
            UsizeFloor::NonNegative,
            regex_impl::KIND_INVALID_ARGUMENT,
        )?;
        let dfa_size_limit = extract_optional_usize_with_kind(
            dfa_size_limit,
            "dfa_size_limit",
            UsizeFloor::NonNegative,
            regex_impl::KIND_INVALID_ARGUMENT,
        )?;
        let options = RegexOptions {
            case_insensitive,
            multi_line,
            dot_matches_new_line,
            size_limit,
            dfa_size_limit,
        };
        let core = py
            .detach(|| RegexCore::build(pattern, options))
            .map_err(|err| regex_into_pyerr(py, err))?;
        Ok(CompiledRegex { core })
    }

    /// The compiled pattern, exactly as it was passed to the constructor.
    #[getter]
    fn pattern(&self) -> String {
        self.core.pattern().to_owned()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let pattern = self.core.pattern();
        let shown = match pattern.char_indices().nth(REPR_PATTERN_CHARS) {
            None => pattern.to_owned(),
            Some((cut, _)) => format!("{}...", &pattern[..cut]),
        };
        // Python's own repr for the literal: one quoting/escaping rule for
        // every pattern, rather than a hand-rolled escaper that would differ
        // from `repr()` on some scalar.
        let mut repr = String::from("CompiledRegex(");
        repr.push_str(&shown.into_pyobject(py)?.repr()?.extract::<String>()?);
        let options = self.core.options();
        let flags = [
            (options.case_insensitive, "case_insensitive"),
            (options.multi_line, "multi_line"),
            (options.dot_matches_new_line, "dot_matches_new_line"),
        ];
        for (enabled, name) in flags {
            if enabled {
                repr.push_str(", ");
                repr.push_str(name);
                repr.push_str("=True");
            }
        }
        repr.push(')');
        Ok(repr)
    }

    /// `cr.is_match(text, *, start=0)`: whether the pattern matches at or
    /// after codepoint offset `start`. `O(m * n)`.
    ///
    /// Argument contract: `text` is total over any `str`; `start` accepts an
    /// `__index__` int-like in `0..=len(text)` and raises `ValueError` with
    /// `.kind == "invalid_argument"` outside it (`TypeError` for a non-int or
    /// a `bool`).
    #[pyo3(signature = (text, *, start = 0))]
    fn is_match(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        #[pyo3(from_py_with = extract_offset)] start: usize,
    ) -> PyResult<bool> {
        let view = borrow_str_surrogate_safe(&text)?;
        let core = self.core.clone();
        py.detach(|| core.is_match(view.text(), start))
            .map_err(|err| regex_into_pyerr(py, err))
    }

    /// `cr.search(text, *, start=0)`: the leftmost match at or after codepoint
    /// offset `start` as a `(start, end)` codepoint span, or `None`. An empty
    /// span is a real match. `O(m * n)`.
    #[pyo3(signature = (text, *, start = 0))]
    fn search(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        #[pyo3(from_py_with = extract_offset)] start: usize,
    ) -> PyResult<Option<(usize, usize)>> {
        let view = borrow_str_surrogate_safe(&text)?;
        let core = self.core.clone();
        py.detach(|| core.search(view.text(), start))
            .map_err(|err| regex_into_pyerr(py, err))
    }

    /// `cr.find_spans(text, *, start=0, max_matches=100_000)`: every
    /// non-overlapping match at or after codepoint offset `start`, ascending,
    /// as `(start, end)` codepoint spans. Fails closed with
    /// `.kind == "match_limit_exceeded"` when a `(max_matches + 1)`-th match
    /// exists, rather than materializing an unbounded list.
    ///
    /// GIL model: the whole scan under one `py.detach`; the list is built in
    /// GIL-yielding chunks of `GIL_YIELD_CHUNK` spans so a large match list
    /// leaves a co-resident loop schedulable.
    #[pyo3(signature = (text, *, start = 0, max_matches = 100_000))]
    fn find_spans(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        #[pyo3(from_py_with = extract_offset)] start: usize,
        #[pyo3(from_py_with = extract_max_matches)] max_matches: usize,
    ) -> PyResult<Py<PyList>> {
        let view = borrow_str_surrogate_safe(&text)?;
        let core = self.core.clone();
        let spans = py
            .detach(|| core.find_spans(view.text(), start, max_matches))
            .map_err(|err| regex_into_pyerr(py, err))?;
        if spans.len() <= GIL_YIELD_CHUNK {
            return Ok(PyList::new(py, spans)?.unbind());
        }
        let list = PyList::empty(py);
        for (index, chunk) in spans.chunks(GIL_YIELD_CHUNK).enumerate() {
            if index > 0 {
                py.detach(std::thread::yield_now);
            }
            for &span in chunk {
                list.append(span)?;
            }
        }
        Ok(list.unbind())
    }

    /// `cr.replace_all(text, replacement, *, max_matches=100_000)`: every
    /// non-overlapping match replaced with `replacement`, literally (`$1`,
    /// `$$`, and `\1` are the characters they spell, never expansions or
    /// backreferences).
    ///
    /// Argument contract: `text` is total; `replacement` is strict UTF-8. The
    /// identity contract: `cr.replace_all(s, r) is s` exactly when `s` is
    /// surrogate-free and the answer equals `s`. Failure mapping:
    /// `ValueError` with `.kind` `match_limit_exceeded` past `max_matches`
    /// matches and `output_limit_exceeded` past the 32 MiB output ceiling,
    /// both before any output is built.
    ///
    /// GIL model: one `regex::Regex` clone, the whole scan and splice under
    /// one `py.detach`, then either the identity return or the O(output)
    /// string marshalling.
    #[pyo3(signature = (text, replacement, *, max_matches = 100_000))]
    fn replace_all(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        replacement: &str,
        #[pyo3(from_py_with = extract_max_matches)] max_matches: usize,
    ) -> PyResult<Py<PyAny>> {
        let core = self.core.clone();
        detached_try_transform_surrogate_safe(
            py,
            text,
            move |s, _nonprintable| core.replace_all(s, replacement, max_matches),
            |err| regex_into_pyerr(py, err),
        )
    }
}

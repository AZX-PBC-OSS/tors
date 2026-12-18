use pyo3::exceptions::{PyMemoryError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};

use crate::fuzzy_align_impl::{
    self, AlignConfig, AlignmentOpKind, FuzzyAlignError, TokenAlignment, TokenAlignmentOp,
};
use crate::py::_borrow::{
    borrow_str_sequence, timeout_err, validate_unit_interval, value_error_with_kind,
};
use crate::py::{SliceListItem, slice_to_list};
use crate::validate_deadline_ms;

/// The `.kind` carried by the `ValueError` refused when the requested
/// operation list would need more traceback cells than the core allows.
/// A caller that only needs the span reads it once and switches to
/// `include_ops=False` instead of matching on message text.
const TRACEBACK_LIMIT_KIND: &str = "traceback_limit_exceeded";

/// The `kind` spelling of one operation kind: the `TokenAlignmentOp` dict's
/// `Literal` vocabulary. Exhaustive over the core's enum on purpose, so a new
/// kind has to be spelled here before it can reach Python.
fn op_kind_name(kind: AlignmentOpKind) -> &'static str {
    match kind {
        AlignmentOpKind::Match => "match",
        AlignmentOpKind::Substitute => "substitute",
        AlignmentOpKind::Delete => "delete",
        AlignmentOpKind::Insert => "insert",
    }
}

/// One alignment operation as the `TokenAlignmentOp` dict Python reads:
/// `{"kind", "query_index", "haystack_index", "cost"}`.
impl SliceListItem for TokenAlignmentOp {
    type State<'py> = ();

    fn init_state<'py>() -> Self::State<'py> {}

    fn into_list_item<'py>(
        self,
        py: Python<'py>,
        _next: Option<Self>,
        _state: &mut Self::State<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let out = PyDict::new(py);
        // CPython's intern table makes every operation's `kind` the same `str`
        // object (the `diff_opcodes` tag convention) for one lookup per entry.
        out.set_item("kind", PyString::intern(py, op_kind_name(self.kind)))?;
        out.set_item("query_index", self.query_index)?;
        out.set_item("haystack_index", self.haystack_index)?;
        out.set_item("cost", self.cost())?;
        Ok(out.into_any())
    }
}

/// The `TokenAlignment` dict the binding returns, every key present: the
/// span, the score and cost, and the operation list (or `None`). Marshalled
/// only after the GIL is back, so the operation list gets the crate's shared
/// chunked, GIL-yielding list fill rather than one long held-GIL loop.
fn render_alignment(py: Python<'_>, alignment: &TokenAlignment) -> PyResult<Py<PyAny>> {
    let out = PyDict::new(py);
    out.set_item("start", alignment.start)?;
    out.set_item("end", alignment.end)?;
    out.set_item("score", alignment.score)?;
    out.set_item("cost", alignment.cost())?;
    match &alignment.operations {
        Some(operations) => out.set_item("operations", slice_to_list(py, operations)?)?,
        None => out.set_item("operations", py.None())?,
    }
    Ok(out.into_any().unbind())
}

/// `FuzzyAlignError` as the Python exception, built only after the GIL is
/// back: the deadline expiry becomes the crate-wide `TimeoutError`, a
/// refused traceback a `ValueError` tagged
/// [`TRACEBACK_LIMIT_KIND`], and an allocation failure `MemoryError`.
fn align_error(py: Python<'_>, err: FuzzyAlignError) -> PyErr {
    match err {
        FuzzyAlignError::DeadlineExceeded(exceeded) => timeout_err(exceeded.message()),
        FuzzyAlignError::TracebackLimitExceeded { .. } => {
            value_error_with_kind(py, err.to_string(), Some(TRACEBACK_LIMIT_KIND))
        }
        FuzzyAlignError::AllocationFailed => PyMemoryError::new_err(err.to_string()),
        // The three config refusals are unreachable from Python because the
        // boundary validates first; they keep the core's own message rather
        // than a generic one in case that order ever changes.
        FuzzyAlignError::InvalidThreshold { .. }
        | FuzzyAlignError::InvalidMinScore { .. }
        | FuzzyAlignError::InvalidDeadline { .. } => PyValueError::new_err(err.to_string()),
    }
}

/// `tors.fuzzy_align_tokens(query, haystack, *, token_threshold=0.8,
/// min_score=0.0, include_ops=False, deadline_ms=None)`: semi-global fuzzy
/// token alignment. Finds the haystack token span that best matches the
/// whole `query` sequence and returns it, or `None` when the haystack holds
/// no positive evidence for the query.
///
/// The returned `TokenAlignment` dict is `{"start", "end", "score", "cost",
/// "operations"}`: `haystack[start:end]` is the aligned span, `score` is
/// `(len(query) - cost) / len(query)` in `(0.0, 1.0]`, `cost` is the total
/// alignment cost in unit gaps (`0.0` for an exact occurrence), and
/// `operations` is the ordered `TokenAlignmentOp` list when
/// `include_ops=True` and `None` otherwise. Costs use exact fixed-point
/// arithmetic (`1e-6` resolution); exact contiguous occurrences normally
/// take an `O(n + m)` leftmost scan over interned token IDs, while the
/// general path runs Sellers' semi-global DP over `O(m * n)` token cells
/// with `O(m)` rolling DP state, deterministic `(cost, span length, start)`
/// selection, and an opt-in bounded traceback whose operation costs sum to
/// `cost`.
///
/// `token_threshold` (in `[0.0, 1.0]`, default `0.8`) is the minimum
/// normalized character similarity for two different tokens to align as a
/// fuzzy substitution, defined using unit-cost Levenshtein distance over
/// Python `str` characters (Unicode scalar values) as
/// `1 - levenshtein(a, b) / max(len(a), len(b))` rounded to `1e-6`. `1.0`
/// accepts exact tokens only and skips character-distance work; `0.0`
/// accepts every pair at its unthresholded normalized distance.
/// Tokenization and case folding stay the caller's job. `min_score` (in
/// `[0.0, 1.0]`, default `0.0`) is the minimum score an alignment must
/// reach; the comparison is exact, so a score sitting on the threshold is
/// accepted. Empty `query` or `haystack` returns `None`, after the scalar
/// options are validated.
///
/// Both sequences accept any `Sequence[str]`: a bare `str`, a generator, a
/// mapping, or a scalar raises `TypeError`; a non-`str` item raises
/// `TypeError`; a custom sequence yielding more than 1,000,000 items raises
/// `ValueError`; and a lone surrogate raises `UnicodeEncodeError`, all at
/// the boundary before any work. `deadline_ms` bounds the whole call
/// (`TimeoutError` on expiry, partial results discarded). When the full DP
/// runs, `include_ops=True` on a selected span that needs more than
/// 4,194,304 traceback cells raises `ValueError` with
/// `.kind == "traceback_limit_exceeded"` before allocating; retrying with
/// `include_ops=False` keeps the linear-memory path. An exact occurrence
/// emits its match operations directly without a traceback matrix.
///
/// GIL model: scalar validation and both sequence borrows run under the
/// GIL, the alignment pass runs under one `py.detach`, and dict marshalling
/// uses the chunked, GIL-yielding list builder for `operations`.
#[pyfunction(signature = (query, haystack, *, token_threshold = 0.8, min_score = 0.0, include_ops = false, deadline_ms = None))]
pub fn fuzzy_align_tokens(
    py: Python<'_>,
    query: Bound<'_, PyAny>,
    haystack: Bound<'_, PyAny>,
    token_threshold: f64,
    min_score: f64,
    include_ops: bool,
    deadline_ms: Option<f64>,
) -> PyResult<Option<Py<PyAny>>> {
    // Scalars first: a bad option is reported ahead of any sequence walk and
    // ahead of the empty-input answer, matching every other tors entry point.
    validate_unit_interval("token_threshold", token_threshold, false)?;
    validate_unit_interval("min_score", min_score, false)?;
    validate_deadline_ms(deadline_ms)?;
    let config = AlignConfig {
        token_threshold,
        min_score,
        include_ops,
        deadline_ms,
    };
    borrow_str_sequence("fuzzy_align_tokens", "query", &query, |query_tokens| {
        borrow_str_sequence(
            "fuzzy_align_tokens",
            "haystack",
            &haystack,
            |haystack_tokens| {
                let alignment = py
                    .detach(|| {
                        fuzzy_align_impl::fuzzy_align_tokens(query_tokens, haystack_tokens, &config)
                    })
                    .map_err(|err| align_error(py, err))?;
                alignment
                    .map(|alignment| render_alignment(py, &alignment))
                    .transpose()
            },
        )
    })
}

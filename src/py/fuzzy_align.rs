use pyo3::exceptions::{PyMemoryError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};

use crate::fuzzy_align_impl::{
    self, AlignConfig, AlignmentOpKind, FuzzyAlignError, TokenAlignment, TokenAlignmentOp,
};
use crate::py::_borrow::{borrow_str_sequence, timeout_err, validate_unit_interval};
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
            let py_err = PyValueError::new_err(err.to_string());
            let _ = py_err.value(py).setattr("kind", TRACEBACK_LIMIT_KIND);
            py_err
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
/// `(len(query) - cost) / len(query)` in `(0.0, 1.0]`, `cost` the total
/// alignment cost in unit gaps (0.0 for an exact occurrence), and
/// `operations` the ordered `TokenAlignmentOp` list when `include_ops=True`
/// and `None` otherwise. See `src/fuzzy_align_impl.rs` for the algorithm:
/// exact fixed-point costs, a leftmost exact-match fast path, Sellers'
/// semi-global DP over an O(len(query)) rolling column pair with
/// deterministic `(cost, span length, start)` selection, and an opt-in
/// bounded traceback whose operation costs sum to the alignment cost.
///
/// `token_threshold` (in `[0.0, 1.0]`) is the minimum normalized character
/// similarity for two tokens to be aligned as a fuzzy substitution; `1.0`
/// accepts exact tokens only (tokenization stays the caller's job, so
/// `query`/`haystack` are token sequences, not raw text). `min_score`
/// (in `[0.0, 1.0]`) is the minimum score an alignment must reach; the
/// comparison is exact, so a score sitting exactly on the threshold is
/// accepted. Empty `query` or `haystack` returns `None`, but only after the
/// scalar options are validated, so a bad threshold is reported even for
/// empty input.
///
/// Both sequences accept any `Sequence[str]`: a bare `str`, a generator, a
/// mapping, or a scalar is a `TypeError`, a custom sequence yielding more
/// than `MAX_BATCH_ITEMS` items a `ValueError`, and a lone surrogate a
/// `UnicodeEncodeError`, all at the boundary before any work.
/// `deadline_ms` bounds the whole call (`TimeoutError` on expiry, partial
/// results discarded). When the full DP runs, `include_ops=True` on a
/// selected span that would need more than the traceback cell cap raises
/// `ValueError` with `.kind == "traceback_limit_exceeded"` before allocating,
/// and reusing the span without operations is the documented retry. An exact
/// occurrence instead emits its match operations directly without a matrix.
///
/// GIL model: the scalar validation and both sequence borrows under the GIL,
/// the whole alignment pass (the exact-match scan, the DP, and the optional
/// traceback) under one `py.detach`, then the O(operations) dict
/// marshalling, which for the operation list is the shared chunked,
/// GIL-yielding `slice_to_list` fill.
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

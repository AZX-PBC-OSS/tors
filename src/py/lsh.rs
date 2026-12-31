use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList};

use crate::lsh_impl;
use crate::py::_borrow::{
    MAX_BATCH_ITEMS, MAX_BATCH_ROWS, bounded_sequence_walk, bounded_u64_rows, extract_index,
    too_many_items_err, validate_unit_interval,
};

/// The `bands`/`rows` extraction shared by all three LSH functions: the
/// `__index__` protocol first (int-likes work, `bool` rejected), narrowed
/// to the i64 range the bodies cast from (`>= 1` and the product bound
/// stay `ValueError` in the bodies).
fn extract_band_param(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<i64> {
    extract_index(obj, name)?.extract::<i64>()
}

fn extract_bands(obj: &Bound<'_, PyAny>) -> PyResult<i64> {
    extract_band_param(obj, "bands")
}

fn extract_rows(obj: &Bound<'_, PyAny>) -> PyResult<i64> {
    extract_band_param(obj, "rows")
}

/// One signature's rows: the shared bounded strict-u64 row walk
/// ([`bounded_u64_rows`], the element convention documented there) under
/// this signature's `signatures[{position}]` subject label, capped at
/// `max_rows`: the smaller of the signature's declared shape length and
/// the batch budget plus the one-row guard margin supplied by
/// [`extract_signatures_with_budget`]. The cap keeps a signature from
/// yielding past its declared `bands * rows` length, and bounds an endless
/// inner sequence catchably without ever refusing a valid finite shape
/// inside the aggregate row budget.
fn extract_signature(
    obj: &Bound<'_, PyAny>,
    position: usize,
    max_rows: usize,
) -> PyResult<Vec<u64>> {
    bounded_u64_rows(obj, &format!("signatures[{position}]"), max_rows)
}

/// The `signatures` argument's extraction at the public [`MAX_BATCH_ROWS`]
/// budget (see [`extract_signatures_with_budget`]).
fn extract_signatures(obj: &Bound<'_, PyAny>, num_perm: usize) -> PyResult<Vec<Vec<u64>>> {
    extract_signatures_with_budget(obj, num_perm, MAX_BATCH_ROWS)
}

/// The `signatures` argument's extraction: one bounded walk
/// ([`bounded_sequence_walk`]), each element one signature's rows (see
/// [`extract_signature`]). The walk never reads `__len__` to pre-reserve
/// (the lying-`__len__` capacity-overrun class the bounded walks exist
/// for): the rows vectors grow by pushing. The grid is bounded on every
/// axis: [`MAX_BATCH_ITEMS`] signatures, each signature at most its
/// declared `num_perm` rows and never more than the remaining aggregate
/// row budget plus one row, and `max_batch_rows` (public:
/// [`MAX_BATCH_ROWS`], 2^26 rows) across the whole batch, so neither an
/// endless outer sequence, nor an endless inner one, nor an unbounded 2D
/// grid can hold the GIL growing the batch past the catchable "too many
/// items" `ValueError`. The one-row margin past the remaining aggregate
/// budget admits a finite over-budget signature to the aggregate guard
/// below (which reports its `signatures` refusal); [`bounded_sequence_walk`]
/// checks after each pushed item, so the transient peak is bounded by
/// `max_batch_rows + 2` rows (the previous batch plus the current row
/// walk's margin and post-push check).
fn extract_signatures_with_budget(
    obj: &Bound<'_, PyAny>,
    num_perm: usize,
    max_batch_rows: usize,
) -> PyResult<Vec<Vec<u64>>> {
    let mut signatures: Vec<Vec<u64>> = Vec::new();
    let mut total_rows = 0usize;
    bounded_sequence_walk(
        obj,
        "signatures",
        "int sequences",
        MAX_BATCH_ITEMS,
        |item| {
            let position = signatures.len();
            let remaining = max_batch_rows.saturating_sub(total_rows);
            // One row past the remaining aggregate budget reaches the
            // aggregate guard below instead of stopping in the inner walk;
            // anything longer still stops catchably in the inner walk.
            let max_rows = num_perm.min(remaining.saturating_add(1));
            let rows = extract_signature(item, position, max_rows)?;
            total_rows += rows.len();
            if total_rows > max_batch_rows {
                return Err(too_many_items_err("signatures"));
            }
            signatures.push(rows);
            Ok(())
        },
    )?;
    Ok(signatures)
}

/// `bands`/`rows`' shared shape validation: each at least 1, and the
/// product within i64 (it becomes the every-signature length contract).
fn validate_bands_rows(bands: i64, rows: i64) -> PyResult<usize> {
    if bands < 1 {
        return Err(PyValueError::new_err(format!(
            "bands must be at least 1, not {bands}"
        )));
    }
    if rows < 1 {
        return Err(PyValueError::new_err(format!(
            "rows must be at least 1, not {rows}"
        )));
    }
    match bands.checked_mul(rows) {
        Some(num_perm) if num_perm <= i64::from(u32::MAX) => Ok(num_perm as usize),
        _ => Err(PyValueError::new_err(format!(
            "bands * rows = {bands} * {rows} overflows the signature length contract; \
             use a shape whose product fits a signature"
        ))),
    }
}

/// `tors.lsh_candidates(signatures, *, bands, rows) -> CandidatePairs`:
/// MinHash LSH banding, the near-duplicate candidate generator. Cuts
/// every signature into `bands` bands of `rows` rows (every signature's
/// length MUST equal `bands * rows`: exactly what `minhash_signature`
/// returns at `num_perm=bands*rows`), hashes each band's rows to a
/// bucket key, and returns every pair of signatures sharing at least one
/// bucket: `{"pairs": [(i, j), ...]}` with `i < j`, deduplicated across
/// bands (a pair sharing several band buckets appears once) and in
/// ascending `(i, j)` order. The candidate relation is a function of the
/// signatures' content alone: permuting the input permutes the same
/// relation (pinned in tests/test_lsh.py).
///
/// This is the stateless pass docs/design.md's LSH scope cut points at:
/// one call over the signatures in hand, no table kept across calls, no
/// insert/query surface. Broder, Glassman, Manasse, and Zweig, "Syntactic
/// Clustering of the Web" (WWW 1997) supply the shingling/resemblance
/// frame; Leskovec, Rajaraman, and Ullman, "Mining of Massive Datasets",
/// ch. 3 the banding probability model; datasketch's persistent
/// `MinHashLSH` the incremental-table API shape tors deliberately does
/// not ship.
///
/// The false-positive contract, stated plainly: dissimilar signatures
/// CAN become candidates. `r` rows agreeing by chance is the S-curve
/// itself (`lsh_probability` gives its probability), and a 64-bit
/// band-key collision over two different row frames is possible at
/// ~k^2/2^65 over k distinct keys. Both channels make the output a
/// recall-biased filter to SCORE downstream (`shingle_jaccard`,
/// `dedup_near_dup`), never a verdict: the same recall-biased contract
/// LSH banding has everywhere.
///
/// Bounds: `bands` and `rows` must each be at least 1, their product must
/// fit a `u32` (at most 2**32 - 1, else `ValueError` naming the product),
/// and every signature's length must equal `bands * rows`, each a
/// `ValueError` before any work runs; the two shape parameters ride
/// `__index__` (int-likes work, `bool` rejected); signature elements are
/// STRICT, the bytes-element surfaces' convention: exact non-negative ints
/// within 2**64 - 1 (negative: `ValueError`, past the range:
/// `OverflowError`, non-int including bool: `TypeError`; no per-element
/// `__index__` dispatch, so numpy int-likes convert first). The
/// `signatures` walk is bounded and never trusts a reported `__len__`: at
/// most 1,000,000 signatures, each signature at most its declared
/// `bands * rows` rows, and at most 67,108,864 rows (2^26) across the
/// whole batch (an empty `signatures` list still accepts any valid shape).
/// An outer or inner `Sequence` yielding past its bound aborts the call
/// with a catchable `ValueError`, the same backstop the other batch walks
/// carry. An empty `signatures` list gives `{"pairs": []}`.
///
/// Cost: `O(n * num_perm)` band hashing plus `O(bands * n log n)`
/// comparisons to order the flat postings. Pair emission is ONLY inside
/// shared buckets, and per-band pair sorting and merge-dedup never scan
/// non-candidates pairwise. Memory is one band's flat posting scratch,
/// reused across bands, plus the sorted pair accumulator's merge scratch,
/// `O(n + pairs)`.
///
/// GIL model: the `signatures` walk (one int extraction per element, the
/// standard O(n * num_perm) arg-walk class) and the bounds validation
/// under the GIL, then the whole banding pass under one `py.detach`, then
/// the O(pairs) tuple-list marshalling. The `aio` twin
/// (`tors.aio.lsh_candidates`) is the same call under
/// `asyncio.to_thread`.
#[pyfunction(signature = (signatures, *, bands, rows))]
pub fn lsh_candidates(
    py: Python<'_>,
    signatures: Bound<'_, PyAny>,
    #[pyo3(from_py_with = extract_bands)] bands: i64,
    #[pyo3(from_py_with = extract_rows)] rows: i64,
) -> PyResult<Py<PyAny>> {
    let num_perm = validate_bands_rows(bands, rows)?;
    let signatures = extract_signatures(&signatures, num_perm)?;
    for (position, sig) in signatures.iter().enumerate() {
        if sig.len() != num_perm {
            return Err(PyValueError::new_err(format!(
                "signatures[{position}] has {} rows, expected bands * rows = {num_perm}: \
                 every signature must have exactly bands * rows elements",
                sig.len()
            )));
        }
    }
    let outcome =
        py.detach(|| lsh_impl::lsh_candidates(&signatures, bands as usize, rows as usize));
    let pairs = PyList::new(
        py,
        outcome
            .pairs
            .iter()
            .map(|&(i, j)| PyTuplePair(i, j))
            .collect::<Vec<_>>(),
    )?;
    let result = PyDict::new(py);
    result.set_item("pairs", pairs)?;
    Ok(result.into_any().unbind())
}

/// The `(i, j)` pair as a 2-tuple: `PyTuplePair` marshals through
/// `IntoPyObject` as `(i, j)`.
struct PyTuplePair(usize, usize);

impl<'py> IntoPyObject<'py> for PyTuplePair {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok((self.0, self.1).into_pyobject(py)?.into_any())
    }
}

/// `tors.lsh_probability(s, *, bands, rows) -> float`: the banding
/// S-curve as a pure formula, `1 - (1 - s^rows)^bands` -- the probability
/// that two signatures with Jaccard similarity `s` share at least one of
/// `bands` band buckets of `rows` rows (Leskovec, Rajaraman, and Ullman,
/// "Mining of Massive Datasets", ch. 3; datasketch's parameter-tuning
/// docs spell the same curve). Use it to PICK `bands`/`rows` for a
/// target threshold: choose the similarity `s` a pair must reach to
/// become a candidate, then check the curve catches it, e.g.
/// `lsh_probability(0.8, bands=16, rows=8)` is about 0.947 while
/// `lsh_probability(0.25, bands=16, rows=8)` is about 0.00024.
/// Around this shape the candidate threshold sits near
/// `lsh_threshold(bands=16, rows=8)` (about 0.36): a pair past it
/// becomes very likely a candidate, a pair below it very unlikely.
///
/// `s` must be in [0.0, 1.0] (NaN refused), else `ValueError`; `bands`
/// and `rows` at least 1, else `ValueError`. The ends are exact:
/// `s = 0.0` gives `0.0` and `s = 1.0` gives `1.0` (identical signatures
/// are always candidates). Pure float arithmetic over two integers: no
/// detach, no `aio` twin (the thread hop would cost more than the call,
/// the `simhash_distance` stay-sync class).
#[pyfunction(signature = (s, *, bands, rows))]
pub fn lsh_probability(
    s: f64,
    #[pyo3(from_py_with = extract_bands)] bands: i64,
    #[pyo3(from_py_with = extract_rows)] rows: i64,
) -> PyResult<f64> {
    validate_unit_interval("s", s, false)?;
    let (bands, rows) = validate_shape(bands, rows)?;
    Ok(lsh_impl::lsh_probability(s, bands, rows))
}

/// `tors.lsh_threshold(*, bands, rows) -> float`: the approximate
/// similarity threshold where the S-curve takes its step,
/// `(1/bands)^(1/rows)` (Leskovec, Rajaraman, and Ullman, "Mining of
/// Massive Datasets", ch. 3, the same formulation datasketch's docs
/// carry). An approximation, not an inversion of `lsh_probability`:
/// pairs at this similarity are candidates with probability NEAR the
/// curve's midpoint, not exactly 0.5. Pick a shape here, then verify the
/// actual curve with `lsh_probability`. Pure float arithmetic over two
/// integers: no detach, no `aio` twin (the `simhash_distance`
/// stay-sync class).
#[pyfunction(signature = (*, bands, rows))]
pub fn lsh_threshold(
    #[pyo3(from_py_with = extract_bands)] bands: i64,
    #[pyo3(from_py_with = extract_rows)] rows: i64,
) -> PyResult<f64> {
    let (bands, rows) = validate_shape(bands, rows)?;
    Ok(lsh_impl::lsh_threshold(bands, rows))
}

/// The formula functions' shape validation: bands and rows at least 1
/// (the product bound `lsh_candidates` needs does not apply -- these are
/// pure arithmetic over the two shape integers).
fn validate_shape(bands: i64, rows: i64) -> PyResult<(usize, usize)> {
    if bands < 1 {
        return Err(PyValueError::new_err(format!(
            "bands must be at least 1, not {bands}"
        )));
    }
    if rows < 1 {
        return Err(PyValueError::new_err(format!(
            "rows must be at least 1, not {rows}"
        )));
    }
    Ok((bands as usize, rows as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyList;

    #[test]
    fn aggregate_row_budget_refuses_a_batch_one_row_past_the_budget() {
        Python::initialize();
        Python::attach(|py| {
            // Two signatures of two and four rows under a five-row aggregate
            // budget: the first fits (2 <= 5), the second is admitted only
            // through the one-row guard margin and must be refused by the
            // aggregate guard (total 6 > 5), not silently accepted.
            let first = PyList::new(py, [1u64, 2]).expect("first signature list");
            let second = PyList::new(py, [1u64, 2, 3, 4]).expect("second signature list");
            let outer = PyList::new(py, [first.into_any(), second.into_any()]).expect("outer list");
            let err = extract_signatures_with_budget(outer.as_any(), 4, 5)
                .expect_err("the aggregate row budget must refuse the over-budget batch");
            assert!(
                err.to_string()
                    .contains("signatures yielded too many items"),
                "{err}"
            );

            let a = PyList::new(py, [1u64, 2, 3, 4]).expect("a signature list");
            let b = PyList::new(py, [1u64, 2, 3, 4]).expect("b signature list");
            let exact = PyList::new(py, [a.into_any(), b.into_any()]).expect("outer list");
            let done = extract_signatures_with_budget(exact.as_any(), 4, 8)
                .expect("a batch exactly at the aggregate budget is accepted");
            assert_eq!(done.len(), 2);
        });
    }

    #[test]
    fn inner_row_walk_is_capped_at_the_declared_shape_length() {
        Python::initialize();
        Python::attach(|py| {
            let overlong = PyList::new(py, [1u64, 2, 3]).expect("three-row signature");
            let outer = PyList::new(py, [overlong.into_any()]).expect("outer list");
            let err = extract_signatures_with_budget(outer.as_any(), 2, 100)
                .expect_err("a signature yielding past its declared shape must be refused");
            assert!(
                err.to_string()
                    .contains("signatures[0] yielded too many items"),
                "{err}"
            );
        });
    }
}

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList, PySequence, PySet, PyString};

use crate::py::_borrow::MAX_LIST_ITEMS;
use crate::rank_fusion_impl;

/// The `relevant` argument's accepted spellings, checked once up front:
/// exactly a `set` or `frozenset` of ids (the same exactly-list
/// discipline `bm25_rank`'s `corpus` keeps: a `list`/`tuple`/generator
/// is a `TypeError` naming the accepted set, not a silent copy into a
/// fresh set; a caller with a list has `set(...)`). Membership tests
/// then ride the set's own `__contains__` through
/// `PySequence_Contains`: Python's hash/equality semantics, unhashable
/// ids included (the interpreter's own "unhashable type" `TypeError`).
fn check_relevant(relevant: &Bound<'_, PyAny>) -> PyResult<()> {
    if relevant.is_instance_of::<PySet>() || relevant.is_instance_of::<pyo3::types::PyFrozenSet>() {
        Ok(())
    } else {
        Err(PyTypeError::new_err(
            "relevant must be a set (or frozenset) of ids",
        ))
    }
}

/// `k`'s shared validation: at least 1 (the fusion/metric contract),
/// extracted as i64 so an out-of-range int is pyo3's own OverflowError
/// (the `truncate_to_bounds`-identical pattern) and a non-int is a
/// `TypeError`; a negative or zero `k` is a range error, `ValueError`
/// naming the bound. Shared with `score_fuse` (its `k` is a top-N
/// truncation with the same `>= 1` floor: a zero-window fusion answers
/// nothing and is a caller bug, the same class).
pub(crate) fn check_k(k: i64) -> PyResult<usize> {
    if k < 1 {
        return Err(PyValueError::new_err(format!("k must be >= 1, got {k}")));
    }
    Ok(k as usize)
}

/// One graded-relevance value's validation: a NUMBER (`bool` refused —
/// the house bool-reject convention, `extract_signature`'s pattern:
/// `True`/`False` are not gains, and the `extract::<f64>` coercion would
/// launder them to 1.0/0.0), finite and non-negative (the standard nDCG
/// gain domain; a negative or non-finite gain would corrupt the ideal
/// ranking the score normalizes against).
fn check_gain(id: &Bound<'_, PyAny>, value: &Bound<'_, PyAny>) -> PyResult<f64> {
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "gains values must be numbers, not bool (for {id})"
        )));
    }
    let gain: f64 = value.extract()?;
    if !gain.is_finite() || gain < 0.0 {
        return Err(PyValueError::new_err(format!(
            "gains values must be finite and >= 0, got {gain} for {id}"
        )));
    }
    Ok(gain)
}

/// `weights`' shared validation: a sequence of positive finite floats,
/// one per ranked list. A non-sequence (and a bare `str`, the
/// char-splitting footgun) is a `TypeError`; a non-numeric entry — a
/// `bool` included (the house bool-reject convention, the `gains`
/// convention: `True` is not a weight, and the `extract::<f64>` coercion
/// would launder it to 1.0) — is the extraction failure's `TypeError`; a
/// zero, negative, NaN, or infinite weight is a `ValueError` (strictly
/// positive finite, the documented domain — Elasticsearch admits zero,
/// tors does not: a zero-weight list is almost certainly a miscounted
/// retriever list, the `k < 1` class); a length mismatch is a
/// `ValueError` naming both sides. The walk is the bounded manual one
/// (`MAX_LIST_ITEMS`): it never reads `__len__`, so a lying
/// `__len__` cannot size the Vec for the caller, and
/// the honest population (one weight per retriever list) sits orders of
/// magnitude under the cap. `caller` names the surface in the cap
/// error (the message's own contract: `rank_fuse()` / `score_fuse()`)
/// and `noun` names the lists ("ranked" / "scored") in the
/// length-mismatch error.
pub(crate) fn check_weights(
    weights: &Bound<'_, PyAny>,
    n_lists: usize,
    caller: &str,
    noun: &str,
) -> PyResult<Vec<f64>> {
    if weights.is_instance_of::<PyString>() {
        return Err(PyTypeError::new_err(
            "weights must be a sequence of floats, not str",
        ));
    }
    let seq = weights.cast::<PySequence>().map_err(|_| {
        PyTypeError::new_err("weights must be a sequence of positive finite floats")
    })?;
    let mut out: Vec<f64> = Vec::new();
    for handle in seq.try_iter()? {
        let handle = handle?;
        if handle.is_instance_of::<PyBool>() {
            return Err(PyTypeError::new_err(
                "weights values must be numbers, not bool",
            ));
        }
        let weight = handle.extract::<f64>()?;
        if !weight.is_finite() || weight <= 0.0 {
            return Err(PyValueError::new_err(format!(
                "weights values must be finite and > 0, got {weight}"
            )));
        }
        out.push(weight);
        if out.len() > MAX_LIST_ITEMS {
            return Err(PyValueError::new_err(format!(
                "{caller}() weights sequence yielded too many items: refusing an unbounded batch",
            )));
        }
    }
    if out.len() != n_lists {
        return Err(PyValueError::new_err(format!(
            "weights must have one weight per {noun} list: got {} for {} lists",
            out.len(),
            n_lists
        )));
    }
    Ok(out)
}

/// `tors.rank_fuse(ranked_lists, *, k=60, weights=None) -> list[tuple[Hashable, float]]`:
/// Reciprocal Rank Fusion (Cormack, Clarke & Buüttcher, SIGIR 2009,
/// <https://cormack.uwaterloo.ca/cormacksigir09-rrf.pdf>): fuses multiple
/// ranked lists of hashable doc ids into one ranking,
/// `score(d) = sum over lists of 1 / (k + rank(d))`, ranks 1-based,
/// `k=60` (the paper's own default, unchanged across its experiments).
/// Ranks only, never raw scores: the paper's whole point is that raw
/// scores from different retrieval systems are not comparable while
/// ranks are, so a doc absent from a list contributes no vote from it,
/// and a doc ranked twice in one list votes once (at its FIRST
/// occurrence: the dedup-first pass folds duplicates).
///
/// `weights` (the weighted-RRF extension) optionally carries one
/// positive finite float per list: each list's vote becomes
/// `w_i / (k + rank(d))`, the same per-retriever weighting
/// Elasticsearch's RRF retriever applies (`weight × 1 / (rank +
/// rank_constant)`, GA 9.2) and the same per-source weighting Redis's
/// hybrid ranking applies when it combines the keyword and vector legs
/// of a hybrid query. `weights=None` (the default) is the paper's
/// original fusion exactly: every weight 1.0, outputs byte-identical to
/// the unweighted spelling (pinned). A zero, negative, NaN, or infinite
/// weight raises `ValueError` (a zero-weight list is a miscounted
/// retriever list, the `k < 1` class; Elasticsearch admits zero, tors
/// does not); a length mismatch with `ranked_lists` raises
/// `ValueError`; a non-sequence `weights` (a bare `str` included) or a
/// non-numeric entry raises `TypeError`. A duplicate id votes once per
/// LIST, weighted by THAT list's weight (the dedup-first contract,
/// extended). Two honesty notes on that domain: a legal denormal weight
/// can underflow a doc's every vote to exactly 0.0 (5e-324/61 rounds
/// away at any rank) -- the id still appears, as a 0.0-score pair
/// ordered last (score descending, ties by first appearance), because
/// emission follows vote existence, not score positivity. And the
/// sequence protocol is the plain one: `bytes` are a sequence of ints
/// and launder to their code points (the int-extraction convention,
/// `weights=b"12"` == `weights=[49.0, 50.0]`); a bare `str` is the
/// char-splitting footgun and is refused.
///
/// Returns `(id, score)` pairs for every distinct id across all lists,
/// sorted by fused score descending, ties broken by earliest first
/// appearance across the lists in caller order (a point the paper leaves
/// open, pinned here as contract). Returned ids are the original
/// objects (references, zero marshalling); dedup and membership follow
/// Python's own dict/set equality (`1` and `True` are the same id, `1`
/// and `1.0` likewise).
///
/// `k` must be >= 1 (`ValueError`); `ranked_lists` must be a non-empty
/// list of non-empty-or-empty lists (fusing zero lists raises
/// `ValueError`; the `merkle_root` "root of no chunks" precedent: the
/// formula is defined over one-or-more lists, and a zero-list call is
/// almost certainly an upstream bug, while an individual empty list is
/// legal and contributes no votes, the "this retriever returned nothing"
/// shape). An unhashable id raises `TypeError` (Python's own hash error:
/// a dict cannot key it, the same wrong-type-entry contract
/// `bm25_rank`'s corpus walk keeps).
///
/// GIL model: one GIL-held walk of every list (Python-object hashing IS
/// interpreter work: each occurrence is one dict lookup (an existing
/// entry folds a within-list duplicate, a fresh one joins the id table);
/// the same arg-walk class `content_hash`'s object walk is), plus the
/// `weights` walk and validation when supplied, then the
/// score accumulation + sort (plain arithmetic over dedup indices) under
/// one `py.detach`, then the O(distinct-ids) `(id, score)` tuple
/// marshalling.
#[pyfunction(signature = (ranked_lists, *, k = 60, weights = None))]
pub fn rank_fuse(
    py: Python<'_>,
    ranked_lists: Bound<'_, PyList>,
    k: i64,
    weights: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let k = check_k(k)?;
    if ranked_lists.is_empty() {
        return Err(PyValueError::new_err(
            "rank_fuse needs at least one ranked list; fusing zero lists has no \
             defined answer (every call site so far meant an upstream bug)",
        ));
    }
    // The weights walk and validation runs BEFORE the dedup pass (it is
    // the cheap argument-domain check: a bad weight is refused before
    // any caller id is hashed, the argument-validation-before-work
    // order every binding in this crate keeps).
    let weights: Vec<f64> = match weights {
        None => Vec::new(),
        Some(any) => check_weights(any, ranked_lists.len(), "rank_fuse", "ranked")?,
    };
    // The GIL-held dedup pass: one dict (id -> first-appearance index)
    // and one id table in that order. Dict lookups raise Python's own
    // TypeError on an unhashable id; equality semantics are the dict's.
    let mut ids: Vec<Py<PyAny>> = Vec::new();
    let table = PyDict::new(py);
    // Per-id last-seen list index: the dedup is WITHIN one list only;
    // the same id in a different list is a legitimate second vote (that
    // is the whole point of fusion), so a repeat is skipped exactly
    // when its previous occurrence was in THIS list.
    let mut last_list: Vec<u32> = Vec::new();
    let mut lists_idx: Vec<Vec<u32>> = Vec::with_capacity(ranked_lists.len());
    for (list_idx, list_obj) in ranked_lists.iter().enumerate() {
        let list = list_obj.cast::<PyList>().map_err(|_| {
            let type_name = list_obj
                .get_type()
                .qualname()
                .and_then(|name| name.to_str().map(str::to_string))
                .unwrap_or_else(|_| "object".to_string());
            PyTypeError::new_err(format!(
                "ranked_lists entry {list_idx} must be a list of ids, not {type_name}"
            ))
        })?;
        let mut indices = Vec::with_capacity(list.len());
        for item in list {
            if let Some(existing) = table.get_item(item.as_any())? {
                let idx = existing.extract::<u32>()?;
                if last_list[idx as usize] != list_idx as u32 {
                    indices.push(idx);
                    last_list[idx as usize] = list_idx as u32;
                }
                continue;
            }
            let idx = ids.len() as u32;
            table.set_item(item.as_any(), idx)?;
            ids.push(item.as_any().clone().unbind());
            last_list.push(list_idx as u32);
            indices.push(idx);
        }
        lists_idx.push(indices);
    }
    // The detached fusion pass: pure arithmetic over dedup indices. The
    // weights (validated above, one per list) ride in as a slice.
    let fused = py.detach(|| {
        rank_fusion_impl::rank_fuse(
            &lists_idx,
            k as u64,
            ids.len(),
            if weights.is_empty() {
                None
            } else {
                Some(&weights)
            },
        )
    });
    // The marshalling: original id objects by index, one tuple each.
    // Scaling-pin note: an injected regression here must be
    // `std::hint::black_box`-wrapped to be measured at all. A
    // `take(pos + 1).count()`-style "re-scan" is not a valid probe:
    // the id vector is an ExactSizeIterator, so LLVM folds the length
    // subtraction to O(1) in release and the injection elides. The
    // black-boxed per-entry recompute over `fused[..pos + 1]` is the
    // elision-proof form; it fails tests/test_rank_fusion.py's 9.0x
    // scaling gate 5/5 at the 10k -> 40k span (measured 13-15x).
    let out = PyList::empty(py);
    for (idx, score) in fused {
        out.append((ids[idx as usize].bind(py), score))?;
    }
    Ok(out.into_any().unbind())
}

/// `tors.ndcg_at_k(ranked, relevant, *, k=None, gains=None, duplicates="deduplicate") -> float`:
/// normalized discounted cumulative gain at `k` (Järvelin & Kekäläinen,
/// ACM TOIS 20(4), 2002), in `[0.0, 1.0]`. `ranked` is a list of ids
/// (best first); `relevant` is a set of relevant ids (binary relevance
/// 1.0) or, with `gains`, the baseline set whose members a graded
/// `gains` dict overrides: the gain of id `d` is `gains[d]` when the
/// dict contains it, else `1.0` when `d` is in `relevant`, else `0.0`.
///
/// `duplicates` controls how repeated ids inside `ranked` are handled:
/// - `"deduplicate"` (default): folds each duplicate id to its first
///   occurrence, compacting later ids upward (`rank_fuse`'s contract).
/// - `"preserve_positions"`: keeps every ranked slot at its original
///   position and scores any repeat occurrence of an already-seen id as
///   gain `0.0`, preserving `len(ranked)`.
///
/// The DCG uses the paper's log2 discount, rank 1 undiscounted:
/// `DCG@k = sum over i in 1..k of gain_i / log2(i + 1)` over the linear
/// gain function (for binary relevance the paper's exponential
/// `2^rel - 1` variant is identical). The ideal DCG sorts the complete
/// judged pool, every id in `relevant` (at its gain) plus every
/// `gains` key, descending and discounts the same way, so the score is
/// exactly the paper's normalization.
///
/// `k=None` (the default) scores the whole ranking; `k` is clamped to
/// the effective ranking length (deduplicated length under `"deduplicate"`,
/// original `len(ranked)` under `"preserve_positions"`). Edge inputs are
/// well-defined zeros: an empty `ranked`, an empty `relevant` (with no
/// `gains`), and the zero-ideal-DCG case (nothing judged relevant) all
/// answer `0.0`. Legal finite gains can be so large the DCG and IDCG sums
/// overflow to `+inf` (three gains of 1e308, or two of 1.7e308); the
/// normalization saturates instead of dividing `inf/inf` (NaN): when
/// either sum is non-finite the score is `1.0` if `DCG >= IDCG` else
/// `0.0`, and a finite ratio clamps to `[0.0, 1.0]` (the monotone-total
/// policy, since the ideal pool contains every ranked gain under the same
/// discount schedule, so an overflowed DCG can at most match the
/// overflowed ideal). `k < 1`, an unrecognized `duplicates` policy, and a
/// negative or non-finite `gains` value raise `ValueError`; a non-list
/// `ranked`, a non-set `relevant`, a non-dict `gains`, a non-numeric
/// `gains` value, a non-str `duplicates`, or an unhashable id raise
/// `TypeError`.
///
/// GIL model: the argument checks and the per-position gain walk (one
/// `__contains__`/dict lookup per ranked id, interpreter hashing) under
/// the GIL, the DCG/IDCG arithmetic under one `py.detach`, a single
/// float out (no marshalling class).
#[pyfunction(signature = (ranked, relevant, *, k = None, gains = None, duplicates = "deduplicate"))]
pub fn ndcg_at_k(
    py: Python<'_>,
    ranked: Bound<'_, PyList>,
    relevant: Bound<'_, PyAny>,
    k: Option<i64>,
    gains: Option<&Bound<'_, PyDict>>,
    duplicates: &str,
) -> PyResult<f64> {
    let policy =
        rank_fusion_impl::parse_duplicate_policy(duplicates).map_err(PyValueError::new_err)?;
    check_relevant(&relevant)?;
    let k = k.map(check_k).transpose()?;
    // The GIL-held gain walk: per-position gains over `ranked` (under
    // `Deduplicate` repeats are skipped; under `PreservePositions` repeats
    // emit 0.0 without re-querying `gains` or `relevant`, preserving
    // `len(ranked)`), plus the judged pool for the ideal (relevant ids at
    // 1.0 where `gains` does not override, plus every gains key at its
    // value).
    let seen = PySet::empty(py)?;
    let mut position_gains: Vec<f64> = Vec::with_capacity(ranked.len());
    for item in ranked.iter() {
        if seen.contains(item.as_any())? {
            match policy {
                rank_fusion_impl::DuplicatePolicy::Deduplicate => continue,
                rank_fusion_impl::DuplicatePolicy::PreservePositions => {
                    position_gains.push(0.0);
                    continue;
                }
            }
        }
        seen.add(item.as_any())?;
        let gain = match gains {
            Some(gains) => match gains.get_item(item.as_any())? {
                Some(value) => check_gain(&item, &value)?,
                None => {
                    if relevant.contains(item.as_any())? {
                        1.0
                    } else {
                        0.0
                    }
                }
            },
            None => {
                if relevant.contains(item.as_any())? {
                    1.0
                } else {
                    0.0
                }
            }
        };
        position_gains.push(gain);
    }
    let mut ideal_pool: Vec<f64> = Vec::new();
    if let Some(gains) = gains {
        for (id, value) in gains.iter() {
            ideal_pool.push(check_gain(&id, &value)?);
        }
        for id in relevant.try_iter()? {
            let id = id?;
            if gains.get_item(&id)?.is_none() {
                ideal_pool.push(1.0);
            }
        }
    } else {
        ideal_pool.resize(relevant.len()?, 1.0);
    }
    let k = k.map_or(position_gains.len(), |k| k.min(position_gains.len()));
    Ok(py.detach(|| rank_fusion_impl::ndcg_at_k(&position_gains, ideal_pool, k)))
}

/// `tors.mrr(ranked, relevant, *, duplicates="deduplicate") -> float`:
/// mean reciprocal rank of a single ranking: the reciprocal rank of the
/// first relevant result, `1/rank` with ranks 1-based, `0.0` when no
/// ranked result is relevant (and for an empty `ranked`: the same
/// well-defined zero). `duplicates="deduplicate"` (default) folds repeated
/// ids to their first occurrence; `duplicates="preserve_positions"` keeps
/// repeat slots at their original positions as misses. `relevant` is a set
/// of relevant ids (exactly a set or frozenset; `TypeError` otherwise); an
/// unrecognized `duplicates` raises `ValueError`; a non-str `duplicates`
/// or an unhashable id raises `TypeError`.
///
/// GIL model: the per-position membership walk (interpreter hashing)
/// under the GIL, the trivial reciprocal under one `py.detach`, a single
/// float out.
#[pyfunction(signature = (ranked, relevant, *, duplicates = "deduplicate"))]
pub fn mrr(
    py: Python<'_>,
    ranked: Bound<'_, PyList>,
    relevant: Bound<'_, PyAny>,
    duplicates: &str,
) -> PyResult<f64> {
    let policy =
        rank_fusion_impl::parse_duplicate_policy(duplicates).map_err(PyValueError::new_err)?;
    check_relevant(&relevant)?;
    let flags = relevance_flags(&ranked, &relevant, policy)?;
    Ok(py.detach(|| rank_fusion_impl::mrr(&flags)))
}

/// `tors.recall_at_k(ranked, relevant, k, *, duplicates="deduplicate") -> float`:
/// the fraction of the relevant set found in the top `k` positions,
/// `|relevant ∩ ranked[:k]| / |relevant|`. Under `duplicates="deduplicate"`
/// (default) a repeat folds to its first occurrence; under
/// `duplicates="preserve_positions"` repeat slots stay at their original
/// positions as misses (not counted twice). A `k` past the ranking's
/// length simply uses every available position. The empty-relevant case is
/// the core's own documented `0.0` (pinned crate-side). `k < 1` and an
/// unrecognized `duplicates` raise `ValueError`; a non-set `relevant`, a
/// non-str `duplicates`, or an unhashable id raise `TypeError`.
///
/// GIL model: `mrr`'s classes exactly (membership walk under the GIL,
/// arithmetic detached, single float out).
#[pyfunction(signature = (ranked, relevant, k, *, duplicates = "deduplicate"))]
pub fn recall_at_k(
    py: Python<'_>,
    ranked: Bound<'_, PyList>,
    relevant: Bound<'_, PyAny>,
    k: i64,
    duplicates: &str,
) -> PyResult<f64> {
    let policy =
        rank_fusion_impl::parse_duplicate_policy(duplicates).map_err(PyValueError::new_err)?;
    check_relevant(&relevant)?;
    let k = check_k(k)?;
    let flags = relevance_flags(&ranked, &relevant, policy)?;
    let n_relevant = relevant.len()?;
    Ok(py.detach(|| rank_fusion_impl::recall_at_k(&flags, n_relevant, k)))
}

/// `tors.precision_at_k(ranked, relevant, k, *, duplicates="deduplicate") -> float`:
/// the fraction of the top `k` positions that are relevant,
/// `|relevant ∩ ranked[:k]| / min(k, len(ranked))`, trec_eval's own
/// convention for a run shorter than `k`: a system that returned fewer
/// results is not punished for positions it never filled. Under
/// `duplicates="deduplicate"` (default) repeats fold to their first
/// occurrence and the denominator uses the deduplicated length clamped to
/// `k`; under `duplicates="preserve_positions"` repeat slots stay at their
/// original positions as misses and the denominator uses the original
/// `min(k, len(ranked))`. Edge inputs are well-defined zeros: an empty
/// `ranked` and an empty `relevant` both answer `0.0`. `k < 1` and an
/// unrecognized `duplicates` raise `ValueError`; a non-set `relevant`, a
/// non-str `duplicates`, or an unhashable id raise `TypeError`.
///
/// GIL model: `mrr`'s classes exactly.
#[pyfunction(signature = (ranked, relevant, k, *, duplicates = "deduplicate"))]
pub fn precision_at_k(
    py: Python<'_>,
    ranked: Bound<'_, PyList>,
    relevant: Bound<'_, PyAny>,
    k: i64,
    duplicates: &str,
) -> PyResult<f64> {
    let policy =
        rank_fusion_impl::parse_duplicate_policy(duplicates).map_err(PyValueError::new_err)?;
    check_relevant(&relevant)?;
    let k = check_k(k)?;
    let flags = relevance_flags(&ranked, &relevant, policy)?;
    Ok(py.detach(|| rank_fusion_impl::precision_at_k(&flags, k)))
}

/// The shared GIL-held membership walk: one `__contains__` dispatch per
/// unique ranked id (Python's own hash/equality semantics), into the plain
/// flags the detached metric arithmetic consumes. Under `Deduplicate`, a
/// repeat inside `ranked` is skipped; under `PreservePositions`, a repeat
/// emits `false` without re-querying `relevant`, preserving `len(ranked)`.
fn relevance_flags(
    ranked: &Bound<'_, PyList>,
    relevant: &Bound<'_, PyAny>,
    policy: rank_fusion_impl::DuplicatePolicy,
) -> PyResult<Vec<bool>> {
    let py = ranked.py();
    let seen = PySet::empty(py)?;
    let mut flags = Vec::with_capacity(ranked.len());
    for item in ranked.iter() {
        if seen.contains(item.as_any())? {
            match policy {
                rank_fusion_impl::DuplicatePolicy::Deduplicate => continue,
                rank_fusion_impl::DuplicatePolicy::PreservePositions => {
                    flags.push(false);
                    continue;
                }
            }
        }
        seen.add(item.as_any())?;
        flags.push(relevant.contains(item.as_any())?);
    }
    Ok(flags)
}

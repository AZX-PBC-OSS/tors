//! The pyo3 layer's shared argument walks and argument validators, the
//! code every list/dict-taking binding repeated per file until it had one
//! home: the GIL-held collect-handles-then-borrow walks (`&str` lists,
//! `&str` iterables — pinning strong `PyString` refs for generator-yielded
//! strings that no outer container holds — `&[u8]` lists, `&str` dict pairs),
//! the single-argument str-in
//! conversion, the `[0.0, 1.0]` closed-interval check, the chunkers'
//! count/overlap triple, the `TimeoutError` construction, the bounded
//! strict-u64 MinHash row walks ([`bounded_sequence_walk`],
//! [`bounded_u64_rows`]), and the surrogate-safe str-in boundary
//! ([`SurrogateSafeStr`],
//! [`borrow_str_surrogate_safe`], [`detached_transform_surrogate_safe`],
//! [`detached_try_transform_surrogate_safe`]):
//! the one place a Python `str` holding lone surrogates is made UTF-8
//! without breaking character indices. The leading underscore
//! marks the module private to the py layer: nothing here is a binding,
//! so nothing here belongs in the crate's public surface or in `lib.rs`'s
//! cross-feature helper set.
//!
//! The walks never return borrows together with the handles they borrow:
//! pyo3's `&str`/`&[u8]` extraction hands back a borrow tied to the handle it
//! was extracted from (pyo3's `impl<'a> FromPyObject<'a, '_> for &'a str`), so
//! a walk that returned `(handles, borrows-of-handles)` would be returning a
//! value that references data it also owns, the self-referential-return shape
//! safe Rust cannot express. Either a walk runs its `run` closure inside its
//! own scope — the handles alive across everything `run` does, any `py.detach`
//! included, by construction rather than by call-site discipline — or, for a
//! binding that must finish the walk during argument extraction, it returns
//! the handles alone ([`collect_str_sequence`]) and the caller borrows them
//! from its own binding ([`borrow_str_handles`]).

use std::borrow::Cow;

use pyo3::exceptions::{PyOverflowError, PyTimeoutError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyAny, PyBool, PyByteArray, PyBytes, PyDict, PyInt, PyList, PySequence, PyString, PyTuple,
};

/// The empty-entry contract of a `&str` collection walk: a pattern walk refuses
/// an empty entry (`ValueError("empty pattern")`: an empty pattern would
/// match at every position and has no leftmost-longest meaning, the
/// `find_patterns` contract), a candidate/corpus/texts walk allows one
/// (an empty candidate scores `0.0` unless the query is empty too,
/// difflib's own behavior; an empty document is simply a document).
pub(crate) enum EmptyPolicy {
    /// An empty entry raises `ValueError("empty pattern")`.
    Refuse,
    /// An empty entry is legal and walks through like any other.
    Allow,
}

/// The GIL-held `&str` list walk shared by `find_patterns`' pattern list,
/// `tf_idf`/`bm25_rank`'s corpus, `grounding_report`'s sources, and
/// `apply_pipeline`'s texts: collect the item handles, borrow each
/// entry's UTF-8 (the standard str-in class), optionally refuse an empty
/// entry, then run `run` over the borrows while the handles are in scope.
///
/// Soundness, the one place this story lives (each call site — and sibling
/// walks such as [`borrow_str_iterable`] — keeps a pointer here): the
/// borrows `run` receives point into the str objects' immutable UTF-8
/// buffers (for a non-ASCII object, the UTF-8 copy pyo3 caches on the
/// object at first extraction), valid for as long as the objects are
/// referenced. The caller's list argument holds the objects and this walk's
/// handle vector re-pins that for the compiler, so the borrows are readable
/// everywhere inside `run`, including across a `py.detach` it performs.
/// This is the same soundness argument as every str-in borrow in this crate.
pub(crate) fn borrow_str_list<R>(
    list: &Bound<'_, PyList>,
    empty: EmptyPolicy,
    run: impl FnOnce(&[&str]) -> PyResult<R>,
) -> PyResult<R> {
    let items: Vec<_> = list.iter().collect();
    let mut borrowed: Vec<&str> = Vec::with_capacity(items.len());
    for item in &items {
        let s = item.extract::<&str>()?;
        if matches!(empty, EmptyPolicy::Refuse) && s.is_empty() {
            return Err(PyValueError::new_err("empty pattern"));
        }
        borrowed.push(s);
    }
    run(&borrowed)
}

/// General batch materialization cap for GIL-held iterable/sequence walks
/// ([`borrow_str_sequence`], `first_invalid_charset`'s local walk, and
/// `get_close_matches`' generic-iterable branch in [`borrow_str_iterable`]):
/// a batch of str borrows is pulled to completion under the GIL without
/// trusting `__len__`,
/// so an unbounded generator or custom `__iter__` would hold the GIL growing
/// the handle vector until the process dies. Past this many pulled items the
/// walk aborts with `ValueError`. Parity with the canonicalizing protocol walks
/// (`crate::py::object_walk::MAX_PROTOCOL_ITEMS`, same value, same generic-message
/// discipline): legitimate streamed batches sit orders of magnitude below it
/// (e.g. `first_invalid_charset`'s scale battery pins 100k), and the message
/// is deliberately generic (no numeric cap value): the bound is a DoS
/// backstop, not a contract to advertise to callers.
pub(crate) const MAX_BATCH_ITEMS: usize = 1_000_000;

/// Validate one element of a `&str` iterable walk: narrow to `PyString`
/// and validate/cache its immutable UTF-8 buffer while the GIL is held.
fn validate_str_item<'py>(item: Bound<'py, PyAny>) -> PyResult<Bound<'py, PyString>> {
    let s_obj = item.cast_into::<PyString>()?;
    let _ = s_obj.to_str()?;
    Ok(s_obj)
}

/// Walk any Python `Iterable[str]` under the GIL, pinning strong references
/// to every yielded `PyString` while borrowing its UTF-8 buffer across `run`
/// (including across any `py.detach` `run` performs).
///
/// Exact `list` and `tuple` inputs take a direct-slot path with no item cap
/// (they are already materialized by the caller with known length and no
/// user `__iter__` hook); subclasses fall through to `try_iter()` so custom
/// `__iter__` overrides are honored. `str`, `bytes`, and `bytearray`
/// (including subclasses) are rejected up front with `TypeError` to prevent
/// silent character splitting or empty-bytes no-ops. Non-exact-`list`/
/// non-exact-`tuple` iterables validate each element as it is pulled and
/// enforce `max_items` (`ValueError`) as a DoS backstop against huge or
/// non-terminating iterators.
///
/// Soundness: follows [`borrow_str_list`]'s invariant, with one additional
/// obligation — the returned handle vector owns strong
/// `Bound<'_, PyString>` references so freshly created strings yielded by
/// generators (not held by any outer container) stay alive across `run`
/// (including `py.detach`) and can be returned directly to Python by
/// reference.
pub(crate) fn borrow_str_iterable<R>(
    function: &str,
    param: &str,
    iterable: &Bound<'_, PyAny>,
    max_items: usize,
    run: impl FnOnce(&[Bound<'_, PyString>], &[&str]) -> PyResult<R>,
) -> PyResult<R> {
    let items = collect_str_iterable(function, param, iterable, max_items)?;
    let borrowed = borrow_str_handles(&items)?;
    run(&items, &borrowed)
}

/// [`borrow_str_iterable`]'s GIL-held handle collection without the `run`
/// scope: the pinned `PyString` handles alone, for a caller that borrows them
/// itself — [`borrow_str_iterable`], or a binding that must finish the walk
/// during argument extraction (so the corpus's own error precedes every later
/// argument's) and runs its `py.detach` afterwards.
fn collect_str_iterable<'py>(
    function: &str,
    param: &str,
    iterable: &Bound<'py, PyAny>,
    max_items: usize,
) -> PyResult<Vec<Bound<'py, PyString>>> {
    if iterable.is_instance_of::<PyString>()
        || iterable.is_instance_of::<PyBytes>()
        || iterable.is_instance_of::<PyByteArray>()
    {
        return Err(PyTypeError::new_err(format!(
            "{param} must be an iterable of str, not a bare {}",
            iterable.get_type().name()?
        )));
    }
    let items: Vec<Bound<'_, PyString>> = if iterable.is_exact_instance_of::<PyList>() {
        let list = iterable
            .cast::<PyList>()
            .expect("exact PyList checked above");
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(validate_str_item(item)?);
        }
        out
    } else if iterable.is_exact_instance_of::<PyTuple>() {
        let tuple = iterable
            .cast::<PyTuple>()
            .expect("exact PyTuple checked above");
        let mut out = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            out.push(validate_str_item(item)?);
        }
        out
    } else {
        let mut out = Vec::new();
        for item in iterable.try_iter()? {
            let s_obj = validate_str_item(item?)?;
            if out.len() >= max_items {
                return Err(PyValueError::new_err(format!(
                    "{function}() {param} iterable yielded too many items (pass a list or tuple for larger materialized inputs)"
                )));
            }
            out.push(s_obj);
        }
        out
    };
    Ok(items)
}

/// The borrow half of the shared walks: every validated handle's UTF-8, held
/// for as long as the handle vector is. A caller that already collected the
/// handles (the `from_py_with` extractors) borrows them here inside the body,
/// where the borrows outlive the `py.detach` they are read across.
pub(crate) fn borrow_str_handles<'a, 'py>(
    handles: &'a [Bound<'py, PyString>],
) -> PyResult<Vec<&'a str>> {
    let mut borrowed: Vec<&str> = Vec::with_capacity(handles.len());
    for item in handles {
        borrowed.push(item.to_str()?);
    }
    Ok(borrowed)
}

/// CPython's sequence-protocol predicate, the same gate pyo3's `Vec<T>`
/// extraction uses. `PySequence`'s ABC `isinstance` is narrower: it rejects
/// `__getitem__`-only sequences that CPython and the old bindings accept.
/// This slot check reads neither `__len__` nor user Python code.
pub(crate) fn is_sequence(items: &Bound<'_, PyAny>) -> bool {
    #[expect(
        unsafe_code,
        reason = "CPython PySequence_Check over a live Bound<PyAny> pointer"
    )]
    unsafe {
        pyo3::ffi::PySequence_Check(items.as_ptr()) != 0
    }
}

/// The `Sequence[str]` walk behind the sequence-protocol gate pyo3's
/// `Vec<String>` extraction enforced.
///
/// The gate is the contract: a generator, dict, set, or scalar is a
/// `TypeError` (a batch is a materialized sequence, never an arbitrary
/// iterable — `dedup_near_dup` and `weighted_minhash_signature` both pin
/// that refusal), and a bare `str` gets its own `TypeError` rather than
/// being walked character by character. What follows is exactly
/// [`borrow_str_iterable`]: exact `list`/`tuple` inputs walk their slots
/// directly, every other accepted sequence walks `try_iter()` without ever
/// reading `__len__` (so a lying length cannot reserve or abort), and that
/// walk is capped at [`MAX_BATCH_ITEMS`] with a catchable `ValueError`.
///
/// Returns the pinned handles alone (no `run` scope) for a binding that must
/// finish the corpus walk while PyO3 extracts argument 0 — a corpus error then
/// precedes every later argument's conversion error, the precedence the old
/// `Vec<String>` parameter had — and borrows them for its `py.detach` in the
/// body.
///
/// `src/py/charset.rs` keeps its own local walk for the
/// `first_invalid_charset`/`first_invalid_offender` pair: their refusals
/// must stay byte-identical across the two spellings (`TypeError` text and
/// cap message), and their cap also covers exact lists. That contract is
/// pinned by `tests/test_first_invalid_charset.py`; this walk is the one
/// the batch-string bindings share.
pub(crate) fn collect_str_sequence<'py>(
    function: &str,
    param: &str,
    items: &Bound<'py, PyAny>,
) -> PyResult<Vec<Bound<'py, PyString>>> {
    if items.is_instance_of::<PyString>() {
        return Err(PyTypeError::new_err(format!(
            "{function}() {param} must be a sequence of str, not a bare str"
        )));
    }
    if !is_sequence(items) {
        return Err(PyTypeError::new_err(format!(
            "{function}() {param} must be a sequence of str, not {}",
            items.get_type().name()?
        )));
    }
    collect_str_iterable(function, param, items, MAX_BATCH_ITEMS)
}

/// [`collect_str_sequence`] then [`borrow_str_handles`], run inside the walk's
/// scope: the borrows `run` reads are backed by handles alive for its whole
/// duration, `py.detach` included.
pub(crate) fn borrow_str_sequence<R>(
    function: &str,
    param: &str,
    items: &Bound<'_, PyAny>,
    run: impl FnOnce(&[&str]) -> PyResult<R>,
) -> PyResult<R> {
    let handles = collect_str_sequence(function, param, items)?;
    run(&borrow_str_handles(&handles)?)
}

/// The `&[u8]` list twin of [`borrow_str_list`], `merkle_root`'s and
/// `merkle_diff`'s chunk lists: the same collect-handles-then-borrow walk
/// with the same borrows-alive-inside-`run` contract, over zero-copy
/// `&[u8]` borrows of the bytes objects' immutable buffers (pyo3's
/// `&[u8]` extraction has no cached-copy case at all, every input
/// borrows directly). No empty-entry refusal exists on this twin: an
/// empty chunk is a legal leaf (it hashes like any other length, and
/// `merkle_diff` compares it positionally like any other), and no
/// caller of this walk needs the handles, so `run` takes the borrows
/// alone.
pub(crate) fn borrow_bytes_list<R>(
    list: &Bound<'_, PyList>,
    run: impl FnOnce(&[&[u8]]) -> PyResult<R>,
) -> PyResult<R> {
    let items: Vec<_> = list.iter().collect();
    let mut borrowed: Vec<&[u8]> = Vec::with_capacity(items.len());
    for item in &items {
        borrowed.push(item.extract::<&[u8]>()?);
    }
    run(&borrowed)
}

/// The `&str` dict-pair walk shared by `replace_many` and
/// `replace_many_masked`: the [`borrow_str_list`] shape over a dict's
/// (key, value) pairs, keys refused empty (`ValueError("empty pattern")`,
/// the same find_patterns contract an empty key would break: it would
/// match at every position), values extracted after the key's empty
/// check so a non-`str` value under an empty key reports the empty-key
/// `ValueError` first, exactly the per-entry check order the inline walks
/// had. Same soundness story as [`borrow_str_list`]: the caller's dict
/// argument holds the objects, the walk's handle pairs re-pin them for
/// the compiler, and the borrows are readable everywhere inside `run`.
/// No caller needs the handles, so `run` takes the pairs alone.
pub(crate) fn borrow_dict_pairs<R>(
    dict: &Bound<'_, PyDict>,
    run: impl FnOnce(&[(&str, &str)]) -> PyResult<R>,
) -> PyResult<R> {
    let items: Vec<_> = dict.iter().collect();
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(items.len());
    for (key, value) in &items {
        let old = key.extract::<&str>()?;
        if old.is_empty() {
            return Err(PyValueError::new_err("empty pattern"));
        }
        let new = value.extract::<&str>()?;
        pairs.push((old, new));
    }
    run(&pairs)
}

/// The bounded list-parameter walk's cap: past this many yielded items
/// the walk aborts with a catchable `ValueError` (the
/// `borrow_str_sequence` discipline, [`MAX_BATCH_ITEMS`] — never trust a
/// reported size, walk under a cap).
/// One order of magnitude looser than the honest population any current
/// caller's config parameter carries (`scrub_pii`'s closed rule/family
/// sets, `chunk_hierarchical`'s separator hierarchy), so a legitimate
/// call is never near it: anything past 100_000 is not a miscounted
/// batch, it is the bomb itself. The one DATA-scale parameter —
/// `chunk_quality`'s `chunks=`, the chunk family's own output fed back
/// in — walks through [`bounded_str_list_capped`] at
/// [`MAX_QUALITY_SPANS`] instead, the config-list cap applied to it
/// having refused the family's own document-scale output. The message
/// is deliberately generic (no cap value): the bound is a DoS backstop,
/// not a contract to advertise to sequence authors.
pub(crate) const MAX_LIST_ITEMS: usize = 100_000;

/// The bounded manual list walk for `list`-taking bindings whose
/// parameters pyo3 extracts as `Vec<...>` (currently `chunk_hierarchical`'s
/// `separators=`, whose elements are `Option<String>`). It replaces the
/// `Vec<...>` parameter spelling precisely because that spelling let pyo3
/// size the Vec from the argument's `__len__` before iterating it — a
/// `Sequence` whose `__len__` lies (2**62) blew up `Vec::with_capacity`
/// as a `PanicException` (capacity overflow), which `except Exception`
/// cannot catch: the one uncatchable crash class on the pyo3 boundary
/// (the `pages=` range bomb's class, the same fix shape). The manual walk
/// never reads `__len__`, so the cap is the only bound it needs.
///
/// The per-item extraction is the caller's `push` closure (the module's
/// run-closure convention, the same reason [`borrow_str_list`] takes
/// `run`: the element types differ per call site, and pyo3's
/// `FromPyObject` lifetimes do not generalize over them here), called
/// once per yielded item BEFORE the cap check so extraction errors
/// propagate in the same per-item order pyo3's own iteration raised
/// them. Every refusal is byte-identical to the `Vec<...>` extraction
/// the walk replaced, pinned at each call site's test file: a bare
/// `str` is refused up front (pyo3's own `Vec` special case — `str`
/// satisfies the Sequence protocol and would silently validate its own
/// characters one by one); a non-`Sequence` object, a non-`str` item,
/// and a `__getitem__` that raises all surface the same `TypeError`/
/// propagated error pyo3's iteration raised; a `__len__` that lies LOW
/// changes nothing (the walk iterates, it never reserves) and yields
/// every item. The one behavior change is the bomb's: an unbounded (or
/// lying-huge) sequence now dies as a catchable `ValueError` at
/// [`MAX_LIST_ITEMS`] instead of an uncatchable `PanicException` inside
/// `Vec::with_capacity`.
pub(crate) fn bounded_str_list(
    function: &str,
    param: &str,
    items: &Bound<'_, PyAny>,
    push: impl FnMut(&Bound<'_, PyAny>) -> PyResult<()>,
) -> PyResult<()> {
    bounded_str_list_capped(function, param, items, MAX_LIST_ITEMS, push)
}

/// Extract a bounded `Sequence[str]` into owned `String` values through
/// [`bounded_str_list`].
pub(crate) fn bounded_str_vec(
    function: &str,
    param: &str,
    items: &Bound<'_, PyAny>,
) -> PyResult<Vec<String>> {
    let mut out = Vec::new();
    bounded_str_list(function, param, items, |handle| {
        out.push(handle.extract::<&str>()?.to_owned());
        Ok(())
    })?;
    Ok(out)
}

/// Parse a `rules=` argument that accepts `None`, the `"default"` / `"all"`
/// string presets, or a bounded sequence of rule names.
///
/// A lone surrogate in a `str` argument preserves PyO3's `UnicodeEncodeError`
/// instead of falling through to the sequence walk, and callers supply their
/// own `unknown_preset` and `fold` closures so pinned error messages stay
/// exact.
pub(crate) fn parse_rule_selection<R>(
    function: &str,
    rules: Option<&Bound<'_, PyAny>>,
    default: R,
    all: R,
    unknown_preset: impl FnOnce(&str) -> PyErr,
    fold: impl FnOnce(&[String]) -> PyResult<R>,
) -> PyResult<R> {
    let Some(any) = rules else {
        return Ok(default);
    };
    match any.extract::<&str>() {
        Ok("default") => return Ok(default),
        Ok("all") => return Ok(all),
        Ok(other) => return Err(unknown_preset(other)),
        Err(err) if any.is_instance_of::<PyString>() => return Err(err),
        Err(_) => {}
    }
    let names = bounded_str_vec(function, "rules", any)?;
    fold(&names)
}

/// [`bounded_str_list`] with the call site's own cap. The default walk's
/// [`MAX_LIST_ITEMS`] is sized for caller-typed CONFIG lists (closed
/// rule/separator sets); the one parameter whose honest population is
/// DATA-scale — `chunk_quality`'s `chunks=`, the chunk family's own
/// output fed back in, one span per chunk of a MiB-scale document —
/// calls through here with [`MAX_QUALITY_SPANS`] instead. The cap check
/// (and the message) are otherwise byte-identical, so the walk stays one
/// shape and the DoS-class pins hold at every site.
pub(crate) fn bounded_str_list_capped(
    function: &str,
    param: &str,
    items: &Bound<'_, PyAny>,
    max_items: usize,
    mut push: impl FnMut(&Bound<'_, PyAny>) -> PyResult<()>,
) -> PyResult<()> {
    if items.is_instance_of::<PyString>() {
        // The refusal pyo3's own `Vec<...>` extraction made (its
        // message, kept verbatim): a bare str is the char-split footgun.
        return Err(PyTypeError::new_err("Can't extract `str` to `Vec`"));
    }
    let seq = items.cast::<PySequence>()?;
    let mut count = 0usize;
    for handle in seq.try_iter()? {
        let handle = handle?;
        push(&handle)?;
        count += 1;
        if count > max_items {
            return Err(PyValueError::new_err(format!(
                "{function}() {param} sequence yielded too many items: refusing an unbounded batch"
            )));
        }
    }
    Ok(())
}

/// The bounded `PySequence` walk behind the MinHash-row surfaces:
/// `lsh_candidates`' outer `signatures` walk and inner per-signature row
/// walk, and `minhash_jaccard`/`minhash_weighted_jaccard`'s `sig_a`/`sig_b`
/// rows. The same discipline as [`bounded_str_list_capped`] over the
/// sequence gate those surfaces' `PySequence` cast enforced: never trust
/// `__len__` (the walk reserves nothing, memory tracks the items one push
/// at a time), refuse a bare `str` up front (its characters would silently
/// extract one by one), run `push` once per yielded item so per-item
/// extraction errors propagate in iteration order, and abort past
/// `max_items` with a catchable `ValueError` ([`too_many_items_err`]) — a
/// custom `__iter__`/`__getitem__` that never ends would otherwise hold
/// the GIL growing the batch until the process dies. `subject` is the
/// call site's label for the walked argument in every message
/// (`signatures`, `signatures[3]`, `sig_a`), `element_kind` the noun for
/// what its elements must be (`ints`, `int sequences`), so every refusal
/// reads exactly as each surface's pre-consolidation message. The cap check
/// runs after `push` on each yielded item, so per-item extraction and
/// validation errors keep their precedence and a refusing walk processes
/// one item past `max_items` (the bounded overshoot) before returning the
/// error.
pub(crate) fn bounded_sequence_walk(
    obj: &Bound<'_, PyAny>,
    subject: &str,
    element_kind: &str,
    max_items: usize,
    mut push: impl FnMut(&Bound<'_, PyAny>) -> PyResult<()>,
) -> PyResult<()> {
    if obj.is_instance_of::<PyString>() {
        return Err(PyTypeError::new_err(format!(
            "{subject} must be a sequence of {element_kind}, not str"
        )));
    }
    let seq = obj.cast::<PySequence>().map_err(|_| {
        PyTypeError::new_err(format!(
            "{subject} must be a sequence of {element_kind}, not {}",
            obj.get_type()
                .qualname()
                .map(|q| q.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "object".into())
        ))
    })?;
    let mut count = 0usize;
    for item in seq.try_iter()? {
        let item = item?;
        push(&item)?;
        count += 1;
        if count > max_items {
            return Err(too_many_items_err(subject));
        }
    }
    Ok(())
}

/// The bounded walks' cap refusal, one spelling shared by every call
/// site: a catchable `ValueError` naming "too many items", deliberately
/// generic (no numeric cap value) — the bound is a DoS backstop, not a
/// contract to advertise to sequence authors.
pub(crate) fn too_many_items_err(subject: &str) -> PyErr {
    PyValueError::new_err(format!(
        "{subject} yielded too many items: refusing an unbounded sequence"
    ))
}

/// One MinHash signature's rows for the LSH/estimator surfaces: a bounded
/// walk ([`bounded_sequence_walk`]) whose elements are STRICT u64s, the
/// values `minhash_signature` returns — exact ints, `bool` rejected, no
/// per-element `__index__` dispatch (one dunder hop per element is an
/// O(n * num_perm) interpreter cost no corpus-scale caller should buy;
/// int-likes are the scalar-parameter courtesy, which `bands`/`rows`
/// keep). A negative element is a `ValueError` (MinHash values are
/// unsigned; a negative is a caller bug, the simhash-fingerprint
/// convention) and an element past 2^64 - 1 raises `OverflowError` (the
/// out-of-range-int pattern); the classification is
/// [`u64_row_element_error`], shared so the LSH and estimator refusals
/// cannot drift.
pub(crate) fn bounded_u64_rows(
    obj: &Bound<'_, PyAny>,
    subject: &str,
    max_rows: usize,
) -> PyResult<Vec<u64>> {
    let mut rows: Vec<u64> = Vec::new();
    bounded_sequence_walk(obj, subject, "ints", max_rows, |item| {
        if item.is_instance_of::<PyBool>() {
            return Err(PyTypeError::new_err(format!(
                "{subject} elements must be ints, not bool"
            )));
        }
        match item.extract::<u64>() {
            Ok(value) => rows.push(value),
            Err(_) => return Err(u64_row_element_error(item, subject)),
        }
        Ok(())
    })?;
    Ok(rows)
}

/// The precise error for a row element the fast u64 extraction refused:
/// re-derive WHICH contract failed (negative, past 2^64 - 1, or not an
/// int at all) instead of surfacing the generic conversion message. The
/// `PyInt` fallback keeps arbitrary-precision Python ints numeric when
/// they do not fit the i128 classification narrowing.
fn u64_row_element_error(item: &Bound<'_, PyAny>, subject: &str) -> PyErr {
    let type_name = item
        .get_type()
        .qualname()
        .map(|q| q.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "object".into());
    match item.extract::<i128>() {
        Ok(value) if value < 0 => PyValueError::new_err(format!(
            "{subject} elements must be non-negative ints: MinHash values are unsigned"
        )),
        Ok(value) => PyOverflowError::new_err(format!(
            "{subject} element {value} is too large for a u64 MinHash value (max 2**64 - 1)"
        )),
        Err(_) if item.is_instance_of::<PyInt>() => match item.lt(0) {
            Ok(true) => PyValueError::new_err(format!(
                "{subject} elements must be non-negative ints: MinHash values are unsigned"
            )),
            // Do not stringify an arbitrary-precision integer here: CPython's
            // integer-string digit limit would replace this OverflowError with
            // its own ValueError. Values that fit i128 keep the detailed arm above.
            Ok(false) => PyOverflowError::new_err(format!(
                "{subject} element is too large for a u64 MinHash value (max 2**64 - 1)"
            )),
            Err(err) => err,
        },
        Err(_) => PyTypeError::new_err(format!("{subject} elements must be ints, not {type_name}")),
    }
}

/// The 2D grid bound for `lsh_candidates`' signature batch: the total u64
/// rows the whole extraction may pull across every signature. The outer
/// walk caps the signature count at [`MAX_BATCH_ITEMS`] and each inner row
/// walk at the signature's declared shape length or the remaining batch
/// budget plus one row (so an over-budget finite signature reaches the
/// aggregate guard); those per-walk caps bound each dimension alone, while
/// a hostile 2D `Sequence` (an endless outer yielding endless inners)
/// would otherwise still grow the batch without limit inside their
/// product, so the whole batch's row pull is bounded too. 2^26 rows is a
/// 512 MiB u64 ceiling, above the documented honest scale (tens of
/// thousands of signatures at the `num_perm <= 1024` ceiling
/// `minhash_signature` enforces is under 2^26 rows) by design margin, so a
/// legitimate call is never near it; the refusal is
/// [`too_many_items_err`]'s, the same generic backstop shape as every
/// other cap. The check-after-push discipline and the one-row guard margin
/// bound the transient peak to `MAX_BATCH_ROWS + 2` rows.
pub(crate) const MAX_BATCH_ROWS: usize = 1 << 26;

/// The data-scale span cap shared by `chunk_quality`'s `chunks=` walk and
/// `unfold_spans`'s `spans` walk: 2,000,000 spans (twenty times the
/// config-list cap, enough for a ~90 MiB document at the chunk family's
/// ~45-codepoint minimum chunk size), replacing [`MAX_LIST_ITEMS`] at those
/// document-scale call sites.
///
/// WHY the cap is raised here and kept generic elsewhere: the config-list
/// cap exists to stop a lying-`__len__` `Sequence` from being materialized
/// by a `Vec`-typed parameter — a DoS class the manual walk already
/// avoids by construction (it never reads `__len__`, it reserves nothing
/// up front, memory tracks the real items one push at a time). For a
/// config list, anything past 100_000 items IS the bomb (no legitimate
/// call carries that many rules); for `chunks=` and `unfold_spans` the
/// honest population is document-scale spans — the perf docs target
/// 12 MiB documents (~120k+ spans), and a 9.9 MB document at a
/// 50-codepoint budget is 220,000 spans, which the config-list cap
/// refused (the family's own scored surface rejecting the family's own
/// output). The spans Vec is 16 B/entry, so 2,000,000 spans is a ~32 MB
/// ceiling on the caller's already-materialized list — the cap stays a
/// backstop (a runaway iterator still aborts, catchably), not a new
/// way to OOM. Documented at the `chunk_quality` docstring and
/// docs/api.md; the message stays generic, the same refusal shape every
/// site pins.
pub(crate) const MAX_QUALITY_SPANS: usize = 2_000_000;

/// The closed `[0.0, 1.0]` interval check shared by `is_grounded`'s
/// `threshold` and `get_close_matches`' `cutoff`. The two call sites'
/// refusal messages differ on purpose, and `echo_value` selects the
/// shape so each site's exact message is preserved: difflib's own cutoff
/// message echoes the value (`"cutoff must be in [0.0, 1.0]: 1.5"`, the
/// stdlib parity contract), while tors's own threshold message does not.
/// Both spell the parameter name into the message so a caller knows
/// which argument to fix.
pub(crate) fn validate_unit_interval(name: &str, value: f64, echo_value: bool) -> PyResult<()> {
    if !(0.0..=1.0).contains(&value) {
        let mut message = format!("{name} must be in [0.0, 1.0]");
        if echo_value {
            message.push_str(&format!(": {value}"));
        }
        return Err(PyValueError::new_err(message));
    }
    Ok(())
}

/// A Python `str`'s contents as valid UTF-8, plus the character positions its
/// lone surrogates occupied.
///
/// Valid UTF-8 (almost every input) borrows the object's own buffer: zero
/// copy, and the caller keeps its `is s` identity-return contract. A string
/// holding lone surrogates (legal in Python, unencodable as UTF-8) takes the
/// slow path: each surrogate code point becomes exactly one `U+FFFD`, so
/// Python character index `i` is still index `i` in the returned text, and
/// its position is recorded in [`Self::nonprintable`] because the surrogate
/// was not printable while the `U+FFFD` standing in for it is.
pub(crate) struct SurrogateSafeStr<'a> {
    text: Cow<'a, str>,
    nonprintable: Vec<usize>,
}

impl<'a> SurrogateSafeStr<'a> {
    /// The text as valid UTF-8: the borrowed original on the fast path, the
    /// 1:1-neutralized copy on the slow path.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Ascending character indices whose original scalar was a lone
    /// surrogate; empty on the fast path.
    pub(crate) fn nonprintable(&self) -> &[usize] {
        &self.nonprintable
    }

    /// Whether [`Self::text`] borrows the input object's own buffer, i.e. the
    /// input was valid UTF-8 and its identity return is the argument itself.
    pub(crate) fn is_borrowed(&self) -> bool {
        matches!(self.text, Cow::Borrowed(_))
    }

    /// The UTF-8 text as an owned string (a copy on the fast path, the
    /// neutralized buffer on the slow path).
    pub(crate) fn into_owned(self) -> String {
        self.text.into_owned()
    }
}

/// The surrogate-safe str-in boundary shared by the folding, control, and
/// redaction bindings: the standard `&str` borrow on the fast path, a 1:1
/// lone-surrogate neutralization on the slow path.
///
/// Fast path (valid UTF-8): `str::to_str`, a zero-copy borrow with no
/// allocation and no mask, so identity transforms still return the argument
/// object itself.
///
/// Slow path (a lone surrogate somewhere): `str.encode`'s `surrogatepass`
/// form decoded as WTF-8, which keeps every other character and every
/// character index intact. Both halves are needed: plain UTF-8 decoding fails,
/// and `to_string_lossy` would turn one surrogate into three `U+FFFD`s
/// (shifting every later index and breaking `origins`/`unfold_spans`).
pub(crate) fn borrow_str_surrogate_safe<'a>(
    text: &'a Bound<'_, PyString>,
) -> PyResult<SurrogateSafeStr<'a>> {
    if let Ok(s) = text.to_str() {
        return Ok(SurrogateSafeStr {
            text: Cow::Borrowed(s),
            nonprintable: Vec::new(),
        });
    }
    let (text, nonprintable) = neutralize_lone_surrogates(text)?;
    Ok(SurrogateSafeStr {
        text: Cow::Owned(text),
        nonprintable,
    })
}

/// [`crate::detached_transform`]'s surrogate-safe twin: run `transform` over
/// the text as UTF-8 (and the mask of neutralized surrogate positions) under
/// one GIL-released pass, then return the original object when nothing
/// changed on the fast path, or one valid UTF-8 string otherwise.
///
/// A neutralized input never returns the original object, even when the
/// transform is the identity: the original still holds surrogates, and every
/// output of this boundary is valid UTF-8.
pub(crate) fn detached_transform_surrogate_safe(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    transform: impl for<'a> Fn(&'a str, &[usize]) -> Cow<'a, str> + Send + Sync,
) -> PyResult<Py<PyAny>> {
    detached_try_transform_surrogate_safe(
        py,
        text,
        move |s, nonprintable| Ok::<_, std::convert::Infallible>(transform(s, nonprintable)),
        |never| match never {},
    )
}

/// [`detached_transform_surrogate_safe`] for a transform that can fail: the
/// redaction cores return a `Result` (a scan can exceed its span budget), and
/// the error only becomes a `PyErr` after the GIL is reacquired, so it
/// crosses the detached region as the core's own error type and `map_err`
/// renders it here.
///
/// The identity-return contract is the infallible twin's: nothing changed and
/// the boundary borrowed the input, so the argument object comes straight
/// back; nothing changed on the slow path, so the neutralized copy is the
/// output instead.
pub(crate) fn detached_try_transform_surrogate_safe<E: Send>(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    transform: impl for<'a> Fn(&'a str, &[usize]) -> Result<Cow<'a, str>, E> + Send + Sync,
    map_err: impl FnOnce(E) -> PyErr,
) -> PyResult<Py<PyAny>> {
    let view = borrow_str_surrogate_safe(&text)?;
    let out = py.detach(|| transform(view.text(), view.nonprintable()));
    match out {
        Ok(Cow::Owned(out)) => Ok(out.into_pyobject(py)?.into_any().unbind()),
        Ok(Cow::Borrowed(_)) if view.is_borrowed() => Ok(text.into_any().unbind()),
        Ok(Cow::Borrowed(_)) => Ok(view.into_owned().into_pyobject(py)?.into_any().unbind()),
        Err(err) => Err(map_err(err)),
    }
}

/// Neutralize every lone surrogate in `text` to exactly one `U+FFFD` and
/// report the character indices they occupied.
fn neutralize_lone_surrogates(text: &Bound<'_, PyString>) -> PyResult<(String, Vec<usize>)> {
    // `str.encode` reached through the immutable builtin type: a `str`
    // subclass's own `encode` override cannot intercept the boundary's
    // extraction, because the extraction is the string's content, not caller
    // code. `surrogatepass` is CPython's one encoder that round-trips lone
    // surrogates; they arrive as their 3-byte WTF-8 form.
    let encode = text.py().get_type::<PyString>().getattr("encode")?;
    let encoded = encode.call1((text, "utf-8", "surrogatepass"))?;
    let bytes = encoded.cast::<PyBytes>()?.as_bytes();
    Ok(decode_wtf8(bytes))
}

/// Decode WTF-8 (`surrogatepass` UTF-8): valid UTF-8 decodes normally, and
/// each lone surrogate's `ED A0..=BF 80..=BF` sequence becomes one `U+FFFD`
/// at the same character index. One forward pass: the validated spans between
/// surrogates are disjoint, so their character counts sum to O(text).
fn decode_wtf8(mut bytes: &[u8]) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(bytes.len());
    let mut nonprintable = Vec::new();
    let mut chars = 0usize;
    loop {
        let split = match std::str::from_utf8(bytes) {
            Ok(valid) => {
                out.push_str(valid);
                return (out, nonprintable);
            }
            Err(err) => err.valid_up_to(),
        };
        let valid = std::str::from_utf8(&bytes[..split]).expect("valid_up_to is a char boundary");
        out.push_str(valid);
        chars += valid.chars().count();
        // A WTF-8 lone surrogate is the only invalid sequence CPython's
        // `surrogatepass` encoder emits. The fallback cannot be reached from
        // that encoder, but consumes one byte so the walk always advances.
        let width = match bytes[split..] {
            [0xED, 0xA0..=0xBF, 0x80..=0xBF, ..] => 3,
            _ => 1,
        };
        out.push('\u{FFFD}');
        nonprintable.push(chars);
        chars += 1;
        bytes = &bytes[split + width..];
    }
}

/// The `from_py_with` extractor that gives an argument both halves of the
/// str-in contract at once: the `&str` conversion pyo3's wrapper would
/// perform for a `&str`-typed parameter (the standard str-in class: a
/// non-`str` object fails the `PyString` downcast, a lone-surrogate `str`
/// fails the UTF-8 borrow, byte-identical errors either way, because this
/// is that code path) and the handle a `Bound<'_, PyString>` parameter
/// carries, in one argument slot. The chunking `_iter` twins use it on
/// their `text` so their wrappers run exactly the conversion the list
/// spellings' `text: &str` parameters get, in the same argument-0 slot:
/// the streaming spelling must hold the handle (the `EagerIter` keep-alive)
/// but must not let its weaker no-conversion extraction reorder any other
/// argument's error ahead of the text's, the error-precedence contract
/// tests/test_chunk_text.py::TestErrorPrecedence pins, family-wide. The
/// returned handle's UTF-8 is already validated (and cached on the object)
/// by the time the body sees it, so the body's own `to_str` re-borrow
/// cannot fail.
pub(crate) fn convert_str_arg<'py>(obj: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyString>> {
    obj.extract::<&str>()?;
    Ok(obj.cast::<PyString>()?.clone())
}

/// Render a closed name set as the error message's accepted list
/// (`('renderless', 'default_ignorable', 'minimal')`), the
/// `mode must be one of (...)` convention every closed-set binding's
/// `ValueError` shares (the caller supplies the parameter name and the
/// offending value; this spells the accepted set).
pub(crate) fn quoted_names(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Check the forward-progress ceiling `overlap < count` shared by every
/// chunking binding: [`validate_count_overlap`] (for the `i64`-typed chunkers)
/// and `chunk_markdown` (whose `max_chars` and `overlap` arrive as `usize` via
/// [`extract_chunk_budget`]). `overlap >= count` would give every chunk after
/// the first a non-positive stride, so it raises `ValueError` naming both the
/// parameter and the offending values.
pub(crate) fn validate_overlap_below_count<T: Ord + std::fmt::Display>(
    count_name: &str,
    count: T,
    overlap: T,
) -> PyResult<()> {
    if overlap >= count {
        return Err(PyValueError::new_err(format!(
            "overlap must be < {count_name}, got overlap={overlap}, {count_name}={count}"
        )));
    }
    Ok(())
}

/// The `count >= 1` / `overlap >= 0` / `overlap < count` validation
/// triple shared by the `i64`-typed chunking bindings' window arguments:
/// `chunk_text`/`chunk_text_iter`/`chunk_hierarchical`'s `max_chars` and
/// the four segment-count list/`_iter` pairs'
/// `words_per_chunk`/`sentences_per_chunk`/`paragraphs_per_chunk`/
/// `lines_per_chunk`, with the call site's own parameter name passed in
/// as `count_name` so every message spells it (a caller knows which
/// argument to fix). `chunk_markdown` enforces the two floors during
/// `__index__` extraction via [`extract_chunk_budget`] and shares the
/// `overlap < count` check through [`validate_overlap_below_count`].
/// The three checks are the no-empty-chunk floor, the
/// no-negative-overlap floor, and the forward-progress ceiling
/// (`overlap >= count` would give every chunk after the first a stride
/// of `count - overlap <= 0`, an infinite loop by construction), in the
/// order the eleven inline blocks this replaces all had, count first,
/// and because every caller reaches it only after all of its arguments
/// are converted (the `_iter` twins' wrappers included, via
/// [`convert_str_arg`]), that order is what both spellings of a pair
/// observe, the family-wide error-precedence contract
/// tests/test_chunk_text.py::TestErrorPrecedence pins.
pub(crate) fn validate_count_overlap(count_name: &str, count: i64, overlap: i64) -> PyResult<()> {
    if count < 1 {
        return Err(PyValueError::new_err(format!(
            "{count_name} must be >= 1, got {count}"
        )));
    }
    if overlap < 0 {
        return Err(PyValueError::new_err(format!(
            "overlap must be >= 0, got {overlap}"
        )));
    }
    validate_overlap_below_count(count_name, count, overlap)
}

/// Extract one chunking budget argument through the shared `__index__`
/// protocol (`bool` rejected, int-likes accepted), then enforce its floor.
/// Values past `usize::MAX` map to `ValueError`, matching the crate's
/// size-argument convention.
///
/// Used by `chunk_markdown` (paired with [`validate_overlap_below_count`]) so
/// `max_chars` and `overlap` honor `__index__` while keeping the chunk family's
/// `"{name} must be >= {minimum}, got {value}"` refusal format.
pub(crate) fn extract_chunk_budget(
    obj: &Bound<'_, PyAny>,
    name: &str,
    minimum: usize,
) -> PyResult<usize> {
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

/// The `TimeoutError` construction shared by every `deadline_ms`-bearing
/// binding (`diff_opcodes` and its line spelling, the three fuzzy
/// metrics, `similarity_ratio`, `get_close_matches`, `is_grounded`): the
/// deadline core's own message carried on the builtins `TimeoutError`
/// type the tests pin (`type(excinfo.value) is TimeoutError`). The
/// exception is always constructed after the GIL is reacquired (nothing
/// raises from inside a detached region); the deadline cores are three
/// distinct nominal types with no shared trait, so the
/// message string, not the error value, is the shared currency, and this
/// one construction spelling replaces the two (`PyTimeoutError::new_err`
/// and `PyErr::new::<PyTimeoutError, _>`, the same exception either way)
/// that could otherwise drift apart.
pub(crate) fn timeout_err(message: String) -> PyErr {
    PyTimeoutError::new_err(message)
}

/// The shared `__index__`-protocol extraction behind every int-like
/// parameter (`minhash_signature`'s `num_perm`/`shingle_size`/`seed`,
/// `shingle_jaccard`/`shingle_dice`'s `width`, `simhash_distance`'s
/// fingerprint arguments): `bool` is rejected up front (it would
/// otherwise launder to 0/1 through the index), then the `__index__`
/// SLOT is dispatched — `getattr` plus call, never the instance's own
/// `__and__`, so masking cannot alter the value and `__index__`-only
/// int-likes (numpy integers) reduce identically. `__index__` itself IS
/// caller code: it runs with its own side effects, exactly once, and its
/// own failure propagates unchanged rather than masking as a parameter
/// error. Only a MISSING `__index__` (str, float, None, bytes) and an
/// `__index__` result that is not an exact int (including `bool`, the
/// same caller bug one dispatch removed) are `TypeError`.
pub(crate) fn extract_index<'py>(
    obj: &Bound<'py, PyAny>,
    name: &str,
) -> PyResult<Bound<'py, PyInt>> {
    if obj.cast::<PyBool>().is_ok() {
        return Err(PyTypeError::new_err(format!(
            "{name} must be an int, not bool"
        )));
    }
    let index = obj
        .getattr("__index__")
        .map_err(|_| PyTypeError::new_err(format!("{name} must be an int")))?;
    let index = index.call0()?;
    if index.cast::<PyBool>().is_ok() {
        return Err(PyTypeError::new_err(format!(
            "{name} must be an int, not bool"
        )));
    }
    if index.cast::<PyInt>().is_err() {
        return Err(PyTypeError::new_err(format!("{name} must be an int")));
    }
    Ok(index.cast_into::<PyInt>().expect("checked exact int above"))
}

/// Minimum bound enforced by [`extract_usize`] and [`extract_optional_usize`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UsizeFloor {
    /// `>= 0` (`ValueError("{name} must be >= 0")` below zero).
    NonNegative,
    /// `>= 1` (`ValueError("{name} must be positive")` at or below zero).
    Positive,
}

/// Build a `ValueError` and optionally stamp a machine-readable `.kind`.
pub(crate) fn value_error_with_kind(py: Python<'_>, message: String, kind: Option<&str>) -> PyErr {
    let err = PyValueError::new_err(message);
    if let Some(kind) = kind {
        let _ = err.value(py).setattr("kind", kind);
    }
    err
}

/// Shared implementation behind [`extract_usize`], [`extract_usize_with_kind`],
/// [`extract_optional_usize`], and [`extract_optional_usize_with_kind`].
///
/// `extract_index` (and `index.lt`) run first and propagate any caller-raised
/// exception untouched, so only validator-constructed `ValueError`s (floor
/// violations and `usize` overflow) receive `kind`.
fn extract_usize_inner(
    value: &Bound<'_, PyAny>,
    name: &str,
    floor: UsizeFloor,
    kind: Option<&str>,
) -> PyResult<usize> {
    let index = extract_index(value, name)?;
    let py = value.py();
    match floor {
        UsizeFloor::NonNegative => {
            if index.lt(0)? {
                return Err(value_error_with_kind(
                    py,
                    format!("{name} must be >= 0"),
                    kind,
                ));
            }
        }
        UsizeFloor::Positive => {
            if index.lt(1)? {
                return Err(value_error_with_kind(
                    py,
                    format!("{name} must be positive"),
                    kind,
                ));
            }
        }
    }
    index
        .extract::<usize>()
        .map_err(|_| value_error_with_kind(py, format!("{name} is out of range"), kind))
}

/// Extract a `usize` size or budget parameter through [`extract_index`]:
/// accepts `int` and `__index__`-only int-likes (such as `numpy.int64`),
/// rejects `bool` (including as an `__index__` return value) and non-ints
/// with `TypeError`, enforces `floor` with `ValueError`, and maps values
/// past `usize::MAX` to `ValueError("{name} is out of range")`.
pub(crate) fn extract_usize(
    value: &Bound<'_, PyAny>,
    name: &str,
    floor: UsizeFloor,
) -> PyResult<usize> {
    extract_usize_inner(value, name, floor, None)
}

/// [`extract_usize`] with a machine-readable `.kind` stamped only on the
/// validator-constructed `ValueError`s (never on exceptions raised by the
/// caller's own `__index__`).
pub(crate) fn extract_usize_with_kind(
    value: &Bound<'_, PyAny>,
    name: &str,
    floor: UsizeFloor,
    kind: &str,
) -> PyResult<usize> {
    extract_usize_inner(value, name, floor, Some(kind))
}

/// Optional twin of [`extract_usize`]: `None` passes through as `Ok(None)`,
/// and any present value validates through [`extract_usize`].
pub(crate) fn extract_optional_usize(
    value: Option<Bound<'_, PyAny>>,
    name: &str,
    floor: UsizeFloor,
) -> PyResult<Option<usize>> {
    let Some(value) = value else {
        return Ok(None);
    };
    extract_usize_inner(&value, name, floor, None).map(Some)
}

/// Optional twin of [`extract_usize_with_kind`]: `None` passes through as
/// `Ok(None)`, and any present value validates through
/// [`extract_usize_with_kind`].
pub(crate) fn extract_optional_usize_with_kind(
    value: Option<Bound<'_, PyAny>>,
    name: &str,
    floor: UsizeFloor,
    kind: &str,
) -> PyResult<Option<usize>> {
    let Some(value) = value else {
        return Ok(None);
    };
    extract_usize_inner(&value, name, floor, Some(kind)).map(Some)
}

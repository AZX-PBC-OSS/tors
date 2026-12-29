//! The pyo3 binding layer, one submodule per feature area: the
//! `#[pyfunction]` wrappers that add the argument borrow, GIL release, and
//! return marshalling around each `*_impl` module's pure-Rust core. Split
//! out of `lib.rs` (which held every binding directly and had grown past
//! 1900 lines) so each feature's binding code sits next to its own
//! concerns rather than in one crate-wide file; `lib.rs` keeps only the
//! cross-feature helpers (`detached_transform`, `EagerIter`,
//! `validate_deadline_ms`, `parse_boundary`) and the `#[pymodule]`
//! registration. This layer's own cross-feature helpers live here:
//! `_borrow` (the shared list/dict argument walks and validators, private
//! to the py layer), `_limit` (the shared input-limit argument contract and
//! pre-borrow cap), `GIL_YIELD_CHUNK` (the chunk size for large list
//! marshalling passes that yield the GIL), `yield_gil` (the shared GIL handoff
//! used by those passes and by the callback loop in `chunk_budget.rs`),
//! `ChunkedYield` (the shared ~7ms / 4,096-item release cadence behind
//! `build_list_chunked` and `unfold_spans`; `chunk_budget.rs` intentionally
//! keeps its own switch-interval cadence for Python callbacks),
//! `build_list_chunked` (the shared untracked-allocate, chunked-fill, re-track
//! list builder behind `slice_to_list`, `chunk_markdown`, and every report
//! span/sentence dict list: `CompiledRedactor` spans, `scrub_pii_report` /
//! `scrub_secrets_report` span dicts, `char_span_dicts`, and the grounding
//! snippet/sentence reports), `slice_to_list`
//! (the typed slice wrapper over `build_list_chunked` behind
//! `FoldedText.origins`, `FoldedText.origin_ends`, tuple-only `unfold_spans`,
//! `CompiledRegex.find_spans`, `grapheme_bounds`, `word_bounds`, and
//! `fuzzy_align_tokens`'s operation list), `object_walk` (the resource
//! bounds, cycle markers, and subclass-pull helpers the two canonicalizing
//! object walks share: `canon`'s and `jcs`'s), and the
//! `eager_iter_class!` macro (the shared
//! `__iter__`/`__next__`/`__length_hint__` trio over `EagerIter`).

use std::time::{Duration, Instant};

use pyo3::exceptions::PyOverflowError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyInt, PyList};

mod _borrow;
mod _limit;
mod object_walk;

/// Chunk size for GIL-yielding list marshalling on large result batches (the
/// fold family's origin maps and span batches, `CompiledRegex.find_spans`,
/// `tors.grapheme_bounds`, `tors.word_bounds`, and the report span/sentence
/// dict lists of `CompiledRedactor`, `scrub_pii_report`,
/// `scrub_secrets_report`, `highlight`, `ground_sentences`, and
/// `grounding_report`).
/// Small inputs complete in one shot; large inputs check elapsed time at this
/// cadence and release the GIL once `GIL_YIELD_INTERVAL` has passed.
pub(crate) const GIL_YIELD_CHUNK: usize = 4_096;

/// Minimum time between the [`ChunkedYield`] releases a chunked loop pays
/// (safely past CPython's default 5ms switch interval, with 2ms of headroom
/// for OS timer slack).
///
/// In CPython's `ceval_gil.c`, a waiting thread only sets `gil_drop_request`
/// after its 5ms `COND_TIMED_WAIT` expires, and `drop_gil` only waits for a
/// forced handoff when `gil_drop_request` is set. Detaching faster than 5ms
/// signals the condition variable early, resets the waiter's timer before it
/// expires, and lets a worker thread on multi-core Linux re-acquire the GIL
/// immediately after a yield, starving the waiting thread.
const GIL_YIELD_INTERVAL: Duration = Duration::from_millis(7);

/// How long [`yield_gil`] keeps the GIL released: long enough for a waiting
/// thread to be scheduled onto a core and take it, and far shorter than
/// `GIL_YIELD_INTERVAL`.
///
/// Dropping the GIL and asking for it back straight away does not hand it to
/// a waiter. `sched_yield` (``std::thread::yield_now``) is only a scheduling
/// hint and does not guarantee the waiter runs: on macOS the releasing thread
/// re-acquired the lock microseconds later. The waiter then had to wait out
/// its own switch-interval timer, and won only inside the short window the
/// next release opens for a forced handoff; each lost race costs a whole
/// interval, which is how a 7ms cadence becomes 40-50ms of event-loop
/// blockage. Sleeping deschedules the releasing thread, so the waiter takes
/// the GIL as soon as the kernel runs it. Measured on macOS/arm64 (assembled
/// extension, min-of-4 worst heartbeat gap during an 8.39M-span
/// `grapheme_bounds` marshalling): `yield_now` 73-78ms, a 100us dwell
/// 49-62ms, a 200us dwell 59-74ms, so the shorter dwell costs half as much
/// (about 1.4% of a marshal-heavy pass at the 7ms cadence) and loses nothing
/// measurable.
const GIL_YIELD_DWELL: Duration = Duration::from_micros(100);

/// Release the GIL long enough for a waiting thread to take it: the shared
/// yield every chunked marshalling pass and callback loop uses at its cadence
/// boundary, so the handoff policy cannot drift across them.
pub(crate) fn yield_gil(py: Python<'_>) {
    py.detach(|| std::thread::sleep(GIL_YIELD_DWELL));
}

/// The release cadence shared by the crate's chunked marshalling and handoff
/// loops: check for a boundary every `GIL_YIELD_CHUNK` items and release at
/// most once per `GIL_YIELD_INTERVAL`.
///
/// One definition, because the boundary and the interval are one policy and
/// splitting them is how the loops drifted apart: `unfold_spans` released on
/// the item count alone, so every 4,096-span chunk slept through
/// `GIL_YIELD_DWELL` whether or not a waiter could have been starved. Its
/// argument and output walks cover about 1ms of work per chunk, so the count
/// made it detach roughly 25 times more often than the interval does (488
/// against ~19 at a million spans), which measured out at 23% to 43% of the
/// pre-fix call's wall depending on batch size (figures in
/// tests/test_gil_release.py's module header). Releasing on elapsed time at
/// the boundary keeps the handoff what `slice_to_list`'s calibrated bands
/// measured, keeps the clock read to one per chunk, and costs a fast loop
/// nothing it does not need.
pub(crate) struct ChunkedYield {
    /// The last release, or the loop's start; `None` when built via
    /// [`Self::over`] for a loop that cannot reach a boundary, so a short
    /// known-length call reads no clock at all.
    last: Option<Instant>,
}

impl ChunkedYield {
    /// The cadence for a walk whose length is not known up front. Reads the
    /// clock once at construction so elapsed time is tracked from loop start.
    pub(crate) fn new() -> Self {
        Self {
            last: Some(Instant::now()),
        }
    }

    /// The cadence for a loop of exactly `items` items, armed only when the
    /// loop can reach a boundary.
    pub(crate) fn over(items: usize) -> Self {
        Self {
            last: (items > GIL_YIELD_CHUNK).then(Instant::now),
        }
    }

    /// Release the GIL if `index` is a chunk boundary and `GIL_YIELD_INTERVAL`
    /// has passed since the last release. `index` is the loop's zero-based
    /// item position, so the loop's first item never yields.
    pub(crate) fn at(&mut self, py: Python<'_>, index: usize) {
        if self.due(index) {
            yield_gil(py);
            self.last = Some(Instant::now());
        }
    }

    /// Whether `index` is a boundary whose interval has elapsed.
    fn due(&self, index: usize) -> bool {
        index != 0
            && index.is_multiple_of(GIL_YIELD_CHUNK)
            && self
                .last
                .is_some_and(|last| last.elapsed() >= GIL_YIELD_INTERVAL)
    }
}

/// Item types accepted by [`slice_to_list`].
///
/// The implementations live beside the surface that marshals them, so the
/// shared fill loop stays ignorant of every item shape: see this module for
/// `usize` (`FoldedText.origins`, `FoldedText.origin_ends`) and
/// `(usize, usize)` (`CompiledRegex.find_spans`, tuple-only `unfold_spans`,
/// `grapheme_bounds`, `word_bounds`), and `py/fuzzy_align.rs` for
/// `TokenAlignmentOp`.
pub(crate) trait SliceListItem: Copy {
    /// Per-call scratch carried from one item to the next, so a Python object
    /// the next item needs can be handed over instead of built twice.
    type State<'py>;

    /// The scratch a fresh call starts with. The caller allocates it once
    /// before the fill loop, never per item.
    fn init_state<'py>() -> Self::State<'py>;

    /// Convert one item into its Python object. `next` is the item that will
    /// follow, or `None` for the last one, so an item can decide whether
    /// keeping a value alive in `state` would be used or wasted.
    fn into_list_item<'py>(
        self,
        py: Python<'py>,
        next: Option<Self>,
        state: &mut Self::State<'py>,
    ) -> PyResult<Bound<'py, PyAny>>;
}

impl SliceListItem for usize {
    type State<'py> = ();

    #[inline]
    fn init_state<'py>() -> Self::State<'py> {}

    #[inline]
    fn into_list_item<'py>(
        self,
        py: Python<'py>,
        _next: Option<Self>,
        _state: &mut Self::State<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        Ok(self.into_pyobject(py)?.into_any())
    }
}

impl SliceListItem for (usize, usize) {
    /// The previous span's `end` object, kept only when the next span starts
    /// exactly where it ended, in which case the next span's `start` reuses
    /// this same int instead of allocating an equal one.
    type State<'py> = Option<Bound<'py, PyInt>>;

    #[inline]
    fn init_state<'py>() -> Self::State<'py> {
        None
    }

    #[inline]
    fn into_list_item<'py>(
        self,
        py: Python<'py>,
        next: Option<Self>,
        previous_end: &mut Self::State<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (start, end) = self;
        let start_obj = match previous_end.take() {
            Some(reused) => reused,
            None => start.into_pyobject(py)?,
        };
        // A zero-width span (an empty regex match) has one value, so one int
        // serves both slots. Python ints are immutable, so sharing is free of
        // observable difference beyond the identity Python callers must not
        // rely on.
        let end_obj = if end == start {
            start_obj.clone()
        } else {
            end.into_pyobject(py)?
        };
        if next.is_some_and(|(next_start, _)| next_start == end) {
            *previous_end = Some(end_obj.clone());
        }
        let tuple = (start_obj, end_obj).into_pyobject(py)?;
        // PyTuple_New registers every newly created tuple with the cyclic GC.
        // A 2-tuple of Python ints is immutable and atomic, so it can never
        // participate in a reference cycle; untracking it matches CPython's
        // own tuple-literal untracking and prevents millions of dead-end
        // tuples from queuing long GC pauses on the calling or event-loop
        // thread under CPython 3.14's scheduled GC.
        #[expect(
            unsafe_code,
            reason = "CPython stable-ABI PyObject_GC_UnTrack (idempotent) on a freshly constructed (int, int) PyTuple that cannot participate in reference cycles"
        )]
        unsafe {
            pyo3::ffi::PyObject_GC_UnTrack(tuple.as_ptr().cast());
        }
        Ok(tuple.into_any())
    }
}

/// Allocate a fresh Python list of exactly `len` NULL slots and hide it from
/// the cyclic GC until every slot holds a real object.
///
/// `PyList_New` registers the new list with the cyclic GC while all `len` slots
/// are still NULL. Untracking it immediately keeps any garbage collection (the
/// marshalled items are container allocations, which can start one) and any
/// other thread running `gc.get_objects()` across a `py.detach` from ever
/// seeing an empty slot. The caller fills every slot and then calls
/// [`track_filled_list`]. On any error or unwind the list is dropped while
/// still untracked, and its dealloc untracks again (idempotent) and releases
/// every slot, which is NULL-safe.
fn new_untracked_list<'py>(py: Python<'py>, len: usize) -> PyResult<Bound<'py, PyList>> {
    let len = pyo3::ffi::Py_ssize_t::try_from(len)
        .map_err(|_| PyOverflowError::new_err("more items than a Python list can hold"))?;
    #[expect(
        unsafe_code,
        reason = "CPython stable-ABI PyList_New returns a new strong reference (or NULL with an exception set) to a list whose slots are all NULL, which from_owned_ptr_or_err takes ownership of"
    )]
    let list = unsafe { Bound::from_owned_ptr_or_err(py, pyo3::ffi::PyList_New(len)) }?
        .cast_into::<PyList>()?;
    // SAFETY: the list was just created, nothing else holds a reference to it,
    // and every slot is still NULL, so untracking it here hides it from the
    // cyclic GC and from any other thread until the caller has populated all
    // `len` slots. `PyObject_GC_UnTrack` is idempotent on an untracked object
    // and this list is tracked on return from `PyList_New`.
    #[expect(
        unsafe_code,
        reason = "CPython stable-ABI PyObject_GC_UnTrack on a freshly allocated, still-empty list that must stay invisible to the cyclic GC until fully populated"
    )]
    unsafe {
        pyo3::ffi::PyObject_GC_UnTrack(list.as_ptr().cast());
    }
    Ok(list)
}

/// Re-expose a list created by [`new_untracked_list`] to the cyclic GC once
/// every slot holds a valid object.
fn track_filled_list(list: &Bound<'_, PyList>) {
    // SAFETY: every slot 0..len now holds a valid object the list owns, so the
    // list is safe to expose to the cyclic GC again. Tracking it once is the
    // inverse of the untrack in `new_untracked_list`; nothing else tracked it
    // in between.
    #[expect(
        unsafe_code,
        reason = "CPython stable-ABI PyObject_GC_Track restoring a fully populated list to the cyclic GC so callers can build reference cycles through it"
    )]
    unsafe {
        pyo3::ffi::PyObject_GC_Track(list.as_ptr().cast());
    }
}

/// Allocate and fill a Python list of `len` items built by `make_item`,
/// releasing the GIL once per `GIL_YIELD_INTERVAL` (checked every
/// `GIL_YIELD_CHUNK` items) on large lists and holding it released for
/// `GIL_YIELD_DWELL`.
///
/// Owns the full cyclic-GC safety protocol in one place: the list is allocated
/// once at its final size through `new_untracked_list` so neither a GC triggered
/// by item construction nor another thread running `gc.get_objects()` across a
/// yield can observe NULL slots, and `track_filled_list` runs only after every
/// slot `0..len` holds a real object. If `make_item` or `set_item` returns an
/// error, the list drops while still untracked (whose dealloc handles NULL
/// slots safely). Report span/sentence dict lists and `chunk_markdown` call
/// this directly, so their item builders share the same yield cadence and GC
/// protocol as `slice_to_list`.
pub(crate) fn build_list_chunked<'py, F>(
    py: Python<'py>,
    len: usize,
    mut make_item: F,
) -> PyResult<Py<PyList>>
where
    F: FnMut(Python<'py>, usize) -> PyResult<Bound<'py, PyAny>>,
{
    if len == 0 {
        return Ok(PyList::empty(py).unbind());
    }
    let list = new_untracked_list(py, len)?;
    // No clock read and no detach at all for lists of one chunk or less.
    let mut cadence = ChunkedYield::over(len);
    for index in 0..len {
        cadence.at(py, index);
        let item = make_item(py, index)?;
        list.set_item(index, item)?;
    }
    track_filled_list(&list);
    Ok(list.unbind())
}

/// Marshal a slice of copyable Python-convertible items as a fresh Python
/// list of exactly `items.len()` entries through [`build_list_chunked`].
///
/// Shared by `FoldedText.origins`, `FoldedText.origin_ends`, tuple-only
/// `unfold_spans`, `CompiledRegex.find_spans`, `grapheme_bounds`,
/// `word_bounds`, and `fuzzy_align_tokens`'s operation list, so the chunking
/// policy cannot drift across them. The list is allocated once at its final
/// size instead of grown by repeated `append`,
/// which is the difference between one item-buffer allocation and a run of list
/// resize reallocations on the million-entry results these callers produce. The
/// empty slice returns before the sized allocation and fill loop. `sentence_bounds` keeps its
/// plain `Vec` marshalling: sentences are far sparser than the families above,
/// so its O(sentences) residue is proportionally smaller.
pub(crate) fn slice_to_list<'py, T>(py: Python<'py>, items: &[T]) -> PyResult<Py<PyList>>
where
    T: SliceListItem,
{
    if items.is_empty() {
        return Ok(PyList::empty(py).unbind());
    }
    let mut state = T::init_state();
    build_list_chunked(py, items.len(), |py, index| {
        items[index].into_list_item(py, items.get(index + 1).copied(), &mut state)
    })
}

pub mod bm25;
pub mod canon;
pub mod charset;
pub mod chunk;
pub mod chunk_budget;
pub mod codec;
pub mod compiled_patterns;
pub mod diff;
pub mod encoding;
pub mod fence;
pub mod fold;
pub mod forms;
pub mod fuzzy;
pub mod fuzzy_align;
pub mod grounded;
pub mod grounding;
pub mod hash;
pub mod html;
pub mod jcs;
pub mod json_repair;
pub mod json_valid;
pub mod lemma_dict;
pub mod lsh;
pub mod merkle;
pub mod minhash;
pub mod near_dup;
pub mod normalize;
pub mod phonetic;
pub mod pii;
pub mod pipeline;
pub mod random;
pub mod rank_fusion;
pub mod redactor;
pub mod regex;
pub mod scan;
pub mod score_fusion;
pub mod scrub;
pub mod search;
pub mod secret;
pub mod segmentation;
pub mod simhash;
pub mod tfidf;
pub mod truncate;
pub mod url;
pub mod uuid;

/// Emits one eager-iterator `#[pyclass]`: the Python-visible class name,
/// its per-class doc comment (the payload's `#[doc]` attribute lands on
/// the struct through pyo3's doc-attribute path, so the class `__doc__`
/// is exactly a hand-written doc comment's), and the item type, wrapped
/// over the shared `EagerIter` core: `__iter__` returning the iterator
/// itself, `__next__` delegating to the buffer cursor, and
/// `__length_hint__` reporting the remaining count. The trio is
/// identical for every `*_iter` surface (the class name is per-struct in
/// pyo3; the logic is the one core), so one declarative spelling keeps
/// the classes from drifting. The trailing semicolon is optional,
/// statement and block invocation styles alike.
macro_rules! eager_iter_class {
    ($(#[$doc:meta])* $name:ident, $item:ty $(;)?) => {
        $(#[$doc])*
        #[pyclass]
        pub struct $name(crate::EagerIter<$item>);

        #[pymethods]
        impl $name {
            fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
                slf
            }

            fn __next__(&mut self) -> Option<$item> {
                self.0.next()
            }

            fn __length_hint__(&self) -> usize {
                self.0.remaining()
            }
        }
    };
}
pub(crate) use eager_iter_class;

/// Render the report bindings' byte-offset spans as
/// `(type, char_start, char_end)` triples: one linear walk over the
/// input's `char_indices`, consuming the sorted unique byte offsets —
/// O(input + spans), never O(input × spans). Every span boundary the
/// scanners emit sits on a char boundary (matches start and end at
/// ASCII-adjacent positions); a mid-char offset would map to the
/// following char, defensively. The one canonical spelling both
/// `scrub_pii_report` and `scrub_secrets_report` run (the callers map
/// their own span types to `(start, end, &'static str)` triples), so the
/// renderer cannot drift between the two reports. Names stay borrowed
/// static strings end to end: the renderer never clones an owned name.
pub(crate) fn render_char_spans(
    text: &str,
    spans: &[(usize, usize, &'static str)],
) -> Vec<(&'static str, usize, usize)> {
    let mut offsets: Vec<usize> = spans.iter().flat_map(|(s, e, _)| [*s, *e]).collect();
    offsets.sort_unstable();
    offsets.dedup();
    let mut char_at: Vec<usize> = Vec::with_capacity(offsets.len());
    let mut chars = text.char_indices();
    let mut ahead = chars.next();
    let mut char_idx = 0usize;
    for &b in &offsets {
        while let Some((cb, _)) = ahead {
            if cb >= b {
                break;
            }
            char_idx += 1;
            ahead = chars.next();
        }
        char_at.push(char_idx);
    }
    let index_of = |b: usize| {
        char_at[offsets
            .binary_search(&b)
            .expect("every span offset was collected")]
    };
    spans
        .iter()
        .map(|&(s, e, name)| (name, index_of(s), index_of(e)))
        .collect()
}

/// Marshal rendered report spans as the `{"type", "start", "end"}` dict
/// list shared by `scrub_pii_report` and `scrub_secrets_report`, through
/// [`build_list_chunked`] so a large match-dense report releases the GIL at
/// the shared cadence instead of holding it across every dict.
pub(crate) fn char_span_dicts<'py>(
    py: Python<'py>,
    spans: &[(&'static str, usize, usize)],
) -> PyResult<Py<PyList>> {
    build_list_chunked(py, spans.len(), |py, index| {
        let (name, start, end) = spans[index];
        let dict = PyDict::new(py);
        dict.set_item("type", name)?;
        dict.set_item("start", start)?;
        dict.set_item("end", end)?;
        Ok(dict.into_any())
    })
}

#[cfg(test)]
#[path = "../../tests/support/counting_alloc.rs"]
mod counting_alloc;

#[cfg(test)]
pub(crate) fn assert_gil_handoff<T>(operation: impl FnOnce(Python<'_>) -> PyResult<T>) {
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    Python::initialize();
    Python::attach(|py| {
        let sys = py.import("sys").expect("sys imports");
        let previous = sys
            .call_method0("getswitchinterval")
            .expect("getswitchinterval succeeds")
            .extract::<f64>()
            .expect("switch interval is a float");
        sys.call_method1("setswitchinterval", (60.0,))
            .expect("automatic GIL switching can be disabled");
        let stop = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let heartbeat = {
            let stop = Arc::clone(&stop);
            let ticks = Arc::clone(&ticks);
            std::thread::spawn(move || {
                Python::attach(|py| {
                    while !stop.load(Ordering::Relaxed) {
                        ticks.fetch_add(1, Ordering::Relaxed);
                        py.detach(|| std::thread::sleep(Duration::from_millis(1)));
                    }
                });
            })
        };
        let baseline = ticks.load(Ordering::Relaxed);
        let outcome = catch_unwind(AssertUnwindSafe(|| operation(py)));
        let observed = ticks.load(Ordering::Relaxed);
        sys.call_method1("setswitchinterval", (previous,))
            .expect("automatic GIL switching can be restored");
        stop.store(true, Ordering::Relaxed);
        py.detach(|| heartbeat.join().expect("heartbeat thread does not panic"));
        match outcome {
            Ok(result) => {
                result.expect("marshalling succeeds");
                assert!(
                    observed > baseline,
                    "the heartbeat advanced during marshalling only if it explicitly released the GIL"
                );
            }
            Err(payload) => resume_unwind(payload),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::counting_alloc::measure_allocations;
    use super::*;

    #[test]
    fn chunked_yield_waits_out_the_interval_before_releasing_again() {
        let mut cadence = ChunkedYield::new();
        // A future timestamp pins the not-yet-due side without depending on
        // this thread's next real-time read winning against a 7ms preemption.
        cadence.last = Some(Instant::now() + GIL_YIELD_INTERVAL);
        assert!(!cadence.due(GIL_YIELD_CHUNK));
        cadence.last = Some(Instant::now() - GIL_YIELD_INTERVAL);
        assert!(cadence.due(GIL_YIELD_CHUNK));
    }

    #[test]
    fn chunked_yield_releases_only_on_a_chunk_boundary() {
        let mut cadence = ChunkedYield::new();
        cadence.last = Some(Instant::now() - GIL_YIELD_INTERVAL);
        assert!(!cadence.due(0));
        assert!(!cadence.due(1));
        assert!(!cadence.due(GIL_YIELD_CHUNK - 1));
        assert!(cadence.due(GIL_YIELD_CHUNK));
        assert!(cadence.due(GIL_YIELD_CHUNK * 3));
    }

    #[test]
    fn chunked_yield_over_a_short_loop_arms_no_clock() {
        assert!(ChunkedYield::over(0).last.is_none());
        assert!(ChunkedYield::over(GIL_YIELD_CHUNK).last.is_none());
        assert!(ChunkedYield::over(GIL_YIELD_CHUNK + 1).last.is_some());
    }

    #[test]
    fn chunked_yield_at_resets_the_interval_after_releasing() {
        Python::initialize();
        Python::attach(|py| {
            let mut cadence = ChunkedYield::new();
            cadence.last = Some(Instant::now() - Duration::from_secs(1));
            let before = Instant::now();
            cadence.at(py, GIL_YIELD_CHUNK);
            let reset = cadence.last.expect("release keeps the clock armed");
            assert!(
                reset >= before,
                "at() must refresh last after yielding so subsequent boundaries wait a full interval"
            );

            // An immediate call at the next boundary must not yield again while
            // still inside the refreshed interval. Guard with monotonic elapsed
            // time after the call so an OS preemption past 7ms cannot flake it.
            cadence.at(py, GIL_YIELD_CHUNK * 2);
            if reset.elapsed() < GIL_YIELD_INTERVAL {
                assert_eq!(cadence.last, Some(reset));
            }

            // Deterministic non-due check independent of wall elapsed time.
            let future = Instant::now() + GIL_YIELD_INTERVAL;
            cadence.last = Some(future);
            cadence.at(py, GIL_YIELD_CHUNK * 3);
            assert_eq!(cadence.last, Some(future));
        });
    }

    #[test]
    fn build_list_chunked_releases_gil_during_dense_dict_marshalling() {
        assert_gil_handoff(|py| {
            build_list_chunked(py, 200_000, |py, index| {
                let dict = PyDict::new(py);
                dict.set_item("index", index)?;
                Ok(dict.into_any())
            })
        });
    }

    #[test]
    fn build_list_chunked_fills_dict_items_in_order_and_never_calls_an_empty_builder() {
        Python::initialize();
        Python::attach(|py| {
            let list = build_list_chunked(py, 5, |py, index| {
                let dict = PyDict::new(py);
                dict.set_item("index", index)?;
                Ok(dict.into_any())
            })
            .expect("building a five-item dict list succeeds");
            let list = list.bind(py);
            assert_eq!(list.len(), 5);
            for index in 0..5 {
                let item = list.get_item(index).expect("slot exists");
                let dict = item.cast::<PyDict>().expect("item is a dict");
                let value = dict
                    .get_item("index")
                    .expect("dict lookup succeeds")
                    .expect("index key exists");
                assert_eq!(value.extract::<usize>().expect("index is an int"), index);
            }

            let called = std::cell::Cell::new(false);
            let empty = build_list_chunked(py, 0, |py, _| {
                called.set(true);
                Ok(PyDict::new(py).into_any())
            })
            .expect("an empty build succeeds");
            assert_eq!(empty.bind(py).len(), 0);
            assert!(!called.get(), "an empty build must never call make_item");
        });
    }

    #[test]
    fn render_char_spans_maps_byte_offsets_to_character_indices() {
        let text = "a\u{e9}\u{1f600}b";
        let spans = [(1, 3, "contact_phone"), (3, 7, "api_keys:openai")];
        assert_eq!(
            render_char_spans(text, &spans),
            vec![("contact_phone", 1, 2), ("api_keys:openai", 2, 3)]
        );
    }

    #[test]
    fn render_char_spans_carries_static_names_without_per_span_string_allocation() {
        let text = "a".repeat(4096);
        let spans: Vec<(usize, usize, &'static str)> = (0..1024)
            .map(|index| (index, index + 1, "contact_email"))
            .collect();
        let (out, stats) = measure_allocations(|| render_char_spans(&text, &spans));
        assert_eq!(out.len(), 1024);
        assert_eq!(out[0], ("contact_email", 0, 1));
        assert_eq!(out[1023], ("contact_email", 1023, 1024));
        assert!(
            stats.bytes > 0,
            "the measured render allocates its result vectors"
        );
        assert!(
            stats.calls <= 64,
            "render_char_spans made {} allocations for 1024 static-named spans; \
             per-span owned String clones must stay gone",
            stats.calls
        );
    }

    #[test]
    fn chunked_yield_dwell_stays_bounded_and_fast_walk_does_not_amplify_yields() {
        // Pin the dwell-to-interval policy ratio deterministically: dwell stays
        // non-zero (so a woken waiter can take the GIL), interval stays past
        // CPython's 5ms default switch interval, and uncontended dwell overhead
        // stays at or below 5% of the interval.
        assert!(GIL_YIELD_DWELL > Duration::ZERO);
        assert!(GIL_YIELD_INTERVAL > Duration::from_millis(5));
        assert!(
            GIL_YIELD_DWELL * 20 <= GIL_YIELD_INTERVAL,
            "dwell ({GIL_YIELD_DWELL:?}) exceeds 5% of interval ({GIL_YIELD_INTERVAL:?})"
        );

        // A fast synthetic walk across 64 chunk boundaries completes in
        // microseconds and must not trigger count-gated releases.
        Python::initialize();
        Python::attach(|py| {
            let mut cadence = ChunkedYield::new();
            let started = cadence.last.expect("new() arms the clock");
            let mut resets = 0usize;
            let mut prev = started;
            for index in 0..(GIL_YIELD_CHUNK * 64) {
                cadence.at(py, index);
                let current = cadence.last.expect("clock remains armed");
                if current != prev {
                    resets += 1;
                    prev = current;
                }
            }
            if started.elapsed() < GIL_YIELD_INTERVAL {
                assert_eq!(resets, 0, "fast walk yielded before interval elapsed");
            }
        });
    }
}

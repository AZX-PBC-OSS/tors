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
//! marshalling passes that yield the GIL), `slice_to_list` (the shared
//! chunked list marshalling behind `FoldedText.origins`,
//! `FoldedText.origin_ends`, `CompiledRegex.find_spans`,
//! `grapheme_bounds`, and `word_bounds`), and the
//! `eager_iter_class!` macro (the shared
//! `__iter__`/`__next__`/`__length_hint__` trio over `EagerIter`).

use std::time::{Duration, Instant};

use pyo3::prelude::*;
use pyo3::types::PyList;

mod _borrow;
mod _limit;

/// Chunk size for GIL-yielding list marshalling on large result batches (the
/// fold family's origin maps and span batches, `CompiledRegex.find_spans`,
/// `tors.grapheme_bounds`, and `tors.word_bounds`).
/// Small inputs complete in one shot; large inputs check elapsed time at this
/// cadence and release the GIL once `GIL_YIELD_INTERVAL` has passed.
pub(crate) const GIL_YIELD_CHUNK: usize = 4_096;

/// Minimum time between GIL yields in `slice_to_list` (safely past CPython's
/// default 5ms switch interval, with 2ms of headroom for OS timer slack).
///
/// In CPython's `ceval_gil.c`, a waiting thread only sets `gil_drop_request`
/// after its 5ms `COND_TIMED_WAIT` expires, and `drop_gil` only waits for a
/// forced handoff when `gil_drop_request` is set. Detaching faster than 5ms
/// signals the condition variable early, resets the waiter's timer before it
/// expires, and lets a worker thread on multi-core Linux re-acquire the GIL
/// immediately after `sched_yield`, starving the waiting thread.
const GIL_YIELD_INTERVAL: Duration = Duration::from_millis(7);

/// Item types accepted by [`slice_to_list`].
///
/// Sealed to the two concrete item shapes the five callers marshal:
/// `usize` (`FoldedText.origins`, `FoldedText.origin_ends`) and
/// `(usize, usize)` (`CompiledRegex.find_spans`, `grapheme_bounds`,
/// `word_bounds`).
pub(crate) trait SliceListItem: Copy {
    fn into_list_item<'py>(self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>>;
}

impl SliceListItem for usize {
    #[inline]
    fn into_list_item<'py>(self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        Ok(self.into_pyobject(py)?.into_any())
    }
}

impl SliceListItem for (usize, usize) {
    #[inline]
    fn into_list_item<'py>(self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let tuple = self.into_pyobject(py)?;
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

#[repr(transparent)]
struct ListItem<T>(T);

impl<'py, T: SliceListItem> IntoPyObject<'py> for ListItem<T> {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    #[inline]
    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        self.0.into_list_item(py)
    }
}

/// Marshal a slice of copyable Python-convertible items as a fresh Python
/// list, releasing the GIL once per `GIL_YIELD_INTERVAL` (checked every
/// `GIL_YIELD_CHUNK` items) on large lists.
///
/// Shared by `FoldedText.origins`, `FoldedText.origin_ends`,
/// `CompiledRegex.find_spans`, `grapheme_bounds`, and `word_bounds`, so the
/// chunking policy cannot drift across them. Small inputs build the list in
/// one shot, with no detach or clock read at all. `sentence_bounds` keeps its
/// plain `Vec` marshalling: sentences are far sparser than the families above,
/// so its O(sentences) residue is proportionally smaller.
pub(crate) fn slice_to_list<'py, T>(py: Python<'py>, items: &[T]) -> PyResult<Py<PyList>>
where
    T: SliceListItem,
{
    if items.len() <= GIL_YIELD_CHUNK {
        return Ok(PyList::new(py, items.iter().copied().map(ListItem))?.unbind());
    }
    let list = PyList::empty(py);
    let mut last_yield = Instant::now();
    for (index, chunk) in items.chunks(GIL_YIELD_CHUNK).enumerate() {
        if index > 0 && last_yield.elapsed() >= GIL_YIELD_INTERVAL {
            py.detach(std::thread::yield_now);
            last_yield = Instant::now();
        }
        for &item in chunk {
            list.append(ListItem(item))?;
        }
    }
    Ok(list.unbind())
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
pub mod grounded;
pub mod grounding;
pub mod hash;
pub mod html;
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
/// their own span types to `(start, end, name)` triples), so the
/// renderer cannot drift between the two reports.
pub(crate) fn render_char_spans(
    text: &str,
    spans: &[(usize, usize, String)],
) -> Vec<(String, usize, usize)> {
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
        .map(|(s, e, name)| (name.clone(), index_of(*s), index_of(*e)))
        .collect()
}

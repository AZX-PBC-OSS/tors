//! The token-budget chunking bindings: `tors.chunk_to_budget` (the
//! caller's token counter, a Python callable) and `tors.chunk_to_offsets`
//! (pre-computed token spans, fully GIL-free packing).
//!
//! GIL model, stated honestly because the doctrine requires it: the two
//! spellings sit at opposite ends of the family's GIL spectrum.
//!
//! `chunk_to_budget`'s `token_counter` is a Python callable and can only
//! run while the calling thread holds the GIL, so the call has two
//! phases. The O(text) native half (the codepoint→byte grid and the UAX
//! #29 sentence segmentation, plus each oversized sentence's word-boundary
//! re-cut once the sentence is large enough for the pass to be worth a
//! release) runs first under `py.detach` and never touches Python.
//! Everything after it holds the GIL for its duration: the counter is
//! invoked back-to-back, with only nanoseconds of native bookkeeping
//! between calls. This is NOT a GIL-free function: a slow counter
//! dominates the call and holds the GIL for its duration, exactly as it
//! would in pure Python.
//!
//! Holding the GIL steadily across those back-to-back calls is the point,
//! not an oversight. A detach/re-attach per callback increments CPython's
//! `gil->switch_number` every few microseconds, which wakes a thread
//! waiting in `take_gil`'s `COND_TIMED_WAIT(switch_interval)` with
//! `timed_out == 0` and a changed `switch_number`; that thread therefore
//! never escalates to `gil_drop_request` and loses every re-acquire race
//! for the whole callback pass. With the GIL held, CPython's own fair
//! handoff works as designed for bytecode counters: a wait that times out
//! with an unchanged `switch_number` sets `gil_drop_request`, and the
//! counter's own eval-loop check yields.
//!
//! Bytecode counters are not the only kind. A GIL-held pure-C counter
//! (`len`, a native tokenizer) never enters CPython's eval loop, so this
//! binding samples elapsed time every 16 calls and, once
//! `max(2 * sys.getswitchinterval(), 2 ms)` has passed, releases the GIL
//! through `yield_gil`, which holds it open for the crate's 100 us handoff
//! dwell (`GIL_YIELD_DWELL` in `src/py/mod.rs`) instead of asking for it back
//! straight away. Because the cadence is twice the switch interval, a
//! waiting thread always gets one full interval between releases to time
//! out and ask for the GIL, and the next release satisfies that request;
//! it never drops below 2 ms, so a caller who shrinks the interval to
//! microseconds does not turn the sample into a spin. A counter that
//! releases and re-acquires the GIL itself (blocking I/O, a native
//! extension wrapping work in `Py_BEGIN_ALLOW_THREADS`) is outside that
//! guarantee: its own released windows are what make it schedulable, not
//! this binding. `tests/test_gil_release.py` pins the bands for a fast
//! counter on a large corpus and for a sub-switch-interval counter;
//! `tors.aio.chunk_to_budget` adds the thread hop for callers who cannot
//! block the loop's own thread.
//!
//! `chunk_to_offsets` takes the token spans PRE-COMPUTED (the caller's
//! tokenizer has already run; HuggingFace `Encoding.offsets` is this
//! shape after filtering zero-width spans (HF special tokens emit
//! `(0, 0)`)) and never calls back: the O(tokens) argument walk runs
//! under the GIL (the standard extraction class), then the whole pack
//! (segmentation, greedy budget cuts, overlap walk-backs) is one
//! end-to-end `py.detach`, and the return marshalling is the family's
//! usual O(chunks) 2-tuples. The GIL-free choice for hot paths.

use std::time::{Duration, Instant};

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyFloat, PyInt, PyString};

use crate::chunk_budget_impl::{self, BudgetError};
use crate::py::_borrow::convert_str_arg;
use crate::py::yield_gil;
use crate::segmentation_impl;

/// The `overlap=` argument's two accepted spellings, validated: an int
/// token count in `[0, max_tokens)` or a float ratio in `[0, 1)`
/// (resolved as `floor(ratio * max_tokens)` tokens). Anything else is
/// refused before any packing runs: a negative count, an overlap at
/// least as large as the budget (no forward progress), a ratio of 1.0
/// or more, NaN, or a non-numeric type.
fn resolve_overlap(overlap: &Bound<'_, PyAny>, max_tokens: i64) -> PyResult<u64> {
    if overlap.is_instance_of::<PyInt>() {
        // bool is an int subclass in Python: True == 1 token, a legal
        // (if odd) spelling, accepted the way isinstance(.*, int) does.
        let v: i64 = overlap.extract()?;
        if v < 0 {
            return Err(PyValueError::new_err(format!(
                "overlap must be >= 0, got {v}"
            )));
        }
        if v >= max_tokens {
            return Err(PyValueError::new_err(format!(
                "overlap must be < max_tokens (no forward progress otherwise), \
                 got overlap={v}, max_tokens={max_tokens}"
            )));
        }
        Ok(v as u64)
    } else if overlap.is_instance_of::<PyFloat>() {
        let f: f64 = overlap.extract()?;
        // The range check rejects NaN too (`contains` is false for NaN),
        // the same double-comparison the int arm's `v < 0` applies.
        if !(0.0..1.0).contains(&f) {
            return Err(PyValueError::new_err(format!(
                "overlap ratio must be in [0, 1), got {f}"
            )));
        }
        // floor(ratio * budget): a ratio's overlap is always strictly
        // below max_tokens by construction, so no further check.
        Ok((f * max_tokens as f64).floor() as u64)
    } else {
        Err(PyTypeError::new_err(
            "overlap must be an int (a token count) or a float (a ratio of max_tokens)",
        ))
    }
}

fn max_tokens_valid(max_tokens: i64) -> PyResult<u64> {
    if max_tokens < 1 {
        return Err(PyValueError::new_err(format!(
            "max_tokens must be >= 1, got {max_tokens}"
        )));
    }
    Ok(max_tokens as u64)
}

/// One counter return, validated: an int (a `bool` rides Python's int
/// subclassing) whose value fits a 64-bit integer and is not negative.
/// Zero is returned as-is here: rejecting it is the packing core's
/// sentence-level contract, not the raw measurement's (word-count
/// tokenizers legitimately return 0 for the whitespace runs between
/// words).
fn validate_counter_return(result: &Bound<'_, PyAny>) -> Result<u64, BudgetError> {
    if !result.is_instance_of::<PyInt>() {
        let name = result
            .get_type()
            .name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<untyped>".to_string());
        return Err(BudgetError::WrongType(format!(
            "token_counter must return an int, not {name}"
        )));
    }
    let value: i64 = result.extract().map_err(|_| {
        BudgetError::invalid(
            "token_counter returned an unreasonably large value (it must fit a 64-bit integer)"
                .to_string(),
        )
    })?;
    if value < 0 {
        return Err(BudgetError::invalid(format!(
            "token_counter returned a negative count ({value})"
        )));
    }
    Ok(value as u64)
}

/// CPython's default `sys.getswitchinterval()`, the interval this module
/// assumes when the interpreter's own reading is unavailable.
const DEFAULT_SWITCH_INTERVAL: Duration = Duration::from_millis(5);

/// The floor on the periodic GIL-yield cadence: a caller who shrinks
/// `sys.getswitchinterval()` to microseconds still gets a cadence strictly
/// above the interval it set, and a sane one (no spin-yielding).
const MIN_YIELD_CADENCE: Duration = Duration::from_millis(2);

/// Counter calls between elapsed-time samples: a clock read every 16
/// callbacks costs about a nanosecond per call and bounds the unyielded
/// burst to a fraction of the cadence even for a fast native counter.
const CALLBACKS_PER_YIELD_SAMPLE: u32 = 16;

/// Byte floor for detaching an oversized sentence's UAX #29 word
/// segmentation. A substantial pass earns the release; the tiny sentences a
/// small `max_tokens` re-cuts stay inline, because a microsecond
/// detach/re-attach per sentence would bump `switch_number` without ever
/// releasing anything worth releasing (the hazard `src/py/scan.rs`
/// documents for bracketing no work).
const WORD_BOUNDS_DETACH_FLOOR: usize = 4 * 1024;

/// The periodic GIL-yield cadence derived from the switch interval:
/// `max(2 * interval, 2 ms)`. At twice the interval a waiting thread always
/// gets one full interval between releases to time out and ask for the GIL,
/// and the next release satisfies that request; the floor keeps a caller who
/// shrank the interval to microseconds from turning the sample into a spin.
/// Deliberately uncapped: a ceiling would invert the invariant the moment a
/// caller raised the interval past it. Saturating, so no interval can panic
/// the packing call.
fn yield_cadence(switch_interval: Duration) -> Duration {
    switch_interval.saturating_mul(2).max(MIN_YIELD_CADENCE)
}

/// Whether an oversized sentence's word segmentation is large enough to earn
/// a `py.detach` (see `WORD_BOUNDS_DETACH_FLOOR`).
fn word_bounds_detached(sentence_bytes: usize) -> bool {
    sentence_bytes >= WORD_BOUNDS_DETACH_FLOOR
}

/// The interpreter's GIL switch interval, read once per call. CPython's own
/// 5 ms default stands in when `sys.getswitchinterval` is unreachable or
/// reports a value no interval can use (a non-finite, non-positive, or
/// out-of-range reading), rather than failing a packing call over a
/// diagnostic knob.
fn switch_interval(py: Python<'_>) -> Duration {
    py.import("sys")
        .and_then(|sys| sys.getattr("getswitchinterval"))
        .and_then(|get| get.call0())
        .and_then(|value| value.extract::<f64>())
        .ok()
        .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
        .filter(|interval| !interval.is_zero())
        .unwrap_or(DEFAULT_SWITCH_INTERVAL)
}

/// The exception a packing failure raises on the Python surface, preferring
/// the counter's own exception when the failure is [`BudgetError::Raised`].
fn to_py_err(err: BudgetError, raised: Option<PyErr>) -> PyErr {
    match err {
        BudgetError::Raised => raised.unwrap_or_else(|| {
            PyValueError::new_err("token_counter raised (the original exception was lost)")
        }),
        BudgetError::Invalid(message) => PyValueError::new_err(message),
        BudgetError::WrongType(message) => PyTypeError::new_err(message),
    }
}

/// `tors.chunk_to_budget(text, token_counter, *, max_tokens, overlap=0)`:
/// token-budget chunking measured by the caller's own token counter.
/// Splits `text` at UAX #29 sentence boundaries (a sentence whose own
/// measured count exceeds `max_tokens` is re-cut at UAX #29 word
/// boundaries; a single word still wider than the whole budget goes out
/// whole), greedily packs consecutive segments into chunks whose measured
/// token count fits `max_tokens`, and returns `(start, end)` pairs in
/// Python str index (codepoint) units: `text[start:end]` is the chunk.
/// Empty text returns `[]`; text that fits the budget whole returns one
/// chunk.
///
/// `token_counter` is called with one candidate chunk's text at a time,
/// NOT once per boundary: a chunk's whole candidate span is measured per
/// packing decision (O(segments) calls total, each counting at most one
/// chunk's worth of text), so counters that merge tokens across spaces
/// or boundaries are measured exactly as the emitted chunk will be. The
/// counter must return an int >= 1 for every non-whitespace sentence,
/// and an int at all (anything else raises `TypeError`). `0` for a
/// non-whitespace sentence, `0` for every sentence in a non-empty text
/// (such as whitespace-only text under a word-count tokenizer), or any
/// negative count raises `ValueError`: a counter measuring no tokens on
/// real content makes the budget contract meaningless. Whitespace-only
/// sentence segments (such as blank lines separating Markdown paragraphs)
/// may legitimately measure `0` under word-count tokenizers
/// (`len(text.split())`) and ride along inside adjacent chunks without
/// failing. A counter that raises propagates its exception unchanged.
///
/// `overlap` repeats trailing context into the next chunk: an int token
/// count in `[0, max_tokens)` or a float ratio in `[0, 1)`
/// (`floor(ratio * max_tokens)` tokens). The next chunk starts at the
/// trailing boundary whose span back to the closed chunk's end measures
/// at least the requested overlap: genuine shared content between
/// consecutive chunks, the RAG-retrieval shape. The shared content is
/// counter-relative: a counter that certifies a whitespace run as a
/// token can make the overlap a whitespace run. The overlap is declined
/// for a transition when it cannot buy new context (a chunk shorter than
/// the requested overlap, or a re-cut that would land a span strictly
/// inside its predecessor): that one transition degrades to zero overlap
/// rather than stall, loop, or emit the same text twice. Chunks are
/// non-empty, strictly increasing in both start and end, cover to the
/// end of the text, and each fits the budget per the same counter (the
/// one oversized exception above); with `overlap=0` they are a
/// contiguous lossless covering partition.
///
/// `max_tokens < 1`, a negative or over-budget int `overlap`, a
/// out-of-range float ratio, or a `token_counter` that returns 0/a
/// negative/an unreasonably large value for a sentence raise
/// `ValueError`; a non-callable `token_counter` raises `TypeError`.
/// An int beyond the i64 range the binding extracts
/// (`max_tokens=10**30`) raises pyo3's own `OverflowError` at
/// extraction instead, the `truncate_to_bounds`-identical pattern for
/// every i64-typed size argument; text beyond `u32::MAX` bytes (the
/// codepoint→byte offset grid's width, see
/// `crate::chunk_budget_impl::grid_overflow`) raises `ValueError`
/// rather than silently truncating offsets.
///
/// GIL model: NOT GIL-free, and not documented as one; the counter is
/// Python. The O(text) native half (the codepoint→byte grid and the UAX
/// #29 sentence segmentation, plus each substantial oversized-sentence
/// word re-cut) runs under `py.detach`; the counter is then invoked
/// back-to-back under the held GIL, so a slow counter dominates the call
/// and holds the GIL for its duration. Steady holding is what makes the
/// loop schedulable: without per-callback detach churn, CPython's own
/// `gil_drop_request` fair handoff fires for bytecode counters, and the
/// periodic detached yield (`max(2 * sys.getswitchinterval(), 2 ms)`)
/// covers counters that never enter the eval loop. A counter that releases
/// the GIL internally is schedulable on its own released windows, not on
/// this binding's. `tors.aio.chunk_to_budget` adds the thread hop for
/// callers who cannot block the loop's own thread. For fully GIL-free
/// packing see [`chunk_to_offsets`].
// The `overlap=` default is spelled `0` to Python (the text_signature
// override below; the drift guard reads it) while the runtime spelling
// is `Option` + None: pyo3's default machinery needs the default
// expression to construct the parameter's Rust type, and a Python-object
// type has no GIL-free literal, so the runtime default is `None`
// (resolved as zero tokens) and the introspected default is pinned to
// the honest `0` by tests/test_pyi_drift.py against this string.
#[pyfunction(signature = (text, token_counter, *, max_tokens, overlap = None))]
#[pyo3(text_signature = "(text, token_counter, *, max_tokens, overlap=0)")]
pub fn chunk_to_budget<'py>(
    py: Python<'py>,
    text: &str,
    token_counter: Bound<'py, PyAny>,
    max_tokens: i64,
    overlap: Option<Bound<'py, PyAny>>,
) -> PyResult<Vec<(usize, usize)>> {
    let max_tokens = max_tokens_valid(max_tokens)?;
    let overlap_tokens = match &overlap {
        None => 0,
        Some(any) => resolve_overlap(any, max_tokens as i64)?,
    };
    // The codepoint→byte grid the packing resolves spans through stores
    // its byte offsets as `u32` (see chunk_budget_impl::prepare): text
    // beyond `u32::MAX` bytes would silently truncate them. Refused
    // loudly instead, before any work runs.
    if chunk_budget_impl::grid_overflow(text.len() as u64) {
        return Err(PyValueError::new_err(format!(
            "text is {} bytes, beyond the {}-byte offset grid \
             token-budget chunking resolves spans through; \
             split the text and pack the pieces",
            text.len(),
            u32::MAX
        )));
    }
    if !token_counter.is_callable() {
        return Err(PyTypeError::new_err(
            "token_counter must be callable (it is called with one candidate chunk's text at a time)",
        ));
    }
    let counter: Py<PyAny> = token_counter.unbind();
    // The O(text) native half runs under one GIL release: the grid and the
    // sentence segmentation never touch Python, and holding the GIL across
    // them would block the loop for no reason.
    let prepared = py
        .detach(|| chunk_budget_impl::prepare(text))
        .map_err(|err| to_py_err(err, None))?;
    // The counter's own exception: it is captured where the call fails and
    // re-raised once packing unwinds, so the packing core stays PyO3-free.
    let mut raised: Option<PyErr> = None;
    let cadence = yield_cadence(switch_interval(py));
    let mut calls_since_sample: u32 = 0;
    let mut last_release = Instant::now();
    let result = chunk_budget_impl::pack(
        &prepared,
        max_tokens,
        overlap_tokens,
        |span| {
            let candidate = PyString::new(py, span);
            let measured = match counter.bind(py).call1((candidate,)) {
                Ok(measured) => measured,
                Err(err) => {
                    raised = Some(err);
                    return Err(BudgetError::Raised);
                }
            };
            let validated = validate_counter_return(&measured);
            calls_since_sample += 1;
            if calls_since_sample >= CALLBACKS_PER_YIELD_SAMPLE {
                calls_since_sample = 0;
                if last_release.elapsed() >= cadence {
                    yield_gil(py);
                    last_release = Instant::now();
                }
            }
            validated
        },
        |sentence| {
            if word_bounds_detached(sentence.len()) {
                py.detach(|| segmentation_impl::word_bounds(sentence))
            } else {
                segmentation_impl::word_bounds(sentence)
            }
        },
    );
    result.map_err(|err| to_py_err(err, raised))
}

/// `tors.chunk_to_offsets(text, token_offsets, *, max_tokens, overlap=0)`:
/// [`chunk_to_budget`]'s GIL-free twin, the same packing over
/// PRE-COMPUTED token spans. `token_offsets` is a sequence of
/// `(start, end)` pairs in Python str index (codepoint) units, one per
/// token, sorted and non-overlapping (HuggingFace tokenizers'
/// `Encoding.offsets` is this shape after filtering zero-width spans
/// (HF special tokens emit `(0, 0)`); gaps are allowed, and
/// untokenized text such as inter-token whitespace measures 0 tokens).
/// A span's token count is the number of token pairs fully contained in
/// it, so the packing is additive and exact, with no callback anywhere:
/// the argument walk runs under the GIL (the standard extraction class,
/// O(tokens)), the text's codepoint length read O(1) from the `str`'s
/// own cached count (no per-call pre-detach text scan), then the whole
/// pack runs under one `py.detach` end to end.
///
/// Same contract, same validation, same return shape as
/// [`chunk_to_budget`] for every argument the two share (`max_tokens`,
/// `overlap`, empty text, the budget/coverage invariants); no counter
/// validation exists because there is no counter. `token_offsets`
/// entries must be `(start, end)` int pairs with
/// `0 <= start < end <= len(text)`, sorted and non-overlapping;
/// anything else raises `ValueError` before any packing runs.
// The same Option + text_signature-override shape as chunk_to_budget's
// `overlap` (see that function's comment).
#[pyfunction(signature = (text, token_offsets, *, max_tokens, overlap = None))]
#[pyo3(text_signature = "(text, token_offsets, *, max_tokens, overlap=0)")]
pub fn chunk_to_offsets(
    py: Python<'_>,
    #[pyo3(from_py_with = convert_str_arg)] text: Bound<'_, PyString>,
    token_offsets: Bound<'_, PyAny>,
    max_tokens: i64,
    overlap: Option<Bound<'_, PyAny>>,
) -> PyResult<Vec<(usize, usize)>> {
    // The spans are codepoint offsets (the chunk family's units), so the
    // range bound is the codepoint count, read O(1) from the `str`
    // object's own cached length (`PyString::code_point_len`): never a
    // per-call text walk under the GIL. Read before the UTF-8 borrow
    // below shadows the bound.
    let total = text.code_point_len()?;
    // The wrapper performed the same UTF-8 conversion as the former `&str`
    // parameter in this argument slot, before max_tokens' conversion.
    // Re-borrow the validated buffer and hold it across the detached pack.
    let text = text.to_str()?;
    let max_tokens = max_tokens_valid(max_tokens)?;
    let overlap_tokens = match &overlap {
        None => 0,
        Some(any) => resolve_overlap(any, max_tokens as i64)?,
    };
    // The same u32 offset-grid bound as the callback spelling above
    // (same grid, same silent-truncation hazard): refused loudly, and
    // cheap enough to check before the O(tokens) walk pays for it.
    if chunk_budget_impl::grid_overflow(text.len() as u64) {
        return Err(PyValueError::new_err(format!(
            "text is {} bytes, beyond the {}-byte offset grid \
             token-budget chunking resolves spans through; \
             split the text and pack the pieces",
            text.len(),
            u32::MAX
        )));
    }
    // The bounded manual walk (never size a Vec from a lying
    // `__len__`, never loop an unbounded iterator):
    // entries are pushed one at a time, so memory tracks the real
    // sequence, and a runaway iterable aborts at the cap instead of
    // hanging.
    const MAX_TOKEN_SPANS: usize = 1 << 26;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let iterator = token_offsets.try_iter().map_err(|err| {
        // The type is normalized (the existing arm's TypeError), the
        // original exception's text rides inline (the debuggability
        // rule: a caller iterable's own failure should name itself, not
        // vanish into a canned message).
        PyTypeError::new_err(format!(
            "token_offsets must be a sequence of (start, end) int pairs: {err}"
        ))
    })?;
    for (index, item) in iterator.enumerate() {
        if index >= MAX_TOKEN_SPANS {
            return Err(PyValueError::new_err(format!(
                "token_offsets has more than {MAX_TOKEN_SPANS} entries"
            )));
        }
        let item = item.map_err(|err| {
            // Same carry: the ValueError type normalized, the raising
            // iterator's own message kept.
            PyValueError::new_err(format!(
                "token_offsets must be a sequence of (start, end) int pairs: {err}"
            ))
        })?;
        let (start, end) = item.extract::<(i64, i64)>().map_err(|_| {
            PyValueError::new_err(
                "token_offsets must be a sequence of (start, end) int pairs, one per token",
            )
        })?;
        if start < 0 || end <= start || end > total as i64 {
            return Err(PyValueError::new_err(format!(
                "token_offsets entry ({start}, {end}) is out of bounds: \
                 each must satisfy 0 <= start < end <= {total}"
            )));
        }
        if let Some(&(prev_start, prev_end)) = spans.last()
            && start < prev_end as i64
        {
            return Err(PyValueError::new_err(format!(
                "token_offsets must be sorted and non-overlapping: \
                 ({prev_start}, {prev_end}) is followed by ({start}, {end})"
            )));
        }
        spans.push((start as usize, end as usize));
    }
    py.detach(|| chunk_budget_impl::chunk_to_offsets(text, &spans, max_tokens, overlap_tokens))
        .map_err(|err| match err {
            // The offsets measure is infallible; the core's error type
            // is shared with the callback spelling. This arm is
            // structural.
            BudgetError::Raised | BudgetError::Invalid(_) | BudgetError::WrongType(_) => {
                PyValueError::new_err(
                    "internal error: precomputed-offset packing cannot fail measurement",
                )
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yield_cadence_stays_above_the_switch_interval_with_a_two_millisecond_floor() {
        // Twice the interval, floor-clamped upward only: sub-floor intervals
        // keep the floor (no spin-yield on a microsecond switch interval) and
        // everything at or above it scales monotonically, uncapped at the top
        // so the invariant holds for every interval a caller can set.
        assert_eq!(
            yield_cadence(Duration::from_nanos(1)),
            Duration::from_millis(2)
        );
        assert_eq!(
            yield_cadence(Duration::from_millis(1)),
            Duration::from_millis(2)
        );
        // The interpreter default (5 ms) yields at heartbeat granularity.
        assert_eq!(
            yield_cadence(DEFAULT_SWITCH_INTERVAL),
            Duration::from_millis(10)
        );
        assert_eq!(
            yield_cadence(Duration::from_millis(50)),
            Duration::from_millis(100)
        );
        assert_eq!(
            yield_cadence(Duration::from_secs(2)),
            Duration::from_secs(4)
        );
    }

    #[test]
    fn yield_cadence_saturates_instead_of_panicking_on_a_huge_interval() {
        // Doubling an interval above half of `Duration::MAX` is where the
        // saturating multiply earns its keep: no interval can panic a
        // packing call.
        assert_eq!(
            yield_cadence(Duration::MAX / 2 + Duration::from_secs(1)),
            Duration::MAX
        );
    }

    #[test]
    fn word_bounds_detach_floor_keeps_tiny_sentences_inline() {
        // A small `max_tokens` re-cuts thousands of tiny sentences; those stay
        // inline (detaching them would churn `switch_number` for no release),
        // while a substantial pass releases the GIL.
        assert!(!word_bounds_detached(WORD_BOUNDS_DETACH_FLOOR - 1));
        assert!(word_bounds_detached(WORD_BOUNDS_DETACH_FLOOR));
    }
}

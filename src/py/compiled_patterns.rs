//! `tors.CompiledPatterns`: a pattern list compiled once, the
//! `re.compile()` answer to the per-call automaton build every free
//! search spelling pays.
//!
//! The cost being amortized: `find_patterns` / `find_patterns_iter` /
//! `count_matches` / `replace_many_masked` and multi-key `replace_many`
//! calls build an aho-corasick automaton (and the duplicate-id remap or
//! first-value map) from the pattern list on every call, linear in the total
//! pattern bytes (single-distinct-key `replace_many` skips the automaton
//! build and scans with `str::match_indices` directly). For a one-off call
//! that is
//! the right shape; for a pipeline that runs the same fixed vocabulary
//! (a redaction list, a terminology rewrite table) over many texts or
//! many times, the build is a fixed cost the work keeps re-paying for an
//! automaton it already had, and at a document scale with a large
//! vocabulary it can dominate the scan itself. `CompiledPatterns` builds
//! the automaton and the remaps once (the same build, the same engine
//! configuration, `search_impl::CompiledPatterns`), holds them behind one
//! `Arc`, and every call afterwards is the free function's scan classes
//! minus the build: the scans are the free functions' own
//! (`search_impl::scan_matches` / the count scan /
//! `scan_replace_with` / `scan_replace_masked`), driven over the held
//! automaton, so parity is by construction and is pinned by
//! tests/test_compiled_patterns.py re-running the free functions' own
//! batteries through a compiled fixture.
//!
//! Two of the compiled scans have no free-function twin: `contains` (the
//! membership question, which stops at the first match instead of collecting
//! them) and `find_overlapping` (every occurrence, the overlapping ones
//! included, over a `MatchKind::Standard` automaton built on first use and
//! reused after). Their contract and their oracles are in
//! `search_impl`'s module docs and in the owning test module.
//!
//! The `CompiledLemmaDict` discipline, carried over whole: the compiled
//! object is logically immutable once built (the only interior state is the
//! lazy overlapping automaton's thread-safe `OnceLock`), so sharing one
//! across many calls and threads is sound; and it is scoped
//! narrowly and explicitly opt-in, no silent identity-keyed cache inside
//! the pyo3 layer, because a caller mutating a list in place between
//! calls (same `id()`, different content) would then silently search a
//! stale vocabulary with no signal anything is wrong. The caller controls
//! exactly when a new one gets created, so there is no staleness
//! question to get wrong.
//!
//! The one contract the compiled replace spellings add, validated at
//! call time (values change per call; the automaton is the compiled
//! part): the `replacements` dict must key exactly the compiled pattern
//! set, every pattern paired with a value and no other keys. A key the
//! automaton cannot match could never be honored (the free function
//! would have built it in), and a pattern with no value could never be
//! spliced, so both directions are refused with a `ValueError` naming
//! them; in the default case-sensitive mode the exact set makes
//! `cp.replace_many(text, m) == tors.replace_many(text, m)` hold by
//! construction. The empty
//! compiled list accepts only the empty dict (and then answers the input
//! itself, the identity lane). Under a case-insensitive mode keys are
//! compared through their canonical form, so two spellings of one
//! pattern are one key; supplying both spellings is refused rather than
//! choosing between them by dict order. `replace_all` is the same splice
//! with one replacement for every compiled pattern, so it takes no dict
//! at all and pays none of that validation.

use std::borrow::Cow;
use std::sync::Arc;

use pyo3::exceptions::{PyMemoryError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};
use pyo3::{Py, PyAny};

use crate::EagerIter;
use crate::py::_borrow::{
    EmptyPolicy, UsizeFloor, borrow_dict_pairs, borrow_str_list, borrow_str_surrogate_safe,
    detached_try_transform_surrogate_safe, extract_optional_usize, quoted_names,
};
use crate::py::eager_iter_class;
use crate::search_impl;

/// The Python `case_fold` closed set, the spelling the constructor's refusal
/// renders through [`quoted_names`] and the stub's `KeyCaseFold` alias
/// advertises.
const CASE_FOLD_NAMES: [&str; 2] = ["ascii", "unicode"];

/// The `.kind` a caller checks on the overlapping scan's budget refusal, the
/// same tag `CompiledRegex`'s scan limit carries.
const KIND_MATCH_LIMIT_EXCEEDED: &str = "match_limit_exceeded";

/// `OverlapError`'s Python face: the overlapping automaton's build limit is a
/// `ValueError` (the free spellings' build-failure mapping), the bounded
/// scan's refusal past its match budget a `ValueError` tagged with
/// [`KIND_MATCH_LIMIT_EXCEEDED`], and a refused match-vector reservation a
/// catchable `MemoryError` (the crate's fallible-reservation convention, never
/// an abort).
fn overlap_into_pyerr(py: Python<'_>, err: search_impl::OverlapError) -> PyErr {
    let message = err.to_string();
    match err {
        search_impl::OverlapError::Build(_) => PyValueError::new_err(message),
        search_impl::OverlapError::MatchLimitExceeded { .. } => {
            let py_err = PyValueError::new_err(message);
            let _ = py_err.value(py).setattr("kind", KIND_MATCH_LIMIT_EXCEEDED);
            py_err
        }
        search_impl::OverlapError::ReservationRefused => PyMemoryError::new_err(message),
    }
}

/// `ReplaceError`'s Python face on `replace_all`: the output ceiling is a
/// `ValueError` (the replace family's mapping) and a refused output
/// reservation a catchable `MemoryError`, matching
/// `CompiledPatterns.find_overlapping`'s reservation mapping. The legacy
/// `replace_many*` spellings keep mapping every `ReplaceError` to
/// `ValueError`; only the uniform spelling adopts the crate's
/// fallible-reservation convention.
fn replace_all_into_pyerr(err: search_impl::ReplaceError) -> PyErr {
    let message = err.to_string();
    match err {
        search_impl::ReplaceError::ReservationRefused { .. } => PyMemoryError::new_err(message),
        search_impl::ReplaceError::Build(_)
        | search_impl::ReplaceError::OutputOverCeiling { .. }
        | search_impl::ReplaceError::MissingValue { .. }
        | search_impl::ReplaceError::Collision { .. } => PyValueError::new_err(message),
    }
}

eager_iter_class! {
    /// `CompiledPatterns.find_iter(text)`: the streaming spelling of the
    /// compiled find (`find_patterns_iter`'s design over a compiled
    /// fixture's matches: the whole scan under one detach at
    /// construction, one 3-tuple of ints per `__next__`,
    /// `__length_hint__` the remaining count), yielding the same
    /// `(start, end, pattern_index)` triples as `find`, in the same order
    /// (pinned to sequence-parity by the compiled gate battery).
    CompiledFindIter, (usize, usize, usize)
}

/// A pattern list compiled once. Logically immutable after construction:
/// only the lazy overlapping automaton is initialized through its
/// thread-safe `OnceLock`; the eager automaton and remaps are read-only.
/// Sharing one `Arc` across many calls and threads is therefore sound.
#[pyclass(name = "CompiledPatterns", frozen)]
pub struct CompiledPatterns {
    /// The compiled core: the automaton, the owned pattern strings, the
    /// find side's canonical-id remap, and the replace side's validation
    /// set (`search_impl::CompiledPatterns`), `Arc`-shared so every call
    /// is a refcount bump, not a rebuild.
    core: Arc<search_impl::CompiledPatterns>,
}

#[pymethods]
impl CompiledPatterns {
    /// `tors.CompiledPatterns(patterns, *, case_insensitive=False,
    /// case_fold="ascii", word_boundaries=False)`: compiles `patterns` (exactly
    /// a `list` of `str`, the `find_patterns` argument contract: a tuple or a
    /// non-`str` entry raises `TypeError`, an empty pattern string raises
    /// `ValueError("empty pattern")`, lone surrogates raise
    /// `UnicodeEncodeError` at the str-in boundary) once: the canonical
    /// deduplication, the automaton build, and the owned pattern copies,
    /// under one `py.detach`.
    ///
    /// `case_insensitive` and `case_fold` select the comparison mode: the
    /// historical case-sensitive matching by default, ASCII-only folding, or
    /// Unicode simple case folding. `case_fold="unicode"` without
    /// `case_insensitive=True` is refused (the Rust side cannot represent the
    /// state); the message mirrors `CompiledKeyMatcher`'s, without redaction's
    /// `.kind` attribute.
    ///
    /// `word_boundaries=True` matches only whole words — `(?<!\w)LITERAL(?!\w)`
    /// on the raw text, so `"C++"` matches in `"use C++ here"` but not in
    /// `"C++17"`. It composes with either folding mode.
    ///
    /// An empty list is legal and compiles to a zero-pattern fixture whose
    /// scans find nothing (the free spellings' own empty-list answer). A build
    /// failure on engine limits maps to a `ValueError` carrying the engine's
    /// message, the free functions' own mapping.
    #[new]
    #[pyo3(signature = (patterns, *, case_insensitive = false, case_fold = "ascii", word_boundaries = false))]
    fn new(
        py: Python<'_>,
        patterns: &Bound<'_, PyList>,
        case_insensitive: bool,
        case_fold: &str,
        word_boundaries: bool,
    ) -> PyResult<Self> {
        let case_matching = match (case_insensitive, case_fold) {
            (false, "unicode") => {
                return Err(PyValueError::new_err(
                    "case_fold=\"unicode\" requires case_insensitive=true",
                ));
            }
            (false, "ascii") => search_impl::PatternCaseMatching::Sensitive,
            (true, "ascii") => search_impl::PatternCaseMatching::AsciiInsensitive,
            (true, "unicode") => search_impl::PatternCaseMatching::UnicodeInsensitive,
            (_, other) => {
                return Err(PyValueError::new_err(format!(
                    "case_fold must be one of ({}), not {other:?}",
                    quoted_names(&CASE_FOLD_NAMES)
                )));
            }
        };
        // The shared pattern-list walk (`_borrow.rs`'s soundness story:
        // handles alive across the detach by construction), patterns
        // refused empty, then one detached build.
        let options = search_impl::CompiledPatternsOptions {
            case_matching,
            word_boundaries,
        };
        let core = borrow_str_list(patterns, EmptyPolicy::Refuse, |borrowed| {
            py.detach(|| search_impl::CompiledPatterns::build_with_options(borrowed, options))
                .map_err(|err| PyValueError::new_err(err.to_string()))
        })?;
        Ok(CompiledPatterns {
            core: Arc::new(core),
        })
    }

    /// The list's length, mirroring `len(patterns)` on the source list
    /// (duplicates and case-equivalent spellings included; the canonical
    /// automaton may hold fewer entries): a cheap sanity check that needs no
    /// scan. The `repr` below carries the same count.
    fn __len__(&self) -> usize {
        self.core.pattern_count()
    }

    fn __repr__(&self) -> String {
        let mut repr = format!("CompiledPatterns({} patterns", self.core.pattern_count());
        match self.core.case_matching() {
            search_impl::PatternCaseMatching::Sensitive => {}
            search_impl::PatternCaseMatching::AsciiInsensitive => {
                repr.push_str(", case_insensitive=True");
            }
            search_impl::PatternCaseMatching::UnicodeInsensitive => {
                repr.push_str(", case_insensitive=True, case_fold='unicode'");
            }
        }
        if self.core.word_boundaries() {
            repr.push_str(", word_boundaries=True");
        }
        repr.push(')');
        repr
    }

    /// `cp.contains(text)`: `bool(cp.find(text))`, the membership question
    /// answered by stopping at the first match instead of resolving and
    /// collecting them all (the earliest hit under the default options, the
    /// first boundary-valid candidate under `word_boundaries`). Argument
    /// contract: `find`'s text side exactly (exactly `str`; lone surrogates
    /// `UnicodeEncodeError`).
    ///
    /// GIL model: `find`'s minus the match marshalling: one `Arc`-clone, the
    /// whole scan under one `py.detach`, a `bool` out.
    fn contains(&self, py: Python<'_>, text: &str) -> PyResult<bool> {
        let core = self.core.clone();
        Ok(py.detach(|| core.contains(text)))
    }

    /// `cp.find(text)`: `find_patterns(patterns, text)`'s exact answer over
    /// the held automaton for the default options (the configured options
    /// apply on top): the same leftmost-longest, non-overlapping
    /// matches, the same Python `str` index offsets (the ASCII fast path and
    /// the folded/byte→char conversion passes alike), the same canonical
    /// first-index duplicate reporting. Argument contract:
    /// `find_patterns`' text side exactly (exactly `str`; lone surrogates
    /// `UnicodeEncodeError`).
    ///
    /// GIL model: the free function's classes minus the build: one
    /// `Arc`-clone of the compiled core (a refcount bump), the whole scan
    /// under one `py.detach`, then the O(matches) return marshalling, one
    /// 3-tuple of ints per match.
    fn find(&self, py: Python<'_>, text: &str) -> PyResult<Vec<(usize, usize, usize)>> {
        let core = self.core.clone();
        let matches = py.detach(|| core.find(text));
        Ok(matches
            .into_iter()
            .map(|m| (m.start, m.end, m.pattern))
            .collect())
    }

    /// `cp.find_overlapping(text, *, max_matches=None)`: every occurrence of
    /// every compiled pattern, the overlapping ones included, as
    /// `(start, end, pattern_index)` triples ascending by start, then end, then
    /// pattern index. `find`'s non-overlapping leftmost-longest answer cannot
    /// report them — `"aa"` occurs twice in `"aaa"` here and once there — and
    /// every `find` span does appear here at the same offsets. Canonical
    /// duplicates (and, under a case-insensitive mode, case-equivalent
    /// spellings) are one pattern, reported under its first list index, and the
    /// configured options (`case_insensitive`, `case_fold`, `word_boundaries`)
    /// all apply. An empty compiled list answers `[]` without building
    /// anything. Argument contract: `find`'s text side exactly.
    ///
    /// `max_matches` is the largest list the caller accepts: `None` (the
    /// default) is unbounded and answers exactly what the unbudgeted spelling
    /// answers, and any `0..=usize::MAX` answers exactly that list while the
    /// scan holds at most that many occurrences, refusing as soon as one more
    /// exists. It validates via the crate-wide `__index__` contract before the
    /// empty-list fast path and before the GIL is released: `None`, `int`, or
    /// an `__index__` int-like is accepted; `bool` (including as an
    /// `__index__` return value) and missing or non-`int` `__index__` raise
    /// `TypeError`; values `< 0` or `> usize::MAX` raise a plain `ValueError`
    /// (no `.kind`). Only then does it bound the scan.
    ///
    /// Failure mapping: the lazily built overlapping automaton's build limit is
    /// a `ValueError` (the free spellings' build-failure mapping), an exceeded
    /// `max_matches` a `ValueError` with `.kind == "match_limit_exceeded"`
    /// carrying the budget the caller gave, and a refused match-vector or
    /// Python tuple-vector reservation a catchable `MemoryError`, so an
    /// out-of-memory is an exception rather than an abort.
    ///
    /// GIL model: `find`'s exactly — the first call builds the overlapping
    /// automaton inside the same `py.detach`, so threads sharing one instance
    /// never hold the GIL for that build.
    #[pyo3(signature = (text, *, max_matches = None))]
    fn find_overlapping(
        &self,
        py: Python<'_>,
        text: &str,
        max_matches: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Vec<(usize, usize, usize)>> {
        // `text` is extracted strictly before this body runs, so a lone
        // surrogate wins over any `max_matches` fault. The budget is validated
        // here, before the core's empty-list fast path and before the detach.
        let max_matches =
            extract_optional_usize(max_matches, "max_matches", UsizeFloor::NonNegative)?;
        let core = self.core.clone();
        let matches = py
            .detach(|| match max_matches {
                Some(limit) => core.find_overlapping_bounded(text, limit),
                None => core.find_overlapping(text),
            })
            .map_err(|err| overlap_into_pyerr(py, err))?;
        // PyO3's tuple conversion needs its own dense vector. Reserve it
        // fallibly too: collecting directly would make this second match-list
        // allocation an abort path after the core's fallible vector succeeded.
        let mut tuples = Vec::new();
        tuples
            .try_reserve_exact(matches.len())
            .map_err(|_| overlap_into_pyerr(py, search_impl::OverlapError::ReservationRefused))?;
        tuples.extend(matches.into_iter().map(|m| (m.start, m.end, m.pattern)));
        Ok(tuples)
    }

    /// `cp.count(text)`: `count_matches(patterns, text)`'s exact answer for
    /// the default options (the configured options apply on top): the same
    /// scan, the matches counted without an O(matches) buffer, and a
    /// single int out. Unicode folding of non-ASCII text still needs its O(text)
    /// scratch copy. Argument contract: the text side of `find`'s.
    ///
    /// GIL model: one `Arc`-clone, the whole scan under one `py.detach`,
    /// a single int return.
    fn count(&self, py: Python<'_>, text: &str) -> PyResult<usize> {
        let core = self.core.clone();
        Ok(py.detach(|| core.count(text)))
    }

    /// `cp.find_iter(text)`: `find_patterns_iter(patterns, text)`'s exact
    /// sequence over the held automaton: the whole scan fills an internal
    /// buffer under one detach at construction, then one 3-tuple of ints
    /// per `__next__` (µs-scale GIL holds), `__length_hint__` the
    /// remaining count, the streaming answer to `find`'s O(matches)
    /// list-marshalling caveat.
    fn find_iter(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
    ) -> PyResult<Py<CompiledFindIter>> {
        let s = text.to_str()?;
        let core = self.core.clone();
        let items: Vec<(usize, usize, usize)> = py.detach(|| {
            core.find(s)
                .into_iter()
                .map(|m| (m.start, m.end, m.pattern))
                .collect()
        });
        Py::new(py, CompiledFindIter(EagerIter::new(py, text, items)))
    }

    /// `cp.replace_many(text, replacements)`: `tors.replace_many(text,
    /// replacements)`'s exact answer over the held automaton for the default
    /// options (the configured options apply on top), with the
    /// same leftmost-longest, non-overlapping, never-rescanned splice and
    /// the same identity contract (`cp.replace_many(s, m) is s` exactly
    /// when `== s`), plus the one compiled-side contract: `replacements`
    /// (exactly a `dict` of `str -> str`, the free function's argument
    /// contract) must key exactly the compiled pattern set, validated at
    /// call time (values change per call; the automaton is the compiled
    /// part): an unknown key or a pattern left without a value raises
    /// `ValueError` naming them; in the default mode the exact set makes
    /// the answer equal to the free function's by construction. Under a
    /// case-insensitive mode
    /// keys are canonicalised before validation and two distinct spellings of
    /// one pattern are refused (`ValueError`) rather than one value being
    /// dropped by dict order.
    ///
    /// GIL model: the free function's classes minus the build: one
    /// GIL-held dict walk (the standard str-in borrow class over keys and
    /// values), then validation + scan + splice under one `py.detach`,
    /// then either the identity return (zero marshalling) or the
    /// O(output) string marshalling.
    fn replace_many(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        replacements: Bound<'_, PyDict>,
    ) -> PyResult<Py<PyAny>> {
        // Surrogate-safe text boundary (1:1 U+FFFD neutralization), then the
        // shared dict walk (`_borrow.rs`'s soundness story: handles alive
        // across the detach by construction), empty keys refused.
        // Validation is plain Rust (no Python API), so it runs inside the
        // detach with the scan; its failure crosses as the message string,
        // the same currency a build failure uses, and becomes the
        // ValueError after the GIL is reacquired.
        let view = borrow_str_surrogate_safe(&text)?;
        let s = view.text();
        let core = self.core.clone();
        let out = borrow_dict_pairs(&replacements, |pairs| {
            // One pass: the pair walk's borrowed slice is resolved straight
            // into the canonical-id value table (no intermediate map, one
            // canonicalization per key), then validated + scanned under one
            // `py.detach`. Both refusal kinds cross as the message string,
            // the same currency a build failure uses, and become the
            // ValueError after the GIL is reacquired.
            py.detach(|| {
                core.replace_many_pairs(s, pairs)
                    .map_err(|err| err.message())
            })
            .map_err(PyValueError::new_err)
        })?;
        match out {
            Cow::Borrowed(_) if view.is_borrowed() => Ok(text.into_any().unbind()),
            Cow::Borrowed(_) => Ok(view.into_owned().into_pyobject(py)?.into_any().unbind()),
            Cow::Owned(out) => Ok(out.into_pyobject(py)?.into_any().unbind()),
        }
    }

    /// `cp.replace_all(text, replacement)`: the uniform replacement
    /// spelling, `replace_many` with one value for every compiled pattern.
    /// It applies the configured options (case matching, word boundaries)
    /// to the same leftmost-longest, non-overlapping, never-rescanned splice,
    /// and needs none of the per-call replacements-dict work: no walk, no key
    /// validation, no value table, just the one borrowed replacement for
    /// every automaton id.
    ///
    /// Argument contract: `text` is `replace_many`'s (exactly `str`, lone
    /// surrogates neutralized 1:1 to `U+FFFD`), and `replacement` is a strict
    /// `str` (a lone surrogate raises `UnicodeEncodeError`, the replacement
    /// values' contract). The identity contract is `replace_many`'s:
    /// `cp.replace_all(s, r) is s` exactly when `s` is surrogate-free and the
    /// answer equals `s`. Failure mapping: `ValueError` past the output
    /// ceiling, and `MemoryError` for a refused sub-ceiling output
    /// reservation (the fallible-reservation convention `find_overlapping`
    /// shares; the legacy `replace_many*` spellings keep their `ValueError`
    /// mapping).
    ///
    /// GIL model: `replace_many`'s minus the dict walk: one `Arc`-clone, the
    /// whole scan under one `py.detach`, then either the identity return
    /// (zero marshalling) or the O(output) string marshalling.
    fn replace_all(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        replacement: &str,
    ) -> PyResult<Py<PyAny>> {
        let core = self.core.clone();
        detached_try_transform_surrogate_safe(
            py,
            text,
            move |s, _nonprintable| core.replace_all(s, replacement),
            replace_all_into_pyerr,
        )
    }

    /// `cp.replace_many_masked(text, replacements, mask="*")`: the
    /// length-preserving spelling, `tors.replace_many_masked`'s exact
    /// answer over the held automaton: the same scan, each matched span
    /// replaced by the value truncated to the span's character count or
    /// padded with `mask`, so every pre-computed offset stays valid.
    /// `mask` must be exactly one character (`ValueError` otherwise, the
    /// free function's own refusal); the replacements contract and the
    /// identity contract are `cp.replace_many`'s exactly.
    ///
    /// GIL model: `cp.replace_many`'s classes exactly, with the mask
    /// validated under the GIL before the walk.
    #[pyo3(signature = (text, replacements, mask = "*"))]
    fn replace_many_masked(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        replacements: Bound<'_, PyDict>,
        mask: &str,
    ) -> PyResult<Py<PyAny>> {
        // Surrogate-safe text boundary, then the mask check (the free
        // function's own order: the mask is validated before any dict
        // handling).
        let view = borrow_str_surrogate_safe(&text)?;
        let s = view.text();
        let mut mask_char = mask.chars();
        let (Some(mask_char), None) = (mask_char.next(), mask_char.next()) else {
            return Err(PyValueError::new_err(
                "mask must be exactly one character (the length arithmetic requires it)",
            ));
        };
        let core = self.core.clone();
        let out = borrow_dict_pairs(&replacements, |pairs| {
            py.detach(|| {
                core.replace_many_masked_pairs(s, pairs, mask_char)
                    .map_err(|err| err.message())
            })
            .map_err(PyValueError::new_err)
        })?;
        match out {
            Cow::Borrowed(_) if view.is_borrowed() => Ok(text.into_any().unbind()),
            Cow::Borrowed(_) => Ok(view.into_owned().into_pyobject(py)?.into_any().unbind()),
            Cow::Owned(out) => Ok(out.into_pyobject(py)?.into_any().unbind()),
        }
    }
}

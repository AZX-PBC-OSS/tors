//! Multi-pattern substring search, the pure-Rust core of `tors.find_patterns`,
//! of its replacement sibling `replace_many` (below), and of the
//! count spelling `tors.count_matches` (below).
//!
//! Semantics: **leftmost-longest, non-overlapping**: aho-corasick's
//! `MatchKind::LeftmostLongest` (the engine's own words: "reports leftmost
//! matches; when there are multiple possible leftmost matches, the longest
//! match is chosen"). The scan proceeds left to right; at each position the
//! longest matching pattern wins regardless of its position in the list (not
//! regex-alternation leftmost-first priority); the scan resumes at the end of
//! each reported match, so matches never overlap and are emitted in strictly
//! increasing start order. Two distinct patterns can tie at a position only by
//! being byte-identical (both must equal the same text), so "longest" always
//! has a strict winner except for exact duplicates, and duplicates report
//! the first index they occupy in the list, made deterministic by a
//! canonical-id remap (below) that does not care which duplicate id the
//! automaton's internals hand back.
//!
//! The engine is `aho-corasick` 1.x (BurntSushi's Aho-Corasick automaton
//! inside Rust's own `regex` crate; dual `Unlicense OR MIT`, MIT elected, the
//! election recorded in docs/dependencies.md). The pure-Python
//! differential oracle and the golden battery live in
//! tests/test_find_patterns.py; their crate-side mirrors live below so the
//! two sides cannot drift independently.
//!
//! # Byte→char offset mapping
//!
//! The automaton runs on UTF-8 bytes, so `Match::start()`/`end()` are byte
//! offsets, but the API reports Python `str` indices (codepoints). Two
//! properties make the conversion exact and cheap:
//!
//! * Whole-pattern matches land on character boundaries by construction: a
//!   valid UTF-8 sequence cannot begin mid-character (its first byte is a
//!   lead byte, never a continuation byte), so a pattern occurrence in valid
//!   UTF-8 text starts at a char boundary, and the pattern's own bytes being
//!   valid UTF-8 make its end a boundary too. Every byte offset the
//!   conversion pass touches is therefore slice-safe by an invariant, not by
//!   a check.
//! * The matches are non-overlapping and ordered, so one boundary-aware
//!   forward pass converts them all: walk the gaps and spans between
//!   successive match boundaries with `str::chars().count()`, carrying a
//!   byte cursor and a char cursor; each byte of the text is visited at
//!   most once across the whole pass.
//!
//! The ASCII fast path: `text.is_ascii()` means every byte offset is a char
//! offset, so the automaton's offsets pass through unconverted and the whole
//! mapping pass is skipped (the one `is_ascii` scan replaces it; both are
//! single byte-oriented passes over the text). Non-ASCII patterns over ASCII
//! text never match and cannot disturb this; they simply contribute no
//! matches.
//!
//! # Case-insensitive matching
//!
//! [`CompiledPatterns`] optionally compares patterns under ASCII case folding
//! or Unicode simple case folding ([`PatternCaseMatching`]). Patterns are
//! canonicalised and deduplicated once at construction: ASCII lowercase for
//! the ASCII mode, `casefold_table::fold_char` for the Unicode mode,
//! identity for the default. The automaton is always built with its own ASCII
//! insensitivity on in those modes, so an ASCII haystack matches without
//! being folded at all.
//!
//! A non-ASCII haystack under Unicode folding is folded once. The fold maps
//! one scalar to one scalar, so character indices are preserved, but a scalar
//! can change UTF-8 width (`İ` 2 bytes -> `i` 1; `Ⱥ` 2 bytes -> `ⱥ` 3), so
//! the fold records a sparse `(folded_end, cumulative_raw_minus_folded)`
//! entry only for those scalars. Offsets from the folded haystack are mapped
//! back to the caller's raw bytes through that map: an empty map (the common
//! case for text whose folds keep every width) is the identity lookup, and a
//! populated one is a `partition_point` search. Replacements splice those raw
//! spans, and the masked spelling counts characters in the raw matched
//! substring.
//!
//! # Bounded automaton construction
//!
//! Aho-corasick's auto-selector builds a dense DFA for any vocabulary up to
//! 100 patterns, sized by the patterns' bytes: on long patterns that is a
//! multi-GB transition table. `build_automaton` attempts the auto/DFA path
//! only inside a small pattern-count and byte budget and pins the contiguous
//! NFA otherwise (falling back to the noncontiguous NFA on state-limit
//! failures). The free functions and [`CompiledPatterns`] share that builder,
//! so both spellings get the same throughput inside the budget and the same
//! bound outside it.
//!
//! # The replace core
//!
//! [`replace_many`] (below) applies this module's exact
//! search semantics to replacement: the same one-pass leftmost-longest scan,
//! with each match spliced out and its key's value emitted in its place, the
//! simultaneous-replace primitive that is to `str.replace` what
//! `find_patterns` is to `str.find`. Its full contract, including why it
//! needs no byte→char pass of its own, and the `Cow` identity contract on its
//! answer, is documented on the function.
//!
//! # The compiled spelling
//!
//! The free functions below generally build their automaton (and the
//! duplicate-id remap, and value tables) from the pattern list on every call
//! — the single-distinct-key `replace_many` fast path skips the automaton
//! build and runs `str::match_indices` directly, while multi-key calls and
//! `replace_many_masked` build the automaton per call:
//! the right shape for a one-off call, the wrong shape for a pipeline
//! that runs the same fixed vocabulary (a redaction list, a terminology
//! rewrite table) over many texts or many times, where the per-call build
//! is a fixed cost the work keeps re-paying for an automaton it already
//! had. [`CompiledPatterns`] is the `re.compile()` answer: build once,
//! hold the automaton and the remaps behind one `Arc`, and every scan
//! afterwards is the free function's scan classes minus the build (the
//! pyo3 wrapper `tors.CompiledPatterns` in `src/py/compiled_patterns.rs`
//! holds it; its gate is tests/test_compiled_patterns.py, which re-runs
//! the free functions' own batteries through a compiled fixture so the
//! two spellings cannot drift independently, plus the amortization story
//! pinned as construction + N calls vs N free calls at a document-scale
//! corpus).
//!
//! Pure Rust, no pyo3 types: the criterion bench (benches/search.rs) drives
//! this path directly; the pyo3 wrapper in `lib.rs` adds only the argument
//! borrows and the O(matches) return marshalling (see the crate GIL model
//! there).
//!
//! # Preconditions (enforced by the wrapper before this runs)
//!
//! The pattern list may be empty (answers empty, and building a zero-pattern
//! automaton is legal), but every entry must be non-empty: an empty pattern
//! would match at every position and has no leftmost-longest meaning. The
//! precondition is enforced in Rust (`build_leftmost` asserts it for every
//! automaton-backed entry path, and `replace_many` asserts it before entering
//! the single-key `str::match_indices` fast path), and the pyo3 wrapper refuses
//! it with `ValueError("empty pattern")` — the Python spelling of the same
//! refusal. The build itself can still fail on engine limits (a pattern longer
//! than the automaton's u32 span budget, or more patterns than its ID space),
//! hence the `Result`, mapped by the wrapper to a `ValueError` carrying the
//! engine's message; both are unreachable for any input a real caller can
//! build.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use aho_corasick::{AhoCorasickBuilder, AhoCorasickKind, MatchKind};

use crate::casefold_table;

/// Re-exported so the pyo3 layer (and any Rust caller of this module) can
/// name the engine's build-failure type: the pub `find_patterns` /
/// `count_matches` / `replace_many` cores return it.
pub use aho_corasick::BuildError;

/// One reported match: `(start, end, pattern_index)` in Python `str` index
/// (codepoint) units, `end` exclusive. The raw span equals the pattern in
/// sensitive mode and compares equal under the configured fold otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatternMatch {
    pub start: usize,
    pub end: usize,
    pub pattern: usize,
}

/// How [`CompiledPatterns`] compares patterns against text.
///
/// The three states are the whole space of the Rust API: Python's
/// `case_insensitive=False, case_fold="unicode"` combination is rejected at
/// the binding boundary because it is unrepresentable here.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PatternCaseMatching {
    /// Exact, case-sensitive matching (the historical behaviour).
    #[default]
    Sensitive,
    /// ASCII letters compare case-insensitively; every other scalar compares
    /// exactly.
    AsciiInsensitive,
    /// Scalar-wise Unicode simple case folding (UCD `C+S` plus the
    /// `U+0130`/`U+0131` tailoring), ASCII fast path without folding the
    /// haystack.
    UnicodeInsensitive,
}

/// [`CompiledPatterns::build_with_options`]'s configuration. Start from
/// [`CompiledPatternsOptions::default`] (case-sensitive) and assign the
/// fields to change.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompiledPatternsOptions {
    pub case_matching: PatternCaseMatching,
}

/// [`CompiledPatterns::build_with_options`]'s failure set: the empty-pattern
/// precondition and the engine's own build limits. The pyo3 wrapper maps both
/// to `ValueError`; the panic-free spelling exists for Rust callers and for
/// the binding, while [`CompiledPatterns::build`] keeps its historical
/// empty-pattern panic.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum PatternBuildError {
    /// A pattern was the empty string (it would match at every position).
    EmptyPattern,
    /// The automaton build hit an engine limit.
    Build(BuildError),
}

impl std::fmt::Display for PatternBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PatternBuildError::EmptyPattern => write!(f, "empty pattern"),
            PatternBuildError::Build(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PatternBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PatternBuildError::EmptyPattern => None,
            PatternBuildError::Build(err) => Some(err),
        }
    }
}

impl From<BuildError> for PatternBuildError {
    fn from(err: BuildError) -> Self {
        PatternBuildError::Build(err)
    }
}

/// One pattern's canonical form under a [`PatternCaseMatching`]: the bytes
/// the automaton actually matches, and the key two spelled-equivalent
/// patterns collapse to at compile time.
fn canonical_pattern(pattern: &str, case_matching: PatternCaseMatching) -> Cow<'_, str> {
    match case_matching {
        PatternCaseMatching::Sensitive => Cow::Borrowed(pattern),
        PatternCaseMatching::AsciiInsensitive => Cow::Owned(pattern.to_ascii_lowercase()),
        PatternCaseMatching::UnicodeInsensitive if pattern.is_ascii() => {
            Cow::Owned(pattern.to_ascii_lowercase())
        }
        PatternCaseMatching::UnicodeInsensitive => {
            Cow::Owned(pattern.chars().map(casefold_table::fold_char).collect())
        }
    }
}

/// The canonical pattern set: one [`String`] per distinct canonical form in
/// first-occurrence order (the automaton's id space), the first original list
/// index each canonical form came from (the id a find reports), and the
/// canonical-to-id index the replace side resolves call-time keys through.
struct CanonicalPatterns {
    unique: Vec<String>,
    first_original: Vec<usize>,
    index: HashMap<String, usize>,
}

/// Compile-time canonical deduplication: two patterns spelled identically
/// (or, under a case-insensitive mode, spelled equivalently) become one
/// automaton pattern, and every id reports the first original index it
/// occupied. Collapsing before the build is what keeps a vocabulary full of
/// case variants from paying for one automaton state per spelling.
fn canonicalize(patterns: &[&str], case_matching: PatternCaseMatching) -> CanonicalPatterns {
    let mut unique: Vec<String> = Vec::with_capacity(patterns.len());
    let mut first_original: Vec<usize> = Vec::with_capacity(patterns.len());
    let mut index: HashMap<String, usize> = HashMap::with_capacity(patterns.len());
    for (original, pattern) in patterns.iter().enumerate() {
        let canonical = canonical_pattern(pattern, case_matching).into_owned();
        match index.entry(canonical) {
            Entry::Occupied(_) => {}
            Entry::Vacant(slot) => {
                unique.push(slot.key().clone());
                first_original.push(original);
                slot.insert(unique.len() - 1);
            }
        }
    }
    CanonicalPatterns {
        unique,
        first_original,
        index,
    }
}

/// The haystack as the automaton sees it, plus the map back to the caller's
/// text.
///
/// `Sensitive` and `AsciiInsensitive` scan the caller's text directly: the
/// automaton's own ASCII insensitivity handles the latter, so neither ever
/// allocates a folded copy. `UnicodeInsensitive` folds a non-ASCII haystack
/// once (a scalar-for-scalar fold, so character indices are unchanged) and
/// records a sparse `(folded_end, cumulative_raw_minus_folded)` entry only for
/// the scalars whose UTF-8 width actually changes. That sparse map is what
/// lets a folded byte offset be mapped back to the caller's raw byte offset
/// without a per-byte side table; text whose folds keep every scalar's width
/// leaves it empty and takes the identity lookup.
struct Haystack<'a> {
    raw: &'a str,
    folded: Option<String>,
    deltas: Vec<(usize, isize)>,
}

impl<'a> Haystack<'a> {
    fn new(raw: &'a str, case_matching: PatternCaseMatching) -> Self {
        if case_matching != PatternCaseMatching::UnicodeInsensitive || raw.is_ascii() {
            return Self {
                raw,
                folded: None,
                deltas: Vec::new(),
            };
        }
        let mut folded = String::with_capacity(raw.len());
        let mut deltas: Vec<(usize, isize)> = Vec::new();
        let mut raw_bytes = 0usize;
        for c in raw.chars() {
            let folded_c = casefold_table::fold_char(c);
            folded.push(folded_c);
            raw_bytes += c.len_utf8();
            if folded_c.len_utf8() != c.len_utf8() {
                deltas.push((folded.len(), raw_bytes as isize - folded.len() as isize));
            }
        }
        Self {
            raw,
            folded: Some(folded),
            deltas,
        }
    }

    /// The bytes the automaton scans: the fold when one was taken, the raw
    /// text otherwise.
    fn scanned(&self) -> &str {
        self.folded.as_deref().unwrap_or(self.raw)
    }

    /// Map a byte offset in [`Haystack::scanned`] back to the raw byte offset
    /// it covers. Match boundaries are character boundaries on both sides by
    /// construction (a fold maps whole scalars), so every call here is a
    /// boundary map, not a mid-character guess.
    fn raw_offset(&self, scanned_offset: usize) -> usize {
        if self.deltas.is_empty() {
            return scanned_offset;
        }
        let after = self
            .deltas
            .partition_point(|&(folded_end, _)| folded_end <= scanned_offset);
        let delta = after.checked_sub(1).map_or(0, |index| self.deltas[index].1);
        scanned_offset
            .checked_add_signed(delta)
            .expect("a fold delta is bounded by the text length, so raw offsets cannot overflow")
    }
}

/// The bounded-DFA heuristic's pattern-count cap: a candidate automaton may
/// only ask the engine's auto-selector for a dense DFA when it has at most
/// this many (canonical) patterns...
const DFA_PATTERN_CAP: usize = 100;

/// ...and at most this many bytes across them. Together the caps bound the
/// DFA's transition table (`states ~ canonical_bytes + 1`, every state a
/// 256-entry `u32` row), so the auto-selected DFA stays a few megabytes.
/// Past either cap the auto-selector would still build a DFA, whose table can
/// reach multiple gigabytes on long patterns: the reason this module pins the
/// kind explicitly instead of trusting the default heuristic.
const DFA_TOTAL_BYTES_CAP: usize = 4096;

/// The one automaton builder every spelling in this module drives. Shared by
/// the free functions' per-call build (`build_leftmost`) and by
/// [`CompiledPatterns`]'s one-time build, so the two spellings drive the
/// identical engine configuration and the identical bounded-DFA policy by
/// construction.
///
/// The engine's auto-selector (`kind(None)`) builds the fastest automaton for
/// the given vocabulary, which is a dense DFA for small pattern sets. That is
/// the right trade inside the caps above and a memory bomb outside them, so
/// past the caps the contiguous NFA is chosen explicitly; if constructing it
/// fails on a state-representation limit (and likewise if a small DFA
/// construction fails), construction falls through to the noncontiguous NFA,
/// the engine's own last-resort representation.
fn build_automaton(
    patterns: &[&str],
    match_kind: MatchKind,
    ascii_case_insensitive: bool,
) -> Result<aho_corasick::AhoCorasick, BuildError> {
    let total_bytes: usize = patterns.iter().map(|pattern| pattern.len()).sum();
    let mut builder = AhoCorasickBuilder::new();
    builder
        .match_kind(match_kind)
        .ascii_case_insensitive(ascii_case_insensitive);
    if patterns.len() <= DFA_PATTERN_CAP
        && total_bytes <= DFA_TOTAL_BYTES_CAP
        && let Ok(automaton) = builder.kind(None).build(patterns)
    {
        return Ok(automaton);
    }
    if let Ok(automaton) = builder
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(patterns)
    {
        return Ok(automaton);
    }
    builder
        .kind(Some(AhoCorasickKind::NoncontiguousNFA))
        .build(patterns)
}

/// The one leftmost-longest automaton the free functions drive (see the
/// module docs for the semantics), built through the shared bounded builder.
fn build_leftmost(patterns: &[&str]) -> Result<aho_corasick::AhoCorasick, BuildError> {
    // The module docs' non-empty-pattern precondition, enforced HERE — the
    // single choke point every free entry path (the find / count / replace /
    // masked-replace spellings) shares — mirroring
    // `scan_impl::find_unescaped`'s own assert. The pyo3 wrapper's
    // `ValueError("empty pattern")` is the Python spelling of this refusal;
    // a direct Rust caller handing an empty pattern over now panics named
    // instead of matching at every position.
    for pattern in patterns {
        assert!(!pattern.is_empty(), "empty pattern");
    }
    build_automaton(patterns, MatchKind::LeftmostLongest, false)
}

/// The canonical-id remap of the find side: one slot per pattern (indexed
/// by automaton id, which is the pattern's position in the list the
/// automaton was built over), holding the first list index that pattern
/// string occupies. For duplicates (and only duplicates can tie, see the
/// module docs), a match reports the first index, and the remap makes
/// that deterministic regardless of which duplicate id the automaton's
/// internals hand back.
fn first_id_remap(patterns: &[&str]) -> Vec<usize> {
    let mut first_id: Vec<usize> = Vec::with_capacity(patterns.len());
    let mut seen: HashMap<&str, usize> = HashMap::with_capacity(patterns.len());
    for (idx, pattern) in patterns.iter().enumerate() {
        first_id.push(*seen.entry(*pattern).or_insert(idx));
    }
    first_id
}

/// The replace side's values in the automaton's id space. Slot `i` carries
/// the value of the pair whose key first occurs at list index `i`; a
/// duplicate's slot repeats the first pair's value (the first-pair-wins rule
/// `first_id_remap` encodes), so the splice reaches a match's value by one
/// slice index with no hashing and no remap per match.
fn first_values_by_id<'a>(
    replacements: &'a [(&'a str, &'a str)],
    first_id: &[usize],
) -> Vec<&'a str> {
    let mut values = vec![""; first_id.len()];
    for (idx, (_key, value)) in replacements.iter().enumerate() {
        values[idx] = if first_id[idx] == idx {
            *value
        } else {
            values[first_id[idx]]
        };
    }
    values
}

/// The shared scan of the find side: the automaton's matches over the
/// haystack, with each match's raw byte span converted to Python `str`
/// indices. Driven identically by the free spelling (a fresh automaton per
/// call, the identity [`Haystack`]) and the compiled one ([`CompiledPatterns`]:
/// the automaton and the option-aware haystack built once per call).
fn scan_matches(
    ac: &aho_corasick::AhoCorasick,
    first_original: &[usize],
    haystack: &Haystack<'_>,
) -> Vec<PatternMatch> {
    let mut matches = Vec::new();
    if haystack.raw.is_ascii() {
        // Fast path: the haystack was never folded and every byte offset is a
        // char offset; nothing to map or convert.
        for m in ac.find_iter(haystack.scanned()) {
            matches.push(PatternMatch {
                start: m.start(),
                end: m.end(),
                pattern: first_original[m.pattern().as_usize()],
            });
        }
    } else {
        // One boundary-aware pass: gaps and spans between successive raw match
        // boundaries partition the text, so the char counts below visit each
        // byte at most once in total. Both cursors sit on char boundaries at
        // every step (0 initially, then each match's mapped raw end; the
        // module docs' construction and the scalar-for-scalar fold both keep
        // match boundaries on character boundaries).
        let raw = haystack.raw;
        let mut byte_cursor = 0;
        let mut char_cursor = 0;
        for m in ac.find_iter(haystack.scanned()) {
            let start = haystack.raw_offset(m.start());
            let end = haystack.raw_offset(m.end());
            char_cursor += raw[byte_cursor..start].chars().count();
            let char_start = char_cursor;
            char_cursor += raw[start..end].chars().count();
            matches.push(PatternMatch {
                start: char_start,
                end: char_cursor,
                pattern: first_original[m.pattern().as_usize()],
            });
            byte_cursor = end;
        }
    }
    matches
}

/// The leftmost-longest, non-overlapping matches of `patterns` in `text`, in
/// Python `str` index units, in increasing start order; the full contract is
/// the module docs above.
pub fn find_patterns(patterns: &[&str], text: &str) -> Result<Vec<PatternMatch>, BuildError> {
    let ac = build_leftmost(patterns)?;
    let first_id = first_id_remap(patterns);
    Ok(scan_matches(
        &ac,
        &first_id,
        &Haystack::new(text, PatternCaseMatching::Sensitive),
    ))
}

/// The number of leftmost-longest, non-overlapping matches of `patterns`
/// in `text`, the count spelling of [`find_patterns`]: the same one
/// automaton over the patterns (`MatchKind::LeftmostLongest`), the same
/// `find_iter(text)` scan (left to right, resume at each match's end),
/// with the matches counted instead of collected.
///
/// Why its own spelling: counting is the common question ("how many
/// occurrences?"), and the list spelling answers it only by materializing
/// the full answer first: a dense corpus fills a `Vec<PatternMatch>` at
/// ~2.5 bytes of match record per input byte (the 100 MiB dense-corpus
/// case fills a ~250 MiB vector today) just to have its `.len()` taken.
/// `find_iter(text).count()` answers the same number in O(1) memory: the
/// automaton and the scan are shared, the per-match record is never
/// built.
///
/// # No offset mapping
///
/// Counting is offset-free: the number of matches does not depend on the
/// units the offsets would be reported in, so the byte→char conversion
/// pass of [`find_patterns`] (and the `is_ascii` fast-path decision that
/// gates it) is pure waste here and simply does not run; the automaton's
/// byte offsets are never even read.
///
/// # Duplicates
///
/// No canonical-id remap, and why: duplicates are the only patterns that
/// can tie at a position, and they tie only by being byte-identical:
/// whichever duplicate id the automaton reports, the span it reports is
/// the same text span, the scan consumes that span exactly once, and the
/// count therefore cannot see which id won. `find_patterns` remaps ids to
/// make its answer deterministic; a count has no ids in its answer to be
/// non-deterministic about.
///
/// # Preconditions (enforced by the pyo3 wrapper before this runs)
///
/// The same ones as [`find_patterns`]: the pattern list may be empty (a
/// zero-pattern automaton is legal and finds nothing, so the answer is 0),
/// and every entry must be non-empty; the wrapper refuses an empty pattern
/// with `ValueError("empty pattern")`. The build itself can still fail on
/// engine limits (a pattern longer than the automaton's u32 span budget,
/// or more patterns than its ID space), hence the `Result`, mapped by
/// the wrapper to a `ValueError` carrying the engine's message; both are
/// unreachable for any input a real caller can build.
///
/// # Invariant
///
/// `count_matches(patterns, text)? ==
/// find_patterns(patterns, text)?.len()` for every legal input: the two
/// spellings drive the identical scan, so a disagreement is a bug, not a
/// tolerance; pinned over the golden battery and the tiny-alphabet
/// exhaustive sweep by the tests below.
pub fn count_matches(patterns: &[&str], text: &str) -> Result<usize, BuildError> {
    let ac = build_leftmost(patterns)?;
    // The same find_iter scan find_patterns drives; `.count()` consumes
    // each match as it is yielded, so no match record ever exists.
    Ok(ac.find_iter(text).count())
}

/// The simultaneous-replace primitive: `text` with every occurrence of any
/// key in `replacements` spliced out and that key's value emitted in its
/// place. It applies [`find_patterns`]'s exact search semantics (one automaton over
/// the keys, `MatchKind::LeftmostLongest`, scan left to right, resume at
/// each match's end) with the matched span replaced instead of reported.
///
/// This is the multi-key `str.replace` CPython lacks: chained `str.replace`
/// calls are one whole-text pass per key, and each pass rescans the previous
/// pass's output, so earlier replacements can expose later keys to text they
/// were never meant to see. A `re.sub` alternation is leftmost-first instead
/// (the alternation's order decides between same-start candidates, not their
/// lengths) and rescans its own output through the callback. This function
/// does neither: a longer key beats a shorter one at the same position
/// regardless of slice order, matches never overlap (the scan resumes at the
/// match end), and the output is never re-scanned. One pass over the input
/// decides every splice, so a value that itself contains a key does not
/// cascade. The canonical
/// self-feeding case: `{"&": "&amp;"}` over `"&amp;"` answers
/// `"&amp;amp;"`, not an ever-growing `"&amp;amp;amp;"`.
///
/// # Identity-return contract
///
/// The crate's `Cow` identity convention, complete form: when no key matches, the answer is
/// `Cow::Borrowed(text)` and nothing is allocated; and after the output is
/// built, a final `out == text` comparison (one O(text) pass) catches every
/// replacement whose net effect is the identity: a value equal to its key
/// (`{"a": "a"}`), or splices that mutually cancel (`{"b": "", "a": "ba"}`
/// over `"ba"` deletes the `b` and regrows it inside the `a`), and returns
/// `Cow::Borrowed(text)` for those too. The caller-visible contract is
/// therefore exact: `replace_many(s, m)` is `s` (borrowed, the same bytes)
/// exactly when `replace_many(s, m) == s`.
///
/// # Duplicates
///
/// A dict cannot produce duplicate keys, but the slice spelling can. The
/// first occurrence of a duplicated key wins, for the automaton id and the
/// value alike: `first_id_remap` maps each automaton id to its first list
/// index in a dense `Vec<usize>`, and `first_values_by_id` fills a dense
/// `Vec<&str>` in automaton-id space (a duplicate's slot repeats the first
/// pair's value), so per-match lookup is one slice index with no hashing
/// during the scan. When all entries share a single distinct key,
/// `replace_many` skips the automaton altogether and scans directly with
/// `str::match_indices` on that key and its first value.
///
/// # No offset mapping
///
/// Unlike [`find_patterns`] there is no byte→char pass here: match byte
/// offsets only ever slice `text` at match boundaries, which the module
/// docs' construction already guarantees are character boundaries. They are
/// never reported to a caller, so there is nothing to convert. The output is
/// spliced strings, not reported offsets.
///
/// # Preconditions (enforced by the pyo3 wrapper before this runs)
///
/// Every key must be non-empty: an empty key would match at every position
/// and has no leftmost-longest meaning; the wrapper refuses it. Keys and
/// values are Python `str` objects borrowed to `&str` (UTF-8 by the borrow,
/// so the splices below cannot panic on slicing). The map may be empty: no
/// key exists, nothing matches, and the input comes back borrowed. For
/// multi-key maps, the automaton build itself can still fail on engine limits
/// (a key longer than the automaton's u32 span budget, or more keys than its
/// ID space), hence the `Result`, mapped by the wrapper to a `ValueError`
/// carrying the engine's message; unreachable for any input a real caller can
/// build.
///
/// # Complexity
///
/// Single distinct key: two O(text) `str::match_indices` passes (sizing count,
/// then splice) + O(output) splice (no automaton build). Multiple distinct
/// keys: one automaton build O(total key bytes) + one sizing scan O(text) +
/// one splice pass O(text + output): linear in everything it touches.
pub fn replace_many<'a>(
    text: &'a str,
    replacements: &[(&str, &str)],
) -> Result<Cow<'a, str>, ReplaceError> {
    let Some(&(first_key, first_value)) = replacements.first() else {
        return Ok(Cow::Borrowed(text));
    };
    if replacements.iter().all(|(key, _)| *key == first_key) {
        assert!(!first_key.is_empty(), "empty pattern");
        return scan_replace_single(text, first_key, first_value);
    }
    let keys: Vec<&str> = replacements.iter().map(|(key, _)| *key).collect();
    let ac = build_leftmost(&keys)?;
    let first_id = first_id_remap(&keys);
    let values = first_values_by_id(replacements, &first_id);
    scan_replace(
        &ac,
        &values,
        text,
        &Haystack::new(text, PatternCaseMatching::Sensitive),
    )
}

/// The replace family's failure set, mapped by the pyo3 wrappers to a
/// catchable `ValueError` (each variant's `Display` is the message):
///
/// * [`ReplaceError::Build`]: the automaton build hit an engine limit
///   (the pre-ceiling failure, unchanged).
/// * [`ReplaceError::OutputOverCeiling`]: the spliced output's byte size,
///   computed before anything is allocated (saturating arithmetic over
///   the match spans), exceeds [`MAX_OUTPUT_BYTES`]. Without this ceiling,
///   `"a"*1000` with `{"a": "y"*40_000_000}` would attempt a ~40 GB
///   allocation and abort on constrained hosts.
/// * [`ReplaceError::ReservationRefused`]: the allocator refused a
///   SUB-ceiling reservation (`try_reserve`, not `with_capacity`, so the
///   refusal is this catchable error, never an abort).
/// * [`ReplaceError::MissingValue`]: a caller invoked a compiled replace
///   method with a `values` map missing an entry for a compiled pattern key.
/// * [`ReplaceError::Collision`]: a case-insensitive compiled replace call
///   supplied two distinct keys for the same canonical pattern (they fold
///   together), so no value could be chosen without silently dropping the
///   other.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReplaceError {
    /// The automaton build failed on an engine limit.
    Build(BuildError),
    /// The computed output size is over [`MAX_OUTPUT_BYTES`].
    OutputOverCeiling { requested: usize },
    /// The allocator refused the output reservation (under the ceiling).
    ReservationRefused { requested: usize },
    /// A compiled pattern key had no entry in the call-time replacement map.
    MissingValue { pattern: String },
    /// Two distinct call-time replacement keys fold to one compiled pattern.
    Collision {
        pattern: String,
        first: String,
        second: String,
    },
}

impl std::fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplaceError::Build(err) => write!(f, "{err}"),
            ReplaceError::OutputOverCeiling { requested } => write!(
                f,
                "replace_many output would be {requested} bytes: refusing an output \
                 above the {}-byte ceiling (docs/api.md); split the call or shorten \
                 the replacement values",
                MAX_OUTPUT_BYTES
            ),
            ReplaceError::ReservationRefused { requested } => write!(
                f,
                "replace_many could not reserve {requested} bytes for the output \
                 (the allocator refused a reservation under the ceiling)"
            ),
            ReplaceError::MissingValue { pattern } => {
                write!(
                    f,
                    "missing replacement value for compiled pattern {pattern:?}"
                )
            }
            ReplaceError::Collision {
                pattern,
                first,
                second,
            } => write!(
                f,
                "replacements give more than one value for compiled pattern {pattern:?}: \
                 keys {first:?} and {second:?} compare equal under the configured \
                 case matching; supply exactly one key per compiled pattern"
            ),
        }
    }
}

impl std::error::Error for ReplaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ReplaceError::Build(err) => Some(err),
            ReplaceError::OutputOverCeiling { .. }
            | ReplaceError::ReservationRefused { .. }
            | ReplaceError::MissingValue { .. }
            | ReplaceError::Collision { .. } => None,
        }
    }
}

impl From<BuildError> for ReplaceError {
    fn from(err: BuildError) -> Self {
        ReplaceError::Build(err)
    }
}

/// The replace output's byte ceiling: both the single-key fast path
/// (`scan_replace_single`) and the multi-key automaton path (`scan_replace`)
/// compute the spliced output's byte size first and route through
/// `splice_bounded`, refusing over this ceiling with a catchable `ValueError`
/// ([`ReplaceError::OutputOverCeiling`]) and bounding short-key-huge-value
/// amplification (`"a"*1000` with a 40 MB value would otherwise request
/// ~40 GB in one allocation). The value is the documents layer's own byte
/// contract (`DEFAULT_ANYDOC_INPUT_LIMIT`, 32 MiB, src/documents_impl.rs):
/// the largest input this crate documentarily handles, adopted here for the
/// largest output it will build — one convention for "how many bytes is one
/// tors object", not a new number to reason about. The unit is UTF-8 BYTES
/// (the scan and the splice run on the text's UTF-8 buffer; the documented
/// ceiling in docs/api.md is the same unit). Deliberately a hard, documented
/// constant rather than configurable: the honest contract a caller can plan
/// around (a hard ceiling rejects a legitimately huge-but-wanted replace, so
/// it is named, documented, and surfaced with the refused size in the error).
///
/// The masked spelling needs NO ceiling and has none: it is
/// length-preserving in CHARACTERS (`replace_many_masked`'s length proof —
/// every span is replaced by exactly its own character count, so the
/// output's character size is the input's), and its byte size is bounded
/// though not preserved: `bytes_out <= 4 * chars_in` (every output
/// character is at most 4 UTF-8 bytes, the truncation branch spending the
/// whole budget — one 4-byte value character per 1-byte span), so a short
/// key cannot amplify a bounded input into an unbounded output; the
/// per-match time bound is the only other resource the masked splice
/// consumes.
pub const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Enforce [`MAX_OUTPUT_BYTES`], reserve an exact output buffer via
/// `try_reserve`, splice `(start, end, replacement)` spans over `text`, and
/// preserve the `Cow::Borrowed` identity-return contract.
fn splice_bounded<'a, 'v>(
    text: &'a str,
    out_len: usize,
    spans: impl Iterator<Item = (usize, usize, &'v str)>,
) -> Result<Cow<'a, str>, ReplaceError> {
    if out_len > MAX_OUTPUT_BYTES {
        return Err(ReplaceError::OutputOverCeiling { requested: out_len });
    }
    let mut out = String::new();
    out.try_reserve(out_len)
        .map_err(|_| ReplaceError::ReservationRefused { requested: out_len })?;
    let mut last = 0usize;
    for (start, end, value) in spans {
        out.push_str(&text[last..start]);
        out.push_str(value);
        last = end;
    }
    out.push_str(&text[last..]);
    debug_assert_eq!(out.len(), out_len);
    if out == text {
        return Ok(Cow::Borrowed(text));
    }
    Ok(Cow::Owned(out))
}

/// Replace one distinct key through the standard library's single-pattern
/// matcher (`str::match_indices`), using O(1) closed-form length arithmetic
/// and delegating ceiling enforcement, `try_reserve`, splicing, and identity
/// return to [`splice_bounded`].
fn scan_replace_single<'a>(
    text: &'a str,
    key: &str,
    value: &str,
) -> Result<Cow<'a, str>, ReplaceError> {
    let matches = text.match_indices(key).count();
    if matches == 0 {
        return Ok(Cow::Borrowed(text));
    }
    let out_len = if value.len() >= key.len() {
        text.len()
            .saturating_add(matches.saturating_mul(value.len() - key.len()))
    } else {
        text.len()
            .saturating_sub(matches.saturating_mul(key.len() - value.len()))
    };
    splice_bounded(
        text,
        out_len,
        text.match_indices(key)
            .map(|(start, _)| (start, start + key.len(), value)),
    )
}

/// The shared multi-pattern splice: [`replace_many`]'s scan over a built
/// automaton, its canonical first-index remap, and the dense `Vec` value
/// table indexed through that remap. Driven identically by the free spelling
/// and the compiled one, with first-pair-wins duplicates and the
/// identity-return contract (the `Cow` convention) intact on both lanes.
///
/// Bounded output: Pass 1 computes the output's byte size with saturating
/// arithmetic (gap bytes plus value bytes plus the tail), returning borrowed
/// early when nothing matches; Pass 2 delegates ceiling enforcement
/// ([`MAX_OUTPUT_BYTES`]), `try_reserve` allocation, splicing, and the
/// `out == text` identity check to [`splice_bounded`]. An output OVER the
/// ceiling raises even when its net effect would be the identity — the
/// documented price of the ceiling (docs/api.md).
fn scan_replace<'a>(
    ac: &aho_corasick::AhoCorasick,
    values: &[&str],
    text: &'a str,
    haystack: &Haystack<'_>,
) -> Result<Cow<'a, str>, ReplaceError> {
    // Pass 1: the output size, saturating — a match count times a value
    // length cannot be allowed to wrap. Spans are the caller's raw byte
    // offsets, mapped back from the automaton's haystack; `values` is indexed
    // by automaton pattern id.
    let mut out_len: usize = 0;
    let mut last = 0usize;
    let mut matched = false;
    for m in ac.find_iter(haystack.scanned()) {
        matched = true;
        let start = haystack.raw_offset(m.start());
        out_len = out_len.saturating_add(start - last);
        out_len = out_len.saturating_add(values[m.pattern().as_usize()].len());
        last = haystack.raw_offset(m.end());
    }
    if !matched {
        return Ok(Cow::Borrowed(text));
    }
    out_len = out_len.saturating_add(text.len() - last);
    splice_bounded(
        text,
        out_len,
        ac.find_iter(haystack.scanned()).map(|m| {
            (
                haystack.raw_offset(m.start()),
                haystack.raw_offset(m.end()),
                values[m.pattern().as_usize()],
            )
        }),
    )
}

/// The length-preserving redaction spelling of [`replace_many`]: the same
/// one-automaton leftmost-longest, non-overlapping, never-rescanned scan
/// (the shared `build_leftmost` automaton, the same `find_iter(text)` walk,
/// resume at each match's end, first-duplicate-wins value lookup), but each
/// matched span is replaced by a masked value of exactly the span's
/// character count, and every non-matching span passes through untouched in
/// place, so `out.chars().count() == text.chars().count()`, always.
///
/// Why this spelling exists: when text is redacted for logs, training
/// corpora, or PII pipelines, every downstream offset computed before the
/// redaction (`find_patterns` spans, word/sentence bound indices, diff
/// opcodes) must still be valid on the redacted output. `replace_many`
/// breaks that the moment any value's character length differs from its
/// key's (a splice shifts everything after it); the masked spelling is the
/// one that cannot shift anything.
///
/// # The mask rule (pinned)
///
/// For a matched span of L characters and its key's value V of C
/// characters, exactly one of two branches fires: they are mutually
/// exclusive, decided solely by which side of L the value's character count
/// falls:
///
/// * C >= L (value at least as long): truncation. The value's first L
///   characters are emitted; the mask is never consulted.
/// * C < L (value shorter): padding. The whole value is emitted, followed
///   by L − C copies of `mask`.
///
/// Worked examples, the consumer row and its mirrors:
///
/// * `replace_many_masked("the cat sat", &[("cat", "[REDACTED]")], '*')`
///   → `"the [RE sat"`: the span "cat" is 3 chars, the value is 10 ≥ 3, so
///   its first 3 chars "[RE" are emitted; no `'*'` appears in the output.
/// * the same call with `&[("cat", "X")]` → `"the X** sat"`: 1 < 3, so
///   "X" plus two masks.
/// * the same call with `&[("cat", "")]` → `"the *** sat"`: the
///   deletion-shaped value pads to pure mask.
/// * the same call with `&[("cat", "dog")]` → `"the dog sat"`: 3 == 3,
///   neither branch visibly fires.
///
/// # The length proof
///
/// The input's characters partition into the non-matching gaps between
/// matches and the match spans themselves. A gap is copied verbatim, so it
/// contributes exactly its own characters; a span of L characters is
/// replaced by exactly L characters: the truncated value (L of them) or
/// the value plus masks (C + (L − C) = L). Every input character is
/// therefore accounted for by an equal number of output characters, so
/// the character count, and hence every character-unit offset, is preserved.
///
/// The guarantee is in characters, the Python-visible unit every offset
/// this crate reports is in. Byte length may change: a multibyte value or
/// mask replaces the matched key's bytes (`"a"` → `"é"` is 1 char to 1
/// char but 1 byte to 2), so byte-unit arithmetic on the output is not
/// preserved. This is by design, because no byte-unit offset is ever reported.
/// What bytes are is BOUNDED, not preserved: the output is at most
/// 4 × the input's character count in bytes (every output character is at
/// most 4 UTF-8 bytes, the truncation branch spending that whole budget —
/// one 4-byte value character per 1-byte span), so even here a short key
/// cannot amplify a bounded input into an unbounded output.
///
/// # Identity-return contract
///
/// The same `Cow` identity convention, complete form: when no key matches, the
/// answer is `Cow::Borrowed(text)` and nothing is allocated; and the final
/// `out == text` comparison catches every masked replacement whose net
/// effect is the identity: a value equal to its key (the mask never
/// needed), a truncation whose first L chars are the key (`("ab", "abcd")`
/// over `"ab"`), a padding that regrows it (`("ab", "a")` with mask `'b'`),
/// returning the input borrowed for those too. The caller-visible
/// contract is exact: `replace_many_masked(s, m, c)` is `s` (borrowed, the
/// same bytes) exactly when it `== s`.
///
/// # No offset mapping
///
/// The same reasoning as [`replace_many`]: the automaton's byte offsets
/// only ever slice `text` at match boundaries (character boundaries by the
/// module docs' construction) and count the span's characters. They are
/// never reported, so there is nothing to convert.
///
/// # Preconditions (enforced by the pyo3 wrapper before this runs)
///
/// Every key non-empty (an empty key would match at every position and has
/// no leftmost-longest meaning, the same refusal as `replace_many`); the
/// map may be empty (no key exists, nothing matches, the input comes back
/// borrowed); and `mask` is exactly one character, by type here (a `char`
/// is one codepoint), enforced on the Python side by the wrapper (a
/// single-character `str`; a multi-char mask would break the L − C padding
/// arithmetic, which counts characters). The build itself can still fail
/// on engine limits (a key longer than the automaton's u32 span budget, or
/// more keys than its ID space), hence the `Result`, mapped by the
/// wrapper to a `ValueError` carrying the engine's message; unreachable
/// for any input a real caller can build.
///
/// # Complexity
///
/// One automaton build O(total key bytes) + one scan O(text) + one output
/// build O(output). Each value's character count is computed once per
/// call (O(total value bytes) across the map), and the per-match
/// arithmetic reads only the matched span and what the splice writes
/// (the mask rule truncates or pads to the span's count): a short key
/// paired with a huge value costs the value once, never once per match,
/// and the call stays linear in everything it touches.
pub fn replace_many_masked<'a>(
    text: &'a str,
    replacements: &[(&str, &str)],
    mask: char,
) -> Result<Cow<'a, str>, BuildError> {
    let keys: Vec<&str> = replacements.iter().map(|(key, _)| *key).collect();
    let ac = build_leftmost(&keys)?;
    let first_id = first_id_remap(&keys);
    let values = masked_values_by_id(replacements, &first_id);
    Ok(scan_replace_masked(
        &ac,
        &values,
        text,
        mask,
        &Haystack::new(text, PatternCaseMatching::Sensitive),
    ))
}

/// The masked replace side's value table, indexed by the automaton's pattern
/// id (the same space [`first_values_by_id`] fills): slot `i` carries the
/// value first paired with that key, as the value AND its character count,
/// everything the splice reads per match in one slot. First pair wins, the
/// same rule [`first_values_by_id`] applies for the unmasked splice; the
/// count is computed here, once per distinct value per call, never per match
/// (a short key paired with a huge value costs the value once, not once per
/// match: a one-char key over an all-key text would otherwise be quadratic in
/// the value's length). A `Vec`, not a map: the splice reaches a match's
/// entry by one slice index, no hashing per match at all.
fn masked_values_by_id<'a>(
    replacements: &'a [(&'a str, &'a str)],
    first_id: &[usize],
) -> Vec<(&'a str, usize)> {
    first_values_by_id(replacements, first_id)
        .into_iter()
        .map(|value| (value, value.chars().count()))
        .collect()
}

/// The shared masked splice: [`replace_many_masked`]'s scan over a built
/// automaton, its first-index remap, and the value table
/// [`masked_values_by_id`] shapes, each matched span replaced by the
/// masked value of exactly the span's character count (the mask rule
/// documented on [`replace_many_masked`]), driven identically by the
/// free and compiled spellings.
fn scan_replace_masked<'a>(
    ac: &aho_corasick::AhoCorasick,
    values: &[(&str, usize)],
    text: &'a str,
    mask: char,
    haystack: &Haystack<'_>,
) -> Cow<'a, str> {
    // Lazily reserved: the output buffer is allocated on the first match, so
    // a zero-match call allocates nothing (the identity lane comes back
    // borrowed). The reservation is text.len() bytes, the count-preserving
    // estimate: exact whenever every value and the mask stay within the key's
    // own byte width (e.g. all-ASCII).
    let mut out: Option<String> = None;
    let mut last = 0usize;
    for m in ac.find_iter(haystack.scanned()) {
        let start = haystack.raw_offset(m.start());
        let end = haystack.raw_offset(m.end());
        let out = out.get_or_insert_with(|| String::with_capacity(text.len()));
        // The span is the caller's raw matched substring: the masked
        // character length is the raw span's, independent of how the fold
        // spelled it.
        let span = &text[start..end];
        out.push_str(&text[last..start]);
        let span_chars = span.chars().count();
        let (value, value_chars) = values[m.pattern().as_usize()];
        if value_chars >= span_chars {
            // Truncation: the value's first L characters; the mask is
            // never consulted on this branch.
            out.extend(value.chars().take(span_chars));
        } else {
            // Padding: the whole value, then L − C copies of the mask.
            out.push_str(value);
            out.extend(std::iter::repeat_n(mask, span_chars - value_chars));
        }
        last = end;
    }
    let Some(mut out) = out else {
        return Cow::Borrowed(text);
    };
    out.push_str(&text[last..]);
    // The identity contract's second lane: a masked replacement whose net
    // effect is the identity (value == key, a truncation that regrows the
    // key, a padding that regrows it) hands back the input itself rather
    // than a character-identical copy of it.
    if out == text {
        return Cow::Borrowed(text);
    }
    Cow::Owned(out)
}

/// The call-time replacements-validation failure: the dict handed to a
/// compiled replace call must key exactly the compiled pattern set (every
/// pattern paired with a value, no other keys), because the automaton is
/// the compiled part and can only ever match that set; a key outside it
/// could never be honored (the free function would have built it in), and
/// a pattern without a value could never be spliced. `unknown` carries
/// the offending dict keys, `missing` the count of compiled patterns the
/// dict left unvalued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementsMismatch {
    pub unknown: Vec<String>,
    pub missing: usize,
}

impl ReplacementsMismatch {
    /// The `str()` of the `ValueError` the pyo3 layer raises. The key and
    /// pattern names are capped at three shown plus a count, so a huge
    /// vocabulary mismatch cannot build a huge exception message.
    pub fn message(&self) -> String {
        fn show(names: &[String]) -> String {
            let mut shown: Vec<String> = names.iter().take(3).map(|k| format!("{k:?}")).collect();
            if names.len() > 3 {
                shown.push(format!("... and {} more", names.len() - 3));
            }
            shown.join(", ")
        }
        format!(
            "replacements must pair every compiled pattern with a value (no others): \
             unknown keys [{}], {} pattern(s) missing a value",
            show(&self.unknown),
            self.missing
        )
    }
}

/// The pre-scan failure of the crate-internal pair path: a mismatched key set
/// ([`ReplacementsMismatch`], the two-stage route's first refusal) or a fold
/// collision ([`ReplaceError::Collision`], its second), carried together so
/// the Python dict path can raise either without building an intermediate map.
/// Crate-internal: the public replace surface is frozen around a borrowed pair
/// slice plus an unordered map, and the pair slice is the dict walk's currency.
#[derive(Debug)]
pub(crate) enum ReplacePairError {
    Mismatch(ReplacementsMismatch),
    Replace(ReplaceError),
}

impl ReplacePairError {
    /// The `str()` of the `ValueError` the pyo3 layer raises, the same
    /// currency the two-stage route produced.
    pub(crate) fn message(&self) -> String {
        match self {
            ReplacePairError::Mismatch(mismatch) => mismatch.message(),
            ReplacePairError::Replace(err) => err.to_string(),
        }
    }
}

/// A pattern list compiled once (the module docs' compiled spelling): the
/// one leftmost-longest automaton over the list's canonical form, the
/// canonical-to-original-index mapping the find side reports, and the
/// canonical pattern set the replace side validates call-time dicts against.
/// Immutable after [`CompiledPatterns::build`], so sharing one behind an
/// `Arc` across many calls and threads is sound with no synchronization
/// beyond the refcount itself (the `CompiledLemmaDict` discipline).
///
/// The scans are the free functions' own (`scan_matches`,
/// `scan_replace`, `scan_replace_masked`, and the count spelling's
/// `find_iter(...).count()`), driven over the held automaton and an
/// option-aware `Haystack`: a compiled call is the free call's scan
/// classes minus the build, by construction rather than by
/// reimplementation, which is what the parity gates in this module and in
/// tests/test_compiled_patterns.py pin.
pub struct CompiledPatterns {
    /// The automaton over the canonical pattern set, `MatchKind::LeftmostLongest`,
    /// with the engine's ASCII insensitivity on for the two insensitive modes.
    ac: aho_corasick::AhoCorasick,
    /// The configured comparison mode; `Sensitive` is the historical default.
    case_matching: PatternCaseMatching,
    /// Distinct canonical patterns in first-occurrence order (the automaton's
    /// id space), after compile-time canonical deduplication.
    canonical: Vec<String>,
    /// Canonical id to the first original list index it came from (the id a
    /// find reports).
    first_original: Vec<usize>,
    /// The source list's length, duplicates included (what `len()` reports).
    pattern_count: usize,
    /// Canonical pattern to canonical id: the replace side's validation set
    /// and the routing for its values.
    canonical_index: HashMap<String, usize>,
}

impl CompiledPatterns {
    /// The one-time build with the historical behaviour: case-sensitive
    /// matching, and the empty-pattern precondition enforced by a panic (the
    /// free functions' own contract). [`CompiledPatterns::build_with_options`]
    /// is the panic-free, option-taking spelling.
    pub fn build(patterns: &[&str]) -> Result<Self, BuildError> {
        match Self::build_with_options(patterns, CompiledPatternsOptions::default()) {
            Ok(compiled) => Ok(compiled),
            Err(PatternBuildError::Build(err)) => Err(err),
            Err(PatternBuildError::EmptyPattern) => panic!("empty pattern"),
        }
    }

    /// The one-time build under `options`: canonicalize and deduplicate the
    /// pattern list, build the bounded automaton over the canonical set, and
    /// keep the canonical id to first-original-index mapping. The empty list
    /// is legal and compiles to a zero-pattern automaton that finds nothing;
    /// an empty pattern entry is [`PatternBuildError::EmptyPattern`] instead
    /// of a panic.
    pub fn build_with_options(
        patterns: &[&str],
        options: CompiledPatternsOptions,
    ) -> Result<Self, PatternBuildError> {
        if patterns.iter().any(|pattern| pattern.is_empty()) {
            return Err(PatternBuildError::EmptyPattern);
        }
        let canonical = canonicalize(patterns, options.case_matching);
        let refs: Vec<&str> = canonical.unique.iter().map(String::as_str).collect();
        let ac = build_automaton(
            &refs,
            MatchKind::LeftmostLongest,
            options.case_matching != PatternCaseMatching::Sensitive,
        )?;
        Ok(CompiledPatterns {
            ac,
            case_matching: options.case_matching,
            canonical: canonical.unique,
            first_original: canonical.first_original,
            pattern_count: patterns.len(),
            canonical_index: canonical.index,
        })
    }

    /// The configured comparison mode, the single source the Python `repr`
    /// flags are derived from (crate-internal: the public surface states the
    /// mode at construction, and no Rust caller needs to re-read it).
    pub(crate) fn case_matching(&self) -> PatternCaseMatching {
        self.case_matching
    }

    /// The list's length, mirroring `len(patterns)` on the source list
    /// (duplicates included; the canonical automaton may hold fewer entries).
    pub fn pattern_count(&self) -> usize {
        self.pattern_count
    }

    /// The find spelling: [`find_patterns`]' scan over the held automaton and
    /// the option-aware haystack, same matches, canonical duplicate ids
    /// reported as the first original index.
    pub fn find(&self, text: &str) -> Vec<PatternMatch> {
        if self.canonical.is_empty() {
            return Vec::new();
        }
        scan_matches(
            &self.ac,
            &self.first_original,
            &Haystack::new(text, self.case_matching),
        )
    }

    /// The count spelling: [`count_matches`]' scan over the held automaton and
    /// the option-aware haystack.
    pub fn count(&self, text: &str) -> usize {
        if self.canonical.is_empty() {
            return 0;
        }
        let haystack = Haystack::new(text, self.case_matching);
        self.ac.find_iter(haystack.scanned()).count()
    }

    /// Validates a call-time replacements pairing and builds the value
    /// map the replace scans look spans up in: every dict key must resolve to
    /// a compiled pattern's canonical form (a key the automaton cannot match
    /// could never be honored), and every compiled pattern must carry a value
    /// (a matched pattern with no value could never be spliced; the free
    /// spelling would simply not have that key in its automaton). Duplicate
    /// keys in the slice spelling route first-pair-wins, `first_values_by_id`'s
    /// own rule.
    ///
    /// Under a case-insensitive mode two distinct keys may resolve to the same
    /// canonical pattern; that is not a validation failure here (each pattern
    /// is valued), but [`CompiledPatterns::replace_many`] refuses it because no
    /// value could be chosen without silently dropping the other.
    pub fn replace_values<'a>(
        &self,
        pairs: &[(&'a str, &'a str)],
    ) -> Result<HashMap<&'a str, &'a str>, ReplacementsMismatch> {
        let mut values: HashMap<&str, &str> = HashMap::with_capacity(pairs.len());
        let mut unknown: Vec<String> = Vec::new();
        let mut seen_unknown: HashSet<&str> = HashSet::new();
        let mut covered = vec![false; self.canonical.len()];
        for (key, value) in pairs {
            if let Some(id) = self.resolve_key(key) {
                covered[id] = true;
            } else if seen_unknown.insert(*key) {
                // Each DISTINCT unknown key is reported once, in
                // first-occurrence pair order (the message's own
                // contract): a duplicated unknown pair is one unknown
                // key, not two.
                unknown.push((*key).to_string());
            }
            values.entry(*key).or_insert(*value);
        }
        let missing = covered.iter().filter(|is_covered| !**is_covered).count();
        if !unknown.is_empty() || missing > 0 {
            return Err(ReplacementsMismatch { unknown, missing });
        }
        Ok(values)
    }

    /// The replace spelling: routes a single distinct case-sensitive
    /// pattern through the `str::match_indices` fast path
    /// (`scan_replace_single`) and everything else through `scan_replace` over
    /// the held automaton and a dense per-call `Vec<&str>` value table indexed
    /// by canonical id. Returns [`ReplaceError::MissingValue`] if `values`
    /// omits any compiled pattern, [`ReplaceError::Collision`] if two distinct
    /// keys resolve to one pattern, [`ReplaceError::OutputOverCeiling`] if the
    /// computed output exceeds [`MAX_OUTPUT_BYTES`], or
    /// [`ReplaceError::ReservationRefused`] if the allocator refuses the
    /// reservation.
    pub fn replace_many<'a>(
        &self,
        text: &'a str,
        values: &HashMap<&str, &str>,
    ) -> Result<Cow<'a, str>, ReplaceError> {
        if self.canonical.is_empty() {
            return Ok(Cow::Borrowed(text));
        }
        let by_id = self.values_by_id(values)?;
        self.scan_replace_values(text, &by_id)
    }

    /// The masked replace spelling: [`replace_many_masked`]'s scan over the
    /// held automaton and the validated call-time values, routed into the
    /// canonical-id value table the splice reads. Returns
    /// [`ReplaceError::MissingValue`] if `values` omits any compiled pattern
    /// (callers normally obtain `values` from
    /// [`CompiledPatterns::replace_values`]) and refuses colliding keys the
    /// same way [`CompiledPatterns::replace_many`] does.
    pub fn replace_many_masked<'a>(
        &self,
        text: &'a str,
        values: &HashMap<&str, &str>,
        mask: char,
    ) -> Result<Cow<'a, str>, ReplaceError> {
        if self.canonical.is_empty() {
            return Ok(Cow::Borrowed(text));
        }
        let by_id = self.values_by_id(values)?;
        Ok(self.scan_replace_masked_values(text, &by_id, mask))
    }

    /// The Python dict path's single-pass preparation and scan: validate and
    /// resolve each borrowed pair straight into the canonical-id value table
    /// (one `canonical_pattern` call per pair, no intermediate map), then run
    /// the same scan the public spelling runs. Error precedence matches the
    /// two-stage route it replaces: a key-set mismatch is reported before a
    /// fold collision.
    pub(crate) fn replace_many_pairs<'a>(
        &self,
        text: &'a str,
        pairs: &[(&str, &str)],
    ) -> Result<Cow<'a, str>, ReplacePairError> {
        let by_id = self.values_from_pairs(pairs)?;
        if self.canonical.is_empty() {
            return Ok(Cow::Borrowed(text));
        }
        self.scan_replace_values(text, &by_id)
            .map_err(ReplacePairError::Replace)
    }

    /// The masked twin of [`CompiledPatterns::replace_many_pairs`].
    pub(crate) fn replace_many_masked_pairs<'a>(
        &self,
        text: &'a str,
        pairs: &[(&str, &str)],
        mask: char,
    ) -> Result<Cow<'a, str>, ReplacePairError> {
        let by_id = self.values_from_pairs(pairs)?;
        if self.canonical.is_empty() {
            return Ok(Cow::Borrowed(text));
        }
        Ok(self.scan_replace_masked_values(text, &by_id, mask))
    }

    /// The scan the replace spellings share once values are routed into
    /// canonical-id space: the single-distinct-key case-sensitive fast path
    /// (it compares byte-exactly, so it is only sound when sensitive), else
    /// the automaton splice over an option-aware haystack.
    fn scan_replace_values<'a>(
        &self,
        text: &'a str,
        by_id: &[&str],
    ) -> Result<Cow<'a, str>, ReplaceError> {
        debug_assert_eq!(by_id.len(), self.canonical.len());
        if self.case_matching == PatternCaseMatching::Sensitive && self.canonical.len() == 1 {
            return scan_replace_single(text, self.canonical[0].as_str(), by_id[0]);
        }
        scan_replace(
            &self.ac,
            by_id,
            text,
            &Haystack::new(text, self.case_matching),
        )
    }

    /// The masked twin of [`CompiledPatterns::scan_replace_values`].
    fn scan_replace_masked_values<'a>(
        &self,
        text: &'a str,
        by_id: &[&str],
        mask: char,
    ) -> Cow<'a, str> {
        debug_assert_eq!(by_id.len(), self.canonical.len());
        let with_counts: Vec<(&str, usize)> = by_id
            .iter()
            .map(|value| (*value, value.chars().count()))
            .collect();
        scan_replace_masked(
            &self.ac,
            &with_counts,
            text,
            mask,
            &Haystack::new(text, self.case_matching),
        )
    }

    /// The canonical id a call-time replacement key resolves to, or `None` for
    /// a key the compiled set cannot match.
    fn resolve_key(&self, key: &str) -> Option<usize> {
        self.canonical_index
            .get(canonical_pattern(key, self.case_matching).as_ref())
            .copied()
    }

    /// The fold-collision refusal for two distinct keys routed to one
    /// canonical id, the two spellings sorted so the message is deterministic.
    fn collision_error(&self, id: usize, existing: &str, key: &str) -> ReplaceError {
        let (first, second) = if existing <= key {
            (existing, key)
        } else {
            (key, existing)
        };
        ReplaceError::Collision {
            pattern: self.canonical[id].clone(),
            first: first.to_string(),
            second: second.to_string(),
        }
    }

    /// Single-pass pair validation and routing (the Python dict path): each
    /// borrowed key is canonicalised once and written straight into the
    /// canonical-id value table, first-pair-wins for a repeated key. Mismatch
    /// reporting keeps [`CompiledPatterns::replace_values`]' precedence: an
    /// unknown or missing key is reported before a fold collision, so a dict
    /// that is both incomplete and colliding raises the incomplete refusal,
    /// exactly as the two-stage route did.
    fn values_from_pairs<'v>(
        &self,
        pairs: &[(&str, &'v str)],
    ) -> Result<Vec<&'v str>, ReplacePairError> {
        let mut by_id = vec![""; self.canonical.len()];
        let mut supplied: Vec<Option<&str>> = vec![None; self.canonical.len()];
        let mut unknown: Vec<String> = Vec::new();
        let mut seen_unknown: HashSet<&str> = HashSet::new();
        let mut collision: Option<ReplaceError> = None;
        for &(key, value) in pairs {
            let Some(id) = self.resolve_key(key) else {
                if seen_unknown.insert(key) {
                    // Each DISTINCT unknown key is reported once, in
                    // first-occurrence pair order (the message's contract).
                    unknown.push(key.to_string());
                }
                continue;
            };
            match supplied[id] {
                // Two DISTINCT spellings folding to one pattern collide; a
                // repeated identical key keeps the slice spelling's
                // first-pair-wins rule (`replace_values`).
                Some(existing) if existing != key && collision.is_none() => {
                    collision = Some(self.collision_error(id, existing, key));
                }
                Some(_) => {}
                None => {
                    supplied[id] = Some(key);
                    by_id[id] = value;
                }
            }
        }
        let missing = supplied.iter().filter(|slot| slot.is_none()).count();
        if !unknown.is_empty() || missing > 0 {
            return Err(ReplacePairError::Mismatch(ReplacementsMismatch {
                unknown,
                missing,
            }));
        }
        match collision {
            Some(err) => Err(ReplacePairError::Replace(err)),
            None => Ok(by_id),
        }
    }

    /// Route validated call-time values into the canonical-id space the
    /// replace scans read, refusing two distinct keys that resolve to the same
    /// pattern. Canonical ids are walked in compile order so missing-key
    /// reporting is deterministic; the collision's two keys are sorted so its
    /// message is too (the caller's map has no order).
    fn values_by_id<'v>(
        &self,
        values: &HashMap<&str, &'v str>,
    ) -> Result<Vec<&'v str>, ReplaceError> {
        let mut by_id = vec![""; self.canonical.len()];
        let mut supplied: Vec<Option<&str>> = vec![None; self.canonical.len()];
        for (key, value) in values {
            let Some(id) = self.resolve_key(key) else {
                continue;
            };
            if let Some(existing) = supplied[id] {
                return Err(self.collision_error(id, existing, key));
            }
            supplied[id] = Some(key);
            by_id[id] = value;
        }
        for (id, key) in supplied.iter().enumerate() {
            if key.is_none() {
                return Err(ReplaceError::MissingValue {
                    pattern: self.canonical[id].clone(),
                });
            }
        }
        Ok(by_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The output ceiling and the failed reservation are the failure
    /// themselves — leaf errors with nothing underneath; `Build` forwards
    /// its `aho_corasick::BuildError` (arm type-checked by the compiler:
    /// the type implements `Error + 'static`).
    #[test]
    fn replace_refusals_are_leaf_errors_with_no_source() {
        use std::error::Error as _;

        assert!(
            ReplaceError::OutputOverCeiling { requested: 1 }
                .source()
                .is_none()
        );
        assert!(
            ReplaceError::ReservationRefused { requested: 1 }
                .source()
                .is_none()
        );
        assert!(
            ReplaceError::MissingValue {
                pattern: "cat".to_string()
            }
            .source()
            .is_none()
        );
    }

    fn find(patterns: &[&str], text: &str) -> Vec<(usize, usize, usize)> {
        find_patterns(patterns, text)
            .unwrap_or_else(|err| panic!("automaton build failed: {err}"))
            .into_iter()
            .map(|m| (m.start, m.end, m.pattern))
            .collect()
    }

    fn count(patterns: &[&str], text: &str) -> usize {
        count_matches(patterns, text).unwrap_or_else(|err| panic!("automaton build failed: {err}"))
    }

    fn replace<'a>(replacements: &[(&str, &str)], text: &'a str) -> Cow<'a, str> {
        replace_many(text, replacements)
            .unwrap_or_else(|err| panic!("automaton build failed: {err}"))
    }

    /// The brute-force leftmost-longest reference, in character space (a
    /// Vec<char> view of the text, `str::starts_with` per position), the
    /// mirror of the Python oracle in tests/test_find_patterns.py, kept in
    /// lockstep with it so the two sides cannot drift independently.
    fn reference(patterns: &[&str], text: &str) -> Vec<(usize, usize, usize)> {
        let chars: Vec<char> = text.chars().collect();
        let pattern_chars: Vec<Vec<char>> = patterns.iter().map(|p| p.chars().collect()).collect();
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < chars.len() {
            let mut best: Option<(usize, usize)> = None;
            for (idx, pc) in pattern_chars.iter().enumerate() {
                if best.is_none_or(|(len, _)| pc.len() > len)
                    && !pc.is_empty()
                    && chars[pos..].starts_with(pc)
                {
                    best = Some((pc.len(), idx));
                }
            }
            match best {
                Some((len, idx)) => {
                    out.push((pos, pos + len, idx));
                    pos += len;
                }
                None => pos += 1,
            }
        }
        out
    }

    /// The brute-force leftmost-longest replace reference, in character space
    /// (a `Vec<char>` view of the text, `str::starts_with` per position), the
    /// replace-side mirror of `reference`, kept in the same lockstep
    /// discipline. The first occurrence of a duplicated key wins for the
    /// value by the same strict `>` that keeps the first on length ties.
    fn reference_replace(replacements: &[(&str, &str)], text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let pairs: Vec<(Vec<char>, &str)> = replacements
            .iter()
            .map(|(key, value)| (key.chars().collect(), *value))
            .collect();
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < chars.len() {
            let mut best: Option<(usize, usize)> = None;
            for (idx, (key_chars, _)) in pairs.iter().enumerate() {
                if best.is_none_or(|(len, _)| key_chars.len() > len)
                    && !key_chars.is_empty()
                    && chars[pos..].starts_with(key_chars)
                {
                    best = Some((key_chars.len(), idx));
                }
            }
            match best {
                Some((len, idx)) => {
                    out.push_str(pairs[idx].1);
                    pos += len;
                }
                None => {
                    out.push(chars[pos]);
                    pos += 1;
                }
            }
        }
        out
    }

    #[test]
    fn golden_overlap_cases_are_pinned() {
        // Longest at the same start, independent of list order.
        assert_eq!(find(&["abc", "abcd"], "abcd"), vec![(0, 4, 1)]);
        assert_eq!(find(&["abcd", "abc"], "abcd"), vec![(0, 4, 0)]);
        // Positioning: nothing matches at 0; at 1 the longer "bcd" wins.
        assert_eq!(find(&["bcd", "cd"], "abcd"), vec![(1, 4, 0)]);
        // The scan resumes at the longest match's end.
        assert_eq!(find(&["bcd", "cd"], "abcdcd"), vec![(1, 4, 0), (4, 6, 1)]);
        // A prefix chain across the text: each position takes its longest fit.
        assert_eq!(
            find(&["ab", "abc", "abcd"], "abcdabcab"),
            vec![(0, 4, 2), (4, 7, 1), (7, 9, 0)]
        );
        // The longest that fits, not the longest listed.
        assert_eq!(find(&["aaaa", "aa"], "aaa"), vec![(0, 2, 1)]);
        // Non-overlap: "aaaa" consumes four, then the tail matches "aa".
        assert_eq!(find(&["aa", "aaaa"], "aaaaaa"), vec![(0, 4, 1), (4, 6, 0)]);
        // Degenerate shapes.
        assert_eq!(find(&["abc"], ""), Vec::<(usize, usize, usize)>::new());
        assert_eq!(find(&["xyz"], "abc"), Vec::<(usize, usize, usize)>::new());
    }

    #[test]
    fn empty_pattern_list_answers_empty() {
        // The wrapper early-exits before this, but the core's own behavior on
        // an empty list is pinned too: an automaton over no patterns finds
        // nothing (and building it is legal).
        assert_eq!(find(&[], "abc"), Vec::<(usize, usize, usize)>::new());
    }

    #[test]
    fn duplicate_patterns_report_the_first_index() {
        // Identical patterns are legal; the first index is the reported one,
        // and the canonical-id remap makes that deterministic regardless of which
        // duplicate id the automaton's internals hand back.
        assert_eq!(find(&["abc", "abc"], "abcabc"), vec![(0, 3, 0), (3, 6, 0)]);
        assert_eq!(find(&["abcd", "abc", "abcd"], "abcd"), vec![(0, 4, 0)]);
        // The same string occupying every slot.
        assert_eq!(
            find(&["needle", "needle", "needle"], "needle needle"),
            vec![(0, 6, 0), (7, 13, 0)]
        );
    }

    #[test]
    fn count_matches_is_the_length_of_find_patterns_on_the_golden_battery() {
        // The count/list invariant over the module's existing golden battery:
        // the overlap pins and the multibyte mapping battery re-run as
        // (patterns, text) pairs, each count checked against both the list
        // spelling and the char-space reference (the count of the oracle's
        // answer is the independent differential: the list spelling's own
        // rows above pin find == oracle, so a disagreement in either lane is
        // a bug in one of the two spellings, not a tolerance to adjust).
        // Plus the two count-specific shapes the golden rows do not cover:
        // the empty list (0, since a zero-pattern automaton finds nothing) and
        // duplicates (the count is id-invariant: byte-identical ties report
        // the same span once, whichever duplicate id wins; no remap needed).
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let alternating = format!("é{}é{}é", 'b', 'b'); // é b é b é
        type CountCase<'a> = (Vec<&'a str>, String);
        let cases: Vec<CountCase> = vec![
            // The golden overlap pins, as (patterns, text) pairs.
            (vec!["abc", "abcd"], "abcd".to_string()),
            (vec!["abcd", "abc"], "abcd".to_string()),
            (vec!["bcd", "cd"], "abcd".to_string()),
            (vec!["bcd", "cd"], "abcdcd".to_string()),
            (vec!["ab", "abc", "abcd"], "abcdabcab".to_string()),
            (vec!["aaaa", "aa"], "aaa".to_string()),
            (vec!["aa", "aaaa"], "aaaaaa".to_string()),
            // Degenerate shapes, empty list included.
            (vec!["abc"], String::new()),
            (vec!["xyz"], "abc".to_string()),
            (Vec::new(), "abc".to_string()),
            // Duplicates: the same span is reported once regardless of
            // which duplicate id the automaton hands back, so the count
            // matches the list spelling's remapped answer.
            (vec!["abc", "abc"], "abcabc".to_string()),
            (vec!["abcd", "abc", "abcd"], "abcd".to_string()),
            (
                vec!["needle", "needle", "needle"],
                "needle needle".to_string(),
            ),
            // The multibyte mapping battery: non-ASCII text, where the
            // count spelling skips the byte→char pass the list spelling
            // runs (the count must not notice the pass is missing).
            (vec!["café"], "café café".to_string()),
            (vec!["cafe\u{301}"], "cafe\u{301} ok".to_string()),
            (vec!["東京"], "京都東京大阪".to_string()),
            (vec!["東京", "京都"], "京都東京京都".to_string()),
            (vec![family], format!("hi{family}!")),
            (vec!["ab"], "éabéab".to_string()),
            (vec!["éab"], "東京éab".to_string()),
            (vec!["b", "é"], alternating),
            (vec!["éé", "é"], "ééé".to_string()),
            (vec!["éé"], "éééé".to_string()),
        ];
        for (patterns, text) in &cases {
            assert_eq!(
                count(patterns, text),
                find(patterns, text).len(),
                "count/list disagreement on patterns {patterns:?} over {text:?}"
            );
            assert_eq!(
                count(patterns, text),
                reference(patterns, text).len(),
                "count/oracle disagreement on patterns {patterns:?} over {text:?}"
            );
        }
    }

    #[test]
    fn offsets_are_characters_not_bytes_over_multibyte_text() {
        // The mapping battery: every expectation is in character units; a
        // byte-identity bug misreports each one (e.g. "café" at char 0 would
        // end at 5 in bytes instead of 4 in chars). Every row is also checked
        // against the char-space reference: hand-pinned literal expectations
        // are error-prone (a mistyped text or a longest-that-fits miscount is
        // easy to write by hand), so a wrong row is caught by disagreement
        // with the oracle rather than trusted on its own.
        // Texts are built by concatenation where a typed literal would be
        // visually ambiguous (é b é b é, not the mistyped é b é é b).
        let alternating = format!("é{}é{}é", 'b', 'b'); // é b é b é
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let crab = "\u{1F980}\u{FE0F}";
        type MappingCase<'a> = (Vec<&'a str>, String, Vec<(usize, usize, usize)>);
        let cases: Vec<MappingCase> = vec![
            (
                vec!["café"],
                "café café".to_string(),
                vec![(0, 4, 0), (5, 9, 0)],
            ),
            (
                vec!["cafe\u{301}"],
                "cafe\u{301} ok".to_string(),
                vec![(0, 5, 0)],
            ),
            (vec!["東京"], "京都東京大阪".to_string(), vec![(2, 4, 0)]),
            (
                vec!["東京", "京都"],
                "京都東京京都".to_string(),
                vec![(0, 2, 1), (2, 4, 0), (4, 6, 1)],
            ),
            // ZWJ family emoji: 5 chars / 18 bytes.
            (vec![family], format!("hi{family}!"), vec![(2, 7, 0)]),
            // Emoji + variation selector (a combining mark): 2 chars / 7 bytes.
            (vec![crab], format!("{crab}!"), vec![(0, 2, 0)]),
            // ASCII pattern over non-ASCII text: the is_ascii fast path must
            // not be taken (byte and char offsets diverge after the é).
            (vec!["ab"], "éabéab".to_string(), vec![(1, 3, 0), (4, 6, 0)]),
            (vec!["éab"], "東京éab".to_string(), vec![(2, 5, 0)]),
            (
                vec!["b", "é"],
                alternating,
                vec![(0, 1, 1), (1, 2, 0), (2, 3, 1), (3, 4, 0), (4, 5, 1)],
            ),
            // Longest-among-multibyte at one start ("éé" is 2 chars / 4 bytes).
            (
                vec!["éé", "é"],
                "ééé".to_string(),
                vec![(0, 2, 0), (2, 3, 1)],
            ),
            // Back-to-back two-char multibyte matches.
            (vec!["éé"], "éééé".to_string(), vec![(0, 2, 0), (2, 4, 0)]),
        ];
        for (patterns, text, expected) in &cases {
            assert_eq!(
                find(patterns, text),
                expected[..],
                "patterns {patterns:?} over {text:?}"
            );
            assert_eq!(
                reference(patterns, text),
                expected[..],
                "oracle disagrees on patterns {patterns:?} over {text:?}"
            );
        }
    }

    #[test]
    fn the_ascii_fast_path_agrees_with_the_conversion_pass() {
        // The same pattern over an ASCII text (offsets pass through) and over
        // a non-ASCII text containing the same ASCII core (conversion pass)
        // must produce the same character answer.
        assert_eq!(find(&["abc"], "xabcx"), vec![(1, 4, 0)]);
        assert_eq!(find(&["abc"], "éabcé"), vec![(1, 4, 0)]);
    }

    #[test]
    fn every_pattern_list_over_a_tiny_alphabet_matches_the_reference() {
        // The exhaustive sweep: all pattern lists of size 0-3 over
        // {"a", "ab", "b"} (repetition allowed, duplicates included) × all
        // texts over {"a", "b"} up to length 5, the complete small space of
        // prefix/overlap/duplicate interactions, against the char-space
        // reference. 2,520 pairs, no sampling. Each pair also pins the
        // count/list invariant: the count spelling must agree with
        // the list spelling's length, and therefore with the oracle, over
        // the same complete space.
        let pool = ["a", "ab", "b"];
        let mut pattern_lists: Vec<Vec<&str>> = vec![Vec::new()];
        for size in 1..=3 {
            for combo in 0..pool.len().pow(size) {
                let mut list = Vec::with_capacity(size as usize);
                let mut rest = combo;
                for _ in 0..size {
                    list.push(pool[rest % pool.len()]);
                    rest /= pool.len();
                }
                pattern_lists.push(list);
            }
        }
        let mut texts: Vec<String> = Vec::new();
        for length in 0..=5 {
            for bits in 0..(1usize << length) {
                let text: String = (0..length)
                    .map(|i| if bits & (1 << i) == 0 { 'a' } else { 'b' })
                    .collect();
                texts.push(text);
            }
        }
        for patterns in &pattern_lists {
            for text in &texts {
                let found = find(patterns, text);
                assert_eq!(
                    found,
                    reference(patterns, text),
                    "patterns {patterns:?} over {text:?}"
                );
                assert_eq!(
                    count(patterns, text),
                    found.len(),
                    "count/list disagreement on patterns {patterns:?} over {text:?}"
                );
            }
        }
    }

    #[test]
    fn multibyte_random_texts_match_the_reference() {
        // A deterministic pseudo-random sweep over the multi-byte alphabet
        // (the same width mix the Python hypothesis property uses): an LCG
        // over {"a","b","é","´","東","京","🦀"} building 200 texts of up to 40
        // chars, each searched with a fixed 5-pattern set spanning the widths.
        // Crate-side differential coverage of the byte→char mapping that
        // does not depend on a hypothesis installation.
        let alphabet = ['a', 'b', 'é', '\u{301}', '東', '京', '\u{1F980}'];
        let patterns = ["éa", "東京", "\u{1F980}", "ab", "b\u{301}"];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for case in 0..200u64 {
            let length = (case % 40) as usize;
            let text: String = (0..length)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    alphabet[(state >> 33) as usize % alphabet.len()]
                })
                .collect();
            let found = find(&patterns, &text);
            assert_eq!(found, reference(&patterns, &text), "case {case}: {text:?}");
            // The count invariant on the same non-ASCII texts: the lane
            // where the count spelling skips the byte→char pass the list
            // spelling runs.
            assert_eq!(
                count(&patterns, &text),
                found.len(),
                "count/list disagreement, case {case}: {text:?}"
            );
        }
    }

    #[test]
    fn golden_replacement_cases_are_pinned() {
        // Every row is checked against the replace oracle as well, the same
        // table discipline as the mapping battery. The "aa"→"b" row is the
        // one that pins leftmost-longest resume-at-match-end: "aaaa" is two
        // non-overlapping "aa"s ("bb"), not an "a"-cascade ("bbbb") and not
        // a single leftmost match ("baa").
        type ReplaceCase<'a> = (Vec<(&'a str, &'a str)>, &'a str, &'a str);
        let cases: Vec<ReplaceCase> = vec![
            // Longest at the same start, independent of list order.
            (vec![("ab", "X"), ("abc", "Y")], "abc", "Y"),
            (vec![("abc", "Y"), ("ab", "X")], "abc", "Y"),
            // Resume at the match end; nothing overlaps.
            (vec![("aa", "b")], "aaaa", "bb"),
            (vec![("aaaa", "z"), ("aa", "b")], "aaaaaa", "zb"),
            // Deletion via an empty value.
            (vec![("a", "")], "banana", "bnn"),
            // The output is never re-scanned: the "ba" emitted for "a" is not
            // itself matched, and the "&amp;" emitted for "&" does not grow.
            (vec![("a", "ba")], "a", "ba"),
            (vec![("&", "&amp;")], "&amp;", "&amp;amp;"),
            (vec![("&", "&amp;")], "a&b&c", "a&amp;b&amp;c"),
            // An overlapping chain: "ab" consumes the shared "b" so "bc"
            // never fires at 0; the middle "c" is a gap, then "bc" fires.
            (vec![("ab", "X"), ("bc", "Y")], "abcbc", "XcY"),
            (vec![("abc", "Z"), ("bcd", "W")], "abcd", "Zd"),
            // Keys that are substrings of other keys, mid-text.
            (vec![("bc", "1"), ("b", "2")], "abcbc", "a11"),
            (vec![("b", "1"), ("abc", "2")], "zabcz", "z2z"),
            // Gaps between matches pass through untouched.
            (vec![("ab", "-")], "1ab2ab3", "1-2-3"),
            // Degenerate shapes.
            (vec![("xyz", "Q")], "abc", "abc"),
            (vec![("abc", "Q")], "", ""),
        ];
        for (pairs, text, expected) in &cases {
            assert_eq!(
                &*replace(pairs, text),
                *expected,
                "pairs {pairs:?} over {text:?}"
            );
            assert_eq!(
                reference_replace(pairs, text),
                *expected,
                "oracle disagrees on pairs {pairs:?} over {text:?}"
            );
        }
    }

    #[test]
    fn identity_answers_come_back_borrowed() {
        // The complete Cow contract: borrowed exactly when the answer equals
        // the input. No match at all: nothing is allocated.
        assert!(matches!(replace(&[("x", "y")], "abc"), Cow::Borrowed(s) if s == "abc"));
        // A value equal to its key: every match splices the same bytes back,
        // and the final out == text comparison hands back the input itself.
        assert!(matches!(replace(&[("a", "a")], "aaa"), Cow::Borrowed(s) if s == "aaa"));
        // Mutually-cancelling splices: delete the "b", regrow it inside the
        // "a"; the net effect over "ba" is the identity. The oracle pins the
        // value; the Cow variant pins the contract's second lane.
        assert_eq!(reference_replace(&[("b", ""), ("a", "ba")], "ba"), "ba");
        assert!(matches!(
            replace(&[("b", ""), ("a", "ba")], "ba"),
            Cow::Borrowed(s) if s == "ba"
        ));
        // And the other lane: a real change is owned.
        assert!(matches!(replace(&[("a", "b")], "aaa"), Cow::Owned(s) if s == "bbb"));
    }

    #[test]
    fn duplicate_keys_report_the_first_pairs_value() {
        // A dict cannot produce duplicate keys, but the slice spelling can;
        // the first pair wins for the value: the remap routes every lookup
        // through the first index, whatever id the automaton hands back.
        assert_eq!(&*replace(&[("a", "1"), ("a", "2")], "aa"), "11");
        assert_eq!(
            &*replace(&[("ab", "X"), ("cd", "Y"), ("ab", "Z")], "abab"),
            "XX"
        );
        assert_eq!(&*replace(&[("a", ""), ("a", "keep")], "banana"), "bnn");
        // Duplicates of a key that loses to a longer one are inert either way.
        assert_eq!(
            &*replace(&[("ab", "1"), ("ab", "3"), ("abc", "2")], "abc"),
            "2"
        );
    }

    #[test]
    fn empty_replacement_list_answers_the_input_borrowed() {
        // The wrapper early-exits before this, but the core's own behavior on
        // an empty map is pinned too: an automaton over no keys finds nothing
        // (building it is legal), so the input comes back borrowed.
        for text in ["", "abc", "a longer text with no keys at all"] {
            assert!(matches!(replace(&[], text), Cow::Borrowed(s) if s == text));
        }
    }

    #[test]
    fn every_replacement_set_over_a_tiny_alphabet_matches_the_reference() {
        // The exhaustive sweep, replace side: all replacement lists of size
        // 0-2 over the keys {"a", "ab", "b"} with values from {"X", ""}
        // (repetition allowed, duplicate keys included) × all texts over
        // {"a", "b"} up to length 5, the complete small space of
        // longest-wins / resume / deletion / never-rescanned / identity
        // interactions, against the char-space reference. Each pair also
        // pins the Cow contract itself: borrowed exactly when the oracle's
        // answer equals the input. 2,709 pairs (43 lists × 63 texts), no
        // sampling.
        let keys = ["a", "ab", "b"];
        let values = ["X", ""];
        let per_slot = keys.len() * values.len();
        let mut sets: Vec<Vec<(&str, &str)>> = vec![Vec::new()];
        for size in 1..=2 {
            for combo in 0..per_slot.pow(size) {
                let mut list = Vec::with_capacity(size as usize);
                let mut rest = combo;
                for _ in 0..size {
                    let slot = rest % per_slot;
                    list.push((keys[slot % keys.len()], values[slot / keys.len()]));
                    rest /= per_slot;
                }
                sets.push(list);
            }
        }
        let mut texts: Vec<String> = Vec::new();
        for length in 0..=5 {
            for bits in 0..(1usize << length) {
                let text: String = (0..length)
                    .map(|i| if bits & (1 << i) == 0 { 'a' } else { 'b' })
                    .collect();
                texts.push(text);
            }
        }
        for set in &sets {
            for text in &texts {
                let got = replace(set, text);
                let want = reference_replace(set, text);
                assert_eq!(&*got, want, "pairs {set:?} over {text:?}");
                assert_eq!(
                    matches!(&got, Cow::Borrowed(_)),
                    want == text.as_str(),
                    "Cow contract: pairs {set:?} over {text:?}"
                );
            }
        }
    }

    fn replace_masked<'a>(
        replacements: &[(&str, &str)],
        text: &'a str,
        mask: char,
    ) -> Cow<'a, str> {
        replace_many_masked(text, replacements, mask)
            .unwrap_or_else(|err| panic!("automaton build failed: {err}"))
    }

    /// The pinned mask rule as a test-side spelling: the value's first `len`
    /// characters, or the value plus `len` − value_chars masks. Used to
    /// reconstruct expected span contents in the offsets test; the golden
    /// literals and the oracle below stay independent of it.
    fn masked_value(value: &str, len: usize, mask: char) -> String {
        let value_chars = value.chars().count();
        if value_chars >= len {
            value.chars().take(len).collect()
        } else {
            let mut out = String::from(value);
            out.extend(std::iter::repeat_n(mask, len - value_chars));
            out
        }
    }

    /// The brute-force leftmost-longest masked-replace reference, in
    /// character space (a `Vec<char>` view of the text, `str::starts_with`
    /// per position), the masked mirror of `reference_replace`, kept in
    /// the same lockstep discipline, with the masking spelled inline (not
    /// via `masked_value`) so the differential is against an independent
    /// implementation. The first occurrence of a duplicated key wins for
    /// the value by the same strict `>` that keeps the first on length
    /// ties.
    fn reference_replace_masked(replacements: &[(&str, &str)], text: &str, mask: char) -> String {
        let chars: Vec<char> = text.chars().collect();
        let pairs: Vec<(Vec<char>, &str)> = replacements
            .iter()
            .map(|(key, value)| (key.chars().collect(), *value))
            .collect();
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < chars.len() {
            let mut best: Option<(usize, usize)> = None;
            for (idx, (key_chars, _)) in pairs.iter().enumerate() {
                if best.is_none_or(|(len, _)| key_chars.len() > len)
                    && !key_chars.is_empty()
                    && chars[pos..].starts_with(key_chars)
                {
                    best = Some((key_chars.len(), idx));
                }
            }
            match best {
                Some((len, idx)) => {
                    let mut emitted = 0usize;
                    for ch in pairs[idx].1.chars() {
                        if emitted == len {
                            break;
                        }
                        out.push(ch);
                        emitted += 1;
                    }
                    for _ in emitted..len {
                        out.push(mask);
                    }
                    pos += len;
                }
                None => {
                    out.push(chars[pos]);
                    pos += 1;
                }
            }
        }
        out
    }

    #[test]
    fn golden_masked_cases_are_pinned() {
        // Every row is checked against the masked oracle as well, the same
        // table discipline as the replace battery. The "[RE" row is the one
        // the rule pins hardest: the value is longer than the span, so
        // truncation fires and the mask is never consulted ("[RE", not
        // "[RE*" and not "[REDACTED]"); the "X**" row is the mirror.
        type MaskedCase<'a> = (Vec<(&'a str, &'a str)>, &'a str, char, &'a str);
        let cases: Vec<MaskedCase> = vec![
            // Truncation: a 10-char value into a 3-char span → its first 3.
            (
                vec![("cat", "[REDACTED]")],
                "the cat sat",
                '*',
                "the [RE sat",
            ),
            // Padding: a 1-char value into a 3-char span → value + 2 masks.
            (vec![("cat", "X")], "the cat sat", '*', "the X** sat"),
            // Deletion-shaped value: the empty value pads to pure mask.
            (vec![("cat", "")], "the cat sat", '*', "the *** sat"),
            // Exact length: neither branch visibly fires.
            (vec![("cat", "dog")], "the cat sat", '*', "the dog sat"),
            // Multi-match mixed: truncation and padding in one pass, the
            // gaps untouched in place ("sat" is 3 chars, "Z" pads to "Z**").
            (
                vec![("cat", "[REDACTED]"), ("sat", "Z")],
                "the cat sat",
                '*',
                "the [RE Z**",
            ),
            // Never re-scanned: the "ba" value would expose a fresh "a" to
            // a rescanning replace; here each 1-char span truncates to "b".
            (vec![("a", "ba")], "aa", '*', "bb"),
            // Value == key: the mask is never needed; the text survives.
            (vec![("cat", "cat")], "the cat sat", '*', "the cat sat"),
            // Multibyte mask: padding counts characters, so a 2-byte mask
            // still pads one character per missing slot.
            (vec![("cat", "X")], "the cat sat", 'é', "the Xéé sat"),
            // CJK key over CJK text: a 2-char span, a 1-char value → 1 mask.
            (vec![("東京", "X")], "京都東京大阪", '#', "京都X#大阪"),
            // Multibyte value truncated: 4 chars of value into 2-char spans.
            (vec![("ab", "éééé")], "abab", '*', "éééé"),
            // Multibyte key, 2-char ASCII value truncated to the 1-char span.
            (vec![("é", "XY")], "ééé", '*', "XXX"),
            // Degenerate shapes.
            (vec![("xyz", "Q")], "abc", '*', "abc"),
            (vec![("abc", "Q")], "", '*', ""),
        ];
        for (pairs, text, mask, expected) in &cases {
            assert_eq!(
                &*replace_masked(pairs, text, *mask),
                *expected,
                "pairs {pairs:?} over {text:?} with mask {mask:?}"
            );
            assert_eq!(
                reference_replace_masked(pairs, text, *mask),
                *expected,
                "oracle disagrees on pairs {pairs:?} over {text:?} with mask {mask:?}"
            );
        }
    }

    #[test]
    fn masked_output_preserves_find_patterns_offsets() {
        // The spelling's whole point, made executable through the module's
        // own find_patterns the way a real pipeline runs it: compute the
        // match spans on the original text first, redact, then assert the
        // redacted output sliced at those same spans is the masked value of
        // exactly the span's length, and every character outside the spans
        // is the input's own, in place: the pre-redaction offsets stay
        // valid on the post-redaction text.
        type OffsetCase<'a> = (Vec<(&'a str, &'a str)>, &'a str, char);
        let cases: Vec<OffsetCase> = vec![
            (vec![("cat", "[REDACTED]")], "the cat sat", '*'),
            (vec![("bc", "1"), ("b", "22")], "abcbc", '#'),
            (vec![("cat", "X"), ("sat", "")], "the cat sat", 'é'),
            (vec![("東京", "éééé"), ("京都", "")], "京都東京京都", 'é'),
            (vec![("é", "XY")], "ééé", '*'),
        ];
        for (pairs, text, mask) in &cases {
            let keys: Vec<&str> = pairs.iter().map(|(key, _)| *key).collect();
            let matches = find(&keys, text);
            assert!(!matches.is_empty(), "battery row must match: {text:?}");
            let out = replace_masked(pairs, text, *mask);
            let text_chars: Vec<char> = text.chars().collect();
            let out_chars: Vec<char> = out.chars().collect();
            assert_eq!(
                out_chars.len(),
                text_chars.len(),
                "length invariant on pairs {pairs:?} over {text:?}"
            );
            let mut prev_end = 0usize;
            for &(start, end, pattern) in &matches {
                for i in prev_end..start {
                    assert_eq!(
                        out_chars[i], text_chars[i],
                        "gap char moved on pairs {pairs:?} over {text:?} at {i}"
                    );
                }
                let want: Vec<char> = masked_value(pairs[pattern].1, end - start, *mask)
                    .chars()
                    .collect();
                assert_eq!(
                    &out_chars[start..end],
                    &want[..],
                    "span content on pairs {pairs:?} over {text:?} at [{start}:{end}]"
                );
                prev_end = end;
            }
            for i in prev_end..text_chars.len() {
                assert_eq!(
                    out_chars[i], text_chars[i],
                    "gap char moved on pairs {pairs:?} over {text:?} at {i}"
                );
            }
        }
    }

    #[test]
    fn masked_length_invariant_holds_in_chars_and_byte_length_may_change() {
        // The guarantee is characters (the Python-visible unit); byte length
        // is explicitly not preserved, pinned here so nobody mistakes the
        // contract. 1 char in → 1 char out, but 1 byte in → 2 bytes out.
        let out = replace_masked(&[("a", "é")], "a", '*');
        assert_eq!(&*out, "é");
        assert_eq!(out.chars().count(), 1);
        assert_eq!(out.len(), 2); // bytes; the input's was 1
        // Padding with a multibyte mask: 2 chars in → 2 chars out, 2 bytes
        // in → 4 bytes out.
        let out = replace_masked(&[("aa", "")], "aa", 'é');
        assert_eq!(&*out, "éé");
        assert_eq!(out.chars().count(), 2);
        assert_eq!(out.len(), 4); // bytes; the input's was 2
    }

    #[test]
    fn masked_identity_answers_come_back_borrowed() {
        // The complete Cow contract, masked side: borrowed exactly when the
        // answer equals the input. No match at all: nothing is allocated.
        assert!(matches!(
            replace_masked(&[("x", "y")], "abc", '*'),
            Cow::Borrowed(s) if s == "abc"
        ));
        // Value == key: every span splices the same characters back, the
        // mask never needed.
        assert!(matches!(
            replace_masked(&[("a", "a")], "aaa", '*'),
            Cow::Borrowed(s) if s == "aaa"
        ));
        // Truncation net-identity: the value's first L chars are the key,
        // including the canonical self-feeding pair, whose every "&" span
        // truncates "&amp;" back to "&".
        assert!(matches!(
            replace_masked(&[("ab", "abcd")], "abab", '*'),
            Cow::Borrowed(s) if s == "abab"
        ));
        assert!(matches!(
            replace_masked(&[("&", "&amp;")], "&amp;", '*'),
            Cow::Borrowed(s) if s == "&amp;"
        ));
        // Padding net-identity: value + masks regrow the key exactly, with
        // an ASCII mask and with a multibyte one.
        assert!(matches!(
            replace_masked(&[("ab", "a")], "ab", 'b'),
            Cow::Borrowed(s) if s == "ab"
        ));
        assert!(matches!(
            replace_masked(&[("東京", "東")], "東京", '京'),
            Cow::Borrowed(s) if s == "東京"
        ));
        // And the other lane: a real change is owned.
        assert!(matches!(
            replace_masked(&[("a", "b")], "aaa", '*'),
            Cow::Owned(s) if s == "bbb"
        ));
        assert!(matches!(
            replace_masked(&[("a", "")], "aaa", '*'),
            Cow::Owned(s) if s == "***"
        ));
    }

    #[test]
    fn empty_masked_replacement_list_answers_the_input_borrowed() {
        // The wrapper early-exits before this, but the core's own behavior
        // on an empty map is pinned too: an automaton over no keys finds
        // nothing (building it is legal), so the input comes back borrowed;
        // the mask is irrelevant when there is nothing to pad.
        for text in ["", "abc", "a longer text with no keys at all"] {
            assert!(matches!(
                replace_masked(&[], text, '*'),
                Cow::Borrowed(s) if s == text
            ));
        }
    }

    #[test]
    fn duplicate_keys_report_the_first_pairs_value_masked() {
        // Mirror of replace_many's duplicate pin: the first pair wins for
        // the value (the shared first_id_remap routes the lookup),
        // whatever id the automaton hands back for the duplicated key.
        assert_eq!(
            &*replace_masked(&[("cat", "dog"), ("cat", "XXXXX")], "the cat sat", '*'),
            "the dog sat"
        );
        // Padding from the first pair: ("a", "") pads each 1-char span to
        // one mask; the second pair's "ZZ" never fires.
        assert_eq!(&*replace_masked(&[("a", ""), ("a", "ZZ")], "aa", '#'), "##");
        // Duplicates of a key that loses to a longer key are inert either
        // way: "abc" beats "ab", and its own value pads to the 3-char span.
        assert_eq!(
            &*replace_masked(&[("ab", "1"), ("ab", "3"), ("abc", "2")], "abc", '*'),
            "2**"
        );
    }

    #[test]
    fn every_masked_replacement_set_over_a_tiny_alphabet_matches_the_reference_and_preserves_length()
     {
        // The exhaustive sweep, masked replace side: all replacement lists
        // of size 0-2 over the keys {"a", "ab", "b"} with values from
        // {"X", ""} (repetition allowed, duplicate keys included) × all
        // texts over {"a", "b"} up to length 5, one mask char: the same
        // complete small space the replace sweep covers, so the masked
        // spelling is differentially pinned over every longest-wins /
        // resume / deletion / never-rescanned / duplicate interaction it
        // can have there (the sweep's values are all shorter-or-equal, so
        // the truncation lane is carried by the golden battery and the
        // offsets rows above). Each row asserts three things: the
        // differential against the char-space oracle, the length invariant
        // (out chars == text chars, the spelling's whole point, on every
        // row), and the Cow contract (borrowed exactly when the oracle's
        // answer equals the input). 2,709 pairs (43 lists × 63 texts), no
        // sampling.
        let keys = ["a", "ab", "b"];
        let values = ["X", ""];
        let mask = '#';
        let per_slot = keys.len() * values.len();
        let mut sets: Vec<Vec<(&str, &str)>> = vec![Vec::new()];
        for size in 1..=2 {
            for combo in 0..per_slot.pow(size) {
                let mut list = Vec::with_capacity(size as usize);
                let mut rest = combo;
                for _ in 0..size {
                    let slot = rest % per_slot;
                    list.push((keys[slot % keys.len()], values[slot / keys.len()]));
                    rest /= per_slot;
                }
                sets.push(list);
            }
        }
        let mut texts: Vec<String> = Vec::new();
        for length in 0..=5 {
            for bits in 0..(1usize << length) {
                let text: String = (0..length)
                    .map(|i| if bits & (1 << i) == 0 { 'a' } else { 'b' })
                    .collect();
                texts.push(text);
            }
        }
        for set in &sets {
            for text in &texts {
                let got = replace_masked(set, text, mask);
                let want = reference_replace_masked(set, text, mask);
                assert_eq!(&*got, want, "pairs {set:?} over {text:?}");
                assert_eq!(
                    got.chars().count(),
                    text.chars().count(),
                    "length invariant on pairs {set:?} over {text:?}"
                );
                assert_eq!(
                    matches!(&got, Cow::Borrowed(_)),
                    want == text.as_str(),
                    "Cow contract: pairs {set:?} over {text:?}"
                );
            }
        }
    }

    // --- the compiled spelling (CompiledPatterns) --------------------------
    //
    // The parity gates: every compiled scan is the free function's own
    // scan over the held automaton, so the two spellings must agree
    // everywhere the free batteries reach, plus the call-time validation
    // contract pinned on its own error contents.

    /// Compiles `patterns` once, panicking on nothing (a build failure
    /// here is a bug in the test, not a case).
    fn compiled(patterns: &[&str]) -> CompiledPatterns {
        CompiledPatterns::build(patterns).unwrap_or_else(|err| panic!("build failed: {err}"))
    }

    /// The compiled find in the tuple shape the `find` helper speaks, so
    /// the parity assertions compare like with like.
    fn compiled_find(cp: &CompiledPatterns, text: &str) -> Vec<(usize, usize, usize)> {
        cp.find(text)
            .into_iter()
            .map(|m| (m.start, m.end, m.pattern))
            .collect()
    }

    #[test]
    fn compiled_find_and_count_parity_over_the_tiny_alphabet_sweep() {
        // The exhaustive sweep, compiled side: the same 2,520 pairs the
        // free spelling's own sweep covers (every pattern list of size 0-3
        // over {"a", "ab", "b"} × every text over {"a", "b"} up to length
        // 5), each list compiled once and both find spellings and both
        // count spellings run over it, exact list/number equality with
        // the free functions and the char-space reference.
        let pool = ["a", "ab", "b"];
        let mut pattern_lists: Vec<Vec<&str>> = vec![Vec::new()];
        for size in 1..=3 {
            for combo in 0..pool.len().pow(size) {
                let mut list = Vec::with_capacity(size as usize);
                let mut rest = combo;
                for _ in 0..size {
                    list.push(pool[rest % pool.len()]);
                    rest /= pool.len();
                }
                pattern_lists.push(list);
            }
        }
        let mut texts: Vec<String> = Vec::new();
        for length in 0..=5 {
            for bits in 0..(1usize << length) {
                let text: String = (0..length)
                    .map(|i| if bits & (1 << i) == 0 { 'a' } else { 'b' })
                    .collect();
                texts.push(text);
            }
        }
        for patterns in &pattern_lists {
            let cp = compiled(patterns);
            for text in &texts {
                let found = compiled_find(&cp, text);
                assert_eq!(
                    found,
                    find(patterns, text),
                    "compiled/free find disagreement on {patterns:?} over {text:?}"
                );
                assert_eq!(
                    found,
                    reference(patterns, text),
                    "compiled/reference disagreement on {patterns:?} over {text:?}"
                );
                assert_eq!(
                    cp.count(text),
                    count(patterns, text),
                    "compiled/free count disagreement on {patterns:?} over {text:?}"
                );
            }
        }
    }

    #[test]
    fn compiled_find_parity_over_the_golden_and_multibyte_batteries() {
        // The golden overlap rows and the multibyte mapping battery's own
        // rows (extracted from the pinned expectations above), re-run
        // through one compiled fixture per row: the byte→char conversion
        // pass and the duplicate first-index rule must survive the
        // compiled route exactly.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let alternating = format!("é{}é{}é", 'b', 'b');
        type Case<'a> = (Vec<&'a str>, String);
        let cases: Vec<Case> = vec![
            (vec!["abc", "abcd"], "abcd".to_string()),
            (vec!["abcd", "abc"], "abcd".to_string()),
            (vec!["bcd", "cd"], "abcdcd".to_string()),
            (vec!["ab", "abc", "abcd"], "abcdabcab".to_string()),
            (vec!["abc", "abc"], "abcabc".to_string()),
            (vec!["abcd", "abc", "abcd"], "abcd".to_string()),
            (Vec::new(), "abc".to_string()),
            (vec!["café"], "café café".to_string()),
            (vec!["cafe\u{301}"], "cafe\u{301} ok".to_string()),
            (vec!["東京", "京都"], "京都東京京都".to_string()),
            (vec![family], format!("hi{family}!")),
            (vec!["ab"], "éabéab".to_string()),
            (vec!["b", "é"], alternating),
            (vec!["éé", "é"], "ééé".to_string()),
        ];
        for (patterns, text) in &cases {
            let cp = compiled(patterns);
            assert_eq!(
                compiled_find(&cp, text),
                find(patterns, text),
                "compiled/free disagreement on {patterns:?} over {text:?}"
            );
            assert_eq!(
                cp.count(text),
                count(patterns, text),
                "compiled/free count disagreement on {patterns:?} over {text:?}"
            );
        }
    }

    #[test]
    fn compiled_replace_parity_over_the_tiny_alphabet_sweep() {
        // The exhaustive sweep, replace side: every replacement list of
        // size 0-2 over the keys {"a", "ab", "b"} with values {"X", ""},
        // each list's key set compiled once and the same pairs validated
        // and spliced through the compiled route, exact equality with the
        // free replace and the char-space oracle, plus the Cow contract
        // (borrowed exactly when the oracle's answer equals the input).
        let keys = ["a", "ab", "b"];
        let values = ["X", ""];
        let per_slot = keys.len() * values.len();
        let mut sets: Vec<Vec<(&str, &str)>> = vec![Vec::new()];
        for size in 1..=2 {
            for combo in 0..per_slot.pow(size) {
                let mut list = Vec::with_capacity(size as usize);
                let mut rest = combo;
                for _ in 0..size {
                    let slot = rest % per_slot;
                    list.push((keys[slot % keys.len()], values[slot / keys.len()]));
                    rest /= per_slot;
                }
                sets.push(list);
            }
        }
        let mut texts: Vec<String> = Vec::new();
        for length in 0..=5 {
            for bits in 0..(1usize << length) {
                let text: String = (0..length)
                    .map(|i| if bits & (1 << i) == 0 { 'a' } else { 'b' })
                    .collect();
                texts.push(text);
            }
        }
        for set in &sets {
            let key_list: Vec<&str> = set.iter().map(|(key, _)| *key).collect();
            let cp = compiled(&key_list);
            let values_map = cp
                .replace_values(set)
                .unwrap_or_else(|err| panic!("validation failed on {set:?}: {}", err.message()));
            for text in &texts {
                let got = cp
                    .replace_many(text, &values_map)
                    .unwrap_or_else(|err| panic!("splice refused on {text:?}: {err}"));
                let want = replace(set, text);
                assert_eq!(&*got, &*want, "pairs {set:?} over {text:?}");
                assert_eq!(
                    matches!(&got, Cow::Borrowed(_)),
                    matches!(&want, Cow::Borrowed(_)),
                    "Cow contract: pairs {set:?} over {text:?}"
                );
                let masked = cp
                    .replace_many_masked(text, &values_map, '#')
                    .unwrap_or_else(|err| panic!("masked splice refused on {text:?}: {err}"));
                let want_masked = replace_masked(set, text, '#');
                assert_eq!(
                    &*masked, &*want_masked,
                    "masked pairs {set:?} over {text:?}"
                );
            }
        }
    }

    #[test]
    fn compiled_replace_validation_is_the_exact_key_set() {
        // The call-time contract, pinned on the error contents: unknown
        // keys and missing values are each refused, the exact key set
        // passes, and duplicates in the compiled list collapse to the one
        // dict key (the set semantics, not list-position semantics).
        let cp = compiled(&["cat", "catalogue", "cat"]);
        // The exact set passes (order-free: the pairs are a slice, the
        // dict spelling has no order at all).
        let pairs = [("catalogue", "Y"), ("cat", "X")];
        assert!(cp.replace_values(&pairs).is_ok());
        // An unknown key is refused and named.
        let err = cp
            .replace_values(&[("cat", "X"), ("dog", "Z")])
            .unwrap_err();
        assert_eq!(err.unknown, vec!["dog".to_string()]);
        assert_eq!(err.missing, 1); // "catalogue" left unvalued
        assert!(err.message().contains("\"dog\""));
        assert!(err.message().contains("1 pattern(s) missing a value"));
        // A missing pattern is refused with its count.
        let err = cp.replace_values(&[("cat", "X")]).unwrap_err();
        assert!(err.unknown.is_empty());
        assert_eq!(err.missing, 1);
        // The empty compiled list accepts only the empty map.
        let empty = compiled(&[]);
        assert!(empty.replace_values(&[]).is_ok());
        assert_eq!(
            empty.replace_values(&[("a", "b")]).unwrap_err(),
            ReplacementsMismatch {
                unknown: vec!["a".to_string()],
                missing: 0
            }
        );
        // Duplicates in the pairs slice collapse to the one key (set
        // semantics), and first-pair-wins routing is pinned through the
        // parity sweep above (duplicate keys in the free slice spelling):
        // here the duplicate-only pairing is a missing failure, because
        // "catalogue" stays unvalued.
        assert_eq!(
            cp.replace_values(&[("cat", "first"), ("cat", "second")])
                .unwrap_err()
                .missing,
            1
        );
        // len mirrors the source list, duplicates included.
        assert_eq!(cp.pattern_count(), 3);
        assert_eq!(empty.pattern_count(), 0);
    }

    #[test]
    fn duplicate_unknown_pairs_are_one_unknown_key_not_two() {
        // The validation counts DISTINCT keys: the pre-fix spelling
        // pushed one `unknown` entry PER PAIR while `values` held one
        // entry per distinct key, so `values.len() - unknown.len()`
        // underflowed on duplicate unknown keys — a debug panic
        // ("attempt to subtract with overflow"), and a release wrap that
        // answered missing == 0 while the message named "dog" twice. One
        // unknown key, reported once, the missing count intact.
        let cp = compiled(&["cat"]);
        let err = cp
            .replace_values(&[("dog", "1"), ("dog", "2")])
            .unwrap_err();
        assert_eq!(err.unknown, vec!["dog".to_string()]);
        assert_eq!(err.missing, 1);
        assert_eq!(
            err.message(),
            "replacements must pair every compiled pattern with a value \
             (no others): unknown keys [\"dog\"], 1 pattern(s) missing a value"
        );
        // Mixed: the known key keeps its value and the duplicated unknown
        // still counts once (missing == 0: "cat" is valued).
        let err = cp
            .replace_values(&[("cat", "X"), ("dog", "1"), ("dog", "2")])
            .unwrap_err();
        assert_eq!(err.unknown, vec!["dog".to_string()]);
        assert_eq!(err.missing, 0);
    }

    #[test]
    #[should_panic(expected = "empty pattern")]
    fn empty_pattern_is_a_core_precondition_violation() {
        // The module docs' non-empty-pattern precondition is enforced
        // Rust-side too, at the one choke point every entry path shares
        // (build_leftmost, scan_impl::find_unescaped's pattern): the pyo3
        // wrapper's ValueError is the Python spelling of this refusal.
        let _ = find_patterns(&[""], "abc");
    }

    #[test]
    #[should_panic(expected = "empty pattern")]
    fn the_compiled_build_refuses_the_empty_pattern_too() {
        // The compiled spelling builds through the same choke point, so
        // the assert covers it by construction — pinned so the choke-point
        // claim cannot silently rot.
        let _ = CompiledPatterns::build(&["cat", ""]);
    }

    #[test]
    fn compiled_matches_the_free_functions_over_multibyte_random_texts() {
        // The multibyte random sweep, compiled side: the same deterministic
        // LCG texts the free spelling's sweep builds, the compiled fixture
        // built once outside the loop, find/count/replace parity plus the
        // replace-side validation feeding a per-text value map keyed by
        // the fixed pattern set.
        let alphabet = ['a', 'b', 'é', '\u{301}', '東', '京', '\u{1F980}'];
        let patterns = ["éa", "東京", "\u{1F980}", "ab", "b\u{301}"];
        let cp = compiled(&patterns);
        let pairs: Vec<(&str, &str)> = patterns.iter().map(|p| (*p, "X")).collect();
        let values = cp.replace_values(&pairs).expect("the fixed set validates");
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for case in 0..200u64 {
            let length = (case % 40) as usize;
            let text: String = (0..length)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    alphabet[(state >> 33) as usize % alphabet.len()]
                })
                .collect();
            assert_eq!(
                compiled_find(&cp, &text),
                find(&patterns, &text),
                "case {case}: {text:?}"
            );
            assert_eq!(cp.count(&text), count(&patterns, &text), "case {case}");
            assert_eq!(
                cp.replace_many(&text, &values)
                    .unwrap_or_else(|err| panic!("splice refused on {text:?}: {err}")),
                replace(&pairs, &text),
                "case {case}: {text:?}"
            );
        }
    }

    // --- the output ceiling ---------------------------------------------
    //
    // The splice's size is computed before anything is allocated and
    // refused past MAX_OUTPUT_BYTES; a sub-ceiling allocator refusal is a
    // catchable error via try_reserve. The boundary pins below build
    // 32 MiB outputs (the ceiling's exact width) — a few hundred ms of
    // scan, one 32 MiB buffer, no more.

    #[test]
    fn the_output_ceiling_is_exact_at_the_boundary() {
        // output == ceiling: succeeds. text.len() == MAX_OUTPUT_BYTES with
        // a 1-byte value keeps the splice's arithmetic exactly on the
        // boundary.
        let text = "a".repeat(MAX_OUTPUT_BYTES);
        let got = replace_many(&text, &[("a", "b")]).expect("the exact ceiling must succeed");
        assert_eq!(got.len(), MAX_OUTPUT_BYTES);
        // ceiling + 1: refused, nothing built.
        let text = "a".repeat(MAX_OUTPUT_BYTES + 1);
        let err = replace_many(&text, &[("a", "b")]).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { requested } if requested == MAX_OUTPUT_BYTES + 1),
            "ceiling+1 must name the refused size: {err}"
        );
    }

    #[test]
    fn the_reported_short_key_huge_value_bomb_is_refused() {
        // The reported repro, exact: 1000 matches x a 40MB value asked for
        // ~40GB. The size pass refuses it before any allocation; the error
        // names the ceiling so the caller can plan around it.
        let text = "a".repeat(1000);
        let err = replace_many(&text, &[("a", &"y".repeat(40_000_000))]).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { .. }),
            "{err}"
        );
        assert!(err.to_string().contains("ceiling"), "{err}");
    }

    #[test]
    fn many_short_matches_cannot_amplify_past_the_ceiling() {
        // The amplification axis the boundary pin does not cover: MANY
        // matches, each adding a few bytes. 1M matches x 40 bytes = 40MB
        // (over), refused with the computed size; the same shape under the
        // ceiling still works.
        let text = "a".repeat(1_000_000);
        let err = replace_many(&text, &[("a", &"y".repeat(40))]).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { .. }),
            "{err}"
        );
        let ok = replace_many(&text, &[("a", &"y".repeat(8))]).expect("under the ceiling");
        assert_eq!(ok.len(), 8_000_000);
    }

    #[test]
    fn multibyte_values_land_whole_at_the_ceiling() {
        // The ceiling is in bytes (the scan's unit), and no value is ever
        // truncated mid-character — values are written whole or the call
        // is refused. A multibyte-value map whose computed size lands
        // exactly on the ceiling splices byte-exactly and stays valid UTF-8.
        let pairs = 16_777_216usize; // 32MiB / 2
        let text = "é".repeat(pairs); // 2 bytes per key
        // A 2-byte value that differs from its key: the splice lands
        // byte-exactly on the ceiling, multibyte values whole.
        let got = replace_many(&text, &[("é", "ß")])
            .expect("the exact ceiling must succeed with multibyte values");
        assert_eq!(got.len(), MAX_OUTPUT_BYTES);
        assert_eq!(got, "ß".repeat(pairs));
        let err = replace_many(&text, &[("é", "béé")]).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { .. }),
            "{err}"
        );
    }

    #[test]
    fn an_identity_output_over_the_ceiling_is_refused_too() {
        // The documented price: the ceiling applies to the computed size,
        // before the identity comparison can return the input borrowed —
        // a >ceiling "identity" replace is the amplification shape
        // wearing a disguise (value == key over 33M matches).
        let text = "a".repeat(MAX_OUTPUT_BYTES + 1);
        let err = replace_many(&text, &[("a", "a")]).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { .. }),
            "{err}"
        );
    }

    #[test]
    fn the_masked_spelling_has_no_ceiling_because_it_cannot_amplify() {
        // Length-preserving in CHARACTERS; on this all-ASCII shape the
        // byte size is the input's too, so a short key cannot amplify and
        // the masked splice runs uncapped (the ceiling lives in
        // splice_bounded for both unmasked lanes). 33 MiB in, 33 MiB out. The multibyte side —
        // bytes may grow, bounded by 4 × chars — is pinned by
        // masked_byte_length_is_bounded_by_four_times_the_chars.
        let text = "a".repeat(MAX_OUTPUT_BYTES + 1);
        let masked = replace_many_masked(&text, &[("a", "x")], '*')
            .unwrap_or_else(|err| panic!("masked splice refused: {err}"));
        assert_eq!(masked.len(), text.len());
    }

    #[test]
    fn masked_byte_length_is_bounded_by_four_times_the_chars() {
        // The honest byte story (the claim the doc once made — that the
        // masked output's BYTE size is the input's — is false): the
        // guarantee is characters, and bytes are bounded, not preserved.
        // A 1-byte key masked to a 4-byte value character per span grows
        // 1_000_000 bytes to 4_000_000 — the 4 × chars_in bound exactly —
        // while the character counts stay equal (the truncation branch
        // spends the whole per-character budget: one 4-byte value char
        // per 1-byte span).
        let text = "a".repeat(1_000_000);
        let masked = replace_many_masked(&text, &[("a", "\u{1d54f}")], '*')
            .unwrap_or_else(|err| panic!("masked splice refused: {err}"));
        assert_eq!(masked.chars().count(), text.chars().count());
        assert!(masked.len() > text.len());
        assert_eq!(masked.len(), 4 * text.chars().count());
    }

    #[test]
    fn the_compiled_spelling_shares_the_ceiling() {
        // One splice, one bound: the compiled lane refuses identically
        // (the identity contract with the free spelling extends to the
        // refusal).
        let cp = CompiledPatterns::build(&["a"]).expect("build");
        let value = "y".repeat(40);
        let values_map = cp
            .replace_values(&[("a", &value)])
            .unwrap_or_else(|err| panic!("validation failed: {}", err.message()));
        let text = "a".repeat(1_000_000);
        let err = cp.replace_many(&text, &values_map).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { .. }),
            "{err}"
        );
        let free_err = replace_many(&text, &[("a", &value)]).unwrap_err();
        assert_eq!(err.to_string(), free_err.to_string());
    }

    #[test]
    fn compiled_replace_single_key_returns_missing_value_error() {
        let cp = compiled(&["cat"]);
        let empty = HashMap::new();
        let err = cp.replace_many("cat", &empty).unwrap_err();
        assert!(
            matches!(err, ReplaceError::MissingValue { ref pattern } if pattern == "cat"),
            "expected MissingValue naming 'cat', got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "missing replacement value for compiled pattern \"cat\""
        );
    }

    #[test]
    fn compiled_replace_multi_key_returns_missing_value_error() {
        let cp = compiled(&["cat", "dog", "bird"]);
        let partial = HashMap::from([("cat", "X")]);
        let err = cp.replace_many("cat and dog", &partial).unwrap_err();
        // Deterministic compiled-order reporting: "dog" precedes "bird".
        assert!(
            matches!(err, ReplaceError::MissingValue { ref pattern } if pattern == "dog"),
            "expected MissingValue naming first missing pattern 'dog', got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "missing replacement value for compiled pattern \"dog\""
        );
    }

    #[test]
    fn compiled_replace_masked_returns_missing_value_error() {
        let cp = compiled(&["cat", "dog"]);
        let partial = HashMap::from([("cat", "X")]);
        let err = cp
            .replace_many_masked("cat and dog", &partial, '*')
            .unwrap_err();
        assert!(
            matches!(err, ReplaceError::MissingValue { ref pattern } if pattern == "dog"),
            "expected MissingValue naming 'dog', got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "missing replacement value for compiled pattern \"dog\""
        );
    }

    #[test]
    fn single_key_multibyte_shrink_matches_multi_key_and_preserves_identity() {
        // Multibyte key shrinking to a shorter ASCII value (and to empty),
        // exercising the `value.len() < key.len()` closed-form byte arithmetic
        // in `scan_replace_single`, exact output byte length, multi-key parity,
        // and the `Cow::Borrowed` identity contract.
        let text = "pre-🦀🦀-mid-🦀-post";
        let single = replace_many(text, &[("🦀", "x")]).expect("single-key shrink");
        let multi =
            replace_many(text, &[("🦀", "x"), ("NEVER_MATCHES", "y")]).expect("multi-key shrink");
        assert_eq!(&*single, "pre-xx-mid-x-post");
        assert_eq!(single.len(), text.len() - 3 * ("🦀".len() - "x".len()));
        assert_eq!(&*single, &*multi);
        assert!(matches!(single, Cow::Owned(_)));

        // Shrinking to empty deletes every multibyte match cleanly.
        let deleted = replace_many(text, &[("🦀", "")]).expect("single-key delete");
        assert_eq!(&*deleted, "pre--mid--post");
        assert_eq!(deleted.len(), text.len() - 3 * "🦀".len());

        // Identity cases come back borrowed without allocating a new buffer.
        let same = replace_many(text, &[("🦀", "🦀")]).expect("single-key identity");
        assert!(matches!(same, Cow::Borrowed(s) if s == text));
        let absent = replace_many(text, &[("東京", "x")]).expect("single-key no-match");
        assert!(matches!(absent, Cow::Borrowed(s) if s == text));
    }

    #[test]
    #[should_panic(expected = "empty pattern")]
    fn replace_many_single_empty_key_panics() {
        let _ = replace_many("abc", &[("", "x")]);
    }

    #[test]
    fn multi_key_replace_enforces_the_output_ceiling() {
        // Two distinct keys force the general Aho-Corasick splice lane
        // (`scan_replace`), exercising its size pass, ceiling refusal,
        // and `try_reserve` splice on both free and compiled entry points.
        let text = "ab".repeat(500);
        let big = "x".repeat(40_000);
        let pairs = [("a", big.as_str()), ("b", big.as_str())];
        let expected_requested = 1_000 * big.len();
        assert!(expected_requested > MAX_OUTPUT_BYTES);

        let err = replace_many(&text, &pairs).unwrap_err();
        assert!(
            matches!(err, ReplaceError::OutputOverCeiling { requested } if requested == expected_requested),
            "unexpected error: {err}"
        );

        let cp = compiled(&["a", "b"]);
        let values = cp.replace_values(&pairs).expect("valid multi-key map");
        let compiled_err = cp.replace_many(&text, &values).unwrap_err();
        assert!(
            matches!(compiled_err, ReplaceError::OutputOverCeiling { requested } if requested == expected_requested),
            "unexpected compiled error: {compiled_err}"
        );
        assert_eq!(err.to_string(), compiled_err.to_string());

        // Sub-ceiling multi-key splice exercises `try_reserve` and output assembly.
        let small = "z".repeat(64);
        let ok = replace_many(&text, &[("a", small.as_str()), ("b", small.as_str())])
            .expect("sub-ceiling multi-key splice must succeed");
        assert_eq!(ok.len(), 1_000 * small.len());
    }

    #[test]
    fn multi_key_replace_is_exact_at_the_output_ceiling_boundary() {
        // Two distinct active keys force `scan_replace` (the Aho-Corasick lane)
        // at both exact boundary points: `== MAX_OUTPUT_BYTES` succeeds and
        // `== MAX_OUTPUT_BYTES + 1` is refused on both free and compiled entry
        // points.
        let mib = 1024 * 1024;
        let val_a = "x".repeat(mib);
        let val_b = "y".repeat(mib);
        let pairs = [("a", val_a.as_str()), ("b", val_b.as_str())];
        let cp = compiled(&["a", "b"]);
        let values = cp.replace_values(&pairs).expect("valid multi-key map");

        let exact_text = "ab".repeat(16); // 32 matches * 1 MiB == 32 MiB
        let free_ok = replace_many(&exact_text, &pairs)
            .expect("multi-key splice at exact ceiling must succeed");
        assert_eq!(free_ok.len(), MAX_OUTPUT_BYTES);
        assert!(free_ok.starts_with(&val_a));
        assert!(free_ok.ends_with(&val_b));

        let compiled_ok = cp
            .replace_many(&exact_text, &values)
            .expect("compiled multi-key splice at exact ceiling must succeed");
        assert_eq!(compiled_ok.len(), MAX_OUTPUT_BYTES);
        assert_eq!(compiled_ok, free_ok);

        let over_text = format!("{exact_text}z"); // 32 MiB + 1 byte tail
        let free_err = replace_many(&over_text, &pairs).unwrap_err();
        assert!(
            matches!(free_err, ReplaceError::OutputOverCeiling { requested } if requested == MAX_OUTPUT_BYTES + 1),
            "free multi-key ceiling+1 must name exact refused size: {free_err}"
        );
        let compiled_err = cp.replace_many(&over_text, &values).unwrap_err();
        assert!(
            matches!(compiled_err, ReplaceError::OutputOverCeiling { requested } if requested == MAX_OUTPUT_BYTES + 1),
            "compiled multi-key ceiling+1 must name exact refused size: {compiled_err}"
        );
        assert_eq!(free_err.to_string(), compiled_err.to_string());
    }

    // --- case-insensitive matching, canonical dedup, and the bounded build --

    fn compiled_with(patterns: &[&str], case_matching: PatternCaseMatching) -> CompiledPatterns {
        CompiledPatterns::build_with_options(patterns, CompiledPatternsOptions { case_matching })
            .unwrap_or_else(|err| panic!("build failed: {err}"))
    }

    fn tuples(matches: Vec<PatternMatch>) -> Vec<(usize, usize, usize)> {
        matches
            .into_iter()
            .map(|m| (m.start, m.end, m.pattern))
            .collect()
    }

    /// The simple fold of `text` as scalars (the same mapping the matcher's
    /// Unicode mode applies), the char-space input every case-insensitive
    /// oracle below walks.
    fn fold_with(text: &str, fold: fn(char) -> char) -> Vec<char> {
        text.chars().map(fold).collect()
    }

    /// ASCII-only folding, the [`PatternCaseMatching::AsciiInsensitive`]
    /// oracle's mapping: letters fold, every other scalar compares exactly.
    fn ascii_fold(c: char) -> char {
        c.to_ascii_lowercase()
    }

    /// The brute-force leftmost-longest find over the folded scalars: the
    /// case-insensitive mirror of `reference`, in the same lockstep
    /// discipline. A canonical pattern's first original index is the one a
    /// match reports, exactly the compiled automaton's dedup rule.
    fn reference_find_with(
        patterns: &[&str],
        text: &str,
        fold: fn(char) -> char,
    ) -> Vec<(usize, usize, usize)> {
        let folded_text = fold_with(text, fold);
        let folded_patterns: Vec<Vec<char>> = patterns.iter().map(|p| fold_with(p, fold)).collect();
        let mut first: HashMap<Vec<char>, usize> = HashMap::with_capacity(patterns.len());
        for (index, pattern) in folded_patterns.iter().enumerate() {
            first.entry(pattern.clone()).or_insert(index);
        }
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < folded_text.len() {
            let mut best: Option<(usize, usize)> = None;
            for (index, pattern) in folded_patterns.iter().enumerate() {
                if best.is_none_or(|(len, _)| pattern.len() > len)
                    && !pattern.is_empty()
                    && folded_text[pos..].starts_with(pattern)
                {
                    best = Some((pattern.len(), index));
                }
            }
            match best {
                Some((len, index)) => {
                    out.push((pos, pos + len, first[&folded_patterns[index]]));
                    pos += len;
                }
                None => pos += 1,
            }
        }
        out
    }

    /// The brute-force leftmost-longest replace over the folded scalars: the
    /// case-insensitive mirror of `reference_replace`, splicing the first
    /// pair's value for a duplicated folded key (the same strict `>` that
    /// keeps the first on length ties).
    fn reference_replace_with(
        pairs: &[(&str, &str)],
        text: &str,
        fold: fn(char) -> char,
    ) -> String {
        let raw: Vec<char> = text.chars().collect();
        let folded_text = fold_with(text, fold);
        let folded_pairs: Vec<(Vec<char>, &str)> = pairs
            .iter()
            .map(|(key, value)| (fold_with(key, fold), *value))
            .collect();
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let mut best: Option<(usize, usize)> = None;
            for (index, (key, _)) in folded_pairs.iter().enumerate() {
                if best.is_none_or(|(len, _)| key.len() > len)
                    && !key.is_empty()
                    && folded_text[pos..].starts_with(key)
                {
                    best = Some((key.len(), index));
                }
            }
            match best {
                Some((len, index)) => {
                    out.push_str(folded_pairs[index].1);
                    pos += len;
                }
                None => {
                    out.push(raw[pos]);
                    pos += 1;
                }
            }
        }
        out
    }

    /// The masked mirror of `reference_replace_with`, the mask rule spelled
    /// inline so the differential is against an independent implementation.
    fn reference_replace_masked_with(
        pairs: &[(&str, &str)],
        text: &str,
        mask: char,
        fold: fn(char) -> char,
    ) -> String {
        let raw: Vec<char> = text.chars().collect();
        let folded_text = fold_with(text, fold);
        let folded_pairs: Vec<(Vec<char>, &str)> = pairs
            .iter()
            .map(|(key, value)| (fold_with(key, fold), *value))
            .collect();
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let mut best: Option<(usize, usize)> = None;
            for (index, (key, _)) in folded_pairs.iter().enumerate() {
                if best.is_none_or(|(len, _)| key.len() > len)
                    && !key.is_empty()
                    && folded_text[pos..].starts_with(key)
                {
                    best = Some((key.len(), index));
                }
            }
            match best {
                Some((len, index)) => {
                    let value = folded_pairs[index].1.chars();
                    let mut emitted = 0usize;
                    for ch in value {
                        if emitted == len {
                            break;
                        }
                        out.push(ch);
                        emitted += 1;
                    }
                    out.extend(std::iter::repeat_n(mask, len - emitted));
                    pos += len;
                }
                None => {
                    out.push(raw[pos]);
                    pos += 1;
                }
            }
        }
        out
    }

    #[test]
    fn the_options_build_refuses_empty_patterns_without_panicking() {
        let err =
            CompiledPatterns::build_with_options(&["cat", ""], CompiledPatternsOptions::default())
                .err()
                .expect("an empty pattern must be refused");
        assert!(matches!(err, PatternBuildError::EmptyPattern));
        assert_eq!(err.to_string(), "empty pattern");
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn the_bounded_heuristic_keeps_the_dfa_to_small_vocabularies() {
        // Inside both caps and at each exact boundary: the auto selector's
        // dense DFA.
        let cp = compiled(&["cat", "catalogue"]);
        assert_eq!(cp.ac.kind(), AhoCorasickKind::DFA);
        let at_byte_cap = "x".repeat(DFA_TOTAL_BYTES_CAP);
        assert_eq!(
            compiled(&[at_byte_cap.as_str()]).ac.kind(),
            AhoCorasickKind::DFA
        );
        let at_count_cap: Vec<String> = (0..DFA_PATTERN_CAP).map(|i| format!("p{i:03}")).collect();
        let refs: Vec<&str> = at_count_cap.iter().map(String::as_str).collect();
        assert_eq!(compiled(&refs).ac.kind(), AhoCorasickKind::DFA);
        // Canonical deduplication happens before either cap is measured.
        let refs: Vec<&str> = (0..=DFA_PATTERN_CAP)
            .map(|index| if index % 2 == 0 { "Cat" } else { "cat" })
            .collect();
        let cp = compiled_with(&refs, PatternCaseMatching::AsciiInsensitive);
        assert_eq!(cp.canonical.len(), 1);
        assert_eq!(cp.ac.kind(), AhoCorasickKind::DFA);
        // One pattern over the byte cap: the DFA is never attempted.
        let long = "x".repeat(DFA_TOTAL_BYTES_CAP + 1);
        let cp = compiled(&[long.as_str()]);
        assert_eq!(cp.ac.kind(), AhoCorasickKind::ContiguousNFA);
        // One pattern past the count cap, all tiny: the same lean shape.
        let many: Vec<String> = (0..=DFA_PATTERN_CAP).map(|i| format!("p{i:03}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(compiled(&refs).ac.kind(), AhoCorasickKind::ContiguousNFA);
        // The lean automaton is not merely built: it matches, on both the
        // compiled and the free spelling (the shared builder).
        let text = format!("a{long}b");
        let expected = vec![PatternMatch {
            start: 1,
            end: 1 + long.len(),
            pattern: 0,
        }];
        assert_eq!(compiled(&[long.as_str()]).find(&text), expected);
        assert_eq!(
            find_patterns(&[long.as_str()], &text).expect("free build"),
            expected
        );
    }

    #[test]
    fn canonical_dedup_reports_the_first_original_index() {
        let cp = compiled_with(
            &["Cat", "cat", "DOG"],
            PatternCaseMatching::AsciiInsensitive,
        );
        assert_eq!(cp.pattern_count(), 3);
        assert_eq!(cp.canonical.len(), 2);
        assert_eq!(tuples(cp.find("CAT dog")), vec![(0, 3, 0), (4, 7, 2)]);
        assert_eq!(cp.count("CAT dog CAT"), 3);
        // A Unicode-folded duplicate collapses the same way.
        let cp = compiled_with(
            &["İstanbul", "istanbul"],
            PatternCaseMatching::UnicodeInsensitive,
        );
        assert_eq!(cp.pattern_count(), 2);
        assert_eq!(cp.canonical.len(), 1);
        assert_eq!(tuples(cp.find("İSTANBUL")), vec![(0, 8, 0)]);
    }

    #[test]
    fn case_insensitive_golden_cases_are_pinned() {
        // ASCII-insensitive: letters fold, non-ASCII scalars compare exactly.
        let cp = compiled_with(&["Cat", "DOG", "É"], PatternCaseMatching::AsciiInsensitive);
        let text = "the CAT sat with a dog";
        assert_eq!(tuples(cp.find(text)), vec![(4, 7, 0), (19, 22, 1)]);
        assert_eq!(cp.count(text), 2);
        assert_eq!(tuples(cp.find("é É")), vec![(2, 3, 2)]);
        // Supplied keys resolve through their canonical form, regardless of
        // how they are spelled in the call-time map.
        let values = cp
            .replace_values(&[("CAT", "X"), ("dog", "Y"), ("É", "E")])
            .expect("every canonical pattern is valued");
        assert_eq!(
            &*cp.replace_many(text, &values).expect("splice"),
            "the X sat with a Y"
        );
        assert_eq!(
            &*cp.replace_many_masked(text, &values, '*').expect("masked"),
            "the X** sat with a Y**"
        );

        // Unicode shrinkage: `İ` (2 bytes) folds to `i` (1 byte).
        let cp = compiled_with(
            &["İstanbul", "STRAẞE"],
            PatternCaseMatching::UnicodeInsensitive,
        );
        assert_eq!(
            tuples(cp.find("iSTANBUL then İstanbul")),
            vec![(0, 8, 0), (14, 22, 0)]
        );
        // `ẞ` (3 bytes) folds to `ß` (2 bytes); `ss` is not a simple fold.
        assert_eq!(
            tuples(cp.find("strasse STRAẞE straße")),
            vec![(8, 14, 1), (15, 21, 1)]
        );

        // Unicode growth: `Ⱥ` (2 bytes) folds to `ⱥ` (3 bytes), same for `Ⱦ`.
        let cp = compiled_with(&["Ⱥ", "Ⱦ"], PatternCaseMatching::UnicodeInsensitive);
        assert_eq!(tuples(cp.find("xⱥyȾz")), vec![(1, 2, 0), (3, 4, 1)]);
        assert_eq!(tuples(cp.find("xȺyȾz")), vec![(1, 2, 0), (3, 4, 1)]);
        let values = cp
            .replace_values(&[("Ⱥ", "A"), ("Ⱦ", "B")])
            .expect("exact set");
        assert_eq!(&*cp.replace_many("xȺyȾ", &values).expect("splice"), "xAyB");
        assert_eq!(
            &*cp.replace_many_masked("xȺyȾ", &values, '*')
                .expect("masked"),
            "xAyB"
        );

        // Mixed growth then shrinkage: the cumulative delta crosses zero
        // (`Ⱥİ` folds to `ⱥi`, 4 raw bytes and 4 folded bytes).
        let cp = compiled_with(&["i", "ⱥi"], PatternCaseMatching::UnicodeInsensitive);
        assert_eq!(tuples(cp.find("Ⱥİ")), vec![(0, 2, 1)]);
        assert_eq!(tuples(cp.find("xİ")), vec![(1, 2, 0)]);
    }

    #[test]
    fn case_insensitive_replacements_keep_the_cow_and_length_contracts() {
        let cp = compiled_with(&["Cat"], PatternCaseMatching::AsciiInsensitive);
        // Identity returns are borrowed, exactly as on the case-sensitive lane.
        let values = cp.replace_values(&[("cat", "cat")]).expect("exact set");
        assert!(matches!(
            cp.replace_many("cat", &values).expect("splice"),
            Cow::Borrowed(s) if s == "cat"
        ));
        assert!(matches!(
            cp.replace_many_masked("cat", &values, '*').expect("masked"),
            Cow::Borrowed(s) if s == "cat"
        ));
        // No match at all: borrowed, nothing allocated.
        assert!(matches!(
            cp.replace_many("nothing", &values).expect("splice"),
            Cow::Borrowed(s) if s == "nothing"
        ));
        // The masked spelling stays count-preserving on a folded haystack,
        // counting the raw matched span (`İ` is one character).
        let cp = compiled_with(&["İ"], PatternCaseMatching::UnicodeInsensitive);
        let values = cp.replace_values(&[("İ", "")]).expect("exact set");
        let masked = cp.replace_many_masked("aİb", &values, '#').expect("masked");
        assert_eq!(&*masked, "a#b");
        assert_eq!(masked.chars().count(), "aİb".chars().count());
    }

    #[test]
    fn case_insensitive_replacements_refuse_two_keys_for_one_pattern() {
        let cp = compiled_with(&["Cat"], PatternCaseMatching::AsciiInsensitive);
        // Each key resolves on its own, so validation passes; the splice
        // must refuse rather than pick one by map order.
        let values = cp
            .replace_values(&[("Cat", "X"), ("cat", "Y")])
            .expect("each key resolves to the one pattern");
        let err = cp.replace_many("CAT", &values).unwrap_err();
        assert!(
            matches!(&err, ReplaceError::Collision { pattern, first, second }
                if pattern == "cat" && first == "Cat" && second == "cat"),
            "unexpected error: {err:?}"
        );
        assert!(err.to_string().contains("supply exactly one key"), "{err}");
        assert!(matches!(
            cp.replace_many_masked("CAT", &values, '*').unwrap_err(),
            ReplaceError::Collision { .. }
        ));
        // Identical values are still a collision: nothing may be dropped.
        let values = cp
            .replace_values(&[("Cat", "X"), ("cat", "X")])
            .expect("each key resolves");
        assert!(matches!(
            cp.replace_many("CAT", &values).unwrap_err(),
            ReplaceError::Collision { .. }
        ));
        // Case-sensitive mode has no collision: the keys are distinct patterns.
        let cp = compiled_with(&["Cat"], PatternCaseMatching::Sensitive);
        let values = cp.replace_values(&[("Cat", "X")]).expect("exact set");
        assert_eq!(&*cp.replace_many("Cat", &values).expect("splice"), "X");
    }

    #[test]
    fn the_pair_path_matches_the_public_route_and_keeps_its_error_order() {
        let cp = compiled_with(
            &["Cat", "DOG", "É"],
            PatternCaseMatching::UnicodeInsensitive,
        );
        let pairs = [("cat", "x"), ("dog", "y"), ("é", "z")];
        let public_values = cp.replace_values(&pairs).expect("the set validates");
        let public = cp
            .replace_many("CAT dog É", &public_values)
            .expect("the public route splices");
        assert_eq!(
            cp.replace_many_pairs("CAT dog É", &pairs)
                .expect("the pair route splices"),
            public
        );
        assert_eq!(
            cp.replace_many_masked_pairs("CAT dog É", &pairs, '#')
                .expect("the masked pair route splices"),
            cp.replace_many_masked("CAT dog É", &public_values, '#')
                .expect("the public masked route splices")
        );

        // A collision plus two missing patterns: the incomplete-key-set
        // refusal wins, exactly as the two-stage route's `replace_values` did.
        let incomplete = [("Cat", "x"), ("CAT", "y")];
        assert!(matches!(
            cp.replace_many_pairs("x", &incomplete).unwrap_err(),
            ReplacePairError::Mismatch(mismatch) if mismatch.missing == 2
        ));

        // Every pattern covered but two keys fold together: the collision
        // refusal, with the same deterministic message the public route gives.
        let colliding = [("Cat", "x"), ("CAT", "y"), ("dog", "z"), ("É", "w")];
        let public_values = cp.replace_values(&colliding).expect("every id is valued");
        let public_err = cp.replace_many("x", &public_values).unwrap_err();
        let pair_err = cp.replace_many_pairs("x", &colliding).unwrap_err();
        assert_eq!(pair_err.message(), public_err.to_string());

        // A repeated identical key is first-pair-wins, not a collision (the
        // slice spelling's `replace_values` rule).
        let repeated = [
            ("cat", "first"),
            ("cat", "second"),
            ("dog", "y"),
            ("É", "z"),
        ];
        assert_eq!(
            &*cp.replace_many_pairs("CAT", &repeated)
                .expect("repeats keep the first value"),
            "first"
        );

        // The empty fixture keeps its contract: an empty dict borrows the
        // input, any other pair is unmatched and refused.
        let empty = CompiledPatterns::build(&[]).expect("empty build");
        assert!(matches!(
            empty.replace_many_pairs("x", &[]).expect("empty dict"),
            Cow::Borrowed(borrowed) if borrowed == "x"
        ));
        assert!(matches!(
            empty.replace_many_pairs("x", &[("a", "b")]).unwrap_err(),
            ReplacePairError::Mismatch(mismatch)
                if mismatch.unknown == vec!["a".to_string()]
        ));
    }

    #[test]
    fn unicode_fold_records_only_width_changing_scalars() {
        // No width change: folded, but the delta map is empty and lookups are
        // the identity.
        let haystack = Haystack::new("é東A", PatternCaseMatching::UnicodeInsensitive);
        assert_eq!(haystack.scanned(), "é東a");
        assert!(haystack.deltas.is_empty());
        assert_eq!(haystack.raw_offset(0), 0);
        // 2 is the boundary after `é` (2 raw bytes == 2 folded bytes) and 5
        // the boundary after `東` (3 bytes each); identity throughout.
        assert_eq!(haystack.raw_offset(2), 2);
        assert_eq!(haystack.raw_offset(5), 5);
        // A shrinking fold records one entry.
        let haystack = Haystack::new("İ", PatternCaseMatching::UnicodeInsensitive);
        assert_eq!(haystack.scanned(), "i");
        assert_eq!(haystack.deltas, vec![(1, 1)]);
        assert_eq!(haystack.raw_offset(1), 2);
        // A growing fold records a negative cumulative delta.
        let haystack = Haystack::new("Ⱥ", PatternCaseMatching::UnicodeInsensitive);
        assert_eq!(haystack.scanned(), "ⱥ");
        assert_eq!(haystack.deltas, vec![(3, -1)]);
        assert_eq!(haystack.raw_offset(3), 2);
        // ASCII haystacks and ASCII-only folding never take a folded copy.
        assert!(
            Haystack::new("ASCII", PatternCaseMatching::UnicodeInsensitive)
                .folded
                .is_none()
        );
        assert!(
            Haystack::new("é", PatternCaseMatching::AsciiInsensitive)
                .folded
                .is_none()
        );
        assert!(
            Haystack::new("é", PatternCaseMatching::Sensitive)
                .folded
                .is_none()
        );
    }

    #[test]
    fn unicode_case_insensitive_scanning_matches_the_folded_reference() {
        // The deterministic sweep over an alphabet whose simple folds shrink
        // (`İ`, `ı`, `ſ`, `K`, `ẞ`), grow (`Ⱥ`, `Ⱦ`), and mix both in one
        // string, crossed with pattern lists drawn from the text's own
        // scalars: every find, count, and replace answer must agree with the
        // brute-force folded oracle, so a byte/char or delta-map error shows
        // up as a mismatch rather than a misplaced offset nobody checks.
        case_insensitive_sweep(
            PatternCaseMatching::UnicodeInsensitive,
            casefold_table::fold_char,
        );
    }

    #[test]
    fn ascii_case_insensitive_scanning_matches_the_ascii_folded_reference() {
        // The same sweep under ASCII-only folding over an alphabet that mixes
        // case-varying ASCII with non-ASCII scalars whose case must NOT fold:
        // a Unicode fold leaking into this mode changes the expected answers.
        case_insensitive_sweep(PatternCaseMatching::AsciiInsensitive, ascii_fold);
    }

    fn case_insensitive_sweep(case_matching: PatternCaseMatching, fold: fn(char) -> char) {
        let alphabet = [
            'a', 'A', 'b', 'B', 'é', 'É', '東', 'İ', 'ı', 'ſ', 'K', 'ẞ', 'Ⱥ', 'Ⱦ', '🦀',
        ];
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for case in 0..300u64 {
            let length = (case % 24) as usize;
            let text: String = (0..length)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect();
            let chars: Vec<char> = text.chars().collect();
            let mut patterns: Vec<String> = Vec::new();
            if !chars.is_empty() {
                for _ in 0..3 {
                    let start = next() % chars.len();
                    let len = 1 + next() % (chars.len() - start).min(4);
                    patterns.push(chars[start..start + len].iter().collect());
                }
            }
            let refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
            let cp = compiled_with(&refs, case_matching);
            let expected = reference_find_with(&refs, &text, fold);
            assert_eq!(
                tuples(cp.find(&text)),
                expected,
                "case {case}: patterns {patterns:?} over {text:?}"
            );
            assert_eq!(cp.count(&text), expected.len(), "case {case}: {text:?}");
            // Replace over one canonical key per pattern (a collision-free
            // map), values varying in length to exercise both mask branches.
            let pairs: Vec<(&str, &str)> = cp
                .canonical
                .iter()
                .enumerate()
                .map(|(index, key)| (key.as_str(), if index % 2 == 0 { "X" } else { "yz" }))
                .collect();
            let values = cp
                .replace_values(&pairs)
                .unwrap_or_else(|err| panic!("case {case}: validation failed: {}", err.message()));
            assert_eq!(
                &*cp.replace_many(&text, &values)
                    .unwrap_or_else(|err| panic!("case {case}: splice failed: {err}")),
                reference_replace_with(&pairs, &text, fold),
                "case {case}: patterns {patterns:?} over {text:?}"
            );
            assert_eq!(
                &*cp.replace_many_masked(&text, &values, '#')
                    .unwrap_or_else(|err| panic!("case {case}: masked splice failed: {err}")),
                reference_replace_masked_with(&pairs, &text, '#', fold),
                "case {case}: patterns {patterns:?} over {text:?}"
            );
        }
    }
}

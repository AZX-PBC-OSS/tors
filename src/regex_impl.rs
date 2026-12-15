//! `tors.CompiledRegex`: one pattern compiled through the Rust `regex` crate,
//! the linear-time, ReDoS-proof answer to Python's `re` for a
//! caller-supplied grammar.
//!
//! Why a second pattern engine beside [`crate::search_impl`]: the literal
//! multi-pattern search is the right tool for a fixed vocabulary, but a
//! caller with an actual grammar (`v\d+\.\d+`, `\b[A-Z]{2,4}\b`) has no
//! surface for it, and Python's `re` is the wrong default for a pattern that
//! did not come from the same commit: a backtracking engine can be driven
//! into exponential time by a pattern as short as `(a+)+$`. The `regex`
//! crate rejects the constructs that make that possible (backreferences,
//! lookaround) at parse time and guarantees `O(m * n)` per search over a
//! haystack of `n` scalars for a pattern that is `O(m)` states, so an
//! untrusted pattern is a bounded cost, not a denial of service.
//!
//! # Contract
//!
//! * The pattern is compiled once, with `regex`'s engines pinned to this
//!   surface's limits: a 64 KiB pattern-byte ceiling checked before the
//!   parser runs ([`MAX_PATTERN_BYTES`]), a 10 MiB compiled-program ceiling
//!   ([`MAX_SIZE_LIMIT`]) and a 2 MiB lazy-DFA cache ceiling
//!   ([`MAX_DFA_SIZE_LIMIT`]) that are also the defaults, and a fixed
//!   nesting limit of [`NEST_LIMIT`] (not a knob: a deeper pattern is a
//!   pattern no caller has a reason to compile).
//! * The compiled object is immutable and thread-safe: every scan clones the
//!   `regex::Regex` (a refcount bump over its internal engines, never a
//!   rebuild) and searches the same compiled program.
//! * `start` is a CODEPOINT offset in `0..=text.chars().count()`, converted
//!   to the byte offset `regex` wants once per call. A match never starts
//!   before it, while anchors and word boundaries still see the whole text
//!   (`\A` cannot match at `start > 0`), and the zero-width advancement rule
//!   is the `regex` crate's own `find_iter` rule: an empty match at the
//!   current search position advances one scalar, never into the middle of
//!   one.
//! * `find_spans` and `replace_all` fail closed on `max_matches`: the
//!   caller names the largest match list it will accept, and the scan stops
//!   the moment one more match exists rather than materializing an unbounded
//!   batch.
//! * `replace_all` splices a literal replacement (`$1`, `$$`, and `\1` are
//!   the literal characters they spell, never expansions or backreferences),
//!   computes the output size with saturating arithmetic before allocating,
//!   refuses past [`crate::search_impl::MAX_OUTPUT_BYTES`] through the
//!   shared bounded-splice helper, and returns `Cow::Borrowed` when the
//!   output equals the input.
//! * The Python face reports Python `str` (codepoint) indices, through the
//!   span converter the multi-pattern search already uses. Text is total
//!   over a Python `str` (lone surrogates are neutralized 1:1 at the
//!   binding); the pattern and the replacement are strict UTF-8.
//!
//! # Complexity
//!
//! `is_match` and `search` are `O(m * n)`. `find_spans` and `replace_all`
//! walk up to `O(matches)` non-overlapping searches, so their worst case is
//! `O(m * n^2)`, exactly the bound the `regex` crate documents for
//! `find_iter`. That is the honest price of the match list; the per-search
//! bound is what makes the pattern safe to accept.

use std::borrow::Cow;
use std::ops::ControlFlow;

use regex::Regex;

use crate::search_impl::{CharCursor, SpliceRefusal, splice_bounded};

/// The pattern's UTF-8 byte ceiling, checked before `regex`'s parser runs:
/// the parser allocates in proportion to the pattern's length, so the bound
/// belongs in front of it rather than after compilation fails.
pub const MAX_PATTERN_BYTES: usize = 64 * 1024;

/// The default and maximum `size_limit`: the compiled program's approximate
/// heap footprint. `None` resolves to this, a larger value is refused rather
/// than silently clamped, and `0` passes through with the engine's own
/// meaning.
pub const MAX_SIZE_LIMIT: usize = 10 * 1024 * 1024;

/// The default and maximum `dfa_size_limit`: the lazy DFA's transition-cache
/// capacity, bounded for the same reason as [`MAX_SIZE_LIMIT`] (a cache that
/// grows past this resets during a search, so a larger one buys no safety).
pub const MAX_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;

/// The AST nesting limit, fixed rather than configurable: it is a parser
/// stack guard, and every reasonable grammar sits far below it.
pub const NEST_LIMIT: u32 = 250;

/// The largest match budget `find_spans` and `replace_all` accept.
///
/// In Python, each materialized span tuple plus its two `int` objects and list
/// slot occupies roughly 170 bytes (~17 MiB at the 100,000 default, ~330 MiB
/// peak RSS at the 2,000,000 ceiling). `replace_all` builds no per-match
/// Python object list and is additionally capped at
/// [`crate::search_impl::MAX_OUTPUT_BYTES`].
pub const MAX_FIND_SPANS: usize = 2_000_000;

/// The `.kind` tag for an out-of-contract argument, shared with the binding
/// layer, which stamps it on the `ValueError`s the shared integer validators
/// raise before the core is reached.
pub(crate) const KIND_INVALID_ARGUMENT: &str = "invalid_argument";

/// The compile-time options for [`CompiledRegex::build`]. Start from
/// [`RegexOptions::default`] (case-sensitive, `.` stops at `\n`, `^`/`$`
/// anchor at the text ends) and assign the fields to change. `None` size
/// limits resolve to their documented ceilings ([`MAX_SIZE_LIMIT`],
/// [`MAX_DFA_SIZE_LIMIT`]). `#[non_exhaustive]`: a later engine option is an
/// additive field, not a breaking change.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegexOptions {
    /// Match ASCII and Unicode simple case-folded equivalents.
    pub case_insensitive: bool,
    /// `^` and `$` match at line boundaries.
    pub multi_line: bool,
    /// `.` matches `\n`.
    pub dot_matches_new_line: bool,
    /// The compiled-program byte ceiling, or `None` for [`MAX_SIZE_LIMIT`].
    pub size_limit: Option<usize>,
    /// The lazy-DFA cache byte ceiling, or `None` for [`MAX_DFA_SIZE_LIMIT`].
    pub dfa_size_limit: Option<usize>,
}

/// Why a pattern could not be compiled, or a scan refused to finish. Every
/// variant maps to one `.kind` tag on the Python side ([`RegexError::kind`]),
/// the machine-readable contract `docs/api.md` documents. `#[non_exhaustive]`:
/// a later refusal is an additive variant, not a breaking change.
#[non_exhaustive]
#[derive(Debug)]
pub enum RegexError {
    /// The pattern did not parse, or the AST exceeded [`NEST_LIMIT`]. Carries
    /// the engine's own diagnostic (and, through `source`, its error chain).
    Syntax(regex::Error),
    /// The compiled program exceeded its `size_limit`.
    CompiledTooBig { limit: usize },
    /// The pattern's UTF-8 encoding exceeds [`MAX_PATTERN_BYTES`].
    PatternTooLong { requested: usize },
    /// More than `max_matches` matches exist in the scanned span.
    MatchLimitExceeded { limit: usize },
    /// The replace output's byte size exceeds
    /// [`crate::search_impl::MAX_OUTPUT_BYTES`].
    OutputLimitExceeded { requested: usize },
    /// The allocator refused a sub-ceiling reservation for a match list or
    /// the replace output.
    ReservationRefused { requested: usize },
    /// An argument is outside its documented domain (`start`, `max_matches`,
    /// or a size limit above its ceiling).
    InvalidArgument { message: String },
}

impl RegexError {
    /// The `.kind` value the Python binding attaches to the `ValueError`.
    pub fn kind(&self) -> &'static str {
        match self {
            RegexError::Syntax(_) => "syntax",
            RegexError::CompiledTooBig { .. } => "compiled_too_big",
            RegexError::PatternTooLong { .. } => "pattern_too_long",
            RegexError::MatchLimitExceeded { .. } => "match_limit_exceeded",
            RegexError::OutputLimitExceeded { .. } => "output_limit_exceeded",
            RegexError::ReservationRefused { .. } => "reservation_refused",
            RegexError::InvalidArgument { .. } => KIND_INVALID_ARGUMENT,
        }
    }

    /// Map an engine build failure onto this taxonomy. `regex::Error` is
    /// `#[non_exhaustive]`, so the syntax arm is a wildcard: every variant
    /// other than `CompiledTooBig` carries a parse/compile diagnostic whose
    /// own message is the report.
    fn from_engine(err: regex::Error) -> Self {
        match err {
            regex::Error::CompiledTooBig(limit) => RegexError::CompiledTooBig { limit },
            other => RegexError::Syntax(other),
        }
    }
}

impl std::fmt::Display for RegexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegexError::Syntax(err) => write!(f, "{err}"),
            RegexError::CompiledTooBig { limit } => write!(
                f,
                "compiled regex exceeds the {limit}-byte size limit; simplify the pattern \
                 or lower the repetition counts"
            ),
            RegexError::PatternTooLong { requested } => write!(
                f,
                "pattern is {requested} bytes: refusing a pattern above the \
                 {MAX_PATTERN_BYTES}-byte ceiling (docs/api.md)"
            ),
            RegexError::MatchLimitExceeded { limit } => write!(
                f,
                "pattern has more than {limit} matches in the text: refusing the scan \
                 (raise max_matches, narrow the pattern, or scan a shorter text)"
            ),
            RegexError::OutputLimitExceeded { requested } => write!(
                f,
                "replace output would be at least {requested} bytes: refusing an output above the \
                 {}-byte ceiling (docs/api.md); narrow the pattern or shorten the \
                 replacement",
                crate::search_impl::MAX_OUTPUT_BYTES
            ),
            RegexError::ReservationRefused { requested } => write!(
                f,
                "could not reserve {requested} bytes for the regex result \
                 (the allocator refused a reservation under the ceiling)"
            ),
            RegexError::InvalidArgument { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for RegexError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RegexError::Syntax(err) => Some(err),
            RegexError::CompiledTooBig { .. }
            | RegexError::PatternTooLong { .. }
            | RegexError::MatchLimitExceeded { .. }
            | RegexError::OutputLimitExceeded { .. }
            | RegexError::ReservationRefused { .. }
            | RegexError::InvalidArgument { .. } => None,
        }
    }
}

impl From<SpliceRefusal> for RegexError {
    fn from(refusal: SpliceRefusal) -> Self {
        match refusal {
            SpliceRefusal::OutputOverCeiling { requested } => {
                RegexError::OutputLimitExceeded { requested }
            }
            SpliceRefusal::ReservationRefused { requested } => {
                RegexError::ReservationRefused { requested }
            }
        }
    }
}

/// One pattern, compiled once and reusable across calls and threads.
#[derive(Clone, Debug)]
pub struct CompiledRegex {
    inner: Regex,
    options: RegexOptions,
}

impl CompiledRegex {
    /// Compile `pattern` under `options`. The pattern-byte ceiling is checked
    /// before the parser runs; the two size ceilings are resolved here and
    /// passed to the engine, which reports a program over its budget as
    /// [`RegexError::CompiledTooBig`].
    pub fn build(pattern: &str, options: RegexOptions) -> Result<Self, RegexError> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(RegexError::PatternTooLong {
                requested: pattern.len(),
            });
        }
        let size_limit = resolve_limit(options.size_limit, MAX_SIZE_LIMIT, "size_limit")?;
        let dfa_size_limit =
            resolve_limit(options.dfa_size_limit, MAX_DFA_SIZE_LIMIT, "dfa_size_limit")?;
        let inner = regex::RegexBuilder::new(pattern)
            .case_insensitive(options.case_insensitive)
            .multi_line(options.multi_line)
            .dot_matches_new_line(options.dot_matches_new_line)
            .nest_limit(NEST_LIMIT)
            .size_limit(size_limit)
            .dfa_size_limit(dfa_size_limit)
            .build()
            .map_err(RegexError::from_engine)?;
        Ok(CompiledRegex { inner, options })
    }

    /// The compiled pattern, exactly as it was passed to the constructor.
    pub fn pattern(&self) -> &str {
        self.inner.as_str()
    }

    /// The options the pattern was compiled with.
    pub fn options(&self) -> RegexOptions {
        self.options
    }

    /// Whether the pattern matches at or after codepoint offset `start`.
    pub fn is_match(&self, text: &str, start: usize) -> Result<bool, RegexError> {
        let at = byte_offset_at(text, start).ok_or_else(|| start_out_of_range(start, text))?;
        Ok(self.inner.is_match_at(text, at))
    }

    /// The leftmost match at or after codepoint offset `start`, as a
    /// codepoint span, or `None`. An empty span is a real match.
    pub fn search(&self, text: &str, start: usize) -> Result<Option<(usize, usize)>, RegexError> {
        let (at, known_ascii) = resolve_start(text, start)?;
        let Some(found) = self.inner.find_at(text, at) else {
            return Ok(None);
        };
        if known_ascii == Some(true) {
            return Ok(Some((found.start(), found.end())));
        }
        let mut cursor = CharCursor::new(&text[..found.end()]);
        Ok(Some(cursor.span(found.start(), found.end())))
    }

    /// Every non-overlapping match at or after codepoint offset `start`, in
    /// ascending order, as codepoint spans. Fails closed with
    /// [`RegexError::MatchLimitExceeded`] when a `(max_matches + 1)`-th match
    /// exists.
    pub fn find_spans(
        &self,
        text: &str,
        start: usize,
        max_matches: usize,
    ) -> Result<Vec<(usize, usize)>, RegexError> {
        validate_max_matches(max_matches)?;
        let (at, known_ascii) = resolve_start(text, start)?;
        let mut cursor =
            CharCursor::with_ascii(text, known_ascii.unwrap_or_else(|| text.is_ascii()));
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut refusal: Option<RegexError> = None;
        self.walk_matches(text, at, |start_byte, end_byte| {
            if spans.len() == max_matches {
                refusal = Some(RegexError::MatchLimitExceeded { limit: max_matches });
                return ControlFlow::Break(());
            }
            if let Err(err) = reserve_span(&mut spans) {
                refusal = Some(err);
                return ControlFlow::Break(());
            }
            spans.push(cursor.span(start_byte, end_byte));
            ControlFlow::Continue(())
        });
        match refusal {
            Some(err) => Err(err),
            None => Ok(spans),
        }
    }

    /// Replace every non-overlapping match with `replacement`, literally
    /// (`NoExpand` semantics). Fails closed with
    /// [`RegexError::MatchLimitExceeded`] past `max_matches` matches and with
    /// [`RegexError::OutputLimitExceeded`] past the shared 32 MiB output
    /// ceiling, before allocating the output. Returns `Cow::Borrowed(text)`
    /// when the answer equals the input.
    ///
    /// The scan runs twice: once to count the matches and compute the exact
    /// output size (so the match limit and the ceiling are enforced before any
    /// output exists), then once to splice into a buffer reserved for that
    /// size. Collecting the spans between the passes would trade the second
    /// walk for an O(matches) allocation the ceiling is meant to bound.
    pub fn replace_all<'a>(
        &self,
        text: &'a str,
        replacement: &str,
        max_matches: usize,
    ) -> Result<Cow<'a, str>, RegexError> {
        validate_max_matches(max_matches)?;
        // Pass 1: the match count (for the fail-closed limit) and the output
        // byte size, with saturating arithmetic so a match count times a
        // replacement length cannot wrap. Stop as soon as the accumulated
        // output size crosses the ceiling instead of scanning an expansion
        // bomb to the end of the text.
        let mut matched = 0usize;
        let mut out_len = 0usize;
        let mut last = 0usize;
        let mut refusal: Option<RegexError> = None;
        self.walk_matches(text, 0, |start, end| {
            if matched == max_matches {
                refusal = Some(RegexError::MatchLimitExceeded { limit: max_matches });
                return ControlFlow::Break(());
            }
            matched += 1;
            out_len = out_len
                .saturating_add(start - last)
                .saturating_add(replacement.len());
            last = end;
            if out_len > crate::search_impl::MAX_OUTPUT_BYTES {
                refusal = Some(RegexError::OutputLimitExceeded { requested: out_len });
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });
        if let Some(err) = refusal {
            return Err(err);
        }
        if matched == 0 {
            return Ok(Cow::Borrowed(text));
        }
        out_len = out_len.saturating_add(text.len() - last);
        // Pass 2: the same deterministic walk, spliced into the bounded
        // output buffer. It cannot fail: the span walk itself produces no
        // error, and the buffer was reserved for exactly this size.
        splice_bounded(text, out_len, |out| {
            let mut last = 0usize;
            self.walk_matches(text, 0, |start, end| {
                out.push_str(&text[last..start]);
                out.push_str(replacement);
                last = end;
                ControlFlow::Continue(())
            });
            out.push_str(&text[last..]);
        })
        .map_err(RegexError::from)
    }

    /// Walk the pattern's non-overlapping matches from byte offset `at`,
    /// applying the `regex` crate's own `find_iter` zero-width rule: after a
    /// match, the search resumes at its end, and an empty match at that exact
    /// position is suppressed (it would overlap the prior match's boundary)
    /// with the search moving one scalar further. Every offset handed to the
    /// visitor and every `text[..]` slice boundary is a UTF-8 char boundary by
    /// construction, so the scalar step never lands inside a codepoint.
    fn walk_matches(
        &self,
        text: &str,
        mut at: usize,
        mut visit: impl FnMut(usize, usize) -> ControlFlow<()>,
    ) {
        let mut previous_end: Option<usize> = None;
        loop {
            let Some(found) = self.inner.find_at(text, at) else {
                return;
            };
            let (start, end) = (found.start(), found.end());
            if start == end && previous_end == Some(end) {
                match text[end..].chars().next() {
                    Some(scalar) => {
                        at = end + scalar.len_utf8();
                        continue;
                    }
                    None => return,
                }
            }
            if visit(start, end).is_break() {
                return;
            }
            previous_end = Some(end);
            at = end;
        }
    }
}

/// The byte offset of codepoint offset `index`, or `None` when `text` holds
/// fewer codepoints: `O(1)` at `index == 0`, a SIMD `O(text.len())` ASCII
/// fast path otherwise, else an `O(index)` UTF-8 walk.
fn byte_offset_at(text: &str, index: usize) -> Option<usize> {
    if index == 0 {
        return Some(0);
    }
    if text.is_ascii() {
        return (index <= text.len()).then_some(index);
    }
    byte_offset_utf8(text, index)
}

/// Walk `index` Unicode scalars in `text` to find its UTF-8 byte offset, or
/// `None` if `text` has fewer scalars.
fn byte_offset_utf8(text: &str, index: usize) -> Option<usize> {
    let mut remaining = index;
    for (byte, _) in text.char_indices() {
        if remaining == 0 {
            return Some(byte);
        }
        remaining -= 1;
    }
    (remaining == 0).then_some(text.len())
}

/// Resolve codepoint offset `start` into a UTF-8 byte offset plus any
/// `is_ascii()` result already established: returns `(0, None)` in `O(1)` at
/// `start == 0`, and computes `text.is_ascii()` at most once when `start > 0`.
fn resolve_start(text: &str, start: usize) -> Result<(usize, Option<bool>), RegexError> {
    if start == 0 {
        return Ok((0, None));
    }
    let ascii = text.is_ascii();
    let at = if ascii {
        (start <= text.len()).then_some(start)
    } else {
        byte_offset_utf8(text, start)
    };
    at.map(|offset| (offset, Some(ascii)))
        .ok_or_else(|| start_out_of_range(start, text))
}

/// The refusal for a `start` past the text's last codepoint.
fn start_out_of_range(start: usize, text: &str) -> RegexError {
    let len = text.chars().count();
    RegexError::InvalidArgument {
        message: format!("start must be <= {len} (the text's character count), not {start}"),
    }
}

/// Validate `max_matches` against its documented domain: there is no useful
/// "zero matches" request, and [`MAX_FIND_SPANS`] is the largest list this
/// surface will build.
fn validate_max_matches(max_matches: usize) -> Result<(), RegexError> {
    if (1..=MAX_FIND_SPANS).contains(&max_matches) {
        return Ok(());
    }
    Err(RegexError::InvalidArgument {
        message: format!("max_matches must be between 1 and {MAX_FIND_SPANS}, not {max_matches}"),
    })
}

/// Resolve one size limit: absent means the documented ceiling, a value at or
/// below it is honored as given (including `0`, which keeps the engine's own
/// meaning), and a larger one is refused rather than silently clamped.
fn resolve_limit(value: Option<usize>, ceiling: usize, name: &str) -> Result<usize, RegexError> {
    match value {
        None => Ok(ceiling),
        Some(value) if value <= ceiling => Ok(value),
        Some(value) => Err(RegexError::InvalidArgument {
            message: format!(
                "{name} must be <= {ceiling} (the ceiling this surface documents), not {value}"
            ),
        }),
    }
}

/// Grow the span vector fallibly. `Vec::push` aborts on an allocator refusal,
/// and a legal match list reaches [`MAX_FIND_SPANS`] entries; the amortized
/// doubling `try_reserve` gives keeps the growth O(1) per span while the
/// refusal stays a catchable error.
fn reserve_span(spans: &mut Vec<(usize, usize)>) -> Result<(), RegexError> {
    if spans.len() < spans.capacity() {
        return Ok(());
    }
    let requested = spans
        .len()
        .saturating_add(1)
        .saturating_mul(std::mem::size_of::<(usize, usize)>());
    spans
        .try_reserve(1)
        .map_err(|_| RegexError::ReservationRefused { requested })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The independent byte-span-to-codepoint-span reference: count the
    /// scalars before each byte offset. Deliberately not `CharCursor`, so a
    /// conversion bug in the shared cursor fails here instead of agreeing
    /// with itself.
    fn char_span(text: &str, start: usize, end: usize) -> (usize, usize) {
        assert!(text.is_char_boundary(start) && text.is_char_boundary(end));
        (text[..start].chars().count(), text[..end].chars().count())
    }

    fn compiled(pattern: &str) -> CompiledRegex {
        CompiledRegex::build(pattern, RegexOptions::default())
            .unwrap_or_else(|err| panic!("pattern {pattern:?} must compile: {err}"))
    }

    /// The traversal battery: the shared walk (start 0) must reproduce the
    /// engine's own `find_iter`, over empty matches, anchors, word
    /// boundaries, alternation, and multibyte text alike.
    #[test]
    fn the_scan_walk_reproduces_find_iter_from_offset_zero() {
        let patterns = [
            "a",
            "",
            "a*",
            "a+?",
            "a|b",
            "ab|a",
            r"\bfoo\b",
            r"\w+@\w+",
            r"(?m)^",
            "$",
            r"(?m)$",
            r"^\s*$",
            r"[^\x00-\x7f]",
            "é+",
            r"\p{Greek}+",
            "x*?y",
            r"\d{2,3}",
        ];
        let texts = [
            "",
            "a",
            "aa",
            "abc",
            "a\u{0}b",
            "éé",
            "aé b",
            "foo bar foo",
            "\n\n",
            "x",
            "αβγ",
            "12 345 6789",
            "ab\ncd",
        ];
        for pattern in patterns {
            let engine = Regex::new(pattern)
                .unwrap_or_else(|err| panic!("pattern {pattern:?} must parse: {err}"));
            let regex = compiled(pattern);
            for text in texts {
                let expected: Vec<(usize, usize)> = engine
                    .find_iter(text)
                    .map(|found| char_span(text, found.start(), found.end()))
                    .collect();
                let got = regex
                    .find_spans(text, 0, 1000)
                    .expect("the battery is far below the match limit");
                assert_eq!(
                    got, expected,
                    "find_spans drifted from find_iter for {pattern:?} over {text:?}"
                );
                assert_eq!(
                    regex.is_match(text, 0).unwrap(),
                    !expected.is_empty(),
                    "is_match disagrees with the span walk for {pattern:?} over {text:?}"
                );
                let first: Option<(usize, usize)> = expected.first().copied();
                assert_eq!(
                    regex.search(text, 0).unwrap(),
                    first,
                    "search disagrees with the span walk for {pattern:?} over {text:?}"
                );
            }
        }
    }

    #[test]
    fn the_scan_walk_reproduces_find_iter_from_a_nonzero_offset() {
        // Slicing is a valid independent oracle for these context-free
        // patterns: they contain no anchors or boundaries that could observe
        // the prefix before `start`. Add the slice's byte offset back to its
        // spans before comparing with the whole-text API.
        let patterns = ["", "a*", "a*?", "a|", "x*", "é*", "(?-u:\\w)*"];
        let texts = ["", "a", "aa", "ab", "éa", "aéé", "é🎉a"];
        for pattern in patterns {
            let engine = Regex::new(pattern).unwrap();
            let regex = compiled(pattern);
            for text in texts {
                for start in 0..=text.chars().count() {
                    let at = byte_offset_at(text, start).unwrap();
                    let expected: Vec<(usize, usize)> = engine
                        .find_iter(&text[at..])
                        .map(|found| char_span(text, at + found.start(), at + found.end()))
                        .collect();
                    assert_eq!(
                        regex.find_spans(text, start, 1000).unwrap(),
                        expected,
                        "find_spans drifted from find_iter for {pattern:?} over {text:?} at {start}"
                    );
                }
            }
        }
    }

    #[test]
    fn start_is_a_codepoint_offset_and_matches_never_precede_it() {
        let regex = compiled("abc");
        assert_eq!(
            regex.find_spans("abcabc", 0, 10).unwrap(),
            vec![(0, 3), (3, 6)]
        );
        assert_eq!(regex.find_spans("abcabc", 3, 10).unwrap(), vec![(3, 6)]);
        assert_eq!(regex.find_spans("abcabc", 6, 10).unwrap(), Vec::new());
        assert_eq!(regex.search("abcabc", 4).unwrap(), None);
        assert!(regex.is_match("abcabc", 3).unwrap());
        assert!(!regex.is_match("abcabc", 6).unwrap());

        // The offset is a codepoint, not a byte: "éa" is 3 bytes and 2
        // codepoints, so start=1 is the `a`.
        let multibyte = compiled("a");
        assert_eq!(multibyte.find_spans("éa", 1, 10).unwrap(), vec![(1, 2)]);
        assert_eq!(multibyte.find_spans("éa", 0, 10).unwrap(), vec![(1, 2)]);
    }

    #[test]
    fn start_keeps_the_whole_text_visible_to_anchors() {
        // `\A` anchors at the real beginning only, so it cannot match at
        // start > 0 even though a sliced search would.
        let anchored = compiled(r"\Aabc");
        assert!(anchored.is_match("abc", 0).unwrap());
        assert!(!anchored.is_match("abc", 1).unwrap());
        // A word boundary still sees the preceding scalar.
        let boundary = compiled(r"\bchew\b");
        assert!(!boundary.is_match("eschew", 0).unwrap());
        assert!(!boundary.is_match("eschew", 2).unwrap());
    }

    #[test]
    fn an_empty_pattern_advances_one_scalar_per_position() {
        let regex = compiled("");
        assert_eq!(
            regex.find_spans("ab", 0, 10).unwrap(),
            vec![(0, 0), (1, 1), (2, 2)]
        );
        assert_eq!(
            regex.find_spans("éa", 0, 10).unwrap(),
            vec![(0, 0), (1, 1), (2, 2)],
            "the empty-match step must land on codepoint boundaries"
        );
        assert_eq!(
            regex.replace_all("ab", "-", 10).unwrap(),
            "-a-b-",
            "the splice must agree with the walk"
        );
    }

    #[test]
    fn start_out_of_range_is_an_invalid_argument() {
        let regex = compiled("a");
        for start in [3, 4, usize::MAX] {
            let err = regex.find_spans("ab", start, 10).unwrap_err();
            assert_eq!(err.kind(), "invalid_argument");
            assert!(err.to_string().contains("start must be <="), "{err}");
            assert_eq!(
                regex.is_match("ab", start).unwrap_err().kind(),
                "invalid_argument"
            );
            assert_eq!(
                regex.search("ab", start).unwrap_err().kind(),
                "invalid_argument"
            );
        }
    }

    #[test]
    fn max_matches_fails_closed_on_the_next_match_only() {
        let regex = compiled("a");
        assert_eq!(
            regex.find_spans("aaa", 0, 3).unwrap(),
            vec![(0, 1), (1, 2), (2, 3)]
        );
        let err = regex.find_spans("aaa", 0, 2).unwrap_err();
        assert_eq!(err.kind(), "match_limit_exceeded");
        assert!(err.to_string().contains("2 matches"), "{err}");
        // A text with exactly the allowed number of matches succeeds.
        assert_eq!(regex.find_spans("aa", 0, 2).unwrap(), vec![(0, 1), (1, 2)]);

        for max_matches in [0, MAX_FIND_SPANS + 1] {
            let err = regex.find_spans("aaa", 0, max_matches).unwrap_err();
            assert_eq!(err.kind(), "invalid_argument");
            assert_eq!(
                regex
                    .replace_all("aaa", "b", max_matches)
                    .unwrap_err()
                    .kind(),
                "invalid_argument"
            );
        }
    }

    #[test]
    fn replace_all_splices_a_literal_replacement() {
        // `NoExpand` semantics: `$1`, `$$`, and `\1` are the characters they
        // spell, never an expansion or a backreference.
        let regex = compiled(r"[0-9]");
        assert_eq!(
            regex.replace_all("a1b2", r"$1 $$ \1", 100).unwrap(),
            r"a$1 $$ \1b$1 $$ \1"
        );
        // Every match spliced, including adjacent and repeated ones.
        assert_eq!(compiled("aa").replace_all("aaaa", "b", 100).unwrap(), "bb");
        assert_eq!(compiled("ab").replace_all("abab", "", 100).unwrap(), "");
    }

    #[test]
    fn replace_all_borrows_the_input_when_nothing_changes() {
        let regex = compiled("z");
        let text = String::from("abc");
        let unchanged = regex.replace_all(&text, "y", 100).unwrap();
        assert!(matches!(unchanged, Cow::Borrowed(_)));
        assert!(std::ptr::eq(unchanged.as_ref(), text.as_str()));
        // A replacement that reconstructs the input is the identity too.
        let same = compiled("b");
        assert!(matches!(
            same.replace_all("abc", "b", 100).unwrap(),
            Cow::Borrowed(_)
        ));
        // A different output is owned.
        let different = compiled("b");
        assert!(matches!(
            different.replace_all("abc", "B", 100).unwrap(),
            Cow::Owned(_)
        ));
    }

    #[test]
    fn replace_all_refuses_past_the_shared_output_ceiling() {
        let regex = compiled("a");
        let replacement = "y".repeat(crate::search_impl::MAX_OUTPUT_BYTES + 1);
        let err = regex.replace_all("a", &replacement, 100).unwrap_err();
        assert_eq!(err.kind(), "output_limit_exceeded");
        assert!(
            matches!(
                err,
                RegexError::OutputLimitExceeded { requested }
                    if requested == crate::search_impl::MAX_OUTPUT_BYTES + 1
            ),
            "the refused size must be the computed output size"
        );
    }

    #[test]
    fn replace_all_stops_early_on_an_expansion_bomb() {
        let regex = compiled("a");
        let text = "a".repeat(100_000);
        let replacement = "x".repeat(10_000);
        let err = regex.replace_all(&text, &replacement, 100_000).unwrap_err();
        assert_eq!(err.kind(), "output_limit_exceeded");
        let first_crossing = (crate::search_impl::MAX_OUTPUT_BYTES / 10_000 + 1) * 10_000;
        assert!(
            matches!(
                err,
                RegexError::OutputLimitExceeded { requested } if requested == first_crossing
            ),
            "pass 1 must break at the first match that crosses the ceiling: {err}"
        );
    }

    #[test]
    fn replace_all_fails_closed_on_the_match_limit() {
        let regex = compiled("a");
        assert_eq!(
            regex.replace_all("aaa", "b", 2).unwrap_err().kind(),
            "match_limit_exceeded"
        );
        assert_eq!(regex.replace_all("aaa", "b", 3).unwrap(), "bbb");
    }

    #[test]
    fn a_pattern_over_the_byte_ceiling_is_refused_before_parsing() {
        let pattern = "a".repeat(MAX_PATTERN_BYTES + 1);
        let err = CompiledRegex::build(&pattern, RegexOptions::default()).unwrap_err();
        assert_eq!(err.kind(), "pattern_too_long");
        assert!(err.to_string().contains("65537 bytes"), "{err}");
    }

    #[test]
    fn a_size_limit_above_its_ceiling_is_an_invalid_argument() {
        for options in [
            RegexOptions {
                size_limit: Some(MAX_SIZE_LIMIT + 1),
                ..RegexOptions::default()
            },
            RegexOptions {
                dfa_size_limit: Some(MAX_DFA_SIZE_LIMIT + 1),
                ..RegexOptions::default()
            },
        ] {
            let err = CompiledRegex::build("a", options).unwrap_err();
            assert_eq!(err.kind(), "invalid_argument");
        }
    }

    #[test]
    fn a_zero_size_limit_keeps_the_engines_own_meaning() {
        // Zero is legal at the boundary; whatever the engine decides, it is
        // never reported as a bad argument.
        let options = RegexOptions {
            size_limit: Some(0),
            ..RegexOptions::default()
        };
        match CompiledRegex::build("a", options) {
            Ok(_) => {}
            Err(err) => assert_ne!(err.kind(), "invalid_argument", "{err}"),
        }
    }

    #[test]
    fn a_program_over_its_size_limit_is_compiled_too_big() {
        if !cfg!(target_pointer_width = "64") {
            return;
        }
        // `\w` is Unicode-aware, so its compiled program is large.
        let options = RegexOptions {
            size_limit: Some(45_000),
            ..RegexOptions::default()
        };
        let err = CompiledRegex::build(r"\w", options).unwrap_err();
        assert_eq!(err.kind(), "compiled_too_big");
        assert!(matches!(err, RegexError::CompiledTooBig { limit } if limit == 45_000));
    }

    #[test]
    fn unsupported_constructs_are_syntax_errors() {
        // Lookaround and backreferences are exactly what a backtracking
        // engine is exploited with; the engine refuses them at parse time.
        for pattern in [r"a(?=b)", r"(?<!a)b", r"(a)\1"] {
            let err = CompiledRegex::build(pattern, RegexOptions::default()).unwrap_err();
            assert_eq!(err.kind(), "syntax", "pattern {pattern:?}");
            assert!(
                std::error::Error::source(&err).is_some(),
                "the engine's own error stays attached"
            );
        }
    }

    #[test]
    fn the_nesting_limit_is_pinned() {
        let deep = format!("{}a{}", "(".repeat(300), ")".repeat(300));
        let err = CompiledRegex::build(&deep, RegexOptions::default()).unwrap_err();
        assert_eq!(err.kind(), "syntax");
        assert!(err.to_string().contains("nested"), "{err}");
    }

    #[test]
    fn the_flags_change_matching_the_documented_way() {
        let sensitive = compiled("abc");
        assert!(!sensitive.is_match("ABC", 0).unwrap());
        let insensitive = CompiledRegex::build(
            "abc",
            RegexOptions {
                case_insensitive: true,
                ..RegexOptions::default()
            },
        )
        .unwrap();
        assert!(insensitive.is_match("ABC", 0).unwrap());

        let anchored = compiled("^b");
        assert!(!anchored.is_match("a\nb", 0).unwrap());
        let multiline = CompiledRegex::build(
            "^b",
            RegexOptions {
                multi_line: true,
                ..RegexOptions::default()
            },
        )
        .unwrap();
        assert!(multiline.is_match("a\nb", 0).unwrap());

        let dot = compiled("a.b");
        assert!(!dot.is_match("a\nb", 0).unwrap());
        let dot_all = CompiledRegex::build(
            "a.b",
            RegexOptions {
                dot_matches_new_line: true,
                ..RegexOptions::default()
            },
        )
        .unwrap();
        assert!(dot_all.is_match("a\nb", 0).unwrap());
    }

    #[test]
    fn the_pattern_and_options_round_trip() {
        let options = RegexOptions {
            case_insensitive: true,
            multi_line: true,
            dot_matches_new_line: true,
            size_limit: Some(1024),
            dfa_size_limit: Some(512),
        };
        let regex = CompiledRegex::build(r"a+b", options).unwrap();
        assert_eq!(regex.pattern(), r"a+b");
        assert_eq!(regex.options(), options);
        // Cloning is a refcount bump over the same compiled program.
        let clone = regex.clone();
        assert_eq!(clone.find_spans("aab", 0, 10).unwrap(), vec![(0, 3)]);
    }

    #[test]
    fn a_compiled_regex_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CompiledRegex>();
    }
}

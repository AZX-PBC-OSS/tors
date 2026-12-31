//! Semi-global fuzzy token alignment: the pure-Rust core of
//! `tors.fuzzy_align_tokens`.
//!
//! Given a query token sequence and a haystack token sequence, the alignment
//! finds the haystack span that best matches the whole query. A token pair
//! may differ by a few characters (typos, OCR noise, spelling variants) when
//! the characters are close enough, and whole-token gaps at the edges are
//! free while gaps inside the alignment and missing query tokens are paid as
//! unit costs. Matching is semi-global: the alignment may start and end
//! anywhere in the haystack, so the same function answers "where in this
//! document does this phrase appear" without knowing the offset up front.
//!
//! # The score
//!
//! A query of `m` tokens costs at most `m` unit gaps to delete in full, so
//! the natural normalizer is `m`. Every cost is carried in exact integer
//! parts per million ([`COST_SCALE`]) and the public score is
//! `(m * COST_SCALE - cost) / (m * COST_SCALE)`, clamped by construction to
//! `[0, 1]`. An alignment is returned only when that score is positive (the
//! query is not cheaper to delete outright) and at least the caller's
//! `min_score`; the comparison is made in exact fixed point, so a score that
//! sits exactly on the threshold is accepted regardless of float rounding.
//!
//! # Token substitution cost
//!
//! Identical tokens cost nothing. For two different tokens with character
//! counts `chars_a` and `chars_b`, let `d` be their character-level
//! Levenshtein edit count and `longest = max(chars_a, chars_b)`. A pair clears
//! the similarity floor `token_threshold` when
//! `1 - d / longest >= token_threshold` (evaluated in exact integer arithmetic
//! as `d * COST_SCALE <= (COST_SCALE - threshold_ppm) * longest`). Accepted
//! pairs cost `round((d / longest) * COST_SCALE)`; rejected pairs cost a full
//! unit gap. When `token_threshold == 1.0`, only identical tokens match, so
//! pattern preparation and character inspection are skipped completely.
//! Otherwise, two exact integer prefilters (the length ratio, then the edit
//! budget the threshold allows) reject almost every unrelated pair in O(1)
//! before running character-distance work. Character distance itself comes
//! from the prepared Myers bit-vector helper in `fuzzy_impl` when the query
//! token has at most 64 characters (streaming directly over `&str` without
//! allocating a `Vec<char>`) and from its banded DP for query tokens longer
//! than 64 characters. When token repetition warrants memoization and the
//! unique-pair grid fits within `MAX_PAIR_CACHE_ENTRIES` (65,536 entries,
//! 256 KiB), distinct candidate pairs are cached in a flat per-call table.
//!
//! Thresholding is what keeps unrelated boundary tokens from being swallowed:
//! at the default `token_threshold = 0.8`, `"hello"` vs `"zebra"` (normalized
//! distance `0.8`, similarity `0.2`) and `"2024"` vs `"2025"` (normalized
//! distance `0.25`, similarity `0.75`) are hard mismatches, while a
//! single-character OCR typo in a five-character word (normalized distance
//! `0.2`, similarity `0.8`) sits right on the threshold and is accepted.
//!
//! # The two stages
//!
//! Stage 1 runs Sellers' semi-global recurrence over a rolling pair of columns
//! of height `m + 1`: free leading haystack gaps (`dp[0][j] = 0`), unit gaps
//! for interior haystack insertions and query deletions, and the token
//! substitution cost on the diagonal. Each cell carries the best cost and the
//! haystack index its path started at, and the global best is selected by
//! `(cost ascending, span length ascending, start ascending)`, so the answer
//! is deterministic and prefers the shortest span at equal cost. The DP state
//! is O(m), independent of the haystack length. Transient per-call memory
//! additionally holds the interned id vectors (one `usize` per token), and
//! when `token_threshold < 1.0`, one prepared pattern per unique query token
//! (its characters plus, for the 1..=64-character Myers range, a 128-entry
//! ASCII `u64` lookup table or a sparse non-ASCII fallback), an optional flat
//! per-call pair table (up to 65,536 `u32` entries / 256 KiB)
//! when tokens repeat, and a lazy per-column `Vec<char>` (4 bytes per
//! character) only when a query token exceeds 64 characters and enters banded
//! DP.
//!
//! An exact contiguous occurrence of the query is normally answered first by
//! a leftmost KMP scan over interned token ids in O(n + m), because such a
//! match is the stage 1 optimum: cost zero, span exactly `m`, and the leftmost
//! such start. The full DP handles the exceptional case where a non-identical
//! substitution can also round to zero cost and take an earlier start.
//!
//! Stage 2 runs only when the caller asks for `operations`. It re-aligns the
//! query against the selected span with a bounded global Needleman-Wunsch
//! pass, records one direction byte per cell (a flat `Vec<u8>` whose size is
//! capped by [`MAX_TRACE_CELLS`]), and walks it back to emit the operations.
//! Tie-breaking there is `diagonal (match or substitute)`, then `delete query
//! token`, then `insert haystack token`. The selected optimum is proven to
//! span at most `2m - 1` tokens, so the matrix is bounded by the query length
//! alone and never by the haystack length. A query long enough to exceed the
//! cell cap fails closed with
//! [`FuzzyAlignError::TracebackLimitExceeded`] before any allocation, so a
//! caller that only needs the span can pass `include_ops = false` and keep
//! the linear-memory path.
//!
//! # Deadlines
//!
//! `deadline_ms` bounds the whole call cooperatively: preparation (token
//! interning and query pattern construction), the exact-match scan, every
//! 65,536 DP/character work units across Stage 1, Stage 2, and the traceback
//! walk, every 1,024 characters inside Myers for long haystack tokens, banded
//! character-distance rows, and the return gates (`Ok(Some(..))` and
//! `Ok(None)`) all consult the shared `fuzzy_impl` budget. An expired budget
//! discards the partial result and returns
//! [`FuzzyAlignError::DeadlineExceeded`].
//!
//! ```
//! use tors::fuzzy_align_impl::{AlignConfig, fuzzy_align_tokens};
//!
//! let query = ["colour", "fox"];
//! let haystack = ["the", "quick", "color", "fox"];
//! let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
//!     .expect("the default config is valid")
//!     .expect("the haystack contains the query");
//! assert_eq!((alignment.start, alignment.end), (2, 4));
//! assert!(alignment.score > 0.8);
//! ```

use std::collections::HashMap;
use std::fmt;

use crate::fuzzy_impl::{Budget, DeadlineExceeded as MetricDeadlineExceeded, PreparedPattern};

/// The fixed-point scale every cost is carried in: one unit of gap cost is
/// [`COST_SCALE`] parts per million, and a token pair's cost is its
/// normalized character distance on the same scale.
pub const COST_SCALE: u64 = 1_000_000;

/// The largest Stage 2 traceback matrix, in cells (4 MiB of direction
/// bytes). A query whose selected span needs more fails closed with
/// [`FuzzyAlignError::TracebackLimitExceeded`] before the allocation.
pub const MAX_TRACE_CELLS: usize = 4_194_304;

/// The cost of a whole-token insertion or deletion: one full unit.
const GAP_COST: u64 = COST_SCALE;

/// DP/character work units (or combined token+byte preparation work) between
/// cooperative deadline checks, the same cadence `diff_impl` uses for its scan.
const DEADLINE_CHECK_INTERVAL: usize = 65_536;

/// Upper bound on the interner's initial bucket reservation: avoids rehashing
/// on document-scale inputs without over-reserving on huge repetitive ones.
const MAX_INITIAL_INTERNER_CAPACITY: usize = 16_384;

/// Maximum cells in the optional flat per-call pair-cost table (`u32` each,
/// at most 256 KiB total).
const MAX_PAIR_CACHE_ENTRIES: usize = 65_536;

/// Sentinel stored in [`PreparedAlignment::pair_costs`] for uncomputed pairs;
/// valid costs sit in `0..=COST_SCALE`.
const PAIR_COST_UNCOMPUTED: u32 = u32::MAX;

/// The whole alignment exceeded its caller-supplied budget, so the partial
/// result was discarded. Carries both numbers the message names.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeadlineExceeded {
    pub deadline_ms: f64,
    pub elapsed_ms: f64,
}

impl DeadlineExceeded {
    /// The `str()` of the `TimeoutError` the pyo3 layer raises.
    pub fn message(&self) -> String {
        format!(
            "fuzzy_align_tokens deadline exceeded: elapsed {:.3}ms > deadline_ms {:.3}ms",
            self.elapsed_ms, self.deadline_ms
        )
    }
}

/// The tuning knobs for [`fuzzy_align_tokens`].
///
/// `#[non_exhaustive]` so a later additive knob is a minor release; build one
/// from [`AlignConfig::default`] and set the fields you need.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlignConfig {
    /// The minimum normalized character similarity for two tokens to be
    /// aligned as a fuzzy substitution. `1.0` accepts exact tokens only,
    /// `0.0` accepts every pair at its unthresholded cost.
    pub token_threshold: f64,
    /// The minimum overall score an alignment must reach to be returned.
    pub min_score: f64,
    /// Whether to compute the operation list for the returned alignment.
    pub include_ops: bool,
    /// An optional cooperative wall-clock budget for the whole call.
    pub deadline_ms: Option<f64>,
}

impl Default for AlignConfig {
    fn default() -> Self {
        Self {
            token_threshold: 0.8,
            min_score: 0.0,
            include_ops: false,
            deadline_ms: None,
        }
    }
}

/// The kind of one operation in an alignment.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlignmentOpKind {
    /// Two identical tokens aligned to each other.
    Match,
    /// Two different tokens aligned to each other at their substitution cost.
    Substitute,
    /// A query token with no haystack counterpart.
    Delete,
    /// A haystack token with no query counterpart.
    Insert,
}

/// One operation of an alignment.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokenAlignmentOp {
    /// Which operation this is.
    pub kind: AlignmentOpKind,
    /// The query position this operation consumes, if any.
    pub query_index: Option<usize>,
    /// The haystack position this operation consumes, if any.
    pub haystack_index: Option<usize>,
    /// The operation's cost in parts per million of [`COST_SCALE`].
    pub cost_ppm: u64,
}

impl TokenAlignmentOp {
    /// The operation's cost as a fraction of one unit.
    pub fn cost(&self) -> f64 {
        self.cost_ppm as f64 / COST_SCALE as f64
    }
}

/// A located fuzzy alignment of the whole query inside the haystack.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct TokenAlignment {
    /// The first haystack token the alignment covers.
    pub start: usize,
    /// One past the last haystack token the alignment covers.
    pub end: usize,
    /// The normalized score in `(0.0, 1.0]`, higher is a closer match.
    pub score: f64,
    /// The total cost in parts per million of [`COST_SCALE`].
    pub cost_ppm: u64,
    /// The operation list, present only when the caller asked for it.
    pub operations: Option<Vec<TokenAlignmentOp>>,
}

impl TokenAlignment {
    /// The total cost as a fraction of one unit.
    pub fn cost(&self) -> f64 {
        self.cost_ppm as f64 / COST_SCALE as f64
    }
}

/// Why an alignment could not be produced.
///
/// `#[non_exhaustive]` so a later refusal kind is additive: a binding that
/// matched this set exhaustively would otherwise stop compiling on a minor
/// release.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub enum FuzzyAlignError {
    /// `token_threshold` was not a finite number in `[0.0, 1.0]`.
    InvalidThreshold {
        /// The rejected value.
        value: f64,
    },
    /// `min_score` was not a finite number in `[0.0, 1.0]`.
    InvalidMinScore {
        /// The rejected value.
        value: f64,
    },
    /// `deadline_ms` was negative, NaN, or infinite.
    InvalidDeadline {
        /// The rejected value.
        value: f64,
    },
    /// The call exceeded its wall-clock budget and the partial result was
    /// discarded.
    DeadlineExceeded(DeadlineExceeded),
    /// The requested operation list needs more traceback cells than
    /// [`MAX_TRACE_CELLS`], so it was refused before allocating.
    TracebackLimitExceeded {
        /// The cells the operation list would need.
        required_cells: usize,
        /// The cap that was exceeded.
        max_cells: usize,
    },
    /// The traceback direction buffer could not be allocated.
    AllocationFailed,
}

impl fmt::Display for FuzzyAlignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThreshold { value } => write!(
                f,
                "token_threshold must be a finite number in [0.0, 1.0], got {value}"
            ),
            Self::InvalidMinScore { value } => write!(
                f,
                "min_score must be a finite number in [0.0, 1.0], got {value}"
            ),
            Self::InvalidDeadline { value } => write!(
                f,
                "deadline_ms must be a finite non-negative number, got {value}"
            ),
            Self::DeadlineExceeded(err) => f.write_str(&err.message()),
            Self::TracebackLimitExceeded {
                required_cells,
                max_cells,
            } => write!(
                f,
                "include_ops traceback needs {required_cells} cells, exceeding the {max_cells}-cell limit; \
                 pass include_ops=False or shorten the query"
            ),
            Self::AllocationFailed => {
                f.write_str("failed to allocate the fuzzy alignment traceback buffer")
            }
        }
    }
}

impl std::error::Error for FuzzyAlignError {}

impl From<MetricDeadlineExceeded> for FuzzyAlignError {
    fn from(err: MetricDeadlineExceeded) -> Self {
        Self::DeadlineExceeded(DeadlineExceeded {
            deadline_ms: err.deadline_ms,
            elapsed_ms: err.elapsed_ms,
        })
    }
}

/// Aligns `query` against the best haystack span, or returns `Ok(None)` when
/// the haystack carries no positive evidence for the query.
///
/// Empty `query` or `haystack` returns `Ok(None)`, but only after the config
/// is validated, so a bad threshold is reported even for empty input. The
/// returned span is `haystack[start..end]`; `score` is normalized by the
/// query length, and `operations` is present only when
/// [`AlignConfig::include_ops`] is set.
///
/// The call never panics on any input. It runs in O(m + n) time when the
/// query occurs exactly and no non-identical substitution can round to zero,
/// and evaluates O(m * n) token-DP cells with O(m) rolling DP state
/// otherwise (plus memoized per-pair character distance when
/// `token_threshold < 1.0`).
pub fn fuzzy_align_tokens(
    query: &[&str],
    haystack: &[&str],
    config: &AlignConfig,
) -> Result<Option<TokenAlignment>, FuzzyAlignError> {
    let validated = config.validate()?;
    if query.is_empty() || haystack.is_empty() {
        return Ok(None);
    }
    let budget = &validated.budget;
    let interned = intern_token_ids(query, haystack, budget)?;

    let exact_start = leftmost_exact_match(&interned.query_ids, &interned.haystack_ids, budget)?;
    let exact_start = exact_start.filter(|&start| {
        if start == 0 || validated.threshold_ppm == COST_SCALE {
            true
        } else {
            // A non-identical substitution can round to zero when its character
            // length exceeds 2 * COST_SCALE. Every zero-cost alignment consumes
            // exactly m haystack tokens, so only this prefix can contain an
            // earlier span that outranks the exact match on start. Byte length is
            // a conservative O(1) proxy for character length.
            let earlier_span_end = start + query.len() - 1;
            !query
                .iter()
                .chain(&haystack[..earlier_span_end])
                .any(|token| token.len() > 2 * COST_SCALE as usize)
        }
    });
    if let Some(start) = exact_start {
        // Cost zero, span exactly the query length, and no earlier fuzzy
        // substitution can also cost zero, so the DP is skipped.
        // The operation list is the query's matches, bounded by the query
        // length, so the traceback cap does not apply here.
        let operations = validated
            .include_ops
            .then(|| exact_match_operations(query.len(), start));
        // The prefix filter and direct operation construction can outlive the
        // exact scan's last periodic check. Do not return success after expiry.
        budget.expired()?;
        return Ok(Some(TokenAlignment {
            start,
            end: start + query.len(),
            score: 1.0,
            cost_ppm: 0,
            operations,
        }));
    }

    let mut alignment =
        PreparedAlignment::new(haystack, interned, validated.threshold_ppm, budget)?;
    let Some(span) = alignment.best_span(validated.min_score_ppm, budget)? else {
        budget.expired()?;
        return Ok(None);
    };
    let query_cost = (query.len() as u64).saturating_mul(COST_SCALE);
    // The acceptance gate guarantees `span.cost_ppm < query_cost`, so the
    // ratio is already in `(0.0, 1.0]` and needs no clamp.
    let score = (query_cost - span.cost_ppm) as f64 / query_cost as f64;
    let operations = if validated.include_ops {
        Some(alignment.operations(&span, budget)?)
    } else {
        None
    };
    // Traceback and its final reverse can finish after the last periodic
    // check. The deadline verdict covers the whole native call.
    budget.expired()?;
    Ok(Some(TokenAlignment {
        start: span.start,
        end: span.end,
        score,
        cost_ppm: span.cost_ppm,
        operations,
    }))
}

/// The config narrowed to its exact fixed-point form, with the call's one
/// deadline budget already started.
struct ValidatedConfig {
    threshold_ppm: u64,
    min_score_ppm: u64,
    include_ops: bool,
    budget: Budget,
}

impl AlignConfig {
    fn validate(&self) -> Result<ValidatedConfig, FuzzyAlignError> {
        // `contains` rejects NaN on both bounds, so the three checks below
        // also cover the non-finite cases without a separate `is_finite`.
        if !(0.0..=1.0).contains(&self.token_threshold) {
            return Err(FuzzyAlignError::InvalidThreshold {
                value: self.token_threshold,
            });
        }
        if !(0.0..=1.0).contains(&self.min_score) {
            return Err(FuzzyAlignError::InvalidMinScore {
                value: self.min_score,
            });
        }
        if let Some(deadline_ms) = self.deadline_ms
            && (!deadline_ms.is_finite() || deadline_ms < 0.0)
        {
            return Err(FuzzyAlignError::InvalidDeadline { value: deadline_ms });
        }
        Ok(ValidatedConfig {
            threshold_ppm: to_ppm(self.token_threshold),
            min_score_ppm: to_ppm(self.min_score),
            include_ops: self.include_ops,
            budget: Budget::new(self.deadline_ms),
        })
    }
}

/// Half-up rounding of a validated unit-interval value onto the fixed-point
/// scale. `f64::round` rounds half away from zero, which is half-up for the
/// non-negative values accepted here.
fn to_ppm(value: f64) -> u64 {
    (value * COST_SCALE as f64).round() as u64
}

/// Result of interning both sequences into a shared token-id space.
///
/// Distinct query tokens occupy `0..unique_query_tokens.len()`, and
/// `unique_query_tokens[id]` carries the exact token text for each query id.
struct InternedTokens<'a> {
    query_ids: Vec<usize>,
    haystack_ids: Vec<usize>,
    unique_query_tokens: Vec<&'a str>,
    unique_total_count: usize,
    haystack_repeats: usize,
}

/// Interns both token sequences into one id space, so equal ids mean equal
/// token text across the query and the haystack.
fn intern_token_ids<'a>(
    query: &[&'a str],
    haystack: &[&'a str],
    budget: &Budget,
) -> Result<InternedTokens<'a>, FuzzyAlignError> {
    budget.expired()?;
    let initial_capacity = query
        .len()
        .saturating_add(haystack.len())
        .min(MAX_INITIAL_INTERNER_CAPACITY);
    let mut interner: HashMap<&'a str, usize> = HashMap::with_capacity(initial_capacity);
    let mut work = 0usize;
    let mut query_ids = Vec::with_capacity(query.len());
    let mut unique_query_tokens: Vec<&'a str> = Vec::new();
    for &token in query {
        let next = interner.len();
        let id = *interner.entry(token).or_insert(next);
        if id == next {
            unique_query_tokens.push(token);
        }
        query_ids.push(id);
        work = work.saturating_add(1).saturating_add(token.len());
        if work >= DEADLINE_CHECK_INTERVAL {
            budget.expired()?;
            work = 0;
        }
    }
    let unique_query_count = unique_query_tokens.len();
    let mut haystack_ids = Vec::with_capacity(haystack.len());
    let mut haystack_repeats = 0usize;
    let mut haystack_query_hits = 0usize;
    for &token in haystack {
        let next = interner.len();
        let id = *interner.entry(token).or_insert(next);
        if id < unique_query_count {
            haystack_query_hits += 1;
        } else if id != next {
            haystack_repeats += 1;
        }
        haystack_ids.push(id);
        work = work.saturating_add(1).saturating_add(token.len());
        if work >= DEADLINE_CHECK_INTERVAL {
            budget.expired()?;
            work = 0;
        }
    }
    haystack_repeats =
        haystack_repeats.saturating_add(haystack_query_hits.saturating_sub(unique_query_count));
    Ok(InternedTokens {
        query_ids,
        haystack_ids,
        unique_query_tokens,
        unique_total_count: interner.len(),
        haystack_repeats,
    })
}

/// The leftmost haystack position where the whole query occurs contiguously,
/// found with a KMP scan over interned token ids in O(n + m).
///
/// A windowed equality scan (`haystack.windows(m).position(...)`) is O(n * m)
/// in the worst case of a long query that almost matches everywhere, and the
/// multi-pattern engines in the dependency tree (`aho-corasick`, `memchr`)
/// work over a byte alphabet, not over interned token ids. The failure table
/// is the standard linear-time answer and keeps the fast path O(n + m).
fn leftmost_exact_match(
    query_ids: &[usize],
    haystack_ids: &[usize],
    budget: &Budget,
) -> Result<Option<usize>, FuzzyAlignError> {
    let m = query_ids.len();
    let n = haystack_ids.len();
    debug_assert!(m >= 1, "the caller drops empty queries before the scan");
    if m > n {
        return Ok(None);
    }
    budget.expired()?;
    // The failure table: for each query prefix, the length of the longest
    // proper prefix that is also its suffix.
    let mut failure = vec![0usize; m];
    let mut matched = 0usize;
    for i in 1..m {
        while matched > 0 && query_ids[i] != query_ids[matched] {
            matched = failure[matched - 1];
        }
        if query_ids[i] == query_ids[matched] {
            matched += 1;
        }
        failure[i] = matched;
        if i.is_multiple_of(DEADLINE_CHECK_INTERVAL) {
            budget.expired()?;
        }
    }
    let mut matched = 0usize;
    for (position, &id) in haystack_ids.iter().enumerate() {
        while matched > 0 && id != query_ids[matched] {
            matched = failure[matched - 1];
        }
        if id == query_ids[matched] {
            matched += 1;
        }
        if matched == m {
            return Ok(Some(position + 1 - m));
        }
        if (position + 1).is_multiple_of(DEADLINE_CHECK_INTERVAL) {
            budget.expired()?;
        }
    }
    Ok(None)
}

/// The direct operation list for an exact contiguous occurrence. This path
/// needs no traceback matrix, including when the full DP confirmed that an
/// earlier fuzzy span did not outrank the occurrence.
fn exact_match_operations(query_len: usize, start: usize) -> Vec<TokenAlignmentOp> {
    (0..query_len)
        .map(|query_index| TokenAlignmentOp {
            kind: AlignmentOpKind::Match,
            query_index: Some(query_index),
            haystack_index: Some(start + query_index),
            cost_ppm: 0,
        })
        .collect()
}

/// A candidate haystack span with its total alignment cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    cost_ppm: u64,
    start: usize,
    end: usize,
}

impl Span {
    fn span_len(&self) -> usize {
        self.end - self.start
    }

    /// The deterministic selection order: cost first, then the shorter span,
    /// then the leftmost start.
    fn rank(&self) -> (u64, usize, usize) {
        (self.cost_ppm, self.span_len(), self.start)
    }
}

/// One cell of the rolling stage 1 columns: the best cost reaching it and
/// the haystack index that best path started at.
#[derive(Clone, Copy, Debug)]
struct Cell {
    cost: u64,
    start: usize,
}

/// The per-call inputs both stages share, with the derived data (interned
/// ids, deduplicated query patterns, and an optional flat per-call pair cache)
/// computed once.
struct PreparedAlignment<'a> {
    haystack: &'a [&'a str],
    query_ids: Vec<usize>,
    haystack_ids: Vec<usize>,
    /// Indexed by interned `query_id` (`0..unique_query_tokens.len()`). Empty
    /// when `threshold_ppm == COST_SCALE`, because exact-only matching never
    /// inspects characters.
    patterns: Vec<PreparedPattern>,
    /// Optional flat dense memo table indexed by
    /// `query_id * pair_cache_stride + haystack_id`, storing `cost_ppm` or
    /// [`PAIR_COST_UNCOMPUTED`]. Empty when exact-only, when the unique-pair
    /// grid exceeds [`MAX_PAIR_CACHE_ENTRIES`], or when token repetition does
    /// not warrant allocating the table.
    pair_costs: Vec<u32>,
    pair_cache_stride: usize,
    threshold_ppm: u64,
}

impl<'a> PreparedAlignment<'a> {
    fn new(
        haystack: &'a [&'a str],
        interned: InternedTokens<'a>,
        threshold_ppm: u64,
        budget: &Budget,
    ) -> Result<Self, FuzzyAlignError> {
        budget.expired()?;
        let unique_query_count = interned.unique_query_tokens.len();
        let patterns = if threshold_ppm == COST_SCALE {
            Vec::new()
        } else {
            let mut patterns = Vec::with_capacity(unique_query_count);
            let mut work = 0usize;
            for &token in &interned.unique_query_tokens {
                patterns.push(PreparedPattern::new(token));
                work = work.saturating_add(1).saturating_add(token.len());
                if work >= DEADLINE_CHECK_INTERVAL {
                    budget.expired()?;
                    work = 0;
                }
            }
            patterns
        };
        let unique_total_count = interned.unique_total_count;
        let query_repeats = interned.query_ids.len().saturating_sub(unique_query_count);
        let potential_reuse = query_repeats
            .saturating_mul(haystack.len())
            .saturating_add(interned.haystack_repeats.saturating_mul(unique_query_count));
        let (pair_costs, pair_cache_stride) = if threshold_ppm == COST_SCALE {
            (Vec::new(), 0)
        } else if let Some(table_len) = unique_query_count.checked_mul(unique_total_count)
            && table_len > 0
            && table_len <= MAX_PAIR_CACHE_ENTRIES
            && potential_reuse > 0
            && potential_reuse.saturating_mul(8) >= table_len
        {
            (vec![PAIR_COST_UNCOMPUTED; table_len], unique_total_count)
        } else {
            (Vec::new(), 0)
        };
        Ok(Self {
            haystack,
            query_ids: interned.query_ids,
            haystack_ids: interned.haystack_ids,
            patterns,
            pair_costs,
            pair_cache_stride,
            threshold_ppm,
        })
    }

    /// The cost of aligning query token `query_index` with the haystack token
    /// the column carries, per the thresholded normalized-Levenshtein rule.
    ///
    /// Accumulates character-distance work into `work` whenever a cache miss
    /// invokes character distance, so callers check `budget` on total DP plus
    /// character work rather than cell count alone.
    fn substitution_cost(
        &mut self,
        query_index: usize,
        column: &mut HaystackColumn<'_>,
        work: &mut usize,
        budget: &Budget,
    ) -> Result<u64, FuzzyAlignError> {
        let query_id = self.query_ids[query_index];
        if query_id == column.id {
            return Ok(0);
        }
        // A threshold of 1.0 admits exact tokens only, and the equality
        // check above already handled those.
        if self.threshold_ppm == COST_SCALE {
            return Ok(GAP_COST);
        }
        let query_len = self.patterns[query_id].char_len();
        let haystack_len = column.char_len();
        let longest = query_len.max(haystack_len);
        let shortest = query_len.min(haystack_len);
        let scale = u128::from(COST_SCALE);
        // Prefilter 1: the length ratio alone puts the pair below the
        // threshold, so character distance does not need to run.
        if (shortest as u128) * scale < u128::from(self.threshold_ppm) * (longest as u128) {
            return Ok(GAP_COST);
        }
        // Prefilter 2: the edit budget the threshold allows. The acceptance
        // test `d * SCALE <= (SCALE - threshold_ppm) * longest` is exactly
        // `d <= max_dist` for integer `d`.
        let allowance = u128::from(COST_SCALE - self.threshold_ppm);
        let max_dist = (allowance * longest as u128) / scale;
        if max_dist == 0 {
            return Ok(GAP_COST);
        }
        let cache_slot = if self.pair_costs.is_empty() {
            None
        } else {
            let slot = query_id * self.pair_cache_stride + column.id;
            let cached = self.pair_costs[slot];
            if cached != PAIR_COST_UNCOMPUTED {
                return Ok(u64::from(cached));
            }
            Some(slot)
        };
        let max_dist = max_dist as usize;
        let pattern = &self.patterns[query_id];
        let distance = if pattern.char_len() == 0 {
            budget.expired()?;
            (haystack_len <= max_dist).then_some(haystack_len)
        } else if pattern.uses_myers() {
            *work = work.saturating_add(haystack_len);
            pattern.myers_distance_within_str(column.text, max_dist, budget)?
        } else {
            *work = work.saturating_add(haystack_len);
            pattern.distance_within(column.characters(), max_dist, budget)?
        };
        let cost_ppm: u32 = match distance {
            // Half-up rounding of `distance * SCALE / longest` in exact integer
            // arithmetic: the acceptance test above guarantees distance <=
            // max_dist, so the quotient cannot exceed SCALE.
            Some(distance) => {
                (((distance as u128) * scale + (longest as u128) / 2) / (longest as u128)) as u32
            }
            None => GAP_COST as u32,
        };
        if let Some(slot) = cache_slot {
            self.pair_costs[slot] = cost_ppm;
        }
        Ok(u64::from(cost_ppm))
    }

    /// Stage 1: Sellers' semi-global DP over two rolling columns, with the
    /// deterministic span selection and the exact acceptance gate.
    fn best_span(
        &mut self,
        min_score_ppm: u64,
        budget: &Budget,
    ) -> Result<Option<Span>, FuzzyAlignError> {
        budget.expired()?;
        let m = self.query_ids.len();
        let n = self.haystack.len();
        let gap = GAP_COST;
        // Column 0: the empty haystack prefix costs one gap per query token
        // and every path starts at index 0.
        let mut prev: Vec<Cell> = (0..=m)
            .map(|i| Cell {
                cost: (i as u64).saturating_mul(gap),
                start: 0,
            })
            .collect();
        let mut curr = vec![Cell { cost: 0, start: 0 }; m + 1];
        // Column 0 is the all-deletions candidate, cost `m * gap`. It can
        // never be accepted (score zero), but starting from it keeps the
        // sweep over `j = 0..=n` uniform.
        let mut best = Span {
            cost_ppm: (m as u64).saturating_mul(gap),
            start: 0,
            end: 0,
        };
        let mut work = 0usize;
        for j in 1..=n {
            let mut column = HaystackColumn::new(self.haystack_ids[j - 1], self.haystack[j - 1]);
            // Free leading haystack gap: the alignment may start here.
            curr[0] = Cell { cost: 0, start: j };
            for i in 1..=m {
                let substitution = self.substitution_cost(i - 1, &mut column, &mut work, budget)?;
                let diagonal = Cell {
                    cost: prev[i - 1].cost.saturating_add(substitution),
                    start: prev[i - 1].start,
                };
                let delete_query = Cell {
                    cost: curr[i - 1].cost.saturating_add(gap),
                    start: curr[i - 1].start,
                };
                let insert_haystack = Cell {
                    cost: prev[i].cost.saturating_add(gap),
                    start: prev[i].start,
                };
                curr[i] = cheapest_cell(diagonal, delete_query, insert_haystack);
                work = work.saturating_add(1);
                if work >= DEADLINE_CHECK_INTERVAL {
                    budget.expired()?;
                    work = 0;
                }
            }
            let candidate = Span {
                cost_ppm: curr[m].cost,
                start: curr[m].start,
                end: j,
            };
            if candidate.rank() < best.rank() {
                best = candidate;
            }
            std::mem::swap(&mut prev, &mut curr);
        }

        // Positive evidence only: a cost at or above `m * gap` means the
        // whole query can be dropped for the same or less.
        let query_cost = (m as u64).saturating_mul(gap);
        if best.cost_ppm >= query_cost {
            return Ok(None);
        }
        // score >= min_score in exact fixed point:
        // numerator / query_cost >= min_score_ppm / SCALE.
        let numerator = u128::from(query_cost - best.cost_ppm);
        if numerator * u128::from(COST_SCALE) < u128::from(min_score_ppm) * u128::from(query_cost) {
            return Ok(None);
        }
        Ok(Some(best))
    }

    /// Stage 2: the bounded global traceback over the selected span, walked
    /// back into the operation list.
    fn operations(
        &mut self,
        span: &Span,
        budget: &Budget,
    ) -> Result<Vec<TokenAlignmentOp>, FuzzyAlignError> {
        budget.expired()?;
        let m = self.query_ids.len();
        let span_len = span.span_len();
        if span.cost_ppm == 0
            && self.query_ids.as_slice() == &self.haystack_ids[span.start..span.end]
        {
            return Ok(exact_match_operations(m, span.start));
        }
        let width = span_len + 1;
        let cells = traceback_cells(m, span_len)?;
        let mut steps: Vec<u8> = Vec::new();
        steps
            .try_reserve_exact(cells)
            // The public variant is a unit by contract, so the allocator's
            // error type is not carried here; the display names the buffer
            // and the caller can retry without `include_ops`.
            .map_err(|_| FuzzyAlignError::AllocationFailed)?;
        steps.resize(cells, TraceStep::Diagonal as u8);

        let gap = GAP_COST;
        // Column 0: no haystack token consumed, so every cell deletes a
        // query token and costs its prefix length.
        let mut prev: Vec<u64> = (0..=m).map(|i| (i as u64).saturating_mul(gap)).collect();
        let mut curr = vec![0u64; m + 1];
        for i in 1..=m {
            steps[i * width] = TraceStep::DeleteQuery as u8;
        }
        let mut work = 0usize;
        for j in 1..=span_len {
            let token = span.start + j - 1;
            let mut column = HaystackColumn::new(self.haystack_ids[token], self.haystack[token]);
            // Row 0 of this column: the haystack prefix alone, an insertion.
            curr[0] = (j as u64).saturating_mul(gap);
            steps[j] = TraceStep::InsertHaystack as u8;
            for i in 1..=m {
                let substitution = self.substitution_cost(i - 1, &mut column, &mut work, budget)?;
                let diagonal = prev[i - 1].saturating_add(substitution);
                // `delete_query` steps up a row in the same column (consume
                // query token i-1); `insert_haystack` steps left to the
                // previous column at the same row (consume haystack token
                // j-1).
                let delete_query = curr[i - 1].saturating_add(gap);
                let insert_haystack = prev[i].saturating_add(gap);
                // Deterministic tie-breaking: diagonal first, then delete,
                // then insert.
                let (cost, step) = if diagonal <= delete_query && diagonal <= insert_haystack {
                    (diagonal, TraceStep::Diagonal)
                } else if delete_query <= insert_haystack {
                    (delete_query, TraceStep::DeleteQuery)
                } else {
                    (insert_haystack, TraceStep::InsertHaystack)
                };
                curr[i] = cost;
                steps[i * width + j] = step as u8;
                work = work.saturating_add(1);
                if work >= DEADLINE_CHECK_INTERVAL {
                    budget.expired()?;
                    work = 0;
                }
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        debug_assert_eq!(
            prev[m], span.cost_ppm,
            "the global traceback must reproduce the stage 1 cost"
        );

        let mut operations: Vec<TokenAlignmentOp> = Vec::with_capacity(m.saturating_add(span_len));
        let mut i = m;
        let mut j = span_len;
        while i > 0 || j > 0 {
            match TraceStep::from_byte(steps[i * width + j]) {
                TraceStep::Diagonal => {
                    let query_index = i - 1;
                    let haystack_index = span.start + j - 1;
                    let cost_ppm = self.substitution_cost(
                        query_index,
                        &mut HaystackColumn::new(
                            self.haystack_ids[haystack_index],
                            self.haystack[haystack_index],
                        ),
                        &mut work,
                        budget,
                    )?;
                    let kind = if self.query_ids[query_index] == self.haystack_ids[haystack_index] {
                        AlignmentOpKind::Match
                    } else {
                        AlignmentOpKind::Substitute
                    };
                    operations.push(TokenAlignmentOp {
                        kind,
                        query_index: Some(query_index),
                        haystack_index: Some(haystack_index),
                        cost_ppm,
                    });
                    i -= 1;
                    j -= 1;
                }
                TraceStep::DeleteQuery => {
                    operations.push(TokenAlignmentOp {
                        kind: AlignmentOpKind::Delete,
                        query_index: Some(i - 1),
                        haystack_index: None,
                        cost_ppm: gap,
                    });
                    i -= 1;
                }
                TraceStep::InsertHaystack => {
                    operations.push(TokenAlignmentOp {
                        kind: AlignmentOpKind::Insert,
                        query_index: None,
                        haystack_index: Some(span.start + j - 1),
                        cost_ppm: gap,
                    });
                    j -= 1;
                }
            }
            work = work.saturating_add(1);
            if work >= DEADLINE_CHECK_INTERVAL {
                budget.expired()?;
                work = 0;
            }
        }
        operations.reverse();
        Ok(operations)
    }
}

/// The Sellers cell minimum: cost first, then the later start, which is the
/// shorter span at the current column. Equal cost and equal start keep the
/// diagonal choice, which makes the recurrence deterministic.
fn cheapest_cell(diagonal: Cell, delete_query: Cell, insert_haystack: Cell) -> Cell {
    let mut best = diagonal;
    for candidate in [delete_query, insert_haystack] {
        if candidate.cost < best.cost
            || (candidate.cost == best.cost && candidate.start > best.start)
        {
            best = candidate;
        }
    }
    best
}

/// The exact Stage 2 matrix size for a query of `query_len` tokens and a
/// span of `span_len`, refusing the operation list when it exceeds
/// [`MAX_TRACE_CELLS`].
fn traceback_cells(query_len: usize, span_len: usize) -> Result<usize, FuzzyAlignError> {
    // `checked_mul` first: a product that fits is reported exactly, and one
    // that overflows saturates the report at `usize::MAX`.
    let required = query_len
        .saturating_add(1)
        .checked_mul(span_len.saturating_add(1));
    match required {
        Some(cells) if cells <= MAX_TRACE_CELLS => Ok(cells),
        Some(cells) => Err(FuzzyAlignError::TracebackLimitExceeded {
            required_cells: cells,
            max_cells: MAX_TRACE_CELLS,
        }),
        None => Err(FuzzyAlignError::TracebackLimitExceeded {
            required_cells: usize::MAX,
            max_cells: MAX_TRACE_CELLS,
        }),
    }
}

/// One haystack token as a DP column sees it: the interned id is
/// precomputed, and the character length and character vector are derived
/// from the token text on first use, so a column whose token is never
/// compared against a different one costs nothing beyond its id.
struct HaystackColumn<'a> {
    id: usize,
    text: &'a str,
    char_len: Option<usize>,
    characters: Option<Vec<char>>,
}

impl<'a> HaystackColumn<'a> {
    fn new(id: usize, text: &'a str) -> Self {
        Self {
            id,
            text,
            char_len: None,
            characters: None,
        }
    }

    fn char_len(&mut self) -> usize {
        let text = self.text;
        *self.char_len.get_or_insert_with(|| {
            if text.is_ascii() {
                text.len()
            } else {
                text.chars().count()
            }
        })
    }

    fn characters(&mut self) -> &[char] {
        let text = self.text;
        self.characters
            .get_or_insert_with(|| text.chars().collect())
    }
}

/// The chosen predecessor of a Stage 2 cell, stored as one byte per cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum TraceStep {
    /// Consume one query token and one haystack token.
    Diagonal = 0,
    /// Consume one query token.
    DeleteQuery = 1,
    /// Consume one haystack token.
    InsertHaystack = 2,
}

impl TraceStep {
    fn from_byte(byte: u8) -> Self {
        match byte {
            value if value == Self::DeleteQuery as u8 => Self::DeleteQuery,
            value if value == Self::InsertHaystack as u8 => Self::InsertHaystack,
            _ => Self::Diagonal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(token_threshold: f64) -> AlignConfig {
        AlignConfig {
            token_threshold,
            ..AlignConfig::default()
        }
    }

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn random_tokens<'a>(state: &mut u64, len: usize, vocabulary: &[&'a str]) -> Vec<&'a str> {
        (0..len)
            .map(|_| vocabulary[(xorshift(state) as usize) % vocabulary.len()])
            .collect()
    }

    /// The stage 1 pipeline without the exact-match fast path, used to prove
    /// the fast path answers what the full DP would have.
    fn prepare<'a>(
        query: &'a [&'a str],
        haystack: &'a [&'a str],
        threshold_ppm: u64,
    ) -> PreparedAlignment<'a> {
        let budget = Budget::new(None);
        let interned = intern_token_ids(query, haystack, &budget).unwrap();
        PreparedAlignment::new(haystack, interned, threshold_ppm, &budget).unwrap()
    }

    fn dp_only(
        query: &[&str],
        haystack: &[&str],
        config: &AlignConfig,
    ) -> Option<(usize, usize, u64)> {
        let validated = config.validate().ok()?;
        let mut alignment = prepare(query, haystack, validated.threshold_ppm);
        let span = alignment
            .best_span(validated.min_score_ppm, &validated.budget)
            .ok()
            .flatten()?;
        Some((span.start, span.end, span.cost_ppm))
    }

    // --- the reference oracle ---------------------------------------------

    /// Plain Wagner-Fischer over Unicode scalars, independent of the
    /// prepared-pattern helper.
    fn reference_levenshtein(a: &[char], b: &[char]) -> usize {
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        let mut curr = vec![0usize; b.len() + 1];
        for (i, ca) in a.iter().enumerate() {
            curr[0] = i + 1;
            for (j, cb) in b.iter().enumerate() {
                let substitute = usize::from(ca != cb);
                curr[j + 1] = (prev[j] + substitute).min(prev[j + 1] + 1).min(curr[j] + 1);
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        prev[b.len()]
    }

    /// The documented thresholded normalized-Levenshtein rule, spelled out
    /// again rather than called from production.
    fn reference_substitution_cost(a: &str, b: &str, threshold_ppm: u64) -> u64 {
        if a == b {
            return 0;
        }
        if threshold_ppm == COST_SCALE {
            return GAP_COST;
        }
        let a_chars: Vec<char> = a.chars().collect();
        let b_chars: Vec<char> = b.chars().collect();
        let longest = a_chars.len().max(b_chars.len()) as u128;
        let shortest = a_chars.len().min(b_chars.len()) as u128;
        if shortest * u128::from(COST_SCALE) < u128::from(threshold_ppm) * longest {
            return GAP_COST;
        }
        let allowance = u128::from(COST_SCALE - threshold_ppm);
        let max_dist = (allowance * longest / u128::from(COST_SCALE)) as usize;
        if max_dist == 0 {
            return GAP_COST;
        }
        let distance = reference_levenshtein(&a_chars, &b_chars);
        if distance > max_dist {
            return GAP_COST;
        }
        ((distance as u128 * u128::from(COST_SCALE) + longest / 2) / longest) as u64
    }

    fn reference_global_cost(
        query: &[&str],
        haystack: &[&str],
        start: usize,
        end: usize,
        threshold_ppm: u64,
    ) -> u64 {
        let span = &haystack[start..end];
        let mut prev: Vec<u64> = (0..=span.len()).map(|j| j as u64 * GAP_COST).collect();
        let mut curr = vec![0u64; span.len() + 1];
        for (i, query_token) in query.iter().enumerate() {
            curr[0] = (i as u64 + 1) * GAP_COST;
            for (j, haystack_token) in span.iter().enumerate() {
                let substitute =
                    reference_substitution_cost(query_token, haystack_token, threshold_ppm);
                let diagonal = prev[j].saturating_add(substitute);
                let delete = prev[j + 1].saturating_add(GAP_COST);
                let insert = curr[j].saturating_add(GAP_COST);
                curr[j + 1] = diagonal.min(delete).min(insert);
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        prev[span.len()]
    }

    /// The brute-force answer: enumerate every haystack span, cost each with
    /// the reference DP, and select `(cost, span length, start)`.
    fn reference_alignment(
        query: &[&str],
        haystack: &[&str],
        config: &AlignConfig,
    ) -> Option<(usize, usize, u64)> {
        let threshold_ppm = (config.token_threshold * COST_SCALE as f64).round() as u64;
        let min_score_ppm = (config.min_score * COST_SCALE as f64).round() as u64;
        let query_cost = query.len() as u64 * COST_SCALE;
        let mut best: Option<(u64, usize, usize, usize)> = None;
        for start in 0..=haystack.len() {
            for end in start..=haystack.len() {
                let cost = reference_global_cost(query, haystack, start, end, threshold_ppm);
                let candidate = (cost, end - start, start, end);
                if best.is_none_or(|current| {
                    (candidate.0, candidate.1, candidate.2) < (current.0, current.1, current.2)
                }) {
                    best = Some(candidate);
                }
            }
        }
        let (cost, _, start, end) = best?;
        if cost >= query_cost {
            return None;
        }
        let numerator = u128::from(query_cost - cost);
        if numerator * u128::from(COST_SCALE) < u128::from(min_score_ppm) * u128::from(query_cost) {
            return None;
        }
        Some((start, end, cost))
    }

    /// Every operation list must reconstruct the span and sum to the cost.
    fn assert_operations_reconstruct(
        alignment: &TokenAlignment,
        query: &[&str],
        haystack: &[&str],
    ) {
        let operations = alignment
            .operations
            .as_ref()
            .expect("include_ops was requested");
        let mut total = 0u64;
        let mut next_query = 0usize;
        let mut next_haystack = alignment.start;
        for operation in operations {
            match operation.kind {
                AlignmentOpKind::Match => {
                    assert_eq!(operation.cost_ppm, 0);
                    assert_eq!(operation.query_index, Some(next_query));
                    assert_eq!(operation.haystack_index, Some(next_haystack));
                    assert_eq!(query[next_query], haystack[next_haystack]);
                    next_query += 1;
                    next_haystack += 1;
                }
                AlignmentOpKind::Substitute => {
                    assert!(operation.cost_ppm <= GAP_COST);
                    assert_eq!(operation.query_index, Some(next_query));
                    assert_eq!(operation.haystack_index, Some(next_haystack));
                    assert_ne!(query[next_query], haystack[next_haystack]);
                    next_query += 1;
                    next_haystack += 1;
                }
                AlignmentOpKind::Delete => {
                    assert_eq!(operation.cost_ppm, GAP_COST);
                    assert_eq!(operation.query_index, Some(next_query));
                    assert_eq!(operation.haystack_index, None);
                    next_query += 1;
                }
                AlignmentOpKind::Insert => {
                    assert_eq!(operation.cost_ppm, GAP_COST);
                    assert_eq!(operation.query_index, None);
                    assert_eq!(operation.haystack_index, Some(next_haystack));
                    next_haystack += 1;
                }
            }
            total += operation.cost_ppm;
        }
        assert_eq!(
            next_query,
            query.len(),
            "every query token must be consumed"
        );
        assert_eq!(
            next_haystack, alignment.end,
            "the operations must end at the alignment's end"
        );
        assert_eq!(
            total, alignment.cost_ppm,
            "operation costs must sum to the alignment cost: query {query:?} haystack {haystack:?} operations {operations:?}"
        );
    }

    // --- the public contract ----------------------------------------------

    #[test]
    fn defaults_match_the_documented_contract() {
        let config = AlignConfig::default();
        assert_eq!(config.token_threshold, 0.8);
        assert_eq!(config.min_score, 0.0);
        assert!(!config.include_ops);
        assert_eq!(config.deadline_ms, None);
    }

    #[test]
    fn exact_match_returns_the_leftmost_contiguous_span() {
        let query = ["quick", "brown", "fox"];
        let haystack = ["the", "quick", "brown", "fox", "jumps"];
        let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (1, 4));
        assert_eq!(alignment.cost_ppm, 0);
        assert_eq!(alignment.score, 1.0);
        assert_eq!(alignment.operations, None);

        let repeated = ["a", "b", "a", "b"];
        let alignment = fuzzy_align_tokens(&["a", "b"], &repeated, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (0, 2));

        let with_ops = AlignConfig {
            include_ops: true,
            ..AlignConfig::default()
        };
        let alignment = fuzzy_align_tokens(&query, &haystack, &with_ops)
            .unwrap()
            .unwrap();
        assert_operations_reconstruct(&alignment, &query, &haystack);
        let operations = alignment.operations.unwrap();
        assert_eq!(operations.len(), 3);
        for (index, operation) in operations.iter().enumerate() {
            assert_eq!(operation.kind, AlignmentOpKind::Match);
            assert_eq!(operation.query_index, Some(index));
            assert_eq!(operation.haystack_index, Some(1 + index));
            assert_eq!(operation.cost_ppm, 0);
        }
    }

    #[test]
    fn boundary_tokens_are_not_swallowed_at_the_default_threshold() {
        // The near-miss boundary token is rejected, so the alignment starts
        // after it rather than absorbing it into a longer span.
        let query = ["hello", "quick", "fox"];
        let haystack = ["zebra", "quick", "fox"];
        let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (1, 3));
        assert_eq!(alignment.cost_ppm, GAP_COST);
        assert!((alignment.score - 2.0 / 3.0).abs() < 1e-12);
        assert_operations_reconstruct(
            &fuzzy_align_tokens(
                &query,
                &haystack,
                &AlignConfig {
                    include_ops: true,
                    ..AlignConfig::default()
                },
            )
            .unwrap()
            .unwrap(),
            &query,
            &haystack,
        );

        // The pair on its own has no positive evidence: deleting the query
        // token costs the same as the rejected substitution.
        assert_eq!(
            fuzzy_align_tokens(&["hello"], &["zebra"], &AlignConfig::default()).unwrap(),
            None
        );
    }

    #[test]
    fn four_digit_years_separate_at_the_default_threshold() {
        let query = ["2024"];
        let haystack = ["2025"];
        assert_eq!(
            fuzzy_align_tokens(&query, &haystack, &AlignConfig::default()).unwrap(),
            None
        );
        let alignment = fuzzy_align_tokens(&query, &haystack, &config_with(0.75))
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (0, 1));
        assert_eq!(alignment.cost_ppm, 250_000);
        assert_eq!(alignment.score, 0.75);
    }

    #[test]
    fn ocr_typo_is_accepted_at_the_default_threshold() {
        let query = ["colour"];
        let haystack = ["color"];
        let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (0, 1));
        assert_eq!(alignment.cost_ppm, 166_667);
        assert!((alignment.score - 0.833_333).abs() < 1e-12);
        assert_operations_reconstruct(
            &fuzzy_align_tokens(
                &query,
                &haystack,
                &AlignConfig {
                    include_ops: true,
                    ..AlignConfig::default()
                },
            )
            .unwrap()
            .unwrap(),
            &query,
            &haystack,
        );
    }

    #[test]
    fn missing_query_tokens_are_penalized() {
        let query = ["the", "quick", "brown", "fox"];
        let haystack = ["quick", "brown", "fox"];
        let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (0, 3));
        assert_eq!(alignment.cost_ppm, GAP_COST);
        assert!((alignment.score - 0.75).abs() < 1e-12);
    }

    #[test]
    fn an_interior_haystack_token_is_an_insertion() {
        // Dropping the leading or trailing match would cost one more deletion
        // than the interior gap costs, so the inserted token stays in the
        // selected span and appears as an Insert operation.
        let query = ["a", "b", "c", "d"];
        let haystack = ["a", "b", "x", "c", "d"];
        let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (0, 5));
        assert_eq!(alignment.cost_ppm, GAP_COST);
        assert!((alignment.score - 0.75).abs() < 1e-12);
        let with_ops = AlignConfig {
            include_ops: true,
            ..AlignConfig::default()
        };
        let alignment = fuzzy_align_tokens(&query, &haystack, &with_ops)
            .unwrap()
            .unwrap();
        assert_operations_reconstruct(&alignment, &query, &haystack);
        let kinds: Vec<AlignmentOpKind> = alignment
            .operations
            .unwrap()
            .iter()
            .map(|operation| operation.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                AlignmentOpKind::Match,
                AlignmentOpKind::Match,
                AlignmentOpKind::Insert,
                AlignmentOpKind::Match,
                AlignmentOpKind::Match,
            ]
        );
    }

    #[test]
    fn tie_breaking_prefers_the_shorter_span_at_equal_cost() {
        // Aligning "a" (deleting "b") and inserting "x" between the two
        // matches both cost one unit; the shorter span wins.
        let query = ["a", "b"];
        let haystack = ["a", "x", "b"];
        let alignment = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!((alignment.start, alignment.end), (0, 1));
        assert_eq!(alignment.cost_ppm, GAP_COST);
    }

    #[test]
    fn tie_breaking_prefers_the_leftmost_start_at_equal_cost_and_span() {
        // Stage 1 directly: two equal-cost single-token spans, leftmost wins.
        let query = ["x"];
        let haystack = ["a", "x", "b", "x"];
        let mut alignment = prepare(&query, &haystack, 800_000);
        let span = alignment.best_span(0, &Budget::new(None)).unwrap().unwrap();
        assert_eq!((span.start, span.end), (1, 2));
        assert_eq!(
            fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
                .unwrap()
                .unwrap()
                .start,
            1
        );
    }

    #[test]
    fn token_threshold_grid_controls_fuzzy_acceptance() {
        struct Case {
            threshold: f64,
            query: &'static [&'static str],
            haystack: &'static [&'static str],
            expected_cost: Option<u64>,
        }
        let cases = [
            Case {
                threshold: 0.0,
                query: &["2024"],
                haystack: &["2025"],
                expected_cost: Some(250_000),
            },
            Case {
                threshold: 0.75,
                query: &["2024"],
                haystack: &["2025"],
                expected_cost: Some(250_000),
            },
            Case {
                threshold: 0.8,
                query: &["2024"],
                haystack: &["2025"],
                expected_cost: None,
            },
            Case {
                threshold: 1.0,
                query: &["2024"],
                haystack: &["2025"],
                expected_cost: None,
            },
            Case {
                threshold: 0.0,
                query: &["colour"],
                haystack: &["color"],
                expected_cost: Some(166_667),
            },
            Case {
                threshold: 0.75,
                query: &["colour"],
                haystack: &["color"],
                expected_cost: Some(166_667),
            },
            Case {
                threshold: 0.8,
                query: &["colour"],
                haystack: &["color"],
                expected_cost: Some(166_667),
            },
            Case {
                threshold: 1.0,
                query: &["colour"],
                haystack: &["color"],
                expected_cost: None,
            },
        ];
        for case in cases {
            let alignment =
                fuzzy_align_tokens(case.query, case.haystack, &config_with(case.threshold))
                    .unwrap();
            match case.expected_cost {
                Some(cost_ppm) => {
                    let alignment = alignment.expect("threshold should accept the pair");
                    assert_eq!(alignment.cost_ppm, cost_ppm, "threshold {}", case.threshold);
                }
                None => assert_eq!(alignment, None, "threshold {}", case.threshold),
            }
        }
    }

    #[test]
    fn min_score_gate_is_inclusive() {
        let query = ["2024"];
        let haystack = ["2025"];
        let at_threshold = 0.75;
        let accepted = |min_score: f64| {
            fuzzy_align_tokens(
                &query,
                &haystack,
                &AlignConfig {
                    token_threshold: at_threshold,
                    min_score,
                    ..AlignConfig::default()
                },
            )
            .unwrap()
        };
        assert!(accepted(0.75).is_some());
        assert_eq!(accepted(0.750_001), None);
        assert_eq!(accepted(1.0), None);
        // A perfect match clears any valid minimum, including 1.0.
        let perfect = fuzzy_align_tokens(
            &["alpha"],
            &["alpha"],
            &AlignConfig {
                min_score: 1.0,
                ..AlignConfig::default()
            },
        )
        .unwrap();
        assert_eq!(perfect.unwrap().score, 1.0);
    }

    #[test]
    fn zero_evidence_returns_none() {
        assert_eq!(
            fuzzy_align_tokens(&["hello"], &["zebra"], &AlignConfig::default()).unwrap(),
            None
        );
        assert_eq!(
            fuzzy_align_tokens(&["a"], &["b"], &AlignConfig::default()).unwrap(),
            None
        );
    }

    #[test]
    fn empty_sequences_return_none_after_validation() {
        assert_eq!(
            fuzzy_align_tokens(&[], &["a"], &AlignConfig::default()).unwrap(),
            None
        );
        assert_eq!(
            fuzzy_align_tokens(&["a"], &[], &AlignConfig::default()).unwrap(),
            None
        );
        assert_eq!(
            fuzzy_align_tokens(&[], &[], &AlignConfig::default()).unwrap(),
            None
        );
        // A bad scalar option is reported even when a sequence is empty,
        // because validation runs first.
        let invalid = AlignConfig {
            token_threshold: f64::NAN,
            ..AlignConfig::default()
        };
        assert!(matches!(
            fuzzy_align_tokens(&[], &[], &invalid),
            Err(FuzzyAlignError::InvalidThreshold { .. })
        ));
    }

    #[test]
    fn validation_rejects_out_of_range_values() {
        for value in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let config = AlignConfig {
                token_threshold: value,
                ..AlignConfig::default()
            };
            assert!(
                matches!(
                    fuzzy_align_tokens(&["a"], &["a"], &config),
                    Err(FuzzyAlignError::InvalidThreshold { .. })
                ),
                "token_threshold {value}"
            );
            let config = AlignConfig {
                min_score: value,
                ..AlignConfig::default()
            };
            assert!(
                matches!(
                    fuzzy_align_tokens(&["a"], &["a"], &config),
                    Err(FuzzyAlignError::InvalidMinScore { .. })
                ),
                "min_score {value}"
            );
        }
        for value in [-1.0, f64::NAN, f64::INFINITY] {
            let config = AlignConfig {
                deadline_ms: Some(value),
                ..AlignConfig::default()
            };
            assert!(
                matches!(
                    fuzzy_align_tokens(&["a"], &["a"], &config),
                    Err(FuzzyAlignError::InvalidDeadline { .. })
                ),
                "deadline_ms {value}"
            );
        }
        // The boundary values are valid.
        for threshold in [0.0, 1.0] {
            assert!(
                fuzzy_align_tokens(&["a"], &["a"], &config_with(threshold))
                    .unwrap()
                    .is_some()
            );
        }
        for deadline in [None, Some(0.0)] {
            let config = AlignConfig {
                deadline_ms: deadline,
                ..AlignConfig::default()
            };
            // A zero deadline is a valid option that may legitimately
            // expire; what matters is that it is not a validation refusal.
            match fuzzy_align_tokens(&["a"], &["b"], &config) {
                Ok(_) | Err(FuzzyAlignError::DeadlineExceeded(_)) => {}
                Err(other) => panic!("deadline {deadline:?} refused as {other:?}"),
            }
        }
    }

    #[test]
    fn error_messages_name_the_offending_field() {
        let config = AlignConfig {
            token_threshold: 1.5,
            ..AlignConfig::default()
        };
        assert!(
            fuzzy_align_tokens(&[], &[], &config)
                .unwrap_err()
                .to_string()
                .contains("token_threshold")
        );
        let config = AlignConfig {
            min_score: -0.5,
            ..AlignConfig::default()
        };
        assert!(
            fuzzy_align_tokens(&[], &[], &config)
                .unwrap_err()
                .to_string()
                .contains("min_score")
        );
        let config = AlignConfig {
            deadline_ms: Some(-1.0),
            ..AlignConfig::default()
        };
        assert!(
            fuzzy_align_tokens(&[], &[], &config)
                .unwrap_err()
                .to_string()
                .contains("deadline_ms")
        );
    }

    #[test]
    fn a_generous_deadline_matches_the_unbounded_call() {
        let query = ["quick", "brown", "fox"];
        let haystack = ["the", "quik", "brown", "fox"];
        let unbounded = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default()).unwrap();
        let bounded = fuzzy_align_tokens(
            &query,
            &haystack,
            &AlignConfig {
                deadline_ms: Some(60_000.0),
                ..AlignConfig::default()
            },
        )
        .unwrap();
        assert_eq!(unbounded, bounded);
    }

    #[test]
    fn a_zero_deadline_returns_deadline_exceeded_with_message() {
        // A zero-duration wall-clock budget expires through the public entry
        // point and formats the DeadlineExceeded message with the caller's
        // deadline.
        let query = ["alpha"; 16];
        let haystack = ["gamma"; 64];
        let err = fuzzy_align_tokens(
            &query,
            &haystack,
            &AlignConfig {
                deadline_ms: Some(0.0),
                ..AlignConfig::default()
            },
        )
        .expect_err("a zero-duration deadline must expire");
        match err {
            FuzzyAlignError::DeadlineExceeded(exceeded) => {
                assert_eq!(exceeded.deadline_ms, 0.0);
                assert!(
                    exceeded
                        .message()
                        .contains("fuzzy_align_tokens deadline exceeded")
                );
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn intern_token_ids_checks_deadline_mid_loop() {
        // Entry check passes (1 -> 0); the token+byte work counter crosses
        // DEADLINE_CHECK_INTERVAL inside both the query and haystack loops.
        let big = "a".repeat(DEADLINE_CHECK_INTERVAL / 2 + 1);
        let query_big = [big.as_str(), big.as_str()];
        let err = intern_token_ids(&query_big, &["x"], &Budget::expire_after_checks(1, 1.0))
            .err()
            .expect("query interning loop must check the budget mid-loop");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 1.0,
                ..
            })
        ));

        let haystack_big = [big.as_str(), big.as_str()];
        let err = intern_token_ids(&["x"], &haystack_big, &Budget::expire_after_checks(1, 2.0))
            .err()
            .expect("haystack interning loop must check the budget mid-loop");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 2.0,
                ..
            })
        ));
    }

    #[test]
    fn prepared_alignment_checks_deadline_mid_loop() {
        // Entry check passes (1 -> 0); unique query pattern construction
        // crosses DEADLINE_CHECK_INTERVAL bytes and triggers the mid-loop check.
        let first = "a".repeat(DEADLINE_CHECK_INTERVAL / 2 + 1);
        let second = "b".repeat(DEADLINE_CHECK_INTERVAL / 2 + 1);
        let query = [first.as_str(), second.as_str()];
        let haystack = ["x"];
        let interned = intern_token_ids(&query, &haystack, &Budget::new(None)).unwrap();
        let err = match PreparedAlignment::new(
            &haystack,
            interned,
            800_000,
            &Budget::expire_after_checks(1, 3.0),
        ) {
            Ok(_) => panic!("pattern preparation loop must check the budget mid-loop"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 3.0,
                ..
            })
        ));
    }

    #[test]
    fn leftmost_exact_match_checks_deadline_mid_scan() {
        // Entry check passes (1 -> 0); scanning DEADLINE_CHECK_INTERVAL
        // non-matching haystack tokens triggers the mid-scan check.
        let query_ids = [0usize];
        let haystack_ids = vec![1usize; DEADLINE_CHECK_INTERVAL];
        let err = leftmost_exact_match(
            &query_ids,
            &haystack_ids,
            &Budget::expire_after_checks(1, 4.0),
        )
        .expect_err("exact-match scan must check the budget mid-loop");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 4.0,
                ..
            })
        ));
    }

    #[test]
    fn stage_one_best_span_checks_deadline_mid_loop() {
        // Entry check passes (1 -> 0); 64 * 1,025 = 65,600 cell updates cross
        // DEADLINE_CHECK_INTERVAL. COST_SCALE keeps every cell O(1) so only
        // Stage 1's own cell-update check runs inside the loop.
        let query = ["alpha"; 64];
        let haystack = ["beta"; 1_025];
        let mut alignment = prepare(&query, &haystack, COST_SCALE);
        let err = alignment
            .best_span(0, &Budget::expire_after_checks(1, 5.0))
            .expect_err("stage 1 DP must check the budget every DEADLINE_CHECK_INTERVAL cells");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 5.0,
                ..
            })
        ));
    }

    #[test]
    fn stage_two_operations_checks_deadline_mid_loop() {
        // Entry check passes (1 -> 0); 256 * 256 = 65,536 cell updates hit
        // DEADLINE_CHECK_INTERVAL inside Stage 2's global DP loop.
        let query = ["alpha"; 256];
        let mut haystack = vec!["alpha"; 256];
        haystack[128] = "beta";
        let mut alignment = prepare(&query, &haystack, COST_SCALE);
        let span = alignment.best_span(0, &Budget::new(None)).unwrap().unwrap();
        assert_eq!((span.start, span.end), (0, 256));
        let err = alignment
            .operations(&span, &Budget::expire_after_checks(1, 6.0))
            .expect_err("stage 2 DP must check the budget every DEADLINE_CHECK_INTERVAL cells");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 6.0,
                ..
            })
        ));
    }

    #[test]
    fn stage_one_uncached_myers_cells_check_deadline_by_character_work() {
        // 8 distinct 64-char query tokens x 20 distinct 500-char haystack
        // tokens = 160 cells (far below DEADLINE_CHECK_INTERVAL = 65,536 cells,
        // and each token is below Myers' 1,024-char in-loop check). Uncached
        // Myers character work (501 work units per cell -> 80,160 >= 65,536)
        // must still trigger the mid-loop deadline check within ~131 cells.
        let query_owned: Vec<String> = (0..8)
            .map(|i| format!("q{i:05}{}", "a".repeat(58)))
            .collect();
        let haystack_owned: Vec<String> = (0..20)
            .map(|j| format!("h{j:05}{}", "b".repeat(494)))
            .collect();
        let query: Vec<&str> = query_owned.iter().map(String::as_str).collect();
        let haystack: Vec<&str> = haystack_owned.iter().map(String::as_str).collect();
        let mut alignment = prepare(&query, &haystack, 0);
        let err = alignment
            .best_span(0, &Budget::expire_after_checks(1, 7.0))
            .expect_err("uncached Myers character work must trigger mid-loop expiry");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 7.0,
                ..
            })
        ));
    }

    #[test]
    fn stage_two_uncached_myers_cells_check_deadline_by_character_work() {
        // 16 distinct 64-char query tokens x 16 distinct 500-char haystack
        // tokens = 256 Stage 2 cells (far below 65,536 cells), each doing 500
        // characters of uncached Myers work -> 128,256 work units, which must
        // expire mid-loop inside Stage 2.
        let query_owned: Vec<String> = (0..16)
            .map(|i| format!("q{i:05}{}", "a".repeat(58)))
            .collect();
        let haystack_owned: Vec<String> = (0..16)
            .map(|j| format!("h{j:05}{}", "a".repeat(494)))
            .collect();
        let query: Vec<&str> = query_owned.iter().map(String::as_str).collect();
        let haystack: Vec<&str> = haystack_owned.iter().map(String::as_str).collect();
        let mut alignment = prepare(&query, &haystack, 0);
        let span = alignment.best_span(0, &Budget::new(None)).unwrap().unwrap();
        assert_eq!((span.start, span.end), (0, 16));
        let err = alignment
            .operations(&span, &Budget::expire_after_checks(1, 8.0))
            .expect_err("Stage 2 uncached Myers character work must trigger mid-loop expiry");
        assert!(matches!(
            err,
            FuzzyAlignError::DeadlineExceeded(DeadlineExceeded {
                deadline_ms: 8.0,
                ..
            })
        ));
    }

    #[test]
    fn unicode_scalars_count_as_single_characters() {
        let alignment = fuzzy_align_tokens(&["🦀crab"], &["🐙crab"], &AlignConfig::default())
            .unwrap()
            .unwrap();
        assert_eq!(alignment.cost_ppm, 200_000);
        assert!((alignment.score - 0.8).abs() < 1e-12);
    }

    #[test]
    fn long_tokens_use_the_banded_distance_inside_the_alignment() {
        let base = "abcdefghij".repeat(10);
        let typo = format!("{}x{}", &base[..50], &base[51..]);
        assert_eq!(base.chars().count(), 100);
        let alignment =
            fuzzy_align_tokens(&[base.as_str()], &[typo.as_str()], &AlignConfig::default())
                .unwrap()
                .unwrap();
        assert_eq!(alignment.cost_ppm, 10_000);
        assert_operations_reconstruct(
            &fuzzy_align_tokens(
                &[base.as_str()],
                &[typo.as_str()],
                &AlignConfig {
                    include_ops: true,
                    ..AlignConfig::default()
                },
            )
            .unwrap()
            .unwrap(),
            &[base.as_str()],
            &[typo.as_str()],
        );
    }

    // --- stage 1 against the brute-force oracle ---------------------------

    #[test]
    fn stage_one_matches_the_brute_force_reference() {
        let vocabulary = ["", "a", "b", "ab", "ba", "abc", "abd", "bbb"];
        let mut state = 0x9E37_79B9_7F4A_7C15;
        let thresholds = [0.0_f64, 0.5, 0.8, 1.0];
        for _ in 0..150 {
            let query_len = 1 + (xorshift(&mut state) as usize) % 5;
            let haystack_len = (xorshift(&mut state) as usize) % 7;
            let query = random_tokens(&mut state, query_len, &vocabulary);
            let haystack = random_tokens(&mut state, haystack_len, &vocabulary);
            for &threshold in &thresholds {
                let config = config_with(threshold);
                let actual = fuzzy_align_tokens(&query, &haystack, &config).unwrap();
                let expected = reference_alignment(&query, &haystack, &config);
                match (&actual, expected) {
                    (None, None) => {}
                    (Some(alignment), Some((start, end, cost))) => {
                        assert_eq!(
                            (alignment.start, alignment.end, alignment.cost_ppm),
                            (start, end, cost),
                            "query {query:?} haystack {haystack:?} threshold {threshold}"
                        );
                        let query_cost = query.len() as f64 * COST_SCALE as f64;
                        let expected_score = (query_cost - cost as f64) / query_cost;
                        assert!(
                            (alignment.score - expected_score).abs() < 1e-12,
                            "score {:.17} vs {:.17}: query {query:?} haystack {haystack:?} threshold {threshold}",
                            alignment.score,
                            expected_score
                        );
                        assert!(
                            alignment.end - alignment.start < 2 * query.len(),
                            "span theorem violated: query {query:?} haystack {haystack:?}"
                        );
                    }
                    _ => panic!(
                        "diverged from the reference: query {query:?} haystack {haystack:?} threshold {threshold}: {actual:?} vs {expected:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn stage_two_operations_match_the_reference_cost() {
        let vocabulary = ["", "a", "b", "ab", "ba", "abc", "abd", "bbb"];
        let mut state = 0x0123_4567_89AB_CDEF;
        for threshold in [0.0, 0.5, 0.8, 1.0] {
            let config = AlignConfig {
                token_threshold: threshold,
                include_ops: true,
                ..AlignConfig::default()
            };
            let without_ops = AlignConfig {
                include_ops: false,
                ..config
            };
            let mut accepted = 0usize;
            for _ in 0..150 {
                let query_len = 1 + (xorshift(&mut state) as usize) % 5;
                let haystack_len = (xorshift(&mut state) as usize) % 7;
                let query = random_tokens(&mut state, query_len, &vocabulary);
                let haystack = random_tokens(&mut state, haystack_len, &vocabulary);
                let Some(alignment) = fuzzy_align_tokens(&query, &haystack, &config).unwrap()
                else {
                    continue;
                };
                accepted += 1;
                assert_operations_reconstruct(&alignment, &query, &haystack);
                // The operation list cannot change the stage 1 answer.
                let span_only = fuzzy_align_tokens(&query, &haystack, &without_ops)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    (
                        alignment.start,
                        alignment.end,
                        alignment.cost_ppm,
                        alignment.score
                    ),
                    (
                        span_only.start,
                        span_only.end,
                        span_only.cost_ppm,
                        span_only.score
                    ),
                    "query {query:?} haystack {haystack:?} threshold {threshold}"
                );
            }
            assert!(
                accepted > 20,
                "the generated cases must exercise accepted alignments at threshold {threshold}"
            );
        }
    }

    #[test]
    fn stage_two_traceback_prefers_diagonal_on_equal_cost_paths() {
        // Both diagonal substitutions and a delete/insert pair cost two units
        // over this explicit span. Stage 2 must choose the diagonal path.
        let query = ["a", "b"];
        let haystack = ["b", "a"];
        let mut alignment = prepare(&query, &haystack, COST_SCALE);
        let span = Span {
            cost_ppm: 2 * GAP_COST,
            start: 0,
            end: 2,
        };
        let operations = alignment.operations(&span, &Budget::new(None)).unwrap();
        assert_eq!(
            operations,
            vec![
                TokenAlignmentOp {
                    kind: AlignmentOpKind::Substitute,
                    query_index: Some(0),
                    haystack_index: Some(0),
                    cost_ppm: GAP_COST,
                },
                TokenAlignmentOp {
                    kind: AlignmentOpKind::Substitute,
                    query_index: Some(1),
                    haystack_index: Some(1),
                    cost_ppm: GAP_COST,
                },
            ]
        );
    }

    #[test]
    fn exact_fast_path_agrees_with_the_full_dp() {
        let vocabulary = ["a", "b", "ab", "ba", "x", "y"];
        let mut state = 0xA5A5_5A5A_C3C3_3C3C;
        let config = AlignConfig::default();
        for _ in 0..400 {
            let query_len = 1 + (xorshift(&mut state) as usize) % 4;
            let haystack_len = (xorshift(&mut state) as usize) % 7;
            let query = random_tokens(&mut state, query_len, &vocabulary);
            let haystack = random_tokens(&mut state, haystack_len, &vocabulary);
            let actual = fuzzy_align_tokens(&query, &haystack, &config).unwrap();
            let expected = dp_only(&query, &haystack, &config);
            match (&actual, expected) {
                (None, None) => {}
                (Some(alignment), Some((start, end, cost))) => assert_eq!(
                    (alignment.start, alignment.end, alignment.cost_ppm),
                    (start, end, cost),
                    "query {query:?} haystack {haystack:?}"
                ),
                _ => panic!(
                    "the fast path diverged from the full DP: query {query:?} haystack {haystack:?}: {actual:?} vs {expected:?}"
                ),
            }
        }
    }

    #[test]
    fn exact_fast_path_preserves_leftmost_zero_cost_fuzzy_match() {
        // One edit at this length rounds to zero ppm, and this threshold
        // admits it. Global selection must prefer the earlier fuzzy span.
        let base = "a".repeat(2 * COST_SCALE as usize + 1);
        let mut near = base.clone();
        near.replace_range(..1, "b");
        let query = [base.as_str()];
        let haystack = [near.as_str(), base.as_str()];
        let config = config_with(0.999_999);
        let actual = fuzzy_align_tokens(&query, &haystack, &config)
            .unwrap()
            .expect("the fuzzy match is positive evidence");
        assert_eq!(
            (actual.start, actual.end, actual.cost_ppm),
            (0, 1, 0),
            "the later exact match must not hide an earlier zero-cost fuzzy match"
        );
    }

    // --- stage 2 limits ----------------------------------------------------

    #[test]
    fn traceback_cell_count_is_exact_at_the_cap() {
        // 2048 * 2048 cells is exactly the cap.
        assert_eq!(traceback_cells(2047, 2047), Ok(MAX_TRACE_CELLS));
        assert!(matches!(
            traceback_cells(2047, 2048),
            Err(FuzzyAlignError::TracebackLimitExceeded {
                required_cells,
                max_cells: MAX_TRACE_CELLS,
            }) if required_cells == MAX_TRACE_CELLS + 2048
        ));
        assert_eq!(traceback_cells(0, 0), Ok(1));
        // An overflowing product saturates the report rather than wrapping.
        assert!(matches!(
            traceback_cells(usize::MAX, usize::MAX),
            Err(FuzzyAlignError::TracebackLimitExceeded {
                required_cells: usize::MAX,
                ..
            })
        ));
    }

    #[test]
    fn an_exact_match_after_the_fast_path_guard_still_skips_traceback() {
        // A long query token makes the fast path check for an earlier zero-cost
        // fuzzy span. When the full DP still selects the exact occurrence, its
        // operation list must use the direct match path rather than the capped
        // traceback matrix.
        let long = "a".repeat(2 * COST_SCALE as usize + 1);
        let mut query = vec!["a"; 2047];
        query.push(long.as_str());
        let mut haystack = vec!["x"];
        haystack.extend(query.iter().copied());
        let alignment = fuzzy_align_tokens(
            &query,
            &haystack,
            &AlignConfig {
                include_ops: true,
                ..AlignConfig::default()
            },
        )
        .expect("an exact occurrence does not need a traceback matrix")
        .expect("the exact occurrence is positive evidence");
        assert_eq!(
            (alignment.start, alignment.end, alignment.cost_ppm),
            (1, 2049, 0)
        );
        let operations = alignment.operations.unwrap();
        assert_eq!(operations.len(), query.len());
        assert!(operations.iter().all(|operation| {
            operation.kind == AlignmentOpKind::Match && operation.cost_ppm == 0
        }));
        assert_eq!(operations[0].haystack_index, Some(1));
        assert_eq!(operations[2047].haystack_index, Some(2048));
    }

    #[test]
    fn a_long_fuzzy_alignment_refuses_the_operation_list_before_allocating() {
        // 2048 query tokens against a 2048-token haystack with one differing
        // token: the best span covers the whole haystack, so the traceback
        // needs 2049 * 2049 cells, just over the cap. The span-only call
        // still answers.
        let query: Vec<&str> = vec!["a"; 2048];
        let mut haystack: Vec<&str> = vec!["a"; 2048];
        let middle = haystack.len() / 2;
        haystack[middle] = "b";
        let span_only = fuzzy_align_tokens(&query, &haystack, &AlignConfig::default())
            .unwrap()
            .expect("the fuzzy match is positive evidence");
        assert_eq!((span_only.start, span_only.end), (0, 2048));
        assert_eq!(span_only.cost_ppm, GAP_COST);
        assert!(span_only.score > 0.99);
        let err = fuzzy_align_tokens(
            &query,
            &haystack,
            &AlignConfig {
                include_ops: true,
                ..AlignConfig::default()
            },
        )
        .expect_err("the traceback matrix exceeds the cap");
        match err {
            FuzzyAlignError::TracebackLimitExceeded {
                required_cells,
                max_cells,
            } => {
                assert_eq!(max_cells, MAX_TRACE_CELLS);
                assert!(required_cells > MAX_TRACE_CELLS);
            }
            other => panic!("unexpected error {other:?}"),
        }
        // An exact contiguous match answers with its match list even though
        // the traceback matrix for a query this long would exceed the cap.
        let exact_haystack: Vec<&str> = vec!["a"; 2048];
        let exact = fuzzy_align_tokens(
            &query,
            &exact_haystack,
            &AlignConfig {
                include_ops: true,
                ..AlignConfig::default()
            },
        )
        .unwrap()
        .expect("the exact match is positive evidence");
        assert_eq!(exact.operations.unwrap().len(), 2048);
    }

    // --- preparation dedup, exact-only bypass, and bounded pair cache ------

    #[test]
    fn exact_only_threshold_skips_pattern_preparation_and_keeps_exact_alignment() {
        let query = ["alpha", "beta", "alpha", "gamma"];
        let haystack = ["alpha", "other", "alpha", "gamma"];
        let mut alignment = prepare(&query, &haystack, COST_SCALE);
        let span = alignment
            .best_span(0, &Budget::new(None))
            .unwrap()
            .expect("three exact tokens provide positive evidence");
        let ops = alignment.operations(&span, &Budget::new(None)).unwrap();
        let expected = reference_alignment(&query, &haystack, &config_with(1.0)).unwrap();
        assert_eq!((span.start, span.end, span.cost_ppm), expected);
        let full = fuzzy_align_tokens(
            &query,
            &haystack,
            &AlignConfig {
                token_threshold: 1.0,
                include_ops: true,
                ..AlignConfig::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(full.operations.as_ref().unwrap(), &ops);
        assert_operations_reconstruct(&full, &query, &haystack);

        // Exact-only construction prepares no character patterns, so it does
        // not cross the pattern-preparation mid-loop budget check that long
        // query tokens would otherwise trigger.
        let big = "a".repeat(DEADLINE_CHECK_INTERVAL / 2 + 1);
        let other = "b".repeat(DEADLINE_CHECK_INTERVAL / 2 + 1);
        let long_query = [big.as_str(), other.as_str()];
        let interned = intern_token_ids(&long_query, &["x"], &Budget::new(None)).unwrap();
        PreparedAlignment::new(
            &["x"],
            interned,
            COST_SCALE,
            &Budget::expire_after_checks(1, 9.0),
        )
        .expect("exact-only threshold must not prepare character patterns");
    }

    #[test]
    fn repeated_vocabulary_matches_the_reference_across_thresholds() {
        // Repeated tokens in both query and haystack exercise query-pattern
        // deduplication and per-call pair-cost cache hits across thresholds.
        let query = ["colour", "fox", "colour", "brown", "fox", "colour"];
        let haystack = [
            "zebra", "color", "fox", "colour", "brwon", "fox", "color", "zebra", "color", "fox",
        ];
        for threshold in [0.0, 0.75, 0.8, 1.0] {
            let threshold_ppm = to_ppm(threshold);
            let mut alignment = prepare(&query, &haystack, threshold_ppm);
            let config = AlignConfig {
                token_threshold: threshold,
                include_ops: true,
                ..AlignConfig::default()
            };
            let actual = fuzzy_align_tokens(&query, &haystack, &config).unwrap();
            let expected = reference_alignment(&query, &haystack, &config);
            let span = alignment.best_span(0, &Budget::new(None)).unwrap();
            match (&actual, expected, span) {
                (Some(actual), Some((start, end, cost)), Some(span)) => {
                    assert_eq!(
                        (actual.start, actual.end, actual.cost_ppm),
                        (start, end, cost)
                    );
                    assert_eq!((span.start, span.end, span.cost_ppm), (start, end, cost));
                    assert_operations_reconstruct(actual, &query, &haystack);
                }
                (None, None, None) => {}
                other => panic!("threshold {threshold} mismatch: {other:?}"),
            }
        }
    }

    #[test]
    fn repeated_query_tokens_prepare_one_pattern_under_a_tight_budget() {
        let repeated = "a".repeat(100);
        let query: Vec<&str> = std::iter::repeat_n(repeated.as_str(), 1_000).collect();
        let interned = intern_token_ids(&query, &["x"], &Budget::new(None)).unwrap();
        PreparedAlignment::new(
            &["x"],
            interned,
            to_ppm(0.75),
            &Budget::expire_after_checks(1, 10.0),
        )
        .expect("repeated query tokens must prepare one pattern, not one per occurrence");
    }

    #[test]
    fn repeated_vocabulary_serves_repeated_cells_under_a_tight_budget() {
        let token = |prefix: String, fill: char| -> String {
            let mut token = prefix;
            token.extend(std::iter::repeat_n(fill, 64 - token.len()));
            token
        };
        let query_owned: Vec<String> = (0..24).map(|i| token(format!("q{}", i % 8), 'a')).collect();
        let haystack_owned: Vec<String> =
            (0..48).map(|i| token(format!("h{}", i % 8), 'b')).collect();
        let query: Vec<&str> = query_owned.iter().map(String::as_str).collect();
        let haystack: Vec<&str> = haystack_owned.iter().map(String::as_str).collect();
        let mut alignment = prepare(&query, &haystack, 0);
        let span = alignment
            .best_span(0, &Budget::expire_after_checks(1, 11.0))
            .expect("cached pair costs must avoid repeated Myers character work")
            .expect("the repeated vocabulary has positive evidence");
        assert!(span.cost_ppm > 0);
    }

    #[test]
    fn distinct_and_oversized_grids_keep_exact_costs() {
        // Case 1: all-distinct tokens have zero reuse; Stage 1 and Stage 2
        // still produce exact costs.
        let distinct_q: Vec<String> = (0..16).map(|i| format!("a{i:05}")).collect();
        let distinct_h: Vec<String> = (0..32).map(|i| format!("b{i:05}")).collect();
        let q_refs: Vec<&str> = distinct_q.iter().map(String::as_str).collect();
        let h_refs: Vec<&str> = distinct_h.iter().map(String::as_str).collect();
        let mut distinct = prepare(&q_refs, &h_refs, 0);
        let distinct_span = distinct
            .best_span(0, &Budget::new(None))
            .unwrap()
            .expect("threshold 0.0 gives positive similarity on shared digits");
        let distinct_ops = distinct
            .operations(&distinct_span, &Budget::new(None))
            .unwrap();
        let distinct_op_cost: u64 = distinct_ops.iter().map(|op| op.cost_ppm).sum();
        assert_eq!(distinct_op_cost, distinct_span.cost_ppm);
        let last_q = q_refs.len() - 1;
        let last_h = h_refs.len() - 1;
        let mut col = HaystackColumn::new(distinct.haystack_ids[last_h], h_refs[last_h]);
        let mut work = 0usize;
        let got = distinct
            .substitution_cost(last_q, &mut col, &mut work, &Budget::new(None))
            .unwrap();
        assert_eq!(
            got,
            reference_substitution_cost(q_refs[last_q], h_refs[last_h], 0)
        );
        assert!(
            work >= 6,
            "a zero-reuse grid must not serve a cached pair cost"
        );

        // Case 2: even with heavy repetition, a unique-pair grid larger than
        // MAX_PAIR_CACHE_ENTRIES (260 * 520 = 135,200 > 65,536) computes exact
        // costs directly.
        let query_owned: Vec<String> = (0..260).map(|i| format!("a{i:05}")).collect();
        let haystack_owned: Vec<String> = (0..260).map(|i| format!("b{i:05}")).collect();
        let query: Vec<&str> = query_owned.iter().map(String::as_str).collect();
        let mut haystack: Vec<&str> = haystack_owned.iter().map(String::as_str).collect();
        haystack.extend(haystack_owned.iter().map(String::as_str));
        let mut alignment = prepare(&query, &haystack, 0);
        let span = alignment
            .best_span(0, &Budget::new(None))
            .unwrap()
            .expect("threshold 0.0 gives positive similarity on shared digits");
        let last_q = query.len() - 1;
        let last_h = haystack.len() - 1;
        let mut col = HaystackColumn::new(alignment.haystack_ids[last_h], haystack[last_h]);
        let mut work = 0usize;
        let got = alignment
            .substitution_cost(last_q, &mut col, &mut work, &Budget::new(None))
            .unwrap();
        let expected = reference_substitution_cost(query[last_q], haystack[last_h], 0);
        assert_eq!(got, expected);
        assert!(work >= 6, "uncached Myers call must account character work");
        let ops = alignment.operations(&span, &Budget::new(None)).unwrap();
        let op_cost: u64 = ops.iter().map(|op| op.cost_ppm).sum();
        assert_eq!(op_cost, span.cost_ppm);
    }
}

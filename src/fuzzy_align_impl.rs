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
//! Identical tokens cost nothing. Two different tokens cost
//! `round((d / max(chars_a, chars_b)) * COST_SCALE)` when their normalized
//! character-level Levenshtein distance `d` clears `token_threshold`, and a
//! full unit gap otherwise. Two exact integer prefilters (the length ratio,
//! then the edit budget the threshold allows) reject almost every unrelated
//! pair in O(1) without touching the characters. The character distance
//! itself comes from the prepared Myers bit-vector helper in `fuzzy_impl`
//! for tokens of at most 64 characters and from its banded DP beyond that.
//!
//! Thresholding is what keeps unrelated boundary tokens from being swallowed:
//! at the default `token_threshold = 0.8`, `"hello"` and `"zebra"`
//! (distance 0.8) and `"2024"` and `"2025"` (0.75) are hard mismatches, while
//! a single-character OCR typo in a five-character word (distance 0.2,
//! similarity 0.8) is exactly on the line and accepted.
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
//! is O(m), independent of the haystack length; apart from the borrowed input
//! slices, the call additionally holds the interned id vectors (one `usize`
//! per token) and one prepared pattern per query token.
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
//! `deadline_ms` bounds the whole call cooperatively: the exact-match scan,
//! every 65,536 DP cell updates, every outer column boundary of both stages,
//! and the prepared-distance helper's own loops all consult the shared
//! `fuzzy_impl` budget. An expired budget discards the partial result and
//! returns [`FuzzyAlignError::DeadlineExceeded`].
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

/// DP cell updates between cooperative deadline checks inside the two
/// stages, the same cadence `diff_impl` uses for its scan.
const DEADLINE_CHECK_INTERVAL: usize = 65_536;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
#[derive(Clone, Copy, Debug, PartialEq)]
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
/// and in O(m * n) DP time with O(m) DP state otherwise.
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
    let (query_ids, haystack_ids) = intern_token_ids(query, haystack);

    let exact_start = leftmost_exact_match(&query_ids, &haystack_ids, budget)?;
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

    let alignment = PreparedAlignment::new(
        query,
        haystack,
        query_ids,
        haystack_ids,
        validated.threshold_ppm,
    );
    let Some(span) = alignment.best_span(validated.min_score_ppm, budget)? else {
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

/// Interns both token sequences into one id space, so equal ids mean equal
/// token text across the query and the haystack.
fn intern_token_ids<'a>(query: &[&'a str], haystack: &[&'a str]) -> (Vec<usize>, Vec<usize>) {
    let mut interner: HashMap<&'a str, usize> =
        HashMap::with_capacity(query.len() + haystack.len());
    let query_ids = query
        .iter()
        .map(|&token| intern_token(&mut interner, token))
        .collect();
    let haystack_ids = haystack
        .iter()
        .map(|&token| intern_token(&mut interner, token))
        .collect();
    (query_ids, haystack_ids)
}

fn intern_token<'a>(interner: &mut HashMap<&'a str, usize>, token: &'a str) -> usize {
    let next = interner.len();
    *interner.entry(token).or_insert(next)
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
        if i % DEADLINE_CHECK_INTERVAL == 0 {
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
        if position % DEADLINE_CHECK_INTERVAL == 0 {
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
/// ids and prepared query patterns) computed once.
struct PreparedAlignment<'a> {
    haystack: &'a [&'a str],
    query_ids: Vec<usize>,
    haystack_ids: Vec<usize>,
    patterns: Vec<PreparedPattern>,
    threshold_ppm: u64,
}

impl<'a> PreparedAlignment<'a> {
    fn new(
        query: &'a [&'a str],
        haystack: &'a [&'a str],
        query_ids: Vec<usize>,
        haystack_ids: Vec<usize>,
        threshold_ppm: u64,
    ) -> Self {
        let patterns = query
            .iter()
            .map(|token| PreparedPattern::new(token))
            .collect();
        Self {
            haystack,
            query_ids,
            haystack_ids,
            patterns,
            threshold_ppm,
        }
    }

    /// The cost of aligning query token `query_index` with the haystack token
    /// the column carries, per the thresholded normalized-Levenshtein rule.
    fn substitution_cost(
        &self,
        query_index: usize,
        column: &mut HaystackColumn<'_>,
        budget: &Budget,
    ) -> Result<u64, FuzzyAlignError> {
        if self.query_ids[query_index] == column.id {
            return Ok(0);
        }
        let query_len = self.patterns[query_index].char_len();
        let haystack_len = column.char_len();
        let longest = query_len.max(haystack_len);
        let shortest = query_len.min(haystack_len);
        // A threshold of 1.0 admits exact tokens only, and the equality
        // check above already handled those.
        if self.threshold_ppm == COST_SCALE {
            return Ok(GAP_COST);
        }
        let scale = u128::from(COST_SCALE);
        // Prefilter 1: the length ratio alone puts the pair below the
        // threshold, so the characters never have to be examined.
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
        let max_dist = max_dist as usize;
        let Some(distance) =
            self.patterns[query_index].distance_within(column.characters(), max_dist, budget)?
        else {
            return Ok(GAP_COST);
        };
        // Half-up rounding of `distance * SCALE / longest` in exact integer
        // arithmetic: the acceptance test above guarantees distance <=
        // max_dist, so the quotient cannot exceed SCALE.
        let cost = ((distance as u128) * scale + (longest as u128) / 2) / (longest as u128);
        Ok(cost as u64)
    }

    /// Stage 1: Sellers' semi-global DP over two rolling columns, with the
    /// deterministic span selection and the exact acceptance gate.
    fn best_span(
        &self,
        min_score_ppm: u64,
        budget: &Budget,
    ) -> Result<Option<Span>, FuzzyAlignError> {
        budget.expired()?;
        let m = self.patterns.len();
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
        let mut updates = 0usize;
        for j in 1..=n {
            let mut column = HaystackColumn::new(self.haystack_ids[j - 1], self.haystack[j - 1]);
            // Free leading haystack gap: the alignment may start here.
            curr[0] = Cell { cost: 0, start: j };
            for i in 1..=m {
                let substitution = self.substitution_cost(i - 1, &mut column, budget)?;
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
                updates += 1;
                if updates == DEADLINE_CHECK_INTERVAL {
                    budget.expired()?;
                    updates = 0;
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
            budget.expired()?;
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
        &self,
        span: &Span,
        budget: &Budget,
    ) -> Result<Vec<TokenAlignmentOp>, FuzzyAlignError> {
        let m = self.patterns.len();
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
        let mut updates = 0usize;
        for j in 1..=span_len {
            let token = span.start + j - 1;
            let mut column = HaystackColumn::new(self.haystack_ids[token], self.haystack[token]);
            // Row 0 of this column: the haystack prefix alone, an insertion.
            curr[0] = (j as u64).saturating_mul(gap);
            steps[j] = TraceStep::InsertHaystack as u8;
            for i in 1..=m {
                let substitution = self.substitution_cost(i - 1, &mut column, budget)?;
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
                updates += 1;
                if updates == DEADLINE_CHECK_INTERVAL {
                    budget.expired()?;
                    updates = 0;
                }
            }
            std::mem::swap(&mut prev, &mut curr);
            budget.expired()?;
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
            updates += 1;
            if updates == DEADLINE_CHECK_INTERVAL {
                budget.expired()?;
                updates = 0;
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
        *self.char_len.get_or_insert_with(|| text.chars().count())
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
        let (query_ids, haystack_ids) = intern_token_ids(query, haystack);
        PreparedAlignment::new(query, haystack, query_ids, haystack_ids, threshold_ppm)
    }

    fn dp_only(
        query: &[&str],
        haystack: &[&str],
        config: &AlignConfig,
    ) -> Option<(usize, usize, u64)> {
        let validated = config.validate().ok()?;
        let alignment = prepare(query, haystack, validated.threshold_ppm);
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
                    assert!(operation.cost_ppm > 0);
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
        let alignment = prepare(&query, &haystack, 800_000);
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
    fn a_zero_deadline_stops_the_stage_one_sweep() {
        // No exact contiguous match, so the sweep runs; the budget is
        // consulted after the first column of real work, which defeats a
        // zero-duration deadline deterministically.
        let query = ["alpha"; 64];
        let haystack: Vec<&str> = (0..1_000)
            .map(|index| if index % 2 == 0 { "alpha" } else { "gamma" })
            .collect();
        let alignment = prepare(&query, &haystack, 800_000);
        let err = alignment
            .best_span(0, &Budget::new(Some(0.0)))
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
        let alignment = prepare(&query, &haystack, COST_SCALE);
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
}

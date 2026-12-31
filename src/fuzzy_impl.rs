//! Character-level fuzzy-match metrics: the pure-Rust core of the
//! `tors` similarity functions: Levenshtein distance, Jaro similarity and
//! Jaro-Winkler similarity, all deadline-bounded.
//!
//! CPython has no stdlib spelling of any of the three: `difflib`'s ratio is
//! not a metric (it is 2·M/T over a non-minimal matching, not an edit
//! distance), and every real spelling (`python-Levenshtein`, `rapidfuzz`)
//! is third-party. All three are O(n·m) in the worst case: on two 1 MiB
//! strings that is minutes of CPU, exactly the superlinear class
//! `diff_opcodes`' `deadline_ms` exists for (docs/performance.md records
//! the measured ladder for its engine; the DP here is the same
//! complexity class). The obvious route (calling `strsim` directly)
//! cannot meet that bar: its functions are uninterruptible (no deadline
//! parameter, no bail-out point in their loops), so a deadline could never
//! fire mid-DP and the DoS discipline would be vacuous. Decision: the
//! metrics are implemented here with per-row/phase deadline checks (the
//! check overhead is one `Instant` comparison per DP row, negligible
//! against the m cells the row just cost), and `strsim 0.11.1`, already a
//! dev-dependency, is the dev-side differential oracle pinning our formulas
//! to a maintained implementation: the crate tests below assert equality
//! with `strsim::levenshtein`/`jaro`/`jaro_winkler` over a generated
//! battery (ASCII, accented, CJK, emoji, empty/degenerate) plus hand-derived
//! known vectors from the literature: the correctness of the crate without
//! shipping a runtime dependency, and the DoS bar intact.
//!
//! All three operate on `char`s: a Rust `char` is a Unicode scalar value,
//! exactly what a Python `str` index addresses, so every length the
//! Levenshtein result counts is a character count (the house convention;
//! see `diff_impl`'s module docs for the same stance). Byte-level metrics
//! would disagree with every Python-side expectation and are not offered.
//!
//! The Jaro-Winkler boost threshold is `> 0.7` and the prefix cap is 4 with
//! p = 0.1, read from strsim's own source (strsim-0.11.1/src/lib.rs,
//! `generic_jaro_winkler`: `if sim > 0.7` and `.take(4)`, boost
//! `sim + 0.1 * prefix_length * (1.0 - sim)`); it is the standard spelling
//! the literature uses, pinned here rather than guessed.
//!
//! Pure Rust, no pyo3 types: the deadline outcome ([`DeadlineExceeded`])
//! mirrors `diff_impl`'s shape and is what the later pyo3 layer maps to
//! `TimeoutError`; the fields exist for the message, which names both
//! numbers. The budget arithmetic itself (`budget_from_ms`'s saturating
//! ms→`Duration` conversion and the elapsed-vs-budget comparison) is not
//! reimplemented here: it is `deadline_impl::elapsed_exceeds` (which itself
//! calls `deadline_impl::budget_from_ms`), the same shared helper
//! `grounded_impl`'s `is_grounded_fuzzy` reuses, kept dry across every
//! `deadline_ms`-bearing primitive in the crate. Only the
//! `DeadlineExceeded` type is local: its own field set and its own
//! function-named `message()`, `diff_impl`'s documented convention for why
//! each caller keeps a distinct wrapper.

use std::time::Instant;

use crate::char_class_impl::char_count;
use crate::deadline_impl::elapsed_exceeds;

/// The deadline outcome, mirroring `diff_impl`'s shape: the call exceeded
/// its caller-supplied budget, so the (partial) result is discarded.
/// Carries both numbers the message names: the deadline and the elapsed
/// cost. The pyo3 layer maps this to `TimeoutError`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeadlineExceeded {
    pub deadline_ms: f64,
    pub elapsed_ms: f64,
}

impl DeadlineExceeded {
    /// The `str()` of the `TimeoutError` the pyo3 layer raises.
    pub fn message(&self) -> String {
        format!(
            "fuzzy metric deadline exceeded: elapsed {:.3}ms > deadline_ms {:.3}ms",
            self.elapsed_ms, self.deadline_ms
        )
    }
}

/// The shared expiry tail every `deadline_ms`-bearing primitive here uses:
/// `deadline_impl::elapsed_exceeds` against the wall clock and the caller's
/// budget, packed into this module's own [`DeadlineExceeded`]. `None` means
/// no budget was set (unbounded) or it hasn't been exceeded yet.
fn exceeded_after(started: Instant, deadline_ms: Option<f64>) -> Option<DeadlineExceeded> {
    elapsed_exceeds(started, deadline_ms).map(|(deadline_ms, elapsed_ms)| DeadlineExceeded {
        deadline_ms,
        elapsed_ms,
    })
}

/// One clock per call: the start instant and the absolute deadline instant
/// (`None` when unbounded; no budget set, or a budget so out of range it
/// saturates past the clock's range). The expiry check is one
/// `Instant::now()` comparison, called per DP row (Levenshtein) or per
/// phase/1024-outer-steps (Jaro), negligible against the work each row or
/// phase performs, and the only way a deadline can fire mid-DP.
///
/// `pub(crate)` so the token-alignment core in `fuzzy_align_impl` shares
/// one clock per call across the prepared-pattern distance queries and its
/// own DP, rather than reimplementing the budget arithmetic.
pub(crate) struct Budget {
    deadline_ms: Option<f64>,
    started: Instant,
    #[cfg(test)]
    remaining_checks: Option<std::cell::Cell<usize>>,
}

impl Budget {
    pub(crate) fn new(deadline_ms: Option<f64>) -> Self {
        Budget {
            deadline_ms,
            started: Instant::now(),
            #[cfg(test)]
            remaining_checks: None,
        }
    }

    /// Test-only deterministic budget that passes `pass_checks` calls to
    /// [`Self::expired`] and returns [`DeadlineExceeded`] on the next check.
    #[cfg(test)]
    pub(crate) fn expire_after_checks(pass_checks: usize, deadline_ms: f64) -> Self {
        Budget {
            deadline_ms: Some(deadline_ms),
            started: Instant::now(),
            remaining_checks: Some(std::cell::Cell::new(pass_checks)),
        }
    }

    /// The mid-loop expiry check: `Err` carries both message numbers, via
    /// the shared `deadline_impl::elapsed_exceeds` arithmetic. Never fires for
    /// an unbounded budget.
    pub(crate) fn expired(&self) -> Result<(), DeadlineExceeded> {
        #[cfg(test)]
        if let Some(ref cell) = self.remaining_checks {
            let remaining = cell.get();
            if remaining == 0 {
                let deadline_ms = self.deadline_ms.unwrap_or(0.0);
                return Err(DeadlineExceeded {
                    deadline_ms,
                    elapsed_ms: deadline_ms + 1.0,
                });
            }
            cell.set(remaining - 1);
            return Ok(());
        }
        match exceeded_after(self.started, self.deadline_ms) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// The classic unit-cost Levenshtein edit distance (insert/delete/
/// substitute each cost 1) between `a` and `b`, in character counts.
///
/// Degenerate fast paths, all inside any sane budget and none of them
/// allocating the DP or materializing either operand: identical operands
/// yield 0 (one native equality scan), an empty operand yields the other
/// side's char count (counted without collecting a `Vec<char>`).
/// Otherwise the shorter operand (when at most 64 characters) is prepared
/// into a Myers bit-vector pass over the longer operand's characters, with
/// the two-row DP as the fallback beyond that range; the deadline is
/// consulted per row or every 1024 text characters. Symmetric by
/// construction: the DP's recurrence is symmetric in its two operands
/// (every operation cost is 1 on both axes), and the symmetry is pinned
/// over the full test battery below: `levenshtein(a, b) ==
/// levenshtein(b, a)` for every pair, both spellings also differentially
/// pinned against `strsim::levenshtein`.
pub fn levenshtein(a: &str, b: &str, deadline_ms: Option<f64>) -> Result<usize, DeadlineExceeded> {
    let budget = Budget::new(deadline_ms);
    levenshtein_within(a, b, &budget)
}

/// The single-clock spelling the public [`levenshtein`] runs through.
fn levenshtein_within(a: &str, b: &str, budget: &Budget) -> Result<usize, DeadlineExceeded> {
    if a == b {
        // Identical operands: one O(n) equality scan, exact; no DP, no
        // char vectors. The scan is still work the budget bounds: a
        // multi-MiB pair can outlive a tight budget on the scan alone.
        budget.expired()?;
        return Ok(0);
    }
    if a.is_empty() || b.is_empty() {
        let non_empty = if a.is_empty() { b } else { a };
        let chars = char_count(non_empty);
        budget.expired()?;
        return Ok(chars);
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    // Beyond the Myers range, preserve the public metric's original operand
    // order: swapping asymmetric operands would change both its allocation
    // profile and the number of cells between per-row deadline checks.
    // Otherwise the shorter operand is the bit-vector pattern (its length is
    // the register width the algorithm needs). Most of tors's realistic
    // fuzzy-match inputs (names, identifiers, short queries) are well under
    // 64 characters, so Myers covers the common case with O(n) work instead
    // of O(n·m); the classic DP still runs unchanged beyond that range.
    let (pattern, text) = if b_chars.len() < a_chars.len() && b_chars.len() <= 64 {
        (b_chars, a_chars)
    } else {
        (a_chars, b_chars)
    };
    PreparedPattern::from_chars(pattern).distance(&text, budget)
}

/// A pattern prepared once for repeated distance queries, plus the bounded
/// spelling of the distance the fuzzy token alignment needs.
///
/// The preparation that matters is the Myers `Peq` table: for patterns of
/// at most 64 characters it maps each distinct pattern character to the bit
/// positions where that character occurs, so one prepared pattern can be
/// measured against many texts in O(text) time each with O(1) auxiliary
/// state. The token alignment prepares one of these per query token instead
/// of rebuilding the table for every candidate haystack token.
///
/// ASCII patterns use a direct 128-entry table indexed by scalar value;
/// patterns with any non-ASCII scalar use a sorted sparse fallback, so
/// every Unicode pattern and haystack stays exact. Patterns outside the
/// single-block range (empty, or longer than one machine word) keep their
/// characters and use the two-row DP instead.
pub(crate) struct PreparedPattern {
    chars: Vec<char>,
    /// `Peq[c]`: bit `i` set iff `chars[i] == c`. Populated only for the
    /// 1..=64-character single-block range.
    peq: Peq,
    all_ones: u64,
    last_bit: u64,
}

/// Number of ASCII scalar values, the direct lookup table's length.
const ASCII_PEQ_LEN: usize = 128;

/// Pattern-character lookup table for the Myers inner loop.
enum Peq {
    /// Direct table indexed by ASCII scalar value. A haystack scalar
    /// outside ASCII has no pattern match.
    Ascii(Box<[u64; ASCII_PEQ_LEN]>),
    /// Sorted `(char, bits)` pairs for a pattern with any non-ASCII scalar.
    Sparse(Vec<(char, u64)>),
    /// Outside the 1..=64-character single-block range.
    Disabled,
}

impl Peq {
    fn get(&self, c: char) -> u64 {
        match self {
            Self::Ascii(table) => table.get(c as usize).copied().unwrap_or(0),
            Self::Sparse(pairs) => pairs
                .binary_search_by_key(&c, |&(ch, _)| ch)
                .map_or(0, |i| pairs[i].1),
            Self::Disabled => 0,
        }
    }
}

impl PreparedPattern {
    /// Prepares `pattern` for repeated distance queries.
    pub(crate) fn new(pattern: &str) -> Self {
        Self::from_chars(pattern.chars().collect())
    }

    /// The owned-character spelling, for callers that already materialized
    /// the pattern (the public [`levenshtein`], after its empty fast paths).
    fn from_chars(chars: Vec<char>) -> Self {
        let m = chars.len();
        if m == 0 || m > 64 {
            return Self {
                chars,
                peq: Peq::Disabled,
                all_ones: 0,
                last_bit: 0,
            };
        }
        let all_ones: u64 = if m == 64 { u64::MAX } else { (1u64 << m) - 1 };
        let last_bit: u64 = 1u64 << (m - 1);
        // Peq[c]: bit i set iff chars[i] == c. A pattern of ASCII scalars
        // takes the direct table the Myers inner loop indexes in O(1);
        // any non-ASCII scalar takes the sorted sparse fallback.
        let peq = if chars.iter().all(|c| c.is_ascii()) {
            let mut table = Box::new([0u64; ASCII_PEQ_LEN]);
            for (i, &c) in chars.iter().enumerate() {
                table[c as usize] |= 1u64 << i;
            }
            Peq::Ascii(table)
        } else {
            let mut pairs: Vec<(char, u64)> = Vec::new();
            for (i, &c) in chars.iter().enumerate() {
                if let Some((_, bits)) = pairs.iter_mut().find(|(ch, _)| *ch == c) {
                    *bits |= 1u64 << i;
                } else {
                    pairs.push((c, 1u64 << i));
                }
            }
            pairs.sort_unstable_by_key(|&(c, _)| c);
            Peq::Sparse(pairs)
        };
        Self {
            chars,
            peq,
            all_ones,
            last_bit,
        }
    }

    /// The pattern's length in Unicode scalar values.
    pub(crate) fn char_len(&self) -> usize {
        self.chars.len()
    }

    /// Whether this pattern uses the 1..=64-character single-block Myers pass.
    pub(crate) fn uses_myers(&self) -> bool {
        !matches!(&self.peq, Peq::Disabled)
    }

    /// The exact unit-cost edit distance from the prepared pattern to
    /// `text`, in characters.
    pub(crate) fn distance(
        &self,
        text: &[char],
        budget: &Budget,
    ) -> Result<usize, DeadlineExceeded> {
        if self.chars.is_empty() {
            budget.expired()?;
            return Ok(text.len());
        }
        if self.uses_myers() {
            let distance = self.myers_distance(text, budget)?;
            // Single-call callers (such as `levenshtein`) rely on a tail check
            // so texts shorter than the 1024-character in-loop cadence still
            // observe an expired budget before returning.
            budget.expired()?;
            return Ok(distance);
        }
        levenshtein_dp(&self.chars, text, budget)
    }

    /// The exact distance when it does not exceed `max_dist`, and `None`
    /// when it does.
    ///
    /// This is the bounded question the token alignment asks of candidate
    /// token pairs: only a distance inside the threshold band can be
    /// accepted, so the answer is exact below the bound and merely "outside
    /// the bound" above it. Short patterns use the Myers pass, which is
    /// O(text) regardless of the bound and answers the exact distance;
    /// longer ones use a banded DP whose work is O(pattern · max_dist) and
    /// which stops as soon as the remaining rows cannot come back inside
    /// the band.
    pub(crate) fn distance_within(
        &self,
        text: &[char],
        max_dist: usize,
        budget: &Budget,
    ) -> Result<Option<usize>, DeadlineExceeded> {
        if self.chars.is_empty() {
            budget.expired()?;
            let distance = text.len();
            return Ok((distance <= max_dist).then_some(distance));
        }
        if self.uses_myers() {
            let distance = self.myers_distance(text, budget)?;
            return Ok((distance <= max_dist).then_some(distance));
        }
        // A band at least as wide as the matrix's larger side covers every
        // cell, so the plain DP answers exactly and the banded arithmetic
        // never has to carry a bound near `usize::MAX`.
        if max_dist >= self.chars.len().saturating_add(text.len()) {
            return Ok(Some(levenshtein_dp(&self.chars, text, budget)?));
        }
        self.banded_distance(text, max_dist, budget)
    }

    /// Bounded single-block Myers distance directly over a UTF-8 `&str`,
    /// avoiding a temporary `Vec<char>` allocation on the common short-pattern
    /// path. Callers in tight DP loops account for character work against
    /// `budget` externally; the in-loop 1024-character check still bounds
    /// arbitrarily long individual texts.
    pub(crate) fn myers_distance_within_str(
        &self,
        text: &str,
        max_dist: usize,
        budget: &Budget,
    ) -> Result<Option<usize>, DeadlineExceeded> {
        debug_assert!(
            self.uses_myers(),
            "single-block Myers requires a 1..=64-character pattern"
        );
        let distance = self.myers_distance_iter(text.chars(), budget)?;
        Ok((distance <= max_dist).then_some(distance))
    }

    /// Myers' bit-vector algorithm (G. Myers, "A Fast Bit-Vector Algorithm
    /// for Approximate String Matching Based on Dynamic Programming", JACM
    /// 46(3), 1999) for unit-cost edit distance, single-block form: the
    /// prepared pattern (at most 64 characters, one `u64` register per DP
    /// column-delta) against `text` of any length, in O(text) time and O(1)
    /// auxiliary space (`peq` is a 128-entry ASCII table or O(distinct
    /// characters) for non-ASCII patterns, never O(pattern × text)); the
    /// plain DP is O(pattern · text). This is
    /// a different algorithm from the same author's O(ND) diff search
    /// backing `diff_opcodes`; the two solve different problems and share no
    /// code.
    ///
    /// The DP being simulated tracks, at each text position, the edit
    /// distance between the pattern and the text prefix ending there; this
    /// method returns the final value, the distance against the whole text,
    /// which is exactly [`levenshtein`]'s contract when `text` is the
    /// complete second operand rather than a substring-search haystack.
    /// `Pv`/`Mv` encode which DP cells increased or decreased relative to
    /// the cell one row up: the standard formulation, reproduced from the
    /// paper rather than approximated.
    fn myers_distance(&self, text: &[char], budget: &Budget) -> Result<usize, DeadlineExceeded> {
        self.myers_distance_iter(text.iter().copied(), budget)
    }

    fn myers_distance_iter<I>(&self, text: I, budget: &Budget) -> Result<usize, DeadlineExceeded>
    where
        I: IntoIterator<Item = char>,
    {
        let m = self.chars.len();
        debug_assert!(
            (1..=64).contains(&m),
            "single-block form: 1..=64 characters"
        );

        let mut pv: u64 = self.all_ones;
        let mut mv: u64 = 0u64;
        let mut score: i64 = m as i64;

        for (idx, c) in text.into_iter().enumerate() {
            let eq = self.peq.get(c);
            let xv = eq | mv;
            let xh = ((eq & pv).wrapping_add(pv) ^ pv) | eq;
            let mut ph = mv | !(xh | pv);
            let mut mh = pv & xh;
            if ph & self.last_bit != 0 {
                score += 1;
            } else if mh & self.last_bit != 0 {
                score -= 1;
            }
            ph = (ph << 1) | 1;
            mh <<= 1;
            pv = (mh | !(xv | ph)) & self.all_ones;
            mv = (ph & xv) & self.all_ones;
            if (idx + 1).is_multiple_of(1024) {
                budget.expired()?;
            }
        }
        debug_assert!(score >= 0, "edit distance cannot go negative");
        Ok(score as usize)
    }

    /// The bounded fallback for patterns longer than one machine word: a
    /// row-by-row DP restricted to the cells where the pattern and text
    /// prefixes differ in length by at most `max_dist`.
    ///
    /// Every cell outside that band costs more than `max_dist` through its
    /// length difference alone, so leaving the band out cannot change any
    /// answer at or below the bound. Cells inside the band are exact
    /// whenever their true value is at or below the bound, because such a
    /// value only depends on predecessors that are themselves inside the
    /// band. Row vectors are band-sized, so the memory is O(max_dist), not
    /// O(pattern · text).
    fn banded_distance(
        &self,
        text: &[char],
        max_dist: usize,
        budget: &Budget,
    ) -> Result<Option<usize>, DeadlineExceeded> {
        let pattern = &self.chars;
        let m = pattern.len();
        let n = text.len();
        debug_assert!(m > 64, "the banded fallback serves long patterns");
        debug_assert!(max_dist < m.saturating_add(n));
        if m.abs_diff(n) > max_dist {
            return Ok(None);
        }
        // Any value above `max_dist` is equally "outside the band"; capping
        // at `max_dist + 1` keeps additions from growing without bound.
        let outside = max_dist.saturating_add(1);

        // Row `i` holds only the columns `i - max_dist ..= i + max_dist`
        // that exist, so a row vector is at most `2 * max_dist + 1` cells.
        let mut prev_lo = 0usize;
        let mut prev_hi = n.min(max_dist);
        let mut prev: Vec<usize> = (prev_lo..=prev_hi).collect();
        let mut curr: Vec<usize> = Vec::with_capacity(prev.len() + 2);
        let mut cells = 0usize;

        for i in 1..=m {
            let lo = i.saturating_sub(max_dist);
            let hi = n.min(i.saturating_add(max_dist));
            curr.clear();
            let mut row_min = outside;
            for j in lo..=hi {
                // Diagonal: consume pattern[i-1] and text[j-1].
                let diag = if j == 0 {
                    outside
                } else {
                    let substitute = usize::from(pattern[i - 1] != text[j - 1]);
                    read_banded(&prev, prev_lo, prev_hi, j - 1, outside).saturating_add(substitute)
                };
                // Delete the pattern character, or insert the text one.
                let delete = read_banded(&prev, prev_lo, prev_hi, j, outside).saturating_add(1);
                let insert = if j > lo {
                    curr[curr.len() - 1].saturating_add(1)
                } else {
                    outside
                };
                let value = diag.min(delete).min(insert);
                curr.push(value);
                row_min = row_min.min(value);
                cells += 1;
                if cells >= 65_536 {
                    budget.expired()?;
                    cells = 0;
                }
            }
            // Row minima never decrease as the pattern prefix grows, so a
            // row whose every cell is outside the band means no later row
            // can come back inside it.
            if row_min > max_dist {
                budget.expired()?;
                return Ok(None);
            }
            std::mem::swap(&mut prev, &mut curr);
            prev_lo = lo;
            prev_hi = hi;
            budget.expired()?;
        }

        let distance = read_banded(&prev, prev_lo, prev_hi, n, outside);
        Ok((distance <= max_dist).then_some(distance))
    }
}

/// One cell of a banded DP row, or `outside` when the row does not carry
/// that text column.
fn read_banded(row: &[usize], lo: usize, hi: usize, column: usize, outside: usize) -> usize {
    if (lo..=hi).contains(&column) {
        row[column - lo]
    } else {
        outside
    }
}

/// The classic two-row DP: `prev` is row i-1, `curr` fills row i over b's
/// columns. Unit costs on both axes keep the recurrence symmetric in the
/// operands, so which side is outer is a memory-layout choice only. The
/// fallback for pattern lengths beyond one machine word (64 characters),
/// where the prepared Myers single-block form doesn't apply, and the
/// differential oracle for that fast path.
fn levenshtein_dp(
    a_chars: &[char],
    b_chars: &[char],
    budget: &Budget,
) -> Result<usize, DeadlineExceeded> {
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(curr[j] + 1);
        }
        std::mem::swap(&mut prev, &mut curr);
        budget.expired()?;
    }
    Ok(prev[b_chars.len()])
}

/// The Jaro similarity of `a` and `b` (a `f64` in [0.0, 1.0], higher is
/// more similar) over character sequences.
///
/// Semantics (the standard flag-based algorithm, the one `strsim` runs and
/// the crate tests differentially pin): the matching window is
/// `max(|a|, |b|)/2 − 1` (floor, saturating at 0); a char of `a` matches
/// the first not-yet-matched equal char of `b` inside the window (greedy
/// left-to-right); transpositions are the count of mismatched pairs when
/// the two matched subsequences are walked side by side, divided by 2
/// (integer); the score is `(m/|a| + m/|b| + (m−t)/m)/3`, or 0.0 when
/// `m == 0`. Degenerates: both empty → 1.0, one empty → 0.0; no
/// allocation, no passes.
///
/// The deadline is checked per phase: every 1024 chars of the match pass's
/// outer loop (the pass is O(|a|·w) worst case) and once before the
/// transposition walk.
pub fn jaro(a: &str, b: &str, deadline_ms: Option<f64>) -> Result<f64, DeadlineExceeded> {
    let budget = Budget::new(deadline_ms);
    jaro_within(a, b, &budget)
}

/// The single-clock spelling `jaro_winkler` shares: computes Jaro against
/// the caller's budget (one clock for the whole compound call), with the
/// degenerates consulting it before returning.
fn jaro_within(a: &str, b: &str, budget: &Budget) -> Result<f64, DeadlineExceeded> {
    if a.is_empty() || b.is_empty() {
        budget.expired()?;
        let score = if a.is_empty() && b.is_empty() {
            1.0
        } else {
            0.0
        };
        return Ok(score);
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    jaro_core(&a_chars, &b_chars, budget)
}

/// The Jaro-Winkler similarity: [`jaro`], then (only when the Jaro score
/// clears the standard boost threshold `> 0.7`; the exact threshold
/// `strsim` itself uses, read from its source) a prefix boost
/// `jaro + l·p·(1 − jaro)` where `l` is the length of the common prefix
/// capped at 4 chars and `p = 0.1`. Below the threshold the Jaro score is
/// returned unchanged, common prefix or not. Same character-level
/// convention and same deadline machinery as [`jaro`] (the boost itself is
/// one budget covers the whole compound call: the Jaro pass
/// and the prefix scan run against a single clock, so the prefix cannot
/// escape a budget the Jaro pass already consumed).
pub fn jaro_winkler(a: &str, b: &str, deadline_ms: Option<f64>) -> Result<f64, DeadlineExceeded> {
    let budget = Budget::new(deadline_ms);
    let sim = jaro_within(a, b, &budget)?;
    if sim > 0.7 {
        let prefix_length = a
            .chars()
            .zip(b.chars())
            .take(4)
            .take_while(|(ca, cb)| ca == cb)
            .count();
        budget.expired()?;
        Ok(sim + 0.1 * prefix_length as f64 * (1.0 - sim))
    } else {
        Ok(sim)
    }
}

/// The Jaro core over materialized char slices; the empty degenerates are
/// the caller's fast paths. The expression order of the final formula
/// mirrors `strsim`'s so the differential is bit-identical, not merely
/// within tolerance.
fn jaro_core(a: &[char], b: &[char], budget: &Budget) -> Result<f64, DeadlineExceeded> {
    let a_len = a.len();
    let b_len = b.len();
    let window = (a_len.max(b_len) / 2).saturating_sub(1);
    let mut a_flags = vec![false; a_len];
    let mut b_flags = vec![false; b_len];
    let mut matches = 0usize;
    // The match pass: for each a[i], the first unmatched equal b[j] in
    // [i−w, i+w] (clamped). O(a_len·window) worst case; the deadline
    // check every 1024 outer steps AND every 2^20 window-width units of
    // inner work (the work counter: the outer cadence alone leaves ~5e8
    // char-compares between checks on 1M-char operands — a ~1s deadline
    // overshoot on a GIL-released thread — so wide windows check on the
    // work they actually do, not just the row count).
    let mut work = 0usize;
    for i in 0..a_len {
        if i % 1024 == 0 {
            budget.expired()?;
        }
        let lo = i.saturating_sub(window);
        let hi = b_len.min(i.saturating_add(window).saturating_add(1));
        work += hi.saturating_sub(lo);
        if work >= 1 << 20 {
            budget.expired()?;
            work = 0;
        }
        for j in lo..hi {
            if !b_flags[j] && a[i] == b[j] {
                a_flags[i] = true;
                b_flags[j] = true;
                matches += 1;
                break;
            }
        }
    }
    // transposition walk: both flagged subsequences side by side, each
    // unequal pair one transposition, halved by integer division,
    // matching strsim's own `transpositions /= 2` (verified against its
    // vendored source), not because the mismatch count is guaranteed even.
    // It is not: matched characters that cycle through more than a 2-cycle
    // (e.g. a 3-cycle rotation) yield an odd count: "102" vs "021000" is
    // the pinned regression (3 mismatches, floors to 1, not 1.5). A float
    // division here would silently diverge from strsim on exactly this
    // class of input.
    budget.expired()?;
    let mut transpositions = 0usize;
    if matches > 0 {
        let mut b_iter = b_flags.iter().zip(b).filter(|(flag, _)| **flag);
        for (a_flag, ca) in a_flags.iter().zip(a) {
            if *a_flag
                && let Some((_, cb)) = b_iter.next()
                && ca != cb
            {
                transpositions += 1;
            }
        }
    }
    transpositions /= 2;
    // The tail: the match pass checks every 1024 outer steps, so a pair
    // shorter than that (or one whose overrun lands between check points)
    // is verdicted here against the same clock.
    budget.expired()?;
    if matches == 0 {
        Ok(0.0)
    } else {
        Ok(((matches as f64 / a_len as f64)
            + (matches as f64 / b_len as f64)
            + ((matches - transpositions) as f64 / matches as f64))
            / 3.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- hand-derived known vectors (the independent anchor) --------------
    //
    // Values derived by hand from the formulas in the doc comments; if any
    // of these disagrees with strsim, that is a stop-worthy finding: the
    // differential test below would be the one to fail on it.

    #[test]
    fn levenshtein_known_vectors() {
        assert_eq!(levenshtein("kitten", "sitting", None), Ok(3));
        assert_eq!(levenshtein("flaw", "lawn", None), Ok(2));
        assert_eq!(levenshtein("", "", None), Ok(0));
        // Unicode rows: one char, one substitution each.
        assert_eq!(levenshtein("é", "e", None), Ok(1));
        assert_eq!(levenshtein("🦀", "🐙", None), Ok(1));
        assert_eq!(levenshtein("café", "cafe", None), Ok(1));
        // Lengths are character counts: the 4-byte emoji costs 1, not 4.
        assert_eq!(levenshtein("", "🦀🦀🦀", None), Ok(3));
    }

    #[test]
    fn jaro_known_vectors_from_the_literature() {
        // MARTHA/MARHTA: m=6, t=1 → (1 + 1 + 5/6)/3.
        let martha = jaro("MARTHA", "MARHTA", None).unwrap();
        assert!((martha - (17.0 / 18.0)).abs() < 1e-12, "{martha}");
        // DIXON/DICKSONX: m=4 (D, I, O, N), t=0 → (4/5 + 4/8 + 1)/3.
        let dixon = jaro("DIXON", "DICKSONX", None).unwrap();
        assert!((dixon - 23.0 / 30.0).abs() < 1e-12, "{dixon}");
        // DWAYNE/DUANE: m=4 (D, A, N, E), t=0 → (4/6 + 4/5 + 1)/3.
        let dwayne = jaro("DWAYNE", "DUANE", None).unwrap();
        assert!((dwayne - 37.0 / 45.0).abs() < 1e-12, "{dwayne}");
    }

    #[test]
    fn jaro_winkler_known_vectors_from_the_literature() {
        // MARTHA/MARHTA: jaro 17/18 > 0.7, common prefix "MAR" (3) →
        // 17/18 + 0.1·3·(1/18) = 173/180.
        let martha = jaro_winkler("MARTHA", "MARHTA", None).unwrap();
        assert!((martha - 173.0 / 180.0).abs() < 1e-12, "{martha}");
        // DWAYNE/DUANE: jaro 37/45 > 0.7, common prefix "D" (1) →
        // 37/45 + 0.1·(8/45) = 21/25.
        let dwayne = jaro_winkler("DWAYNE", "DUANE", None).unwrap();
        assert!((dwayne - 0.84).abs() < 1e-12, "{dwayne}");
    }

    // --- the differential oracle (strsim 0.11.1, the dev-dependency) -------

    /// The battery the differential runs over: every pair of strings over
    /// {'a', 'b'} up to length 4 (625 ordered pairs; every degenerate,
    /// window edge, transposition and repeated-char shape at small size),
    /// plus the named Unicode and literature rows.
    fn battery() -> Vec<(String, String)> {
        fn all_strings(len: usize, cur: &mut String, out: &mut Vec<String>) {
            if cur.len() == len {
                out.push(cur.clone());
                return;
            }
            for c in ['a', 'b'] {
                cur.push(c);
                all_strings(len, cur, out);
                cur.pop();
            }
        }
        let mut strings: Vec<String> = Vec::new();
        for len in 0..=4 {
            let mut bucket = Vec::new();
            all_strings(len, &mut String::new(), &mut bucket);
            strings.extend(bucket);
        }
        let mut pairs: Vec<(String, String)> = Vec::new();
        for a in &strings {
            for b in &strings {
                pairs.push((a.clone(), b.clone()));
            }
        }
        for (a, b) in [
            ("kitten", "sitting"),
            ("flaw", "lawn"),
            ("MARTHA", "MARHTA"),
            ("DIXON", "DICKSONX"),
            ("DWAYNE", "DUANE"),
            ("cheeseburger", "cheese fries"),
            ("Friedrich Nietzsche", "Jean-Paul Sartre"),
            ("café", "cafe"),
            ("cafe\u{301}", "cafe"),
            ("naïve", "naive"),
            ("résumé", "resume"),
            ("你好世界", "你好"),
            ("こんにちは世界", "こんにちは"),
            ("🦀🦀 rust", "🐙 rust"),
            ("🦀👍🏽", "👍🏽🦀"),
            ("a🦀b🦀c", "a🦀c"),
            ("", "🦀🦀🦀"),
            ("🦀🦀🦀", ""),
            ("aaab aaaab", "aaab aaab"),
        ] {
            pairs.push((a.to_string(), b.to_string()));
        }
        pairs
    }

    #[test]
    fn prepared_myers_distance_matches_the_dp_directly() {
        // The differential this algorithm swap actually needs: the
        // bit-vector fast path against the DP it replaces for
        // pattern.len() <= 64, over a much wider alphabet and length range
        // than the {a,b}-up-to-4 battery above: a deterministic xorshift
        // over ASCII, Latin accents, CJK, and emoji, at lengths spanning
        // the 64-character single-block boundary from both sides.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: Vec<char> = "ab café東京🦀🐙\u{200d}\u{0301}".chars().collect();
        let rand_string = |next: &mut dyn FnMut() -> u64, len: usize| -> String {
            (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect()
        };
        for &(la, lb) in &[
            (0, 0),
            (1, 1),
            (0, 5),
            (5, 0),
            (63, 63),
            (64, 64),
            (64, 65),
            (65, 64),
            (1, 200),
            (200, 1),
            (63, 200),
            (64, 200),
            (65, 200),
            (200, 200),
            (300, 400),
        ] {
            for _ in 0..20 {
                let a: Vec<char> = rand_string(&mut next, la).chars().collect();
                let b: Vec<char> = rand_string(&mut next, lb).chars().collect();
                let budget = Budget::new(None);
                let dp = levenshtein_dp(&a, &b, &budget).unwrap();
                let (pattern, text) = if a.len() <= b.len() {
                    (&a, &b)
                } else {
                    (&b, &a)
                };
                if pattern.is_empty() {
                    assert_eq!(dp, text.len(), "empty-pattern mismatch");
                    continue;
                }
                if pattern.len() > 64 {
                    continue; // DP is the only path; nothing to differential-test here.
                }
                let bitvector = PreparedPattern::from_chars(pattern.clone())
                    .myers_distance(text, &budget)
                    .unwrap();
                assert_eq!(
                    dp,
                    bitvector,
                    "diverged: a={a:?} b={b:?} (pattern.len()={})",
                    pattern.len()
                );
            }
        }
    }

    #[test]
    fn prepared_myers_distance_matches_known_vectors() {
        // The same literature vectors the public levenshtein() function is
        // pinned against, called through the prepared fast path directly.
        let budget = Budget::new(None);
        let cases: &[(&str, &str, usize)] = &[
            ("kitten", "sitting", 3),
            ("flaw", "lawn", 2),
            ("gumbo", "gambol", 2),
            ("", "", 0),
        ];
        for &(a, b, expected) in cases {
            if a.is_empty() || b.is_empty() {
                continue;
            }
            let (pattern, text) = if a.chars().count() <= b.chars().count() {
                (a, b)
            } else {
                (b, a)
            };
            let prepared = PreparedPattern::new(pattern);
            let text_chars: Vec<char> = text.chars().collect();
            let got = prepared.myers_distance(&text_chars, &budget).unwrap();
            assert_eq!(got, expected, "{a:?} vs {b:?}");
        }
    }

    // --- the prepared pattern and the bounded distance -------------------

    /// A deterministic xorshift step, the generator shape the rest of this
    /// module's randomized tests use.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn random_chars(state: &mut u64, len: usize, alphabet: &[char]) -> Vec<char> {
        (0..len)
            .map(|_| alphabet[(xorshift(state) as usize) % alphabet.len()])
            .collect()
    }

    #[test]
    fn ascii_table_and_unicode_fallback_match_the_dp() {
        let budget = Budget::new(None);
        for pattern in ["abc", "aé", "你好", "a🦀b", "abcdefghij", ""] {
            let pattern_chars: Vec<char> = pattern.chars().collect();
            let prepared = PreparedPattern::from_chars(pattern_chars.clone());
            for text in ["", "abc", "éé", "a🦀c", "你好世界", "abcé🦀"] {
                let text_chars: Vec<char> = text.chars().collect();
                let got = prepared.distance(&text_chars, &budget).unwrap();
                let expected = levenshtein_dp(&pattern_chars, &text_chars, &budget).unwrap();
                assert_eq!(got, expected, "pattern {pattern:?} text {text:?}");
            }
        }
    }

    #[test]
    fn prepared_pattern_reuse_agrees_with_the_public_distance() {
        // One prepared pattern measured against many texts must answer what
        // the public levenshtein answers for the same pair: the reuse the
        // token alignment relies on cannot change the distance.
        let alphabet: Vec<char> = "ab café東京🦀\u{0301}".chars().collect();
        let mut state = 0x5DEE_CE66_D1CE_1234;
        let pattern_chars = random_chars(&mut state, 11, &alphabet);
        let pattern: String = pattern_chars.iter().collect();
        let prepared = PreparedPattern::new(&pattern);
        for len in [0usize, 1, 5, 63, 64, 65, 200] {
            for _ in 0..8 {
                let text_chars = random_chars(&mut state, len, &alphabet);
                let text: String = text_chars.iter().collect();
                let expected = levenshtein(&pattern, &text, None).unwrap();
                assert_eq!(
                    prepared.distance(&text_chars, &Budget::new(None)).unwrap(),
                    expected,
                    "pattern {pattern:?} text {text:?}"
                );
            }
        }
    }

    #[test]
    fn distance_within_answers_the_exact_distance_inside_the_bound() {
        // For every pair the bounded spelling returns the exact distance
        // when it is inside the bound and None otherwise, and a wide bound
        // always answers the exact value.
        let budget = Budget::new(None);
        for (a, b) in battery() {
            let prepared = PreparedPattern::new(&a);
            let text: Vec<char> = b.chars().collect();
            let exact = prepared.distance(&text, &budget).unwrap();
            for max_dist in 0..=4 {
                let bounded = prepared.distance_within(&text, max_dist, &budget).unwrap();
                if exact <= max_dist {
                    assert_eq!(bounded, Some(exact), "{a:?} vs {b:?} bound {max_dist}");
                } else {
                    assert_eq!(bounded, None, "{a:?} vs {b:?} bound {max_dist}");
                }
                if prepared.uses_myers() {
                    let via_str = prepared
                        .myers_distance_within_str(&b, max_dist, &budget)
                        .unwrap();
                    assert_eq!(
                        via_str, bounded,
                        "str Myers diverged on {a:?} vs {b:?} bound {max_dist}"
                    );
                }
            }
            let wide = prepared
                .distance_within(&text, usize::MAX, &budget)
                .unwrap();
            assert_eq!(wide, Some(exact), "{a:?} vs {b:?}");
        }
        let empty = PreparedPattern::new("");
        let err = empty
            .distance_within(&['a'], 1, &Budget::expire_after_checks(0, 1.0))
            .expect_err("empty-pattern distance_within must consult the budget");
        assert_eq!(err.deadline_ms, 1.0);
    }

    #[test]
    fn distance_within_covers_patterns_beyond_one_machine_word() {
        // 65..=200-character patterns take the banded DP; every bound from
        // tight to wide must agree with the exact distance.
        let alphabet: Vec<char> = "ab cdé🦀".chars().collect();
        let mut state = 0x9E37_79B9_7F4A_7C15;
        let budget = Budget::new(None);
        for pattern_len in [65usize, 66, 130, 200] {
            for text_len in [0usize, 1, 64, 65, 130, 200] {
                let pattern_chars = random_chars(&mut state, pattern_len, &alphabet);
                let text_chars = random_chars(&mut state, text_len, &alphabet);
                let prepared = PreparedPattern::from_chars(pattern_chars);
                let exact = prepared.distance(&text_chars, &budget).unwrap();
                for max_dist in [0usize, 1, 2, 7, 64, 65, 500] {
                    let bounded = prepared
                        .distance_within(&text_chars, max_dist, &budget)
                        .unwrap();
                    assert_eq!(
                        bounded,
                        (exact <= max_dist).then_some(exact),
                        "pattern_len={pattern_len} text_len={text_len} max_dist={max_dist} exact={exact}"
                    );
                }
            }
        }
    }

    #[test]
    fn banded_distance_handles_exact_and_local_edits_at_the_bound() {
        let pattern = "ab".repeat(40);
        let prepared = PreparedPattern::new(&pattern);
        let deletion = format!("{}{}", &pattern[..40], &pattern[42..]);
        let insertion = format!("{}x{}", &pattern[..40], &pattern[40..]);
        let substitution = format!("{}x{}", &pattern[..40], &pattern[41..]);
        let texts = [pattern.clone(), deletion, insertion, substitution];
        let budget = Budget::new(None);
        for text in texts {
            let text_chars: Vec<char> = text.chars().collect();
            let exact = prepared.distance(&text_chars, &budget).unwrap();
            for bound in [exact.saturating_sub(1), exact, exact + 1] {
                assert_eq!(
                    prepared
                        .distance_within(&text_chars, bound, &budget)
                        .unwrap(),
                    (exact <= bound).then_some(exact),
                    "pattern_len={} text_len={} bound={bound}",
                    pattern.chars().count(),
                    text_chars.len()
                );
            }
        }
    }

    #[test]
    fn banded_distance_matches_exact_dp_for_local_edit_clusters() {
        let alphabet = ['a', 'b', 'c'];
        let mut state = 0xD1B5_4A32_D192_ED03;
        let budget = Budget::new(None);
        for pattern_len in [65usize, 66, 80, 100] {
            for _ in 0..40 {
                let pattern = random_chars(&mut state, pattern_len, &alphabet);
                let mut text = pattern.clone();
                for _ in 0..1 + (xorshift(&mut state) as usize) % 8 {
                    let position = (xorshift(&mut state) as usize) % (text.len() + 1);
                    match xorshift(&mut state) % 3 {
                        0 if position < text.len() => {
                            text[position] = alphabet[(xorshift(&mut state) as usize) % 3];
                        }
                        1 if position < text.len() => {
                            text.remove(position);
                        }
                        _ => {
                            text.insert(position, alphabet[(xorshift(&mut state) as usize) % 3]);
                        }
                    }
                }
                let prepared = PreparedPattern::from_chars(pattern);
                let exact = prepared.distance(&text, &budget).unwrap();
                for bound in [exact.saturating_sub(1), exact, exact + 1] {
                    assert_eq!(
                        prepared.distance_within(&text, bound, &budget).unwrap(),
                        (exact <= bound).then_some(exact),
                        "pattern_len={pattern_len} text_len={} bound={bound} exact={exact}",
                        text.len()
                    );
                }
            }
        }
    }

    #[test]
    fn a_banded_distance_consults_the_budget() {
        // A 512-character pair at a 128-cell band is tens of thousands of
        // cells; a zero-duration deadline must stop it rather than run it
        // to the end.
        let prepared = PreparedPattern::new(&"ab".repeat(256));
        let text: Vec<char> = "ba".repeat(256).chars().collect();
        let budget = Budget::new(Some(1e-9));
        let err = prepared
            .distance_within(&text, 128, &budget)
            .expect_err("a zero-duration deadline must expire");
        assert_eq!(err.deadline_ms, 1e-9);
        assert!(err.elapsed_ms > 1e-9);
    }

    #[test]
    fn banded_distance_consults_the_budget_before_early_exit() {
        let prepared = PreparedPattern::new(&"a".repeat(65));
        let text: Vec<char> = "b".repeat(65).chars().collect();
        let err = prepared
            .distance_within(&text, 0, &Budget::new(Some(0.0)))
            .expect_err("the first rejected row must still consult the budget");
        assert_eq!(err.deadline_ms, 0.0);
    }

    #[test]
    fn public_distance_covers_long_asymmetric_operands() {
        let shorter = "ab".repeat(40);
        let longer = "a".repeat(200);
        let mut edited = shorter.clone();
        edited.replace_range(..1, "b");
        for (a, b) in [
            (shorter.as_str(), longer.as_str()),
            (longer.as_str(), shorter.as_str()),
            (shorter.as_str(), edited.as_str()),
            (edited.as_str(), shorter.as_str()),
        ] {
            assert_eq!(
                levenshtein(a, b, None).unwrap(),
                strsim::levenshtein(a, b),
                "lengths {} and {}",
                a.chars().count(),
                b.chars().count()
            );
        }
    }

    #[test]
    fn levenshtein_matches_strsim_over_the_battery() {
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            let ours = levenshtein(a, b, None).expect("a None deadline can never be exceeded");
            assert_eq!(
                ours,
                strsim::levenshtein(a, b),
                "diverged on {a:?} vs {b:?}"
            );
        }
    }

    #[test]
    fn jaro_matches_strsim_over_the_battery() {
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            let ours = jaro(a, b, None).expect("a None deadline can never be exceeded");
            let oracle = strsim::jaro(a, b);
            assert!(
                (ours - oracle).abs() < 1e-12,
                "diverged on {a:?} vs {b:?}: {ours} vs {oracle}"
            );
        }
    }

    #[test]
    fn jaro_winkler_matches_strsim_over_the_battery() {
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            let ours = jaro_winkler(a, b, None).expect("a None deadline can never be exceeded");
            let oracle = strsim::jaro_winkler(a, b);
            assert!(
                (ours - oracle).abs() < 1e-12,
                "diverged on {a:?} vs {b:?}: {ours} vs {oracle}"
            );
        }
    }

    // --- properties --------------------------------------------------------

    #[test]
    fn levenshtein_is_symmetric_over_the_battery() {
        // The unit-cost recurrence is symmetric in its operands; the pin is
        // both directions of every battery pair through the actual DP.
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            let forward = levenshtein(a, b, None).unwrap();
            let backward = levenshtein(b, a, None).unwrap();
            assert_eq!(forward, backward, "asymmetric on {a:?} vs {b:?}");
        }
    }

    #[test]
    fn jaro_is_bounded_and_identity_rows_hold() {
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            let j = jaro(a, b, None).unwrap();
            assert!(
                (0.0..=1.0).contains(&j),
                "out of [0,1] on {a:?} vs {b:?}: {j}"
            );
            let jw = jaro_winkler(a, b, None).unwrap();
            assert!(
                (0.0..=1.0).contains(&jw),
                "out of [0,1] on {a:?} vs {b:?}: {jw}"
            );
            // The boost never decreases the score.
            assert!(jw >= j, "jw < jaro on {a:?} vs {b:?}");
        }
        // Identity rows: every metric answers "identical" exactly.
        for x in ["abc", "MARTHA", "café", "你好世界", "🦀👍🏽", ""] {
            assert_eq!(levenshtein(x, x, None), Ok(0));
            assert_eq!(jaro(x, x, None), Ok(1.0));
            assert_eq!(jaro_winkler(x, x, None), Ok(1.0));
        }
    }

    #[test]
    fn jaro_winkler_prefix_spot_rows() {
        // Above the 0.7 threshold the boost applies and grows with the
        // common prefix; below it the Jaro score is returned unchanged
        // even with a common prefix.
        let martha_jaro = jaro("MARTHA", "MARHTA", None).unwrap();
        let martha_jw = jaro_winkler("MARTHA", "MARHTA", None).unwrap();
        assert!(martha_jw > martha_jaro);
        let abcd_jaro = jaro("abcd", "abce", None).unwrap();
        let abcd_jw = jaro_winkler("abcd", "abce", None).unwrap();
        assert!(abcd_jw > abcd_jaro);
        // A 4-char common prefix boosts more than a 1-char one, both
        // above threshold: jaro("abcd","abcd") side rows.
        let four = jaro_winkler("abcdX", "abcdY", None).unwrap();
        let one = jaro_winkler("aXXX", "aYYY", None).unwrap();
        assert!(four > one);
        // Below the threshold: jaro("axxxx","ayyyy") = (1/5+1/5+1)/3 =
        // 7/15 ≈ 0.467 ≤ 0.7, common prefix 'a' notwithstanding: no boost.
        let low = jaro("axxxx", "ayyyy", None).unwrap();
        assert!(low <= 0.7, "{low}");
        assert_eq!(jaro_winkler("axxxx", "ayyyy", None), Ok(low));
        // The prefix cap: a 6-char common prefix only counts 4.
        // jaro("abcdef","abcdef") = 1.0; a capped spelling:
        // jaro("abcdeX","abcdeY"): m=5, t=0 → (5/6+5/6+1)/3 = 8/9 > 0.7,
        // prefix 5 → capped at 4: 8/9 + 0.4/9.
        let capped = jaro_winkler("abcdeX", "abcdeY", None).unwrap();
        assert!((capped - (8.0 / 9.0 + 0.4 / 9.0)).abs() < 1e-12, "{capped}");
    }

    // --- the deadline (the DoS discipline) ----------------------------------
    //
    // The hard shape a deadline exists for: two ~60k-char strings over a
    // 2-letter alphabet: the DP is ~3.6e9 cells and the per-row check is
    // the only thing that can fire inside it. Built with the same
    // deterministic xorshift spelling diff_impl's tests use.

    fn random_two_letter(len: usize, seed: u64) -> String {
        let mut state = seed;
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(if state.is_multiple_of(2) { 'x' } else { 'y' });
        }
        out
    }

    #[test]
    fn an_expired_deadline_reports_both_numbers_and_discards_the_result() {
        let a = random_two_letter(60_000, 0x9E37_79B9_7F4A_7C15);
        let b = random_two_letter(60_000, 0x0123_4567_89AB_CDEF);
        // 1e-9 ms maps to Duration::ZERO so expiry triggers deterministically
        // on the first per-row clock check without racing CPU speed.
        let budget = 1e-9;
        let err =
            levenshtein(&a, &b, Some(budget)).expect_err("zero-duration deadline must expire");
        assert_eq!(err.deadline_ms, budget);
        assert!(err.elapsed_ms > budget, "elapsed must exceed the budget");
        let message = err.message();
        let numbers: Vec<f64> = message
            .split_whitespace()
            .filter_map(|word| word.strip_suffix("ms").and_then(|n| n.parse().ok()))
            .collect();
        assert_eq!(numbers.len(), 2, "{message}");
        assert_eq!(numbers[1], 0.0, "{message}");
        assert!(numbers[0] >= numbers[1], "{message}");
        assert!(jaro(&a, &b, Some(budget)).is_err());
        assert!(jaro_winkler(&a, &b, Some(budget)).is_err());
    }

    #[test]
    fn a_generous_deadline_equals_the_none_spelling() {
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            assert_eq!(levenshtein(a, b, Some(60_000.0)), levenshtein(a, b, None));
            let j = jaro(a, b, None).unwrap();
            assert!((jaro(a, b, Some(60_000.0)).unwrap() - j).abs() < 1e-12);
            let jw = jaro_winkler(a, b, None).unwrap();
            assert!((jaro_winkler(a, b, Some(60_000.0)).unwrap() - jw).abs() < 1e-12);
        }
    }

    #[test]
    fn a_huge_but_finite_budget_saturates_to_unbounded() {
        // 1e300 ms is positive and finite but overflows Duration; the
        // saturating discipline maps it to unbounded, never a panic.
        for (a, b) in battery() {
            let (a, b) = (a.as_str(), b.as_str());
            assert_eq!(levenshtein(a, b, Some(1e300)), levenshtein(a, b, None));
            let j = jaro(a, b, None).unwrap();
            assert!((jaro(a, b, Some(1e300)).unwrap() - j).abs() < 1e-12);
            let jw = jaro_winkler(a, b, None).unwrap();
            assert!((jaro_winkler(a, b, Some(1e300)).unwrap() - jw).abs() < 1e-12);
        }
        // NaN and negative budgets saturate the same way (reachable only
        // through the pub Rust spelling; the pyo3 layer validates).
        let (a, b) = ("kitten", "sitting");
        assert_eq!(levenshtein(a, b, Some(f64::NAN)), Ok(3));
        assert_eq!(levenshtein(a, b, Some(-1.0)), Ok(3));
        let j = jaro(a, b, None).unwrap();
        assert!((jaro(a, b, Some(f64::NAN)).unwrap() - j).abs() < 1e-12);
        assert!((jaro(a, b, Some(-1.0)).unwrap() - j).abs() < 1e-12);
    }

    #[test]
    fn degenerate_fast_paths_never_allocate_the_dp() {
        // Equal operands: the fast path is one O(n) equality scan, so a
        // budget the DP could never meet (a 200k-row DP is ~4e10 cells,
        // minutes) still returns Ok(0) instantly: the pin that the DP
        // was never entered. The 200ms budget keeps that property (the
        // DP is ~minutes) with headroom for a shared runner's stalls —
        // a 20ms ceiling measured 20.26ms once under parallel-test
        // contention.
        let a = "ab".repeat(100_000);
        assert_eq!(levenshtein(&a, &a, Some(200.0)), Ok(0));
        // The empty degenerates are char counts, not DP results.
        let b = "xyz🦀".repeat(50_000);
        assert_eq!(levenshtein("", &b, Some(200.0)), Ok(200_000));
        assert_eq!(levenshtein(&b, "", Some(200.0)), Ok(200_000));
        // Jaro degenerates: both empty 1.0, one empty 0.0; no passes.
        assert_eq!(jaro("", "", Some(200.0)), Ok(1.0));
        assert_eq!(jaro(&b, "", Some(200.0)), Ok(0.0));
        assert_eq!(jaro("", &b, Some(200.0)), Ok(0.0));
        assert_eq!(jaro_winkler("", "", Some(200.0)), Ok(1.0));
        assert_eq!(jaro_winkler(&b, "", Some(200.0)), Ok(0.0));
    }

    #[test]
    fn an_expired_budget_fires_on_the_fast_paths_too() {
        // The contract: deadline_ms bounds the whole call, the fast paths
        // included. Each row below gives its path work that provably
        // outlives its budget: the identical-operand equality scan over
        // 16 MiB (memcmp, ~0.7 ms measured: a 0.1 ms budget) and the
        // sub-check-point bit-vector tail (a 200-char pair never reaches
        // the 1024-char in-loop cadence, so only the tail check in
        // `PreparedPattern::distance` can verdict it).
        let big = "a".repeat(16 * 1024 * 1024);
        let err = levenshtein(&big, &big, Some(0.1)).unwrap_err();
        assert!(
            err.elapsed_ms > 0.1,
            "identical-operand scan must consult the budget"
        );
        // Sub-check-point compute: 200 chars of two-letter noise whose DP
        // cannot outlive 1ms, so a 0.0001ms budget exercises the tail check
        // in `PreparedPattern::distance` (below the 1024-char in-loop cadence).
        let a = random_two_letter(200, 11);
        let b = random_two_letter(200, 22);
        let err = levenshtein(&a, &b, Some(0.0001)).unwrap_err();
        assert!(
            err.elapsed_ms > 0.0001,
            "the bit-vector tail must verdict short inputs"
        );
        let err = jaro(&a, &b, Some(0.0001)).unwrap_err();
        assert!(
            err.elapsed_ms > 0.0001,
            "the jaro tail must verdict short inputs"
        );
    }

    #[test]
    fn degenerate_fast_paths_consult_the_budget() {
        let err = levenshtein_within("", "abc", &Budget::expire_after_checks(0, 1.0)).unwrap_err();
        assert_eq!(err.deadline_ms, 1.0);
        let err = levenshtein_within("abc", "", &Budget::expire_after_checks(0, 2.0)).unwrap_err();
        assert_eq!(err.deadline_ms, 2.0);
        let err = jaro_within("", "abc", &Budget::expire_after_checks(0, 3.0)).unwrap_err();
        assert_eq!(err.deadline_ms, 3.0);
        let err = jaro_within("abc", "", &Budget::expire_after_checks(0, 4.0)).unwrap_err();
        assert_eq!(err.deadline_ms, 4.0);
        let err = jaro_within("", "", &Budget::expire_after_checks(0, 5.0)).unwrap_err();
        assert_eq!(err.deadline_ms, 5.0);
    }
}

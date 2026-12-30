//! Lexical claim-grounding check: the pure-Rust core of `tors.is_grounded`
//! (the precision side) and `tors.grounding_coverage` (the recall side's
//! source-utilization float; see the section at the end of these docs).
//!
//! Answers one narrow question: does `source` actually contain `claim`, or
//! something close enough to it? This is a lexical check, not semantic:
//! there is no NLI/entailment model here, and the fuzzy path's score is a
//! difflib-shaped character ratio (the `2*M/T` formula) against a bounded
//! scan of `source`, not a general string-similarity oracle and not a
//! bit-exact difflib differential: `M` comes from `similar`'s Myers engine
//! (the same maximal-LCS alignment `similarity_ratio` uses), which can pick
//! a different, equally valid `M` than difflib's own anchored recursion on
//! repeated-character inputs (`tests/test_similarity.py`'s "validity-first,
//! not exact parity" contract applies identically here: the divergence is
//! expected, not a bug: see `tests/test_grounded.py`'s pinned
//! `"010"`/`"120"` regression). Be exact about what it measures; see
//! [`is_grounded_fuzzy`]'s docs for the limits.
//!
//! `fuzzy=False` is exact substring containment: the `memchr` crate's
//! `memmem` search (two-way with SIMD-accelerated skipping, already a
//! dependency of this crate). std's `str::contains` runs the same two-way
//! algorithm without the SIMD skip and measured 7x slower than CPython's
//! `in` on a degenerate single-byte-run source (239us vs 33us over 256
//! KiB, the exact lane of tests/test_grounded_performance.py); a
//! byte-level find is UTF-8-boundary-safe (a valid-UTF-8 needle can only
//! match at a char boundary, UTF-8 being self-synchronizing).
//!
//! `fuzzy=True` reuses the only diffing engine already in the crate
//! (`similar`, backing `diff_opcodes`) rather than adding a fuzzy-string
//! crate: `claim` is compared against overlapping windows of `source`
//! (stride `claim`'s length / 2), and the best window's region score
//! against the claim-length denominator — the difflib ratio
//! `2 * matched_chars / (len(claim) + len(claim))` over equal-length
//! operands — is the score. A window shorter than the claim
//! (the source's truncated tail window) is scored as the claim-length
//! region it truncates: the chars the source fails to provide past its
//! end are mismatches, never the discounted `len(claim) + len(window)`
//! denominator, which would inflate a source that just ends partway
//! through the evidence above the same evidence sitting mid-source and
//! make the verdict depend on where the evidence sits (a 31-of-41-char
//! tail would otherwise score 0.861 flush with the end vs 0.756 in the
//! interior). The one deliberate exception is the no-windowing regime,
//! `source` shorter than `claim`: there is nothing to window over, so the
//! whole source is the evidence and the score is one direct difflib
//! `2*M/(m+n)` ratio — the convention the unwindowed difflib-parity
//! contract pins; at `len(source) == len(claim)` the two formulas agree,
//! so the boundary is continuous in score.
//! Windowing, not a single whole-string diff of `claim` against all of
//! `source`, is the DoS-discipline choice: the realistic
//! RAG-grounding shape is a short claim against a long retrieved passage, so
//! bounding each diff's operand sizes to ~`claim`'s length keeps the total
//! work roughly linear in `source`'s length instead of the O(source *
//! claim) a single unwindowed diff would cost. `deadline_ms` bounds the
//! whole scan on top of that, the same discretionary escape hatch
//! `diff_opcodes` already has for adversarial input: checked after every
//! window diff, coarse and refinement alike (a window's own Myers search
//! is itself deadline-bounded through `diff_impl`'s op-vector-free counting
//! spine over `similar`'s `diff_slices_deadline`, so even one huge window
//! cannot blow through the budget uninterrupted).
//! An exact-containment floor runs first: when `source` contains `claim`
//! answer is `true` before any windowing or deadline setup, so a claim
//! present verbatim is always grounded regardless of window alignment or
//! `deadline_ms` (a verbatim substring is grounded by definition: the
//! windowed ratio is only consulted when there is no exact match to find).
//!
//! A bounded refinement pass closes the window-straddle recall gap the floor
//! cannot (a near-match at an offset unaligned with the stride-`L/2` grid
//! overlaps its nearest window by as little as ~`3L/4`, scoring ~`r - 1/4`
//! for an aligned ratio `r`: one typo in a 41-char claim straddled to
//! ~0.73 and fell below the 0.85 default). The coarse scan tracks its
//! best-scoring windows (the top `REFINE_CANDIDATES` windows scoring at
//! least `CANDIDATE_MIN_SCORE`, content-deduped at admission — identical
//! windows refine identically, so repetitive filler cannot flood the cap
//! and starve a distinct near-match region — and the truncated tail window
//! competing like
//! any other at its region score: for a region flush with the source's
//! end, the tail window or the last full grid window between them always
//! clear the entry bound, and every candidate's fine range is clamped to
//! reach `n - L`, whose window `[n - L, n)` holds any sub-`L` suffix of
//! the source — so end-truncated evidence scores exactly like the same
//! evidence mid-source, the region-score invariance above); if the coarse
//! best falls short of `threshold`, each
//! candidate is re-scanned at a fine stride (`L / REFINE_STRIDE_DIV`)
//! across its neighborhood. The guarantee, from the grid arithmetic and
//! validated by a brute-force differential geometry search (see
//! `fuzzy_the_guarantee_band_survives_the_tail_region_score`'s comment):
//! a same-length source region with aligned
//! ratio `r` is detected at any offset whenever
//! `r >= max(0.75, threshold + 1/32)`: one substitution clears the 0.85
//! default for any claim of 9+ characters, wherever it sits. Below
//! `r = 0.75` detection is best-effort. The refinement's worst case is a
//! constant number of extra window diffs (candidates x fine windows,
//! independent of source length), so the scan's linear-in-`source` cost
//! shape is unchanged; adversarially flooding the candidate band can
//! still evict a genuine region from the top scores, the regime
//! `deadline_ms` exists for.
//!
//! Memory is O(claim), not O(source): windows slide through one reusable
//! exact-capacity char buffer instead of materializing the whole source
//! (a 12 MiB passage costs kilobytes, and an early exit stops consuming
//! input mid-source instead of paying the full collect first).
//!
//! # The recall twin: `grounding_coverage` (source utilization)
//!
//! [`is_grounded_fuzzy`] is the PRECISION side of the grounding pair:
//! every part of the claim must be supported by the source. The recall
//! side asks the converse question: how much of the SOURCE did the text
//! actually USE? [`grounding_coverage`] answers it with one number in
//! `[0.0, 1.0]` (the fraction of the source's tokens the text covers)
//! and is the model-free twin of TRACe's uTilization metric (Friel, Belyi
//! & Sanyal 2024, "RAGBench: Explainable Benchmark for Retrieval-Augmented
//! Generation Systems", §3.2: document utilization = `Len(U_i) / Len(d_i)`,
//! the length of the utilized spans over the document's length; Adherence,
//! this module's is_grounded lane, is the framework's precision metric and
//! is named there as faithfulness/groundedness/attribution). Where TRACe's
//! U comes from span annotations (an LLM annotator), the coverage here is
//! the lexical operationalization: U is approximated by the token overlap
//! of `text` with `source`, measured through the grounding family's own
//! scorer.
//!
//! **Why ROUGE-W recall and not a difflib coverage** (the
//! `matched-char total / source length` over `similar`'s Myers alignment,
//! the engine this module already runs): four reasons, in decreasing
//! weight. (1) Metric-family consistency: the snippet surfaces
//! (`highlight`, `ground_sentences`) score ROUGE-W F1, and coverage is
//! Equation 15's recall component of that same metric (Lin 2004, see
//! `grounding_impl`'s module docs): one tokenization (UAX #29 words, the
//! CJK blocks per character, case-fold + NFC), one shaping, so a claim's
//! precision score and a source's coverage score never disagree about
//! what a token is. A character-level Myers coverage would score an
//! NFC/NFD variant or case difference as lost characters the token-level
//! fold correctly matches. (2) The contiguity shaping is the right bias
//! for "utilized": a text that quotes a contiguous passage of the source
//! scores strictly higher than one scattering the same tokens through
//! filler: plain LCS is indifferent to exactly the difference
//! utilization is about. (3) A single global Myers alignment is
//! order-anchored: one realigned region reshuffles every Equal op, while
//! the weighted-LCS fill is a stable, candidate-monotone function of the
//! token sequences (the max-on-match recurrence; see `grounding_impl`'s
//! fill docs: a greedy-run-weighted alignment score, deliberately not the
//! literal weighted-LCS optimum and not bit-compatible with the official
//! ROUGE package). (4) The
//! difflib ratio is symmetric in its denominator (`2*M/(m+n)`), so
//! "fraction of the source" is not what it measures: the recall
//! normalization `f^-1(WLCS / f(|source|))` IS.
//!
//! Contract details, pinned in `tests/test_grounding_coverage.py`:
//! identical `text` and `source` → `1.0` (up to f64 rounding in the DP's
//! increment accumulation, within `1e-9`, pinned; the recurrence's own
//! max-on-match spelling is what makes the value monotone in the
//! candidate, see `grounding_impl`'s fill docs); disjoint or token-free
//! text → `0.0`; adding source material to the text never lowers the
//! score (the weighted LCS is monotone in the candidate); empty `source`,
//! empty `text`, and token-free operands → `0.0` exactly (there are no
//! tokens to cover; TRACe's ratio is undefined there, `0/0`, and a score
//! is required: 0.0, the conservative reading). Cost: the classic
//! weighted-LCS DP over the two token streams, O(|S|·|T|) time
//! (the product both operands own, the same class `levenshtein` documents),
//! with O(max(|S|, |T|)) DP scratch MEMORY — four reused row buffers over
//! the longer stream (≤ ~512 KiB at the 16384-token cap) plus the
//! min-sized shaping table (≤ ~128 KiB), never a materialized n·m
//! matrix — bounded on both sides by
//! `grounding_impl::MAX_TEXT_TOKENS` (at most the first 16384 tokens of
//! each operand are scanned; a longer operand's tail is not measured,
//! the bounded-scan discipline every grounding surface applies, and the
//! denominator is the SOURCE tokens actually scanned). The DP compares
//! interned u32 token ids (machine-word compares at the ~10^8-cell
//! worst case), through `grounding_impl`'s shared fill.

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::time::Instant;

use memchr::memmem;

use crate::deadline_impl::{budget_from_ms, elapsed_exceeds};
use crate::diff_impl::matched_chars_slices;

/// Refinement candidates: the highest-scoring coarse windows that the
/// refinement pass may re-scan. Constant, so the refinement's worst-case
/// add-on is bounded independently of source length: at most
/// `REFINE_CANDIDATES` windows' worth of fine-stride diffs beyond the
/// coarse scan.
const REFINE_CANDIDATES: usize = 64;

/// The minimum coarse score for a full window to enter the candidate set.
/// Entry bound: a same-length region with aligned ratio `r` has its
/// nearest full grid window scoring at least `r - 1/4` (the grid's spacing
/// is `L/2`, so the nearest window misses at most `L/4` of the region), so
/// every region with `r >= 0.75` is certain to enter: independent of
/// `threshold`, which keeps the verdict monotonic in `threshold`.
/// Random/unrelated text scores far below this, so ordinary ungrounded
/// scans collect no candidates and pay nothing.
const CANDIDATE_MIN_SCORE: f64 = 0.5;

/// The refinement stride divisor: fine windows step `max(1, L / 16)` chars,
/// so a region's aligned window is never more than `1/32` of `L` away from
/// a scanned start: the `threshold + 1/32` term of the guarantee.
const REFINE_STRIDE_DIV: usize = 16;

/// The whole fuzzy scan exceeded its caller-supplied budget; the (possibly
/// approximated, definitely incomplete) in-progress verdict is discarded:
/// never a silently degraded answer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeadlineExceeded {
    pub deadline_ms: f64,
    pub elapsed_ms: f64,
}

impl DeadlineExceeded {
    pub fn message(&self) -> String {
        format!(
            "is_grounded fuzzy scan deadline exceeded: elapsed {:.3}ms > deadline_ms {:.3}ms",
            self.elapsed_ms, self.deadline_ms
        )
    }
}

/// `source` contains `claim` exactly: `memchr::memmem` (see the module
/// docs for why not std's `str::contains`). An empty `claim` is vacuously
/// contained in anything (`memmem` finds an empty needle at 0, matching
/// `"".contains("")` and `s.contains("")`).
pub fn is_grounded_exact(claim: &str, source: &str) -> bool {
    memmem::find(source.as_bytes(), claim.as_bytes()).is_some()
}

/// `M`: the total matched-char length across every `Equal` op of a diff of
/// two char slices, `similar`'s Myers engine under `deadline` (an absolute
/// instant, `None` = unbounded for this window: the caller still enforces
/// the overall budget between windows). The count rides `diff_impl`'s shared
/// op-vector-free `CountEqualHook` / `diff_slices_deadline` spine rather
/// than materializing a `Vec<DiffOp>` per window. `M` is always VALID: the
/// equal ops spell a common subsequence, so `M <= LCS(a, b)`; and it is
/// MAXIMAL (`M == LCS(a, b)` exactly, the minimal-edit-script consequence)
/// whenever the bounded search completes; on hard inputs past the
/// heuristic's limits (large, low-anchor-density slices) the bounded
/// middle-snake search can accept a good non-minimal split and undercount,
/// so `M` can come out below the true LCS. See `src/diff_impl.rs`'s module
/// docs for exactly what the engine does and does not guarantee: every
/// consumer of this number (the `similarity_ratio` scalar, the fuzzy ground
/// verdict) is documented and tested against that bounded contract, not
/// against exact-LCS maximality.
fn matched_len(a: &[char], b: &[char], deadline: Option<Instant>) -> usize {
    matched_chars_slices(a, b, deadline)
}

/// The difflib `2*M/T` ratio (`T` = the combined length of both slices)
/// between two char slices: the score of the one direct comparison the
/// `n < L` source-shorter-than-claim path makes, where there is nothing to
/// window over and the whole source is the evidence (the convention the
/// unwindowed difflib-parity contract pins). `1.0` for two empty slices,
/// the same convention `difflib.SequenceMatcher([], []).ratio()` uses.
fn ratio(a: &[char], b: &[char], deadline: Option<Instant>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    2.0 * matched_len(a, b, deadline) as f64 / (a.len() + b.len()) as f64
}

/// The windowed scan's score: one window of `source` against the
/// claim-length denominator `2*L` — `2*M / (L + L)`, identical to [`ratio`]
/// for a full window (whose length is `L`) and deliberately NOT the
/// `2*M / (L + len(window))` a truncated tail window would get from
/// [`ratio`]. The tail window is scored as the claim-length region it
/// truncates: the chars the source fails to provide past its end are
/// mismatches, never a discounted denominator, which would inflate a
/// source that just ends partway through the evidence above the same
/// evidence sitting mid-source (a 31-of-41-char tail would otherwise
/// score 0.861 flush with the end vs 0.756 in the interior, flipping the
/// verdict at the 0.85 default on position alone). Position-invariance is
/// the point: the verdict depends on the evidence, not on where the source
/// stops.
fn region_ratio(claim: &[char], window: &[char], deadline: Option<Instant>) -> f64 {
    matched_len(claim, window, deadline) as f64 / claim.len() as f64
}

/// A refinement candidate: one coarse window worth re-scanning at fine
/// stride: its score (for priority and the top-K cut), its char start
/// (for the fine-range arithmetic) and byte start (the reposition anchor and
/// the offset its window content is re-read from by [`is_duplicate_window`]).
/// The truncated tail window competes like any other (score-gated, top-K),
/// with its range clamped to the last possible region start `n - L`.
/// `content_hash` dedups identical window contents at admission: a
/// repetitive source (the same short window content repeated hundreds of
/// times) would otherwise flood the bounded top-K with equal-score
/// duplicates and evict the distinct near-match region's own windows,
/// whose straddle scores sit below the flood. Content-equal windows
/// refine identically (the fine re-scan reads the same chars), so one
/// representative carries their coverage.
struct Candidate {
    score: f64,
    start: usize,
    byte: usize,
    content_hash: u64,
}

/// FNV-1a over the window's chars: a cheap pre-filter for content dedup,
/// always confirmed by an exact char comparison before a candidate is
/// dropped (no hash-collision losses).
fn window_hash(chars: &[char]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for c in chars {
        h ^= *c as u32 as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Insert into the bounded candidate set: the top `REFINE_CANDIDATES`
/// entries by `(score, start)`: the streaming keep-K-largest discipline
/// (evict the minimum only when the newcomer beats it), which maintains
/// exactly the top-K of everything seen under the strict total order
/// `(score, start)` (starts are unique, so the order is strict with no
/// ties to resolve by fiat).
fn keep_candidate(candidates: &mut Vec<Candidate>, new: Candidate) {
    let cap = REFINE_CANDIDATES;
    if candidates.len() < cap {
        candidates.push(new);
        return;
    }
    let (min_idx, min) = candidates
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| {
            a.score
                .partial_cmp(&b.score)
                .unwrap_or(Ordering::Equal)
                .then(a.start.cmp(&b.start))
        })
        .expect("the candidate set is at capacity, so non-empty");
    let keeps_seat = new.score > min.score || (new.score == min.score && new.start > min.start);
    if keeps_seat {
        candidates[min_idx] = new;
    }
}

/// A sliding same-length window stream over `source`'s characters with
/// O(window) memory: one reusable char buffer and a byte-offset deque, both
/// exact-capacity and allocated once, sliding `stride` chars per window via
/// a front drain (the drain's memmove is ~`L - stride` chars: tens of
/// nanoseconds against the microsecond Myers diff the window feeds). The
/// byte offsets exist so each window's start can be recovered as an anchor
/// (the refinement pass repositions on a candidate's byte start instead of
/// re-walking the source from its beginning).
struct CharWindows<'a> {
    src: &'a str,
    byte: usize,
    target: usize,
    window: Vec<char>,
    offsets: VecDeque<usize>,
    first: bool,
    done: bool,
}

impl<'a> CharWindows<'a> {
    fn new(src: &'a str, window_len: usize) -> Self {
        Self {
            src,
            byte: 0,
            target: window_len,
            window: Vec::with_capacity(window_len),
            offsets: VecDeque::with_capacity(window_len),
            first: true,
            done: false,
        }
    }

    /// Reset to a byte anchor (a char boundary): the next window starts
    /// there. The buffers are reused, not reallocated.
    fn reposition(&mut self, byte: usize) {
        self.byte = byte;
        self.window.clear();
        self.offsets.clear();
        self.first = true;
        self.done = false;
    }

    /// The next window: `(chars, byte offset of its first char, truncated)`.
    /// The first window after construction/reposition starts at the cursor;
    /// each later one advances the start by `stride` (the caller passes the
    /// same advance it used for its own start arithmetic, so a capped grid
    /// walk cannot desync the window content from the caller's offsets).
    /// `None` once the source is exhausted (a truncated window is always
    /// the last).
    fn next(&mut self, stride: usize) -> Option<(&[char], usize, bool)> {
        if self.done {
            return None;
        }
        if !self.first {
            if self.window.len() <= stride {
                self.window.clear();
                self.offsets.clear();
            } else {
                self.window.drain(0..stride);
                for _ in 0..stride {
                    self.offsets.pop_front();
                }
            }
        }
        self.first = false;
        let mut consumed_to = self.byte;
        for (rel, ch) in self.src[self.byte..].char_indices() {
            if self.window.len() == self.target {
                break;
            }
            let abs = self.byte + rel;
            self.window.push(ch);
            self.offsets.push_back(abs);
            consumed_to = abs + ch.len_utf8();
        }
        self.byte = consumed_to;
        let truncated = self.window.len() < self.target;
        if truncated {
            self.done = true;
        }
        let start = *self.offsets.front()?;
        Some((self.window.as_slice(), start, truncated))
    }

    /// Whether the cursor sits at the source's end: the most recent full
    /// window was the last window there is. (A truncated window sets
    /// `done` itself.)
    fn at_end(&self) -> bool {
        self.byte >= self.src.len()
    }
}

/// The byte offset of the char boundary `chars_back` positions before `i`
/// (itself a char boundary): step back one char at a time. Bounded by the
/// refinement neighborhood (<= `L` chars), so O(L) byte checks.
fn back_char_boundary(source: &str, mut i: usize, mut chars_back: usize) -> usize {
    while chars_back > 0 {
        i -= 1;
        while !source.is_char_boundary(i) {
            i -= 1;
        }
        chars_back -= 1;
    }
    i
}

/// Is `claim` fuzzily grounded in `source`: does the best-matching window
/// of `source` reach `threshold`'s region score against `claim` (see the
/// module docs for exactly what that score measures — the claim-length
/// denominator, the truncated tail window included, and the
/// source-shorter-than-claim direct-comparison exception — why the
/// scan is windowed rather than one whole-string diff, and the bounded
/// refinement pass that makes a near-match's verdict independent of where
/// it sits)? `claim` empty is vacuously `Ok(true)` (nothing to find, no
/// scan needed). `deadline_ms` (`None` = unbounded) bounds the whole scan:
/// checked after every window diff, coarse and refinement alike; on
/// expiry the in-progress verdict is discarded and [`DeadlineExceeded`] is
/// returned: the caller (the pyo3 layer) is guaranteed the same
/// positive-finite precondition `diff_opcodes` already validates before
/// calling.
pub fn is_grounded_fuzzy(
    claim: &str,
    source: &str,
    threshold: f64,
    deadline_ms: Option<f64>,
) -> Result<bool, DeadlineExceeded> {
    if claim.is_empty() {
        return Ok(true);
    }
    // Exact-containment floor: a claim present verbatim in `source` is
    // grounded by definition (it is exactly what `fuzzy=False` reports) so
    // short-circuit before the windowed scan. Without this, a verbatim claim
    // at an offset unaligned with the stride-`L/2` windows overlaps its
    // nearest window by only ~3L/4, scores ~0.75 < the 0.85 default, and is
    // wrongly reported ungrounded. This runs before deadline setup, so a
    // verbatim substring is grounded even under a tight `deadline_ms`:
    // intentional: exact containment holds independent of the budget.
    if is_grounded_exact(claim, source) {
        return Ok(true);
    }
    let started = Instant::now();
    let deadline = deadline_ms.and_then(|ms| started.checked_add(budget_from_ms(ms)));
    let claim_len = claim.chars().count();
    // Exact-capacity, one allocation; no incremental growth. The window
    // buffer below is the only other allocation on any path.
    let mut claim_chars = Vec::with_capacity(claim_len);
    claim_chars.extend(claim.chars());

    // The first window fill doubles as the source-length probe, so no
    // upfront O(source) char count and no second collection on any path:
    // a truncated first fill means the source holds fewer than `L` chars
    // and the window buffer already is the whole source: the
    // no-windowing direct comparison (`ratio`, the whole-source difflib
    // convention). A source of exactly `L` chars fills
    // the window full and takes the windowed path; its single window
    // scores `M/L`, the same value the direct comparison would produce
    // (`2*M/(L+L)`), so the verdict is the same either way and the
    // boundary between the two conventions is continuous in score.
    // An empty source yields no window at all: nothing to match, `best`
    // stays 0.0 (still `true` at threshold 0.0, the empty-anything
    // convention).
    let l = claim_len;
    let stride = (l / 2).max(1);
    let mut walker = CharWindows::new(source, l);
    let mut candidates: Vec<Candidate> = Vec::with_capacity(REFINE_CANDIDATES);
    let mut best = 0.0f64;
    match walker.next(stride) {
        None => {}
        Some((first_window, _first_byte, true)) => {
            // Direct comparison: the buffer holds the whole source.
            best = ratio(&claim_chars, first_window, deadline);
        }
        Some((first_window, first_byte, false)) => {
            let score = ratio(&claim_chars, first_window, deadline);
            best = best.max(score);
            if let Some(exceeded) = exceeded_after(started, deadline_ms) {
                return Err(exceeded);
            }
            if score >= CANDIDATE_MIN_SCORE {
                keep_candidate(
                    &mut candidates,
                    Candidate {
                        score,
                        start: 0,
                        byte: first_byte,
                        content_hash: window_hash(first_window),
                    },
                );
            }
            let mut start = 0usize;
            while best < threshold && !walker.at_end() {
                start += stride;
                let Some((window, byte_start, truncated)) = walker.next(stride) else {
                    break;
                };
                // Full windows and the truncated tail alike: the region
                // score (the tail's missing chars are mismatches, never a
                // discounted denominator). The tail competes as an
                // ordinary candidate (its range clamps to `n - L` in the
                // refinement below).
                let score = region_ratio(&claim_chars, window, deadline);
                best = best.max(score);
                if let Some(exceeded) = exceeded_after(started, deadline_ms) {
                    return Err(exceeded);
                }
                if score >= CANDIDATE_MIN_SCORE
                    && !is_duplicate_window(source, &candidates, window, l)
                {
                    // Full windows and the truncated final window alike:
                    // the tail competes as an ordinary candidate (its
                    // range clamps to `n - L` in the refinement below).
                    keep_candidate(
                        &mut candidates,
                        Candidate {
                            score,
                            start,
                            byte: byte_start,
                            content_hash: window_hash(window),
                        },
                    );
                }
                if best >= threshold || truncated {
                    break;
                }
            }
            if best < threshold {
                Refinement {
                    claim_chars: &claim_chars,
                    source,
                    threshold,
                    started,
                    deadline_ms,
                    deadline,
                }
                .run(&mut walker, candidates, &mut best)?;
            }
        }
    }
    if let Some(exceeded) = exceeded_after(started, deadline_ms) {
        return Err(exceeded);
    }
    // Clamp: floating-point summation over pathological inputs stays within
    // [0, 1] by construction (matched <= min(a.len(), b.len()) <= either
    // length), but a defensive clamp costs nothing and keeps the caller-
    // facing invariant airtight regardless.
    best = best.clamp(0.0, 1.0);
    Ok(best >= threshold)
}

/// What fraction of `source`'s tokens does `text` actually utilize, the
/// recall twin of [`is_grounded_fuzzy`] (the precision side), the model-free
/// operationalization of TRACe's uTilization (Friel, Belyi & Sanyal 2024,
/// RAGBench, §3.2; see the module docs for the metric's choice: ROUGE-W
/// recall, Lin 2004's Equation 15 R factor over the grounding family's
/// UAX #29 tokenization, and why not a difflib coverage). One float in
/// `[0.0, 1.0]`; identical text and source score `1.0`, disjoint or
/// token-free operands and either-argument-empty score `0.0` (pinned).
pub fn grounding_coverage(source: &str, text: &str) -> f64 {
    if source.is_empty() || text.is_empty() {
        return 0.0;
    }
    let s_norms = crate::grounding_impl::normalized_tokens(source);
    let t_norms = crate::grounding_impl::normalized_tokens(text);
    grounding_coverage_from_norms(&s_norms, &t_norms)
}

/// The coverage core over already-prepared token norms: `source_norms` is the
/// coverage target (the stream whose length normalizes the recall),
/// `text_norms` the candidate stream. `pub(crate)` so the grounding report
/// reuses its prepared source streams instead of re-tokenizing newline-joined
/// sources and the whole text. Accepts any `AsRef<str>` norm slice so both
/// owned `String` streams and borrowed `&str` views feed the same interning
/// and DP path.
///
/// Intern both streams into one shared vocabulary of u32 ids: the DP's
/// per-cell compare becomes a machine-word compare (the two-document worst
/// case is ~10^8 cells; a String compare per cell would roughly double it).
/// Equal normalized forms get equal ids, the fold/NFC equivalence the
/// tokenizer defines. A nested fn, not a closure, so the key lifetime unifies
/// across the two calls (the map borrows from BOTH norm streams, each
/// outliving it).
pub(crate) fn grounding_coverage_from_norms<S: AsRef<str>, T: AsRef<str>>(
    source_norms: &[S],
    text_norms: &[T],
) -> f64 {
    if source_norms.is_empty() || text_norms.is_empty() {
        return 0.0;
    }
    fn intern<'a, N: AsRef<str>>(
        vocab: &mut std::collections::HashMap<&'a str, u32>,
        norms: &'a [N],
    ) -> Vec<u32> {
        norms
            .iter()
            .map(|n| {
                let next = vocab.len() as u32;
                *vocab.entry(n.as_ref()).or_insert(next)
            })
            .collect()
    }
    let mut vocab: std::collections::HashMap<&str, u32> =
        std::collections::HashMap::with_capacity(source_norms.len() + text_norms.len());
    let s_ids = intern(&mut vocab, source_norms);
    let t_ids = intern(&mut vocab, text_norms);
    // The rows iterate the SHORTER stream and the fill's width is the
    // LONGER one: the four reused row buffers are then O(max(|S|, |T|))
    // (≤ ~512 KiB at the 16384-token cap) beside the min-sized shaping
    // table (≤ ~128 KiB). The orientation is what fixes that row width —
    // reorienting (rows over the LONGER stream) would shrink the buffers
    // to O(min) and narrow the fill's working set, but it also swaps the
    // stream the DP accumulates over, and this surface's scores are pinned
    // to exact f64 (tests/test_docs_examples.py), so the reorientation is
    // a numeric change deliberately not made here. The cell count is the
    // product either way.
    let (rows, width): (&[u32], &[u32]) = if s_ids.len() <= t_ids.len() {
        (&s_ids, &t_ids)
    } else {
        (&t_ids, &s_ids)
    };
    let mut scratch = crate::grounding_impl::Scratch::default();
    let wlcs = crate::grounding_impl::rouge_w_wlcs_ids(rows, width, &mut scratch);
    // Normalize by the SOURCE's token count (coverage is OF the source),
    // whichever side the fill happened to iterate. Clamp: the ratio is in
    // [0, 1] by the superadditivity argument the grounding module's docs
    // carry; the clamp keeps the caller-facing invariant airtight through
    // f64 rounding, the same defensive shape `is_grounded_fuzzy` ends with.
    crate::grounding_impl::rouge_w_recall_from_wlcs(s_ids.len(), wlcs).clamp(0.0, 1.0)
}

/// The bounded refinement pass: re-scan each candidate's neighborhood at
/// fine stride `max(1, L / REFINE_STRIDE_DIV)`: starts across
/// `[w - L/2, min(w + L/2, n - L)]` (a truncated tail candidate's range
/// clamps to `n - L`, the last possible region start). Every fine window
/// is full-length and deadline-checked like a coarse one, and each range's
/// upper end is always scanned (the grid alone could leave a `fine - 1`
/// gap at `hi`, doubling the misalignment margin). What this buys, from
/// the grid arithmetic: a same-length region with aligned ratio `r` has
/// its nearest full grid window scoring at least `r - 1/4` (candidate
/// entry for `r >= 0.75`) and its aligned window within `1/32 * L` of a
/// scanned fine start, so `r >= max(0.75, threshold + 1/32)` is detected
/// at any offset. The guarantee band is where the verdict is
/// alignment-invariant; below `r = 0.75` detection is best-effort (the
/// coarse pass or a candidate's neighborhood may still find it).
struct Refinement<'a> {
    claim_chars: &'a [char],
    source: &'a str,
    threshold: f64,
    started: Instant,
    deadline_ms: Option<f64>,
    deadline: Option<Instant>,
}

impl Refinement<'_> {
    fn run(
        &self,
        walker: &mut CharWindows<'_>,
        candidates: Vec<Candidate>,
        best: &mut f64,
    ) -> Result<(), DeadlineExceeded> {
        let l = self.claim_chars.len();
        // The source's char count, needed only for the range clamps. Paid
        // here rather than up front: the refinement runs at most once, and
        // only after a coarse scan that already traversed the whole
        // source, so this pass is noise on every path that reaches it:
        // and the early-exit paths never pay it at all.
        let n = self.source.chars().count();
        let mut all = candidates;
        // Best-first: highest coarse scores are the most likely regions, so
        // the early break trips soonest. (The verdict is order-independent;
        // best only rises, so this is a speed choice, not a semantic one.)
        all.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(Ordering::Equal)
                .then(a.start.cmp(&b.start))
        });
        let fine = (l / REFINE_STRIDE_DIV).max(1);
        for cand in &all {
            if *best >= self.threshold {
                break;
            }
            let lo = cand.start.saturating_sub(l / 2);
            let hi = (cand.start + l / 2).min(n - l);
            if lo > hi {
                continue;
            }
            let anchor = back_char_boundary(self.source, cand.byte, cand.start - lo);
            walker.reposition(anchor);
            // Fine starts: the `fine` grid over [lo, hi], with `hi` itself
            // always scanned: the advance passed to the walker is the
            // caller's own step (capped at hi), so window content and
            // start arithmetic cannot desync.
            let mut fstart = lo;
            let mut advance = fine; // ignored until the second window
            while let Some((window, _, _)) = walker.next(advance) {
                *best = best.max(region_ratio(self.claim_chars, window, self.deadline));
                if let Some(exceeded) = exceeded_after(self.started, self.deadline_ms) {
                    return Err(exceeded);
                }
                if *best >= self.threshold || fstart >= hi {
                    break;
                }
                let next = (fstart + fine).min(hi);
                advance = next - fstart;
                fstart = next;
            }
        }
        Ok(())
    }
}

fn exceeded_after(started: Instant, deadline_ms: Option<f64>) -> Option<DeadlineExceeded> {
    elapsed_exceeds(started, deadline_ms).map(|(deadline_ms, elapsed_ms)| DeadlineExceeded {
        deadline_ms,
        elapsed_ms,
    })
}

/// Whether `window`'s content equals an already-kept candidate's window:
/// hash-equal candidates are compared char-for-char (re-reading the kept
/// window from `source` at the candidate's own byte offset), so a hash
/// collision never drops a distinct window. Content-equal windows refine
/// identically, so the duplicate adds no coverage and its admission would
/// only spend one of the `REFINE_CANDIDATES` seats on a region the set
/// already holds.
fn is_duplicate_window(source: &str, candidates: &[Candidate], window: &[char], l: usize) -> bool {
    let hash = window_hash(window);
    candidates
        .iter()
        .filter(|c| c.content_hash == hash)
        .any(|c| {
            // `c.byte` is the candidate window's own start, so the slice
            // begins there (O(1)) instead of re-walking `source` from byte 0;
            // `Candidate` records it from the same `CharWindows` step that
            // recorded `c.start`, so the two always name the same position.
            source[c.byte..].chars().take(l).eq(window.iter().copied())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_is_plain_substring_containment() {
        assert!(is_grounded_exact("cat", "the cat sat"));
        assert!(!is_grounded_exact("dog", "the cat sat"));
        assert!(is_grounded_exact("", "anything"));
        assert!(is_grounded_exact("", ""));
        assert!(!is_grounded_exact("x", ""));
    }

    #[test]
    fn a_repetitive_source_cannot_starve_the_refinement_of_a_near_match() {
        // The nightly fuzz run's crash (fuzz target `grounded`,
        // NearSpliced): a near-uniform claim ("qqqqqqpq+qqqq", one '+' and
        // one 'p' among q's) spliced into a sea of q's. The pure-q coarse
        // windows all score 11/13, above the claim region's straddle
        // windows (0.62/0.69), and the bounded top-64 filled with padding
        // before any window whose fine re-scan reaches the splice; the
        // aligned window scores 12/13 but was never consulted. Content
        // dedup on admission collapses the identical pad windows to one
        // candidate, so the splice region survives the cut and the fine
        // pass finds it. lead 369 / tail 113 are the crash's exact values.
        let claim = "qqqqqqpq+qqqq";
        let near = "qqqqqqpq+zqqq"; // one substitution: the q at index 9 -> 'z'
        let source = format!("{}{}{}", "q".repeat(369), near, "q".repeat(113));
        assert_eq!(is_grounded_fuzzy(claim, &source, 0.85, None), Ok(true));
        assert_eq!(is_grounded_fuzzy(claim, &source, 0.5, None), Ok(true));
        // The near string is not a verbatim containment: threshold 1.0
        // stays exactly containment.
        assert_eq!(is_grounded_fuzzy(claim, &source, 1.0, None), Ok(false));
        // The flood must not return with longer padding either (the pad
        // length was lead % 1024: any multiple of the stride repeats it).
        for lead in [369, 512, 1023] {
            let source = format!("{}{}{}", "q".repeat(lead), near, "q".repeat(113));
            assert_eq!(is_grounded_fuzzy(claim, &source, 0.85, None), Ok(true));
        }
    }

    #[test]
    fn a_repetitive_multibyte_source_still_finds_its_near_match() {
        // The same flood geometry as the ASCII case above, over three-byte
        // UTF-8 chars: the dedup's window comparison has to read each kept
        // candidate at its own byte offset, which diverges from its char
        // offset by a factor of three here, so an implementation that mixes
        // the two coordinates compares the wrong window content (or slices
        // mid-character) and drops the distinct near-match window the
        // refinement needs.
        let claim = "ああああああぱあ＋ああああ"; // 13 chars
        let near = "ああああああぱあ＋いあああ"; // one substitution at index 9
        assert_eq!(claim.chars().count(), 13);
        let source = format!("{}{}{}", "あ".repeat(369), near, "あ".repeat(113));
        assert_eq!(is_grounded_fuzzy(claim, &source, 0.85, None), Ok(true));
        assert_eq!(is_grounded_fuzzy(claim, &source, 0.5, None), Ok(true));
        assert_eq!(is_grounded_fuzzy(claim, &source, 1.0, None), Ok(false));
        for lead in [369, 512, 1023] {
            let source = format!("{}{}{}", "あ".repeat(lead), near, "あ".repeat(113));
            assert_eq!(is_grounded_fuzzy(claim, &source, 0.85, None), Ok(true));
        }
    }

    #[test]
    fn duplicate_window_detection_matches_reading_from_the_candidates_own_start() {
        // The dedup admission check re-reads each hash-equal candidate's
        // window from the candidate's own byte offset (a direct slice) rather
        // than rescanning `source` from byte 0. Both spellings must answer
        // identically for ASCII, where char and byte offsets coincide, and for
        // multi-byte UTF-8, where they diverge; the exact char comparison (not
        // the hash) is what decides.
        fn read_from_zero(
            source: &str,
            candidates: &[Candidate],
            window: &[char],
            l: usize,
        ) -> bool {
            let hash = window_hash(window);
            candidates
                .iter()
                .filter(|c| c.content_hash == hash)
                .any(|c| {
                    source
                        .chars()
                        .skip(c.start)
                        .take(l)
                        .eq(window.iter().copied())
                })
        }
        for source in [
            "abababababababababababababab",
            "日本語日本語日本語日本語日本語",
            "aébcéaébcéaébcéaébcéaébcéaébcé",
        ] {
            let chars: Vec<char> = source.chars().collect();
            let l = 3usize;
            // One candidate per window start, with the pair of coordinates the
            // walker records for that same position.
            let candidates: Vec<Candidate> = (0..=chars.len() - l)
                .map(|start| Candidate {
                    score: 0.0,
                    start,
                    byte: source
                        .char_indices()
                        .nth(start)
                        .map_or(source.len(), |(byte, _)| byte),
                    content_hash: window_hash(&chars[start..start + l]),
                })
                .collect();
            for start in 0..=chars.len() - l {
                let window = &chars[start..start + l];
                assert_eq!(
                    is_duplicate_window(source, &candidates, window, l),
                    read_from_zero(source, &candidates, window, l),
                    "{source:?} window at {start}"
                );
                assert!(is_duplicate_window(source, &candidates, window, l));
            }
            // A candidate whose hash collides with the probe but whose content
            // differs is kept: the exact comparison is against the candidate's
            // own window, never against whatever the hash happened to match.
            let probe = &chars[0..l];
            let other = (1..=chars.len() - l)
                .find(|&start| chars[start..start + l] != *probe)
                .expect("each battery source has at least two distinct windows");
            let collided = [Candidate {
                score: 0.0,
                start: other,
                byte: source
                    .char_indices()
                    .nth(other)
                    .map_or(source.len(), |(byte, _)| byte),
                content_hash: window_hash(probe),
            }];
            assert!(!is_duplicate_window(source, &collided, probe, l));
        }
    }

    #[test]
    fn fuzzy_reports_a_verbatim_substring_at_any_offset() {
        // Exact containment is a floor on the fuzzy verdict: a claim present
        // verbatim in source must be grounded at any offset, even where
        // stride-L/2 windowing would otherwise straddle it and score below
        // threshold.
        for claim in [
            "the quick brown fox jumps over lazy dog",
            "café über naïve résumé — 速い茶色の狐",
        ] {
            for lead in 0..41 {
                let source = format!("{}{}{}", "x".repeat(lead), claim, "x".repeat(30));
                assert_eq!(is_grounded_fuzzy(claim, &source, 0.85, None), Ok(true));
                assert_eq!(is_grounded_fuzzy(claim, &source, 1.0, None), Ok(true));
            }
        }
        // The floor runs before deadline setup, so a verbatim claim is
        // grounded even under an effectively-zero budget: never DeadlineExceeded.
        let big = format!("{}cat{}", "y".repeat(200_000), "y".repeat(200_000));
        assert_eq!(is_grounded_fuzzy("cat", &big, 1.0, Some(0.0001)), Ok(true));
    }

    #[test]
    fn fuzzy_exact_match_scores_one() {
        assert_eq!(
            is_grounded_fuzzy("the cat sat", "the cat sat", 1.0, None),
            Ok(true)
        );
    }

    #[test]
    fn fuzzy_empty_claim_is_vacuously_true() {
        assert_eq!(
            is_grounded_fuzzy("", "anything at all", 1.0, None),
            Ok(true)
        );
        assert_eq!(is_grounded_fuzzy("", "", 1.0, None), Ok(true));
    }

    #[test]
    fn fuzzy_empty_source_is_ungrounded_except_at_threshold_zero() {
        // The empty-source convention (the walker yields no window, `best`
        // stays 0.0: the same value the direct comparison produced): a
        // nonempty claim over "" is ungrounded at any positive threshold,
        // and vacuously grounded at exactly 0.0, where everything is.
        assert_eq!(is_grounded_fuzzy("x", "", 0.85, None), Ok(false));
        assert_eq!(is_grounded_fuzzy("claim", "", 0.5, None), Ok(false));
        assert_eq!(is_grounded_fuzzy("x", "", 0.0, None), Ok(true));
    }

    #[test]
    fn fuzzy_finds_a_near_match_inside_a_much_longer_source() {
        let source = "Lorem ipsum dolor sit amet. The cats sit on mats today. Consectetur.";
        // "the cat sat" vs "The cats sit" (window-scanned): close but not
        // identical, so it should clear a moderate threshold, not a strict one.
        assert_eq!(
            is_grounded_fuzzy("the cat sat", source, 0.6, None),
            Ok(true)
        );
        assert_eq!(
            is_grounded_fuzzy("the cat sat", source, 0.999, None),
            Ok(false)
        );
    }

    #[test]
    fn fuzzy_unrelated_text_scores_low() {
        assert_eq!(
            is_grounded_fuzzy(
                "quantum entanglement",
                "a recipe for banana bread",
                0.5,
                None
            ),
            Ok(false)
        );
    }

    #[test]
    fn fuzzy_source_shorter_than_claim_still_compares_directly() {
        // No windowing possible; still a well-defined ratio.
        assert_eq!(
            is_grounded_fuzzy("hello world", "hello", 0.99, None),
            Ok(false)
        );
        assert_eq!(
            is_grounded_fuzzy("hello world", "hello", 0.5, None),
            Ok(true)
        );
    }

    #[test]
    fn fuzzy_threshold_zero_is_always_grounded() {
        assert_eq!(
            is_grounded_fuzzy("anything", "completely different", 0.0, None),
            Ok(true)
        );
    }

    #[test]
    fn fuzzy_deadline_exceeded_is_reported() {
        let claim = "x".repeat(2000);
        let source = "y".repeat(200_000);
        let budget = 1e-9;
        let err = is_grounded_fuzzy(&claim, &source, 1.0, Some(budget))
            .expect_err("zero-duration budget must expire");
        assert_eq!(err.deadline_ms, budget);
        assert!(err.message().contains("deadline"));
    }

    #[test]
    fn fuzzy_generous_deadline_never_expires() {
        // A near-match, deliberately not a verbatim substring, so the scan
        // still traverses the windowed path under the budget (the
        // exact-containment floor would return before deadline setup and
        // the budget would never be exercised: the Python twin's own
        // comment explains the same trap).
        assert_eq!(
            is_grounded_fuzzy("the cet sat", "the cat sat on the mat", 0.5, Some(60_000.0)),
            Ok(true)
        );
    }

    #[test]
    fn fuzzy_the_refinement_pass_respects_a_generous_deadline() {
        // The straddled one-typo geometry (lead 10: coarse best ~0.73 <
        // 0.85, only the refinement finds it) under a generous budget: the
        // refinement's own per-window deadline checks must all pass and the
        // verdict arrive: the deadline plumbing on the refinement path,
        // which the zero-budget tests never reach (they expire at the
        // coarse stage). 60s against microsecond-scale work is
        // machine-speed-immune.
        let claim = "the bushing torque specifications changed";
        let near = "the bushing torqxe specifications changed";
        let source = format!("{}{}{}", "q".repeat(10), near, "q".repeat(60));
        assert_eq!(
            is_grounded_fuzzy(claim, &source, 0.85, Some(60_000.0)),
            Ok(true)
        );
    }

    #[test]
    fn fuzzy_a_near_exact_non_substring_clears_the_default_but_never_one() {
        // One substitution, so the exact-containment floor cannot
        // short-circuit and the windowed scorer must produce the verdict:
        // near-exact content clears the default, and only a verbatim match
        // may clear 1.0 (restores the scorer coverage the floor removed
        // from `fuzzy_exact_match_scores_one`, whose identical operands now
        // return at the floor before any window is diffed).
        assert_eq!(
            is_grounded_fuzzy("the cet sat", "the cat sat on the mat", 0.85, None),
            Ok(true)
        );
        assert_eq!(
            is_grounded_fuzzy("the cet sat", "the cat sat on the mat", 1.0, None),
            Ok(false)
        );
    }

    #[test]
    fn fuzzy_one_typo_near_match_at_any_offset_clears_the_default() {
        // The refinement pass's headline guarantee: a same-length source
        // region matching the claim with ratio r is detected at any offset
        // whenever r >= max(0.75, threshold + 1/32): one substitution at
        // L=41 gives r = 40/41 = 0.976, comfortably above 0.85 + 1/32, so
        // every offset must clear the default threshold. Before refinement,
        // stride-L/2 windowing straddled the region at unaligned offsets
        // (nearest window overlapping only ~3L/4, score ~0.73) and wrongly
        // rejected it: the same defect class the exact-containment floor
        // fixed for the verbatim case, here fixed for near matches.
        let claim = "the bushing torque specifications changed"; // 41 chars
        let near = "the bushing torqxe specifications changed"; // one substitution
        assert!(!near.contains(claim));
        for lead in 0..=40 {
            let source = format!("{}{}{}", "q".repeat(lead), near, "q".repeat(60));
            assert_eq!(
                is_grounded_fuzzy(claim, &source, 0.85, None),
                Ok(true),
                "one-typo near match rejected at lead {lead}"
            );
        }
    }

    #[test]
    fn fuzzy_three_typos_at_the_worst_alignment_still_clear_the_default() {
        // r = 38/41 = 0.927 >= 0.85 + 1/32: still inside the guaranteed
        // band, even at the worst stride alignment.
        let claim = "the bushing torque specifications changed";
        let near: String = claim
            .chars()
            .enumerate()
            .map(|(i, c)| if matches!(i, 5 | 18 | 33) { 'Z' } else { c })
            .collect();
        let source = format!("{}{}{}", "q".repeat(10), near, "q".repeat(60));
        assert_eq!(is_grounded_fuzzy(claim, &source, 0.85, None), Ok(true));
    }

    #[test]
    fn fuzzy_the_detection_margin_is_pinned() {
        // The guarantee is sufficient, not necessary: r >= 0.85 + 1/32 is
        // the worst-case fine-grid misalignment bound, and at L=41 the fine
        // stride is 2, so a region whose start lands on the grid is scored
        // exactly aligned. Pinned at the measured edge: six substitutions
        // (r = 35/41 = 0.854, below the worst-case line) still clears 0.85
        // here; seven (r = 34/41 = 0.829, below the threshold outright)
        // does not, and clears 0.8 where the guarantee covers it. Positions
        // k * (41 / d) for k in 0..d: the same rows the Python twin and
        // the differential oracle pin.
        let claim = "the bushing torque specifications changed";
        for (d, at_default, at_08) in [(6, true, true), (7, false, true)] {
            let mut chars: Vec<char> = claim.chars().collect();
            let step = 41 / d;
            for k in 0..d {
                chars[k * step] = 'Z';
            }
            let near: String = chars.into_iter().collect();
            let source = format!("{}{}{}", "q".repeat(10), near, "q".repeat(60));
            assert_eq!(
                is_grounded_fuzzy(claim, &source, 0.85, None),
                Ok(at_default),
                "d={d} at the default"
            );
            assert_eq!(
                is_grounded_fuzzy(claim, &source, 0.8, None),
                Ok(at_08),
                "d={d} at 0.8"
            );
        }
    }

    #[test]
    fn fuzzy_near_tail_regions_are_detected_through_the_tail_window_candidate() {
        // The two tail geometries, pinned behaviorally with the oracle's
        // agreement: a region hugging the source's end either clears via
        // the truncated tail window's own region score (the flush case:
        // the tail holds 40 of the region's chars, M = 35, 35/41 = 0.854
        // >= the default) or enters the candidate set with it (the
        // adjacent case: the tail holds 40 chars with M = 34, 0.829 <
        // 0.85, while the nearest full grid window [60, 101) scores only
        // 17/41 = 0.41, below the 0.5 entry bound, so the tail candidate
        // is the region's only lane into the refinement) and is found by
        // its clamped [w - L/2, n - L] range, whose last full window
        // [79, 120) scores the region's aligned r = 35/41 = 0.854. A
        // brute-force differential search over geometries (5 claim lengths
        // x 4 thresholds) found no guarantee-band region needing a
        // dedicated forced/extended tail mechanism: one existed here
        // briefly and was removed as unpinnable dead weight; these rows
        // pin the guarantee where the tail actually delivers it.
        let claim = "the bushing torque specifications changed";
        // Six typos packed into the head (r = 35/41 = 0.854), region
        // starting one char before the truncated tail window: n = 120,
        // grid 0/20/40/60 full, tail [80, 120), region [79, 120).
        let packed: String = claim
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if matches!(i, 3 | 7 | 11 | 15 | 19 | 23) {
                    'Z'
                } else {
                    c
                }
            })
            .collect();
        let tail_adjacent = format!("{}{}", "q".repeat(79), packed);
        assert_eq!(tail_adjacent.chars().count(), 120);
        assert!(!tail_adjacent.contains(claim));
        assert_eq!(
            is_grounded_fuzzy(claim, &tail_adjacent, 0.85, None),
            Ok(true)
        );
        // The spread-typo variant further from the tail (16 chars past
        // 79 the last full grid window): found via the ordinary full-window
        // candidate's range.
        let spread: String = claim
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if matches!(i, 3 | 11 | 19 | 27 | 35) {
                    'Z'
                } else {
                    c
                }
            })
            .collect();
        let via_band = format!("{}{}{}", "q".repeat(76), spread, "q".repeat(3));
        assert_eq!(is_grounded_fuzzy(claim, &via_band, 0.85, None), Ok(true));
    }

    #[test]
    fn fuzzy_partial_tail_evidence_scores_position_invariant() {
        // Position invariance: the same 31-of-41 chars of evidence must
        // produce the same verdict wherever it sits. Scoring a truncated tail
        // window with the difflib `2*M/(len(claim) + len(window))` denominator
        // would give a source ending partway through the evidence
        // `2*31/(41+31)` = 0.861 (clearing the 0.85 default) while the
        // identical evidence mid-source scores `2*31/(41+41)` = 0.756 and is
        // rejected. Scoring the tail window as the claim-length region it
        // truncates (missing chars are mismatches: `M/L`) makes every
        // placement score 0.756 (ungrounded at the default) and a 37-of-41
        // tail (0.902) grounded at every placement alike.
        let claim = "the bushing torque specifications changed"; // 41 chars
        assert_eq!(claim.chars().count(), 41);
        for k in [31usize, 37] {
            let frag: String = claim.chars().take(k).collect();
            let at_end = format!("{}{}", "q".repeat(60), frag);
            let mid = format!("{}{}{}", "q".repeat(60), frag, "q".repeat(60));
            let at_start = format!("{}{}", frag, "q".repeat(60));
            let expected = Ok(k as f64 / 41.0 >= 0.85);
            for source in [&at_end, &mid, &at_start] {
                assert!(!source.contains(claim)); // evidence, not containment
                assert_eq!(
                    is_grounded_fuzzy(claim, source, 0.85, None),
                    expected,
                    "k={k}"
                );
                // threshold=1.0 was never affected: nothing but verbatim
                // containment scores 1.0 (the tail's M <= k < 41).
                assert_eq!(is_grounded_fuzzy(claim, source, 1.0, None), Ok(false));
            }
        }
    }

    #[test]
    fn fuzzy_the_tail_truncation_band_is_pinned() {
        // The trigger band swept: evidence of k of the claim's 41 chars
        // (k = 29..40) flush with the source's end (lead 60 lands the tail
        // window exactly on the evidence for every k <= 40) vs the same
        // evidence mid-source. Both placements score exactly `k/41`, so the
        // verdict is `k/41 >= 0.85` at every position: k = 31..34
        // (0.756..0.829) are ungrounded everywhere (avoiding the inflated
        // `2*34/(41+34)` = 0.907 tail denominator), while k >= 35 (0.854+)
        // stays grounded everywhere.
        let claim = "the bushing torque specifications changed";
        for k in 29..=40usize {
            let frag: String = claim.chars().take(k).collect();
            let at_end = format!("{}{}", "q".repeat(60), frag);
            let mid = format!("{}{}{}", "q".repeat(60), frag, "q".repeat(60));
            let expected = Ok(k as f64 / 41.0 >= 0.85);
            assert_eq!(
                is_grounded_fuzzy(claim, &at_end, 0.85, None),
                expected,
                "k={k} at the end"
            );
            assert_eq!(
                is_grounded_fuzzy(claim, &mid, 0.85, None),
                expected,
                "k={k} mid-source"
            );
        }
    }

    #[test]
    fn fuzzy_a_source_shorter_than_the_claim_keeps_the_direct_difflib_ratio() {
        // The boundary judgement call, pinned on both sides: n < L is the
        // whole-source question, answered by one direct difflib
        // `2*M/(m+n)` ratio (the unwindowed difflib-parity contract pins
        // exact parity with difflib there, so its shorter denominator is
        // the pinned convention, not the tail bug); n >= L is the
        // containment question, where every window scores against the full
        // `2*L` denominator. The same 31-char evidence: alone as the whole
        // source it grounds at 0.85 (`2*31/(41+31)` = 0.861), padded into
        // the windowed regime it does not (31/41 = 0.756).
        let claim = "the bushing torque specifications changed";
        let short = &claim[..31]; // n = 31 < 41: the direct comparison
        let padded = format!("{}{}", "q".repeat(60), short); // n = 91: windowed
        assert_eq!(is_grounded_fuzzy(claim, short, 0.85, None), Ok(true));
        assert_eq!(is_grounded_fuzzy(claim, short, 0.87, None), Ok(false));
        assert_eq!(is_grounded_fuzzy(claim, &padded, 0.85, None), Ok(false));
    }

    #[test]
    fn fuzzy_the_guarantee_band_survives_the_tail_region_score() {
        // Validation of the refinement guarantee under the tail window's
        // region score: the deflation could in principle have starved
        // end-flush regions of their candidate entry, but the entry arithmetic
        // holds -- the tail window and the last full grid window between them
        // always clear the 0.5 entry bound for r >= 0.75 (the two windows'
        // region overlaps tile 3L/2 of the region, so at least one holds
        // >= (r - 1/4) * L matched chars), and every candidate's fine range is
        // clamped to reach n - L, whose window [n - L, n) contains any sub-L
        // suffix of the source: end-truncated evidence scores exactly like the
        // same evidence mid-source. Brute-force 6k-geometry sweep: 5 claim
        // lengths x 4 thresholds x two typo densities x every lead 0..=40,
        // three geometries each -- the region interior, flush with the
        // source's end, and truncated by it (k = L - 1 of the region's chars
        // as the whole evidence, with its interior twin agreeing). Every row
        // must ground.
        for l in [12usize, 17, 25, 33, 41] {
            // A claim over an alphabet disjoint from the 'q' pad and 'Z'
            // typo chars, so matched chars are exactly the region's.
            let claim: String = (0..l).map(|i| char::from(b'a' + (i % 13) as u8)).collect();
            for threshold in [0.85f64, 0.8, 0.75, 0.7] {
                for d in [1usize, l / 4] {
                    let r = (l - d) as f64 / l as f64;
                    if r < (0.75f64).max(threshold + 1.0 / 32.0) {
                        continue; // outside the guarantee band: best-effort
                    }
                    let near: String = claim
                        .chars()
                        .enumerate()
                        .map(|(i, c)| if d > 0 && i % (l / d) == 0 { 'Z' } else { c })
                        .collect();
                    assert!(!near.contains(claim.as_str()));
                    for lead in 0..=40 {
                        let interior = format!("{}{}{}", "q".repeat(lead), near, "q".repeat(50));
                        let flush = format!("{}{}", "q".repeat(lead), near);
                        for (what, source) in [("interior", &interior), ("flush", &flush)] {
                            assert_eq!(
                                is_grounded_fuzzy(&claim, source, threshold, None),
                                Ok(true),
                                "l={l} t={threshold} d={d} lead={lead} {what}"
                            );
                        }
                    }
                    // The truncated-tail geometry: the region's first L-1
                    // chars are the whole evidence, flush with the end (n >
                    // L required: the direct-comparison regime below n is a
                    // different, pinned convention). Its interior twin must
                    // agree: same evidence, same verdict.
                    let k = l - 1;
                    let partial: String = near.chars().take(k).collect();
                    for lead in 1..=40 {
                        let at_end = format!("{}{}", "q".repeat(lead), partial);
                        let mid = format!("{}{}{}", "q".repeat(lead), partial, "q".repeat(50));
                        let got_end = is_grounded_fuzzy(&claim, &at_end, threshold, None);
                        let got_mid = is_grounded_fuzzy(&claim, &mid, threshold, None);
                        assert_eq!(got_end, got_mid, "l={l} t={threshold} d={d} lead={lead}");
                        // In the band only when the truncated region's own
                        // ratio clears it; the r filter above used the full
                        // region, so re-check the partial's (L-1-d)/(L)
                        // against the band before demanding Ok(true).
                        if ((l - 1 - d) as f64 / l as f64) >= (0.75f64).max(threshold + 1.0 / 32.0)
                        {
                            assert_eq!(
                                got_end,
                                Ok(true),
                                "l={l} t={threshold} d={d} lead={lead} partial"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fuzzy_candidate_eviction_at_the_64th_band_window_is_the_pinned_flood_limit() {
        // The 64-candidate cap is the documented adversarial limit: the
        // top (score, start) band windows are all the refinement will
        // ever see, so a real near-match whose straddled coarse score
        // (~0.73 here) ranks below 64 decoy REGIONS scoring above it
        // (~0.829, seven-typo variants at grid-aligned offsets) is
        // evicted and the verdict is false despite r = 40/41 >= the
        // guarantee: the regime `deadline_ms` exists for. The boundary is
        // exact: 63 decoys (64 band windows counting the real one's)
        // still find it. The decoys are pairwise DISTINCT contents —
        // content-identical windows are one region (deduped at admission,
        // see is_duplicate_window) and do not exercise this limit; each
        // decoy rotates the seven typo positions and the substitution
        // char, so all 64 are distinct.
        let claim = "the bushing torque specifications changed";
        let real = "the bushing torqxe specifications changed"; // 1 typo
        let decoy = |i: usize| -> String {
            let sub_char = ['Z', 'Y', 'X'][i % 3];
            claim
                .chars()
                .enumerate()
                .map(|(j, c)| {
                    if (0..7).any(|k| (i + 7 * k) % 41 == j) {
                        sub_char
                    } else {
                        c
                    }
                })
                .collect()
        };
        let build = |n: usize| {
            let mut parts = vec![format!("{}{}", "q".repeat(10), real)];
            let mut at = 60usize; // every decoy starts at a multiple of 20
            for i in 0..n {
                let have: usize = parts.iter().map(|p| p.chars().count()).sum();
                parts.push(format!("{}{}", "q".repeat(at - have), decoy(i)));
                at += 60;
            }
            parts.push("q".repeat(60));
            parts.join("")
        };
        assert_eq!(is_grounded_fuzzy(claim, &build(63), 0.85, None), Ok(true));
        assert_eq!(is_grounded_fuzzy(claim, &build(64), 0.85, None), Ok(false));
    }

    #[test]
    fn matched_len_matches_the_capture_equal_sum_across_inputs_and_deadlines() {
        // The op-vector-free counting spine must match the capture spelling's
        // equal-op sum exactly, on ASCII, Unicode, identical/empty, and
        // non-minimal shapes, with no deadline, a generous deadline, and an
        // already-expired deadline (similar's approximation fallback).
        fn capture_m(a: &[char], b: &[char], deadline: Option<Instant>) -> usize {
            similar::capture_diff_slices_deadline(similar::Algorithm::Myers, a, b, deadline)
                .into_iter()
                .map(|op| match op {
                    similar::DiffOp::Equal { len, .. } => len,
                    _ => 0,
                })
                .sum()
        }
        let pairs = [
            ("", ""),
            ("abc", "abc"),
            ("the quick brown fox", "the quick brawn fox"),
            ("café über naïve", "cafe uber naive"),
            ("日本語のテキスト", "日本語のテキスト"),
            ("x ¸.À y", "x ¸.À z"),
            ("abababababab", "babababababa"),
            ("ppp", "pwpp"),
        ];
        let now = Instant::now();
        let generous = now
            .checked_add(std::time::Duration::from_secs(60))
            .expect("an instant 60s ahead is representable");
        let expired = now
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("an instant a second ago is representable");
        for (a, b) in pairs {
            let a_chars: Vec<char> = a.chars().collect();
            let b_chars: Vec<char> = b.chars().collect();
            for deadline in [None, Some(generous), Some(expired)] {
                assert_eq!(
                    matched_len(&a_chars, &b_chars, deadline),
                    capture_m(&a_chars, &b_chars, deadline),
                    "a={a:?} b={b:?} deadline={deadline:?}"
                );
            }
        }
        let hard: Vec<char> = "abc".repeat(2_000).chars().collect();
        let permuted: Vec<char> = hard.iter().rev().copied().collect();
        for deadline in [None, Some(generous), Some(expired)] {
            assert_eq!(
                matched_len(&hard, &permuted, deadline),
                capture_m(&hard, &permuted, deadline),
                "hard pair deadline={deadline:?}"
            );
        }
    }

    // --- grounding_coverage: the recall twin's unit pins ----------------

    #[test]
    fn coverage_of_identical_operands_is_one() {
        for s in [
            "The quick brown fox jumps over the lazy dog.",
            "café über naïve 速い茶色の狐",
            "a",
            "一 二 三 四 五",
        ] {
            let got = grounding_coverage(s, s);
            assert!((got - 1.0).abs() < 1e-12, "{s:?}: {got}");
        }
    }

    #[test]
    fn coverage_of_the_empty_and_token_free_conventions_is_zero() {
        // The pinned degeneracies: no source tokens, no text tokens, or
        // either operand empty: no coverage to measure, 0.0.
        for (s, t) in [
            ("", ""),
            ("", "text"),
            ("source", ""),
            ("!!!", "text"),
            ("source", "!!!"),
            ("   ", "   "),
        ] {
            assert_eq!(grounding_coverage(s, t), 0.0, "s={s:?} t={t:?}");
        }
    }

    #[test]
    fn coverage_of_disjoint_operands_is_zero() {
        assert_eq!(
            grounding_coverage("alpha bravo charlie", "xray yankee zulu"),
            0.0
        );
    }

    #[test]
    fn coverage_matches_a_hand_computed_rouge_w_recall() {
        // Oracle check: source [a, b, c, d] vs text [a, b]: one contiguous
        // run of 2, wlcs = f(2) = 2^1.2; R = f^-1(wlcs / f(4)).
        let got = grounding_coverage("a b c d", "a b");
        let f = |k: f64| k.powf(1.2);
        let finv = |x: f64| x.powf(1.0 / 1.2);
        let want = finv(f(2.0) / f(4.0));
        assert!((got - want).abs() < 1e-12, "{got} vs {want}");
        assert!(got > 0.0 && got < 1.0);
    }

    #[test]
    fn coverage_prefers_the_contiguous_quote() {
        // The utilization bias, pinned: a text quoting the source's passage
        // contiguously covers more than one scattering the same tokens
        // through filler, at equal token counts.
        let source = "alpha bravo charlie delta echo foxtrot golf hotel";
        let contiguous = "alpha bravo charlie delta";
        let scattered = "alpha x bravo y charlie z delta";
        assert!(
            grounding_coverage(source, contiguous) > grounding_coverage(source, scattered),
            "contiguous {contiguous:?} must outrank scattered"
        );
    }

    #[test]
    fn coverage_is_monotone_in_the_text() {
        // Adding source material to the text never lowers coverage (the
        // weighted LCS is monotone in the candidate stream).
        let source = "alpha bravo charlie delta echo foxtrot golf hotel";
        let more = "alpha bravo charlie delta echo foxtrot";
        let less = "alpha bravo charlie";
        assert!(
            grounding_coverage(source, more) >= grounding_coverage(source, less),
            "a superset text must not score lower"
        );
    }

    #[test]
    fn coverage_folds_case_and_canonicalizes() {
        assert!((grounding_coverage("The café", "the CAFE\u{0301}") - 1.0).abs() < 1e-12);
        assert!((grounding_coverage("CAFÉ story", "café story") - 1.0).abs() < 1e-12);
    }

    #[test]
    fn coverage_spans_scripts_at_the_tokenizer_granularity() {
        // CJK tokenizes per character (the grounding refinement), so an
        // unspaced CJK quote covers; a partial Katakana run partially
        // covers; the score stays in the unit interval through mixing.
        assert!((grounding_coverage("重要な情報です。", "重要な情報です。") - 1.0).abs() < 1e-12);
        let partial = grounding_coverage("重要な情報です。", "重要な");
        assert!(partial > 0.0 && partial < 1.0);
        assert_eq!(grounding_coverage("重要な情報です。", "全く無関係"), 0.0);
    }

    #[test]
    fn coverage_stays_in_the_unit_interval_under_hostile_shapes() {
        // Adversarial pairs: repetitive, one-giant-token, mixed-script;
        // every score in [0, 1], determinism included.
        let hostile: Vec<(String, String)> = vec![
            ("word ".repeat(5_000), "word ".repeat(2_500)),
            ("a".repeat(4_000), "a".repeat(4_000)),
            ("word ".repeat(5_000), "a".repeat(4_000)),
            ("café café café café".to_string(), "café café".to_string()),
        ];
        for (s, t) in hostile {
            let a = grounding_coverage(&s, &t);
            let b = grounding_coverage(&s, &t);
            assert!((0.0..=1.0).contains(&a), "{a}");
            assert_eq!(a, b);
        }
    }

    #[test]
    fn coverage_the_token_cap_bounds_both_operands() {
        // The bounded-scan discipline: at most the first MAX_TEXT_TOKENS
        // tokens of each operand are measured, and the denominator is the
        // SOURCE tokens actually scanned; a source past the cap paired
        // with its own leading window still covers fully.
        let unit = "word ";
        let source: String = unit.repeat(30_000);
        let text: String = unit.repeat(30_000);
        assert!((grounding_coverage(&source, &text) - 1.0).abs() < 1e-12);
        // And the denominator is the cap, not the raw token count: coverage
        // of the whole source by a text covering ALL scanned tokens is 1.0
        // even though the raw source holds 30k tokens.
        let s_norms = crate::grounding_impl::normalized_tokens(&source);
        assert_eq!(s_norms.len(), crate::grounding_impl::MAX_TEXT_TOKENS);
    }
}

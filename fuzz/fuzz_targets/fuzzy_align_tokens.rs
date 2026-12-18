//! The semi-global token-alignment core (`fuzzy_align_impl::fuzzy_align_tokens`)
//! never panics on arbitrary token sequences or config values, and every
//! alignment it returns upholds the span, score, and operation contracts:
//!
//! - Totality over empty and degenerate sequences, thresholds, `min_score`,
//!   `include_ops`, and `deadline_ms` (including the invalid spellings the
//!   config must refuse rather than panic on).
//! - A returned alignment's span satisfies `0 <= start <= end <=
//!   haystack.len()` and `end - start <= 2 * query.len()`; its score is in
//!   `(0.0, 1.0]`.
//! - The operation list consumes the whole query and the selected span
//!   exactly once (strictly increasing indexes, each op carrying exactly the
//!   indexes its kind consumes, match ops at zero cost), and the op-cost sum
//!   equals the Stage 1 `cost_ppm`.
//! - The `include_ops = false` and `include_ops = true` spellings agree on
//!   `(start, end, cost_ppm, score)`: both lanes run on every input.
//!
//! One fuzz unit is UTF-8 text, a grammar that keeps curated seeds readable:
//!
//! ```text
//! <token_threshold> <min_score> <deadline_ms|none>
//! <query token>
//! ...
//! --
//! <haystack token>
//! ...
//! ```
//!
//! One token per line, so tokens may contain any character except a newline
//! (an empty line is the empty token). Unparseable units are skipped whole,
//! the same shape the other text-grammar targets use. Sizes are capped per
//! token (128 characters: both the `<= 64`-char Myers path and the `>
//! 64`-char banded DP path) and per sequence, so an iteration stays fast. The seed grammar and every committed seed are
//! re-verified at fuzzer startup, so a drifted seed fails loudly instead of
//! silently leaving a short CI pass on the easy paths only.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::fuzzy_align_impl::{
    AlignConfig, AlignmentOpKind, FuzzyAlignError, TokenAlignment, TokenAlignmentOp,
    fuzzy_align_tokens,
};

/// Per-token character cap: past 64 characters the substitution cost leaves
/// the Myers bit-vector path for the banded DP, and both paths must run.
const MAX_TOKEN_CHARS: usize = 128;

/// Per-sequence token caps: the Stage 1 sweep is O(m * n) cells in the worst
/// case, and a fuzz iteration should stay in the microsecond-to-millisecond
/// range these bounds give.
const MAX_QUERY_TOKENS: usize = 64;
const MAX_HAYSTACK_TOKENS: usize = 128;

/// The line separating the query tokens from the haystack tokens.
const SEPARATOR: &str = "--";

fuzz_target!(init: verify_committed_seeds(), |data: &[u8]| {
    fuzz_one(data);
});

/// One parsed fuzz unit: the config values plus both token sequences.
struct FuzzCase {
    token_threshold: f64,
    min_score: f64,
    deadline_ms: Option<f64>,
    query: Vec<String>,
    haystack: Vec<String>,
}

impl FuzzCase {
    /// `AlignConfig` is `#[non_exhaustive]`, so the fuzz config is built off
    /// `default()` with the fuzzed fields set.
    fn config(&self, include_ops: bool, deadline_ms: Option<f64>) -> AlignConfig {
        let mut config = AlignConfig::default();
        config.token_threshold = self.token_threshold;
        config.min_score = self.min_score;
        config.include_ops = include_ops;
        config.deadline_ms = deadline_ms;
        config
    }
}

/// Parses one fuzz unit, or `None` for anything the grammar cannot read
/// (non-UTF-8 bytes, a malformed config line). Nothing here panics.
fn parse_input(data: &[u8]) -> Option<FuzzCase> {
    let text = std::str::from_utf8(data).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = text.split('\n');

    let mut config = lines.next()?.split_whitespace();
    let token_threshold = config.next()?.parse::<f64>().ok()?;
    let min_score = config.next()?.parse::<f64>().ok()?;
    let deadline_ms = match config.next()? {
        "none" => None,
        raw => Some(raw.parse::<f64>().ok()?),
    };
    if config.next().is_some() {
        return None;
    }

    let mut query = Vec::new();
    let mut haystack = Vec::new();
    let mut in_haystack = false;
    for line in lines {
        if line == SEPARATOR {
            // A second separator is a malformed unit, not a token.
            if in_haystack {
                return None;
            }
            in_haystack = true;
            continue;
        }
        let tokens = if in_haystack {
            &mut haystack
        } else {
            &mut query
        };
        let cap = if in_haystack {
            MAX_HAYSTACK_TOKENS
        } else {
            MAX_QUERY_TOKENS
        };
        if tokens.len() < cap {
            tokens.push(truncate_chars(line, MAX_TOKEN_CHARS).to_owned());
        }
    }

    Some(FuzzCase {
        token_threshold,
        min_score,
        deadline_ms,
        query,
        haystack,
    })
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn run(
    query: &[String],
    haystack: &[String],
    config: &AlignConfig,
) -> Result<Option<TokenAlignment>, FuzzyAlignError> {
    let query_refs: Vec<&str> = query.iter().map(String::as_str).collect();
    let haystack_refs: Vec<&str> = haystack.iter().map(String::as_str).collect();
    fuzzy_align_tokens(&query_refs, &haystack_refs, config)
}

/// A deadline refusal carries the configured budget and never reports
/// completion before it.
fn assert_deadline_error(err: &FuzzyAlignError, deadline_ms: f64) {
    let FuzzyAlignError::DeadlineExceeded(exceeded) = err else {
        panic!("a bounded, valid call must only fail with DeadlineExceeded, got {err:?}");
    };
    assert_eq!(exceeded.deadline_ms, deadline_ms);
    assert!(
        exceeded.elapsed_ms.is_finite() && exceeded.elapsed_ms >= deadline_ms,
        "deadline error elapsed {:.3}ms before its {:.3}ms budget",
        exceeded.elapsed_ms,
        deadline_ms
    );
}

/// One pair of `include_ops` lanes over the same input: the two spellings
/// must agree on the shared fields, every returned alignment must uphold the
/// span/score/operation contracts, and every refusal must be a config
/// validation (identical across the lanes) or a real deadline expiry.
fn check_lane_pair(
    base: Result<Option<TokenAlignment>, FuzzyAlignError>,
    detailed: Result<Option<TokenAlignment>, FuzzyAlignError>,
    query_len: usize,
    haystack_len: usize,
    deadline_ms: Option<f64>,
) {
    match (&base, &detailed) {
        (Ok(base), Ok(detailed)) => {
            assert_same_alignment(base.as_ref(), detailed.as_ref());
            if let Some(alignment) = detailed {
                check_alignment(alignment, query_len, haystack_len);
            }
        }
        (Err(a), Err(b)) => match (a, b) {
            // Each lane starts its own clock, so two deadline refusals may
            // disagree on the measured elapsed time; only the shape is
            // asserted. Every other paired refusal is config validation and
            // must be identical.
            (FuzzyAlignError::DeadlineExceeded(_), FuzzyAlignError::DeadlineExceeded(_)) => {
                let deadline = deadline_ms.expect("a deadline refusal requires a bounded call");
                assert_deadline_error(a, deadline);
                assert_deadline_error(b, deadline);
            }
            _ => assert_eq!(
                a.to_string(),
                b.to_string(),
                "config validation must not depend on include_ops"
            ),
        },
        (Err(err), Ok(_)) | (Ok(_), Err(err)) => {
            let deadline = deadline_ms.expect("the include_ops lanes disagree without a deadline");
            assert_deadline_error(err, deadline);
        }
    }
}

fn fuzz_one(data: &[u8]) {
    let Some(case) = parse_input(data) else {
        return;
    };
    check_case(&case);
}

/// Runs both `include_ops` lanes and asserts the full invariant set: lane
/// parity on the shared fields, span and score bounds, and the operation
/// contract.
fn check_case(case: &FuzzCase) {
    let query_len = case.query.len();
    let haystack_len = case.haystack.len();

    // Unbounded lanes first: the deterministic pair. Both spellings run on
    // every input so the include_ops parity and the operation contract are
    // always checked.
    let base = run(&case.query, &case.haystack, &case.config(false, None));
    let detailed = run(&case.query, &case.haystack, &case.config(true, None));
    check_lane_pair(base, detailed, query_len, haystack_len, None);

    // The bounded pair: each lane starts its own clock, so either may refuse
    // with the deadline error while the other completes; the parity still
    // holds whenever both return.
    if let Some(deadline_ms) = case.deadline_ms {
        let base = run(
            &case.query,
            &case.haystack,
            &case.config(false, Some(deadline_ms)),
        );
        let detailed = run(
            &case.query,
            &case.haystack,
            &case.config(true, Some(deadline_ms)),
        );
        check_lane_pair(base, detailed, query_len, haystack_len, Some(deadline_ms));
    }
}

/// The two `include_ops` spellings must agree exactly on the fields they
/// share (each call computes the score from the same cost, so the equality
/// is exact).
fn assert_same_alignment(base: Option<&TokenAlignment>, detailed: Option<&TokenAlignment>) {
    let (base, detailed) = match (base, detailed) {
        (None, None) => return,
        (Some(base), Some(detailed)) => (base, detailed),
        _ => panic!(
            "the include_ops lanes disagree on whether an alignment exists: {base:?} vs {detailed:?}"
        ),
    };
    assert_eq!(
        (base.start, base.end),
        (detailed.start, detailed.end),
        "the include_ops lanes disagree on the span"
    );
    assert_eq!(
        base.cost_ppm, detailed.cost_ppm,
        "the include_ops lanes disagree on cost_ppm"
    );
    assert_eq!(
        base.score, detailed.score,
        "the include_ops lanes disagree on score"
    );
    assert!(
        base.operations.is_none(),
        "the span-only lane returned operations"
    );
    assert!(
        detailed.operations.is_some(),
        "include_ops = true returned an alignment without operations"
    );
}

/// The span and score contract every returned alignment must satisfy.
fn check_alignment(alignment: &TokenAlignment, query_len: usize, haystack_len: usize) {
    assert!(
        alignment.start <= alignment.end && alignment.end <= haystack_len,
        "span {}..{} outside the {}-token haystack",
        alignment.start,
        alignment.end,
        haystack_len
    );
    assert!(
        alignment.end - alignment.start <= 2 * query_len,
        "span {}..{} is longer than twice the {}-token query",
        alignment.start,
        alignment.end,
        query_len
    );
    assert!(
        0.0 < alignment.score && alignment.score <= 1.0,
        "score {} outside (0.0, 1.0]",
        alignment.score
    );
    let operations = alignment
        .operations
        .as_deref()
        .expect("include_ops = true must return operations");
    check_operations(operations, alignment, query_len);
}

/// The Stage 2 operation contract: the ops consume the whole query and the
/// selected span exactly once, each op carries exactly the indexes its kind
/// consumes, match ops cost nothing, and the op-cost sum is the Stage 1 cost.
fn check_operations(ops: &[TokenAlignmentOp], alignment: &TokenAlignment, query_len: usize) {
    assert!(
        !ops.is_empty(),
        "an alignment's operation list is never empty"
    );
    let mut total_cost_ppm = 0u64;
    let mut consumed_query = 0usize;
    let mut consumed_haystack = 0usize;
    let mut last_query_index = None;
    let mut last_haystack_index = None;
    for op in ops {
        let TokenAlignmentOp {
            kind,
            query_index,
            haystack_index,
            cost_ppm,
            ..
        } = *op;
        match kind {
            AlignmentOpKind::Match | AlignmentOpKind::Substitute => {
                assert!(
                    query_index.is_some() && haystack_index.is_some(),
                    "{kind:?} op must consume both sequences: {op:?}"
                );
            }
            AlignmentOpKind::Delete => {
                assert!(
                    haystack_index.is_none(),
                    "a Delete op consumes no haystack token: {op:?}"
                );
            }
            AlignmentOpKind::Insert => {
                assert!(
                    query_index.is_none(),
                    "an Insert op consumes no query token: {op:?}"
                );
            }
            // `#[non_exhaustive]`: a later kind must fail the op checks
            // loudly (unknown index/cost shape), never slip through.
            _ => panic!("unknown alignment op kind: {op:?}"),
        }
        if let Some(query_index) = query_index {
            assert!(
                query_index < query_len,
                "query index {query_index} outside the {query_len}-token query"
            );
            assert!(
                last_query_index.is_none_or(|last| query_index > last),
                "query indexes must strictly increase: {last_query_index:?} then {query_index}"
            );
            last_query_index = Some(query_index);
            consumed_query += 1;
        }
        if let Some(haystack_index) = haystack_index {
            assert!(
                haystack_index >= alignment.start && haystack_index < alignment.end,
                "haystack index {haystack_index} outside the selected span {}..{}",
                alignment.start,
                alignment.end
            );
            assert!(
                last_haystack_index.is_none_or(|last| haystack_index > last),
                "haystack indexes must strictly increase: {last_haystack_index:?} then {haystack_index}"
            );
            last_haystack_index = Some(haystack_index);
            consumed_haystack += 1;
        }
        if kind == AlignmentOpKind::Match {
            assert_eq!(cost_ppm, 0, "a Match op never costs anything: {op:?}");
        }
        total_cost_ppm = total_cost_ppm
            .checked_add(cost_ppm)
            .expect("the op-cost sum must not overflow");
    }
    assert_eq!(
        consumed_query, query_len,
        "the operations must consume the whole query exactly once"
    );
    assert_eq!(
        consumed_haystack,
        alignment.end - alignment.start,
        "the operations must consume the selected span exactly once"
    );
    assert_eq!(
        total_cost_ppm, alignment.cost_ppm,
        "the Stage 2 op-cost sum must equal the Stage 1 cost_ppm"
    );
}

/// Verify once at fuzzer startup that every committed seed still parses and
/// upholds the invariants through the shared entry point, and that the
/// exact-match seed still hits the fast path it was written for.
fn verify_committed_seeds() {
    let seeds: [(&str, &[u8]); 11] = [
        (
            "exact-match",
            include_bytes!("../seeds/fuzzy_align_tokens/exact-match.txt"),
        ),
        (
            "ocr-typo",
            include_bytes!("../seeds/fuzzy_align_tokens/ocr-typo.txt"),
        ),
        (
            "boundary-mismatch",
            include_bytes!("../seeds/fuzzy_align_tokens/boundary-mismatch.txt"),
        ),
        (
            "unicode-tokens",
            include_bytes!("../seeds/fuzzy_align_tokens/unicode-tokens.txt"),
        ),
        (
            "long-token",
            include_bytes!("../seeds/fuzzy_align_tokens/long-token.txt"),
        ),
        (
            "empty-query",
            include_bytes!("../seeds/fuzzy_align_tokens/empty-query.txt"),
        ),
        (
            "empty-haystack",
            include_bytes!("../seeds/fuzzy_align_tokens/empty-haystack.txt"),
        ),
        (
            "threshold-1.0",
            include_bytes!("../seeds/fuzzy_align_tokens/threshold-1.0.txt"),
        ),
        (
            "min-score-gate",
            include_bytes!("../seeds/fuzzy_align_tokens/min-score-gate.txt"),
        ),
        (
            "deadline-zero",
            include_bytes!("../seeds/fuzzy_align_tokens/deadline-zero.txt"),
        ),
        (
            "nan-config",
            include_bytes!("../seeds/fuzzy_align_tokens/nan-config.txt"),
        ),
    ];
    for (name, bytes) in seeds {
        let case =
            parse_input(bytes).unwrap_or_else(|| panic!("committed seed {name} no longer parses"));
        check_case(&case);
    }

    let exact = parse_input(include_bytes!(
        "../seeds/fuzzy_align_tokens/exact-match.txt"
    ))
    .expect("the exact-match seed parses");
    let plain = exact.config(false, None);
    let query_refs: Vec<&str> = exact.query.iter().map(String::as_str).collect();
    let haystack_refs: Vec<&str> = exact.haystack.iter().map(String::as_str).collect();
    let alignment = fuzzy_align_tokens(&query_refs, &haystack_refs, &plain)
        .expect("the exact-match seed's config is valid")
        .expect("the exact-match seed's haystack contains the query");
    assert_eq!(
        (alignment.start, alignment.end),
        (2, 4),
        "the exact-match seed must hit the leftmost contiguous occurrence"
    );
    assert_eq!(
        (alignment.cost_ppm, alignment.score),
        (0, 1.0),
        "the exact-match seed must be the zero-cost fast path"
    );
}

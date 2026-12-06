//! Character-level fuzzy similarity metrics (`levenshtein`, `jaro`,
//! `jaro_winkler`) never panic on arbitrary Unicode strings and uphold their
//! algebraic, oracle, and deadline contracts:
//!
//! - `levenshtein`: identity (`d(a, a) == 0`), symmetry (`d(a, b) == d(b, a)`),
//!   character-length metric bounds (`|len_a - len_b| <= d <= max(len_a, len_b)`),
//!   triangle inequality (`d(a, c) <= d(a, b) + d(b, c)`), and exact agreement
//!   with an independent Wagner-Fischer dynamic-programming oracle on short
//!   pairs (`<= 48` chars).
//! - `jaro` and `jaro_winkler`: finite scores within `[0.0, 1.0]`, exact
//!   identity (`1.0`, including empty strings), symmetry within `1e-12`, and
//!   Winkler prefix-bonus monotonicity (`jaro_winkler(a, b) + 1e-12 >= jaro(a, b)`).
//! - Deadline smoke: all three functions accept an arbitrary millisecond
//!   budget and either return the unbounded value or `Err(DeadlineExceeded)`
//!   without panicking.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::fuzzy_impl::{jaro, jaro_winkler, levenshtein};

const MAX_CHARS: usize = 256;
const ORACLE_MAX_CHARS: usize = 48;

#[derive(Arbitrary, Debug)]
struct Input {
    a: String,
    b: String,
    c: String,
    deadline_ms: u8,
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Independent Wagner-Fischer DP oracle over Unicode scalar values.
fn wagner_fischer(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    let stride = n + 1;
    let mut dp = vec![0usize; (m + 1) * stride];
    for i in 0..=m {
        dp[i * stride] = i;
    }
    for (j, cell) in dp[..=n].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let sub_cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let del = dp[(i - 1) * stride + j] + 1;
            let ins = dp[i * stride + (j - 1)] + 1;
            let sub = dp[(i - 1) * stride + (j - 1)] + sub_cost;
            dp[i * stride + j] = del.min(ins).min(sub);
        }
    }
    dp[m * stride + n]
}

fuzz_target!(|input: Input| {
    let a = truncate_chars(&input.a, MAX_CHARS);
    let b = truncate_chars(&input.b, MAX_CHARS);
    let c = truncate_chars(&input.c, MAX_CHARS);

    let len_a = a.chars().count();
    let len_b = b.chars().count();

    // Levenshtein invariants (unbounded).
    assert_eq!(
        levenshtein(a, a, None),
        Ok(0),
        "levenshtein identity violated on {a:?}"
    );
    let d_ab = levenshtein(a, b, None).expect("None deadline never expires");
    let d_ba = levenshtein(b, a, None).expect("None deadline never expires");
    assert_eq!(
        d_ab, d_ba,
        "levenshtein symmetry violated on {a:?} vs {b:?}"
    );
    let min_bound = len_a.abs_diff(len_b);
    let max_bound = len_a.max(len_b);
    assert!(
        min_bound <= d_ab && d_ab <= max_bound,
        "levenshtein bounds violated on {a:?} vs {b:?}: {d_ab} not in [{min_bound}, {max_bound}]"
    );
    let d_ac = levenshtein(a, c, None).expect("None deadline never expires");
    let d_bc = levenshtein(b, c, None).expect("None deadline never expires");
    assert!(
        d_ac <= d_ab + d_bc,
        "levenshtein triangle inequality violated: d(a,c)={d_ac} > d(a,b)={d_ab} + d(b,c)={d_bc}"
    );
    if len_a <= ORACLE_MAX_CHARS && len_b <= ORACLE_MAX_CHARS {
        assert_eq!(
            d_ab,
            wagner_fischer(a, b),
            "levenshtein diverged from Wagner-Fischer DP oracle on {a:?} vs {b:?}"
        );
    }

    // Jaro and Jaro-Winkler invariants (unbounded).
    assert_eq!(jaro(a, a, None), Ok(1.0), "jaro identity violated on {a:?}");
    assert_eq!(
        jaro_winkler(a, a, None),
        Ok(1.0),
        "jaro_winkler identity violated on {a:?}"
    );

    let j_ab = jaro(a, b, None).expect("None deadline never expires");
    let j_ba = jaro(b, a, None).expect("None deadline never expires");
    let jw_ab = jaro_winkler(a, b, None).expect("None deadline never expires");
    let jw_ba = jaro_winkler(b, a, None).expect("None deadline never expires");

    for (label, score) in [
        ("jaro(a, b)", j_ab),
        ("jaro(b, a)", j_ba),
        ("jaro_winkler(a, b)", jw_ab),
        ("jaro_winkler(b, a)", jw_ba),
    ] {
        assert!(
            score.is_finite() && (0.0..=1.0).contains(&score),
            "{label} out of [0.0, 1.0]: {score}"
        );
    }
    assert!(
        (j_ab - j_ba).abs() <= 1e-12,
        "jaro symmetry violated: {j_ab} vs {j_ba}"
    );
    assert!(
        (jw_ab - jw_ba).abs() <= 1e-12,
        "jaro_winkler symmetry violated: {jw_ab} vs {jw_ba}"
    );
    assert!(
        jw_ab + 1e-12 >= j_ab,
        "jaro_winkler prefix monotonicity violated: jw={jw_ab} < j={j_ab}"
    );

    // Deadline smoke: must return Ok (matching the unbounded answer) or
    // Err(DeadlineExceeded), never panic.
    let deadline_ms = f64::from(input.deadline_ms);
    let deadline = Some(deadline_ms);
    match levenshtein(a, b, deadline) {
        Ok(d) => assert_eq!(
            d, d_ab,
            "bounded levenshtein diverged from unbounded result"
        ),
        Err(err) => {
            assert_eq!(err.deadline_ms.to_bits(), deadline_ms.to_bits());
            assert!(err.elapsed_ms.is_finite() && err.elapsed_ms >= deadline_ms);
        }
    }
    match jaro(a, b, deadline) {
        Ok(j) => assert!(
            (j - j_ab).abs() <= 1e-12,
            "bounded jaro diverged from unbounded result: {j} vs {j_ab}"
        ),
        Err(err) => {
            assert_eq!(err.deadline_ms.to_bits(), deadline_ms.to_bits());
            assert!(err.elapsed_ms.is_finite() && err.elapsed_ms >= deadline_ms);
        }
    }
    match jaro_winkler(a, b, deadline) {
        Ok(jw) => assert!(
            (jw - jw_ab).abs() <= 1e-12,
            "bounded jaro_winkler diverged from unbounded result: {jw} vs {jw_ab}"
        ),
        Err(err) => {
            assert_eq!(err.deadline_ms.to_bits(), deadline_ms.to_bits());
            assert!(err.elapsed_ms.is_finite() && err.elapsed_ms >= deadline_ms);
        }
    }
});

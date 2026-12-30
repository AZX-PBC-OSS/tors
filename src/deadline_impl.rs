//! Shared wall-clock deadline arithmetic for the crate's `deadline_ms`-bearing
//! primitives.
//!
//! The diff, fuzzy, grounding, and JSON-repair surfaces all enforce their
//! caller-supplied millisecond budgets through this one saturating conversion
//! and elapsed-vs-budget check, so postponing work under a budget behaves the
//! same everywhere and the arithmetic has no dependency of its own.

use std::time::{Duration, Instant};

/// Saturating milliseconds → `Duration`. The pyo3 layer validates
/// positive-and-finite before calling, but an enormous-but-finite budget
/// (e.g. `1e300` ms) overflows `Duration::from_secs_f64` and panics
/// (`cannot convert float seconds to Duration`). Saturation
/// maps any out-of-range value to `Duration::MAX` (unbounded by the heat
/// death of the universe, the only sensible reading of a caller-supplied
/// 1e300 ms budget), which makes the core panic-free for every `f64`. NaN
/// and negative values (reachable only through the pub Rust spelling, whose
/// doc states the positive-finite precondition) saturate the same way
/// rather than panicking.
pub(crate) fn budget_from_ms(ms: f64) -> Duration {
    Duration::try_from_secs_f64(ms / 1000.0).unwrap_or(Duration::MAX)
}

/// The elapsed-vs-budget check shared by every `deadline_ms`-bearing
/// primitive in the crate (`diff_opcodes`, `diff_opcodes_lines`,
/// `is_grounded`'s fuzzy scan, and `json_repair`'s deadline checks): the wall
/// clock against the same saturating budget, `(deadline_ms, elapsed_ms)` on
/// expiry. `None` means either no budget was set (can never expire) or the
/// budget hasn't been exceeded yet. Callers wrap the pair into their own
/// `DeadlineExceeded`-shaped type so each keeps a distinct,
/// function-named `message()`.
pub(crate) fn elapsed_exceeds(started: Instant, deadline_ms: Option<f64>) -> Option<(f64, f64)> {
    let ms = deadline_ms?;
    let elapsed = started.elapsed();
    if elapsed > budget_from_ms(ms) {
        Some((ms, elapsed.as_secs_f64() * 1000.0))
    } else {
        None
    }
}

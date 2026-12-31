#![cfg(feature = "documents")]
//! Deterministic allocation pin for markup-free GFM inline stripping.

use tors::gfm_strip_impl::strip;

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

#[test]
fn markup_free_prose_adds_no_per_line_allocations() {
    // Each fixture repeats whole lines with trailing newlines so the
    // stripped output is byte-identical to the input and the output
    // buffer's preallocated capacity is exact.
    let cases = [
        (
            "ascii",
            "The quick brown fox jumps over the lazy dog (plain prose).",
        ),
        (
            "multibyte",
            "Café naïve résumé: 日本語のテキスト and emoji 😀.",
        ),
    ];
    for (label, line) in cases {
        let small = format!("{line}\n").repeat(32);
        let large = format!("{line}\n").repeat(128);
        for unescape_entities in [false, true] {
            // Warm any lazy one-time setup before the measured windows.
            let _ = strip(&small, unescape_entities);
            let _ = strip(&large, unescape_entities);
            let (small_out, small_stats) = measure_allocations(|| strip(&small, unescape_entities));
            let (large_out, large_stats) = measure_allocations(|| strip(&large, unescape_entities));
            assert_eq!(small_out, small, "{label}: fixture output changed");
            assert_eq!(large_out, large, "{label}: fixture output changed");
            assert!(
                small_stats.calls > 0,
                "{label}: measurement observed no allocations"
            );
            // Markup-free lines need no per-line stage buffers: growing the
            // document from 32 to 128 lines makes the same number of
            // allocation calls, and the only added bytes are the final
            // output copy.
            assert_eq!(
                large_stats.calls, small_stats.calls,
                "{label}: allocation calls grew with line count: \
                 small={small_stats:?} large={large_stats:?}"
            );
            assert_eq!(
                large_stats.bytes - small_stats.bytes,
                large.len() - small.len(),
                "{label}: extra allocation bytes beyond the output copy: \
                 small={small_stats:?} large={large_stats:?}"
            );
        }
    }
}

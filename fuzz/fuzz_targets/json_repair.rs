//! `tors::json_repair` (the json_repair port; see src/json_repair/mod.rs
//! for provenance) never panics on arbitrary strings and never returns a
//! value that is not loadable JSON. The panic surfaces are the repair
//! parser's gap-buffer edits (the duplicate-key split and the empty-object
//! normalization splice both rewrite the input buffer in place), the
//! negative-wrap index arithmetic of `Parser::get`, and the lookahead
//! scans. Err results are fine (strict-mode and depth-cap ValueErrors,
//! deadline aborts); only panics and non-loadable outputs are bugs.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::json_repair::{RepairConfig, Value, dumps, loads_strict, repair};

/// A budget far above any fuzz input's parse time: it exercises the metered
/// code paths (the clock reads, the chunked scan checks) without turning
/// slow inputs into expected aborts.
const GENEROUS_DEADLINE_MS: f64 = 10_000.0;

fuzz_target!(|s: &str| {
    // Default config: the strict fast path for valid JSON, the heuristic
    // engine otherwise. Err is fine; a successful repair must satisfy the
    // output invariant.
    let unbounded = repair(s, &RepairConfig::default());
    if let Ok((value, _)) = &unbounded {
        assert_output_invariant("default", value);
    }

    // The strict parser alone: Err is its whole job, panic is never one.
    let _ = loads_strict(s);

    // skip_json_loads disables the whole-input fast path, forcing the same
    // input through the repair engine's edits and scans: never panics,
    // Err fine, and its output meets the same invariant.
    let engine_only = RepairConfig {
        skip_json_loads: true,
        ..RepairConfig::default()
    };
    if let Ok((value, _)) = repair(s, &engine_only) {
        assert_output_invariant("skip_json_loads", &value);
    }

    // strict=true turns repair heuristics into ValueErrors: Err is the
    // expected outcome for most inputs, but nothing may panic and a value
    // that does come back still meets both invariants.
    let strict = RepairConfig {
        strict: true,
        ..RepairConfig::default()
    };
    if let Ok((value, _)) = repair(s, &strict) {
        assert_output_invariant("strict", &value);
    }

    // A live budget: the metered scans (the strict fast path, the dispatch
    // loop, the number/comment/whitespace runs, the buffer edits, the
    // missing-opening-brace probe) must not panic, and a parse that runs to
    // completion must be the same answer the unbounded call gives.
    let metered = RepairConfig {
        deadline_ms: Some(GENEROUS_DEADLINE_MS),
        ..RepairConfig::default()
    };
    if let (Ok((metered_value, _)), Ok((unmetered_value, _))) = (repair(s, &metered), &unbounded) {
        assert_output_invariant("deadline_ms", &metered_value);
        // Canonical serialization is the value-equivalence contract here:
        // unlike PartialEq, it does not report a correct NaN parse as
        // different from itself, while remaining type- and order-exact.
        assert_eq!(
            dumps(&metered_value, true),
            dumps(unmetered_value, true),
            "a live generous budget changed the answer for {s:?}"
        );
    }
});

/// The output invariant: a successful repair's value must render via
/// `dumps` to "" or to text `loads_strict` accepts (repair's output is
/// always loadable JSON) and must re-dump to the same text. (The empty
/// spelling is the py layer's nothing-recoverable sentinel; `dumps` itself
/// never emits fewer bytes than a quoted empty string, so this arm states
/// the contract, not the serializer's current floor.)
///
/// There is no depth invariant here: the parser's `MAX_NESTING` bounds its
/// own recursion depth, not the returned tree's (a continuation chain nests
/// the value about twice as deep as the parser recursed), so asserting a
/// depth ceiling would encode a false contract.
fn assert_output_invariant(spelling: &str, value: &Value) {
    let rendered = dumps(value, true);
    assert!(
        rendered.is_empty() || loads_strict(&rendered).is_ok(),
        "{spelling}: repair output is not strict-loadable: {rendered}"
    );
    if !rendered.is_empty() {
        // dumps/loads_strict are inverses on repair output: a second pass
        // through the serializer must not move a byte.
        let reparsed = loads_strict(&rendered).expect("just asserted loadable");
        assert_eq!(
            dumps(&reparsed, true),
            rendered,
            "{spelling}: dumps/loads_strict do not round-trip {rendered}"
        );
    }
}

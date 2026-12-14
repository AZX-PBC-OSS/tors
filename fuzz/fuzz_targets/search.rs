//! `find_patterns`/`replace_many`/`replace_many_masked`/
//! `CompiledPatterns::replace_all` never panic on
//! arbitrary non-empty pattern lists and arbitrary text; every reported
//! match really holds its pattern at its reported codepoint span, matches
//! never overlap or regress, and the masked spelling preserves the char
//! count exactly (the invariants the Python gates pin, checked here at
//! raw-byte depth). The bounded overlapping scan is held to the same
//! invariants: it answers the unbounded list at or past the occurrence count
//! and refuses, without a shortened list, below it.

#![no_main]

use std::borrow::Cow;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::search_impl::{
    CompiledPatterns, CompiledPatternsOptions, OverlapError, PatternCaseMatching, PatternMatch,
};

#[derive(Arbitrary, Debug)]
struct Input {
    text: String,
    patterns: Vec<String>,
}

/// The independent splice reference: replace each `find` span with `value`.
/// `replace_all` must be exactly this, under every compiled option set.
fn splice_spans(text: &str, matches: &[PatternMatch], value: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut last = 0usize;
    for m in matches {
        out.extend(&chars[last..m.start]);
        out.push_str(value);
        last = m.end;
    }
    out.extend(&chars[last..]);
    out
}

fuzz_target!(|input: Input| {
    // Empty patterns have no leftmost-longest meaning (the wrapper refuses
    // them); everything else is fair game, including duplicates.
    let patterns: Vec<&str> = input
        .patterns
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    if patterns.is_empty() {
        return;
    }

    let matches = tors::search_impl::find_patterns(&patterns, &input.text)
        .expect("engine limits are unreachable at fuzz sizes");
    let char_len = input.text.chars().count();
    let mut prev_end = 0;
    for m in &matches {
        assert!(m.start >= prev_end, "matches overlap or regress: {m:?}");
        assert!(m.start < m.end, "empty match: {m:?}");
        assert!(m.end <= char_len, "match end past text end: {m:?}");
        assert!(
            m.pattern < patterns.len(),
            "pattern index out of range: {m:?}"
        );
        prev_end = m.end;
    }
    // The span-content check slices the text by codepoint index; cap it so
    // large inputs keep exploring the scan instead of re-verifying one
    // huge reconstruction.
    if input.text.len() < 4096 {
        let chars: Vec<char> = input.text.chars().collect();
        for m in &matches {
            let matched: String = chars[m.start..m.end].iter().collect();
            assert_eq!(
                matched, patterns[m.pattern],
                "match span does not hold its pattern: {m:?}"
            );
        }
    }

    // The replace spellings share the automaton; values rotate the pattern
    // list so key/value length skew is exercised too.
    let replacements: Vec<(&str, &str)> = patterns
        .iter()
        .enumerate()
        .map(|(i, p)| (*p, patterns[(i + 1) % patterns.len()]))
        .collect();
    let _ = tors::search_impl::replace_many(&input.text, &replacements)
        .expect("engine limits are unreachable at fuzz sizes");
    let mask = input.text.chars().next().unwrap_or('*');
    let masked = tors::search_impl::replace_many_masked(&input.text, &replacements, mask)
        .expect("engine limits are unreachable at fuzz sizes");
    assert_eq!(
        masked.chars().count(),
        input.text.chars().count(),
        "masked replace changed the char count"
    );

    // The uniform compiled spelling: one replacement for the whole
    // vocabulary. With the default options it is `replace_many` with a
    // uniform value map; under every topology it is the independent splice
    // of the compiled `find` spans, so the scan and the splice cannot
    // disagree about which spans exist.
    let uniform: &str = patterns[0];
    let uniform_pairs: Vec<(&str, &str)> =
        patterns.iter().map(|pattern| (*pattern, uniform)).collect();
    let default =
        CompiledPatterns::build_with_options(&patterns, CompiledPatternsOptions::default())
            .expect("engine limits are unreachable at fuzz sizes");
    let all = default
        .replace_all(&input.text, uniform)
        .expect("uniform splice must not panic");
    let many = tors::search_impl::replace_many(&input.text, &uniform_pairs)
        .expect("engine limits are unreachable at fuzz sizes");
    assert_eq!(
        all, many,
        "replace_all disagrees with a uniform replace_many: {input:?}"
    );
    assert_eq!(
        matches!(&all, Cow::Borrowed(_)),
        all.as_ref() == input.text.as_str(),
        "replace_all Cow identity disagrees with output equality: {input:?}"
    );

    // The budgeted overlapping scan: a budget at or past the occurrence count
    // is the unbounded answer, and one below refuses rather than reporting a
    // shortened list (or panicking) on an arbitrary input.
    let overlapping = default
        .find_overlapping(&input.text)
        .expect("overlap scan must not panic");
    for budget in [overlapping.len(), usize::MAX] {
        assert_eq!(
            default
                .find_overlapping_bounded(&input.text, budget)
                .expect("a budget at or past the count must answer"),
            overlapping,
            "the bounded overlap scan disagrees with the unbounded answer at {budget}: {input:?}"
        );
    }
    if let Some(below) = overlapping.len().checked_sub(1) {
        match default.find_overlapping_bounded(&input.text, below) {
            Err(OverlapError::MatchLimitExceeded { max_matches }) => {
                assert_eq!(
                    max_matches, below,
                    "the refusal names the budget: {input:?}"
                );
            }
            other => panic!("expected a match-limit refusal at {below}, got {other:?}: {input:?}"),
        }
    }

    let mut ascii_insensitive = CompiledPatternsOptions::default();
    ascii_insensitive.case_matching = PatternCaseMatching::AsciiInsensitive;
    let mut unicode_insensitive = CompiledPatternsOptions::default();
    unicode_insensitive.case_matching = PatternCaseMatching::UnicodeInsensitive;
    let mut word_boundaries = CompiledPatternsOptions::default();
    word_boundaries.word_boundaries = true;
    let configured_option_sets = [ascii_insensitive, unicode_insensitive, word_boundaries];
    // These topologies cost three more automaton builds, so keep them to the
    // small inputs where the fuzzer spends its executions (the same size gate
    // the span-content check above uses).
    if input.text.len() < 4096
        && patterns
            .iter()
            .fold(0usize, |total, pattern| total.saturating_add(pattern.len()))
            < 4096
    {
        for options in configured_option_sets {
            let compiled = CompiledPatterns::build_with_options(&patterns, options)
                .expect("engine limits are unreachable at fuzz sizes");
            let out = compiled
                .replace_all(&input.text, uniform)
                .expect("uniform splice must not panic");
            let expected = splice_spans(&input.text, &compiled.find(&input.text), uniform);
            assert_eq!(
                out, expected,
                "replace_all does not splice find's spans: {options:?} over {input:?}"
            );
            assert_eq!(
                matches!(&out, Cow::Borrowed(_)),
                out.as_ref() == input.text.as_str(),
                "replace_all Cow identity disagrees with output equality: {options:?} over {input:?}"
            );
        }
    }
});

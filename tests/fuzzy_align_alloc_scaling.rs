#![cfg(feature = "full")]
//! Deterministic allocation pins for fuzzy token alignment.

use tors::fuzzy_align_impl::{AlignConfig, fuzzy_align_tokens};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

fn tokens(prefix: char, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("{prefix}{index:05}"))
        .collect()
}

#[test]
fn exact_only_repeated_tokens_do_not_allocate_a_pair_cache() {
    let repeated_query_owned: Vec<String> = tokens('q', 64)
        .into_iter()
        .flat_map(|token| [token.clone(), token])
        .collect();
    let repeated_haystack_owned: Vec<String> = tokens('h', 64)
        .into_iter()
        .flat_map(|token| [token.clone(), token])
        .collect();
    let distinct_query_owned = tokens('q', 128);
    let distinct_haystack_owned = tokens('h', 128);
    let repeated_query: Vec<&str> = repeated_query_owned.iter().map(String::as_str).collect();
    let repeated_haystack: Vec<&str> = repeated_haystack_owned.iter().map(String::as_str).collect();
    let distinct_query: Vec<&str> = distinct_query_owned.iter().map(String::as_str).collect();
    let distinct_haystack: Vec<&str> = distinct_haystack_owned.iter().map(String::as_str).collect();
    let mut config = AlignConfig::default();
    config.token_threshold = 1.0;

    fuzzy_align_tokens(&repeated_query, &repeated_haystack, &config).unwrap();
    fuzzy_align_tokens(&distinct_query, &distinct_haystack, &config).unwrap();
    let (repeated_result, repeated) =
        measure_allocations(|| fuzzy_align_tokens(&repeated_query, &repeated_haystack, &config));
    let (distinct_result, distinct) =
        measure_allocations(|| fuzzy_align_tokens(&distinct_query, &distinct_haystack, &config));
    assert_eq!(repeated_result.unwrap(), None);
    assert_eq!(distinct_result.unwrap(), None);

    // Both inputs have the same token counts. Only the repeated input could
    // profit from a pair cache, which exact-only alignment must never build.
    assert!(
        repeated.bytes <= distinct.bytes + 8 * 1024 && repeated.calls <= distinct.calls + 16,
        "exact-only repetition allocated a dense pair cache: repeated={repeated:?}, distinct={distinct:?}"
    );
}

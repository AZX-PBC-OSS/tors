#![cfg(feature = "retrieval")]
//! Deterministic allocation evidence for the LSH banding and shingle
//! near-duplicate posting stores. A test-only `GlobalAlloc` wrapper counts
//! only allocations made on the calling thread while tracking is enabled, so
//! libtest harness and peer-thread allocations never pollute the measurement.

use tors::lsh_impl::lsh_candidates;
use tors::near_dup_impl::{DedupMethod, dedup_near_dup};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

const LSH_BANDS: usize = 16;
const LSH_ROWS: usize = 4;

fn family_signatures(families: usize, family_size: usize) -> Vec<Vec<u64>> {
    let num_perm = LSH_BANDS * LSH_ROWS;
    let mut signatures = Vec::with_capacity(families * family_size);
    for family in 0..families {
        let base = family as u64 * 1_000;
        for _ in 0..family_size {
            signatures.push((0..num_perm as u64).map(|row| base + row).collect());
        }
    }
    signatures
}

#[test]
fn lsh_candidates_allocation_count_stays_far_below_disjoint_band_keys() {
    let distinct_keys = 2_000 * LSH_BANDS;
    let signatures = family_signatures(2_000, 1);
    let (out, stats) = measure_allocations(|| lsh_candidates(&signatures, LSH_BANDS, LSH_ROWS));
    assert!(out.pairs.is_empty());
    assert!(
        stats.calls.saturating_mul(64) < distinct_keys,
        "disjoint banding allocated {} calls / {} bytes for {distinct_keys} distinct band keys",
        stats.calls,
        stats.bytes
    );

    let half_signatures = family_signatures(1_000, 1);
    let (_, half_stats) =
        measure_allocations(|| lsh_candidates(&half_signatures, LSH_BANDS, LSH_ROWS));
    assert!(
        stats.calls <= half_stats.calls + 8,
        "disjoint banding allocation calls grew with corpus size: half {} calls / {} bytes, full {} calls / {} bytes",
        half_stats.calls,
        half_stats.bytes,
        stats.calls,
        stats.bytes
    );
}

#[test]
fn lsh_candidates_allocation_count_stays_far_below_colliding_band_keys() {
    let families = 500;
    let family_size = 4;
    let distinct_keys = families * LSH_BANDS;
    let signatures = family_signatures(families, family_size);
    let (out, stats) = measure_allocations(|| lsh_candidates(&signatures, LSH_BANDS, LSH_ROWS));
    let expected_pairs: Vec<(usize, usize)> = (0..families)
        .flat_map(|family| {
            let base = family * family_size;
            (0..family_size)
                .flat_map(move |i| (i + 1..family_size).map(move |j| (base + i, base + j)))
        })
        .collect();
    assert_eq!(out.pairs, expected_pairs);
    assert!(
        stats.calls.saturating_mul(64) < distinct_keys,
        "colliding banding allocated {} calls / {} bytes for {distinct_keys} distinct band keys",
        stats.calls,
        stats.bytes
    );
}

fn disjoint_documents(count: usize) -> Vec<String> {
    (0..count)
        .map(|doc| {
            (0..16)
                .map(|token| format!("doc{doc}token{token}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

#[test]
fn shingle_dedup_posting_store_allocation_growth_stays_far_below_added_keys() {
    let documents = 600;
    let corpus = disjoint_documents(documents);
    let expected_groups: Vec<Vec<usize>> = (0..documents).map(|index| vec![index]).collect();
    let kept_all: Vec<usize> = (0..documents).collect();

    let _ = measure_allocations(|| dedup_near_dup(&corpus, 1.0, DedupMethod::Shingle));
    let (high_out, high_stats) =
        measure_allocations(|| dedup_near_dup(&corpus, 1.0, DedupMethod::Shingle));
    let (low_out, low_stats) =
        measure_allocations(|| dedup_near_dup(&corpus, 0.5, DedupMethod::Shingle));

    for (threshold, out) in [(1.0, &high_out), (0.5, &low_out)] {
        assert_eq!(out.kept, kept_all, "threshold {threshold}");
        assert!(out.dropped.is_empty(), "threshold {threshold}");
        assert_eq!(&out.groups, &expected_groups, "threshold {threshold}");
    }
    assert_eq!(high_out, low_out);

    // Each document yields 14 shingles: threshold 1.0 indexes one prefix
    // shingle per kept document, while threshold 0.5 indexes eight, adding
    // seven distinct singleton posting keys per document.
    let added_distinct_keys = documents * 7;
    let added_calls = low_stats.calls.saturating_sub(high_stats.calls);
    assert!(
        added_calls <= 64 && added_calls.saturating_mul(64) < added_distinct_keys,
        "shingle posting store added {added_calls} allocation calls for \
         {added_distinct_keys} distinct keys: high {} calls / {} bytes, low {} calls / {} bytes",
        high_stats.calls,
        high_stats.bytes,
        low_stats.calls,
        low_stats.bytes
    );
}

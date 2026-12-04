//! `chunk_cdc` never panics on arbitrary byte buffers and parameter triples,
//! and every accepted call returns an exact, contiguous, deterministic
//! partition of the input buffer.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    data: Vec<u8>,
    min_size: u16,
    avg_size: u16,
    max_size: u16,
}

fuzz_target!(|input: Input| {
    let min_size = usize::from(input.min_size);
    let avg_size = usize::from(input.avg_size);
    let max_size = usize::from(input.max_size);

    let Ok(spans) = tors::chunk_impl::chunk_cdc(&input.data, min_size, avg_size, max_size) else {
        return;
    };

    if input.data.is_empty() {
        assert!(spans.is_empty());
        return;
    }

    let mut expected_start = 0usize;
    for &(start, end) in &spans {
        assert_eq!(start, expected_start, "chunk_cdc gap or overlap");
        assert!(start < end, "chunk_cdc emitted empty chunk");
        assert!(end <= input.data.len(), "chunk_cdc chunk past input end");
        assert!(end - start <= max_size, "chunk_cdc chunk exceeded max_size");
        expected_start = end;
    }
    assert_eq!(
        expected_start,
        input.data.len(),
        "chunk_cdc did not cover full input"
    );

    let repeat = tors::chunk_impl::chunk_cdc(&input.data, min_size, avg_size, max_size)
        .expect("identical valid params must succeed");
    assert_eq!(spans, repeat, "chunk_cdc must be deterministic");
});

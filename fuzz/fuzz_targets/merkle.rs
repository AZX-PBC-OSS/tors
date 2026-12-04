//! `merkle_root` and `merkle_diff` never panic on arbitrary chunk lists,
//! produce a valid 64-char lowercase hex digest for non-empty lists, and
//! report the exact differing indices between two chunk lists.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    chunks_a: Vec<Vec<u8>>,
    chunks_b: Vec<Vec<u8>>,
}

fuzz_target!(|input: Input| {
    let a: Vec<&[u8]> = input.chunks_a.iter().take(64).map(Vec::as_slice).collect();
    let b: Vec<&[u8]> = input.chunks_b.iter().take(64).map(Vec::as_slice).collect();

    let root_a = tors::merkle_impl::merkle_root(&a);
    match &root_a {
        None => assert!(a.is_empty()),
        Some(hex) => {
            assert!(!a.is_empty());
            assert_eq!(hex.len(), 64);
            assert!(hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        }
    }

    assert!(tors::merkle_impl::merkle_diff(&a, &a).is_empty());

    let diff = tors::merkle_impl::merkle_diff(&a, &b);
    let max_len = a.len().max(b.len());
    let expected: Vec<usize> = (0..max_len).filter(|&i| a.get(i) != b.get(i)).collect();
    assert_eq!(
        diff, expected,
        "merkle_diff disagreed with direct index comparison"
    );

    if diff.is_empty() {
        assert_eq!(root_a, tors::merkle_impl::merkle_root(&b));
    }
});

//! `chunk_quality` never panics on arbitrary text, chunk span pairs, and
//! boundary tolerance `tau`, and always reports finite metrics in `[0.0, 1.0]`.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    text: String,
    raw_spans: Vec<(u16, u16)>,
    tau: u16,
}

fuzz_target!(|input: Input| {
    let char_len = input.text.chars().count();
    let chunks: Vec<(usize, usize)> = input
        .raw_spans
        .into_iter()
        .take(256)
        .map(|(a, b)| {
            let a = usize::from(a).min(char_len);
            let b = usize::from(b).min(char_len);
            if a <= b { (a, b) } else { (b, a) }
        })
        .collect();

    let quality =
        tors::chunk_quality_impl::chunk_quality(&chunks, &input.text, usize::from(input.tau));
    assert!(
        quality.integrity.is_finite() && (0.0..=1.0).contains(&quality.integrity),
        "integrity out of range: {}",
        quality.integrity
    );
    assert!(
        quality.cohesion.is_finite() && (0.0..=1.0).contains(&quality.cohesion),
        "cohesion out of range: {}",
        quality.cohesion
    );
});

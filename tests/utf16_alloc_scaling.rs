#![cfg(feature = "utf16")]
//! Deterministic allocation evidence for the `utf16_impl` decoders. A
//! test-only `GlobalAlloc` wrapper counts only allocations made on the
//! calling thread while tracking is enabled, so libtest harness and
//! peer-thread allocations never pollute the measurement.
//!
//! The pin: the decoders pre-reserve the worst-case UTF-8 bound (at most
//! 3 bytes per consumed 2-byte group, including a replace-mode U+FFFD for
//! the lone-trailing-byte tail), so any multi-kilobyte UTF-16 input, including
//! ASCII, 2- and 3-byte UTF-8 BMP scalars, and astral surrogate pairs,
//! decodes in exactly one heap allocation with zero reallocations, an
//! error-carrying replace decode stays in one allocation, and an empty or
//! BOM-only body (nothing to decode) allocates nothing.

use tors::utf16_impl::{ByteOrder, decode_replace, decode_strict};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

/// Mixed-plane text: 1-byte ASCII, 2-byte (`é`, `Ж`), 3-byte (`中`, `文`)
/// UTF-8 BMP scalars, and a 4-byte astral scalar (`😀`, carried as a UTF-16
/// surrogate pair), repeated into multi-kilobyte territory.
fn mixed_plane_text() -> String {
    let sample = "hi écafé ЖЖ 中文 \u{1f600} ";
    sample.repeat(256)
}

fn utf16_bytes(text: &str, little_endian: bool) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| {
            if little_endian {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            }
        })
        .collect()
}

#[test]
fn mixed_plane_decode_strict_makes_exactly_one_allocation() {
    let text = mixed_plane_text();
    for (byteorder, little_endian) in [(ByteOrder::Little, true), (ByteOrder::Big, false)] {
        let raw = utf16_bytes(&text, little_endian);
        let (result, stats) = measure_allocations(|| decode_strict(&raw, byteorder));
        let (out, _encoding) = result.expect("mixed-plane UTF-16 decodes strictly");
        assert_eq!(out, text);
        assert_eq!(
            stats.calls,
            1,
            "decode_strict({byteorder:?}) reallocated while decoding {} UTF-16 bytes: {} calls / {} bytes",
            raw.len(),
            stats.calls,
            stats.bytes
        );
    }
}

#[test]
fn mixed_plane_decode_replace_makes_exactly_one_allocation() {
    let text = mixed_plane_text();
    for (byteorder, little_endian) in [(ByteOrder::Little, true), (ByteOrder::Big, false)] {
        let raw = utf16_bytes(&text, little_endian);
        let ((out, _encoding), stats) = measure_allocations(|| decode_replace(&raw, byteorder));
        assert_eq!(out, text);
        assert_eq!(
            stats.calls,
            1,
            "decode_replace({byteorder:?}) reallocated while decoding {} UTF-16 bytes: {} calls / {} bytes",
            raw.len(),
            stats.calls,
            stats.bytes
        );
    }
}

#[test]
fn truncated_tail_replace_decode_makes_exactly_one_allocation() {
    // The one error shape whose expansion exceeds 1.5x: a lone trailing byte
    // costs 1 input byte but emits one 3-byte U+FFFD in replace mode, so the
    // reservation carries explicit headroom for it (strict mode stops at the
    // first error and never exceeds 1.5x).
    let text = "\u{4e2d}\u{6587}".repeat(512);
    let mut raw = utf16_bytes(&text, true);
    raw.push(0x68); // dangling trailing byte: 1 input byte, one U+FFFD out
    let ((out, _encoding), stats) = measure_allocations(|| decode_replace(&raw, ByteOrder::Little));
    assert_eq!(out, format!("{text}\u{fffd}"));
    assert_eq!(
        stats.calls,
        1,
        "decode_replace reallocated while replacing a truncated tail: {} calls / {} bytes for {} input bytes",
        stats.calls,
        stats.bytes,
        raw.len()
    );
}

#[test]
fn empty_and_bom_only_decodes_allocate_nothing() {
    let cases: [(&[u8], ByteOrder); 4] = [
        (b"", ByteOrder::Native),
        (b"", ByteOrder::Little),
        (b"\xff\xfe", ByteOrder::Native),
        (b"\xfe\xff", ByteOrder::Native),
    ];
    for (raw, byteorder) in cases {
        let (result, stats) = measure_allocations(|| decode_strict(raw, byteorder));
        let (out, _) = result.expect("empty UTF-16 body decodes strictly");
        assert_eq!(out, "");
        assert_eq!(stats.calls, 0, "decode_strict allocated for empty output");
        let ((out, _), stats) = measure_allocations(|| decode_replace(raw, byteorder));
        assert_eq!(out, "");
        assert_eq!(stats.calls, 0, "decode_replace allocated for empty output");
    }
}

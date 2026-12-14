//! `decode_auto` never panics on arbitrary bytes, and its invariants hold
//! across the whole ladder:
//!
//! - strict and replace resolve the same tier and label, so strict either
//!   returns exactly the replace text or fails with an error span inside the
//!   input for that same label;
//! - valid UTF-8 always takes the UTF-8 tier (the only BOM valid UTF-8 can
//!   start with is the UTF-8 one, which the first tier strips), whatever the
//!   `tld` hint says.

#![no_main]

use libfuzzer_sys::fuzz_target;

/// The fixed tld pool: the real callers' shapes (a hostname tail, the dot
/// spelling, mixed case, empty) — enough to exercise the hint's
/// normalization branches without a second arbitrary input.
const TLDS: [Option<&str>; 5] = [None, Some("com"), Some(".com"), Some("ORG"), Some("")];

fuzz_target!(|data: &[u8]| {
    for tld in TLDS {
        let replaced = tors::encoding_impl::decode_replace(data, tld);
        match tors::encoding_impl::decode_strict(data, tld) {
            Ok(decoded) => {
                assert_eq!(
                    decoded.encoding, replaced.encoding,
                    "tier drift for {tld:?}"
                );
                assert_eq!(decoded.text, replaced.text, "text drift for {tld:?}");
            }
            Err(failure) => {
                assert_eq!(
                    failure.encoding, replaced.encoding,
                    "label drift for {tld:?}"
                );
                assert!(
                    failure.start <= failure.end && failure.end <= data.len(),
                    "span {failure:?} outside {} bytes",
                    data.len()
                );
                assert!(!failure.reason.is_empty());
            }
        }

        if let Some(text) = tors::utf8_impl::as_str(data) {
            let decoded =
                tors::encoding_impl::decode_strict(data, tld).expect("valid UTF-8 cannot fail");
            assert_eq!(decoded.encoding, "UTF-8");
            assert_eq!(decoded.text, text.strip_prefix('\u{feff}').unwrap_or(text));
        }
    }
});

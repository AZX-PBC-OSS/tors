//! `b64_decode` never panics on arbitrary strings, not just valid base64
//! alphabet — including strings containing lone surrogates encoded as
//! Rust `&str` cannot hold, so this is bounded to whatever `arbitrary`
//! produces as a valid `String` (still exercises non-alphabet characters,
//! malformed padding, and adversarial whitespace). Both decode entry points
//! run on every input: the legacy `(s, strict)` spelling and the option-taking
//! twin across both alphabets, strict/lenient, and Required/Optional padding.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::b64_impl::{Alphabet, DecodeOptions, DecodePadding};

#[derive(Arbitrary, Debug)]
struct Input {
    s: String,
    strict: bool,
    urlsafe: bool,
    padding_optional: bool,
}

fuzz_target!(|input: Input| {
    let _ = tors::b64_impl::decode(&input.s, input.strict);
    // `DecodeOptions` is `#[non_exhaustive]`, so it cannot be built with a
    // struct literal from this external crate: start from the default and
    // override each axis.
    let mut options = DecodeOptions::default();
    options.strict = input.strict;
    options.alphabet = if input.urlsafe {
        Alphabet::UrlSafe
    } else {
        Alphabet::Standard
    };
    options.padding = if input.padding_optional {
        DecodePadding::Optional
    } else {
        DecodePadding::Required
    };
    let _ = tors::b64_impl::decode_with_options(&input.s, options);
});

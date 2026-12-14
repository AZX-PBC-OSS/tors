//! `b64_decode` never panics on arbitrary strings, not just valid base64
//! alphabet — including strings containing lone surrogates encoded as
//! Rust `&str` cannot hold, so this is bounded to whatever `arbitrary`
//! produces as a valid `String` (still exercises non-alphabet characters,
//! malformed padding, and adversarial whitespace). Both decode entry points
//! run on every input: the legacy `(s, strict)` spelling and the option-taking
//! twin across both alphabets, strict/lenient, Required/Optional padding, and
//! the strict-padding-bits flag.
//!
//! The strict-padding-bits flag is also differentially checked against the
//! base64 crate, the independent implementation of RFC 4648 §3.5's
//! canonical-trailing-bits rule: for every input the two decode the same
//! contract (strict mode, flag on), they must accept exactly the same strings
//! and produce the same bytes, so a rule that is too lax or too strict fails
//! the campaign. The crate's `*_PAD_INDIFFERENT` engines are deliberately not
//! the oracle for `Optional`: they also tolerate the partial padding
//! (`"AA="`) tors rejects, so the padded-only and unpadded-only engines are
//! tried in turn instead.

#![no_main]

use arbitrary::Arbitrary;
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use tors::b64_impl::{Alphabet, DecodeOptions, DecodePadding};

#[derive(Arbitrary, Debug)]
struct Input {
    s: String,
    strict: bool,
    urlsafe: bool,
    padding_optional: bool,
    strict_padding_bits: bool,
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
    options.strict_padding_bits = input.strict_padding_bits;
    let decoded = tors::b64_impl::decode_with_options(&input.s, options);

    // The crate has no lenient-mode equivalent (tors discards non-alphabet
    // chars), and without the flag tors accepts the non-canonical trailing
    // bits the crate always rejects, so the differential is the strict,
    // flag-on contract only.
    if input.strict && input.strict_padding_bits {
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        let (padded, unpadded) = if input.urlsafe {
            (&URL_SAFE, &URL_SAFE_NO_PAD)
        } else {
            (&STANDARD, &STANDARD_NO_PAD)
        };
        let oracle = if input.padding_optional {
            padded
                .decode(&input.s)
                .or_else(|_| unpadded.decode(&input.s))
        } else {
            padded.decode(&input.s)
        };
        match (decoded, oracle) {
            (Ok(ours), Ok(theirs)) => assert_eq!(
                ours, theirs,
                "b64_decode disagreed with the base64 crate for {:?}",
                input.s
            ),
            (Err(_), Err(_)) => {}
            (ours, theirs) => panic!(
                "b64_decode and the base64 crate disagree on {:?}: tors={ours:?} crate={theirs:?}",
                input.s
            ),
        }
    }
});

//! Standalone Unicode normalization forms (`nfc`, `nfd`, `nfkc`, `nfkd`) and
//! the accent-folding sanitizer (`strip_accents`) never panic, are idempotent,
//! and borrow unchanged already-normalized inputs.

#![no_main]

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    let c = tors::forms_impl::nfc(s);
    let c2 = tors::forms_impl::nfc(c.as_ref());
    assert_eq!(c.as_ref(), c2.as_ref(), "nfc must be idempotent");
    assert!(matches!(c2, Cow::Borrowed(_)), "nfc(nfc(s)) must borrow");

    let d = tors::forms_impl::nfd(s);
    let d2 = tors::forms_impl::nfd(d.as_ref());
    assert_eq!(d.as_ref(), d2.as_ref(), "nfd must be idempotent");
    assert!(matches!(d2, Cow::Borrowed(_)), "nfd(nfd(s)) must borrow");

    let kc = tors::forms_impl::nfkc(s);
    let kc2 = tors::forms_impl::nfkc(kc.as_ref());
    assert_eq!(kc.as_ref(), kc2.as_ref(), "nfkc must be idempotent");
    assert!(matches!(kc2, Cow::Borrowed(_)), "nfkc(nfkc(s)) must borrow");

    let kd = tors::forms_impl::nfkd(s);
    let kd2 = tors::forms_impl::nfkd(kd.as_ref());
    assert_eq!(kd.as_ref(), kd2.as_ref(), "nfkd must be idempotent");
    assert!(matches!(kd2, Cow::Borrowed(_)), "nfkd(nfkd(s)) must borrow");

    // strip_accents: the fold is idempotent and never lies about its own borrow
    // (a second pass over the output must borrow, since the output is
    // already NFC and mark-free).
    let folded = tors::forms_impl::strip_accents(s);
    let folded2 = tors::forms_impl::strip_accents(folded.as_ref());
    assert_eq!(
        folded.as_ref(),
        folded2.as_ref(),
        "strip_accents must be idempotent"
    );
    assert!(
        matches!(folded2, Cow::Borrowed(_)),
        "strip_accents(strip_accents(s)) must borrow"
    );
    // Borrow honesty on unchanged output: the wrapper returns the argument
    // object exactly when the fold changed nothing.
    if folded.as_ref() == s {
        assert!(
            matches!(folded, Cow::Borrowed(_)),
            "unchanged strip_accents must borrow"
        );
    }
    // No surviving combining marks in the decomposition. Stated without the
    // mark table (this crate does not re-export it): the fold of the
    // decomposition of a folded string must be that folded string, which
    // holds exactly when the folded string is NFC and mark-free.
    let decomposed = tors::forms_impl::nfd(folded.as_ref());
    assert_eq!(
        tors::forms_impl::strip_accents(decomposed.as_ref()).as_ref(),
        folded.as_ref(),
        "strip_accents output must have no combining marks in NFD"
    );
    // Form independence: the fold of a string and of its NFC form agree.
    let composed = tors::forms_impl::nfc(s);
    assert_eq!(
        tors::forms_impl::strip_accents(composed.as_ref()).as_ref(),
        folded.as_ref(),
        "strip_accents must depend only on the NFC equivalence class"
    );
});

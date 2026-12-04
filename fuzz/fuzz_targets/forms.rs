//! Standalone Unicode normalization forms (`nfc`, `nfd`, `nfkc`, `nfkd`)
//! never panic, are idempotent, and borrow unchanged already-normalized inputs.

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
});

//! The crate-internal matching-form fold shared by the grounding and
//! near-duplicate surfaces.
//!
//! Both surfaces compare text in one matching form: every Unicode scalar is
//! lowercased independently with the full `char::to_lowercase` mapping, and
//! the result is canonicalized to NFC. Per-scalar lowercasing is deliberate:
//! it differs from contextual `str::to_lowercase` on Greek final sigma.
//! NFC composition makes canonically equivalent spellings such as NFD
//! `cafe\u{301}` and NFC `caf\u{e9}` compare equal. Keeping the fold here
//! gives `grounding_impl` and `near_dup_impl` one byte-for-byte shared policy
//! while both features already depend on `unicode-normalization`.

use unicode_normalization::UnicodeNormalization;

/// Fold `text` into the crate's matching form: each scalar lowercased with
/// `char::to_lowercase`, then canonicalized to NFC.
pub(crate) fn matching_fold(text: &str) -> String {
    let lowered: String = text.chars().flat_map(char::to_lowercase).collect();
    lowered.nfc().collect()
}

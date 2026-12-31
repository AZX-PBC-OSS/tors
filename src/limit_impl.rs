//! The input-limit machinery the declarative redaction engine, its limited
//! key matcher, and the standalone scrubbers share: the overflow policy, the
//! scalar-count input cap, and the replacement budget a fail-closed answer may
//! carry.
//!
//! [`LimitPolicy`] is re-exported through `redactor_impl`, so
//! `tors::redactor_impl::LimitPolicy` stays the one public path.
//!
//! A standalone scrubber compiles no spec, so it has nothing to charge its
//! overflow replacement against: [`MAX_OVERFLOW_REPLACEMENT_BYTES`] is the
//! ceiling for a policy that lives on its own, where `CompiledRedactor` folds
//! the same replacement into its 64 KiB spec budget beside the rules.

use std::borrow::Cow;

use crate::redactor_error::{RedactorError, Result};

/// The most bytes one overflow replacement may carry.
///
/// Every fail-closed scrub answer clones this replacement, so an unbounded one
/// would be an unbounded per-call allocation the caller's own limit was
/// supposed to prevent. The value is the compiled spec's whole budget
/// ([`crate::redactor_error::MAX_SPEC_BYTES`]): a replacement that could not fit
/// a compiled spec cannot be a sane standalone answer either.
pub(crate) const MAX_OVERFLOW_REPLACEMENT_BYTES: usize = crate::redactor_error::MAX_SPEC_BYTES;

/// The largest integer a redaction binding's parser accepts, from a portable
/// spec field or an input cap: `u32::MAX`, so 64-bit hosts and `wasm32` accept
/// exactly the same documents and limits. Narrower per-field semantic caps
/// stay in the engine.
pub const MAX_BINDING_INTEGER: usize = u32::MAX as usize;

/// The spellings [`LimitPolicy`] accepts, in documentation order. Shared by
/// the bindings' refusal messages and the parity tables exported to TypeScript.
pub const LIMIT_POLICY_NAMES: [&str; 2] = ["throw", "redact"];

/// What a scan does when it exceeds a configured limit.
///
/// The two arms are the only reachable states: `Redact` carries its own
/// replacement, so "throw, but with a replacement configured" cannot be
/// built.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LimitPolicy {
    /// Propagate the limit refusal as an error.
    #[default]
    Throw,
    /// Answer fail-closed: scrubs return this replacement and `contains`
    /// answers `true`; span reports still refuse rather than fabricate one.
    Redact(String),
}

/// Refuse an overflow replacement too large to answer with.
///
/// Validation is unconditional, `max_input_chars` or not: a policy the caller
/// cannot afford is a bad argument whether or not this call happens to reach
/// the cap.
pub(crate) fn validate_limit_policy(policy: &LimitPolicy) -> Result<()> {
    let LimitPolicy::Redact(replacement) = policy else {
        return Ok(());
    };
    if replacement.len() > MAX_OVERFLOW_REPLACEMENT_BYTES {
        return Err(RedactorError::new(format!(
            "the overflow replacement exceeds the {MAX_OVERFLOW_REPLACEMENT_BYTES}-byte replacement budget"
        )));
    }
    Ok(())
}

/// Whether `text` holds more Unicode scalar values than `max`.
///
/// Two byte-length shortcuts make the common answers O(1): a UTF-8 scalar is
/// at least one byte (`len <= max` accepts) and at most four
/// (`len > max * 4` rejects), so only the narrow band between them walks the
/// text, and then only as far as its `max + 1`st scalar. Measured in scalar
/// values so the count matches `max_input_chars` on the Python/JS surfaces exactly.
pub(crate) fn over_input_chars(text: &str, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    text.len() > max.saturating_mul(4) || text.chars().nth(max).is_some()
}

/// Refuse `text` past `max_input_chars`, whatever the policy.
///
/// The guard for reports and matched-key lookups: a report or registered key
/// name assembled from a text no scan examined would describe work that never
/// happened, so neither can be answered fail-closed the way a scrub or fire
/// predicate can.
pub(crate) fn refuse_input_over_limit(text: &str, max_input_chars: Option<usize>) -> Result<()> {
    match max_input_chars {
        Some(max) if over_input_chars(text, max) => Err(RedactorError::input_limit_exceeded(max)),
        _ => Ok(()),
    }
}

/// Scrub `text` under a standalone scrubber's input cap.
///
/// The policy is validated first, and the cap is checked before `scrub` runs,
/// so a rule selection that would have matched nothing still enforces it. An
/// input past the cap under [`LimitPolicy::Redact`] answers with the policy's
/// own replacement, owned and never borrowed from the argument: the scrub
/// never examined a byte of that input, so the identity lane cannot claim it.
pub(crate) fn scrub_with_limit<'a>(
    text: &'a str,
    max_input_chars: Option<usize>,
    limit_policy: &LimitPolicy,
    scrub: impl FnOnce(&'a str) -> Cow<'a, str>,
) -> Result<Cow<'a, str>> {
    validate_limit_policy(limit_policy)?;
    let Some(max) = max_input_chars else {
        return Ok(scrub(text));
    };
    if !over_input_chars(text, max) {
        return Ok(scrub(text));
    }
    match limit_policy {
        LimitPolicy::Throw => Err(RedactorError::input_limit_exceeded(max)),
        LimitPolicy::Redact(replacement) => Ok(Cow::Owned(replacement.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub(text: &str, max: Option<usize>, policy: &LimitPolicy) -> Result<String> {
        scrub_with_limit(text, max, policy, Cow::Borrowed).map(Cow::into_owned)
    }

    #[test]
    fn the_cap_counts_scalar_values_and_includes_the_exact_cap() {
        // Three scalars whatever their UTF-8 widths, and the cap is inclusive.
        for text in ["", "abc", "ééé", "日本語", "a\u{1f600}b"] {
            assert!(
                !over_input_chars(text, 3),
                "{text:?} fits a three-scalar cap"
            );
        }
        for text in [
            "abcd",
            "éééé",
            "日本語x",
            "a\u{1f600}bc",
            "\u{10000}\u{10000}\u{10000}\u{10000}",
        ] {
            assert!(over_input_chars(text, 3), "{text:?} is over the cap");
        }
        assert!(!over_input_chars("", 0), "the empty text fits a zero cap");
        assert!(over_input_chars("a", 0), "one scalar is over a zero cap");
    }

    #[test]
    fn a_throwing_policy_refuses_the_refusal_kind_and_message() {
        let error = scrub("abcd", Some(3), &LimitPolicy::Throw).expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
        assert_eq!(
            error.message(),
            "max_input_chars exceeded: more than 3 characters"
        );
    }

    #[test]
    fn a_redacting_policy_answers_owned_and_never_the_argument() {
        // Equal text is the case that must not inherit CompiledRedactor's
        // value-equality borrow: this input was never scanned.
        let text = "***";
        let out = scrub_with_limit(text, Some(2), &LimitPolicy::Redact("***".into()), |_| {
            Cow::Borrowed("")
        })
        .expect("the policy answers");
        assert!(
            matches!(out, Cow::Owned(_)),
            "an oversized input is never borrowed"
        );
        assert_eq!(out, "***");
    }

    #[test]
    fn a_within_cap_input_reaches_the_scrub_and_an_absent_cap_always_does() {
        let policy = LimitPolicy::Redact("***".into());
        assert_eq!(
            scrub("abc", Some(3), &policy).expect("within the cap"),
            "abc"
        );
        assert_eq!(scrub("abc", None, &policy).expect("unbounded"), "abc");
    }

    #[test]
    fn the_policy_is_validated_even_without_a_cap() {
        let oversized = LimitPolicy::Redact("x".repeat(MAX_OVERFLOW_REPLACEMENT_BYTES + 1));
        let error = scrub("abc", None, &oversized).expect_err("the policy is a bad argument");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::Refused
        );
        assert!(error.message().contains("budget"), "{}", error.message());
        let at_budget = LimitPolicy::Redact("x".repeat(MAX_OVERFLOW_REPLACEMENT_BYTES));
        assert_eq!(
            scrub("abc", None, &at_budget).expect("exactly at the budget"),
            "abc"
        );
    }

    #[test]
    fn a_report_guard_refuses_under_every_policy() {
        assert!(refuse_input_over_limit("abc", Some(3)).is_ok());
        assert!(refuse_input_over_limit("abc", None).is_ok());
        let error = refuse_input_over_limit("abcd", Some(3)).expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
    }
}

//! The refusal type shared by the declarative redaction engine and its key
//! matcher, re-exported through `redactor_impl` so
//! `tors::redactor_impl::{RedactorError, RedactorErrorKind}` stays the sole
//! public path.
//!
//! One closed classification plus the message that names the offending spec
//! field: a binding turns the classification into its own error code instead
//! of string-matching the message, so classification does not depend on
//! message wording.

use std::fmt;

use crate::fold_impl;

/// The most literal/spec bytes one compiled redactor may carry (all
/// prefixes, phrases, keys, separators, allowlist entries, literals, per-rule
/// replacement text, and the overflow replacement, summed).
pub const MAX_SPEC_BYTES: usize = 64 * 1024;

/// Why a [`RedactorError`] was refused. The message alone does not say
/// which kind it is, and a binding that string-matched its message would
/// change behaviour silently the first time the wording changed.
///
/// `#[non_exhaustive]` because a new bounded-work refusal is additive: a
/// binding that matched this set exhaustively would otherwise stop compiling
/// on a minor release, or worse, take a fallback branch for a kind it has
/// never seen.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactorErrorKind {
    /// A spec, an argument, or a fold mode was refused.
    Refused,
    /// A scan produced more redactions than the compiled `max_spans` budget.
    SpanLimitExceeded,
    /// A valid `max_chars` was exceeded while folding.
    CharLimitExceeded,
    /// The text is longer than the configured `max_input_chars` budget.
    InputLimitExceeded,
    /// A multi-round scan could neither reach a fixed point inside
    /// `max_rounds` nor stay inside its growth ceiling.
    RoundLimitExceeded,
}

impl RedactorErrorKind {
    /// Stable snake-case classification name for bindings that surface
    /// `RedactorError` alongside a machine-readable `.kind` attribute.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::SpanLimitExceeded => "span_limit_exceeded",
            Self::CharLimitExceeded => "char_limit_exceeded",
            Self::InputLimitExceeded => "input_limit_exceeded",
            Self::RoundLimitExceeded => "round_limit_exceeded",
        }
    }
}

/// A spec or runtime refusal. Both land as `ValueError` on the Python
/// boundary; the message names the offending rule/field so a caller can
/// find the config line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactorError {
    kind: RedactorErrorKind,
    message: String,
}

impl RedactorError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            kind: RedactorErrorKind::Refused,
            message: message.into(),
        }
    }

    pub(crate) fn span_limit_exceeded(max: usize) -> Self {
        Self {
            kind: RedactorErrorKind::SpanLimitExceeded,
            message: format!("max_spans exceeded: more than {max} redactions"),
        }
    }

    /// The refusal for a text past `max_input_chars`. The Python boundary's
    /// pre-borrow guard builds the same one from a `str`'s code-point length,
    /// so both paths report one kind and one message.
    pub(crate) fn input_limit_exceeded(max: usize) -> Self {
        Self {
            kind: RedactorErrorKind::InputLimitExceeded,
            message: format!("max_input_chars exceeded: more than {max} characters"),
        }
    }

    /// The refusal for a text still changing after the compiled `max_rounds`:
    /// the scan could not prove the output reached a fixed point inside its
    /// round budget. Names the rule and stage still firing at the limit without
    /// including matched input bytes.
    pub(crate) fn round_limit_exceeded(rounds: usize, rule: &str, stage: u8) -> Self {
        Self {
            kind: RedactorErrorKind::RoundLimitExceeded,
            message: format!(
                "max_rounds exceeded: still changing after {rounds} rounds (rule {rule:?} in stage {stage})"
            ),
        }
    }

    /// The refusal for a later-round splice that would pass the growth
    /// ceiling `limit`, derived from a `input_bytes`-byte input and a
    /// `round0_bytes`-byte first round. Names the offending rule and stage
    /// without including matched input bytes.
    pub(crate) fn growth_ceiling_exceeded(
        input_bytes: usize,
        round0_bytes: usize,
        limit: usize,
        rule: &str,
        stage: u8,
    ) -> Self {
        Self {
            kind: RedactorErrorKind::RoundLimitExceeded,
            message: format!(
                "max_rounds growth ceiling exceeded: {limit} bytes from a {input_bytes}-byte input and a {round0_bytes}-byte first round (rule {rule:?} in stage {stage})"
            ),
        }
    }

    /// The refusal for a growth ceiling the arithmetic cannot represent, so no
    /// later round may run at all.
    pub(crate) fn growth_ceiling_overflow(input_bytes: usize, round0_bytes: usize) -> Self {
        Self {
            kind: RedactorErrorKind::RoundLimitExceeded,
            message: format!(
                "max_rounds growth ceiling overflowed for a {input_bytes}-byte input and a {round0_bytes}-byte first round"
            ),
        }
    }

    /// Is this one of the engine's bounded-work refusals: the input,
    /// character, span, or round budget?
    /// [`LimitPolicy::Redact`](crate::redactor_impl::LimitPolicy::Redact)
    /// answers exactly these and nothing else: a `Refused`
    /// (`FullstopRequiresNfkc`) is a bad argument, so the fail-closed
    /// fallback must never swallow it.
    pub fn is_limit_exceeded(&self) -> bool {
        matches!(
            self.kind,
            RedactorErrorKind::InputLimitExceeded
                | RedactorErrorKind::SpanLimitExceeded
                | RedactorErrorKind::CharLimitExceeded
                | RedactorErrorKind::RoundLimitExceeded
        )
    }

    /// A folding refusal, classified so a binding can tell a caller's
    /// exceeded `max_chars` cap from any other argument problem.
    pub(crate) fn from_fold(error: fold_impl::FoldError) -> Self {
        let kind = match error {
            fold_impl::FoldError::MaxCharsExceeded { .. } => RedactorErrorKind::CharLimitExceeded,
            fold_impl::FoldError::FullstopRequiresNfkc => RedactorErrorKind::Refused,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }

    /// The message the Python boundary raises.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Why the engine refused: the classification a binding turns into its
    /// closed error code.
    pub fn kind(&self) -> RedactorErrorKind {
        self.kind
    }
}

impl fmt::Display for RedactorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RedactorError {}

pub(crate) type Result<T> = std::result::Result<T, RedactorError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kinds_report_their_stable_wire_names() {
        for (kind, name) in [
            (RedactorErrorKind::Refused, "refused"),
            (RedactorErrorKind::SpanLimitExceeded, "span_limit_exceeded"),
            (RedactorErrorKind::CharLimitExceeded, "char_limit_exceeded"),
            (
                RedactorErrorKind::InputLimitExceeded,
                "input_limit_exceeded",
            ),
            (
                RedactorErrorKind::RoundLimitExceeded,
                "round_limit_exceeded",
            ),
        ] {
            assert_eq!(kind.as_str(), name, "{kind:?} wire name");
        }
    }

    #[test]
    fn every_round_refusal_is_a_limit_overflow() {
        for error in [
            RedactorError::round_limit_exceeded(2, "double", 0),
            RedactorError::growth_ceiling_exceeded(10, 20, 30, "expand", 1),
            RedactorError::growth_ceiling_overflow(usize::MAX, 0),
        ] {
            assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
            assert!(error.is_limit_exceeded(), "{error} is a limit overflow");
        }
        let error = RedactorError::round_limit_exceeded(3, "expand", 1);
        assert_eq!(
            error.message(),
            "max_rounds exceeded: still changing after 3 rounds (rule \"expand\" in stage 1)"
        );
        let ceiling = RedactorError::growth_ceiling_exceeded(100, 101, 65536, "expand", 2);
        assert_eq!(
            ceiling.message(),
            "max_rounds growth ceiling exceeded: 65536 bytes from a 100-byte input and a 101-byte first round (rule \"expand\" in stage 2)"
        );
    }
}

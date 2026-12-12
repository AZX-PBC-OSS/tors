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

    /// Is this one of the engine's three bounded-work refusals — the input,
    /// character, or span budget?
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
        ] {
            assert_eq!(kind.as_str(), name, "{kind:?} wire name");
        }
    }
}

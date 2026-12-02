//! The one payload a failure crosses into JavaScript as.
//!
//! A JavaScript caller cannot receive a Rust error type across the boundary, so
//! every failure is a [`CoreError`], serialized as
//! `{"code":"...","message":"..."}` and thrown as a string; the TypeScript
//! layer parses it back into a `TorsError` carrying the same closed-set `code`.
//! Nothing panics across the boundary: every fallible entry point returns a
//! `Result`.
//!
//! The Rust/WASM code set is closed and shared: this module is the single
//! source of truth for failures emitted by the built-ins and the compiled
//! `Redactor`/`KeyMatcher` surface. The TypeScript layer translates this
//! vocabulary and owns its separate client-side/runtime failure codes.

use serde::Serialize;

/// The closed set of failure codes.
///
/// [`ErrorCode::InvalidSpec`] and [`ErrorCode::SpanLimitExceeded`] are the
/// vocabulary the compiled `Redactor`/`KeyMatcher` handles add to the built-in
/// scrub/fold surface. [`ErrorCode::InvalidRule`] is shared: both surfaces
/// report unknown rule names, and the compiled schema also uses it for unknown
/// named terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// An argument is not the JSON document the function reads.
    InvalidJson,
    /// A rule-spec document is not a valid spec.
    InvalidSpec,
    /// A rule or other closed-vocabulary name the function does not know.
    InvalidRule,
    /// A strip/fold mode name the function does not know.
    InvalidMode,
    /// An argument value is out of range or incoherent: an empty key-family
    /// selection, an invalid or overflowing `max_chars`, or a folded span
    /// coordinate that is empty or out of bounds.
    InvalidArgument,
    /// A redaction ran past the caller's span budget.
    SpanLimitExceeded,
    /// A valid `max_chars` was exceeded while folding.
    CharLimitExceeded,
    /// The binding failed in a way no caller argument explains.
    Internal,
}

impl ErrorCode {
    /// The wire spelling, the same string a `TorsError` carries as its `code`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidJson => "invalid_json",
            ErrorCode::InvalidSpec => "invalid_spec",
            ErrorCode::InvalidRule => "invalid_rule",
            ErrorCode::InvalidMode => "invalid_mode",
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::SpanLimitExceeded => "span_limit_exceeded",
            ErrorCode::CharLimitExceeded => "char_limit_exceeded",
            ErrorCode::Internal => "internal_error",
        }
    }
}

/// A refused call: one closed-set code plus the message that names the argument
/// and the value at fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreError {
    code: ErrorCode,
    message: String,
}

impl CoreError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_json(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidJson, message)
    }

    pub fn invalid_spec(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidSpec, message)
    }

    pub fn invalid_rule(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRule, message)
    }

    pub fn invalid_mode(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidMode, message)
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    pub fn span_limit_exceeded(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::SpanLimitExceeded, message)
    }

    pub fn char_limit_exceeded(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::CharLimitExceeded, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    /// This error as the JSON document a WASM export throws.
    pub fn to_json(&self) -> String {
        #[derive(Serialize)]
        struct Payload<'a> {
            code: &'a str,
            message: &'a str,
        }
        // Serializing two `&str` fields cannot fail. The fallback is still a
        // valid payload rather than an empty string: a caller must never be
        // handed a document it cannot parse as an error.
        serde_json::to_string(&Payload {
            code: self.code.as_str(),
            message: &self.message,
        })
        .unwrap_or_else(|_| {
            r#"{"code":"internal_error","message":"the error payload could not be serialized"}"#
                .to_owned()
        })
    }
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_keeps_its_wire_spelling() {
        let codes = [
            (ErrorCode::InvalidJson, "invalid_json"),
            (ErrorCode::InvalidSpec, "invalid_spec"),
            (ErrorCode::InvalidRule, "invalid_rule"),
            (ErrorCode::InvalidMode, "invalid_mode"),
            (ErrorCode::InvalidArgument, "invalid_argument"),
            (ErrorCode::SpanLimitExceeded, "span_limit_exceeded"),
            (ErrorCode::CharLimitExceeded, "char_limit_exceeded"),
            (ErrorCode::Internal, "internal_error"),
        ];
        for (code, spelling) in codes {
            assert_eq!(code.as_str(), spelling);
        }
    }

    #[test]
    fn payload_is_the_two_key_document() {
        let error = CoreError::invalid_rule("rules_json: unknown log rule \"nope\"");
        assert_eq!(
            error.to_json(),
            r#"{"code":"invalid_rule","message":"rules_json: unknown log rule \"nope\""}"#
        );
    }

    #[test]
    fn message_special_characters_are_json_escaped() {
        let error = CoreError::invalid_argument("line\nbreak\tand \"quotes\"");
        let parsed: serde_json::Value =
            serde_json::from_str(&error.to_json()).expect("payload is valid JSON");
        assert_eq!(parsed["code"], "invalid_argument");
        assert_eq!(parsed["message"], "line\nbreak\tand \"quotes\"");
    }
}

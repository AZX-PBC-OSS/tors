//! Structured failures crossing the WASM boundary.
//!
//! Every fallible entry point returns [`CoreError`], which the WASM shell
//! serializes as `{"code":"...","message":"..."}` and throws as a string for
//! the TypeScript layer to rebuild into a `TorsError`. Nothing panics on caller
//! input.

use serde::Serialize;

/// Closed set of failure codes emitted by the Rust/WASM layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// Input is not valid JSON (or not the expected JSON root shape).
    InvalidJson,
    /// Rule or key-matcher spec violates schema or compile-time constraints.
    InvalidSpec,
    /// Unknown rule name or closed-vocabulary term.
    InvalidRule,
    /// Unknown strip or fold mode name.
    InvalidMode,
    /// Argument value is out of range or incoherent.
    InvalidArgument,
    /// Scan exceeded the compiled `max_spans` budget.
    SpanLimitExceeded,
    /// Folded output exceeded a valid `max_chars` cap.
    CharLimitExceeded,
    /// Input is longer than the configured `max_input_chars` budget.
    InputLimitExceeded,
    /// A multi-round scan reached neither a fixed point inside `max_rounds`
    /// nor the growth ceiling a later round may expand to.
    RoundLimitExceeded,
    /// Internal failure not attributable to caller input.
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
            ErrorCode::InputLimitExceeded => "input_limit_exceeded",
            ErrorCode::RoundLimitExceeded => "round_limit_exceeded",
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

    pub fn input_limit_exceeded(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InputLimitExceeded, message)
    }

    pub fn round_limit_exceeded(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::RoundLimitExceeded, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// Serialize as `{"code":"...","message":"..."}` for the WASM boundary.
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
            (ErrorCode::InputLimitExceeded, "input_limit_exceeded"),
            (ErrorCode::RoundLimitExceeded, "round_limit_exceeded"),
            (ErrorCode::Internal, "internal_error"),
        ];
        for (code, spelling) in codes {
            assert_eq!(code.as_str(), spelling);
        }
    }

    #[test]
    fn payload_is_the_two_key_document() {
        let error = CoreError::invalid_rule("rules_json: unknown log rule \"nope\"");
        assert_eq!(error.code(), ErrorCode::InvalidRule);
        assert_eq!(error.message(), "rules_json: unknown log rule \"nope\"");
        assert_eq!(
            error.to_json(),
            r#"{"code":"invalid_rule","message":"rules_json: unknown log rule \"nope\""}"#
        );
    }
}

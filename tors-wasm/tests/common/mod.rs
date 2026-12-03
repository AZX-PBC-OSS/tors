use serde_json::Value;
use tors_wasm::error::{CoreError, ErrorCode};

/// `text.slice(start, end)` in JavaScript's UTF-16 code units.
pub fn js_slice(text: &str, start: usize, end: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    String::from_utf16(&units[start..end]).expect("test spans sit on UTF-16 boundaries")
}

pub fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("the answer is JSON")
}

#[track_caller]
pub fn assert_err<T>(result: Result<T, CoreError>, expected: ErrorCode) {
    let error = result.err().expect("the call must be refused");
    assert_eq!(error.code(), expected, "{}", error.message());
}

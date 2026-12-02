//! WASM binding for `tors-core`'s lean `redaction,utf16` graph: log, secret, and
//! PII scrubbing plus evasion-resistant folding, for a JavaScript or TypeScript
//! caller in Node or Bun.
//!
//! This module is the export surface only. The behaviour lives in [`core`],
//! which is plain Rust and therefore drives the same code on the host target's
//! tests; the module here marshals strings and numbers and turns every failure
//! into the structured payload [`error`] writes — nothing panics across the
//! boundary.
//!
//! Every span these exports report is a UTF-16 code-unit offset, the unit a
//! JavaScript string indexes with, so `text.slice(span.start, span.end)` is
//! exact for ASCII, BMP multibyte, and astral text alike.

pub mod core;
pub mod error;
pub mod offsets;

use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::error::CoreError;

/// The crate version, in lockstep with the npm package's `VERSION`.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// `scrub_log_text`: the exception-text scrub grammar.
///
/// `rules_json` is absent, the bare word `default` or `all`, or a JSON array of
/// rule names.
#[wasm_bindgen]
pub fn scrub_log_text(text: &str, rules_json: Option<String>) -> Result<String, String> {
    core::scrub_log_text(text, rules_json.as_deref()).map_err(|error| error.to_json())
}

/// `scrub_secrets`: vendor secret grammars replaced with correlation tokens.
#[wasm_bindgen]
pub fn scrub_secrets(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
) -> Result<String, String> {
    core::scrub_secrets(text, rules_json.as_deref(), salt.as_deref())
        .map_err(|error| error.to_json())
}

/// `scrub_secrets_report`: the same scrub plus the per-kind counts and the
/// redaction spans.
#[wasm_bindgen]
pub fn scrub_secrets_report_json(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
) -> Result<String, String> {
    core::scrub_secrets_report_json(text, rules_json.as_deref(), salt.as_deref())
        .map_err(|error| error.to_json())
}

/// `scrub_pii`: contact material, credential material, and the opt-in
/// structured identifiers replaced with correlation tokens.
#[wasm_bindgen]
pub fn scrub_pii(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    families_json: Option<String>,
) -> Result<String, String> {
    core::scrub_pii(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        families_json.as_deref(),
    )
    .map_err(|error| error.to_json())
}

/// `scrub_pii_report`: the same scrub plus the per-rule and per-family counts,
/// the skipped families, and the redaction spans.
#[wasm_bindgen]
pub fn scrub_pii_report_json(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    families_json: Option<String>,
) -> Result<String, String> {
    core::scrub_pii_report_json(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        families_json.as_deref(),
    )
    .map_err(|error| error.to_json())
}

/// `has_visible_ink`: does the text hold a scalar that renders as something
/// other than whitespace?
#[wasm_bindgen]
pub fn has_visible_ink(text: &str) -> bool {
    core::has_visible_ink(text)
}

/// `strip_invisible`: delete every scalar the mode's table marks as invisible.
#[wasm_bindgen]
pub fn strip_invisible(text: &str, mode: Option<String>) -> Result<String, String> {
    core::strip_invisible(text, mode.as_deref()).map_err(|error| error.to_json())
}

/// `fold_with_offsets`: fold the text under a table mode and report the offset
/// map back to the source.
///
/// `max_chars` is read as the raw JavaScript value: the core validates it, so a
/// negative, fractional, non-finite, or above-`u32::MAX` limit is
/// `invalid_argument` rather than a silently truncated cap.
#[wasm_bindgen]
pub fn fold_with_offsets_json(
    text: &str,
    mode: Option<String>,
    max_chars: Option<JsValue>,
) -> Result<String, String> {
    let max_chars = number("max_chars", max_chars.as_ref())?;
    let max_chars = core::validate_max_chars(max_chars).map_err(|error| error.to_json())?;
    core::fold_with_offsets_json(text, mode.as_deref(), max_chars).map_err(|error| error.to_json())
}

/// `unfold_spans`: map spans found in a folded result's text back to the
/// original text's coordinates.
#[wasm_bindgen]
pub fn unfold_spans_json(folded_json: &str, spans_json: &str) -> Result<String, String> {
    core::unfold_spans_json(folded_json, spans_json).map_err(|error| error.to_json())
}

/// Read an optional JavaScript number argument, or refuse it in the shared
/// payload shape. `null`/`undefined` mean "absent", the `Option` convention.
fn number(argument: &str, value: Option<&JsValue>) -> Result<Option<f64>, String> {
    match value {
        None => Ok(None),
        Some(value) if value.is_null() || value.is_undefined() => Ok(None),
        Some(value) => value.as_f64().map(Some).ok_or_else(|| {
            // Debug-formatting an arbitrary JS value can execute user code or
            // recurse forever on a cyclic array, replacing this structured
            // refusal with an untyped JS exception.
            CoreError::invalid_argument(format!("{argument} must be a number")).to_json()
        }),
    }
}

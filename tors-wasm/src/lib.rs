//! WASM export shell over `tors-core`'s `redaction,fold,utf16` graph.
//!
//! All behaviour lives in [`core`] and [`compiled`] (plain Rust, tested on the
//! host target); this module only marshals JS arguments and serializes
//! [`CoreError`] failures via [`error`]. Spans are UTF-16 code-unit offsets
//! (see [`offsets`]).

pub mod compiled;
pub mod core;
pub mod error;
pub mod offsets;

use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::error::CoreError;

fn js<T>(result: Result<T, CoreError>) -> Result<T, String> {
    result.map_err(|error| error.to_json())
}

fn parse_max_chars(value: Option<&JsValue>) -> Result<Option<usize>, CoreError> {
    let raw = match value {
        None => None,
        Some(value) if value.is_null() || value.is_undefined() => None,
        Some(value) => Some(value.as_f64().ok_or_else(|| {
            // Avoid Debug-formatting an arbitrary JS value, which could run
            // user code or recurse on a cyclic value.
            CoreError::invalid_argument("max_chars must be a number")
        })?),
    };
    core::validate_max_chars(raw)
}

/// The export takes `JsValue` rather than `Option<JsValue>`: the latter erases
/// explicit `null` to `None` before this validator can reject it.
fn parse_fold_fullstop(value: &JsValue) -> Result<Option<bool>, CoreError> {
    if value.is_undefined() {
        return Ok(None);
    }
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| CoreError::invalid_argument("fold_fullstop must be a boolean"))
}

/// Crate version, kept in lockstep with the npm package's `VERSION`.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Forward to [`core::scrub_log_text`].
#[wasm_bindgen]
pub fn scrub_log_text(text: &str, rules_json: Option<String>) -> Result<String, String> {
    js(core::scrub_log_text(text, rules_json.as_deref()))
}

/// Forward to [`core::scrub_secrets`].
#[wasm_bindgen]
pub fn scrub_secrets(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
) -> Result<String, String> {
    js(core::scrub_secrets(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
    ))
}

/// Forward to [`core::scrub_secrets_report_json`].
#[wasm_bindgen]
pub fn scrub_secrets_report_json(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
) -> Result<String, String> {
    js(core::scrub_secrets_report_json(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
    ))
}

/// Forward to [`core::scrub_pii`].
#[wasm_bindgen]
pub fn scrub_pii(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    families_json: Option<String>,
) -> Result<String, String> {
    js(core::scrub_pii(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        families_json.as_deref(),
    ))
}

/// Forward to [`core::scrub_pii_report_json`].
#[wasm_bindgen]
pub fn scrub_pii_report_json(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    families_json: Option<String>,
) -> Result<String, String> {
    js(core::scrub_pii_report_json(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        families_json.as_deref(),
    ))
}

/// Forward to [`core::has_visible_ink`].
#[wasm_bindgen]
pub fn has_visible_ink(text: &str) -> bool {
    core::has_visible_ink(text)
}

/// Forward to [`core::strip_invisible`].
#[wasm_bindgen]
pub fn strip_invisible(text: &str, mode: Option<String>) -> Result<String, String> {
    js(core::strip_invisible(text, mode.as_deref()))
}

/// Forward to [`core::strip_controls`].
#[wasm_bindgen]
pub fn strip_controls(text: &str, mode: Option<String>) -> Result<String, String> {
    js(core::strip_controls(text, mode.as_deref()))
}

/// Forward to [`core::fold_with_offsets_json`], validating `max_chars` as a raw
/// JS number and `fold_fullstop` as a raw JS boolean.
#[wasm_bindgen]
pub fn fold_with_offsets_json(
    text: &str,
    mode: Option<String>,
    max_chars: Option<JsValue>,
    fold_fullstop: JsValue,
) -> Result<String, String> {
    let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
    let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
    js(core::fold_with_offsets_json(
        text,
        mode.as_deref(),
        fold_fullstop,
        max_chars,
    ))
}

/// Forward to [`core::unfold_spans_json`].
#[wasm_bindgen]
pub fn unfold_spans_json(folded_json: &str, spans_json: &str) -> Result<String, String> {
    js(core::unfold_spans_json(folded_json, spans_json))
}

/// Immutable compiled redactor handle wrapping [`compiled::Redactor`].
#[wasm_bindgen]
pub struct WasmRedactor {
    inner: compiled::Redactor,
}

#[wasm_bindgen]
impl WasmRedactor {
    /// Compile a redactor from JSON (`compiled::Redactor::from_json`).
    pub fn from_json(spec_json: &str) -> Result<WasmRedactor, String> {
        js(compiled::Redactor::from_json(spec_json).map(|inner| WasmRedactor { inner }))
    }

    /// Forward to [`compiled::Redactor::scrub`].
    pub fn scrub(&self, text: &str) -> Result<String, String> {
        js(self.inner.scrub(text))
    }

    /// Forward to [`compiled::Redactor::scrub_report_json`].
    pub fn scrub_report_json(&self, text: &str) -> Result<String, String> {
        js(self.inner.scrub_report_json(text))
    }

    /// Forward to [`compiled::Redactor::find_spans_json`].
    pub fn find_spans_json(&self, text: &str, resolve_overlaps: bool) -> Result<String, String> {
        js(self.inner.find_spans_json(text, resolve_overlaps))
    }

    /// Forward to [`compiled::Redactor::contains`].
    pub fn contains(&self, text: &str) -> bool {
        self.inner.contains(text)
    }

    /// Forward to [`compiled::Redactor::scrub_folded`], validating `max_chars`
    /// as a raw JS number and `fold_fullstop` as a raw JS boolean.
    pub fn scrub_folded(
        &self,
        text: &str,
        mode: Option<String>,
        max_chars: Option<JsValue>,
        fold_fullstop: JsValue,
    ) -> Result<String, String> {
        let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
        let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
        js(self
            .inner
            .scrub_folded(text, mode.as_deref(), fold_fullstop, max_chars))
    }

    /// Forward to [`compiled::Redactor::contains_folded`], validating `max_chars`
    /// as a raw JS number and `fold_fullstop` as a raw JS boolean.
    pub fn contains_folded(
        &self,
        text: &str,
        mode: Option<String>,
        max_chars: Option<JsValue>,
        fold_fullstop: JsValue,
    ) -> Result<bool, String> {
        let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
        let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
        js(self
            .inner
            .contains_folded(text, mode.as_deref(), fold_fullstop, max_chars))
    }
}

/// Immutable compiled key-matcher handle wrapping [`compiled::KeyMatcher`].
#[wasm_bindgen]
pub struct WasmKeyMatcher {
    inner: compiled::KeyMatcher,
}

#[wasm_bindgen]
impl WasmKeyMatcher {
    /// Compile a key matcher from JSON (`compiled::KeyMatcher::from_json`).
    pub fn from_json(spec_json: &str) -> Result<WasmKeyMatcher, String> {
        js(compiled::KeyMatcher::from_json(spec_json).map(|inner| WasmKeyMatcher { inner }))
    }

    /// Forward to [`compiled::KeyMatcher::is_sensitive`].
    pub fn is_sensitive(&self, key: &str) -> bool {
        self.inner.is_sensitive(key)
    }

    /// Forward to [`compiled::KeyMatcher::matching_key`].
    pub fn matching_key(&self, key: &str) -> Option<String> {
        self.inner.matching_key(key)
    }
}

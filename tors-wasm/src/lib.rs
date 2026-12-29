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

/// The scrubbers' raw `max_input_chars`: `null`/`undefined` are "unbounded",
/// and every other non-number is refused rather than coerced. Semantic numeric
/// validation stays in the core, after rule/family parsing, so the shell cannot
/// reorder a bad cap ahead of a bad rule selection.
fn parse_max_input_chars(value: Option<&JsValue>) -> Result<Option<f64>, CoreError> {
    match value {
        None => Ok(None),
        Some(value) if value.is_null() || value.is_undefined() => Ok(None),
        Some(value) => value
            .as_f64()
            .map(Some)
            .ok_or_else(|| CoreError::invalid_argument("max_input_chars must be a number")),
    }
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

/// A required raw JS boolean option: the package passes `false` for every stage
/// it did not ask for, and wasm-bindgen's coercion of any other value is
/// refused rather than accepted as truthy.
fn parse_flag(value: &JsValue, name: &str) -> Result<bool, CoreError> {
    value
        .as_bool()
        .ok_or_else(|| CoreError::invalid_argument(format!("{name} must be a boolean")))
}

/// The core's printability mask from the JS boundary's scalar indices.
///
/// The package passes the scalar indices of the lone surrogates it neutralized
/// (`undefined` for well-formed text, the overwhelmingly common case), so a
/// surrogate-free call allocates nothing and a masked call allocates once.
fn printability_mask(mask: Option<Vec<u32>>) -> Vec<usize> {
    mask.map_or_else(Vec::new, |indices| {
        // wasm32's `usize` is `u32`, so the cast is the identity there and a
        // widening on a 64-bit host.
        indices.into_iter().map(|index| index as usize).collect()
    })
}

/// Crate version, kept in lockstep with the npm package's `VERSION`.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Forward to `core::auth_header_schemes_json`.
///
/// Internal parity hook, not part of the package's typed surface: the JavaScript
/// suite reaches it through the compiled module directly and compares it against
/// the package's `AUTH_HEADER_SCHEMES` constant.
#[wasm_bindgen]
pub fn auth_header_schemes_json() -> Result<String, String> {
    js(core::auth_header_schemes_json())
}

/// Forward to `core::log_rules_all_json`.
///
/// Internal parity hook, not part of the package's typed surface: the JavaScript
/// suite reaches it through the compiled module directly and compares it against
/// the package's `LOG_RULES_ALL` constant.
#[wasm_bindgen]
pub fn log_rules_all_json() -> Result<String, String> {
    js(core::log_rules_all_json())
}

/// Forward to [`core::scrub_log_text`].
#[wasm_bindgen]
pub fn scrub_log_text(text: &str, rules_json: Option<String>) -> Result<String, String> {
    js(core::scrub_log_text(text, rules_json.as_deref()))
}

/// Forward to [`core::scrub_log_text_with_limit`], extracting `max_input_chars`
/// as a raw JS number for the core to validate after the rule selection.
#[wasm_bindgen]
pub fn scrub_log_text_with_limit(
    text: &str,
    rules_json: Option<String>,
    max_input_chars: Option<JsValue>,
    on_limit_exceeded: Option<String>,
    overflow_replacement: Option<String>,
) -> Result<String, String> {
    let max_input_chars = js(parse_max_input_chars(max_input_chars.as_ref()))?;
    js(core::scrub_log_text_with_limit(
        text,
        rules_json.as_deref(),
        max_input_chars,
        on_limit_exceeded.as_deref(),
        overflow_replacement.as_deref(),
    ))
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

/// Forward to [`core::scrub_secrets_with_limit`], extracting `max_input_chars`
/// as a raw JS number for the core to validate after the rule selection.
#[wasm_bindgen]
pub fn scrub_secrets_with_limit(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    max_input_chars: Option<JsValue>,
    on_limit_exceeded: Option<String>,
    overflow_replacement: Option<String>,
) -> Result<String, String> {
    let max_input_chars = js(parse_max_input_chars(max_input_chars.as_ref()))?;
    js(core::scrub_secrets_with_limit(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        max_input_chars,
        on_limit_exceeded.as_deref(),
        overflow_replacement.as_deref(),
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

/// Forward to [`core::scrub_secrets_report_with_limit`].
#[wasm_bindgen]
pub fn scrub_secrets_report_with_limit(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    max_input_chars: Option<JsValue>,
) -> Result<String, String> {
    let max_input_chars = js(parse_max_input_chars(max_input_chars.as_ref()))?;
    js(core::scrub_secrets_report_with_limit(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        max_input_chars,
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

/// Forward to [`core::scrub_pii_with_limit`], extracting `max_input_chars` as
/// a raw JS number for the core to validate after rules and families.
#[wasm_bindgen]
pub fn scrub_pii_with_limit(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    families_json: Option<String>,
    max_input_chars: Option<JsValue>,
    on_limit_exceeded: Option<String>,
    overflow_replacement: Option<String>,
) -> Result<String, String> {
    let max_input_chars = js(parse_max_input_chars(max_input_chars.as_ref()))?;
    js(core::scrub_pii_with_limit(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        families_json.as_deref(),
        max_input_chars,
        on_limit_exceeded.as_deref(),
        overflow_replacement.as_deref(),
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

/// Forward to [`core::scrub_pii_report_with_limit`].
#[wasm_bindgen]
pub fn scrub_pii_report_with_limit(
    text: &str,
    rules_json: Option<String>,
    salt: Option<String>,
    families_json: Option<String>,
    max_input_chars: Option<JsValue>,
) -> Result<String, String> {
    let max_input_chars = js(parse_max_input_chars(max_input_chars.as_ref()))?;
    js(core::scrub_pii_report_with_limit(
        text,
        rules_json.as_deref(),
        salt.as_deref(),
        families_json.as_deref(),
        max_input_chars,
    ))
}

/// Forward to [`core::has_visible_ink`]; `mask` marks the neutralized
/// lone-surrogate positions (see `printability_mask`).
#[wasm_bindgen]
pub fn has_visible_ink(text: &str, mask: Option<Vec<u32>>) -> bool {
    core::has_visible_ink(text, &printability_mask(mask))
}

/// Forward to [`core::strip_invisible`].
#[wasm_bindgen]
pub fn strip_invisible(
    text: &str,
    mode: Option<String>,
    mask: Option<Vec<u32>>,
) -> Result<String, String> {
    js(core::strip_invisible(
        text,
        mode.as_deref(),
        &printability_mask(mask),
    ))
}

/// Forward to [`core::strip_controls`].
#[wasm_bindgen]
pub fn strip_controls(
    text: &str,
    mode: Option<String>,
    strip_ansi: bool,
    replacement: Option<String>,
    mask: Option<Vec<u32>>,
) -> Result<String, String> {
    js(core::strip_controls(
        text,
        mode.as_deref(),
        strip_ansi,
        replacement.as_deref(),
        &printability_mask(mask),
    ))
}

/// Forward to [`core::strip_unstorable`]; `mask` marks the neutralized
/// lone-surrogate positions (see `printability_mask`).
#[wasm_bindgen]
pub fn strip_unstorable(text: &str, mask: Option<Vec<u32>>) -> String {
    core::strip_unstorable(text, &printability_mask(mask))
}

/// An owned folded result crossing the boundary as text plus typed origin maps.
///
/// The maps leave the handle as `Uint32Array`s through the `take_*` methods, so
/// each allocation transfers once instead of being cloned by a getter. The
/// TypeScript wrapper releases the handle with `free()` from a `finally`, on
/// both the success and error paths.
#[wasm_bindgen]
pub struct WasmFoldedText {
    inner: core::FoldedText,
}

#[wasm_bindgen]
impl WasmFoldedText {
    /// Take the folded text, leaving the handle empty.
    pub fn take_text(&mut self) -> String {
        std::mem::take(&mut self.inner.text)
    }

    /// The folded text's length in UTF-16 code units.
    pub fn utf16_length(&self) -> u32 {
        self.inner.utf16_length
    }

    /// Take the per-folded-unit origin map, or `undefined` for an identity fold.
    pub fn take_origins(&mut self) -> Option<Vec<u32>> {
        self.inner.origins.take()
    }

    /// Take the optional per-folded-unit origin-end map.
    pub fn take_origin_ends(&mut self) -> Option<Vec<u32>> {
        self.inner.origin_ends.take()
    }
}

/// Forward to [`core::fold_with_offsets`], validating `max_chars` as a raw
/// JS number, `fold_fullstop` as a raw JS boolean, and the three optional
/// stages as raw JS booleans (`wasm-bindgen` would coerce a non-boolean).
// wasm-bindgen exposes only positional parameters, so the package's named
// option object is flattened here; the TypeScript wrapper owns the names.
#[allow(
    clippy::too_many_arguments,
    reason = "wasm-bindgen exposes only positional parameters"
)]
#[wasm_bindgen]
pub fn fold_with_offsets(
    text: &str,
    mode: Option<String>,
    max_chars: Option<JsValue>,
    fold_fullstop: JsValue,
    casefold: JsValue,
    collapse_whitespace: JsValue,
    fold_typographic: JsValue,
    mask: Option<Vec<u32>>,
) -> Result<WasmFoldedText, String> {
    let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
    let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
    let casefold = js(parse_flag(&casefold, "casefold"))?;
    let collapse_whitespace = js(parse_flag(&collapse_whitespace, "collapseWhitespace"))?;
    let fold_typographic = js(parse_flag(&fold_typographic, "foldTypographic"))?;
    js(core::fold_with_offsets(
        text,
        mode.as_deref(),
        fold_fullstop,
        max_chars,
        casefold,
        collapse_whitespace,
        fold_typographic,
        &printability_mask(mask),
    )
    .map(|inner| WasmFoldedText { inner }))
}

/// Validate a folded scan's options without scanning text, in
/// [`core::fold_with_offsets`]'s exact order: `max_chars`, then
/// `fold_fullstop`, then the mode name and the fullstop/mode combination.
///
/// The TypeScript boundary calls this when it refuses an oversized input
/// before copying it into WASM, so an incoherent option still reports itself
/// instead of being hidden behind the input limit.
#[wasm_bindgen]
pub fn validate_fold_options(
    mode: Option<String>,
    max_chars: Option<JsValue>,
    fold_fullstop: JsValue,
) -> Result<(), String> {
    js(parse_max_chars(max_chars.as_ref()))?;
    let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
    js(core::validate_fold_options(mode.as_deref(), fold_fullstop))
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
    pub fn contains(&self, text: &str) -> Result<bool, String> {
        js(self.inner.contains(text))
    }

    /// Forward to [`compiled::Redactor::matched_labels_json`].
    pub fn matched_labels_json(&self, text: &str) -> Result<String, String> {
        js(self.inner.matched_labels_json(text))
    }

    /// Forward to [`compiled::Redactor::matched_labels_folded_json`], validating
    /// `max_chars` as a raw JS number and `fold_fullstop` as a raw JS boolean.
    pub fn matched_labels_folded(
        &self,
        text: &str,
        mode: Option<String>,
        max_chars: Option<JsValue>,
        fold_fullstop: JsValue,
        mask: Option<Vec<u32>>,
    ) -> Result<String, String> {
        let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
        let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
        js(self.inner.matched_labels_folded_json(
            text,
            mode.as_deref(),
            fold_fullstop,
            max_chars,
            &printability_mask(mask),
        ))
    }

    /// Forward to [`compiled::Redactor::max_input_chars`].
    pub fn max_input_chars(&self) -> Option<u32> {
        self.inner.max_input_chars()
    }

    /// Forward to [`compiled::Redactor::overflow_replacement`].
    pub fn overflow_replacement(&self) -> Option<String> {
        self.inner.overflow_replacement()
    }

    /// Forward to [`compiled::Redactor::find_spans_folded_json`], validating
    /// `max_chars` as a raw JS number and `fold_fullstop` as a raw JS boolean.
    pub fn find_spans_folded(
        &self,
        text: &str,
        mode: Option<String>,
        max_chars: Option<JsValue>,
        fold_fullstop: JsValue,
        resolve_overlaps: bool,
        mask: Option<Vec<u32>>,
    ) -> Result<String, String> {
        let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
        let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
        js(self.inner.find_spans_folded_json(
            text,
            mode.as_deref(),
            fold_fullstop,
            max_chars,
            resolve_overlaps,
            &printability_mask(mask),
        ))
    }

    /// Forward to [`compiled::Redactor::scrub_folded`], validating `max_chars`
    /// as a raw JS number and `fold_fullstop` as a raw JS boolean.
    pub fn scrub_folded(
        &self,
        text: &str,
        mode: Option<String>,
        max_chars: Option<JsValue>,
        fold_fullstop: JsValue,
        mask: Option<Vec<u32>>,
    ) -> Result<String, String> {
        let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
        let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
        js(self.inner.scrub_folded(
            text,
            mode.as_deref(),
            fold_fullstop,
            max_chars,
            &printability_mask(mask),
        ))
    }

    /// Forward to [`compiled::Redactor::contains_folded`], validating `max_chars`
    /// as a raw JS number and `fold_fullstop` as a raw JS boolean.
    pub fn contains_folded(
        &self,
        text: &str,
        mode: Option<String>,
        max_chars: Option<JsValue>,
        fold_fullstop: JsValue,
        mask: Option<Vec<u32>>,
    ) -> Result<bool, String> {
        let max_chars = js(parse_max_chars(max_chars.as_ref()))?;
        let fold_fullstop = js(parse_fold_fullstop(&fold_fullstop))?;
        js(self.inner.contains_folded(
            text,
            mode.as_deref(),
            fold_fullstop,
            max_chars,
            &printability_mask(mask),
        ))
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
    pub fn is_sensitive(&self, key: &str) -> Result<bool, String> {
        js(self.inner.is_sensitive(key))
    }

    /// Forward to [`compiled::KeyMatcher::matching_key`].
    pub fn matching_key(&self, key: &str) -> Result<Option<String>, String> {
        js(self.inner.matching_key(key))
    }

    /// Forward to [`compiled::KeyMatcher::max_input_chars`].
    pub fn max_input_chars(&self) -> Option<u32> {
        self.inner.max_input_chars()
    }

    /// Forward to [`compiled::KeyMatcher::on_limit_exceeded`].
    pub fn on_limit_exceeded(&self) -> String {
        self.inner.on_limit_exceeded().to_owned()
    }
}

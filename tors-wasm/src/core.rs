//! The pure-Rust surface of the WASM binding: the nine built-in scrub, fold,
//! and unfold entry points over `tors-core`'s redaction and folding cores.
//!
//! Nothing here touches `wasm_bindgen`: the WASM shell in [`crate`] only
//! marshals strings and numbers, so a host `cargo test` drives this whole
//! module. Every fallible entry point either returns its answer or a
//! [`CoreError`] with a closed-set code; nothing panics on caller input.
//!
//! # Offsets
//!
//! Every span these functions report is a **UTF-16 code-unit** offset, the unit
//! a JavaScript string indexes with, so `text.slice(span.start, span.end)` is
//! exact for ASCII, BMP multibyte, and astral text alike. The conversion lives
//! in [`crate::offsets`].
//!
//! # The fold/unfold wire contract
//!
//! [`fold_with_offsets_json`] writes [`FoldedWire`]: the folded text, its UTF-16
//! code-unit length, and — unless the fold is the identity — one source UTF-16
//! code-unit offset per folded UTF-16 code unit. [`unfold_spans_json`] reads
//! that document back, so it can validate span bounds on identity and
//! non-identity folds alike (the folded length travels with the document rather
//! than being recomputed from an origins list that an identity fold does not
//! have) and map spans found in the folded text back to the original text's
//! UTF-16 coordinates.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use tors::fold_impl::{self, FoldError, Mode, StripMode};
use tors::pii_impl::{self, KeyFamily, PiiRules, SpanKind, StructuredRule};
use tors::scrub_impl::{self, RuleSet};
use tors::secret_impl::{self, SecretKind, SecretRules};

use crate::error::CoreError;
use crate::offsets;

// --- argument parsing ---------------------------------------------------

/// The names a closed-set argument message lists, the `boundary=` convention
/// the pyo3 layer already uses: `('renderless', 'minimal')`.
pub(crate) fn accepted(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse a JSON argument, naming it in the failure so a caller knows which one
/// to fix.
pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(
    argument: &str,
    json: &str,
) -> Result<T, CoreError> {
    serde_json::from_str(json).map_err(|err| CoreError::invalid_json(format!("{argument}: {err}")))
}

/// The failure for a `rules`/`families` argument that is not a JSON array of
/// names.
fn not_names(argument: &str, found: &Value) -> CoreError {
    CoreError::invalid_json(format!(
        "{argument}: expected an array of names, found {found}"
    ))
}

/// Parse the array-of-rule-names spelling the three scrub entry points share.
fn rule_names(argument: &str, json: &str) -> Result<Vec<String>, CoreError> {
    let items = match parse_json::<Value>(argument, json)? {
        Value::Array(items) => items,
        other => return Err(not_names(argument, &other)),
    };
    items
        .into_iter()
        .map(|item| match item {
            Value::String(name) => Ok(name),
            other => Err(not_names(argument, &other)),
        })
        .collect()
}

/// Parse `scrub_log_text`'s `rules_json`: absent (the default set), the bare
/// preset word `default` or `all` (not a JSON string), or a JSON array of rule
/// names.
fn parse_log_rules(rules_json: Option<&str>) -> Result<RuleSet, CoreError> {
    let Some(raw) = rules_json else {
        return Ok(RuleSet::DEFAULT);
    };
    match raw {
        "default" => return Ok(RuleSet::DEFAULT),
        "all" => return Ok(RuleSet::ALL),
        _ => {}
    }
    let mut set = RuleSet::EMPTY;
    for name in rule_names("rules_json", raw)? {
        let rule = match name.as_str() {
            "pg_detail_lines" => RuleSet::PG_DETAIL_LINES,
            "uri_userinfo" => RuleSet::URI_USERINFO,
            "uri_query_creds" => RuleSet::URI_QUERY_CREDS,
            "uri_query_creds_extended" => RuleSet::URI_QUERY_CREDS_EXTENDED,
            "libpq_conninfo_creds" => RuleSet::LIBPQ_CONNINFO_CREDS,
            "secret_tokens" => RuleSet::SECRET_TOKENS,
            "auth_headers" => RuleSet::AUTH_HEADERS,
            "oauth_tokens" => RuleSet::OAUTH_TOKENS,
            "jwt_tokens" => RuleSet::JWT_TOKENS,
            "presigned_url_sigs" => RuleSet::PRESIGNED_URL_SIGS,
            "pem_key_truncated" => RuleSet::PEM_KEY_TRUNCATED,
            other => {
                return Err(CoreError::invalid_rule(format!(
                    "rules_json: unknown log rule {other:?}; expected one of ({})",
                    accepted(&scrub_impl::LOG_RULES_ALL_NAMES)
                )));
            }
        };
        set |= rule;
    }
    Ok(set)
}

/// Parse `scrub_secrets`' `rules_json`: absent (the high-precision default
/// set), the bare preset word `default` or `all` (not a JSON string), or a JSON
/// array of rule names.
fn parse_secret_rules(rules_json: Option<&str>) -> Result<SecretRules, CoreError> {
    let Some(raw) = rules_json else {
        return Ok(SecretRules::DEFAULT);
    };
    match raw {
        "default" => return Ok(SecretRules::DEFAULT),
        "all" => return Ok(SecretRules::ALL),
        _ => {}
    }
    let mut set = SecretRules::EMPTY;
    for name in rule_names("rules_json", raw)? {
        let rule = SecretRules::from_name(&name).ok_or_else(|| {
            CoreError::invalid_rule(format!(
                "rules_json: unknown secret rule {name:?}; expected one of ({})",
                accepted(&secret_impl::SECRET_RULE_NAMES)
            ))
        })?;
        set |= rule;
    }
    Ok(set)
}

/// Parse `scrub_pii`'s `rules_json`: absent (the contact rules plus the keys
/// rule, no structured rule), or a JSON array of rule names. `[]` is the
/// identity, exactly as the Python binding spells it.
fn parse_pii_rules(rules_json: Option<&str>) -> Result<PiiRules, CoreError> {
    let Some(raw) = rules_json else {
        return Ok(PiiRules::BOTH);
    };
    let mut rules = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: pii_impl::KEY_FAMILY_MASK_ALL,
        structured: pii_impl::StructuredRules::NONE,
    };
    for name in rule_names("rules_json", raw)? {
        match name.as_str() {
            "contact_email" => rules.email = true,
            "contact_phone" => rules.phone = true,
            "api_keys" => rules.keys = true,
            other => {
                let rule = StructuredRule::ALL
                    .iter()
                    .find(|rule| rule.name() == other)
                    .ok_or_else(|| {
                        CoreError::invalid_rule(format!(
                            "rules_json: unknown PII rule {other:?}; expected one of ({})",
                            accepted(&pii_impl::PII_RULES_ALL_NAMES)
                        ))
                    })?;
                rules.structured = rules.structured.with(*rule);
            }
        }
    }
    Ok(rules)
}

/// Parse `scrub_pii`'s `families_json`: absent (every family this version
/// knows), or a JSON array of [`pii_impl::KEY_FAMILY_NAMES`]. An empty array is
/// refused — a selection that redacts nothing is a misconfiguration trap, not a
/// silent no-op.
fn parse_key_families(families_json: Option<&str>) -> Result<u32, CoreError> {
    let Some(raw) = families_json else {
        return Ok(pii_impl::KEY_FAMILY_MASK_ALL);
    };
    let names = rule_names("families_json", raw)?;
    if names.is_empty() {
        return Err(CoreError::invalid_argument(
            "families_json selects no key families; omit it for all or list names",
        ));
    }
    let mut mask = 0u32;
    for name in &names {
        // Bit i is `KeyFamily::ALL[i]`, the order `KEY_FAMILY_NAMES` mirrors.
        let family = pii_impl::KEY_FAMILY_NAMES
            .iter()
            .position(|known| known == name)
            .ok_or_else(|| {
                CoreError::invalid_rule(format!(
                    "families_json: unknown key family {name:?}; expected one of ({})",
                    accepted(&pii_impl::KEY_FAMILY_NAMES)
                ))
            })?;
        mask |= 1u32 << family;
    }
    Ok(mask)
}

/// The closed set of fold modes this build accepts (the table-only set: the
/// `nfkc_invisible` mode belongs to the `fold` feature and its UCD tables,
/// which the lean WASM graph does not ship).
pub(crate) fn parse_fold_mode(mode: Option<&str>) -> Result<Mode, CoreError> {
    let name = mode.unwrap_or("ascii_printable");
    Mode::from_name(name).ok_or_else(|| {
        CoreError::invalid_mode(format!(
            "mode: unknown fold mode {name:?}; expected one of ({})",
            accepted(fold_impl::MODE_NAMES)
        ))
    })
}

/// The closed set of strip modes `strip_invisible` accepts.
fn parse_strip_mode(mode: Option<&str>) -> Result<StripMode, CoreError> {
    let name = mode.unwrap_or("renderless");
    StripMode::from_name(name).ok_or_else(|| {
        CoreError::invalid_mode(format!(
            "mode: unknown strip mode {name:?}; expected one of ({})",
            accepted(fold_impl::STRIP_MODE_NAMES)
        ))
    })
}

/// Validate the `max_chars` argument in the shape JavaScript actually supplies
/// it.
///
/// `wasm-bindgen` coerces a JS number into an integer parameter before Rust
/// sees it, so a negative, fractional, non-finite, or above-`u32::MAX` value
/// would silently wrap into a different (or no) cap. Taking the raw `f64` and
/// validating here is what turns such a value into `invalid_argument`;
/// `char_limit_exceeded` stays reserved for a **valid** cap the folded output
/// ran past.
///
/// The upper bound is `u32::MAX`, the largest `usize` a `wasm32` build can
/// represent, so the host and the module accept exactly the same limits.
pub fn validate_max_chars(raw: Option<f64>) -> Result<Option<usize>, CoreError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > f64::from(u32::MAX) {
        return Err(CoreError::invalid_argument(format!(
            "max_chars must be a non-negative integer no greater than {}, got {value}",
            u32::MAX
        )));
    }
    Ok(Some(value as usize))
}

// --- scrub --------------------------------------------------------------

/// `scrub_log_text`: the exception-text scrub grammar over the selected rules
/// (absent = the default high-precision set, the bare word `default` = the
/// same, the bare word `all` = the default plus the opt-in truncated-PEM lane).
pub fn scrub_log_text(text: &str, rules_json: Option<&str>) -> Result<String, CoreError> {
    let rules = parse_log_rules(rules_json)?;
    Ok(scrub_impl::scrub_log_text(text, rules).into_owned())
}

/// `scrub_secrets`: vendor secret grammars replaced with correlation tokens.
///
/// `salt` is the digest's domain-separation tag; absent means
/// [`secret_impl::SECRETS_DEFAULT_SALT`], and `""` is the unsalted spelling.
pub fn scrub_secrets(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_secret_rules(rules_json)?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    Ok(secret_impl::scrub_secrets(text, rules, salt).into_owned())
}

/// `scrub_secrets_report`: [`scrub_secrets`]'s text plus the per-kind counts and
/// the redaction spans, in UTF-16 code units.
pub fn scrub_secrets_report_json(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_secret_rules(rules_json)?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    let report = secret_impl::scrub_secrets_report(text, rules, salt);
    let mut spans: Vec<SpanWire> = report
        .spans
        .iter()
        .map(|span| SpanWire {
            kind: span.kind.name().to_owned(),
            start: span.start,
            end: span.end,
        })
        .collect();
    spans_to_utf16_from_bytes(text, &mut spans);
    let redacted: BTreeMap<&'static str, usize> = SecretKind::ALL
        .iter()
        .copied()
        .zip(report.kind_counts.iter().copied())
        .filter(|&(_, count)| count > 0)
        .map(|(kind, count)| (kind.name(), count))
        .collect();
    json_of(&SecretReportWire {
        text: report.text,
        redacted,
        spans,
    })
}

/// `scrub_pii`: contact material, credential material, and the opt-in
/// structured identifiers replaced with correlation tokens.
///
/// `salt` is the digest's domain-separation tag; absent means
/// [`pii_impl::DEFAULT_SALT`]. `families_json` scopes the keys rule; absent
/// means every family, and an empty selection is refused.
pub fn scrub_pii(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    families_json: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_pii_rules_with_families(rules_json, families_json)?;
    let salt = salt.unwrap_or(pii_impl::DEFAULT_SALT);
    Ok(pii_impl::scrub_pii(text, rules, salt).into_owned())
}

/// `scrub_pii_report`: [`scrub_pii`]'s text plus the per-rule and per-family
/// counts, the families a selection skipped, and the redaction spans, in UTF-16
/// code units.
pub fn scrub_pii_report_json(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    families_json: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_pii_rules_with_families(rules_json, families_json)?;
    let salt = salt.unwrap_or(pii_impl::DEFAULT_SALT);
    let report = pii_impl::scrub_pii_report(text, rules, salt);
    let mut spans: Vec<SpanWire> = report
        .spans
        .iter()
        .map(|span| SpanWire {
            kind: span_kind_name(span.kind),
            start: span.start,
            end: span.end,
        })
        .collect();
    spans_to_utf16_from_bytes(text, &mut spans);
    let mut redacted: BTreeMap<&'static str, usize> = BTreeMap::new();
    if report.email_count > 0 {
        redacted.insert("contact_email", report.email_count);
    }
    if report.phone_count > 0 {
        redacted.insert("contact_phone", report.phone_count);
    }
    let keys_total: usize = report.key_counts.iter().sum();
    if keys_total > 0 {
        redacted.insert("api_keys", keys_total);
    }
    for (family, &count) in KeyFamily::ALL.iter().zip(report.key_counts.iter()) {
        if count > 0 {
            redacted.insert(family.name(), count);
        }
    }
    for (rule, &count) in StructuredRule::ALL
        .iter()
        .zip(report.structured_counts.iter())
    {
        if count > 0 {
            redacted.insert(rule.name(), count);
        }
    }
    let skipped: BTreeMap<&'static str, usize> = KeyFamily::ALL
        .iter()
        .zip(report.skipped_counts.iter().copied())
        .filter(|&(_, count)| count > 0)
        .map(|(family, count)| (family.name(), count))
        .collect();
    json_of(&PiiReportWire {
        text: report.text,
        redacted,
        skipped,
        spans,
    })
}

/// The rules and family selection both `scrub_pii` entry points parse, so the
/// report spelling's boundary is the scrub spelling's boundary.
fn parse_pii_rules_with_families(
    rules_json: Option<&str>,
    families_json: Option<&str>,
) -> Result<PiiRules, CoreError> {
    let mut rules = parse_pii_rules(rules_json)?;
    rules.key_families = parse_key_families(families_json)?;
    Ok(rules)
}

/// A PII span's report name: the contact rule that fired, or `api_keys:<family>`
/// for a key (the Python binding's spelling).
fn span_kind_name(kind: SpanKind) -> String {
    match kind {
        SpanKind::Email => "contact_email".to_owned(),
        SpanKind::Phone => "contact_phone".to_owned(),
        SpanKind::Key(family) => format!("api_keys:{}", family.name()),
        SpanKind::Structured(rule) => rule.name().to_owned(),
    }
}

// --- fold / unfold ------------------------------------------------------

/// The folded-result document [`fold_with_offsets_json`] writes and
/// [`unfold_spans_json`] reads.
///
/// - `text`: the folded text;
/// - `utf16_length`: the folded text's length in UTF-16 code units, so span
///   bounds are checked in JavaScript's coordinates on identity folds too
///   (where `origins` is null);
/// - `origins`: one source UTF-16 code-unit offset per folded UTF-16 code unit,
///   or `null` when the fold is the identity (every folded unit is its own
///   source offset, so the map would carry no information).
///
/// A TypeScript caller holds this object between `foldWithOffsets` and
/// `unfoldSpans`; it is the whole fold → unfold contract. Pass it back as
/// produced: the field set is closed, so a document with extra fields is
/// refused instead of silently mapping from a shape this crate does not know.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FoldedWire {
    pub text: String,
    pub utf16_length: usize,
    // Serde otherwise supplies `None` for a missing Option field. The wire
    // requires an explicit `null` so dropping a non-identity map cannot turn
    // into an identity mapping.
    #[serde(deserialize_with = "deserialize_origins")]
    pub origins: Option<Vec<usize>>,
}

/// Deserialize the required `origins` field, whose value may still be null.
fn deserialize_origins<'de, D>(deserializer: D) -> Result<Option<Vec<usize>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::deserialize(deserializer)
}

/// `fold_with_offsets`: fold the text under a table mode and report the offset
/// map back to the source (see [`FoldedWire`]).
///
/// `mode` is one of [`fold_impl::MODE_NAMES`]; absent means `"ascii_printable"`.
/// `max_chars` bounds the folded output's scalar count (`fold_impl`'s
/// contract; the wire reports the UTF-16 code-unit length separately). It is
/// validated from the raw JS number by [`validate_max_chars`]: exceeding a
/// valid cap is `char_limit_exceeded`, an invalid limit `invalid_argument`.
pub fn fold_with_offsets_json(
    text: &str,
    mode: Option<&str>,
    max_chars: Option<usize>,
) -> Result<String, CoreError> {
    let mode = parse_fold_mode(mode)?;
    let folded =
        fold_impl::fold_with_offsets(text, mode, false, max_chars, true).map_err(fold_error)?;
    let origins = match &folded.origins {
        Some(origins) => Some(offsets::fold_origins_to_utf16(text, &folded.text, origins)),
        None => None,
    };
    let utf16_length = offsets::utf16_len(&folded.text);
    json_of(&FoldedWire {
        text: folded.text.into_owned(),
        utf16_length,
        origins,
    })
}

/// Map a folding refusal onto the shared code set.
fn fold_error(error: FoldError) -> CoreError {
    match error {
        FoldError::MaxCharsExceeded { max } => {
            CoreError::char_limit_exceeded(format!("folded output exceeds max_chars ({max})"))
        }
        // Unreachable from this surface: it never asks a table mode to fold the
        // ideographic full stop. Mapped rather than unreachable-panicked so a
        // future caller exposing the flag stays panic-free.
        FoldError::FullstopRequiresNfkc => CoreError::invalid_mode(error.to_string()),
    }
}

/// `strip_invisible`: delete every scalar the mode's table marks as invisible.
///
/// `mode` is one of [`fold_impl::STRIP_MODE_NAMES`]; absent means
/// `"renderless"`.
pub fn strip_invisible(text: &str, mode: Option<&str>) -> Result<String, CoreError> {
    let mode = parse_strip_mode(mode)?;
    Ok(fold_impl::strip_invisible(text, mode).into_owned())
}

/// `has_visible_ink`: does the text hold a scalar that renders as something
/// other than whitespace?
#[must_use]
pub fn has_visible_ink(text: &str) -> bool {
    fold_impl::has_visible_ink(text)
}

/// `unfold_spans`: map spans found in a folded result's `text` back to the
/// original text's UTF-16 coordinates.
///
/// `folded_json` is the [`FoldedWire`] document [`fold_with_offsets_json`]
/// produced (or the same object serialized back). `spans_json` is a JSON array
/// whose entries are either `{"start": <int>, "end": <int>, ...}` objects — the
/// report spans' shape; extra keys such as `type` are preserved — or
/// `[<start>, <end>]` arrays, the Python binding's tuple spelling.
///
/// Every span must be non-empty (`start < end`) and inside the folded text;
/// anything else is `invalid_argument`, and so is a folded document whose
/// `utf16_length` disagrees with its `text` or whose `origins` are not one
/// non-decreasing source offset per folded code unit.
pub fn unfold_spans_json(folded_json: &str, spans_json: &str) -> Result<String, CoreError> {
    let folded: FoldedWire = parse_json("folded_json", folded_json)?;
    validate_folded(&folded)?;
    let items = match parse_json::<Value>("spans_json", spans_json)? {
        Value::Array(items) => items,
        other => {
            return Err(CoreError::invalid_json(format!(
                "spans_json: expected an array of spans, found {other}"
            )));
        }
    };
    let mut mapped = Vec::with_capacity(items.len());
    for item in items {
        mapped.push(map_span(&folded, item)?);
    }
    json_of(&Value::Array(mapped))
}

/// Refuse a folded document that does not uphold [`FoldedWire`]'s invariants:
/// this is the fail-closed gate between a caller-supplied document and the
/// unchecked indexing the span mapping does.
fn validate_folded(folded: &FoldedWire) -> Result<(), CoreError> {
    let length = offsets::utf16_len(&folded.text);
    if length != folded.utf16_length {
        return Err(CoreError::invalid_argument(format!(
            "folded_json: utf16_length is {} but text is {length} UTF-16 code units",
            folded.utf16_length
        )));
    }
    if let Some(origins) = &folded.origins {
        if origins.len() != folded.utf16_length {
            return Err(CoreError::invalid_argument(format!(
                "folded_json: origins has {} entries for {} UTF-16 code units",
                origins.len(),
                folded.utf16_length
            )));
        }
        if origins.windows(2).any(|pair| pair[0] > pair[1]) {
            return Err(CoreError::invalid_argument(
                "folded_json: origins must be non-decreasing",
            ));
        }
    }
    Ok(())
}

/// Map one span entry, preserving an object's extra keys.
fn map_span(folded: &FoldedWire, span: Value) -> Result<Value, CoreError> {
    match span {
        Value::Object(mut object) => {
            let start = offset_of("start", object.get("start"))?;
            let end = offset_of("end", object.get("end"))?;
            let (start, end) = fold_span(folded, start, end)?;
            object.insert("start".to_owned(), Value::from(start));
            object.insert("end".to_owned(), Value::from(end));
            Ok(Value::Object(object))
        }
        Value::Array(items) => {
            if items.len() != 2 {
                return Err(CoreError::invalid_argument(
                    "spans_json: a span array must be exactly [start, end]",
                ));
            }
            let start = offset_of("start", items.first())?;
            let end = offset_of("end", items.get(1))?;
            let (start, end) = fold_span(folded, start, end)?;
            Ok(Value::Array(vec![Value::from(start), Value::from(end)]))
        }
        other => Err(CoreError::invalid_argument(format!(
            "spans_json: each span must be an object or a [start, end] array, found {other}"
        ))),
    }
}

/// Read one span coordinate: a non-negative integer.
fn offset_of(field: &str, value: Option<&Value>) -> Result<usize, CoreError> {
    let value = value.ok_or_else(|| {
        CoreError::invalid_argument(format!("spans_json: a span must carry {field:?}"))
    })?;
    value
        .as_u64()
        .and_then(|number| usize::try_from(number).ok())
        .ok_or_else(|| {
            CoreError::invalid_argument(format!(
                "spans_json: {field:?} must be a non-negative integer, found {value}"
            ))
        })
}

/// Validate one folded span and map it to the original text's coordinates.
fn fold_span(folded: &FoldedWire, start: usize, end: usize) -> Result<(usize, usize), CoreError> {
    if start >= end {
        return Err(CoreError::invalid_argument(format!(
            "spans_json: a span must be non-empty (start < end), got ({start}, {end})"
        )));
    }
    if end > folded.utf16_length {
        return Err(CoreError::invalid_argument(format!(
            "spans_json: span ({start}, {end}) is out of bounds for folded text of {} UTF-16 code units",
            folded.utf16_length
        )));
    }
    match &folded.origins {
        // An identity fold: the folded text's coordinates are the source's.
        None => Ok((start, end)),
        Some(origins) => {
            let source_end = origins[end - 1].checked_add(1).ok_or_else(|| {
                CoreError::invalid_argument(
                    "spans_json: folded_json origins hold an unrepresentable source offset",
                )
            })?;
            Ok((origins[start], source_end))
        }
    }
}

// --- wire documents -----------------------------------------------------

/// One report span, as every report writes it.
#[derive(Serialize)]
struct SpanWire {
    #[serde(rename = "type")]
    kind: String,
    start: usize,
    end: usize,
}

/// `scrub_secrets_report`'s document.
#[derive(Serialize)]
struct SecretReportWire {
    text: String,
    redacted: BTreeMap<&'static str, usize>,
    spans: Vec<SpanWire>,
}

/// `scrub_pii_report`'s document: `skipped` names the families the selection
/// left out that would have matched anyway.
#[derive(Serialize)]
struct PiiReportWire {
    text: String,
    redacted: BTreeMap<&'static str, usize>,
    skipped: BTreeMap<&'static str, usize>,
    spans: Vec<SpanWire>,
}

/// Rewrite a byte-offset span list in place as UTF-16 code-unit offsets.
fn spans_to_utf16_from_bytes(text: &str, spans: &mut [SpanWire]) {
    let mut offsets = Vec::with_capacity(spans.len() * 2);
    for span in spans.iter() {
        offsets.push(span.start);
        offsets.push(span.end);
    }
    offsets::bytes_to_utf16(text, &mut offsets);
    for (span, pair) in spans.iter_mut().zip(offsets.as_chunks::<2>().0) {
        span.start = pair[0];
        span.end = pair[1];
    }
}

/// Serialize an answer document.
pub(crate) fn json_of<T: Serialize>(value: &T) -> Result<String, CoreError> {
    serde_json::to_string(value)
        .map_err(|err| CoreError::internal(format!("serializing the result failed: {err}")))
}

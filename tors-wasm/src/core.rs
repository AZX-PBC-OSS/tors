//! Pure-Rust built-in scrub, fold, and unfold entry points over `tors-core`.
//!
//! Nothing here touches `wasm_bindgen`: the shell in [`crate`] only marshals
//! strings and numbers, so host `cargo test` exercises this module directly.
//! Spans are reported in UTF-16 code units (see [`crate::offsets`]) and
//! failures return [`CoreError`] (see [`crate::error`]).
//!
//! # Lone surrogates
//!
//! A JavaScript string may hold lone surrogates, which UTF-8 cannot encode;
//! `wasm-bindgen` neutralizes each one to a single `U+FFFD` before the text
//! reaches this crate. Each replacement occupies one UTF-16 code unit, just as
//! the lone surrogate did, so later span coordinates stay the caller's.
//! `U+FFFD` is printable while the surrogate it replaced was not, so the
//! printability-sensitive entry points take a [`fold_impl::PrintabilityMask`]
//! — the scalar indices of those neutralized positions — and classify them as
//! non-printable. Every other entry point needs no mask: it scans the
//! neutralized text, and [`offsets`] recovers the caller's UTF-16 coordinates.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use tors::controls_impl::{self, ControlMode, ControlReplacement, ControlScrubOptions};
use tors::fold_impl::{self, FoldError, FoldMode, FoldOptions, FoldOptionsError, Mode, StripMode};
use tors::pii_impl::{self, KeyFamily, PiiRules, SpanKind, StructuredRule};
use tors::redactor_impl::{KeyMatcherLimitPolicy, LimitPolicy, RedactorError, RedactorErrorKind};
use tors::scrub_impl::{self, RuleSet};
use tors::secret_impl::{self, SecretKind, SecretRules};

use crate::error::{CoreError, ErrorCode};
use crate::offsets;

// --- argument parsing ---------------------------------------------------

/// Format accepted closed-vocabulary names as `'a', 'b'`.
pub(crate) fn accepted(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Look up a closed-vocabulary term, refusing unknown spellings with `code`.
pub(crate) fn parse_enum<T>(
    label: &str,
    name: &str,
    parse: impl FnOnce(&str) -> Option<T>,
    allowed: &[&str],
    code: ErrorCode,
) -> Result<T, CoreError> {
    parse(name).ok_or_else(|| {
        CoreError::new(
            code,
            format!(
                "{label} must be one of ({}), not {name:?}",
                accepted(allowed)
            ),
        )
    })
}

/// JSON type name for error messages, avoiding echoing caller config blobs.
pub(crate) fn describe(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a bool",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "a mapping",
    }
}

/// Parse a JSON argument, naming it in the failure.
pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(
    argument: &str,
    json: &str,
) -> Result<T, CoreError> {
    serde_json::from_str(json).map_err(|err| CoreError::invalid_json(format!("{argument}: {err}")))
}

/// Parse `scrub_log_text`'s `rules_json`: absent, bare `default`/`all`, or a
/// JSON array of rule names.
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
    for name in parse_json::<Vec<String>>("rules_json", raw)? {
        let rule = RuleSet::from_name(&name).ok_or_else(|| {
            CoreError::invalid_rule(format!(
                "rules_json: unknown log rule {name:?}; expected one of ({})",
                accepted(scrub_impl::LOG_RULES_ALL_NAMES)
            ))
        })?;
        set |= rule;
    }
    Ok(set)
}

/// Parse `scrub_secrets`' `rules_json`: absent, bare `default`/`all`, or a
/// JSON array of rule names.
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
    for name in parse_json::<Vec<String>>("rules_json", raw)? {
        set |= parse_enum(
            "rules_json",
            &name,
            SecretRules::from_name,
            &secret_impl::SECRET_RULE_NAMES,
            ErrorCode::InvalidRule,
        )?;
    }
    Ok(set)
}

/// Parse `scrub_pii`'s `rules_json`: absent (contacts + keys) or a JSON array
/// of rule names (`[]` is the identity).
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
    for name in parse_json::<Vec<String>>("rules_json", raw)? {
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

/// Parse `scrub_pii`'s `families_json`: absent (all families) or a non-empty
/// JSON array of [`pii_impl::KEY_FAMILY_NAMES`].
fn parse_key_families(families_json: Option<&str>) -> Result<u32, CoreError> {
    let Some(raw) = families_json else {
        return Ok(pii_impl::KEY_FAMILY_MASK_ALL);
    };
    let names = parse_json::<Vec<String>>("families_json", raw)?;
    if names.is_empty() {
        return Err(CoreError::invalid_argument(
            "families_json selects no key families; omit it for all or list names",
        ));
    }
    let mut mask = 0u32;
    for name in &names {
        // Bit i is `KeyFamily::ALL[i]`, matching `KEY_FAMILY_NAMES`.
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

/// Parse a `fold_with_offsets` mode (default: `"ascii_printable"`).
///
/// The fold surface additionally accepts `compact_alnum`, which the redactor's
/// folded lanes have no meaning for and therefore do not advertise.
fn parse_fold_with_offsets_mode(mode: Option<&str>) -> Result<FoldMode, CoreError> {
    parse_enum(
        "mode",
        mode.unwrap_or("ascii_printable"),
        FoldMode::from_name,
        fold_impl::FOLD_MODE_NAMES,
        ErrorCode::InvalidMode,
    )
}

/// Parse a fold mode (default: `"ascii_printable"`).
///
/// The accepted set moves with the `fold` feature: the NFKC modes are in
/// [`fold_impl::MODE_NAMES`] exactly when `unicode-normalization` is linked,
/// so this parser and the refusal message always name the modes that build
/// ships.
pub(crate) fn parse_fold_mode(mode: Option<&str>) -> Result<Mode, CoreError> {
    parse_enum(
        "mode",
        mode.unwrap_or("ascii_printable"),
        Mode::from_name,
        fold_impl::MODE_NAMES,
        ErrorCode::InvalidMode,
    )
}

/// Resolve `fold_fullstop` against the mode.
///
/// Absent means the mode's default: `true` for the NFKC modes, which fold
/// `U+3002` to `.`, and `false` for the table modes, which never touch it. An
/// explicit `true` with a table mode is refused rather than silently ignored —
/// the caller asked for a fold the mode cannot perform.
pub(crate) fn resolve_fold_fullstop(
    mode: Mode,
    fold_fullstop: Option<bool>,
) -> Result<bool, CoreError> {
    let flag = fold_fullstop.unwrap_or_else(|| mode.folds_fullstop());
    fold_impl::check_fold_options(mode, flag)
        .map_err(|error| CoreError::invalid_argument(error.to_string()))?;
    Ok(flag)
}

/// Validate a folded scan's `mode`/`fold_fullstop` pair without scanning text.
///
/// A caller that refuses an oversized input before copying it into WASM still
/// owes the caller every option error the scan would have reported, in the
/// same order: the shell has already checked `max_chars` and `fold_fullstop`
/// shapes (see [`crate::validate_fold_options`]), and this resolves the mode
/// name before the fullstop/mode combination exactly as `scrub_folded` does.
/// Keeping the fold-mode vocabulary here is what lets the TypeScript boundary
/// report it without a second copy of the names.
pub fn validate_fold_options(
    mode: Option<&str>,
    fold_fullstop: Option<bool>,
) -> Result<(), CoreError> {
    let mode = parse_fold_mode(mode)?;
    resolve_fold_fullstop(mode, fold_fullstop)?;
    Ok(())
}

/// Parse a strip mode for `strip_invisible` (default: `"renderless"`).
fn parse_strip_mode(mode: Option<&str>) -> Result<StripMode, CoreError> {
    parse_enum(
        "mode",
        mode.unwrap_or("renderless"),
        StripMode::from_name,
        fold_impl::STRIP_MODE_NAMES,
        ErrorCode::InvalidMode,
    )
}

/// Parse a control-scrub mode for `strip_controls` (default: `"c0"`).
fn parse_controls_mode(mode: Option<&str>) -> Result<ControlMode, CoreError> {
    parse_enum(
        "mode",
        mode.unwrap_or("c0"),
        ControlMode::from_name,
        controls_impl::CONTROL_MODE_NAMES,
        ErrorCode::InvalidMode,
    )
}

/// Parse a control-scrub replacement (default: `" "`).
fn parse_controls_replacement(replacement: Option<&str>) -> Result<ControlReplacement, CoreError> {
    parse_enum(
        "replacement",
        replacement.unwrap_or(" "),
        ControlReplacement::from_name,
        controls_impl::CONTROL_REPLACEMENT_NAMES,
        ErrorCode::InvalidArgument,
    )
}

/// Validate a raw JS `max_chars` number before it reaches the fold.
///
/// Rejects negative, fractional, non-finite, or above-`u32::MAX` values as
/// `invalid_argument` (keeping `char_limit_exceeded` for a valid cap exceeded
/// during folding, and matching `wasm32`'s `usize` range on host targets).
pub fn validate_max_chars(raw: Option<f64>) -> Result<Option<usize>, CoreError> {
    validate_limit(raw, "max_chars")
}

/// Validate a raw JS `max_input_chars` number, the scrubbers' input cap.
///
/// Rejects negative, fractional, non-finite, or above-`u32::MAX` values as
/// `invalid_argument` (keeping `input_limit_exceeded` for a valid cap the
/// text reaches past), so the host and the `wasm32` module accept exactly the
/// same numbers.
pub fn validate_max_input_chars(raw: Option<f64>) -> Result<Option<usize>, CoreError> {
    validate_limit(raw, "max_input_chars")
}

/// The one numeric-limit validator behind both caps above.
fn validate_limit(raw: Option<f64>, name: &str) -> Result<Option<usize>, CoreError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > f64::from(u32::MAX) {
        return Err(CoreError::invalid_argument(format!(
            "{name} must be a non-negative integer no greater than {}, got {value}",
            u32::MAX
        )));
    }
    Ok(Some(value as usize))
}

/// Resolve an `on_limit_exceeded`/`overflow_replacement` pair into the
/// engine's fail-closed policy.
///
/// The vocabulary is closed at this boundary, so a replacement configured
/// under `"throw"`, or an unknown action, is refused rather than half-applied:
/// the combination has no meaning, and silently keeping one half would leave a
/// call that does not do what it says. `"redact"` defaults to the `"***"`
/// literal, never a rule's own replacement, because an unread input says
/// nothing about which rules would have matched. `code` is the caller's own
/// vocabulary for a bad value: a compiled spec is `invalid_spec`, a function
/// argument is `invalid_argument`.
pub(crate) fn parse_limit_policy(
    on_limit_exceeded: Option<&str>,
    overflow_replacement: Option<&str>,
    code: ErrorCode,
) -> Result<LimitPolicy, CoreError> {
    match on_limit_exceeded.unwrap_or("throw") {
        "throw" => match overflow_replacement {
            None => Ok(LimitPolicy::Throw),
            Some(_) => Err(CoreError::new(
                code,
                "overflow_replacement requires on_limit_exceeded \"redact\"",
            )),
        },
        "redact" => Ok(LimitPolicy::Redact(
            overflow_replacement.unwrap_or("***").to_owned(),
        )),
        other => Err(CoreError::new(
            code,
            format!("on_limit_exceeded must be one of (\"throw\", \"redact\"), not {other:?}"),
        )),
    }
}

/// The key matcher's `on_limit_exceeded` as the core's policy. Its vocabulary
/// is `"throw"`/`"match"` with no replacement half, so this is one closed-set
/// lookup rather than [`parse_limit_policy`]'s pair rule.
pub(crate) fn parse_key_limit_policy(
    on_limit_exceeded: Option<&str>,
    code: ErrorCode,
) -> Result<KeyMatcherLimitPolicy, CoreError> {
    parse_enum(
        "on_limit_exceeded",
        on_limit_exceeded.unwrap_or("throw"),
        KeyMatcherLimitPolicy::from_name,
        &KeyMatcherLimitPolicy::NAMES,
        code,
    )
}

/// Classify a scan refusal for the WASM boundary. `refused` is what a bad
/// *argument* is called in the caller's vocabulary; the bounded-work kinds
/// keep their own codes.
pub(crate) fn scrub_error(error: RedactorError, refused: ErrorCode) -> CoreError {
    let message = error.message().to_owned();
    match error.kind() {
        RedactorErrorKind::SpanLimitExceeded => CoreError::span_limit_exceeded(message),
        RedactorErrorKind::CharLimitExceeded => CoreError::char_limit_exceeded(message),
        RedactorErrorKind::InputLimitExceeded => CoreError::input_limit_exceeded(message),
        RedactorErrorKind::RoundLimitExceeded => CoreError::round_limit_exceeded(message),
        // `RedactorErrorKind` is non-exhaustive, and `Refused` is its
        // bad-argument arm: a kind added later must not borrow a bounded-work
        // code that means something else, so it answers the caller's own
        // refusal code instead.
        _ => CoreError::new(refused, message),
    }
}

// --- scrub --------------------------------------------------------------

/// Scrub exception/log text under the selected rules. One call returns the
/// stable, fully redacted value: the core repeats its chain to a bounded
/// fixed point (failing closed to `***` if the value is still changing at
/// the round cap).
pub fn scrub_log_text(text: &str, rules_json: Option<&str>) -> Result<String, CoreError> {
    scrub_log_text_with_limit(text, rules_json, None, None, None)
}

/// [`scrub_log_text`] under an input cap and a fail-closed overflow policy:
/// absent `on_limit_exceeded` (or `"throw"`) refuses a text past
/// `max_input_chars` with `input_limit_exceeded`, while `"redact"` answers
/// `overflow_replacement` (default `"***"`) without scanning it.
pub fn scrub_log_text_with_limit(
    text: &str,
    rules_json: Option<&str>,
    max_input_chars: Option<f64>,
    on_limit_exceeded: Option<&str>,
    overflow_replacement: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_log_rules(rules_json)?;
    let max_input_chars = validate_max_input_chars(max_input_chars)?;
    let policy = parse_limit_policy(
        on_limit_exceeded,
        overflow_replacement,
        ErrorCode::InvalidArgument,
    )?;
    scrub_impl::scrub_log_text_with_limit(text, rules, max_input_chars, &policy)
        .map(|out| out.into_owned())
        .map_err(|error| scrub_error(error, ErrorCode::InvalidArgument))
}

/// Scrub vendor secrets into correlation tokens (`salt`: absent = default, `""` = unsalted).
pub fn scrub_secrets(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
) -> Result<String, CoreError> {
    scrub_secrets_with_limit(text, rules_json, salt, None, None, None)
}

/// [`scrub_secrets`] under an input cap and a fail-closed overflow policy (see
/// [`scrub_log_text_with_limit`]).
pub fn scrub_secrets_with_limit(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    max_input_chars: Option<f64>,
    on_limit_exceeded: Option<&str>,
    overflow_replacement: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_secret_rules(rules_json)?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    let max_input_chars = validate_max_input_chars(max_input_chars)?;
    let policy = parse_limit_policy(
        on_limit_exceeded,
        overflow_replacement,
        ErrorCode::InvalidArgument,
    )?;
    secret_impl::scrub_secrets_with_limit(text, rules, salt, max_input_chars, &policy)
        .map(|out| out.into_owned())
        .map_err(|error| scrub_error(error, ErrorCode::InvalidArgument))
}

/// [`scrub_secrets`] plus per-kind counts and UTF-16 redaction spans.
pub fn scrub_secrets_report_json(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
) -> Result<String, CoreError> {
    scrub_secrets_report_with_limit(text, rules_json, salt, None)
}

/// [`scrub_secrets_report_json`] refusing a text past `max_input_chars`.
///
/// A report has no overflow policy: an accounting assembled from a text no
/// grammar examined would describe redactions that never happened.
pub fn scrub_secrets_report_with_limit(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    max_input_chars: Option<f64>,
) -> Result<String, CoreError> {
    let rules = parse_secret_rules(rules_json)?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    let max_input_chars = validate_max_input_chars(max_input_chars)?;
    let report = secret_impl::scrub_secrets_report_with_limit(text, rules, salt, max_input_chars)
        .map_err(|error| scrub_error(error, ErrorCode::InvalidArgument))?;
    let mut spans: Vec<SpanWire> = report
        .spans
        .iter()
        .map(|span| SpanWire {
            kind: span.kind.name().to_owned(),
            start: span.start,
            end: span.end,
        })
        .collect();
    offsets::remap_byte_spans(text, &mut spans, |s| (&mut s.start, &mut s.end));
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

/// Scrub contact material, API keys (scoped by `families_json`), and opt-in
/// structured identifiers into correlation tokens.
pub fn scrub_pii(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    families_json: Option<&str>,
) -> Result<String, CoreError> {
    scrub_pii_with_limit(text, rules_json, salt, families_json, None, None, None)
}

/// [`scrub_pii`] under an input cap and a fail-closed overflow policy (see
/// [`scrub_log_text_with_limit`]).
pub fn scrub_pii_with_limit(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    families_json: Option<&str>,
    max_input_chars: Option<f64>,
    on_limit_exceeded: Option<&str>,
    overflow_replacement: Option<&str>,
) -> Result<String, CoreError> {
    let rules = parse_pii_rules_with_families(rules_json, families_json)?;
    let salt = salt.unwrap_or(pii_impl::DEFAULT_SALT);
    let max_input_chars = validate_max_input_chars(max_input_chars)?;
    let policy = parse_limit_policy(
        on_limit_exceeded,
        overflow_replacement,
        ErrorCode::InvalidArgument,
    )?;
    pii_impl::scrub_pii_with_limit(text, rules, salt, max_input_chars, &policy)
        .map(|out| out.into_owned())
        .map_err(|error| scrub_error(error, ErrorCode::InvalidArgument))
}

/// [`scrub_pii`] plus per-rule/family counts, skipped families, and UTF-16 spans.
pub fn scrub_pii_report_json(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    families_json: Option<&str>,
) -> Result<String, CoreError> {
    scrub_pii_report_with_limit(text, rules_json, salt, families_json, None)
}

/// [`scrub_pii_report_json`] refusing a text past `max_input_chars` (see
/// [`scrub_secrets_report_with_limit`]).
pub fn scrub_pii_report_with_limit(
    text: &str,
    rules_json: Option<&str>,
    salt: Option<&str>,
    families_json: Option<&str>,
    max_input_chars: Option<f64>,
) -> Result<String, CoreError> {
    let rules = parse_pii_rules_with_families(rules_json, families_json)?;
    let salt = salt.unwrap_or(pii_impl::DEFAULT_SALT);
    let max_input_chars = validate_max_input_chars(max_input_chars)?;
    let report = pii_impl::scrub_pii_report_with_limit(text, rules, salt, max_input_chars)
        .map_err(|error| scrub_error(error, ErrorCode::InvalidArgument))?;
    let mut spans: Vec<SpanWire> = report
        .spans
        .iter()
        .map(|span| SpanWire {
            kind: span_kind_name(span.kind),
            start: span.start,
            end: span.end,
        })
        .collect();
    offsets::remap_byte_spans(text, &mut spans, |s| (&mut s.start, &mut s.end));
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

/// Wire document written by [`fold_with_offsets_json`] and consumed by
/// [`unfold_spans_json`].
///
/// `origins` carries one source UTF-16 code-unit index per folded code unit, or
/// an explicit `null` for an identity fold (required on the wire so dropping a
/// map cannot silently turn into an identity mapping). `origin_ends` carries
/// one past the source scalar's last code unit for the same units, and is
/// present only when an entry's source end is not already `origins[k] + 1`:
/// a kept astral source scalar (two code units), or a whitespace run collapsed
/// across several source scalars. Extra fields are refused.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FoldedWire {
    pub text: String,
    pub utf16_length: usize,
    #[serde(deserialize_with = "deserialize_origins")]
    pub origins: Option<Vec<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_ends: Option<Vec<usize>>,
}

/// Deserialize the required `origins` field, whose value may still be null.
fn deserialize_origins<'de, D>(deserializer: D) -> Result<Option<Vec<usize>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::deserialize(deserializer)
}

/// Fold `text` under `mode` and return a [`FoldedWire`] document.
///
/// `fold_fullstop` turns `U+3002` into `.`; absent means the mode's default
/// (`true` for the NFKC modes, `false` for the table modes). The three optional
/// stages run after the mode's own filtering and normalization, in the core's
/// fixed order: `fold_typographic`, `casefold`, then `collapse_whitespace`.
/// `max_chars` caps the final folded scalar count; exceeding it returns
/// `char_limit_exceeded`.
///
/// `mask` carries the scalar indices of the lone surrogates the caller's
/// boundary neutralized to `U+FFFD` (see [`crate::core`]'s module docs); the
/// folded output always holds valid UTF-8 and the origin map unfolds to the
/// caller's exact UTF-16 offsets.
// The wasm-bindgen entry this mirrors has no named arguments, so each option
// stays a positional parameter here rather than growing a second shape for the
// same call.
#[allow(
    clippy::too_many_arguments,
    reason = "it mirrors the position-only wasm-bindgen entry it serves"
)]
pub fn fold_with_offsets_json(
    text: &str,
    mode: Option<&str>,
    fold_fullstop: Option<bool>,
    max_chars: Option<usize>,
    casefold: bool,
    collapse_whitespace: bool,
    fold_typographic: bool,
    mask: fold_impl::PrintabilityMask<'_>,
) -> Result<String, CoreError> {
    let mode = parse_fold_with_offsets_mode(mode)?;
    let mut options = FoldOptions::new()
        .with_casefold(casefold)
        .with_collapse_whitespace(collapse_whitespace)
        .with_fold_typographic(fold_typographic)
        .with_max_chars(max_chars)
        .with_offsets(true);
    if let Some(fold_fullstop) = fold_fullstop {
        options = options.with_fold_fullstop(fold_fullstop);
    }
    let folded = fold_impl::fold_with_options_masked(text, mode, &options, mask)
        .map_err(fold_options_error)?;
    let utf16_length = offsets::utf16_len(&folded.text);
    let (origins, origin_ends) = match folded.origins.as_deref() {
        None => (None, None),
        Some(per_scalar) => {
            let map = offsets::fold_origins_to_utf16(
                text,
                &folded.text,
                per_scalar,
                folded.origin_ends.as_deref(),
            );
            (Some(map.starts), map.ends)
        }
    };
    json_of(&FoldedWire {
        text: folded.text.into_owned(),
        utf16_length,
        origins,
        origin_ends,
    })
}

/// Map a folding refusal onto the shared code set.
fn fold_options_error(error: FoldOptionsError) -> CoreError {
    match error {
        FoldOptionsError::Legacy(FoldError::MaxCharsExceeded { max }) => {
            CoreError::char_limit_exceeded(format!("folded output exceeds max_chars ({max})"))
        }
        // Every other refusal is an option or mode the fold will not carry, and
        // `fold_with_offsets_json` has no caller-side pre-check for it, so this
        // arm is reachable and reports itself as `invalid_argument`.
        FoldOptionsError::Legacy(error) => CoreError::invalid_argument(error.to_string()),
        FoldOptionsError::IncompatibleOption { .. } => {
            CoreError::invalid_argument(error.to_string())
        }
        // `FoldOptionsError` is `#[non_exhaustive]`: a refusal a future version adds
        // must still reach the caller as a refusal, never as a panic.
        _ => CoreError::invalid_argument(error.to_string()),
    }
}

/// Delete every scalar marked invisible by `mode` (default: `"renderless"`).
/// `mask` marks the neutralized lone-surrogate positions, which render nothing
/// whatever printable replacement now occupies the index.
pub fn strip_invisible(
    text: &str,
    mode: Option<&str>,
    mask: fold_impl::PrintabilityMask<'_>,
) -> Result<String, CoreError> {
    let mode = parse_strip_mode(mode)?;
    Ok(fold_impl::strip_invisible_masked(text, mode, mask).into_owned())
}

/// Replace every maximal control run in `text` with one ASCII space (or delete
/// it) under `mode` (default: `"c0"` for the C0/DEL contract; `"nonprintable"`
/// scrubs every non-printable scalar the crate's printability oracle marks).
/// `strip_ansi` first removes ANSI/VT500 escape sequences in the same pass;
/// `replacement` is the closed `" "` / `""` policy for a scrubbed run, and any
/// other value is `invalid_argument`.
/// `mask` makes the neutralized lone-surrogate positions non-printable, so
/// `"nonprintable"` collapses them like any other control.
pub fn strip_controls(
    text: &str,
    mode: Option<&str>,
    strip_ansi: bool,
    replacement: Option<&str>,
    mask: fold_impl::PrintabilityMask<'_>,
) -> Result<String, CoreError> {
    // `ControlScrubOptions` is non-exhaustive outside the engine's own crate,
    // so the option set is built from its defaults field by field.
    let mut options = ControlScrubOptions::default();
    options.mode = parse_controls_mode(mode)?;
    options.replacement = parse_controls_replacement(replacement)?;
    options.strip_ansi = strip_ansi;
    Ok(controls_impl::strip_controls_with_options_masked(text, options, mask).into_owned())
}

/// Delete every scalar a PostgreSQL `text`/`varchar`/`jsonb` string value
/// cannot hold: `U+0000` and the masked lone-surrogate positions, and nothing
/// else. `mask` marks the neutralized surrogate positions, whose `U+FFFD`
/// replacement goes with them; every other scalar, a literal `U+FFFD`
/// included, is kept verbatim.
pub fn strip_unstorable(text: &str, mask: fold_impl::PrintabilityMask<'_>) -> String {
    controls_impl::strip_unstorable_masked(text, mask).into_owned()
}

/// Return whether `text` contains any non-whitespace visible scalar. `mask`
/// marks the neutralized lone-surrogate positions, which carry no ink.
#[must_use]
pub fn has_visible_ink(text: &str, mask: fold_impl::PrintabilityMask<'_>) -> bool {
    fold_impl::has_visible_ink_masked(text, mask)
}

/// Map non-empty in-bounds spans (`{"start","end",...}` or `[start, end]`)
/// from a [`FoldedWire`] text back to original UTF-16 coordinates.
pub fn unfold_spans_json(folded_json: &str, spans_json: &str) -> Result<String, CoreError> {
    let folded: FoldedWire = parse_json("folded_json", folded_json)?;
    let astral_mids = validate_folded(&folded)?;
    let items = parse_json::<Vec<Value>>("spans_json", spans_json)?;
    let mut mapped = Vec::with_capacity(items.len());
    for item in items {
        mapped.push(map_span(&folded, &astral_mids, item)?);
    }
    json_of(&mapped)
}

/// Verify [`FoldedWire`] invariants before indexing the origin maps.
///
/// For an identity fold (`origins` absent), returns the sorted UTF-16 offsets
/// of trailing surrogates in `folded.text` so [`fold_span`] widens any span
/// that lands mid-pair without rescanning the text.
fn validate_folded(folded: &FoldedWire) -> Result<Vec<usize>, CoreError> {
    let (length, astral_mids) = if folded.origins.is_none() {
        offsets::utf16_len_and_astral_mids(&folded.text)
    } else {
        (offsets::utf16_len(&folded.text), Vec::new())
    };
    if length != folded.utf16_length {
        return Err(CoreError::invalid_argument(format!(
            "folded_json: utf16_length is {} but text is {length} UTF-16 code units",
            folded.utf16_length
        )));
    }
    let Some(origins) = &folded.origins else {
        if folded.origin_ends.is_some() {
            return Err(CoreError::invalid_argument(
                "folded_json: origin_ends needs an origins map",
            ));
        }
        return Ok(astral_mids);
    };
    if origins.len() != folded.utf16_length {
        return Err(CoreError::invalid_argument(format!(
            "folded_json: origins has {} entries for {} UTF-16 code units",
            origins.len(),
            folded.utf16_length
        )));
    }
    if !origins.is_sorted() {
        return Err(CoreError::invalid_argument(
            "folded_json: origins must be non-decreasing",
        ));
    }
    let Some(ends) = &folded.origin_ends else {
        return Ok(Vec::new());
    };
    if ends.len() != folded.utf16_length {
        return Err(CoreError::invalid_argument(format!(
            "folded_json: origin_ends has {} entries for {} UTF-16 code units",
            ends.len(),
            folded.utf16_length
        )));
    }
    if !ends.is_sorted() {
        return Err(CoreError::invalid_argument(
            "folded_json: origin_ends must be non-decreasing",
        ));
    }
    if origins.iter().zip(ends).any(|(&start, &end)| end <= start) {
        return Err(CoreError::invalid_argument(
            "folded_json: origin_ends must end after the matching origins entry",
        ));
    }
    Ok(Vec::new())
}

/// Map one span entry, preserving an object's extra keys.
fn map_span(folded: &FoldedWire, astral_mids: &[usize], span: Value) -> Result<Value, CoreError> {
    match span {
        Value::Object(mut object) => {
            let start = offset_of("start", object.get("start"))?;
            let end = offset_of("end", object.get("end"))?;
            let (start, end) = fold_span(folded, astral_mids, start, end)?;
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
            let (start, end) = fold_span(folded, astral_mids, start, end)?;
            Ok(Value::Array(vec![Value::from(start), Value::from(end)]))
        }
        other => Err(CoreError::invalid_argument(format!(
            "spans_json: each span must be an object or a [start, end] array, found {}",
            describe(&other)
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
                "spans_json: {field:?} must be a non-negative integer, found {}",
                describe(value)
            ))
        })
}

/// Validate one folded span and map it to the original text's coordinates.
fn fold_span(
    folded: &FoldedWire,
    astral_mids: &[usize],
    start: usize,
    end: usize,
) -> Result<(usize, usize), CoreError> {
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
        // An identity fold: coordinates are the source's, widened to whole
        // scalars so a span never slices an astral surrogate pair in half.
        None => Ok(offsets::snap_utf16_span(astral_mids, start, end)),
        Some(origins) => {
            // The span starts at its first folded unit's source scalar and ends
            // at its last unit's source scalar: a fold that re-shaped a scalar
            // must never unfold to a fragment of it.
            let source_start = origins[start];
            let source_end = match &folded.origin_ends {
                Some(ends) => ends[end - 1],
                None => origins[end - 1].checked_add(1).ok_or_else(|| {
                    CoreError::invalid_argument(
                        "spans_json: folded_json origins hold an unrepresentable source offset",
                    )
                })?,
            };
            if source_end <= source_start {
                return Err(CoreError::invalid_argument(
                    "spans_json: the fold's origin maps do not span the requested output",
                ));
            }
            Ok((source_start, source_end))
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

/// Serialize an answer document.
pub(crate) fn json_of<T: Serialize>(value: &T) -> Result<String, CoreError> {
    serde_json::to_string(value)
        .map_err(|err| CoreError::internal(format!("serializing the result failed: {err}")))
}

/// The known HTTP authentication scheme table consulted by every auth-header
/// lane for membership and prefix recognition, including default
/// `auth_headers` ambiguity decisions, and used by `auth_headers_extended` and
/// `auth_headers_strict` as the known-scheme set that selects their per-scheme
/// value grammar, as a JSON array in the scanner's own canonical display casing
/// and longest-first order. Known-table schemes keep their scheme prefix in
/// every non-strict lane; ambiguous opaque-shaped unknown candidates fail closed
/// across the whole value.
///
/// Internal parity hook rather than package surface: the JavaScript suite
/// compares the package's `AUTH_HEADER_SCHEMES` constant against this, so the
/// TypeScript mirror cannot drift from the crate's table without a failure.
pub(crate) fn auth_header_schemes_json() -> Result<String, CoreError> {
    json_of(&scrub_impl::AUTH_HEADER_SCHEMES)
}

/// Every log-rule name in canonical preset order, as a JSON array.
///
/// Internal parity hook rather than package surface: the JavaScript suite
/// compares the package's `LOG_RULES_ALL` constant against this, so the
/// TypeScript mirror cannot drift from the crate's registry without a failure.
pub(crate) fn log_rules_all_json() -> Result<String, CoreError> {
    json_of(&scrub_impl::LOG_RULES_ALL_NAMES)
}

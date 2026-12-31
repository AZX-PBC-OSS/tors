#![cfg(feature = "full")]
//! Cross-surface rule parity integration test for the Rust redaction core.
//!
//! Consumes the shared matrix at `tests/redactor_rule_parity.json` unchanged
//! through `tors`'s public Rust API (`tors::redactor_impl` and
//! `tors::fold_impl`). `serde_json` and the NFKC fold modes ride on `full`, so
//! lean builds without `full` compile this target empty.

use std::collections::BTreeMap;

use serde_json::Value;
use tors::fold_impl;
use tors::redactor_impl::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledRedactor, CompiledRedactorOptions, KeyCaseFold,
    KeyMatch, LimitPolicy, QuoteMode, RedactTarget, RedactorError, Replace, RuleSpec, RuleSpecKind,
    Seg, SpanInfo, Validator,
};

type ParseResult<T> = std::result::Result<T, String>;

fn parity_opt_strings(value: &Value, field: &str) -> Option<Vec<String>> {
    value.get(field).map(|items| {
        // `null` is the binding layers' explicit empty list (`anchors` already
        // reads it that way); a required list that cannot be empty is then
        // refused by the compiler, exactly as there.
        if items.is_null() {
            return Vec::new();
        }
        items
            .as_array()
            .unwrap_or_else(|| panic!("{field} must be an array"))
            .iter()
            .map(|item| {
                item.as_str()
                    .unwrap_or_else(|| panic!("{field} entries must be strings"))
                    .to_owned()
            })
            .collect()
    })
}

fn parity_strings(value: &Value, field: &str) -> Vec<String> {
    parity_opt_strings(value, field).unwrap_or_default()
}

fn parity_str(value: &Value, field: &str) -> Option<String> {
    value.get(field).map(|entry| {
        entry
            .as_str()
            .unwrap_or_else(|| panic!("{field} must be a string"))
            .to_owned()
    })
}

/// An optional string field: absence and an explicit `null` both mean
/// "not configured", the way the binding layers read the two limit halves.
fn parity_opt_str(value: &Value, field: &str) -> ParseResult<Option<String>> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(entry) => entry
            .as_str()
            .map(|entry| Some(entry.to_owned()))
            .ok_or_else(|| format!("{field} must be a string or null")),
    }
}

/// A list field whose absence selects `default` and whose explicit `null` is
/// refused. A `url` rule's `schemes` has a documented default, and its
/// `allow_hosts` decides what stays in the clear, so `null` must never be read
/// as either one.
fn parity_defaulted_strings(
    value: &Value,
    field: &str,
    default: &[&str],
) -> ParseResult<Vec<String>> {
    match value.get(field) {
        None => Ok(default.iter().map(|entry| (*entry).to_owned()).collect()),
        Some(Value::Null) => Err(format!(
            "{field} must be an array of strings, not null: omit the field to select its default"
        )),
        Some(entry) => entry
            .as_array()
            .ok_or_else(|| format!("{field} must be an array of strings"))?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{field} entries must be strings"))
            })
            .collect(),
    }
}

/// One replacement spelling: a literal string, or the descriptor mapping every
/// binding accepts.
fn parity_replace(value: &Value) -> ParseResult<Replace> {
    if let Some(literal) = value.as_str() {
        return Ok(Replace::Literal(literal.to_owned()));
    }
    let fields = value
        .as_object()
        .ok_or_else(|| "replace must be a string or a descriptor".to_owned())?;
    let known = ["mode", "value", "template", "prefix", "mask"];
    if let Some(unknown) = fields.keys().find(|key| !known.contains(&key.as_str())) {
        return Err(format!("unknown replace field {unknown}"));
    }
    let replace = match value.get("mode").and_then(Value::as_str) {
        Some("literal") => Replace::Literal(
            parity_str(value, "value")
                .ok_or_else(|| "a literal replace needs a value".to_owned())?,
        ),
        Some("template") => Replace::Template(
            parity_str(value, "template")
                .ok_or_else(|| "a template replace needs a template".to_owned())?,
        ),
        Some("token") => Replace::Token(parity_str(value, "prefix")),
        Some("drop") => Replace::Drop,
        Some("mask_capture") => {
            Replace::MaskCapture(parity_str(value, "mask").unwrap_or_else(|| "***".to_owned()))
        }
        _ => {
            return Err(
                "replace mode must be one of ('literal', 'template', 'token', 'drop', 'mask_capture')"
                    .to_owned(),
            );
        }
    };
    Ok(replace)
}

/// The replacement that rules without their own `replace` use.
fn parity_default_replace(value: &Value) -> ParseResult<Replace> {
    match value.get("default_replace") {
        None | Some(Value::Null) => Ok(Replace::Literal("***".to_owned())),
        Some(entry) => parity_replace(entry),
    }
}

/// An optional non-negative integer field where `null` means "no limit".
fn parity_opt_usize(value: &Value, field: &str) -> ParseResult<Option<usize>> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(entry) => entry
            .as_u64()
            .and_then(|entry| usize::try_from(entry).ok())
            .map(Some)
            .ok_or_else(|| format!("{field} must be an integer or null")),
    }
}

/// The spec's limit pair as the engine's policy, with the bindings' rules:
/// `"throw"` refuses a configured replacement, and `"redact"` defaults it to
/// `"***"`.
fn parity_limit_policy(value: &Value) -> ParseResult<LimitPolicy> {
    match parity_opt_str(value, "on_limit_exceeded")?.as_deref() {
        None | Some("throw") => match parity_opt_str(value, "overflow_replacement")? {
            None => Ok(LimitPolicy::Throw),
            Some(_) => Err("overflow_replacement requires on_limit_exceeded \"redact\"".to_owned()),
        },
        Some("redact") => Ok(LimitPolicy::Redact(
            parity_opt_str(value, "overflow_replacement")?.unwrap_or_else(|| "***".to_owned()),
        )),
        Some(other) => Err(format!(
            "on_limit_exceeded must be one of (\"throw\", \"redact\"), not {other:?}"
        )),
    }
}

/// The redactor-level options a parity case carries. Every surface reads the
/// same keys, so a case that configures one exercises it everywhere.
fn parity_options(value: &Value) -> ParseResult<CompiledRedactorOptions> {
    let mut options = CompiledRedactorOptions::default();
    options.max_spans = parity_opt_usize(value, "max_spans")?;
    options.max_input_chars = parity_opt_usize(value, "max_input_chars")?;
    options.limit_policy = parity_limit_policy(value)?;
    options.max_rounds = parity_usize(value, "max_rounds", 1)?;
    Ok(options)
}

fn parity_bool(value: &Value, field: &str, default: bool) -> ParseResult<bool> {
    match value.get(field) {
        None => Ok(default),
        Some(entry) => entry
            .as_bool()
            .ok_or_else(|| format!("{field} must be a bool")),
    }
}

fn parity_named<T>(
    value: &Value,
    field: &str,
    names: &[&str],
    parse: fn(&str) -> Option<T>,
) -> ParseResult<Option<T>> {
    match parity_str(value, field) {
        None => Ok(None),
        Some(name) => parse(&name)
            .map(Some)
            .ok_or_else(|| format!("{field} must be one of {names:?}")),
    }
}

fn parity_enum<T>(
    value: &Value,
    field: &str,
    names: &[&str],
    parse: fn(&str) -> Option<T>,
    default: T,
) -> ParseResult<T> {
    Ok(parity_named(value, field, names, parse)?.unwrap_or(default))
}

fn parity_stage(value: &Value) -> ParseResult<u8> {
    match value.get("stage") {
        None => Ok(0),
        Some(entry) => entry
            .as_u64()
            .filter(|stage| *stage <= 3)
            .map(|stage| stage as u8)
            .ok_or_else(|| "stage must be in 0..=3".to_owned()),
    }
}

fn parity_usize(value: &Value, field: &str, default: usize) -> ParseResult<usize> {
    match value.get(field) {
        None => Ok(default),
        Some(entry) => entry
            .as_u64()
            .map(|entry| entry as usize)
            .ok_or_else(|| format!("{field} must be an integer")),
    }
}

fn parity_charset(value: &Value, field: &str) -> ParseResult<Charset> {
    match value.get(field) {
        Some(Value::String(name)) => Charset::from_name(name)
            .ok_or_else(|| format!("{field} must be one of {:?}", Charset::NAMES)),
        Some(Value::Object(fields)) => {
            let chars = fields
                .get("chars")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{field} charset object needs a chars string"))?;
            Charset::from_chars(chars)
                .ok_or_else(|| format!("{field} charset chars must be non-empty ASCII"))
        }
        Some(_) => Err(format!(
            "{field} must be a charset name or {{\"chars\": ...}}"
        )),
        None => Err(format!("{field} is required")),
    }
}

fn parity_segment(segment: &Value) -> ParseResult<Seg> {
    let kind = parity_str(segment, "kind").ok_or_else(|| "a segment kind".to_owned())?;
    let capture = parity_bool(segment, "capture", false)?;
    match kind.as_str() {
        "literal" => Ok(Seg::Literal {
            value: parity_str(segment, "value").ok_or_else(|| "a literal value".to_owned())?,
            case_insensitive: parity_bool(segment, "case_insensitive", false)?,
            capture,
        }),
        "run" => Ok(Seg::Run {
            charset: parity_charset(segment, "charset")?,
            min: parity_usize(segment, "min", 1)?,
            max: parity_opt_usize(segment, "max")?,
            maximal: parity_bool(segment, "maximal", true)?,
            capture,
        }),
        "repeat" => {
            let item = segment
                .get("item")
                .ok_or_else(|| "a repeat segment needs an item".to_owned())?;
            let max = segment
                .get("max")
                .and_then(Value::as_u64)
                .and_then(|entry| usize::try_from(entry).ok())
                .ok_or_else(|| "a repeat segment needs a non-negative integer max".to_owned())?;
            Ok(Seg::Repeat {
                item: Box::new(parity_segment(item)?),
                min: parity_usize(segment, "min", 1)?,
                max,
                sep: parity_opt_str(segment, "sep")?,
                capture,
            })
        }
        other => Err(format!(
            "parity adapter does not support segment kind {other:?}"
        )),
    }
}

fn parity_segments(value: &Value, field: &str) -> ParseResult<Vec<Seg>> {
    value
        .get(field)
        .and_then(|entry| entry.as_array())
        .into_iter()
        .flatten()
        .map(parity_segment)
        .collect()
}

fn parity_rule(value: &Value, default_replace: &Replace) -> ParseResult<RuleSpec> {
    let known = [
        "kind",
        "name",
        "label",
        "priority",
        "stage",
        "allow_prefixes",
        "allow_exact",
        "allow_case_insensitive",
        "builtin",
        "keys",
        "key_match",
        "separators",
        "anchors",
        "allow_spaces",
        "quote_modes",
        "case_insensitive",
        "split_camel_case",
        "separator_equivalence",
        "case_fold",
        "preserve_key",
        "literals",
        "prefixes",
        "min_tail",
        "max_tail",
        "maximal",
        "tail_charset",
        "escape_carveouts",
        "segments",
        "phrases",
        "value_segments",
        "sep_chars",
        "max_sep_bytes",
        "redact_target",
        "left_boundary",
        "right_boundary",
        "schemes",
        "allow_hosts",
        "replace",
        "validator",
    ];
    let fields = value.as_object().expect("a rule must be a mapping");
    if let Some(unknown) = fields.keys().find(|key| !known.contains(&key.as_str())) {
        return Err(format!("unknown rule field {unknown}"));
    }
    let kind_name = parity_str(value, "builtin");
    let kind = match parity_str(value, "kind").as_deref().expect("a kind") {
        "builtin" => {
            let spec = kind_name.expect("a builtin rule names its built-in spec");
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(&spec)
                    .ok_or_else(|| format!("unknown builtin {spec:?}"))?,
            }
        }
        "kv" => RuleSpecKind::Kv {
            keys: parity_strings(value, "keys"),
            key_match: parity_enum(
                value,
                "key_match",
                &KeyMatch::NAMES,
                KeyMatch::from_name,
                KeyMatch::Exact,
            )?,
            separators: parity_str(value, "separators").unwrap_or_else(|| "._-".to_owned()),
            anchors: match parity_opt_strings(value, "anchors") {
                None => vec![Anchor::Query, Anchor::Conninfo],
                Some(names) => names
                    .iter()
                    .map(|name| {
                        Anchor::from_name(name).ok_or_else(|| format!("unknown anchor {name:?}"))
                    })
                    .collect::<ParseResult<Vec<_>>>()?,
            },
            allow_spaces: parity_bool(value, "allow_spaces", false)?,
            quote_modes: match parity_opt_strings(value, "quote_modes") {
                None => vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted],
                Some(names) => names
                    .iter()
                    .map(|name| {
                        QuoteMode::from_name(name)
                            .ok_or_else(|| format!("unknown quote mode {name:?}"))
                    })
                    .collect::<ParseResult<Vec<_>>>()?,
            },
            case_insensitive: parity_bool(value, "case_insensitive", true)?,
            split_camel_case: parity_bool(value, "split_camel_case", false)?,
            separator_equivalence: parity_bool(value, "separator_equivalence", false)?,
            case_fold: parity_enum(
                value,
                "case_fold",
                &KeyCaseFold::NAMES,
                KeyCaseFold::from_name,
                KeyCaseFold::Ascii,
            )?,
            preserve_key: parity_bool(value, "preserve_key", true)?,
        },
        "prefix" => RuleSpecKind::Prefix {
            prefixes: parity_strings(value, "prefixes"),
            min_tail: parity_usize(value, "min_tail", 8)?,
            max_tail: value
                .get("max_tail")
                .and_then(|entry| entry.as_u64())
                .map(|entry| entry as usize),
            maximal: parity_bool(value, "maximal", true)?,
            tail_charset: parity_enum(
                value,
                "tail_charset",
                &Charset::NAMES,
                Charset::from_name,
                Charset::Token,
            )?,
            case_insensitive: parity_bool(value, "case_insensitive", false)?,
            left: parity_enum(
                value,
                "left_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::Token,
            )?,
            right: parity_enum(
                value,
                "right_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::None,
            )?,
            escape_carveouts: parity_bool(value, "escape_carveouts", false)?,
        },
        "segment" => RuleSpecKind::Segment {
            segments: parity_segments(value, "segments")?,
            case_insensitive: parity_bool(value, "case_insensitive", false)?,
            left: parity_enum(
                value,
                "left_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::Word,
            )?,
            right: parity_enum(
                value,
                "right_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::Word,
            )?,
        },
        "context" => RuleSpecKind::Context {
            phrases: parity_strings(value, "phrases"),
            value_segments: parity_segments(value, "value_segments")?,
            sep_chars: parity_str(value, "sep_chars").unwrap_or_else(|| " \t:#-.".to_owned()),
            max_sep_bytes: parity_usize(value, "max_sep_bytes", 8)?,
            case_insensitive: parity_bool(value, "case_insensitive", true)?,
            left: parity_enum(
                value,
                "left_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::Word,
            )?,
            right: parity_enum(
                value,
                "right_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::Word,
            )?,
            target: parity_enum(
                value,
                "redact_target",
                &RedactTarget::NAMES,
                RedactTarget::from_name,
                RedactTarget::Value,
            )?,
        },
        "literals" => RuleSpecKind::Literals {
            literals: parity_strings(value, "literals"),
            case_insensitive: parity_bool(value, "case_insensitive", false)?,
            left: parity_enum(
                value,
                "left_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::None,
            )?,
            right: parity_enum(
                value,
                "right_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::None,
            )?,
        },
        "url" => RuleSpecKind::Url {
            schemes: parity_defaulted_strings(value, "schemes", &["http", "https"])?,
            allow_hosts: parity_defaulted_strings(value, "allow_hosts", &[])?,
        },
        other => return Err(format!("unknown kind {other:?}")),
    };
    let validator = match value.get("validator") {
        None | Some(Value::Null) => None,
        Some(entry) => {
            let name = entry
                .as_str()
                .ok_or_else(|| "validator must be a string".to_owned())?;
            Some(
                Validator::from_name(name)
                    .ok_or_else(|| format!("validator must be one of {:?}", Validator::NAMES))?,
            )
        }
    };
    Ok(RuleSpec {
        name: parity_str(value, "name").expect("a name"),
        label: parity_str(value, "label"),
        priority: value
            .get("priority")
            .map(|entry| {
                entry
                    .as_i64()
                    .and_then(|priority| i16::try_from(priority).ok())
                    .expect("priority must be in -32768..=32767")
            })
            .unwrap_or(0),
        stage: parity_stage(value)?,
        validator,
        allow_prefixes: parity_strings(value, "allow_prefixes"),
        allow_exact: parity_strings(value, "allow_exact"),
        allow_case_insensitive: parity_bool(value, "allow_case_insensitive", false)?,
        replace: Some(match value.get("replace") {
            None | Some(Value::Null) => default_replace.clone(),
            Some(entry) => parity_replace(entry)?,
        }),
        kind,
    })
}

fn parity_redactor(case: &Value) -> ParseResult<CompiledRedactor> {
    let default_replace = parity_default_replace(case)?;
    let specs = case["rules"]
        .as_array()
        .expect("a rule sequence")
        .iter()
        .map(|rule| parity_rule(rule, &default_replace))
        .collect::<ParseResult<Vec<_>>>()?;
    CompiledRedactor::compile_with_options(specs, parity_options(case)?)
        .map_err(|err| err.message().to_owned())
}

/// A case's expected span list as `(start, end, rule, label)`, the shape every
/// surface's span report carries.
fn parity_expected_spans(value: &Value) -> Vec<(usize, usize, String, String)> {
    value
        .as_array()
        .expect("a span list")
        .iter()
        .map(|span| {
            (
                span["start"].as_u64().expect("a span start") as usize,
                span["end"].as_u64().expect("a span end") as usize,
                span["rule"].as_str().expect("a span rule").to_owned(),
                span["label"].as_str().expect("a span label").to_owned(),
            )
        })
        .collect()
}

fn parity_spans(spans: &[SpanInfo]) -> Vec<(usize, usize, String, String)> {
    spans
        .iter()
        .map(|span| (span.start, span.end, span.rule.clone(), span.label.clone()))
        .collect()
}

fn parity_char_slice(text: &str, start: usize, end: usize) -> String {
    text.chars().skip(start).take(end - start).collect()
}

fn parity_expected_slices(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("a slice list")
        .iter()
        .map(|slice| slice.as_str().expect("a slice string").to_owned())
        .collect()
}

/// A case's expected label list, the shape every surface's classification
/// answers with.
fn parity_labels(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("a label list")
        .iter()
        .map(|label| label.as_str().expect("a label").to_owned())
        .collect()
}

fn parity_fold_mode(case: &Value, name: &str) -> fold_impl::Mode {
    let mode_name = case["fold_mode"].as_str().unwrap_or("ascii_printable");
    fold_impl::Mode::from_name(mode_name)
        .unwrap_or_else(|| panic!("parity case {name}: unknown fold mode {mode_name:?}"))
}

/// One scan per method that reads the full pipeline, so a runtime refusal is
/// asserted at every entry point that must not answer a partial result.
fn parity_pipeline_scans(
    redactor: &CompiledRedactor,
    text: &str,
    mode: fold_impl::Mode,
) -> Vec<(&'static str, std::result::Result<(), RedactorError>)> {
    let fullstop = mode.folds_fullstop();
    vec![
        ("scrub", redactor.scrub(text).map(|_| ())),
        (
            "scrub_folded",
            redactor
                .scrub_folded(text, mode, fullstop, None)
                .map(|_| ()),
        ),
        ("scrub_report", redactor.scrub_report(text).map(|_| ())),
        ("find_spans", redactor.find_spans(text, true).map(|_| ())),
        (
            "find_spans_folded",
            redactor
                .find_spans_folded(text, mode, fullstop, None, true)
                .map(|_| ()),
        ),
    ]
}

/// The report methods that can never answer a fail-closed value.
fn parity_report_scans(
    redactor: &CompiledRedactor,
    text: &str,
    mode: fold_impl::Mode,
) -> Vec<(&'static str, std::result::Result<(), RedactorError>)> {
    let fullstop = mode.folds_fullstop();
    vec![
        ("scrub_report", redactor.scrub_report(text).map(|_| ())),
        ("find_spans", redactor.find_spans(text, true).map(|_| ())),
        (
            "find_spans_folded",
            redactor
                .find_spans_folded(text, mode, fullstop, None, true)
                .map(|_| ()),
        ),
    ]
}

const PARITY_TOP_LEVEL_KEYS: &[&str] = &["comment", "cases", "refusals"];

const PARITY_OPTION_KEYS: &[&str] = &[
    "max_rounds",
    "max_spans",
    "max_input_chars",
    "on_limit_exceeded",
    "overflow_replacement",
    "default_replace",
];

const PARITY_CASE_KEYS: &[&str] = &[
    "name",
    "rules",
    "text",
    "fold_mode",
    "scrub",
    "contains",
    "spans",
    "span_slices",
    "labels",
    "report_counts",
    "scrub_folded",
    "contains_folded",
    "spans_folded",
    "spans_folded_slices",
    "labels_folded",
    "runtime_error",
    "report_error",
];

const PARITY_REFUSAL_KEYS: &[&str] = &["name", "rules", "refusal_code"];

const PARITY_FOLDED_DEPENDENT_KEYS: &[&str] = &[
    "contains_folded",
    "spans_folded",
    "spans_folded_slices",
    "labels_folded",
];

fn validate_parity_matrix_schema(matrix: &Value) -> ParseResult<()> {
    let top = matrix
        .as_object()
        .ok_or_else(|| "parity matrix must be a JSON object".to_owned())?;
    let mut unknown_top: Vec<&str> = top
        .keys()
        .map(String::as_str)
        .filter(|key| !PARITY_TOP_LEVEL_KEYS.contains(key))
        .collect();
    unknown_top.sort_unstable();
    if !unknown_top.is_empty() {
        return Err(format!(
            "parity matrix has unknown top-level keys: {unknown_top:?}"
        ));
    }
    let mut missing_top: Vec<&str> = PARITY_TOP_LEVEL_KEYS
        .iter()
        .copied()
        .filter(|key| !top.contains_key(*key))
        .collect();
    missing_top.sort_unstable();
    if !missing_top.is_empty() {
        return Err(format!(
            "parity matrix is missing top-level keys: {missing_top:?}"
        ));
    }

    let cases = top["cases"]
        .as_array()
        .ok_or_else(|| "parity matrix cases must be an array".to_owned())?;
    for case in cases {
        let obj = case
            .as_object()
            .ok_or_else(|| "parity case must be a JSON object".to_owned())?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>");
        let mut unknown: Vec<&str> = obj
            .keys()
            .map(String::as_str)
            .filter(|key| !PARITY_CASE_KEYS.contains(key) && !PARITY_OPTION_KEYS.contains(key))
            .collect();
        unknown.sort_unstable();
        if !unknown.is_empty() {
            return Err(format!(
                "parity case {name:?} has unknown keys: {unknown:?}"
            ));
        }
        if !obj.contains_key("scrub_folded") {
            let mut orphaned: Vec<&str> = PARITY_FOLDED_DEPENDENT_KEYS
                .iter()
                .copied()
                .filter(|key| obj.contains_key(*key))
                .collect();
            orphaned.sort_unstable();
            if !orphaned.is_empty() {
                return Err(format!(
                    "parity case {name:?} has orphaned folded keys without scrub_folded: {orphaned:?}"
                ));
            }
        }
        if obj.contains_key("report_counts") && !obj.contains_key("spans") {
            return Err(format!(
                "parity case {name:?} has orphaned key \"report_counts\" without \"spans\""
            ));
        }
        if obj.contains_key("span_slices") && !obj.contains_key("spans") {
            return Err(format!(
                "parity case {name:?} has orphaned key \"span_slices\" without \"spans\""
            ));
        }
        if obj.contains_key("spans_folded_slices") && !obj.contains_key("spans_folded") {
            return Err(format!(
                "parity case {name:?} has orphaned key \"spans_folded_slices\" without \"spans_folded\""
            ));
        }
        if let (Some(slices), Some(spans)) = (obj.get("span_slices"), obj.get("spans"))
            && slices.as_array().map(Vec::len) != spans.as_array().map(Vec::len)
        {
            return Err(format!(
                "parity case {name:?} span_slices length differs from spans"
            ));
        }
        if let (Some(slices), Some(spans)) =
            (obj.get("spans_folded_slices"), obj.get("spans_folded"))
            && slices.as_array().map(Vec::len) != spans.as_array().map(Vec::len)
        {
            return Err(format!(
                "parity case {name:?} spans_folded_slices length differs from spans_folded"
            ));
        }
    }

    let refusals = top["refusals"]
        .as_array()
        .ok_or_else(|| "parity matrix refusals must be an array".to_owned())?;
    for refusal in refusals {
        let obj = refusal
            .as_object()
            .ok_or_else(|| "parity refusal must be a JSON object".to_owned())?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>");
        let mut unknown: Vec<&str> = obj
            .keys()
            .map(String::as_str)
            .filter(|key| !PARITY_REFUSAL_KEYS.contains(key) && !PARITY_OPTION_KEYS.contains(key))
            .collect();
        unknown.sort_unstable();
        if !unknown.is_empty() {
            return Err(format!(
                "parity refusal {name:?} has unknown keys: {unknown:?}"
            ));
        }
    }
    Ok(())
}

#[test]
fn parity_matrix_schema_validator_rejects_unknown_and_orphaned_keys() {
    let err = validate_parity_matrix_schema(&serde_json::json!({
        "comment": "",
        "cases": [],
        "refusals": [],
        "extra_top": true,
    }))
    .unwrap_err();
    assert!(err.contains("extra_top"), "{err}");

    let err = validate_parity_matrix_schema(&serde_json::json!({
        "comment": "",
        "cases": [{"name": "typo-case", "rules": [], "text": "x", "scrub": "x", "scurb": "x"}],
        "refusals": [],
    }))
    .unwrap_err();
    assert!(err.contains("typo-case") && err.contains("scurb"), "{err}");

    let err = validate_parity_matrix_schema(&serde_json::json!({
        "comment": "",
        "cases": [],
        "refusals": [{"name": "typo-refusal", "rules": [], "refusal_cod": "invalid_spec"}],
    }))
    .unwrap_err();
    assert!(
        err.contains("typo-refusal") && err.contains("refusal_cod"),
        "{err}"
    );

    let err = validate_parity_matrix_schema(&serde_json::json!({
        "comment": "",
        "cases": [{"name": "orphan-folded", "rules": [], "text": "x", "scrub": "x", "spans_folded": []}],
        "refusals": [],
    }))
    .unwrap_err();
    assert!(
        err.contains("orphan-folded") && err.contains("spans_folded"),
        "{err}"
    );

    let err = validate_parity_matrix_schema(&serde_json::json!({
        "comment": "",
        "cases": [{"name": "orphan-counts", "rules": [], "text": "x", "scrub": "x", "report_counts": {}}],
        "refusals": [],
    }))
    .unwrap_err();
    assert!(
        err.contains("orphan-counts") && err.contains("report_counts"),
        "{err}"
    );
}

#[test]
fn rules_match_the_cross_surface_parity_matrix() {
    let matrix: Value =
        serde_json::from_str(include_str!("redactor_rule_parity.json")).expect("the matrix parses");
    validate_parity_matrix_schema(&matrix).unwrap_or_else(|err| panic!("{err}"));
    for case in matrix["cases"].as_array().expect("match cases") {
        let name = case["name"].as_str().expect("a case name");
        let redactor =
            parity_redactor(case).unwrap_or_else(|err| panic!("parity case {name} refused: {err}"));
        let text = case["text"].as_str().expect("a text");
        if let Some(code) = case["runtime_error"].as_str() {
            for (method, result) in
                parity_pipeline_scans(&redactor, text, parity_fold_mode(case, name))
            {
                let error = result.err().unwrap_or_else(|| {
                    panic!("parity case {name}: {method} answered instead of refusing")
                });
                assert_eq!(
                    error.kind().as_str(),
                    code,
                    "parity case {name}: {method} refused for another reason: {}",
                    error.message()
                );
            }
            continue;
        }
        let expected = case["scrub"].as_str().expect("an expected output");
        assert_eq!(
            redactor.scrub(text).expect("the scan runs").into_owned(),
            expected,
            "parity case {name}"
        );
        if let Some(code) = case["report_error"].as_str() {
            let mode = parity_fold_mode(case, name);
            if let Some(folded) = case.get("scrub_folded") {
                assert_eq!(
                    redactor
                        .scrub_folded(text, mode, mode.folds_fullstop(), None)
                        .expect("the policy answers")
                        .into_owned(),
                    folded.as_str().expect("an expected folded output"),
                    "parity case {name}: scrub_folded"
                );
            }
            for (method, result) in parity_report_scans(&redactor, text, mode) {
                let error = result.err().unwrap_or_else(|| {
                    panic!("parity case {name}: {method} answered instead of refusing")
                });
                assert_eq!(
                    error.kind().as_str(),
                    code,
                    "parity case {name}: {method} refused for another reason: {}",
                    error.message()
                );
            }
            continue;
        }
        // A combined case carries the wider scan expectations; each one is
        // asserted when present, so a surface that wires only the plain scrub
        // cannot pass the document.
        if let Some(expected) = case.get("contains") {
            assert_eq!(
                redactor.contains(text).expect("the scan runs"),
                expected.as_bool().expect("a contains flag"),
                "parity case {name}: contains"
            );
        }
        let expected_spans = case.get("spans").map(parity_expected_spans);
        if let Some(expected_spans) = &expected_spans {
            let found = redactor.find_spans(text, true).expect("the scan runs");
            assert_eq!(
                parity_spans(&found),
                *expected_spans,
                "parity case {name}: find_spans"
            );
            if let Some(slices) = case.get("span_slices") {
                let expected_slices = parity_expected_slices(slices);
                let actual_slices: Vec<String> = found
                    .iter()
                    .map(|span| parity_char_slice(text, span.start, span.end))
                    .collect();
                assert_eq!(
                    actual_slices, expected_slices,
                    "parity case {name}: span slices"
                );
            }
        }
        if let Some(labels) = case.get("labels") {
            assert_eq!(
                redactor.matched_labels(text).expect("the scan runs"),
                parity_labels(labels),
                "parity case {name}: matched_labels"
            );
        }
        if let Some(counts) = case.get("report_counts") {
            let expected_spans = expected_spans
                .as_ref()
                .unwrap_or_else(|| panic!("parity case {name}: report_counts needs spans"));
            let report = redactor.scrub_report(text).expect("the scan runs");
            assert_eq!(report.text, expected, "parity case {name}: report text");
            assert_eq!(
                parity_spans(&report.spans),
                *expected_spans,
                "parity case {name}: report spans"
            );
            if let Some(slices) = case.get("span_slices") {
                let expected_slices = parity_expected_slices(slices);
                let actual_slices: Vec<String> = report
                    .spans
                    .iter()
                    .map(|span| parity_char_slice(text, span.start, span.end))
                    .collect();
                assert_eq!(
                    actual_slices, expected_slices,
                    "parity case {name}: report span slices"
                );
            }
            let reported: BTreeMap<&str, usize> = report
                .counts
                .iter()
                .map(|(rule, count)| (rule.as_str(), *count))
                .collect();
            let declared: BTreeMap<&str, usize> = counts
                .as_object()
                .expect("a count map")
                .iter()
                .map(|(rule, count)| (rule.as_str(), count.as_u64().expect("a count") as usize))
                .collect();
            assert_eq!(reported, declared, "parity case {name}: report counts");
        }
        if let Some(expected) = case.get("scrub_folded") {
            let mode_name = case["fold_mode"].as_str().expect("a fold mode");
            let mode = fold_impl::Mode::from_name(mode_name)
                .unwrap_or_else(|| panic!("parity case {name}: unknown fold mode"));
            let fullstop = mode.folds_fullstop();
            assert_eq!(
                redactor
                    .scrub_folded(text, mode, fullstop, None)
                    .expect("the scan runs")
                    .into_owned(),
                expected.as_str().expect("an expected output"),
                "parity case {name}: scrub_folded"
            );
            assert_eq!(
                redactor
                    .contains_folded(text, mode, fullstop, None)
                    .expect("the scan runs"),
                case["contains_folded"]
                    .as_bool()
                    .expect("a contains_folded flag"),
                "parity case {name}: contains_folded"
            );
            let folded_found = redactor
                .find_spans_folded(text, mode, fullstop, None, true)
                .expect("the scan runs");
            assert_eq!(
                parity_spans(&folded_found),
                parity_expected_spans(&case["spans_folded"]),
                "parity case {name}: find_spans_folded"
            );
            if let Some(slices) = case.get("spans_folded_slices") {
                let expected_slices = parity_expected_slices(slices);
                let actual_slices: Vec<String> = folded_found
                    .iter()
                    .map(|span| parity_char_slice(text, span.start, span.end))
                    .collect();
                assert_eq!(
                    actual_slices, expected_slices,
                    "parity case {name}: find_spans_folded slices"
                );
            }
            if let Some(labels) = case.get("labels_folded") {
                assert_eq!(
                    redactor
                        .matched_labels_folded(text, mode, fullstop, None)
                        .expect("the scan runs"),
                    parity_labels(labels),
                    "parity case {name}: matched_labels_folded"
                );
            }
        }
    }
    for case in matrix["refusals"].as_array().expect("refusal cases") {
        let name = case["name"].as_str().expect("a case name");
        let err = parity_redactor(case)
            .err()
            .unwrap_or_else(|| panic!("parity refusal {name} was accepted"));
        assert!(!err.is_empty(), "a refusal carried no message");
    }
}

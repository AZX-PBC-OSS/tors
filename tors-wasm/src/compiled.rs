//! The compiled `Redactor` and `KeyMatcher`: the portable JSON rule schema,
//! its fail-closed conversion into `tors-core`'s declarative engine, and the
//! report documents the WASM handles return.
//!
//! The schema is the one `tors.CompiledRedactor` takes as a Python mapping, so
//! a rule set written for the Python binding compiles here unchanged:
//!
//! ```json
//! {
//!   "rules": [...],
//!   "default_replace": "***",
//!   "salt": null,
//!   "max_spans": null,
//!   "max_input_chars": null,
//!   "on_limit_exceeded": "throw",
//!   "overflow_replacement": null,
//!   "max_rounds": 1
//! }
//! ```
//!
//! `max_input_chars` caps the Unicode scalar values one scan accepts,
//! `max_rounds` (default `1`) bounds how many value-changing rounds one scan
//! may run so a cascade of rules can converge, and `on_limit_exceeded` selects
//! what a scan past a compiled limit answers:
//! `"throw"` (the default) refuses, while `"redact"` answers fail-closed with
//! `overflow_replacement` (default `"***"`, never a rule's own replacement).
//! Span reports and matched-label classifications refuse either way: they
//! cannot be fabricated from text the engine did not scan.
//!
//! Every object in it is closed: an unknown field, an unknown charset /
//! boundary / validator / replacement / rule-kind spelling, or a value the
//! engine refuses is a failure before one byte of text is scanned. A typo in a
//! redaction config is a missing redaction, so silence is the one answer this
//! layer never gives. The codes are:
//!
//! - `invalid_json` — the argument is not JSON at all;
//! - `invalid_spec` — JSON, but not a spec this schema accepts (unknown field,
//!   missing or wrong-typed value, out-of-range integer, segment budget,
//!   and every compile-time rule constraint);
//! - `invalid_rule` — an unknown named term (rule kind, charset, boundary,
//!   validator, replacement mode, segment kind, anchor, quote mode, redact
//!   target, key-match mode, key case-fold mode, `builtin` spec);
//! - `span_limit_exceeded` / `char_limit_exceeded` / `input_limit_exceeded` /
//!   `round_limit_exceeded` for a scan that ran past a compiled budget:
//!   `max_spans`, a valid `max_chars` cap while folding, `max_input_chars`, or
//!   the round cap (including the growth ceiling a later round may expand to).
//!
//! # Hostile specs
//!
//! The document is parsed with `serde_json`'s own nesting limit, then the
//! conversion charges every segment — nested `repeat.item` entries included —
//! against `tors-core`'s `MAX_SEGMENTS` budget before recursing, so a
//! caller-supplied config cannot drive the walk deeper than the engine itself
//! allows. All spec integers are bounded to [`MAX_BINDING_INTEGER`]
//! (`u32::MAX`) so the host and the `wasm32` module accept exactly the same
//! documents, and the engine's narrower semantic caps (`MAX_ROUNDS`,
//! `MAX_SEP_BYTES`, `MAX_REPEAT`) apply on top. This JSON conversion and the
//! Python mapping are thin frontends over the shared `RuleSpec` schema.
//!
//! Every span these methods report is a UTF-16 code-unit offset, the unit a
//! JavaScript string indexes with (see [`crate::offsets`]).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use tors::fold_impl;
use tors::redactor_impl::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher, CompiledRedactor,
    CompiledRedactorOptions, KeyCaseFold, KeyMatch, KeyMatcherOptions, KeyMode, LimitPolicy,
    LimitedKeyMatcher, MAX_BINDING_INTEGER, MAX_RULES, MAX_SEGMENTS, QuoteMode, REPLACE_MODE_NAMES,
    RULE_KIND_NAMES, RedactTarget, RedactorError, Replace, RuleSpec, RuleSpecKind,
    SEGMENT_KIND_NAMES, Seg, Validator,
};

use crate::core;
use crate::core::{
    accepted, describe, json_of, parse_enum, parse_fold_mode, parse_json, resolve_fold_fullstop,
};
use crate::error::{CoreError, ErrorCode};
use crate::offsets;

// --- the field walk -------------------------------------------------------

/// Lazy display wrapper so error context `"rule {name:?}"` is only formatted on
/// failure paths.
#[derive(Clone, Copy)]
struct RuleName<'a>(&'a str);

impl fmt::Display for RuleName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule {:?}", self.0)
    }
}

/// Field extractor for polymorphic spec nodes (rules, segments, replacements,
/// charsets, boundaries) where unknown vocabulary terms must fail with
/// `invalid_rule` while structural and unknown-field errors fail with
/// `invalid_spec`.
struct Fields(Map<String, Value>);

impl Fields {
    fn of(value: Value, what: &str) -> Result<Self, CoreError> {
        match value {
            Value::Object(map) => Ok(Self(map)),
            other => Err(CoreError::invalid_spec(format!(
                "{what} must be a mapping, found {}",
                describe(&other)
            ))),
        }
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        self.0.remove(key)
    }

    fn required(&mut self, key: &str, what: &str) -> Result<Value, CoreError> {
        self.take(key)
            .ok_or_else(|| CoreError::invalid_spec(format!("{what} needs a {key:?} field")))
    }

    fn take_str(&mut self, key: &str) -> Result<Option<String>, CoreError> {
        match self.take(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(other) => Err(CoreError::invalid_spec(format!(
                "{key} must be a string, found {}",
                describe(&other)
            ))),
        }
    }

    fn required_str(&mut self, key: &str, what: &str) -> Result<String, CoreError> {
        self.take_str(key)?
            .ok_or_else(|| CoreError::invalid_spec(format!("{what} needs a {key:?} field")))
    }

    fn take_bool(&mut self, key: &str, default: bool) -> Result<bool, CoreError> {
        match self.take(key) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Bool(flag)) => Ok(flag),
            Some(other) => Err(CoreError::invalid_spec(format!(
                "{key} must be a bool, found {}",
                describe(&other)
            ))),
        }
    }

    /// A `bool` field that refuses an explicit `null`; an absent field is
    /// `false`. Every other boolean in the spec reads `null` as "use the
    /// default"; `allow_case_insensitive` and a `literals` rule's
    /// `case_insensitive` are the fields whose absence is a stated default and
    /// whose `null` is a config error, so a document cannot silently drop an
    /// exemption's case folding or a literal's.
    fn take_strict_bool(&mut self, key: &str) -> Result<bool, CoreError> {
        match self.take(key) {
            None => Ok(false),
            Some(Value::Bool(flag)) => Ok(flag),
            Some(other) => Err(CoreError::invalid_spec(format!(
                "{key} must be a bool, found {}",
                describe(&other)
            ))),
        }
    }

    fn take_int(&mut self, key: &str) -> Result<Option<i64>, CoreError> {
        match self.take(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(number)) => number.as_i64().map(Some).ok_or_else(|| {
                CoreError::invalid_spec(format!("{key} must be an integer, found {number}"))
            }),
            Some(other) => Err(CoreError::invalid_spec(format!(
                "{key} must be an integer, found {}",
                describe(&other)
            ))),
        }
    }

    fn take_int_or(&mut self, key: &str, default: i64) -> Result<i64, CoreError> {
        Ok(self.take_int(key)?.unwrap_or(default))
    }

    fn take_usize(&mut self, key: &str) -> Result<Option<usize>, CoreError> {
        self.take_int(key)?.map(|v| to_usize(v, key)).transpose()
    }

    fn take_usize_or(&mut self, key: &str, default: usize) -> Result<usize, CoreError> {
        Ok(self.take_usize(key)?.unwrap_or(default))
    }

    fn take_opt_with<T>(
        &mut self,
        key: &str,
        parse: impl FnOnce(Value) -> Result<T, CoreError>,
    ) -> Result<Option<T>, CoreError> {
        match self.take(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => parse(value).map(Some),
        }
    }

    /// Take a list-of-names field. Missing is `None` (caller's default applies);
    /// an explicit `null` is an explicit empty list (e.g. `"anchors": null`
    /// means "any anchor", matching the Python mapping).
    fn take_names(
        &mut self,
        key: &str,
        what: impl fmt::Display,
    ) -> Result<Option<Vec<String>>, CoreError> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Null) => Ok(Some(Vec::new())),
            Some(value) => names_of(value, key, &what).map(Some),
        }
    }

    /// Take a list-of-names field whose absence selects `default` and whose
    /// explicit `null` is refused.
    ///
    /// Every other list field reads `null` as an empty list, which is right for
    /// a field whose absence means "nothing declared". A `url` rule's two lists
    /// are different: `schemes` carries a documented default, so reading `null`
    /// as that default would turn a value that failed to load into a silent
    /// policy choice, and `allow_hosts` decides which hosts stay in the clear,
    /// so a mistyped `null` must be reported rather than quietly exempting
    /// nothing. Omission is the one spelling for "use the default".
    fn take_names_or(
        &mut self,
        key: &str,
        what: impl fmt::Display,
        default: &[&str],
    ) -> Result<Vec<String>, CoreError> {
        match self.take(key) {
            None => Ok(default.iter().map(|entry| (*entry).to_owned()).collect()),
            Some(Value::Null) => Err(CoreError::invalid_spec(format!(
                "{what} {key} must be an array of strings, not null: omit the field to select its default"
            ))),
            Some(value) => names_of(value, key, &what),
        }
    }

    /// Refuse whatever the schema did not define.
    fn finish(self, what: impl fmt::Display) -> Result<(), CoreError> {
        if self.0.is_empty() {
            return Ok(());
        }
        Err(unknown_fields(self.0, &what))
    }
}

fn unknown_fields(map: Map<String, Value>, what: &dyn fmt::Display) -> CoreError {
    let mut names: Vec<&str> = map.keys().map(String::as_str).collect();
    names.sort_unstable();
    CoreError::invalid_spec(format!("{what} has unknown field(s): {}", names.join(", ")))
}

/// Split a JSON array of strings, naming the owning spec object on failure.
fn names_of(value: Value, key: &str, what: &dyn fmt::Display) -> Result<Vec<String>, CoreError> {
    match value {
        Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                Value::String(name) => Ok(name),
                other => Err(CoreError::invalid_spec(format!(
                    "{what} {key} entries must be strings, found {}",
                    describe(&other)
                ))),
            })
            .collect(),
        other => Err(CoreError::invalid_spec(format!(
            "{what} {key} must be an array of strings, found {}",
            describe(&other)
        ))),
    }
}

/// A spec integer as a `usize`, bounded to [`MAX_BINDING_INTEGER`] so the host
/// and the `wasm32` module accept the same documents.
fn to_usize(value: i64, key: &str) -> Result<usize, CoreError> {
    usize::try_from(value)
        .ok()
        .filter(|value| *value <= MAX_BINDING_INTEGER)
        .ok_or_else(|| {
            CoreError::invalid_spec(format!(
                "{key} must be an integer in 0..={MAX_BINDING_INTEGER}, got {value}"
            ))
        })
}

fn parse_enum_list<T>(
    label: &str,
    names: Vec<String>,
    mut parse: impl FnMut(&str) -> Option<T>,
    allowed: &[&str],
) -> Result<Vec<T>, CoreError> {
    names
        .into_iter()
        .map(|name| parse_enum(label, &name, &mut parse, allowed, ErrorCode::InvalidRule))
        .collect()
}

// --- the polymorphic leaves -----------------------------------------------

/// A charset: one of [`Charset::NAMES`], or `{"chars": "<non-empty ASCII>"}`.
fn charset(value: Value) -> Result<Charset, CoreError> {
    match value {
        Value::String(name) => parse_enum(
            "charset",
            &name,
            Charset::from_name,
            &Charset::NAMES,
            ErrorCode::InvalidRule,
        ),
        Value::Object(_) => {
            let mut fields = Fields::of(value, "a charset mapping")?;
            let chars = fields.required_str("chars", "a charset mapping")?;
            fields.finish("a charset mapping")?;
            Charset::from_chars(&chars).ok_or_else(|| {
                CoreError::invalid_spec("charset chars must be a non-empty ASCII char set")
            })
        }
        other => Err(CoreError::invalid_spec(format!(
            "charset must be a name or a mapping, found {}",
            describe(&other)
        ))),
    }
}

/// A boundary: one of [`Boundary::NAMES`], or `{"exclude": <charset>}`.
fn boundary(value: Value) -> Result<Boundary, CoreError> {
    match value {
        Value::String(name) => parse_enum(
            "boundary",
            &name,
            Boundary::from_name,
            &Boundary::NAMES,
            ErrorCode::InvalidRule,
        ),
        Value::Object(_) => {
            let mut fields = Fields::of(value, "a boundary mapping")?;
            let exclude = fields.required("exclude", "a boundary mapping")?;
            fields.finish("a boundary mapping")?;
            Ok(Boundary::Exclude(charset(exclude)?))
        }
        other => Err(CoreError::invalid_spec(format!(
            "boundary must be a name or a mapping, found {}",
            describe(&other)
        ))),
    }
}

/// A replacement: a literal string, or a `{"mode": ...}` descriptor.
fn replace(value: Value) -> Result<Replace, CoreError> {
    match value {
        Value::String(literal) => Ok(Replace::Literal(literal)),
        Value::Object(_) => {
            let mut fields = Fields::of(value, "a replace descriptor")?;
            let mode = fields.required_str("mode", "a replace descriptor")?;
            let replace = match mode.as_str() {
                "literal" => Replace::Literal(fields.required_str("value", "a literal replace")?),
                "template" => {
                    Replace::Template(fields.required_str("template", "a template replace")?)
                }
                "token" => Replace::Token(fields.take_str("prefix")?),
                "drop" => Replace::Drop,
                "mask_capture" => Replace::MaskCapture(
                    fields.take_str("mask")?.unwrap_or_else(|| "***".to_owned()),
                ),
                other => {
                    return Err(CoreError::invalid_rule(format!(
                        "replace mode must be one of ({}), not {other:?}",
                        accepted(REPLACE_MODE_NAMES)
                    )));
                }
            };
            fields.finish("a replace descriptor")?;
            Ok(replace)
        }
        other => Err(CoreError::invalid_spec(format!(
            "replace must be a string or a descriptor mapping, found {}",
            describe(&other)
        ))),
    }
}

fn validator(value: Value) -> Result<Validator, CoreError> {
    match value {
        Value::String(name) => parse_enum(
            "validator",
            &name,
            Validator::from_name,
            &Validator::NAMES,
            ErrorCode::InvalidRule,
        ),
        other => Err(CoreError::invalid_spec(format!(
            "validator must be a string, found {}",
            describe(&other)
        ))),
    }
}

// --- segments -------------------------------------------------------------

/// One segment, charging the rule's segment budget before following a nested
/// `repeat.item` (the core refuses the spec at compile time too; this is what
/// keeps the conversion's own recursion bounded first).
fn segment(value: Value, remaining: &mut usize) -> Result<Seg, CoreError> {
    if *remaining == 0 {
        return Err(CoreError::invalid_spec(format!(
            "segments must hold at most {MAX_SEGMENTS} entries, including nested repeat items"
        )));
    }
    *remaining -= 1;
    let mut fields = Fields::of(value, "a segment")?;
    let kind = fields.required_str("kind", "a segment")?;
    let segment = match kind.as_str() {
        "literal" => Seg::Literal {
            value: fields.required_str("value", "a literal segment")?,
            case_insensitive: fields.take_bool("case_insensitive", false)?,
            capture: fields.take_bool("capture", false)?,
        },
        "run" => Seg::Run {
            charset: charset(fields.required("charset", "a run segment")?)?,
            min: fields.take_usize_or("min", 1)?,
            max: fields.take_usize("max")?,
            maximal: fields.take_bool("maximal", true)?,
            capture: fields.take_bool("capture", false)?,
        },
        "delimited" => {
            let delim = fields.required_str("delim", "a delimited segment")?;
            if delim.len() != 1 || !delim.is_ascii() {
                return Err(CoreError::invalid_spec(
                    "delimited delim must be exactly one ASCII byte",
                ));
            }
            let delim = delim.as_bytes()[0];
            let charset = charset(fields.required("charset", "a delimited segment")?)?;
            Seg::Delimited {
                delim,
                charset,
                min_parts: fields.take_usize_or("min_parts", 1)?,
                max_parts: fields.take_usize("max_parts")?,
                min_part_len: fields.take_usize_or("min_part_len", 1)?,
                max_part_len: fields.take_usize("max_part_len")?,
                trailing_delim: fields.take_bool("trailing_delim", false)?,
                capture: fields.take_bool("capture", false)?,
            }
        }
        "repeat" => {
            let item = segment(fields.required("item", "a repeat segment")?, remaining)?;
            let min = fields.take_usize_or("min", 1)?;
            let max = fields
                .take_usize("max")?
                .ok_or_else(|| CoreError::invalid_spec("a repeat segment needs a \"max\" field"))?;
            Seg::Repeat {
                item: Box::new(item),
                min,
                max,
                sep: fields.take_str("sep")?,
                capture: fields.take_bool("capture", false)?,
            }
        }
        other => {
            return Err(CoreError::invalid_rule(format!(
                "segment kind must be one of ({}), not {other:?}",
                accepted(SEGMENT_KIND_NAMES)
            )));
        }
    };
    fields.finish("a segment")?;
    Ok(segment)
}

fn segments(value: Value) -> Result<Vec<Seg>, CoreError> {
    let Value::Array(items) = value else {
        return Err(CoreError::invalid_spec(format!(
            "segments must be an array of segments, found {}",
            describe(&value)
        )));
    };
    let mut remaining = MAX_SEGMENTS;
    items
        .into_iter()
        .map(|item| segment(item, &mut remaining))
        .collect()
}

// --- rules ----------------------------------------------------------------

fn rule(value: Value, default_replace: &Replace) -> Result<RuleSpec, CoreError> {
    let mut fields = Fields::of(value, "a rule")?;
    let kind_name = fields.required_str("kind", "a rule")?;
    let name = fields.required_str("name", "a rule")?;
    let ctx = RuleName(&name);
    let label = fields.take_str("label")?;
    let priority = fields.take_int_or("priority", 0)?;
    let priority = i16::try_from(priority).map_err(|_| {
        CoreError::invalid_spec(format!(
            "priority must be in {}..={}, got {priority}",
            i16::MIN,
            i16::MAX
        ))
    })?;
    let stage = fields.take_int_or("stage", 0)?;
    let stage = u8::try_from(stage)
        .ok()
        .filter(|stage| *stage <= 3)
        .ok_or_else(|| CoreError::invalid_spec(format!("stage must be in 0..=3, got {stage}")))?;
    let validator = fields.take_opt_with("validator", validator)?;
    let allow_prefixes = fields
        .take_names("allow_prefixes", ctx)?
        .unwrap_or_default();
    let allow_exact = fields.take_names("allow_exact", ctx)?.unwrap_or_default();
    let allow_case_insensitive = fields.take_strict_bool("allow_case_insensitive")?;
    let replace = fields
        .take_opt_with("replace", replace)?
        .unwrap_or_else(|| default_replace.clone());
    let kind = match kind_name.as_str() {
        "builtin" => {
            let spec = fields.required_str("builtin", "a builtin rule")?;
            let builtin = BuiltinRule::parse(&spec).ok_or_else(|| {
                CoreError::invalid_rule(format!(
                    "builtin must name a known rule ('log:<rule>', 'secret:<rule>' or 'pii:<rule>') or one of ({}), not {spec:?}",
                    BuiltinRule::preset_specs_quoted()
                ))
            })?;
            RuleSpecKind::Builtin { builtin }
        }
        "prefix" => RuleSpecKind::Prefix {
            prefixes: fields.take_names("prefixes", ctx)?.unwrap_or_default(),
            min_tail: fields.take_usize_or("min_tail", 8)?,
            max_tail: fields.take_usize("max_tail")?,
            maximal: fields.take_bool("maximal", true)?,
            tail_charset: fields
                .take_opt_with("tail_charset", charset)?
                .unwrap_or(Charset::Token),
            case_insensitive: fields.take_bool("case_insensitive", false)?,
            left: fields
                .take_opt_with("left_boundary", boundary)?
                .unwrap_or(Boundary::Token),
            right: fields
                .take_opt_with("right_boundary", boundary)?
                .unwrap_or(Boundary::None),
            escape_carveouts: fields.take_bool("escape_carveouts", false)?,
        },
        "segment" => RuleSpecKind::Segment {
            segments: fields
                .take_opt_with("segments", segments)?
                .unwrap_or_default(),
            case_insensitive: fields.take_bool("case_insensitive", false)?,
            left: fields
                .take_opt_with("left_boundary", boundary)?
                .unwrap_or(Boundary::Word),
            right: fields
                .take_opt_with("right_boundary", boundary)?
                .unwrap_or(Boundary::Word),
        },
        "context" => {
            let sep_chars = fields
                .take_str("sep_chars")?
                .unwrap_or_else(|| " \t:#-.".to_owned());
            let target = match fields.take_str("redact_target")? {
                None => RedactTarget::Value,
                Some(name) => parse_enum(
                    "redact_target",
                    &name,
                    RedactTarget::from_name,
                    &RedactTarget::NAMES,
                    ErrorCode::InvalidRule,
                )?,
            };
            RuleSpecKind::Context {
                phrases: fields.take_names("phrases", ctx)?.unwrap_or_default(),
                value_segments: fields
                    .take_opt_with("value_segments", segments)?
                    .unwrap_or_default(),
                sep_chars,
                max_sep_bytes: fields.take_usize_or("max_sep_bytes", 8)?,
                case_insensitive: fields.take_bool("case_insensitive", true)?,
                left: fields
                    .take_opt_with("left_boundary", boundary)?
                    .unwrap_or(Boundary::Word),
                right: fields
                    .take_opt_with("right_boundary", boundary)?
                    .unwrap_or(Boundary::Word),
                target,
            }
        }
        "kv" => {
            let key_match = match fields.take_str("key_match")? {
                None => KeyMatch::Exact,
                Some(name) => parse_enum(
                    "key_match",
                    &name,
                    KeyMatch::from_name,
                    &KeyMatch::NAMES,
                    ErrorCode::InvalidRule,
                )?,
            };
            let anchors = match fields.take_names("anchors", ctx)? {
                None => vec![Anchor::Query, Anchor::Conninfo],
                Some(names) => {
                    parse_enum_list("anchors entries", names, Anchor::from_name, &Anchor::NAMES)?
                }
            };
            let quote_modes = match fields.take_names("quote_modes", ctx)? {
                None => vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted],
                Some(names) => parse_enum_list(
                    "quote_modes entries",
                    names,
                    QuoteMode::from_name,
                    &QuoteMode::NAMES,
                )?,
            };
            RuleSpecKind::Kv {
                keys: fields.take_names("keys", ctx)?.unwrap_or_default(),
                key_match,
                separators: fields
                    .take_str("separators")?
                    .unwrap_or_else(|| "._-".to_owned()),
                anchors,
                allow_spaces: fields.take_bool("allow_spaces", false)?,
                quote_modes,
                case_insensitive: fields.take_bool("case_insensitive", true)?,
                split_camel_case: fields.take_bool("split_camel_case", false)?,
                separator_equivalence: fields.take_bool("separator_equivalence", false)?,
                case_fold: match fields.take_str("case_fold")? {
                    None => KeyCaseFold::Ascii,
                    Some(name) => parse_enum(
                        "case_fold",
                        &name,
                        KeyCaseFold::from_name,
                        &KeyCaseFold::NAMES,
                        ErrorCode::InvalidRule,
                    )?,
                },
                preserve_key: fields.take_bool("preserve_key", true)?,
            }
        }
        "literals" => RuleSpecKind::Literals {
            literals: fields.take_names("literals", ctx)?.unwrap_or_default(),
            // `null` here is a config error, not a default: silently reading
            // it as `false` would stop matching a differently-cased literal.
            case_insensitive: fields.take_strict_bool("case_insensitive")?,
            left: fields
                .take_opt_with("left_boundary", boundary)?
                .unwrap_or(Boundary::None),
            right: fields
                .take_opt_with("right_boundary", boundary)?
                .unwrap_or(Boundary::None),
        },
        // A URL is redacted as one whole token: there is no capture for a
        // frame replacement to preserve and no narrower text for a validator
        // to judge, so the engine refuses both on this kind.
        "url" => RuleSpecKind::Url {
            schemes: fields.take_names_or("schemes", ctx, &["http", "https"])?,
            allow_hosts: fields.take_names_or("allow_hosts", ctx, &[])?,
        },
        other => {
            return Err(CoreError::invalid_rule(format!(
                "kind must be one of ({}), not {other:?}",
                accepted(RULE_KIND_NAMES)
            )));
        }
    };
    fields.finish(ctx)?;
    Ok(RuleSpec {
        name,
        label,
        priority,
        stage,
        validator,
        allow_prefixes,
        allow_exact,
        allow_case_insensitive,
        replace: Some(replace),
        kind,
    })
}

// --- the redactor ---------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedactorSpec {
    rules: Vec<Value>,
    #[serde(default)]
    default_replace: Option<Value>,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    max_spans: Option<i64>,
    #[serde(default)]
    max_input_chars: Option<i64>,
    #[serde(default)]
    on_limit_exceeded: Option<String>,
    #[serde(default)]
    overflow_replacement: Option<String>,
    // A non-Option integer is what makes `null` (and every non-integer) an
    // `invalid_spec` rather than a silent default: serde refuses the type, and
    // an absent field takes the engine's own default.
    #[serde(default = "default_max_rounds")]
    max_rounds: i64,
}

/// The round budget an absent `max_rounds` takes, read from the engine so the
/// schema cannot drift from the documented default.
fn default_max_rounds() -> i64 {
    CompiledRedactorOptions::default().max_rounds as i64
}

/// Resolve the spec's `on_limit_exceeded`/`overflow_replacement` pair into the
/// engine's fail-closed policy, with the spec's own vocabulary for a bad value:
/// the spec is closed, so a document that configures one half of the pair
/// wrongly refuses whole (see [`core::parse_limit_policy`]).
fn parse_limit_policy(
    on_limit_exceeded: Option<&str>,
    overflow_replacement: Option<String>,
) -> Result<LimitPolicy, CoreError> {
    core::parse_limit_policy(
        on_limit_exceeded,
        overflow_replacement.as_deref(),
        ErrorCode::InvalidSpec,
    )
}

/// A compiled rule set: parse once, scan many texts.
pub struct Redactor(CompiledRedactor);

impl Redactor {
    /// Compile the JSON spec (the schema in the module docs).
    pub fn from_json(spec_json: &str) -> Result<Self, CoreError> {
        let value: Value = parse_json("spec_json", spec_json)?;
        Self::from_value(value)
    }

    fn from_value(value: Value) -> Result<Self, CoreError> {
        let spec: RedactorSpec = serde_json::from_value(value)
            .map_err(|err| CoreError::invalid_spec(format!("the redactor spec: {err}")))?;
        let max_spans = spec
            .max_spans
            .map(|value| to_usize(value, "max_spans"))
            .transpose()?;
        let max_input_chars = spec
            .max_input_chars
            .map(|value| to_usize(value, "max_input_chars"))
            .transpose()?;
        let max_rounds = to_usize(spec.max_rounds, "max_rounds")?;
        let default_replace = match spec.default_replace {
            None => Replace::Literal("***".to_owned()),
            Some(value) => replace(value)?,
        };
        if spec.rules.len() > MAX_RULES {
            return Err(CoreError::invalid_spec(format!(
                "rules must hold at most {MAX_RULES} entries, found {}",
                spec.rules.len()
            )));
        }
        let specs = spec
            .rules
            .into_iter()
            .map(|value| rule(value, &default_replace))
            .collect::<Result<Vec<_>, _>>()?;
        let limit_policy =
            parse_limit_policy(spec.on_limit_exceeded.as_deref(), spec.overflow_replacement)?;
        // `CompiledRedactorOptions` is non-exhaustive outside the engine's own
        // crate, so the option set is built from its defaults field by field.
        let mut options = CompiledRedactorOptions::default();
        options.salt = spec.salt;
        options.max_spans = max_spans;
        options.max_input_chars = max_input_chars;
        options.max_rounds = max_rounds;
        options.limit_policy = limit_policy;
        let compiled = CompiledRedactor::compile_with_options(specs, options)
            .map_err(|error| CoreError::invalid_spec(error.message().to_owned()))?;
        Ok(Self(compiled))
    }

    /// The most Unicode scalar values one scan accepts, or `None` for no cap.
    pub fn max_input_chars(&self) -> Option<u32> {
        // The spec bounds the cap to `u32`, so narrowing the engine's value
        // back to the spec's unit is lossless.
        self.0.max_input_chars().map(|max| max as u32)
    }

    /// The replacement a `"redact"` overflow answers with, or `None` under
    /// `"throw"`.
    pub fn overflow_replacement(&self) -> Option<String> {
        self.0.overflow_replacement().map(str::to_owned)
    }

    /// The redacted text.
    pub fn scrub(&self, text: &str) -> Result<String, CoreError> {
        self.0
            .scrub(text)
            .map(|out| out.into_owned())
            .map_err(scan_error)
    }

    /// Does at least one rule fire?
    pub fn contains(&self, text: &str) -> Result<bool, CoreError> {
        self.0.contains(text).map_err(scan_error)
    }

    /// The labels of the rules that fire, as a JSON string array in `str::cmp`
    /// order, deduplicated, each rule's `label` (its `name` when the spec set
    /// none). When the compared calls complete within their configured budgets,
    /// non-empty exactly when [`Self::contains`] answers `true` and equal to
    /// the labels `find_spans_json(text, false)` reports.
    ///
    /// A classification can never be fabricated from a text the scan did not
    /// examine, so a limit overflow always refuses, whatever the compiled
    /// policy (even where [`Self::contains`] returns `true` under `"redact"`),
    /// and `max_spans` is not consulted.
    pub fn matched_labels_json(&self, text: &str) -> Result<String, CoreError> {
        let labels = self.0.matched_labels(text).map_err(scan_error)?;
        json_of(&labels)
    }

    /// [`Self::matched_labels_json`] after folding: the labels of the rules
    /// that fire over the raw text or the folded text, as a JSON string array
    /// in `str::cmp` order. `mode`, `fold_fullstop`, `max_chars` and `mask`
    /// mean what they mean in [`Self::scrub_folded`]. When the compared calls
    /// complete within their configured budgets, the answer is non-empty
    /// exactly when [`Self::contains_folded`] is `true` and equal to the
    /// labels `find_spans_folded_json(..., false, ...)` reports; limit
    /// overflows still refuse under `"redact"` and `max_spans` is not
    /// consulted.
    pub fn matched_labels_folded_json(
        &self,
        text: &str,
        mode: Option<&str>,
        fold_fullstop: Option<bool>,
        max_chars: Option<usize>,
        mask: fold_impl::PrintabilityMask<'_>,
    ) -> Result<String, CoreError> {
        let (mode, fold_fullstop) = fold_options(mode, fold_fullstop)?;
        let labels = self
            .0
            .matched_labels_folded_masked(text, mode, fold_fullstop, max_chars, mask)
            .map_err(scan_error)?;
        json_of(&labels)
    }

    /// The redaction spans as JSON, in UTF-16 code units.
    ///
    /// With `resolve_overlaps`, each stage's resolved spans are replayed.
    /// Overlapping candidates merge into one fail-closed union except
    /// same-value `context` alternatives (`redact_target = "value"` with
    /// non-empty values sharing a value start) or exact-value
    /// capture-targeting `kv` alternatives (shared non-empty capture and
    /// closing boundary), where the ranked winner emits its own geometry. Any
    /// incompatible candidate joining the cluster reverts it to the whole
    /// union. A frame-preserving winner also falls back to the whole union when
    /// the union expands past it or a non-empty losing candidate's redaction
    /// window lies outside its capture, except an exact same-span full-match
    /// override against a non-empty capture. Without it, every rule's surviving
    /// candidates are reported unresolved, so a partial overlap shows both
    /// spans.
    pub fn find_spans_json(&self, text: &str, resolve_overlaps: bool) -> Result<String, CoreError> {
        let spans = self
            .0
            .find_spans(text, resolve_overlaps)
            .map_err(scan_error)?;
        spans_document(text, spans)
    }

    /// The spans a folded scan redacts, as JSON in UTF-16 code units.
    ///
    /// `mode`, `fold_fullstop` and `max_chars` mean what they mean in
    /// [`Self::scrub_folded`]; `resolve_overlaps` selects between the resolved
    /// spans and every lane's surviving candidates. Resolved spans follow the
    /// same fail-closed overlap rules as [`Self::find_spans_json`] across every
    /// stage and round, including fail-closed obligations projected from an
    /// earlier stage's raw lane when its anchor was consumed. Folded provenance
    /// adds one exception to those rules: a fold-only candidate never forms a
    /// same-value alternative with a raw-lane or projected obligation, so mixed
    /// clusters fall back to the fail-closed union; a projected raw-shadow
    /// obligation keeps its authority when it outranks a competing candidate
    /// and a candidate that displaces it must cover the obligation's capture,
    /// while an equal-priority fold-widened alternative may replace the raw
    /// winner only when its capture covers the losing capture. The exact
    /// same-span full-match override applies only within one lane and never
    /// against a projected obligation. With
    /// `resolve_overlaps == false` the scan is input-only and does not add
    /// those projected obligations, so it is not necessarily a superset of the
    /// resolved report. A limit overflow always refuses, whatever the compiled
    /// policy: a report can never be fabricated from a text the engine did not
    /// scan.
    pub fn find_spans_folded_json(
        &self,
        text: &str,
        mode: Option<&str>,
        fold_fullstop: Option<bool>,
        max_chars: Option<usize>,
        resolve_overlaps: bool,
        mask: fold_impl::PrintabilityMask<'_>,
    ) -> Result<String, CoreError> {
        let (mode, fold_fullstop) = fold_options(mode, fold_fullstop)?;
        let spans = self
            .0
            .find_spans_folded_masked(text, mode, fold_fullstop, max_chars, resolve_overlaps, mask)
            .map_err(scan_error)?;
        spans_document(text, spans)
    }

    /// The scrubbed text, the per-rule counts, and the spans (JSON).
    pub fn scrub_report_json(&self, text: &str) -> Result<String, CoreError> {
        let report = self.0.scrub_report(text).map_err(scan_error)?;
        let mut spans: Vec<SpanWire> = report.spans.into_iter().map(SpanWire::from).collect();
        offsets::remap_codepoint_spans(text, &mut spans, |s| (&mut s.start, &mut s.end));
        let counts: BTreeMap<String, usize> = report.counts.into_iter().collect();
        json_of(&ReportWire {
            text: report.text,
            counts,
            spans,
        })
    }

    /// Fold the text under `mode`, redact what the folded text reveals, and
    /// splice the ORIGINAL text, so the fold can only reveal a secret, never
    /// rewrite unrelated bytes or hide one: detection also scans the raw text
    /// across every stage and round, so anything `scrub` redacts this redacts
    /// too. When an earlier folded edit consumes a later rule's anchor,
    /// boundary, or replacement-created trigger (including a control-dropped
    /// separator), the raw lane's obligation is projected fail closed over the
    /// surviving window; the collapsed output keeps only frames the earlier
    /// stage left verbatim, so it can be more compact than `scrub`'s staged
    /// output. Prefer `mode = Some("nfkc_default_ignorable")` when multiline
    /// boundaries must stay intact.
    ///
    /// `mode` is one of the seven fold modes; absent means `"ascii_printable"`,
    /// which drops `\t`, `\n`, and `\r` along with other non-printable
    /// scalars. `fold_fullstop` turns `U+3002` into `.` and defaults per mode (`true` for
    /// the NFKC modes, `false` for the table modes); an explicit `true` with a
    /// table mode is refused. `max_chars` caps the folded output: a valid cap
    /// exceeded is `char_limit_exceeded`. `mask` marks the scalar positions of
    /// the caller's neutralized lone surrogates; printability-sensitive modes
    /// treat them as non-printable in every stage.
    pub fn scrub_folded(
        &self,
        text: &str,
        mode: Option<&str>,
        fold_fullstop: Option<bool>,
        max_chars: Option<usize>,
        mask: fold_impl::PrintabilityMask<'_>,
    ) -> Result<String, CoreError> {
        let (mode, fold_fullstop) = fold_options(mode, fold_fullstop)?;
        self.0
            .scrub_folded_masked(text, mode, fold_fullstop, max_chars, mask)
            .map(|out| out.into_owned())
            .map_err(scan_error)
    }

    /// Does at least one rule fire over the folded text or the raw text?
    ///
    /// [`Self::scrub_folded`]'s fire predicate without the splice: the same
    /// `mode`, `fold_fullstop` and `max_chars` apply, so a rule that fires
    /// answers `true` even when its replacement reproduces the match.
    /// Validators read the capture each lane scanned, so a candidate whose
    /// folded capture passes its validator fires here exactly as it splices
    /// there. `mask` is [`Self::scrub_folded`]'s: printability-sensitive modes
    /// treat the caller's neutralized lone surrogates as non-printable.
    pub fn contains_folded(
        &self,
        text: &str,
        mode: Option<&str>,
        fold_fullstop: Option<bool>,
        max_chars: Option<usize>,
        mask: fold_impl::PrintabilityMask<'_>,
    ) -> Result<bool, CoreError> {
        let (mode, fold_fullstop) = fold_options(mode, fold_fullstop)?;
        self.0
            .contains_folded_masked(text, mode, fold_fullstop, max_chars, mask)
            .map_err(scan_error)
    }
}

/// Resolve a folded scan's `mode`/`fold_fullstop` pair, exactly as
/// [`Redactor::scrub_folded`] does.
fn fold_options(
    mode: Option<&str>,
    fold_fullstop: Option<bool>,
) -> Result<(fold_impl::Mode, bool), CoreError> {
    let mode = parse_fold_mode(mode)?;
    let fold_fullstop = resolve_fold_fullstop(mode, fold_fullstop)?;
    Ok((mode, fold_fullstop))
}

/// A span report as JSON, in UTF-16 code-unit offsets of `text`.
fn spans_document(
    text: &str,
    spans: Vec<tors::redactor_impl::SpanInfo>,
) -> Result<String, CoreError> {
    let mut spans: Vec<SpanWire> = spans.into_iter().map(SpanWire::from).collect();
    offsets::remap_codepoint_spans(text, &mut spans, |s| (&mut s.start, &mut s.end));
    json_of(&spans)
}

/// Classify a scan refusal by the code the boundary reports.
fn scan_error(error: RedactorError) -> CoreError {
    core::scrub_error(error, ErrorCode::InvalidSpec)
}

/// One redaction span in the wire documents.
#[derive(Serialize)]
struct SpanWire {
    start: usize,
    end: usize,
    rule: String,
    label: String,
}

impl From<tors::redactor_impl::SpanInfo> for SpanWire {
    fn from(span: tors::redactor_impl::SpanInfo) -> Self {
        Self {
            start: span.start,
            end: span.end,
            rule: span.rule,
            label: span.label,
        }
    }
}

/// `scrub_report`'s document.
#[derive(Serialize)]
struct ReportWire {
    text: String,
    counts: BTreeMap<String, usize>,
    spans: Vec<SpanWire>,
}

// --- the key matcher ------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyMatcherSpec {
    keys: Vec<String>,
    #[serde(default)]
    exact_keys: Option<Vec<String>>,
    #[serde(default = "default_key_mode")]
    match_mode: String,
    #[serde(default = "default_separators")]
    separators: String,
    #[serde(default = "default_true")]
    case_insensitive: bool,
    // A non-Option `String` is what makes `null` (and every non-string) an
    // `invalid_spec` rather than a silent default: serde refuses the type, and
    // an absent field takes the documented `"ascii"`.
    #[serde(default = "default_key_case_fold")]
    case_fold: String,
    // A non-Option `bool` is what makes `null` (and every non-boolean) an
    // `invalid_spec` rather than a silent default: serde refuses the type, and
    // an absent field takes the documented `false`.
    #[serde(default)]
    split_camel_case: bool,
    #[serde(default)]
    separator_equivalence: bool,
    // Both limit fields are nullable: absent and `null` are "unbounded" and
    // `"throw"` (the engine's default), while every wrong-typed value stays an
    // `invalid_spec`.
    #[serde(default)]
    max_input_chars: Option<i64>,
    #[serde(default)]
    on_limit_exceeded: Option<String>,
}

fn default_key_mode() -> String {
    match KeyMatcherOptions::default().mode {
        KeyMode::Exact => "exact",
        KeyMode::Segment => "segment",
        KeyMode::Substring => "substring",
    }
    .to_owned()
}

fn default_separators() -> String {
    KeyMatcherOptions::default().separators
}

fn default_true() -> bool {
    KeyMatcherOptions::default().case_insensitive
}

fn default_key_case_fold() -> String {
    KeyMatcherOptions::default().case_fold.as_str().to_owned()
}

/// A compiled sensitive-key matcher over metadata key paths.
pub struct KeyMatcher(LimitedKeyMatcher);

impl KeyMatcher {
    /// Compile the JSON spec:
    /// `{ keys, match_mode?, separators?, exact_keys?, case_insensitive?,
    /// case_fold?, split_camel_case?, separator_equivalence?, max_input_chars?,
    /// on_limit_exceeded? }`.
    ///
    /// `max_input_chars` caps the Unicode scalar values one query may hold.
    /// `on_limit_exceeded` selects what a query past it answers: `"throw"`
    /// (the default) refuses with `input_limit_exceeded`, while `"match"`
    /// fails closed for `is_sensitive` and still refuses `matching_key`.
    pub fn from_json(spec_json: &str) -> Result<Self, CoreError> {
        let value: Value = parse_json("spec_json", spec_json)?;
        let spec: KeyMatcherSpec = serde_json::from_value(value)
            .map_err(|err| CoreError::invalid_spec(format!("the key matcher spec: {err}")))?;
        let max_input_chars = spec
            .max_input_chars
            .map(|value| to_usize(value, "max_input_chars"))
            .transpose()?;
        let mode = parse_enum(
            "match_mode",
            &spec.match_mode,
            KeyMode::from_name,
            &KeyMode::NAMES,
            ErrorCode::InvalidRule,
        )?;
        let mut options = KeyMatcherOptions::default();
        options.mode = mode;
        options.separators = spec.separators;
        options.case_insensitive = spec.case_insensitive;
        options.case_fold = parse_enum(
            "case_fold",
            &spec.case_fold,
            KeyCaseFold::from_name,
            &KeyCaseFold::NAMES,
            ErrorCode::InvalidRule,
        )?;
        options.split_camel_case = spec.split_camel_case;
        options.separator_equivalence = spec.separator_equivalence;
        let limit_policy = core::parse_key_limit_policy(
            spec.on_limit_exceeded.as_deref(),
            ErrorCode::InvalidSpec,
        )?;
        let compiled = CompiledKeyMatcher::compile_with_options(
            spec.keys,
            spec.exact_keys.unwrap_or_default(),
            options,
        )
        .map_err(|error| CoreError::invalid_spec(error.message().to_owned()))?;
        Ok(Self(LimitedKeyMatcher::new(
            compiled,
            max_input_chars,
            limit_policy,
        )))
    }

    /// Is `key` sensitive?
    pub fn is_sensitive(&self, key: &str) -> Result<bool, CoreError> {
        self.0.is_sensitive(key).map_err(scan_error)
    }

    /// The matched pattern in its registration spelling, or `None`.
    pub fn matching_key(&self, key: &str) -> Result<Option<String>, CoreError> {
        self.0
            .matching_key(key)
            .map(|hit| hit.map(str::to_owned))
            .map_err(scan_error)
    }

    /// The most Unicode scalar values one query accepts, or `None` for no cap.
    pub fn max_input_chars(&self) -> Option<u32> {
        // The spec bounds the cap to `u32`, so narrowing the engine's value
        // back to the spec's unit is lossless.
        self.0.max_input_chars().map(|max| max as u32)
    }

    /// What a query past the cap answers: `"throw"` or `"match"`.
    pub fn on_limit_exceeded(&self) -> &'static str {
        self.0.limit_policy().as_str()
    }
}

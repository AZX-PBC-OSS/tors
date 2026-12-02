//! The compiled `Redactor` and `KeyMatcher`: the portable JSON rule schema,
//! its fail-closed conversion into `tors-core`'s declarative engine, and the
//! report documents the WASM handles return.
//!
//! The schema is the one `tors.CompiledRedactor` takes as a Python mapping, so
//! a rule set written for the Python binding compiles here unchanged:
//!
//! ```json
//! {"rules": [...], "default_replace": "***", "salt": null, "max_spans": null}
//! ```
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
//!   target, key-match mode, `builtin` spec);
//! - `span_limit_exceeded` / `char_limit_exceeded` — a scan ran past the
//!   compiled `max_spans` budget, or a valid `max_chars` cap was exceeded
//!   while folding.
//!
//! # Hostile specs
//!
//! The document is parsed with `serde_json`'s own nesting limit, then the
//! conversion charges every segment — nested `repeat.item` entries included —
//! against `tors-core`'s `MAX_SEGMENTS` budget before recursing, so a
//! caller-supplied config cannot drive the walk deeper than the engine itself
//! allows. All spec integers are bounded to `u32::MAX` so the host and the
//! `wasm32` module accept exactly the same documents.
//!
//! Every span these methods report is a UTF-16 code-unit offset, the unit a
//! JavaScript string indexes with (see [`crate::offsets`]).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};

use tors::redactor_impl::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher, CompiledRedactor, KeyMatch,
    KeyMode, MAX_RULES, MAX_SEGMENTS, QuoteMode, RedactTarget, RedactorError, RedactorErrorKind,
    Replace, RuleSpec, RuleSpecKind, Seg, Validator,
};

use crate::core::{accepted, json_of, parse_fold_mode, parse_json};
use crate::error::CoreError;
use crate::offsets;

/// The rule kinds, in documentation order.
const RULE_KIND_NAMES: &[&str] = &["builtin", "prefix", "segment", "context", "kv"];
/// The segment kinds, in documentation order.
const SEGMENT_KIND_NAMES: &[&str] = &["literal", "run", "delimited", "repeat"];
/// The replacement modes, in documentation order.
const REPLACE_MODE_NAMES: &[&str] = &["literal", "template", "token", "drop", "mask_capture"];

// --- the field walk -------------------------------------------------------

/// One spec object's fields, so a parser can take what the schema defines and
/// then refuse whatever is left over. `serde`'s `deny_unknown_fields` cannot
/// express the per-kind field sets (a `segment` rule carrying `prefixes` is a
/// typo, not an ignored extra), so the conversion owns the closed-set check.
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

    /// Take a list-of-names field. Missing is `None` (the caller's default
    /// applies); an explicit `null` is an explicit empty list, the Python
    /// mapping's spelling — which is why an explicit empty `anchors` means
    /// "any anchor" rather than "the documented default anchors".
    fn take_names(&mut self, key: &str, what: &str) -> Result<Option<Vec<String>>, CoreError> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Null) => Ok(Some(Vec::new())),
            Some(Value::Array(items)) => {
                let mut names = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::String(name) => names.push(name),
                        other => {
                            return Err(CoreError::invalid_spec(format!(
                                "{what} {key} entries must be strings, found {}",
                                describe(&other)
                            )));
                        }
                    }
                }
                Ok(Some(names))
            }
            Some(other) => Err(CoreError::invalid_spec(format!(
                "{what} {key} must be an array of strings, found {}",
                describe(&other)
            ))),
        }
    }

    /// Refuse whatever the schema did not define.
    fn finish(self, what: &str) -> Result<(), CoreError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let mut names: Vec<&str> = self.0.keys().map(String::as_str).collect();
        names.sort_unstable();
        Err(CoreError::invalid_spec(format!(
            "{what} has unknown field(s): {}",
            names.join(", ")
        )))
    }
}

/// The JSON kind of a refused value, the type name a Python `TypeError` would
/// carry. Deliberately not the value itself: a message must not echo a
/// caller-supplied config blob back into a log.
fn describe(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a bool",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "a mapping",
    }
}

/// Split a list-of-names value, the one walk both the optional and the
/// required spellings use.
fn names_of(value: Value, key: &str, what: &str) -> Result<Vec<String>, CoreError> {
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

/// A spec integer as a `usize`, bounded to `u32::MAX` so the host and the
/// `wasm32` module accept the same documents.
fn to_usize(value: i64, key: &str) -> Result<usize, CoreError> {
    u32::try_from(value)
        .map(|value| value as usize)
        .map_err(|_| {
            CoreError::invalid_spec(format!(
                "{key} must be an integer in 0..={}, got {value}",
                u32::MAX
            ))
        })
}

fn to_optional_usize(value: Option<i64>, key: &str) -> Result<Option<usize>, CoreError> {
    value.map(|value| to_usize(value, key)).transpose()
}

// --- the polymorphic leaves -----------------------------------------------

/// A charset: one of [`Charset::NAMES`], or `{"chars": "<non-empty ASCII>"}`.
fn charset(value: Value) -> Result<Charset, CoreError> {
    match value {
        Value::String(name) => Charset::from_name(&name).ok_or_else(|| {
            CoreError::invalid_rule(format!(
                "charset must be one of ({}), not {name:?}",
                accepted(&Charset::NAMES)
            ))
        }),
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
        Value::String(name) => Boundary::from_name(&name).ok_or_else(|| {
            CoreError::invalid_rule(format!(
                "boundary must be one of ({}), not {name:?}",
                accepted(&Boundary::NAMES)
            ))
        }),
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
        Value::String(name) => Validator::from_name(&name).ok_or_else(|| {
            CoreError::invalid_rule(format!(
                "validator must be one of ({}), not {name:?}",
                accepted(&Validator::NAMES)
            ))
        }),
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
        "run" => {
            let charset = charset(fields.required("charset", "a run segment")?)?;
            let min = fields.take_int_or("min", 1)?;
            let max = fields.take_int("max")?;
            Seg::Run {
                charset,
                min: to_usize(min, "min")?,
                max: to_optional_usize(max, "max")?,
                maximal: fields.take_bool("maximal", true)?,
                capture: fields.take_bool("capture", false)?,
            }
        }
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
                min_parts: to_usize(fields.take_int_or("min_parts", 1)?, "min_parts")?,
                max_parts: to_optional_usize(fields.take_int("max_parts")?, "max_parts")?,
                min_part_len: to_usize(fields.take_int_or("min_part_len", 1)?, "min_part_len")?,
                max_part_len: to_optional_usize(fields.take_int("max_part_len")?, "max_part_len")?,
                trailing_delim: fields.take_bool("trailing_delim", false)?,
                capture: fields.take_bool("capture", false)?,
            }
        }
        "repeat" => {
            let item = segment(fields.required("item", "a repeat segment")?, remaining)?;
            let min = to_usize(fields.take_int_or("min", 1)?, "min")?;
            let max = fields
                .take_int("max")?
                .ok_or_else(|| CoreError::invalid_spec("a repeat segment needs a \"max\" field"))?;
            let max = to_usize(max, "max")?;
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
    let validator = match fields.take("validator") {
        None | Some(Value::Null) => None,
        Some(value) => Some(validator(value)?),
    };
    let allow_prefixes = fields
        .take_names("allow_prefixes", &format!("rule {name:?}"))?
        .unwrap_or_default();
    let allow_exact = fields
        .take_names("allow_exact", &format!("rule {name:?}"))?
        .unwrap_or_default();
    let replace = match fields.take("replace") {
        None | Some(Value::Null) => default_replace.clone(),
        Some(value) => replace(value)?,
    };
    let kind = match kind_name.as_str() {
        "builtin" => {
            let spec = fields.required_str("builtin", "a builtin rule")?;
            let builtin = BuiltinRule::parse(&spec).ok_or_else(|| {
                CoreError::invalid_rule(format!(
                    "builtin must be 'log:<rule>', 'secret:<rule>' or 'pii:<rule>' naming a known rule, not {spec:?}"
                ))
            })?;
            RuleSpecKind::Builtin { builtin }
        }
        "prefix" => RuleSpecKind::Prefix {
            prefixes: fields
                .take_names("prefixes", &format!("rule {name:?}"))?
                .unwrap_or_default(),
            min_tail: to_usize(fields.take_int_or("min_tail", 8)?, "min_tail")?,
            max_tail: to_optional_usize(fields.take_int("max_tail")?, "max_tail")?,
            maximal: fields.take_bool("maximal", true)?,
            tail_charset: match fields.take("tail_charset") {
                None | Some(Value::Null) => Charset::Token,
                Some(value) => charset(value)?,
            },
            case_insensitive: fields.take_bool("case_insensitive", false)?,
            left: match fields.take("left_boundary") {
                None | Some(Value::Null) => Boundary::Token,
                Some(value) => boundary(value)?,
            },
            right: match fields.take("right_boundary") {
                None | Some(Value::Null) => Boundary::None,
                Some(value) => boundary(value)?,
            },
            escape_carveouts: fields.take_bool("escape_carveouts", false)?,
        },
        "segment" => RuleSpecKind::Segment {
            segments: match fields.take("segments") {
                None | Some(Value::Null) => Vec::new(),
                Some(value) => segments(value)?,
            },
            case_insensitive: fields.take_bool("case_insensitive", false)?,
            left: match fields.take("left_boundary") {
                None | Some(Value::Null) => Boundary::Word,
                Some(value) => boundary(value)?,
            },
            right: match fields.take("right_boundary") {
                None | Some(Value::Null) => Boundary::Word,
                Some(value) => boundary(value)?,
            },
        },
        "context" => {
            let sep_chars = fields
                .take_str("sep_chars")?
                .unwrap_or_else(|| " \t:#-.".to_owned());
            let target = match fields.take_str("redact_target")? {
                None => RedactTarget::Value,
                Some(name) => RedactTarget::from_name(&name).ok_or_else(|| {
                    CoreError::invalid_rule(format!(
                        "redact_target must be one of ({}), not {name:?}",
                        accepted(&RedactTarget::NAMES)
                    ))
                })?,
            };
            RuleSpecKind::Context {
                phrases: fields
                    .take_names("phrases", &format!("rule {name:?}"))?
                    .unwrap_or_default(),
                value_segments: match fields.take("value_segments") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(value) => segments(value)?,
                },
                sep_chars,
                max_sep_bytes: to_usize(fields.take_int_or("max_sep_bytes", 8)?, "max_sep_bytes")?,
                case_insensitive: fields.take_bool("case_insensitive", true)?,
                left: match fields.take("left_boundary") {
                    None | Some(Value::Null) => Boundary::Word,
                    Some(value) => boundary(value)?,
                },
                right: match fields.take("right_boundary") {
                    None | Some(Value::Null) => Boundary::Word,
                    Some(value) => boundary(value)?,
                },
                target,
            }
        }
        "kv" => {
            let key_match = match fields.take_str("key_match")? {
                None => KeyMatch::Exact,
                Some(name) => KeyMatch::from_name(&name).ok_or_else(|| {
                    CoreError::invalid_rule(format!(
                        "key_match must be one of ({}), not {name:?}",
                        accepted(&KeyMatch::NAMES)
                    ))
                })?,
            };
            let anchors = match fields.take_names("anchors", &format!("rule {name:?}"))? {
                None => vec![Anchor::Query, Anchor::Conninfo],
                Some(names) => names
                    .into_iter()
                    .map(|name| {
                        Anchor::from_name(&name).ok_or_else(|| {
                            CoreError::invalid_rule(format!(
                                "anchors entries must be one of ({}), not {name:?}",
                                accepted(&Anchor::NAMES)
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            };
            let quote_modes = match fields.take_names("quote_modes", &format!("rule {name:?}"))? {
                None => vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted],
                Some(names) => names
                    .into_iter()
                    .map(|name| {
                        QuoteMode::from_name(&name).ok_or_else(|| {
                            CoreError::invalid_rule(format!(
                                "quote_modes entries must be one of ({}), not {name:?}",
                                accepted(&QuoteMode::NAMES)
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            };
            RuleSpecKind::Kv {
                keys: fields
                    .take_names("keys", &format!("rule {name:?}"))?
                    .unwrap_or_default(),
                key_match,
                separators: fields
                    .take_str("separators")?
                    .unwrap_or_else(|| "._-".to_owned()),
                anchors,
                allow_spaces: fields.take_bool("allow_spaces", false)?,
                quote_modes,
                case_insensitive: fields.take_bool("case_insensitive", true)?,
                preserve_key: fields.take_bool("preserve_key", true)?,
            }
        }
        other => {
            return Err(CoreError::invalid_rule(format!(
                "kind must be one of ({}), not {other:?}",
                accepted(RULE_KIND_NAMES)
            )));
        }
    };
    fields.finish(&format!("rule {name:?}"))?;
    Ok(RuleSpec {
        name,
        label,
        priority,
        stage,
        validator,
        allow_prefixes,
        allow_exact,
        replace: Some(replace),
        kind,
    })
}

// --- the redactor ---------------------------------------------------------

/// A compiled rule set: parse once, scan many texts.
pub struct Redactor(CompiledRedactor);

impl Redactor {
    /// Compile the JSON spec (the schema in the module docs).
    pub fn from_json(spec_json: &str) -> Result<Self, CoreError> {
        let value: Value = parse_json("spec_json", spec_json)?;
        Self::from_value(value)
    }

    fn from_value(value: Value) -> Result<Self, CoreError> {
        let mut fields = Fields::of(value, "the redactor spec")?;
        let default_replace = match fields.take("default_replace") {
            None | Some(Value::Null) => Replace::Literal("***".to_owned()),
            Some(value) => replace(value)?,
        };
        let salt = fields.take_str("salt")?;
        let max_spans = match fields.take("max_spans") {
            None | Some(Value::Null) => None,
            Some(Value::Number(number)) => {
                let limit = number.as_u64().and_then(|limit| u32::try_from(limit).ok());
                let limit = limit.ok_or_else(|| {
                    CoreError::invalid_spec(format!(
                        "max_spans must be an integer in 0..={}, got {number}",
                        u32::MAX
                    ))
                })?;
                Some(limit as usize)
            }
            Some(other) => {
                return Err(CoreError::invalid_spec(format!(
                    "max_spans must be an integer, found {}",
                    describe(&other)
                )));
            }
        };
        let rules = match fields.take("rules") {
            None => {
                return Err(CoreError::invalid_spec(
                    "the redactor spec needs a \"rules\" field",
                ));
            }
            Some(Value::Array(items)) => items,
            Some(other) => {
                return Err(CoreError::invalid_spec(format!(
                    "rules must be an array of rules, found {}",
                    describe(&other)
                )));
            }
        };
        fields.finish("the redactor spec")?;
        if rules.len() > MAX_RULES {
            return Err(CoreError::invalid_spec(format!(
                "rules must hold at most {MAX_RULES} entries, found {}",
                rules.len()
            )));
        }
        let specs = rules
            .into_iter()
            .map(|value| rule(value, &default_replace))
            .collect::<Result<Vec<_>, _>>()?;
        let compiled = CompiledRedactor::compile(specs, salt, max_spans)
            .map_err(|error| CoreError::invalid_spec(error.message().to_owned()))?;
        Ok(Self(compiled))
    }

    /// The redacted text.
    pub fn scrub(&self, text: &str) -> Result<String, CoreError> {
        self.0
            .scrub(text)
            .map(|out| out.into_owned())
            .map_err(scan_error)
    }

    /// Does at least one rule fire?
    pub fn contains(&self, text: &str) -> bool {
        self.0.contains(text)
    }

    /// The redaction spans as JSON, in UTF-16 code units.
    ///
    /// With `resolve_overlaps`, each stage's resolved spans are replayed and
    /// overlapping candidates merge into one fail-closed union; without it,
    /// every rule's surviving candidates are reported unresolved, so a partial
    /// overlap shows both spans.
    pub fn find_spans_json(&self, text: &str, resolve_overlaps: bool) -> Result<String, CoreError> {
        let mut spans: Vec<SpanWire> = self
            .0
            .find_spans(text, resolve_overlaps)
            .map_err(scan_error)?
            .into_iter()
            .map(SpanWire::from)
            .collect();
        spans_to_utf16(text, &mut spans);
        json_of(&spans)
    }

    /// The scrubbed text, the per-rule counts, and the spans (JSON).
    pub fn scrub_report_json(&self, text: &str) -> Result<String, CoreError> {
        let report = self.0.scrub_report(text).map_err(scan_error)?;
        let mut spans: Vec<SpanWire> = report.spans.into_iter().map(SpanWire::from).collect();
        spans_to_utf16(text, &mut spans);
        let counts: BTreeMap<String, usize> = report.counts.into_iter().collect();
        json_of(&ReportWire {
            text: report.text,
            counts,
            spans,
        })
    }

    /// Fold the text under `mode`, redact what the folded text reveals, and
    /// splice the ORIGINAL text, so the fold can only reveal a secret, never
    /// rewrite unrelated bytes.
    ///
    /// `mode` is one of [`crate::core`]'s table fold modes; absent means
    /// `"ascii_printable"` (the `nfkc_invisible` mode belongs to the `fold`
    /// feature this crate's lean graph does not ship). `max_chars` caps the
    /// folded output: a valid cap exceeded is `char_limit_exceeded`.
    pub fn scrub_folded(
        &self,
        text: &str,
        mode: Option<&str>,
        max_chars: Option<usize>,
    ) -> Result<String, CoreError> {
        let mode = parse_fold_mode(mode)?;
        self.0
            .scrub_folded(text, mode, mode.folds_fullstop(), max_chars)
            .map(|out| out.into_owned())
            .map_err(scan_error)
    }
}

/// Classify a scan refusal by the code the boundary reports.
fn scan_error(error: RedactorError) -> CoreError {
    match error.kind() {
        RedactorErrorKind::SpanLimitExceeded => {
            CoreError::span_limit_exceeded(error.message().to_owned())
        }
        RedactorErrorKind::CharLimitExceeded => {
            CoreError::char_limit_exceeded(error.message().to_owned())
        }
        RedactorErrorKind::Refused => CoreError::invalid_spec(error.message().to_owned()),
    }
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

/// Rewrite a codepoint-indexed span list in place as UTF-16 code units.
fn spans_to_utf16(text: &str, spans: &mut [SpanWire]) {
    let mut offsets = Vec::with_capacity(spans.len() * 2);
    for span in spans.iter() {
        offsets.push(span.start);
        offsets.push(span.end);
    }
    offsets::codepoints_to_utf16(text, &mut offsets);
    for (span, pair) in spans.iter_mut().zip(offsets.as_chunks::<2>().0) {
        span.start = pair[0];
        span.end = pair[1];
    }
}

// --- the key matcher ------------------------------------------------------

/// A compiled sensitive-key matcher over metadata key paths.
pub struct KeyMatcher(CompiledKeyMatcher);

impl KeyMatcher {
    /// Compile the JSON spec:
    /// `{ keys, match_mode?, separators?, exact_keys?, case_insensitive? }`.
    pub fn from_json(spec_json: &str) -> Result<Self, CoreError> {
        let value: Value = parse_json("spec_json", spec_json)?;
        let mut fields = Fields::of(value, "the key matcher spec")?;
        let keys = match fields.take("keys") {
            None | Some(Value::Null) => {
                return Err(CoreError::invalid_spec(
                    "the key matcher spec needs a \"keys\" field",
                ));
            }
            Some(value) => names_of(value, "keys", "the key matcher spec")?,
        };
        let exact_keys = match fields.take("exact_keys") {
            None | Some(Value::Null) => Vec::new(),
            Some(value) => names_of(value, "exact_keys", "the key matcher spec")?,
        };
        let mode = match fields.take("match_mode") {
            None => KeyMode::Segment,
            Some(Value::String(name)) => KeyMode::from_name(&name).ok_or_else(|| {
                CoreError::invalid_rule(format!(
                    "match_mode must be one of ({}), not {name:?}",
                    accepted(&KeyMode::NAMES)
                ))
            })?,
            Some(other) => {
                return Err(CoreError::invalid_spec(format!(
                    "match_mode must be a string, found {}",
                    describe(&other)
                )));
            }
        };
        let separators = match fields.take("separators") {
            None => "._-".to_owned(),
            Some(Value::String(separators)) => separators,
            Some(other) => {
                return Err(CoreError::invalid_spec(format!(
                    "separators must be a string, found {}",
                    describe(&other)
                )));
            }
        };
        let case_insensitive = match fields.take("case_insensitive") {
            None => true,
            Some(Value::Bool(flag)) => flag,
            Some(other) => {
                return Err(CoreError::invalid_spec(format!(
                    "case_insensitive must be a bool, found {}",
                    describe(&other)
                )));
            }
        };
        fields.finish("the key matcher spec")?;
        let compiled =
            CompiledKeyMatcher::compile(keys, exact_keys, mode, separators, case_insensitive)
                .map_err(|error| CoreError::invalid_spec(error.message().to_owned()))?;
        Ok(Self(compiled))
    }

    /// Is `key` sensitive?
    pub fn is_sensitive(&self, key: &str) -> bool {
        self.0.is_sensitive(key)
    }

    /// The matched pattern in its registration spelling, or `None`.
    pub fn matching_key(&self, key: &str) -> Option<String> {
        self.0.matching_key(key).map(str::to_owned)
    }
}

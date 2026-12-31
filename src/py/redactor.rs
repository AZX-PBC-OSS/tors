//! The pyo3 binding layer for `tors.CompiledRedactor` and
//! `tors.CompiledKeyMatcher`: the argument contract (the direct mapping
//! schema, validated fail-closed), the GIL handling, and the return
//! marshalling around `crate::redactor_impl`'s engine.
//!
//! Both handles are `frozen` and immutable after construction (every field
//! is only ever read), so sharing one across threads is sound. Construction
//! detaches the native compilation (`py.detach`), and every scan method
//! releases the GIL for the whole pass: `scrub`'s residue is the
//! argument borrow plus the O(output) marshalling (and the original
//! `PyString` back on the identity lane), `contains`'s is a single `bool`,
//! `find_spans`/`find_spans_folded`/`scrub_report` marshal O(spans) small
//! dicts through the shared `build_list_chunked` helper (releasing the GIL
//! at the ~7ms / 4,096-item cadence on large reports), and
//! `matched_labels`/`matched_labels_folded` marshal O(labels) strings,
//! while `scrub_folded` marshals one string (the fold itself runs
//! detached, `fold_impl`) and `contains_folded`'s answer is a single
//! `bool`.
//!
//! Every scan method answers an input past the compiled `max_input_chars`
//! from the `str`'s code-point length alone, before the surrogate-safe borrow
//! could allocate a neutralized UTF-8 copy of it; only a replacement long
//! enough to reproduce the input falls through to the core, whose cap then
//! bounds that borrow to the replacement's own length. Folded methods parse
//! their fold options first, so an incoherent option is refused rather than
//! answered as an overflow.
//!
//! Text arguments route through the shared surrogate-safe boundary
//! (`src/py/_borrow.rs`), so every method is total over Python `str` values
//! holding lone surrogates: the replacement keeps character indices, spans
//! stay exact argument indices, and printability-sensitive folded scans treat
//! the surrogate as non-printable. Config arguments stay strict.
//!
//! The spec parsers below are strict: an unknown rule field, an unknown
//! charset/boundary/replacement spelling, a non-sequence list parameter, or
//! a lying `__len__` sequence all fail closed with `ValueError`/`TypeError`
//! before a single byte of text is scanned — a typo in a redaction config
//! is a missing redaction, so silence is the one answer this boundary never
//! gives. This Python mapping and the portable JSON document compiled by
//! `tors-wasm` are thin frontends over the shared `RuleSpec` schema: both
//! enforce the same [`MAX_BINDING_INTEGER`] parser ceiling and leave the
//! engine's narrower per-field semantic caps to compile time.

use std::collections::BTreeMap;
use std::sync::Arc;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyDict, PyInt, PyList, PyMapping, PyString};

use crate::fold_impl;
use crate::py::_borrow::{
    UsizeFloor, borrow_str_surrogate_safe, bounded_str_list, detached_try_transform_surrogate_safe,
    extract_optional_usize, extract_usize, quoted_names,
};
use crate::py::_limit::{
    check_binding_ceiling, extract_max_input_chars, over_input_cap, parse_key_limit_policy,
    parse_limit_policy, refuse_input_limit, refuse_report_limit_pre_borrow, value_error,
    with_refused_kind,
};
use crate::py::build_list_chunked;
use crate::redactor_impl::{
    self, Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher as CoreKeyMatcher,
    CompiledRedactor as CoreRedactor, CompiledRedactorOptions, KeyCaseFold, KeyMatch,
    KeyMatcherOptions, KeyMode, LimitedKeyMatcher, MAX_BINDING_INTEGER, MAX_ROUNDS, MAX_RULES,
    MAX_SEGMENTS, QuoteMode, REPLACE_MODE_NAMES, RULE_KIND_NAMES, RedactTarget, Replace, RuleSpec,
    RuleSpecKind, SEGMENT_KIND_NAMES, Seg, Validator,
};

fn extract_i64(value: &Bound<'_, PyAny>, key: &str, what: Option<&str>) -> PyResult<i64> {
    if value.is_instance_of::<PyBool>() || !value.is_instance_of::<PyInt>() {
        return Err(match what {
            Some(what) => PyTypeError::new_err(format!(
                "{what} {key} must be an int, not {}",
                type_name(value)
            )),
            None => PyTypeError::new_err(format!("{key} must be an int, not {}", type_name(value))),
        });
    }
    value
        .extract::<i64>()
        .map_err(|_| PyValueError::new_err(format!("{key} is out of range")))
}

/// A Python mapping's entries as owned key handles, so the spec parsers can
/// `take` fields and then refuse whatever is left over.
type Fields<'py> = BTreeMap<String, Bound<'py, PyAny>>;

fn fields<'py>(obj: &Bound<'py, PyAny>, what: &str) -> PyResult<Fields<'py>> {
    let mapping = obj.cast::<PyMapping>().map_err(|_| {
        PyTypeError::new_err(format!("{what} must be a mapping, not {}", type_name(obj)))
    })?;
    let mut out = Fields::new();
    for key in mapping.keys()?.try_iter()? {
        let key = key?;
        let name: String = key.extract().map_err(|err| {
            str_field_error(
                err,
                &key,
                format!("{what} keys must be str, not {}", type_name(&key)),
            )
        })?;
        let value = mapping.get_item(&name)?;
        out.insert(name, value);
    }
    Ok(out)
}

fn type_name(obj: &Bound<'_, PyAny>) -> String {
    obj.get_type()
        .name()
        .map(|name| name.to_string())
        .unwrap_or_else(|_| "object".to_owned())
}

fn take<'py>(fields: &mut Fields<'py>, key: &str) -> Option<Bound<'py, PyAny>> {
    fields.remove(key)
}

fn required<'py>(fields: &mut Fields<'py>, key: &str, what: &str) -> PyResult<Bound<'py, PyAny>> {
    take(fields, key).ok_or_else(|| PyValueError::new_err(format!("{what} needs a {key:?} field")))
}

fn take_str(fields: &mut Fields<'_>, key: &str) -> PyResult<Option<String>> {
    match take(fields, key) {
        None => Ok(None),
        Some(value) if value.is_none() => Ok(None),
        Some(value) => Ok(Some(value.extract::<String>().map_err(|err| {
            str_field_error(
                err,
                &value,
                format!("{key} must be a str, not {}", type_name(&value)),
            )
        })?)),
    }
}

fn required_str(fields: &mut Fields<'_>, key: &str, what: &str) -> PyResult<String> {
    let value = required(fields, key, what)?;
    value.extract::<String>().map_err(|err| {
        str_field_error(
            err,
            &value,
            format!("{what} {key} must be a str, not {}", type_name(&value)),
        )
    })
}

/// The refusal for a `str`-typed rule field: a non-`str` value is the field's
/// `TypeError`, while a `str` that failed the UTF-8 extraction (it holds lone
/// surrogates) keeps pyo3's own `UnicodeEncodeError` — the strict config
/// contract every other text parameter here observes. Reporting it as
/// "must be a str, not str" would be both misleading and a weaker signal.
fn str_field_error(err: PyErr, value: &Bound<'_, PyAny>, message: String) -> PyErr {
    if value.is_instance_of::<PyString>() {
        err
    } else {
        PyTypeError::new_err(message)
    }
}

fn take_bool(fields: &mut Fields<'_>, key: &str, default: bool) -> PyResult<bool> {
    match take(fields, key) {
        None => Ok(default),
        Some(value) if value.is_none() => Ok(default),
        Some(value) => value.extract::<bool>().map_err(|_| {
            PyTypeError::new_err(format!("{key} must be a bool, not {}", type_name(&value)))
        }),
    }
}

/// A `bool` field that refuses an explicit `None`; an absent field is `false`.
///
/// Every other boolean here reads `None` as "use the default", which is the
/// right shape for an optional flag. Two fields make the distinction
/// load-bearing: `allow_case_insensitive`, where an omitted flag is the
/// default `False` but a `null` the caller meant as a real value is a config
/// error rather than a silent fallback (so a mistaken
/// `allow_case_insensitive: config.get("flag")` cannot quietly disable an
/// exemption), and a `literals` rule's `case_insensitive`, where the same
/// silent fallback would stop matching a differently-cased literal.
fn take_strict_bool(fields: &mut Fields<'_>, key: &str) -> PyResult<bool> {
    match take(fields, key) {
        None => Ok(false),
        Some(value) => value.extract::<bool>().map_err(|_| {
            PyTypeError::new_err(format!("{key} must be a bool, not {}", type_name(&value)))
        }),
    }
}

fn take_int(fields: &mut Fields<'_>, key: &str) -> PyResult<Option<i64>> {
    match take(fields, key) {
        None => Ok(None),
        Some(value) if value.is_none() => Ok(None),
        Some(value) => Ok(Some(extract_i64(&value, key, None)?)),
    }
}

fn take_int_or(fields: &mut Fields<'_>, key: &str, default: i64) -> PyResult<i64> {
    Ok(take_int(fields, key)?.unwrap_or(default))
}

/// A `Sequence[str]` field: walked through the shared bounded walk (never
/// trusting `__len__`), refused when the value is a bare `str`.
fn take_str_list(fields: &mut Fields<'_>, key: &str) -> PyResult<Vec<String>> {
    match take(fields, key) {
        None => Ok(Vec::new()),
        Some(value) if value.is_none() => Ok(Vec::new()),
        Some(value) => str_sequence("CompiledRedactor", key, &value),
    }
}

/// A `url` rule's `Sequence[str]` field: omission selects `default`, while an
/// explicit `None` is refused.
///
/// Every other list field reads `None` as "an empty list", which is right for
/// a rule that simply declares nothing there. A `url` rule cannot: `schemes`
/// carries a documented default, so reading `None` as that default would turn
/// a config value that failed to load into a silent policy choice, and
/// `allow_hosts` decides which hosts stay in the clear, so a mistyped `None`
/// must be reported rather than quietly exempting nothing. Omission is the one
/// spelling for "use the default".
fn take_url_list(fields: &mut Fields<'_>, key: &str, default: &[&str]) -> PyResult<Vec<String>> {
    let Some(value) = take(fields, key) else {
        return Ok(default.iter().map(|entry| (*entry).to_owned()).collect());
    };
    if value.is_none() {
        return Err(PyValueError::new_err(format!(
            "{key} must be a sequence of str, not None: omit the field to select its default"
        )));
    }
    str_sequence("CompiledRedactor", key, &value)
}

fn finish(fields: Fields<'_>, what: &str) -> PyResult<()> {
    if fields.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = fields.keys().map(String::as_str).collect();
    Err(PyValueError::new_err(format!(
        "{what} has unknown field(s): {}",
        names.join(", ")
    )))
}

// --- nested spec parsers ---------------------------------------------------

/// The `str`-or-mapping dispatch every spec field with two accepted
/// spellings uses (`charset`, `boundary`, `replace`): the string spelling when
/// `obj` is a `str`, `None` when it is any other object (the caller parses the
/// mapping), and the extraction error when it is a `str` that failed the UTF-8
/// borrow because it holds lone surrogates — the strict config contract, not a
/// misleading mapping fall-through.
fn optional_str(obj: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    match obj.extract::<String>() {
        Ok(value) => Ok(Some(value)),
        Err(err) if obj.is_instance_of::<PyString>() => Err(err),
        Err(_) => Ok(None),
    }
}

fn parse_charset(obj: &Bound<'_, PyAny>) -> PyResult<Charset> {
    if let Some(name) = optional_str(obj)? {
        return Charset::from_name(&name).ok_or_else(|| {
            PyValueError::new_err(format!(
                "charset must be one of ({}), not {name:?}",
                quoted_names(&Charset::NAMES)
            ))
        });
    }
    let mut fields = fields(obj, "charset")?;
    let chars = required_str(&mut fields, "chars", "a charset mapping")?;
    finish(fields, "a charset mapping")?;
    Charset::from_chars(&chars)
        .ok_or_else(|| PyValueError::new_err("charset chars must be a non-empty ASCII char set"))
}

fn parse_boundary(obj: &Bound<'_, PyAny>) -> PyResult<Boundary> {
    if let Some(name) = optional_str(obj)? {
        return Boundary::from_name(&name).ok_or_else(|| {
            PyValueError::new_err(format!(
                "boundary must be one of ({}), not {name:?}",
                quoted_names(&Boundary::NAMES)
            ))
        });
    }
    let mut fields = fields(obj, "boundary")?;
    let exclude = required(&mut fields, "exclude", "a boundary mapping")?;
    finish(fields, "a boundary mapping")?;
    Ok(Boundary::Exclude(parse_charset(&exclude)?))
}

fn parse_seg(obj: &Bound<'_, PyAny>, remaining: &mut usize) -> PyResult<Seg> {
    // Enforce the rule's segment budget before following Repeat.item. Without
    // this boundary check, a nested mapping can recurse past the native stack
    // before the core's compiler gets an opportunity to refuse it.
    if *remaining == 0 {
        return Err(PyValueError::new_err(format!(
            "segments must hold at most {MAX_SEGMENTS} entries, including nested repeat items"
        )));
    }
    *remaining -= 1;
    let mut fields = fields(obj, "segment")?;
    let kind = required_str(&mut fields, "kind", "a segment")?;
    let seg = match kind.as_str() {
        "literal" => Seg::Literal {
            value: required_str(&mut fields, "value", "a literal segment")?,
            case_insensitive: take_bool(&mut fields, "case_insensitive", false)?,
            capture: take_bool(&mut fields, "capture", false)?,
        },
        "run" => {
            let charset = parse_charset(&required(&mut fields, "charset", "a run segment")?)?;
            let min = take_int_or(&mut fields, "min", 1)?;
            let max = take_int(&mut fields, "max")?;
            Seg::Run {
                charset,
                min: to_usize(min, "min")?,
                max: to_optional_usize(max, "max")?,
                maximal: take_bool(&mut fields, "maximal", true)?,
                capture: take_bool(&mut fields, "capture", false)?,
            }
        }
        "delimited" => {
            let delim = required_str(&mut fields, "delim", "a delimited segment")?;
            if delim.len() != 1 || !delim.is_ascii() {
                return Err(PyValueError::new_err(
                    "delimited delim must be exactly one ASCII byte",
                ));
            }
            let charset = parse_charset(&required(&mut fields, "charset", "a delimited segment")?)?;
            Seg::Delimited {
                delim: delim.as_bytes()[0],
                charset,
                min_parts: to_usize(take_int_or(&mut fields, "min_parts", 1)?, "min_parts")?,
                max_parts: to_optional_usize(take_int(&mut fields, "max_parts")?, "max_parts")?,
                min_part_len: to_usize(
                    take_int_or(&mut fields, "min_part_len", 1)?,
                    "min_part_len",
                )?,
                max_part_len: to_optional_usize(
                    take_int(&mut fields, "max_part_len")?,
                    "max_part_len",
                )?,
                trailing_delim: take_bool(&mut fields, "trailing_delim", false)?,
                capture: take_bool(&mut fields, "capture", false)?,
            }
        }
        "repeat" => {
            let item = parse_seg(
                &required(&mut fields, "item", "a repeat segment")?,
                remaining,
            )?;
            let min = to_usize(take_int_or(&mut fields, "min", 1)?, "min")?;
            let max = to_usize(required_int(&mut fields, "max", "a repeat segment")?, "max")?;
            let sep = take_str(&mut fields, "sep")?;
            Seg::Repeat {
                item: Box::new(item),
                min,
                max,
                sep,
                capture: take_bool(&mut fields, "capture", false)?,
            }
        }
        other => {
            return Err(PyValueError::new_err(format!(
                "segment kind must be one of ({}), not {other:?}",
                quoted_names(SEGMENT_KIND_NAMES)
            )));
        }
    };
    finish(fields, "a segment")?;
    Ok(seg)
}

fn required_int(fields: &mut Fields<'_>, key: &str, what: &str) -> PyResult<i64> {
    let value = required(fields, key, what)?;
    extract_i64(&value, key, Some(what))
}

fn to_usize(value: i64, key: &str) -> PyResult<usize> {
    if value < 0 {
        return Err(PyValueError::new_err(format!(
            "{key} must be a non-negative int"
        )));
    }
    let value = usize::try_from(value)
        .map_err(|_| PyValueError::new_err(format!("{key} is out of range")))?;
    if value > MAX_BINDING_INTEGER {
        return Err(PyValueError::new_err(format!(
            "{key} must be an integer in 0..={MAX_BINDING_INTEGER}, got {value}"
        )));
    }
    Ok(value)
}

fn to_optional_usize(value: Option<i64>, key: &str) -> PyResult<Option<usize>> {
    match value {
        None => Ok(None),
        Some(value) => Ok(Some(to_usize(value, key)?)),
    }
}

fn parse_segments(obj: &Bound<'_, PyAny>) -> PyResult<Vec<Seg>> {
    let mut out = Vec::new();
    let mut remaining = MAX_SEGMENTS;
    bounded_str_list("CompiledRedactor", "segments", obj, |item| {
        out.push(parse_seg(item, &mut remaining)?);
        Ok(())
    })?;
    Ok(out)
}

fn parse_replace(obj: &Bound<'_, PyAny>) -> PyResult<Replace> {
    if let Some(value) = optional_str(obj)? {
        return Ok(Replace::Literal(value));
    }
    let mut fields = fields(obj, "replace")?;
    let mode = required_str(&mut fields, "mode", "a replace descriptor")?;
    let replace = match mode.as_str() {
        "literal" => Replace::Literal(required_str(&mut fields, "value", "a literal replace")?),
        "template" => {
            Replace::Template(required_str(&mut fields, "template", "a template replace")?)
        }
        "token" => Replace::Token(take_str(&mut fields, "prefix")?),
        "drop" => Replace::Drop,
        "mask_capture" => {
            Replace::MaskCapture(take_str(&mut fields, "mask")?.unwrap_or_else(|| "***".to_owned()))
        }
        other => {
            return Err(PyValueError::new_err(format!(
                "replace mode must be one of ({}), not {other:?}",
                quoted_names(REPLACE_MODE_NAMES)
            )));
        }
    };
    finish(fields, "a replace descriptor")?;
    Ok(replace)
}

fn parse_validator(obj: &Bound<'_, PyAny>) -> PyResult<Validator> {
    let name = obj
        .extract::<String>()
        .map_err(|err| str_field_error(err, obj, "validator must be a str or None".to_owned()))?;
    Validator::from_name(&name).ok_or_else(|| {
        PyValueError::new_err(format!(
            "validator must be one of ({}), not {name:?}",
            quoted_names(&Validator::NAMES)
        ))
    })
}

// --- one rule --------------------------------------------------------------

fn parse_rule(obj: &Bound<'_, PyAny>, default_replace: &Replace) -> PyResult<RuleSpec> {
    let mut fields = fields(obj, "a rule")?;
    let kind_name = required_str(&mut fields, "kind", "a rule")?;
    let name = required_str(&mut fields, "name", "a rule")?;
    let label = take_str(&mut fields, "label")?;
    let priority = take_int_or(&mut fields, "priority", 0)?;
    let priority = i16::try_from(priority)
        .map_err(|_| PyValueError::new_err("priority must be in -32768..=32767"))?;
    let stage = take_int_or(&mut fields, "stage", 0)?;
    let stage = match u8::try_from(stage) {
        Ok(stage) if stage <= 3 => stage,
        _ => return Err(PyValueError::new_err("stage must be in 0..=3")),
    };
    let validator = match take(&mut fields, "validator") {
        None => None,
        Some(value) if value.is_none() => None,
        Some(value) => Some(parse_validator(&value)?),
    };
    let allow_prefixes = take_str_list(&mut fields, "allow_prefixes")?;
    let allow_exact = take_str_list(&mut fields, "allow_exact")?;
    let allow_case_insensitive = take_strict_bool(&mut fields, "allow_case_insensitive")?;
    let replace = match take(&mut fields, "replace") {
        None => default_replace.clone(),
        Some(value) if value.is_none() => default_replace.clone(),
        Some(value) => parse_replace(&value)?,
    };
    let kind = match kind_name.as_str() {
        "builtin" => {
            let spec = required_str(&mut fields, "builtin", "a builtin rule")?;
            let builtin = BuiltinRule::parse(&spec).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "builtin must name a known rule ('log:<rule>', 'secret:<rule>' or 'pii:<rule>') or one of ({}), not {spec:?}",
                    BuiltinRule::preset_specs_quoted()
                ))
            })?;
            RuleSpecKind::Builtin { builtin }
        }
        "prefix" => RuleSpecKind::Prefix {
            prefixes: take_str_list(&mut fields, "prefixes")?,
            min_tail: to_usize(take_int_or(&mut fields, "min_tail", 8)?, "min_tail")?,
            max_tail: to_optional_usize(take_int(&mut fields, "max_tail")?, "max_tail")?,
            maximal: take_bool(&mut fields, "maximal", true)?,
            tail_charset: match take(&mut fields, "tail_charset") {
                None => Charset::Token,
                Some(value) if value.is_none() => Charset::Token,
                Some(value) => parse_charset(&value)?,
            },
            case_insensitive: take_bool(&mut fields, "case_insensitive", false)?,
            left: match take(&mut fields, "left_boundary") {
                None => Boundary::Token,
                Some(value) if value.is_none() => Boundary::Token,
                Some(value) => parse_boundary(&value)?,
            },
            right: match take(&mut fields, "right_boundary") {
                None => Boundary::None,
                Some(value) if value.is_none() => Boundary::None,
                Some(value) => parse_boundary(&value)?,
            },
            escape_carveouts: take_bool(&mut fields, "escape_carveouts", false)?,
        },
        "segment" => RuleSpecKind::Segment {
            segments: match take(&mut fields, "segments") {
                None => Vec::new(),
                Some(value) if value.is_none() => Vec::new(),
                Some(value) => parse_segments(&value)?,
            },
            case_insensitive: take_bool(&mut fields, "case_insensitive", false)?,
            left: match take(&mut fields, "left_boundary") {
                None => Boundary::Word,
                Some(value) if value.is_none() => Boundary::Word,
                Some(value) => parse_boundary(&value)?,
            },
            right: match take(&mut fields, "right_boundary") {
                None => Boundary::Word,
                Some(value) if value.is_none() => Boundary::Word,
                Some(value) => parse_boundary(&value)?,
            },
        },
        "context" => {
            let sep_chars =
                take_str(&mut fields, "sep_chars")?.unwrap_or_else(|| " \t:#-.".to_owned());
            let target = match take_str(&mut fields, "redact_target")? {
                None => RedactTarget::Value,
                Some(name) => RedactTarget::from_name(&name).ok_or_else(|| {
                    PyValueError::new_err(format!(
                        "redact_target must be one of ({}), not {name:?}",
                        quoted_names(&RedactTarget::NAMES)
                    ))
                })?,
            };
            RuleSpecKind::Context {
                phrases: take_str_list(&mut fields, "phrases")?,
                value_segments: match take(&mut fields, "value_segments") {
                    None => Vec::new(),
                    Some(value) if value.is_none() => Vec::new(),
                    Some(value) => parse_segments(&value)?,
                },
                sep_chars,
                max_sep_bytes: to_usize(
                    take_int_or(&mut fields, "max_sep_bytes", 8)?,
                    "max_sep_bytes",
                )?,
                case_insensitive: take_bool(&mut fields, "case_insensitive", true)?,
                left: match take(&mut fields, "left_boundary") {
                    None => Boundary::Word,
                    Some(value) if value.is_none() => Boundary::Word,
                    Some(value) => parse_boundary(&value)?,
                },
                right: match take(&mut fields, "right_boundary") {
                    None => Boundary::Word,
                    Some(value) if value.is_none() => Boundary::Word,
                    Some(value) => parse_boundary(&value)?,
                },
                target,
            }
        }
        "kv" => {
            let key_match = match take_str(&mut fields, "key_match")? {
                None => KeyMatch::Exact,
                Some(name) => KeyMatch::from_name(&name).ok_or_else(|| {
                    PyValueError::new_err(format!(
                        "key_match must be one of ({}), not {name:?}",
                        quoted_names(&KeyMatch::NAMES)
                    ))
                })?,
            };
            let anchors = {
                let explicit = fields.contains_key("anchors");
                let names = take_str_list(&mut fields, "anchors")?;
                if names.is_empty() && !explicit {
                    vec![Anchor::Query, Anchor::Conninfo]
                } else {
                    names
                        .into_iter()
                        .map(|name| {
                            Anchor::from_name(&name).ok_or_else(|| {
                                PyValueError::new_err(format!(
                                    "anchors entries must be one of ({}), not {name:?}",
                                    quoted_names(&Anchor::NAMES)
                                ))
                            })
                        })
                        .collect::<PyResult<Vec<_>>>()?
                }
            };
            let quote_modes = {
                let explicit = fields.contains_key("quote_modes");
                let names = take_str_list(&mut fields, "quote_modes")?;
                if names.is_empty() && !explicit {
                    vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted]
                } else {
                    names
                        .into_iter()
                        .map(|name| {
                            QuoteMode::from_name(&name).ok_or_else(|| {
                                PyValueError::new_err(format!(
                                    "quote_modes entries must be one of ({}), not {name:?}",
                                    quoted_names(&QuoteMode::NAMES)
                                ))
                            })
                        })
                        .collect::<PyResult<Vec<_>>>()?
                }
            };
            RuleSpecKind::Kv {
                keys: take_str_list(&mut fields, "keys")?,
                key_match,
                separators: take_str(&mut fields, "separators")?
                    .unwrap_or_else(|| "._-".to_owned()),
                anchors,
                allow_spaces: take_bool(&mut fields, "allow_spaces", false)?,
                quote_modes,
                case_insensitive: take_bool(&mut fields, "case_insensitive", true)?,
                split_camel_case: take_bool(&mut fields, "split_camel_case", false)?,
                separator_equivalence: take_bool(&mut fields, "separator_equivalence", false)?,
                case_fold: match take_str(&mut fields, "case_fold")? {
                    None => KeyCaseFold::Ascii,
                    Some(name) => KeyCaseFold::from_name(&name).ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "case_fold must be one of ({}), not {name:?}",
                            quoted_names(&KeyCaseFold::NAMES)
                        ))
                    })?,
                },
                preserve_key: take_bool(&mut fields, "preserve_key", true)?,
            }
        }
        "literals" => RuleSpecKind::Literals {
            literals: take_str_list(&mut fields, "literals")?,
            // `null` here is a config error, not a default: silently reading
            // it as `false` would stop matching a differently-cased literal.
            case_insensitive: take_strict_bool(&mut fields, "case_insensitive")?,
            left: match take(&mut fields, "left_boundary") {
                None => Boundary::None,
                Some(value) if value.is_none() => Boundary::None,
                Some(value) => parse_boundary(&value)?,
            },
            right: match take(&mut fields, "right_boundary") {
                None => Boundary::None,
                Some(value) if value.is_none() => Boundary::None,
                Some(value) => parse_boundary(&value)?,
            },
        },
        "url" => RuleSpecKind::Url {
            schemes: take_url_list(&mut fields, "schemes", &["http", "https"])?,
            allow_hosts: take_url_list(&mut fields, "allow_hosts", &[])?,
        },
        other => {
            return Err(PyValueError::new_err(format!(
                "kind must be one of ({}), not {other:?}",
                quoted_names(RULE_KIND_NAMES)
            )));
        }
    };
    finish(fields, &format!("rule {name:?}"))?;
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

fn parse_rules(rules: &Bound<'_, PyAny>, default_replace: &Replace) -> PyResult<Vec<RuleSpec>> {
    let mut out: Vec<RuleSpec> = Vec::new();
    bounded_str_list("CompiledRedactor", "rules", rules, |item| {
        if out.len() == MAX_RULES {
            return Err(PyValueError::new_err(format!(
                "CompiledRedactor() rules must hold at most {MAX_RULES} entries"
            )));
        }
        out.push(parse_rule(item, default_replace)?);
        Ok(())
    })?;
    Ok(out)
}

// --- the exports -----------------------------------------------------------

/// `max_chars` for the folded scan methods: a non-negative integer within the
/// shared binding-parser ceiling (`0..=u32::MAX`).
fn extract_fold_max_chars(
    py: Python<'_>,
    max_chars: Option<Bound<'_, PyAny>>,
) -> PyResult<Option<usize>> {
    let max_chars = extract_optional_usize(max_chars, "max_chars", UsizeFloor::NonNegative)
        .map_err(|err| with_refused_kind(py, err))?;
    max_chars
        .map(|value| check_binding_ceiling(py, value, "max_chars"))
        .transpose()
}

/// `max_rounds`: how many value-changing rounds one scan may run.
///
/// The parameter is declared with `from_py_with` so the signature keeps the
/// plain `max_rounds=1` default while an explicit `None` still reaches this
/// function: `Option<usize>` would read `None` exactly like an omitted
/// keyword and quietly restore the default. Int extraction is the shared
/// `__index__` walk, which refuses `bool` rather than laundering it into `1`
/// and refuses a non-int with `TypeError`; the one accepted range is named
/// here, and every `ValueError` refusal carries `.kind == "refused"` like the
/// rest of the constructor's options (a `TypeError` carries no `.kind`).
fn extract_max_rounds(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    let py = value.py();
    let rounds = extract_usize(value, "max_rounds", UsizeFloor::NonNegative)
        .map_err(|err| with_refused_kind(py, err))?;
    let rounds = check_binding_ceiling(py, rounds, "max_rounds")?;
    if !(1..=MAX_ROUNDS).contains(&rounds) {
        return Err(with_refused_kind(
            py,
            PyValueError::new_err(format!(
                "max_rounds must be in 1..={MAX_ROUNDS}, not {rounds}"
            )),
        ));
    }
    Ok(rounds)
}

/// A redaction spec compiled once: immutable, shareable, and GIL-free on
/// every scan.
#[pyclass(name = "CompiledRedactor", frozen)]
pub struct CompiledRedactor {
    core: Arc<CoreRedactor>,
}

#[pymethods]
impl CompiledRedactor {
    /// `tors.CompiledRedactor(rules, *, default_replace=None, salt=None,
    /// max_spans=None, max_input_chars=None, max_rounds=1,
    /// on_limit_exceeded="throw", overflow_replacement=None)`: compile the
    /// rule sequence once.
    /// `default_replace` is the replacement for rules that carry no `replace`
    /// field (`None` means the `"***"` literal). `salt=None` salts every
    /// `Token` replacement with `tors.CompiledRedactor`'s frozen default tag;
    /// `salt=""` selects unsalted digests. `max_input_chars` caps the Unicode
    /// scalar values one scan accepts, and `max_rounds` bounds how many
    /// value-changing passes may run over stages `0..=3`: `1` is the single
    /// pass every earlier release shipped, and a larger value repeats the
    /// stages until a round makes no changing edits (cancelling edits across or
    /// within stages do not count as converged). `on_limit_exceeded` selects what
    /// a scan past a limit answers: `"throw"` refuses, `"redact"` answers
    /// fail-closed with `overflow_replacement` (default `"***"`, never
    /// derived from `default_replace`). A replacement configured under
    /// `"throw"` is refused: the combination has no meaning, so it neither
    /// silently throws away the replacement nor silently switches policy.
    #[new]
    #[pyo3(signature = (rules, *, default_replace = None, salt = None, max_spans = None, max_input_chars = None, max_rounds = 1, on_limit_exceeded = "throw", overflow_replacement = None))]
    #[expect(
        clippy::too_many_arguments,
        reason = "pyo3 constructor requires flat Rust parameters matching the Python signature"
    )]
    fn new(
        py: Python<'_>,
        rules: &Bound<'_, PyAny>,
        default_replace: Option<Bound<'_, PyAny>>,
        salt: Option<&str>,
        max_spans: Option<Bound<'_, PyAny>>,
        max_input_chars: Option<Bound<'_, PyAny>>,
        #[pyo3(from_py_with = extract_max_rounds)] max_rounds: usize,
        on_limit_exceeded: &str,
        overflow_replacement: Option<&str>,
    ) -> PyResult<Self> {
        let max_spans = extract_optional_usize(max_spans, "max_spans", UsizeFloor::NonNegative)
            .map_err(|err| with_refused_kind(py, err))?;
        let max_spans = max_spans
            .map(|value| check_binding_ceiling(py, value, "max_spans"))
            .transpose()?;
        let max_input_chars = extract_max_input_chars(py, max_input_chars)?;
        let limit_policy = parse_limit_policy(py, on_limit_exceeded, overflow_replacement)?;
        let default_replace = match default_replace {
            None => Replace::Literal("***".to_owned()),
            Some(value) => parse_replace(&value).map_err(|err| with_refused_kind(py, err))?,
        };
        let specs =
            parse_rules(rules, &default_replace).map_err(|err| with_refused_kind(py, err))?;
        let options = CompiledRedactorOptions {
            salt: salt.map(str::to_owned),
            max_spans,
            max_input_chars,
            limit_policy,
            max_rounds,
        };
        let core = py
            .detach(|| CoreRedactor::compile_with_options(specs, options))
            .map_err(|err| value_error(py, err))?;
        Ok(Self {
            core: Arc::new(core),
        })
    }

    /// The compiled rule count.
    fn __len__(&self) -> usize {
        self.core.len()
    }

    fn __repr__(&self) -> String {
        format!("CompiledRedactor({} rules)", self.core.len())
    }

    /// `scrub(text)`: the redacted text, and the original `str` object
    /// itself whenever the final output equals the input.
    ///
    /// A lone surrogate is neutralized 1:1 to `U+FFFD` at the argument
    /// boundary, so the scan is total over every Python `str` and the output
    /// is always valid UTF-8 (never the surrogate-bearing argument).
    fn scrub(&self, py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Py<PyAny>> {
        if let Some(out) = self.scrub_overflow(py, &text)? {
            return Ok(out);
        }
        detached_try_transform_surrogate_safe(
            py,
            text,
            |s, _| self.core.scrub(s),
            |err| value_error(py, err),
        )
    }

    /// `contains(text)`: does any rule fire?
    fn contains(&self, py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<bool> {
        if let Some(answer) = self.contains_overflow(py, &text)? {
            return Ok(answer);
        }
        let view = borrow_str_surrogate_safe(&text)?;
        py.detach(|| self.core.contains(view.text()))
            .map_err(|err| value_error(py, err))
    }

    /// `matched_labels(text)`: the sorted, deduplicated labels of the rules
    /// that fire, each rule's `label` (its `name` when the spec set none).
    ///
    /// Non-empty exactly when `contains(text)` is `True`, and equal to the
    /// labels `find_spans(text, resolve_overlaps=False)` reports: the same
    /// unresolved, no-splice classification, answered with no span list, so a
    /// rule whose label already fired is not rescanned. Distinct from
    /// `scrub_report(text)["counts"]`, which is keyed on the rule name. A
    /// classification can never be fabricated from a text the scan did not
    /// examine, so a limit overflow raises even under
    /// `on_limit_exceeded="redact"`.
    fn matched_labels(&self, py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Vec<&str>> {
        self.refuse_overflow(py, &text)?;
        let view = borrow_str_surrogate_safe(&text)?;
        py.detach(|| self.core.matched_labels(view.text()))
            .map_err(|err| value_error(py, err))
    }

    /// `find_spans(text, *, resolve_overlaps=True)`: the redaction spans as
    /// dicts of codepoint bounds plus the rule and label names. With
    /// `resolve_overlaps=True`, overlapping candidates merge into one
    /// fail-closed union except same-value `context` alternatives
    /// (`redact_target="value"` with non-empty values sharing a value start)
    /// or exact-value capture-targeting `kv` alternatives (shared non-empty
    /// capture and closing boundary), where the ranked winner keeps its own
    /// geometry. Any incompatible candidate in the cluster reverts it to the
    /// whole union; in a non-alternative cluster, a frame-preserving winner
    /// also falls back to the whole union if the union expands past it or a
    /// non-empty loser window lies outside its capture (except an exact
    /// same-span full-match override against a non-empty capture). A nested
    /// log-builtin candidate that starts at its anchor frame's value boundary
    /// is dropped when an outranking surviving log-builtin candidate fully
    /// covers that anchor frame and either covers the nested candidate whole
    /// or ends at a `&` query separator before its fail-closed tail, matching
    /// the canonical ordered chain erasing the nested anchor.
    /// Neutralization is 1:1 in characters, so a surrogate-bearing input's
    /// spans are still exact Python character indices into the argument.
    #[pyo3(signature = (text, *, resolve_overlaps = true))]
    fn find_spans(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        resolve_overlaps: bool,
    ) -> PyResult<Py<PyList>> {
        self.refuse_overflow(py, &text)?;
        let view = borrow_str_surrogate_safe(&text)?;
        let spans = py
            .detach(|| self.core.find_spans(view.text(), resolve_overlaps))
            .map_err(|err| value_error(py, err))?;
        render_spans(py, spans)
    }

    /// `scrub_report(text)`: `{"text", "counts", "spans"}`, byte-identical
    /// to `scrub(text)` plus the per-rule counts and the spans.
    fn scrub_report(&self, py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Py<PyAny>> {
        self.refuse_overflow(py, &text)?;
        let view = borrow_str_surrogate_safe(&text)?;
        let report = py
            .detach(|| self.core.scrub_report(view.text()))
            .map_err(|err| value_error(py, err))?;
        let out = PyDict::new(py);
        out.set_item("text", report.text)?;
        let counts = PyDict::new(py);
        for (name, count) in report.counts {
            counts.set_item(name, count)?;
        }
        out.set_item("counts", counts)?;
        out.set_item("spans", render_spans(py, report.spans)?)?;
        Ok(out.into_any().unbind())
    }

    /// `scrub_folded(text, *, mode="nfkc_invisible", fold_fullstop=None,
    /// max_chars=None)`: fold the text, detect over the folded text AND the
    /// raw text, and splice the ORIGINAL text. Monotonic over `scrub` across
    /// every stage and round: whatever the raw scan redacts, the folded scan
    /// redacts too, and a fold can only reveal more. When an earlier folded
    /// edit consumes a later anchor, boundary, or replacement-created trigger,
    /// the raw obligation is projected fail closed over the surviving window,
    /// so the overlap collapses to the replacement instead of exposing the
    /// tail. Printability-sensitive modes treat a lone surrogate as
    /// non-printable (see [`Self::scrub`]), in every stage.
    #[pyo3(signature = (text, *, mode = "nfkc_invisible", fold_fullstop = None, max_chars = None))]
    fn scrub_folded(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        mode: &str,
        fold_fullstop: Option<bool>,
        max_chars: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let (mode, fold_fullstop) =
            fold_options(mode, fold_fullstop).map_err(|err| with_refused_kind(py, err))?;
        let max_chars = extract_fold_max_chars(py, max_chars)?;
        if let Some(out) = self.scrub_overflow(py, &text)? {
            return Ok(out);
        }
        detached_try_transform_surrogate_safe(
            py,
            text,
            move |s, nonprintable| {
                self.core
                    .scrub_folded_masked(s, mode, fold_fullstop, max_chars, nonprintable)
            },
            |err| value_error(py, err),
        )
    }

    /// `contains_folded(text, *, mode="nfkc_invisible", fold_fullstop=None,
    /// max_chars=None)`: does any rule fire over the folded text or the raw
    /// text? The fire predicate behind `scrub_folded`, answered at the first
    /// surviving candidate instead of splicing.
    #[pyo3(signature = (text, *, mode = "nfkc_invisible", fold_fullstop = None, max_chars = None))]
    fn contains_folded(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        mode: &str,
        fold_fullstop: Option<bool>,
        max_chars: Option<Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        let (mode, fold_fullstop) =
            fold_options(mode, fold_fullstop).map_err(|err| with_refused_kind(py, err))?;
        let max_chars = extract_fold_max_chars(py, max_chars)?;
        if let Some(answer) = self.contains_overflow(py, &text)? {
            return Ok(answer);
        }
        let view = borrow_str_surrogate_safe(&text)?;
        py.detach(|| {
            self.core.contains_folded_masked(
                view.text(),
                mode,
                fold_fullstop,
                max_chars,
                view.nonprintable(),
            )
        })
        .map_err(|err| value_error(py, err))
    }

    /// `matched_labels_folded(text, *, mode="nfkc_invisible",
    /// fold_fullstop=None, max_chars=None)`: `matched_labels` extended by the
    /// fold, over the raw and folded lanes exactly as `contains_folded` scans
    /// them, so it is non-empty exactly when that answers `True` and equal to
    /// `find_spans_folded(..., resolve_overlaps=False)`'s labels.
    /// Printability-sensitive modes fold a lone surrogate as non-printable,
    /// exactly as `contains_folded` and `scrub_folded` handle it.
    #[pyo3(signature = (text, *, mode = "nfkc_invisible", fold_fullstop = None, max_chars = None))]
    fn matched_labels_folded(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        mode: &str,
        fold_fullstop: Option<bool>,
        max_chars: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Vec<&str>> {
        let (mode, fold_fullstop) =
            fold_options(mode, fold_fullstop).map_err(|err| with_refused_kind(py, err))?;
        let max_chars = extract_fold_max_chars(py, max_chars)?;
        self.refuse_overflow(py, &text)?;
        let view = borrow_str_surrogate_safe(&text)?;
        py.detach(|| {
            self.core.matched_labels_folded_masked(
                view.text(),
                mode,
                fold_fullstop,
                max_chars,
                view.nonprintable(),
            )
        })
        .map_err(|err| value_error(py, err))
    }

    /// `find_spans_folded(text, *, mode="nfkc_invisible", fold_fullstop=None,
    /// max_chars=None, resolve_overlaps=True)`: the spans `scrub_folded`
    /// replaces, as `find_spans`-shaped dicts in argument character indices.
    /// With `resolve_overlaps=True` (the default), overlap resolution is per
    /// stage across the staged splice and includes fail-closed obligations
    /// projected from earlier stages and rounds. With `resolve_overlaps=False`
    /// every lane's surviving candidates are reported from an input-only,
    /// no-splice scan that omits those projected obligations. Resolved spans
    /// follow the same fail-closed overlap rules as `find_spans`: same-value
    /// `context` alternatives (`redact_target="value"` with non-empty values
    /// sharing a value start) and exact-value capture-targeting `kv`
    /// alternatives (shared non-empty capture and closing boundary) keep the
    /// ranked winner's own geometry, any incompatible candidate in the cluster
    /// reverts it to the whole union, and a frame-preserving winner in a
    /// non-alternative cluster falls back to the whole union when expanded or
    /// when a non-empty loser window lies outside its capture (except an exact
    /// same-span full-match override against a non-empty capture, which applies
    /// only within one lane and never to a projected obligation). A nested
    /// log-builtin candidate that starts at its anchor frame's value boundary
    /// is dropped when an outranking surviving log-builtin candidate fully
    /// covers that anchor frame and either covers the nested candidate whole
    /// or ends at a `&` query separator before its fail-closed tail, matching
    /// the canonical ordered chain erasing the nested anchor. A fold-only
    /// candidate never forms a same-value alternative with a raw-lane or
    /// projected obligation, so mixed clusters fall back to the fail-closed
    /// union; a projected raw-shadow obligation keeps its authority when it
    /// outranks a competing candidate and a candidate that displaces it must
    /// cover the obligation's capture, while an equal-priority fold-widened
    /// alternative may replace the raw winner only when its capture covers the
    /// losing capture.
    #[pyo3(signature = (text, *, mode = "nfkc_invisible", fold_fullstop = None, max_chars = None, resolve_overlaps = true))]
    fn find_spans_folded(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        mode: &str,
        fold_fullstop: Option<bool>,
        max_chars: Option<Bound<'_, PyAny>>,
        resolve_overlaps: bool,
    ) -> PyResult<Py<PyList>> {
        let (mode, fold_fullstop) =
            fold_options(mode, fold_fullstop).map_err(|err| with_refused_kind(py, err))?;
        let max_chars = extract_fold_max_chars(py, max_chars)?;
        self.refuse_overflow(py, &text)?;
        let view = borrow_str_surrogate_safe(&text)?;
        let spans = py
            .detach(|| {
                self.core.find_spans_folded_masked(
                    view.text(),
                    mode,
                    fold_fullstop,
                    max_chars,
                    resolve_overlaps,
                    view.nonprintable(),
                )
            })
            .map_err(|err| value_error(py, err))?;
        render_spans(py, spans)
    }
}

/// The fail-closed answer to a compiled input cap, shared by every scan
/// method: an oversized text is answered from its code-point count alone (see
/// `_limit`), so no UTF-8 copy of it is ever materialized.
impl CompiledRedactor {
    /// What a scrubbed scan answers for an input past `max_input_chars`:
    /// `None` when the core must still scan, the output object otherwise.
    ///
    /// Under the redact policy the answer is the compiled replacement. When
    /// that replacement's scalar count ties the input's it could reproduce
    /// the input, and only the core can see the text, so the scan falls
    /// through to it — a bounded borrow, because the compiled spec caps the
    /// replacement at 64 KiB, and a surrogate-bearing input still never comes
    /// back as the argument.
    fn scrub_overflow(
        &self,
        py: Python<'_>,
        text: &Bound<'_, PyString>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let Some(max) = over_input_cap(text, self.core.max_input_chars())? else {
            return Ok(None);
        };
        let Some(replacement) = self.core.overflow_replacement() else {
            return Err(refuse_input_limit(py, max));
        };
        if replacement.chars().count() == text.code_point_len()? {
            return Ok(None);
        }
        Ok(Some(replacement.into_pyobject(py)?.into_any().unbind()))
    }

    /// What the fire predicate answers for an input past `max_input_chars`:
    /// `None` when the core must still scan. Under the redact policy an input
    /// the scan cannot examine answers `true` (fail closed, exactly as the
    /// core's policy does); under the throw policy it refuses.
    fn contains_overflow(
        &self,
        py: Python<'_>,
        text: &Bound<'_, PyString>,
    ) -> PyResult<Option<bool>> {
        let Some(max) = over_input_cap(text, self.core.max_input_chars())? else {
            return Ok(None);
        };
        if self.core.overflow_replacement().is_some() {
            return Ok(Some(true));
        }
        Err(refuse_input_limit(py, max))
    }

    /// Refuse an input past `max_input_chars` for a span report or label
    /// classification: neither can be fabricated from a text the engine did
    /// not scan, so it refuses whatever the overflow policy.
    fn refuse_overflow(&self, py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<()> {
        refuse_report_limit_pre_borrow(py, text, self.core.max_input_chars())
    }
}

/// The `mode`/`fold_fullstop` pair a folded scan runs under: `None`
/// `fold_fullstop` means the mode's own default, and an unknown mode or a
/// `fold_fullstop` the mode cannot honour refuses with the fold surface's own
/// vocabulary. Every folded entry point parses through here before its input
/// cap, so an incoherent option is never answered as (or swallowed by the
/// policy as) an overflow.
fn fold_options(mode: &str, fold_fullstop: Option<bool>) -> PyResult<(fold_impl::Mode, bool)> {
    let parsed = fold_impl::Mode::from_name(mode).ok_or_else(|| {
        PyValueError::new_err(format!(
            "mode must be one of ({}), not {mode:?}",
            quoted_names(fold_impl::MODE_NAMES)
        ))
    })?;
    let fold_fullstop = fold_fullstop.unwrap_or_else(|| parsed.folds_fullstop());
    fold_impl::check_fold_options(parsed, fold_fullstop)
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    Ok((parsed, fold_fullstop))
}

/// Marshal redactor spans as the report's `{"start", "end", "rule",
/// "label"}` dict list through the shared [`build_list_chunked`] helper, so
/// match-dense reports release the GIL at the shared cadence instead of
/// holding it across every dict. Consuming the vector also drops each owned
/// rule/label pair as its dict is built instead of retaining all of them.
fn render_spans(py: Python<'_>, spans: Vec<redactor_impl::SpanInfo>) -> PyResult<Py<PyList>> {
    let mut spans = spans.into_iter();
    let len = spans.len();
    build_list_chunked(py, len, |py, _| {
        let span = spans
            .next()
            .expect("the iterator length matches the list length");
        let dict = PyDict::new(py);
        dict.set_item("start", span.start)?;
        dict.set_item("end", span.end)?;
        dict.set_item("rule", span.rule)?;
        dict.set_item("label", span.label)?;
        Ok(dict.into_any())
    })
}

/// A compiled sensitive-key matcher over metadata key paths.
#[pyclass(name = "CompiledKeyMatcher", frozen)]
pub struct CompiledKeyMatcher {
    core: LimitedKeyMatcher,
}

#[pymethods]
impl CompiledKeyMatcher {
    /// `tors.CompiledKeyMatcher(keys, *, match_mode="segment",
    /// separators="._-", exact_keys=None, case_insensitive=True,
    /// split_camel_case=False, separator_equivalence=False,
    /// case_fold="ascii", max_input_chars=None, on_limit_exceeded="throw")`.
    /// `case_fold="unicode"` selects Unicode simple case folding and is
    /// refused with `case_insensitive=False`. `max_input_chars` caps the
    /// Unicode scalar values one query may hold, measured on the argument's
    /// own code-point count; `on_limit_exceeded` selects what a query past it
    /// answers: `"throw"` refuses, while `"match"` fails closed for
    /// `is_sensitive` (answers `True`) and still refuses `matching_key`,
    /// because a key name cannot be fabricated from a text nobody scanned.
    #[new]
    #[pyo3(signature = (keys, *, match_mode = "segment", separators = "._-", exact_keys = None, case_insensitive = true, split_camel_case = false, separator_equivalence = false, case_fold = "ascii", max_input_chars = None, on_limit_exceeded = "throw"))]
    #[expect(
        clippy::too_many_arguments,
        reason = "pyo3 constructor requires flat Rust parameters matching the Python signature"
    )]
    fn new(
        py: Python<'_>,
        keys: &Bound<'_, PyAny>,
        match_mode: &str,
        separators: &str,
        exact_keys: Option<Bound<'_, PyAny>>,
        case_insensitive: bool,
        split_camel_case: bool,
        separator_equivalence: bool,
        case_fold: &str,
        max_input_chars: Option<Bound<'_, PyAny>>,
        on_limit_exceeded: &str,
    ) -> PyResult<Self> {
        let mode = KeyMode::from_name(match_mode).ok_or_else(|| {
            with_refused_kind(
                py,
                PyValueError::new_err(format!(
                    "match_mode must be one of ({}), not {match_mode:?}",
                    quoted_names(&KeyMode::NAMES)
                )),
            )
        })?;
        let case_fold = KeyCaseFold::from_name(case_fold).ok_or_else(|| {
            with_refused_kind(
                py,
                PyValueError::new_err(format!(
                    "case_fold must be one of ({}), not {case_fold:?}",
                    quoted_names(&KeyCaseFold::NAMES)
                )),
            )
        })?;
        let max_input_chars = extract_max_input_chars(py, max_input_chars)?;
        let limit_policy = parse_key_limit_policy(py, on_limit_exceeded)?;
        let keys = str_sequence("CompiledKeyMatcher", "keys", keys)
            .map_err(|err| with_refused_kind(py, err))?;
        let exact_keys = match exact_keys {
            None => Vec::new(),
            Some(items) => str_sequence("CompiledKeyMatcher", "exact_keys", &items)
                .map_err(|err| with_refused_kind(py, err))?,
        };
        let options = KeyMatcherOptions {
            mode,
            separators: separators.to_owned(),
            case_insensitive,
            case_fold,
            split_camel_case,
            separator_equivalence,
        };
        let compiled = py
            .detach(|| CoreKeyMatcher::compile_with_options(keys, exact_keys, options))
            .map_err(|err| value_error(py, err))?;
        Ok(Self {
            core: LimitedKeyMatcher::new(compiled, max_input_chars, limit_policy),
        })
    }

    /// The matched configured pattern in its original registration
    /// spelling, or `None`. A lone surrogate in `key` is neutralized 1:1, so
    /// the query is total; a configured pattern never holds one (config
    /// arguments stay strict).
    ///
    /// A `key` past `max_input_chars` always raises, whatever
    /// `on_limit_exceeded`: a matched key name can never be fabricated from a
    /// text that was not scanned.
    fn matching_key(&self, py: Python<'_>, key: Bound<'_, PyString>) -> PyResult<Option<String>> {
        if let Some(max) = over_input_cap(&key, self.core.max_input_chars())? {
            return Err(refuse_input_limit(py, max));
        }
        let view = borrow_str_surrogate_safe(&key)?;
        py.detach(|| {
            self.core
                .matching_key(view.text())
                .map(|hit| hit.map(str::to_owned))
        })
        .map_err(|err| value_error(py, err))
    }

    /// Is `key` sensitive? Exactly `matching_key(key) is not None`, except
    /// past `max_input_chars`: then `on_limit_exceeded="throw"` raises, while
    /// `"match"` answers `True` without scanning the key.
    fn is_sensitive(&self, py: Python<'_>, key: Bound<'_, PyString>) -> PyResult<bool> {
        if let Some(max) = over_input_cap(&key, self.core.max_input_chars())? {
            return self
                .core
                .limit_policy()
                .overflow_is_sensitive(max)
                .map_err(|err| value_error(py, err));
        }
        let view = borrow_str_surrogate_safe(&key)?;
        py.detach(|| self.core.is_sensitive(view.text()))
            .map_err(|err| value_error(py, err))
    }

    /// The registered key count (`keys` plus `exact_keys`, duplicates and
    /// cross-list entries included), like every other `Compiled*.__len__`.
    fn __len__(&self) -> usize {
        self.core.len()
    }

    /// Never names a registered key: a repr is the one string a log, a
    /// traceback, or a `sys.displayhook` write can carry out of a process that
    /// was configured with secrets-adjacent vocabulary.
    fn __repr__(&self) -> String {
        format!("CompiledKeyMatcher({} keys)", self.core.len())
    }
}

fn str_sequence(function: &str, param: &str, items: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut out = Vec::new();
    bounded_str_list(function, param, items, |item| {
        out.push(item.extract::<String>()?);
        Ok(())
    })?;
    Ok(out)
}

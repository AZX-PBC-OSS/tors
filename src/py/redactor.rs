//! The pyo3 binding layer for `tors.CompiledRedactor` and
//! `tors.CompiledKeyMatcher`: the argument contract (the direct mapping
//! schema, validated fail-closed), the GIL handling, and the return
//! marshalling around `crate::redactor_impl`'s engine.
//!
//! Both handles are `frozen` and immutable after construction (every field
//! is only ever read), so sharing one across threads is sound. Every scan
//! method releases the GIL for the whole pass: `scrub`'s residue is the
//! argument borrow plus the O(output) marshalling (and the original
//! `PyString` back on the identity lane), `contains`'s is a single `bool`,
//! `find_spans`/`scrub_report` marshal O(spans) small dicts, and
//! `scrub_folded` marshals one string (the fold itself runs detached,
//! `fold_impl`) while `contains_folded`'s answer is a single `bool`.
//!
//! Text arguments route through the shared surrogate-safe boundary
//! (`src/py/_borrow.rs`), so every method is total over Python `str` values
//! holding lone surrogates: the replacement keeps character indices, spans
//! stay exact argument indices, and the folded scans fold the surrogate as
//! non-printable. Config arguments stay strict.
//!
//! The spec parsers below are strict: an unknown rule field, an unknown
//! charset/boundary/replacement spelling, a non-sequence list parameter, or
//! a lying `__len__` sequence all fail closed with `ValueError`/`TypeError`
//! before a single byte of text is scanned — a typo in a redaction config
//! is a missing redaction, so silence is the one answer this boundary never
//! gives.

use std::collections::BTreeMap;
use std::sync::Arc;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyDict, PyInt, PyList, PyMapping, PyString};

use crate::fold_impl;
use crate::py::_borrow::{
    borrow_str_surrogate_safe, bounded_str_list, detached_try_transform_surrogate_safe,
    quoted_names,
};
use crate::redactor_impl::{
    self, Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher as CoreKeyMatcher,
    CompiledRedactor as CoreRedactor, KeyMatch, KeyMode, MAX_RULES, MAX_SEGMENTS, QuoteMode,
    RedactTarget, RedactorError, RedactorErrorKind, Replace, RuleSpec, RuleSpecKind, Seg,
    Validator,
};

fn value_error(py: Python<'_>, err: RedactorError) -> PyErr {
    let py_err = PyValueError::new_err(err.message().to_owned());
    let _ = py_err.value(py).setattr("kind", err.kind().as_str());
    py_err
}

/// Ensure any `ValueError` raised during spec/option parsing carries
/// `.kind = "refused"`, matching `RedactorErrorKind::Refused`.
fn with_refused_kind(py: Python<'_>, err: PyErr) -> PyErr {
    if err.is_instance_of::<PyValueError>(py) {
        let value = err.value(py);
        if value.getattr("kind").is_err() {
            let _ = value.setattr("kind", RedactorErrorKind::Refused.as_str());
        }
    }
    err
}

fn extract_optional_non_negative_usize(
    value: Option<Bound<'_, PyAny>>,
    name: &str,
) -> PyResult<Option<usize>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_instance_of::<PyBool>() || !value.is_instance_of::<PyInt>() {
        return Err(PyTypeError::new_err(format!(
            "{name} must be an int or None, not {}",
            type_name(&value)
        )));
    }
    if value.lt(0)? {
        return Err(PyValueError::new_err(format!("{name} must be >= 0")));
    }
    value
        .extract::<usize>()
        .map(Some)
        .map_err(|_| PyValueError::new_err(format!("{name} is out of range")))
}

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
    let Some(value) = take(fields, key) else {
        return Ok(Vec::new());
    };
    if value.is_none() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    bounded_str_list("CompiledRedactor", key, &value, |item| {
        out.push(item.extract::<String>()?);
        Ok(())
    })?;
    Ok(out)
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
                "segment kind must be one of ('literal', 'run', 'delimited', 'repeat'), not {other:?}"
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
    usize::try_from(value)
        .map_err(|_| PyValueError::new_err(format!("{key} must be a non-negative int")))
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
                "replace mode must be one of ('literal', 'template', 'token', 'drop', 'mask_capture'), not {other:?}"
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
                    "builtin must be 'log:<rule>', 'secret:<rule>' or 'pii:<rule>' naming a known rule, not {spec:?}"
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
                preserve_key: take_bool(&mut fields, "preserve_key", true)?,
            }
        }
        other => {
            return Err(PyValueError::new_err(format!(
                "kind must be one of ('builtin', 'prefix', 'segment', 'context', 'kv'), not {other:?}"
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

/// A redaction spec compiled once: immutable, shareable, and GIL-free on
/// every scan.
#[pyclass(name = "CompiledRedactor", frozen)]
pub struct CompiledRedactor {
    core: Arc<CoreRedactor>,
}

#[pymethods]
impl CompiledRedactor {
    /// `tors.CompiledRedactor(rules, *, default_replace=None, salt=None,
    /// max_spans=None)`: compile the rule sequence once. `default_replace`
    /// is the replacement for rules that carry no `replace` field (`None`
    /// means the `"***"` literal). `salt=None` salts every `Token`
    /// replacement with `tors.CompiledRedactor`'s frozen default tag;
    /// `salt=""` selects unsalted digests.
    #[new]
    #[pyo3(signature = (rules, *, default_replace = None, salt = None, max_spans = None))]
    fn new(
        py: Python<'_>,
        rules: &Bound<'_, PyAny>,
        default_replace: Option<Bound<'_, PyAny>>,
        salt: Option<&str>,
        max_spans: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let max_spans = extract_optional_non_negative_usize(max_spans, "max_spans")
            .map_err(|err| with_refused_kind(py, err))?;
        let default_replace = match default_replace {
            None => Replace::Literal("***".to_owned()),
            Some(value) => parse_replace(&value).map_err(|err| with_refused_kind(py, err))?,
        };
        let specs =
            parse_rules(rules, &default_replace).map_err(|err| with_refused_kind(py, err))?;
        let salt = salt.map(str::to_owned);
        let core = py
            .detach(|| CoreRedactor::compile(specs, salt, max_spans))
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
        detached_try_transform_surrogate_safe(
            py,
            text,
            |s, _| self.core.scrub(s),
            |err| value_error(py, err),
        )
    }

    /// `contains(text)`: does any rule fire?
    fn contains(&self, py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<bool> {
        let view = borrow_str_surrogate_safe(&text)?;
        Ok(py.detach(|| self.core.contains(view.text())))
    }

    /// `find_spans(text, *, resolve_overlaps=True)`: the redaction spans as
    /// dicts of codepoint bounds plus the rule and label names. Neutralization
    /// is 1:1 in characters, so a surrogate-bearing input's spans are still
    /// exact Python character indices into the argument.
    #[pyo3(signature = (text, *, resolve_overlaps = true))]
    fn find_spans(
        &self,
        py: Python<'_>,
        text: Bound<'_, PyString>,
        resolve_overlaps: bool,
    ) -> PyResult<Vec<Py<PyAny>>> {
        let view = borrow_str_surrogate_safe(&text)?;
        let spans = py
            .detach(|| self.core.find_spans(view.text(), resolve_overlaps))
            .map_err(|err| value_error(py, err))?;
        spans
            .into_iter()
            .map(|span| render_span(py, span))
            .collect()
    }

    /// `scrub_report(text)`: `{"text", "counts", "spans"}`, byte-identical
    /// to `scrub(text)` plus the per-rule counts and the spans.
    fn scrub_report(&self, py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Py<PyAny>> {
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
        let spans: Vec<Py<PyAny>> = report
            .spans
            .into_iter()
            .map(|span| render_span(py, span))
            .collect::<PyResult<Vec<_>>>()?;
        out.set_item("spans", PyList::new(py, spans)?)?;
        Ok(out.into_any().unbind())
    }

    /// `scrub_folded(text, *, mode="nfkc_invisible", fold_fullstop=None,
    /// max_chars=None)`: fold the text, detect over the folded text, and
    /// splice the ORIGINAL text (so the fold can only reveal a secret, never
    /// rewrite the output). A lone surrogate folds as the non-printable
    /// scalar it was (see [`Self::scrub`]), in every stage.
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
        let max_chars = extract_optional_non_negative_usize(max_chars, "max_chars")
            .map_err(|err| with_refused_kind(py, err))?;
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
    /// max_chars=None)`: does any rule fire over the folded text? The fire
    /// predicate behind `scrub_folded`, answered at the first surviving
    /// candidate instead of splicing.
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
        let max_chars = extract_optional_non_negative_usize(max_chars, "max_chars")
            .map_err(|err| with_refused_kind(py, err))?;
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
}

/// The `mode`/`fold_fullstop` pair a folded scan runs under: `None`
/// `fold_fullstop` means the mode's own default, and an unknown mode refuses
/// with the fold surface's name list. Both folded entry points parse through
/// here so their signatures and refusals cannot drift apart.
fn fold_options(mode: &str, fold_fullstop: Option<bool>) -> PyResult<(fold_impl::Mode, bool)> {
    let parsed = fold_impl::Mode::from_name(mode).ok_or_else(|| {
        PyValueError::new_err(format!(
            "mode must be one of ({}), not {mode:?}",
            quoted_names(fold_impl::MODE_NAMES)
        ))
    })?;
    Ok((
        parsed,
        fold_fullstop.unwrap_or_else(|| parsed.folds_fullstop()),
    ))
}

fn render_span(py: Python<'_>, span: redactor_impl::SpanInfo) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    dict.set_item("start", span.start)?;
    dict.set_item("end", span.end)?;
    dict.set_item("rule", span.rule)?;
    dict.set_item("label", span.label)?;
    Ok(dict.into_any().unbind())
}

/// A compiled sensitive-key matcher over metadata key paths.
#[pyclass(name = "CompiledKeyMatcher", frozen)]
pub struct CompiledKeyMatcher {
    core: CoreKeyMatcher,
}

#[pymethods]
impl CompiledKeyMatcher {
    /// `tors.CompiledKeyMatcher(keys, *, match_mode="segment",
    /// separators="._-", exact_keys=None, case_insensitive=True)`.
    #[new]
    #[pyo3(signature = (keys, *, match_mode = "segment", separators = "._-", exact_keys = None, case_insensitive = true))]
    fn new(
        py: Python<'_>,
        keys: &Bound<'_, PyAny>,
        match_mode: &str,
        separators: &str,
        exact_keys: Option<Bound<'_, PyAny>>,
        case_insensitive: bool,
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
        let keys = str_sequence("CompiledKeyMatcher", "keys", keys)
            .map_err(|err| with_refused_kind(py, err))?;
        let exact_keys = match exact_keys {
            None => Vec::new(),
            Some(items) => str_sequence("CompiledKeyMatcher", "exact_keys", &items)
                .map_err(|err| with_refused_kind(py, err))?,
        };
        let core = CoreKeyMatcher::compile(
            keys,
            exact_keys,
            mode,
            separators.to_owned(),
            case_insensitive,
        )
        .map_err(|err| value_error(py, err))?;
        Ok(Self { core })
    }

    /// The matched configured pattern in its original registration
    /// spelling, or `None`. A lone surrogate in `key` is neutralized 1:1, so
    /// the query is total; a configured pattern never holds one (config
    /// arguments stay strict).
    fn matching_key(&self, py: Python<'_>, key: Bound<'_, PyString>) -> PyResult<Option<String>> {
        let view = borrow_str_surrogate_safe(&key)?;
        Ok(py.detach(|| self.core.matching_key(view.text()).map(str::to_owned)))
    }

    /// Is `key` sensitive? Exactly `matching_key(key) is not None`.
    fn is_sensitive(&self, py: Python<'_>, key: Bound<'_, PyString>) -> PyResult<bool> {
        let view = borrow_str_surrogate_safe(&key)?;
        Ok(py.detach(|| self.core.is_sensitive(view.text())))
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

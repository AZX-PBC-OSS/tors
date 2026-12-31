//! The input-limit boundary shared by every redaction entry point: the
//! argument contract for `max_input_chars`/`on_limit_exceeded`/
//! `overflow_replacement`, the `ValueError` a refusal lands as, and the
//! pre-borrow cap that answers an oversized `str` from its own code-point
//! count.
//!
//! `redactor_impl` compiles its limits into the engine; the standalone
//! scrubbers take them per call. Both parse them here, so one vocabulary, one
//! refusal wording, and one `.kind` classification serve
//! `CompiledRedactor`, `scrub_log_text`, `scrub_pii`, `scrub_secrets` and
//! their report twins. `CompiledKeyMatcher` takes the same `max_input_chars`
//! argument and its own `"throw"`/`"match"` action vocabulary, parsed here
//! beside the redactor's.
//!
//! Every cap check in this module reads [`PyString::code_point_len`]: the
//! `str`'s own count, with lone surrogates 1:1 and astral scalars 1, without
//! materializing the UTF-8 buffer and without dispatching a `str` subclass's
//! `__len__`. That is what keeps an oversized input answered for its length
//! instead of after a UTF-8 copy of it was built.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyInt, PyString};

use crate::key_matcher_impl::KeyMatcherLimitPolicy;
use crate::limit_impl::{self, LIMIT_POLICY_NAMES, LimitPolicy, MAX_BINDING_INTEGER};
use crate::py::_borrow::{UsizeFloor, extract_index, extract_usize, quoted_names};
use crate::redactor_error::{RedactorError, RedactorErrorKind};

/// The `ValueError` a [`RedactorError`] lands as, carrying the engine's own
/// classification as the machine-readable `.kind` attribute.
pub(crate) fn value_error(py: Python<'_>, err: RedactorError) -> PyErr {
    let py_err = PyValueError::new_err(err.message().to_owned());
    let _ = py_err.value(py).setattr("kind", err.kind().as_str());
    py_err
}

/// Ensure any `ValueError` raised during spec/option parsing carries
/// `.kind = "refused"`, matching [`RedactorErrorKind::Refused`].
pub(crate) fn with_refused_kind(py: Python<'_>, err: PyErr) -> PyErr {
    if err.is_instance_of::<PyValueError>(py) {
        let value = err.value(py);
        if value.getattr("kind").is_err() {
            let _ = value.setattr("kind", RedactorErrorKind::Refused.as_str());
        }
    }
    err
}

/// Extract `max_input_chars`' integer shape before rule validation.
///
/// A wrong type stays a `TypeError`; `bool` is the contract's special refused
/// value. The standalone entry points keep the resulting integer handle until
/// after their rule/family walk, then call [`resolve_max_input_chars`], so
/// argument types precede rules while negative and out-of-range values remain
/// limit-option errors after them. Splitting at the integer handle also calls
/// an int-like object's `__index__` exactly once.
pub(crate) fn extract_max_input_chars_index<'py>(
    py: Python<'_>,
    value: Option<Bound<'py, PyAny>>,
) -> PyResult<Option<Bound<'py, PyInt>>> {
    if value
        .as_ref()
        .is_some_and(|value| value.is_instance_of::<PyBool>())
    {
        return Err(with_refused_kind(
            py,
            PyValueError::new_err("max_input_chars must be an int, not bool"),
        ));
    }
    value
        .map(|value| extract_index(&value, "max_input_chars"))
        .transpose()
}

/// Refuse an integer past the binding-parser ceiling (`0..=u32::MAX`).
pub(crate) fn check_binding_ceiling(py: Python<'_>, value: usize, name: &str) -> PyResult<usize> {
    if value > MAX_BINDING_INTEGER {
        return Err(with_refused_kind(
            py,
            PyValueError::new_err(format!(
                "{name} must be an integer in 0..={MAX_BINDING_INTEGER}, got {value}"
            )),
        ));
    }
    Ok(value)
}

/// Resolve an extracted integer's range after rule/family validation.
pub(crate) fn resolve_max_input_chars(
    py: Python<'_>,
    value: Option<&Bound<'_, PyInt>>,
) -> PyResult<Option<usize>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let parsed = extract_usize(value, "max_input_chars", UsizeFloor::NonNegative)
        .map_err(|err| with_refused_kind(py, err))?;
    check_binding_ceiling(py, parsed, "max_input_chars").map(Some)
}

/// `max_input_chars`: the Unicode scalar count one call accepts, or `None`
/// for no cap. The compiled constructor uses the combined form; the standalone
/// scrubbers use the two phases above around their rule/family validation.
pub(crate) fn extract_max_input_chars(
    py: Python<'_>,
    value: Option<Bound<'_, PyAny>>,
) -> PyResult<Option<usize>> {
    let value = extract_max_input_chars_index(py, value)?;
    resolve_max_input_chars(py, value.as_ref())
}

/// The `on_limit_exceeded`/`overflow_replacement` pair as the core's
/// fail-closed policy.
///
/// `LimitPolicy` makes "throw, but with a replacement configured"
/// unrepresentable, so that combination is refused here rather than silently
/// dropping either half; `"redact"` defaults to the `"***"` literal, never to
/// a rule's own replacement, because an unread input says nothing about which
/// rules would have matched. The policy's own byte budget is checked here,
/// before any cap is, so an unaffordable replacement is a bad argument on
/// every call rather than a surprise only an overflow finds.
pub(crate) fn parse_limit_policy(
    py: Python<'_>,
    on_limit_exceeded: &str,
    overflow_replacement: Option<&str>,
) -> PyResult<LimitPolicy> {
    let policy = match on_limit_exceeded {
        "throw" => match overflow_replacement {
            None => LimitPolicy::Throw,
            Some(_) => {
                return Err(with_refused_kind(
                    py,
                    PyValueError::new_err(
                        "overflow_replacement requires on_limit_exceeded='redact'",
                    ),
                ));
            }
        },
        "redact" => LimitPolicy::Redact(overflow_replacement.unwrap_or("***").to_owned()),
        other => {
            return Err(with_refused_kind(
                py,
                PyValueError::new_err(format!(
                    "on_limit_exceeded must be one of ({}), not {other:?}",
                    quoted_names(&LIMIT_POLICY_NAMES)
                )),
            ));
        }
    };
    limit_impl::validate_limit_policy(&policy).map_err(|err| value_error(py, err))?;
    Ok(policy)
}

/// The key matcher's `on_limit_exceeded` as the core's policy.
///
/// Its vocabulary is `"throw"`/`"match"` with no replacement half, so the
/// pairing rule [`parse_limit_policy`] enforces has no counterpart here: one
/// closed-set lookup is the whole contract, refused as `.kind == "refused"`
/// like every other configuration error.
pub(crate) fn parse_key_limit_policy(
    py: Python<'_>,
    on_limit_exceeded: &str,
) -> PyResult<KeyMatcherLimitPolicy> {
    KeyMatcherLimitPolicy::from_name(on_limit_exceeded).ok_or_else(|| {
        with_refused_kind(
            py,
            PyValueError::new_err(format!(
                "on_limit_exceeded must be one of ({}), not {on_limit_exceeded:?}",
                quoted_names(&KeyMatcherLimitPolicy::NAMES)
            )),
        )
    })
}

/// `max` when `text` holds more code points than it, read from the `str`'s
/// own count.
pub(crate) fn over_input_cap(
    text: &Bound<'_, PyString>,
    max: Option<usize>,
) -> PyResult<Option<usize>> {
    let Some(max) = max else {
        return Ok(None);
    };
    Ok((text.code_point_len()? > max).then_some(max))
}

/// The input-limit refusal for an oversized `text`.
pub(crate) fn refuse_input_limit(py: Python<'_>, max: usize) -> PyErr {
    value_error(py, RedactorError::input_limit_exceeded(max))
}

/// The answer a scrubbed call gives an oversized `text` before borrowing it.
///
/// `None` means the text fits (or no cap applies) and the scan may proceed.
/// Under `"redact"` the answer is the policy's replacement, so the argument is
/// never borrowed, never neutralized, and never returned; under `"throw"` it is
/// the input-limit `ValueError`.
pub(crate) fn check_scrub_limit_pre_borrow(
    py: Python<'_>,
    text: &Bound<'_, PyString>,
    max: Option<usize>,
    limit_policy: &LimitPolicy,
) -> PyResult<Option<Py<PyAny>>> {
    let Some(max) = over_input_cap(text, max)? else {
        return Ok(None);
    };
    match limit_policy {
        LimitPolicy::Throw => Err(refuse_input_limit(py, max)),
        LimitPolicy::Redact(replacement) => {
            Ok(Some(replacement.into_pyobject(py)?.into_any().unbind()))
        }
    }
}

/// Refuse an oversized `text` for a report, which can never be fabricated
/// from a text no scan examined.
pub(crate) fn refuse_report_limit_pre_borrow(
    py: Python<'_>,
    text: &Bound<'_, PyString>,
    max: Option<usize>,
) -> PyResult<()> {
    match over_input_cap(text, max)? {
        Some(max) => Err(refuse_input_limit(py, max)),
        None => Ok(()),
    }
}

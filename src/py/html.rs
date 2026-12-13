use std::borrow::Cow;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyByteArray, PyBytes, PyString};
use pyo3::{Py, PyAny};

use crate::html_impl::{self, DropElementSet, IntMaxStrDigits, TagSeparator};
use crate::py::_borrow::{detached_try_transform_surrogate_safe, is_sequence};

/// `tors.strip_html_tags`: delete tags, comments, declarations, and the
/// subtrees of `drop_elements`, join the surviving text spans with an optional
/// separator, then optionally unescape entities once and collapse CPython
/// whitespace runs, all in one GIL-released pass.
///
/// Not a sanitizer: the tag scan runs before the entity decode, so
/// `&lt;script&gt;` survives as the literal text `<script>` in the output.
/// Plain-text extraction with layout belongs to `tors.documents.to_text`.
///
/// GIL model: the str-in surrogate-safe shape. `drop_elements` is validated
/// under the GIL while it is extracted (a bounded sequence walk that never
/// reads `__len__`), `tag_separator` is narrowed to its closed set in the
/// body, the integer-string limit is read once when `unescape` is on, and the
/// strip/unescape/collapse pipeline runs under `py.detach`. The identity
/// contract is the boundary's: the argument object comes back exactly when
/// the output is byte-identical and the input was valid UTF-8; a
/// surrogate-bearing input always returns a fresh valid-UTF-8 string.
///
/// The error order is the argument order: a bad `drop_elements` wins over a
/// bad `tag_separator`, which wins over the integer-limit read, exactly like
/// every other binding's extraction-order precedence.
#[pyfunction]
#[pyo3(signature = (text, *, drop_elements = None, unescape = true, collapse_whitespace = false, tag_separator = ""))]
pub fn strip_html_tags(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    #[pyo3(from_py_with = parse_drop_elements)] drop_elements: Option<Vec<String>>,
    unescape: bool,
    collapse_whitespace: bool,
    tag_separator: &str,
) -> PyResult<Py<PyAny>> {
    let drop = drop_elements.map_or(DropElementSet::Default, DropElementSet::custom);
    let tag_separator = parse_tag_separator(tag_separator)?;
    let limit = if unescape {
        current_int_max_str_digits(py)?
    } else {
        None
    };
    detached_try_transform_surrogate_safe(
        py,
        text,
        move |s, _| {
            html_impl::strip_html_tags_prepared(
                s,
                &drop,
                unescape,
                collapse_whitespace,
                tag_separator,
                limit,
            )
        },
        |err| match replay_int_max_str_digits_error(py, &err) {
            Ok(err) => err,
            Err(replay_err) => replay_err,
        },
    )
}

/// The `drop_elements` extractor: validate it under the GIL before any native
/// work runs. `None` (the omitted argument, or an explicit Python `None`)
/// selects the default set without walking anything, and every other shape
/// iterates the sequence without ever reading `__len__` (a lying or unbounded
/// sequence dies at [`html_impl::MAX_DROP_ELEMENTS`] as a catchable
/// `ValueError`). Extracting (rather than validating in the body) keeps the
/// Python-visible error precedence in declaration order: this argument's
/// errors are raised before `tag_separator` is even inspected.
///
/// House convention: `TypeError` for a wrong Python type (a bare `str`,
/// `bytes`, or `bytearray`, which are sequences of their own characters; a
/// non-`Sequence`; a non-`str` entry), `ValueError` for an invalid value (a
/// malformed name, a lone-surrogate entry, or more than the cap). The name
/// rule and the cap come from the Rust core, so the two surfaces cannot
/// disagree.
fn parse_drop_elements(items: &Bound<'_, PyAny>) -> PyResult<Option<Vec<String>>> {
    if items.is_none() {
        return Ok(None);
    }
    if items.is_instance_of::<PyString>()
        || items.is_instance_of::<PyBytes>()
        || items.is_instance_of::<PyByteArray>()
    {
        return Err(PyTypeError::new_err(format!(
            "strip_html_tags() drop_elements must be a sequence of HTML tag names like \"script\", \
             not a bare {} (a str is a sequence of its own characters)",
            items.get_type().name()?
        )));
    }
    if !is_sequence(items) {
        return Err(PyTypeError::new_err(format!(
            "strip_html_tags() drop_elements must be a sequence of HTML tag names like \"script\", \
             not {}",
            items.get_type().name()?
        )));
    }
    let mut names: Vec<String> = Vec::new();
    for handle in items.try_iter()? {
        let handle = handle?;
        let Ok(name_obj) = handle.cast::<PyString>() else {
            return Err(PyTypeError::new_err(format!(
                "strip_html_tags() drop_elements entries must be tag-name strings like \"script\", \
                 not {}",
                handle.get_type().name()?
            )));
        };
        let name = name_obj.to_str().map_err(|_| {
            PyValueError::new_err(
                "strip_html_tags() drop_elements entries must be valid Unicode HTML tag names, \
                 not a str carrying lone surrogates",
            )
        })?;
        if !html_impl::is_valid_drop_element_name(name) {
            return Err(PyValueError::new_err(format!(
                "strip_html_tags() drop_elements entries must be HTML tag names like \"script\": \
                 ASCII letters, digits, or '-', starting with a letter, not {name:?}"
            )));
        }
        names.push(name.to_owned());
        if names.len() > html_impl::MAX_DROP_ELEMENTS {
            return Err(PyValueError::new_err(format!(
                "strip_html_tags() drop_elements sequence yielded too many items: refusing an \
                 unbounded batch past {} tag names",
                html_impl::MAX_DROP_ELEMENTS
            )));
        }
    }
    Ok(Some(names))
}

/// Narrow `tag_separator`'s closed set. pyo3's `&str` extraction has already
/// raised `TypeError` for a non-`str` and `UnicodeEncodeError` for a lone
/// surrogate; only an unsupported separator is left. The message is fixed and
/// does not echo the rejected value, avoiding arbitrary or control-character
/// interpolation while keeping the accepted-set wording and `\n` escape stable.
fn parse_tag_separator(tag_separator: &str) -> PyResult<TagSeparator> {
    match tag_separator {
        "" => Ok(TagSeparator::None),
        " " => Ok(TagSeparator::Space),
        "\n" => Ok(TagSeparator::Newline),
        _ => Err(PyValueError::new_err(
            "strip_html_tags() tag_separator must be one of ('', ' ', '\\n')",
        )),
    }
}

/// The running interpreter's integer string conversion limit for decimal
/// numeric refs, read once per call under the GIL. The `sys` module handle is
/// cached once in a `PyOnceLock` and `get_int_max_str_digits` is fetched with
/// an interned attribute name on each call, avoiding repeated module imports
/// and string allocations while still honoring `sys.set_int_max_str_digits()`
/// changes and attribute monkeypatching. The limit and the getter exist
/// everywhere from 3.11 on and on 3.10.7+ (the CVE-2020-10735 backport);
/// only 3.10.0-3.10.6 predate the attribute, and
/// `sys.set_int_max_str_digits(0)` disables the limit. The absent attribute
/// and the disabled limit both spell `None` (no check), matching the running
/// stdlib's `html.unescape` exactly. Any other failure importing sys or
/// calling the getter propagates.
fn current_int_max_str_digits(py: Python<'_>) -> PyResult<Option<usize>> {
    static SYS: PyOnceLock<Py<PyModule>> = PyOnceLock::new();
    let sys = SYS
        .get_or_try_init(py, || Ok::<_, PyErr>(PyModule::import(py, "sys")?.unbind()))?
        .bind(py);
    let getter = match sys.getattr(intern!(py, "get_int_max_str_digits")) {
        Ok(getter) => getter,
        // 3.10: the attribute itself does not exist, so no limit, by design.
        Err(_) => return Ok(None),
    };
    let limit = getter.call0()?.extract::<isize>()?;
    Ok(if limit > 0 {
        Some(limit as usize)
    } else {
        None // 0 (or somehow negative): the limit is disabled
    })
}

/// Raise the running interpreter's own over-limit `ValueError` by replaying
/// `builtins.int` over the offending digit run. CPython's wording is
/// version-dependent (3.12+ and late 3.11.x interpolate "the limit (4300
/// digits)"; 3.10.7–3.11.x "the limit (4300)"), so the explicit fallback in
/// [`IntMaxStrDigits::message`] is used only when the replay cannot produce a
/// `ValueError` at all. Shared by `html_unescape` and `strip_html_tags`.
fn replay_int_max_str_digits_error(py: Python<'_>, err: &IntMaxStrDigits) -> PyResult<PyErr> {
    let int_callable = PyModule::import(py, "builtins")?.getattr("int")?;
    Ok(match int_callable.call1((err.digit_run.as_str(),)) {
        Ok(_) => PyValueError::new_err(err.message()),
        Err(exc) if exc.is_instance_of::<PyValueError>(py) => exc,
        Err(_) => PyValueError::new_err(err.message()),
    })
}

/// `tors.html_unescape`: `html.unescape(text)` over the full HTML5 named
/// entity table (all 2231 entries of `html.entities.html5`, with- and
/// without-semicolon spellings) plus CPython's exact numeric-reference
/// classification, in one GIL-released pass. The algorithm and the crate
/// decision are documented in `src/html_impl.rs` (the parity gate is
/// tests/test_html_unescape.py: full-table iteration, the tricky battery,
/// hypothesis over entity-bearing text).
///
/// CPython's integer string conversion limit applies (3.11+, and 3.10.7+
/// via the CVE-2020-10735 backport; only 3.10.0–3.10.6 lack it): a decimal
/// numeric ref whose digit run exceeds `sys.get_int_max_str_digits()`
/// (default 4300) raises the stdlib's own
/// `ValueError("Exceeds the limit (…) for integer string conversion: …")`.
/// The limit is read from the running interpreter once per call, so a
/// caller's `sys.set_int_max_str_digits()` change is honored on the next
/// call; hex refs are exempt (power-of-two base). The raised message comes
/// from the interpreter itself (the error path replays `int()` on the
/// offending digit run), because CPython's wording of the limit error is
/// version-dependent and tors must match the running stdlib, not one
/// branch of it.
///
/// GIL model: str-in. The argument is taken as `Bound<PyString>` so the
/// identity path can return the input object itself, exactly as CPython's
/// `if '&' not in s: return s` does (returning a marshalled copy instead
/// would turn a ~µs no-op into an O(n) copy of a 12 MiB string, measured
/// 1.17ms vs 0.08ms). The limit read is one µs-scale sys call under the GIL
/// before the detach. The identity contract covers more than the no-`&`
/// bail: ampersand-bearing text where nothing decodes also returns the
/// original object. Entity-bearing input is ASCII (zero-copy UTF-8 borrow),
/// the scan (memchr-hopped between `&`s) runs under `py.detach`, and the
/// residue is the marshalling of the decoded output string (O(output)),
/// plus, on the over-limit error path, the `ValueError` construction after
/// the GIL is reacquired (the scan returns a plain Rust error from the
/// detached region; nothing raises inside it, and the exception raised is
/// the interpreter's own, via the `int()` replay above).
#[pyfunction]
pub fn html_unescape(py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Py<PyAny>> {
    let s = text.to_str()?;
    let limit = current_int_max_str_digits(py)?;
    let outcome = py.detach(|| html_impl::unescape_checked(s, limit));
    match outcome {
        Ok(Cow::Borrowed(_)) => Ok(text.into_any().unbind()),
        Ok(Cow::Owned(out)) => Ok(out.into_pyobject(py)?.into_any().unbind()),
        Err(err) => Err(replay_int_max_str_digits_error(py, &err)?),
    }
}

use crate::finalize_impl;
use std::borrow::Cow;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{Py, PyAny};

use crate::controls_impl::{
    self, CONTROL_MODE_NAMES, CONTROL_REPLACEMENT_NAMES, ControlMode, ControlReplacement,
    ControlScrubOptions,
};
use crate::detached_transform;
use crate::normalize_impl;
use crate::py::_borrow::{detached_transform_surrogate_safe, quoted_names};

/// `tors.normalize` releases the GIL for the whole call via `py.detach`; see the crate
/// GIL model above for the call's GIL-held residue.
///
/// v0.4 identity-return contract: when the complete pipeline is a no-op (NFC
/// quick-check Yes + no CR + no `[ \t]` before a newline + no 3+ newline run
/// + no strip delta, a handful of SIMD sentinel scans), the original input
/// object comes back: `tors.normalize(s) is s`. Inputs the probe cannot
/// prove clean still run the scan, and an output==input comparison after it
/// extends the same object identity to them, so the contract is complete:
/// `tors.normalize(s) is s` whenever `tors.normalize(s) == s`. A quick-check
/// Yes with a dirty scan skips only the NFC materialization (the input is
/// already NFC; the fold/drop/collapse/strip scan still runs).
#[pyfunction]
pub fn normalize(py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Py<PyAny>> {
    detached_transform(py, text, normalize_impl::normalize_cow)
}

/// `tors.finalize`: `(normalize(text), sha256-hex-of-the-normalized-utf8)` in the same
/// single GIL-released pass. The hash tail exists so a normalize-then-content-hash
/// tail collapses into one `py.detach` call instead of a second GIL-held `encode` +
/// `hashlib.sha256` walk over the whole text.
/// See the crate GIL model above for the call's GIL-held residue.
///
/// v0.4: the SHA-256 is integrated into the transform's output pass (fed the
/// confirmed output bytes as the scan writes them: one pass, not two), and
/// on the identity path the digest is computed straight from the borrowed
/// input buffer while the string element is the original object
/// (`tors.finalize(s)[0] is s`), so no output allocation happens at all.
///
/// Lone surrogates (a `str` CPython can hold but UTF-8 cannot encode, e.g. from a
/// `surrogatepass` decoder) are refused at the argument boundary with `UnicodeEncodeError`
/// ("surrogates not allowed") before any Rust code runs: this is the `to_str` borrow's
/// behavior (the same `PyUnicode_AsUTF8AndSize` call pyo3's `&str` extraction
/// uses), measured and pinned in `tests/test_finalize.py::TestSurrogateBehavior`.
#[pyfunction]
pub fn finalize(py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<(Py<PyAny>, String)> {
    let s = text.to_str()?;
    let (identity, out, digest) = py.detach(|| match finalize_impl::finalize_checked(s) {
        (Cow::Borrowed(_), digest) => (true, String::new(), digest),
        (Cow::Owned(out), digest) => (false, out, digest),
    });
    let normalized = if identity {
        text.into_any().unbind()
    } else {
        out.into_pyobject(py)?.into_any().unbind()
    };
    Ok((normalized, digest))
}

/// The `mode=` parameter's closed set for `strip_controls`.
fn parse_control_mode(mode: &str) -> PyResult<ControlMode> {
    ControlMode::from_name(mode).ok_or_else(|| {
        PyValueError::new_err(format!(
            "mode must be one of ({}), not {mode:?}",
            quoted_names(CONTROL_MODE_NAMES)
        ))
    })
}

/// The `replacement=` parameter's closed set for `strip_controls`.
fn parse_control_replacement(replacement: &str) -> PyResult<ControlReplacement> {
    ControlReplacement::from_name(replacement).ok_or_else(|| {
        PyValueError::new_err(format!(
            "replacement must be one of ({}), not {replacement:?}",
            quoted_names(CONTROL_REPLACEMENT_NAMES)
        ))
    })
}

/// `tors.strip_controls(text, *, mode="c0", strip_ansi=False, replacement=" ")`:
/// replace every maximal run of scrubbed characters with a single ASCII space
/// (or delete it), one GIL-released native pass.
///
/// Two modes, each a pinned contract:
///
/// * `"c0"` (the default) — C0 controls (`U+0000`–`U+001F`, tabs and
///   newlines included) and DEL (`U+007F`), byte-identical to
///   `re.compile(r"[\x00-\x1f\x7f]+").sub(" ", text)`: the scrub
///   model-authored display text needs before it is stored or served. C1
///   controls (`U+0080`–`U+009F`) pass through untouched (see
///   `src/controls_impl.rs` for why that exclusion is load-bearing, not an
///   oversight).
/// * `"nonprintable"` — every maximal run of non-printable scalars
///   (`!is_printable`: C0, DEL, C1, line/paragraph separators, format/bidi
///   controls, non-ASCII spaces, unassigned/private-use), collapsed to one
///   space. The predicate is the fold core's `is_printable` oracle, the
///   same `str.isprintable()`-pinned table `strip_invisible` reasons from.
///
/// `strip_ansi=True` first removes ANSI/VT500 escape sequences (CSI, OSC with
/// every accepted terminator, DCS, SOS/PM/APC, two-byte escapes, and their
/// 8-bit C1 forms) in the same pass, dropping an unterminated sequence at end
/// of input. `replacement` is the closed policy for a scrubbed run: `" "`
/// (the default) writes one space, `""` deletes it. Any other replacement
/// string is a `ValueError`, so a caller cannot amplify output through the scrub.
///
/// Identity-return contract: `tors.strip_controls(s, **options) is s` exactly
/// when `s` is surrogate-free and survives every requested policy unchanged.
/// No strip of the edges: a run at either end becomes an edge space for the
/// caller to `.strip()`.
///
/// A lone surrogate is neutralized to one `U+FFFD` at the FFI boundary:
/// `nonprintable` collapses it with the surrounding non-printable run, while
/// `c0` keeps it as that replacement (a surrogate is not a C0 control). The
/// result is always valid UTF-8, never the surrogate-bearing argument.
///
/// GIL model: `detached_transform_surrogate_safe`'s shape, the same as
/// `normalize`.
#[pyfunction(signature = (text, *, mode = "c0", strip_ansi = false, replacement = " "))]
pub fn strip_controls(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    mode: &str,
    strip_ansi: bool,
    replacement: &str,
) -> PyResult<Py<PyAny>> {
    let options = ControlScrubOptions {
        mode: parse_control_mode(mode)?,
        replacement: parse_control_replacement(replacement)?,
        strip_ansi,
    };
    detached_transform_surrogate_safe(py, text, move |s, nonprintable| {
        controls_impl::strip_controls_with_options_masked(s, options, nonprintable)
    })
}

/// `tors.strip_unstorable(text)`: delete every scalar a PostgreSQL
/// `text`/`varchar`/`jsonb` string value cannot hold, one GIL-released
/// native pass.
///
/// Exactly two scalar classes are deleted: `U+0000`, and every lone UTF-16
/// surrogate the argument boundary neutralized to `U+FFFD` (the mask marks
/// those positions, so a literal `U+FFFD` is kept). Everything else
/// survives verbatim: `\n`, `\r`, `\t`, the remaining C0 controls and DEL,
/// C1 controls, literal `U+FFFD`, and all ordinary Unicode including astral
/// scalars. Reach for `strip_controls` when control runs must become spaces
/// rather than be kept.
///
/// This makes a value safe to store in a PostgreSQL text column or a `jsonb`
/// string value; it is not a JSON escaper, and it does not quote,
/// backslash-escape, or otherwise validate JSON.
///
/// Identity-return contract: `tors.strip_unstorable(s) is s` exactly when
/// `s` holds no NUL and no lone surrogate. A surrogate-bearing argument
/// never comes back as the original object: its surrogates are deleted, so
/// the result is valid UTF-8.
///
/// GIL model: `detached_transform_surrogate_safe`'s shape, the same as
/// `normalize`.
#[pyfunction]
pub fn strip_unstorable(py: Python<'_>, text: Bound<'_, PyString>) -> PyResult<Py<PyAny>> {
    detached_transform_surrogate_safe(py, text, |s, mask| {
        controls_impl::strip_unstorable_masked(s, mask)
    })
}

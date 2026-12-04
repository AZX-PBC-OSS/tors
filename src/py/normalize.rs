use crate::finalize_impl;
use std::borrow::Cow;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{Py, PyAny};

use crate::controls_impl::{self, CONTROL_MODE_NAMES, ControlMode};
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

/// `tors.strip_controls(text, *, mode="c0")`: replace every maximal run of
/// scrubbed characters with a single ASCII space, one GIL-released native
/// pass.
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
/// Identity-return contract: `tors.strip_controls(s, mode=m) is s` exactly
/// when `s` is surrogate-free and holds no scrubbed character under `m`. No
/// strip of the edges: a
/// run at either end becomes an edge space for the caller to `.strip()`.
///
/// A lone surrogate is neutralized to one `U+FFFD` at the FFI boundary:
/// `nonprintable` collapses it with the surrounding non-printable run, while
/// `c0` keeps it as that replacement (a surrogate is not a C0 control). The
/// result is always valid UTF-8, never the surrogate-bearing argument.
///
/// GIL model: `detached_transform_surrogate_safe`'s shape, the same as
/// `normalize`.
#[pyfunction(signature = (text, *, mode = "c0"))]
pub fn strip_controls(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    mode: &str,
) -> PyResult<Py<PyAny>> {
    let mode = parse_control_mode(mode)?;
    detached_transform_surrogate_safe(py, text, move |s, nonprintable| {
        controls_impl::strip_controls_mode_masked(s, mode, nonprintable)
    })
}

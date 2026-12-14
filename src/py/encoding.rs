use std::ffi::CString;

use pyo3::PyAny;
use pyo3::exceptions::PyUnicodeDecodeError;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::encoding_impl;
use crate::py::codec::{ErrorsMode, parse_errors_mode};

/// `tors.detect_encoding(raw, *, tld=None) -> str`: a best-guess codec name
/// for non-UTF8 legacy/OCR byte content, via `chardetng` (the detector
/// Firefox ships). The intended pipeline shape: `utf8_is_valid` first, and
/// only reach for this on the bytes that already failed that check; or use
/// `decode_auto`, which runs that whole ladder in one call. This
/// is a heuristic guesser, not a validator, and it always returns some
/// encoding, confidence unexposed by the underlying crate beyond the single
/// best answer. `tld` is an optional top-level-domain hint that
/// disambiguates language-family-ambiguous input, and its accepted
/// spellings are lenient: `"jp"`, `".jp"`, and `"JP"` all normalize to
/// the same hint (one leading dot stripped, lowercased); a hint that
/// still trips the detector's own precondition after that (an embedded
/// period from a full domain, or non-ASCII) degrades to no hint rather
/// than erroring. An empty string or `None` both mean "no hint". Same
/// bytes-only
/// argument contract as `decode_utf8`/`utf8_is_valid` (`bytearray`/
/// `memoryview`/`str` raise `TypeError`).
///
/// GIL model: the whole `feed`+`guess` pass runs under `py.detach`; the
/// return is a `&'static str` naming a static table entry (`Encoding::name`),
/// with no allocation, no marshalling class beyond the one `PyString` build.
#[pyfunction(signature = (raw, *, tld = None))]
pub fn detect_encoding(py: Python<'_>, raw: &[u8], tld: Option<&str>) -> &'static str {
    py.detach(|| encoding_impl::detect(raw, tld))
}

/// Render a strict `decode_auto` failure as the `UnicodeDecodeError` the
/// stdlib's own decoder raises: true type, the resolved `.encoding` label,
/// `.object` a copy of the input bytes (the same value CPython's own decoder
/// sets there), and the failing span in the caller's coordinates (a stripped
/// BOM included), with the tier's reason string. Both strings come from
/// `encoding_impl`'s static label and reason tables, which contain no
/// interior NUL, so `CString::new` cannot fail here.
fn decode_auto_error_into_pyerr(
    py: Python<'_>,
    raw: &[u8],
    failure: encoding_impl::DecodeFailure,
) -> PyErr {
    let encoding = CString::new(failure.encoding).expect("static encoding label");
    let reason = CString::new(failure.reason).expect("static decode reason");
    match PyUnicodeDecodeError::new(py, &encoding, raw, failure.start..failure.end, &reason) {
        Ok(exception) => PyErr::from_value(exception.into_any()),
        Err(construction_error) => construction_error,
    }
}

/// `tors.decode_auto(raw, *, errors="strict", tld=None, return_encoding=False)`:
/// decode bytes whose encoding is not known up front, one GIL-released pass
/// over a precedence ladder. A leading BOM wins (four-byte UTF-32 markers
/// before two-byte UTF-16 ones, since `FF FE 00 00` is both), and its marker
/// is stripped. Otherwise valid UTF-8 decodes zero-copy. Otherwise a bounded
/// `chardetng` guess (`tld` is its optional top-level-domain hint, accepted in
/// any natural spelling and degrading to no hint) decoded with `encoding_rs`.
///
/// `return_encoding=True` answers `(text, encoding)`, where `encoding` shares
/// `detect_encoding`'s canonical label vocabulary (`"UTF-8"` or a WHATWG
/// label) plus the BOM-tier labels `"UTF-16LE"`, `"UTF-16BE"`, `"UTF-32LE"`,
/// `"UTF-32BE"` that the full-buffer `detect_encoding` never reports; the two
/// are otherwise not value-equal (tier 3 guesses from a bounded 64 KiB sample
/// where `detect_encoding` feeds the whole buffer). The default answers just
/// the text.
///
/// Strict mode raises the stdlib's own `UnicodeDecodeError`: the tier's
/// encoding as `.encoding`, a copy of the input bytes as `.object`, and the
/// failing span in the original coordinates. `errors="replace"` substitutes
/// U+FFFD and keeps decoding. Argument contract: exactly `bytes` (`bytearray`/
/// `memoryview`/`str` raise `TypeError`), `errors` from the closed set
/// (`ValueError` otherwise), and a strict `bool` for `return_encoding`.
///
/// GIL model: the zero-copy `PyBytes` borrow and the return marshalling (one
/// `PyString`, or a 2-tuple with the label) are the call's only GIL-held
/// residue; the whole decode runs under `py.detach`, and on the strict error
/// path the `UnicodeDecodeError` is constructed under the GIL after the
/// detached pass has already failed. Slow tier work never holds the GIL.
#[pyfunction(signature = (raw, *, errors = "strict", tld = None, return_encoding = false))]
pub fn decode_auto(
    py: Python<'_>,
    raw: &[u8],
    errors: &str,
    tld: Option<&str>,
    return_encoding: bool,
) -> PyResult<Py<PyAny>> {
    let mode = parse_errors_mode(errors)?;
    let (text, encoding) = match mode {
        ErrorsMode::Strict => match py.detach(|| encoding_impl::decode_strict(raw, tld)) {
            Ok(decoded) => (decoded.text, decoded.encoding),
            Err(failure) => return Err(decode_auto_error_into_pyerr(py, raw, failure)),
        },
        ErrorsMode::Replace => {
            let decoded = py.detach(|| encoding_impl::decode_replace(raw, tld));
            (decoded.text, decoded.encoding)
        }
    };
    let text: Bound<'_, PyAny> = text.into_pyobject(py)?.into_any();
    if return_encoding {
        Ok((text, PyString::new(py, encoding))
            .into_pyobject(py)?
            .into_any()
            .unbind())
    } else {
        Ok(text.unbind())
    }
}

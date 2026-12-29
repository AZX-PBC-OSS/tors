//! The Python-facing embedded-image placement surface: `document_images` and
//! its frozen `Arc`-backed `DocumentImage` / `DocumentImagesResult` classes.
//!
//! Argument validation runs under the GIL before any filesystem access; the
//! capability probe, source read, extraction, probing, hashing, and shared-view
//! construction all run in one `py.detach` pass. The path lane refuses
//! unsupported formats from a bounded prefix before the authoritative read and
//! reuses the opened handle for the extraction.

use std::sync::Arc;

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes};

use tors::documents_impl::{self, DocumentImagesOptions};

use crate::shared_views::{SharedDocumentImage, SharedDocumentImagesResult};
use crate::{
    Source, document_error, option_match_repr, option_text_preview_repr, text_preview_repr,
};

/// The `include_bytes=` flag: `None` (omitted) defaults to `True`; an explicit
/// Python `None` is refused, and anything but a `bool` is a `TypeError`.
fn parse_include_bytes(value: Option<&Bound<'_, PyAny>>) -> PyResult<bool> {
    let Some(value) = value else {
        return Ok(true);
    };
    match value.cast::<PyBool>() {
        Ok(flag) => Ok(flag.is_true()),
        Err(_) => Err(PyTypeError::new_err(format!(
            "include_bytes must be a bool (False omits image bytes while keeping every \
             metadata field, counter, and diagnostic), not {}",
            crate::py_repr(value)
        ))),
    }
}

fn parse_positive_limit(
    value: Option<&Bound<'_, PyAny>>,
    name: &str,
    detail: &str,
) -> PyResult<Option<usize>> {
    crate::parse_positive_count(value, name, detail, crate::ZeroRefusal::Binding)
}

/// The detached `document_images` pass: probe, read/extract, and project the
/// core result into shared views. Nothing here touches the GIL.
fn extract_images(
    source: Source<'_>,
    format: Option<&str>,
    options: DocumentImagesOptions,
) -> Result<SharedDocumentImagesResult, documents_impl::DocumentError> {
    match source {
        Source::Data(bytes) => {
            // The core checks an explicit max_bytes before its capability
            // sniff; a binding-side probe here would invert that contract.
            let result = documents_impl::document_images(bytes, None, format, &options)?;
            Ok(SharedDocumentImagesResult::from(result))
        }
        Source::Path(path) => {
            let hint = path.to_str().map(str::to_string);
            if let Some(named) = format {
                // An explicit format decides the capability from its name
                // alone: refusal happens before any filesystem access.
                documents_impl::probe_images_capability_with_container(
                    &[],
                    None,
                    Some(named),
                    None,
                )?;
            }
            let (mut file, meta) =
                crate::open_document_file(&path).map_err(crate::input_document_error)?;
            let result = if format.is_none() {
                documents_impl::document_images_reader_probed(
                    &mut file,
                    meta.len(),
                    hint.as_deref(),
                    &options,
                )?
            } else {
                documents_impl::document_images_reader(
                    &mut file,
                    meta.len(),
                    hint.as_deref(),
                    format,
                    &options,
                )?
            };
            Ok(SharedDocumentImagesResult::from(result))
        }
    }
}

/// `tors.documents.document_images(path=None, *, data=None, format=None,
/// include_bytes=True, max_bytes=None, max_images=None, max_image_bytes=None,
/// max_total_bytes=None) -> DocumentImagesResult` (or
/// `document_images(data=...)`): the bounded, relationship-driven,
/// per-placement embedded-image extractor for XML OOXML packages
/// (`docx`/`docm`/`dotx`/`dotm`, `pptx`/`pptm`/`ppsx`/`ppsm`/`potx`/`potm`,
/// `xlsx`/`xlsm`/`xltx`/`xltm`) and inline HTML `data:image/*` elements
/// (`<img>`, `<input type="image">`, SVG `<image>`).
///
/// Each returned [`DocumentImage`] is one placement in reading or
/// presentation order with verified raw bytes (optional), SHA-256 content
/// hash, header-probed dimensions and isotropic DPI, provenance
/// (`source_path`, `location`, `section`, `section_label`, `heading`), and
/// explicit accessibility metadata (`alt_text`, `caption`). Repeated
/// placements of one underlying source stay distinct entries sharing one
/// decoded/inflated payload.
///
/// `include_bytes=False` keeps every metadata field, counter, flag, and
/// diagnostic identical while returning `data=None` and allocating zero Python
/// image `bytes`; the bounded verification and hashing pass still runs.
/// `max_images` defaults to 256 (clamped to 10,000), `max_image_bytes` to
/// 16 MiB (clamped to 128 MiB), and `max_total_bytes` to 64 MiB (clamped to
/// 512 MiB). Auto-detected path reads inspect at most a bounded 64 KiB prefix
/// for non-ZIP capability refusals; for a ZIP prefix they walk the central
/// directory once to resolve the kind and XLSB-workbook flag, and reuse both
/// the prefix and that parsed directory for extraction. If a closer-to-EOF
/// candidate exceeded a directory cap, extraction repeats the walk to preserve
/// fail-closed selected-read behavior. An explicit `max_bytes` binds before
/// ZIP directory inspection or any authoritative read; under the default,
/// `path=` reads cap OOXML at 512 MiB
/// and HTML at 32 MiB, while caller-held `data=` is scanned as supplied. The
/// HTML pass enforces a fail-closed
/// ceiling of 4,096 simultaneously open tracked context frames (`<template>`
/// and foreign-content nesting), raising `ValueError` past it.
///
/// Refused formats fail closed with `ValueError` before whole-file reads:
/// PDF (use `page_images`), XLSB, ODF, legacy OLE2/encrypted CFB, MSG, RTF,
/// EPUB, CSV/TSV, VTT/SRT, unknown, and interleaved OPC ZIP. The call takes no
/// `password=`; it never fetches external relationships or URLs, and returned
/// bytes are raw, unsanitized document payloads (an SVG can carry active
/// script).
///
/// GIL model: all argument validation runs under the GIL before any filesystem
/// access; the capability probe, read, extraction, probing, hashing, and
/// shared-view construction run in one `py.detach`; only wrapping the
/// pre-built `Arc` result happens after the GIL is reacquired.
#[pyfunction(signature = (
    path = None,
    *,
    data = None,
    format = None,
    include_bytes = None,
    max_bytes = None,
    max_images = None,
    max_image_bytes = None,
    max_total_bytes = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn document_images(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = crate::preserve_explicit_none)] include_bytes: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_images: Option<&Bound<'_, PyAny>>,
    max_image_bytes: Option<&Bound<'_, PyAny>>,
    max_total_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<DocumentImagesResult> {
    let source = crate::parse_source(path, data, "document_images")?;
    let format = crate::parse_format(format)?;
    let include_bytes = parse_include_bytes(include_bytes)?;
    let max_bytes = parse_positive_limit(
        max_bytes,
        "max_bytes",
        "the input ceiling in bytes, binding before the authoritative read when explicit",
    )?;
    let max_images = parse_positive_limit(
        max_images,
        "max_images",
        "the maximum number of image placements to emit",
    )?;
    let max_image_bytes = parse_positive_limit(
        max_image_bytes,
        "max_image_bytes",
        "the per-unique-source byte ceiling",
    )?;
    let max_total_bytes = parse_positive_limit(
        max_total_bytes,
        "max_total_bytes",
        "the unique-source inspection budget in bytes",
    )?;
    let mut options = DocumentImagesOptions::default();
    options.include_bytes = include_bytes;
    if let Some(limit) = max_bytes {
        options = options.with_max_bytes(limit);
    }
    if let Some(limit) = max_images {
        options = options.with_max_images(limit);
    }
    if let Some(limit) = max_image_bytes {
        options = options.with_max_image_bytes(limit);
    }
    if let Some(limit) = max_total_bytes {
        options = options.with_max_total_bytes(limit);
    }
    let shared = match py.detach(move || extract_images(source, format, options)) {
        Ok(shared) => shared,
        Err(err) => return Err(document_error(py, err)?),
    };
    Ok(DocumentImagesResult {
        inner: Arc::new(shared),
    })
}

fn bytes_repr(data: Option<&Arc<[u8]>>) -> String {
    match data {
        Some(bytes) => format!("<{} bytes>", bytes.len()),
        None => "None".to_string(),
    }
}

fn document_image_repr(image: &SharedDocumentImage) -> String {
    format!(
        "DocumentImage(index={}, media_type={}, format={}, width_px={}, height_px={}, \
         dpi={}, size_bytes={}, sha256={}, source_path={}, location={}, section={}, \
         section_label={}, heading={}, alt_text={}, caption={}, data={})",
        image.index,
        text_preview_repr(image.media_type.as_ref()),
        option_text_preview_repr(image.format),
        option_match_repr(image.width_px),
        option_match_repr(image.height_px),
        option_match_repr(image.dpi),
        image.size_bytes,
        text_preview_repr(image.sha256.as_ref()),
        option_text_preview_repr(image.source_path.as_deref()),
        option_text_preview_repr(image.location.as_deref()),
        image.section,
        option_text_preview_repr(image.section_label.as_deref()),
        option_text_preview_repr(image.heading.as_deref()),
        option_text_preview_repr(image.alt_text.as_deref()),
        option_text_preview_repr(image.caption.as_deref()),
        bytes_repr(image.data.as_ref()),
    )
}

fn document_images_result_repr(result: &SharedDocumentImagesResult) -> String {
    format!(
        "DocumentImagesResult(format={:?}, images={}, entries_truncated={}, \
         bytes_truncated={}, text_truncated={}, skipped_oversized={}, unreadable_parts={})",
        result.format,
        crate::structure_list_repr(&result.images, |image| document_image_repr(image)),
        result.entries_truncated,
        result.bytes_truncated,
        result.text_truncated,
        result.skipped_oversized,
        crate::structure_list_repr(&result.unreadable_parts, |part| text_preview_repr(part)),
    )
}

/// One embedded-image placement: a frozen, read-only view over the call's
/// shared `Arc` leaf. `==` is structural across every field including raw
/// bytes; `.data` returns a fresh copy-on-access Python `bytes`; `repr` never
/// prints raw image bytes.
#[pyclass(frozen, module = "_tors_documents")]
pub struct DocumentImage {
    pub(crate) inner: Arc<SharedDocumentImage>,
}

#[pymethods]
impl DocumentImage {
    /// 0-based sequential ordinal in `DocumentImagesResult.images`.
    #[getter]
    fn index(&self) -> usize {
        self.inner.index
    }

    /// Canonical lowercase MIME essence without parameters.
    #[getter]
    fn media_type(&self) -> &str {
        &self.inner.media_type
    }

    /// Canonical short format tag (`"png"`, `"jpeg"`, ...), or `None` for an
    /// unrecognized or deferred `image/*` payload.
    #[getter]
    fn format(&self) -> Option<&'static str> {
        self.inner.format
    }

    /// Encoded intrinsic width in pixels from header-only probing.
    #[getter]
    fn width_px(&self) -> Option<u32> {
        self.inner.width_px
    }

    /// Encoded intrinsic height in pixels from header-only probing.
    #[getter]
    fn height_px(&self) -> Option<u32> {
        self.inner.height_px
    }

    /// Exact isotropic declared DPI where the container declares one.
    #[getter]
    fn dpi(&self) -> Option<u32> {
        self.inner.dpi
    }

    /// Exact verified decoded/inflated byte count.
    #[getter]
    fn size_bytes(&self) -> usize {
        self.inner.size_bytes
    }

    /// Lowercase 64-character hex SHA-256 of the verified payload bytes.
    #[getter]
    fn sha256(&self) -> &str {
        &self.inner.sha256
    }

    /// Normalized OPC archive member path for OOXML placements, `None` for
    /// HTML placements.
    #[getter]
    fn source_path(&self) -> Option<&str> {
        self.inner.source_path.as_deref()
    }

    /// Substrate-honest placement anchor.
    #[getter]
    fn location(&self) -> Option<&str> {
        self.inner.location.as_deref()
    }

    /// Logical provenance ordinal for the placement: on DOCX and HTML, `0`
    /// before the first non-empty heading (preamble) and `1..N` for non-empty
    /// headings (not a DOCX `sectPr` index); on PPTX and XLSX, the 0-based
    /// slide or worksheet index (`0..N-1`).
    #[getter]
    fn section(&self) -> usize {
        self.inner.section
    }

    /// Structural container label (slide name or worksheet name), never an
    /// invented UI label.
    #[getter]
    fn section_label(&self) -> Option<&str> {
        self.inner.section_label.as_deref()
    }

    /// Nearest logical heading or slide title.
    #[getter]
    fn heading(&self) -> Option<&str> {
        self.inner.heading.as_deref()
    }

    /// Explicit alternative text only, distinct from `caption`.
    #[getter]
    fn alt_text(&self) -> Option<&str> {
        self.inner.alt_text.as_deref()
    }

    /// Separate caption text.
    #[getter]
    fn caption(&self) -> Option<&str> {
        self.inner.caption.as_deref()
    }

    /// Raw, unsanitized bytes when `include_bytes=True`, else `None`; a fresh
    /// immutable `bytes` copy on every access.
    #[getter]
    fn data<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.inner
            .data
            .as_deref()
            .map(|bytes| PyBytes::new(py, bytes))
    }

    /// Structural equality (all sixteen fields, including raw bytes).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        document_image_repr(&self.inner)
    }
}

/// The result of one `document_images` pass: the resolved format, admitted
/// placements in reading/presentation order, and bounded loss/truncation
/// report. `==` is structural; `repr` previews at most three image entries and
/// three diagnostics; list getters return fresh lists on each access.
#[pyclass(frozen, module = "_tors_documents")]
pub struct DocumentImagesResult {
    pub(crate) inner: Arc<SharedDocumentImagesResult>,
}

#[pymethods]
impl DocumentImagesResult {
    /// The resolved format family: `"docx"`, `"xlsx"`, `"pptx"`, or `"html"`.
    #[getter]
    fn format(&self) -> &'static str {
        self.inner.format
    }

    /// The admitted placements in document order; a fresh list of fresh
    /// wrapper handles on every access.
    #[getter]
    fn images(&self) -> Vec<DocumentImage> {
        self.inner
            .images
            .iter()
            .map(|image| DocumentImage {
                inner: Arc::clone(image),
            })
            .collect()
    }

    /// True when a placement/entry or diagnostic was omitted at a ceiling.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the unique-source total budget stopped extraction.
    #[getter]
    fn bytes_truncated(&self) -> bool {
        self.inner.bytes_truncated
    }

    /// True when any human text field or diagnostic was capped at its scalar
    /// ceiling.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Count of skipped placements whose unique source exceeded
    /// `max_image_bytes`.
    #[getter]
    fn skipped_oversized(&self) -> usize {
        self.inner.skipped_oversized
    }

    /// Bounded recoverable per-placement diagnostics; a fresh list on each
    /// access.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// Structural equality over every field and entry.
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        document_images_result_repr(&self.inner)
    }
}
